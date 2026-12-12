//! Each tunnel owns its UDP routes. A client socket is shared by all
//! local sources for a service. The server connects one datagram socket
//! per active source, letting the kernel filter replies by target.
const std = @import("std");
const c = std.c;
const Io = std.Io;
const Ip = Io.net.IpAddress;
const common = @import("common.zig");
const tunnel = @import("tunnel.zig");
const Stats = @import("diagnostics.zig").Stats;
const Channel = @import("transport/channel.zig").Channel;
const Buffers = @import("runtime/send_buffers.zig").Buffers;
const Key = tunnel.StreamHeader;
const limit = 4096;
pub const ExpiredKeys = [limit]Key;

fn configureDatagram(fd: c.fd_t) !void {
    try common.setNonblocking(fd, true);
    // On Darwin SO_SNDBUF also caps a single UDP send. Its default of
    // 9216 bytes would discard larger IPv4 and IPv6 datagrams.
    if (@import("builtin").os.tag == .macos) {
        const size: c_int = common.SOCKET_BUFFER_SIZE;
        try std.posix.setsockopt(fd, c.SOL.SOCKET, c.SO.SNDBUF, std.mem.asBytes(&size));
    }
}

const Source = struct {
    service: u32,
    addr: Ip,
};

const Session = struct {
    source: Ip,
    last_ms: i64,
    fd: ?c.fd_t = null,
};

fn bytes(addr: *const Ip) []const u8 {
    return switch (addr.*) {
        .ip4 => &addr.ip4.bytes,
        .ip6 => &addr.ip6.bytes,
    };
}

fn sourceAddress(msg: tunnel.UdpDataMsg) Ip {
    return if (msg.source_addr.len == 4)
        .{ .ip4 = .{ .bytes = msg.source_addr[0..4].*, .port = msg.source_port } }
    else
        .{ .ip6 = .{ .bytes = msg.source_addr[0..16].*, .port = msg.source_port } };
}

const Listener = struct {
    fd: c.fd_t,
    waiting_for: ?u32,
};

pub const Routes = struct {
    allocator: std.mem.Allocator,
    stats: *Stats,
    listeners: std.AutoHashMapUnmanaged(u32, Listener) = .empty,
    targets: std.AutoHashMapUnmanaged(u32, Ip) = .empty,
    sessions: std.AutoHashMapUnmanaged(Key, Session) = .empty,
    sources: std.AutoHashMapUnmanaged(Source, u32) = .empty,
    next: u32 = 1,
    dirty: bool = false,
    registration_deadline: ?i64 = null,

    pub fn deinit(self: *Routes) void {
        var it = self.sessions.valueIterator();
        while (it.next()) |s| if (s.fd) |fd| {
            _ = c.close(fd);
        };
        var fds = self.listeners.valueIterator();
        while (fds.next()) |listener| _ = c.close(listener.fd);
        self.listeners.deinit(self.allocator);
        self.targets.deinit(self.allocator);
        self.sources.deinit(self.allocator);
        self.sessions.deinit(self.allocator);
    }

    pub fn listen(self: *Routes, io: Io, key: Key, addr: Ip, buffer_size: u32) !void {
        const socket = try addr.bind(io, .{ .mode = .dgram });
        errdefer socket.close(io);
        try configureDatagram(socket.handle);
        const size: c_int = @intCast(buffer_size);
        std.posix.setsockopt(socket.handle, c.SOL.SOCKET, c.SO.RCVBUF, std.mem.asBytes(&size)) catch |err| {
            std.debug.print("UDP receive buffer request failed ({s})\n", .{@errorName(err)});
        };
        try self.listeners.putNoClobber(self.allocator, key.service_id, .{ .fd = socket.handle, .waiting_for = key.stream_id });
        // All listeners register together before this tunnel starts polling.
        self.registration_deadline = common.milliTimestamp() + 30_000;
    }

    pub fn registration(self: *Routes, key: Key, accepted: bool) void {
        const listener = self.listeners.getPtr(key.service_id) orelse return;
        if (listener.waiting_for != key.stream_id) return;
        if (accepted) {
            listener.waiting_for = null;
        } else {
            _ = c.close(listener.fd);
            _ = self.listeners.remove(key.service_id);
        }
        self.dirty = true;
    }

    /// A peer can keep heartbeating without answering a UDP CONNECT. Release
    /// only unanswered listeners, leaving established services untouched.
    pub fn expireRegistrations(self: *Routes, now: i64) !void {
        const deadline = self.registration_deadline orelse return;
        if (now < deadline) return;
        self.registration_deadline = null;
        var waiting: std.ArrayList(Key) = .empty;
        defer waiting.deinit(self.allocator);
        var it = self.listeners.iterator();
        while (it.next()) |entry| {
            const id = entry.value_ptr.waiting_for orelse continue;
            try waiting.append(self.allocator, .{ .service_id = entry.key_ptr.*, .stream_id = id });
        }
        for (waiting.items) |key| {
            self.registration(key, false);
            if (!@import("builtin").is_test)
                std.debug.print("[UDP-CLIENT] Service {} registration timed out\n", .{key.service_id});
        }
    }

    fn identify(self: *Routes, service: u32, addr: Ip, now: i64) !Key {
        const source = Source{ .service = service, .addr = addr };
        if (self.sources.get(source)) |id| {
            const key = Key{ .service_id = service, .stream_id = id };
            self.sessions.getPtr(key).?.last_ms = now;
            return key;
        }
        if (self.sessions.count() >= limit) return error.SessionLimit;
        const key = Key{ .service_id = service, .stream_id = self.next };
        if (self.next == 0) return error.SessionLimit;
        self.next +%= 1;
        try self.sessions.putNoClobber(self.allocator, key, .{ .source = addr, .last_ms = now });
        errdefer _ = self.sessions.remove(key);
        try self.sources.putNoClobber(self.allocator, source, key.stream_id);
        return key;
    }

    fn newTarget(self: *Routes, key: Key, source: Ip, target: Ip, now: i64) !*Session {
        if (self.sessions.count() >= limit) return error.SessionLimit;
        const fd = c.socket(Io.Threaded.posixAddressFamily(&target), c.SOCK.DGRAM, 0);
        if (fd < 0) return error.SocketCreateFailed;
        errdefer _ = c.close(fd);
        try configureDatagram(fd);
        var dest: Io.Threaded.PosixAddress = undefined;
        const len = Io.Threaded.addressToPosix(&target, &dest);
        if (c.connect(fd, &dest.any, len) != 0) return error.ConnectFailed;
        try self.sessions.putNoClobber(self.allocator, key, .{ .source = source, .last_ms = now, .fd = fd });
        self.dirty = true;
        return self.sessions.getPtr(key).?;
    }

    /// Datagram delivery is best effort. Never block the tunnel on a full
    /// UDP send queue. Only an authenticated CONNECT populates targets.
    pub fn deliver(self: *Routes, msg: tunnel.UdpDataMsg, now: i64) void {
        const key = Key{ .service_id = msg.service_id, .stream_id = msg.stream_id };
        const s = self.sessions.getPtr(key) orelse blk: {
            const target = self.targets.get(msg.service_id) orelse return self.reject();
            break :blk self.newTarget(key, sourceAddress(msg), target, now) catch return self.reject();
        };
        if (s.source.getPort() != msg.source_port or !std.mem.eql(u8, bytes(&s.source), msg.source_addr))
            return self.reject();
        while (true) {
            const n = if (s.fd) |fd| c.send(fd, msg.data.ptr, msg.data.len, 0) else blk: {
                const fd = (self.listeners.get(key.service_id) orelse return self.reject()).fd;
                var dest: Io.Threaded.PosixAddress = undefined;
                const len = Io.Threaded.addressToPosix(&s.source, &dest);
                break :blk c.sendto(fd, msg.data.ptr, msg.data.len, 0, &dest.any, len);
            };
            if (n < 0 and std.posix.errno(n) == .INTR) continue;
            if (n != msg.data.len) return Stats.add(&self.stats.udp_send_errors, 1);
            Stats.add(&self.stats.udp_sent_packets, 1);
            Stats.add(&self.stats.udp_sent_bytes, msg.data.len);
            s.last_ms = now;
            return;
        }
    }

    fn reject(self: *Routes) void {
        Stats.add(&self.stats.udp_rejected, 1);
    }

    /// Drain a bounded burst per ready fd. Each datagram occupies one slot
    /// in the same writev batch as TCP frames, preserving packet boundaries.
    pub fn receive(self: *Routes, fd: c.fd_t, route: Key, now: i64, channel: *Channel, buffers: *Buffers, budget: usize) !usize {
        const headroom = tunnel.UdpDataMsg.max_header;
        // A connected target has one immutable source for the whole burst.
        // On a listener cache only the last value, never a pointer into a
        // session table which identify() may grow.
        const connected = if (route.stream_id != 0) self.sessions.getPtr(route) orelse return 0 else null;
        var key = route;
        var source: Ip = if (connected) |s| s.source else undefined;
        var packets: usize = 0;
        var total: u64 = 0;
        defer if (packets != 0) {
            Stats.add(&self.stats.udp_read_packets, packets);
            Stats.add(&self.stats.udp_read_bytes, total);
        };
        for (0..@min(budget, common.MAX_WRITEV_FRAMES)) |_| {
            if (channel.hasPending()) break;
            const buf = try buffers.next(channel, headroom + common.SOCKET_BUFFER_SIZE);
            const data = buf[headroom..][0..common.SOCKET_BUFFER_SIZE];
            var from: Io.Threaded.PosixAddress = undefined;
            var len: c.socklen_t = @sizeOf(Io.Threaded.PosixAddress);
            const n = if (connected != null)
                c.recv(fd, data.ptr, data.len, 0)
            else
                c.recvfrom(fd, data.ptr, data.len, 0, &from.any, &len);
            if (n < 0) {
                const err = std.posix.errno(n);
                if (err == .INTR) continue;
                if (connected != null and err != .AGAIN and err != .NOBUFS and err != .NOMEM) self.remove(route);
                break;
            }
            packets += 1;
            total += @intCast(n);
            if (connected) |s| {
                if (packets == 1) s.last_ms = now;
            } else {
                const addr = Io.Threaded.addressFromPosix(&from);
                if (key.stream_id == 0 or !std.meta.eql(addr, source)) {
                    key = self.identify(route.service_id, addr, now) catch {
                        self.reject();
                        continue;
                    };
                    source = addr;
                }
            }
            const msg = tunnel.UdpDataMsg{
                .service_id = key.service_id,
                .stream_id = key.stream_id,
                .source_addr = bytes(&source),
                .source_port = source.getPort(),
                .data = data[0..@intCast(n)],
            };
            const frame = buf[headroom - msg.headerSize() ..];
            const size = try msg.encodeInto(frame);
            try channel.queueDataInPlace(frame, size);
        }
        return packets;
    }

    fn remove(self: *Routes, key: Key) void {
        const removed = self.sessions.fetchRemove(key) orelse return;
        if (removed.value.fd) |fd| {
            _ = c.close(fd);
            self.dirty = true;
        } else {
            _ = self.sources.remove(.{ .service = key.service_id, .addr = removed.value.source });
        }
    }

    /// The client owns source IDs. A client CLOSE ends only its matching
    /// target socket. It never withdraws the service's CONNECT grant.
    pub fn closeTarget(self: *Routes, key: Key) bool {
        if (!self.targets.contains(key.service_id)) return false;
        self.remove(key);
        return true;
    }

    pub fn expire(self: *Routes, now: i64, timeout: i64, keys: *ExpiredKeys) []const Key {
        var count: usize = 0;
        var it = self.sessions.iterator();
        while (it.next()) |item| {
            if (now - item.value_ptr.last_ms < timeout) continue;
            keys[count] = item.key_ptr.*;
            count += 1;
        }
        for (keys[0..count]) |key| self.remove(key);
        return keys[0..count];
    }
};

test "UDP keys separate services and address families, refresh and expire both indexes" {
    var stats: Stats = .{};
    var routes = Routes{ .allocator = std.testing.allocator, .stats = &stats };
    defer routes.deinit();
    const v4: Ip = .{ .ip4 = .loopback(53) };
    const a = try routes.identify(7, v4, 0);
    const b = try routes.identify(8, v4, 0);
    const d = try routes.identify(7, .{ .ip6 = .loopback(53) }, 0);
    try std.testing.expect(a.stream_id != b.stream_id and b.stream_id != d.stream_id);
    try std.testing.expectEqual(a, try routes.identify(7, v4, 5));
    var keys: ExpiredKeys = undefined;
    try std.testing.expectEqual(2, routes.expire(10, 10, &keys).len);
    try std.testing.expectEqual(1, routes.sources.count());
    try std.testing.expectEqual(1, routes.sessions.count());
    try std.testing.expectEqualSlices(Key, &.{a}, routes.expire(15, 10, &keys));
    try std.testing.expectEqual(0, routes.sources.count());
    try std.testing.expectEqual(0, routes.sessions.count());
}

test "only matching UDP grants enable polling, rejections release the socket" {
    var stats: Stats = .{};
    var routes = Routes{ .allocator = std.testing.allocator, .stats = &stats };
    defer routes.deinit();
    const key = Key{ .service_id = 3, .stream_id = 5 };
    try routes.listen(std.testing.io, key, .{ .ip4 = .loopback(0) }, 65536);
    routes.registration(.{ .service_id = 3, .stream_id = 4 }, true);
    try std.testing.expectEqual(5, routes.listeners.get(3).?.waiting_for.?);
    routes.registration(key, false);
    try std.testing.expect(!routes.listeners.contains(3));
    try routes.listen(std.testing.io, key, .{ .ip4 = .loopback(0) }, 65536);
    routes.registration(key, true);
    try std.testing.expect(routes.listeners.get(3).?.waiting_for == null);
}

test "UDP counters distinguish unknown routes, address mismatch, and actual sends" {
    var stats: Stats = .{};
    var routes = Routes{ .allocator = std.testing.allocator, .stats = &stats };
    defer routes.deinit();
    const io = std.testing.io;
    const local: Ip = .{ .ip4 = .loopback(0) };
    const target = try local.bind(io, .{ .mode = .dgram });
    defer target.close(io);
    var msg = tunnel.UdpDataMsg{ .service_id = 7, .stream_id = 1, .source_addr = &.{ 127, 0, 0, 1 }, .source_port = 9001, .data = "ok" };
    routes.deliver(msg, 0);
    try std.testing.expectEqual(1, stats.udp_rejected.load(.monotonic));
    try routes.targets.put(std.testing.allocator, msg.service_id, target.address);
    routes.deliver(msg, 1);
    msg.source_port = 9002;
    routes.deliver(msg, 2);
    try std.testing.expectEqual(2, stats.udp_rejected.load(.monotonic));
    try std.testing.expectEqual(1, stats.udp_sent_packets.load(.monotonic));
    try std.testing.expectEqual(2, stats.udp_sent_bytes.load(.monotonic));
    try std.testing.expectEqual(0, stats.udp_send_errors.load(.monotonic));
}

test "missing UDP ACK expires just the unconfirmed listener and ignores late grants" {
    var stats: Stats = .{};
    var routes = Routes{ .allocator = std.testing.allocator, .stats = &stats };
    defer routes.deinit();
    const accepted = Key{ .service_id = 10, .stream_id = 1 };
    const pending = Key{ .service_id = 11, .stream_id = 2 };
    for ([_]Key{ accepted, pending }) |key|
        try routes.listen(std.testing.io, key, .{ .ip4 = .loopback(0) }, 65536);
    routes.registration(accepted, true);
    const deadline = routes.registration_deadline.?;
    try routes.expireRegistrations(deadline - 1);
    try std.testing.expectEqual(2, routes.listeners.count());
    try routes.expireRegistrations(deadline);
    routes.registration(pending, true);
    try std.testing.expectEqual(1, routes.listeners.count());
    try std.testing.expect(routes.listeners.get(accepted.service_id).?.waiting_for == null);
}

test "shorter relay expiry allows the same client key to recreate its target" {
    var stats: Stats = .{};
    var routes = Routes{ .allocator = std.testing.allocator, .stats = &stats };
    defer routes.deinit();
    const local: Ip = .{ .ip4 = .loopback(0) };
    const target = try local.bind(std.testing.io, .{ .mode = .dgram });
    defer target.close(std.testing.io);
    const msg = tunnel.UdpDataMsg{ .service_id = 5, .stream_id = 3, .source_addr = &.{ 127, 0, 0, 1 }, .source_port = 8000, .data = "hello" };
    try routes.targets.put(std.testing.allocator, msg.service_id, target.address);
    routes.deliver(msg, 0);
    var keys: ExpiredKeys = undefined;
    try std.testing.expectEqual(1, routes.expire(1000, 1000, &keys).len);
    try std.testing.expectEqual(0, routes.sessions.count());
    routes.deliver(msg, 1010);
    try std.testing.expectEqual(1, routes.sessions.count());
    try std.testing.expectEqual(2, stats.udp_sent_packets.load(.monotonic));
}

test "burst cache preserves each datagram across repeated and alternating sources" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var stats: Stats = .{};
    var routes = Routes{ .allocator = alloc, .stats = &stats };
    defer routes.deinit();
    var channel = Channel{ .allocator = alloc, .fd = -1 };
    defer channel.deinit();
    var buffers = Buffers{ .allocator = alloc, .batch = 4096 };
    defer buffers.deinit();
    const local: Ip = .{ .ip4 = .loopback(0) };
    const listener = try local.bind(io, .{ .mode = .dgram });
    defer listener.close(io);
    try common.setNonblocking(listener.handle, true);
    const a = try local.bind(io, .{ .mode = .dgram });
    defer a.close(io);
    const b = try local.bind(io, .{ .mode = .dgram });
    defer b.close(io);
    const senders = [_]Io.net.Socket{ a, a, b, a };
    const packets = [_][]const u8{ "", "one", "two", "three" };
    for (&senders, packets) |*sender, packet| try sender.send(io, &listener.address, packet);
    const route = Key{ .service_id = 3, .stream_id = 0 };
    // A successful send does not imply the entire burst is readable yet.
    // Drive the nonblocking socket as the poll loop does, with a bounded wait.
    var fds = [_]std.posix.pollfd{.{ .fd = listener.handle, .events = std.posix.POLL.IN, .revents = 0 }};
    var received: usize = 0;
    while (received < packets.len) {
        try std.testing.expectEqual(1, try std.posix.poll(&fds, 2000));
        const n = try routes.receive(listener.handle, route, 1, &channel, &buffers, 3);
        try std.testing.expect(n > 0 and n <= 3);
        received += n;
    }
    try std.testing.expectEqual(packets.len, channel.frame_count);
    try std.testing.expectEqual(4, stats.udp_read_packets.load(.monotonic));
    try std.testing.expectEqual(11, stats.udp_read_bytes.load(.monotonic));
    try std.testing.expectEqual(2, routes.sessions.count());
    // The two source sockets need not deliver in a shared order.
    var seen: [packets.len]bool = @splat(false);
    for (channel.frames[0..channel.frame_count]) |frame| {
        const msg = try tunnel.UdpDataMsg.decodeRef(frame.payload);
        for (&senders, packets, &seen) |*sender, packet, *matched| {
            if (!std.mem.eql(u8, packet, msg.data)) continue;
            try std.testing.expect(!matched.*);
            matched.* = true;
            try std.testing.expectEqual(sender.address.getPort(), msg.source_port);
            try std.testing.expectEqual(routes.sources.get(.{ .service = route.service_id, .addr = sender.address }).?, msg.stream_id);
            break;
        } else return error.UnexpectedDatagram;
    }
}
