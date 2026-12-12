//! One owner per tunnel. Only accepted descriptors cross thread boundaries.
//! Process the side snapshot before mutating it with newly decoded frames.
const std = @import("std");
const posix = std.posix;
const Io = std.Io;
const common = @import("../common.zig");
const config = @import("../config.zig");
const protocol = @import("../protocol.zig");
const tunnel = @import("../tunnel.zig");
const transport = @import("../transport/channel.zig");
const udp = @import("../udp_session.zig");
const tcp = @import("stream_table.zig");
const Buffers = @import("send_buffers.zig").Buffers;
const Stats = @import("../diagnostics.zig").Stats;
const Inbox = @import("inbox.zig").Inbox;
const Accepted = @import("inbox.zig").Accepted;
const Key = tcp.Key;
const poll_error = posix.POLL.HUP | posix.POLL.ERR | posix.POLL.NVAL;
// Bound work even with thousands of ready descriptors or tiny datagrams.
// A depleted budget resumes at the next reader after servicing the tunnel.
const side_read_budget = 4 * common.MAX_WRITEV_FRAMES;
const inbound_frame_budget = 256;

const PollSet = struct {
    fds: std.ArrayList(posix.pollfd) = .empty,
    keys: std.ArrayList(Key) = .empty,
    udp_start: usize = 0,
    paused: bool = false,
    cursor: usize = 0,

    fn deinit(self: *PollSet, allocator: std.mem.Allocator) void {
        self.fds.deinit(allocator);
        self.keys.deinit(allocator);
    }

    fn add(self: *PollSet, fd: posix.fd_t, events: i16, key: Key) void {
        self.fds.appendAssumeCapacity(.{ .fd = fd, .events = events, .revents = 0 });
        self.keys.appendAssumeCapacity(key);
    }

    fn refresh(self: *PollSet, loop: *Loop) !void {
        const paused = loop.channel.hasPending();
        if (!loop.tcp.dirty and !loop.udp.dirty and paused == self.paused) return;
        const udp_count = if (loop.role == .server) loop.udp.sessions.count() else loop.udp.listeners.count();
        const count = 2 + loop.tcp.map.count() + udp_count;
        try self.fds.ensureTotalCapacity(loop.allocator, count);
        try self.keys.ensureTotalCapacity(loop.allocator, count);
        self.fds.clearRetainingCapacity();
        self.keys.clearRetainingCapacity();
        const none = Key{ .service_id = 0, .stream_id = 0 };
        self.add(loop.channel.fd, if (paused) posix.POLL.IN | posix.POLL.OUT else posix.POLL.IN, none);
        const full = loop.tcp.map.count() >= tcp.max_streams;
        loop.inbox.full.store(full, .release);
        self.add(if (paused or full) -1 else loop.inbox.pair[1], posix.POLL.IN, none);
        var streams = loop.tcp.map.iterator();
        while (streams.next()) |entry| {
            const stream = entry.value_ptr;
            const events = stream.events(paused);
            if (events != 0) self.add(stream.fd, events, entry.key_ptr.*);
        }
        self.udp_start = self.fds.items.len;
        if (!paused) {
            var listeners = loop.udp.listeners.iterator();
            while (listeners.next()) |entry| {
                if (entry.value_ptr.waiting_for != null) continue;
                self.add(entry.value_ptr.fd, posix.POLL.IN, .{ .service_id = entry.key_ptr.*, .stream_id = 0 });
            }
            if (loop.role == .server) {
                var sessions = loop.udp.sessions.iterator();
                while (sessions.next()) |entry|
                    self.add(entry.value_ptr.fd.?, posix.POLL.IN, entry.key_ptr.*);
            }
        }
        self.paused = paused;
        loop.tcp.dirty = false;
        loop.udp.dirty = false;
    }
};

pub const Loop = struct {
    role: transport.Role,
    io: Io,
    allocator: std.mem.Allocator,
    settings: *const config.AdvancedSettings,
    services: *const std.AutoHashMap(u32, *config.Service),
    default_token: []const u8,
    inbox: *Inbox,
    channel: *transport.Channel,
    stats: *Stats,
    tcp: tcp.Table,
    udp: udp.Routes,
    buffers: Buffers,
    next_id: u32 = 1,
    last_heartbeat: i64,
    now: i64,

    pub fn init(io: Io, cfg: anytype, role: transport.Role, inbox: *Inbox, channel: *transport.Channel, stats: *Stats) Loop {
        const now = common.milliTimestamp();
        return .{
            .role = role,
            .io = io,
            .allocator = cfg.allocator,
            .settings = &cfg.advanced,
            .services = &cfg.service_by_id,
            .default_token = cfg.token,
            .inbox = inbox,
            .channel = channel,
            .stats = stats,
            .tcp = .{ .allocator = cfg.allocator },
            .udp = .{ .allocator = cfg.allocator, .stats = stats },
            .buffers = .{ .allocator = cfg.allocator, .batch = cfg.advanced.io_batch_bytes },
            .last_heartbeat = now,
            .now = now,
        };
    }

    pub fn deinit(self: *Loop) void {
        self.inbox.discard();
        self.buffers.deinit();
        self.udp.deinit();
        self.tcp.deinit();
    }

    fn allocateId(self: *Loop) !u32 {
        const id = self.next_id;
        if (id == 0) return error.StreamIdsExhausted;
        self.next_id +%= 1;
        return id;
    }

    fn send(self: *Loop, message: anytype) !void {
        var buf: [tunnel.CONNECT_BUFFER_SIZE]u8 = undefined;
        const len = try message.encodeInto(&buf);
        try self.channel.sendCopy(buf[0..len]);
    }

    fn sendConnect(self: *Loop, key: Key) !void {
        const service = self.services.get(key.service_id) orelse return error.UnknownService;
        try self.send(tunnel.ConnectMsg{
            .service_id = key.service_id,
            .stream_id = key.stream_id,
            .token = if (service.token.len != 0) service.token else self.default_token,
        });
    }

    fn startUdp(self: *Loop) !void {
        var it = self.services.valueIterator();
        while (it.next()) |entry| {
            const svc = entry.*;
            if (svc.transport != .udp) continue;
            const addr = try common.resolveHostPort(self.io, svc.address, svc.port);
            const key = Key{ .service_id = svc.id, .stream_id = try self.allocateId() };
            try self.udp.listen(self.io, key, addr, self.settings.socket_buffer_size);
            try self.sendConnect(key);
            std.debug.print("[UDP-CLIENT] Listening on {f}\n", .{addr});
        }
    }

    pub fn run(self: *Loop, epoch: u64, owns_udp: bool) !void {
        var decoder = try protocol.FrameDecoder.init(self.allocator);
        defer decoder.deinit();
        var set = PollSet{};
        defer set.deinit(self.allocator);
        if (owns_udp) try self.startUdp();
        self.inbox.full.store(false, .release);
        self.inbox.active.store(epoch, .release);
        std.debug.print("[READY] {s} tunnel established\n", .{@tagName(self.role)});
        var maintenance = self.now;
        var buffered = false;
        while (!common.signals.shutdown.load(.acquire)) {
            self.now = common.milliTimestamp();
            if (self.now >= maintenance) {
                try self.tick();
                maintenance = self.now + 250;
            }
            try set.refresh(self);
            if (try posix.poll(set.fds.items, if (buffered) 0 else 250) == 0) {
                // Keep decoding when the previous read yielded more than one
                // turn of frames, even if no new bytes arrive.
                if (buffered) buffered = try self.processFrames(&decoder);
                continue;
            }
            self.now = common.milliTimestamp();
            const link = set.fds.items[0].revents;
            if (link & posix.POLL.OUT != 0) try self.channel.drainPending();

            // Give queued connections a turn immediately after draining a
            // blocked link. Their CONNECT must not starve behind hot sockets.
            if (set.paused or set.fds.items[1].revents & posix.POLL.IN != 0) {
                for (0..32) |_| {
                    if (self.channel.hasPending() or self.tcp.map.count() >= tcp.max_streams) break;
                    try self.accepted(self.inbox.take(self.now) orelse break);
                }
            }

            try self.processSides(&set);
            try self.channel.flushSendBatch();

            if (!buffered) {
                if (link & posix.POLL.IN == 0) {
                    if (link & poll_error != 0) return error.ConnectionClosed;
                    continue;
                }
                const dst = decoder.pendingTail();
                if (dst.len == 0) return error.BufferFull;
                const n = posix.read(self.channel.fd, dst) catch |err| switch (err) {
                    error.WouldBlock => continue,
                    else => return err,
                };
                if (n == 0) return error.ConnectionClosed;
                decoder.commitWrite(n);
            }
            buffered = try self.processFrames(&decoder);
        }
    }

    fn processSides(self: *Loop, set: *PollSet) !void {
        const count = set.fds.items.len - 2;
        if (count == 0) return;
        var cursor = set.cursor % count;
        var remaining: usize = side_read_budget;
        for (0..count) |_| {
            const idx = 2 + cursor;
            cursor += 1;
            if (cursor == count) cursor = 0;
            const p = set.fds.items[idx];
            if (p.revents == 0) continue;
            const key = set.keys.items[idx];
            const reading = remaining > 0 and !self.channel.hasPending();
            if (idx < set.udp_start) {
                // Continue dial completion and output drains even when the
                // read budget is spent. Neither should advance the cursor.
                try self.sideEvent(key, p.revents, reading);
                if (!reading or p.revents & posix.POLL.IN == 0) continue;
                remaining -= 1;
            } else {
                if (!reading) continue;
                remaining -= try self.udp.receive(p.fd, key, self.now, self.channel, &self.buffers, remaining);
            }
            set.cursor = cursor;
        }
    }

    fn processFrames(self: *Loop, decoder: *protocol.FrameDecoder) !bool {
        for (0..inbound_frame_budget) |_| {
            const frame = try decoder.decodeMut(self.channel.isEncrypted()) orelse return false;
            const msg = try self.channel.decryptFrameInPlace(frame);
            try self.handleMessage(msg);
        }
        return decoder.read_pos != decoder.write_pos;
    }

    fn tick(self: *Loop) !void {
        const elapsed = self.now - self.last_heartbeat;
        if (self.role == .client) {
            if (elapsed >= @as(i64, self.settings.heartbeat_timeout_seconds) * 1000) return error.HeartbeatTimeout;
        } else if (elapsed >= @as(i64, self.settings.heartbeat_interval_seconds) * 1000) {
            try self.send(tunnel.HeartbeatMsg{ .timestamp = self.now });
            self.last_heartbeat = self.now;
        }
        if (self.channel.hasPending() or self.tcp.map.count() >= tcp.max_streams)
            self.inbox.expire(self.now);
        try self.udp.expireRegistrations(self.now);
        var keys: udp.ExpiredKeys = undefined;
        const expired_udp = self.udp.expire(self.now, @intCast(self.settings.udp_timeout_seconds * 1000), &keys);
        // A target may still be producing replies after the client forgets a
        // source. Only the client retires its ID. A shorter server timeout
        // simply recreates the target socket on the next client datagram.
        if (self.role == .client and expired_udp.len != 0) {
            for (expired_udp) |key| {
                const buf = try self.buffers.next(self.channel, tunnel.HEADER_SIZE);
                tunnel.writeStreamHeader(buf, .close, key.service_id, key.stream_id);
                try self.channel.queueDataInPlace(buf, tunnel.HEADER_SIZE);
            }
            try self.channel.flushSendBatch();
        }
        var expired: std.ArrayList(Key) = .empty;
        defer expired.deinit(self.allocator);
        var it = self.tcp.map.iterator();
        while (it.next()) |entry| {
            const s = entry.value_ptr;
            if (s.deadline != 0 and self.now >= s.deadline)
                try expired.append(self.allocator, entry.key_ptr.*);
        }
        for (expired.items) |key| {
            const state = self.tcp.map.getPtr(key).?.state;
            self.tcp.remove(key);
            switch (state) {
                .connecting => try self.reject(key, .connection_timeout),
                .waiting_ack, .open => try self.notifyClose(key),
                .closing, .connecting_closed => {},
            }
        }
    }

    fn accepted(self: *Loop, item: Accepted) !void {
        var owned = true;
        defer if (owned) {
            Stats.add(&self.stats.admission_drops, 1);
            _ = std.c.close(item.fd);
        };
        const key = Key{ .service_id = item.service_id, .stream_id = try self.allocateId() };
        common.setNonblocking(item.fd, true) catch return;
        common.configureTcp(item.fd, self.settings);
        self.tcp.insert(key, .{ .fd = item.fd, .state = .waiting_ack, .deadline = item.deadline }) catch return;
        owned = false;
        if (self.role == .client) {
            try self.sendConnect(key);
        } else {
            try self.send(tunnel.ReverseConnectMsg{ .service_id = key.service_id, .stream_id = key.stream_id });
        }
    }

    fn notifyClose(self: *Loop, key: Key) !void {
        try self.send(tunnel.CloseMsg{ .service_id = key.service_id, .stream_id = key.stream_id });
    }

    fn ack(self: *Loop, key: Key) !void {
        try self.send(tunnel.ConnectAckMsg{ .service_id = key.service_id, .stream_id = key.stream_id });
    }

    fn reject(self: *Loop, key: Key, code: tunnel.ErrorCode) !void {
        try self.send(tunnel.ConnectErrorMsg{
            .service_id = key.service_id,
            .stream_id = key.stream_id,
            .error_code = code,
            .error_msg = @tagName(code),
        });
    }

    fn openTarget(self: *Loop, key: Key, token: ?[]const u8) !void {
        if (key.stream_id == 0 or self.tcp.map.contains(key)) return error.InvalidStream;
        const svc = self.services.get(key.service_id) orelse return self.reject(key, .unknown_service);
        if (svc.reverse != (self.role == .client)) return self.reject(key, .unknown_service);
        if (token) |supplied| {
            const expected = if (svc.token.len != 0) svc.token else self.default_token;
            if (expected.len == 0 or !common.constantTimeEqual(supplied, expected))
                return self.reject(key, .authentication_failed);
        }
        const addresses = svc.destinations;
        if (addresses.len == 0) return self.reject(key, .service_unavailable);
        if (svc.transport == .udp) {
            try self.udp.targets.put(self.allocator, svc.id, addresses[0]);
            return self.ack(key);
        }
        if (self.tcp.map.count() >= tcp.max_streams) return self.reject(key, .service_unavailable);
        for (addresses, 0..) |addr, i| {
            const fd = common.startConnect(addr) catch continue;
            self.tcp.insert(key, .{
                .fd = fd,
                .state = .connecting,
                .deadline = self.now + 10_000,
                .fallback = addresses[i + 1 ..],
            }) catch {
                _ = std.c.close(fd);
                return self.reject(key, .service_unavailable);
            };
            return;
        }
        try self.reject(key, .connection_refused);
    }

    fn connected(self: *Loop, key: Key, stream: *tcp.Stream) !void {
        self.tcp.dirty = true;
        common.checkConnect(stream.fd) catch {
            while (stream.next < stream.fallback.len) {
                const addr = stream.fallback[stream.next];
                stream.next += 1;
                const replacement = common.startConnect(addr) catch continue;
                _ = std.c.close(stream.fd);
                stream.fd = replacement;
                return;
            }
            self.tcp.remove(key);
            return self.reject(key, .connection_refused);
        };
        common.configureTcp(stream.fd, self.settings);
        if (stream.state == .connecting_closed) {
            stream.state = .closing;
            stream.deadline = self.now + 30_000;
            return;
        }
        stream.state = .open;
        stream.deadline = 0;
        try self.ack(key);
    }

    fn sideEvent(self: *Loop, key: Key, flags: i16, reading: bool) !void {
        const stream = self.tcp.map.getPtr(key) orelse return;
        if (stream.connecting()) return self.connected(key, stream);
        if (flags & posix.POLL.OUT != 0 and stream.pending.hasPending()) {
            self.tcp.drain(stream) catch {
                self.tcp.remove(key);
                return self.notifyClose(key);
            };
            if (stream.state == .closing and !stream.pending.hasPending()) return self.tcp.remove(key);
        }
        if (flags & posix.POLL.IN != 0) {
            // POLLIN | POLLHUP still has readable bytes. Drain through EOF.
            if (!reading or try self.buffers.forward(stream.fd, key, self.channel)) return;
        } else if (flags & poll_error == 0) return;
        self.tcp.remove(key);
        try self.notifyClose(key);
    }

    fn handleMessage(self: *Loop, data: []const u8) !void {
        if (data.len == 0) return error.InvalidMessage;
        switch (try tunnel.MessageType.parse(data[0])) {
            .connect => {
                if (self.role != .server) return error.UnexpectedConnect;
                const m = try tunnel.ConnectMsg.decodeRef(data);
                try self.openTarget(.{ .service_id = m.service_id, .stream_id = m.stream_id }, m.token);
            },
            .reverse_connect => {
                if (self.role != .client) return error.UnexpectedConnect;
                const m = try tunnel.ReverseConnectMsg.decode(data);
                try self.openTarget(.{ .service_id = m.service_id, .stream_id = m.stream_id }, null);
            },
            .connect_ack => {
                const m = try tunnel.ConnectAckMsg.decode(data);
                const key = Key{ .service_id = m.service_id, .stream_id = m.stream_id };
                const stream = self.tcp.map.getPtr(key) orelse return self.udp.registration(key, true);
                if (stream.state != .waiting_ack) return error.UnexpectedAck;
                stream.state = .open;
                stream.deadline = 0;
                self.tcp.dirty = true;
            },
            .connect_error => {
                const m = try tunnel.ConnectErrorMsg.decodeRef(data);
                std.debug.print("Service {} stream {} rejected ({s})\n", .{ m.service_id, m.stream_id, @tagName(m.error_code) });
                const key = Key{ .service_id = m.service_id, .stream_id = m.stream_id };
                self.udp.registration(key, false);
                self.tcp.remove(key);
            },
            .data => {
                const m = try tunnel.DataMsg.decode(data);
                const key = Key{ .service_id = m.service_id, .stream_id = m.stream_id };
                const stream = self.tcp.map.getPtr(key) orelse return;
                self.tcp.deliver(stream, m.data) catch {
                    self.tcp.remove(key);
                    try self.notifyClose(key);
                };
            },
            .close => {
                const m = try tunnel.CloseMsg.decode(data);
                const key = Key{ .service_id = m.service_id, .stream_id = m.stream_id };
                if (self.role == .server and self.udp.closeTarget(key)) return;
                self.tcp.peerClosed(key, self.now);
            },
            .udp_data => {
                const msg = try tunnel.UdpDataMsg.decodeRef(data);
                if (msg.stream_id == 0) return error.InvalidStream;
                self.udp.deliver(msg, self.now);
            },
            .heartbeat => {
                _ = try tunnel.HeartbeatMsg.decode(data);
                if (self.role == .client) self.last_heartbeat = self.now;
            },
            .version => return error.UnexpectedVersion,
        }
    }
};

test "early DATA and CLOSE reach a target even if its connect completes later" {
    const alloc = std.testing.allocator;
    var cfg = try config.ServerConfig.init(alloc);
    defer cfg.deinit();
    cfg.advanced.tcp_nodelay = false;
    cfg.advanced.tcp_keepalive = false;
    cfg.advanced.socket_buffer_size = 8192;
    var stats: Stats = .{};
    var inbox = try Inbox.init();
    defer inbox.deinit();
    var channel = transport.Channel{ .allocator = alloc, .fd = -1 };
    defer channel.deinit();
    var loop = Loop.init(std.testing.io, &cfg, .server, &inbox, &channel, &stats);
    defer loop.deinit();

    var pair: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(0, std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &pair));
    defer _ = std.c.close(pair[1]);
    try common.setNonblocking(pair[1], true);
    const key = Key{ .service_id = 7, .stream_id = 11 };
    try loop.tcp.insert(key, .{ .fd = pair[0], .state = .connecting });

    var buf: [64]u8 = undefined;
    const data = tunnel.DataMsg{ .service_id = key.service_id, .stream_id = key.stream_id, .data = "first and last" };
    const close = tunnel.CloseMsg{ .service_id = key.service_id, .stream_id = key.stream_id };
    try loop.handleMessage(buf[0..try data.encodeInto(&buf)]);
    try loop.handleMessage(buf[0..try close.encodeInto(&buf)]);
    try loop.sideEvent(key, posix.POLL.OUT, true);
    try loop.sideEvent(key, posix.POLL.OUT, true);
    try std.testing.expect(!loop.tcp.map.contains(key));
    const n = try posix.read(pair[1], &buf);
    try std.testing.expectEqualStrings(data.data, buf[0..n]);
    try std.testing.expectEqual(0, try posix.read(pair[1], &buf));
    try std.testing.expectEqual(0, loop.tcp.reserved_bytes);
}

test "an established encrypted stream needs no new allocations on a writable link" {
    var gate = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const alloc = gate.allocator();
    var cfg = try config.ServerConfig.init(alloc);
    defer cfg.deinit();
    var stats: Stats = .{};
    var inbox = try Inbox.init();
    defer inbox.deinit();
    var pair: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(0, std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &pair));
    defer _ = std.c.close(pair[1]);
    var link: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(0, std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &link));
    defer for (link) |fd| {
        _ = std.c.close(fd);
    };
    const cipher = @import("../noise.zig").TransportCipher.init(@splat(0x73), .aegis128l);
    var channel = transport.Channel{
        .allocator = alloc,
        .fd = link[0],
        .stats = &stats,
        .keys = .{ .send_cipher = cipher, .recv_cipher = cipher },
    };
    defer channel.deinit();
    var loop = Loop.init(std.testing.io, &cfg, .server, &inbox, &channel, &stats);
    defer loop.deinit();
    var decoder = try protocol.FrameDecoder.init(alloc);
    defer decoder.deinit();
    const key = Key{ .service_id = 7, .stream_id = 19 };
    try loop.tcp.insert(key, .{ .fd = pair[0] });
    var set = PollSet{};
    defer set.deinit(alloc);
    try set.refresh(&loop);
    _ = try loop.buffers.next(&channel, cfg.advanced.io_batch_bytes + tunnel.DATA_HEADER_SIZE);
    for (pair ++ link) |fd| try common.setNonblocking(fd, true);

    gate.fail_index = gate.alloc_index;
    gate.resize_fail_index = gate.resize_index;
    for (0..64) |i| {
        const input = std.mem.toBytes(i);
        try std.testing.expectEqual(input.len, try common.writeSome(pair[1], &input));
        try set.refresh(&loop);
        try loop.sideEvent(key, posix.POLL.IN, true);
        try channel.flushSendBatch();
        const n = try posix.read(link[1], decoder.pendingTail());
        decoder.commitWrite(n);
        const frame = (try decoder.decodeMut(true)).?;
        try loop.handleMessage(try channel.decryptFrameInPlace(frame));
        var output: [@sizeOf(usize)]u8 = undefined;
        try std.testing.expectEqual(input.len, try posix.read(pair[1], &output));
        try std.testing.expectEqualSlices(u8, &input, &output);
    }
    try std.testing.expect(!gate.has_induced_failure);
    try std.testing.expectEqual(gate.fail_index, gate.alloc_index);
    try std.testing.expectEqual(gate.resize_fail_index, gate.resize_index);
}

test "client expiry sends v2 CLOSE for a single UDP source even if its target is still active" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var cfg = try config.ClientConfig.init(alloc);
    defer cfg.deinit();
    cfg.advanced.udp_timeout_seconds = 1;
    var stats: Stats = .{};
    var inbox = try Inbox.init();
    defer inbox.deinit();
    var link: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(0, std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &link));
    defer for (link) |fd| {
        _ = std.c.close(fd);
    };
    for (link) |fd| try common.setNonblocking(fd, true);
    var channel = transport.Channel{ .allocator = alloc, .fd = link[0] };
    defer channel.deinit();
    const key = Key{ .service_id = 9, .stream_id = 7 };
    {
        var client = Loop.init(io, &cfg, .client, &inbox, &channel, &stats);
        defer client.deinit();
        const source: Io.net.IpAddress = .{ .ip4 = .loopback(5353) };
        try client.udp.sessions.put(alloc, key, .{ .source = source, .last_ms = client.now - 1000 });
        try client.udp.sources.put(alloc, .{ .service = key.service_id, .addr = source }, key.stream_id);
        try client.tick();
        try std.testing.expectEqual(0, client.udp.sources.count());
        try std.testing.expectEqual(0, client.udp.sessions.count());
    }
    var decoder = try protocol.FrameDecoder.init(alloc);
    defer decoder.deinit();
    decoder.commitWrite(try posix.read(link[1], decoder.pendingTail()));
    const frame = (try decoder.decode()).?;
    const close = try tunnel.CloseMsg.decode(frame);
    try std.testing.expectEqual(key.service_id, close.service_id);
    try std.testing.expectEqual(key.stream_id, close.stream_id);

    var server = Loop.init(io, &cfg, .server, &inbox, &channel, &stats);
    defer server.deinit();
    const local: Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const target = try local.bind(io, .{ .mode = .dgram });
    defer target.close(io);
    for ([_]u32{ 9, 10 }) |service| {
        try server.udp.targets.put(alloc, service, target.address);
        server.udp.deliver(.{ .service_id = service, .stream_id = key.stream_id, .source_addr = &.{ 127, 0, 0, 1 }, .source_port = 5353, .data = "" }, server.now);
    }
    try std.testing.expectEqual(2, server.udp.sessions.count());
    server.udp.dirty = false;
    try server.handleMessage(frame);
    try server.handleMessage(frame);
    try std.testing.expect(server.udp.dirty);
    try std.testing.expect(!server.udp.sessions.contains(key));
    try std.testing.expect(server.udp.sessions.contains(.{ .service_id = 10, .stream_id = key.stream_id }));
    try std.testing.expect(server.udp.targets.contains(key.service_id));
}

test "a turn of small frames resumes buffered data and waits on a partial frame" {
    const alloc = std.testing.allocator;
    var cfg = try config.ClientConfig.init(alloc);
    defer cfg.deinit();
    var stats: Stats = .{};
    var inbox = try Inbox.init();
    defer inbox.deinit();
    var channel = transport.Channel{ .allocator = alloc, .fd = -1 };
    defer channel.deinit();
    var loop = Loop.init(std.testing.io, &cfg, .client, &inbox, &channel, &stats);
    defer loop.deinit();
    var decoder = try protocol.FrameDecoder.init(alloc);
    defer decoder.deinit();
    var payload: [9]u8 = undefined;
    _ = try (tunnel.HeartbeatMsg{ .timestamp = 17 }).encodeInto(&payload);
    var encoded: [32]u8 = undefined;
    const n = try (protocol.Frame{ .payload = &payload }).encode(&encoded);
    for (0..inbound_frame_budget + 1) |_| try decoder.feed(encoded[0..n]);
    try decoder.feed(encoded[0..2]);
    loop.now = 100;
    try std.testing.expect(try loop.processFrames(&decoder));
    try std.testing.expectEqual(100, loop.last_heartbeat);
    loop.now = 200;
    try std.testing.expect(!try loop.processFrames(&decoder));
    try std.testing.expectEqual(200, loop.last_heartbeat);
    try decoder.feed(encoded[2..n]);
    loop.now = 300;
    try std.testing.expect(!try loop.processFrames(&decoder));
    try std.testing.expectEqual(300, loop.last_heartbeat);
}

test "global UDP budget rotates the next ready reader across busy sessions" {
    const alloc = std.testing.allocator;
    var cfg = try config.ServerConfig.init(alloc);
    defer cfg.deinit();
    var stats: Stats = .{};
    var inbox = try Inbox.init();
    defer inbox.deinit();
    // Route writes to a local stream just like the tunnel, with one connected
    // datagram pair per target. Fill one more ready session than fits a turn.
    var link: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(0, std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &link));
    defer for (link) |fd| {
        _ = std.c.close(fd);
    };
    try common.setNonblocking(link[0], true);
    var channel = transport.Channel{ .allocator = alloc, .fd = link[0] };
    defer channel.deinit();
    var loop = Loop.init(std.testing.io, &cfg, .server, &inbox, &channel, &stats);
    defer loop.deinit();
    var set = PollSet{};
    defer set.deinit(alloc);
    const count = side_read_budget / common.MAX_WRITEV_FRAMES + 1;
    var writers: [count]posix.fd_t = @splat(-1);
    defer for (writers) |fd| {
        if (fd >= 0) _ = std.c.close(fd);
    };
    for (&writers, 0..) |*writer, i| {
        var pair: [2]posix.fd_t = undefined;
        try std.testing.expectEqual(0, std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.DGRAM, 0, &pair));
        writer.* = pair[1];
        errdefer _ = std.c.close(pair[0]);
        for (pair) |fd| try common.setNonblocking(fd, true);
        const key = Key{ .service_id = 3, .stream_id = @intCast(i + 1) };
        try loop.udp.sessions.put(alloc, key, .{ .source = .{ .ip4 = .loopback(5353) }, .last_ms = 0, .fd = pair[0] });
    }
    try set.refresh(&loop);
    const last = set.keys.items[set.keys.items.len - 1];
    for (1..3) |turn| {
        for (writers, 0..) |fd, i| {
            if (turn == 2 and i + 1 == last.stream_id) continue;
            for (0..common.MAX_WRITEV_FRAMES) |_|
                try std.testing.expectEqual(1, std.c.send(fd, "x", 1, 0));
        }
        loop.now = @intCast(turn);
        try std.testing.expectEqual(count, try posix.poll(set.fds.items, 1000));
        try loop.processSides(&set);
        try std.testing.expectEqual(turn * side_read_budget, stats.udp_read_packets.load(.monotonic));
        try std.testing.expectEqual(turn * side_read_budget, stats.udp_read_bytes.load(.monotonic));
        try std.testing.expectEqual(if (turn == 1) @as(i64, 0) else 2, loop.udp.sessions.get(last).?.last_ms);
    }
}
