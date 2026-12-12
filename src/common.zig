const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const Io = std.Io;
const c = std.c;
const IpAddress = Io.net.IpAddress;

pub const LISTEN_BACKLOG = 128;
pub const TUNNEL_THREAD_STACK = 1024 * 1024;
pub const SOCKET_BUFFER_SIZE = 64 * 1024;

pub fn nanoTimestamp() i128 {
    var ts: posix.timespec = .{ .sec = 0, .nsec = 0 };
    const rc = posix.system.clock_gettime(.MONOTONIC, &ts);
    if (rc != 0) return 0;
    return @as(i128, ts.sec) * std.time.ns_per_s + ts.nsec;
}

pub fn milliTimestamp() i64 {
    return @intCast(@divTrunc(nanoTimestamp(), std.time.ns_per_ms));
}

/// Constant-time content comparison for a given length.
pub fn constantTimeEqual(a: []const u8, b: []const u8) bool {
    return a.len == b.len and std.crypto.timing_safe.compare(u8, a, b, .big) == .eq;
}

pub fn configureTcp(handle: posix.fd_t, settings: anytype) void {
    const buffer_size: c_int = @intCast(settings.socket_buffer_size);
    for ([_]u32{ posix.SO.RCVBUF, posix.SO.SNDBUF }) |key| {
        posix.setsockopt(handle, posix.SOL.SOCKET, key, std.mem.asBytes(&buffer_size)) catch |err| {
            std.debug.print("Socket buffer request failed ({s})\n", .{@errorName(err)});
        };
    }
    if (settings.tcp_nodelay) {
        const nodelay_value: c_int = 1;
        posix.setsockopt(handle, posix.IPPROTO.TCP, posix.TCP.NODELAY, &std.mem.toBytes(nodelay_value)) catch |err| {
            std.debug.print("[TCP] Failed to set TCP_NODELAY: {}\n", .{err});
        };
    }

    if (!settings.tcp_keepalive) return;

    const keepalive_value: c_int = 1;
    posix.setsockopt(handle, posix.SOL.SOCKET, posix.SO.KEEPALIVE, &std.mem.toBytes(keepalive_value)) catch |err| {
        std.debug.print("[TCP] Failed to set SO_KEEPALIVE: {}\n", .{err});
    };

    if (@hasDecl(posix.TCP, "KEEPIDLE")) {
        const idle_value: c_int = @intCast(settings.tcp_keepalive_idle);
        posix.setsockopt(handle, posix.IPPROTO.TCP, posix.TCP.KEEPIDLE, &std.mem.toBytes(idle_value)) catch {};
    }
    if (@hasDecl(posix.TCP, "KEEPINTVL")) {
        const intvl_value: c_int = @intCast(settings.tcp_keepalive_interval);
        posix.setsockopt(handle, posix.IPPROTO.TCP, posix.TCP.KEEPINTVL, &std.mem.toBytes(intvl_value)) catch {};
    }
    if (@hasDecl(posix.TCP, "KEEPCNT")) {
        const cnt_value: c_int = @intCast(settings.tcp_keepalive_count);
        posix.setsockopt(handle, posix.IPPROTO.TCP, posix.TCP.KEEPCNT, &std.mem.toBytes(cnt_value)) catch {};
    }
}

pub const MAX_WRITEV_FRAMES: usize = 16;

/// One already-encrypted (or plaintext) payload plus optional v2 seq.
/// Payload storage is borrowed for the duration of the write.
pub const OutgoingFrame = struct {
    payload: []const u8,
    seq: ?u64,
};

pub fn frameHeader(buf: *[12]u8, frame: OutgoingFrame) []const u8 {
    std.mem.writeInt(u32, buf[0..4], @intCast(frame.payload.len), .big);
    const seq = frame.seq orelse return buf[0..4];
    std.mem.writeInt(u64, buf[4..12], seq, .big);
    return buf;
}

pub fn writeFrame(writer: *Io.Writer, payload: []const u8, seq: ?u64) !void {
    var header: [12]u8 = undefined;
    try writer.writeAll(frameHeader(&header, .{ .payload = payload, .seq = seq }));
    try writer.writeAll(payload);
}

pub fn writeSome(handle: posix.fd_t, data: []const u8) !usize {
    if (data.len == 0) return 0;
    const vec = [_]c.iovec_const{.{ .base = data.ptr, .len = data.len }};
    return writeVectors(handle, &vec);
}

fn writeVectors(handle: posix.fd_t, vectors: []const c.iovec_const) !usize {
    while (true) {
        const n = c.writev(handle, vectors.ptr, @intCast(vectors.len));
        if (n > 0) return @intCast(n);
        if (n == 0) return error.ConnectionClosed;
        switch (posix.errno(n)) {
            .INTR => continue,
            .AGAIN => return 0,
            .PIPE, .CONNRESET => return error.ConnectionClosed,
            else => return error.WriteFailed,
        }
    }
}

/// The byte count includes prefixes. Only the unsent suffix needs retaining.
pub fn writeFramesSome(handle: posix.fd_t, frames: []const OutgoingFrame) !usize {
    if (frames.len == 0) return 0;
    if (frames.len > MAX_WRITEV_FRAMES) return error.BatchTooLarge;
    var headers: [MAX_WRITEV_FRAMES][12]u8 = undefined;
    var vectors: [MAX_WRITEV_FRAMES * 2]c.iovec_const = undefined;
    for (frames, 0..) |frame, i| {
        const header = frameHeader(&headers[i], frame);
        vectors[2 * i] = .{ .base = header.ptr, .len = header.len };
        vectors[2 * i + 1] = .{ .base = frame.payload.ptr, .len = frame.payload.len };
    }
    return writeVectors(handle, vectors[0 .. frames.len * 2]);
}

pub fn validateHost(host: []const u8) !void {
    if (IpAddress.parse(host, 0)) |_| return else |_| {}
    try Io.net.HostName.validate(host);
    if (std.mem.findNone(u8, host, "0123456789.") == null) return error.InvalidHostName;
}

pub const Addresses = struct {
    values: [32]IpAddress = undefined,
    len: usize = 0,

    /// Keep the resolver's order, including IPv6 scope IDs. The caller owns
    /// the original list and frees it in full even when we stop at capacity.
    fn fromAddrInfo(first: ?*const c.addrinfo, port: u16) !Addresses {
        var results: Addresses = .{};
        var it = first;
        while (it) |info| : (it = info.next) {
            const addr = info.addr orelse continue;
            const size: usize = switch (info.family) {
                c.AF.INET => @sizeOf(c.sockaddr.in),
                c.AF.INET6 => @sizeOf(c.sockaddr.in6),
                else => continue,
            };
            if (info.addrlen < size or addr.family != info.family) continue;
            const ip = &results.values[results.len];
            ip.* = Io.Threaded.addressFromPosix(@alignCast(@fieldParentPtr("any", addr)));
            ip.setPort(port);
            results.len += 1;
            if (results.len == results.values.len) break;
        }
        if (results.len == 0) return error.UnknownHostName;
        return results;
    }
};

/// Synchronous setup only. Walking libc's linked list avoids blocking a
/// producer on a full queue while its consumer waits for lookup to return.
pub fn resolveAddresses(_: Io, host: []const u8, port: u16) !Addresses {
    if (IpAddress.parse(host, port)) |ip| {
        var results: Addresses = .{};
        results.values[0] = ip;
        results.len = 1;
        return results;
    } else |_| {}
    try validateHost(host);
    var name: [Io.net.HostName.max_len + 1]u8 = undefined;
    @memcpy(name[0..host.len], host);
    name[host.len] = 0;
    var hints = std.mem.zeroes(c.addrinfo);
    hints.family = c.AF.UNSPEC;
    hints.socktype = c.SOCK.STREAM;
    hints.protocol = c.IPPROTO.TCP;
    var first: ?*c.addrinfo = null;
    while (true) {
        const rc = c.getaddrinfo(name[0..host.len :0], null, &hints, &first);
        if (@backingInt(rc) == 0) break;
        switch (rc) {
            .SYSTEM => {
                if (posix.errno(-1) == .INTR) continue;
                return error.Unexpected;
            },
            .NONAME, .NODATA => return error.UnknownHostName,
            .FAMILY, .ADDRFAMILY => return error.AddressFamilyUnsupported,
            .AGAIN, .FAIL => return error.NameServerFailure,
            .MEMORY => return error.SystemResources,
            else => return error.Unexpected,
        }
    }
    defer if (first) |head| c.freeaddrinfo(head);
    return Addresses.fromAddrInfo(first, port);
}

pub fn resolveHostPort(io: Io, host: []const u8, port: u16) !IpAddress {
    return (try resolveAddresses(io, host, port)).values[0];
}

pub fn setNonblocking(fd: posix.fd_t, enabled: bool) !void {
    const flags = c.fcntl(fd, c.F.GETFL);
    if (flags < 0) return error.GetFlagsFailed;
    var options: c.O = @bitCast(flags);
    options.NONBLOCK = enabled;
    if (c.fcntl(fd, c.F.SETFL, @as(c_int, @bitCast(options))) < 0) return error.SetFlagsFailed;
}

fn openSocket(addr: *const IpAddress) !posix.fd_t {
    const fd = c.socket(Io.Threaded.posixAddressFamily(addr), c.SOCK.STREAM, 0);
    if (fd < 0) return error.SocketCreateFailed;
    errdefer _ = c.close(fd);
    if (c.fcntl(fd, c.F.SETFD, @as(c_int, c.FD_CLOEXEC)) < 0) return error.SetFlagsFailed;
    return fd;
}

/// Prevent a single unreachable target from blocking other streams.
pub fn startConnect(addr: IpAddress) !posix.fd_t {
    const fd = try openSocket(&addr);
    errdefer _ = c.close(fd);
    try setNonblocking(fd, true);
    var sa: Io.Threaded.PosixAddress = undefined;
    const len = Io.Threaded.addressToPosix(&addr, &sa);
    const rc = c.connect(fd, &sa.any, len);
    if (rc < 0) switch (posix.errno(rc)) {
        .INPROGRESS, .INTR => {},
        .CONNREFUSED => return error.ConnectionRefused,
        else => return error.NetworkUnreachable,
    };
    return fd;
}

pub fn checkConnect(fd: posix.fd_t) !void {
    var status: c_int = 0;
    var len: posix.socklen_t = @sizeOf(c_int);
    if (c.getsockopt(fd, c.SOL.SOCKET, c.SO.ERROR, &status, &len) != 0) return error.GetSockOptFailed;
    if (status != 0) return error.ConnectionRefused;
}

fn connectAddress(addr: IpAddress) !Io.net.Stream {
    const fd = try startConnect(addr);
    errdefer _ = c.close(fd);
    var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
    const deadline = milliTimestamp() + 10_000;
    while (try posix.poll(&fds, 200) == 0) {
        if (signals.shutdown.load(.acquire)) return error.Canceled;
        if (milliTimestamp() >= deadline) return error.Timeout;
    }
    try checkConnect(fd);
    try setNonblocking(fd, false);
    return .{ .socket = .{ .handle = fd, .address = addr } };
}

pub fn connectTcp(io: Io, host: []const u8, port: u16) !Io.net.Stream {
    const addresses = try resolveAddresses(io, host, port);
    for (addresses.values[0..addresses.len], 0..) |addr, i| {
        return connectAddress(addr) catch |err| {
            if (err == error.Canceled or i + 1 == addresses.len) return err;
            continue;
        };
    }
    return error.UnknownHostName;
}

/// Set SO_REUSEADDR alone. SO_REUSEPORT could silently share a public listener.
pub fn bindListener(addr: IpAddress, backlog: u32) !Io.net.Server {
    const fd = try openSocket(&addr);
    errdefer _ = c.close(fd);
    const reuse: c_int = 1;
    try posix.setsockopt(fd, c.SOL.SOCKET, c.SO.REUSEADDR, std.mem.asBytes(&reuse));
    var sa: Io.Threaded.PosixAddress = undefined;
    const len = Io.Threaded.addressToPosix(&addr, &sa);
    const rc = c.bind(fd, &sa.any, len);
    if (rc != 0) return if (posix.errno(rc) == .ADDRINUSE) error.AddressInUse else error.BindFailed;
    if (c.listen(fd, @intCast(backlog)) != 0) return error.ListenFailed;
    try setNonblocking(fd, true);
    return .{
        .socket = .{ .handle = fd, .address = addr },
        .options = if (Io.net.Server.AcceptOptions != void) .{ .mode = .stream, .protocol = .tcp } else {},
    };
}

/// One accept loop owns the bucket. Credits are token-nanoseconds, so
/// rates that don't divide 1 GHz retain fractional credit across calls.
pub const RateLimiter = struct {
    rate: u32,
    credits: u64,
    last_ns: i128,

    const unit: u64 = std.time.ns_per_s;

    pub fn init(rate: u32, now: i128) RateLimiter {
        return .{ .rate = rate, .credits = rate * unit, .last_ns = now };
    }

    pub fn tryAcquire(self: *RateLimiter, now: i128) bool {
        if (now > self.last_ns) {
            const elapsed: u64 = @intCast(@min(now - self.last_ns, unit));
            self.credits = @min(self.rate * unit, self.credits + elapsed * self.rate);
            self.last_ns = now;
        }
        if (self.credits < unit) return false;
        self.credits -= unit;
        return true;
    }
};
pub const HostPort = struct { host: []const u8, port: u16 };

pub fn parsePort(text: []const u8) !u16 {
    if (text.len == 0 or std.mem.findNone(u8, text, "0123456789") != null) return error.InvalidHostPort;
    const port = std.fmt.parseInt(u16, text, 10) catch return error.InvalidHostPort;
    if (port == 0) return error.InvalidHostPort;
    return port;
}

pub fn parseHostPort(value: []const u8) !HostPort {
    const split = std.mem.findScalarLast(u8, value, ':') orelse return error.InvalidHostPort;
    const raw = value[0..split];
    const host = if (raw.len > 2 and raw[0] == '[' and raw[raw.len - 1] == ']') blk: {
        const ip = raw[1 .. raw.len - 1];
        _ = Io.net.Ip6Address.parse(ip, 0) catch return error.InvalidHostPort;
        break :blk ip;
    } else blk: {
        if (std.mem.findScalar(u8, raw, ':') != null) return error.InvalidHostPort;
        validateHost(raw) catch return error.InvalidHostPort;
        break :blk raw;
    };
    return .{ .host = host, .port = try parsePort(value[split + 1 ..]) };
}

pub fn parseHostOptionalPort(value: []const u8) !struct { host: []const u8, port: ?u16 } {
    if (std.mem.findScalar(u8, value, ':') == null) {
        try validateHost(value);
        return .{ .host = value, .port = null };
    }
    const hp = try parseHostPort(value);
    return .{ .host = hp.host, .port = hp.port };
}
pub const SignalFlags = struct {
    shutdown: std.atomic.Value(bool) = .init(false),
    sighup: std.atomic.Value(bool) = .init(false),
    flush_stats: std.atomic.Value(bool) = .init(false),
};

pub var signals: SignalFlags = .{};

fn handleProcessSignal(sig: posix.SIG) callconv(.c) void {
    switch (sig) {
        .INT, .TERM => signals.shutdown.store(true, .release),
        .HUP => signals.sighup.store(true, .release),
        .USR1 => signals.flush_stats.store(true, .release),
        else => {},
    }
}

pub fn installProcessSignals() void {
    const action = posix.Sigaction{
        .handler = .{ .handler = handleProcessSignal },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    for ([_]posix.SIG{ .INT, .TERM, .HUP, .USR1 }) |sig| posix.sigaction(sig, &action, null);
    const ignore = posix.Sigaction{
        .handler = .{ .handler = posix.SIG.IGN },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(.PIPE, &ignore, null);
}

var cpu_assigner: std.atomic.Value(usize) = .init(0);

/// Respect a sparse affinity mask, e.g. a Linux container assigned CPUs 2,6.
pub fn pinWorker() void {
    if (builtin.os.tag != .linux) return;
    const linux = std.os.linux;
    var allowed: linux.cpu_set_t = undefined;
    if (linux.sched_getaffinity(0, @sizeOf(linux.cpu_set_t), &allowed) != 0) return;
    var count: usize = 0;
    for (allowed) |word| count += @popCount(word);
    if (count == 0) return;
    var index = cpu_assigner.fetchAdd(1, .monotonic) % count;
    for (allowed, 0..) |word, i| {
        const bits = @popCount(word);
        if (index >= bits) {
            index -= bits;
            continue;
        }
        var remaining = word;
        while (index > 0) : (index -= 1) remaining &= remaining - 1;
        var mask: linux.cpu_set_t = @splat(0);
        mask[i] = remaining & (0 -% remaining);
        linux.sched_setaffinity(0, &mask) catch {};
        return;
    }
}

pub fn encryptProfileEnabled() bool {
    const value = c.getenv("FLOO_PROFILE_ENCRYPT") orelse return false;
    return value[0] != 0 and value[0] != '0';
}

test "constant time comparison handles unequal lengths and zero suffixes" {
    try std.testing.expect(constantTimeEqual("abc", "abc"));
    try std.testing.expect(!constantTimeEqual("abc", "abd"));
    try std.testing.expect(!constantTimeEqual("abc", "abc\x00"));
    try std.testing.expect(constantTimeEqual("", ""));
}

test "rate limiter preserves fractions and cannot bank credit while full" {
    var limiter = RateLimiter.init(3, 0);
    const t = 10 * std.time.ns_per_s;
    for (0..3) |_| try std.testing.expect(limiter.tryAcquire(t));
    try std.testing.expect(!limiter.tryAcquire(t));
    try std.testing.expect(!limiter.tryAcquire(t + 333_333_333));
    try std.testing.expect(limiter.tryAcquire(t + 333_333_334));
    try std.testing.expect(limiter.tryAcquire(t + 666_666_667));
    try std.testing.expect(limiter.tryAcquire(t + 1_000_000_000));
    try std.testing.expect(!limiter.tryAcquire(t));
    var maximum = RateLimiter.init(std.math.maxInt(u32), 0);
    try std.testing.expect(maximum.tryAcquire(t));
    var disabled = RateLimiter.init(0, 0);
    try std.testing.expect(!disabled.tryAcquire(t));
}

test "bad endpoint forms" {
    for ([_][]const u8{ "localhost:0", "a:+1", "a:1_2", "bad name:25", "[example.com]:90", "[::]:65536" }) |bad| {
        try std.testing.expectError(error.InvalidHostPort, parseHostPort(bad));
    }
}

test "lookup resolves a hostname with its port" {
    const addr = try resolveHostPort(std.testing.io, "localhost", 1234);
    try std.testing.expectEqual(@as(u16, 1234), addr.getPort());
    try std.testing.expectError(error.InvalidHostName, resolveAddresses(std.testing.io, "localhost\x00suffix", 1234));
}

test "large resolver answers keep the first 32 valid addresses in order" {
    var records: [40]c.addrinfo = @splat(std.mem.zeroes(c.addrinfo));
    var sockets: [records.len]Io.Threaded.PosixAddress = undefined;
    for (&records, &sockets, 0..) |*info, *sa, i| {
        var address: IpAddress = if (i == 1) .{ .ip6 = .loopback(0) } else .{ .ip4 = .loopback(0) };
        if (address == .ip4) address.ip4.bytes[3] = @intCast(i);
        info.addrlen = Io.Threaded.addressToPosix(&address, sa);
        info.family = sa.any.family;
        info.addr = &sa.any;
        if (i + 1 < records.len) info.next = &records[i + 1];
    }
    records[0].addrlen = 0;
    records[2].addr = null;
    const results = try Addresses.fromAddrInfo(&records[0], 65535);
    try std.testing.expectEqual(32, results.len);
    try std.testing.expect(results.values[0] == .ip6);
    try std.testing.expectEqual(3, results.values[1].ip4.bytes[3]);
    try std.testing.expectEqual(33, results.values[31].ip4.bytes[3]);
    for (results.values) |addr| try std.testing.expectEqual(65535, addr.getPort());
    try std.testing.expectError(error.UnknownHostName, Addresses.fromAddrInfo(null, 1));
}

test "parseHostPort handles IPv4, names, and bracketed IPv6" {
    const v4 = try parseHostPort("127.0.0.1:8443");
    try std.testing.expectEqualStrings("127.0.0.1", v4.host);
    try std.testing.expectEqual(@as(u16, 8443), v4.port);

    const name = try parseHostPort("example.com:9");
    try std.testing.expectEqualStrings("example.com", name.host);
    try std.testing.expectEqual(@as(u16, 9), name.port);

    const v6 = try parseHostPort("[::1]:9000");
    try std.testing.expectEqualStrings("::1", v6.host);
    try std.testing.expectEqual(@as(u16, 9000), v6.port);

    try std.testing.expectError(error.InvalidHostPort, parseHostPort("::1:9000"));
    try std.testing.expectError(error.InvalidHostPort, parseHostPort("localhost"));
}

test "writeFramesSome coalesces plaintext and seq-prefixed frames" {
    var fds: [2]posix.fd_t = undefined;
    const rc = std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds);
    try std.testing.expectEqual(@as(c_int, 0), rc);
    defer _ = std.c.close(fds[0]);
    defer _ = std.c.close(fds[1]);

    const hello = "hello";
    const world = "world!!";
    const sent = try writeFramesSome(fds[0], &.{
        .{ .payload = hello, .seq = null },
        .{ .payload = world, .seq = 7 },
    });

    try std.testing.expectEqual(@as(usize, 28), sent);
    var buf: [64]u8 = undefined;
    const n = try posix.read(fds[1], &buf);
    try std.testing.expectEqual(@as(usize, 28), n);
    try std.testing.expectEqual(@as(u32, 5), std.mem.readInt(u32, buf[0..4], .big));
    try std.testing.expectEqualStrings("hello", buf[4..9]);
    try std.testing.expectEqual(@as(u32, 7), std.mem.readInt(u32, buf[9..13], .big));
    try std.testing.expectEqual(@as(u64, 7), std.mem.readInt(u64, buf[13..21], .big));
    try std.testing.expectEqualStrings("world!!", buf[21..28]);
}
