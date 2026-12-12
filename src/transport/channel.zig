const std = @import("std");
const Io = std.Io;
const noise = @import("../noise.zig");
const tunnel = @import("../tunnel.zig");
const protocol = @import("../protocol.zig");
const common = @import("../common.zig");
const build_options = @import("build_options");

/// Role of the endpoint for version exchange and handshake semantics.
pub const Role = enum { server, client };

const Stats = @import("../diagnostics.zig").Stats;

pub const ChannelInit = struct {
    allocator: std.mem.Allocator,
    io: Io,
    stream: Io.net.Stream,
    reader: *Io.Reader,
    writer: *Io.Writer,
    cipher: []const u8,
    psk: []const u8,
    static_keypair: std.crypto.dh.X25519.KeyPair,
    role: Role,
    version: []const u8 = build_options.version,
    stats: ?*Stats = null,
    profile: bool = false,
};

/// A bounded ring for the unsent suffix of nonblocking writes. Healthy sockets
/// allocate nothing. A slow reader can force growth but cannot make us move the
/// entire backlog every time a few more bytes become writable.
pub const PendingWrites = struct {
    storage: []u8 = &.{},
    head: usize = 0,
    count: usize = 0,

    pub fn deinit(self: *PendingWrites, allocator: std.mem.Allocator) void {
        allocator.free(self.storage);
    }

    pub fn len(self: *const PendingWrites) usize {
        return self.count;
    }

    pub fn hasPending(self: *const PendingWrites) bool {
        return self.count != 0;
    }

    fn first(self: *const PendingWrites) []const u8 {
        const tail = self.storage[self.head..];
        return tail[0..@min(tail.len, self.count)];
    }

    pub fn drain(self: *PendingWrites, fd: std.posix.fd_t) !void {
        if (!self.hasPending()) return;
        const n = try common.writeSome(fd, self.first());
        self.head += n;
        self.count -= n;
        if (self.head == self.storage.len or self.count == 0) self.head = 0;
    }

    pub fn append(self: *PendingWrites, allocator: std.mem.Allocator, data: []const u8, limit: usize) !void {
        try self.reserve(allocator, data.len, limit);
        self.appendReserved(data);
    }

    fn appendReserved(self: *PendingWrites, data: []const u8) void {
        std.debug.assert(data.len <= self.storage.len - self.count);
        var tail = self.head + self.count;
        if (tail >= self.storage.len) tail -= self.storage.len;
        const n = @min(data.len, self.storage.len - tail);
        @memcpy(self.storage[tail..][0..n], data[0..n]);
        @memcpy(self.storage[0 .. data.len - n], data[n..]);
        self.count += data.len;
    }

    fn reserve(self: *PendingWrites, allocator: std.mem.Allocator, extra: usize, limit: usize) !void {
        if (extra > limit -| self.count) return error.WriteQueueFull;
        if (extra <= self.storage.len - self.count) return;
        const grown = @max(4096, self.storage.len *| 2, self.count + extra);
        const storage = try allocator.alloc(u8, @min(limit, grown));
        const part = self.first();
        @memcpy(storage[0..part.len], part);
        @memcpy(storage[part.len..self.count], self.storage[0 .. self.count - part.len]);
        allocator.free(self.storage);
        self.storage = storage;
        self.head = 0;
    }

    /// A short write may stop inside either header or payload. Retain only
    /// bytes beyond the accepted prefix, before caller buffers are reused.
    fn appendFrames(self: *PendingWrites, allocator: std.mem.Allocator, frames: []const common.OutgoingFrame, written: usize, total: usize) !void {
        try self.reserve(allocator, total - written, Channel.pending_limit);
        var skip = written;
        const start = self.count;
        for (frames) |frame| {
            var header: [protocol.ENCRYPTED_PREFIX_SIZE]u8 = undefined;
            for ([_][]const u8{ common.frameHeader(&header, frame), frame.payload }) |part| {
                if (skip >= part.len) {
                    skip -= part.len;
                } else {
                    self.appendReserved(part[skip..]);
                    skip = 0;
                }
            }
        }
        std.debug.assert(self.count == start + total - written);
    }
};

/// A channel belongs to exactly one event loop. Controls, datagrams and DATA
/// are encrypted and written there in order. The poll loop pauses side reads
/// while waiting for tunnel POLLOUT.
pub const Channel = struct {
    allocator: std.mem.Allocator,
    fd: std.posix.fd_t,
    keys: ?noise.HandshakeResult = null,
    stats: ?*Stats = null,
    profile: bool = false,

    frames: [common.MAX_WRITEV_FRAMES]common.OutgoingFrame = undefined,
    frame_count: usize = 0,
    batch_bytes: usize = 0,
    unreported_tx: usize = 0,
    pending: PendingWrites = .{},

    // Flush at 1 MiB. A batch can overshoot by one maximum frame. Reserve
    // an extra MiB for controls during backpressure.
    pub const batch_target = protocol.MAX_FRAME_SIZE;
    const pending_limit = batch_target + protocol.ENCRYPTED_PREFIX_SIZE + 2 * protocol.MAX_FRAME_SIZE;

    pub fn init(params: ChannelInit) !Channel {
        var self = Channel{
            .allocator = params.allocator,
            .fd = params.stream.socket.handle,
            .stats = params.stats,
            .profile = params.profile and params.stats != null,
        };
        errdefer self.deinit();
        if (std.mem.eql(u8, params.cipher, "none")) {
            noise.plaintextPskHandshake(params.io, params.reader, params.writer, params.role == .client, params.psk) catch |err| return handshakeError(err);
        } else {
            const cipher = try noise.CipherType.fromString(params.cipher);
            self.keys = noise.noiseXXHandshake(
                params.io,
                params.reader,
                params.writer,
                cipher,
                params.role == .client,
                params.static_keypair,
                params.psk,
            ) catch |err| return handshakeError(err);
        }
        if (self.keys) |*keys| try exchangeVersions(params.reader, params.writer, params.role, keys, params.version);
        return self;
    }

    fn handshakeError(err: anyerror) error{ MissingPsk, AuthenticationFailed, HandshakeFailed } {
        return switch (err) {
            error.MissingPsk, error.AuthenticationFailed => |e| e,
            else => error.HandshakeFailed,
        };
    }

    pub fn deinit(self: *Channel) void {
        if (self.keys) |*keys| keys.deinit();
        self.pending.deinit(self.allocator);
    }

    pub fn isEncrypted(self: *const Channel) bool {
        return self.keys != null;
    }

    /// Small, immutable controls can be released when this method returns.
    pub fn sendCopy(self: *Channel, payload: []const u8) !void {
        var scratch: [tunnel.CONNECT_BUFFER_SIZE + noise.TAG_LEN]u8 = undefined;
        if (payload.len > tunnel.CONNECT_BUFFER_SIZE) return error.ControlTooLarge;
        try self.enqueue(payload, &scratch);
        try self.flushSendBatch();
    }

    pub fn sendDataInPlace(self: *Channel, buffer: []u8, payload_len: usize) !void {
        try self.queueDataInPlace(buffer, payload_len);
        try self.flushSendBatch();
    }

    /// Caller retains each buffer until flushSendBatch returns.
    pub fn queueDataInPlace(self: *Channel, buffer: []u8, payload_len: usize) !void {
        if (payload_len > buffer.len) return error.BufferTooSmall;
        try self.enqueue(buffer[0..payload_len], buffer);
    }

    fn enqueue(self: *Channel, payload: []const u8, scratch: []u8) !void {
        if (payload.len > protocol.MAX_FRAME_SIZE) return error.FrameTooLarge;
        var frame = common.OutgoingFrame{ .payload = payload, .seq = null };
        if (self.keys) |*keys| {
            const len = payload.len + noise.TAG_LEN;
            if (len > scratch.len) return error.BufferTooSmall;
            const start = if (self.profile) common.nanoTimestamp() else 0;
            frame.seq = try keys.send_cipher.seal(payload, scratch[0..len]);
            if (self.profile) {
                Stats.add(&self.stats.?.ns, @intCast(@max(0, common.nanoTimestamp() - start)));
                Stats.add(&self.stats.?.calls, 1);
            }
            frame.payload = scratch[0..len];
        }

        self.frames[self.frame_count] = frame;
        self.frame_count += 1;
        self.batch_bytes += frame.payload.len + if (frame.seq != null) protocol.ENCRYPTED_PREFIX_SIZE else protocol.PLAIN_PREFIX_SIZE;
        self.unreported_tx += payload.len;
        if (self.frame_count == self.frames.len or self.batch_bytes >= batch_target) try self.flushSendBatch();
    }

    pub fn flushSendBatch(self: *Channel) !void {
        if (self.frame_count == 0) return;
        const frames = self.frames[0..self.frame_count];
        const total = self.batch_bytes;
        self.frame_count = 0;
        self.batch_bytes = 0;
        const n = if (self.hasPending()) 0 else try common.writeFramesSome(self.fd, frames);
        if (n != total) {
            try self.pending.appendFrames(self.allocator, frames, n, total);
        } else {
            self.reportTx();
        }
    }

    pub fn hasPending(self: *const Channel) bool {
        return self.pending.hasPending();
    }

    pub fn drainPending(self: *Channel) !void {
        try self.pending.drain(self.fd);
        if (!self.hasPending() and self.frame_count == 0) self.reportTx();
    }

    fn reportTx(self: *Channel) void {
        if (self.stats) |stats| Stats.add(&stats.tx, self.unreported_tx);
        self.unreported_tx = 0;
    }

    pub fn decryptFrameInPlace(self: *Channel, frame: protocol.WireFrame) ![]const u8 {
        if (self.isEncrypted() != frame.encrypted) return error.InvalidFrame;
        const payload = if (self.keys) |*keys| try keys.recv_cipher.open(frame) else frame.payload;
        if (self.stats) |stats| Stats.add(&stats.rx, payload.len);
        return payload;
    }
};

fn exchangeVersions(reader: *Io.Reader, writer: *Io.Writer, role: Role, keys: *noise.HandshakeResult, version: []const u8) !void {
    if (role == .client) try sendVersion(writer, &keys.send_cipher, version);

    var prefix: [protocol.AAD_SIZE]u8 = undefined;
    try reader.readSliceAll(&prefix);
    const len = std.mem.readInt(u32, prefix[0..4], .big);
    var buf: [tunnel.VERSION_BUFFER_SIZE + noise.TAG_LEN]u8 = undefined;
    if (len > buf.len) return error.FrameTooLarge;
    try reader.readSliceAll(buf[0..len]);
    const plaintext = try keys.recv_cipher.open(.{
        .seq = std.mem.readInt(u64, prefix[4..12], .big),
        .payload = buf[0..len],
        .aad = prefix,
        .encrypted = true,
    });
    const msg = try tunnel.VersionMsg.decodeRef(plaintext);
    if (!std.mem.eql(u8, msg.version, version)) return error.VersionMismatch;
    if (role == .server) try sendVersion(writer, &keys.send_cipher, version);
}

fn sendVersion(writer: *Io.Writer, cipher: *noise.TransportCipher, version: []const u8) !void {
    var buf: [tunnel.VERSION_BUFFER_SIZE + noise.TAG_LEN]u8 = undefined;
    const len = try (tunnel.VersionMsg{ .version = version }).encodeInto(&buf);
    const encrypted = buf[0 .. len + noise.TAG_LEN];
    const seq = try cipher.seal(buf[0..len], encrypted);
    try common.writeFrame(writer, encrypted, seq);
    try writer.flush();
}

test "resume every possible short write across mixed frame boundaries" {
    const frames = [_]common.OutgoingFrame{
        .{ .payload = "hello", .seq = null },
        .{ .payload = "tagged", .seq = 0x0102030405060708 },
        .{ .payload = "", .seq = null },
    };
    const wire = "\x00\x00\x00\x05hello" ++
        "\x00\x00\x00\x06\x01\x02\x03\x04\x05\x06\x07\x08tagged" ++
        "\x00\x00\x00\x00";
    const allocator = std.testing.allocator;
    for (0..wire.len + 1) |written| {
        var pending: PendingWrites = .{};
        defer pending.deinit(allocator);
        try pending.append(allocator, "prior", 5);
        try pending.appendFrames(allocator, &frames, written, wire.len);
        try std.testing.expectEqualStrings("prior", pending.first()[0..5]);
        try std.testing.expectEqualStrings(wire[written..], pending.first()[5..]);
    }
}

test "pending write limit counts only unsent bytes" {
    const allocator = std.testing.allocator;
    var pending: PendingWrites = .{};
    defer pending.deinit(allocator);
    try pending.append(allocator, "abcde", 5);
    pending.head = 3;
    pending.count = 2;
    try std.testing.expectError(error.WriteQueueFull, pending.append(allocator, "fghi", 5));
    try pending.append(allocator, "fgh", 5);
    try std.testing.expectEqual(5, pending.len());
    try std.testing.expectEqualStrings("de", pending.first());
    try std.testing.expectEqualStrings("fgh", pending.storage[0..3]);
    try pending.append(allocator, "ij", 8);
    try std.testing.expectEqualStrings("defghij", pending.first());
}

test "backpressure preserves encrypted batches and subsequent control frames" {
    const allocator = std.testing.allocator;
    var fds: [2]std.posix.fd_t = undefined;
    try std.testing.expectEqual(0, std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &fds));
    defer _ = std.c.close(fds[0]);
    defer _ = std.c.close(fds[1]);
    try common.setNonblocking(fds[0], true);
    try common.setNonblocking(fds[1], true);
    try std.posix.setsockopt(fds[0], std.posix.SOL.SOCKET, std.posix.SO.SNDBUF, &std.mem.toBytes(@as(c_int, 4096)));

    const cipher = noise.TransportCipher.init(@splat(0x5a), .chacha20poly1305);
    var channel = Channel{
        .fd = fds[0],
        .allocator = allocator,
        .keys = .{ .send_cipher = cipher, .recv_cipher = cipher },
    };
    defer channel.deinit();

    const size = 256 * 1024;
    const body = try allocator.alloc(u8, size + noise.TAG_LEN);
    defer allocator.free(body);
    @memset(body, 'b');
    try channel.queueDataInPlace(body, size);
    try channel.sendCopy("middle");
    try std.testing.expect(channel.hasPending());
    @memset(body, 0);
    try channel.sendCopy("end");

    var decoder = try protocol.FrameDecoder.init(allocator);
    defer decoder.deinit();
    const total = size + "middle".len + "end".len + 3 * (noise.TAG_LEN + protocol.AAD_SIZE);
    for (0..4096) |_| {
        try channel.drainPending();
        const n = std.posix.read(fds[1], decoder.pendingTail()) catch |err| switch (err) {
            error.WouldBlock => continue,
            else => return err,
        };
        decoder.commitWrite(n);
        if (decoder.write_pos == total) break;
    }
    try std.testing.expect(!channel.hasPending());
    try std.testing.expectEqual(total, decoder.write_pos);
    const first = (try decoder.decodeMut(true)).?;
    @memset(body, 'b');
    try std.testing.expectEqualSlices(u8, body[0..size], try channel.decryptFrameInPlace(first));
    for ([_][]const u8{ "middle", "end" }) |expected| {
        try std.testing.expectEqualStrings(expected, try channel.decryptFrameInPlace((try decoder.decodeMut(true)).?));
    }
    try std.testing.expectEqual(@as(?protocol.WireFrame, null), try decoder.decodeMut(true));
}

test "version exchange requires an exact match and consumes sequence zero" {
    var wire: [128]u8 = undefined;
    var incoming = Io.Writer.fixed(&wire);
    const cipher = noise.TransportCipher.init(@splat(0x41), .aegis128l);
    var sender = cipher;
    try sendVersion(&incoming, &sender, "0.3.0");

    var reply: [128]u8 = undefined;
    var outgoing = Io.Writer.fixed(&reply);
    var reader = Io.Reader.fixed(wire[0..incoming.end]);
    var keys = noise.HandshakeResult{ .send_cipher = cipher, .recv_cipher = cipher };
    try std.testing.expectError(error.VersionMismatch, exchangeVersions(&reader, &outgoing, .server, &keys, "0.3.1"));
    try std.testing.expectEqual(0, outgoing.end);
    keys.recv_cipher = cipher;
    reader = .fixed(wire[0..incoming.end]);
    try exchangeVersions(&reader, &outgoing, .server, &keys, "0.3.0");
    try std.testing.expectEqual(1, keys.send_cipher.next_seq);
    try std.testing.expectEqual(1, keys.recv_cipher.next_seq);
    reader = .fixed(wire[0..incoming.end]);
    try std.testing.expectError(error.InvalidSequence, exchangeVersions(&reader, &outgoing, .server, &keys, "0.3.0"));
}
