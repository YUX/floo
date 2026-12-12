const std = @import("std");
const common = @import("../common.zig");
const tunnel = @import("../tunnel.zig");
const noise = @import("../noise.zig");
const protocol = @import("../protocol.zig");
const Channel = @import("../transport/channel.zig").Channel;

/// A single slab holds a batch and the largest read that can finish it.
/// Its address stays stable while writev borrows individual frame slices.
pub const Buffers = struct {
    allocator: std.mem.Allocator,
    batch: usize,
    storage: ?[]align(alignment) u8 = null,

    const alignment = 64;
    const udp_capacity = tunnel.UdpDataMsg.max_header + common.SOCKET_BUFFER_SIZE;
    // Wire bytes cover each payload and its tag. Also reserve space for
    // rounding up the start and any unused headroom before an IPv4 datagram.
    const padding = alignment - 1 + tunnel.UdpDataMsg.max_header;

    pub fn deinit(self: *Buffers) void {
        if (self.storage) |buf| self.allocator.free(buf);
    }

    pub fn next(self: *Buffers, channel: *const Channel, capacity: usize) ![]u8 {
        if (self.batch > protocol.MAX_DATA_PAYLOAD) return error.InvalidBatchSize;
        const largest = @max(tunnel.DATA_HEADER_SIZE + self.batch, udp_capacity);
        if (capacity > largest) return error.BufferTooSmall;
        if (self.storage == null) {
            const size = Channel.batch_target + padding * common.MAX_WRITEV_FRAMES + largest + noise.TAG_LEN;
            self.storage = try self.allocator.alignedAlloc(u8, .fromByteUnits(alignment), size);
        }

        // A failed read consumes nothing. All flush paths reset these counters,
        // including a control frame or a short write saved in PendingWrites.
        const used = channel.batch_bytes + padding * channel.frame_count;
        const start = std.mem.alignForward(usize, used, alignment);
        return self.storage.?[start..][0 .. capacity + noise.TAG_LEN];
    }

    /// Return false for a side socket failure. Only tunnel errors escape.
    pub fn forward(self: *Buffers, fd: std.posix.fd_t, key: tunnel.StreamHeader, channel: *Channel) !bool {
        const header = tunnel.DATA_HEADER_SIZE;
        const buf = try self.next(channel, header + self.batch);
        const n = std.posix.read(fd, buf[header..][0..self.batch]) catch |err| return err == error.WouldBlock;
        if (n == 0) return false;
        tunnel.writeStreamHeader(buf, .data, key.service_id, key.stream_id);
        try channel.queueDataInPlace(buf, header + n);
        return true;
    }
};

test "mixed TCP and UDP reservations survive frame-count and control flushes" {
    const allocator = std.testing.allocator;
    for ([_]bool{ false, true }) |encrypted| {
        var buffers = Buffers{ .allocator = allocator, .batch = 4096 };
        defer buffers.deinit();
        var channel = Channel{ .allocator = allocator, .fd = -1 };
        defer channel.deinit();
        if (encrypted) {
            const cipher = noise.TransportCipher.init(@splat(0x39), .chacha20poly1305);
            channel.keys = .{ .send_cipher = cipher, .recv_cipher = cipher };
        }

        // Force flushes into the owned pending ring without using a socket.
        try channel.pending.append(allocator, "x", 1);
        const first = try buffers.next(&channel, Buffers.udp_capacity);
        const tcp_capacity = tunnel.DATA_HEADER_SIZE + buffers.batch;
        try std.testing.expectEqual(first.ptr, (try buffers.next(&channel, tcp_capacity)).ptr);
        for (0..common.MAX_WRITEV_FRAMES) |i| {
            const udp = i % 2 == 0;
            const buf = try buffers.next(&channel, if (udp) Buffers.udp_capacity else tcp_capacity);
            try std.testing.expectEqual(0, @intFromPtr(buf.ptr) % Buffers.alignment);
            // IPv4 reserves the IPv6-size header, leaving twelve unused bytes.
            const frame = buf[if (udp) @as(usize, 12) else 0..];
            const len = 30 + i;
            @memset(frame[0..len], @intCast(i));
            try channel.queueDataInPlace(frame, len);
        }
        try std.testing.expectEqual(0, channel.frame_count);
        const next_buf = try buffers.next(&channel, tcp_capacity);
        try std.testing.expectEqual(first.ptr, next_buf.ptr);
        @memcpy(next_buf[0..4], "data");
        try channel.queueDataInPlace(next_buf, 4);
        try channel.sendCopy("control");
        try std.testing.expectEqual(first.ptr, (try buffers.next(&channel, tcp_capacity)).ptr);
        @memset(first, 0);

        var decoder = try protocol.FrameDecoder.init(allocator);
        defer decoder.deinit();
        try decoder.feed(channel.pending.storage[1..channel.pending.len()]);
        for (0..common.MAX_WRITEV_FRAMES) |i| {
            const payload = try channel.decryptFrameInPlace((try decoder.decodeMut(encrypted)).?);
            try std.testing.expectEqual(30 + i, payload.len);
            try std.testing.expect(std.mem.allEqual(u8, payload, @intCast(i)));
        }
        for ([_][]const u8{ "data", "control" }) |expected| {
            const frame = (try decoder.decodeMut(encrypted)).?;
            try std.testing.expectEqualStrings(expected, try channel.decryptFrameInPlace(frame));
        }
    }
}

test "the last maximum-size read fits just below the byte flush threshold" {
    const allocator = std.testing.allocator;
    var buffers = Buffers{ .allocator = allocator, .batch = protocol.MAX_DATA_PAYLOAD };
    defer buffers.deinit();
    const cipher = noise.TransportCipher.init(@splat(0x53), .aegis128l);
    var channel = Channel{ .allocator = allocator, .fd = -1, .keys = .{ .send_cipher = cipher, .recv_cipher = cipher } };
    defer channel.deinit();
    try channel.pending.append(allocator, "x", 1);

    const capacity = tunnel.DATA_HEADER_SIZE + buffers.batch;
    const first = try buffers.next(&channel, capacity);
    const len = Channel.batch_target - 1 - protocol.ENCRYPTED_PREFIX_SIZE - noise.TAG_LEN;
    @memset(first[0..len], 1);
    try channel.queueDataInPlace(first, len);
    try std.testing.expectEqual(Channel.batch_target - 1, channel.batch_bytes);
    const last = try buffers.next(&channel, capacity);
    try std.testing.expectEqual(protocol.MAX_FRAME_SIZE, last.len);
    try std.testing.expect(@intFromPtr(last.ptr) >= @intFromPtr(first.ptr) + len + noise.TAG_LEN);
    @memset(last[0..capacity], 2);
    try channel.queueDataInPlace(last, capacity);
    try std.testing.expectEqual(0, channel.batch_bytes);
    try std.testing.expectEqual(first.ptr, (try buffers.next(&channel, capacity)).ptr);
    try std.testing.expect(buffers.storage.?.len <= 2 * protocol.MAX_FRAME_SIZE + 2048);
    try std.testing.expectError(error.BufferTooSmall, buffers.next(&channel, capacity + 1));
}
