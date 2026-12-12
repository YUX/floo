//! Poll snapshots hold keys, never pointers into a mutable hash map.
const std = @import("std");
const common = @import("../common.zig");
const Pending = @import("../transport/channel.zig").PendingWrites;
const fd_t = std.posix.fd_t;
pub const Key = @import("../tunnel.zig").StreamHeader;
pub const max_streams = 4096;
const max_stream_pending = 8 * 1024 * 1024;
const max_total_pending = 32 * 1024 * 1024;

pub const Stream = struct {
    fd: fd_t,
    state: enum { connecting, connecting_closed, waiting_ack, open, closing } = .open,
    deadline: i64 = 0,
    pending: Pending = .{},
    fallback: []const std.Io.net.IpAddress = &.{},
    next: usize = 0,

    pub fn connecting(self: *const Stream) bool {
        return self.state == .connecting or self.state == .connecting_closed;
    }

    pub fn events(self: *const Stream, paused: bool) i16 {
        var flags: i16 = if (self.state == .open and !paused) std.posix.POLL.IN else 0;
        if (self.connecting() or (self.pending.hasPending() and self.state != .waiting_ack))
            flags |= std.posix.POLL.OUT;
        return flags;
    }
};

pub const Table = struct {
    allocator: std.mem.Allocator,
    map: std.AutoHashMapUnmanaged(Key, Stream) = .empty,
    reserved_bytes: usize = 0,
    dirty: bool = true,

    pub fn deinit(self: *Table) void {
        var it = self.map.valueIterator();
        while (it.next()) |s| self.release(s);
        self.map.deinit(self.allocator);
    }

    fn release(self: *Table, stream: *Stream) void {
        self.reserved_bytes -= stream.pending.storage.len;
        stream.pending.deinit(self.allocator);
        _ = std.c.close(stream.fd);
    }

    pub fn insert(self: *Table, key: Key, stream: Stream) !void {
        if (self.map.count() >= max_streams) return error.StreamLimit;
        const item = try self.map.getOrPut(self.allocator, key);
        if (item.found_existing) return error.DuplicateStream;
        item.value_ptr.* = stream;
        self.dirty = true;
    }

    pub fn remove(self: *Table, key: Key) void {
        var entry = self.map.fetchRemove(key) orelse return;
        self.release(&entry.value);
        self.dirty = true;
    }

    /// Earlier v2 senders may send CONNECT, DATA and CLOSE together.
    /// Retain early bytes until the asynchronous dial and final write finish.
    pub fn peerClosed(self: *Table, key: Key, now: i64) void {
        const stream = self.map.getPtr(key) orelse return;
        if (!stream.pending.hasPending()) return self.remove(key);
        switch (stream.state) {
            .connecting => stream.state = .connecting_closed,
            .open, .waiting_ack => {
                stream.state = .closing;
                stream.deadline = now + 30_000;
            },
            .connecting_closed, .closing => return,
        }
        self.dirty = true;
    }

    pub fn deliver(self: *Table, stream: *Stream, data: []const u8) !void {
        if (stream.state == .closing or stream.state == .connecting_closed) return error.StreamClosed;
        const n = if (stream.state == .open and !stream.pending.hasPending())
            try common.writeSome(stream.fd, data)
        else
            0;
        const rest = data[n..];
        if (rest.len == 0) return;
        // Charge capacity, so partially drained rings cannot retain an
        // unbounded amount of memory while holding just a few bytes.
        const before = stream.pending.storage.len;
        const available = max_total_pending - self.reserved_bytes + before;
        if (rest.len > available - stream.pending.len()) return error.SlowReader;
        if (!stream.pending.hasPending()) self.dirty = true;
        try stream.pending.append(self.allocator, rest, @min(available, max_stream_pending));
        self.reserved_bytes += stream.pending.storage.len - before;
    }

    pub fn drain(self: *Table, stream: *Stream) !void {
        try stream.pending.drain(stream.fd);
        if (!stream.pending.hasPending()) {
            self.reserved_bytes -= stream.pending.storage.len;
            stream.pending.deinit(self.allocator);
            stream.pending = .{};
            self.dirty = true;
        }
    }
};

test "duplicate insert preserves ownership and early data drains in order" {
    var pair: [2]fd_t = undefined;
    try std.testing.expectEqual(0, std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &pair));
    defer _ = std.c.close(pair[1]);
    var table = Table{ .allocator = std.testing.allocator };
    defer table.deinit();
    const key = Key{ .service_id = 7, .stream_id = 4 };
    try table.insert(key, .{ .fd = pair[0], .state = .connecting });
    try std.testing.expectError(error.DuplicateStream, table.insert(key, .{ .fd = -1 }));
    const stream = table.map.getPtr(key).?;
    try table.deliver(stream, "one");
    try table.deliver(stream, "two");
    try std.testing.expectEqual(6, stream.pending.len());
    try std.testing.expectEqual(stream.pending.storage.len, table.reserved_bytes);
    table.peerClosed(key, 10);
    try std.testing.expect(stream.connecting());
    try std.testing.expectEqual(std.posix.POLL.OUT, stream.events(false));
    try std.testing.expectError(error.StreamClosed, table.deliver(stream, "too late"));
    stream.state = .closing;
    try table.drain(stream);
    var buf: [6]u8 = undefined;
    try std.testing.expectEqual(6, try std.posix.read(pair[1], &buf));
    try std.testing.expectEqualStrings("onetwo", &buf);
    try std.testing.expectEqual(0, table.reserved_bytes);
    table.remove(key);
    table.remove(key);
    try std.testing.expectEqual(0, table.map.count());
}

test "a partly drained ring stays charged against the tunnel budget" {
    var table = Table{ .allocator = std.testing.allocator, .reserved_bytes = max_total_pending - 8 };
    defer table.deinit();
    var stream = Stream{ .fd = -1, .state = .connecting };
    defer stream.pending.deinit(table.allocator);
    try table.deliver(&stream, "12345678");
    stream.pending.head = 7;
    stream.pending.count = 1;
    try table.deliver(&stream, "xy");
    try std.testing.expectEqual(max_total_pending, table.reserved_bytes);
    var second = Stream{ .fd = -1, .state = .connecting };
    try std.testing.expectError(error.SlowReader, table.deliver(&second, "x"));
}
