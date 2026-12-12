//! One application thread dispatches accepted file descriptors to each
//! tunnel's single owner. A local datagram transfers ownership atomically
//! and wakes poll. Neither endpoint can outlive the worker's join.
const std = @import("std");
const common = @import("../common.zig");
const c = std.c;

pub const Accepted = extern struct {
    epoch: u64,
    deadline: i64,
    service_id: u32,
    fd: c.fd_t,
};

pub const Inbox = struct {
    pair: [2]c.fd_t,
    active: std.atomic.Value(u64) = .init(0),
    full: std.atomic.Value(bool) = .init(false),

    pub fn init() !Inbox {
        var pair: [2]c.fd_t = undefined;
        if (c.socketpair(c.AF.UNIX, c.SOCK.DGRAM, 0, &pair) != 0) return error.SocketCreateFailed;
        errdefer for (pair) |fd| {
            _ = c.close(fd);
        };
        for (pair) |fd| try common.setNonblocking(fd, true);
        // Kernel accounting includes per-datagram overhead. The default
        // Darwin queue fits only 32 dispatches, less than our listen backlog.
        const size: c_int = 128 * 1024;
        try std.posix.setsockopt(pair[1], c.SOL.SOCKET, c.SO.RCVBUF, std.mem.asBytes(&size));
        try std.posix.setsockopt(pair[0], c.SOL.SOCKET, c.SO.SNDBUF, std.mem.asBytes(&size));
        return .{ .pair = pair };
    }

    pub fn deinit(self: *Inbox) void {
        self.discard();
        for (self.pair) |fd| _ = c.close(fd);
    }

    pub fn offer(self: *Inbox, service: u32, fd: c.fd_t, deadline: i64) bool {
        const epoch = self.active.load(.acquire);
        if (epoch == 0 or self.full.load(.acquire)) return false;
        const item = Accepted{ .epoch = epoch, .service_id = service, .fd = fd, .deadline = deadline };
        while (true) {
            const n = c.write(self.pair[0], std.mem.asBytes(&item), @sizeOf(Accepted));
            if (n < 0 and std.posix.errno(n) == .INTR) continue;
            return n == @sizeOf(Accepted);
        }
    }

    fn receive(self: *Inbox, flags: c_int) ?Accepted {
        var item: Accepted = undefined;
        while (true) {
            const n = c.recv(self.pair[1], &item, @sizeOf(Accepted), flags);
            if (n < 0 and std.posix.errno(n) == .INTR) continue;
            return if (n == @sizeOf(Accepted)) item else null;
        }
    }

    pub fn take(self: *Inbox, now: i64) ?Accepted {
        while (self.receive(0)) |item| {
            if (item.epoch == self.active.load(.monotonic) and item.deadline > now) return item;
            _ = c.close(item.fd);
        }
        return null;
    }

    /// One producer stamps deadlines in FIFO order. Even if the link
    /// cannot write, discard expired sockets without disturbing a live head.
    pub fn expire(self: *Inbox, now: i64) void {
        while (self.receive(std.posix.MSG.PEEK)) |item| {
            if (item.epoch == self.active.load(.monotonic) and item.deadline > now) return;
            const expired = self.receive(0) orelse return;
            _ = c.close(expired.fd);
        }
    }

    pub fn discard(self: *Inbox) void {
        self.active.store(0, .release);
        while (self.receive(0)) |item| _ = c.close(item.fd);
    }
};

test "inactive and stale dispatch cannot reach a replacement tunnel" {
    var inbox = try Inbox.init();
    defer inbox.deinit();
    var pair: [2]c.fd_t = undefined;
    try std.testing.expectEqual(0, c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &pair));
    defer _ = c.close(pair[1]);
    try std.testing.expect(!inbox.offer(7, pair[0], 10));
    inbox.active.store(1, .release);
    try std.testing.expect(inbox.offer(7, pair[0], 10));
    inbox.active.store(2, .release);
    try std.testing.expect(inbox.take(0) == null);
    var b: [1]u8 = undefined;
    try std.testing.expectEqual(0, try std.posix.read(pair[1], &b));
}

test "busy workers decline ownership and stale sockets expire during backpressure" {
    var inbox = try Inbox.init();
    defer inbox.deinit();
    var pair: [2]c.fd_t = undefined;
    try std.testing.expectEqual(0, c.socketpair(c.AF.UNIX, c.SOCK.STREAM, 0, &pair));
    defer _ = c.close(pair[1]);
    inbox.active.store(1, .release);
    inbox.full.store(true, .release);
    try std.testing.expect(!inbox.offer(7, pair[0], 50));
    inbox.full.store(false, .release);
    try std.testing.expect(inbox.offer(7, pair[0], 50));
    inbox.expire(49);
    try std.testing.expectEqual(50, inbox.receive(std.posix.MSG.PEEK).?.deadline);
    inbox.expire(50);
    try std.testing.expect(inbox.take(50) == null);
    var b: [1]u8 = undefined;
    try std.testing.expectEqual(0, try std.posix.read(pair[1], &b));
}

test "inbox holds a listen backlog burst in FIFO order" {
    var inbox = try Inbox.init();
    defer inbox.deinit();
    inbox.active.store(1, .release);
    // No real descriptors are transferred in this capacity test.
    for (0..common.LISTEN_BACKLOG) |idx| try std.testing.expect(inbox.offer(@intCast(idx), -1, 100));
    for (0..common.LISTEN_BACKLOG) |idx| try std.testing.expectEqual(idx, inbox.take(0).?.service_id);
}
