//! Process-level accept and reconnect lifecycle. Workers never expose a
//! pointer to their current tunnel. A worker outlives every reconnect.
const std = @import("std");
const Io = std.Io;
const c = std.c;
const posix = std.posix;
const config = @import("../config.zig");
const common = @import("../common.zig");
const noise = @import("../noise.zig");
const proxy = @import("../proxy.zig");
const diagnostics = @import("../diagnostics.zig");
const transport = @import("../transport/channel.zig");
const Inbox = @import("inbox.zig").Inbox;
const Loop = @import("poll_loop.zig").Loop;
pub const Role = transport.Role;
const KeyPair = std.crypto.dh.X25519.KeyPair;

/// Bound the entire handshake, even if bytes trickle in. A zero-capacity
/// reader prevents prefetching the first post-handshake frame.
const HandshakeReader = struct {
    fd: c.fd_t,
    deadline: i64,
    interface: Io.Reader = .{ .vtable = &.{ .stream = read }, .buffer = &.{}, .seek = 0, .end = 0 },

    fn read(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const self: *HandshakeReader = @alignCast(@fieldParentPtr("interface", r));
        const buf = limit.slice(try w.writableSliceGreedy(1));
        var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = posix.POLL.IN, .revents = 0 }};
        while (!common.signals.shutdown.load(.acquire)) {
            const left = self.deadline - common.milliTimestamp();
            if (left <= 0) return error.ReadFailed;
            const ready = posix.poll(&fds, @intCast(@min(left, 200))) catch return error.ReadFailed;
            if (ready == 0) continue;
            const n = c.recv(self.fd, buf.ptr, buf.len, posix.MSG.DONTWAIT);
            if (n < 0) switch (posix.errno(n)) {
                .INTR, .AGAIN => continue,
                else => return error.ReadFailed,
            };
            if (n == 0) return error.EndOfStream;
            w.advance(@intCast(n));
            return @intCast(n);
        }
        return error.ReadFailed;
    }
};

pub fn Config(comptime role: Role) type {
    return if (role == .client) config.ClientConfig else config.ServerConfig;
}

pub fn connect(io: Io, cfg: *const config.ClientConfig) !Io.net.Stream {
    const endpoint = try common.parseHostPort(cfg.server);
    return proxy.connectWithProxy(io, try proxy.ProxyConfig.parse(cfg.advanced.proxy_url), endpoint.host, endpoint.port);
}

const Stats = diagnostics.Stats;

pub fn handshake(comptime role: Role, io: Io, cfg: *const Config(role), stream: Io.net.Stream, keys: *const KeyPair, stats: ?*Stats) !transport.Channel {
    const fd = stream.socket.handle;
    common.configureTcp(fd, &cfg.advanced);
    try common.setNonblocking(fd, false);
    var reader = HandshakeReader{ .fd = fd, .deadline = common.milliTimestamp() + 10_000 };
    var buffer: [1024]u8 = undefined;
    var writer = stream.writer(io, &buffer);
    return transport.Channel.init(.{
        .allocator = cfg.allocator,
        .io = io,
        .stream = stream,
        .reader = &reader.interface,
        .writer = &writer.interface,
        .role = role,
        .cipher = config.canonicalCipher(cfg),
        .psk = cfg.psk,
        .static_keypair = keys.*,
        .stats = stats,
        .profile = common.encryptProfileEnabled(),
    });
}

const Listener = struct {
    server: Io.net.Server,
    service: ?u32,
    next: usize = 0,
};

pub fn Runtime(comptime role: Role) type {
    return struct {
        const Self = @This();
        io: Io,
        cfg: *const Config(role),
        keys: *const KeyPair,
        finished: Stats = .{},
        workers: std.ArrayList(*Worker) = .empty,
        listeners: std.ArrayList(Listener) = .empty,
        fds: std.ArrayList(posix.pollfd) = .empty,
        limiter: common.RateLimiter,

        const Worker = struct {
            app: *Self,
            inbox: Inbox,
            thread: std.Thread = undefined,
            done: std.atomic.Value(bool) = .init(false),
            accepted: ?Io.net.Stream,
            owns_udp: bool,
            epoch: u64 = 0,
            stats: Stats align(64) = .{},

            fn session(self: *Worker) !void {
                const app = self.app;
                const stream = if (role == .server) self.accepted.? else try connect(app.io, app.cfg);
                defer if (role == .client) stream.close(app.io);
                var channel = try handshake(role, app.io, app.cfg, stream, app.keys, &self.stats);
                defer channel.deinit();
                try common.setNonblocking(stream.socket.handle, true);
                var loop = Loop.init(app.io, app.cfg, role, &self.inbox, &channel, &self.stats);
                defer loop.deinit();
                self.epoch += 1;
                try loop.run(self.epoch, self.owns_udp);
            }

            fn run(self: *Worker) void {
                defer self.done.store(true, .release);
                defer if (self.accepted) |stream| stream.close(self.app.io);
                const options = &self.app.cfg.advanced;
                if (options.pin_threads) common.pinWorker();
                var delay = options.reconnect_initial_delay_ms;
                while (!common.signals.shutdown.load(.acquire)) {
                    const before = self.epoch;
                    self.session() catch |err| {
                        if (!common.signals.shutdown.load(.acquire))
                            std.debug.print("[{s}] Tunnel ended ({s})\n", .{ @tagName(role), @errorName(err) });
                    };
                    if (role == .server or !options.reconnect_enabled) break;
                    if (before != self.epoch) delay = options.reconnect_initial_delay_ms;
                    var remaining = delay;
                    while (remaining > 0 and !common.signals.shutdown.load(.acquire)) {
                        const ms = @min(remaining, 100);
                        Io.sleep(self.app.io, .fromMilliseconds(@intCast(ms)), .awake) catch return;
                        remaining -= ms;
                    }
                    delay = @min(delay *| options.reconnect_backoff_multiplier, options.reconnect_max_delay_ms);
                }
            }

            fn destroy(self: *Worker) void {
                self.thread.join();
                self.app.finished.include(&self.stats);
                self.inbox.deinit();
                self.app.cfg.allocator.destroy(self);
            }
        };

        fn spawn(self: *Self, accepted: ?Io.net.Stream, owns_udp: bool) !void {
            const alloc = self.cfg.allocator;
            try self.workers.ensureUnusedCapacity(alloc, 1);
            const worker = try alloc.create(Worker);
            errdefer alloc.destroy(worker);
            worker.* = .{
                .app = self,
                .accepted = accepted,
                .inbox = try Inbox.init(),
                .owns_udp = owns_udp,
            };
            errdefer worker.inbox.deinit();
            worker.thread = try std.Thread.spawn(.{ .stack_size = common.TUNNEL_THREAD_STACK }, Worker.run, .{worker});
            self.workers.appendAssumeCapacity(worker);
        }

        fn listen(self: *Self, host: []const u8, port: u16, service: ?u32) !void {
            const addr = try common.resolveHostPort(self.io, host, port);
            var server = try common.bindListener(addr, common.LISTEN_BACKLOG);
            errdefer server.deinit(self.io);
            try self.fds.append(self.cfg.allocator, .{ .fd = server.socket.handle, .events = posix.POLL.IN, .revents = 0 });
            try self.listeners.append(self.cfg.allocator, .{ .server = server, .service = service });
            const label = if (service == null) "SERVER" else if (role == .client) "TCP-SERVICE" else "REVERSE";
            std.debug.print("[{s}] Listening on {f}\n", .{ label, addr });
        }

        fn accept(self: *Self, listener: *Listener) !void {
            const fd = c.accept(listener.server.socket.handle, null, null);
            if (fd < 0) switch (posix.errno(fd)) {
                .INTR, .AGAIN, .CONNABORTED => return,
                .MFILE, .NFILE, .NOBUFS, .NOMEM => return Io.sleep(self.io, .fromMilliseconds(100), .awake),
                else => return error.AcceptFailed,
            };
            if (listener.service) |id| {
                // One acceptor owns the round-robin cursor. Only hand off to
                // a worker that has completed this connection's handshake.
                const workers = self.workers.items;
                const deadline = common.milliTimestamp() + 30_000;
                for (0..workers.len) |_| {
                    const idx = listener.next % workers.len;
                    listener.next = idx + 1;
                    if (workers[idx].inbox.offer(id, fd, deadline)) return;
                }
            } else if (role == .server and self.workers.items.len < 256 and self.limiter.tryAcquire(common.nanoTimestamp())) {
                const stream = Io.net.Stream{ .socket = .{ .handle = fd, .address = listener.server.socket.address } };
                self.spawn(stream, false) catch |err| {
                    stream.close(self.io);
                    std.debug.print("Unable to start tunnel ({s})\n", .{@errorName(err)});
                };
                return;
            }
            Stats.add(&self.finished.admission_drops, 1);
            _ = c.close(fd);
        }

        pub fn run(io: Io, cfg: *const Config(role)) !void {
            var keys = try noise.generateKeyPair(io);
            defer std.crypto.secureZero(u8, &keys.secret_key);
            var app = Self{
                .io = io,
                .cfg = cfg,
                .keys = &keys,
                .limiter = .init(100, common.nanoTimestamp()),
            };
            defer {
                common.signals.shutdown.store(true, .release);
                for (app.listeners.items) |*listener| listener.server.deinit(io);
                for (app.workers.items) |worker| worker.destroy();
                app.workers.deinit(cfg.allocator);
                app.listeners.deinit(cfg.allocator);
                app.fds.deinit(cfg.allocator);
                app.finished.report(@tagName(role));
            }

            // Resolve service targets before any tunnel starts. No resolver
            // or DNS cache lock is reachable from a forwarding iteration.
            var targets = if (role == .client) cfg.reverse_services.valueIterator() else cfg.services.valueIterator();
            while (targets.next()) |svc| {
                const resolved = common.resolveAddresses(io, svc.address, svc.port) catch |err| {
                    std.debug.print("Unable to resolve service '{s}' ({s})\n", .{ svc.name, @errorName(err) });
                    return err;
                };
                svc.destinations = try cfg.allocator.dupe(Io.net.IpAddress, resolved.values[0..resolved.len]);
            }
            if (role == .server) try app.listen(cfg.bind, cfg.port, null);
            var services = if (role == .client) cfg.services.valueIterator() else cfg.reverse_services.valueIterator();
            while (services.next()) |svc| {
                if (svc.transport == .tcp) try app.listen(svc.address, svc.port, svc.id);
            }
            if (role == .client) {
                const n = if (cfg.advanced.num_tunnels == 0)
                    std.math.clamp(std.Thread.getCpuCount() catch 1, 1, config.MAX_TUNNELS)
                else
                    cfg.advanced.num_tunnels;
                for (0..n) |i| try app.spawn(null, i == 0);
            } else std.debug.print("[READY] Server ready\n", .{});

            while (!common.signals.shutdown.load(.acquire)) {
                if (common.signals.flush_stats.swap(false, .acq_rel)) {
                    var snapshot = app.finished;
                    for (app.workers.items) |worker| snapshot.include(&worker.stats);
                    snapshot.report(@tagName(role));
                }
                if (common.signals.sighup.swap(false, .acq_rel))
                    std.debug.print("Restart Floo to reload configuration.\n", .{});

                var idx: usize = 0;
                while (idx < app.workers.items.len) {
                    if (app.workers.items[idx].done.load(.acquire)) {
                        app.workers.swapRemove(idx).destroy();
                    } else idx += 1;
                }
                if (role == .client and app.workers.items.len == 0) return error.Disconnected;

                if (try posix.poll(app.fds.items, 250) == 0) continue;
                for (app.fds.items, app.listeners.items) |fd, *listener| {
                    if (fd.revents & posix.POLL.IN != 0) {
                        try app.accept(listener);
                    } else if (fd.revents != 0) return error.ListenerFailed;
                }
            }
        }
    };
}
