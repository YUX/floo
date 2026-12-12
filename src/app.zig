const std = @import("std");
const Io = std.Io;
const version = @import("build_options").version;
const config = @import("config.zig");
const common = @import("common.zig");
const noise = @import("noise.zig");
const report = @import("diagnostics.zig").reportCheck;
const dispatch = @import("runtime/dispatch.zig");
const Role = dispatch.Role;

const Mode = enum { run, help, version, check, doctor, ping };
const Options = struct {
    mode: Mode = .run,
    path: ?[]const u8 = null,
    port: ?u16 = null,
    remote: ?[]const u8 = null,
    proxy: ?[]const u8 = null,
};

fn name(role: Role) []const u8 {
    return if (role == .client) "flooc" else "floos";
}

fn usage(comptime role: Role) void {
    std.debug.print(
        \\Usage: {s} [options] [config_path] (defaults to {s}.toml)
        \\  -h, --help          Show this help
        \\  -V, --version       Print version
        \\      --check         Validate config without network access
        \\      --doctor        Check config, listeners and connectivity
        \\
    , .{ name(role), name(role) });
    if (role == .client) {
        std.debug.print(
            \\      --ping          Measure the tunnel handshake
            \\  -l, --local PORT    Override the default forward service port
            \\  -r, --remote HOST[:PORT]  Override server address
            \\  -x, --proxy URL     Use socks5:// or http:// CONNECT
            \\
        , .{});
    } else {
        std.debug.print(
            \\      --ping          Probe configured targets
            \\  -p, --port PORT     Override the tunnel listener port
            \\
        , .{});
    }
}

fn flag(arg: []const u8, short: []const u8, long: []const u8) bool {
    return std.mem.eql(u8, arg, short) or std.mem.eql(u8, arg, long);
}

fn parse(role: Role, args: []const [:0]const u8) !Options {
    var opts = Options{};
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        const mode = std.StaticStringMap(Mode).initComptime(.{
            .{ "-h", .help },       .{ "--help", .help },
            .{ "-V", .version },    .{ "--version", .version },
            .{ "--check", .check }, .{ "--doctor", .doctor },
            .{ "--ping", .ping },
        }).get(arg);
        if (mode) |m| {
            if (opts.mode != .run and opts.mode != m) return error.ConflictingModes;
            opts.mode = m;
        } else if (std.mem.startsWith(u8, arg, "-")) {
            const port = if (role == .client) flag(arg, "-l", "--local") else flag(arg, "-p", "--port");
            const remote = role == .client and flag(arg, "-r", "--remote");
            if (!port and !remote and !(role == .client and flag(arg, "-x", "--proxy"))) return error.UnknownOption;
            i += 1;
            if (i == args.len or args[i].len == 0) return error.MissingValue;
            if (port) {
                opts.port = try common.parsePort(args[i]);
            } else if (remote) {
                opts.remote = args[i];
            } else opts.proxy = args[i];
        } else {
            if (opts.path != null) return error.TooManyArguments;
            opts.path = arg;
        }
    }
    return opts;
}

fn apply(comptime role: Role, cfg: *dispatch.Config(role), opts: Options) !void {
    if (role == .server) {
        if (opts.port) |port| cfg.port = port;
    } else {
        if (opts.port) |port| {
            const svc = cfg.default_service orelse return error.NoForwardService;
            cfg.services.getPtr(svc).?.port = port;
        }
        if (opts.remote) |remote| {
            const hp = try common.parseHostOptionalPort(remote);
            const port = hp.port orelse try cfg.getServerPort();
            const server = if (std.mem.findScalar(u8, hp.host, ':') != null)
                try std.fmt.allocPrint(cfg.allocator, "[{s}]:{d}", .{ hp.host, port })
            else
                try std.fmt.allocPrint(cfg.allocator, "{s}:{d}", .{ hp.host, port });
            cfg.allocator.free(cfg.server);
            cfg.server = server;
        }
        if (opts.proxy) |url| {
            const copy = try cfg.allocator.dupe(u8, url);
            cfg.allocator.free(cfg.advanced.proxy_url);
            cfg.advanced.proxy_url = copy;
        }
    }
    try cfg.validate();
}

fn ping(io: Io, cfg: *const config.ClientConfig) !void {
    const start = common.nanoTimestamp();
    const stream = try dispatch.connect(io, cfg);
    defer stream.close(io);
    const connected = common.nanoTimestamp();
    var keys = try noise.generateKeyPair(io);
    defer std.crypto.secureZero(u8, &keys.secret_key);
    var channel = try dispatch.handshake(.client, io, cfg, stream, &keys, null);
    defer channel.deinit();
    const end = common.nanoTimestamp();
    report(.ok, "Tunnel to {s} connected in {d:.2} ms, handshake in {d:.2} ms", .{
        cfg.server, milliseconds(connected - start), milliseconds(end - connected),
    });
}

fn milliseconds(ns: i128) f64 {
    return @as(f64, @floatFromInt(ns)) / std.time.ns_per_ms;
}

fn probe(io: Io, host: []const u8, port: u16, transport: config.Transport, listeners: ?*std.ArrayList(Io.net.Socket)) !void {
    if (listeners) |held| {
        const addr = try common.resolveHostPort(io, host, port);
        const socket = if (transport == .tcp)
            (try common.bindListener(addr, common.LISTEN_BACKLOG)).socket
        else
            try addr.bind(io, .{ .mode = .dgram });
        held.appendAssumeCapacity(socket);
        report(.ok, "{s} listener available at {f}", .{ @tagName(transport), addr });
    } else if (transport == .tcp) {
        const start = common.nanoTimestamp();
        const stream = try common.connectTcp(io, host, port);
        defer stream.close(io);
        report(.ok, "TCP target {s}:{d} connected in {d:.2} ms", .{ host, port, milliseconds(common.nanoTimestamp() - start) });
    } else {
        const addr = try common.resolveHostPort(io, host, port);
        report(.ok, "UDP target resolves to {f} (delivery untested)", .{addr});
    }
}

fn diagnose(comptime role: Role, io: Io, cfg: *const dispatch.Config(role), doctor: bool) !bool {
    // Probe listener availability as a set, just as normal startup would.
    var held: std.ArrayList(Io.net.Socket) = .empty;
    defer {
        for (held.items) |socket| socket.close(io);
        held.deinit(cfg.allocator);
    }
    if (doctor) try held.ensureTotalCapacity(cfg.allocator, cfg.service_by_id.count() + 1);
    var ok = true;
    if (doctor and role == .server) {
        probe(io, cfg.bind, cfg.port, .tcp, &held) catch |err| {
            report(.fail, "Tunnel listener check failed ({s})", .{@errorName(err)});
            ok = false;
        };
    }
    if (doctor or role == .server) {
        var it = cfg.service_by_id.valueIterator();
        while (it.next()) |entry| {
            const svc = entry.*;
            const listener = svc.reverse == (role == .server);
            if (listener and !doctor) {
                _ = common.resolveHostPort(io, svc.address, svc.port) catch |err| {
                    report(.fail, "Cannot resolve {s} ({s})", .{ svc.name, @errorName(err) });
                    ok = false;
                    continue;
                };
                report(.ok, "Reverse listener {s} resolves", .{svc.name});
                continue;
            }
            probe(io, svc.address, svc.port, svc.transport, if (listener) &held else null) catch |err| {
                report(.fail, "Service {s} check failed ({s})", .{ svc.name, @errorName(err) });
                ok = false;
            };
        }
    }
    if (role == .client) {
        ping(io, cfg) catch |err| {
            report(.fail, "Connection attempt failed ({s})", .{@errorName(err)});
            return false;
        };
    }
    return ok;
}

pub fn main(init: std.process.Init, comptime role: Role) !u8 {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const opts = parse(role, args[1..]) catch |err| {
        std.debug.print("Invalid arguments ({s})\n", .{@errorName(err)});
        usage(role);
        return 1;
    };
    switch (opts.mode) {
        .help => {
            usage(role);
            return 0;
        },
        .version => {
            std.debug.print("{s} {s}\n", .{ name(role), version });
            return 0;
        },
        else => {},
    }
    common.installProcessSignals();
    const path = opts.path orelse if (role == .client) "flooc.toml" else "floos.toml";
    var cfg = dispatch.Config(role).loadFromFile(init.gpa, init.io, path) catch |err| {
        report(.fail, "Cannot load {s} ({s})", .{ path, @errorName(err) });
        return 1;
    };
    defer cfg.deinit();
    apply(role, &cfg, opts) catch |err| {
        report(.fail, "Invalid override ({s})", .{@errorName(err)});
        return 1;
    };
    const cipher = config.canonicalCipher(&cfg);
    if (std.mem.eql(u8, cipher, "none")) {
        report(.warn, "Plaintext mode exposes tokens and traffic", .{});
    } else {
        std.debug.print("[CRYPTO] {s} via {s}\n", .{ cipher, noise.backendName(cipher) });
    }
    if (opts.mode == .check) {
        report(.ok, "Valid {s} configuration ({d} forward, {d} reverse)", .{ name(role), cfg.services.count(), cfg.reverse_services.count() });
        return 0;
    }
    if (opts.mode == .doctor or opts.mode == .ping)
        return if (try diagnose(role, init.io, &cfg, opts.mode == .doctor)) 0 else 1;

    dispatch.Runtime(role).run(init.io, &cfg) catch |err| {
        report(.fail, "{s} stopped ({s})", .{ name(role), @errorName(err) });
        return 1;
    };
    return 0;
}

test "role-specific CLI flags, mode conflicts and port ranges" {
    const opts = try parse(.client, &.{ "-l", "8443", "-r", "[::1]:42", "--ping", "sample.toml" });
    try std.testing.expectEqual(8443, opts.port.?);
    try std.testing.expectEqualStrings("[::1]:42", opts.remote.?);
    try std.testing.expectError(error.InvalidHostPort, parse(.server, &.{ "-p", "0" }));
    try std.testing.expectError(error.ConflictingModes, parse(.server, &.{ "--doctor", "--ping" }));
    try std.testing.expectError(error.UnknownOption, parse(.server, &.{ "-r", "host" }));
    try std.testing.expectError(error.MissingValue, parse(.client, &.{"-x"}));
}
