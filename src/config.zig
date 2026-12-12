const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const common = @import("common.zig");
const tunnel = @import("tunnel.zig");
const protocol = @import("protocol.zig");
const CipherType = @import("noise.zig").CipherType;
const ProxyConfig = @import("proxy.zig").ProxyConfig;

pub const DEFAULT_PSK = "change-me-psk";
pub const DEFAULT_TOKEN = "change-me-token";
pub const DEFAULT_PORT = 8443;
pub const DEFAULT_CIPHER = "aegis128l";
pub const MAX_TUNNELS = 64;

pub const Transport = enum { tcp, udp };

pub const Service = struct {
    name: []const u8,
    id: tunnel.ServiceId,
    address: []const u8,
    port: u16,
    transport: Transport,
    reverse: bool,
    token: []const u8 = "",
    /// Allocated once before starting workers. Streams borrow the immutable
    /// destination list until every worker has joined.
    destinations: []const Io.net.IpAddress = &.{},

    fn deinit(self: *Service, allocator: Allocator) void {
        allocator.free(self.destinations);
        allocator.free(self.name);
        allocator.free(self.address);
        allocator.free(self.token);
    }

    fn parse(allocator: Allocator, name: []const u8, value: []const u8, reverse: bool, role: Role) !Service {
        const endpoint, const suffix = std.mem.cutScalar(u8, value, '/') orelse .{ value, "tcp" };
        const transport = std.meta.stringToEnum(Transport, suffix) orelse return error.InvalidTransport;
        if (reverse and transport != .tcp) return error.ReverseUdpUnsupported;

        // A bare port on the client always uses loopback.
        const parsed: common.HostPort = if (role == .client and std.mem.findScalar(u8, endpoint, ':') == null)
            .{ .host = "127.0.0.1", .port = try common.parsePort(endpoint) }
        else
            common.parseHostPort(endpoint) catch return error.InvalidServiceDefinition;

        const id = try generateServiceId(name);
        const owned_name = try allocator.dupe(u8, name);
        errdefer allocator.free(owned_name);
        return .{
            .id = id,
            .name = owned_name,
            .address = try allocator.dupe(u8, parsed.host),
            .port = parsed.port,
            .transport = transport,
            .reverse = reverse,
        };
    }
};

pub const AdvancedSettings = struct {
    socket_buffer_size: u32 = 4 * 1024 * 1024,
    udp_timeout_seconds: u64 = 60,
    io_batch_bytes: usize = 512 * 1024,
    pin_threads: bool = true,
    tcp_nodelay: bool = true,
    tcp_keepalive: bool = true,
    tcp_keepalive_idle: u32 = 60,
    tcp_keepalive_interval: u32 = 10,
    tcp_keepalive_count: u32 = 3,
    heartbeat_interval_seconds: u32 = 30,
    heartbeat_timeout_seconds: u32 = 40,

    // Client only.
    num_tunnels: usize = 0,
    reconnect_enabled: bool = true,
    reconnect_initial_delay_ms: u64 = 1000,
    reconnect_max_delay_ms: u64 = 30000,
    reconnect_backoff_multiplier: u64 = 2,
    proxy_url: []const u8 = "",

    fn set(self: *AdvancedSettings, allocator: Allocator, key: []const u8, value: []const u8, role: Role) !void {
        if (role == .server and (std.mem.eql(u8, key, "num_tunnels") or
            std.mem.eql(u8, key, "proxy_url") or std.mem.startsWith(u8, key, "reconnect_")))
            return error.ClientOnlySetting;

        inline for (@typeInfo(AdvancedSettings).@"struct".field_names) |field| {
            if (std.mem.eql(u8, key, field)) {
                const T = @FieldType(AdvancedSettings, field);
                @field(self, field) = switch (T) {
                    bool => if (std.mem.eql(u8, value, "true"))
                        true
                    else if (std.mem.eql(u8, value, "false"))
                        false
                    else
                        return error.InvalidConfigValue,
                    []const u8 => try allocator.dupe(u8, value),
                    else => try parseInt(T, value),
                };
                return;
            }
        }
        return error.UnknownSetting;
    }

    fn validate(self: *const AdvancedSettings) !void {
        if (self.io_batch_bytes < 4096 or self.io_batch_bytes > protocol.MAX_DATA_PAYLOAD)
            return error.InvalidBatchSize;
        if (self.heartbeat_interval_seconds == 0 or
            self.heartbeat_timeout_seconds <= self.heartbeat_interval_seconds or
            self.heartbeat_timeout_seconds > std.math.maxInt(u32) / std.time.ms_per_s)
            return error.InvalidHeartbeatConfig;
        if (self.udp_timeout_seconds == 0 or self.udp_timeout_seconds > std.math.maxInt(i64) / std.time.ns_per_s)
            return error.InvalidUdpTimeout;
        for ([_]u32{ self.socket_buffer_size, self.tcp_keepalive_idle, self.tcp_keepalive_interval, self.tcp_keepalive_count }) |n| {
            if (n == 0 or n > std.math.maxInt(c_int)) return error.InvalidSocketOption;
        }
        if (self.num_tunnels > MAX_TUNNELS) return error.InvalidTunnelCount;
        if (self.reconnect_initial_delay_ms == 0 or self.reconnect_backoff_multiplier == 0 or
            self.reconnect_max_delay_ms < self.reconnect_initial_delay_ms or
            self.reconnect_max_delay_ms > std.math.maxInt(u64) / std.time.ns_per_ms)
            return error.InvalidReconnectConfig;
        _ = try ProxyConfig.parse(self.proxy_url);
    }
};

const Role = enum { server, client };
const Section = enum { tunnel, services, reverse_services, advanced };
pub const ServerConfig = Config(.server);
pub const ClientConfig = Config(.client);

/// Both roles speak the same configuration dialect. Keep role-specific keys
/// explicit so a client file cannot silently become a wildcard server listener.
fn Config(comptime role: Role) type {
    return struct {
        const Self = @This();

        allocator: Allocator,
        bind: []const u8,
        port: u16 = DEFAULT_PORT,
        server: []const u8,
        default_service: ?[]const u8 = null,
        cipher: []const u8,
        psk: []const u8,
        token: []const u8,
        services: std.StringHashMap(Service),
        reverse_services: std.StringHashMap(Service),
        service_by_id: std.AutoHashMap(tunnel.ServiceId, *Service),
        advanced: AdvancedSettings = .{},

        pub fn init(allocator: Allocator) !Self {
            const bind = try allocator.dupe(u8, if (role == .server) "0.0.0.0" else "");
            errdefer allocator.free(bind);
            const server = try allocator.dupe(u8, if (role == .client) "localhost:8443" else "");
            errdefer allocator.free(server);
            const cipher = try allocator.dupe(u8, DEFAULT_CIPHER);
            errdefer allocator.free(cipher);
            const psk = try allocator.dupe(u8, DEFAULT_PSK);
            errdefer allocator.free(psk);
            return .{
                .allocator = allocator,
                .bind = bind,
                .server = server,
                .cipher = cipher,
                .psk = psk,
                .token = try allocator.dupe(u8, DEFAULT_TOKEN),
                .services = .init(allocator),
                .reverse_services = .init(allocator),
                .service_by_id = .init(allocator),
            };
        }

        pub fn deinit(self: *Self) void {
            self.service_by_id.deinit();
            for ([_]*std.StringHashMap(Service){ &self.services, &self.reverse_services }) |map| {
                var it = map.valueIterator();
                while (it.next()) |service| service.deinit(self.allocator);
                map.deinit();
            }
            self.allocator.free(self.bind);
            self.allocator.free(self.server);
            if (self.default_service) |name| self.allocator.free(name);
            self.allocator.free(self.cipher);
            self.allocator.free(self.psk);
            self.allocator.free(self.token);
            self.allocator.free(self.advanced.proxy_url);
            self.* = undefined;
        }

        pub fn loadFromFile(allocator: Allocator, io: Io, path: []const u8) !Self {
            const content = try Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(1024 * 1024));
            defer allocator.free(content);
            return parse(allocator, content);
        }

        fn parse(allocator: Allocator, content: []const u8) !Self {
            var cfg = try init(allocator);
            errdefer cfg.deinit();

            // Scalar setting names are disjoint between [tunnel] and [advanced].
            // All keys in this scratch set borrow the input until parse returns.
            var seen = std.StringHashMap(void).init(allocator);
            defer seen.deinit();
            var section: Section = .tunnel;
            var lines = std.mem.splitScalar(u8, content, '\n');
            var line_number: usize = 0;
            while (lines.next()) |line| {
                line_number += 1;
                const trimmed = std.mem.trim(u8, line, " \t\r");
                if (trimmed.len == 0 or trimmed[0] == '#') continue;
                errdefer if (!@import("builtin").is_test) std.debug.print("[CONFIG] Error on line {d}\n", .{line_number});

                if (trimmed[0] == '[') {
                    const name, const tail = std.mem.cutScalar(u8, trimmed[1..], ']') orelse return error.InvalidSection;
                    try checkTail(tail);
                    section = std.meta.stringToEnum(Section, std.mem.trim(u8, name, " \t")) orelse return error.UnknownSection;
                    continue;
                }
                const raw_key, const raw_value = std.mem.cutScalar(u8, trimmed, '=') orelse return error.InvalidAssignment;
                const key = std.mem.trim(u8, raw_key, " \t");
                const value = try extractTomlValue(raw_value);
                switch (section) {
                    .services, .reverse_services => try cfg.setService(key, value, section == .reverse_services),
                    .tunnel, .advanced => {
                        if ((try seen.getOrPut(key)).found_existing) return error.DuplicateSetting;
                        if (section == .advanced) {
                            try cfg.advanced.set(allocator, key, value, role);
                        } else {
                            try cfg.setTunnel(key, value);
                        }
                    },
                }
            }

            try cfg.validate();
            // Hash map growth relocates values. Publish pointers only after both
            // service maps are complete and will no longer change capacity.
            for ([_]*std.StringHashMap(Service){ &cfg.services, &cfg.reverse_services }) |map| {
                var it = map.valueIterator();
                while (it.next()) |service| {
                    const entry = try cfg.service_by_id.getOrPut(service.id);
                    if (entry.found_existing) return error.ServiceIdCollision;
                    entry.value_ptr.* = service;
                }
            }
            return cfg;
        }

        fn setTunnel(self: *Self, key: []const u8, value: []const u8) !void {
            if (role == .server and std.mem.eql(u8, key, "port")) {
                self.port = try common.parsePort(value);
                return;
            }
            if (role == .client and std.mem.eql(u8, key, "default_service")) {
                const copy = try self.allocator.dupe(u8, value);
                if (self.default_service) |old| self.allocator.free(old);
                self.default_service = copy;
                return;
            }
            inline for (.{ "cipher", "psk", "token", if (role == .server) "bind" else "server" }) |field| {
                if (std.mem.eql(u8, key, field)) {
                    const copy = try self.allocator.dupe(u8, value);
                    self.allocator.free(@field(self, field));
                    @field(self, field) = copy;
                    return;
                }
            }
            return error.UnknownSetting;
        }

        fn setService(self: *Self, key: []const u8, value: []const u8, reverse: bool) !void {
            const services = if (reverse) &self.reverse_services else &self.services;
            if (std.mem.cutScalar(u8, key, '.')) |property| {
                const name, const field = property;
                if (!std.mem.eql(u8, field, "token")) return error.UnknownServiceProperty;
                if (reverse) return error.ReverseTokenUnsupported;
                const service = services.getPtr(name) orelse return error.UnknownService;
                if (service.token.len > 0) return error.DuplicateSetting;
                if (value.len == 0) return error.MissingToken;
                service.token = try self.allocator.dupe(u8, value);
                return;
            }
            if (key.len == 0) return error.InvalidServiceName;
            for (key) |b| {
                if (!std.ascii.isAlphanumeric(b) and b != '_' and b != '-') return error.InvalidServiceName;
            }
            if (self.services.contains(key) or self.reverse_services.contains(key)) return error.DuplicateService;

            var service = try Service.parse(self.allocator, key, value, reverse, role);
            errdefer service.deinit(self.allocator);
            if (role == .client and !reverse and self.default_service == null)
                self.default_service = try self.allocator.dupe(u8, key);
            try services.putNoClobber(service.name, service);
        }

        pub fn validate(self: *const Self) !void {
            if (role == .server) {
                if (self.port == 0) return error.InvalidPort;
                try common.validateHost(self.bind);
            } else {
                _ = common.parseHostPort(self.server) catch return error.InvalidServerAddress;
                if (self.default_service) |name| {
                    if (!self.services.contains(name)) return error.InvalidDefaultService;
                }
            }
            _ = canonicalizeCipher(self.cipher) orelse return error.InvalidCipher;
            if (self.services.count() == 0 and self.reverse_services.count() == 0)
                return error.NoServicesConfigured;
            try self.advanced.validate();
            try validateSecurity(self);
        }

        pub fn getServiceById(self: *const Self, id: tunnel.ServiceId) ?*const Service {
            return self.service_by_id.get(id);
        }

        pub fn getServiceByName(self: *const Self, name: []const u8) ?*const Service {
            return self.services.getPtr(name);
        }

        pub fn getServerHost(self: *const Self) ![]const u8 {
            return (try common.parseHostPort(self.server)).host;
        }

        pub fn getServerPort(self: *const Self) !u16 {
            return (try common.parseHostPort(self.server)).port;
        }
    };
}

fn parseInt(comptime T: type, value: []const u8) !T {
    return std.fmt.parseInt(T, value, 10) catch error.InvalidConfigValue;
}

fn checkTail(tail: []const u8) !void {
    const rest = std.mem.trimStart(u8, tail, " \t");
    if (rest.len != 0 and rest[0] != '#') return error.UnexpectedTrailingText;
}

/// Floo accepts single-line literal strings. A quoted secret may contain '#'
/// or '='. Reject malformed quotes instead of silently changing the secret.
fn extractTomlValue(raw: []const u8) ![]const u8 {
    const value = std.mem.trimStart(u8, raw, " \t");
    if (value.len == 0) return error.MissingValue;
    if (value[0] == '"' or value[0] == '\'') {
        const str, const tail = std.mem.cutScalar(u8, value[1..], value[0]) orelse return error.UnterminatedString;
        try checkTail(tail);
        return str;
    }
    const end = std.mem.findScalar(u8, value, '#') orelse value.len;
    const bare = std.mem.trimEnd(u8, value[0..end], " \t");
    if (bare.len == 0) return error.MissingValue;
    if (std.mem.findAny(u8, bare, "\"'") != null) return error.InvalidConfigValue;
    return bare;
}

fn canonicalizeCipher(value: []const u8) ?[]const u8 {
    if (std.ascii.eqlIgnoreCase(value, "none")) return "none";
    if (std.ascii.eqlIgnoreCase(value, "chachapoly")) return "chacha20poly1305";
    if (std.ascii.eqlIgnoreCase(value, "aesgcm")) return "aes256gcm";
    inline for (@typeInfo(CipherType).@"enum".field_names) |name| {
        if (std.ascii.eqlIgnoreCase(value, name)) return name;
    }
    return null;
}

pub fn canonicalCipher(config: anytype) []const u8 {
    return canonicalizeCipher(config.cipher) orelse config.cipher;
}

/// Wire v2 uses the first four BLAKE3 bytes, little-endian. Truncation can
/// collide, so the final index checks every ID across both service directions.
fn generateServiceId(name: []const u8) !tunnel.ServiceId {
    var hash: [32]u8 = undefined;
    std.crypto.hash.Blake3.hash(name, &hash, .{});
    const id = std.mem.readInt(u32, hash[0..4], .little);
    if (id == 0) return error.InvalidServiceId;
    return id;
}

fn isPlaceholderCredential(value: []const u8) bool {
    inline for (.{ "replace_", "replace-", "your_generated", "your-generated", "paste_" }) |prefix| {
        if (std.ascii.startsWithIgnoreCase(value, prefix)) return true;
    }
    inline for (.{ DEFAULT_PSK, DEFAULT_TOKEN, "replace", "changeme", "change-me" }) |placeholder| {
        if (std.ascii.eqlIgnoreCase(value, placeholder)) return true;
    }
    return false;
}

/// A typo check only. Character diversity cannot prove a secret is random.
fn isLowEntropyCredential(value: []const u8) bool {
    var seen: [256]bool = @splat(false);
    var distinct: usize = 0;
    for (value) |b| {
        if (seen[b]) continue;
        seen[b] = true;
        distinct += 1;
        if (distinct >= 8) return false;
    }
    return true;
}

fn validateCredential(value: []const u8, comptime kind: enum { psk, token }) !void {
    if (value.len == 0) return if (kind == .psk) error.MissingPsk else error.MissingToken;
    if (isPlaceholderCredential(value)) return error.DefaultCredentials;
    if (value.len < 16 or isLowEntropyCredential(value)) return if (kind == .psk) error.WeakPSK else error.WeakToken;
    if (kind == .token and value.len > tunnel.MAX_TOKEN_SIZE) return error.TokenTooLong;
}

fn validateSecurity(cfg: anytype) !void {
    // The PSK is also the basis of the proof in plaintext mode.
    try validateCredential(cfg.psk, .psk);
    if (cfg.token.len > 0) try validateCredential(cfg.token, .token);
    var it = cfg.services.valueIterator();
    while (it.next()) |service| {
        if (service.token.len > 0) {
            try validateCredential(service.token, .token);
        } else if (cfg.token.len == 0) return error.MissingToken;
    }
    if (cfg.reverse_services.count() > 0 and cfg.token.len == 0) return error.MissingToken;
}

// Tests

test "parse simplified server config" {
    const allocator = std.testing.allocator;
    const content =
        \\[tunnel]
        \\port = 8443
        \\psk = "my-secret-key-123456"
        \\token = "my-auth-token-1234"
        \\
        \\[services]
        \\web = "localhost:8080"
        \\database = "localhost:5432/tcp"
        \\dns = "localhost:53/udp"
    ;

    var config = try ServerConfig.parse(allocator, content);
    defer config.deinit();

    try std.testing.expectEqual(@as(u16, 8443), config.port);
    try std.testing.expectEqualStrings("my-secret-key-123456", config.psk);
    try std.testing.expect(config.services.contains("web"));
    try std.testing.expect(config.services.contains("database"));
    try std.testing.expect(config.services.contains("dns"));

    const web = config.services.get("web").?;
    try std.testing.expectEqual(@as(u16, 8080), web.port);
    try std.testing.expectEqualStrings("localhost", web.address);
}

test "parse simplified client config" {
    const allocator = std.testing.allocator;
    const content =
        \\[tunnel]
        \\server = "example.com:8443"
        \\psk = "my-secret-key-123456"
        \\token = "my-auth-token-1234"
        \\
        \\[services]
        \\web = 8080
        \\database = "127.0.0.1:5432"
    ;

    var config = try ClientConfig.parse(allocator, content);
    defer config.deinit();

    try std.testing.expectEqualStrings("example.com:8443", config.server);
    try std.testing.expectEqualStrings("my-secret-key-123456", config.psk);
    try std.testing.expect(config.services.contains("web"));
    try std.testing.expect(config.services.contains("database"));

    const web = config.services.get("web").?;
    try std.testing.expectEqual(@as(u16, 8080), web.port);
    try std.testing.expectEqualStrings("127.0.0.1", web.address);
}

test "service ID generation is consistent" {
    const id1 = try generateServiceId("web");
    const id2 = try generateServiceId("web");
    const id3 = try generateServiceId("database");

    try std.testing.expectEqual(id1, id2);
    try std.testing.expect(id1 != id3);
    try std.testing.expect(id1 > 0);
    try std.testing.expect(id3 > 0);
}

test "index rejects truncated BLAKE3 collisions across service directions" {
    const digest: u32 = 0xdddf7c0b;
    try std.testing.expectEqual(digest, try generateServiceId("service_30756"));
    try std.testing.expectEqual(digest, try generateServiceId("service_43951"));
    try std.testing.expectError(error.ServiceIdCollision, ServerConfig.parse(std.testing.allocator, sample_tunnel ++
        \\[services]
        \\service_30756 = 'localhost:8080'
        \\[reverse_services]
        \\service_43951 = 'localhost:8000'
    ));
}

test "service definition parses bracketed IPv6" {
    const allocator = std.testing.allocator;
    var service = try Service.parse(allocator, "v6", "[::1]:8080", false, .server);
    defer service.deinit(allocator);
    try std.testing.expectEqualStrings("::1", service.address);
    try std.testing.expectEqual(@as(u16, 8080), service.port);
}

test "getServiceById covers reverse_services" {
    const allocator = std.testing.allocator;
    const content =
        \\[tunnel]
        \\port = 8443
        \\psk = "my-secret-key-123456"
        \\token = "my-auth-token-1234"
        \\
        \\[reverse_services]
        \\media = "0.0.0.0:8096"
    ;
    var cfg = try ServerConfig.parse(allocator, content);
    defer cfg.deinit();
    const media = cfg.reverse_services.get("media").?;
    try std.testing.expect(cfg.getServiceById(media.id) != null);
    try std.testing.expectEqualStrings("media", cfg.getServiceById(media.id).?.name);
}

test "canonicalize cipher names is case-insensitive" {
    try std.testing.expectEqualStrings("aes256gcm", canonicalizeCipher("AES256GCM").?);
    try std.testing.expectEqualStrings("aegis128l", canonicalizeCipher("AeGiS128L").?);
    try std.testing.expectEqualStrings("chacha20poly1305", canonicalizeCipher("ChaChaPoly").?);
    try std.testing.expectEqualStrings("none", canonicalizeCipher("NONE").?);
}

test "validateSecurity rejects default PSK" {
    var cfg = try ServerConfig.init(std.testing.allocator);
    defer cfg.deinit();
    try std.testing.expectError(error.DefaultCredentials, validateSecurity(&cfg));
}

test "isPlaceholderCredential prefix matching" {
    try std.testing.expect(isPlaceholderCredential("REPLACE_WITH_ANYTHING"));
    try std.testing.expect(isPlaceholderCredential("REPLACE_ME"));
    try std.testing.expect(isPlaceholderCredential("replace_me"));
    try std.testing.expect(isPlaceholderCredential("YOUR_GENERATED_PSK_HERE"));
    try std.testing.expect(isPlaceholderCredential("changeme"));
    try std.testing.expect(!isPlaceholderCredential(""));
    try std.testing.expect(!isPlaceholderCredential("a-real-strong-secret-from-openssl"));
    try std.testing.expect(!isPlaceholderCredential("REPLACEMENT-PARTS")); // doesn't start with REPLACE_ or REPLACE-
}

test "isLowEntropyCredential catches obvious low-entropy strings" {
    try std.testing.expect(isLowEntropyCredential("AAAAAAAAAAAAAAAA")); // 1 distinct
    try std.testing.expect(isLowEntropyCredential("abababababababab")); // 2 distinct
    try std.testing.expect(isLowEntropyCredential("0000000011111111")); // 2 distinct
    try std.testing.expect(isLowEntropyCredential("aaaabbbbccccdddd")); // 4 distinct, 16 chars
    // Strings with 8+ distinct bytes — accept (this is the floor; we don't
    // try to catch all weak passphrases, just fat-finger inputs).
    try std.testing.expect(!isLowEntropyCredential("abcdefgh01234567")); // 16 distinct
    try std.testing.expect(!isLowEntropyCredential("a1b2c3d4e5f6g7h8")); // 16 distinct
}

test "validateHeartbeat rejects interval 0 and timeout <= interval" {
    var ok = AdvancedSettings{};
    try ok.validate();

    var zero = AdvancedSettings{};
    zero.heartbeat_interval_seconds = 0;
    try std.testing.expectError(error.InvalidHeartbeatConfig, zero.validate());

    var inverted = AdvancedSettings{};
    inverted.heartbeat_interval_seconds = 40;
    inverted.heartbeat_timeout_seconds = 30;
    try std.testing.expectError(error.InvalidHeartbeatConfig, inverted.validate());

    var equal = AdvancedSettings{};
    equal.heartbeat_interval_seconds = 30;
    equal.heartbeat_timeout_seconds = 30;
    try std.testing.expectError(error.InvalidHeartbeatConfig, equal.validate());
}

const sample_tunnel =
    \\psk = "my-secret-key#123456" # quoted hash
    \\token = "my-auth-token-1234"
    \\
;

const sample_config = sample_tunnel ++
    \\[services] # section comments
    \\web = "localhost:8080"
    \\
;

test "quoted credentials preserve comments, spaces, equals and padding" {
    try std.testing.expectEqualStrings("abc#def", try extractTomlValue("\"abc#def\" # ignored"));
    try std.testing.expectEqualStrings(" a=b== # ", try extractTomlValue("' a=b== # '"));
    try std.testing.expectEqualStrings("plain", try extractTomlValue(" plain # comment"));
    try std.testing.expectError(error.UnterminatedString, extractTomlValue("\"ab"));
    try std.testing.expectError(error.UnexpectedTrailingText, extractTomlValue("\"ab\" c"));
    try std.testing.expectError(error.MissingValue, extractTomlValue(" # no value"));
    var cfg = try ClientConfig.parse(std.testing.allocator, sample_config);
    defer cfg.deinit();
    try std.testing.expectEqualStrings("my-secret-key#123456", cfg.psk);
}

test "a typo must not silently expose a service or use a default token" {
    const gpa = std.testing.allocator;
    try std.testing.expectError(error.UnknownSection, ServerConfig.parse(gpa, sample_config ++ "[unrecognized]\nother = 'host:80'"));
    try std.testing.expectError(error.UnknownSetting, ClientConfig.parse(gpa, sample_config ++ "[advanced]\nproxy_ur = 'proxy'"));
    try std.testing.expectError(error.ClientOnlySetting, ServerConfig.parse(gpa, sample_config ++ "[advanced]\nnum_tunnels = 1"));
    try std.testing.expectError(error.UnknownService, ClientConfig.parse(gpa, sample_config ++ "other.token = 'invalid'"));
    try std.testing.expectError(error.UnknownServiceProperty, ServerConfig.parse(gpa, sample_config ++ "web.token1 = 'invalid'"));
    try std.testing.expectError(error.InvalidTransport, ServerConfig.parse(gpa, sample_config ++ "dns = 'host:53/udq'"));
    try std.testing.expectError(error.ReverseUdpUnsupported, ServerConfig.parse(gpa, sample_config ++ "[reverse_services]\ndns = 'host:53/udp'"));
    try std.testing.expectError(error.ReverseTokenUnsupported, ServerConfig.parse(gpa, sample_config ++ "[reverse_services]\nadmin = 'host:22'\nadmin.token = 'unused'"));
    try std.testing.expectError(error.InvalidServerAddress, ClientConfig.parse(gpa, "server = 'host:0'\n" ++ sample_config));
    try std.testing.expectError(error.InvalidConfigValue, ClientConfig.parse(gpa, sample_config ++ "[advanced]\npin_threads = on"));
    try std.testing.expectError(error.InvalidConfigValue, ServerConfig.parse(gpa, sample_config ++ "[advanced]\nsocket_buffer_size = 8MB"));
    try std.testing.expectError(error.InvalidProxyUrl, ClientConfig.parse(gpa, sample_config ++ "[advanced]\nproxy_url = 'http://proxy'"));
    try std.testing.expectError(error.NoServicesConfigured, ClientConfig.parse(gpa, sample_tunnel));
}

test "duplicate scalar, service names and token overrides are rejected" {
    const gpa = std.testing.allocator;
    try std.testing.expectError(error.DuplicateSetting, ServerConfig.parse(gpa, sample_tunnel ++ "[tunnel]\npsk = 'duplicate'"));
    try std.testing.expectError(error.DuplicateSetting, ClientConfig.parse(gpa, sample_config ++ "[advanced]\nproxy_url = ''\nproxy_url = ''"));
    try std.testing.expectError(error.DuplicateService, ClientConfig.parse(gpa, sample_config ++ "web = 8000"));
    try std.testing.expectError(error.DuplicateService, ServerConfig.parse(gpa, sample_config ++ "[reverse_services]\nweb = 'localhost:8081'"));
    try std.testing.expectError(error.DuplicateSetting, ClientConfig.parse(gpa, sample_config ++ "web.token = 'first'\nweb.token = 'second'"));
}

test "credential validation covers plaintext mode, service overrides and CONNECT capacity" {
    const gpa = std.testing.allocator;
    try std.testing.expectError(error.DefaultCredentials, validateCredential("REPLACE_WITH_OPENSSL_RAND_BASE64_32_OUTPUT", .psk));
    try std.testing.expectError(error.DefaultCredentials, validateCredential("REPLACE_ME", .token));
    try std.testing.expectError(error.WeakPSK, validateCredential("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", .psk));
    try std.testing.expectError(error.WeakPSK, ClientConfig.parse(gpa, "cipher='none'\npsk='short'\ntoken='my-auth-token-1234'\n[services]\nweb=80"));
    try std.testing.expectError(error.WeakToken, validateCredential("short", .token));
    try std.testing.expectError(error.WeakToken, ServerConfig.parse(gpa, sample_config ++ "web.token='aaaaaaaaaaaaaaaa'"));
    try std.testing.expectError(error.DefaultCredentials, ClientConfig.parse(gpa, sample_config ++ "web.token='REPLACE_TOKEN_HERE'"));
    try std.testing.expectError(error.MissingToken, ClientConfig.parse(gpa, sample_config ++ "web.token=''"));
    var token: [tunnel.MAX_TOKEN_SIZE + 1]u8 = @splat('x');
    @memcpy(token[0..8], "abcdefgh");
    try validateCredential(token[0..tunnel.MAX_TOKEN_SIZE], .token);
    try std.testing.expectError(error.TokenTooLong, validateCredential(&token, .token));
}

test "advanced values must fit downstream conversions" {
    try std.testing.expectError(error.InvalidHeartbeatConfig, (AdvancedSettings{ .heartbeat_timeout_seconds = std.math.maxInt(u32) }).validate());
    try std.testing.expectError(error.InvalidSocketOption, (AdvancedSettings{ .socket_buffer_size = std.math.maxInt(u32) }).validate());
    try std.testing.expectError(error.InvalidUdpTimeout, (AdvancedSettings{ .udp_timeout_seconds = std.math.maxInt(u64) }).validate());
    try std.testing.expectError(error.InvalidReconnectConfig, (AdvancedSettings{ .reconnect_max_delay_ms = std.math.maxInt(u64) }).validate());
    try std.testing.expectError(error.InvalidReconnectConfig, (AdvancedSettings{ .reconnect_backoff_multiplier = 0 }).validate());
    try std.testing.expectError(error.InvalidTunnelCount, (AdvancedSettings{ .num_tunnels = MAX_TUNNELS + 1 }).validate());
    try std.testing.expectError(error.InvalidBatchSize, (AdvancedSettings{ .io_batch_bytes = protocol.MAX_DATA_PAYLOAD + 1 }).validate());
    try std.testing.expectError(error.InvalidBatchSize, (AdvancedSettings{ .io_batch_bytes = 4095 }).validate());
    try (AdvancedSettings{ .io_batch_bytes = protocol.MAX_DATA_PAYLOAD, .num_tunnels = MAX_TUNNELS }).validate();
}

fn parseWithAllocator(allocator: Allocator) !void {
    var cfg = try ClientConfig.parse(allocator, sample_config ++
        \\web.token = 'another-secret-token'
        \\[reverse_services]
        \\db = '127.0.0.1:5432'
        \\[advanced]
        \\proxy_url = 'socks5://user:pass@localhost:1080'
        \\num_tunnels = 1
    );
    defer cfg.deinit();
    const web = cfg.getServiceById(try generateServiceId("web")).?;
    const db = cfg.getServiceById(try generateServiceId("db")).?;
    try std.testing.expect(!web.reverse and db.reverse);
    try std.testing.expectEqualStrings("another-secret-token", web.token);
}

test "every config allocation failure rolls back owned strings and maps" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, parseWithAllocator, .{});
}
