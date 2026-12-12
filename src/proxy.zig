const std = @import("std");
const Io = std.Io;
const posix = std.posix;
const common = @import("common.zig");

pub const ProxyType = enum { none, socks5, http };

/// A view into the immutable client config. No allocation on reconnect.
pub const ProxyConfig = struct {
    proxy_type: ProxyType = .none,
    host: []const u8 = "",
    port: u16 = 0,
    username: []const u8 = "",
    password: []const u8 = "",

    pub fn parse(url: []const u8) !ProxyConfig {
        if (url.len == 0) return .{};
        const scheme, const authority = std.mem.cut(u8, url, "://") orelse return error.InvalidProxyUrl;
        if (std.mem.eql(u8, scheme, "https")) return error.HttpsProxyUnsupported;
        const kind = std.meta.stringToEnum(ProxyType, scheme) orelse return error.InvalidProxyUrl;
        if (kind == .none or std.mem.findAny(u8, authority, "\r\n\x00") != null)
            return error.InvalidProxyUrl;

        var cfg = ProxyConfig{ .proxy_type = kind };
        var endpoint = authority;
        if (std.mem.cutScalar(u8, authority, '@')) |auth| {
            endpoint = auth[1];
            cfg.username, cfg.password = std.mem.cutScalar(u8, auth[0], ':') orelse .{ auth[0], "" };
            if (cfg.username.len == 0) return error.InvalidProxyUrl;
            if (kind == .socks5) {
                if (cfg.password.len == 0) return error.Socks5PasswordRequired;
                if (cfg.username.len > 255 or cfg.password.len > 255) return error.Socks5AuthTooLong;
            } else if (cfg.username.len + 1 + cfg.password.len > max_http_credentials) {
                return error.ProxyCredentialsTooLong;
            }
        }
        const parsed = common.parseHostPort(endpoint) catch return error.InvalidProxyUrl;
        cfg.host = parsed.host;
        cfg.port = parsed.port;
        return cfg;
    }
};

pub fn connectWithProxy(
    io: Io,
    proxy_config: ?ProxyConfig,
    target_host: []const u8,
    target_port: u16,
) !Io.net.Stream {
    const proxy = proxy_config orelse ProxyConfig{};
    if (proxy.proxy_type == .none) return common.connectTcp(io, target_host, target_port);

    try common.validateHost(target_host);
    if (target_port == 0) return error.InvalidPort;
    const stream = try common.connectTcp(io, proxy.host, proxy.port);
    errdefer stream.close(io);
    try common.setNonblocking(stream.socket.handle, true);
    const handshake = Handshake.init(stream.socket.handle);
    switch (proxy.proxy_type) {
        .socks5 => try handshake.socks5(proxy, target_host, target_port),
        .http => try handshake.http(proxy, target_host, target_port),
        .none => unreachable,
    }
    try common.setNonblocking(stream.socket.handle, false);
    return stream;
}

const max_http_credentials = 512;

/// One monotonic deadline for the entire negotiation, even with a peer
/// trickling one byte at a time. The socket is nonblocking during this phase.
/// Never read beyond the proxy's final response.
const Handshake = struct {
    fd: posix.fd_t,
    deadline_ms: i64,

    fn init(fd: posix.fd_t) Handshake {
        return .{ .fd = fd, .deadline_ms = common.milliTimestamp() + 30 * std.time.ms_per_s };
    }

    fn wait(self: Handshake, events: i16) !void {
        var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = events, .revents = 0 }};
        while (true) {
            const left = self.deadline_ms - common.milliTimestamp();
            if (left <= 0) return error.ProxyTimeout;
            if (common.signals.shutdown.load(.acquire)) return error.Canceled;
            if (try posix.poll(&fds, @intCast(@min(500, left))) > 0) return;
        }
    }

    fn send(self: Handshake, data: []const u8) !void {
        var sent: usize = 0;
        while (sent < data.len) {
            try self.wait(posix.POLL.OUT);
            const n = std.c.send(self.fd, data[sent..].ptr, data.len - sent, posix.MSG.NOSIGNAL);
            if (n < 0) switch (posix.errno(n)) {
                .INTR, .AGAIN => continue,
                else => return error.ProxyWriteFailed,
            };
            if (n == 0) return error.ProxyConnectionClosed;
            sent += @intCast(n);
        }
    }

    fn receive(self: Handshake, buffer: []u8, flags: c_int) !usize {
        while (true) {
            try self.wait(posix.POLL.IN);
            const n = std.c.recv(self.fd, buffer.ptr, buffer.len, flags);
            if (n < 0) switch (posix.errno(n)) {
                .INTR, .AGAIN => continue,
                else => return error.ProxyReadFailed,
            };
            if (n == 0) return error.ProxyConnectionClosed;
            return @intCast(n);
        }
    }

    fn readExact(self: Handshake, buffer: []u8) !void {
        var count: usize = 0;
        while (count < buffer.len) count += try self.receive(buffer[count..], 0);
    }

    fn socks5(self: Handshake, proxy: ProxyConfig, host: []const u8, port: u16) !void {
        const has_auth = proxy.username.len != 0;
        // Offer only the configured authentication method.
        const method: u8 = if (has_auth) 2 else 0;
        try self.send(&.{ 5, 1, method });
        var response: [2]u8 = undefined;
        try self.readExact(&response);
        if (response[0] != 5) return error.InvalidSocks5Response;
        if (response[1] == 0xff) return error.Socks5NoAcceptableAuth;
        if (response[1] != method) return error.Socks5UnsupportedAuth;

        if (has_auth) {
            var auth_buf: [513]u8 = undefined;
            var auth = Io.Writer.fixed(&auth_buf);
            try auth.writeByte(1);
            try writeCounted(&auth, proxy.username);
            try writeCounted(&auth, proxy.password);
            try self.send(auth.buffered());
            try self.readExact(&response);
            if (response[0] != 1 or response[1] != 0) return error.Socks5AuthFailed;
        }

        // SOCKS v5 CONNECT. A domain may occupy 255 bytes plus its length.
        var req_buf: [262]u8 = undefined;
        var request = Io.Writer.fixed(&req_buf);
        try request.writeAll(&.{ 5, 1, 0 });
        if (Io.net.IpAddress.parse(host, 0)) |ip| {
            switch (ip) {
                .ip4 => |addr| {
                    try request.writeByte(1);
                    try request.writeAll(&addr.bytes);
                },
                .ip6 => |addr| {
                    try request.writeByte(4);
                    try request.writeAll(&addr.bytes);
                },
            }
        } else |_| {
            try request.writeByte(3);
            try writeCounted(&request, host);
        }
        try request.writeInt(u16, port, .big);
        try self.send(request.buffered());

        var header: [4]u8 = undefined;
        try self.readExact(&header);
        if (header[0] != 5 or header[2] != 0) return error.InvalidSocks5Response;
        if (header[1] != 0) return switch (header[1]) {
            1 => error.Socks5GeneralFailure,
            2 => error.Socks5ConnectionNotAllowed,
            3 => error.Socks5NetworkUnreachable,
            4 => error.Socks5HostUnreachable,
            5 => error.Socks5ConnectionRefused,
            6 => error.Socks5TtlExpired,
            7 => error.Socks5CommandNotSupported,
            8 => error.Socks5AddressTypeNotSupported,
            else => error.Socks5UnknownError,
        };
        const addr_len: usize = switch (header[3]) {
            1 => 4,
            4 => 16,
            3 => blk: {
                var len: [1]u8 = undefined;
                try self.readExact(&len);
                if (len[0] == 0) return error.InvalidSocks5Response;
                break :blk len[0];
            },
            else => return error.InvalidSocks5Response,
        };
        var bound: [255 + 2]u8 = undefined;
        try self.readExact(bound[0 .. addr_len + 2]);
    }

    fn writeCounted(w: *Io.Writer, value: []const u8) !void {
        if (value.len == 0 or value.len > 255) return error.InvalidSocks5Field;
        try w.writeByte(@intCast(value.len));
        try w.writeAll(value);
    }

    fn http(self: Handshake, proxy: ProxyConfig, host: []const u8, port: u16) !void {
        var authority_buf: [264]u8 = undefined;
        const authority = if (std.mem.findScalar(u8, host, ':') != null)
            try std.fmt.bufPrint(&authority_buf, "[{s}]:{d}", .{ host, port })
        else
            try std.fmt.bufPrint(&authority_buf, "{s}:{d}", .{ host, port });

        var buf: [2048]u8 = undefined;
        var request = Io.Writer.fixed(&buf);
        try request.print("CONNECT {s} HTTP/1.1\r\nHost: {s}\r\n", .{ authority, authority });
        if (proxy.username.len != 0) {
            var raw: [max_http_credentials]u8 = undefined;
            const credentials = try std.fmt.bufPrint(&raw, "{s}:{s}", .{ proxy.username, proxy.password });
            const encoder = std.base64.standard.Encoder;
            var encoded: [encoder.calcSize(raw.len)]u8 = undefined;
            try request.print("Proxy-Authorization: Basic {s}\r\n", .{encoder.encode(&encoded, credentials)});
        }
        try request.writeAll("\r\n");
        try self.send(request.buffered());

        var response: [16 * 1024]u8 = undefined;
        try self.readHttpResponse(&response);
    }

    fn readHttpResponse(self: Handshake, response: []u8) !void {
        // Peek in chunks to avoid both per-byte syscalls and losing bytes
        // coalesced with the HTTP terminator. Rescan only a 3-byte overlap.
        var used: usize = 0;
        while (used < response.len) {
            const n = try self.receive(response[used..], posix.MSG.PEEK);
            const end = std.mem.findPos(u8, response[0 .. used + n], used -| 3, "\r\n\r\n");
            const next = if (end) |i| i + 4 else used + n;
            try self.readExact(response[used..next]);
            used = next;
            if (end != null) return checkHttpStatus(response[0..used]);
        }
        return error.ProxyHeadersTooLarge;
    }
};

fn checkHttpStatus(response: []const u8) !void {
    const line, _ = std.mem.cut(u8, response, "\r\n") orelse return error.InvalidHttpResponse;
    if (line.len < 12 or
        !(std.mem.startsWith(u8, line, "HTTP/1.0 ") or std.mem.startsWith(u8, line, "HTTP/1.1 ")) or
        (line.len > 12 and line[12] != ' ')) return error.InvalidHttpResponse;
    for (line[9..12]) |b| if (!std.ascii.isDigit(b)) return error.InvalidHttpResponse;
    const status = try std.fmt.parseInt(u16, line[9..12], 10);
    return switch (status) {
        200...299 => {},
        407 => error.HttpProxyAuthRequired,
        403 => error.HttpProxyForbidden,
        502, 503 => error.HttpProxyUnavailable,
        else => error.HttpProxyError,
    };
}

// Tests
test "parse socks5 proxy url without auth" {
    const config = try ProxyConfig.parse("socks5://127.0.0.1:1080");

    try std.testing.expectEqual(ProxyType.socks5, config.proxy_type);
    try std.testing.expectEqualStrings("127.0.0.1", config.host);
    try std.testing.expectEqual(@as(u16, 1080), config.port);
    try std.testing.expectEqual(@as(usize, 0), config.username.len);
}

test "parse socks5 proxy url with auth" {
    const config = try ProxyConfig.parse("socks5://user:pass@proxy.example.com:1080");

    try std.testing.expectEqual(ProxyType.socks5, config.proxy_type);
    try std.testing.expectEqualStrings("proxy.example.com", config.host);
    try std.testing.expectEqual(@as(u16, 1080), config.port);
    try std.testing.expectEqualStrings("user", config.username);
    try std.testing.expectEqualStrings("pass", config.password);
}

test "parse http proxy url" {
    const config = try ProxyConfig.parse("http://proxy.corp.com:8080");

    try std.testing.expectEqual(ProxyType.http, config.proxy_type);
    try std.testing.expectEqualStrings("proxy.corp.com", config.host);
    try std.testing.expectEqual(@as(u16, 8080), config.port);
}

test "parse empty proxy url" {
    const config = try ProxyConfig.parse("");

    try std.testing.expectEqual(ProxyType.none, config.proxy_type);
}

test "parse bracketed IPv6 proxy url" {
    const config = try ProxyConfig.parse("socks5://[::1]:1080");
    try std.testing.expectEqual(ProxyType.socks5, config.proxy_type);
    try std.testing.expectEqualStrings("::1", config.host);
    try std.testing.expectEqual(@as(u16, 1080), config.port);
}

test "parse bracketed IPv6 proxy url with auth" {
    const config = try ProxyConfig.parse("http://user:pw@[2001:db8::1]:8080");
    try std.testing.expectEqual(ProxyType.http, config.proxy_type);
    try std.testing.expectEqualStrings("2001:db8::1", config.host);
    try std.testing.expectEqual(@as(u16, 8080), config.port);
    try std.testing.expectEqualStrings("user", config.username);
    try std.testing.expectEqualStrings("pw", config.password);
}

test "reject unbracketed IPv6 proxy url (ambiguous)" {
    try std.testing.expectError(
        error.InvalidProxyUrl,
        ProxyConfig.parse("socks5://::1:1080"),
    );
}

test "reject malformed bracketed proxy url" {
    // Missing closing bracket
    try std.testing.expectError(
        error.InvalidProxyUrl,
        ProxyConfig.parse("socks5://[::1:1080"),
    );
    // Missing port after bracket
    try std.testing.expectError(
        error.InvalidProxyUrl,
        ProxyConfig.parse("socks5://[::1]"),
    );
}

test "reject https proxy urls" {
    try std.testing.expectError(
        error.HttpsProxyUnsupported,
        ProxyConfig.parse("https://proxy.example.com:443"),
    );
    try std.testing.expectError(
        error.HttpsProxyUnsupported,
        ProxyConfig.parse("https://127.0.0.1:8080"),
    );
}

test "proxy credentials and endpoint validation" {
    const long: [256]u8 = @splat('u');
    try std.testing.expectError(error.Socks5AuthTooLong, ProxyConfig.parse("socks5://" ++ long ++ ":pw@localhost:1080"));
    try std.testing.expectError(error.Socks5AuthTooLong, ProxyConfig.parse("socks5://user:" ++ long ++ "@localhost:1080"));
    try std.testing.expectError(error.ProxyCredentialsTooLong, ProxyConfig.parse("http://" ++ long ++ ":" ++ long ++ "@localhost:1080"));
    try std.testing.expectError(error.InvalidProxyUrl, ProxyConfig.parse("socks5://:pass@localhost:1080"));
    try std.testing.expectError(error.Socks5PasswordRequired, ProxyConfig.parse("socks5://user@localhost:1080"));
    try std.testing.expectError(error.InvalidProxyUrl, ProxyConfig.parse("http://a\rb:1080"));
    try std.testing.expectError(error.InvalidProxyUrl, ProxyConfig.parse("http://localhost:0"));
    try std.testing.expectError(error.InvalidProxyUrl, ProxyConfig.parse("none://localhost:1080"));
}

test "strict CONNECT response status" {
    try checkHttpStatus("HTTP/1.0 200 OK\r\n\r\n");
    try checkHttpStatus("HTTP/1.1 204 No content\r\n\r\n");
    try std.testing.expectError(error.HttpProxyAuthRequired, checkHttpStatus("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"));
    try std.testing.expectError(error.InvalidHttpResponse, checkHttpStatus("HTTP/1.1 2000 Bad\r\n\r\n"));
    try std.testing.expectError(error.InvalidHttpResponse, checkHttpStatus("HTTP/1.1 2_0 Bad\r\n\r\n"));
    try std.testing.expectError(error.InvalidHttpResponse, checkHttpStatus("HTTP/1.x 200 OK\r\n\r\n"));
}

const TestPair = struct {
    client: Handshake,
    peer: Handshake,

    fn init() !TestPair {
        var sockets: [2]posix.fd_t = undefined;
        if (std.c.socketpair(std.c.AF.UNIX, std.c.SOCK.STREAM, 0, &sockets) != 0)
            return error.SocketPairFailed;
        errdefer for (sockets) |fd| {
            _ = std.c.close(fd);
        };
        for (sockets) |fd| try common.setNonblocking(fd, true);
        return .{ .client = .init(sockets[0]), .peer = .init(sockets[1]) };
    }

    fn deinit(self: TestPair) void {
        _ = std.c.close(self.client.fd);
        _ = std.c.close(self.peer.fd);
    }
};

test "HTTP CONNECT brackets IPv6, encodes credentials and preserves the next protocol's bytes" {
    const pair = try TestPair.init();
    defer pair.deinit();
    const cfg = try ProxyConfig.parse("http://user:pass@proxy.example.com:3128");
    try pair.peer.send("HTTP/1.1 200 OK\r\nTest: yes\r\n\r\nnext");
    try pair.client.http(cfg, "::1", 8443);
    const expected = "CONNECT [::1]:8443 HTTP/1.1\r\nHost: [::1]:8443\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n";
    var request: [expected.len]u8 = undefined;
    try pair.peer.readExact(&request);
    try std.testing.expectEqualStrings(expected, &request);
    var next: [4]u8 = undefined;
    try pair.client.readExact(&next);
    try std.testing.expectEqualStrings("next", &next);
}

test "SOCKS5 negotiates auth, uses proxy DNS and preserves the next protocol's bytes" {
    const pair = try TestPair.init();
    defer pair.deinit();
    const cfg = try ProxyConfig.parse("socks5://a:b@proxy.example.com:1080");
    try pair.peer.send("\x05\x02\x01\x00\x05\x00\x00\x03\x03dns\x00\x35next");
    try pair.client.socks5(cfg, "dns", 8443);
    const expected = "\x05\x01\x02\x01\x01a\x01b\x05\x01\x00\x03\x03dns\x20\xfb";
    var request: [expected.len]u8 = undefined;
    try pair.peer.readExact(&request);
    try std.testing.expectEqualStrings(expected, &request);
    var next: [4]u8 = undefined;
    try pair.client.readExact(&next);
    try std.testing.expectEqualStrings("next", &next);
}

test "proxy negotiation rejects a truncated success header and expired deadlines" {
    const pair = try TestPair.init();
    defer pair.deinit();
    try pair.peer.send("HTTP/1.1 200 OK\r\n");
    _ = std.c.shutdown(pair.peer.fd, posix.SHUT.WR);
    try std.testing.expectError(error.ProxyConnectionClosed, pair.client.http(.{}, "example.com", 80));
    var expired = pair.client;
    expired.deadline_ms = common.milliTimestamp();
    try std.testing.expectError(error.ProxyTimeout, expired.wait(posix.POLL.IN));
}

test "reject malformed proxy destinations before opening a socket" {
    const cfg = try ProxyConfig.parse("http://127.0.0.1:8080");
    try std.testing.expectError(error.InvalidHostName, connectWithProxy(std.testing.io, cfg, "host\r\nInvalid: example", 443));
    try std.testing.expectError(error.InvalidPort, connectWithProxy(std.testing.io, cfg, "localhost", 0));
}

test "an oversized HTTP response cannot be mistaken for a complete header" {
    const pair = try TestPair.init();
    defer pair.deinit();
    var buf: [32]u8 = undefined;
    try pair.peer.send("HTTP/1.1 200 OK\r\nLong: abcdefghijklmnopqrstuvwxyz\r\n\r\n");
    try std.testing.expectError(error.ProxyHeadersTooLarge, pair.client.readHttpResponse(&buf));
}

test "SOCKS5 requires the selected auth method and a valid CONNECT header" {
    const pair = try TestPair.init();
    defer pair.deinit();
    const cfg = try ProxyConfig.parse("socks5://user:pass@localhost:1080");
    try pair.peer.send("\x05\x00");
    try std.testing.expectError(error.Socks5UnsupportedAuth, pair.client.socks5(cfg, "example.com", 443));
    try pair.peer.send("\x05\x00\x05\x00\x01\x01");
    try std.testing.expectError(error.InvalidSocks5Response, pair.client.socks5(.{}, "127.0.0.1", 443));
}

test "a non-reading proxy cannot indefinitely block a send" {
    const pair = try TestPair.init();
    defer pair.deinit();
    var client = pair.client;
    // Fill the nonblocking socket until it would block.
    const bytes: [8192]u8 = @splat(0);
    while (true) {
        const n = std.c.send(client.fd, &bytes, bytes.len, posix.MSG.NOSIGNAL);
        if (n > 0 or posix.errno(n) == .INTR) continue;
        try std.testing.expectEqual(posix.E.AGAIN, posix.errno(n));
        break;
    }
    client.deadline_ms = common.milliTimestamp() + 5;
    try std.testing.expectError(error.ProxyTimeout, client.send(&bytes));
}
