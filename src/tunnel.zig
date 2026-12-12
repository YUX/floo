const std = @import("std");
const Allocator = std.mem.Allocator;

pub const MessageType = enum(u8) {
    connect = 0x01,
    data = 0x02,
    close = 0x03,
    connect_ack = 0x04,
    connect_error = 0x05,
    udp_data = 0x06,
    heartbeat = 0x07,
    version = 0x08,
    reverse_connect = 0x09,

    pub fn parse(value: u8) !MessageType {
        return std.enums.fromInt(MessageType, value) orelse error.InvalidMessageType;
    }
};

pub const ErrorCode = enum(u8) {
    unknown_service = 1,
    authentication_failed = 2,
    connection_refused = 3,
    connection_timeout = 4,
    service_unavailable = 5,
    internal_error = 99,

    pub fn parse(value: u8) !ErrorCode {
        return std.enums.fromInt(ErrorCode, value) orelse error.InvalidErrorCode;
    }
};

pub const StreamId = u32;
pub const ServiceId = u32;

/// v2 stream header is type(1) + service(4) + stream(4), network byte order.
pub const HEADER_SIZE: usize = 9;
pub const DATA_HEADER_SIZE = HEADER_SIZE;
pub const CONNECT_HEADER_SIZE = HEADER_SIZE + @sizeOf(u16);
pub const CONNECT_BUFFER_SIZE = 512;
pub const MAX_TOKEN_SIZE = CONNECT_BUFFER_SIZE - CONNECT_HEADER_SIZE;
pub const MAX_VERSION_SIZE = std.math.maxInt(u8);
pub const VERSION_BUFFER_SIZE = 2 + MAX_VERSION_SIZE;

pub fn writeStreamHeader(buf: []u8, msg_type: MessageType, service_id: ServiceId, stream_id: StreamId) void {
    std.debug.assert(buf.len >= HEADER_SIZE);
    buf[0] = @backingInt(msg_type);
    std.mem.writeInt(u32, buf[1..5], service_id, .big);
    std.mem.writeInt(u32, buf[5..9], stream_id, .big);
}

pub const StreamHeader = struct {
    service_id: ServiceId,
    stream_id: StreamId,
};

pub fn readStreamHeader(data: []const u8, expected: MessageType) !StreamHeader {
    if (data.len < HEADER_SIZE) return error.InvalidMessage;
    if (data[0] != @backingInt(expected)) return error.InvalidMessageType;
    return .{
        .service_id = std.mem.readInt(u32, data[1..5], .big),
        .stream_id = std.mem.readInt(u32, data[5..9], .big),
    };
}

fn encodeAlloc(allocator: Allocator, msg: anytype, len: usize) ![]u8 {
    const buf = try allocator.alloc(u8, len);
    errdefer allocator.free(buf);
    const written = try msg.encodeInto(buf);
    std.debug.assert(written == len);
    return buf;
}

/// Token and error text occupy the entire remainder of the message. Compare
/// lengths before slicing so no addition can wrap a narrow wire integer.
fn readField(data: []const u8, comptime offset: usize) ![]const u8 {
    if (data.len < offset + 2) return error.InvalidMessage;
    const len = std.mem.readInt(u16, data[offset..][0..2], .big);
    const field = data[offset + 2 ..];
    if (field.len != len) return error.InvalidMessage;
    return field;
}

fn writeField(buffer: []u8, comptime offset: usize, field: []const u8) !usize {
    const len = std.math.cast(u16, field.len) orelse return error.FieldTooLong;
    const total = offset + 2 + field.len;
    if (buffer.len < total) return error.BufferTooSmall;
    std.mem.writeInt(u16, buffer[offset..][0..2], len, .big);
    @memcpy(buffer[offset + 2 .. total], field);
    return total;
}

pub const ConnectMsg = struct {
    service_id: ServiceId,
    stream_id: StreamId,
    token: []const u8,

    pub fn encode(self: ConnectMsg, allocator: Allocator) ![]u8 {
        return encodeAlloc(allocator, self, CONNECT_HEADER_SIZE + self.token.len);
    }

    pub fn encodeInto(self: ConnectMsg, buffer: []u8) !usize {
        const len = try writeField(buffer, HEADER_SIZE, self.token);
        writeStreamHeader(buffer, .connect, self.service_id, self.stream_id);
        return len;
    }

    pub fn decode(data: []const u8, allocator: Allocator) !ConnectMsg {
        var msg = try decodeRef(data);
        msg.token = try allocator.dupe(u8, msg.token);
        return msg;
    }

    pub fn decodeRef(data: []const u8) !ConnectMsg {
        const header = try readStreamHeader(data, .connect);
        return .{
            .service_id = header.service_id,
            .stream_id = header.stream_id,
            .token = try readField(data, HEADER_SIZE),
        };
    }
};

fn HeaderMessage(comptime kind: MessageType) type {
    return struct {
        service_id: ServiceId,
        stream_id: StreamId,

        pub fn encode(self: @This(), allocator: Allocator) ![]u8 {
            return encodeAlloc(allocator, self, HEADER_SIZE);
        }

        pub fn encodeInto(self: @This(), buffer: []u8) !usize {
            if (buffer.len < HEADER_SIZE) return error.BufferTooSmall;
            writeStreamHeader(buffer, kind, self.service_id, self.stream_id);
            return HEADER_SIZE;
        }

        pub fn decode(data: []const u8) !@This() {
            if (data.len != HEADER_SIZE) return error.InvalidMessage;
            const header = try readStreamHeader(data, kind);
            return .{ .service_id = header.service_id, .stream_id = header.stream_id };
        }
    };
}

pub const ConnectAckMsg = HeaderMessage(.connect_ack);
pub const CloseMsg = HeaderMessage(.close);
pub const ReverseConnectMsg = HeaderMessage(.reverse_connect);

pub const ConnectErrorMsg = struct {
    service_id: ServiceId,
    stream_id: StreamId,
    error_code: ErrorCode,
    error_msg: []const u8,

    pub fn encode(self: ConnectErrorMsg, allocator: Allocator) ![]u8 {
        return encodeAlloc(allocator, self, HEADER_SIZE + 3 + self.error_msg.len);
    }

    pub fn encodeInto(self: ConnectErrorMsg, buffer: []u8) !usize {
        const len = try writeField(buffer, HEADER_SIZE + 1, self.error_msg);
        writeStreamHeader(buffer, .connect_error, self.service_id, self.stream_id);
        buffer[HEADER_SIZE] = @backingInt(self.error_code);
        return len;
    }

    pub fn decode(data: []const u8, allocator: Allocator) !ConnectErrorMsg {
        var msg = try decodeRef(data);
        msg.error_msg = try allocator.dupe(u8, msg.error_msg);
        return msg;
    }

    pub fn decodeRef(data: []const u8) !ConnectErrorMsg {
        const header = try readStreamHeader(data, .connect_error);
        const field = try readField(data, HEADER_SIZE + 1);
        return .{
            .service_id = header.service_id,
            .stream_id = header.stream_id,
            .error_code = try ErrorCode.parse(data[HEADER_SIZE]),
            .error_msg = field,
        };
    }
};

pub const DataMsg = struct {
    service_id: ServiceId,
    stream_id: StreamId,
    data: []const u8,

    pub fn encode(self: DataMsg, allocator: Allocator) ![]u8 {
        return encodeAlloc(allocator, self, HEADER_SIZE + self.data.len);
    }

    pub fn encodeInto(self: DataMsg, buffer: []u8) !usize {
        const total_len = HEADER_SIZE + self.data.len;
        if (buffer.len < total_len) return error.BufferTooSmall;
        writeStreamHeader(buffer, .data, self.service_id, self.stream_id);
        @memcpy(buffer[HEADER_SIZE..total_len], self.data);
        return total_len;
    }

    pub fn decode(data: []const u8) !DataMsg {
        const header = try readStreamHeader(data, .data);
        return .{
            .service_id = header.service_id,
            .stream_id = header.stream_id,
            .data = data[HEADER_SIZE..],
        };
    }
};

/// Header followed by a one-byte address length, raw IP, u16 port and data.
pub const UdpDataMsg = struct {
    service_id: ServiceId,
    stream_id: StreamId,
    source_addr: []const u8,
    source_port: u16,
    data: []const u8,

    const addr_offset = HEADER_SIZE + 1;
    pub const max_header = addr_offset + 16 + 2;

    pub fn headerSize(self: UdpDataMsg) usize {
        return addr_offset + self.source_addr.len + 2;
    }

    pub fn encode(self: UdpDataMsg, allocator: Allocator) ![]u8 {
        return encodeAlloc(allocator, self, self.headerSize() + self.data.len);
    }

    pub fn encodeInto(self: UdpDataMsg, buffer: []u8) !usize {
        if (self.source_addr.len != 4 and self.source_addr.len != 16) return error.InvalidMessage;
        const port_offset = addr_offset + self.source_addr.len;
        const total_len = self.headerSize() + self.data.len;
        if (buffer.len < total_len) return error.BufferTooSmall;
        writeStreamHeader(buffer, .udp_data, self.service_id, self.stream_id);
        buffer[HEADER_SIZE] = @intCast(self.source_addr.len);
        @memcpy(buffer[addr_offset..port_offset], self.source_addr);
        std.mem.writeInt(u16, buffer[port_offset..][0..2], self.source_port, .big);
        // The UDP receiver reserves header room ahead of the datagram.
        const payload = buffer[port_offset + 2 .. total_len];
        if (payload.ptr != self.data.ptr) @memcpy(payload, self.data);
        return total_len;
    }

    /// Copies the source address. The datagram payload still borrows data.
    pub fn decode(data: []const u8, allocator: Allocator) !UdpDataMsg {
        var msg = try decodeRef(data);
        msg.source_addr = try allocator.dupe(u8, msg.source_addr);
        return msg;
    }

    pub fn decodeRef(data: []const u8) !UdpDataMsg {
        if (data.len < addr_offset) return error.InvalidMessage;
        const header = try readStreamHeader(data, .udp_data);
        const addr_len: usize = data[HEADER_SIZE];
        if (addr_len != 4 and addr_len != 16) return error.InvalidMessage;
        const port_offset = addr_offset + addr_len;
        if (data.len < port_offset + 2) return error.InvalidMessage;
        return .{
            .service_id = header.service_id,
            .stream_id = header.stream_id,
            .source_addr = data[addr_offset..port_offset],
            .source_port = std.mem.readInt(u16, data[port_offset..][0..2], .big),
            .data = data[port_offset + 2 ..],
        };
    }
};

pub const HeartbeatMsg = struct {
    timestamp: i64,

    pub fn encode(self: HeartbeatMsg, allocator: Allocator) ![]u8 {
        return encodeAlloc(allocator, self, 9);
    }

    pub fn encodeInto(self: HeartbeatMsg, buffer: []u8) !usize {
        if (buffer.len < 9) return error.BufferTooSmall;
        buffer[0] = @backingInt(MessageType.heartbeat);
        std.mem.writeInt(i64, buffer[1..9], self.timestamp, .big);
        return 9;
    }

    pub fn decode(data: []const u8) !HeartbeatMsg {
        if (data.len != 9) return error.InvalidMessage;
        if (data[0] != @backingInt(MessageType.heartbeat)) return error.InvalidMessageType;
        return .{ .timestamp = std.mem.readInt(i64, data[1..9], .big) };
    }
};

pub const VersionMsg = struct {
    version: []const u8,

    pub fn encode(self: VersionMsg, allocator: Allocator) ![]u8 {
        return encodeAlloc(allocator, self, 2 + self.version.len);
    }

    pub fn encodeInto(self: VersionMsg, buffer: []u8) !usize {
        if (self.version.len > MAX_VERSION_SIZE) return error.FieldTooLong;
        const total_len = 2 + self.version.len;
        if (buffer.len < total_len) return error.BufferTooSmall;
        buffer[0] = @backingInt(MessageType.version);
        buffer[1] = @intCast(self.version.len);
        @memcpy(buffer[2..total_len], self.version);
        return total_len;
    }

    pub fn decode(data: []const u8, allocator: Allocator) !VersionMsg {
        const msg = try decodeRef(data);
        return .{ .version = try allocator.dupe(u8, msg.version) };
    }

    pub fn decodeRef(data: []const u8) !VersionMsg {
        if (data.len < 2 or data.len - 2 != data[1]) return error.InvalidMessage;
        if (data[0] != @backingInt(MessageType.version)) return error.InvalidMessageType;
        return .{ .version = data[2..] };
    }
};

test "ConnectMsg encode/decode" {
    const allocator = std.testing.allocator;

    const msg = ConnectMsg{
        .service_id = 1,
        .stream_id = 123,
        .token = "test-token",
    };

    const encoded = try msg.encode(allocator);
    defer allocator.free(encoded);

    const decoded = try ConnectMsg.decode(encoded, allocator);
    defer allocator.free(decoded.token);

    try std.testing.expectEqual(msg.service_id, decoded.service_id);
    try std.testing.expectEqual(msg.stream_id, decoded.stream_id);
    try std.testing.expectEqualSlices(u8, msg.token, decoded.token);
}

test "DataMsg encode/decode" {
    const allocator = std.testing.allocator;

    const msg = DataMsg{
        .service_id = 2,
        .stream_id = 456,
        .data = "hello world",
    };

    const encoded = try msg.encode(allocator);
    defer allocator.free(encoded);

    const decoded = try DataMsg.decode(encoded);

    try std.testing.expectEqual(msg.service_id, decoded.service_id);
    try std.testing.expectEqual(msg.stream_id, decoded.stream_id);
    try std.testing.expectEqualSlices(u8, msg.data, decoded.data);
}

test "CloseMsg encode/decode" {
    const allocator = std.testing.allocator;

    const msg = CloseMsg{
        .service_id = 3,
        .stream_id = 789,
    };

    const encoded = try msg.encode(allocator);
    defer allocator.free(encoded);

    const decoded = try CloseMsg.decode(encoded);

    try std.testing.expectEqual(msg.service_id, decoded.service_id);
    try std.testing.expectEqual(msg.stream_id, decoded.stream_id);
}

test "UdpDataMsg.decodeRef matches decode (no alloc)" {
    const allocator = std.testing.allocator;

    const msg = UdpDataMsg{
        .service_id = 4,
        .stream_id = 0xDEADBEEF,
        .source_addr = &[_]u8{ 192, 168, 1, 42 },
        .source_port = 5353,
        .data = "hello udp",
    };

    var buf: [128]u8 = undefined;
    const len = try msg.encodeInto(&buf);

    const ref = try UdpDataMsg.decodeRef(buf[0..len]);
    try std.testing.expectEqual(msg.service_id, ref.service_id);
    try std.testing.expectEqual(msg.stream_id, ref.stream_id);
    try std.testing.expectEqual(msg.source_port, ref.source_port);
    try std.testing.expectEqualSlices(u8, msg.source_addr, ref.source_addr);
    try std.testing.expectEqualSlices(u8, msg.data, ref.data);
    try std.testing.expect(@intFromPtr(ref.source_addr.ptr) == @intFromPtr(&buf[10]));
    try std.testing.expect(@intFromPtr(ref.data.ptr) == @intFromPtr(&buf[10 + 4 + 2]));

    const owned = try UdpDataMsg.decode(buf[0..len], allocator);
    defer allocator.free(owned.source_addr);
    try std.testing.expectEqualSlices(u8, msg.source_addr, owned.source_addr);
    try std.testing.expectEqualSlices(u8, msg.data, owned.data);
}

test "UdpDataMsg.decodeRef rejects truncated input" {
    var buf: [11]u8 = undefined;
    buf[0] = @backingInt(MessageType.udp_data);
    try std.testing.expectError(error.InvalidMessage, UdpDataMsg.decodeRef(&buf));
}

test "UdpDataMsg.decodeRef rejects wrong message type" {
    var buf: [16]u8 = undefined;
    buf[0] = @backingInt(MessageType.data);
    try std.testing.expectError(error.InvalidMessageType, UdpDataMsg.decodeRef(&buf));
}

test "ConnectMsg.decodeRef parity with decode" {
    const allocator = std.testing.allocator;

    const msg = ConnectMsg{
        .service_id = 7,
        .stream_id = 0xCAFEBABE,
        .token = "secret-tok",
    };
    const encoded = try msg.encode(allocator);
    defer allocator.free(encoded);

    const ref = try ConnectMsg.decodeRef(encoded);
    try std.testing.expectEqual(msg.service_id, ref.service_id);
    try std.testing.expectEqual(msg.stream_id, ref.stream_id);
    try std.testing.expectEqualSlices(u8, msg.token, ref.token);
    try std.testing.expect(@intFromPtr(ref.token.ptr) == @intFromPtr(&encoded[11]));

    const owned = try ConnectMsg.decode(encoded, allocator);
    defer allocator.free(owned.token);
    try std.testing.expectEqualSlices(u8, msg.token, owned.token);
}

test "ConnectMsg.decodeRef rejects truncation and wrong type" {
    var short: [10]u8 = undefined;
    short[0] = @backingInt(MessageType.connect);
    try std.testing.expectError(error.InvalidMessage, ConnectMsg.decodeRef(&short));

    var wrong: [16]u8 = undefined;
    wrong[0] = @backingInt(MessageType.data);
    try std.testing.expectError(error.InvalidMessageType, ConnectMsg.decodeRef(&wrong));
}

test "ConnectErrorMsg.decodeRef parity" {
    const allocator = std.testing.allocator;

    const msg = ConnectErrorMsg{
        .service_id = 11,
        .stream_id = 0x12345678,
        .error_code = .authentication_failed,
        .error_msg = "bad token",
    };
    const encoded = try msg.encode(allocator);
    defer allocator.free(encoded);

    const ref = try ConnectErrorMsg.decodeRef(encoded);
    try std.testing.expectEqual(msg.service_id, ref.service_id);
    try std.testing.expectEqual(msg.stream_id, ref.stream_id);
    try std.testing.expectEqual(msg.error_code, ref.error_code);
    try std.testing.expectEqualSlices(u8, msg.error_msg, ref.error_msg);
    try std.testing.expect(@intFromPtr(ref.error_msg.ptr) == @intFromPtr(&encoded[12]));
}

test "MessageType.parse rejects unknown bytes" {
    try std.testing.expectEqual(MessageType.data, try MessageType.parse(0x02));
    try std.testing.expectError(error.InvalidMessageType, MessageType.parse(0xFF));
}

test "ErrorCode.parse rejects unknown bytes" {
    try std.testing.expectEqual(ErrorCode.unknown_service, try ErrorCode.parse(1));
    try std.testing.expectError(error.InvalidErrorCode, ErrorCode.parse(42));
}

test "u32 service id round-trips in headers" {
    const msg = CloseMsg{
        .service_id = 0xAABBCCDD,
        .stream_id = 99,
    };
    var buf: [16]u8 = undefined;
    const len = try msg.encodeInto(&buf);
    try std.testing.expectEqual(HEADER_SIZE, len);
    const decoded = try CloseMsg.decode(buf[0..len]);
    try std.testing.expectEqual(msg.service_id, decoded.service_id);
}

test "length-prefixed fields reject oversized and trailing data without integer overflow" {
    var raw: [HEADER_SIZE + 3]u8 = @splat(0);
    writeStreamHeader(&raw, .connect, 1, 2);
    try std.testing.expectError(error.InvalidMessage, ConnectMsg.decodeRef(&raw));
    std.mem.writeInt(u16, raw[9..11], std.math.maxInt(u16), .big);
    try std.testing.expectError(error.InvalidMessage, ConnectMsg.decodeRef(&raw));
    writeStreamHeader(&raw, .connect_error, 1, 2);
    std.mem.writeInt(u16, raw[10..12], std.math.maxInt(u16), .big);
    try std.testing.expectError(error.InvalidMessage, ConnectErrorMsg.decodeRef(&raw));

    const buf = try std.testing.allocator.alloc(u8, 65536);
    defer std.testing.allocator.free(buf);
    @memset(buf, 'x');
    var msg = ConnectMsg{ .service_id = 1, .stream_id = 1, .token = buf };
    try std.testing.expectError(error.FieldTooLong, msg.encodeInto(&raw));
    msg.token = buf[0..65535];
    const encoded = try msg.encode(std.testing.allocator);
    defer std.testing.allocator.free(encoded);
    try std.testing.expectEqualSlices(u8, msg.token, (try ConnectMsg.decodeRef(encoded)).token);
}

test "UDP address must be exactly IPv4 or IPv6" {
    var buf: [300]u8 = @splat(0);
    writeStreamHeader(&buf, .udp_data, 1, 2);
    for (0..256) |n| {
        buf[HEADER_SIZE] = @intCast(n);
        if (n == 4 or n == 16) {
            try std.testing.expectEqual(n, (try UdpDataMsg.decodeRef(&buf)).source_addr.len);
            try std.testing.expectError(error.InvalidMessage, UdpDataMsg.decodeRef(buf[0 .. HEADER_SIZE + 2 + n]));
        } else {
            try std.testing.expectError(error.InvalidMessage, UdpDataMsg.decodeRef(&buf));
        }
    }
}

test "version length spans the full u8 range" {
    const version: [256]u8 = @splat('a');
    var buf: [VERSION_BUFFER_SIZE + 1]u8 = undefined;
    var msg = VersionMsg{ .version = &version };
    try std.testing.expectError(error.FieldTooLong, msg.encodeInto(&buf));
    msg.version = version[0..255];
    const n = try msg.encodeInto(&buf);
    try std.testing.expectEqualStrings(msg.version, (try VersionMsg.decodeRef(buf[0..n])).version);
    try std.testing.expectError(error.InvalidMessage, VersionMsg.decodeRef(buf[0 .. n - 1]));
    try std.testing.expectError(error.InvalidMessage, VersionMsg.decodeRef(&buf));
}
