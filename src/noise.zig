//! Floo v2's XX-based handshake and ordered transport. The transcript hash,
//! nonce layout and final PSK proofs are specific to Floo.
const std = @import("std");
const crypto = std.crypto;
const Io = std.Io;
const protocol = @import("protocol.zig");
const X25519 = crypto.dh.X25519;
const Hmac = crypto.auth.hmac.sha2.HmacSha256;
const Hkdf = crypto.kdf.hkdf.HkdfSha256;
const Sha256 = crypto.hash.sha2.Sha256;

const aead = @import("aead.zig");
const runtime_aes = @import("build_options").runtime_aes;
pub const CipherType = aead.CipherType;
pub const KEY_LEN = aead.key_len;
pub const TAG_LEN = aead.tag_len;
pub const DH_LEN = X25519.public_length;
pub const HASH_LEN = Sha256.digest_length;
/// Exclusive upper bound defined by Floo v2.
pub const MAX_NONCE = (1 << 40) - 1;

extern fn floo_aead_accelerated(request: *const aead.Request) bool;

const Suite = struct {
    kind: CipherType,
    accelerated: bool,

    fn init(kind: CipherType) Suite {
        return .{
            .kind = kind,
            .accelerated = runtime_aes and kind != .chacha20poly1305 and @import("aes_cpu.zig").available(),
        };
    }

    fn apply(self: Suite, op: aead.Operation, phase: aead.Phase, key: *const [KEY_LEN]u8, seq: u64, ad: []const u8, src: []const u8, dst: []u8, tag: *[TAG_LEN]u8) error{AuthenticationFailed}!void {
        std.debug.assert(src.len == dst.len);
        const request = aead.Request{
            .key = key,
            .tag = tag,
            .src = src.ptr,
            .dst = dst.ptr,
            .len = src.len,
            .ad = ad.ptr,
            .ad_len = ad.len,
            .seq = seq,
            .kind = self.kind,
            .phase = phase,
            .op = op,
        };
        const ok = if (runtime_aes and self.accelerated)
            floo_aead_accelerated(&request)
        else
            request.run(false);
        if (!ok) return error.AuthenticationFailed;
    }
};

pub fn backendName(cipher: []const u8) []const u8 {
    const kind = CipherType.fromString(cipher) catch return "unknown";
    if (kind == .chacha20poly1305) return "ChaCha20-Poly1305";
    if (Suite.init(kind).accelerated) return "hardware AES (runtime)";
    return if (crypto.core.aes.has_hardware_support) "hardware AES (target)" else "software AES";
}

/// Exactly one poll-loop owner per direction. Sequence zero is used for
/// version exchange. A failed authentication must never advance the state.
pub const TransportCipher = struct {
    key: [KEY_LEN]u8,
    suite: Suite,
    next_seq: u64 = 0,

    pub fn init(key: [KEY_LEN]u8, cipher_type: CipherType) TransportCipher {
        return .{ .key = key, .suite = Suite.init(cipher_type) };
    }

    pub fn deinit(self: *TransportCipher) void {
        crypto.secureZero(u8, &self.key);
    }

    /// Input and output may start at the same address.
    pub fn seal(self: *TransportCipher, plaintext: []const u8, ciphertext: []u8) !u64 {
        if (plaintext.len > protocol.MAX_FRAME_SIZE - TAG_LEN) return error.FrameTooLarge;
        if (ciphertext.len != plaintext.len + TAG_LEN) return error.InvalidLength;
        const seq = self.next_seq;
        if (seq >= MAX_NONCE) return error.NonceExhausted;
        const aad = protocol.makeAad(@intCast(ciphertext.len), seq);
        const tag = ciphertext[plaintext.len..][0..TAG_LEN];
        self.suite.apply(.encrypt, .transport, &self.key, seq, &aad, plaintext, ciphertext[0..plaintext.len], tag) catch unreachable;
        self.next_seq += 1;
        return seq;
    }

    pub fn open(self: *TransportCipher, frame: protocol.WireFrame) ![]const u8 {
        if (!frame.encrypted or frame.payload.len < TAG_LEN) return error.InvalidFrame;
        if (frame.seq >= MAX_NONCE) return error.NonceExhausted;
        if (frame.seq != self.next_seq) return error.InvalidSequence;
        const len = frame.payload.len - TAG_LEN;
        const msg = frame.payload[0..len];
        const tag = frame.payload[len..][0..TAG_LEN];
        try self.suite.apply(.decrypt, .transport, &self.key, frame.seq, &frame.aad, msg, msg, tag);
        self.next_seq += 1;
        return msg;
    }
};

pub fn generateKeyPair(io: Io) !X25519.KeyPair {
    var seed: [X25519.seed_length]u8 = undefined;
    defer crypto.secureZero(u8, &seed);
    try io.randomSecure(&seed);
    return X25519.KeyPair.generateDeterministic(seed);
}

fn writeMessage(writer: *Io.Writer, msg: []const u8) !void {
    try writer.writeAll(msg);
    try writer.flush();
}

/// HMAC binds the complete transcript and role. Verify the initiator's
/// proof before returning the responder's proof for both modes.
fn authenticate(reader: *Io.Reader, writer: *Io.Writer, is_initiator: bool, psk: []const u8, transcript: []const u8) !void {
    var mac = Hmac.init(psk);
    defer crypto.secureZero(u8, std.mem.asBytes(&mac));
    mac.update(transcript);
    var proofs: [2][HASH_LEN]u8 = undefined;
    defer crypto.secureZero(u8, std.mem.asBytes(&proofs));
    for (&proofs, "IR") |*proof, role| {
        var hmac = mac;
        hmac.update(&.{role});
        hmac.final(proof);
    }

    if (is_initiator) try writeMessage(writer, &proofs[0]);
    var peer: [HASH_LEN]u8 = undefined;
    try reader.readSliceAll(&peer);
    const expected = proofs[@intFromBool(is_initiator)];
    if (!crypto.timing_safe.eql([HASH_LEN]u8, peer, expected)) return error.AuthenticationFailed;
    if (!is_initiator) try writeMessage(writer, &proofs[1]);
}

/// Explicit plaintext mode proves knowledge of the PSK at setup only.
/// Subsequent traffic, including service tokens, has no integrity or secrecy.
pub fn plaintextPskHandshake(
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    is_initiator: bool,
    psk: []const u8,
) !void {
    if (psk.len == 0) return error.MissingPsk;
    const label = "floo-plaintext-psk-v1";
    var transcript: [label.len + 64]u8 = undefined;
    transcript[0..label.len].* = label.*;
    const initiator = transcript[label.len..][0..32];
    const responder = transcript[label.len + 32 ..];
    if (is_initiator) {
        try io.randomSecure(initiator);
        try writeMessage(writer, initiator);
        try reader.readSliceAll(responder);
    } else {
        try reader.readSliceAll(initiator);
        try io.randomSecure(responder);
        try writeMessage(writer, responder);
    }
    try authenticate(reader, writer, is_initiator, psk, &transcript);
}

pub const HandshakeResult = struct {
    send_cipher: TransportCipher,
    recv_cipher: TransportCipher,

    pub fn deinit(self: *HandshakeResult) void {
        self.send_cipher.deinit();
        self.recv_cipher.deinit();
    }
};

/// HKDF with empty info and two consecutive 32-byte output blocks.
fn derive(ck: *const [HASH_LEN]u8, ikm: []const u8, output: *[2][KEY_LEN]u8) void {
    var prk = Hkdf.extract(ck, ikm);
    defer crypto.secureZero(u8, &prk);
    Hkdf.expand(std.mem.asBytes(output), "", prk);
}

const Handshake = struct {
    suite: Suite,
    hash: [HASH_LEN]u8,
    ck: [HASH_LEN]u8,
    key: [KEY_LEN]u8 = undefined,
    seq: u64 = 0,

    const StaticMessage = [DH_LEN + 2 * TAG_LEN]u8;

    fn init(cipher: CipherType) Handshake {
        var hash: [HASH_LEN]u8 = undefined;
        // Floo v2 always hashes the protocol name, even for short names.
        Sha256.hash(cipher.protocolName(), &hash, .{});
        return .{ .suite = Suite.init(cipher), .hash = hash, .ck = hash };
    }

    fn mixHash(self: *Handshake, data: []const u8) void {
        var hasher = Sha256.init(.{});
        hasher.update(&self.hash);
        hasher.update(data);
        hasher.final(&self.hash);
    }

    fn mixDh(self: *Handshake, local: X25519.KeyPair, remote: [DH_LEN]u8) !void {
        var shared = X25519.scalarmult(local.secret_key, remote) catch return error.DHFailed;
        defer crypto.secureZero(u8, &shared);
        var keys: [2][KEY_LEN]u8 = undefined;
        defer crypto.secureZero(u8, std.mem.asBytes(&keys));
        derive(&self.ck, &shared, &keys);
        self.ck = keys[0];
        self.key = keys[1];
        self.seq = 0;
    }

    fn encryptAndHash(self: *Handshake, plaintext: []const u8, out: []u8) void {
        std.debug.assert(out.len == plaintext.len + TAG_LEN);
        const tag = out[plaintext.len..][0..TAG_LEN];
        self.suite.apply(.encrypt, .handshake, &self.key, self.seq, &self.hash, plaintext, out[0..plaintext.len], tag) catch unreachable;
        self.seq += 1;
        self.mixHash(out);
    }

    fn decryptAndHash(self: *Handshake, ciphertext: []const u8, out: []u8) !void {
        std.debug.assert(ciphertext.len == out.len + TAG_LEN);
        var tag = ciphertext[out.len..][0..TAG_LEN].*;
        try self.suite.apply(.decrypt, .handshake, &self.key, self.seq, &self.hash, ciphertext[0..out.len], out, &tag);
        self.seq += 1;
        self.mixHash(ciphertext);
    }

    /// Both messages 2 and 3 carry a static public key, then the authenticator
    /// of an empty payload using a fresh DH-derived key.
    fn writeStatic(self: *Handshake, out: *StaticMessage, local_static: X25519.KeyPair, remote_ephemeral: [DH_LEN]u8) !void {
        self.encryptAndHash(&local_static.public_key, out[0 .. DH_LEN + TAG_LEN]);
        try self.mixDh(local_static, remote_ephemeral);
        self.encryptAndHash("", out[DH_LEN + TAG_LEN ..]);
    }

    fn readStatic(self: *Handshake, msg: *const StaticMessage, local_ephemeral: X25519.KeyPair) !void {
        var remote_static: [DH_LEN]u8 = undefined;
        try self.decryptAndHash(msg[0 .. DH_LEN + TAG_LEN], &remote_static);
        try self.mixDh(local_ephemeral, remote_static);
        try self.decryptAndHash(msg[DH_LEN + TAG_LEN ..], &.{});
    }

    fn split(self: *Handshake, is_initiator: bool) HandshakeResult {
        var keys: [2][KEY_LEN]u8 = undefined;
        defer crypto.secureZero(u8, std.mem.asBytes(&keys));
        derive(&self.ck, "", &keys);
        return .{
            .send_cipher = .{ .key = keys[@intFromBool(!is_initiator)], .suite = self.suite },
            .recv_cipher = .{ .key = keys[@intFromBool(is_initiator)], .suite = self.suite },
        };
    }
};

/// XX pattern: -> e, <- e ee s es, -> s se. Floo adds mutual PSK proofs
/// over the final transcript before issuing either transport key.
pub fn noiseXXHandshake(
    io: Io,
    reader: *Io.Reader,
    writer: *Io.Writer,
    cipher_type: CipherType,
    is_initiator: bool,
    static_keypair: X25519.KeyPair,
    psk: []const u8,
) !HandshakeResult {
    if (psk.len == 0) return error.MissingPsk;
    var ephemeral = try generateKeyPair(io);
    defer crypto.secureZero(u8, &ephemeral.secret_key);
    var state = Handshake.init(cipher_type);
    defer crypto.secureZero(u8, std.mem.asBytes(&state));

    var msg2: [DH_LEN + @sizeOf(Handshake.StaticMessage)]u8 = undefined;
    var msg3: Handshake.StaticMessage = undefined;
    if (is_initiator) {
        try writeMessage(writer, &ephemeral.public_key);
        state.mixHash(&ephemeral.public_key);
        try reader.readSliceAll(&msg2);
        const remote = msg2[0..DH_LEN];
        state.mixHash(remote);
        try state.mixDh(ephemeral, remote.*);
        try state.readStatic(msg2[DH_LEN..], ephemeral);
        try state.writeStatic(&msg3, static_keypair, remote.*);
        try writeMessage(writer, &msg3);
    } else {
        var remote: [DH_LEN]u8 = undefined;
        try reader.readSliceAll(&remote);
        state.mixHash(&remote);
        msg2[0..DH_LEN].* = ephemeral.public_key;
        state.mixHash(&ephemeral.public_key);
        try state.mixDh(ephemeral, remote);
        try state.writeStatic(msg2[DH_LEN..], static_keypair, remote);
        try writeMessage(writer, &msg2);
        try reader.readSliceAll(&msg3);
        try state.readStatic(&msg3, ephemeral);
    }
    try authenticate(reader, writer, is_initiator, psk, &state.hash);
    return state.split(is_initiator);
}

fn wireFrame(payload: []u8, seq: u64) protocol.WireFrame {
    return .{
        .seq = seq,
        .payload = payload,
        .aad = protocol.makeAad(@intCast(payload.len), seq),
        .encrypted = true,
    };
}

test "every cipher authenticates in-place at block boundaries and rejects replay" {
    const key: [KEY_LEN]u8 = @splat(0x42);
    var input: [4097]u8 = undefined;
    for (&input, 0..) |*v, i| v.* = @truncate(i);
    var buf: [input.len + TAG_LEN]u8 = undefined;
    var reference: [input.len + TAG_LEN]u8 = undefined;
    for (std.enums.values(CipherType)) |kind| {
        try std.testing.expectEqual(kind, try CipherType.fromString(@tagName(kind)));
        var tx = TransportCipher.init(key, kind);
        var rx = TransportCipher.init(key, kind);
        for ([_]usize{ 0, 1, 15, 16, 17, 31, 32, 63, 64, 127, 128, 129, 4097 }) |len| {
            const frame = buf[0 .. len + TAG_LEN];
            var copy = tx;
            // In runtime-dispatched builds the reference must always use
            // the baseline code, even when the CPU supports acceleration.
            copy.suite.accelerated = false;
            @memcpy(buf[0..len], input[0..len]);
            const seq = try tx.seal(buf[0..len], frame);
            _ = try copy.seal(input[0..len], reference[0..frame.len]);
            try std.testing.expectEqualSlices(u8, reference[0..frame.len], frame);
            try std.testing.expectEqualSlices(u8, input[0..len], try rx.open(wireFrame(frame, seq)));
            try std.testing.expectError(error.InvalidSequence, rx.open(wireFrame(reference[0..frame.len], seq)));
        }
    }
}

test "both phases match the baseline for every cipher and reject bad tags" {
    const key: [KEY_LEN]u8 = @splat(0x6b);
    const input: [127]u8 = @splat(0x35);
    const ad = "authenticated frame";
    for (std.enums.values(CipherType)) |kind| {
        const selected = Suite.init(kind);
        const baseline = Suite{ .kind = kind, .accelerated = false };
        if (kind == .chacha20poly1305) try std.testing.expect(!selected.accelerated);
        for ([_]aead.Phase{ .handshake, .transport }) |phase| {
            var expected: [input.len]u8 = undefined;
            var expected_tag: [TAG_LEN]u8 = undefined;
            var actual = input;
            var tag: [TAG_LEN]u8 = undefined;
            try baseline.apply(.encrypt, phase, &key, 0x10203, ad, &input, &expected, &expected_tag);
            try selected.apply(.encrypt, phase, &key, 0x10203, ad, &actual, &actual, &tag);
            try std.testing.expectEqualSlices(u8, &expected, &actual);
            try std.testing.expectEqualSlices(u8, &expected_tag, &tag);
            try selected.apply(.decrypt, phase, &key, 0x10203, ad, &actual, &actual, &tag);
            try std.testing.expectEqualSlices(u8, &input, &actual);
            tag[0] ^= 1;
            try std.testing.expectError(error.AuthenticationFailed, selected.apply(.decrypt, phase, &key, 0x10203, ad, &expected, &actual, &tag));
        }
    }
}

test "invalid frames cannot consume a sequence number or wrap the counter" {
    var tx = TransportCipher.init(@splat(0x11), .aes128gcm);
    var rx = tx;
    var buf: [TAG_LEN + 1]u8 = undefined;
    _ = try tx.seal("x", &buf);
    const original = buf;
    try std.testing.expectError(error.InvalidSequence, rx.open(wireFrame(&buf, 1)));
    var invalid = wireFrame(&buf, 0);
    invalid.aad[0] ^= 1;
    try std.testing.expectError(error.AuthenticationFailed, rx.open(invalid));
    buf = original;
    buf[TAG_LEN] ^= 1;
    try std.testing.expectError(error.AuthenticationFailed, rx.open(wireFrame(&buf, 0)));
    buf = original;
    try std.testing.expectEqualStrings("x", try rx.open(wireFrame(&buf, 0)));
    tx.next_seq = MAX_NONCE - 1;
    rx.next_seq = MAX_NONCE - 1;
    const seq = try tx.seal("x", &buf);
    _ = try rx.open(wireFrame(&buf, seq));
    try std.testing.expectError(error.NonceExhausted, tx.seal("x", &buf));
    try std.testing.expectError(error.NonceExhausted, rx.open(wireFrame(&buf, MAX_NONCE)));
    try std.testing.expectEqual(MAX_NONCE, tx.next_seq);
}

test "Floo XX handshake matches independent X25519, HKDF and ChaChaPoly vector" {
    // Reference computed with Node/OpenSSL using raw seeds filled with 1..4.
    const ei = X25519.KeyPair.generateDeterministic(@splat(1));
    const er = X25519.KeyPair.generateDeterministic(@splat(2));
    const si = X25519.KeyPair.generateDeterministic(@splat(3));
    const sr = X25519.KeyPair.generateDeterministic(@splat(4));
    var i = Handshake.init(.chacha20poly1305);
    i.mixHash(&ei.public_key);
    i.mixHash(&er.public_key);
    var r = i;
    try i.mixDh(ei, er.public_key);
    try r.mixDh(er, ei.public_key);
    var message: Handshake.StaticMessage = undefined;
    try r.writeStatic(&message, sr, ei.public_key);
    try i.readStatic(&message, ei);
    try i.writeStatic(&message, si, er.public_key);
    try r.readStatic(&message, er);
    try std.testing.expectEqualSlices(u8, &i.hash, &r.hash);
    try std.testing.expectEqualStrings("3aef95f0f6735f8a628abc4e23e75a53135b101140cf0dcfb0213d795202f6dc", &std.fmt.bytesToHex(i.hash, .lower));
    const client = i.split(true);
    const server = r.split(false);
    try std.testing.expectEqualStrings("f4db86e6565016731f20c412ce2336a7333890229dcd8aebbc77c6e70a861aca", &std.fmt.bytesToHex(client.send_cipher.key, .lower));
    try std.testing.expectEqualStrings("c0826916347a8084b1b3a5fc5432c61bea365b89aa2deda8f8a4a3859cd04595", &std.fmt.bytesToHex(client.recv_cipher.key, .lower));
    try std.testing.expectEqualSlices(u8, &server.send_cipher.key, &client.recv_cipher.key);
    try std.testing.expectEqualSlices(u8, &server.recv_cipher.key, &client.send_cipher.key);

    var proof: [HASH_LEN]u8 = undefined;
    var writer = Io.Writer.fixed(&proof);
    var reader = Io.Reader.fixed(&@as([HASH_LEN]u8, @splat(0)));
    try std.testing.expectError(error.AuthenticationFailed, authenticate(&reader, &writer, true, "fixture", &i.hash));
    try std.testing.expectEqualStrings("5d3e682780171557e1f67d01fbe5501042ca8517d42c081cf88dcbc9289bdfd2", &std.fmt.bytesToHex(proof, .lower));
    var bad = Io.Reader.fixed(&proof);
    writer = .fixed(&proof);
    try std.testing.expectError(error.AuthenticationFailed, authenticate(&bad, &writer, false, "wrong", &r.hash));
    try std.testing.expectEqual(0, writer.end);
}

test "AEGIS handshake and transport counters retain their distinct v2 layouts" {
    inline for (.{ 16, 32 }) |size| {
        const handshake = aead.nonce(size, .handshake, 1);
        const transport = aead.nonce(size, .transport, 1);
        try std.testing.expectEqual(1, handshake[4]);
        try std.testing.expectEqual(1, transport[size - 8]);
        try std.testing.expect(!std.mem.eql(u8, &handshake, &transport));
    }
}

test "both handshake modes fail before sending if secure entropy is unavailable" {
    var reader = Io.Reader.fixed("");
    var writer = Io.Writer.failing;
    const keys = X25519.KeyPair.generateDeterministic(@splat(1));
    try std.testing.expectError(error.EntropyUnavailable, noiseXXHandshake(.failing, &reader, &writer, .aegis128l, true, keys, "psk"));
    try std.testing.expectError(error.EntropyUnavailable, plaintextPskHandshake(.failing, &reader, &writer, true, "psk"));
    try std.testing.expectError(error.MissingPsk, noiseXXHandshake(.failing, &reader, &writer, .aegis128l, true, keys, ""));
    try std.testing.expectError(error.MissingPsk, plaintextPskHandshake(.failing, &reader, &writer, true, ""));
}
