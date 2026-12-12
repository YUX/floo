//! Both the portable and accelerated builds use exactly these Zig standard
//! library primitives and the same v2 nonce and tag layout.
const std = @import("std");
const crypto = std.crypto;
pub const key_len = 32;
pub const tag_len = @import("protocol.zig").TAG_SIZE;

pub const CipherType = enum(u8) {
    chacha20poly1305,
    aes256gcm,
    aes128gcm,
    aegis128l,
    aegis128x2,
    aegis128x4,
    aegis256,
    aegis256x2,
    aegis256x4,

    pub fn fromString(s: []const u8) !CipherType {
        return std.meta.stringToEnum(CipherType, s) orelse error.InvalidCipher;
    }

    fn primitive(comptime self: CipherType) type {
        const impl = crypto.aead;
        return switch (self) {
            .chacha20poly1305 => impl.chacha_poly.ChaCha20Poly1305,
            .aes256gcm => impl.aes_gcm.Aes256Gcm,
            .aes128gcm => impl.aes_gcm.Aes128Gcm,
            .aegis128l => impl.aegis.Aegis128L,
            .aegis128x2 => impl.aegis.Aegis128X2,
            .aegis128x4 => impl.aegis.Aegis128X4,
            .aegis256 => impl.aegis.Aegis256,
            .aegis256x2 => impl.aegis.Aegis256X2,
            .aegis256x4 => impl.aegis.Aegis256X4,
        };
    }

    pub fn protocolName(self: CipherType) []const u8 {
        return switch (self) {
            .chacha20poly1305 => "Noise_XX_25519_ChaChaPoly_SHA256",
            .aes256gcm => "Noise_XX_25519_AESGCM_SHA256",
            .aes128gcm => "Noise_XX_25519_AES128GCM_SHA256",
            .aegis128l => "Noise_XX_25519_AEGIS128L_SHA256",
            .aegis128x2 => "Noise_XX_25519_AEGIS128X2_SHA256",
            .aegis128x4 => "Noise_XX_25519_AEGIS128X4_SHA256",
            .aegis256 => "Noise_XX_25519_AEGIS256_SHA256",
            .aegis256x2 => "Noise_XX_25519_AEGIS256X2_SHA256",
            .aegis256x4 => "Noise_XX_25519_AEGIS256X4_SHA256",
        };
    }

    pub fn nonceLen(self: CipherType) usize {
        return switch (self) {
            inline else => |cipher| cipher.primitive().nonce_length,
        };
    }
};

pub const Phase = enum(u8) { handshake, transport };

/// The v2 handshake pads a 12-byte nonce on the right. Transport counters
/// occupy the final eight bytes even for the longer AEGIS nonces.
pub fn nonce(comptime size: usize, phase: Phase, seq: u64) [size]u8 {
    var bytes: [size]u8 = @splat(0);
    const offset = if (phase == .handshake) 4 else size - 8;
    std.mem.writeInt(u64, bytes[offset..][0..8], seq, .little);
    return bytes;
}

pub const Operation = enum(u8) { encrypt, decrypt };

/// Only fixed-layout scalars and pointers cross the object boundary.
/// src and dst may be identical. This is an internal ABI, never wire data.
pub const Request = extern struct {
    key: *const [key_len]u8,
    tag: *[tag_len]u8,
    src: [*]const u8,
    dst: [*]u8,
    len: usize,
    ad: [*]const u8,
    ad_len: usize,
    seq: u64,
    kind: CipherType,
    phase: Phase,
    op: Operation,

    pub fn run(self: *const Request, comptime aes_only: bool) bool {
        switch (self.kind) {
            inline else => |cipher| {
                if (aes_only and cipher == .chacha20poly1305) return false;
                const Aead = cipher.primitive();
                const n = nonce(Aead.nonce_length, self.phase, self.seq);
                const k = self.key[0..Aead.key_length].*;
                const dst = self.dst[0..self.len];
                const src = self.src[0..self.len];
                const ad = self.ad[0..self.ad_len];
                switch (self.op) {
                    .encrypt => Aead.encrypt(dst, self.tag, src, ad, n, k),
                    .decrypt => Aead.decrypt(dst, src, self.tag.*, ad, n, k) catch return false,
                }
                return true;
            },
        }
    }
};
