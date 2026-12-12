//! Test exactly the instruction sets used by the separate AEAD object.
//! Run once at cipher setup. No capability probes on the frame path.
const std = @import("std");
const builtin = @import("builtin");

pub fn available() bool {
    return switch (builtin.cpu.arch) {
        .aarch64 => builtin.os.tag == .linux and armReady(std.c.getauxval(std.elf.AT.HWCAP)),
        .x86_64 => x86Ready(cpuidFeatures(), readXcr0),
        else => false,
    };
}

// Linux arm64 ELF HWCAP. AES and polynomial multiply are distinct
// capabilities, even though Zig enables both primitives with +aes.
fn armReady(hwcaps: usize) bool {
    const asimd = 1 << 1;
    const aes = 1 << 3;
    const pmull = 1 << 4;
    const required = asimd | aes | pmull;
    return hwcaps & required == required;
}

fn cpuidFeatures() u32 {
    var eax: u32 = undefined;
    var ebx: u32 = undefined;
    var ecx: u32 = undefined;
    var edx: u32 = undefined;
    asm volatile ("cpuid"
        : [_] "={eax}" (eax),
          [_] "={ebx}" (ebx),
          [_] "={ecx}" (ecx),
          [_] "={edx}" (edx),
        : [_] "{eax}" (@as(u32, 1)),
          [_] "{ecx}" (@as(u32, 0)),
    );
    return ecx;
}

fn readXcr0() u32 {
    return asm volatile ("xgetbv"
        : [_] "={eax}" (-> u32),
        : [_] "{ecx}" (@as(u32, 0)),
        : .{ .edx = true });
}

// Leaf 1 ECX. AVX implies SSE3, SSSE3, SSE4.1 and SSE4.2 in Zig's target
// model. Never execute XGETBV until XSAVE and OSXSAVE have been confirmed.
const sse = (1 << 0) | (1 << 9) | (1 << 19) | (1 << 20);
const aesni = 1 << 25;
const pclmul = 1 << 1;
const xsave = (1 << 26) | (1 << 27);
const avx = 1 << 28;
const x86_required = sse | aesni | pclmul | xsave | avx;

fn x86Ready(ecx: u32, comptime xcr0: fn () u32) bool {
    if (ecx & x86_required != x86_required) return false;
    // The OS must preserve both XMM and YMM state.
    return xcr0() & 0b110 == 0b110;
}

test "only complete CPU and OS support permits acceleration" {
    try std.testing.expect(armReady(0x1a));
    for ([_]usize{ 0, 0x08, 0x0a, 0x12, 0x18 }) |partial|
        try std.testing.expect(!armReady(partial));

    const Xcr = struct {
        fn unsupported() u32 {
            unreachable;
        }
        fn xmm() u32 {
            return 0b011;
        }
        fn ymm() u32 {
            return 0b111;
        }
    };
    for ([_]u5{ 0, 1, 9, 19, 20, 25, 26, 27, 28 }) |bit| {
        const partial = @as(u32, x86_required) ^ (@as(u32, 1) << bit);
        try std.testing.expect(!x86Ready(partial, Xcr.unsupported));
    }
    try std.testing.expect(!x86Ready(x86_required, Xcr.xmm));
    try std.testing.expect(x86Ready(x86_required, Xcr.ymm));
}
