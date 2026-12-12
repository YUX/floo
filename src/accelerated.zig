//! Compiled as a separate object, with only the features checked in aes_cpu.zig.
const std = @import("std");
const aead = @import("aead.zig");

comptime {
    if (!std.crypto.core.aes.has_hardware_support)
        @compileError("accelerated object requires hardware AES");
}

export fn floo_aead_accelerated(request: *const aead.Request) bool {
    return request.run(true);
}
