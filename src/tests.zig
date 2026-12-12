// One test binary so imported suites are discovered exactly once.
test {
    _ = @import("client.zig");
    _ = @import("app.zig");
    _ = @import("server.zig");
    _ = @import("common.zig");
    _ = @import("config.zig");
    _ = @import("proxy.zig");
    _ = @import("noise.zig");
    _ = @import("aes_cpu.zig");
    _ = @import("protocol.zig");
    _ = @import("tunnel.zig");
    _ = @import("transport/channel.zig");
    _ = @import("runtime/send_buffers.zig");
    _ = @import("runtime/stream_table.zig");
    _ = @import("runtime/inbox.zig");
    _ = @import("runtime/poll_loop.zig");
    _ = @import("udp_session.zig");
}
