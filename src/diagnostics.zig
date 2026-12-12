const std = @import("std");

pub const CheckStatus = enum { ok, warn, fail };

pub fn reportCheck(status: CheckStatus, comptime fmt: []const u8, args: anytype) void {
    const prefix = switch (status) {
        .ok => "[OK] ",
        .warn => "[WARN] ",
        .fail => "[FAIL] ",
    };
    std.debug.print("{s}", .{prefix});
    std.debug.print(fmt, args);
    std.debug.print("\n", .{});
}

/// Each worker owns its counters. Only the main thread reads them for
/// diagnostics. There is no process-wide read-modify-write per frame.
pub const Stats = struct {
    const Counter = std.atomic.Value(u64);
    tx: Counter = .init(0),
    rx: Counter = .init(0),
    ns: Counter = .init(0),
    calls: Counter = .init(0),
    admission_drops: Counter = .init(0),
    udp_read_packets: Counter = .init(0),
    udp_read_bytes: Counter = .init(0),
    udp_sent_packets: Counter = .init(0),
    udp_sent_bytes: Counter = .init(0),
    udp_send_errors: Counter = .init(0),
    udp_rejected: Counter = .init(0),

    pub fn add(counter: *Counter, value: u64) void {
        counter.store(counter.load(.monotonic) +% value, .monotonic);
    }

    pub fn include(self: *Stats, other: *const Stats) void {
        inline for (@typeInfo(Stats).@"struct".field_names) |field|
            add(&@field(self, field), @field(other, field).load(.monotonic));
    }

    pub fn report(self: *const Stats, prefix: []const u8) void {
        const ns = self.ns.load(.monotonic);
        const calls = self.calls.load(.monotonic);
        if (calls > 0) std.debug.print("[PROFILE] {s} encryption total={} ns calls={} avg={} ns\n", .{ prefix, ns, calls, ns / calls });
        const drops = self.admission_drops.load(.monotonic);
        if (drops != 0) std.debug.print("[PROFILE] {s} admission_drops={}\n", .{ prefix, drops });
        const reads = self.udp_read_packets.load(.monotonic);
        const sent = self.udp_sent_packets.load(.monotonic);
        const errors = self.udp_send_errors.load(.monotonic);
        const rejected = self.udp_rejected.load(.monotonic);
        if (reads | sent | errors | rejected != 0) {
            std.debug.print("[PROFILE] {s} udp read_packets={} read_bytes={} sent_packets={} sent_bytes={} send_errors={} rejected={}\n", .{
                prefix,   reads,                                self.udp_read_bytes.load(.monotonic),
                sent,     self.udp_sent_bytes.load(.monotonic), errors,
                rejected,
            });
        }
        const tx = self.tx.load(.monotonic);
        const rx = self.rx.load(.monotonic);
        std.debug.print("[PROFILE] {s} throughput tx={} bytes ({d:.2} MiB) rx={} bytes ({d:.2} MiB)\n", .{ prefix, tx, asMiB(tx), rx, asMiB(rx) });
    }
};

fn asMiB(bytes: u64) f64 {
    return @as(f64, @floatFromInt(bytes)) / (1024.0 * 1024.0);
}
