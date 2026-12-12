const std = @import("std");
const builtin = @import("builtin");

fn configureCpuModel(target_label: []const u8, query: *std.Target.Query, cpu_name_raw: []const u8) void {
    const cpu_name = std.mem.trim(u8, cpu_name_raw, " \t\r\n");
    if (cpu_name.len == 0) return;

    if (std.mem.eql(u8, cpu_name, "native")) {
        query.cpu_model = .native;
        return;
    }
    if (std.mem.eql(u8, cpu_name, "baseline")) {
        query.cpu_model = .baseline;
        return;
    }

    const arch = query.cpu_arch orelse builtin.target.cpu.arch;
    const parsed = arch.parseCpuModel(cpu_name);

    if (parsed) |model| {
        query.cpu_model = .{ .explicit = model };
    } else {
        std.debug.print(
            "Warning: CPU model '{s}' not valid for target {s}; using baseline\n",
            .{ cpu_name, target_label },
        );
        query.cpu_model = .baseline;
    }
}

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const manifest = @import("build.zig.zon");
    const version = b.option([]const u8, "version", "Version string for --version and handshake") orelse manifest.version;
    const dispatch = b.option(bool, "cpu_dispatch", "Enable runtime AES selection for portable binaries") orelse true;
    const platform = Platform.init(b, target, optimize, version, dispatch);

    inline for (apps) |app| {
        const exe = platform.executable(b, app);
        b.installArtifact(exe);
        const run = b.addRunArtifact(exe);
        run.addPassthruArgs();
        b.step(app.role, "Run " ++ app.name).dependOn(&run.step);
    }

    const tests = b.addTest(.{ .root_module = platform.module(b, "src/tests.zig") });
    b.step("test", "Run unit tests").dependOn(&b.addRunArtifact(tests).step);

    // Cross-platform release matrix
    const ReleaseTarget = struct {
        name: []const u8,
        query: std.Target.Query,
        cpu: ?[]const u8 = null,
    };

    const release_cpu_option = b.option([]const u8, "release_cpu", "Override CPU model for release-all targets (e.g. haswell, znver3, baseline, native)");

    const release_targets = [_]ReleaseTarget{
        .{ .name = "x86_64-linux-gnu", .query = .{
            .cpu_arch = .x86_64,
            .os_tag = .linux,
            .abi = .gnu,
        } },
        .{ .name = "x86_64-linux-gnu-haswell", .query = .{
            .cpu_arch = .x86_64,
            .os_tag = .linux,
            .abi = .gnu,
        }, .cpu = "haswell" },
        .{ .name = "x86_64-linux-musl", .query = .{
            .cpu_arch = .x86_64,
            .os_tag = .linux,
            .abi = .musl,
        } },
        .{ .name = "aarch64-linux-gnu", .query = .{
            .cpu_arch = .aarch64,
            .os_tag = .linux,
            .abi = .gnu,
        } },
        .{ .name = "aarch64-linux-gnu-neoverse-n1", .query = .{
            .cpu_arch = .aarch64,
            .os_tag = .linux,
            .abi = .gnu,
        }, .cpu = "neoverse_n1" },
        .{
            .name = "aarch64-linux-gnu-rpi4",
            .query = .{
                // BCM2711 omits the optional crypto extensions enabled by
                // Zig's generic Cortex-A72 model. Keep the remaining CPU tuning.
                .cpu_features_sub = std.Target.aarch64.featureSet(&.{ .crypto, .aes, .sha2 }),
                .cpu_arch = .aarch64,
                .os_tag = .linux,
                .abi = .gnu,
            },
            .cpu = "cortex_a72",
        },
        .{ .name = "x86_64-macos", .query = .{
            .cpu_arch = .x86_64,
            .os_tag = .macos,
        } },
        .{ .name = "x86_64-macos-haswell", .query = .{
            .cpu_arch = .x86_64,
            .os_tag = .macos,
        }, .cpu = "haswell" },
        .{ .name = "aarch64-macos-m1", .query = .{
            .cpu_arch = .aarch64,
            .os_tag = .macos,
        }, .cpu = "apple_m1" },
    };

    const release_step = b.step("release-all", "Build release binaries for common platforms");

    inline for (release_targets) |cfg| {
        var target_query = cfg.query;

        if (release_cpu_option) |cpu_name_raw| {
            configureCpuModel(cfg.name, &target_query, cpu_name_raw);
        } else if (cfg.cpu) |cpu_name| {
            configureCpuModel(cfg.name, &target_query, cpu_name);
        }

        const resolved_target = b.resolveTargetQuery(target_query);
        const release = Platform.init(b, resolved_target, .fast, version, dispatch);
        const dest = b.pathJoin(&.{ "release", cfg.name });
        inline for (apps) |app| {
            const exe = release.executable(b, app);
            release_step.dependOn(&b.addInstallArtifact(exe, .{
                .dest_dir = .{ .override = .{ .custom = dest } },
            }).step);
        }
    }
}

const App = struct { name: []const u8, role: []const u8 };
const apps = [_]App{
    .{ .name = "floos", .role = "server" },
    .{ .name = "flooc", .role = "client" },
};

/// The client, server and tests share the same target and crypto object.
const Platform = struct {
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.Optimize,
    options: *std.Build.Step.Options,
    accelerator: ?*std.Build.Step.Compile,

    fn init(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.Optimize, version: []const u8, dispatch: bool) Platform {
        const options = b.addOptions();
        const accelerator = if (dispatch) aesObject(b, target, optimize) else null;
        options.addOption([]const u8, "version", version);
        options.addOption(bool, "runtime_aes", accelerator != null);
        return .{ .target = target, .optimize = optimize, .options = options, .accelerator = accelerator };
    }

    fn module(self: Platform, b: *std.Build, path: []const u8) *std.Build.Module {
        const root = b.createModule(.{
            .root_source_file = b.path(path),
            .target = self.target,
            .optimize = self.optimize,
            .link_libc = true,
        });
        root.addOptions("build_options", self.options);
        if (self.accelerator) |obj| root.addObject(obj);
        return root;
    }

    fn executable(self: Platform, b: *std.Build, comptime app: App) *std.Build.Step.Compile {
        const root = self.module(b, "src/" ++ app.role ++ ".zig");
        root.strip = self.optimize == .fast or self.optimize == .small;
        return b.addExecutable(.{ .name = app.name, .root_module = root });
    }

    /// Only the AEAD entry point may use additional CPU instructions.
    /// Respect explicit exclusions, including those of the Pi 4 build.
    fn aesObject(b: *std.Build, target: std.Build.ResolvedTarget, optimize: std.builtin.Optimize) ?*std.Build.Step.Compile {
        const cpu = target.result.cpu;
        const os = target.result.os.tag;
        const excluded = target.query.cpu_features_sub;
        var query = target.query;
        const features = switch (cpu.arch) {
            .aarch64 => blk: {
                if (os != .linux or cpu.has(.aarch64, .aes) or
                    std.Target.aarch64.featureSetHasAny(excluded, .{ .aes, .crypto })) return null;
                break :blk std.Target.aarch64.featureSet(&.{.aes});
            },
            .x86_64 => blk: {
                const required = .{ .aes, .avx, .pclmul };
                if ((os != .linux and os != .macos) or std.Target.x86.featureSetHasAll(cpu.features, required) or
                    std.Target.x86.featureSetHasAny(excluded, required)) return null;
                break :blk std.Target.x86.featureSet(&.{ .aes, .avx, .pclmul });
            },
            else => return null,
        };
        query.cpu_model = .baseline;
        query.cpu_features_add = features;
        query.cpu_features_sub = .empty;
        const obj = b.addObject(.{
            .name = "floo-aes",
            .use_llvm = true,
            .root_module = b.createModule(.{
                .root_source_file = b.path("src/accelerated.zig"),
                .target = b.resolveTargetQuery(query),
                .optimize = optimize,
                .link_libc = true,
                .pic = true,
            }),
        });
        obj.lto = .none;
        return obj;
    }
};
