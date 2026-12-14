const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const lib_mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });

    const source_files = &.{"src/ipcrypt2.c"};
    lib_mod.addCSourceFiles(.{ .files = source_files });

    const lib = b.addLibrary(.{
        .linkage = .static,
        .name = "ipcrypt2",
        .root_module = lib_mod,
        .version = .{ .major = 1, .minor = 1, .patch = 13 },
    });

    b.installArtifact(lib);

    b.installDirectory(.{
        .install_dir = .header,
        .install_subdir = "",
        .source_dir = b.path("src/include"),
    });

    const test_step = b.step("test", "Run library tests");

    const ipcrypt2_h = b.path("src/include/ipcrypt2.h");
    const ipcrypt2_c_mod = if (@hasDecl(std.Build, "addTranslateC")) c: {
        const translate_c = b.addTranslateC(.{
            .root_source_file = ipcrypt2_h,
            .target = target,
            .optimize = optimize,
        });
        translate_c.addIncludePath(b.path("src/include"));
        break :c translate_c.createModule();
    } else c: {
        const dep = b.dependencyStep(test_step, "translate_c", .{}) orelse return;
        const translate_c = lazyImportTranslateC() orelse return;
        const translator: translate_c.Translator = .init(b, dep, .{
            .c_source_file = ipcrypt2_h,
            .target = target,
            .optimize = optimize,
            .default_init = true,
        });
        translator.addIncludePath(b.path("src/include"));
        break :c translator.mod;
    };

    const main_tests = b.addTest(
        .{ .root_module = b.createModule(
            .{
                .root_source_file = b.path("src/test/main.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "ipcrypt2", .module = ipcrypt2_c_mod },
                },
            },
        ) },
    );

    main_tests.root_module.addIncludePath(b.path("src/include"));
    main_tests.root_module.linkLibrary(lib);
    if (target.result.os.tag == .windows) {
        main_tests.root_module.linkSystemLibrary("ws2_32", .{});
    }

    const run_main_tests = b.addRunArtifact(main_tests);
    test_step.dependOn(&run_main_tests.step);
}

// Same as b.lazyImport(@This(), "translate_c"), except that it also works when
// this package is used as a dependency.
// Zig 0.18's lazyImport() returns the wrong build.zig in that case:
// https://codeberg.org/ziglang/zig/issues/37985
fn lazyImportTranslateC() ?type {
    const runner = @import("root");
    const deps = runner.dependencies;
    const own_deps = if (runner.root == @This()) deps.root_deps else for (@typeInfo(deps.packages).@"struct".decl_names) |name| {
        const pkg = @field(deps.packages, name);
        if (@hasDecl(pkg, "build_zig") and pkg.build_zig == @This()) break pkg.deps;
    } else unreachable;
    for (own_deps) |dep| {
        if (std.mem.eql(u8, dep[0], "translate_c")) {
            const pkg = @field(deps.packages, dep[1]);
            return if (@hasDecl(pkg, "build_zig")) pkg.build_zig else null;
        }
    }
    unreachable;
}
