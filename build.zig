const std = @import("std");

/// Eigenstaendiger Bau aus dem Manifest.
///
/// Der Projektstarter bindet das lokal konfigurierte SDK ein.
/// Das Manifest beschreibt Name, Klasse, Quellen,
/// Ziel, Imports und Metadaten stehen dort und nirgends sonst.
pub fn build(b: *std.Build) void {
    b.addNamedLazyPath("r4code_pack_core", b.path("Shared/r4pack_core.zig"));
    if (b.option(bool, "exports-only", "Expose dependency inputs") orelse false) return;

    const sdk_build = b.lazyImport(@This(), "r4os_sdk") orelse return;
    const sdk_dep = b.dependencyFromBuildZig(sdk_build, .{});
    const sdk = sdk_build.sdk(b, sdk_dep, .{});
    _ = sdk.addR4MFWithOptions(b.path("module.R4MF"), .{
        .zig_module_roots = &.{b.path("Shared/r4pack_core.zig")},
    });
}
