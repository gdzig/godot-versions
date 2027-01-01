pub const PackageRole = enum { root, dependency };

// TODO(zig-0.18): Remove the builder field and dependencyFromBuildZig paths.
/// Find the tool registered by this package, even when the caller renamed it.
pub fn godotTool(b: *Build, comptime owner: type, comptime role: PackageRole) Build.LazyPath {
    if (role == .root) {
        const package = if (comptime @hasField(Build, "package")) b.package else b;
        return package.named_lazy_paths.get("godot_tool").?;
    }
    if (comptime @hasDecl(Build, "dependencyFromBuildZig")) {
        return b.dependencyFromBuildZig(owner, .{}).namedLazyPath("godot_tool");
    }

    // Master indexes dependencies by their name in the caller's manifest.
    const packages = @import("root").dependencies.packages;
    inline for (@typeInfo(packages).@"struct".decl_names) |hash| {
        const pkg = @field(packages, hash);
        if (@hasDecl(pkg, "build_zig") and pkg.build_zig == owner) {
            for (b.package.available_deps) |dep| {
                if (std.mem.eql(u8, dep[1], hash)) {
                    return b.dependency(dep[0], .{}).namedLazyPath("godot_tool");
                }
            }
        }
    }
    @panic("godot-versions must be a direct dependency of the calling package");
}

const std = @import("std");
const Build = std.Build;
