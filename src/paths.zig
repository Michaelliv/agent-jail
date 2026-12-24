//! Path helpers shared by the policy, the file layers and the network handler.

const std = @import("std");

/// Resolve every symbolic link of `path` (realpath(3)) into `out`; null when
/// the path is too long, does not exist or cannot be resolved.
pub fn realpath(path: []const u8, out: *[std.fs.max_path_bytes]u8) ?[]const u8 {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch return null;
    if (c.realpath(z.ptr, out) == null) return null;
    return std.mem.sliceTo(out, 0);
}

/// True when `path` is `parent` or lies below it. Trailing slashes are ignored.
pub fn isUnder(path: []const u8, parent: []const u8) bool {
    const p = std.mem.trimEnd(u8, path, "/");
    const g = std.mem.trimEnd(u8, parent, "/");
    if (!std.mem.startsWith(u8, p, g)) return false;
    return p.len == g.len or p[g.len] == '/';
}

const c = struct {
    extern "c" fn realpath(path: [*:0]const u8, resolved: *[std.fs.max_path_bytes]u8) ?[*]u8;
};

test "isUnder matches the path and paths below it, not siblings with the same prefix" {
    try std.testing.expect(isUnder("/usr", "/usr"));
    try std.testing.expect(isUnder("/usr/lib", "/usr/"));
    try std.testing.expect(!isUnder("/usrx", "/usr"));
    try std.testing.expect(!isUnder("/home", "/home/a"));
    try std.testing.expect(isUnder("/anything", "/"));
    try std.testing.expect(isUnder("/", "/"));
}

test "realpath resolves dots and reports a missing path" {
    var out: [std.fs.max_path_bytes]u8 = undefined;
    try std.testing.expectEqualStrings("/", realpath("/usr/..", &out).?);
    try std.testing.expect(realpath("/definitely/missing/agent-jail", &out) == null);
}
