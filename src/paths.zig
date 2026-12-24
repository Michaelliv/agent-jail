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

/// `path` with its symbolic links resolved into `out`, or `path` itself when
/// it cannot be resolved (it does not exist).
pub fn resolvedOr(path: []const u8, out: *[std.fs.max_path_bytes]u8) []const u8 {
    return realpath(path, out) orelse path;
}

/// True when `path` is `parent` or lies below it, either as written or with
/// the symbolic links of both resolved: a grant named through a link covers
/// a path named by where the link leads, and the other way round.
pub fn isUnderResolved(path: []const u8, parent: []const u8) bool {
    if (isUnder(path, parent)) return true;
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    var parent_buf: [std.fs.max_path_bytes]u8 = undefined;
    return isUnder(resolvedOr(path, &path_buf), resolvedOr(parent, &parent_buf));
}

/// True when `a` and `b` name the same path, either as written (trailing
/// slashes ignored) or with their symbolic links resolved.
pub fn samePath(a: []const u8, b: []const u8) bool {
    if (isUnder(a, b) and isUnder(b, a)) return true;
    var a_buf: [std.fs.max_path_bytes]u8 = undefined;
    var b_buf: [std.fs.max_path_bytes]u8 = undefined;
    return std.mem.eql(u8, resolvedOr(a, &a_buf), resolvedOr(b, &b_buf));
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

test "paths named through a symbolic link match the paths it leads to" {
    const builtin = @import("builtin");
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    var buf: [5][128:0]u8 = undefined;
    const pid = linux.getpid();
    const top = try std.fmt.bufPrintZ(&buf[0], "/tmp/agent-jail-paths-{d}", .{pid});
    const real = try std.fmt.bufPrintZ(&buf[1], "{s}/real", .{top});
    const link = try std.fmt.bufPrintZ(&buf[2], "{s}/link", .{top});
    const via_link = try std.fmt.bufPrintZ(&buf[3], "{s}/link/f", .{top});
    const via_real = try std.fmt.bufPrintZ(&buf[4], "{s}/real/f", .{top});
    try std.testing.expect(linux.errno(linux.mkdir(top, 0o755)) == .SUCCESS);
    defer _ = linux.rmdir(top);
    try std.testing.expect(linux.errno(linux.mkdir(real, 0o755)) == .SUCCESS);
    defer _ = linux.rmdir(real);
    try std.testing.expect(linux.errno(linux.symlink(real, link)) == .SUCCESS);
    defer _ = linux.unlink(link);
    const fd = linux.open(via_real, .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o644);
    try std.testing.expect(linux.errno(fd) == .SUCCESS);
    _ = linux.close(@intCast(fd));
    defer _ = linux.unlink(via_real);

    try std.testing.expect(isUnderResolved(via_real, link));
    try std.testing.expect(isUnderResolved(via_link, real));
    try std.testing.expect(isUnderResolved(via_link, link));
    try std.testing.expect(!isUnderResolved(real, via_link));
    try std.testing.expect(samePath(link, real));
    try std.testing.expect(samePath(via_link, via_real));
    try std.testing.expect(!samePath(link, via_real));
    // Missing paths compare as written.
    try std.testing.expect(isUnderResolved("/definitely/missing/x", "/definitely/missing/"));
    try std.testing.expect(!samePath("/definitely/missing/x", "/definitely/missing/y"));
}

test "realpath resolves dots and reports a missing path" {
    var out: [std.fs.max_path_bytes]u8 = undefined;
    try std.testing.expectEqualStrings("/", realpath("/usr/..", &out).?);
    try std.testing.expect(realpath("/definitely/missing/agent-jail", &out) == null);
}
