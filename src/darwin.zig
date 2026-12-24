//! macOS sandbox backend: synthesize a Sandbox kext profile (SBPL) from
//! the agent-jail CLI verbs, then exec sandbox-exec(1).
//!
//! sandbox-exec is part of macOS — same status as chmod or kill. Apple
//! has marked it deprecated since 10.5 and it still works on every
//! shipping version (verified through Sequoia 15). Chromium, Docker, and
//! every macOS sandboxing tool sit on it for the same reason: the
//! framework alternative (sandbox_init_with_parameters) is SPI with no
//! API contract, and the kernel mechanism is identical either way.
//!
//! The profile starts from "(allow default)": SBPL has no default-deny
//! that leaves the child able to reach /usr/lib, /System, dyld and the
//! dynamic linker cache, so reads stay open outside the hidden paths.
//! Writes are limited: with any path verb the profile denies every write,
//! then allows writes where the sandbox needs them, then renders the verbs:
//!   (deny file-write*)                     every write
//!   (allow file-write* (subpath ...))      the temp folders: /private/tmp
//!                                          and the resolved $TMPDIR (its
//!                                          per-user /private/var/folders
//!                                          folder when it lies there)
//!   (allow file-write* (literal ...))      the devices a shell writes:
//!                                          /dev/null, /dev/zero, /dev/tty,
//!                                          /dev/random, /dev/urandom,
//!                                          /dev/dtracehelper, /dev/fd/*
//!   --rw PATH   →  (allow file-read* file-write* (subpath "<realpath>"))
//!   --ro PATH   →  (allow file-read* (subpath "<realpath>"))
//!                  (deny file-write* (subpath "<realpath>"))
//!   --hide PATH →  (deny  file-read* file-write* (subpath "<realpath>"))
//!   --list PATH →  no-op. On macOS, default-allow already permits
//!                  `openat(PATH, O_DIRECTORY)`. The flag exists only
//!                  for Linux parity; accepting it on both platforms
//!                  lets callers write one set of arguments.
//! Reads of paths outside the verbs stay allowed; the probe reports that
//! limit.
//!
//! Rule order matters: SBPL evaluates later-wins for overlapping subpaths,
//! so the rules go from general to specific: the write denial and the
//! temp and device allowances first, then the verbs from the shortest
//! resolved path to the longest, and on the same path the hide comes last.
//! The more specific path wins either way: `--hide /data --rw
//! /data/workspaces/own` opens the own workspace while its peers stay
//! denied, `--rw $HOME --hide $HOME/.config/app` keeps the hidden folder
//! denied inside the read-write home, and `--rw /work --ro /work/vendor`
//! keeps the vendored tree read-only.
//!
//! `realpath(3)` is mandatory: the kernel matches against the resolved
//! path, not the symlink. /tmp is a symlink to /private/tmp on every Mac,
//! so a profile that mentions /tmp without resolving silently has no
//! effect. realpath collapses the symlink chain.

const std = @import("std");
const builtin = @import("builtin");

pub const Error = error{
    PathTooLong,
    OutOfMemory,
    InvalidSocketPath,
};

/// True on macOS. Other Apple platforms (iOS, tvOS) also ship the Sandbox
/// kext, but agent-jail isn't built for them, so we keep this narrow.
pub fn isAvailable() bool {
    return builtin.os.tag == .macos;
}

pub const Policy = struct {
    rw: []const []const u8,
    ro: []const []const u8,
    hide: []const []const u8,
    /// Accepted for cross-platform parity with Landlock's `--list`.
    /// macOS doesn't need it — default-allow permits dir-handle opens
    /// without a rule — so we render nothing.
    list: []const []const u8 = &.{},
    unix_sockets: []const []const u8 = &.{},
    /// Network rules; null leaves the network open.
    network: ?Network = null,
    /// The caller's $TMPDIR, writable under the write limit with its
    /// per-user folder; null for none.
    tmpdir: ?[]const u8 = null,

    fn hasPathRules(self: Policy) bool {
        return self.rw.len > 0 or self.ro.len > 0 or self.hide.len > 0 or self.list.len > 0;
    }
};

/// The devices a shell and common tools open for writing.
const writable_devices =
    \\(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty") (literal "/dev/random") (literal "/dev/urandom") (literal "/dev/dtracehelper") (subpath "/dev/fd"))
    \\
;

/// The limited network (policy `none` or `endpoints`), rendered as:
///   (deny network*)                          every socket operation
///   (allow network-outbound (remote tcp "localhost:PORT"))     the endpoint
///   (allow network-outbound (remote unix-socket (literal P)))  each socket in
///                                            `unix_sockets` (endpoint included)
///   (allow network-bind network-inbound (local ip "localhost:*")) and
///   (allow network-outbound (remote ip "localhost:*"))  with `allow_listen`:
///                                            Seatbelt cannot tell the sandbox's
///                                            own listeners from other loopback
///                                            services, so every loopback port
///                                            becomes reachable
///   (deny mach-lookup (global-name "com.apple.dnssd.service"))  name lookups
///   (allow mach-lookup (global-name "com.apple.trustd.agent"))  certificate
///                                            checks of Go programs
pub const Network = struct {
    endpoint_port: ?u16 = null,
    allow_listen: bool = false,
};

/// Render the policy as a Sandbox profile string. The caller owns the
/// returned slice (allocated from `arena`).
pub fn renderProfile(arena: std.mem.Allocator, policy: Policy) Error![]const u8 {
    var buf: std.ArrayList(u8) = .empty;
    errdefer buf.deinit(arena);

    try buf.appendSlice(arena, "(version 1)\n(allow default)\n");

    // The write limit and its allowances come first, so every verb below
    // overrides them (see the header comment).
    if (policy.hasPathRules()) {
        try buf.appendSlice(arena, "(deny file-write*)\n");
        try writeRule(arena, &buf, "allow", "file-write*", "/private/tmp");
        if (policy.tmpdir) |t| {
            var resolved_buf: [std.fs.max_path_bytes]u8 = undefined;
            if (realpath(t, &resolved_buf)) |resolved| {
                if (!std.mem.eql(u8, resolved, "/private/tmp"))
                    try writeRule(arena, &buf, "allow", "file-write*", userTempFolder(resolved));
            } else |_| {}
        }
        try buf.appendSlice(arena, writable_devices);
    }

    // Shorter paths first, so a rule on a path inside another one comes
    // after it and wins; on the same path read-only, then read-write, then
    // hide, so the hide wins (see the header comment).
    var rules: std.ArrayList(PathRule) = .empty;
    defer {
        for (rules.items) |r| arena.free(r.path);
        rules.deinit(arena);
    }
    for (policy.ro) |p| try addRule(arena, &rules, .read_only, p);
    for (policy.rw) |p| try addRule(arena, &rules, .read_write, p);
    for (policy.hide) |p| try addRule(arena, &rules, .hide, p);
    std.mem.sort(PathRule, rules.items, {}, PathRule.lessThan);
    for (rules.items) |r| switch (r.kind) {
        .read_only => {
            try writeRule(arena, &buf, "allow", "file-read*", r.path);
            try writeRule(arena, &buf, "deny", "file-write*", r.path);
        },
        .read_write => try writeRule(arena, &buf, "allow", "file-read* file-write*", r.path),
        .hide => try writeRule(arena, &buf, "deny", "file-read* file-write*", r.path),
    };
    // `--list` is a no-op on macOS (see header comment).

    if (policy.network) |net| {
        try buf.appendSlice(arena, "(deny network*)\n");
        if (net.endpoint_port) |port| try buf.print(arena, "(allow network-outbound (remote tcp \"localhost:{d}\"))\n", .{port});
        if (net.allow_listen) {
            try buf.appendSlice(arena, "(allow network-bind network-inbound (local ip \"localhost:*\"))\n");
            try buf.appendSlice(arena, "(allow network-outbound (remote ip \"localhost:*\"))\n");
        }
        try buf.appendSlice(arena, "(deny mach-lookup (global-name \"com.apple.dnssd.service\"))\n");
        try buf.appendSlice(arena, "(allow mach-lookup (global-name \"com.apple.trustd.agent\"))\n");
        try writeUnixSockets(arena, &buf, policy.unix_sockets);
    } else if (policy.unix_sockets.len > 0) {
        try buf.appendSlice(arena, "(deny network-outbound (remote unix-socket))\n");
        try writeUnixSockets(arena, &buf, policy.unix_sockets);
    }

    return buf.toOwnedSlice(arena);
}

fn writeUnixSockets(arena: std.mem.Allocator, buf: *std.ArrayList(u8), paths: []const []const u8) Error!void {
    {
        for (paths) |p| {
            var resolved_buf: [std.fs.max_path_bytes]u8 = undefined;
            // Never silently drop a requested socket grant. The endpoint must
            // exist before spawning so symlinks resolve to the kernel's path.
            const resolved = realpath(p, &resolved_buf) catch return error.InvalidSocketPath;
            try buf.appendSlice(arena, "(allow network-outbound (remote unix-socket (literal ");
            try writeQuoted(arena, buf, resolved);
            try buf.appendSlice(arena, ")))\n");
        }
    }
}

/// The folder of `resolved_tmpdir` that becomes writable: the per-user
/// folder /private/var/folders/XX/NAME when $TMPDIR lies inside one (its
/// T, C and 0 folders hold the user's temp and cache files), else
/// $TMPDIR itself.
fn userTempFolder(resolved_tmpdir: []const u8) []const u8 {
    const root = "/private/var/folders/";
    if (!std.mem.startsWith(u8, resolved_tmpdir, root)) return resolved_tmpdir;
    var end = root.len;
    var parts: usize = 0;
    while (end < resolved_tmpdir.len) : (end += 1) {
        if (resolved_tmpdir[end] == '/') {
            parts += 1;
            if (parts == 2) break;
        }
    }
    if (parts == 0 or end == root.len) return resolved_tmpdir;
    return resolved_tmpdir[0..end];
}

const PathRule = struct {
    kind: enum { read_only, read_write, hide },
    /// The resolved path, owned by the caller's allocator.
    path: []const u8,

    fn lessThan(_: void, a: PathRule, b: PathRule) bool {
        if (a.path.len != b.path.len) return a.path.len < b.path.len;
        return @intFromEnum(a.kind) < @intFromEnum(b.kind);
    }
};

/// Resolve `path` and add its rule. Missing paths are silently skipped —
/// matches Linux behavior where --ro on a nonexistent path is filtered out
/// and --hide is documented as a no-op on missing paths. The kernel doesn't
/// need a rule for a path that doesn't exist anyway.
fn addRule(arena: std.mem.Allocator, rules: *std.ArrayList(PathRule), kind: @FieldType(PathRule, "kind"), path: []const u8) Error!void {
    var resolved_buf: [std.fs.max_path_bytes]u8 = undefined;
    const resolved = realpath(path, &resolved_buf) catch return;
    const owned = try arena.dupe(u8, resolved);
    errdefer arena.free(owned);
    try rules.append(arena, .{ .kind = kind, .path = owned });
}

fn writeRule(
    arena: std.mem.Allocator,
    buf: *std.ArrayList(u8),
    verb: []const u8,
    operations: []const u8,
    resolved: []const u8,
) Error!void {
    try buf.print(arena, "({s} {s} (subpath ", .{ verb, operations });
    try writeQuoted(arena, buf, resolved);
    try buf.appendSlice(arena, "))\n");
}

// Filesystem and socket rules share SBPL string escaping; paths are data,
// never profile expressions, even when they contain quotes or backslashes.
fn writeQuoted(arena: std.mem.Allocator, buf: *std.ArrayList(u8), value: []const u8) Error!void {
    try buf.append(arena, '"');
    for (value) |ch| switch (ch) {
        '"', '\\' => {
            try buf.append(arena, '\\');
            try buf.append(arena, ch);
        },
        else => try buf.append(arena, ch),
    };
    try buf.append(arena, '"');
}

/// Resolve symlinks via realpath(3). Returns a slice into `out` of the
/// resolved path (no trailing NUL).
fn realpath(path: []const u8, out: *[std.fs.max_path_bytes]u8) ![]const u8 {
    var pathz_buf: [std.fs.max_path_bytes]u8 = undefined;
    const pathz = std.fmt.bufPrintZ(&pathz_buf, "{s}", .{path}) catch return error.OutOfMemory;

    const ret = c.realpath(pathz.ptr, out);
    if (ret == null) return error.OutOfMemory;
    var i: usize = 0;
    while (i < out.len and out[i] != 0) : (i += 1) {}
    return out[0..i];
}

const c = struct {
    extern "c" fn realpath(path: [*:0]const u8, resolved: *[std.fs.max_path_bytes]u8) ?[*]u8;
};

// ── Tests ───────────────────────────────────────────────────────────

test "renderProfile emits the expected SBPL skeleton" {
    if (builtin.os.tag != .macos) return error.SkipZigTest;

    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Use real, existing paths so realpath can resolve them.
    const out = try renderProfile(arena, .{
        .rw = &.{"/tmp"},
        .ro = &.{"/usr"},
        .hide = &.{"/etc"},
    });

    try std.testing.expect(std.mem.indexOf(u8, out, "(version 1)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "(allow default)") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "file-read* file-write*") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "(deny ") != null);
    // /tmp must be resolved to /private/tmp on macOS.
    try std.testing.expect(std.mem.indexOf(u8, out, "/private/tmp") != null);
}

test "empty policy returns an owned slice without socket restrictions" {
    // Without an allowlist, Unix socket access is unrestricted.
    const out = try renderProfile(std.testing.allocator, .{ .rw = &.{}, .ro = &.{}, .hide = &.{} });
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings("(version 1)\n(allow default)\n", out);
}

test "SBPL quoting escapes expression delimiters in every path rule" {
    var buf: std.ArrayList(u8) = .empty;
    defer buf.deinit(std.testing.allocator);
    try writeQuoted(std.testing.allocator, &buf, "a\"b\\c");
    try std.testing.expectEqualStrings("\"a\\\"b\\\\c\"", buf.items);
}

test "profile construction releases allocations at every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            const out = try renderProfile(allocator, .{
                .rw = &.{ "/tmp", "/tmp", "/tmp", "/tmp" },
                .ro = &.{"/usr"},
                .hide = &.{},
                .unix_sockets = &.{ "/tmp", "/tmp" },
            });
            defer allocator.free(out);
        }
    }.run, .{});
}

test "missing socket grants are errors rather than silently omitted rules" {
    if (builtin.os.tag != .macos) return error.SkipZigTest;
    try std.testing.expectError(error.InvalidSocketPath, renderProfile(std.testing.allocator, .{
        .rw = &.{},
        .ro = &.{},
        .hide = &.{},
        .unix_sockets = &.{"/definitely/missing/agent-jail.sock"},
    }));
}

test "limited network renders the endpoint port, name-lookup refusal and trustd" {
    const out = try renderProfile(std.testing.allocator, .{ .rw = &.{}, .ro = &.{}, .hide = &.{}, .network = .{ .endpoint_port = 8790 } });
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings(
        \\(version 1)
        \\(allow default)
        \\(deny network*)
        \\(allow network-outbound (remote tcp "localhost:8790"))
        \\(deny mach-lookup (global-name "com.apple.dnssd.service"))
        \\(allow mach-lookup (global-name "com.apple.trustd.agent"))
        \\
    , out);
}

test "network none allows nothing but keeps trustd; listen opens loopback" {
    const none = try renderProfile(std.testing.allocator, .{ .rw = &.{}, .ro = &.{}, .hide = &.{}, .network = .{} });
    defer std.testing.allocator.free(none);
    try std.testing.expect(std.mem.indexOf(u8, none, "(deny network*)\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, none, "remote tcp") == null);
    try std.testing.expect(std.mem.indexOf(u8, none, "local ip") == null);

    const listen = try renderProfile(std.testing.allocator, .{ .rw = &.{}, .ro = &.{}, .hide = &.{}, .network = .{ .endpoint_port = 1, .allow_listen = true } });
    defer std.testing.allocator.free(listen);
    try std.testing.expect(std.mem.indexOf(u8, listen, "(allow network-bind network-inbound (local ip \"localhost:*\"))\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, listen, "(allow network-outbound (remote ip \"localhost:*\"))\n") != null);
}

test "unix socket endpoint and listed sockets follow the network denial" {
    // /tmp resolves to itself on Linux and to /private/tmp on macOS.
    const out = try renderProfile(std.testing.allocator, .{ .rw = &.{}, .ro = &.{}, .hide = &.{}, .unix_sockets = &.{"/tmp"}, .network = .{} });
    defer std.testing.allocator.free(out);
    const deny = std.mem.indexOf(u8, out, "(deny network*)").?;
    const allow = std.mem.indexOf(u8, out, "(allow network-outbound (remote unix-socket (literal \"").?;
    try std.testing.expect(allow > deny);
    try std.testing.expect(std.mem.indexOf(u8, out, "(deny network-outbound (remote unix-socket))") == null);
}

test "hidden paths win over the grant around them, grants inside a hidden path over it" {
    // System paths with no symbolic links on Linux and macOS, so realpath
    // keeps them.
    for ([_][*:0]const u8{ "/usr/share/doc", "/usr/share/man", "/usr/bin" }) |p| {
        if (std.c.access(p, 0) != 0) return error.SkipZigTest;
    }
    // A read-write tree, a hidden folder inside it and a read-only folder
    // inside that; a read-write folder inside the hidden one; one path both
    // granted and hidden.
    const out = try renderProfile(std.testing.allocator, .{
        .rw = &.{ "/usr/bin", "/usr/share/man", "/usr" },
        .ro = &.{"/usr/share/doc"},
        .hide = &.{ "/usr/share", "/usr/bin" },
    });
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings(
        \\(version 1)
        \\(allow default)
        \\(deny file-write*)
        \\(allow file-write* (subpath "/private/tmp"))
        \\(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty") (literal "/dev/random") (literal "/dev/urandom") (literal "/dev/dtracehelper") (subpath "/dev/fd"))
        \\(allow file-read* file-write* (subpath "/usr"))
        \\(allow file-read* file-write* (subpath "/usr/bin"))
        \\(deny file-read* file-write* (subpath "/usr/bin"))
        \\(deny file-read* file-write* (subpath "/usr/share"))
        \\(allow file-read* (subpath "/usr/share/doc"))
        \\(deny file-write* (subpath "/usr/share/doc"))
        \\(allow file-read* file-write* (subpath "/usr/share/man"))
        \\
    , out);
}

test "path verbs limit writes: temp folders and devices stay writable, read-only paths inside read-write ones do not" {
    for ([_][*:0]const u8{ "/usr/share/doc", "/usr" }) |p| {
        if (std.c.access(p, 0) != 0) return error.SkipZigTest;
    }
    const out = try renderProfile(std.testing.allocator, .{ .rw = &.{"/usr"}, .ro = &.{"/usr/share/doc"}, .hide = &.{} });
    defer std.testing.allocator.free(out);
    try std.testing.expectEqualStrings(
        \\(version 1)
        \\(allow default)
        \\(deny file-write*)
        \\(allow file-write* (subpath "/private/tmp"))
        \\(allow file-write* (literal "/dev/null") (literal "/dev/zero") (literal "/dev/tty") (literal "/dev/random") (literal "/dev/urandom") (literal "/dev/dtracehelper") (subpath "/dev/fd"))
        \\(allow file-read* file-write* (subpath "/usr"))
        \\(allow file-read* (subpath "/usr/share/doc"))
        \\(deny file-write* (subpath "/usr/share/doc"))
        \\
    , out);

    // Hidden paths alone limit writes too; a list-only path as well.
    const hide_only = try renderProfile(std.testing.allocator, .{ .rw = &.{}, .ro = &.{}, .hide = &.{"/usr"} });
    defer std.testing.allocator.free(hide_only);
    try std.testing.expect(std.mem.indexOf(u8, hide_only, "(deny file-write*)\n") != null);
    const list_only = try renderProfile(std.testing.allocator, .{ .rw = &.{}, .ro = &.{}, .hide = &.{}, .list = &.{"/"} });
    defer std.testing.allocator.free(list_only);
    try std.testing.expect(std.mem.indexOf(u8, list_only, "(deny file-write*)\n") != null);

    // Without path verbs (network or socket rules only) writes stay open.
    const net_only = try renderProfile(std.testing.allocator, .{ .rw = &.{}, .ro = &.{}, .hide = &.{}, .network = .{} });
    defer std.testing.allocator.free(net_only);
    try std.testing.expect(std.mem.indexOf(u8, net_only, "file-write") == null);
}

test "TMPDIR is writable through its per-user folder" {
    try std.testing.expectEqualStrings("/private/var/folders/zz/abc_123", userTempFolder("/private/var/folders/zz/abc_123/T"));
    try std.testing.expectEqualStrings("/private/var/folders/zz/abc_123", userTempFolder("/private/var/folders/zz/abc_123"));
    try std.testing.expectEqualStrings("/Users/u/tmp", userTempFolder("/Users/u/tmp"));

    // /usr stands in for a resolved $TMPDIR that exists on every test host.
    if (std.c.access("/usr", 0) != 0) return error.SkipZigTest;
    const out = try renderProfile(std.testing.allocator, .{ .rw = &.{}, .ro = &.{}, .hide = &.{"/nonexistent-agent-jail"}, .tmpdir = "/usr" });
    defer std.testing.allocator.free(out);
    const tmp = std.mem.indexOf(u8, out, "(allow file-write* (subpath \"/private/tmp\"))\n").?;
    const user = std.mem.indexOf(u8, out, "(allow file-write* (subpath \"/usr\"))\n").?;
    try std.testing.expect(user > tmp);
}
