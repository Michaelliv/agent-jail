//! CLI argument parsing. See `printUsage` in main.zig for the full flag
//! reference.

const std = @import("std");
const mem = std.mem;
const Allocator = mem.Allocator;

const policy = @import("policy.zig");

pub const Error = error{
    HelpRequested,
    VersionRequested,
    MissingValue,
    UnknownFlag,
    InvalidNumber,
    OutOfMemory,
};

/// Paths `--system-ro` expands to. It adds only the entries that exist on
/// this host, so the same list works on Linux, macOS (no /lib), Alpine
/// (no /lib64), etc., without --best-effort.
pub const SYSTEM_RO_PATHS = [_][:0]const u8{
    "/usr",
    "/lib",
    "/lib64",
    "/bin",
    "/sbin",
    "/etc",
    "/usr/sbin",
};

pub const Parsed = struct {
    uid: ?u32 = null,
    gid: ?u32 = null,
    hide: []const []const u8 = &.{},
    rw: []const []const u8 = &.{},
    ro: []const []const u8 = &.{},
    /// `--list PATH` grants the sandbox permission to open PATH as a
    /// directory handle (Landlock READ_DIR only) without granting any
    /// file reads under it. Exists to satisfy runtimes that start with
    /// `openat("/", O_DIRECTORY)` for cwd resolution — Bun, Node, DuckDB,
    /// Python imports, Go's filepath.Walk — on hosts where Landlock is
    /// the only available backend. On macOS the default-allow policy
    /// already permits this; `--list` is a no-op there.
    list: []const []const u8 = &.{},
    /// If nonempty, outbound Unix socket connections are restricted to these paths.
    unix_sockets: []const []const u8 = &.{},
    cwd: ?[]const u8 = null,
    best_effort: bool = false,
    /// `--policy-fd N`: read the policy JSON from descriptor N (until EOF).
    policy_fd: ?i32 = null,
    /// `--refused-fd N`: write one JSON line per refused connection to N.
    refused_fd: ?i32 = null,
    /// `--probe`: print the host's mechanisms as JSON and exit.
    probe: bool = false,
    /// The network and require flags, as given; `policyFromFlags` checks them.
    policy_flags: PolicyFlags = .{},
    /// From the policy (`--policy-fd` or `policyFromFlags`); open in the plain flag form.
    network: policy.Network = .open,
    /// The policy's `require`; null in the plain flag form.
    require: ?policy.Require = null,
    command: []const []const u8 = &.{},

    /// Any of the flags that a policy replaces.
    pub fn hasPolicyFlags(self: Parsed) bool {
        return self.uid != null or self.gid != null or self.hide.len > 0 or self.rw.len > 0 or
            self.ro.len > 0 or self.list.len > 0 or self.unix_sockets.len > 0 or self.best_effort or
            self.policy_flags.any();
    }
};

/// The flags that map one to one onto the policy's network fields and its
/// `require`. Any of them turns the flags into a policy (`policyFromFlags`).
pub const PolicyFlags = struct {
    /// `--network open|none|endpoints`: `network.mode`.
    network: ?[]const u8 = null,
    /// `--endpoint 127.0.0.1:PORT|[::1]:PORT|PATH`: `network.endpoint`.
    endpoint: ?[]const u8 = null,
    /// `--redirect`: `network.redirect`.
    redirect: bool = false,
    /// `--dns synthetic|refuse`: `network.dns`.
    dns: ?[]const u8 = null,
    /// `--allow-loopback-listen`: `network.allowLoopbackListen`.
    allow_loopback_listen: bool = false,
    /// `--require all|best-effort`: `require`.
    require: ?[]const u8 = null,

    pub fn any(self: PolicyFlags) bool {
        return self.network != null or self.endpoint != null or self.redirect or self.dns != null or
            self.allow_loopback_listen or self.require != null;
    }
};

pub fn parse(arena: Allocator, argv: []const [:0]const u8) Error!Parsed {
    var hide: std.ArrayList([]const u8) = .empty;
    var rw: std.ArrayList([]const u8) = .empty;
    var ro: std.ArrayList([]const u8) = .empty;
    var list: std.ArrayList([]const u8) = .empty;
    var unix_sockets: std.ArrayList([]const u8) = .empty;

    var uid: ?u32 = null;
    var gid: ?u32 = null;
    var cwd: ?[]const u8 = null;
    var best_effort = false;
    var policy_fd: ?i32 = null;
    var refused_fd: ?i32 = null;
    var probe = false;
    var policy_flags: PolicyFlags = .{};
    var command: []const []const u8 = &.{};

    var i: usize = 1;
    while (i < argv.len) : (i += 1) {
        const arg = argv[i];

        if (mem.eql(u8, arg, "--")) {
            const rest = argv[i + 1 ..];
            const out = try arena.alloc([]const u8, rest.len);
            for (rest, 0..) |s, j| out[j] = s;
            command = out;
            break;
        }
        if (mem.eql(u8, arg, "-h") or mem.eql(u8, arg, "--help")) return error.HelpRequested;
        if (mem.eql(u8, arg, "-V") or mem.eql(u8, arg, "--version")) return error.VersionRequested;

        if (mem.eql(u8, arg, "--uid")) {
            const v = try takeValue(argv, &i);
            uid = std.fmt.parseInt(u32, v, 10) catch return error.InvalidNumber;
        } else if (mem.eql(u8, arg, "--gid")) {
            const v = try takeValue(argv, &i);
            gid = std.fmt.parseInt(u32, v, 10) catch return error.InvalidNumber;
        } else if (mem.eql(u8, arg, "--hide")) {
            try hide.append(arena, try takeValue(argv, &i));
        } else if (mem.eql(u8, arg, "--rw")) {
            try rw.append(arena, try takeValue(argv, &i));
        } else if (mem.eql(u8, arg, "--ro")) {
            try ro.append(arena, try takeValue(argv, &i));
        } else if (mem.eql(u8, arg, "--list")) {
            try list.append(arena, try takeValue(argv, &i));
        } else if (mem.eql(u8, arg, "--unix-socket")) {
            try unix_sockets.append(arena, try takeValue(argv, &i));
        } else if (mem.eql(u8, arg, "--system-ro")) {
            try appendExisting(arena, &ro, &SYSTEM_RO_PATHS);
        } else if (mem.eql(u8, arg, "--cwd")) {
            cwd = try takeValue(argv, &i);
        } else if (mem.eql(u8, arg, "--best-effort")) {
            best_effort = true;
        } else if (mem.eql(u8, arg, "--policy-fd")) {
            policy_fd = try parseFd(try takeValue(argv, &i));
        } else if (mem.eql(u8, arg, "--refused-fd")) {
            refused_fd = try parseFd(try takeValue(argv, &i));
        } else if (mem.eql(u8, arg, "--probe")) {
            probe = true;
        } else if (mem.eql(u8, arg, "--network")) {
            policy_flags.network = try takeValue(argv, &i);
        } else if (mem.eql(u8, arg, "--endpoint")) {
            policy_flags.endpoint = try takeValue(argv, &i);
        } else if (mem.eql(u8, arg, "--redirect")) {
            policy_flags.redirect = true;
        } else if (mem.eql(u8, arg, "--dns")) {
            policy_flags.dns = try takeValue(argv, &i);
        } else if (mem.eql(u8, arg, "--allow-loopback-listen")) {
            policy_flags.allow_loopback_listen = true;
        } else if (mem.eql(u8, arg, "--require")) {
            policy_flags.require = try takeValue(argv, &i);
        } else {
            return error.UnknownFlag;
        }
    }

    return .{
        .uid = uid,
        .gid = gid,
        .hide = hide.items,
        .rw = rw.items,
        .ro = ro.items,
        .list = list.items,
        .unix_sockets = unix_sockets.items,
        .cwd = cwd,
        .best_effort = best_effort,
        .policy_fd = policy_fd,
        .refused_fd = refused_fd,
        .probe = probe,
        .policy_flags = policy_flags,
        .command = command,
    };
}

/// The policy the flags describe when any network or require flag is given;
/// null for the plain flag form. The policy's rules apply: paths are
/// absolute, an identity has a uid, `--endpoint`, `--dns`, `--redirect`,
/// `--allow-loopback-listen` and `--unix-socket` belong to
/// `--network endpoints`, which needs `--endpoint` and `--dns`. The path
/// flags become `files`, `--uid`/`--gid` the identity, and `--best-effort`
/// is `--require best-effort`. On failure `diag.field` names the flag.
pub fn policyFromFlags(parsed: Parsed, diag: *policy.Diagnostic) policy.Error!?policy.Policy {
    const f = parsed.policy_flags;
    if (!f.any()) return null;

    var out: policy.Policy = .{
        .read_only = try absolutePaths(parsed.ro, "--ro", diag),
        .read_write = try absolutePaths(parsed.rw, "--rw", diag),
        .list_only = try absolutePaths(parsed.list, "--list", diag),
        .hidden = try absolutePaths(parsed.hide, "--hide", diag),
    };

    if (parsed.uid) |uid| {
        out.identity = .{ .uid = uid, .gid = parsed.gid orelse uid };
    } else if (parsed.gid != null) {
        return flagError(diag, "--gid", "needs --uid with the network or require flags");
    }

    if (f.require) |r| {
        if (mem.eql(u8, r, "all")) {
            if (parsed.best_effort) return flagError(diag, "--best-effort", "contradicts --require all");
            out.require = .all;
        } else if (mem.eql(u8, r, "best-effort")) {
            out.require = .best_effort;
        } else return flagError(diag, "--require", "must be all or best-effort");
    } else {
        out.require = if (parsed.best_effort) .best_effort else .all;
    }

    const mode = f.network orelse "open";
    if (mem.eql(u8, mode, "endpoints")) {
        const endpoint = f.endpoint orelse return flagError(diag, "--network endpoints", "needs --endpoint");
        const dns_flag = f.dns orelse return flagError(diag, "--network endpoints", "needs --dns synthetic or --dns refuse");
        const dns: policy.Dns = if (mem.eql(u8, dns_flag, "synthetic"))
            .synthetic
        else if (mem.eql(u8, dns_flag, "refuse"))
            .refuse
        else
            return flagError(diag, "--dns", "must be synthetic or refuse");
        out.network = .{ .endpoints = .{
            .endpoint = try endpointFromFlag(endpoint, diag),
            .unix_sockets = try absolutePaths(parsed.unix_sockets, "--unix-socket", diag),
            .redirect = f.redirect,
            .dns = dns,
            .allow_loopback_listen = f.allow_loopback_listen,
        } };
        return out;
    }

    if (mem.eql(u8, mode, "open")) {
        out.network = .open;
    } else if (mem.eql(u8, mode, "none")) {
        out.network = .none;
    } else return flagError(diag, "--network", "must be open, none or endpoints");
    if (f.endpoint != null) return flagError(diag, "--endpoint", "needs --network endpoints");
    if (f.dns != null) return flagError(diag, "--dns", "needs --network endpoints");
    if (f.redirect) return flagError(diag, "--redirect", "needs --network endpoints");
    if (f.allow_loopback_listen) return flagError(diag, "--allow-loopback-listen", "needs --network endpoints");
    if (parsed.unix_sockets.len > 0) return flagError(diag, "--unix-socket", "needs --network endpoints when the network or require flags are given");
    return out;
}

/// `--endpoint`: an absolute path is a Unix socket, anything else
/// HOST:PORT with HOST 127.0.0.1 or [::1].
fn endpointFromFlag(v: []const u8, diag: *policy.Diagnostic) policy.Error!policy.Endpoint {
    const usage = "must be 127.0.0.1:PORT, [::1]:PORT or an absolute Unix socket path";
    if (v.len > 0 and v[0] == '/') {
        if (v.len > policy.max_unix_path_len) return flagError(diag, "--endpoint", "is longer than a Unix socket path may be");
        return .{ .unix = v };
    }
    const colon = mem.lastIndexOfScalar(u8, v, ':') orelse return flagError(diag, "--endpoint", usage);
    var host = v[0..colon];
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') {
        host = host[1 .. host.len - 1];
    } else if (mem.indexOfScalar(u8, host, ':') != null) {
        return flagError(diag, "--endpoint", usage);
    }
    if (!policy.isEndpointHost(host)) return flagError(diag, "--endpoint", usage);
    const port = std.fmt.parseInt(u16, v[colon + 1 ..], 10) catch 0;
    if (port == 0) return flagError(diag, "--endpoint", "port must be 1-65535");
    return .{ .tcp = .{ .host = host, .port = port } };
}

fn absolutePaths(paths: []const []const u8, flag: []const u8, diag: *policy.Diagnostic) policy.Error![]const []const u8 {
    for (paths) |p| {
        if (p.len == 0 or p[0] != '/') return flagError(diag, flag, "every path must be absolute with the network or require flags");
    }
    return paths;
}

fn flagError(diag: *policy.Diagnostic, flag: []const u8, message: []const u8) policy.Error {
    diag.field = flag;
    diag.message = message;
    return error.InvalidPolicy;
}

/// Append each of `paths` that exists on this host.
fn appendExisting(arena: Allocator, list: *std.ArrayList([]const u8), paths: []const [:0]const u8) Error!void {
    for (paths) |p| if (std.c.access(p.ptr, 0) == 0) try list.append(arena, p);
}

fn parseFd(v: []const u8) Error!i32 {
    return std.fmt.parseInt(i32, v, 10) catch return error.InvalidNumber;
}

fn takeValue(argv: []const [:0]const u8, i: *usize) Error![]const u8 {
    if (i.* + 1 >= argv.len or mem.eql(u8, argv[i.* + 1], "--")) return error.MissingValue;
    i.* += 1;
    return argv[i.*];
}

test "parse minimal" {
    const a = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const argv = [_][:0]const u8{ "agent-jail", "--uid", "1001", "--", "/bin/echo", "hi" };
    const parsed = try parse(arena, &argv);

    try std.testing.expectEqual(@as(?u32, 1001), parsed.uid);
    try std.testing.expectEqual(@as(usize, 2), parsed.command.len);
    try std.testing.expectEqualStrings("/bin/echo", parsed.command[0]);
    try std.testing.expectEqualStrings("hi", parsed.command[1]);
}

test "parse rw/ro/hide" {
    const a = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const argv = [_][:0]const u8{
        "agent-jail",
        "--uid",
        "1001",
        "--hide",
        "/data",
        "--rw",
        "/data/work",
        "--rw",
        "/data/sess",
        "--ro",
        "/usr",
        "--",
        "/bin/sh",
    };
    const parsed = try parse(arena, &argv);

    try std.testing.expectEqual(@as(usize, 1), parsed.hide.len);
    try std.testing.expectEqual(@as(usize, 2), parsed.rw.len);
    try std.testing.expectEqual(@as(usize, 1), parsed.ro.len);
    try std.testing.expectEqualStrings("/data/work", parsed.rw[0]);
}

test "--system-ro expands to the system paths that exist here" {
    const a = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const argv = [_][:0]const u8{ "agent-jail", "--system-ro", "--", "/bin/true" };
    const parsed = try parse(arena, &argv);
    var existing: usize = 0;
    for (SYSTEM_RO_PATHS) |p| existing += @intFromBool(std.c.access(p.ptr, 0) == 0);
    try std.testing.expectEqual(existing, parsed.ro.len);
    try std.testing.expectEqualStrings("/usr", parsed.ro[0]);
    for (parsed.ro) |p| try std.testing.expect(std.c.access((try arena.dupeZ(u8, p)).ptr, 0) == 0);
}

test "missing system paths are left out" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var list: std.ArrayList([]const u8) = .empty;
    try appendExisting(arena, &list, &.{ "/definitely/missing/agent-jail", "/", "/definitely/missing/too" });
    try std.testing.expectEqual(@as(usize, 1), list.items.len);
    try std.testing.expectEqualStrings("/", list.items[0]);
}

test "--best-effort parses to bool" {
    const a = std.testing.allocator;
    var arena_state = std.heap.ArenaAllocator.init(a);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const argv = [_][:0]const u8{ "agent-jail", "--best-effort", "--", "/bin/true" };
    const parsed = try parse(arena, &argv);
    try std.testing.expect(parsed.best_effort);
}

test "unix socket paths are repeatable and absent by default" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const bare = [_][:0]const u8{ "agent-jail", "--", "true" };
    try std.testing.expectEqual(@as(usize, 0), (try parse(arena, &bare)).unix_sockets.len);
    const argv = [_][:0]const u8{ "agent-jail", "--unix-socket", "/tmp/a", "--unix-socket", "/tmp/b", "--", "true" };
    const parsed = try parse(arena, &argv);
    try std.testing.expectEqual(@as(usize, 2), parsed.unix_sockets.len);
    try std.testing.expectEqualStrings("/tmp/a", parsed.unix_sockets[0]);
    try std.testing.expectEqualStrings("/tmp/b", parsed.unix_sockets[1]);
}

test "every value-taking flag rejects a missing value or command delimiter" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for ([_][:0]const u8{ "--uid", "--gid", "--hide", "--rw", "--ro", "--list", "--unix-socket", "--cwd", "--policy-fd", "--refused-fd", "--network", "--endpoint", "--dns", "--require" }) |flag| {
        const missing = [_][:0]const u8{ "agent-jail", flag };
        const delimiter = [_][:0]const u8{ "agent-jail", flag, "--", "true" };
        try std.testing.expectError(error.MissingValue, parse(arena, &missing));
        try std.testing.expectError(error.MissingValue, parse(arena, &delimiter));
    }
}

test "policy and refused descriptors and --probe parse" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const argv = [_][:0]const u8{ "agent-jail", "--policy-fd", "3", "--refused-fd", "4", "--", "true" };
    const parsed = try parse(arena, &argv);
    try std.testing.expectEqual(@as(?i32, 3), parsed.policy_fd);
    try std.testing.expectEqual(@as(?i32, 4), parsed.refused_fd);
    try std.testing.expect(!parsed.hasPolicyFlags());
    const probe_argv = [_][:0]const u8{ "agent-jail", "--probe" };
    try std.testing.expect((try parse(arena, &probe_argv)).probe);
    const bad = [_][:0]const u8{ "agent-jail", "--policy-fd", "x", "--", "true" };
    try std.testing.expectError(error.InvalidNumber, parse(arena, &bad));
}

fn policyForTest(arena: Allocator, argv: []const [:0]const u8, diag: *policy.Diagnostic) policy.Error!?policy.Policy {
    const parsed = parse(arena, argv) catch unreachable;
    return policyFromFlags(parsed, diag);
}

test "the plain flag form has no policy" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var diag: policy.Diagnostic = .{};
    const argv = [_][:0]const u8{ "agent-jail", "--best-effort", "--rw", "/work", "--unix-socket", "/tmp/a", "--", "true" };
    try std.testing.expect(try policyForTest(arena_state.allocator(), &argv, &diag) == null);
}

test "network endpoints flags map onto the policy's network fields" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var diag: policy.Diagnostic = .{};
    const argv = [_][:0]const u8{
        "agent-jail",     "--ro",       "/usr",  "--rw",      "/work",         "--list",      "/",
        "--hide",         "/work/.env", "--uid", "1001",      "--network",     "endpoints",   "--endpoint",
        "127.0.0.1:8080", "--redirect", "--dns", "synthetic", "--unix-socket", "/run/a.sock", "--allow-loopback-listen",
        "--refused-fd",   "4",          "--",    "true",
    };
    const p = (try policyForTest(arena_state.allocator(), &argv, &diag)).?;
    try std.testing.expectEqualStrings("/usr", p.read_only[0]);
    try std.testing.expectEqualStrings("/work", p.read_write[0]);
    try std.testing.expectEqualStrings("/", p.list_only[0]);
    try std.testing.expectEqualStrings("/work/.env", p.hidden[0]);
    try std.testing.expectEqual(policy.Identity{ .uid = 1001, .gid = 1001 }, p.identity.?);
    try std.testing.expectEqual(policy.Require.all, p.require);
    const e = p.network.endpoints;
    try std.testing.expectEqualStrings("127.0.0.1", e.endpoint.tcp.host);
    try std.testing.expectEqual(@as(u16, 8080), e.endpoint.tcp.port);
    try std.testing.expect(e.redirect);
    try std.testing.expectEqual(policy.Dns.synthetic, e.dns);
    try std.testing.expectEqualStrings("/run/a.sock", e.unix_sockets[0]);
    try std.testing.expect(e.allow_loopback_listen);
}

test "endpoint flag forms: IPv6 loopback, a Unix socket, defaults off" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var diag: policy.Diagnostic = .{};
    const v6 = [_][:0]const u8{ "agent-jail", "--network", "endpoints", "--endpoint", "[::1]:65535", "--dns", "refuse", "--", "true" };
    const e6 = (try policyForTest(arena, &v6, &diag)).?.network.endpoints;
    try std.testing.expect(e6.endpoint.tcp.isIpv6());
    try std.testing.expectEqual(@as(u16, 65535), e6.endpoint.tcp.port);
    try std.testing.expect(!e6.redirect);
    try std.testing.expect(!e6.allow_loopback_listen);
    try std.testing.expectEqual(policy.Dns.refuse, e6.dns);
    try std.testing.expectEqual(@as(usize, 0), e6.unix_sockets.len);
    const unix = [_][:0]const u8{ "agent-jail", "--network", "endpoints", "--endpoint", "/run/ep.sock", "--dns", "refuse", "--", "true" };
    try std.testing.expectEqualStrings("/run/ep.sock", (try policyForTest(arena, &unix, &diag)).?.network.endpoints.endpoint.unix);
}

test "network open and none, and the require level" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var diag: policy.Diagnostic = .{};
    const none = [_][:0]const u8{ "agent-jail", "--network", "none", "--", "true" };
    const pn = (try policyForTest(arena, &none, &diag)).?;
    try std.testing.expect(pn.network == .none);
    try std.testing.expectEqual(policy.Require.all, pn.require);
    const req = [_][:0]const u8{ "agent-jail", "--require", "best-effort", "--rw", "/work", "--", "true" };
    const pr = (try policyForTest(arena, &req, &diag)).?;
    try std.testing.expect(pr.network == .open);
    try std.testing.expectEqual(policy.Require.best_effort, pr.require);
    const be = [_][:0]const u8{ "agent-jail", "--best-effort", "--network", "open", "--", "true" };
    try std.testing.expectEqual(policy.Require.best_effort, (try policyForTest(arena, &be, &diag)).?.require);
    const gid = [_][:0]const u8{ "agent-jail", "--uid", "1001", "--gid", "1002", "--network", "none", "--", "true" };
    try std.testing.expectEqual(policy.Identity{ .uid = 1001, .gid = 1002 }, (try policyForTest(arena, &gid, &diag)).?.identity.?);
}

test "network flags are checked like the policy and name the flag" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const Case = struct { argv: []const [:0]const u8, field: []const u8 };
    const cases = [_]Case{
        .{ .argv = &.{ "agent-jail", "--network", "closed" }, .field = "--network" },
        .{ .argv = &.{ "agent-jail", "--network", "endpoints", "--dns", "refuse" }, .field = "--network endpoints" },
        .{ .argv = &.{ "agent-jail", "--network", "endpoints", "--endpoint", "127.0.0.1:1" }, .field = "--network endpoints" },
        .{ .argv = &.{ "agent-jail", "--network", "endpoints", "--endpoint", "127.0.0.1:1", "--dns", "yes" }, .field = "--dns" },
        .{ .argv = &.{ "agent-jail", "--network", "endpoints", "--endpoint", "10.0.0.1:80", "--dns", "refuse" }, .field = "--endpoint" },
        .{ .argv = &.{ "agent-jail", "--network", "endpoints", "--endpoint", "::1:80", "--dns", "refuse" }, .field = "--endpoint" },
        .{ .argv = &.{ "agent-jail", "--network", "endpoints", "--endpoint", "127.0.0.1:0", "--dns", "refuse" }, .field = "--endpoint" },
        .{ .argv = &.{ "agent-jail", "--network", "endpoints", "--endpoint", "127.0.0.1:65536", "--dns", "refuse" }, .field = "--endpoint" },
        .{ .argv = &.{ "agent-jail", "--network", "endpoints", "--endpoint", "localhost", "--dns", "refuse" }, .field = "--endpoint" },
        .{ .argv = &.{ "agent-jail", "--network", "endpoints", "--endpoint", "/" ++ "s" ** 107, "--dns", "refuse" }, .field = "--endpoint" },
        .{ .argv = &.{ "agent-jail", "--network", "endpoints", "--endpoint", "/a", "--dns", "refuse", "--unix-socket", "b" }, .field = "--unix-socket" },
        .{ .argv = &.{ "agent-jail", "--endpoint", "127.0.0.1:1" }, .field = "--endpoint" },
        .{ .argv = &.{ "agent-jail", "--network", "none", "--dns", "refuse" }, .field = "--dns" },
        .{ .argv = &.{ "agent-jail", "--network", "open", "--redirect" }, .field = "--redirect" },
        .{ .argv = &.{ "agent-jail", "--allow-loopback-listen" }, .field = "--allow-loopback-listen" },
        .{ .argv = &.{ "agent-jail", "--network", "none", "--unix-socket", "/tmp/a" }, .field = "--unix-socket" },
        .{ .argv = &.{ "agent-jail", "--require", "some" }, .field = "--require" },
        .{ .argv = &.{ "agent-jail", "--require", "all", "--best-effort" }, .field = "--best-effort" },
        .{ .argv = &.{ "agent-jail", "--network", "none", "--gid", "5" }, .field = "--gid" },
        .{ .argv = &.{ "agent-jail", "--network", "none", "--rw", "work" }, .field = "--rw" },
        .{ .argv = &.{ "agent-jail", "--require", "all", "--ro", "usr" }, .field = "--ro" },
    };
    for (cases) |case| {
        var diag: policy.Diagnostic = .{};
        try std.testing.expectError(error.InvalidPolicy, policyForTest(arena, case.argv, &diag));
        try std.testing.expectEqualStrings(case.field, diag.field);
    }
}

test "the network and require flags conflict with --policy-fd" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    for ([_][]const [:0]const u8{
        &.{ "agent-jail", "--network", "none" },
        &.{ "agent-jail", "--endpoint", "127.0.0.1:1" },
        &.{ "agent-jail", "--redirect" },
        &.{ "agent-jail", "--dns", "refuse" },
        &.{ "agent-jail", "--allow-loopback-listen" },
        &.{ "agent-jail", "--require", "all" },
    }) |argv| try std.testing.expect((try parse(arena, argv)).hasPolicyFlags());
}
