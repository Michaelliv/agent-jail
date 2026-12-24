//! The policy JSON read from `--policy-fd`: the same shape as the TypeScript
//! `JailPolicy` (npm/agent-jail/src/index.ts). Parsing is strict: unknown
//! keys, wrong types, relative paths and out-of-range numbers are errors,
//! so a typo in a caller's policy never silently weakens it.
//!
//! Example:
//!   {"files":{"readOnly":["/usr"],"readWrite":["/work"],"listOnly":["/"]},
//!    "network":{"mode":"proxy","proxy":{"tcp":{"host":"127.0.0.1","port":8080}},
//!               "redirect":true,"dns":"synthetic"},
//!    "identity":{"uid":1001,"gid":1001},"require":"all"}

const std = @import("std");
const Allocator = std.mem.Allocator;
const Value = std.json.Value;

pub const TcpProxyAddress = struct {
    /// "127.0.0.1" or "::1".
    host: []const u8,
    port: u16,

    pub fn isIpv6(self: TcpProxyAddress) bool {
        return std.mem.eql(u8, self.host, "::1");
    }
};

pub const ProxyAddress = union(enum) {
    tcp: TcpProxyAddress,
    unix: []const u8,
};

/// True for the hosts a TCP proxy may have: the proxy listens on loopback.
pub fn isProxyHost(host: []const u8) bool {
    return std.mem.eql(u8, host, "127.0.0.1") or std.mem.eql(u8, host, "::1");
}

/// The longest Unix socket path a proxy may have (sun_path holds 108 bytes with the NUL).
pub const max_unix_path_len = 107;

pub const Dns = enum { synthetic, refuse };

pub const Proxy = struct {
    proxy: ProxyAddress,
    unix_sockets: []const []const u8 = &.{},
    redirect: bool,
    dns: Dns,
    allow_loopback_listen: bool = false,
};

pub const Network = union(enum) {
    open,
    none,
    proxy: Proxy,

    pub fn limited(self: Network) bool {
        return self != .open;
    }
};

pub const Identity = struct { uid: u32, gid: u32 };

pub const Require = enum { all, best_effort };

pub const Policy = struct {
    read_only: []const []const u8 = &.{},
    read_write: []const []const u8 = &.{},
    list_only: []const []const u8 = &.{},
    hidden: []const []const u8 = &.{},
    network: Network = .open,
    identity: ?Identity = null,
    require: Require = .all,

    pub fn hasFileRules(self: Policy) bool {
        return self.read_only.len > 0 or self.read_write.len > 0 or
            self.list_only.len > 0 or self.hidden.len > 0;
    }

    /// What a mechanism that can only grant (Landlock) leaves open of the
    /// hidden paths: those inside a read-only or read-write path stay
    /// readable; those inside a list-only path only (`listOnly: ["/"]`) keep
    /// their entries listable; hidden paths outside every grant are closed.
    /// A grant of a hidden path itself is not given (`withoutHidden`), so it
    /// leaves nothing open.
    pub fn hiddenUnderGrants(self: Policy) HiddenUnderGrants {
        var result: HiddenUnderGrants = .none;
        for (self.hidden) |h| {
            if (underGrant(h, self.read_only, self.hidden) or underGrant(h, self.read_write, self.hidden)) return .readable;
            if (underGrant(h, self.list_only, self.hidden)) result = .listable;
        }
        return result;
    }
};

/// `grants` without the paths that are also hidden: where a path is both
/// granted and hidden, it is hidden.
pub fn withoutHidden(arena: std.mem.Allocator, grants: []const []const u8, hidden: []const []const u8) error{OutOfMemory}![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    for (grants) |g| if (!isOneOf(g, hidden)) try out.append(arena, g);
    return out.toOwnedSlice(arena);
}

/// True when `path` is one of `paths` (trailing slashes ignored).
pub fn isOneOf(path: []const u8, paths: []const []const u8) bool {
    for (paths) |p| if (std.mem.eql(u8, trimSlash(p), trimSlash(path))) return true;
    return false;
}

/// True when `path` is one of `grants` or lies below one, counting only the
/// grants that are not hidden themselves.
fn underGrant(path: []const u8, grants: []const []const u8, hidden: []const []const u8) bool {
    for (grants) |g| {
        if (isOneOf(g, hidden)) continue;
        if (underAny(path, &.{g})) return true;
    }
    return false;
}

pub const HiddenUnderGrants = enum { none, listable, readable };

/// True when `path` is one of `grants` or lies below one.
fn underAny(path: []const u8, grants: []const []const u8) bool {
    const p = trimSlash(path);
    for (grants) |g_raw| {
        const g = trimSlash(g_raw);
        if (g.len == 0) return true; // the root
        if (std.mem.eql(u8, p, g)) return true;
        if (p.len > g.len and std.mem.startsWith(u8, p, g) and p[g.len] == '/') return true;
    }
    return false;
}

fn trimSlash(path: []const u8) []const u8 {
    return std.mem.trimEnd(u8, path, "/");
}

pub const Error = error{ InvalidPolicy, OutOfMemory };

/// Why the last `parse` failed, for the launcher's error line.
pub const Diagnostic = struct {
    /// The key that failed, e.g. "policy.network.proxy.tcp.port"; empty when the whole document failed.
    field: []const u8 = "",
    message: []const u8 = "",
};

pub fn parse(arena: Allocator, bytes: []const u8, diag: *Diagnostic) Error!Policy {
    const root = std.json.parseFromSliceLeaky(Value, arena, bytes, .{}) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return fail(diag, "policy is not valid JSON"),
    };
    const obj = try expectObject(root, "policy", diag);
    try onlyKeys(obj, &.{ "files", "network", "identity", "require" }, "policy", diag);

    var out: Policy = .{};

    const files = try expectObject(obj.get("files") orelse return fail(diag, "policy.files is required"), "policy.files", diag);
    try onlyKeys(files, &.{ "readOnly", "readWrite", "listOnly", "hidden" }, "policy.files", diag);
    out.read_only = try pathList(arena, files.get("readOnly") orelse return fail(diag, "policy.files.readOnly is required"), "policy.files.readOnly", diag);
    out.read_write = try pathList(arena, files.get("readWrite") orelse return fail(diag, "policy.files.readWrite is required"), "policy.files.readWrite", diag);
    if (files.get("listOnly")) |v| out.list_only = try pathList(arena, v, "policy.files.listOnly", diag);
    if (files.get("hidden")) |v| out.hidden = try pathList(arena, v, "policy.files.hidden", diag);

    out.network = try parseNetwork(arena, obj.get("network") orelse return fail(diag, "policy.network is required"), diag);

    if (obj.get("identity")) |v| {
        const id = try expectObject(v, "policy.identity", diag);
        try onlyKeys(id, &.{ "uid", "gid" }, "policy.identity", diag);
        out.identity = .{
            .uid = try expectU32(id.get("uid") orelse return fail(diag, "policy.identity.uid is required"), "policy.identity.uid", diag),
            .gid = try expectU32(id.get("gid") orelse return fail(diag, "policy.identity.gid is required"), "policy.identity.gid", diag),
        };
    }

    const require = try expectString(obj.get("require") orelse return fail(diag, "policy.require is required"), "policy.require", diag);
    if (std.mem.eql(u8, require, "all")) {
        out.require = .all;
    } else if (std.mem.eql(u8, require, "best-effort")) {
        out.require = .best_effort;
    } else return fail(diag, "policy.require must be \"all\" or \"best-effort\"");

    return out;
}

fn parseNetwork(arena: Allocator, v: Value, diag: *Diagnostic) Error!Network {
    const obj = try expectObject(v, "policy.network", diag);
    const mode = try expectString(obj.get("mode") orelse return fail(diag, "policy.network.mode is required"), "policy.network.mode", diag);
    if (std.mem.eql(u8, mode, "open")) {
        try onlyKeys(obj, &.{"mode"}, "policy.network", diag);
        return .open;
    }
    if (std.mem.eql(u8, mode, "none")) {
        try onlyKeys(obj, &.{"mode"}, "policy.network", diag);
        return .none;
    }
    if (!std.mem.eql(u8, mode, "proxy")) return fail(diag, "policy.network.mode must be \"open\", \"none\" or \"proxy\"");

    try onlyKeys(obj, &.{ "mode", "proxy", "unixSockets", "redirect", "dns", "allowLoopbackListen" }, "policy.network", diag);
    var e: Proxy = .{
        .proxy = try parseProxy(obj.get("proxy") orelse return fail(diag, "policy.network.proxy is required"), diag),
        .redirect = try expectBool(obj.get("redirect") orelse return fail(diag, "policy.network.redirect is required"), "policy.network.redirect", diag),
        .dns = undefined,
    };
    const dns = try expectString(obj.get("dns") orelse return fail(diag, "policy.network.dns is required"), "policy.network.dns", diag);
    if (std.mem.eql(u8, dns, "synthetic")) {
        e.dns = .synthetic;
    } else if (std.mem.eql(u8, dns, "refuse")) {
        e.dns = .refuse;
    } else return fail(diag, "policy.network.dns must be \"synthetic\" or \"refuse\"");
    if (obj.get("unixSockets")) |u| e.unix_sockets = try pathList(arena, u, "policy.network.unixSockets", diag);
    if (obj.get("allowLoopbackListen")) |b| e.allow_loopback_listen = try expectBool(b, "policy.network.allowLoopbackListen", diag);
    return .{ .proxy = e };
}

fn parseProxy(v: Value, diag: *Diagnostic) Error!ProxyAddress {
    const obj = try expectObject(v, "policy.network.proxy", diag);
    if (obj.count() != 1) return fail(diag, "policy.network.proxy must have exactly one of \"tcp\" or \"unix\"");
    if (obj.get("unix")) |u| {
        const path = try expectString(u, "policy.network.proxy.unix", diag);
        if (!isAbsolute(path)) return fail(diag, "policy.network.proxy.unix must be an absolute path");
        if (path.len > max_unix_path_len) return fail(diag, "policy.network.proxy.unix is longer than a Unix socket path may be");
        return .{ .unix = path };
    }
    const tcp = try expectObject(obj.get("tcp") orelse return fail(diag, "policy.network.proxy must have exactly one of \"tcp\" or \"unix\""), "policy.network.proxy.tcp", diag);
    try onlyKeys(tcp, &.{ "host", "port" }, "policy.network.proxy.tcp", diag);
    const host = try expectString(tcp.get("host") orelse return fail(diag, "policy.network.proxy.tcp.host is required"), "policy.network.proxy.tcp.host", diag);
    if (!isProxyHost(host)) return fail(diag, "policy.network.proxy.tcp.host must be \"127.0.0.1\" or \"::1\"");
    const port = try expectU32(tcp.get("port") orelse return fail(diag, "policy.network.proxy.tcp.port is required"), "policy.network.proxy.tcp.port", diag);
    if (port == 0 or port > 65535) return fail(diag, "policy.network.proxy.tcp.port must be 1-65535");
    return .{ .tcp = .{ .host = host, .port = @intCast(port) } };
}

fn fail(diag: *Diagnostic, message: []const u8) Error {
    diag.field = "";
    diag.message = message;
    return error.InvalidPolicy;
}

fn failAt(diag: *Diagnostic, field: []const u8, message: []const u8) Error {
    diag.field = field;
    diag.message = message;
    return error.InvalidPolicy;
}

fn expectObject(v: Value, what: []const u8, diag: *Diagnostic) Error!std.json.ObjectMap {
    return switch (v) {
        .object => |o| o,
        else => failAt(diag, what, "expected a JSON object"),
    };
}

fn expectString(v: Value, what: []const u8, diag: *Diagnostic) Error![]const u8 {
    return switch (v) {
        .string => |s| s,
        else => failAt(diag, what, "expected a JSON string"),
    };
}

fn expectBool(v: Value, what: []const u8, diag: *Diagnostic) Error!bool {
    return switch (v) {
        .bool => |b| b,
        else => failAt(diag, what, "expected true or false"),
    };
}

fn expectU32(v: Value, what: []const u8, diag: *Diagnostic) Error!u32 {
    return switch (v) {
        .integer => |i| if (i < 0 or i > std.math.maxInt(u32)) failAt(diag, what, "number out of range") else @intCast(i),
        else => failAt(diag, what, "expected an integer"),
    };
}

fn pathList(arena: Allocator, v: Value, what: []const u8, diag: *Diagnostic) Error![]const []const u8 {
    const arr = switch (v) {
        .array => |a| a,
        else => return failAt(diag, what, "expected an array of absolute paths"),
    };
    const out = try arena.alloc([]const u8, arr.items.len);
    for (arr.items, 0..) |item, i| {
        const s = switch (item) {
            .string => |s| s,
            else => return failAt(diag, what, "expected an array of absolute paths"),
        };
        if (!isAbsolute(s)) return failAt(diag, what, "every path must be absolute");
        if (std.mem.indexOfScalar(u8, s, 0) != null) return failAt(diag, what, "a path contains a NUL byte");
        out[i] = s;
    }
    return out;
}

fn onlyKeys(obj: std.json.ObjectMap, allowed: []const []const u8, what: []const u8, diag: *Diagnostic) Error!void {
    var it = obj.iterator();
    outer: while (it.next()) |entry| {
        for (allowed) |k| if (std.mem.eql(u8, k, entry.key_ptr.*)) continue :outer;
        _ = what;
        diag.message = "unknown key";
        diag.field = entry.key_ptr.*;
        return error.InvalidPolicy;
    }
}

fn isAbsolute(p: []const u8) bool {
    return p.len > 0 and p[0] == '/';
}

// ── tests ────────────────────────────────────────────────────────────

fn parseForTest(arena: Allocator, json: []const u8) Error!Policy {
    var diag: Diagnostic = .{};
    return parse(arena, json, &diag);
}

test "a full proxy policy parses" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const p = try parseForTest(arena_state.allocator(),
        \\{"files":{"readOnly":["/usr"],"readWrite":["/work"],"listOnly":["/"],"hidden":["/data"]},
        \\ "network":{"mode":"proxy","proxy":{"tcp":{"host":"127.0.0.1","port":8080}},
        \\            "unixSockets":["/run/a.sock"],"redirect":true,"dns":"synthetic","allowLoopbackListen":true},
        \\ "identity":{"uid":1001,"gid":1002},"require":"best-effort"}
    );
    try std.testing.expectEqualStrings("/usr", p.read_only[0]);
    try std.testing.expectEqualStrings("/work", p.read_write[0]);
    try std.testing.expectEqualStrings("/", p.list_only[0]);
    try std.testing.expectEqualStrings("/data", p.hidden[0]);
    try std.testing.expectEqual(@as(u32, 1001), p.identity.?.uid);
    try std.testing.expectEqual(@as(u32, 1002), p.identity.?.gid);
    try std.testing.expectEqual(Require.best_effort, p.require);
    const e = p.network.proxy;
    try std.testing.expectEqual(@as(u16, 8080), e.proxy.tcp.port);
    try std.testing.expect(e.redirect);
    try std.testing.expect(e.allow_loopback_listen);
    try std.testing.expectEqual(Dns.synthetic, e.dns);
    try std.testing.expectEqualStrings("/run/a.sock", e.unix_sockets[0]);
}

test "open and none policies parse; unix proxy parses" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const open = try parseForTest(a, "{\"files\":{\"readOnly\":[],\"readWrite\":[]},\"network\":{\"mode\":\"open\"},\"require\":\"all\"}");
    try std.testing.expect(open.network == .open);
    try std.testing.expect(open.identity == null);
    const none = try parseForTest(a, "{\"files\":{\"readOnly\":[],\"readWrite\":[]},\"network\":{\"mode\":\"none\"},\"require\":\"all\"}");
    try std.testing.expect(none.network == .none);
    const unix = try parseForTest(a,
        \\{"files":{"readOnly":[],"readWrite":[]},"network":{"mode":"proxy","proxy":{"unix":"/run/e.sock"},"redirect":false,"dns":"refuse"},"require":"all"}
    );
    try std.testing.expectEqualStrings("/run/e.sock", unix.network.proxy.proxy.unix);
    try std.testing.expectEqual(Dns.refuse, unix.network.proxy.dns);
}

test "malformed policies are rejected" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const bad = [_][]const u8{
        "not json",
        "[]",
        "{}",
        "{\"files\":{\"readOnly\":[],\"readWrite\":[]},\"network\":{\"mode\":\"open\"}}",
        "{\"files\":{\"readOnly\":[],\"readWrite\":[]},\"network\":{\"mode\":\"open\"},\"require\":\"some\"}",
        "{\"files\":{\"readOnly\":[\"relative\"],\"readWrite\":[]},\"network\":{\"mode\":\"open\"},\"require\":\"all\"}",
        "{\"files\":{\"readOnly\":[],\"readWrite\":[],\"typo\":[]},\"network\":{\"mode\":\"open\"},\"require\":\"all\"}",
        "{\"files\":{\"readOnly\":[],\"readWrite\":[]},\"network\":{\"mode\":\"open\",\"redirect\":true},\"require\":\"all\"}",
        "{\"files\":{\"readOnly\":[],\"readWrite\":[]},\"network\":{\"mode\":\"closed\"},\"require\":\"all\"}",
        "{\"files\":{\"readOnly\":[],\"readWrite\":[]},\"network\":{\"mode\":\"proxy\",\"proxy\":{\"tcp\":{\"host\":\"10.0.0.1\",\"port\":1}},\"redirect\":true,\"dns\":\"refuse\"},\"require\":\"all\"}",
        "{\"files\":{\"readOnly\":[],\"readWrite\":[]},\"network\":{\"mode\":\"proxy\",\"proxy\":{\"tcp\":{\"host\":\"127.0.0.1\",\"port\":70000}},\"redirect\":true,\"dns\":\"refuse\"},\"require\":\"all\"}",
        "{\"files\":{\"readOnly\":[],\"readWrite\":[]},\"network\":{\"mode\":\"proxy\",\"proxy\":{\"tcp\":{\"host\":\"127.0.0.1\",\"port\":1}},\"redirect\":true},\"require\":\"all\"}",
        "{\"files\":{\"readOnly\":[],\"readWrite\":[]},\"network\":{\"mode\":\"proxy\",\"proxy\":{\"tcp\":{\"host\":\"127.0.0.1\",\"port\":1},\"unix\":\"/a\"},\"redirect\":true,\"dns\":\"refuse\"},\"require\":\"all\"}",
        "{\"files\":{\"readOnly\":[],\"readWrite\":[]},\"network\":{\"mode\":\"open\"},\"identity\":{\"uid\":-1,\"gid\":0},\"require\":\"all\"}",
    };
    for (bad) |json| {
        try std.testing.expectError(error.InvalidPolicy, parseForTest(a, json));
    }
}

test "a path both granted and hidden is hidden" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const kept = try withoutHidden(arena_state.allocator(), &.{ "/work", "/data/", "/usr" }, &.{ "/data", "/work/.env" });
    try std.testing.expectEqual(@as(usize, 2), kept.len);
    try std.testing.expectEqualStrings("/work", kept[0]);
    try std.testing.expectEqualStrings("/usr", kept[1]);
    // The grant of the hidden path is not given, so Landlock closes it ...
    const same: Policy = .{ .read_only = &.{"/usr"}, .read_write = &.{"/data"}, .hidden = &.{"/data/"} };
    try std.testing.expectEqual(HiddenUnderGrants.none, same.hiddenUnderGrants());
    // ... unless it lies inside another grant.
    const inside: Policy = .{ .read_write = &.{ "/home/u", "/home/u/.data" }, .hidden = &.{"/home/u/.data"} };
    try std.testing.expectEqual(HiddenUnderGrants.readable, inside.hiddenUnderGrants());
    const listed: Policy = .{ .read_write = &.{"/data"}, .list_only = &.{"/"}, .hidden = &.{"/data"} };
    try std.testing.expectEqual(HiddenUnderGrants.listable, listed.hiddenUnderGrants());
}

test "hidden paths under grants: readable, listable or closed" {
    const read: Policy = .{ .read_write = &.{"/home/u/"}, .list_only = &.{"/"}, .hidden = &.{"/home/u/.data"} };
    try std.testing.expectEqual(HiddenUnderGrants.readable, read.hiddenUnderGrants());
    const root: Policy = .{ .read_only = &.{"/"}, .hidden = &.{"/etc/secret"} };
    try std.testing.expectEqual(HiddenUnderGrants.readable, root.hiddenUnderGrants());
    const list: Policy = .{ .read_only = &.{"/usr"}, .list_only = &.{"/"}, .hidden = &.{"/data"} };
    try std.testing.expectEqual(HiddenUnderGrants.listable, list.hiddenUnderGrants());
    const closed: Policy = .{ .read_only = &.{"/usr"}, .read_write = &.{"/work"}, .hidden = &.{ "/workspace", "/data" } };
    try std.testing.expectEqual(HiddenUnderGrants.none, closed.hiddenUnderGrants());
    const none: Policy = .{ .read_only = &.{"/"} };
    try std.testing.expectEqual(HiddenUnderGrants.none, none.hiddenUnderGrants());
}
