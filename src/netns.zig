//! Network namespace layer (Linux with unprivileged user namespaces).
//!
//! The child enters new user, network and mount namespaces before it applies
//! the file rules. Inside there is only loopback. It then sets up, while it
//! still holds capabilities in the new namespaces (they drop at exec):
//!   - listeners inside the namespace: one at the endpoint's own address
//!     (programs that use proxy settings connect there), one redirect
//!     listener per IP version, and a resolver on 127.0.0.1:53 (UDP and TCP);
//!   - with `redirect`: a default route through loopback and an nftables
//!     rule (nat, output hook) that sends TCP to any non-loopback destination
//!     to the redirect listener; without it, other destinations are
//!     unreachable;
//!   - /etc/resolv.conf replaced (in the mount namespace) by
//!     "nameserver 127.0.0.1".
//! It hands the listeners to the launcher's parent process, the relay, which
//! stays in the host's network: for each connection it connects to the
//! endpoint, writes the PROXY v2 header (the original destination from
//! SO_ORIGINAL_DST, and the name of a synthetic address) and joins the two
//! sockets with splice(2), so the bytes never enter user space.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const netaddr = @import("netaddr.zig");
const dns = @import("dns.zig");
const proxyv2 = @import("proxyv2.zig");
const policy = @import("policy.zig");
const handler = @import("handler.zig");

pub const implemented = true;

pub const ProbeResult = struct {
    namespaces: bool = false,
    redirect: bool = false,
};

pub fn probe() ProbeResult {
    if (builtin.os.tag != .linux) return .{};
    const fork_rc: isize = @bitCast(linux.fork());
    if (fork_rc < 0) return .{};
    if (fork_rc == 0) linux.exit_group(probeChild());
    var status: u32 = 0;
    while (true) {
        const rc = linux.waitpid(@intCast(fork_rc), &status, 0);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) return .{};
        break;
    }
    if (status & 0x7f != 0) return .{};
    const bits = (status >> 8) & 0xff;
    return .{ .namespaces = bits & 1 != 0, .redirect = bits & 2 != 0 };
}

fn probeChild() i32 {
    enterNamespaces(null, false) catch return 0;
    bringUpLoopback() catch return 0;
    installRedirect(4242, 4243) catch return 1;
    return 3;
}

pub const Error = error{ Unshare, IdMap, Loopback, Route, Nftables, Listen, Mount };

/// unshare(user + network [+ mount]) and write the id maps. Without root the
/// caller's uid and gid map to themselves; as root, 0 and the identity's ids
/// map to themselves, so the uid switch still works inside.
pub fn enterNamespaces(identity: ?policy.Identity, mount: bool) Error!void {
    const uid = linux.getuid();
    const gid = linux.getgid();
    var flags: usize = linux.CLONE.NEWUSER | linux.CLONE.NEWNET;
    if (mount) flags |= linux.CLONE.NEWNS;
    if (linux.errno(linux.unshare(flags)) != .SUCCESS) return error.Unshare;
    var buf: [96]u8 = undefined;
    if (uid == 0) {
        const id = identity orelse policy.Identity{ .uid = 0, .gid = 0 };
        const umap = if (id.uid != 0) std.fmt.bufPrint(&buf, "0 0 1\n{d} {d} 1\n", .{ id.uid, id.uid }) catch unreachable else "0 0 1\n";
        writeFile("/proc/self/uid_map", umap) catch return error.IdMap;
        var gbuf: [96]u8 = undefined;
        const gmap = if (id.gid != 0) std.fmt.bufPrint(&gbuf, "0 0 1\n{d} {d} 1\n", .{ id.gid, id.gid }) catch unreachable else "0 0 1\n";
        writeFile("/proc/self/gid_map", gmap) catch return error.IdMap;
    } else {
        writeFile("/proc/self/setgroups", "deny") catch return error.IdMap;
        writeFile("/proc/self/uid_map", std.fmt.bufPrint(&buf, "{d} {d} 1", .{ uid, uid }) catch unreachable) catch return error.IdMap;
        writeFile("/proc/self/gid_map", std.fmt.bufPrint(&buf, "{d} {d} 1", .{ gid, gid }) catch unreachable) catch return error.IdMap;
    }
}

/// ioctl(SIOCSIFFLAGS) on "lo" with IFF_UP.
pub fn bringUpLoopback() Error!void {
    const fd_rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return error.Loopback;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);
    var ifr: Ifreq = std.mem.zeroes(Ifreq);
    @memcpy(ifr.name[0..2], "lo");
    if (linux.errno(linux.ioctl(fd, SIOCGIFFLAGS, @intFromPtr(&ifr))) != .SUCCESS) return error.Loopback;
    ifr.flags |= IFF_UP;
    if (linux.errno(linux.ioctl(fd, SIOCSIFFLAGS, @intFromPtr(&ifr))) != .SUCCESS) return error.Loopback;
}

const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCSIFFLAGS: u32 = 0x8914;
const IFF_UP: u16 = 0x1;

const Ifreq = extern struct {
    name: [16]u8,
    flags: u16,
    pad: [22]u8,
};

fn writeFile(path: [*:0]const u8, contents: []const u8) !void {
    const fd_rc = linux.open(path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return error.Open;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);
    if (linux.errno(linux.write(fd, contents.ptr, contents.len)) != .SUCCESS) return error.Write;
}

// ── child side ──────────────────────────────────────────────────────

pub const Role = enum(u8) { redirect = 1, endpoint = 2, dns_udp = 3, dns_tcp = 4 };

pub const max_listeners = 6;

pub const Listeners = struct {
    fds: [max_listeners]i32 = undefined,
    roles: [max_listeners]Role = undefined,
    len: usize = 0,

    fn add(self: *Listeners, fd: i32, role: Role) void {
        self.fds[self.len] = fd;
        self.roles[self.len] = role;
        self.len += 1;
    }
};

pub const ChildConfig = struct {
    network: policy.Network,
    identity: ?policy.Identity,
    /// The namespaces were already entered (the PID namespace layer creates
    /// the user and mount namespaces); only the network namespace is new.
    in_user_namespace: bool = false,
    redirect: bool,
};

/// Run in the child before the file rules: enter the namespaces and set up
/// loopback, listeners, the redirect rule and the resolver file.
pub fn setupChild(cfg: ChildConfig) Error!Listeners {
    if (cfg.in_user_namespace) {
        if (linux.errno(linux.unshare(linux.CLONE.NEWNET)) != .SUCCESS) return error.Unshare;
    } else {
        try enterNamespaces(cfg.identity, true);
    }
    try bringUpLoopback();
    var l: Listeners = .{};
    const e: ?policy.Endpoints = if (cfg.network == .endpoints) cfg.network.endpoints else null;
    if (e) |ep| {
        if (ep.endpoint == .tcp) {
            const t = ep.endpoint.tcp;
            const ip: netaddr.Ip = if (t.isIpv6()) .{ .v6 = true, .bytes = [_]u8{0} ** 15 ++ [_]u8{1}, .port = t.port } else netaddr.Ip.v4(127, 0, 0, 1, t.port);
            l.add(try listenOn(ip, linux.SOCK.STREAM), .endpoint);
        }
        if (cfg.redirect) {
            const r4 = try listenOn(netaddr.Ip.v4(127, 0, 0, 1, 0), linux.SOCK.STREAM);
            l.add(r4, .redirect);
            var port6: u16 = 0;
            if (listenOn(.{ .v6 = true, .bytes = [_]u8{0} ** 15 ++ [_]u8{1}, .port = 0 }, linux.SOCK.STREAM)) |r6| {
                l.add(r6, .redirect);
                port6 = localPort(r6);
            } else |_| {}
            try installRedirect(localPort(r4), port6);
        }
        if (ep.dns == .synthetic) {
            l.add(try listenOn(netaddr.Ip.v4(127, 0, 0, 1, 53), linux.SOCK.DGRAM), .dns_udp);
            l.add(try listenOn(netaddr.Ip.v4(127, 0, 0, 1, 53), linux.SOCK.STREAM), .dns_tcp);
        }
    }
    if (!cfg.in_user_namespace) {
        const slash: [*:0]const u8 = "/";
        if (linux.errno(linux.mount(null, slash, null, linux.MS.REC | linux.MS.PRIVATE, 0)) != .SUCCESS) return error.Mount;
    }
    try replaceResolvConf();
    return l;
}

fn listenOn(ip: netaddr.Ip, ty: u32) Error!i32 {
    const family: u32 = if (ip.v6) linux.AF.INET6 else linux.AF.INET;
    const rc = linux.socket(family, ty | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.Listen;
    const s: i32 = @intCast(rc);
    errdefer _ = linux.close(s);
    const one: i32 = 1;
    _ = linux.setsockopt(s, linux.SOL.SOCKET, linux.SO.REUSEADDR, std.mem.asBytes(&one), 4);
    if (ip.v6) _ = linux.setsockopt(s, linux.IPPROTO.IPV6, linux.IPV6.V6ONLY, std.mem.asBytes(&one), 4);
    var sa: [128]u8 align(8) = undefined;
    const sl = ip.toSockaddr(&sa);
    if (linux.errno(linux.bind(s, @ptrCast(&sa), sl)) != .SUCCESS) return error.Listen;
    if (ty == linux.SOCK.STREAM and linux.errno(linux.listen(s, 128)) != .SUCCESS) return error.Listen;
    return s;
}

fn localPort(s: i32) u16 {
    var sa: [128]u8 align(8) = undefined;
    var sl: linux.socklen_t = sa.len;
    if (linux.errno(linux.getsockname(s, @ptrCast(&sa), &sl)) != .SUCCESS) return 0;
    return switch (netaddr.parse(sa[0..sl])) {
        .ip => |ip| ip.port,
        else => 0,
    };
}

/// Mount a file holding "nameserver 127.0.0.1" over /etc/resolv.conf: a
/// detached tmpfs (fsopen, fsmount) gets the file, and a clone of that file's
/// mount is moved onto the target (open_tree, move_mount). A bind mount from
/// a memfd is refused in a user namespace.
fn replaceResolvConf() Error!void {
    const fs_rc = linux.syscall2(.fsopen, @intFromPtr("tmpfs"), 1); // FSOPEN_CLOEXEC
    if (linux.errno(fs_rc) != .SUCCESS) return error.Mount;
    const fs: i32 = @intCast(fs_rc);
    defer _ = linux.close(fs);
    if (linux.errno(linux.syscall5(.fsconfig, @intCast(fs), 6, 0, 0, 0)) != .SUCCESS) return error.Mount; // FSCONFIG_CMD_CREATE
    const mnt_rc = linux.syscall3(.fsmount, @intCast(fs), 1, 0); // FSMOUNT_CLOEXEC
    if (linux.errno(mnt_rc) != .SUCCESS) return error.Mount;
    const mnt: i32 = @intCast(mnt_rc);
    defer _ = linux.close(mnt);
    const f_rc = linux.openat(mnt, "resolv.conf", .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o644);
    if (linux.errno(f_rc) != .SUCCESS) return error.Mount;
    const text = "nameserver 127.0.0.1\n";
    _ = linux.write(@intCast(f_rc), text, text.len);
    _ = linux.close(@intCast(f_rc));
    const OPEN_TREE_CLONE: usize = 1;
    const tree_rc = linux.syscall3(.open_tree, @intCast(mnt), @intFromPtr("resolv.conf"), OPEN_TREE_CLONE | @as(u32, @bitCast(linux.O{ .CLOEXEC = true })));
    if (linux.errno(tree_rc) != .SUCCESS) return error.Mount;
    const tree: i32 = @intCast(tree_rc);
    defer _ = linux.close(tree);
    const MOVE_MOUNT_F_EMPTY_PATH: usize = 4;
    const to_fd: isize = linux.AT.FDCWD;
    if (linux.errno(linux.syscall5(.move_mount, @intCast(tree), @intFromPtr(""), @bitCast(to_fd), @intFromPtr("/etc/resolv.conf"), MOVE_MOUNT_F_EMPTY_PATH)) != .SUCCESS) return error.Mount;
}

/// Default routes through loopback and the nftables redirect rules:
///   table ip agent_jail { chain out { type nat hook output priority -100;
///     meta l4proto tcp ip daddr != 127.0.0.0/8 redirect to :port4 } }
/// and the same for ip6 (daddr != ::1, to :port6) when port6 is not 0.
pub fn installRedirect(port4: u16, port6: u16) Error!void {
    try addDefaultRoute(linux.AF.INET);
    if (port6 != 0) addDefaultRoute(linux.AF.INET6) catch {};
    try nftRedirect(NFPROTO_IPV4, port4);
    if (port6 != 0) nftRedirect(NFPROTO_IPV6, port6) catch {};
}

// ── netlink ─────────────────────────────────────────────────────────

const NETLINK_ROUTE = 0;
const NETLINK_NETFILTER = 12;
const NLM_F_REQUEST: u16 = 0x1;
const NLM_F_ACK: u16 = 0x4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLMSG_ERROR: u16 = 2;
const NLA_F_NESTED: u16 = 0x8000;

const NFPROTO_IPV4: u8 = 2;
const NFPROTO_IPV6: u8 = 10;

/// Builds netlink messages with 4-byte aligned attributes.
const Msg = struct {
    buf: [2048]u8 align(4) = undefined,
    len: usize = 0,
    msg_start: usize = 0,
    nests: [8]usize = undefined,
    depth: usize = 0,

    fn begin(self: *Msg, ty: u16, flags: u16, seq: u32) void {
        self.msg_start = self.len;
        self.put32(0);
        self.put16(ty);
        self.put16(flags);
        self.put32(seq);
        self.put32(0);
    }

    fn end(self: *Msg) void {
        std.mem.writeInt(u32, self.buf[self.msg_start..][0..4], @intCast(self.len - self.msg_start), .little);
    }

    fn bytes(self: *Msg, b: []const u8) void {
        @memcpy(self.buf[self.len .. self.len + b.len], b);
        self.len += b.len;
    }

    fn put8(self: *Msg, v: u8) void {
        self.buf[self.len] = v;
        self.len += 1;
    }

    fn put16(self: *Msg, v: u16) void {
        std.mem.writeInt(u16, self.buf[self.len..][0..2], v, .little);
        self.len += 2;
    }

    fn put32(self: *Msg, v: u32) void {
        std.mem.writeInt(u32, self.buf[self.len..][0..4], v, .little);
        self.len += 4;
    }

    fn pad(self: *Msg) void {
        while (self.len % 4 != 0) self.put8(0);
    }

    fn attr(self: *Msg, ty: u16, data: []const u8) void {
        self.put16(@intCast(4 + data.len));
        self.put16(ty);
        self.bytes(data);
        self.pad();
    }

    fn attrStr(self: *Msg, ty: u16, s: []const u8) void {
        self.put16(@intCast(4 + s.len + 1));
        self.put16(ty);
        self.bytes(s);
        self.put8(0);
        self.pad();
    }

    fn attrU32be(self: *Msg, ty: u16, v: u32) void {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .big);
        self.attr(ty, &b);
    }

    fn attrU32(self: *Msg, ty: u16, v: u32) void {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .little);
        self.attr(ty, &b);
    }

    fn nest(self: *Msg, ty: u16) void {
        self.nests[self.depth] = self.len;
        self.depth += 1;
        self.put16(0);
        self.put16(ty | NLA_F_NESTED);
    }

    fn unnest(self: *Msg) void {
        self.depth -= 1;
        const at = self.nests[self.depth];
        std.mem.writeInt(u16, self.buf[at..][0..2], @intCast(self.len - at), .little);
    }

    /// nfgenmsg: family, version 0, resource id (big-endian).
    fn nfgen(self: *Msg, family: u8, res_id: u16) void {
        self.put8(family);
        self.put8(0);
        var b: [2]u8 = undefined;
        std.mem.writeInt(u16, &b, res_id, .big);
        self.bytes(&b);
    }
};

/// Send `m` and read acknowledgements until `acks` arrived; fails on the first
/// error answer.
fn talk(protocol: u32, m: *Msg, acks: usize) bool {
    const rc = linux.socket(linux.AF.NETLINK, linux.SOCK.RAW | linux.SOCK.CLOEXEC, protocol);
    if (linux.errno(rc) != .SUCCESS) return false;
    const s: i32 = @intCast(rc);
    defer _ = linux.close(s);
    if (linux.errno(linux.write(s, &m.buf, m.len)) != .SUCCESS) return false;
    var got: usize = 0;
    var rbuf: [4096]u8 align(4) = undefined;
    while (got < acks) {
        const r: isize = @bitCast(linux.read(s, &rbuf, rbuf.len));
        if (r <= 0) return false;
        var off: usize = 0;
        while (off + 16 <= @as(usize, @intCast(r))) {
            const len = std.mem.readInt(u32, rbuf[off..][0..4], .little);
            const ty = std.mem.readInt(u16, rbuf[off + 4 ..][0..2], .little);
            if (len < 16) return false;
            if (ty == NLMSG_ERROR) {
                const err = std.mem.readInt(i32, rbuf[off + 16 ..][0..4], .little);
                if (err != 0) return false;
                got += 1;
            }
            off += std.mem.alignForward(usize, len, 4);
        }
    }
    return true;
}

fn addDefaultRoute(family: u32) Error!void {
    var m: Msg = .{};
    m.begin(24, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL, 1); // RTM_NEWROUTE
    // rtmsg: family, dst_len, src_len, tos, table (main), protocol (boot), scope (link), type (unicast), flags
    m.put8(@intCast(family));
    m.put8(0);
    m.put8(0);
    m.put8(0);
    m.put8(254);
    m.put8(3);
    m.put8(253);
    m.put8(1);
    m.put32(0);
    m.attrU32(4, 1); // RTA_OIF = lo (ifindex 1 in a new namespace)
    // RTA_PREFSRC = the loopback address: loopback addresses have host
    // scope, so without it connections would leave from 0.0.0.0 and the
    // redirected replies would not find them.
    if (family == linux.AF.INET) {
        m.attr(7, &[_]u8{ 127, 0, 0, 1 });
    } else {
        m.attr(7, &([_]u8{0} ** 15 ++ [_]u8{1}));
    }
    m.end();
    if (!talk(NETLINK_ROUTE, &m, 1)) return error.Route;
}

const NFNL_SUBSYS_NFTABLES: u16 = 10;
const NFT_MSG_NEWTABLE: u16 = 0;
const NFT_MSG_NEWCHAIN: u16 = 3;
const NFT_MSG_NEWRULE: u16 = 6;

fn nftRedirect(family: u8, port: u16) Error!void {
    var m: Msg = .{};
    const table = "agent_jail";
    const chain = "out";
    // Batch begin
    m.begin(0x10, NLM_F_REQUEST, 1);
    m.nfgen(0, NFNL_SUBSYS_NFTABLES);
    m.end();
    // Table
    m.begin((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWTABLE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE, 2);
    m.nfgen(family, 0);
    m.attrStr(1, table); // NFTA_TABLE_NAME
    m.attrU32be(2, 0); // NFTA_TABLE_FLAGS
    m.end();
    // Chain: type nat hook output priority -100
    m.begin((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWCHAIN, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE, 3);
    m.nfgen(family, 0);
    m.attrStr(1, table); // NFTA_CHAIN_TABLE
    m.attrStr(3, chain); // NFTA_CHAIN_NAME
    m.nest(4); // NFTA_CHAIN_HOOK
    m.attrU32be(1, 3); // NFTA_HOOK_HOOKNUM = NF_INET_LOCAL_OUT
    m.attrU32be(2, @bitCast(@as(i32, -100))); // NFTA_HOOK_PRIORITY
    m.unnest();
    m.attrStr(7, "nat"); // NFTA_CHAIN_TYPE
    m.end();
    // Rule
    m.begin((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWRULE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | 0x800, 4); // NLM_F_APPEND
    m.nfgen(family, 0);
    m.attrStr(1, table); // NFTA_RULE_TABLE
    m.attrStr(2, chain); // NFTA_RULE_CHAIN
    m.nest(4); // NFTA_RULE_EXPRESSIONS
    // meta l4proto -> reg 1
    exprBegin(&m, "meta");
    m.attrU32be(1, 1); // NFTA_META_DREG
    m.attrU32be(2, 16); // NFTA_META_KEY = NFT_META_L4PROTO
    exprEnd(&m);
    // cmp reg 1 == 6 (tcp)
    exprCmp(&m, 0, &.{6});
    // payload: destination address -> reg 1
    exprBegin(&m, "payload");
    m.attrU32be(1, 1); // NFTA_PAYLOAD_DREG
    m.attrU32be(2, 1); // NFTA_PAYLOAD_BASE = network header
    if (family == NFPROTO_IPV4) {
        m.attrU32be(3, 16); // offset of daddr
        m.attrU32be(4, 1); // first byte only
    } else {
        m.attrU32be(3, 24);
        m.attrU32be(4, 16);
    }
    exprEnd(&m);
    // cmp reg 1 != loopback
    if (family == NFPROTO_IPV4) {
        exprCmp(&m, 1, &.{127});
    } else {
        exprCmp(&m, 1, &([_]u8{0} ** 15 ++ [_]u8{1}));
    }
    // immediate reg 1 = port (network order)
    exprBegin(&m, "immediate");
    m.attrU32be(1, 1); // NFTA_IMMEDIATE_DREG
    m.nest(2); // NFTA_IMMEDIATE_DATA
    var p: [2]u8 = undefined;
    std.mem.writeInt(u16, &p, port, .big);
    m.attr(1, &p); // NFTA_DATA_VALUE
    m.unnest();
    exprEnd(&m);
    // redir to port in reg 1
    exprBegin(&m, "redir");
    m.attrU32be(1, 1); // NFTA_REDIR_REG_PROTO_MIN
    exprEnd(&m);
    m.unnest();
    m.end();
    // Batch end
    m.begin(0x11, NLM_F_REQUEST, 5);
    m.nfgen(0, NFNL_SUBSYS_NFTABLES);
    m.end();
    if (!talk(NETLINK_NETFILTER, &m, 3)) return error.Nftables;
}

fn exprBegin(m: *Msg, name: []const u8) void {
    m.nest(1); // NFTA_LIST_ELEM
    m.attrStr(1, name); // NFTA_EXPR_NAME
    m.nest(2); // NFTA_EXPR_DATA
}

fn exprEnd(m: *Msg) void {
    m.unnest();
    m.unnest();
}

/// cmp reg 1 <op> value; op 0 = eq, 1 = neq.
fn exprCmp(m: *Msg, op: u32, value: []const u8) void {
    exprBegin(m, "cmp");
    m.attrU32be(1, 1); // NFTA_CMP_SREG
    m.attrU32be(2, op); // NFTA_CMP_OP
    m.nest(3); // NFTA_CMP_DATA
    m.attr(1, value); // NFTA_DATA_VALUE
    m.unnest();
    exprEnd(m);
}

// ── relay ───────────────────────────────────────────────────────────

pub const RelayConfig = struct {
    endpoint_tcp: ?netaddr.Ip = null,
    endpoint_unix: ?[]const u8 = null,
};

/// One direction of a joined pair: src -> pipe -> dst.
const Half = struct {
    src: i32,
    dst: i32,
    pipe_r: i32,
    pipe_w: i32,
    buffered: usize = 0,
    eof: bool = false,
    done: bool = false,
};

const Pair = struct {
    a: Half,
    b: Half,
};

const DnsTcp = struct {
    fd: i32,
    len: usize = 0,
    buf: [1024]u8 = undefined,
};

const max_pairs = 512;

pub const Relay = struct {
    gpa: std.mem.Allocator,
    cfg: RelayConfig,
    listeners: Listeners,
    names: dns.Table,
    pairs: std.ArrayList(*Pair) = .empty,
    dns_tcp: std.ArrayList(*DnsTcp) = .empty,

    pub fn init(gpa: std.mem.Allocator, cfg: RelayConfig, listeners: Listeners) Relay {
        for (listeners.fds[0..listeners.len]) |fd| _ = linux.fcntl(fd, linux.F.SETFL, @as(u32, @bitCast(linux.O{ .NONBLOCK = true })));
        return .{ .gpa = gpa, .cfg = cfg, .listeners = listeners, .names = dns.Table.init(gpa) };
    }

    pub fn deinit(self: *Relay) void {
        for (self.pairs.items) |p| self.closePair(p);
        self.pairs.deinit(self.gpa);
        for (self.dns_tcp.items) |d| {
            _ = linux.close(d.fd);
            self.gpa.destroy(d);
        }
        self.dns_tcp.deinit(self.gpa);
        for (self.listeners.fds[0..self.listeners.len]) |fd| _ = linux.close(fd);
        self.names.deinit();
    }

    /// Serve until the child `child` exits; returns its wait status.
    pub fn run(self: *Relay, child: i32) u32 {
        const max_fds = max_listeners + max_pairs * 4 + 256;
        const pfds = self.gpa.alloc(linux.pollfd, max_fds + 1) catch return waitBlocking(child);
        defer self.gpa.free(pfds);
        const children = handler.watchChildren();
        while (true) {
            var status: u32 = 0;
            const w: isize = @bitCast(linux.waitpid(child, &status, linux.W.NOHANG));
            if (w == child) return status;
            var n: usize = 0;
            for (self.listeners.fds[0..self.listeners.len]) |fd| {
                pfds[n] = .{ .fd = fd, .events = linux.POLL.IN, .revents = 0 };
                n += 1;
            }
            const pair_base = n;
            for (self.pairs.items) |p| {
                inline for (.{ &p.a, &p.b }) |h| {
                    // Readable source while the pipe has room; writable destination while it holds bytes.
                    pfds[n] = .{ .fd = if (!h.eof and h.buffered < 65536) h.src else -1, .events = linux.POLL.IN, .revents = 0 };
                    pfds[n + 1] = .{ .fd = if (h.buffered > 0) h.dst else -1, .events = linux.POLL.OUT, .revents = 0 };
                    n += 2;
                }
            }
            const dns_base = n;
            for (self.dns_tcp.items) |d| {
                pfds[n] = .{ .fd = d.fd, .events = linux.POLL.IN, .revents = 0 };
                n += 1;
            }
            pfds[n] = .{ .fd = children, .events = linux.POLL.IN, .revents = 0 };
            const rc = linux.poll(pfds.ptr, n + 1, 1000);
            if (linux.errno(rc) == .INTR) continue;
            // Drained after poll: a child that exits after the waitpid above
            // leaves a byte, so poll returns at once.
            var drain: [64]u8 = undefined;
            while (children >= 0 and @as(isize, @bitCast(linux.read(children, &drain, drain.len))) > 0) {}

            var i: usize = self.dns_tcp.items.len;
            while (i > 0) {
                i -= 1;
                if (pfds[dns_base + i].revents == 0) continue;
                if (!self.serveDnsTcp(self.dns_tcp.items[i])) {
                    const d = self.dns_tcp.orderedRemove(i);
                    _ = linux.close(d.fd);
                    self.gpa.destroy(d);
                }
            }
            var k: usize = self.pairs.items.len;
            while (k > 0) {
                k -= 1;
                const p = self.pairs.items[k];
                const base = pair_base + k * 4;
                if (pfds[base].revents != 0 or pfds[base + 1].revents != 0) pump(&p.a);
                if (pfds[base + 2].revents != 0 or pfds[base + 3].revents != 0) pump(&p.b);
                if (p.a.done and p.b.done) {
                    _ = self.pairs.orderedRemove(k);
                    self.closePair(p);
                }
            }
            for (self.listeners.fds[0..self.listeners.len], 0..) |fd, li| {
                if (pfds[li].revents & linux.POLL.IN == 0) continue;
                switch (self.listeners.roles[li]) {
                    .redirect => self.acceptRelay(fd, true),
                    .endpoint => self.acceptRelay(fd, false),
                    .dns_udp => self.serveDnsUdp(fd),
                    .dns_tcp => self.acceptDnsTcp(fd),
                }
            }
        }
    }

    fn acceptRelay(self: *Relay, listener: i32, with_header: bool) void {
        const rc = linux.accept4(listener, null, null, linux.SOCK.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return;
        const inner: i32 = @intCast(rc);
        if (self.pairs.items.len >= max_pairs) {
            _ = linux.close(inner);
            return;
        }
        const outer = self.connectEndpoint();
        if (outer < 0) {
            _ = linux.close(inner);
            return;
        }
        if (with_header) {
            const dst = originalDst(inner) orelse {
                _ = linux.close(inner);
                _ = linux.close(outer);
                return;
            };
            var src = netaddr.Ip.v4(127, 0, 0, 1, 0);
            if (peerIp(inner)) |p| src = p;
            var hdr: [proxyv2.max_len]u8 = undefined;
            const hl = proxyv2.encode(&hdr, src, dst, self.names.nameFor(dst), null);
            if (linux.errno(linux.write(outer, &hdr, hl)) != .SUCCESS) {
                _ = linux.close(inner);
                _ = linux.close(outer);
                return;
            }
        }
        self.join(inner, outer) catch {
            _ = linux.close(inner);
            _ = linux.close(outer);
        };
    }

    fn connectEndpoint(self: *Relay) i32 {
        if (self.cfg.endpoint_tcp) |ep| {
            const family: u32 = if (ep.v6) linux.AF.INET6 else linux.AF.INET;
            const rc = linux.socket(family, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
            if (linux.errno(rc) != .SUCCESS) return -1;
            const s: i32 = @intCast(rc);
            var sa: [128]u8 align(8) = undefined;
            const sl = ep.toSockaddr(&sa);
            if (linux.errno(linux.connect(s, &sa, sl)) != .SUCCESS) {
                _ = linux.close(s);
                return -1;
            }
            return s;
        }
        const path = self.cfg.endpoint_unix orelse return -1;
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return -1;
        const s: i32 = @intCast(rc);
        var sa: [128]u8 align(8) = undefined;
        const sl = netaddr.unixSockaddr(path, &sa) orelse {
            _ = linux.close(s);
            return -1;
        };
        if (linux.errno(linux.connect(s, &sa, sl)) != .SUCCESS) {
            _ = linux.close(s);
            return -1;
        }
        return s;
    }

    fn join(self: *Relay, x: i32, y: i32) !void {
        const nb: u32 = @bitCast(linux.O{ .NONBLOCK = true });
        _ = linux.fcntl(x, linux.F.SETFL, nb);
        _ = linux.fcntl(y, linux.F.SETFL, nb);
        var p1: [2]i32 = undefined;
        var p2: [2]i32 = undefined;
        if (linux.errno(linux.pipe2(&p1, .{ .CLOEXEC = true, .NONBLOCK = true })) != .SUCCESS) return error.Pipe;
        if (linux.errno(linux.pipe2(&p2, .{ .CLOEXEC = true, .NONBLOCK = true })) != .SUCCESS) {
            _ = linux.close(p1[0]);
            _ = linux.close(p1[1]);
            return error.Pipe;
        }
        const pair = try self.gpa.create(Pair);
        pair.* = .{
            .a = .{ .src = x, .dst = y, .pipe_r = p1[0], .pipe_w = p1[1] },
            .b = .{ .src = y, .dst = x, .pipe_r = p2[0], .pipe_w = p2[1] },
        };
        try self.pairs.append(self.gpa, pair);
    }

    fn closePair(self: *Relay, p: *Pair) void {
        _ = linux.close(p.a.src);
        _ = linux.close(p.b.src);
        _ = linux.close(p.a.pipe_r);
        _ = linux.close(p.a.pipe_w);
        _ = linux.close(p.b.pipe_r);
        _ = linux.close(p.b.pipe_w);
        self.gpa.destroy(p);
    }

    fn serveDnsUdp(self: *Relay, fd: i32) void {
        var q: [1024]u8 = undefined;
        var from: [128]u8 align(8) = undefined;
        var fl: linux.socklen_t = from.len;
        const rc = linux.recvfrom(fd, &q, q.len, 0, @ptrCast(&from), &fl);
        if (linux.errno(rc) != .SUCCESS) return;
        var out: [600]u8 = undefined;
        const len = dns.answer(&self.names, q[0..rc], &out) orelse return;
        _ = linux.sendto(fd, &out, len, 0, @ptrCast(&from), fl);
    }

    fn acceptDnsTcp(self: *Relay, listener: i32) void {
        const rc = linux.accept4(listener, null, null, linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK);
        if (linux.errno(rc) != .SUCCESS) return;
        const fd: i32 = @intCast(rc);
        if (self.dns_tcp.items.len >= 256) {
            _ = linux.close(fd);
            return;
        }
        const d = self.gpa.create(DnsTcp) catch {
            _ = linux.close(fd);
            return;
        };
        d.* = .{ .fd = fd };
        self.dns_tcp.append(self.gpa, d) catch {
            self.gpa.destroy(d);
            _ = linux.close(fd);
        };
    }

    fn serveDnsTcp(self: *Relay, d: *DnsTcp) bool {
        const rc: isize = @bitCast(linux.read(d.fd, d.buf[d.len..].ptr, d.buf.len - d.len));
        if (rc <= 0) return rc < 0 and linux.errno(@bitCast(rc)) == .AGAIN;
        d.len += @intCast(rc);
        while (d.len >= 2) {
            const qlen = std.mem.readInt(u16, d.buf[0..2], .big);
            if (qlen + 2 > d.buf.len) return false;
            if (d.len < qlen + 2) break;
            var framed: [602]u8 = undefined;
            if (dns.answer(&self.names, d.buf[2 .. 2 + qlen], framed[2..])) |len| {
                std.mem.writeInt(u16, framed[0..2], @intCast(len), .big);
                _ = linux.write(d.fd, &framed, len + 2);
            }
            std.mem.copyForwards(u8, d.buf[0 .. d.len - qlen - 2], d.buf[qlen + 2 .. d.len]);
            d.len -= qlen + 2;
        }
        return true;
    }
};

/// Move what is available: source into the pipe, pipe into the destination;
/// at end of input, shut the destination's write side once the pipe drained.
fn pump(h: *Half) void {
    if (h.done) return;
    const SPLICE_F_MOVE: u32 = 1;
    const SPLICE_F_NONBLOCK: u32 = 2;
    while (!h.eof and h.buffered < 65536) {
        const r: isize = @bitCast(linux.syscall6(.splice, @bitCast(@as(isize, h.src)), 0, @bitCast(@as(isize, h.pipe_w)), 0, 65536 - h.buffered, SPLICE_F_MOVE | SPLICE_F_NONBLOCK));
        if (r > 0) {
            h.buffered += @intCast(r);
            continue;
        }
        if (r == 0) {
            h.eof = true;
            break;
        }
        const e: linux.E = @enumFromInt(@as(u16, @intCast(-r)));
        if (e == .AGAIN or e == .INTR) break;
        h.eof = true;
        break;
    }
    while (h.buffered > 0) {
        const r: isize = @bitCast(linux.syscall6(.splice, @bitCast(@as(isize, h.pipe_r)), 0, @bitCast(@as(isize, h.dst)), 0, h.buffered, SPLICE_F_MOVE | SPLICE_F_NONBLOCK));
        if (r > 0) {
            h.buffered -= @intCast(r);
            continue;
        }
        const e: linux.E = if (r == 0) .PIPE else @enumFromInt(@as(u16, @intCast(-r)));
        if (e == .AGAIN or e == .INTR) break;
        // The destination is gone: drop what is buffered and stop this direction.
        h.buffered = 0;
        h.eof = true;
        break;
    }
    if (h.eof and h.buffered == 0) {
        _ = linux.shutdown(h.dst, linux.SHUT.WR);
        h.done = true;
    }
}

fn originalDst(fd: i32) ?netaddr.Ip {
    var sa: [128]u8 align(8) = undefined;
    var sl: linux.socklen_t = sa.len;
    // SO_ORIGINAL_DST (80) at SOL_IP, then IP6T_SO_ORIGINAL_DST (80) at SOL_IPV6.
    if (linux.errno(linux.getsockopt(fd, linux.SOL.IP, 80, &sa, &sl)) != .SUCCESS) {
        sl = sa.len;
        if (linux.errno(linux.getsockopt(fd, linux.SOL.IPV6, 80, &sa, &sl)) != .SUCCESS) return null;
    }
    return switch (netaddr.parse(sa[0..sl])) {
        .ip => |ip| ip,
        else => null,
    };
}

fn peerIp(fd: i32) ?netaddr.Ip {
    var sa: [128]u8 align(8) = undefined;
    var sl: linux.socklen_t = sa.len;
    if (linux.errno(linux.getpeername(fd, @ptrCast(&sa), &sl)) != .SUCCESS) return null;
    return switch (netaddr.parse(sa[0..sl])) {
        .ip => |ip| ip,
        else => null,
    };
}

fn waitBlocking(child: i32) u32 {
    var status: u32 = 0;
    while (true) {
        const rc = linux.waitpid(child, &status, 0);
        if (linux.errno(rc) == .INTR) continue;
        return status;
    }
}

test "netlink message builder pads attributes and closes nests" {
    var m: Msg = .{};
    m.begin(16, NLM_F_REQUEST, 1);
    m.nest(4);
    m.attrStr(1, "abc");
    m.unnest();
    m.end();
    try std.testing.expectEqual(@as(usize, 16 + 4 + 8), m.len);
    try std.testing.expectEqual(@as(u32, 28), std.mem.readInt(u32, m.buf[0..4], .little));
    try std.testing.expectEqual(@as(u16, 12), std.mem.readInt(u16, m.buf[16..18], .little));
    try std.testing.expectEqual(@as(u16, 4 | NLA_F_NESTED), std.mem.readInt(u16, m.buf[18..20], .little));
}
