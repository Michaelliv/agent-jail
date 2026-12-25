//! Host probe and mechanism choice.
//!
//! `detect` measures what this host offers (each check runs the real system
//! call in a throwaway child, so a container's seccomp profile or a disabled
//! sysctl shows as missing). `decide` picks, for one policy, the mechanism
//! that enforces each limit; the launcher uses the same `decide` when it
//! spawns, so `agent-jail --probe` and a real spawn never disagree.
//! `writeJson` prints both for `--probe` (the TypeScript `probe()` reads it).

const std = @import("std");
const builtin = @import("builtin");
const policy_mod = @import("policy.zig");
const landlock = @import("landlock.zig");
const pidns = @import("pidns.zig");
const mountns = @import("mountns.zig");
const netns = @import("netns.zig");
const seccomp = @import("seccomp.zig");
const handler = @import("handler.zig");

const Policy = policy_mod.Policy;

pub const version = "0.6.0";

pub const Host = struct {
    os: []const u8 = @tagName(builtin.os.tag),
    arch: []const u8 = @tagName(builtin.cpu.arch),
    kernel: []const u8 = "",
    /// Effective uid 0: the uid switch is possible.
    root: bool = false,
    /// 0 when Landlock is missing or disabled.
    landlock_abi: u32 = 0,
    /// unshare(user + network) with id maps works (unprivileged user namespaces).
    user_namespaces: bool = false,
    /// unshare(user + mount + PID) with a /proc mount works (agent-jail's PID namespace layer).
    pid_namespace: bool = false,
    /// In such namespaces a new root holding only granted paths can be built
    /// and entered (tmpfs, open_tree, move_mount, mount_setattr, pivot_root).
    mount_namespace: bool = false,
    /// unshare(user + network) works and loopback can be brought up inside.
    network_namespaces: bool = false,
    /// An nftables redirect rule can be installed inside such a namespace and
    /// the original destination read back (connection tracking).
    namespace_redirect: bool = false,
    seccomp_filter: bool = false,
    /// SECCOMP_FILTER_FLAG_NEW_LISTENER works (no listener higher in the tree).
    seccomp_notify: bool = false,
    /// SECCOMP_IOCTL_NOTIF_ADDFD (Linux 5.9).
    seccomp_addfd: bool = false,
    /// SECCOMP_ADDFD_FLAG_SEND (Linux 5.14).
    seccomp_addfd_send: bool = false,
    /// pidfd_getfd is allowed (no system-call filter refuses it), so the
    /// seccomp handler listens on the caller's socket itself.
    pidfd_getfd: bool = false,
    /// The conntrack module is loaded on the host kernel.
    conntrack: bool = false,
    cap_net_admin: bool = false,
    cap_sys_ptrace: bool = false,
    /// The kernel is gVisor's Sentry.
    gvisor: bool = false,
    /// /.dockerenv exists.
    container: bool = false,
};

pub const FilesMechanism = enum {
    @"mount-namespace",
    landlock,
    seatbelt,
    @"uid-only",
    none,
};

pub const NetworkMechanism = enum {
    @"network-namespace",
    @"seccomp-handler",
    seatbelt,
    none,
};

pub const max_not_enforced = 8;

pub const Report = struct {
    files: FilesMechanism = .none,
    network: NetworkMechanism = .none,
    redirects: bool = false,
    /// Landlock's TCP port rule is added as a second layer.
    landlock_port_rule: bool = false,
    /// The seccomp handler may answer a call and inject a descriptor in one step.
    addfd_send: bool = false,
    not_enforced_buf: [max_not_enforced][]const u8 = undefined,
    not_enforced_len: usize = 0,

    pub fn notEnforced(self: *const Report) []const []const u8 {
        return self.not_enforced_buf[0..self.not_enforced_len];
    }

    fn add(self: *Report, line: []const u8) void {
        if (self.not_enforced_len < max_not_enforced) {
            self.not_enforced_buf[self.not_enforced_len] = line;
            self.not_enforced_len += 1;
        }
    }
};

/// Which network mechanism the caller forces, for tests that exercise one
/// mechanism on a host that offers several (`AGENT_JAIL_NETWORK_MECHANISM`).
pub const Force = enum { auto, network_namespace, seccomp_handler };

pub fn forcedMechanism() Force {
    const v = std.c.getenv("AGENT_JAIL_NETWORK_MECHANISM") orelse return .auto;
    const s = std.mem.span(v);
    if (std.mem.eql(u8, s, "network-namespace")) return .network_namespace;
    if (std.mem.eql(u8, s, "seccomp-handler")) return .seccomp_handler;
    return .auto;
}

// ── detection ───────────────────────────────────────────────────────

var kernel_buf: [65]u8 = undefined;

/// `network`: also probe the network mechanisms (two more throwaway
/// children); a spawn with an open network skips them. `identity`: the one
/// the policy switches to; as root, the PID and mount namespace layers are
/// probed with it, since they are set up after the switch.
pub fn detect(network: bool, identity: ?policy_mod.Identity) Host {
    var h: Host = .{};
    const uts = std.posix.uname();
    const rel = std.mem.sliceTo(&uts.release, 0);
    @memcpy(kernel_buf[0..rel.len], rel);
    h.kernel = kernel_buf[0..rel.len];
    h.root = std.c.geteuid() == 0;
    if (builtin.os.tag != .linux) return h;

    h.landlock_abi = landlock.probeAbi() catch 0;
    h.pid_namespace = pidns.probe(identity);
    h.mount_namespace = mountns.probe(identity);
    h.pidfd_getfd = handler.pidfdGetfdAllowed();
    if (network) {
        const ns = netns.probe();
        h.network_namespaces = ns.namespaces;
        h.user_namespaces = ns.namespaces;
        h.namespace_redirect = ns.redirect;
        const sc = seccomp.probe();
        h.seccomp_filter = sc.filter;
        h.seccomp_notify = sc.notify;
        h.seccomp_addfd = sc.addfd;
        h.seccomp_addfd_send = sc.addfd_send;
    }
    h.conntrack = pathExists("/proc/sys/net/netfilter/nf_conntrack_max");
    const caps = effectiveCaps();
    h.cap_net_admin = caps & (1 << 12) != 0;
    h.cap_sys_ptrace = caps & (1 << 19) != 0;
    const ver = std.mem.sliceTo(&uts.version, 0);
    h.gvisor = std.mem.eql(u8, ver, "#1 SMP Sun Jan 10 15:06:54 PST 2016");
    h.container = pathExists("/.dockerenv");
    return h;
}

fn pathExists(path: [*:0]const u8) bool {
    return std.c.access(path, 0) == 0;
}

/// CapEff from /proc/self/status, 0 when unreadable.
fn effectiveCaps() u64 {
    const fd = std.c.open("/proc/self/status", .{ .ACCMODE = .RDONLY });
    if (fd < 0) return 0;
    defer _ = std.c.close(fd);
    var buf: [4096]u8 = undefined;
    const n = std.c.read(fd, &buf, buf.len);
    if (n <= 0) return 0;
    const text = buf[0..@intCast(n)];
    const key = "CapEff:\t";
    const at = std.mem.indexOf(u8, text, key) orelse return 0;
    const start = at + key.len;
    const end = std.mem.indexOfScalarPos(u8, text, start, '\n') orelse text.len;
    return std.fmt.parseInt(u64, text[start..end], 16) catch 0;
}

// ── decision ────────────────────────────────────────────────────────

/// What a descriptor swap gives where pidfd_getfd is refused and the policy
/// forbids listening.
const listen_forbidden_gap = "network: a program that swaps descriptors between threads during listen can get a TCP socket listening on a loopback port, which the policy forbids (a system-call filter refuses pidfd_getfd; Docker allows it with --cap-add SYS_PTRACE)";
/// What a descriptor swap gives where pidfd_getfd is refused, the policy
/// allows loopback listening and Landlock has no TCP rules.
const listen_every_interface_gap = "network: a program that swaps descriptors between threads during bind and listen can get an IPv6 TCP socket listening on every interface, reachable from other machines (a system-call filter refuses pidfd_getfd and Landlock has no TCP rules; Docker allows pidfd_getfd with --cap-add SYS_PTRACE)";

pub fn decide(host: Host, p: Policy, force: Force) Report {
    var r: Report = .{};
    const is_linux = std.mem.eql(u8, host.os, "linux");
    const is_macos = std.mem.eql(u8, host.os, "macos");

    if (is_macos) {
        if (p.hasFileRules()) {
            r.files = .seatbelt;
            // The profile limits writes to the read-write paths, but reads
            // start from (allow default): only hidden paths are unreadable.
            r.add("files: paths outside the policy stay readable (Seatbelt allows reads by default and denies only hidden paths)");
        }
        if (p.network.limited()) {
            r.network = .seatbelt;
            if (p.network == .proxy and p.network.proxy.allow_loopback_listen)
                r.add("network: allowLoopbackListen opens every loopback port (Seatbelt cannot tell the sandbox's own listeners)");
        }
        if (p.identity != null and !host.root) r.add("identity: switching to another uid needs root");
        return r;
    }
    if (!is_linux) {
        if (p.hasFileRules()) r.add("files: no file mechanism on this platform");
        if (p.network.limited()) r.add("network: no network mechanism on this platform");
        return r;
    }

    const uid_switch = p.identity != null and host.root;
    if (p.identity != null and !host.root) r.add("identity: switching to another uid needs root");
    if (p.hasFileRules()) {
        // The mount namespace hides every path outside the policy; Landlock,
        // where present, still applies its rules inside it.
        if (host.mount_namespace) {
            r.files = .@"mount-namespace";
            // Landlock also keeps /proc/PID/root of the uid's processes
            // outside the sandbox closed.
            if (host.landlock_abi == 0)
                r.add("files: without Landlock, processes of the same uid outside the sandbox expose their files through /proc/PID/root");
        } else if (host.landlock_abi >= 1) {
            r.files = .landlock;
            // Landlock only grants: below a granted path it cannot deny a
            // hidden one. The uid switch keeps them closed (0700, owned by
            // the caller); without it they stay open.
            if (!uid_switch) switch (p.hiddenUnderGrants()) {
                .none => {},
                .readable => r.add("files: hidden paths inside a granted path stay readable (Landlock cannot deny below a grant; the mount namespace or a uid switch hides them)"),
                .listable => r.add("files: the entries of hidden paths inside a list-only path stay listable (Landlock cannot deny below a grant; the mount namespace or a uid switch hides them)"),
            };
        } else {
            r.files = if (uid_switch) .@"uid-only" else .none;
            r.add(if (uid_switch)
                "files: Landlock is not available; only the uid's permissions limit paths"
            else
                "files: Landlock is not available; path rules are not enforced");
        }
    } else if (uid_switch) {
        r.files = .@"uid-only";
    }

    switch (p.network) {
        .open => {},
        .none, .proxy => {
            const e: ?policy_mod.Proxy = if (p.network == .proxy) p.network.proxy else null;
            const handler_ok = host.seccomp_notify and host.seccomp_addfd;
            // The seccomp handler limits Unix socket connections too; the
            // network namespace cannot (pathname sockets are file system
            // objects), so it is preferred only where the handler is missing.
            const use_handler = handler_ok and force != .network_namespace;
            const use_namespace = !use_handler and host.network_namespaces and force != .seccomp_handler;
            if (use_handler) {
                r.network = .@"seccomp-handler";
                r.redirects = e != null and e.?.redirect;
                r.landlock_port_rule = host.landlock_abi >= 4;
                r.addfd_send = host.seccomp_addfd_send;
                // Where pidfd_getfd is refused the handler checks the
                // descriptor and lets listen continue (handler.listenInKernel).
                // Reported only where that breaks what the policy asked: a
                // loopback listener the policy allows is no gap.
                if (!host.pidfd_getfd) {
                    if (e == null or !e.?.allow_loopback_listen)
                        r.add(listen_forbidden_gap)
                    else if (!r.landlock_port_rule)
                        r.add(listen_every_interface_gap);
                }
            } else if (use_namespace) {
                r.network = .@"network-namespace";
                r.redirects = e != null and e.?.redirect and host.namespace_redirect;
                r.landlock_port_rule = host.landlock_abi >= 4 and e != null and !r.redirects and !e.?.allow_loopback_listen;
                r.add("network: connections to Unix sockets outside the policy are not limited (the network namespace does not cover them)");
                if (e != null and e.?.dns == .synthetic and !host.namespace_redirect)
                    r.add("network: synthetic name answers need the namespace redirect, which this host lacks; names are refused");
            } else {
                r.add("network: needs a network namespace or seccomp user notification with descriptor injection (Linux 5.9); this host has neither");
            }
        },
    }
    return r;
}

// ── JSON ────────────────────────────────────────────────────────────

pub fn writeJson(w: *std.Io.Writer, host: Host, report: ?Report) std.Io.Writer.Error!void {
    var s: std.json.Stringify = .{ .writer = w, .options = .{} };
    try s.beginObject();
    try s.objectField("version");
    try s.write(version);
    try s.objectField("host");
    try s.beginObject();
    inline for (.{
        .{ "os", host.os },                                .{ "arch", host.arch },
        .{ "kernel", host.kernel },                        .{ "root", host.root },
        .{ "landlockAbi", host.landlock_abi },             .{ "userNamespaces", host.user_namespaces },
        .{ "pidNamespace", host.pid_namespace },           .{ "mountNamespace", host.mount_namespace },
        .{ "networkNamespaces", host.network_namespaces }, .{ "namespaceRedirect", host.namespace_redirect },
        .{ "seccompFilter", host.seccomp_filter },         .{ "seccompNotify", host.seccomp_notify },
        .{ "seccompAddfd", host.seccomp_addfd },           .{ "seccompAddfdSend", host.seccomp_addfd_send },
        .{ "pidfdGetfd", host.pidfd_getfd },               .{ "conntrack", host.conntrack },
        .{ "capNetAdmin", host.cap_net_admin },            .{ "capSysPtrace", host.cap_sys_ptrace },
        .{ "gvisor", host.gvisor },                        .{ "container", host.container },
    }) |kv| {
        try s.objectField(kv[0]);
        try s.write(kv[1]);
    }
    try s.endObject();
    if (report) |r| {
        try s.objectField("report");
        try s.beginObject();
        try s.objectField("files");
        try s.write(@tagName(r.files));
        try s.objectField("network");
        try s.write(@tagName(r.network));
        try s.objectField("redirects");
        try s.write(r.redirects);
        try s.objectField("landlockPortRule");
        try s.write(r.landlock_port_rule);
        try s.objectField("notEnforced");
        try s.beginArray();
        for (r.notEnforced()) |line| try s.write(line);
        try s.endArray();
        try s.endObject();
    }
    try s.endObject();
}

// ── tests ────────────────────────────────────────────────────────────

const linux_host: Host = .{
    .os = "linux",
    .root = true,
    .landlock_abi = 8,
    .user_namespaces = true,
    .pid_namespace = true,
    .mount_namespace = true,
    .network_namespaces = true,
    .namespace_redirect = true,
    .seccomp_filter = true,
    .seccomp_notify = true,
    .seccomp_addfd = true,
    .seccomp_addfd_send = true,
    .pidfd_getfd = true,
};

fn proxyPolicy(redirect: bool) Policy {
    return .{
        .read_only = &.{"/usr"},
        .read_write = &.{"/work"},
        .network = .{ .proxy = .{ .proxy = .{ .tcp = .{ .host = "127.0.0.1", .port = 9 } }, .redirect = redirect, .dns = .synthetic } },
        .identity = .{ .uid = 1001, .gid = 1001 },
    };
}

test "open network: files by Landlock, nothing for the network" {
    var h = linux_host;
    h.mount_namespace = false;
    const r = decide(h, .{ .read_only = &.{"/usr"}, .identity = .{ .uid = 1, .gid = 1 } }, .auto);
    try std.testing.expectEqual(FilesMechanism.landlock, r.files);
    try std.testing.expectEqual(NetworkMechanism.none, r.network);
    try std.testing.expectEqual(@as(usize, 0), r.notEnforced().len);
}

test "proxy on a host with both: the seccomp handler, with Landlock's port rule" {
    const r = decide(linux_host, proxyPolicy(true), .auto);
    try std.testing.expectEqual(NetworkMechanism.@"seccomp-handler", r.network);
    try std.testing.expect(r.redirects);
    try std.testing.expect(r.landlock_port_rule);
    try std.testing.expectEqual(@as(usize, 0), r.notEnforced().len);
}

test "proxy forced to the namespace: Unix sockets are reported as not limited" {
    const r = decide(linux_host, proxyPolicy(true), .network_namespace);
    try std.testing.expectEqual(NetworkMechanism.@"network-namespace", r.network);
    try std.testing.expect(r.redirects);
    try std.testing.expect(!r.landlock_port_rule);
    try std.testing.expectEqual(@as(usize, 1), r.notEnforced().len);
}

test "no Landlock, no notification, not root: everything is reported" {
    var h = linux_host;
    h.root = false;
    h.landlock_abi = 0;
    h.mount_namespace = false;
    h.seccomp_notify = false;
    h.network_namespaces = false;
    const r = decide(h, proxyPolicy(true), .auto);
    try std.testing.expectEqual(FilesMechanism.none, r.files);
    try std.testing.expectEqual(NetworkMechanism.none, r.network);
    try std.testing.expectEqual(@as(usize, 3), r.notEnforced().len);
    try std.testing.expectEqualStrings("identity: switching to another uid needs root", r.notEnforced()[0]);
}

test "root without Landlock: uid-only files" {
    var h = linux_host;
    h.landlock_abi = 0;
    h.mount_namespace = false;
    const r = decide(h, proxyPolicy(false), .auto);
    try std.testing.expectEqual(FilesMechanism.@"uid-only", r.files);
    try std.testing.expectEqual(NetworkMechanism.@"seccomp-handler", r.network);
    try std.testing.expect(!r.redirects);
    try std.testing.expect(!r.landlock_port_rule);
}

test "macOS: Seatbelt for files and network, never redirects" {
    var h = linux_host;
    h.os = "macos";
    const r = decide(h, proxyPolicy(true), .auto);
    try std.testing.expectEqual(FilesMechanism.seatbelt, r.files);
    try std.testing.expectEqual(NetworkMechanism.seatbelt, r.network);
    try std.testing.expect(!r.redirects);
}

test "macOS: reads outside the policy are reported, writes are enforced" {
    var h = linux_host;
    h.os = "macos";
    for ([_]Policy{
        .{ .read_only = &.{"/usr"}, .read_write = &.{"/work"}, .hidden = &.{"/work/.env"} },
        .{ .read_write = &.{"/work"} },
        .{ .hidden = &.{"/data"} },
    }) |p| {
        const r = decide(h, p, .auto);
        try std.testing.expectEqual(FilesMechanism.seatbelt, r.files);
        try std.testing.expectEqual(@as(usize, 1), r.notEnforced().len);
        try std.testing.expect(std.mem.startsWith(u8, r.notEnforced()[0], "files: paths outside the policy stay readable"));
    }
    const none = decide(h, .{}, .auto);
    try std.testing.expectEqual(FilesMechanism.none, none.files);
    try std.testing.expectEqual(@as(usize, 0), none.notEnforced().len);
}

test "user namespaces: files by the mount namespace" {
    const r = decide(linux_host, .{ .read_only = &.{"/usr"}, .read_write = &.{"/work"} }, .auto);
    try std.testing.expectEqual(FilesMechanism.@"mount-namespace", r.files);
    try std.testing.expectEqual(@as(usize, 0), r.notEnforced().len);
}

test "report JSON carries every field" {
    var aw: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer aw.deinit();
    try writeJson(&aw.writer, linux_host, decide(linux_host, proxyPolicy(true), .auto));
    const out = aw.written();
    try std.testing.expect(std.mem.indexOf(u8, out, "\"network\":\"seccomp-handler\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"landlockAbi\":8") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"notEnforced\":[]") != null);
    try std.testing.expect(std.mem.indexOf(u8, out, "\"pidfdGetfd\":true") != null);
}

test "pidfd_getfd refused: the listen fallback is reported only where it breaks the policy" {
    var h = linux_host;
    h.pidfd_getfd = false;
    // Listening forbidden (network none, proxy without allowLoopbackListen): a forbidden loopback listener.
    for ([_]Policy{ proxyPolicy(true), .{ .network = .none } }) |p| {
        const r = decide(h, p, .auto);
        try std.testing.expectEqual(NetworkMechanism.@"seccomp-handler", r.network);
        try std.testing.expectEqual(@as(usize, 1), r.notEnforced().len);
        try std.testing.expectEqualStrings(listen_forbidden_gap, r.notEnforced()[0]);
    }
    // allowLoopbackListen with Landlock TCP rules: the loopback listener is allowed, nothing to report.
    var listening = proxyPolicy(true);
    listening.network.proxy.allow_loopback_listen = true;
    try std.testing.expectEqual(@as(usize, 0), decide(h, listening, .auto).notEnforced().len);
    // allowLoopbackListen without Landlock TCP rules: an IPv6 listener on every interface.
    h.landlock_abi = 3;
    const v6 = decide(h, listening, .auto);
    try std.testing.expectEqual(@as(usize, 1), v6.notEnforced().len);
    try std.testing.expectEqualStrings(listen_every_interface_gap, v6.notEnforced()[0]);
    // Not reported for the network namespace, an open network, or where pidfd_getfd works.
    try std.testing.expectEqual(@as(usize, 1), decide(h, proxyPolicy(true), .network_namespace).notEnforced().len);
    try std.testing.expectEqual(@as(usize, 0), decide(h, .{}, .auto).notEnforced().len);
    h.pidfd_getfd = true;
    try std.testing.expectEqual(@as(usize, 0), decide(h, listening, .auto).notEnforced().len);
    try std.testing.expectEqual(@as(usize, 0), decide(h, proxyPolicy(true), .auto).notEnforced().len);
}

test "Landlock without a uid switch reports hidden paths inside a grant" {
    var h = linux_host;
    h.mount_namespace = false;
    h.root = false;
    const inside = decide(h, .{ .read_write = &.{"/home/u"}, .hidden = &.{"/home/u/.data"} }, .auto);
    try std.testing.expectEqual(FilesMechanism.landlock, inside.files);
    try std.testing.expectEqual(@as(usize, 1), inside.notEnforced().len);
    try std.testing.expect(std.mem.startsWith(u8, inside.notEnforced()[0], "files: hidden paths inside a granted path stay readable"));
    const listed = decide(h, .{ .read_only = &.{"/usr"}, .list_only = &.{"/"}, .hidden = &.{"/data"} }, .auto);
    try std.testing.expectEqual(@as(usize, 1), listed.notEnforced().len);
    try std.testing.expect(std.mem.startsWith(u8, listed.notEnforced()[0], "files: the entries of hidden paths inside a list-only path stay listable"));
    const outside = decide(h, .{ .read_only = &.{"/usr"}, .hidden = &.{"/data"} }, .auto);
    try std.testing.expectEqual(@as(usize, 0), outside.notEnforced().len);
    // A grant of the hidden path itself is not given to Landlock: closed,
    // unless another grant holds the path.
    const same = decide(h, .{ .read_only = &.{"/usr"}, .read_write = &.{"/data"}, .hidden = &.{"/data"} }, .auto);
    try std.testing.expectEqual(@as(usize, 0), same.notEnforced().len);
    const same_inside = decide(h, .{ .read_write = &.{ "/home/u", "/home/u/.data" }, .hidden = &.{"/home/u/.data"} }, .auto);
    try std.testing.expectEqual(@as(usize, 1), same_inside.notEnforced().len);
    try std.testing.expect(std.mem.startsWith(u8, same_inside.notEnforced()[0], "files: hidden paths inside a granted path stay readable"));
    // The uid switch and the mount namespace hide them.
    h.root = true;
    const switched = decide(h, .{ .read_write = &.{"/home/u"}, .hidden = &.{"/home/u/.data"}, .identity = .{ .uid = 1001, .gid = 1001 } }, .auto);
    try std.testing.expectEqual(@as(usize, 0), switched.notEnforced().len);
    h.root = false;
    h.mount_namespace = true;
    const mounted = decide(h, .{ .read_write = &.{"/home/u"}, .hidden = &.{"/home/u/.data"} }, .auto);
    try std.testing.expectEqual(FilesMechanism.@"mount-namespace", mounted.files);
    try std.testing.expectEqual(@as(usize, 0), mounted.notEnforced().len);
}
