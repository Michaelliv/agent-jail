//! Sandboxing core: permission setup + spawn with backend dispatch.
//!
//! Four layers, any combination may apply per call:
//!   - uid switch: chown/chmod hide+rw paths, then in the child call
//!     setgroups(0)/setresgid/setresuid before exec. POSIX, any UNIX.
//!   - Landlock: in the child, apply a landlock ruleset with path-beneath
//!     rules right before exec. Linux 5.13+, unprivileged.
//!   - PID namespace: on Linux, layer a fresh user+mount+PID namespace via
//!     a double-fork so the child's view of `/proc` and reach of `kill(2)`
//!     stops at its own subtree, and every process the command leaves
//!     behind ends when it exits. See pidns.zig.
//!   - Sandbox kext: on macOS, render an SBPL profile and exec via
//!     sandbox-exec(1). See darwin.zig.
//!
//! Child-side setup runs between a manual fork and execvp: chdir, new
//! process group, close all non-stdio FDs, Landlock (if requested),
//! setgroups(0), setresgid, setresuid, then exec. std.process.spawn is
//! not used because it leaves caller FDs open and keeps supplementary
//! groups.

const std = @import("std");
const builtin = @import("builtin");
const Args = @import("args.zig");
const landlock = @import("landlock.zig");
const pidns = @import("pidns.zig");
const darwin = @import("darwin.zig");
const probe = @import("probe.zig");
const seccomp = @import("seccomp.zig");
const handler = @import("handler.zig");
const policy = @import("policy.zig");
const netns = @import("netns.zig");
const mountns = @import("mountns.zig");

pub const Ids = struct {
    uid: u32,
    gid: u32,
};

pub const Error = error{
    AccessDenied,
    FileNotFound,
    ForkFailed,
    OutOfMemory,
    PathTooLong,
    Unexpected,
    InvalidSocketPath,
};

/// What mechanism will actually sandbox the child. Resolved by `pickBackend`
/// from the Args + runtime capability probe.
///
/// Orthogonal to this: PID-namespace isolation is layered on automatically
/// on Linux whenever any sandbox params are present and unprivileged user
/// namespaces are permitted. See `Plan.pid_isolation`.
pub const Backend = enum {
    /// No sandboxing params → just spawn the child as-is.
    none,
    /// --uid was set; drop uid/gid via setresuid in the child. Needs root.
    uid_switch,
    /// Linux 5.13+ with Landlock LSM enabled. Applies a path-beneath ruleset
    /// in the child right before exec. Works unprivileged.
    landlock,
    /// --uid AND Landlock both requested / available: defense in depth.
    uid_and_landlock,
    /// macOS Sandbox kext via sandbox-exec(1). Renders an SBPL profile from
    /// --rw/--ro/--hide and exec's sandbox-exec instead of the command
    /// directly. See darwin.zig.
    sandbox_exec,
};

/// Resolved sandboxing plan: the filesystem/identity backend plus whether
/// to also enter a fresh PID namespace. PID-ns is layered on top of any
/// other backend; it confines `kill` and `/proc` to the agent's own subtree.
pub const Plan = struct {
    backend: Backend,
    pid_isolation: bool,
};

// ── Public API ──────────────────────────────────────────────────────

/// Apply chown/chmod to the hide and rw paths so the kernel's permission
/// check enforces the sandbox boundary for the child.
///
/// - `hide`: chmod 0700 (best-effort — silent skip if we don't own it),
///           plus chown to caller when uid switching.
/// - `rw`:   created if missing, mode 0700 (only on paths we created or
///           when uid switching), chown to sandbox uid when switching;
///           a path that is also hidden is left as `hide` set it.
///           A world-writable path (`/dev/null`, `/tmp`) is not handed
///           over: the sandbox uid can already write it, and every other
///           uid shares it, so it keeps its owner and mode and gets the
///           Landlock grant only.
///
/// The chmods on pre-existing `--rw` paths are deliberately skipped
/// without uid switching — they'd fail loudly on root-owned paths like
/// `--rw /dev`, and they'd be wrong on shared dirs the caller passed in.
/// Hide chmods tolerate AccessDenied for the same reason; the canonical
/// `--hide /etc` shouldn't refuse to run.
pub fn applyPermissions(args: Args.Parsed, ids: Ids) Error!void {
    // chown(2) requires root even to set a file to its current owner, so
    // skip it entirely when we aren't switching uid.
    const switching_uid = args.uid != null;

    const caller_uid: u32 = c.getuid();
    const caller_gid: u32 = c.getgid();

    for (args.hide) |path| {
        if (switching_uid) try chownIfExists(path, caller_uid, caller_gid);
        // Always try chmod — even without uid switching, locking a
        // caller-owned path to 0700 hides it from other host users.
        // Tolerate AccessDenied (path isn't ours; nothing to do without
        // root) so e.g. `--hide /etc` doesn't error out.
        chmodIfExists(path, 0o700) catch |err| switch (err) {
            error.AccessDenied => {},
            else => return err,
        };
    }

    for (args.rw) |path| {
        // A path both granted and hidden stays hidden: no hand-over.
        if (policy.isOneOf(path, args.hide)) continue;
        const created = try mkdirPCreated(path);
        // Reject symlinks at the top of an rw path: following one would
        // silently retarget the sandbox to the link target.
        if (try isSymlink(path)) return error.AccessDenied;
        // Handing a shared path to one sandbox uid at 0700 takes it away
        // from every other uid, and from every process already running.
        const hand_over = switching_uid and !(try isWorldWritable(path));
        if (hand_over) try chown(path, ids.uid, ids.gid);
        // Lock down to 0700 what the sandbox uid now owns, or what this
        // call created. Without a uid switch a pre-existing path stays as
        // it is: it may be root-owned (--rw /dev), where chmod would fail,
        // or shared with other tools, where it would be wrong.
        if (hand_over or created) try chmod(path, 0o700);
    }

    // ro paths must already exist; missing is fatal unless --best-effort.
    for (args.ro) |path| {
        if (pathExists(path)) continue;
        if (args.best_effort) {
            writeStderr("agent-jail: warning: --ro path missing, skipping: ");
            writeStderr(path);
            writeStderr("\n");
            continue;
        }
        return error.FileNotFound;
    }
}

/// Return `ro` with non-existent paths filtered out. landlock_add_rule
/// fails the whole call on ENOENT, and --system-ro lists paths not
/// present on every host (e.g. /lib64 on Alpine).
pub fn existingRoPaths(arena: std.mem.Allocator, ro: []const []const u8) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    errdefer out.deinit(arena);
    for (ro) |p| if (pathExists(p)) try out.append(arena, p);
    return out.toOwnedSlice(arena);
}

/// Decide which backend(s) apply given the CLI args and host capabilities.
pub fn pickBackend(args: Args.Parsed) Backend {
    const wants_uid = args.uid != null;
    const wants_paths = args.rw.len > 0 or args.ro.len > 0 or
        args.hide.len > 0 or args.list.len > 0;

    // macOS: filesystem, socket or network rules select sandbox-exec. uid is
    // layered separately in childSetup, so --uid + paths still works — the
    // kernel sees both the SBPL profile and the dropped uid.
    if (darwin.isAvailable() and (wants_paths or args.unix_sockets.len > 0 or args.network.limited())) return .sandbox_exec;

    const ll_ok = builtin.os.tag == .linux and landlock.isAvailable();

    if (wants_uid and ll_ok and wants_paths) return .uid_and_landlock;
    if (wants_uid) return .uid_switch;
    if (ll_ok and wants_paths) return .landlock;
    return .none;
}

/// Full plan: filesystem/identity backend plus whether to enter a PID
/// namespace. PID-ns activates whenever the user asked for any sandboxing
/// (--rw/--ro/--list/--hide/--uid/--unix-socket) on Linux AND a pre-flight
/// probe confirms unshare, uid_map writes and the /proc mount succeed
/// end-to-end, whether or not a file backend applies (a host without
/// Landlock still gets it). The probe avoids committing the real spawn to a
/// double-fork flow on hosts where the namespace setup is half-broken (some
/// CI runners, restricted containers).
pub fn pickPlan(args: Args.Parsed) Plan {
    const identity: ?policy.Identity = if (args.uid) |uid| .{ .uid = uid, .gid = args.gid orelse uid } else null;
    return .{ .backend = pickBackend(args), .pid_isolation = wantsSandbox(args) and pidns.probe(identity) };
}

/// The plan of a policy (`--policy-fd` or the network and require flags),
/// with the host probe's PID namespace result: every policy is a sandbox
/// request, so the PID namespace applies wherever the host offers it, with
/// or without file rules.
pub fn pickPlanWith(args: Args.Parsed, pid_namespace: bool) Plan {
    return .{ .backend = pickBackend(args), .pid_isolation = pid_namespace };
}

fn wantsSandbox(args: Args.Parsed) bool {
    return args.uid != null or args.rw.len > 0 or args.ro.len > 0 or args.hide.len > 0 or
        args.list.len > 0 or args.unix_sockets.len > 0;
}

/// Fork, set up the sandbox in the child, exec, wait for the child.
/// Returns the child's exit code, 128+signal if signalled, or 127 on exec
/// failure.
///
/// TERM/INT/HUP/QUIT received by the parent are forwarded to the child's
/// process group, so killing agent-jail reaps the whole tree.
///
/// When `plan.pid_isolation` is set, the structure is parent → intermediate
/// → init → command: the intermediate enters a fresh user+mount+PID
/// namespace and forks init, PID 1 of the new namespace, which mounts its
/// /proc, forks the command and reaps the namespace's processes. When the
/// command exits, init exits with its status, and the kernel ends every
/// other process of the namespace. Each forwards the termination signals
/// to the next.
///
/// Processes the command leaves behind end with it on every Linux host:
/// without the PID namespace, the parent is the tree's subreaper and kills
/// what is left (`endDescendants`). The intermediate (or, without it, the
/// command) gets SIGKILL when the parent dies (PR_SET_PDEATHSIG), so a
/// SIGKILL to agent-jail does not leave the command running.
///
/// Not safe to call from multiple threads: signal forwarding uses a
/// process-global slot.
pub fn spawnAndWait(gpa: std.mem.Allocator, args: Args.Parsed, ids: Ids, plan: Plan, report: probe.Report) Error!u8 {
    var extra: ChildExtra = .{};
    var ports_buf: [1]u16 = undefined;
    const use_handler = builtin.os.tag == .linux and report.network == .@"seccomp-handler";
    const use_namespace = builtin.os.tag == .linux and report.network == .@"network-namespace";
    var ctl: [2]i32 = .{ -1, -1 };

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const net = try handler.Config.fromNetwork(arena, args.network, args.refused_fd, report.addfd_send);
    if (builtin.os.tag == .linux and args.network.limited()) {
        // Landlock as a second layer: TCP connect only to the proxy's
        // port, no TCP bind (the handler binds), and the abstract-socket and
        // signal scopes, so the sandbox cannot signal the handler.
        extra.scoped = landlock.SCOPE.ABSTRACT_UNIX_SOCKET | landlock.SCOPE.SIGNAL;
        if (report.landlock_port_rule) {
            const e: ?policy.Proxy = if (args.network == .proxy) args.network.proxy else null;
            if (e != null and e.?.proxy == .tcp) {
                ports_buf[0] = e.?.proxy.tcp.port;
                extra.connect_ports = ports_buf[0..1];
            } else {
                extra.connect_ports = ports_buf[0..0];
            }
        }
        if (use_handler or use_namespace) {
            if (std.os.linux.errno(std.os.linux.socketpair(std.os.linux.AF.UNIX, std.os.linux.SOCK.SEQPACKET | std.os.linux.SOCK.CLOEXEC, 0, &ctl)) != .SUCCESS)
                return error.Unexpected;
            extra.ctl = ctl[1];
        }
        extra.use_vc = use_handler and net.dns_synthetic;
        if (use_namespace) {
            extra.namespace = true;
            extra.in_user_namespace = plan.pid_isolation;
            extra.network = args.network;
            extra.redirect = report.redirects;
        }
    }
    // The mount namespace layer replaces the root inside the user and mount
    // namespaces the PID or network namespace layer creates, or enters its own.
    extra.hide_files = builtin.os.tag == .linux and report.files == .@"mount-namespace";
    extra.in_mount_namespace = plan.pid_isolation or use_namespace;
    if (args.uid != null) extra.identity = .{ .uid = ids.uid, .gid = ids.gid };
    extra.unix_sockets = try reachableSockets(arena, args.network);

    // Build argv. For sandbox-exec, prepend ["sandbox-exec", "-p", profile]
    // so the spawn target becomes sandbox-exec itself, which then re-execs
    // the real command under the rendered profile.
    const exec_argv = if (plan.backend == .sandbox_exec)
        try buildSandboxExecArgv(arena, args)
    else
        args.command;

    const argvz = arena.alloc(?[*:0]const u8, exec_argv.len + 1) catch return error.OutOfMemory;
    for (exec_argv, 0..) |s, i| {
        const z = arena.allocSentinel(u8, s.len, 0) catch return error.OutOfMemory;
        @memcpy(z, s);
        argvz[i] = z.ptr;
    }
    argvz[exec_argv.len] = null;

    var cwdz_buf: [std.fs.max_path_bytes]u8 = undefined;
    const cwdz: ?[*:0]const u8 = if (args.cwd) |p| blk: {
        const z = std.fmt.bufPrintZ(&cwdz_buf, "{s}", .{p}) catch return error.PathTooLong;
        break :blk z.ptr;
    } else null;

    // Orphans of the tree reparent to this process, which stays their
    // ancestor (Yama's ptrace scope for the seccomp handler), reaps them and
    // ends those left when the command exits.
    if (builtin.os.tag == .linux) _ = std.os.linux.prctl(@intFromEnum(std.os.linux.PR.SET_CHILD_SUBREAPER), 1, 0, 0, 0);
    const parent_pid = c.getpid();

    const pid = c.fork();
    if (pid < 0) return error.ForkFailed;

    if (pid == 0) {
        // ── outer child ────────────────────────────────────────────
        if (plan.pid_isolation) {
            runIntermediate(args, ids, cwdz, argvz, &extra, parent_pid);
        } else {
            extra.parent_pid = parent_pid;
            childSetup(args, ids, cwdz, &extra);
            _ = c.execvp(argvz[0].?, argvz.ptr);
            writeStderr("agent-jail: exec failed\n");
            c.exit(127);
        }
    }

    // ── parent ────────────────────────────────────────────────────
    // The child calls setpgid too; whichever runs first, the group exists
    // before a signal is forwarded to it.
    _ = c.setpgid(pid, pid);
    signal_forward.install(-pid);
    defer signal_forward.uninstall();
    const status = try waitChild(gpa, args, ids, pid, report.network, net, ctl);
    endDescendants(pid);
    if (wifexited(status)) return @intCast(wexitstatus(status));
    if (wifsignaled(status)) return 128 + @as(u8, @intCast(wtermsig(status) & 0x7f));
    return 1;
}

/// Run the seccomp handler, the relay or a plain wait until the child `pid`
/// exits; returns its wait status. Other children (orphans reparented to
/// this subreaper) are reaped on the way.
fn waitChild(gpa: std.mem.Allocator, args: Args.Parsed, ids: Ids, pid: std.c.pid_t, mechanism: probe.NetworkMechanism, net: handler.Config, ctl: [2]i32) Error!c_int {
    if (builtin.os.tag == .linux and mechanism == .@"seccomp-handler") {
        _ = std.os.linux.close(ctl[1]);
        const listener = recvFd(ctl[0]);
        _ = std.os.linux.close(ctl[0]);
        if (listener >= 0) {
            becomeHandlerIdentity(args, ids);
            var h = handler.Handler.init(gpa, listener, net);
            defer h.deinit();
            return @bitCast(h.run(pid));
        }
    }
    if (builtin.os.tag == .linux and mechanism == .@"network-namespace") {
        _ = std.os.linux.close(ctl[1]);
        var listeners: netns.Listeners = .{};
        listeners.len = recvFds(ctl[0], &listeners.fds, @ptrCast(&listeners.roles));
        _ = std.os.linux.close(ctl[0]);
        if (listeners.len > 0) {
            _ = std.os.linux.prctl(@intFromEnum(std.os.linux.PR.SET_DUMPABLE), 0, 0, 0, 0);
            var relay = netns.Relay.init(gpa, net, listeners);
            defer relay.deinit();
            return @bitCast(relay.run(pid));
        }
    }

    while (true) {
        var status: c_int = 0;
        const rc = c.waitpid(-1, &status, 0);
        if (rc == -1) {
            if (c.lastErrno() == .INTR) continue;
            return error.Unexpected;
        }
        if (rc == pid) return status;
    }
}

/// Kill every process the command left behind, after it exited: its process
/// group, then (Linux) every remaining descendant, which the subreaper
/// setting made this process's children, until none is left. With the PID
/// namespace the kernel has already ended them.
fn endDescendants(pid: std.c.pid_t) void {
    _ = c.kill(-pid, 9);
    if (builtin.os.tag != .linux) return;
    var path_buf: [64]u8 = undefined;
    const path = std.fmt.bufPrintZ(&path_buf, "/proc/self/task/{d}/children", .{std.os.linux.gettid()}) catch return;
    // Each round kills the current children and reaps them; their own
    // children reparent here for the next round. The bound stops a tree that
    // forks faster than it is killed from holding the exit forever.
    var round: usize = 0;
    while (round < 64) : (round += 1) {
        const killed = killChildren(path);
        var reaped: usize = 0;
        while (true) {
            var status: c_int = 0;
            const rc = c.waitpid(-1, &status, if (reaped < killed) 0 else 1); // 1: WNOHANG
            if (rc <= 0) break;
            reaped += 1;
        }
        if (killed == 0) return;
    }
}

/// SIGKILL each pid listed in `path` (/proc/self/task/TID/children); returns
/// how many were signalled.
fn killChildren(path: [*:0]const u8) usize {
    const linux = std.os.linux;
    const fd_rc = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(fd_rc) != .SUCCESS) return 0;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);
    var buf: [4096]u8 = undefined;
    const n = linux.read(fd, &buf, buf.len);
    if (linux.errno(n) != .SUCCESS) return 0;
    var killed: usize = 0;
    var it = std.mem.tokenizeAny(u8, buf[0..n], " \n");
    while (it.next()) |tok| {
        const child = std.fmt.parseInt(i32, tok, 10) catch continue;
        if (c.kill(child, 9) == 0) killed += 1;
    }
    return killed;
}

/// The Unix sockets the sandbox connects to by path: a Unix socket
/// proxy, then `unixSockets`. The mount namespace keeps each of them
/// (the socket alone, not its directory) in the sandbox's root, and the
/// Seatbelt profile allows them.
pub fn reachableSockets(arena: std.mem.Allocator, n: policy.Network) error{OutOfMemory}![]const []const u8 {
    if (n != .proxy) return &.{};
    const e = n.proxy;
    if (e.proxy != .unix) return e.unix_sockets;
    const out = arena.alloc([]const u8, 1 + e.unix_sockets.len) catch return error.OutOfMemory;
    out[0] = e.proxy.unix;
    @memcpy(out[1..], e.unix_sockets);
    return out;
}

fn seatbeltNetwork(n: policy.Network) ?darwin.Network {
    return switch (n) {
        .open => null,
        .none => .{},
        .proxy => |e| .{
            .proxy_port = if (e.proxy == .tcp) e.proxy.tcp.port else null,
            .allow_listen = e.allow_loopback_listen,
        },
    };
}

fn buildSandboxExecArgv(arena: std.mem.Allocator, args: Args.Parsed) Error![]const []const u8 {
    const profile = darwin.renderProfile(arena, .{
        .rw = args.rw,
        .ro = args.ro,
        .hide = args.hide,
        .list = args.list,
        .unix_sockets = args.unix_sockets,
        .network = seatbeltNetwork(args.network),
        .tmpdir = if (std.c.getenv("TMPDIR")) |t| std.mem.span(t) else null,
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.PathTooLong => return error.PathTooLong,
        error.InvalidSocketPath => return error.InvalidSocketPath,
    };

    // [sandbox-exec, -p, <profile>, <command...>]
    var out = arena.alloc([]const u8, 3 + args.command.len) catch return error.OutOfMemory;
    out[0] = "sandbox-exec";
    out[1] = "-p";
    out[2] = profile;
    for (args.command, 0..) |s, i| out[3 + i] = s;
    return out;
}

/// Intermediate process for PID-namespace isolation.
///
/// CLONE_NEWPID semantics: unshare() doesn't move the calling process into
/// the new PID namespace; it makes the *next* fork land there as PID 1. So
/// the intermediate enters the namespace, forks init (`runInit`), forwards
/// the termination signals it receives to init, waits and re-exits with
/// init's status (the command's).
///
/// As root with an identity, it switches to the identity first, so the user
/// namespace belongs to the identity: the seccomp handler, which runs as
/// that identity, can then read the sandboxed processes' memory.
///
/// `pickPlan` only sets `pid_isolation = true` after a successful probe,
/// so reaching `pidns.enter` failure here is unexpected. Treat it as
/// fatal: a half-set-up namespace is worse than no isolation, and the
/// probe should have caught any environment that can't deliver it.
fn runIntermediate(
    args: Args.Parsed,
    ids: Ids,
    cwdz: ?[*:0]const u8,
    argvz: []?[*:0]const u8,
    extra: *const ChildExtra,
    parent_pid: std.c.pid_t,
) noreturn {
    _ = c.setpgid(0, 0);
    if (args.uid != null and c.getuid() == 0) switchIdentity(ids);
    // After the switch: a uid change clears the parent-death signal.
    dieWithParent(parent_pid);
    const identity: ?policy.Identity = if (args.uid != null) .{ .uid = ids.uid, .gid = ids.gid } else null;
    pidns.enter(identity) catch |err| {
        var msg_buf: [160]u8 = undefined;
        const msg = std.fmt.bufPrint(
            &msg_buf,
            "agent-jail: pidns.enter failed after probe succeeded ({s})\n",
            .{@errorName(err)},
        ) catch "agent-jail: pidns.enter failed\n";
        writeStderr(msg);
        c.exit(1);
    };

    // init holds the read end; it sees the end of file when this process is
    // gone, also when that happened before init could ask for SIGKILL on it.
    var alive: [2]i32 = undefined;
    if (std.os.linux.errno(std.os.linux.pipe2(&alive, .{ .CLOEXEC = true })) != .SUCCESS) {
        writeStderr("agent-jail: pipe failed\n");
        c.exit(1);
    }
    signal_forward.block();
    const init_pid = c.fork();
    if (init_pid < 0) {
        writeStderr("agent-jail: inner fork failed\n");
        c.exit(1);
    }
    if (init_pid == 0) {
        _ = c.close(alive[1]);
        runInit(args, ids, cwdz, argvz, extra, alive[0]);
    }
    _ = c.close(alive[0]);

    signal_forward.install(init_pid);
    signal_forward.unblock();
    var status: c_int = 0;
    while (true) {
        const rc = c.waitpid(init_pid, &status, 0);
        if (rc == -1) {
            if (c.lastErrno() == .INTR) continue;
            c.exit(1);
        }
        break;
    }
    if (wifexited(status)) c.exit(@intCast(wexitstatus(status)));
    if (wifsignaled(status)) c.exit(@intCast(128 + (wtermsig(status) & 0x7f)));
    c.exit(1);
}

/// PID 1 of the new PID namespace: mounts the namespace's /proc, forks the
/// command, forwards the termination signals to the command's process group
/// and reaps every process of the namespace. When the command exits it exits
/// with the command's status (128 + signal when it was killed), and the
/// kernel then kills every other process of the namespace.
///
/// It stays outside Landlock and seccomp, so it marks itself not dumpable:
/// the command, whatever its capabilities inside the user namespace, cannot
/// trace it or read its memory. Signals from the command reach it only for
/// the forwarded ones, which it hands back to the command's group.
fn runInit(
    args: Args.Parsed,
    ids: Ids,
    cwdz: ?[*:0]const u8,
    argvz: []?[*:0]const u8,
    extra: *const ChildExtra,
    alive: i32,
) noreturn {
    const linux = std.os.linux;
    _ = linux.prctl(@intFromEnum(linux.PR.SET_PDEATHSIG), 9, 0, 0, 0);
    var pfd = [_]linux.pollfd{.{ .fd = alive, .events = linux.POLL.IN, .revents = 0 }};
    if (linux.poll(&pfd, 1, 0) != 0) c.exit(1);
    _ = c.close(alive);
    _ = c.setpgid(0, 0);

    pidns.mountProc() catch {
        writeStderr("agent-jail: mounting /proc in the PID namespace failed\n");
        c.exit(127);
    };
    _ = linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), 0, 0, 0, 0);

    const cmd = c.fork();
    if (cmd < 0) {
        writeStderr("agent-jail: fork failed\n");
        c.exit(127);
    }
    if (cmd == 0) {
        _ = linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), 1, 0, 0, 0);
        signal_forward.uninstall();
        signal_forward.unblock();
        childSetup(args, ids, cwdz, extra);
        _ = c.execvp(argvz[0].?, argvz.ptr);
        writeStderr("agent-jail: exec failed\n");
        c.exit(127);
    }
    _ = c.setpgid(cmd, cmd);
    signal_forward.install(-cmd);
    signal_forward.unblock();

    while (true) {
        var status: c_int = 0;
        const rc = c.waitpid(-1, &status, 0);
        if (rc == -1) {
            if (c.lastErrno() == .INTR) continue;
            c.exit(1);
        }
        if (rc != cmd) continue;
        if (wifexited(status)) c.exit(@intCast(wexitstatus(status)));
        if (wifsignaled(status)) c.exit(@intCast(128 + (wtermsig(status) & 0x7f)));
        c.exit(1);
    }
}

/// Ask for SIGKILL when the parent dies, and exit at once when it already
/// has (the child was reparented before the request).
fn dieWithParent(parent_pid: std.c.pid_t) void {
    if (builtin.os.tag != .linux) return;
    _ = std.os.linux.prctl(@intFromEnum(std.os.linux.PR.SET_PDEATHSIG), 9, 0, 0, 0);
    if (c.getppid() != parent_pid) c.exit(1);
}

// ── Child setup ─────────────────────────────────────────────────────

/// Network setup the child applies before the file rules (namespaces) and
/// between the file rules and the uid switch (seccomp).
const ChildExtra = struct {
    /// Socket on which the child sends its seccomp listener to the handler, or
    /// its namespace listeners to the relay; -1 when neither layer is used.
    ctl: i32 = -1,
    /// Enter a network namespace (netns.setupChild) and send its listeners.
    namespace: bool = false,
    /// The PID namespace layer already created user and mount namespaces.
    in_user_namespace: bool = false,
    network: policy.Network = .open,
    identity: ?policy.Identity = null,
    redirect: bool = false,
    /// Landlock TCP port rule (see landlock.Policy.connect_ports).
    connect_ports: ?[]const u16 = null,
    /// Landlock scopes (see landlock.SCOPE).
    scoped: u64 = 0,
    /// Append "use-vc" to RES_OPTIONS so glibc's resolver asks over TCP: the
    /// handler answers on a stream socket, while glibc drops UDP answers whose
    /// source is not the configured name server.
    use_vc: bool = false,
    /// Build a root holding only the granted paths (mountns.apply).
    hide_files: bool = false,
    /// The PID or network namespace layer already created user and mount
    /// namespaces.
    in_mount_namespace: bool = false,
    /// Unix socket paths the policy allows; they stay visible in that root.
    unix_sockets: []const []const u8 = &.{},
    /// The launcher, when the command is its direct child (no PID namespace):
    /// the command asks for SIGKILL when it dies. 0 otherwise.
    parent_pid: std.c.pid_t = 0,
};

/// Child-side setup between fork and exec:
/// 1. chdir (if --cwd) so it runs in the right directory.
/// 2. setpgid(0, 0) — fresh process group for signal forwarding.
/// 3. Close every FD >= 3 so nothing leaks from parent into the sandbox.
/// 4. setgroups(0) — drop supplementary groups (root only; ignored otherwise).
/// 5. setresgid → setresuid (in that order; once uid drops we can't set gid).
fn childSetup(args: Args.Parsed, ids: Ids, cwdz: ?[*:0]const u8, extra: *const ChildExtra) void {
    if (cwdz) |p| {
        if (c.chdir(p) != 0) {
            writeStderr("agent-jail: chdir failed\n");
            c.exit(127);
        }
    }

    _ = c.setpgid(0, 0);
    var ctl = extra.ctl;
    if (ctl >= 0) {
        if (ctl != 3) {
            _ = c.dup2(ctl, 3);
            ctl = 3;
        }
        closeFdsFrom(4);
    } else {
        closeFdsFrom(3);
    }

    // The namespaces come before the file rules: Landlock forbids mounting.
    if (builtin.os.tag == .linux and extra.namespace) {
        const l = netns.setupChild(.{
            .network = extra.network,
            .identity = extra.identity,
            .in_user_namespace = extra.in_user_namespace,
            .redirect = extra.redirect,
        }) catch |err| {
            var buf: [128]u8 = undefined;
            writeStderr(std.fmt.bufPrint(&buf, "agent-jail: network namespace setup failed ({s})\n", .{@errorName(err)}) catch "agent-jail: network namespace setup failed\n");
            c.exit(127);
        };
        // An empty message still tells the relay that setup finished.
        var roles: [netns.max_listeners]u8 = undefined;
        for (l.roles[0..l.len], 0..) |r, i| roles[i] = @intFromEnum(r);
        if (!sendFds(ctl, l.fds[0..l.len], roles[0..l.len])) {
            writeStderr("agent-jail: cannot hand the namespace listeners to the relay\n");
            c.exit(127);
        }
        for (l.fds[0..l.len]) |fd| _ = c.close(fd);
        _ = c.close(ctl);
        ctl = -1;
    }

    if (builtin.os.tag == .linux and extra.hide_files) {
        if (!extra.in_mount_namespace) {
            // The uid switch comes first here, so the user namespace belongs
            // to the identity: the seccomp handler, which runs as that
            // identity, can then read the sandboxed processes' memory.
            if (args.uid != null) switchIdentity(ids);
            mountns.enter(null) catch |err| {
                var buf: [128]u8 = undefined;
                writeStderr(std.fmt.bufPrint(&buf, "agent-jail: mount namespace setup failed ({s})\n", .{@errorName(err)}) catch "agent-jail: mount namespace setup failed\n");
                c.exit(127);
            };
        }
        mountns.apply(.{
            .read_only = args.ro,
            .read_write = args.rw,
            .list_only = args.list,
            .hidden = args.hide,
            .sockets = extra.unix_sockets,
        }, cwdz) catch |err| {
            var buf: [128]u8 = undefined;
            writeStderr(std.fmt.bufPrint(&buf, "agent-jail: mount namespace setup failed ({s})\n", .{@errorName(err)}) catch "agent-jail: mount namespace setup failed\n");
            c.exit(127);
        };
    }

    // Landlock must be applied before the uid switch: landlock_restrict_self
    // needs either CAP_SYS_ADMIN or PR_SET_NO_NEW_PRIVS, and effective caps
    // drop on setuid.
    if (builtin.os.tag == .linux) applyLandlockIfRequested(args, extra);

    if (builtin.os.tag == .linux and ctl >= 0) {
        const listener = seccomp.installWithListener() catch {
            writeStderr("agent-jail: seccomp filter failed\n");
            c.exit(127);
        };
        if (!sendFd(ctl, listener)) {
            writeStderr("agent-jail: cannot hand the seccomp listener to the handler\n");
            c.exit(127);
        }
        _ = c.close(listener);
        _ = c.close(ctl);
    }
    if (extra.use_vc) appendResOptions("use-vc");

    if (args.uid != null) switchIdentity(ids);
    // Last: a uid change clears the parent-death signal.
    if (extra.parent_pid != 0) dieWithParent(extra.parent_pid);
}

/// Drop supplementary groups, then set gid and uid (once uid drops, gid can
/// no longer be set). Inside a user namespace that already runs as the
/// identity the calls change nothing.
fn switchIdentity(ids: Ids) void {
    _ = c.setgroups(0, null);
    if (c.setGidAll(ids.gid) != 0) {
        writeStderr("agent-jail: set gid failed\n");
        c.exit(127);
    }
    if (c.setUidAll(ids.uid) != 0) {
        writeStderr("agent-jail: set uid failed\n");
        c.exit(127);
    }
}

/// Apply Landlock if --rw / --ro / --list were given and the host
/// supports it. Silent skip otherwise; the parent decided via
/// pickBackend whether that was acceptable.
fn applyLandlockIfRequested(args: Args.Parsed, extra: *const ChildExtra) void {
    if (builtin.os.tag != .linux) return;
    const file_rules = args.rw.len > 0 or args.ro.len > 0 or args.list.len > 0;
    if (!file_rules and extra.connect_ports == null and extra.scoped == 0) return;
    if (!landlock.isAvailable()) return;

    var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    // A path both granted and hidden stays hidden: its grant is not given.
    const rw = policy.withoutHidden(arena, args.rw, args.hide) catch childOutOfMemory();
    const ro = policy.withoutHidden(arena, args.ro, args.hide) catch childOutOfMemory();
    const list = policy.withoutHidden(arena, args.list, args.hide) catch childOutOfMemory();
    const ro_existing = existingRoPaths(arena, ro) catch ro;
    const list_existing = existingRoPaths(arena, list) catch list;

    landlock.apply(.{
        .rw = rw,
        .ro = ro_existing,
        .list = list_existing,
        .connect_ports = extra.connect_ports,
        .scoped = extra.scoped,
    }) catch |err| {
        // Fatal: the caller asked for isolation we can't deliver.
        var msg_buf: [128]u8 = undefined;
        const msg = std.fmt.bufPrint(&msg_buf, "agent-jail: landlock failed: {s}\n", .{@errorName(err)}) catch "agent-jail: landlock failed\n";
        writeStderr(msg);
        c.exit(127);
    };
}

fn childOutOfMemory() noreturn {
    writeStderr("agent-jail: out of memory\n");
    c.exit(127);
}

/// Close every FD >= `first`. Prefers close_range(2) on Linux 5.9+, falls
/// back to a close(2) loop up to RLIMIT_NOFILE.
fn closeFdsFrom(first: c_int) void {
    if (builtin.os.tag == .linux) {
        const SYS_close_range: usize = 436;
        const rc = std.os.linux.syscall3(
            @enumFromInt(SYS_close_range),
            @intCast(first),
            std.math.maxInt(c_uint),
            0,
        );
        if (rc == 0) return;
    }

    var rl: c.Rlimit = .{ .rlim_cur = 4096, .rlim_max = 4096 };
    _ = c.getrlimit(c.RLIMIT_NOFILE, &rl);
    const limit: c_int = @intCast(@min(rl.rlim_cur, 65536));
    var fd: c_int = first;
    while (fd < limit) : (fd += 1) {
        _ = c.close(fd);
    }
}

// ── seccomp handler plumbing ────────────────────────────────────────

/// Send descriptor `fd` over the Unix socket `sock` (SCM_RIGHTS).
fn sendFd(sock: i32, fd: i32) bool {
    const one = [_]i32{fd};
    const tag = [_]u8{0};
    return sendFds(sock, &one, &tag);
}

/// Send up to 8 descriptors with one tag byte each (SCM_RIGHTS); with no
/// descriptors, one zero byte.
fn sendFds(sock: i32, fds: []const i32, tags: []const u8) bool {
    if (builtin.os.tag != .linux) return false;
    const linux = std.os.linux;
    var zero = [_]u8{0};
    const data: []const u8 = if (tags.len > 0) tags else &zero;
    var iov = [_]std.posix.iovec_const{.{ .base = data.ptr, .len = data.len }};
    var cbuf: [16 + 8 * 4]u8 align(8) = .{0} ** (16 + 8 * 4);
    std.mem.writeInt(usize, cbuf[0..8], 16 + 4 * fds.len, .little); // cmsg_len = CMSG_LEN(4n)
    std.mem.writeInt(i32, cbuf[8..12], linux.SOL.SOCKET, .little);
    std.mem.writeInt(i32, cbuf[12..16], 1, .little); // SCM_RIGHTS
    for (fds, 0..) |fd, i| std.mem.writeInt(i32, cbuf[16 + 4 * i ..][0..4], fd, .little);
    const clen = std.mem.alignForward(usize, 16 + 4 * fds.len, 8);
    const msg: linux.msghdr_const = .{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = if (fds.len > 0) &cbuf else null, .controllen = if (fds.len > 0) @intCast(clen) else 0, .flags = 0 };
    return linux.errno(linux.sendmsg(sock, &msg, 0)) == .SUCCESS;
}

/// Receive one descriptor sent with `sendFd`; -1 when the peer closed first.
fn recvFd(sock: i32) i32 {
    var fds: [8]i32 = undefined;
    var tags: [8]u8 = undefined;
    if (recvFds(sock, &fds, &tags) < 1) return -1;
    return fds[0];
}

/// Receive descriptors and tags sent with `sendFds`; returns how many
/// descriptors arrived (0 when the peer closed first or sent none).
fn recvFds(sock: i32, fds: []i32, tags: []u8) usize {
    if (builtin.os.tag != .linux) return 0;
    const linux = std.os.linux;
    var iov = [_]std.posix.iovec{.{ .base = tags.ptr, .len = tags.len }};
    var cbuf: [16 + 8 * 4]u8 align(8) = .{0} ** (16 + 8 * 4);
    var msg: linux.msghdr = .{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &cbuf, .controllen = cbuf.len, .flags = 0 };
    while (true) {
        const rc = linux.recvmsg(sock, &msg, linux.MSG.CMSG_CLOEXEC);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS or rc == 0) return 0;
        break;
    }
    if (msg.controllen < 20) return 0;
    if (std.mem.readInt(i32, cbuf[12..16], .little) != 1) return 0;
    const cmsg_len = std.mem.readInt(usize, cbuf[0..8], .little);
    const n = @min((cmsg_len - 16) / 4, fds.len);
    for (0..n) |i| fds[i] = std.mem.readInt(i32, cbuf[16 + 4 * i ..][0..4], .little);
    return n;
}

/// The handler reads the sandboxed processes' memory through /proc, which
/// needs their uid and gid as its file-system ids. When started as root it
/// keeps real and saved ids 0, so those processes cannot signal it, and it
/// marks itself not dumpable, so they cannot read or trace it.
fn becomeHandlerIdentity(args: Args.Parsed, ids: Ids) void {
    if (builtin.os.tag != .linux) return;
    const linux = std.os.linux;
    if (args.uid != null) {
        if (linux.errno(linux.setresgid(0, ids.gid, 0)) != .SUCCESS or linux.errno(linux.setresuid(0, ids.uid, 0)) != .SUCCESS) {
            // Never serve the sandbox with root's file access; the command
            // ends with this process.
            writeStderr("agent-jail: the network handler cannot take the sandbox's identity\n");
            c.exit(127);
        }
    }
    _ = linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), 0, 0, 0, 0);
}

extern "c" fn setenv(name: [*:0]const u8, value: [*:0]const u8, overwrite: c_int) c_int;

fn appendResOptions(option: []const u8) void {
    var buf: [512]u8 = undefined;
    const current: []const u8 = if (std.c.getenv("RES_OPTIONS")) |v| std.mem.span(v) else "";
    const z = (if (current.len > 0)
        std.fmt.bufPrintZ(&buf, "{s} {s}", .{ current, option })
    else
        std.fmt.bufPrintZ(&buf, "{s}", .{option})) catch return;
    _ = setenv("RES_OPTIONS", z.ptr, 1);
}

fn writeStderr(s: []const u8) void {
    _ = c.write(2, s.ptr, s.len);
}

// ── Signal forwarding ───────────────────────────────────────────────

/// Forward termination signals to a child or a process group. The `target`
/// slot is process-global because POSIX signal
/// handlers take no userdata pointer; safe given agent-jail wraps one
/// child per invocation.
const signal_forward = struct {
    /// A pid, or a process group as its negative.
    var target: std.c.pid_t = 0;
    const forwarded = [_]std.c.SIG{ .TERM, .INT, .HUP, .QUIT };

    fn install(t: std.c.pid_t) void {
        target = t;
        var act: std.c.Sigaction = undefined;
        act.handler = .{ .handler = handle };
        _ = std.c.sigemptyset(&act.mask);
        act.flags = 0;
        for (forwarded) |sig| _ = std.c.sigaction(sig, &act, null);
    }

    fn uninstall() void {
        target = 0;
        var act: std.c.Sigaction = undefined;
        act.handler = .{ .handler = std.c.SIG.DFL };
        _ = std.c.sigemptyset(&act.mask);
        act.flags = 0;
        for (forwarded) |sig| _ = std.c.sigaction(sig, &act, null);
    }

    fn handle(sig: std.c.SIG) callconv(.c) void {
        if (target == 0) return;
        _ = std.c.kill(target, sig);
    }

    fn mask() std.posix.sigset_t {
        var set = std.posix.sigemptyset();
        for (forwarded) |sig| std.posix.sigaddset(&set, sig);
        return set;
    }

    /// Hold the forwarded signals until `unblock`: across a fork, until the
    /// handler knows its target. The mask survives exec, so a child that
    /// execs must unblock first.
    fn block() void {
        const set = mask();
        std.posix.sigprocmask(std.posix.SIG.BLOCK, &set, null);
    }

    fn unblock() void {
        const set = mask();
        std.posix.sigprocmask(std.posix.SIG.UNBLOCK, &set, null);
    }
};

// ── wait(2) status decoding ─────────────────────────────────────────

fn wifexited(s: c_int) bool {
    return (s & 0x7f) == 0;
}
fn wexitstatus(s: c_int) c_int {
    return (s >> 8) & 0xff;
}
fn wifsignaled(s: c_int) bool {
    const low = s & 0x7f;
    return low != 0 and low != 0x7f;
}
fn wtermsig(s: c_int) c_int {
    return s & 0x7f;
}

// ── Path-level POSIX wrappers ───────────────────────────────────────

fn chown(path: []const u8, uid: u32, gid: u32) Error!void {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch return error.PathTooLong;
    if (c.chown(z.ptr, uid, gid) == 0) return;
    return errnoToError();
}

fn chmod(path: []const u8, mode: u16) Error!void {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch return error.PathTooLong;
    if (c.chmod(z.ptr, mode) == 0) return;
    return errnoToError();
}

fn chownIfExists(path: []const u8, uid: u32, gid: u32) Error!void {
    chown(path, uid, gid) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
}

fn chmodIfExists(path: []const u8, mode: u16) Error!void {
    chmod(path, mode) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
}

/// Idempotent `mkdir -p`. Each component is created mode 0700; caller
/// chmods the leaf afterwards, so the mkdir mode is not load-bearing.
/// Returns true iff the leaf component was created by this call (i.e.
/// did not already exist). Intermediate components don't affect the result.
fn mkdirPCreated(path: []const u8) Error!bool {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    if (path.len == 0 or path.len >= buf.len) return error.PathTooLong;
    @memcpy(buf[0..path.len], path);
    buf[path.len] = 0;

    var leaf_created = false;
    var i: usize = 1; // skip leading '/'
    while (i <= path.len) : (i += 1) {
        if (i == path.len or path[i] == '/') {
            const is_leaf = i == path.len;
            const saved = buf[i];
            buf[i] = 0;
            const rc = c.mkdir(@ptrCast(&buf), 0o700);
            buf[i] = saved;
            if (rc == 0) {
                if (is_leaf) leaf_created = true;
            } else switch (c.lastErrno()) {
                .EXIST => {},
                .NOENT => return error.FileNotFound,
                .ACCES, .PERM => return error.AccessDenied,
                else => return error.Unexpected,
            }
        }
    }
    return leaf_created;
}

fn errnoToError() Error {
    return switch (c.lastErrno()) {
        .NOENT => error.FileNotFound,
        .ACCES, .PERM => error.AccessDenied,
        else => error.Unexpected,
    };
}

fn pathExists(path: []const u8) bool {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch return false;
    return c.access(z.ptr, 0) == 0; // F_OK
}

/// Whether every user may write `path` (the `o+w` bit), not following a
/// symlink. statx(2) on Linux, where Zig exposes no libc `stat`;
/// fstatat(2) elsewhere.
fn isWorldWritable(path: []const u8) Error!bool {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch return error.PathTooLong;
    const S_IWOTH: u32 = 0o002;
    if (builtin.os.tag == .linux) {
        const linux = std.os.linux;
        var stx: linux.Statx = undefined;
        const rc = linux.statx(linux.AT.FDCWD, z.ptr, linux.AT.SYMLINK_NOFOLLOW, .{ .MODE = true }, &stx);
        return switch (linux.errno(rc)) {
            .SUCCESS => stx.mode & S_IWOTH != 0,
            .NOENT => error.FileNotFound,
            .ACCES, .PERM => error.AccessDenied,
            else => error.Unexpected,
        };
    }
    var st: std.c.Stat = undefined;
    if (std.c.fstatat(std.c.AT.FDCWD, z.ptr, &st, std.c.AT.SYMLINK_NOFOLLOW) != 0) {
        return errnoToError();
    }
    return @as(u32, @intCast(st.mode)) & S_IWOTH != 0;
}

/// Probe via readlink(2): succeeds if path is a symlink, fails EINVAL if
/// not. Avoids pulling in per-platform `struct stat`.
fn isSymlink(path: []const u8) Error!bool {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const z = std.fmt.bufPrintZ(&buf, "{s}", .{path}) catch return error.PathTooLong;
    var dummy: [1]u8 = undefined;
    const rc = c.readlink(z.ptr, &dummy, dummy.len);
    if (rc >= 0) return true;
    return switch (c.lastErrno()) {
        .INVAL, .NOENT => false,
        .ACCES, .PERM => error.AccessDenied,
        else => error.Unexpected,
    };
}

// ── libc shims ──────────────────────────────────────────────────────

const c = struct {
    // Process lifecycle.
    extern "c" fn fork() std.c.pid_t;
    extern "c" fn execvp(file: [*:0]const u8, argv: [*]const ?[*:0]const u8) c_int;
    extern "c" fn waitpid(pid: std.c.pid_t, status: *c_int, opts: c_int) std.c.pid_t;
    extern "c" fn exit(status: c_int) noreturn;
    extern "c" fn getpid() std.c.pid_t;
    pub extern "c" fn kill(pid: std.c.pid_t, sig: c_int) c_int;

    // Identity.
    extern "c" fn getuid() u32;
    extern "c" fn getgid() u32;
    extern "c" fn setgroups(size: usize, list: ?[*]const u32) c_int;
    extern "c" fn setpgid(pid: std.c.pid_t, pgid: std.c.pid_t) c_int;
    extern "c" fn getppid() std.c.pid_t;

    // setresuid/gid (Linux/FreeBSD) sets real+effective+saved; setreuid/gid
    // (macOS/BSD) only sets real+effective. Equivalent for a permanent drop.
    const use_setres = switch (builtin.os.tag) {
        .linux, .freebsd => true,
        else => false,
    };
    extern "c" fn setresgid(rgid: u32, egid: u32, sgid: u32) c_int;
    extern "c" fn setresuid(ruid: u32, euid: u32, suid: u32) c_int;
    extern "c" fn setregid(rgid: u32, egid: u32) c_int;
    extern "c" fn setreuid(ruid: u32, euid: u32) c_int;

    pub fn setGidAll(gid: u32) c_int {
        return if (use_setres) setresgid(gid, gid, gid) else setregid(gid, gid);
    }
    pub fn setUidAll(uid: u32) c_int {
        return if (use_setres) setresuid(uid, uid, uid) else setreuid(uid, uid);
    }

    // Filesystem.
    extern "c" fn chown(path: [*:0]const u8, owner: u32, group: u32) c_int;
    extern "c" fn chmod(path: [*:0]const u8, mode: u16) c_int;
    extern "c" fn chdir(path: [*:0]const u8) c_int;
    extern "c" fn mkdir(path: [*:0]const u8, mode: u16) c_int;
    extern "c" fn readlink(path: [*:0]const u8, buf: [*]u8, bufsiz: usize) isize;
    pub extern "c" fn access(path: [*:0]const u8, mode: c_int) c_int;

    // FDs + I/O.
    extern "c" fn close(fd: c_int) c_int;
    extern "c" fn dup2(old: c_int, new: c_int) c_int;
    extern "c" fn write(fd: c_int, buf: [*]const u8, len: usize) isize;

    // Resource limits.
    pub const Rlimit = extern struct {
        rlim_cur: u64,
        rlim_max: u64,
    };
    /// RLIMIT_NOFILE: 7 on Linux, 8 on macOS.
    pub const RLIMIT_NOFILE: c_int = switch (builtin.os.tag) {
        .macos, .ios, .tvos, .watchos, .visionos => 8,
        else => 7,
    };
    extern "c" fn getrlimit(resource: c_int, rlim: *Rlimit) c_int;

    /// Thread-local errno via std.c._errno(). Portable across glibc, musl,
    /// darwin, and bsd.
    pub fn lastErrno() std.c.E {
        return @enumFromInt(std.c._errno().*);
    }
};

// ── tests ────────────────────────────────────────────────────────────

test "existing read-only paths return an owned slice" {
    const paths = try existingRoPaths(std.testing.allocator, &.{ "/", "/definitely/missing/agent-jail" });
    defer std.testing.allocator.free(paths);
    try std.testing.expectEqual(@as(usize, 1), paths.len);
    try std.testing.expectEqualStrings("/", paths[0]);
}

test "path filtering releases allocations at every allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, struct {
        fn run(allocator: std.mem.Allocator) !void {
            const paths = [_][]const u8{"/"} ** 64;
            const out = try existingRoPaths(allocator, &paths);
            defer allocator.free(out);
        }
    }.run, .{});
}

test "socket-only policy selects only a backend that enforces it" {
    const backend = pickBackend(.{ .unix_sockets = &.{"/tmp/socket"} });
    try std.testing.expectEqual(if (builtin.os.tag == .macos) Backend.sandbox_exec else Backend.none, backend);
}

test "a network limit alone selects the macOS backend" {
    const expected = if (builtin.os.tag == .macos) Backend.sandbox_exec else Backend.none;
    try std.testing.expectEqual(expected, pickBackend(.{ .network = .none }));
    const proxy: policy.Proxy = .{ .proxy = .{ .tcp = .{ .host = "127.0.0.1", .port = 9 } }, .redirect = false, .dns = .refuse };
    try std.testing.expectEqual(expected, pickBackend(.{ .network = .{ .proxy = proxy } }));
    try std.testing.expectEqual(Backend.none, pickBackend(.{}));
}

fn seatbeltProfileFromFlags(arena: std.mem.Allocator, argv: []const [:0]const u8) ![]const u8 {
    var diag: policy.Diagnostic = .{};
    const p = (try Args.policyFromFlags(try Args.parse(arena, argv), &diag)).?;
    return darwin.renderProfile(arena, .{ .rw = &.{}, .ro = &.{}, .hide = &.{}, .network = seatbeltNetwork(p.network) });
}

test "network flags render the Seatbelt profile of the same policy" {
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const proxy = try seatbeltProfileFromFlags(arena, &.{ "agent-jail", "--network", "proxy", "--proxy", "127.0.0.1:8790", "--dns", "refuse", "--redirect", "--", "true" });
    try std.testing.expectEqualStrings(
        \\(version 1)
        \\(allow default)
        \\(deny network*)
        \\(allow network-outbound (remote tcp "localhost:8790"))
        \\(deny mach-lookup (global-name "com.apple.dnssd.service"))
        \\(allow mach-lookup (global-name "com.apple.trustd.agent"))
        \\
    , proxy);

    const listen = try seatbeltProfileFromFlags(arena, &.{ "agent-jail", "--network", "proxy", "--proxy", "[::1]:9", "--dns", "synthetic", "--allow-loopback-listen", "--", "true" });
    try std.testing.expect(std.mem.indexOf(u8, listen, "(allow network-bind network-inbound (local ip \"localhost:*\"))\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, listen, "(allow network-outbound (remote tcp \"localhost:9\"))\n") != null);

    const unix = try seatbeltProfileFromFlags(arena, &.{ "agent-jail", "--network", "proxy", "--proxy", "/tmp/ep.sock", "--dns", "refuse", "--", "true" });
    try std.testing.expect(std.mem.indexOf(u8, unix, "(deny network*)\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, unix, "remote tcp") == null);

    const none = try seatbeltProfileFromFlags(arena, &.{ "agent-jail", "--network", "none", "--", "true" });
    try std.testing.expect(std.mem.indexOf(u8, none, "(deny network*)\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, none, "remote tcp") == null);
    try std.testing.expect(std.mem.indexOf(u8, none, "local ip") == null);

    const open = try seatbeltProfileFromFlags(arena, &.{ "agent-jail", "--require", "all", "--network", "open", "--", "true" });
    try std.testing.expectEqualStrings("(version 1)\n(allow default)\n", open);
}

test "chown nonexistent → FileNotFound" {
    try std.testing.expectError(error.FileNotFound, chown("/definitely/does/not/exist/12345", 0, 0));
}

test "chmod nonexistent → FileNotFound" {
    try std.testing.expectError(error.FileNotFound, chmod("/definitely/does/not/exist/12345", 0o700));
}

test "mkdirPCreated rejects empty and oversized paths" {
    try std.testing.expectError(error.PathTooLong, mkdirPCreated(""));
    const huge = [_]u8{'a'} ** (std.fs.max_path_bytes + 1);
    try std.testing.expectError(error.PathTooLong, mkdirPCreated(&huge));
}
