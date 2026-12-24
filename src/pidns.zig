//! PID-namespace backend: confines `kill(2)` and `/proc` visibility.
//!
//! After unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID) and a second
//! fork, the grandchild is PID 1 in a fresh PID namespace. From its POV:
//!
//!   - `ps`, `/proc/<pid>`, `kill(pid, sig)` only see/affect processes
//!     spawned inside this namespace. Sibling agents and the host are
//!     invisible and unreachable.
//!   - When the grandchild (PID 1) dies, the kernel SIGKILLs every other
//!     process in the namespace. No leaked descendants.
//!
//! The user namespace is what makes this work without root: an
//! unprivileged unshare(CLONE_NEWUSER) grants CAP_SYS_ADMIN inside the
//! new namespace, which is what CLONE_NEWPID and the /proc remount need.
//! On hosts that disable unprivileged user namespaces or restrict
//! uid_map writes, the layer can't be set up; `probe()` detects this
//! up front so the caller never commits to a half-broken namespace.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const Identity = @import("policy.zig").Identity;

pub const Error = error{
    /// Kernel doesn't support unprivileged user namespaces (EPERM/ENOSYS).
    NotSupported,
    /// uid/gid map write failed; namespace is half-set-up, must abort.
    MapFailed,
    /// /proc remount failed.
    ProcMountFailed,
    Unexpected,
};

/// End-to-end probe: forks a disposable child that attempts the full
/// `enter()` sequence and exits with its success. The parent returns
/// `true` only if every step worked in the child — unshare, setgroups
/// write, uid_map, gid_map, and the /proc remount.
///
/// Needed because some hosts allow unshare(CLONE_NEWUSER) but restrict
/// uid_map writes (certain CI runners, some systemd-nspawn configs). A
/// pre-flight probe here catches that before agent-jail commits to a
/// double-fork flow that would land in a half-broken namespace.
///
/// The child exits without doing anything visible to the real workload;
/// its transient namespace dies with it.
pub fn probe() bool {
    if (builtin.os.tag != .linux) return false;
    const fork_rc = linux.fork();
    const fork_sig: isize = @bitCast(fork_rc);
    if (fork_sig < 0) return false;
    const pid: i32 = @intCast(fork_sig);
    if (pid == 0) {
        enter(null) catch linux.exit_group(1);
        linux.exit_group(0);
    }
    var status: u32 = 0;
    while (true) {
        const rc = linux.waitpid(pid, &status, 0);
        if (errnoFrom(rc)) |e| {
            if (e == .INTR) continue;
            return false;
        }
        break;
    }
    // waitpid status is the raw wait(2) status: low 7 bits = signal,
    // next 8 = exit code. We only care about a clean exit 0.
    return (status & 0x7f) == 0 and ((status >> 8) & 0xff) == 0;
}

/// Enter a fresh user + mount + PID namespace. Must be called from the
/// fork child; takes effect for the *next* fork (per CLONE_NEWPID
/// semantics), so the caller must fork again to land in the new namespace
/// as PID 1.
///
/// Steps:
/// 1. unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID)
/// 2. Map the outer uid/gid to root inside the new user namespace, so
///    subsequent privileged operations (mount, etc.) are permitted.
/// 3. Remount root MS_PRIVATE so our /proc remount doesn't leak out.
/// 4. Mount a fresh procfs over /proc reflecting the new PID namespace.
///
/// On failure, the caller should refuse to proceed (we'd otherwise exec
/// in a half-isolated state, which is worse than no isolation).
pub fn enter(identity: ?Identity) Error!void {
    if (builtin.os.tag != .linux) return error.NotSupported;

    const outer_uid = linux.getuid();
    const outer_gid = linux.getgid();

    const flags: usize = linux.CLONE.NEWUSER | linux.CLONE.NEWNS | linux.CLONE.NEWPID;
    if (errnoFrom(linux.unshare(flags))) |e| {
        return switch (e) {
            .PERM, .NOSYS, .INVAL => error.NotSupported,
            else => error.Unexpected,
        };
    }

    if (outer_uid == 0 and identity != null) {
        // Root maps 0 and the identity's ids to themselves, so the uid
        // switch still works inside.
        const id = identity.?;
        var ubuf: [64]u8 = undefined;
        var gbuf: [64]u8 = undefined;
        const umap = if (id.uid != 0) std.fmt.bufPrint(&ubuf, "0 0 1\n{d} {d} 1\n", .{ id.uid, id.uid }) catch return error.MapFailed else "0 0 1\n";
        const gmap = if (id.gid != 0) std.fmt.bufPrint(&gbuf, "0 0 1\n{d} {d} 1\n", .{ id.gid, id.gid }) catch return error.MapFailed else "0 0 1\n";
        try writeIdMap("/proc/self/uid_map", umap);
        try writeIdMap("/proc/self/gid_map", gmap);
    } else {
        try writeIdMap("/proc/self/setgroups", "deny");
        try writeIdMapNumeric("/proc/self/uid_map", 0, outer_uid, 1);
        try writeIdMapNumeric("/proc/self/gid_map", 0, outer_gid, 1);
    }

    // Make root MS_PRIVATE so the /proc remount stays scoped to this
    // mount namespace. Without this the new procfs can leak back to the
    // host on systems where /proc is mounted shared.
    {
        const slash: [*:0]const u8 = "/";
        const none: [*:0]const u8 = "none";
        const rc = linux.mount(none, slash, null, linux.MS.REC | linux.MS.PRIVATE, 0);
        if (errnoFrom(rc) != null) return error.ProcMountFailed;
    }

    // Mount fresh procfs. The kernel binds it to whichever PID namespace
    // the *next* mount of "proc" comes from — for us, the new one.
    {
        const proc_str: [*:0]const u8 = "proc";
        const proc_path: [*:0]const u8 = "/proc";
        const rc = linux.mount(proc_str, proc_path, proc_str, 0, 0);
        if (errnoFrom(rc) != null) return error.ProcMountFailed;
    }
}

// ── Helpers ─────────────────────────────────────────────────────────

/// Decode a Linux raw-syscall return into an errno when negative, else
/// null. Linux returns -errno encoded as a large unsigned value; the
/// idiom is to cast to isize and check the sign.
fn errnoFrom(rc: usize) ?std.c.E {
    const sig: isize = @bitCast(rc);
    if (sig >= 0) return null;
    return @enumFromInt(@as(u16, @intCast(-sig)));
}

fn writeIdMap(path: [*:0]const u8, contents: []const u8) Error!void {
    const fd_rc = linux.open(path, .{ .ACCMODE = .WRONLY }, 0);
    if (errnoFrom(fd_rc) != null) return error.MapFailed;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);
    const w = linux.write(fd, contents.ptr, contents.len);
    if (errnoFrom(w) != null) return error.MapFailed;
}

fn writeIdMapNumeric(path: [*:0]const u8, inner: u32, outer: u32, count: u32) Error!void {
    var buf: [64]u8 = undefined;
    const s = std.fmt.bufPrint(&buf, "{d} {d} {d}", .{ inner, outer, count }) catch return error.MapFailed;
    try writeIdMap(path, s);
}

// ── Tests ───────────────────────────────────────────────────────────

test "errnoFrom decodes negative as errno, non-negative as null" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    // 0 → success → null
    try std.testing.expect(errnoFrom(0) == null);
    // small positive (e.g. an fd) → success → null
    try std.testing.expect(errnoFrom(5) == null);
    // -EPERM (encoded as ~0 - 0 wraparound) → errno
    const neg_perm: usize = @bitCast(@as(isize, -1));
    try std.testing.expect(errnoFrom(neg_perm) != null);
}
