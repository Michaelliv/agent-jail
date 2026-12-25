//! PID-namespace backend: confines `kill(2)` and `/proc` visibility, and
//! ends every process a sandboxed command leaves behind when it exits.
//!
//! The launcher's child (the intermediate) calls `enter`:
//! unshare(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWPID). Its next fork is
//! PID 1 of the new PID namespace: agent-jail's init, which mounts a /proc
//! of the new namespace (`mountProc`), forks the command and reaps every
//! process of the namespace. From the command's point of view:
//!
//!   - `ps`, `/proc/<pid>` and `kill(pid, sig)` only see and affect
//!     processes of this namespace. Sibling agents and the host are
//!     invisible and unreachable.
//!   - When the command exits, init exits with its status and the kernel
//!     SIGKILLs every other process of the namespace: background jobs,
//!     daemons and orphans end with the command.
//!
//! The user namespace is what makes this work without root: unshare
//! (CLONE_NEWUSER) grants the capabilities inside the new namespace that
//! CLONE_NEWPID and the /proc mount need. The /proc mount must come from a
//! process inside the new PID namespace (init), not from the intermediate:
//! a proc mount belongs to the PID namespace of the process that mounts it.
//! On hosts that disable unprivileged user namespaces, restrict uid_map
//! writes or mask parts of /proc (a container's /proc with masked paths
//! cannot be mounted again in a user namespace), the layer can't be set up;
//! `probe()` detects this up front.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const Identity = @import("policy.zig").Identity;
const userns = @import("userns.zig");

pub const Error = error{
    /// Kernel doesn't support unprivileged user namespaces (EPERM/ENOSYS).
    NotSupported,
    /// uid/gid map write failed; namespace is half-set-up, must abort.
    MapFailed,
    /// Making the mounts private or mounting /proc failed.
    ProcMountFailed,
    Unexpected,
};

/// End-to-end probe: a disposable child runs `enter`, forks the namespace's
/// PID 1 and that process mounts /proc. True only if every step worked.
///
/// Needed because some hosts allow unshare(CLONE_NEWUSER) but restrict
/// uid_map writes (certain CI runners, some systemd-nspawn configs) or
/// refuse the /proc mount (containers with masked /proc paths). `identity`
/// is the one the sandbox will switch to, null for none.
pub fn probe(identity: ?Identity) bool {
    if (builtin.os.tag != .linux) return false;
    const fork_rc: isize = @bitCast(linux.fork());
    if (fork_rc < 0) return false;
    if (fork_rc == 0) linux.exit_group(probeChild(identity));
    return waitClean(@intCast(fork_rc));
}

fn probeChild(identity: ?Identity) u8 {
    userns.becomeIdentity(identity) catch return 1;
    enter(identity) catch return 1;
    const fork_rc: isize = @bitCast(linux.fork());
    if (fork_rc < 0) return 2;
    if (fork_rc == 0) {
        mountProc() catch linux.exit_group(1);
        linux.exit_group(0);
    }
    return if (waitClean(@intCast(fork_rc))) 0 else 3;
}

fn waitClean(pid: i32) bool {
    var status: u32 = 0;
    while (true) {
        const rc = linux.waitpid(pid, &status, 0);
        if (errnoFrom(rc)) |e| {
            if (e == .INTR) continue;
            return false;
        }
        break;
    }
    return status == 0;
}

/// Enter a fresh user + mount + PID namespace and make every mount private.
/// Called in the intermediate; takes effect for the *next* fork (per
/// CLONE_NEWPID semantics), which becomes PID 1 of the new namespace.
///
/// The caller's uid and gid map to themselves (userns.enter): the command
/// keeps its own uid inside, as under the network and mount namespace layers.
/// On failure, the caller should refuse to proceed (we'd otherwise exec
/// in a half-isolated state, which is worse than no isolation).
pub fn enter(identity: ?Identity) Error!void {
    if (builtin.os.tag != .linux) return error.NotSupported;

    const flags: usize = linux.CLONE.NEWNS | linux.CLONE.NEWPID;
    userns.enter(flags, identity) catch |err| return switch (err) {
        error.Unshare => error.NotSupported,
        error.IdMap => error.MapFailed,
    };

    // Private mounts keep the /proc mount of `mountProc` out of the host's
    // mount namespace on systems where / is mounted shared.
    const slash: [*:0]const u8 = "/";
    if (errnoFrom(linux.mount(null, slash, null, linux.MS.REC | linux.MS.PRIVATE, 0)) != null)
        return error.ProcMountFailed;
}

/// Mount a /proc of the current PID namespace over /proc. Runs in the
/// namespace's PID 1, before the mount namespace layer builds its root (which
/// takes /proc from here).
pub fn mountProc() Error!void {
    if (builtin.os.tag != .linux) return error.NotSupported;
    const proc_str: [*:0]const u8 = "proc";
    const proc_path: [*:0]const u8 = "/proc";
    const rc = linux.mount(proc_str, proc_path, proc_str, linux.MS.NOSUID | linux.MS.NODEV | linux.MS.NOEXEC, 0);
    if (errnoFrom(rc) != null) return error.ProcMountFailed;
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
