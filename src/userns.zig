//! Entering a new user namespace with its id maps, for the PID, network and
//! mount namespace layers.
//!
//! Without root a process may map only its own uid and gid, and only after
//! writing "deny" to setgroups; it does that itself after unshare. Root needs
//! more lines (0 and the identity's ids, so the uid switch still works
//! inside), and a map of more than one line, or a gid map without "deny",
//! must be written by a process holding CAP_SETUID and CAP_SETGID in the
//! parent namespace: a helper forked before unshare writes them.

const std = @import("std");
const linux = std.os.linux;
const Identity = @import("policy.zig").Identity;

pub const Error = error{ Unshare, IdMap };

/// unshare(CLONE_NEWUSER | `flags`) and write the id maps. Without root the
/// caller's uid and gid map to themselves; as root, 0 and the identity's ids do.
pub fn enter(flags: usize, identity: ?Identity) Error!void {
    const uid = linux.getuid();
    const gid = linux.getgid();
    if (uid == 0) return enterAsRoot(flags, identity orelse .{ .uid = 0, .gid = 0 });
    // A process that switched from root is not dumpable, which leaves its
    // /proc/self files owned by root and the maps unwritable. Its programs
    // become dumpable at exec anyway.
    _ = linux.prctl(@intFromEnum(linux.PR.SET_DUMPABLE), 1, 0, 0, 0);
    if (!ok(linux.unshare(linux.CLONE.NEWUSER | flags))) return error.Unshare;
    var buf: [64]u8 = undefined;
    writeFile("/proc/self/setgroups", "deny") catch return error.IdMap;
    writeFile("/proc/self/uid_map", std.fmt.bufPrint(&buf, "{d} {d} 1", .{ uid, uid }) catch unreachable) catch return error.IdMap;
    writeFile("/proc/self/gid_map", std.fmt.bufPrint(&buf, "{d} {d} 1", .{ gid, gid }) catch unreachable) catch return error.IdMap;
}

/// In a probe's child: take the ids the sandbox will enter its namespaces
/// with, as the launcher does when root switches to an identity. A host may let
/// root create user namespaces and refuse other uids (Ubuntu's AppArmor
/// default), so a probe as root would promise what the spawn cannot do.
pub fn becomeIdentity(identity: ?Identity) Error!void {
    const id = identity orelse return;
    if (linux.getuid() != 0) return;
    _ = linux.setgroups(0, undefined);
    if (!ok(linux.setresgid(id.gid, id.gid, id.gid)) or !ok(linux.setresuid(id.uid, id.uid, id.uid))) return error.IdMap;
}

fn enterAsRoot(flags: usize, id: Identity) Error!void {
    var fds: [2]i32 = undefined;
    if (!ok(linux.pipe2(&fds, .{ .CLOEXEC = true }))) return error.IdMap;
    const target = linux.getpid();
    const fork_rc: isize = @bitCast(linux.fork());
    if (fork_rc < 0) {
        _ = linux.close(fds[0]);
        _ = linux.close(fds[1]);
        return error.IdMap;
    }
    if (fork_rc == 0) {
        // Helper, still in the parent namespace: wait until the target has
        // unshared, then write its maps.
        _ = linux.close(fds[1]);
        var b: [1]u8 = undefined;
        if (linux.read(fds[0], &b, 1) != 1) linux.exit_group(1);
        var path: [64]u8 = undefined;
        var map: [64]u8 = undefined;
        const umap = if (id.uid != 0) std.fmt.bufPrint(&map, "0 0 1\n{d} {d} 1\n", .{ id.uid, id.uid }) catch unreachable else "0 0 1\n";
        writeFile(std.fmt.bufPrintZ(&path, "/proc/{d}/uid_map", .{target}) catch unreachable, umap) catch linux.exit_group(2);
        const gmap = if (id.gid != 0) std.fmt.bufPrint(&map, "0 0 1\n{d} {d} 1\n", .{ id.gid, id.gid }) catch unreachable else "0 0 1\n";
        writeFile(std.fmt.bufPrintZ(&path, "/proc/{d}/gid_map", .{target}) catch unreachable, gmap) catch linux.exit_group(3);
        linux.exit_group(0);
    }
    _ = linux.close(fds[0]);
    const unshared = ok(linux.unshare(linux.CLONE.NEWUSER | flags));
    // Closing the pipe without a byte makes the helper exit without writing.
    if (unshared) _ = linux.write(fds[1], "x", 1);
    _ = linux.close(fds[1]);
    var status: u32 = 0;
    while (true) {
        const rc = linux.waitpid(@intCast(fork_rc), &status, 0);
        if (linux.errno(rc) == .INTR) continue;
        if (!ok(rc)) return error.IdMap;
        break;
    }
    if (!unshared) return error.Unshare;
    if (status != 0) return error.IdMap;
}

fn ok(rc: usize) bool {
    return linux.errno(rc) == .SUCCESS;
}

fn writeFile(path: [*:0]const u8, contents: []const u8) error{Write}!void {
    const fd_rc = linux.open(path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    if (!ok(fd_rc)) return error.Write;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);
    if (!ok(linux.write(fd, contents.ptr, contents.len))) return error.Write;
}
