//! Waiting for one child process, for the probes' throwaway children, the id
//! map helper and the relay's sandboxed child.

const std = @import("std");
const linux = std.os.linux;

/// Block until `pid` ends; its wait status (0: it exited with status 0), or
/// null when it is not a child of this process.
pub fn child(pid: i32) ?u32 {
    var status: u32 = 0;
    while (true) {
        switch (linux.errno(linux.waitpid(pid, &status, 0))) {
            .SUCCESS => return status,
            .INTR => {},
            else => return null,
        }
    }
}

/// The exit status in `status`, or null when a signal ended the child.
pub fn exitCode(status: u32) ?u8 {
    return if (status & 0x7f == 0) @truncate(status >> 8) else null;
}

test "child reports the exit status, and null for a process that is not a child" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const fork_rc: isize = @bitCast(linux.fork());
    try std.testing.expect(fork_rc >= 0);
    if (fork_rc == 0) linux.exit_group(7);
    const pid: i32 = @intCast(fork_rc);
    try std.testing.expectEqual(@as(?u8, 7), exitCode(child(pid).?));
    try std.testing.expectEqual(@as(?u32, null), child(pid));
    try std.testing.expectEqual(@as(?u8, null), exitCode(9));
}
