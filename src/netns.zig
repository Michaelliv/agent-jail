//! Network namespace layer (Linux with unprivileged user namespaces).

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;

pub const implemented = false;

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
    enterUserAndNet() catch return 0;
    bringUpLoopback() catch return 0;
    return 1;
}

pub const Error = error{ Unshare, IdMap, Loopback };

/// unshare(user + network) and map the caller's uid and gid to root inside.
pub fn enterUserAndNet() Error!void {
    const uid = linux.getuid();
    const gid = linux.getgid();
    if (linux.errno(linux.unshare(linux.CLONE.NEWUSER | linux.CLONE.NEWNET)) != .SUCCESS) return error.Unshare;
    writeFile("/proc/self/setgroups", "deny") catch return error.IdMap;
    var buf: [64]u8 = undefined;
    writeFile("/proc/self/uid_map", std.fmt.bufPrint(&buf, "0 {d} 1", .{uid}) catch unreachable) catch return error.IdMap;
    writeFile("/proc/self/gid_map", std.fmt.bufPrint(&buf, "0 {d} 1", .{gid}) catch unreachable) catch return error.IdMap;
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
