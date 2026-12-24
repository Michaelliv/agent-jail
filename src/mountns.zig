//! Mount-namespace file layer (Linux with unprivileged user namespaces).
//!
//! The child, in its own user and mount namespaces (created by `enter`, or
//! already by the network namespace layer) and still holding capabilities
//! there, replaces its root with a new one that holds only the policy's
//! paths, so every other path does not exist for the sandbox:
//!   1. each read-only and read-write path is cloned with its submounts
//!      (open_tree); read-only clones are made read-only (mount_setattr);
//!   2. a fresh tmpfs becomes the new root; for each path it gets the parent
//!      directories and a mount point, and the clone is moved there
//!      (move_mount). A path inside another granted path is mounted on top
//!      of that path's clone. A symbolic link at the top of a grant (`/lib`
//!      on merged-/usr systems) is recreated as the same link;
//!   3. list-only paths become empty directories of the new root, so listing
//!      them shows only the granted entries below;
//!   4. hidden paths inside a granted tree get an empty read-only directory
//!      or file mounted over them;
//!   5. the new root is made read-only and pivot_root makes it `/`; the old
//!      root is detached, and the working directory is entered again inside
//!      the new root.
//! Landlock, applied after this, then sees the same paths.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const policy = @import("policy.zig");

pub const Error = error{ OutOfMemory, PathTooLong, Clone, Tmpfs, Attach, Populate, ReadOnly, PivotRoot, WorkingDirectory };

pub const Grants = struct {
    read_only: []const []const u8 = &.{},
    read_write: []const []const u8 = &.{},
    list_only: []const []const u8 = &.{},
    hidden: []const []const u8 = &.{},
    /// Paths that stay visible and writable without being granted as
    /// trees: the Unix sockets the policy allows.
    sockets: []const []const u8 = &.{},
};

/// True when a throwaway child in fresh user and mount namespaces can build
/// a new root holding /proc and pivot into it.
pub fn probe() bool {
    if (builtin.os.tag != .linux) return false;
    const fork_rc: isize = @bitCast(linux.fork());
    if (fork_rc < 0) return false;
    if (fork_rc == 0) {
        enter(null) catch linux.exit_group(1);
        apply(.{ .read_only = &.{"/proc"} }, null) catch linux.exit_group(2);
        if (fileType(linux.AT.FDCWD, "/proc/self/status", false) == null) linux.exit_group(3);
        if (fileType(linux.AT.FDCWD, "/usr", true) != null) linux.exit_group(4);
        linux.exit_group(0);
    }
    var status: u32 = 0;
    while (true) {
        const rc = linux.waitpid(@intCast(fork_rc), &status, 0);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) return false;
        break;
    }
    return status == 0;
}

/// unshare(user + mount), write the id maps and make every mount private.
/// Without root the caller's uid and gid map to themselves; as root, 0 and
/// the identity's ids map to themselves, so the uid switch still works.
pub fn enter(identity: ?policy.Identity) error{ Unshare, IdMap, Private }!void {
    const uid = linux.getuid();
    const gid = linux.getgid();
    if (!ok(linux.unshare(linux.CLONE.NEWUSER | linux.CLONE.NEWNS))) return error.Unshare;
    var ubuf: [64]u8 = undefined;
    var gbuf: [64]u8 = undefined;
    if (uid == 0) {
        const id = identity orelse policy.Identity{ .uid = 0, .gid = 0 };
        const umap = if (id.uid != 0) std.fmt.bufPrint(&ubuf, "0 0 1\n{d} {d} 1\n", .{ id.uid, id.uid }) catch unreachable else "0 0 1\n";
        const gmap = if (id.gid != 0) std.fmt.bufPrint(&gbuf, "0 0 1\n{d} {d} 1\n", .{ id.gid, id.gid }) catch unreachable else "0 0 1\n";
        writeFile("/proc/self/uid_map", umap) catch return error.IdMap;
        writeFile("/proc/self/gid_map", gmap) catch return error.IdMap;
    } else {
        writeFile("/proc/self/setgroups", "deny") catch return error.IdMap;
        writeFile("/proc/self/uid_map", std.fmt.bufPrint(&ubuf, "{d} {d} 1", .{ uid, uid }) catch unreachable) catch return error.IdMap;
        writeFile("/proc/self/gid_map", std.fmt.bufPrint(&gbuf, "{d} {d} 1", .{ gid, gid }) catch unreachable) catch return error.IdMap;
    }
    if (!ok(linux.mount(null, "/", null, linux.MS.REC | linux.MS.PRIVATE, 0))) return error.Private;
}

fn writeFile(path: [*:0]const u8, contents: []const u8) error{Write}!void {
    const fd_rc = linux.open(path, .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
    if (!ok(fd_rc)) return error.Write;
    const fd: i32 = @intCast(fd_rc);
    defer _ = linux.close(fd);
    if (!ok(linux.write(fd, contents.ptr, contents.len))) return error.Write;
}

const Kind = enum(u8) { read_only, read_write, socket, list_only, hidden };

const Entry = struct {
    path: []const u8,
    kind: Kind,
    /// Detached clone of the path (read-only and read-write paths), or -1.
    clone: i32 = -1,
    is_dir: bool = true,
    /// Target of a symbolic link at the path itself, recreated as a link.
    link: ?[]const u8 = null,
};

const AT_EMPTY_PATH: u32 = 0x1000;
const AT_RECURSIVE: u32 = 0x8000;
const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
const OPEN_TREE_CLONE: u32 = 1;
const MOUNT_ATTR_RDONLY: u64 = 0x1;
const MOUNT_ATTR_NOSUID: u64 = 0x2;
const MOUNT_ATTR_NODEV: u64 = 0x4;
const MNT_DETACH: u32 = 2;
const o_cloexec: u32 = @bitCast(linux.O{ .CLOEXEC = true });
const FSCONFIG_SET_STRING: usize = 1;
const FSCONFIG_CMD_CREATE: usize = 6;

const MountAttr = extern struct {
    attr_set: u64 = 0,
    attr_clr: u64 = 0,
    propagation: u64 = 0,
    userns_fd: u64 = 0,
};

fn ok(rc: usize) bool {
    return linux.errno(rc) == .SUCCESS;
}

/// Build the new root from `g` and pivot into it. `cwd` is the working
/// directory the caller asked for (--cwd): it must be visible afterwards.
/// Without one, the directory the process was in is entered again when it
/// is visible, else `/` with a warning on stderr.
pub fn apply(g: Grants, cwd: ?[*:0]const u8) Error!void {
    var arena_state = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    var entries: std.ArrayList(Entry) = .empty;
    const groups = [_]struct { paths: []const []const u8, kind: Kind }{
        .{ .paths = g.read_only, .kind = .read_only },
        .{ .paths = g.read_write, .kind = .read_write },
        .{ .paths = g.sockets, .kind = .socket },
        .{ .paths = g.list_only, .kind = .list_only },
        .{ .paths = g.hidden, .kind = .hidden },
    };
    for (groups) |grp| for (grp.paths) |p| {
        const path = normalize(p);
        if (path.len == 0 or path[0] != '/') continue;
        try entries.append(arena, .{ .path = path, .kind = grp.kind });
    };

    // A grant of the whole root leaves nothing to hide but the hidden paths.
    for (entries.items) |e| {
        if ((e.kind == .read_only or e.kind == .read_write) and e.path.len == 1) return hideInPlace(arena, entries.items);
    }

    var old_cwd_buf: [std.fs.max_path_bytes]u8 = undefined;
    const old_cwd: ?[]const u8 = if (cwd == null) blk: {
        const rc = linux.getcwd(&old_cwd_buf, old_cwd_buf.len);
        if (!ok(rc)) break :blk null;
        break :blk std.mem.sliceTo(&old_cwd_buf, 0);
    } else null;

    // Shorter paths first: a path's ancestors are mounted before it. On a tie
    // read-write comes after read-only, so it ends up on top.
    std.mem.sort(Entry, entries.items, {}, struct {
        fn lt(_: void, a: Entry, b: Entry) bool {
            if (a.path.len != b.path.len) return a.path.len < b.path.len;
            return @intFromEnum(a.kind) < @intFromEnum(b.kind);
        }
    }.lt);

    // 1. Clone the granted trees from the current root.
    for (entries.items) |*e| {
        if (e.kind != .read_only and e.kind != .read_write and e.kind != .socket) continue;
        const z = try arena.dupeZ(u8, e.path);
        const ty = fileType(linux.AT.FDCWD, z, true) orelse continue;
        if (ty == linux.S.IFLNK) {
            var buf: [std.fs.max_path_bytes]u8 = undefined;
            const n = linux.readlink(z, &buf, buf.len);
            if (!ok(n)) continue;
            e.link = try arena.dupe(u8, buf[0..n]);
            continue;
        }
        e.is_dir = ty == linux.S.IFDIR;
        const rc = linux.syscall3(.open_tree, @bitCast(@as(isize, linux.AT.FDCWD)), @intFromPtr(z.ptr), OPEN_TREE_CLONE | AT_RECURSIVE | o_cloexec);
        if (!ok(rc)) return error.Clone;
        e.clone = @intCast(rc);
        if (e.kind == .read_only) try setAttr(e.clone, MOUNT_ATTR_RDONLY, true);
    }
    defer for (entries.items) |e| if (e.clone >= 0) {
        _ = linux.close(e.clone);
    };

    // 2. The new root: a tmpfs attached over the current root.
    const root = try newTmpfs("0755");
    defer _ = linux.close(root);
    if (!ok(linux.move_mount(root, "", linux.AT.FDCWD, "/", .{ .F_SYMLINKS = false, .F_AUTOMOUNTS = false, .F_EMPTY_PATH = true, .T_SYMLINKS = false, .T_AUTOMOUNTS = false, .T_EMPTY_PATH = false, .SET_GROUP = false })))
        return error.Attach;

    // Detached tmpfs holding the empty directory and file mounted over hidden paths.
    var empties: i32 = -1;
    defer if (empties >= 0) {
        _ = linux.close(empties);
    };

    var mounted: std.ArrayList([]const u8) = .empty;
    for (entries.items) |*e| {
        // The root itself is the new tmpfs: list-only, it already lists
        // only the granted entries.
        if (e.path.len == 1) continue;
        const covered = coveredBy(mounted.items, e.path);
        const rel = try arena.dupeZ(u8, e.path[1..]);
        switch (e.kind) {
            .read_only, .read_write, .socket => {
                if (e.link) |target| {
                    if (covered) continue;
                    try mkdirParents(root, rel);
                    const tz = try arena.dupeZ(u8, target);
                    if (!ok(linux.symlinkat(tz, root, rel))) return error.Populate;
                    continue;
                }
                if (e.clone < 0) continue;
                if (!covered) {
                    try mkdirParents(root, rel);
                    try makeMountPoint(root, rel, e.is_dir);
                }
                if (!ok(linux.move_mount(e.clone, "", root, rel, .{ .F_SYMLINKS = false, .F_AUTOMOUNTS = false, .F_EMPTY_PATH = true, .T_SYMLINKS = false, .T_AUTOMOUNTS = false, .T_EMPTY_PATH = false, .SET_GROUP = false })))
                    return error.Populate;
                try mounted.append(arena, e.path);
            },
            .list_only => {
                if (covered) continue;
                try mkdirParents(root, rel);
                try makeMountPoint(root, rel, true);
            },
            .hidden => {
                if (!covered) continue;
                const ty = fileType(root, rel, true) orelse continue;
                if (ty == linux.S.IFLNK) continue;
                if (empties < 0) empties = try newEmpties();
                const is_dir = ty == linux.S.IFDIR;
                const src: [*:0]const u8 = if (is_dir) "dir" else "file";
                const rc = linux.syscall3(.open_tree, @intCast(empties), @intFromPtr(src), OPEN_TREE_CLONE | o_cloexec);
                if (!ok(rc)) return error.Populate;
                const cover: i32 = @intCast(rc);
                defer _ = linux.close(cover);
                try setAttr(cover, MOUNT_ATTR_RDONLY, false);
                if (!ok(linux.move_mount(cover, "", root, rel, .{ .F_SYMLINKS = false, .F_AUTOMOUNTS = false, .F_EMPTY_PATH = true, .T_SYMLINKS = false, .T_AUTOMOUNTS = false, .T_EMPTY_PATH = false, .SET_GROUP = false })))
                    return error.Populate;
            },
        }
    }

    // 5. Read-only root, then pivot into it and drop the old root.
    try setAttr(root, MOUNT_ATTR_RDONLY, false);
    if (!ok(linux.fchdir(root))) return error.PivotRoot;
    if (!ok(linux.pivot_root(".", "."))) return error.PivotRoot;
    if (!ok(linux.umount2(".", MNT_DETACH))) return error.PivotRoot;
    if (!ok(linux.chdir("/"))) return error.PivotRoot;

    if (cwd) |p| {
        if (!ok(linux.chdir(p))) return error.WorkingDirectory;
    } else if (old_cwd) |p| {
        const z = try arena.dupeZ(u8, p);
        if (!ok(linux.chdir(z))) {
            const msg = std.fmt.allocPrint(arena, "agent-jail: the working directory {s} is outside the policy; starting in /\n", .{p}) catch return;
            _ = linux.write(2, msg.ptr, msg.len);
        }
    }
}

/// Mount an empty read-only directory or file over each hidden path, in the
/// current root.
fn hideInPlace(arena: std.mem.Allocator, entries: []const Entry) Error!void {
    var empties: i32 = -1;
    defer if (empties >= 0) {
        _ = linux.close(empties);
    };
    for (entries) |e| {
        if (e.kind != .hidden) continue;
        const z = try arena.dupeZ(u8, e.path);
        const ty = fileType(linux.AT.FDCWD, z, true) orelse continue;
        if (ty == linux.S.IFLNK) continue;
        if (empties < 0) empties = try newEmpties();
        const src: [*:0]const u8 = if (ty == linux.S.IFDIR) "dir" else "file";
        const rc = linux.syscall3(.open_tree, @intCast(empties), @intFromPtr(src), OPEN_TREE_CLONE | o_cloexec);
        if (!ok(rc)) return error.Populate;
        const cover: i32 = @intCast(rc);
        defer _ = linux.close(cover);
        try setAttr(cover, MOUNT_ATTR_RDONLY, false);
        if (!ok(linux.move_mount(cover, "", linux.AT.FDCWD, z, .{ .F_SYMLINKS = false, .F_AUTOMOUNTS = false, .F_EMPTY_PATH = true, .T_SYMLINKS = false, .T_AUTOMOUNTS = false, .T_EMPTY_PATH = false, .SET_GROUP = false })))
            return error.Populate;
    }
}

/// A detached tmpfs with an empty directory "dir" (mode 0555) and an empty
/// file "file" (mode 0444).
fn newEmpties() Error!i32 {
    const mnt = try newTmpfs("0555");
    errdefer _ = linux.close(mnt);
    if (!ok(linux.mkdirat(mnt, "dir", 0o555))) return error.Tmpfs;
    const f = linux.openat(mnt, "file", .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o444);
    if (!ok(f)) return error.Tmpfs;
    _ = linux.close(@intCast(f));
    return mnt;
}

/// fsopen("tmpfs") with root mode `mode`, created and mounted detached
/// (nosuid, nodev); returns the mount's descriptor.
fn newTmpfs(mode: [*:0]const u8) Error!i32 {
    const fs_rc = linux.syscall2(.fsopen, @intFromPtr("tmpfs"), 1); // FSOPEN_CLOEXEC
    if (!ok(fs_rc)) return error.Tmpfs;
    const fs: i32 = @intCast(fs_rc);
    defer _ = linux.close(fs);
    if (!ok(linux.syscall5(.fsconfig, @intCast(fs), FSCONFIG_SET_STRING, @intFromPtr("mode"), @intFromPtr(mode), 0))) return error.Tmpfs;
    if (!ok(linux.syscall5(.fsconfig, @intCast(fs), FSCONFIG_CMD_CREATE, 0, 0, 0))) return error.Tmpfs;
    const mnt_rc = linux.syscall3(.fsmount, @intCast(fs), 1, MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV); // FSMOUNT_CLOEXEC
    if (!ok(mnt_rc)) return error.Tmpfs;
    return @intCast(mnt_rc);
}

fn setAttr(fd: i32, attr: u64, recursive: bool) Error!void {
    var a: MountAttr = .{ .attr_set = attr };
    const flags: usize = AT_EMPTY_PATH | (if (recursive) AT_RECURSIVE else 0);
    if (!ok(linux.syscall5(.mount_setattr, @intCast(fd), @intFromPtr(""), flags, @intFromPtr(&a), @sizeOf(MountAttr)))) return error.ReadOnly;
}

/// The file type bits (S.IFMT) of `path` below `dir`, or null when it does
/// not exist.
fn fileType(dir: i32, path: [*:0]const u8, nofollow: bool) ?u32 {
    var stx: linux.Statx = undefined;
    const flags: u32 = if (nofollow) AT_SYMLINK_NOFOLLOW else 0;
    if (!ok(linux.statx(dir, path, flags, .{ .TYPE = true }, &stx))) return null;
    return @as(u32, stx.mode) & linux.S.IFMT;
}

/// True when `path` is one of `mounted` or below one of them.
fn coveredBy(mounted: []const []const u8, path: []const u8) bool {
    for (mounted) |m| {
        if (std.mem.eql(u8, m, path)) return true;
        if (path.len > m.len and std.mem.startsWith(u8, path, m) and path[m.len] == '/') return true;
    }
    return false;
}

/// Create the parent directories of `rel` below `dir` (mode 0755).
fn mkdirParents(dir: i32, rel: [:0]const u8) Error!void {
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    if (rel.len >= buf.len) return error.PathTooLong;
    var i: usize = 0;
    while (std.mem.indexOfScalarPos(u8, rel, i, '/')) |slash| : (i = slash + 1) {
        @memcpy(buf[0..slash], rel[0..slash]);
        buf[slash] = 0;
        const rc = linux.mkdirat(dir, @ptrCast(&buf), 0o755);
        if (!ok(rc) and linux.errno(rc) != .EXIST) return error.Populate;
    }
}

fn makeMountPoint(dir: i32, rel: [:0]const u8, is_dir: bool) Error!void {
    if (is_dir) {
        const rc = linux.mkdirat(dir, rel, 0o755);
        if (!ok(rc) and linux.errno(rc) != .EXIST) return error.Populate;
    } else {
        const rc = linux.openat(dir, rel, .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o644);
        if (!ok(rc)) return error.Populate;
        _ = linux.close(@intCast(rc));
    }
}

/// Drop trailing slashes, keeping "/".
fn normalize(p: []const u8) []const u8 {
    var s = p;
    while (s.len > 1 and s[s.len - 1] == '/') s = s[0 .. s.len - 1];
    return s;
}

// ── tests ────────────────────────────────────────────────────────────

test "coveredBy matches the path and paths below it, not siblings with the same prefix" {
    const m = [_][]const u8{ "/usr", "/home/a" };
    try std.testing.expect(coveredBy(&m, "/usr"));
    try std.testing.expect(coveredBy(&m, "/usr/lib"));
    try std.testing.expect(!coveredBy(&m, "/usrx"));
    try std.testing.expect(!coveredBy(&m, "/home"));
    try std.testing.expect(coveredBy(&m, "/home/a/b"));
}

test "normalize drops trailing slashes" {
    try std.testing.expectEqualStrings("/a/b", normalize("/a/b//"));
    try std.testing.expectEqualStrings("/", normalize("/"));
}

test "a child gets a root with only the granted paths" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    try std.testing.expect(probe());
}
