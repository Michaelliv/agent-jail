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
//!   4. hidden paths inside a granted tree get a read-only directory or an
//!      empty file mounted over them; the directory holds only the mount
//!      points of the grants inside the hidden path, which are then mounted
//!      there as in step 2. A hidden path and the grants are compared with
//!      their symbolic links resolved, so what a hidden path leads to is
//!      hidden below every grant it shows under, however either is written;
//!   5. the new root is made read-only and pivot_root makes it `/`; the old
//!      root is detached, and the working directory is entered again inside
//!      the new root.
//! A policy that grants `/` keeps the current root and only covers the
//! hidden paths as in step 4, the grants inside them cloned first and
//! mounted on the covers. A path both granted and hidden is covered.
//! Landlock, applied after this, then sees the same paths.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const policy = @import("policy.zig");
const paths = @import("paths.zig");
const userns = @import("userns.zig");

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
/// a new root holding /proc and pivot into it. `identity` is the one the
/// sandbox will switch to, null for none.
pub fn probe(identity: ?policy.Identity) bool {
    if (builtin.os.tag != .linux) return false;
    const fork_rc: isize = @bitCast(linux.fork());
    if (fork_rc < 0) return false;
    if (fork_rc == 0) {
        userns.becomeIdentity(identity) catch linux.exit_group(1);
        enter(null) catch linux.exit_group(1);
        // The working directory may lie outside the probe's root.
        _ = linux.chdir("/");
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

/// Enter new user and mount namespaces (userns.enter) and make every mount
/// private.
pub fn enter(identity: ?policy.Identity) error{ Unshare, IdMap, Private }!void {
    try userns.enter(linux.CLONE.NEWNS, identity);
    if (!ok(linux.mount(null, "/", null, linux.MS.REC | linux.MS.PRIVATE, 0))) return error.Private;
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
    var keeps_root = false;
    for (groups) |grp| for (grp.paths) |p| {
        const path = normalize(p);
        if (path.len == 0 or path[0] != '/' or grp.kind == .hidden) continue;
        if ((grp.kind == .read_only or grp.kind == .read_write) and path.len == 1) keeps_root = true;
        try entries.append(arena, .{ .path = path, .kind = grp.kind });
    };
    try addHidden(arena, &entries, g.hidden, keeps_root);

    // Shorter paths first: a path's ancestors are mounted before it. On a tie
    // read-write comes after read-only, so it ends up on top, and a hidden
    // path comes last, so it covers a grant of the same path.
    std.mem.sort(Entry, entries.items, {}, struct {
        fn lt(_: void, a: Entry, b: Entry) bool {
            if (a.path.len != b.path.len) return a.path.len < b.path.len;
            return @intFromEnum(a.kind) < @intFromEnum(b.kind);
        }
    }.lt);

    var old_cwd_buf: [std.fs.max_path_bytes]u8 = undefined;
    const old_cwd: ?[]const u8 = if (cwd == null) blk: {
        const rc = linux.getcwd(&old_cwd_buf, old_cwd_buf.len);
        if (!ok(rc)) break :blk null;
        break :blk std.mem.sliceTo(&old_cwd_buf, 0);
    } else null;

    // A grant of the whole root leaves nothing to hide but the hidden paths.
    if (keeps_root) {
        try hideInPlace(arena, entries.items);
        // The directory the process is in may be under a cover now.
        return enterWorkingDirectory(arena, cwd, old_cwd);
    }

    // 1. Clone the granted trees from the current root.
    for (entries.items) |*e| try cloneGrant(arena, e);
    defer closeClones(entries.items);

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
                if (ty == linux.S.IFDIR) {
                    try coverHiddenDirectory(arena, entries.items, e.path, root, rel);
                    continue;
                }
                if (empties < 0) empties = try newEmpties();
                const src: [*:0]const u8 = "file";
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
    return enterWorkingDirectory(arena, cwd, old_cwd);
}

/// Add an entry for each place in the new root where a hidden path shows.
/// The hidden path and each tree grant are resolved the same way (symbolic
/// links followed); where the resolved hidden path lies below a resolved
/// grant, the place is the same path below the grant's path as written,
/// where the grant is mounted. So a hidden path is covered whichever way it
/// and its grant are written: `--rw /x/link/proj --hide /x/real/proj/.env`
/// with `/x/link -> /x/real` covers `/x/link/proj/.env`. A grant that is
/// itself a symbolic link is recreated as a link, so nothing shows below
/// it. A policy that keeps the current root (`keeps_root`, a grant of `/`)
/// shows every path where it resolves to. A hidden path that does not exist
/// has nothing to cover.
fn addHidden(arena: std.mem.Allocator, entries: *std.ArrayList(Entry), hidden: []const []const u8, keeps_root: bool) Error!void {
    const grant_count = entries.items.len;
    for (hidden) |p| {
        const written = normalize(p);
        if (written.len == 0 or written[0] != '/') continue;
        var real_buf: [std.fs.max_path_bytes]u8 = undefined;
        const real = try arena.dupe(u8, paths.realpath(written, &real_buf) orelse continue);
        if (keeps_root) {
            try entries.append(arena, .{ .path = real, .kind = .hidden });
            continue;
        }
        for (0..grant_count) |i| {
            const grant = entries.items[i];
            if (grant.kind != .read_only and grant.kind != .read_write and grant.kind != .socket) continue;
            const grant_z = try arena.dupeZ(u8, grant.path);
            if (fileType(linux.AT.FDCWD, grant_z, true)) |ty| if (ty == linux.S.IFLNK) continue;
            var grant_buf: [std.fs.max_path_bytes]u8 = undefined;
            const grant_real = paths.realpath(grant.path, &grant_buf) orelse continue;
            if (!paths.isUnder(real, grant_real)) continue;
            const below = if (grant_real.len == 1) real else real[grant_real.len..];
            const place = if (below.len == 0)
                grant.path
            else if (grant.path.len == 1)
                below
            else
                try std.mem.concat(arena, u8, &.{ grant.path, below });
            const known = for (entries.items[grant_count..]) |h| {
                if (std.mem.eql(u8, h.path, place)) break true;
            } else false;
            if (!known) try entries.append(arena, .{ .path = place, .kind = .hidden });
        }
    }
}

/// Leave the directory the process is in and enter `cwd` by its path, or
/// `old_cwd` when it is visible, else stay in `/` with a warning on stderr.
fn enterWorkingDirectory(arena: std.mem.Allocator, cwd: ?[*:0]const u8, old_cwd: ?[]const u8) Error!void {
    if (!ok(linux.chdir("/"))) return error.WorkingDirectory;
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

/// Keep the current root (a grant of `/`) and cover each hidden path in it:
/// a directory with coverHiddenDirectory, a file with an empty read-only
/// file. The grants inside hidden paths are cloned before any cover is
/// mounted and then mounted on the covers. `entries` is sorted as in apply.
fn hideInPlace(arena: std.mem.Allocator, entries: []Entry) Error!void {
    for (entries) |*e| {
        if (insideHidden(entries, e.path)) try cloneGrant(arena, e);
    }
    defer closeClones(entries);
    var empties: i32 = -1;
    defer if (empties >= 0) {
        _ = linux.close(empties);
    };
    for (entries) |e| {
        const z = try arena.dupeZ(u8, e.path);
        switch (e.kind) {
            .hidden => {
                const ty = fileType(linux.AT.FDCWD, z, true) orelse continue;
                if (ty == linux.S.IFLNK) continue;
                if (ty == linux.S.IFDIR) {
                    try coverHiddenDirectory(arena, entries, e.path, linux.AT.FDCWD, z);
                    continue;
                }
                if (empties < 0) empties = try newEmpties();
                const rc = linux.syscall3(.open_tree, @intCast(empties), @intFromPtr("file"), OPEN_TREE_CLONE | o_cloexec);
                if (!ok(rc)) return error.Populate;
                const cover: i32 = @intCast(rc);
                defer _ = linux.close(cover);
                try setAttr(cover, MOUNT_ATTR_RDONLY, false);
                if (!ok(linux.move_mount(cover, "", linux.AT.FDCWD, z, .{ .F_SYMLINKS = false, .F_AUTOMOUNTS = false, .F_EMPTY_PATH = true, .T_SYMLINKS = false, .T_AUTOMOUNTS = false, .T_EMPTY_PATH = false, .SET_GROUP = false })))
                    return error.Populate;
            },
            .read_only, .read_write, .socket => {
                if (e.clone < 0) continue;
                if (!ok(linux.move_mount(e.clone, "", linux.AT.FDCWD, z, .{ .F_SYMLINKS = false, .F_AUTOMOUNTS = false, .F_EMPTY_PATH = true, .T_SYMLINKS = false, .T_AUTOMOUNTS = false, .T_EMPTY_PATH = false, .SET_GROUP = false })))
                    return error.Populate;
            },
            .list_only => {},
        }
    }
}

/// Clone a read-only, read-write or socket path from the current root with
/// its submounts (read-only clones made read-only), or record the target of
/// a symbolic link at the path. Other kinds and missing paths are left as
/// they are.
fn cloneGrant(arena: std.mem.Allocator, e: *Entry) Error!void {
    if (e.kind != .read_only and e.kind != .read_write and e.kind != .socket) return;
    const z = try arena.dupeZ(u8, e.path);
    const ty = fileType(linux.AT.FDCWD, z, true) orelse return;
    if (ty == linux.S.IFLNK) {
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const n = linux.readlink(z, &buf, buf.len);
        if (!ok(n)) return;
        e.link = try arena.dupe(u8, buf[0..n]);
        return;
    }
    e.is_dir = ty == linux.S.IFDIR;
    const rc = linux.syscall3(.open_tree, @bitCast(@as(isize, linux.AT.FDCWD)), @intFromPtr(z.ptr), OPEN_TREE_CLONE | AT_RECURSIVE | o_cloexec);
    if (!ok(rc)) return error.Clone;
    e.clone = @intCast(rc);
    if (e.kind == .read_only) try setAttr(e.clone, MOUNT_ATTR_RDONLY, true);
}

fn closeClones(entries: []const Entry) void {
    for (entries) |e| if (e.clone >= 0) {
        _ = linux.close(e.clone);
    };
}

/// True when `path` lies strictly below one of the hidden paths.
fn insideHidden(entries: []const Entry, path: []const u8) bool {
    for (entries) |h| {
        if (h.kind == .hidden and isBelow(path, h.path)) return true;
    }
    return false;
}

/// Mount a read-only tmpfs over the hidden directory `hidden` (at `rel` below
/// `root`). It holds only the mount points of the grants inside `hidden`
/// (and their parent directories), so those grants can be mounted on it
/// afterwards; every other entry of `hidden` is gone. A grant inside another
/// grant inside `hidden` is mounted on that grant's clone and needs no
/// mount point here.
fn coverHiddenDirectory(arena: std.mem.Allocator, entries: []const Entry, hidden: []const u8, root: i32, rel: [:0]const u8) Error!void {
    const cover = try newTmpfs("0555");
    defer _ = linux.close(cover);
    for (entries) |e| {
        const needs_place = e.kind == .list_only or isMountedGrant(e) or e.link != null;
        if (!needs_place or !isBelow(e.path, hidden)) continue;
        const inside_grant = for (entries) |m| {
            if (isMountedGrant(m) and isBelow(m.path, hidden) and isBelow(e.path, m.path)) break true;
        } else false;
        if (inside_grant) continue;
        const inner = try arena.dupeZ(u8, e.path[hidden.len + 1 ..]);
        try mkdirParents(cover, inner);
        if (e.link) |target| {
            const tz = try arena.dupeZ(u8, target);
            if (!ok(linux.symlinkat(tz, cover, inner))) return error.Populate;
        } else try makeMountPoint(cover, inner, e.kind == .list_only or e.is_dir);
    }
    try setAttr(cover, MOUNT_ATTR_RDONLY, false);
    if (!ok(linux.move_mount(cover, "", root, rel, .{ .F_SYMLINKS = false, .F_AUTOMOUNTS = false, .F_EMPTY_PATH = true, .T_SYMLINKS = false, .T_AUTOMOUNTS = false, .T_EMPTY_PATH = false, .SET_GROUP = false })))
        return error.Populate;
}

/// A read-only, read-write or socket path with a clone to mount.
fn isMountedGrant(e: Entry) bool {
    return (e.kind == .read_only or e.kind == .read_write or e.kind == .socket) and e.clone >= 0;
}

/// True when `path` lies strictly below the directory `dir`.
fn isBelow(path: []const u8, dir: []const u8) bool {
    return path.len > dir.len and std.mem.startsWith(u8, path, dir) and path[dir.len] == '/';
}

/// A detached tmpfs with an empty file "file" (mode 0444).
fn newEmpties() Error!i32 {
    const mnt = try newTmpfs("0555");
    errdefer _ = linux.close(mnt);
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

/// True when this host lets a child enter the namespaces the tests need;
/// Ubuntu's default AppArmor setting, for one, refuses them.
fn canEnter() bool {
    if (builtin.os.tag != .linux) return false;
    const fork_rc: isize = @bitCast(linux.fork());
    if (fork_rc < 0) return false;
    if (fork_rc == 0) {
        enter(null) catch linux.exit_group(1);
        linux.exit_group(0);
    }
    var status: u32 = 0;
    while (linux.errno(linux.waitpid(@intCast(fork_rc), &status, 0)) == .INTR) {}
    return status == 0;
}

test "a child gets a root with only the granted paths" {
    if (!canEnter()) return error.SkipZigTest;
    try std.testing.expect(probe(null));
}

/// Files below /tmp for the hidden-path tests: `at(i)` is `layout[i]` below
/// a directory of this process.
const TestTree = struct {
    // Directories end in "/", files do not.
    const layout = [_][]const u8{ "/", "/d/", "/d/w/", "/d/w/f", "/d/secret", "/d/x/", "/d/x/y/", "/d/x/y/g", "/s/", "/s/f" };
    paths: [layout.len][96:0]u8 = undefined,
    made: usize = 0,

    fn create(t: *TestTree) !void {
        var top_buf: [64]u8 = undefined;
        const top = try std.fmt.bufPrint(&top_buf, "/tmp/agent-jail-mountns-{d}", .{linux.getpid()});
        for (layout, 0..) |p, i| {
            const is_dir = p[p.len - 1] == '/';
            _ = try std.fmt.bufPrintZ(&t.paths[i], "{s}{s}", .{ top, if (is_dir) p[0 .. p.len - 1] else p });
            if (is_dir) {
                try std.testing.expect(ok(linux.mkdir(&t.paths[i], 0o755)));
            } else {
                const fd = linux.open(&t.paths[i], .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o644);
                try std.testing.expect(ok(fd));
                _ = linux.close(@intCast(fd));
            }
            t.made += 1;
        }
    }

    fn remove(t: *TestTree) void {
        while (t.made > 0) {
            t.made -= 1;
            if (!ok(linux.unlink(&t.paths[t.made]))) _ = linux.rmdir(&t.paths[t.made]);
        }
    }

    fn at(t: *const TestTree, i: usize) []const u8 {
        return std.mem.sliceTo(&t.paths[i], 0);
    }

    fn exists(t: *const TestTree, i: usize) bool {
        return fileType(linux.AT.FDCWD, &t.paths[i], true) != null;
    }

    fn writable(t: *const TestTree, i: usize) bool {
        const fd = linux.open(&t.paths[i], .{ .ACCMODE = .WRONLY, .CLOEXEC = true }, 0);
        if (!ok(fd)) return false;
        _ = linux.close(@intCast(fd));
        return true;
    }

    /// Exit status of a child that applies `g` in new namespaces and checks
    /// the layout hiding the policies below share: hidden T/d, T/d/x and T/s,
    /// read-write T/d/w and T/s, read-only T/d/x/y. Exit 2: apply failed;
    /// 3: T/d/secret is visible; 4: T/d/w/f is not writable; 5: T/d/x/y/g is
    /// missing; 6: it is writable; 7: T/s/f (hidden and granted) is visible.
    fn statusInChild(t: *const TestTree, g: Grants) !u32 {
        const fork_rc: isize = @bitCast(linux.fork());
        try std.testing.expect(fork_rc >= 0);
        if (fork_rc == 0) {
            enter(null) catch linux.exit_group(1);
            _ = linux.chdir("/");
            apply(g, null) catch linux.exit_group(2);
            if (t.exists(4)) linux.exit_group(3);
            if (!t.writable(3)) linux.exit_group(4);
            if (!t.exists(7)) linux.exit_group(5);
            if (t.writable(7)) linux.exit_group(6);
            if (t.exists(9)) linux.exit_group(7);
            linux.exit_group(0);
        }
        var status: u32 = 0;
        while (linux.errno(linux.waitpid(@intCast(fork_rc), &status, 0)) == .INTR) {}
        return status;
    }
};

test "grants inside hidden directories stay reachable, the rest of them and a hidden grant do not" {
    if (!canEnter()) return error.SkipZigTest;
    var t: TestTree = .{};
    defer t.remove();
    try t.create();
    const status = try t.statusInChild(.{
        .read_write = &.{ t.at(0), t.at(2), t.at(8) },
        .read_only = &.{t.at(6)},
        .hidden = &.{ t.at(1), t.at(5), t.at(8) },
    });
    try std.testing.expectEqual(@as(u32, 0), status);
}

test "under a grant of / grants inside hidden directories stay reachable, the rest of them and a hidden grant do not" {
    if (!canEnter()) return error.SkipZigTest;
    var t: TestTree = .{};
    defer t.remove();
    try t.create();
    const status = try t.statusInChild(.{
        .read_write = &.{ t.at(2), t.at(8) },
        .read_only = &.{ "/", t.at(6) },
        .hidden = &.{ t.at(1), t.at(5), t.at(8) },
    });
    try std.testing.expectEqual(@as(u32, 0), status);
}
