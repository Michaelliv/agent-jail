//! seccomp layer: the static filter installed in the sandboxed child and the
//! probe that tells whether user notification and descriptor injection work.
//!
//! The filter (see `buildFilter`) runs in the kernel on every system call of
//! the sandboxed tree:
//!   - a foreign system-call architecture (and the x32 ABI) ends the process;
//!   - io_uring_setup/enter/register fail with ENOSYS (io_uring opens
//!     connections without connect(2)); programs fall back to plain calls;
//!   - socket(): Unix stream and seqpacket sockets and netlink-route sockets
//!     pass; datagram sockets (IPv4, IPv6 and Unix) go to the handler, which
//!     hands back a Unix seqpacket socket, so no socket of the tree honors a
//!     destination address in sendto, sendmsg or sendmmsg; IPv4/IPv6 stream
//!     sockets (protocol 0 or TCP) go to the handler, which hands back one
//!     that cannot listen; every other family or type fails;
//!   - socketpair(): only Unix stream and seqpacket pairs pass;
//!   - connect, bind and listen go to the handler;
//!   - sendto with a destination address goes to the handler; sendto,
//!     sendmsg and sendmmsg with MSG_FASTOPEN fail (TCP Fast Open connects
//!     and sends in one call);
//!   - everything else passes.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const SECCOMP = linux.SECCOMP;

// ── classic BPF ─────────────────────────────────────────────────────

pub const SockFilter = extern struct {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
};

pub const SockFprog = extern struct {
    len: u16,
    filter: [*]const SockFilter,
};

const BPF_LD = 0x00;
const BPF_ALU = 0x04;
const BPF_JMP = 0x05;
const BPF_RET = 0x06;
const BPF_W = 0x00;
const BPF_ABS = 0x20;
const BPF_K = 0x00;
const BPF_JEQ = 0x10;
const BPF_JGE = 0x30;
const BPF_JSET = 0x40;
const BPF_AND = 0x50;

fn stmt(code: u16, k: u32) SockFilter {
    return .{ .code = code, .jt = 0, .jf = 0, .k = k };
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) SockFilter {
    return .{ .code = code, .jt = jt, .jf = jf, .k = k };
}

const off_nr = @offsetOf(SECCOMP.data, "nr");
const off_arch = @offsetOf(SECCOMP.data, "arch");
fn offArgLow(comptime n: u3) u32 {
    const base: u32 = @offsetOf(SECCOMP.data, "arg0") + @as(u32, n) * 8;
    return if (builtin.cpu.arch.endian() == .little) base else base + 4;
}
fn offArgHigh(comptime n: u3) u32 {
    const base: u32 = @offsetOf(SECCOMP.data, "arg0") + @as(u32, n) * 8;
    return if (builtin.cpu.arch.endian() == .little) base + 4 else base;
}

const AUDIT_ARCH_X86_64: u32 = 0xc000003e;
const AUDIT_ARCH_AARCH64: u32 = 0xc00000b7;
const native_audit_arch: u32 = switch (builtin.cpu.arch) {
    .x86_64 => AUDIT_ARCH_X86_64,
    .aarch64 => AUDIT_ARCH_AARCH64,
    else => 0,
};

pub const RET_ALLOW: u32 = SECCOMP.RET.ALLOW;
pub const RET_NOTIFY: u32 = SECCOMP.RET.USER_NOTIF;
pub const RET_KILL: u32 = SECCOMP.RET.KILL_PROCESS;
fn retErrno(e: linux.E) u32 {
    return SECCOMP.RET.ERRNO | @as(u32, @intFromEnum(e));
}

const AF_UNIX = 1;
const AF_INET = 2;
const AF_INET6 = 10;
const AF_NETLINK = 16;
const SOCK_STREAM = 1;
const SOCK_DGRAM = 2;
const SOCK_RAW = 3;
const SOCK_SEQPACKET = 5;
const IPPROTO_TCP = 6;
const NETLINK_ROUTE = 0;
const MSG_FASTOPEN: u32 = 0x20000000;

fn sysNr(comptime name: []const u8) u32 {
    return @intCast(@intFromEnum(@field(linux.SYS, name)));
}

pub const max_filter_len = 96;

/// The static filter for the native architecture. `out` must hold
/// `max_filter_len` instructions; returns the used prefix.
pub fn buildFilter(out: *[max_filter_len]SockFilter) []const SockFilter {
    var b: Builder = .{ .buf = out };

    // Architecture check: a foreign convention (32-bit entry) ends the process.
    b.emit(stmt(BPF_LD | BPF_W | BPF_ABS, off_arch));
    b.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, native_audit_arch, 1, 0));
    b.emit(stmt(BPF_RET | BPF_K, RET_KILL));
    b.emit(stmt(BPF_LD | BPF_W | BPF_ABS, off_nr));
    if (builtin.cpu.arch == .x86_64) {
        // x32 system calls carry bit 30.
        b.emit(jump(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1));
        b.emit(stmt(BPF_RET | BPF_K, RET_KILL));
    }

    // Dispatch on the call number. Each `onNr` jumps to a block emitted below.
    const L = Label;
    b.onNr(sysNr("io_uring_setup"), L.enosys);
    b.onNr(sysNr("io_uring_enter"), L.enosys);
    b.onNr(sysNr("io_uring_register"), L.enosys);
    b.onNr(sysNr("connect"), L.notify);
    b.onNr(sysNr("bind"), L.notify);
    b.onNr(sysNr("listen"), L.notify);
    b.onNr(sysNr("socket"), L.socket);
    b.onNr(sysNr("socketpair"), L.socketpair);
    b.onNr(sysNr("sendto"), L.sendto);
    b.onNr(sysNr("sendmsg"), L.sendmsg);
    b.onNr(sysNr("sendmmsg"), L.sendmmsg);
    b.emit(stmt(BPF_RET | BPF_K, RET_ALLOW));

    // socket(family, type, protocol)
    b.place(L.socket);
    b.emit(stmt(BPF_LD | BPF_W | BPF_ABS, offArgLow(0)));
    b.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 0, 6));
    b.emitUnixType(RET_NOTIFY);
    b.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, AF_NETLINK, 0, 4));
    b.emit(stmt(BPF_LD | BPF_W | BPF_ABS, offArgLow(2)));
    b.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, NETLINK_ROUTE, 0, 1));
    b.emit(stmt(BPF_RET | BPF_K, RET_ALLOW));
    b.emit(stmt(BPF_RET | BPF_K, retErrno(.AFNOSUPPORT)));
    b.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 1, 0));
    b.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 0, 11));
    // IPv4 / IPv6: look at the type without SOCK_NONBLOCK / SOCK_CLOEXEC.
    b.emit(stmt(BPF_LD | BPF_W | BPF_ABS, offArgLow(1)));
    b.emit(stmt(BPF_ALU | BPF_AND | BPF_K, 0xf));
    b.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, SOCK_DGRAM, 0, 1));
    b.emit(stmt(BPF_RET | BPF_K, RET_NOTIFY));
    b.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, SOCK_STREAM, 0, 5));
    b.emit(stmt(BPF_LD | BPF_W | BPF_ABS, offArgLow(2)));
    b.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
    b.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_TCP, 0, 1));
    b.emit(stmt(BPF_RET | BPF_K, RET_NOTIFY));
    b.emit(stmt(BPF_RET | BPF_K, retErrno(.PROTONOSUPPORT)));
    b.emit(stmt(BPF_RET | BPF_K, retErrno(.ACCES)));
    b.emit(stmt(BPF_RET | BPF_K, retErrno(.AFNOSUPPORT)));

    // socketpair(family, type, protocol, fds)
    b.place(L.socketpair);
    b.emit(stmt(BPF_LD | BPF_W | BPF_ABS, offArgLow(0)));
    b.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 1, 0));
    b.emit(stmt(BPF_RET | BPF_K, retErrno(.AFNOSUPPORT)));
    b.emitUnixType(retErrno(.SOCKTNOSUPPORT));

    // sendto(fd, buf, len, flags, dest_addr, addrlen)
    b.place(L.sendto);
    b.emit(stmt(BPF_LD | BPF_W | BPF_ABS, offArgLow(3)));
    b.emit(jump(BPF_JMP | BPF_JSET | BPF_K, MSG_FASTOPEN, 0, 1));
    b.emit(stmt(BPF_RET | BPF_K, retErrno(.OPNOTSUPP)));
    b.emit(stmt(BPF_LD | BPF_W | BPF_ABS, offArgLow(4)));
    b.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3));
    b.emit(stmt(BPF_LD | BPF_W | BPF_ABS, offArgHigh(4)));
    b.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1));
    b.emit(stmt(BPF_RET | BPF_K, RET_ALLOW));
    b.emit(stmt(BPF_RET | BPF_K, RET_NOTIFY));

    // sendmsg(fd, msg, flags)
    b.place(L.sendmsg);
    b.emit(stmt(BPF_LD | BPF_W | BPF_ABS, offArgLow(2)));
    b.emit(jump(BPF_JMP | BPF_JSET | BPF_K, MSG_FASTOPEN, 0, 1));
    b.emit(stmt(BPF_RET | BPF_K, retErrno(.OPNOTSUPP)));
    b.emit(stmt(BPF_RET | BPF_K, RET_ALLOW));

    // sendmmsg(fd, msgvec, vlen, flags)
    b.place(L.sendmmsg);
    b.emit(stmt(BPF_LD | BPF_W | BPF_ABS, offArgLow(3)));
    b.emit(jump(BPF_JMP | BPF_JSET | BPF_K, MSG_FASTOPEN, 0, 1));
    b.emit(stmt(BPF_RET | BPF_K, retErrno(.OPNOTSUPP)));
    b.emit(stmt(BPF_RET | BPF_K, RET_ALLOW));

    b.place(L.notify);
    b.emit(stmt(BPF_RET | BPF_K, RET_NOTIFY));
    b.place(L.enosys);
    b.emit(stmt(BPF_RET | BPF_K, retErrno(.NOSYS)));

    b.resolve();
    return out[0..b.len];
}

const Label = enum(u8) { socket, socketpair, sendto, sendmsg, sendmmsg, notify, enosys };

/// Emits instructions and resolves forward jumps to labelled blocks. Every
/// `onNr` is a `jeq nr, <label>` whose true-offset is patched in `resolve`.
const Builder = struct {
    buf: *[max_filter_len]SockFilter,
    len: usize = 0,
    fixups: [16]struct { at: usize, label: Label } = undefined,
    fixup_len: usize = 0,
    places: [std.meta.fields(Label).len]usize = .{0} ** std.meta.fields(Label).len,

    fn emit(self: *Builder, ins: SockFilter) void {
        self.buf[self.len] = ins;
        self.len += 1;
    }

    /// Six instructions on argument 1, a Unix socket's type: `datagram` is the
    /// answer for datagram sockets (the kernel makes SOCK_RAW one), stream
    /// and seqpacket sockets pass.
    fn emitUnixType(self: *Builder, datagram: u32) void {
        self.emit(stmt(BPF_LD | BPF_W | BPF_ABS, offArgLow(1)));
        self.emit(stmt(BPF_ALU | BPF_AND | BPF_K, 0xf));
        self.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, SOCK_DGRAM, 1, 0));
        self.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, SOCK_RAW, 0, 1));
        self.emit(stmt(BPF_RET | BPF_K, datagram));
        self.emit(stmt(BPF_RET | BPF_K, RET_ALLOW));
    }

    fn onNr(self: *Builder, nr: u32, label: Label) void {
        self.fixups[self.fixup_len] = .{ .at = self.len, .label = label };
        self.fixup_len += 1;
        self.emit(jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 0));
    }

    fn place(self: *Builder, label: Label) void {
        self.places[@intFromEnum(label)] = self.len;
    }

    fn resolve(self: *Builder) void {
        for (self.fixups[0..self.fixup_len]) |f| {
            const target = self.places[@intFromEnum(f.label)];
            self.buf[f.at].jt = @intCast(target - f.at - 1);
        }
    }
};

// ── install ─────────────────────────────────────────────────────────

pub const InstallError = error{ NoNewPrivs, Filter };

/// Install the static filter on the calling thread with a new listener and
/// return the listener descriptor. Sets PR_SET_NO_NEW_PRIVS first.
pub fn installWithListener() InstallError!i32 {
    if (linux.errno(linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)) != .SUCCESS) return error.NoNewPrivs;
    var buf: [max_filter_len]SockFilter = undefined;
    const prog = buildFilter(&buf);
    const fprog: SockFprog = .{ .len = @intCast(prog.len), .filter = prog.ptr };
    const rc = linux.seccomp(SECCOMP.SET_MODE_FILTER, SECCOMP.FILTER_FLAG.NEW_LISTENER, &fprog);
    if (linux.errno(rc) != .SUCCESS) return error.Filter;
    return @intCast(rc);
}

// ── probe ───────────────────────────────────────────────────────────

pub const ProbeResult = struct {
    filter: bool = false,
    notify: bool = false,
    addfd: bool = false,
    addfd_send: bool = false,
};

/// Runs in a throwaway child: install an allow-all filter with a listener,
/// then ask the listener for an unknown notification with ADDFD (ENOENT means
/// the call exists). The exit code carries one bit per check.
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
    return .{
        .filter = bits & 1 != 0,
        .notify = bits & 2 != 0,
        .addfd = bits & 4 != 0,
        .addfd_send = bits & 8 != 0,
    };
}

fn probeChild() i32 {
    var bits: i32 = 0;
    if (linux.errno(linux.prctl(@intFromEnum(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)) != .SUCCESS) return 0;
    const allow = [_]SockFilter{stmt(BPF_RET | BPF_K, RET_ALLOW)};
    const fprog: SockFprog = .{ .len = 1, .filter = &allow };
    if (linux.errno(linux.seccomp(SECCOMP.SET_MODE_FILTER, 0, &fprog)) != .SUCCESS) return bits;
    bits |= 1;
    const rc = linux.seccomp(SECCOMP.SET_MODE_FILTER, SECCOMP.FILTER_FLAG.NEW_LISTENER, &fprog);
    if (linux.errno(rc) != .SUCCESS) return bits;
    bits |= 2;
    const listener: i32 = @intCast(rc);
    var addfd: SECCOMP.notif_addfd = .{ .id = 0xffff_ffff_ffff, .flags = 0, .srcfd = @intCast(listener), .newfd = 0, .newfd_flags = 0 };
    if (linux.errno(linux.ioctl(listener, SECCOMP.IOCTL_NOTIF.ADDFD, @intFromPtr(&addfd))) == .NOENT) bits |= 4;
    addfd.flags = SECCOMP.ADDFD_FLAG.SEND;
    if (linux.errno(linux.ioctl(listener, SECCOMP.IOCTL_NOTIF.ADDFD, @intFromPtr(&addfd))) == .NOENT) bits |= 8;
    return bits;
}

// ── tests ────────────────────────────────────────────────────────────

test "filter fits and every jump lands inside the program" {
    var buf: [max_filter_len]SockFilter = undefined;
    const prog = buildFilter(&buf);
    try std.testing.expect(prog.len <= max_filter_len);
    for (prog, 0..) |ins, i| {
        if (ins.code & 0x07 == BPF_JMP) {
            try std.testing.expect(i + 1 + ins.jt < prog.len);
            try std.testing.expect(i + 1 + ins.jf < prog.len);
        }
    }
    try std.testing.expectEqual(@as(u16, BPF_RET | BPF_K), prog[prog.len - 1].code);
}

/// A classic-BPF interpreter for the instructions `buildFilter` emits, so the
/// tests run the real program over sample calls.
fn evaluate(prog: []const SockFilter, d: SECCOMP.data) u32 {
    const bytes = std.mem.asBytes(&d);
    var acc: u32 = 0;
    var pc: usize = 0;
    while (pc < prog.len) {
        const ins = prog[pc];
        pc += 1;
        switch (ins.code) {
            BPF_LD | BPF_W | BPF_ABS => acc = std.mem.readInt(u32, bytes[ins.k..][0..4], builtin.cpu.arch.endian()),
            BPF_ALU | BPF_AND | BPF_K => acc &= ins.k,
            BPF_JMP | BPF_JEQ | BPF_K => pc += if (acc == ins.k) ins.jt else ins.jf,
            BPF_JMP | BPF_JGE | BPF_K => pc += if (acc >= ins.k) ins.jt else ins.jf,
            BPF_JMP | BPF_JSET | BPF_K => pc += if (acc & ins.k != 0) ins.jt else ins.jf,
            BPF_RET | BPF_K => return ins.k,
            else => unreachable,
        }
    }
    unreachable;
}

fn call(comptime name: []const u8, args: [6]u64) SECCOMP.data {
    return .{ .nr = @intCast(sysNr(name)), .arch = native_audit_arch, .instruction_pointer = 0, .arg0 = args[0], .arg1 = args[1], .arg2 = args[2], .arg3 = args[3], .arg4 = args[4], .arg5 = args[5] };
}

test "the filter refuses, traps and passes the calls of the design" {
    if (native_audit_arch == 0) return error.SkipZigTest;
    var buf: [max_filter_len]SockFilter = undefined;
    const prog = buildFilter(&buf);
    const SOCK_NONBLOCK_CLOEXEC: u64 = 0o4000 | 0o2000000;
    const T = std.testing;
    // Foreign architecture ends the process.
    var foreign = call("getpid", .{ 0, 0, 0, 0, 0, 0 });
    foreign.arch = 0x40000003; // i386
    try T.expectEqual(RET_KILL, evaluate(prog, foreign));
    if (builtin.cpu.arch == .x86_64) {
        var x32 = call("getpid", .{ 0, 0, 0, 0, 0, 0 });
        x32.nr |= 0x40000000;
        try T.expectEqual(RET_KILL, evaluate(prog, x32));
    }
    try T.expectEqual(RET_ALLOW, evaluate(prog, call("getpid", .{ 0, 0, 0, 0, 0, 0 })));
    try T.expectEqual(retErrno(.NOSYS), evaluate(prog, call("io_uring_setup", .{ 0, 0, 0, 0, 0, 0 })));
    try T.expectEqual(retErrno(.NOSYS), evaluate(prog, call("io_uring_enter", .{ 0, 0, 0, 0, 0, 0 })));
    try T.expectEqual(retErrno(.NOSYS), evaluate(prog, call("io_uring_register", .{ 0, 0, 0, 0, 0, 0 })));
    try T.expectEqual(RET_NOTIFY, evaluate(prog, call("connect", .{ 3, 0, 16, 0, 0, 0 })));
    try T.expectEqual(RET_NOTIFY, evaluate(prog, call("bind", .{ 3, 0, 16, 0, 0, 0 })));
    try T.expectEqual(RET_NOTIFY, evaluate(prog, call("listen", .{ 3, 8, 0, 0, 0, 0 })));
    // socket()
    try T.expectEqual(RET_ALLOW, evaluate(prog, call("socket", .{ AF_UNIX, SOCK_STREAM, 0, 0, 0, 0 })));
    try T.expectEqual(RET_ALLOW, evaluate(prog, call("socket", .{ AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK_CLOEXEC, 0, 0, 0, 0 })));
    try T.expectEqual(RET_NOTIFY, evaluate(prog, call("socket", .{ AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK_CLOEXEC, 0, 0, 0, 0 })));
    try T.expectEqual(RET_NOTIFY, evaluate(prog, call("socket", .{ AF_UNIX, SOCK_RAW, 0, 0, 0, 0 })));
    try T.expectEqual(RET_NOTIFY, evaluate(prog, call("socket", .{ AF_INET, SOCK_STREAM, 0, 0, 0, 0 })));
    try T.expectEqual(RET_NOTIFY, evaluate(prog, call("socket", .{ AF_INET6, SOCK_STREAM | SOCK_NONBLOCK_CLOEXEC, IPPROTO_TCP, 0, 0, 0 })));
    try T.expectEqual(retErrno(.PROTONOSUPPORT), evaluate(prog, call("socket", .{ AF_INET, SOCK_STREAM, 132, 0, 0, 0 }))); // SCTP
    try T.expectEqual(retErrno(.PROTONOSUPPORT), evaluate(prog, call("socket", .{ AF_INET, SOCK_STREAM, 262, 0, 0, 0 }))); // MPTCP
    try T.expectEqual(RET_NOTIFY, evaluate(prog, call("socket", .{ AF_INET, SOCK_DGRAM, 0, 0, 0, 0 })));
    try T.expectEqual(RET_NOTIFY, evaluate(prog, call("socket", .{ AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK_CLOEXEC, 17, 0, 0, 0 })));
    try T.expectEqual(retErrno(.ACCES), evaluate(prog, call("socket", .{ AF_INET, SOCK_RAW, 1, 0, 0, 0 })));
    try T.expectEqual(retErrno(.ACCES), evaluate(prog, call("socket", .{ AF_INET6, SOCK_SEQPACKET, 0, 0, 0, 0 })));
    try T.expectEqual(retErrno(.AFNOSUPPORT), evaluate(prog, call("socket", .{ 17, SOCK_RAW, 0x300, 0, 0, 0 }))); // AF_PACKET
    try T.expectEqual(RET_ALLOW, evaluate(prog, call("socket", .{ AF_NETLINK, SOCK_RAW, NETLINK_ROUTE, 0, 0, 0 })));
    try T.expectEqual(retErrno(.AFNOSUPPORT), evaluate(prog, call("socket", .{ AF_NETLINK, SOCK_RAW, 12, 0, 0, 0 }))); // netfilter
    // socketpair()
    try T.expectEqual(RET_ALLOW, evaluate(prog, call("socketpair", .{ AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK_CLOEXEC, 0, 0x1000, 0, 0 })));
    try T.expectEqual(RET_ALLOW, evaluate(prog, call("socketpair", .{ AF_UNIX, SOCK_SEQPACKET, 0, 0x1000, 0, 0 })));
    try T.expectEqual(retErrno(.SOCKTNOSUPPORT), evaluate(prog, call("socketpair", .{ AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK_CLOEXEC, 0, 0x1000, 0, 0 })));
    try T.expectEqual(retErrno(.SOCKTNOSUPPORT), evaluate(prog, call("socketpair", .{ AF_UNIX, SOCK_RAW, 0, 0x1000, 0, 0 })));
    try T.expectEqual(retErrno(.AFNOSUPPORT), evaluate(prog, call("socketpair", .{ 30, SOCK_STREAM, 0, 0x1000, 0, 0 }))); // AF_TIPC
    // sendto / sendmsg / sendmmsg
    try T.expectEqual(RET_ALLOW, evaluate(prog, call("sendto", .{ 3, 0x1000, 10, 0, 0, 0 })));
    try T.expectEqual(RET_NOTIFY, evaluate(prog, call("sendto", .{ 3, 0x1000, 10, 0, 0x7fff_0000_1000, 16 })));
    try T.expectEqual(RET_NOTIFY, evaluate(prog, call("sendto", .{ 3, 0x1000, 10, 0, 0x1_0000_0000, 16 })));
    try T.expectEqual(retErrno(.OPNOTSUPP), evaluate(prog, call("sendto", .{ 3, 0x1000, 10, MSG_FASTOPEN, 0x1000, 16 })));
    try T.expectEqual(RET_ALLOW, evaluate(prog, call("sendmsg", .{ 3, 0x1000, 0, 0, 0, 0 })));
    try T.expectEqual(retErrno(.OPNOTSUPP), evaluate(prog, call("sendmsg", .{ 3, 0x1000, MSG_FASTOPEN, 0, 0, 0 })));
    try T.expectEqual(RET_ALLOW, evaluate(prog, call("sendmmsg", .{ 3, 0x1000, 2, 0, 0, 0 })));
    try T.expectEqual(retErrno(.OPNOTSUPP), evaluate(prog, call("sendmmsg", .{ 3, 0x1000, 2, MSG_FASTOPEN, 0, 0 })));
}
