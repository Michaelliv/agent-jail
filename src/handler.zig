//! The notification handler: answers the seccomp user notifications of one
//! sandboxed tree (see seccomp.zig for which calls reach it).
//!
//! It never lets a trapped call continue in the kernel where the call could
//! open a connection: it reads the address once from the caller's memory,
//! decides on that copy, makes the connection itself and installs its socket
//! over the caller's descriptor (SECCOMP_IOCTL_NOTIF_ADDFD), so a thread that
//! rewrites the address or swaps the descriptor during the check changes
//! nothing. Where pidfd_getfd is allowed, listen does not continue either:
//! the handler takes the socket the descriptor names, decides on that socket
//! and calls listen on it itself, so a descriptor swapped during the check
//! changes nothing (where a system-call filter refuses pidfd_getfd, listen
//! continues: `listenInKernel`). bind and sendto may continue, because no
//! socket the tree creates itself
//! reaches anything: its datagram sockets are Unix seqpacket sockets, which
//! ignore a destination address, and its TCP sockets are parked on a
//! loopback port where the kernel also refuses to let them listen (`park`).
//! Decisions, per call:
//!
//!   socket, datagram                    -> a Unix seqpacket socket
//!   socket, TCP                         -> a parked TCP socket
//!   connect, TCP socket:
//!     the proxy                      -> connect there, no header
//!     loopback address and port bound in this tree -> connect there (dev
//!                                          servers)
//!     port 53, dns "synthetic"          -> a socket to the handler's resolver
//!     anything else, redirect on        -> connect to the proxy, write the
//!                                          PROXY v2 header (destination, name
//!                                          of a synthetic address, pid)
//!     anything else, redirect off       -> ECONNREFUSED, recorded
//!   connect, datagram socket:
//!     port 53, dns "synthetic"          -> a socket to the handler's resolver
//!     anything else                     -> EACCES, recorded as udp
//!   connect, Unix socket: the proxy's or a listed path -> connect to the
//!     socket that path named at launch, stream or seqpacket; anything else
//!     (abstract names included) -> EACCES, recorded as unix
//!   bind, TCP: with allowLoopbackListen, bind a fresh socket on loopback
//!     (0.0.0.0 and :: become 127.0.0.1 and ::1) and install it; else EACCES
//!   listen, TCP: allowed only on a socket the handler bound to loopback;
//!     other sockets: allowed
//!   sendto with an address: TCP and netlink pass; IPv4, IPv6 and Unix
//!     destinations are refused and recorded
//!
//! The handler runs as the sandbox's uid for file access (euid and fsuid) but
//! keeps real and saved uid 0 when started as root, so the sandboxed processes
//! cannot signal it; it is not dumpable, so they cannot read or trace it.
//! pidfd_getfd checks the real ids, so for that one call the handler takes
//! the sandbox's real ids and then returns to 0.

const std = @import("std");
const linux = std.os.linux;
const SECCOMP = linux.SECCOMP;
const netaddr = @import("netaddr.zig");
const dns = @import("dns.zig");
const proxyv2 = @import("proxyv2.zig");
const policy = @import("policy.zig");
const paths = @import("paths.zig");

/// A Unix socket the policy allows.
pub const UnixSocket = struct {
    /// The path as the policy names it, which is what a process connects to.
    path: []const u8,
    /// The path with its symbolic links resolved before the command started.
    real: []const u8,

    fn resolve(arena: std.mem.Allocator, path: []const u8) error{OutOfMemory}!UnixSocket {
        var buf: [std.fs.max_path_bytes]u8 = undefined;
        const real = paths.realpath(path, &buf) orelse return .{ .path = path, .real = path };
        return .{ .path = path, .real = try arena.dupe(u8, real) };
    }
};

pub const Proxy = union(enum) { tcp: netaddr.Ip, unix: UnixSocket };

pub const Config = struct {
    proxy: ?Proxy = null,
    /// Unix sockets that may be connected besides the proxy's.
    unix_allowed: []const UnixSocket = &.{},
    redirect: bool = false,
    dns_synthetic: bool = false,
    allow_listen: bool = false,
    refused_fd: ?i32 = null,
    /// SECCOMP_ADDFD_FLAG_SEND is available.
    addfd_send: bool = false,

    /// Call it before the command starts: a socket path is resolved here, once,
    /// so the command cannot point it at another socket afterwards.
    pub fn fromNetwork(arena: std.mem.Allocator, n: policy.Network, refused_fd: ?i32, addfd_send: bool) error{OutOfMemory}!Config {
        var c: Config = .{ .refused_fd = refused_fd, .addfd_send = addfd_send };
        switch (n) {
            .open, .none => {},
            .proxy => |e| {
                c.proxy = switch (e.proxy) {
                    .tcp => |t| .{ .tcp = netaddr.Ip.loopback(t.isIpv6(), t.port) },
                    .unix => |u| .{ .unix = try UnixSocket.resolve(arena, u) },
                };
                const allowed = try arena.alloc(UnixSocket, e.unix_sockets.len);
                for (e.unix_sockets, allowed) |p, *s| s.* = try UnixSocket.resolve(arena, p);
                c.unix_allowed = allowed;
                c.redirect = e.redirect;
                c.dns_synthetic = e.dns == .synthetic;
                c.allow_listen = e.allow_loopback_listen;
            },
        }
        return c;
    }
};

/// A non-blocking socket on which name queries arrive.
pub const DnsConn = struct {
    fd: i32,
    /// Length-prefixed queries on a stream socket; else one query per
    /// seqpacket message.
    stream: bool,
    frames: dns.Frames = .{},

    /// Read once and answer what is complete; false when the connection
    /// should be dropped.
    pub fn serve(self: *DnsConn, names: *dns.Table) bool {
        var q: [1024]u8 = undefined;
        const into = if (self.stream) self.frames.free() else &q;
        const rc: isize = @bitCast(linux.read(self.fd, into.ptr, into.len));
        if (rc <= 0) return rc < 0 and linux.errno(@bitCast(rc)) == .AGAIN;
        var out: [2 + dns.max_answer]u8 = undefined;
        if (!self.stream) {
            const len = dns.answer(names, q[0..@intCast(rc)], &out) orelse return true;
            _ = linux.write(self.fd, &out, len);
            return true;
        }
        self.frames.len += @intCast(rc);
        while (self.frames.next(names, &out) catch return false) |framed| {
            if (!writeAll(self.fd, framed)) return false;
        }
        return true;
    }
};

pub const max_dns_conns = 256;

pub const Handler = struct {
    gpa: std.mem.Allocator,
    listener: i32,
    cfg: Config,
    names: dns.Table,
    /// Loopback addresses, with their port, the handler bound for the tree.
    /// The whole address counts: a service of the host may hold the same port
    /// on another loopback address.
    bound: std.AutoHashMapUnmanaged(netaddr.Ip, void) = .empty,
    /// Inodes of the loopback TCP sockets the handler bound for the tree;
    /// listen is allowed only on these (a bound socket is not yet listed in
    /// /proc/net/tcp, and listen on an unbound socket would bind 0.0.0.0).
    bound_inodes: std.AutoHashMapUnmanaged(u64, void) = .empty,
    dns_conns: std.ArrayList(*DnsConn) = .empty,
    /// TCP listener on 127.0.0.1 for name queries over TCP, so the caller's
    /// socket stays a real TCP socket (resolvers read its addresses and set
    /// TCP options on it).
    dns_listener: i32 = -1,
    dns_listener_addr: netaddr.Ip = netaddr.Ip.loopback(false, 0),
    /// Holds the loopback port on which the tree's TCP sockets are parked.
    park_holder: i32 = -1,
    /// The handler's real ids and the effective ids it serves with, when
    /// they differ (started as root with a uid switch): pidfd_getfd compares
    /// the real ids with the sandboxed process's, so `takeDescriptor` swaps
    /// them for that call.
    real_ids: ?Ids = null,
    served_ids: Ids = .{ .uid = 0, .gid = 0 },
    /// pidfd_getfd is allowed here, so listen acts on the socket itself.
    takes_sockets: bool = false,

    const Ids = struct { uid: linux.uid_t, gid: linux.gid_t };

    pub fn init(gpa: std.mem.Allocator, listener: i32, cfg: Config) Handler {
        if (cfg.refused_fd) |fd| _ = linux.fcntl(fd, linux.F.SETFL, @as(u32, @bitCast(linux.O{ .NONBLOCK = true })));
        var h: Handler = .{ .gpa = gpa, .listener = listener, .cfg = cfg, .names = dns.Table.init(gpa) };
        h.served_ids = .{ .uid = linux.geteuid(), .gid = linux.getegid() };
        if (linux.getuid() != h.served_ids.uid or linux.getgid() != h.served_ids.gid)
            h.real_ids = .{ .uid = linux.getuid(), .gid = linux.getgid() };
        h.takes_sockets = pidfdGetfdAllowed();
        h.park_holder = bindLoopback(netaddr.Ip.loopback(false, 0));
        setFlag(h.park_holder, linux.SOL.SOCKET, linux.SO.REUSEADDR, false);
        if (cfg.dns_synthetic) {
            const s = bindLoopback(h.dns_listener_addr);
            if (s >= 0) {
                const local = localIp(s);
                if (local != null and linux.errno(linux.listen(s, 64)) == .SUCCESS) {
                    h.dns_listener = s;
                    h.dns_listener_addr = local.?;
                } else {
                    _ = linux.close(s);
                }
            }
        }
        return h;
    }

    pub fn deinit(self: *Handler) void {
        for (self.dns_conns.items) |c| {
            _ = linux.close(c.fd);
            self.gpa.destroy(c);
        }
        self.dns_conns.deinit(self.gpa);
        self.bound.deinit(self.gpa);
        self.bound_inodes.deinit(self.gpa);
        self.names.deinit();
        if (self.dns_listener >= 0) _ = linux.close(self.dns_listener);
        if (self.park_holder >= 0) _ = linux.close(self.park_holder);
    }

    /// Serve until the direct child `child` exits; reaps every other process
    /// that reparents here. Returns the child's wait status.
    pub fn run(self: *Handler, child: i32) u32 {
        const children = watchChildren();

        var pfds: [2 + max_dns_conns]linux.pollfd = undefined;
        var listener_open = true;
        while (true) {
            if (reap(child)) |status| return status;
            var n: usize = 0;
            pfds[n] = .{ .fd = if (listener_open) self.listener else -1, .events = linux.POLL.IN, .revents = 0 };
            n += 1;
            pfds[n] = .{ .fd = children, .events = linux.POLL.IN, .revents = 0 };
            n += 1;
            for (self.dns_conns.items) |c| {
                pfds[n] = .{ .fd = c.fd, .events = linux.POLL.IN, .revents = 0 };
                n += 1;
            }
            const rc = linux.poll(&pfds, n, 1000);
            if (linux.errno(rc) == .INTR) continue;
            if (pfds[1].revents != 0) {
                var drain: [64]u8 = undefined;
                while (@as(isize, @bitCast(linux.read(children, &drain, drain.len))) > 0) {}
            }
            // Serve the resolver sockets polled this round first (in reverse,
            // so removals keep indexes valid); a notification may add more.
            var i: usize = n - 2;
            while (i > 0) {
                i -= 1;
                if (pfds[2 + i].revents == 0) continue;
                if (!self.dns_conns.items[i].serve(&self.names)) self.dropDns(i);
            }
            if (pfds[0].revents & linux.POLL.IN != 0) {
                self.handleOne();
            } else if (pfds[0].revents & (linux.POLL.HUP | linux.POLL.ERR) != 0) {
                // No process is left under the filter.
                listener_open = false;
            }
        }
    }

    // ── notifications ───────────────────────────────────────────────

    fn handleOne(self: *Handler) void {
        var n = std.mem.zeroes(SECCOMP.notif);
        const rc = linux.ioctl(self.listener, SECCOMP.IOCTL_NOTIF.RECV, @intFromPtr(&n));
        if (linux.errno(rc) != .SUCCESS) return;
        const nr = n.data.nr;
        if (nr == sys("connect")) {
            self.onConnect(&n);
        } else if (nr == sys("socket")) {
            self.onSocket(&n);
        } else if (nr == sys("bind")) {
            self.onBind(&n);
        } else if (nr == sys("listen")) {
            self.onListen(&n);
        } else if (nr == sys("sendto")) {
            self.onSendto(&n);
        } else {
            self.fail(n.id, .NOSYS);
        }
    }

    /// The filter sends IPv4/IPv6 stream sockets and every datagram socket:
    /// a parked TCP socket, or a Unix seqpacket socket.
    fn onSocket(self: *Handler, n: *const SECCOMP.notif) void {
        const ty: u32 = @truncate(n.data.arg1);
        const flags = ty & (linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC);
        const s = if (ty & 0xf == linux.SOCK.STREAM)
            self.parkedSocket(@truncate(n.data.arg0), flags)
        else
            newSocket(linux.AF.UNIX, linux.SOCK.SEQPACKET | flags);
        if (s < 0) return self.failWith(n.id, s);
        defer _ = linux.close(s);
        const cloexec: u32 = if (ty & linux.SOCK.CLOEXEC != 0) @as(u32, @bitCast(linux.O{ .CLOEXEC = true })) else 0;
        var addfd: SECCOMP.notif_addfd = .{ .id = n.id, .flags = 0, .srcfd = @intCast(s), .newfd = 0, .newfd_flags = cloexec };
        if (self.cfg.addfd_send) {
            addfd.flags = SECCOMP.ADDFD_FLAG.SEND;
            _ = linux.ioctl(self.listener, SECCOMP.IOCTL_NOTIF.ADDFD, @intFromPtr(&addfd));
            return;
        }
        const fd_rc = linux.ioctl(self.listener, SECCOMP.IOCTL_NOTIF.ADDFD, @intFromPtr(&addfd));
        if (linux.errno(fd_rc) != .SUCCESS) return self.fail(n.id, .MFILE);
        self.reply(n.id, @intCast(fd_rc));
    }

    /// A TCP socket for the tree. Connections and allowed listeners use the
    /// handler's own sockets, which replace it.
    fn parkedSocket(self: *Handler, family: u32, flags: u32) i32 {
        const s = newSocket(family, linux.SOCK.STREAM | flags);
        if (s < 0) return s;
        const rc = self.park(s, family == linux.AF.INET6);
        if (rc == 0) return s;
        _ = linux.close(s);
        return rc;
    }

    /// Bind `s` to the port `park_holder` holds; 0 or a negative errno. Two
    /// sockets share a port only while both allow address reuse, and the
    /// kernel checks that again at listen: the holder allows it for the bind
    /// alone, so listen fails for good. A bound socket cannot be bound again.
    fn park(self: *Handler, s: i32, v6: bool) i32 {
        var at = localIp(self.park_holder) orelse return -@as(i32, @intFromEnum(linux.E.ADDRNOTAVAIL));
        if (v6) {
            // The IPv4-mapped form exists also where IPv6 is disabled.
            at = at.mapped();
            setFlag(s, linux.IPPROTO.IPV6, linux.IPV6.V6ONLY, false);
            if (self.cfg.allow_listen) {
                // Servers set IPV6_V6ONLY before their bind, which a socket
                // that has a port refuses: fix only the address, so a listen
                // could reach no further than loopback.
                const IP_BIND_ADDRESS_NO_PORT = 24;
                setFlag(s, linux.SOL.IP, IP_BIND_ADDRESS_NO_PORT, true);
                at.port = 0;
                return bindTo(s, at);
            }
        }
        setFlag(s, linux.SOL.SOCKET, linux.SO.REUSEADDR, true);
        setFlag(self.park_holder, linux.SOL.SOCKET, linux.SO.REUSEADDR, true);
        defer setFlag(self.park_holder, linux.SOL.SOCKET, linux.SO.REUSEADDR, false);
        return bindTo(s, at);
    }

    fn onConnect(self: *Handler, n: *const SECCOMP.notif) void {
        const fd: i32 = @truncate(@as(i64, @bitCast(n.data.arg0)));
        var raw: [128]u8 = undefined;
        const len = self.readArg(n, n.data.arg1, n.data.arg2, &raw) orelse return;
        var proto_buf: [32]u8 = undefined;
        const proto = sockProto(n.pid, fd, &proto_buf) orelse return self.fail(n.id, .BADF);
        const addr = netaddr.parse(raw[0..len]);
        const kind = classify(proto);
        switch (kind) {
            .tcp => switch (addr) {
                .ip => |ip| self.connectTcp(n, fd, ip),
                .unspec => self.reply(n.id, 0),
                .invalid => self.fail(n.id, .INVAL),
                else => self.fail(n.id, .AFNOSUPPORT),
            },
            .datagram => switch (addr) {
                .ip => |ip| self.connectDatagram(n, fd, ip),
                .unix_path => |p| self.connectUnix(n, fd, p, linux.SOCK.SEQPACKET),
                .unix_abstract => |a| self.refuseUnixAbstract(n, a),
                .unspec => self.reply(n.id, 0),
                else => self.fail(n.id, .INVAL),
            },
            .unix_stream => switch (addr) {
                .unix_path => |p| self.connectUnix(n, fd, p, linux.SOCK.STREAM),
                .unix_abstract => |a| self.refuseUnixAbstract(n, a),
                else => self.fail(n.id, .INVAL),
            },
            // Netlink and other families: connect only sets a default peer
            // that cannot leave the machine; answer success without acting.
            .other => self.reply(n.id, 0),
        }
    }

    fn connectTcp(self: *Handler, n: *const SECCOMP.notif, fd: i32, dst: netaddr.Ip) void {
        if (self.cfg.proxy) |p| {
            if (p == .tcp and dst.eql(p.tcp)) return self.installConnected(n, fd, connectIp(p.tcp));
        }
        if (self.bound.contains(dst.unmapped())) return self.installConnected(n, fd, connectIp(dst));
        if (dst.port == 53 and self.cfg.dns_synthetic) return self.installResolver(n, fd, true);
        if (self.cfg.redirect) {
            const s = connectProxy(self.cfg);
            if (s < 0) return self.failWith(n.id, s);
            // A Unix socket proxy leaves no IP source to name.
            const src = localIp(s) orelse netaddr.Ip.loopback(false, 0);
            var hdr: [proxyv2.max_len]u8 = undefined;
            const hl = proxyv2.encode(&hdr, src, dst, self.names.nameFor(dst), tgidOf(n.pid));
            if (!writeAll(s, hdr[0..hl])) {
                _ = linux.close(s);
                return self.fail(n.id, .CONNREFUSED);
            }
            return self.installConnected(n, fd, s);
        }
        self.record(n, "tcp", .{ .ip = dst });
        self.fail(n.id, .CONNREFUSED);
    }

    fn connectDatagram(self: *Handler, n: *const SECCOMP.notif, fd: i32, dst: netaddr.Ip) void {
        if (dst.port == 53 and self.cfg.dns_synthetic) return self.installResolver(n, fd, false);
        // Port 0: glibc's getaddrinfo connects a datagram socket to each answer
        // only to learn the source address it would use; no hint to give.
        if (dst.port != 0) self.record(n, "udp", .{ .ip = dst });
        self.fail(n.id, .ACCES);
    }

    fn connectUnix(self: *Handler, n: *const SECCOMP.notif, fd: i32, path: []const u8, ty: u32) void {
        const allowed = self.allowedSocket(path) orelse {
            // glibc asks nscd before every lookup; that refusal is no hint to give.
            if (!isNscd(path)) self.record(n, "unix", .{ .unix_path = path });
            return self.fail(n.id, .ACCES);
        };
        self.installConnected(n, fd, connectUnixSocket(allowed, ty));
    }

    fn refuseUnixAbstract(self: *Handler, n: *const SECCOMP.notif, name: []const u8) void {
        self.record(n, "unix", .{ .unix_abstract = name });
        self.fail(n.id, .ACCES);
    }

    fn allowedSocket(self: *const Handler, path: []const u8) ?UnixSocket {
        if (self.cfg.proxy) |p| if (p == .unix and std.mem.eql(u8, p.unix.path, path)) return p.unix;
        for (self.cfg.unix_allowed) |s| if (std.mem.eql(u8, s.path, path)) return s;
        return null;
    }

    /// A connected pair: one end replaces the caller's descriptor, the
    /// handler answers name queries on the other. TCP queries get a loopback
    /// TCP connection to the handler's listener; datagram queries a Unix
    /// seqpacket pair (no real UDP socket enters the tree).
    fn installResolver(self: *Handler, n: *const SECCOMP.notif, fd: i32, stream: bool) void {
        if (self.dns_conns.items.len >= max_dns_conns) self.dropDns(0);
        var pair: [2]i32 = undefined;
        if (stream) {
            if (self.dns_listener < 0) return self.fail(n.id, .CONNREFUSED);
            const c = connectIp(self.dns_listener_addr);
            if (c < 0) return self.fail(n.id, .CONNREFUSED);
            const a = acceptFrom(self.dns_listener, localIp(c));
            if (a < 0) {
                _ = linux.close(c);
                return self.fail(n.id, .CONNREFUSED);
            }
            pair = .{ c, a };
        } else if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.SEQPACKET | linux.SOCK.CLOEXEC, 0, &pair)) != .SUCCESS) {
            return self.fail(n.id, .NOBUFS);
        }
        const conn = self.gpa.create(DnsConn) catch {
            _ = linux.close(pair[0]);
            _ = linux.close(pair[1]);
            return self.fail(n.id, .NOBUFS);
        };
        conn.* = .{ .fd = pair[1], .stream = stream };
        self.dns_conns.append(self.gpa, conn) catch {
            self.gpa.destroy(conn);
            _ = linux.close(pair[0]);
            _ = linux.close(pair[1]);
            return self.fail(n.id, .NOBUFS);
        };
        _ = linux.fcntl(pair[1], linux.F.SETFL, @as(u32, @bitCast(linux.O{ .NONBLOCK = true })));
        self.installConnected(n, fd, pair[0]);
    }

    /// Install `s` (a socket the handler connected, or a negative errno) over
    /// the caller's `fd`, keeping the caller's O_NONBLOCK and close-on-exec,
    /// and answer the call with success.
    fn installConnected(self: *Handler, n: *const SECCOMP.notif, fd: i32, s: i32) void {
        if (s < 0) return self.failWith(n.id, s);
        defer _ = linux.close(s);
        const flags = fdFlags(n.pid, fd) orelse return self.fail(n.id, .BADF);
        const O_NONBLOCK: u32 = @bitCast(linux.O{ .NONBLOCK = true });
        const O_CLOEXEC: u32 = @bitCast(linux.O{ .CLOEXEC = true });
        if (flags & O_NONBLOCK != 0) _ = linux.fcntl(s, linux.F.SETFL, O_NONBLOCK);
        var addfd: SECCOMP.notif_addfd = .{ .id = n.id, .flags = SECCOMP.ADDFD_FLAG.SETFD, .srcfd = @intCast(s), .newfd = @intCast(fd), .newfd_flags = flags & O_CLOEXEC };
        const rc = linux.ioctl(self.listener, SECCOMP.IOCTL_NOTIF.ADDFD, @intFromPtr(&addfd));
        if (linux.errno(rc) != .SUCCESS) return self.fail(n.id, .BADF);
        self.reply(n.id, 0);
    }

    fn onBind(self: *Handler, n: *const SECCOMP.notif) void {
        const fd: i32 = @truncate(@as(i64, @bitCast(n.data.arg0)));
        var raw: [128]u8 = undefined;
        const len = self.readArg(n, n.data.arg1, n.data.arg2, &raw) orelse return;
        var proto_buf: [32]u8 = undefined;
        const proto = sockProto(n.pid, fd, &proto_buf) orelse return self.fail(n.id, .BADF);
        const addr = netaddr.parse(raw[0..len]);
        switch (classify(proto)) {
            .tcp => {
                const ip = switch (addr) {
                    .ip => |ip| ip,
                    else => return self.fail(n.id, .INVAL),
                };
                if (!self.cfg.allow_listen) return self.fail(n.id, .ACCES);
                var local = ip;
                if (ip.isUnspecified()) {
                    local = netaddr.Ip.loopback(ip.v6, ip.port);
                } else if (!ip.isLoopback()) {
                    return self.fail(n.id, .ADDRNOTAVAIL);
                }
                const s = bindLoopback(local);
                if (s < 0) return self.failWith(n.id, s);
                if (localIp(s)) |at| self.bound.put(self.gpa, at.unmapped(), {}) catch {};
                if (fdInode(s)) |ino| self.bound_inodes.put(self.gpa, ino, {}) catch {};
                self.installConnected(n, fd, s);
            },
            .datagram => switch (addr) {
                .ip => self.fail(n.id, .ACCES),
                else => self.cont(n.id),
            },
            // Unix and other sockets: the file rules govern socket files.
            else => self.cont(n.id),
        }
    }

    /// Decides on the socket itself, taken from the caller, and listens on it
    /// here: an IPv4/IPv6 socket only when the handler bound it to loopback,
    /// any other socket always. Where pidfd_getfd is refused, see
    /// `listenInKernel`.
    fn onListen(self: *Handler, n: *const SECCOMP.notif) void {
        const fd: i32 = @truncate(@as(i64, @bitCast(n.data.arg0)));
        const backlog: u32 = @truncate(n.data.arg1);
        if (!self.takes_sockets) return self.listenInKernel(n, fd);
        const s = self.takeDescriptor(n, fd) orelse return;
        defer _ = linux.close(s);
        if (isIpSocket(s)) {
            if (!self.cfg.allow_listen) return self.fail(n.id, .ACCES);
            const ino = fdInode(s) orelse return self.fail(n.id, .BADF);
            if (!self.bound_inodes.contains(ino)) return self.fail(n.id, .ACCES);
        }
        const rc = linux.listen(s, backlog);
        if (linux.errno(rc) != .SUCCESS) return self.fail(n.id, linux.errno(rc));
        self.reply(n.id, 0);
    }

    /// Where a system-call filter around agent-jail refuses pidfd_getfd
    /// (Docker's default profile allows it only with CAP_SYS_PTRACE): checks
    /// the socket the descriptor names when the handler looks, and lets the
    /// call continue. A descriptor another thread swaps in meanwhile is the
    /// one the kernel listens on; a parked TCP socket then listens only while
    /// the holder allows it (README, known limits).
    fn listenInKernel(self: *Handler, n: *const SECCOMP.notif, fd: i32) void {
        var proto_buf: [32]u8 = undefined;
        const proto = sockProto(n.pid, fd, &proto_buf) orelse return self.fail(n.id, .BADF);
        if (classify(proto) != .tcp) return self.cont(n.id);
        if (!self.cfg.allow_listen) return self.fail(n.id, .ACCES);
        const ino = socketInode(n.pid, fd) orelse return self.fail(n.id, .BADF);
        if (!self.bound_inodes.contains(ino)) return self.fail(n.id, .ACCES);
        self.cont(n.id);
    }

    /// The caller's descriptor `fd` as a new descriptor of the handler, the
    /// same open file (pidfd_getfd), so what the handler decides on and acts
    /// on is what the descriptor named at that moment. Answers the call and
    /// returns null on failure.
    fn takeDescriptor(self: *Handler, n: *const SECCOMP.notif, fd: i32) ?i32 {
        if (fd < 0) {
            self.fail(n.id, .BADF);
            return null;
        }
        const pidfd = openPidfd(n.pid);
        if (pidfd < 0) {
            self.failWith(n.id, pidfd);
            return null;
        }
        defer _ = linux.close(pidfd);
        // The pid named the caller if its notification is still pending.
        var id = n.id;
        if (linux.errno(linux.ioctl(self.listener, SECCOMP.IOCTL_NOTIF.ID_VALID, @intFromPtr(&id))) != .SUCCESS) return null;
        const rc = self.getfdAsSandbox(pidfd, fd);
        if (linux.errno(rc) != .SUCCESS) {
            self.fail(n.id, linux.errno(rc));
            return null;
        }
        return @intCast(rc);
    }

    /// pidfd_getfd with the sandbox's ids as the real ids: the call checks
    /// the real ids against the target's (ptrace access, as the reads of
    /// /proc/PID/mem check the file-system ids).
    fn getfdAsSandbox(self: *Handler, pidfd: i32, fd: i32) usize {
        const real = self.real_ids orelse return linux.pidfd_getfd(pidfd, fd, 0);
        const keep = std.math.maxInt(u32);
        var rc = linux.setresgid(self.served_ids.gid, keep, keep);
        if (linux.errno(rc) == .SUCCESS) {
            rc = linux.setresuid(self.served_ids.uid, keep, keep);
            if (linux.errno(rc) == .SUCCESS) rc = linux.pidfd_getfd(pidfd, fd, 0);
        }
        // The real ids are also the saved ids, which a process may always
        // take back.
        _ = linux.setresuid(real.uid, keep, keep);
        _ = linux.setresgid(real.gid, keep, keep);
        return rc;
    }

    fn onSendto(self: *Handler, n: *const SECCOMP.notif) void {
        const fd: i32 = @truncate(@as(i64, @bitCast(n.data.arg0)));
        var raw: [128]u8 = undefined;
        const len = self.readArg(n, n.data.arg4, n.data.arg5, &raw) orelse return;
        var proto_buf: [32]u8 = undefined;
        const proto = sockProto(n.pid, fd, &proto_buf) orelse return self.fail(n.id, .BADF);
        const addr = netaddr.parse(raw[0..len]);
        switch (classify(proto)) {
            // TCP ignores the address (MSG_FASTOPEN is refused by the filter);
            // netlink reaches only the kernel.
            .tcp, .other => self.cont(n.id),
            .datagram, .unix_stream => switch (addr) {
                .ip => |ip| {
                    self.record(n, "udp", .{ .ip = ip });
                    self.fail(n.id, .ACCES);
                },
                .unix_path => |p| {
                    self.record(n, "unix", .{ .unix_path = p });
                    self.fail(n.id, .ACCES);
                },
                .unix_abstract => |a| self.refuseUnixAbstract(n, a),
                else => self.fail(n.id, .INVAL),
            },
        }
    }

    fn dropDns(self: *Handler, i: usize) void {
        const c = self.dns_conns.orderedRemove(i);
        _ = linux.close(c.fd);
        self.gpa.destroy(c);
    }

    // ── helpers ─────────────────────────────────────────────────────

    /// Copy `len` bytes (at most 128) at `addr` from the caller, then check
    /// that the notification is still valid (the caller has not died and its
    /// pid been reused). Answers the call and returns null on failure.
    fn readArg(self: *Handler, n: *const SECCOMP.notif, addr: u64, len_arg: u64, out: *[128]u8) ?usize {
        const len: usize = @intCast(@min(len_arg, out.len));
        if (addr == 0 or len < 2) {
            self.fail(n.id, .INVAL);
            return null;
        }
        if (!readMem(n.pid, addr, out[0..len])) {
            self.fail(n.id, .FAULT);
            return null;
        }
        var id = n.id;
        if (linux.errno(linux.ioctl(self.listener, SECCOMP.IOCTL_NOTIF.ID_VALID, @intFromPtr(&id))) != .SUCCESS) return null;
        return len;
    }

    fn reply(self: *Handler, id: u64, val: i64) void {
        var resp: SECCOMP.notif_resp = .{ .id = id, .val = val, .@"error" = 0, .flags = 0 };
        _ = linux.ioctl(self.listener, SECCOMP.IOCTL_NOTIF.SEND, @intFromPtr(&resp));
    }

    fn fail(self: *Handler, id: u64, e: linux.E) void {
        var resp: SECCOMP.notif_resp = .{ .id = id, .val = 0, .@"error" = -@as(i32, @intFromEnum(e)), .flags = 0 };
        _ = linux.ioctl(self.listener, SECCOMP.IOCTL_NOTIF.SEND, @intFromPtr(&resp));
    }

    /// `fail` with the negative errno a socket helper returned.
    fn failWith(self: *Handler, id: u64, negative_errno: i32) void {
        self.fail(id, @enumFromInt(@as(u16, @intCast(-negative_errno))));
    }

    fn cont(self: *Handler, id: u64) void {
        var resp: SECCOMP.notif_resp = .{ .id = id, .val = 0, .@"error" = 0, .flags = SECCOMP.USER_NOTIF_FLAG_CONTINUE };
        _ = linux.ioctl(self.listener, SECCOMP.IOCTL_NOTIF.SEND, @intFromPtr(&resp));
    }

    /// One JSON line on the refused descriptor:
    /// {"protocol":"tcp","address":"1.2.3.4","port":443,"pid":123,"at":<unix ms>}
    fn record(self: *Handler, n: *const SECCOMP.notif, protocol: []const u8, addr: netaddr.SockAddr) void {
        const fd = self.cfg.refused_fd orelse return;
        // Room for a socket path of 108 bytes that JSON escapes to 6 each.
        var line: [1024]u8 = undefined;
        var w: std.Io.Writer = .fixed(&line);
        var ts: linux.timespec = undefined;
        _ = linux.clock_gettime(.REALTIME, &ts);
        const ms: i64 = @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
        var s: std.json.Stringify = .{ .writer = &w, .options = .{} };
        var text: [64]u8 = undefined;
        var abstract: [110]u8 = undefined;
        s.beginObject() catch return;
        s.objectField("protocol") catch return;
        s.write(protocol) catch return;
        s.objectField("address") catch return;
        switch (addr) {
            .ip => |ip| {
                s.write(ip.format(&text)) catch return;
                s.objectField("port") catch return;
                s.write(ip.port) catch return;
            },
            .unix_path => |p| s.write(p) catch return,
            .unix_abstract => |a| {
                abstract[0] = '@';
                const l = @min(a.len, abstract.len - 1);
                @memcpy(abstract[1 .. 1 + l], a[0..l]);
                s.write(abstract[0 .. 1 + l]) catch return;
            },
            else => s.write("") catch return,
        }
        s.objectField("pid") catch return;
        s.write(tgidOf(n.pid) orelse n.pid) catch return;
        s.objectField("at") catch return;
        s.write(ms) catch return;
        s.endObject() catch return;
        w.writeAll("\n") catch return;
        _ = linux.write(fd, &line, w.end);
    }
};

// ── free helpers ────────────────────────────────────────────────────

var sigchld_pipe: i32 = -1;

/// Install a SIGCHLD handler that writes a byte to a pipe; returns the
/// pipe's non-blocking read end (-1 on failure), for poll loops.
pub fn watchChildren() i32 {
    var fds: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true, .NONBLOCK = true })) != .SUCCESS) return -1;
    sigchld_pipe = fds[1];
    var act: linux.Sigaction = .{ .handler = .{ .handler = onSigchld }, .mask = linux.sigemptyset(), .flags = linux.SA.RESTART | linux.SA.NOCLDSTOP };
    _ = linux.sigaction(linux.SIG.CHLD, &act, null);
    return fds[0];
}

fn onSigchld(_: linux.SIG) callconv(.c) void {
    if (sigchld_pipe >= 0) {
        const b = [_]u8{1};
        _ = linux.write(sigchld_pipe, &b, 1);
    }
}

/// Reap every exited process; the direct child's status when it exited.
pub fn reap(child: i32) ?u32 {
    var result: ?u32 = null;
    while (true) {
        var status: u32 = 0;
        const rc = linux.waitpid(-1, &status, linux.W.NOHANG);
        const pid: isize = @bitCast(rc);
        if (pid <= 0) break;
        if (pid == child) result = status;
    }
    return result;
}

fn sys(comptime name: []const u8) c_int {
    return @intCast(@intFromEnum(@field(linux.SYS, name)));
}

fn isNscd(path: []const u8) bool {
    return std.mem.eql(u8, path, "/var/run/nscd/socket") or std.mem.eql(u8, path, "/run/nscd/socket");
}

const Kind = enum { tcp, datagram, unix_stream, other };

/// The kernel names each socket's protocol (the sockfs dentry name). "UNIX"
/// is a seqpacket socket here, which stands in for every datagram socket.
fn classify(proto: []const u8) Kind {
    if (std.mem.eql(u8, proto, "TCP") or std.mem.eql(u8, proto, "TCPv6")) return .tcp;
    if (std.mem.eql(u8, proto, "UNIX-STREAM")) return .unix_stream;
    if (std.mem.eql(u8, proto, "UNIX")) return .datagram;
    return .other;
}

fn procPath(buf: []u8, comptime fmt: []const u8, args: anytype) ?[*:0]const u8 {
    const z = std.fmt.bufPrintZ(buf, fmt, args) catch return null;
    return z.ptr;
}

/// getxattr("/proc/<tid>/fd/<fd>", "system.sockprotoname"): "TCP", "UNIX", ...
fn sockProto(tid: u32, fd: i32, out: []u8) ?[]const u8 {
    if (fd < 0) return null;
    var pbuf: [64]u8 = undefined;
    const path = procPath(&pbuf, "/proc/{d}/fd/{d}", .{ tid, fd }) orelse return null;
    const rc = linux.getxattr(path, "system.sockprotoname", out.ptr, out.len);
    if (linux.errno(rc) != .SUCCESS) return null;
    var len: usize = rc;
    while (len > 0 and out[len - 1] == 0) len -= 1;
    return out[0..len];
}

/// File status flags of the caller's descriptor, from /proc/<tid>/fdinfo.
fn fdFlags(tid: u32, fd: i32) ?u32 {
    var pbuf: [64]u8 = undefined;
    const path = procPath(&pbuf, "/proc/{d}/fdinfo/{d}", .{ tid, fd }) orelse return null;
    var buf: [256]u8 = undefined;
    const text = readSmall(path, &buf) orelse return null;
    const key = "flags:\t";
    const at = std.mem.indexOf(u8, text, key) orelse return null;
    const start = at + key.len;
    const end = std.mem.indexOfScalarPos(u8, text, start, '\n') orelse text.len;
    return std.fmt.parseInt(u32, text[start..end], 8) catch null;
}

fn tgidOf(tid: u32) ?u32 {
    var pbuf: [64]u8 = undefined;
    const path = procPath(&pbuf, "/proc/{d}/status", .{tid}) orelse return null;
    var buf: [1024]u8 = undefined;
    const text = readSmall(path, &buf) orelse return null;
    const key = "\nTgid:\t";
    const at = std.mem.indexOf(u8, text, key) orelse return null;
    const start = at + key.len;
    const end = std.mem.indexOfScalarPos(u8, text, start, '\n') orelse text.len;
    return std.fmt.parseInt(u32, text[start..end], 10) catch null;
}

fn readSmall(path: [*:0]const u8, buf: []u8) ?[]const u8 {
    const rc = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    var total: usize = 0;
    while (total < buf.len) {
        const r: isize = @bitCast(linux.read(fd, buf[total..].ptr, buf.len - total));
        if (r <= 0) break;
        total += @intCast(r);
    }
    return buf[0..total];
}

fn readMem(tid: u32, addr: u64, out: []u8) bool {
    var pbuf: [64]u8 = undefined;
    const path = procPath(&pbuf, "/proc/{d}/mem", .{tid}) orelse return false;
    const rc = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    const fd: i32 = @intCast(rc);
    defer _ = linux.close(fd);
    const r = linux.pread(fd, out.ptr, out.len, @bitCast(addr));
    return linux.errno(r) == .SUCCESS and r == out.len;
}

pub fn writeAll(fd: i32, bytes: []const u8) bool {
    var off: usize = 0;
    while (off < bytes.len) {
        const r = linux.write(fd, bytes[off..].ptr, bytes.len - off);
        if (linux.errno(r) == .INTR) continue;
        if (linux.errno(r) != .SUCCESS) return false;
        off += r;
    }
    return true;
}

// The socket helpers below return a descriptor or a negative errno.

fn negative(rc: usize) i32 {
    return -@as(i32, @intFromEnum(linux.errno(rc)));
}

fn newSocket(family: u32, ty: u32) i32 {
    const rc = linux.socket(family, ty | linux.SOCK.CLOEXEC, 0);
    return if (linux.errno(rc) == .SUCCESS) @intCast(rc) else negative(rc);
}

fn setFlag(s: i32, level: i32, option: u32, on: bool) void {
    const value: i32 = @intFromBool(on);
    _ = linux.setsockopt(s, level, option, std.mem.asBytes(&value), 4);
}

/// bind(2); 0 or a negative errno.
fn bindTo(s: i32, ip: netaddr.Ip) i32 {
    var sa: [128]u8 align(8) = undefined;
    const len = ip.toSockaddr(&sa);
    return negative(linux.bind(s, @ptrCast(&sa), len));
}

/// Connect `s` (blocking) and return it, or close it.
fn connectTo(s: i32, sa: *align(8) const [128]u8, len: u32) i32 {
    if (s < 0) return s;
    while (true) {
        const rc = linux.connect(s, sa, len);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) == .SUCCESS) return s;
        _ = linux.close(s);
        return negative(rc);
    }
}

fn connectIp(ip: netaddr.Ip) i32 {
    var sa: [128]u8 align(8) = undefined;
    const len = ip.toSockaddr(&sa);
    return connectTo(newSocket(if (ip.v6) linux.AF.INET6 else linux.AF.INET, linux.SOCK.STREAM), &sa, len);
}

/// Connect to an allowed socket. The path is opened without following any
/// symbolic link and the connection goes to what was opened, so a process
/// that can write the socket's folder cannot lead the handler, which runs
/// outside the file rules, to another socket.
fn connectUnixSocket(socket: UnixSocket, ty: u32) i32 {
    const O_PATH_CLOEXEC: u32 = @bitCast(linux.O{ .PATH = true, .CLOEXEC = true });
    const RESOLVE_NO_SYMLINKS = 0x04;
    const how = extern struct { flags: u64, mode: u64, resolve: u64 }{ .flags = O_PATH_CLOEXEC, .mode = 0, .resolve = RESOLVE_NO_SYMLINKS };
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const path = std.fmt.bufPrintZ(&path_buf, "{s}", .{socket.real}) catch return -@as(i32, @intFromEnum(linux.E.NAMETOOLONG));
    const rc = linux.syscall4(.openat2, @bitCast(@as(isize, linux.AT.FDCWD)), @intFromPtr(path.ptr), @intFromPtr(&how), @sizeOf(@TypeOf(how)));
    if (linux.errno(rc) != .SUCCESS) return negative(rc);
    const at: i32 = @intCast(rc);
    defer _ = linux.close(at);
    var link_buf: [32]u8 = undefined;
    const link = std.fmt.bufPrint(&link_buf, "/proc/self/fd/{d}", .{at}) catch unreachable;
    var sa: [128]u8 align(8) = undefined;
    const len = netaddr.unixSockaddr(link, &sa).?;
    return connectTo(newSocket(linux.AF.UNIX, ty), &sa, len);
}

/// A stream connection to the policy's proxy.
pub fn connectProxy(cfg: Config) i32 {
    return switch (cfg.proxy orelse return -@as(i32, @intFromEnum(linux.E.CONNREFUSED))) {
        .tcp => |ip| connectIp(ip),
        .unix => |u| connectUnixSocket(u, linux.SOCK.STREAM),
    };
}

/// Accept the waiting connection that comes from `peer`; any other one is
/// a process outside the tree and is closed.
fn acceptFrom(listener: i32, peer: ?netaddr.Ip) i32 {
    while (true) {
        var sa: [128]u8 align(8) = undefined;
        var sl: linux.socklen_t = sa.len;
        const rc = linux.accept4(listener, @ptrCast(&sa), &sl, linux.SOCK.CLOEXEC);
        if (linux.errno(rc) == .INTR) continue;
        if (linux.errno(rc) != .SUCCESS) return negative(rc);
        const s: i32 = @intCast(rc);
        const from = netaddr.parse(sa[0..sl]);
        if (peer == null or (from == .ip and from.ip.eql(peer.?))) return s;
        _ = linux.close(s);
    }
}

/// A TCP socket bound to `ip`.
fn bindLoopback(ip: netaddr.Ip) i32 {
    const s = newSocket(if (ip.v6) linux.AF.INET6 else linux.AF.INET, linux.SOCK.STREAM);
    if (s < 0) return s;
    setFlag(s, linux.SOL.SOCKET, linux.SO.REUSEADDR, true);
    const rc = bindTo(s, ip);
    if (rc == 0) return s;
    _ = linux.close(s);
    return rc;
}

/// The IP address and port `s` is bound to; null for other sockets.
pub fn localIp(s: i32) ?netaddr.Ip {
    var sa: [128]u8 align(8) = undefined;
    var sl: linux.socklen_t = sa.len;
    if (linux.errno(linux.getsockname(s, @ptrCast(&sa), &sl)) != .SUCCESS) return null;
    return switch (netaddr.parse(sa[0..sl])) {
        .ip => |ip| ip,
        else => null,
    };
}

/// A pidfd for the thread `tid` (PIDFD_THREAD, Linux 6.9+), whose descriptor
/// table pidfd_getfd then reads; on older kernels one for its process. A
/// descriptor or a negative errno.
fn openPidfd(tid: u32) i32 {
    const PIDFD_THREAD: u32 = @bitCast(linux.O{ .EXCL = true });
    const rc = linux.pidfd_open(@intCast(tid), PIDFD_THREAD);
    if (linux.errno(rc) == .SUCCESS) return @intCast(rc);
    if (linux.errno(rc) != .INVAL) return negative(rc);
    const tgid = tgidOf(tid) orelse return -@as(i32, @intFromEnum(linux.E.SRCH));
    const fallback = linux.pidfd_open(@intCast(tgid), 0);
    return if (linux.errno(fallback) == .SUCCESS) @intCast(fallback) else negative(fallback);
}

/// True when this process may call pidfd_getfd: the kernel answers a call
/// without a pidfd with EBADF, a system-call filter that refuses it with
/// another error (EPERM under Docker's default profile).
pub fn pidfdGetfdAllowed() bool {
    return linux.errno(linux.pidfd_getfd(-1, 0, 0)) == .BADF;
}

fn socketInode(tid: u32, fd: i32) ?u64 {
    var pbuf: [64]u8 = undefined;
    const path = procPath(&pbuf, "/proc/{d}/fd/{d}", .{ tid, fd }) orelse return null;
    var stx: linux.Statx = undefined;
    if (linux.errno(linux.statx(linux.AT.FDCWD, path, 0, .{ .INO = true }, &stx)) != .SUCCESS) return null;
    return stx.ino;
}

/// True for an IPv4 or IPv6 socket.
fn isIpSocket(s: i32) bool {
    var domain: i32 = 0;
    var len: linux.socklen_t = @sizeOf(i32);
    if (linux.errno(linux.getsockopt(s, linux.SOL.SOCKET, linux.SO.DOMAIN, std.mem.asBytes(&domain), &len)) != .SUCCESS) return false;
    return domain == linux.AF.INET or domain == linux.AF.INET6;
}

fn fdInode(fd: i32) ?u64 {
    var stx: linux.Statx = undefined;
    if (linux.errno(linux.statx(fd, "", linux.AT.EMPTY_PATH, .{ .INO = true }, &stx)) != .SUCCESS) return null;
    return stx.ino;
}

test "protocol names classify sockets" {
    try std.testing.expectEqual(Kind.tcp, classify("TCPv6"));
    try std.testing.expectEqual(Kind.datagram, classify("UNIX"));
    try std.testing.expectEqual(Kind.unix_stream, classify("UNIX-STREAM"));
    try std.testing.expectEqual(Kind.other, classify("NETLINK"));
}
