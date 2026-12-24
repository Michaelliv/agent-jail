//! The notification handler: answers the seccomp user notifications of one
//! sandboxed tree (see seccomp.zig for which calls reach it).
//!
//! It never lets a trapped call continue in the kernel where the call could
//! open a connection: it reads the address once from the caller's memory,
//! decides on that copy, makes the connection itself and installs its socket
//! over the caller's descriptor (SECCOMP_IOCTL_NOTIF_ADDFD), so a thread that
//! rewrites the address or swaps the descriptor during the check changes
//! nothing. Decisions, per call:
//!
//!   connect, TCP socket:
//!     the endpoint                      -> connect there, no header
//!     loopback port bound in this tree  -> connect there (dev servers)
//!     port 53, dns "synthetic"          -> a socket to the handler's resolver
//!     anything else, redirect on        -> connect to the endpoint, write the
//!                                          PROXY v2 header (destination, name
//!                                          of a synthetic address, pid)
//!     anything else, redirect off       -> ECONNREFUSED, recorded
//!   connect, datagram socket (the filter hands out Unix seqpacket sockets for
//!   every IPv4/IPv6 datagram socket):
//!     port 53, dns "synthetic"          -> a socket to the handler's resolver
//!     anything else                     -> EACCES, recorded as udp
//!   connect, Unix socket: the endpoint's or a listed path -> connect there;
//!     anything else (abstract names included) -> EACCES, recorded as unix
//!   bind, TCP: with allowLoopbackListen, bind a fresh socket on loopback
//!     (0.0.0.0 and :: become 127.0.0.1 and ::1) and install it; else EACCES
//!   listen, TCP: allowed only on a socket bound to loopback
//!   sendto with an address: TCP (the address is ignored) and Unix paths pass;
//!     IPv4/IPv6 datagrams are refused and recorded
//!
//! The handler runs as the sandbox's uid for file access (euid and fsuid) but
//! keeps real and saved uid 0 when started as root, so the sandboxed processes
//! cannot signal it; it is not dumpable, so they cannot read or trace it.

const std = @import("std");
const linux = std.os.linux;
const SECCOMP = linux.SECCOMP;
const netaddr = @import("netaddr.zig");
const dns = @import("dns.zig");
const proxyv2 = @import("proxyv2.zig");
const policy = @import("policy.zig");

pub const Config = struct {
    endpoint_tcp: ?netaddr.Ip = null,
    endpoint_unix: ?[]const u8 = null,
    /// Unix socket paths that may be connected (the endpoint's included).
    unix_allowed: []const []const u8 = &.{},
    redirect: bool = false,
    dns_synthetic: bool = false,
    allow_listen: bool = false,
    refused_fd: ?i32 = null,
    /// SECCOMP_ADDFD_FLAG_SEND is available.
    addfd_send: bool = false,

    pub fn fromNetwork(n: policy.Network, refused_fd: ?i32, addfd_send: bool) Config {
        var c: Config = .{ .refused_fd = refused_fd, .addfd_send = addfd_send };
        switch (n) {
            .open, .none => {},
            .endpoints => |e| {
                switch (e.endpoint) {
                    .tcp => |t| c.endpoint_tcp = if (t.isIpv6())
                        .{ .v6 = true, .bytes = [_]u8{0} ** 15 ++ [_]u8{1}, .port = t.port }
                    else
                        netaddr.Ip.v4(127, 0, 0, 1, t.port),
                    .unix => |u| c.endpoint_unix = u,
                }
                c.unix_allowed = e.unix_sockets;
                c.redirect = e.redirect;
                c.dns_synthetic = e.dns == .synthetic;
                c.allow_listen = e.allow_loopback_listen;
            },
        }
        return c;
    }
};

const DnsConn = struct {
    fd: i32,
    /// TCP-style framing (2-byte length prefix) on a stream socket; else one
    /// query per seqpacket message.
    stream: bool,
    len: usize = 0,
    buf: [1024]u8 = undefined,
};

const max_dns_conns = 256;

pub const Handler = struct {
    gpa: std.mem.Allocator,
    listener: i32,
    cfg: Config,
    names: dns.Table,
    bound_ports: std.AutoHashMapUnmanaged(u16, void) = .empty,
    dns_conns: std.ArrayList(*DnsConn) = .empty,
    /// TCP listener on 127.0.0.1 for name queries over TCP, so the caller's
    /// socket stays a real TCP socket (resolvers read its addresses and set
    /// TCP options on it).
    dns_listener: i32 = -1,
    dns_listener_addr: netaddr.Ip = netaddr.Ip.v4(127, 0, 0, 1, 0),

    pub fn init(gpa: std.mem.Allocator, listener: i32, cfg: Config) Handler {
        if (cfg.refused_fd) |fd| _ = linux.fcntl(fd, linux.F.SETFL, @as(u32, @bitCast(linux.O{ .NONBLOCK = true })));
        var h: Handler = .{ .gpa = gpa, .listener = listener, .cfg = cfg, .names = dns.Table.init(gpa) };
        if (cfg.dns_synthetic) {
            const s = bindLoopback(netaddr.Ip.v4(127, 0, 0, 1, 0));
            if (s >= 0 and linux.errno(linux.listen(s, 64)) == .SUCCESS) {
                h.dns_listener = s;
                h.dns_listener_addr.port = boundPort(s);
            } else if (s >= 0) {
                _ = linux.close(s);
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
        self.bound_ports.deinit(self.gpa);
        self.names.deinit();
        if (self.dns_listener >= 0) _ = linux.close(self.dns_listener);
    }

    /// Serve until the direct child `child` exits; reaps every other process
    /// that reparents here. Returns the child's wait status.
    pub fn run(self: *Handler, child: i32) u32 {
        var pipe_fds: [2]i32 = undefined;
        if (linux.errno(linux.pipe2(&pipe_fds, .{ .CLOEXEC = true, .NONBLOCK = true })) != .SUCCESS) pipe_fds = .{ -1, -1 };
        sigchld_pipe = pipe_fds[1];
        var act: linux.Sigaction = .{ .handler = .{ .handler = onSigchld }, .mask = linux.sigemptyset(), .flags = linux.SA.RESTART | linux.SA.NOCLDSTOP };
        _ = linux.sigaction(linux.SIG.CHLD, &act, null);

        var pfds: [2 + max_dns_conns]linux.pollfd = undefined;
        var listener_open = true;
        while (true) {
            if (reap(child)) |status| return status;
            var n: usize = 0;
            pfds[n] = .{ .fd = if (listener_open) self.listener else -1, .events = linux.POLL.IN, .revents = 0 };
            n += 1;
            pfds[n] = .{ .fd = pipe_fds[0], .events = linux.POLL.IN, .revents = 0 };
            n += 1;
            for (self.dns_conns.items) |c| {
                pfds[n] = .{ .fd = c.fd, .events = linux.POLL.IN, .revents = 0 };
                n += 1;
            }
            const rc = linux.poll(&pfds, n, 1000);
            if (linux.errno(rc) == .INTR) continue;
            if (pfds[1].revents != 0) {
                var drain: [64]u8 = undefined;
                while (@as(isize, @bitCast(linux.read(pipe_fds[0], &drain, drain.len))) > 0) {}
            }
            // Serve the resolver sockets polled this round first (in reverse,
            // so removals keep indexes valid); a notification may add more.
            var i: usize = n - 2;
            while (i > 0) {
                i -= 1;
                const ev = pfds[2 + i].revents;
                if (ev == 0) continue;
                if (!self.serveDns(self.dns_conns.items[i], ev)) self.dropDns(i);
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

    /// socket(AF_INET or AF_INET6, SOCK_DGRAM): a Unix seqpacket socket in its place.
    fn onSocket(self: *Handler, n: *const SECCOMP.notif) void {
        const ty: u32 = @truncate(n.data.arg1);
        const flags = ty & (linux.SOCK.NONBLOCK | linux.SOCK.CLOEXEC);
        const rc = linux.socket(linux.AF.UNIX, linux.SOCK.SEQPACKET | flags | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return self.fail(n.id, linux.errno(rc));
        const s: i32 = @intCast(rc);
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
                .unix_path => |p| self.connectUnix(n, fd, p, false),
                .unix_abstract => |a| self.refuseUnixAbstract(n, a),
                .unspec => self.reply(n.id, 0),
                else => self.fail(n.id, .INVAL),
            },
            .unix_stream => switch (addr) {
                .unix_path => |p| self.connectUnix(n, fd, p, true),
                .unix_abstract => |a| self.refuseUnixAbstract(n, a),
                .invalid => self.fail(n.id, .INVAL),
                else => self.fail(n.id, .INVAL),
            },
            // Netlink and other families: connect only sets a default peer
            // that cannot leave the machine; answer success without acting.
            .other => self.reply(n.id, 0),
        }
    }

    fn connectTcp(self: *Handler, n: *const SECCOMP.notif, fd: i32, dst: netaddr.Ip) void {
        if (self.cfg.endpoint_tcp) |ep| {
            if (dst.eql(ep)) return self.installConnected(n, fd, connectIp(ep));
        }
        if (dst.isLoopback() and self.bound_ports.contains(dst.port)) {
            return self.installConnected(n, fd, connectIp(dst));
        }
        if (dst.port == 53 and self.cfg.dns_synthetic) return self.installResolver(n, fd, true);
        if (self.cfg.redirect and (self.cfg.endpoint_tcp != null or self.cfg.endpoint_unix != null)) {
            const s = self.connectEndpoint();
            if (s < 0) return self.fail(n.id, @enumFromInt(@as(u16, @intCast(-s))));
            var src = netaddr.Ip.v4(127, 0, 0, 1, 0);
            if (self.cfg.endpoint_tcp != null) {
                var sa: [128]u8 align(8) = undefined;
                var sl: linux.socklen_t = sa.len;
                if (linux.errno(linux.getsockname(s, @ptrCast(&sa), &sl)) == .SUCCESS) {
                    switch (netaddr.parse(sa[0..sl])) {
                        .ip => |ip| src = ip,
                        else => {},
                    }
                }
            }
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

    fn connectUnix(self: *Handler, n: *const SECCOMP.notif, fd: i32, path: []const u8, stream: bool) void {
        if (!self.unixAllowed(path)) {
            // glibc asks nscd before every lookup; that refusal is no hint to give.
            if (!isNscd(path)) self.record(n, "unix", .{ .unix_path = path });
            return self.fail(n.id, .ACCES);
        }
        const ty: u32 = if (stream) linux.SOCK.STREAM else unixType(n.pid, fd);
        self.installConnected(n, fd, connectUnixPath(path, ty));
    }

    fn refuseUnixAbstract(self: *Handler, n: *const SECCOMP.notif, name: []const u8) void {
        self.record(n, "unix", .{ .unix_abstract = name });
        self.fail(n.id, .ACCES);
    }

    fn unixAllowed(self: *const Handler, path: []const u8) bool {
        if (self.cfg.endpoint_unix) |ep| if (std.mem.eql(u8, ep, path)) return true;
        for (self.cfg.unix_allowed) |p| if (std.mem.eql(u8, p, path)) return true;
        return false;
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
            const a = linux.accept4(self.dns_listener, null, null, linux.SOCK.CLOEXEC);
            if (linux.errno(a) != .SUCCESS) {
                _ = linux.close(c);
                return self.fail(n.id, .CONNREFUSED);
            }
            pair = .{ c, @intCast(a) };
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
        if (s < 0) return self.fail(n.id, @enumFromInt(@as(u16, @intCast(-s))));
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

    fn connectEndpoint(self: *Handler) i32 {
        if (self.cfg.endpoint_tcp) |ep| return connectIp(ep);
        return connectUnixPath(self.cfg.endpoint_unix.?, linux.SOCK.STREAM);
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
                    local = if (ip.v6) .{ .v6 = true, .bytes = [_]u8{0} ** 15 ++ [_]u8{1}, .port = ip.port } else netaddr.Ip.v4(127, 0, 0, 1, ip.port);
                } else if (!ip.isLoopback()) {
                    return self.fail(n.id, .ADDRNOTAVAIL);
                }
                const s = bindLoopback(local);
                if (s < 0) return self.fail(n.id, @enumFromInt(@as(u16, @intCast(-s))));
                const port = boundPort(s);
                self.bound_ports.put(self.gpa, port, {}) catch {};
                self.installConnected(n, fd, s);
            },
            .datagram => switch (addr) {
                .ip => self.fail(n.id, .ACCES),
                else => self.cont(n.id),
            },
            // Unix and other sockets: the file rules govern socket files; a
            // swap to a TCP socket during the check is caught at listen.
            else => self.cont(n.id),
        }
    }

    fn onListen(self: *Handler, n: *const SECCOMP.notif) void {
        const fd: i32 = @truncate(@as(i64, @bitCast(n.data.arg0)));
        var proto_buf: [32]u8 = undefined;
        const proto = sockProto(n.pid, fd, &proto_buf) orelse return self.fail(n.id, .BADF);
        if (classify(proto) != .tcp) return self.cont(n.id);
        if (!self.cfg.allow_listen) return self.fail(n.id, .ACCES);
        if (!boundToLoopback(n.pid, fd)) return self.fail(n.id, .ACCES);
        self.cont(n.id);
    }

    fn onSendto(self: *Handler, n: *const SECCOMP.notif) void {
        const fd: i32 = @truncate(@as(i64, @bitCast(n.data.arg0)));
        var raw: [128]u8 = undefined;
        const len = self.readArg(n, n.data.arg4, n.data.arg5, &raw) orelse return;
        var proto_buf: [32]u8 = undefined;
        const proto = sockProto(n.pid, fd, &proto_buf) orelse return self.fail(n.id, .BADF);
        const addr = netaddr.parse(raw[0..len]);
        switch (classify(proto)) {
            // TCP ignores the address (MSG_FASTOPEN is refused by the filter).
            .tcp => self.cont(n.id),
            .datagram, .unix_stream => switch (addr) {
                .ip => |ip| {
                    self.record(n, "udp", .{ .ip = ip });
                    self.fail(n.id, .ACCES);
                },
                .unix_path => |p| if (self.unixAllowed(p)) self.cont(n.id) else {
                    self.record(n, "unix", .{ .unix_path = p });
                    self.fail(n.id, .ACCES);
                },
                .unix_abstract => |a| self.refuseUnixAbstract(n, a),
                else => self.fail(n.id, .INVAL),
            },
            .other => self.cont(n.id),
        }
    }

    // ── resolver ────────────────────────────────────────────────────

    /// Returns false when the connection should be dropped.
    fn serveDns(self: *Handler, c: *DnsConn, revents: i16) bool {
        if (revents & linux.POLL.IN == 0) return false;
        var out: [600]u8 = undefined;
        if (!c.stream) {
            var q: [1024]u8 = undefined;
            const rc: isize = @bitCast(linux.read(c.fd, &q, q.len));
            if (rc <= 0) return rc < 0 and linux.errno(@bitCast(rc)) == .AGAIN;
            const len = dns.answer(&self.names, q[0..@intCast(rc)], &out) orelse return true;
            _ = linux.write(c.fd, &out, len);
            return true;
        }
        const rc: isize = @bitCast(linux.read(c.fd, c.buf[c.len..].ptr, c.buf.len - c.len));
        if (rc <= 0) return rc < 0 and linux.errno(@bitCast(rc)) == .AGAIN;
        c.len += @intCast(rc);
        while (c.len >= 2) {
            const qlen = std.mem.readInt(u16, c.buf[0..2], .big);
            if (qlen + 2 > c.buf.len) return false;
            if (c.len < qlen + 2) break;
            var framed: [602]u8 = undefined;
            if (dns.answer(&self.names, c.buf[2 .. 2 + qlen], framed[2..])) |len| {
                std.mem.writeInt(u16, framed[0..2], @intCast(len), .big);
                if (!writeAll(c.fd, framed[0 .. len + 2])) return false;
            }
            std.mem.copyForwards(u8, c.buf[0 .. c.len - qlen - 2], c.buf[qlen + 2 .. c.len]);
            c.len -= qlen + 2;
        }
        return true;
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

    fn cont(self: *Handler, id: u64) void {
        var resp: SECCOMP.notif_resp = .{ .id = id, .val = 0, .@"error" = 0, .flags = SECCOMP.USER_NOTIF_FLAG_CONTINUE };
        _ = linux.ioctl(self.listener, SECCOMP.IOCTL_NOTIF.SEND, @intFromPtr(&resp));
    }

    /// One JSON line on the refused descriptor:
    /// {"protocol":"tcp","address":"1.2.3.4","port":443,"pid":123,"at":<unix ms>}
    fn record(self: *Handler, n: *const SECCOMP.notif, protocol: []const u8, addr: netaddr.SockAddr) void {
        const fd = self.cfg.refused_fd orelse return;
        var line: [512]u8 = undefined;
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

fn onSigchld(_: linux.SIG) callconv(.c) void {
    if (sigchld_pipe >= 0) {
        const b = [_]u8{1};
        _ = linux.write(sigchld_pipe, &b, 1);
    }
}

/// Reap every exited process; the direct child's status when it exited.
fn reap(child: i32) ?u32 {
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

/// The kernel names each socket's protocol (the sockfs dentry name).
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

fn writeAll(fd: i32, bytes: []const u8) bool {
    var off: usize = 0;
    while (off < bytes.len) {
        const r = linux.write(fd, bytes[off..].ptr, bytes.len - off);
        if (linux.errno(r) == .INTR) continue;
        if (linux.errno(r) != .SUCCESS) return false;
        off += r;
    }
    return true;
}

/// A blocking TCP connection to `ip`; the descriptor, or a negative errno.
fn connectIp(ip: netaddr.Ip) i32 {
    const family: u32 = if (ip.v6) linux.AF.INET6 else linux.AF.INET;
    const rc = linux.socket(family, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return -@as(i32, @intFromEnum(linux.errno(rc)));
    const s: i32 = @intCast(rc);
    var sa: [128]u8 align(8) = undefined;
    const sl = ip.toSockaddr(&sa);
    while (true) {
        const c = linux.connect(s, &sa, sl);
        if (linux.errno(c) == .INTR) continue;
        if (linux.errno(c) != .SUCCESS) {
            _ = linux.close(s);
            return -@as(i32, @intFromEnum(linux.errno(c)));
        }
        return s;
    }
}

fn connectUnixPath(path: []const u8, ty: u32) i32 {
    const rc = linux.socket(linux.AF.UNIX, ty | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return -@as(i32, @intFromEnum(linux.errno(rc)));
    const s: i32 = @intCast(rc);
    var sa: [128]u8 align(8) = undefined;
    const sl = netaddr.unixSockaddr(path, &sa) orelse {
        _ = linux.close(s);
        return -@as(i32, @intFromEnum(linux.E.NAMETOOLONG));
    };
    while (true) {
        const c = linux.connect(s, &sa, sl);
        if (linux.errno(c) == .INTR) continue;
        if (linux.errno(c) != .SUCCESS) {
            _ = linux.close(s);
            return -@as(i32, @intFromEnum(linux.errno(c)));
        }
        return s;
    }
}

/// A TCP socket bound to `ip`; the descriptor, or a negative errno.
fn bindLoopback(ip: netaddr.Ip) i32 {
    const family: u32 = if (ip.v6) linux.AF.INET6 else linux.AF.INET;
    const rc = linux.socket(family, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return -@as(i32, @intFromEnum(linux.errno(rc)));
    const s: i32 = @intCast(rc);
    const one: i32 = 1;
    _ = linux.setsockopt(s, linux.SOL.SOCKET, linux.SO.REUSEADDR, std.mem.asBytes(&one), 4);
    var sa: [128]u8 align(8) = undefined;
    const sl = ip.toSockaddr(&sa);
    const b = linux.bind(s, @ptrCast(&sa), sl);
    if (linux.errno(b) != .SUCCESS) {
        _ = linux.close(s);
        return -@as(i32, @intFromEnum(linux.errno(b)));
    }
    return s;
}

fn boundPort(s: i32) u16 {
    var sa: [128]u8 align(8) = undefined;
    var sl: linux.socklen_t = sa.len;
    if (linux.errno(linux.getsockname(s, @ptrCast(&sa), &sl)) != .SUCCESS) return 0;
    return switch (netaddr.parse(sa[0..sl])) {
        .ip => |ip| ip.port,
        else => 0,
    };
}

fn socketInode(tid: u32, fd: i32) ?u64 {
    var pbuf: [64]u8 = undefined;
    const path = procPath(&pbuf, "/proc/{d}/fd/{d}", .{ tid, fd }) orelse return null;
    var stx: linux.Statx = undefined;
    if (linux.errno(linux.statx(linux.AT.FDCWD, path, 0, .{ .INO = true }, &stx)) != .SUCCESS) return null;
    return stx.ino;
}

/// The caller's TCP socket is bound to a loopback address (an entry with its
/// inode in /proc/<tid>/net/tcp or tcp6 whose local address is loopback).
fn boundToLoopback(tid: u32, fd: i32) bool {
    const ino = socketInode(tid, fd) orelse return false;
    for ([_][]const u8{ "tcp", "tcp6" }) |table| {
        var pbuf: [64]u8 = undefined;
        const path = procPath(&pbuf, "/proc/{d}/net/{s}", .{ tid, table }) orelse continue;
        var it = ProcNetLines.open(path) orelse continue;
        defer it.close();
        while (it.next()) |line| {
            var fields = std.mem.tokenizeScalar(u8, line, ' ');
            _ = fields.next(); // sl
            const local = fields.next() orelse continue;
            var k: usize = 0;
            while (k < 7) : (k += 1) _ = fields.next();
            const inode_text = fields.next() orelse continue;
            const inode = std.fmt.parseInt(u64, inode_text, 10) catch continue;
            if (inode != ino) continue;
            return hexAddrIsLoopback(local);
        }
    }
    return false;
}

/// "0100007F:1F90" (IPv4) or 32 hex digits (IPv6), each 32-bit word printed
/// in host byte order.
fn hexAddrIsLoopback(local: []const u8) bool {
    const colon = std.mem.indexOfScalar(u8, local, ':') orelse return false;
    const hex = local[0..colon];
    var ip: netaddr.Ip = .{ .v6 = hex.len == 32, .port = 0 };
    const words = hex.len / 8;
    if (words != 1 and words != 4) return false;
    var w: usize = 0;
    while (w < words) : (w += 1) {
        const v = std.fmt.parseInt(u32, hex[w * 8 .. w * 8 + 8], 16) catch return false;
        std.mem.writeInt(u32, ip.bytes[w * 4 ..][0..4], v, .little);
    }
    return ip.isLoopback();
}

/// Type of the caller's Unix socket from /proc/<tid>/net/unix
/// (SOCK_DGRAM when it cannot be found).
fn unixType(tid: u32, fd: i32) u32 {
    const ino = socketInode(tid, fd) orelse return linux.SOCK.DGRAM;
    var pbuf: [64]u8 = undefined;
    const path = procPath(&pbuf, "/proc/{d}/net/unix", .{tid}) orelse return linux.SOCK.DGRAM;
    var it = ProcNetLines.open(path) orelse return linux.SOCK.DGRAM;
    defer it.close();
    while (it.next()) |line| {
        var fields = std.mem.tokenizeScalar(u8, line, ' ');
        var cols: [7][]const u8 = undefined;
        var k: usize = 0;
        while (k < 7) : (k += 1) cols[k] = fields.next() orelse break;
        if (k < 7) continue;
        const inode = std.fmt.parseInt(u64, cols[6], 10) catch continue;
        if (inode != ino) continue;
        return std.fmt.parseInt(u32, cols[4], 16) catch linux.SOCK.DGRAM;
    }
    return linux.SOCK.DGRAM;
}

/// Line reader over a /proc/net table without allocation.
const ProcNetLines = struct {
    fd: i32,
    buf: [8192]u8 = undefined,
    start: usize = 0,
    end: usize = 0,
    eof: bool = false,

    fn open(path: [*:0]const u8) ?ProcNetLines {
        const rc = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(rc) != .SUCCESS) return null;
        return .{ .fd = @intCast(rc) };
    }

    fn close(self: *ProcNetLines) void {
        _ = linux.close(self.fd);
    }

    fn next(self: *ProcNetLines) ?[]const u8 {
        while (true) {
            if (std.mem.indexOfScalarPos(u8, self.buf[0..self.end], self.start, '\n')) |nl| {
                const line = self.buf[self.start..nl];
                self.start = nl + 1;
                return line;
            }
            if (self.eof) return null;
            std.mem.copyForwards(u8, self.buf[0 .. self.end - self.start], self.buf[self.start..self.end]);
            self.end -= self.start;
            self.start = 0;
            if (self.end == self.buf.len) return null;
            const r: isize = @bitCast(linux.read(self.fd, self.buf[self.end..].ptr, self.buf.len - self.end));
            if (r <= 0) {
                self.eof = true;
                continue;
            }
            self.end += @intCast(r);
        }
    }
};

test "loopback detection in /proc/net/tcp addresses" {
    try std.testing.expect(hexAddrIsLoopback("0100007F:1F90"));
    try std.testing.expect(!hexAddrIsLoopback("00000000:1F90"));
    try std.testing.expect(hexAddrIsLoopback("00000000000000000000000001000000:0050"));
    try std.testing.expect(hexAddrIsLoopback("0000000000000000FFFF00000100007F:0050"));
    try std.testing.expect(!hexAddrIsLoopback("00000000000000000000000000000000:0050"));
}

test "protocol names classify sockets" {
    try std.testing.expectEqual(Kind.tcp, classify("TCPv6"));
    try std.testing.expectEqual(Kind.datagram, classify("UNIX"));
    try std.testing.expectEqual(Kind.unix_stream, classify("UNIX-STREAM"));
    try std.testing.expectEqual(Kind.other, classify("NETLINK"));
}
