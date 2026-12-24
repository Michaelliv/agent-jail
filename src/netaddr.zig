//! Socket addresses as the handler and the relay see them: parsed from the raw
//! bytes a process passed to connect/bind, compared, formatted and turned back
//! into a sockaddr for the handler's own calls.

const std = @import("std");

pub const AF_UNSPEC = 0;
pub const AF_UNIX = 1;
pub const AF_INET = 2;
pub const AF_INET6 = 10;

pub const Ip = struct {
    /// IPv6 when true; else the address is in `bytes[0..4]`.
    v6: bool,
    bytes: [16]u8 = .{0} ** 16,
    port: u16,

    pub fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) Ip {
        var ip: Ip = .{ .v6 = false, .port = port };
        ip.bytes[0..4].* = .{ a, b, c, d };
        return ip;
    }

    /// ::1 when `v6`, else 127.0.0.1.
    pub fn loopback(v6: bool, port: u16) Ip {
        if (!v6) return v4(127, 0, 0, 1, port);
        return .{ .v6 = true, .bytes = [_]u8{0} ** 15 ++ [_]u8{1}, .port = port };
    }

    /// The IPv4-mapped IPv6 form (::ffff:a.b.c.d) of an IPv4 address; an IPv6 address itself.
    pub fn mapped(self: Ip) Ip {
        if (self.v6) return self;
        return .{ .v6 = true, .bytes = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff } ++ self.bytes[0..4].*, .port = self.port };
    }

    /// The IPv4 address an IPv4-mapped IPv6 address (::ffff:a.b.c.d) stands for; itself otherwise.
    pub fn unmapped(self: Ip) Ip {
        if (!self.v6) return self;
        const prefix = [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };
        if (!std.mem.eql(u8, self.bytes[0..12], &prefix)) return self;
        return Ip.v4(self.bytes[12], self.bytes[13], self.bytes[14], self.bytes[15], self.port);
    }

    pub fn sameHost(self: Ip, other: Ip) bool {
        const a = self.unmapped();
        const b = other.unmapped();
        if (a.v6 != b.v6) return false;
        return if (a.v6) std.mem.eql(u8, &a.bytes, &b.bytes) else std.mem.eql(u8, a.bytes[0..4], b.bytes[0..4]);
    }

    pub fn eql(self: Ip, other: Ip) bool {
        return self.port == other.port and self.sameHost(other);
    }

    pub fn isLoopback(self: Ip) bool {
        const a = self.unmapped();
        if (!a.v6) return a.bytes[0] == 127;
        return std.mem.eql(u8, &a.bytes, &loopback(true, 0).bytes);
    }

    pub fn isUnspecified(self: Ip) bool {
        const a = self.unmapped();
        return if (a.v6) std.mem.allEqual(u8, &a.bytes, 0) else std.mem.allEqual(u8, a.bytes[0..4], 0);
    }

    /// Writes a sockaddr_in or sockaddr_in6; returns its length.
    pub fn toSockaddr(self: Ip, out: *[128]u8) u32 {
        @memset(out, 0);
        if (self.v6) {
            std.mem.writeInt(u16, out[0..2], AF_INET6, .little);
            std.mem.writeInt(u16, out[2..4], self.port, .big);
            @memcpy(out[8..24], &self.bytes);
            return 28;
        }
        std.mem.writeInt(u16, out[0..2], AF_INET, .little);
        std.mem.writeInt(u16, out[2..4], self.port, .big);
        @memcpy(out[4..8], self.bytes[0..4]);
        return 16;
    }

    /// Dotted quad or RFC 5952 text, without the port.
    pub fn format(self: Ip, buf: []u8) []const u8 {
        if (!self.v6) return std.fmt.bufPrint(buf, "{d}.{d}.{d}.{d}", .{ self.bytes[0], self.bytes[1], self.bytes[2], self.bytes[3] }) catch buf[0..0];
        var groups: [8]u16 = undefined;
        for (&groups, 0..) |*g, i| g.* = std.mem.readInt(u16, self.bytes[i * 2 ..][0..2], .big);
        // Longest run of zero groups (at least two) becomes "::".
        var best_start: usize = 8;
        var best_len: usize = 0;
        var i: usize = 0;
        while (i < 8) {
            if (groups[i] != 0) {
                i += 1;
                continue;
            }
            var j = i;
            while (j < 8 and groups[j] == 0) j += 1;
            if (j - i > best_len and j - i >= 2) {
                best_start = i;
                best_len = j - i;
            }
            i = j;
        }
        var w: std.Io.Writer = .fixed(buf);
        i = 0;
        while (i < 8) {
            if (i == best_start) {
                w.writeAll("::") catch return buf[0..0];
                i += best_len;
                continue;
            }
            if (i != 0 and i != best_start + best_len) w.writeAll(":") catch return buf[0..0];
            w.print("{x}", .{groups[i]}) catch return buf[0..0];
            i += 1;
        }
        return w.buffered();
    }
};

pub const SockAddr = union(enum) {
    unspec,
    ip: Ip,
    /// A pathname Unix socket (no trailing NUL).
    unix_path: []const u8,
    /// An abstract Unix socket name (without the leading NUL).
    unix_abstract: []const u8,
    /// A family the handler does not interpret.
    other: u16,
    /// Too short for its family.
    invalid,
};

/// Parse `raw` (the bytes a process passed, `raw.len` its addrlen).
/// Slices of a Unix path point into `raw`.
pub fn parse(raw: []const u8) SockAddr {
    if (raw.len < 2) return .invalid;
    const family = std.mem.readInt(u16, raw[0..2], .little);
    switch (family) {
        AF_UNSPEC => return .unspec,
        AF_INET => {
            if (raw.len < 8) return .invalid;
            var ip: Ip = .{ .v6 = false, .port = std.mem.readInt(u16, raw[2..4], .big) };
            @memcpy(ip.bytes[0..4], raw[4..8]);
            return .{ .ip = ip };
        },
        AF_INET6 => {
            if (raw.len < 24) return .invalid;
            var ip: Ip = .{ .v6 = true, .port = std.mem.readInt(u16, raw[2..4], .big) };
            @memcpy(&ip.bytes, raw[8..24]);
            return .{ .ip = ip };
        },
        AF_UNIX => {
            const path = raw[2..];
            if (path.len == 0) return .invalid;
            if (path[0] == 0) return .{ .unix_abstract = path[1..] };
            const end = std.mem.indexOfScalar(u8, path, 0) orelse path.len;
            return .{ .unix_path = path[0..end] };
        },
        else => return .{ .other = family },
    }
}

/// sockaddr_un for a pathname socket; returns its length, or null when the path is too long.
pub fn unixSockaddr(path: []const u8, out: *[128]u8) ?u32 {
    if (path.len >= 108) return null;
    @memset(out, 0);
    std.mem.writeInt(u16, out[0..2], AF_UNIX, .little);
    @memcpy(out[2 .. 2 + path.len], path);
    return @intCast(2 + path.len + 1);
}

test "parse IPv4, IPv6, Unix and abstract addresses" {
    var buf: [128]u8 = undefined;
    const ip = Ip.v4(198, 18, 0, 7, 22);
    const len = ip.toSockaddr(&buf);
    const back = parse(buf[0..len]);
    try std.testing.expect(back.ip.eql(ip));
    var t: [64]u8 = undefined;
    try std.testing.expectEqualStrings("198.18.0.7", back.ip.format(&t));

    var v6: Ip = .{ .v6 = true, .port = 443 };
    v6.bytes = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    try std.testing.expectEqualStrings("2001:db8::1", v6.format(&t));
    const loop6 = Ip.loopback(true, 1);
    try std.testing.expect(loop6.isLoopback());
    try std.testing.expectEqualStrings("::1", loop6.format(&t));
    const mapped = Ip.v4(127, 0, 0, 1, 80).mapped();
    try std.testing.expect(mapped.v6 and mapped.isLoopback());
    try std.testing.expectEqual(Ip.v4(127, 0, 0, 1, 80), mapped.unmapped());

    const ulen = unixSockaddr("/run/x.sock", &buf).?;
    try std.testing.expectEqualStrings("/run/x.sock", parse(buf[0..ulen]).unix_path);
    const abstract = [_]u8{ 1, 0, 0, 'a', 'b' };
    try std.testing.expectEqualStrings("ab", parse(&abstract).unix_abstract);
    try std.testing.expect(parse(&[_]u8{ 2, 0, 1 }) == .invalid);
}
