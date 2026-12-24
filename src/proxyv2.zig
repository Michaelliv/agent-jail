//! PROXY protocol version 2 header that starts every redirected connection:
//! signature, version/command 0x21 (PROXY), family 0x11 (TCP/IPv4) or 0x21
//! (TCP/IPv6), length, source and destination address and port, then
//! PP2_TYPE_AUTHORITY (0x02) with the host name a synthetic address stands
//! for and the custom PP2_TYPE_AGENT_JAIL_PID (0xE0) with the process id.
//! npm/agent-jail/src/proxy-header.ts parses and encodes the same bytes.

const std = @import("std");
const netaddr = @import("netaddr.zig");

pub const signature = [_]u8{ 0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a };
pub const PP2_TYPE_AUTHORITY = 0x02;
pub const PP2_TYPE_AGENT_JAIL_PID = 0xe0;
pub const max_len = 16 + 36 + 3 + 255 + 3 + 4;

/// Encode into `out`; returns the header length. An IPv4 source with an
/// IPv6 destination (or the reverse) is written as IPv4-mapped IPv6.
pub fn encode(out: *[max_len]u8, source: netaddr.Ip, destination: netaddr.Ip, authority: ?[]const u8, pid: ?u32) usize {
    const src = source.unmapped();
    const dst = destination.unmapped();
    const v6 = src.v6 or dst.v6;
    @memcpy(out[0..12], &signature);
    out[12] = 0x21;
    out[13] = if (v6) 0x21 else 0x11;
    var o: usize = 16;
    if (v6) {
        @memcpy(out[o .. o + 16], &asV6(src));
        @memcpy(out[o + 16 .. o + 32], &asV6(dst));
        o += 32;
    } else {
        @memcpy(out[o .. o + 4], src.bytes[0..4]);
        @memcpy(out[o + 4 .. o + 8], dst.bytes[0..4]);
        o += 8;
    }
    std.mem.writeInt(u16, out[o..][0..2], src.port, .big);
    std.mem.writeInt(u16, out[o + 2 ..][0..2], dst.port, .big);
    o += 4;
    if (authority) |name| {
        const n = @min(name.len, 255);
        out[o] = PP2_TYPE_AUTHORITY;
        std.mem.writeInt(u16, out[o + 1 ..][0..2], @intCast(n), .big);
        @memcpy(out[o + 3 .. o + 3 + n], name[0..n]);
        o += 3 + n;
    }
    if (pid) |p| {
        out[o] = PP2_TYPE_AGENT_JAIL_PID;
        std.mem.writeInt(u16, out[o + 1 ..][0..2], 4, .big);
        std.mem.writeInt(u32, out[o + 3 ..][0..4], p, .big);
        o += 7;
    }
    std.mem.writeInt(u16, out[14..16], @intCast(o - 16), .big);
    return o;
}

fn asV6(ip: netaddr.Ip) [16]u8 {
    if (ip.v6) return ip.bytes;
    return [_]u8{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff } ++ ip.bytes[0..4].*;
}

test "IPv4 header with authority and pid: the bytes the TypeScript test expects" {
    var out: [max_len]u8 = undefined;
    const n = encode(&out, netaddr.Ip.v4(127, 0, 0, 1, 40000), netaddr.Ip.v4(198, 18, 0, 7, 22), "github.com", 4242);
    const expected = signature ++ [_]u8{ 0x21, 0x11, 0x00, 12 + 3 + 10 + 3 + 4 } ++
        [_]u8{ 127, 0, 0, 1, 198, 18, 0, 7, 0x9c, 0x40, 0x00, 0x16 } ++ [_]u8{ 0x02, 0x00, 0x0a } ++ "github.com".* ++
        [_]u8{ 0xe0, 0x00, 0x04, 0x00, 0x00, 0x10, 0x92 };
    try std.testing.expectEqualSlices(u8, &expected, out[0..n]);
}

test "mixed families use IPv4-mapped IPv6" {
    var out: [max_len]u8 = undefined;
    var dst: netaddr.Ip = .{ .v6 = true, .port = 443 };
    dst.bytes[0] = 0x20;
    dst.bytes[1] = 0x01;
    const n = encode(&out, netaddr.Ip.v4(127, 0, 0, 1, 1), dst, null, null);
    try std.testing.expectEqual(@as(u8, 0x21), out[13]);
    try std.testing.expectEqual(@as(usize, 16 + 36), n);
    try std.testing.expectEqualSlices(u8, &.{ 0xff, 0xff, 127, 0, 0, 1 }, out[26..32]);
}
