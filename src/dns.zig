//! Synthetic name answers: every A query gets an address from 198.18.0.0/15
//! (reserved for benchmarking, so it never names a real host), the same name
//! always gets the same address for the life of the sandbox, and the table
//! maps the address back to the name for the PROXY header. AAAA and every
//! other type get an empty NOERROR answer, so clients fall back to IPv4 and
//! no query ever leaves the machine.

const std = @import("std");
const netaddr = @import("netaddr.zig");

/// 198.18.0.1 .. 198.19.255.254
const first: u32 = (198 << 24) | (18 << 16) | 1;
const capacity: u32 = (2 << 16) - 2;

pub const Table = struct {
    gpa: std.mem.Allocator,
    by_name: std.StringHashMapUnmanaged(u32) = .empty,
    names: std.ArrayList([]const u8) = .empty,

    pub fn init(gpa: std.mem.Allocator) Table {
        return .{ .gpa = gpa };
    }

    pub fn deinit(self: *Table) void {
        for (self.names.items) |n| self.gpa.free(n);
        self.names.deinit(self.gpa);
        self.by_name.deinit(self.gpa);
    }

    /// The synthetic IPv4 address for `name` (lower case, no trailing dot).
    pub fn addressFor(self: *Table, name: []const u8) ?[4]u8 {
        if (self.by_name.get(name)) |i| return toBytes(i);
        if (self.names.items.len >= capacity) return null;
        const owned = self.gpa.dupe(u8, name) catch return null;
        const index: u32 = @intCast(self.names.items.len);
        self.names.append(self.gpa, owned) catch {
            self.gpa.free(owned);
            return null;
        };
        self.by_name.put(self.gpa, owned, index) catch {
            _ = self.names.pop();
            self.gpa.free(owned);
            return null;
        };
        return toBytes(index);
    }

    /// The name a synthetic address stands for.
    pub fn nameFor(self: *const Table, ip: netaddr.Ip) ?[]const u8 {
        const a = ip.unmapped();
        if (a.v6) return null;
        const v = std.mem.readInt(u32, a.bytes[0..4], .big);
        if (v < first or v >= first + capacity) return null;
        const index = v - first;
        if (index >= self.names.items.len) return null;
        return self.names.items[index];
    }

    fn toBytes(index: u32) [4]u8 {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, first + index, .big);
        return b;
    }
};

const TYPE_A: u16 = 1;
const CLASS_IN: u16 = 1;

/// The longest answer `answer` writes.
pub const max_answer = 600;

/// Queries over a stream: each message follows its length in 2 bytes. The
/// reader appends what it received to `free()`, adds the count to `len` and
/// calls `next` until it returns null.
pub const Frames = struct {
    len: usize = 0,
    buf: [1024]u8 = undefined,

    pub fn free(self: *Frames) []u8 {
        return self.buf[self.len..];
    }

    /// The framed answer to the next complete query, written into `out`; null
    /// when more bytes are needed. A query longer than the buffer is an error:
    /// the connection cannot go on.
    pub fn next(self: *Frames, table: *Table, out: *[2 + max_answer]u8) error{TooLong}!?[]const u8 {
        while (self.len >= 2) {
            const total = @as(usize, std.mem.readInt(u16, self.buf[0..2], .big)) + 2;
            if (total > self.buf.len) return error.TooLong;
            if (self.len < total) return null;
            const answered = answer(table, self.buf[2..total], out[2..]);
            std.mem.copyForwards(u8, self.buf[0 .. self.len - total], self.buf[total..self.len]);
            self.len -= total;
            if (answered) |n| {
                std.mem.writeInt(u16, out[0..2], @intCast(n), .big);
                return out[0 .. n + 2];
            }
        }
        return null;
    }
};

/// Build the answer to the query `q` into `out`; returns its length, or null
/// for a packet that is not a query to answer.
pub fn answer(table: *Table, q: []const u8, out: []u8) ?usize {
    if (q.len < 12 or out.len < 512) return null;
    const flags = std.mem.readInt(u16, q[2..4], .big);
    if (flags & 0x8000 != 0) return null; // a response, not a query
    const qdcount = std.mem.readInt(u16, q[4..6], .big);
    if (qdcount != 1) return null;
    // Question name: labels without compression. A label holds only visible
    // ASCII and no dot, so the name in the PROXY header reads one way.
    var name_buf: [256]u8 = undefined;
    var name_len: usize = 0;
    var i: usize = 12;
    while (true) {
        if (i >= q.len) return null;
        const l = q[i];
        i += 1;
        if (l == 0) break;
        if (l & 0xc0 != 0 or i + l > q.len or name_len + l + 1 > name_buf.len) return null;
        if (name_len > 0) {
            name_buf[name_len] = '.';
            name_len += 1;
        }
        for (q[i .. i + l]) |ch| {
            if (!std.ascii.isGraphical(ch) or ch == '.') return null;
            name_buf[name_len] = std.ascii.toLower(ch);
            name_len += 1;
        }
        i += l;
    }
    if (i + 4 > q.len) return null;
    const qtype = std.mem.readInt(u16, q[i..][0..2], .big);
    const qclass = std.mem.readInt(u16, q[i + 2 ..][0..2], .big);
    const question_end = i + 4;
    const question_len = question_end - 12;
    if (12 + question_len + 16 > out.len) return null;

    const opcode = (flags >> 11) & 0xf;
    var rcode: u16 = 0;
    var addr: ?[4]u8 = null;
    if (opcode != 0) {
        rcode = 4; // NOTIMP
    } else if (qtype == TYPE_A and qclass == CLASS_IN and name_len > 0) {
        addr = table.addressFor(name_buf[0..name_len]);
        if (addr == null) rcode = 2; // SERVFAIL: the range is used up
    }

    @memcpy(out[0..2], q[0..2]);
    const rd = flags & 0x0100;
    std.mem.writeInt(u16, out[2..4], 0x8000 | (flags & 0x7800) | 0x0400 | rd | 0x0080 | rcode, .big);
    std.mem.writeInt(u16, out[4..6], 1, .big);
    std.mem.writeInt(u16, out[6..8], if (addr != null) 1 else 0, .big);
    std.mem.writeInt(u16, out[8..10], 0, .big);
    std.mem.writeInt(u16, out[10..12], 0, .big);
    @memcpy(out[12..question_end], q[12..question_end]);
    var o = question_end;
    if (addr) |a| {
        const rr = [_]u8{ 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4 };
        @memcpy(out[o .. o + rr.len], &rr);
        o += rr.len;
        @memcpy(out[o .. o + 4], &a);
        o += 4;
    }
    return o;
}

fn buildQuery(buf: []u8, id: u16, name: []const u8, qtype: u16) usize {
    std.mem.writeInt(u16, buf[0..2], id, .big);
    std.mem.writeInt(u16, buf[2..4], 0x0100, .big);
    std.mem.writeInt(u16, buf[4..6], 1, .big);
    @memset(buf[6..12], 0);
    var o: usize = 12;
    var it = std.mem.splitScalar(u8, name, '.');
    while (it.next()) |label| {
        buf[o] = @intCast(label.len);
        o += 1;
        @memcpy(buf[o .. o + label.len], label);
        o += label.len;
    }
    buf[o] = 0;
    o += 1;
    std.mem.writeInt(u16, buf[o..][0..2], qtype, .big);
    std.mem.writeInt(u16, buf[o + 2 ..][0..2], 1, .big);
    return o + 4;
}

test "A queries get stable synthetic addresses that map back to the name" {
    var table = Table.init(std.testing.allocator);
    defer table.deinit();
    var q: [512]u8 = undefined;
    var out: [512]u8 = undefined;
    const ql = buildQuery(&q, 0x1234, "GitHub.com", TYPE_A);
    const n = answer(&table, q[0..ql], &out).?;
    try std.testing.expectEqual(@as(u16, 0x1234), std.mem.readInt(u16, out[0..2], .big));
    try std.testing.expectEqual(@as(u16, 1), std.mem.readInt(u16, out[6..8], .big));
    try std.testing.expectEqualSlices(u8, &.{ 198, 18, 0, 1 }, out[n - 4 .. n]);
    const ql2 = buildQuery(&q, 7, "example.org", TYPE_A);
    const n2 = answer(&table, q[0..ql2], &out).?;
    try std.testing.expectEqualSlices(u8, &.{ 198, 18, 0, 2 }, out[n2 - 4 .. n2]);
    const ql3 = buildQuery(&q, 8, "github.com", TYPE_A);
    const n3 = answer(&table, q[0..ql3], &out).?;
    try std.testing.expectEqualSlices(u8, &.{ 198, 18, 0, 1 }, out[n3 - 4 .. n3]);
    try std.testing.expectEqualStrings("github.com", table.nameFor(netaddr.Ip.v4(198, 18, 0, 1, 22)).?);
    try std.testing.expect(table.nameFor(netaddr.Ip.v4(198, 18, 0, 9, 22)) == null);
    try std.testing.expect(table.nameFor(netaddr.Ip.v4(10, 0, 0, 1, 22)) == null);
}

test "AAAA gets an empty answer; malformed packets get none" {
    var table = Table.init(std.testing.allocator);
    defer table.deinit();
    var q: [512]u8 = undefined;
    var out: [512]u8 = undefined;
    const ql = buildQuery(&q, 1, "example.org", 28);
    _ = answer(&table, q[0..ql], &out).?;
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, out[6..8], .big));
    try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, out[2..4], .big) & 0xf);
    try std.testing.expect(answer(&table, q[0..5], &out) == null);
    const ql2 = buildQuery(&q, 1, "a\nb.example.org", TYPE_A);
    try std.testing.expect(answer(&table, q[0..ql2], &out) == null);
    try std.testing.expectEqual(@as(usize, 0), table.names.items.len);
}

test "stream queries: split, joined and unanswered messages" {
    var table = Table.init(std.testing.allocator);
    defer table.deinit();
    var out: [2 + max_answer]u8 = undefined;
    var frames: Frames = .{};
    // A message that gets no answer, then two queries in one read, the second cut short.
    var bytes: [256]u8 = undefined;
    var n: usize = 0;
    std.mem.writeInt(u16, bytes[0..2], 3, .big);
    n += 5;
    for ([_][]const u8{ "a.test", "b.test" }) |name| {
        const ql = buildQuery(bytes[n + 2 ..], 1, name, TYPE_A);
        std.mem.writeInt(u16, bytes[n..][0..2], @intCast(ql), .big);
        n += 2 + ql;
    }
    @memcpy(frames.free()[0 .. n - 1], bytes[0 .. n - 1]);
    frames.len += n - 1;
    const first_answer = (try frames.next(&table, &out)).?;
    try std.testing.expectEqual(first_answer.len - 2, std.mem.readInt(u16, first_answer[0..2], .big));
    try std.testing.expect(try frames.next(&table, &out) == null);
    frames.free()[0] = bytes[n - 1];
    frames.len += 1;
    try std.testing.expect(try frames.next(&table, &out) != null);
    try std.testing.expectEqual(@as(usize, 0), frames.len);
    try std.testing.expectEqualStrings("b.test", table.names.items[1]);
}

test "a stream length that cannot fit is refused, up to the largest one" {
    var table = Table.init(std.testing.allocator);
    defer table.deinit();
    var out: [2 + max_answer]u8 = undefined;
    for ([_]u16{ 1023, 0xfffd, 0xfffe, 0xffff }) |length| {
        var frames: Frames = .{ .len = 2 };
        std.mem.writeInt(u16, frames.buf[0..2], length, .big);
        try std.testing.expectError(error.TooLong, frames.next(&table, &out));
    }
}
