// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! **Trust anchor IDs** and the patterns that match groups of them, from
//! draft-ietf-tls-trust-anchor-ids-08 Sections 4 and 5.3.1.
//!
//! A trust anchor ID is a relative OID under 1.3.6.1.4.1 -- a Private
//! Enterprise Number and whatever its owner hangs below it -- naming a CA, a
//! **cosigner**, a **landmark**, or a group of them. TLS carries it as the
//! contents octets of the relative OID's DER encoding, at most 32 bytes:
//! `32473.1` is `81 fd 59 01`. That binary form is what `TrustAnchorId`
//! holds, and equality and pattern matching work on it directly, so a
//! component of any size is handled without ever being decoded; only
//! conversion to and from dotted decimal has to turn components into numbers,
//! and 32 bytes of base-128 fit a `u256`.
//!
//! A pattern names a family of trust anchor groups -- `32473.{123-456}.{789-}`
//! -- by a range for each component. A TLS server holds patterns for the
//! groups its certificate belongs to, and matches a client's requested IDs
//! against them; Merkle tree certificates use exactly this for landmark
//! groups.
//!
//! **Tracks a draft.** Nothing here should change in substance before the
//! draft is an RFC, but it may, in a minor release.
//!
//! Every input is public: IDs are sent in the clear in a ClientHello.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;

/// The longest binary form a trust anchor ID may have, Section 4.
pub const max_length = 32;

/// The longest binary form a pattern may have: TLS carries one as
/// `opaque TrustAnchorIDPattern<0..2^8-1>`.
pub const max_pattern_length = 255;

pub const Error = error{
    /// Not a trust anchor ID: empty, longer than 32 bytes, a component that is
    /// not minimally encoded, or a last component cut short.
    InvalidTrustAnchorId,
    /// Not a pattern: a bound not minimally encoded or cut short, a minimum
    /// written as infinity, a range whose minimum exceeds its maximum, or
    /// more than 255 bytes.
    InvalidPattern,
};

/// Splits one base-128 integer off the front of `in`, as Section 5.3.1 does:
/// up to and including the first byte without its top bit. Null if `in` is
/// empty, cut short, or starts with 0x80 -- a leading zero digit, which is
/// not minimal.
fn takeComponent(in: *[]const u8) ?[]const u8 {
    if (in.len == 0 or in.*[0] == 0x80) return null;
    for (in.*, 0..) |b, i| {
        if (b & 0x80 == 0) {
            const out = in.*[0 .. i + 1];
            in.* = in.*[i + 1 ..];
            return out;
        }
    }
    return null;
}

/// Compares two encoded base-128 integers. Minimal encodings order by length
/// first and then bytewise, which is the same order as their values.
fn compareComponents(a: []const u8, b: []const u8) std.math.Order {
    if (a.len != b.len) return std.math.order(a.len, b.len);
    return std.mem.order(u8, a, b);
}

/// Writes one encoded component in decimal, exactly, whatever its length.
///
/// Every component of an ID fits in 224 bits, but a pattern's bound need not:
/// Section 8 asks that arbitrarily large ones be accepted, and one 255-byte
/// bound holds 1,785 bits. Up to 36 digits the value fits a `u256`; past
/// that it is converted a base-128 digit at a time into base 10^9 limbs.
fn writeComponent(w: *Io.Writer, c: []const u8) Io.Writer.Error!void {
    if (c.len <= 36) {
        var v: u256 = 0;
        for (c) |b| v = (v << 7) | (b & 0x7f);
        return w.print("{d}", .{v});
    }
    const base = 1_000_000_000;
    // 255 base-128 digits are under 538 decimal digits, so 60 limbs of nine.
    var limbs: [60]u32 = undefined;
    var n: usize = 0;
    for (c) |b| {
        var carry: u64 = b & 0x7f;
        for (limbs[0..n]) |*l| {
            const x = @as(u64, l.*) * 128 + carry;
            l.* = @intCast(x % base);
            carry = x / base;
        }
        while (carry != 0) : (n += 1) {
            limbs[n] = @intCast(carry % base);
            carry /= base;
        }
    }
    try w.print("{d}", .{limbs[n - 1]});
    var i = n - 1;
    while (i > 0) {
        i -= 1;
        try w.print("{d:0>9}", .{limbs[i]});
    }
}

/// Writes `v` in base 128, most significant digit first, without leading
/// zero digits. Returns how many bytes it took.
fn encodeComponent(out: []u8, v: u256) error{NoSpaceLeft}!usize {
    var digits: [37]u8 = undefined;
    var n: usize = 0;
    var x = v;
    while (true) {
        digits[n] = @intCast(x & 0x7f);
        n += 1;
        x >>= 7;
        if (x == 0) break;
    }
    if (n > out.len) return error.NoSpaceLeft;
    for (0..n) |i| out[i] = digits[n - 1 - i] | (if (i + 1 < n) @as(u8, 0x80) else 0);
    return n;
}

pub const TrustAnchorId = struct {
    buf: [max_length]u8,
    len: u8,

    /// Checks and copies an ID's binary form, as TLS carries it.
    pub fn fromBytes(b: []const u8) Error!TrustAnchorId {
        if (b.len == 0 or b.len > max_length) return error.InvalidTrustAnchorId;
        var rest = b;
        while (rest.len > 0) _ = takeComponent(&rest) orelse return error.InvalidTrustAnchorId;
        var id: TrustAnchorId = .{ .buf = undefined, .len = @intCast(b.len) };
        @memcpy(id.buf[0..b.len], b);
        return id;
    }

    /// Reads the dotted-decimal form, `32473.1`. Each component must fit in
    /// 224 bits, which is all that 32 bytes of binary form can hold anyway.
    pub fn parse(text: []const u8) Error!TrustAnchorId {
        var id: TrustAnchorId = .{ .buf = undefined, .len = 0 };
        var it = std.mem.splitScalar(u8, text, '.');
        while (it.next()) |part| {
            const v = parseDecimal(part) orelse return error.InvalidTrustAnchorId;
            id.len += @intCast(encodeComponent(id.buf[id.len..], v) catch return error.InvalidTrustAnchorId);
        }
        return id;
    }

    /// Adds `component` to the end: `32473.1` becomes `32473.1.5`. Fails,
    /// leaving `id` as it was, if the component does not fit in 224 bits or
    /// the result would be longer than `max_length`.
    pub fn append(id: *TrustAnchorId, component: u256) Error!void {
        if (component >> 224 != 0) return error.InvalidTrustAnchorId;
        id.len += @intCast(encodeComponent(id.buf[id.len..], component) catch return error.InvalidTrustAnchorId);
    }

    /// The binary form.
    pub fn bytes(id: *const TrustAnchorId) []const u8 {
        return id.buf[0..id.len];
    }

    pub fn eql(a: *const TrustAnchorId, b: *const TrustAnchorId) bool {
        return std.mem.eql(u8, a.bytes(), b.bytes());
    }

    /// The dotted-decimal form, `32473.1`, for `{f}`.
    pub fn format(id: TrustAnchorId, w: *Io.Writer) Io.Writer.Error!void {
        var rest: []const u8 = id.bytes();
        var first = true;
        while (takeComponent(&rest)) |c| {
            if (!first) try w.writeByte('.');
            first = false;
            try writeComponent(w, c);
        }
    }
};

/// A decimal number with no sign, no leading zeros and no more than 224
/// bits, or null.
fn parseDecimal(text: []const u8) ?u256 {
    if (text.len == 0 or (text.len > 1 and text[0] == '0')) return null;
    for (text) |c| if (c < '0' or c > '9') return null;
    const v = std.fmt.parseInt(u256, text, 10) catch return null;
    if (v >> 224 != 0) return null;
    return v;
}

/// Whether `pattern` contains `id`, both in binary form: Section 5.3.1's
/// procedure, byte for byte. It is defined for any bytes at all, and fails
/// rather than matching when either is not well formed, so it is safe on
/// what a peer sent without checking it first.
pub fn patternContains(pattern: []const u8, id: []const u8) bool {
    if (id.len == 0) return false;
    var p = pattern;
    var rest = id;
    while (rest.len > 0) {
        const v = takeComponent(&rest) orelse return false;
        const min = takeComponent(&p) orelse return false;
        if (compareComponents(v, min) == .lt) return false;
        if (p.len > 0 and p[0] == 0x80) {
            p = p[1..];
            continue;
        }
        const max = takeComponent(&p) orelse return false;
        if (compareComponents(max, v) == .lt) return false;
    }
    return p.len == 0;
}

/// A trust anchor ID pattern: a range for each component of the IDs it
/// contains, `32473.{123-456}.{789-}`.
pub const Pattern = struct {
    buf: [max_pattern_length]u8,
    len: u8,

    /// Checks and copies a pattern's binary form, as a
    /// `TrustAnchorIDPattern` carries it.
    pub fn fromBytes(b: []const u8) Error!Pattern {
        if (b.len > max_pattern_length) return error.InvalidPattern;
        var rest = b;
        while (rest.len > 0) {
            const min = takeComponent(&rest) orelse return error.InvalidPattern;
            if (rest.len > 0 and rest[0] == 0x80) {
                rest = rest[1..];
                continue;
            }
            const max = takeComponent(&rest) orelse return error.InvalidPattern;
            if (compareComponents(min, max) == .gt) return error.InvalidPattern;
        }
        var out: Pattern = .{ .buf = undefined, .len = @intCast(b.len) };
        @memcpy(out.buf[0..b.len], b);
        return out;
    }

    /// Reads the text form: components separated by `.`, each a number, a
    /// range `{min-max}`, or an open range `{min-}`. Each bound must fit in
    /// 224 bits, which is as large as any component of an ID can be; a
    /// pattern with larger bounds can be read only in binary. The empty text
    /// is the empty pattern, which contains nothing.
    pub fn parse(text: []const u8) Error!Pattern {
        var out: Pattern = .{ .buf = undefined, .len = 0 };
        if (text.len == 0) return out;
        var it = std.mem.splitScalar(u8, text, '.');
        while (it.next()) |part| {
            var min: u256 = undefined;
            var max: ?u256 = undefined;
            if (part.len >= 2 and part[0] == '{' and part[part.len - 1] == '}') {
                const inner = part[1 .. part.len - 1];
                const dash = std.mem.findScalar(u8, inner, '-') orelse return error.InvalidPattern;
                min = parseDecimal(inner[0..dash]) orelse return error.InvalidPattern;
                max = if (dash + 1 == inner.len)
                    null
                else
                    parseDecimal(inner[dash + 1 ..]) orelse return error.InvalidPattern;
                if (max) |m| if (min > m) return error.InvalidPattern;
            } else {
                min = parseDecimal(part) orelse return error.InvalidPattern;
                max = min;
            }
            out.len += @intCast(encodeComponent(out.buf[out.len..], min) catch return error.InvalidPattern);
            if (max) |m| {
                out.len += @intCast(encodeComponent(out.buf[out.len..], m) catch return error.InvalidPattern);
            } else {
                if (out.len == max_pattern_length) return error.InvalidPattern;
                out.buf[out.len] = 0x80;
                out.len += 1;
            }
        }
        return out;
    }

    pub fn bytes(p: *const Pattern) []const u8 {
        return p.buf[0..p.len];
    }

    pub fn contains(p: *const Pattern, id: *const TrustAnchorId) bool {
        return patternContains(p.bytes(), id.bytes());
    }

    /// The text form, `32473.{123-456}.{789-}`, for `{f}`.
    pub fn format(p: Pattern, w: *Io.Writer) Io.Writer.Error!void {
        var rest: []const u8 = p.bytes();
        var first = true;
        while (takeComponent(&rest)) |min| {
            if (!first) try w.writeByte('.');
            first = false;
            if (rest.len > 0 and rest[0] == 0x80) {
                rest = rest[1..];
                try w.writeByte('{');
                try writeComponent(w, min);
                try w.writeAll("-}");
                continue;
            }
            const max = takeComponent(&rest) orelse return;
            if (std.mem.eql(u8, min, max)) {
                try writeComponent(w, min);
            } else {
                try w.writeByte('{');
                try writeComponent(w, min);
                try w.writeByte('-');
                try writeComponent(w, max);
                try w.writeByte('}');
            }
        }
    }
};

fn unhex(comptime hex: []const u8) [hex.len / 2]u8 {
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

test "the example ID of Section 4" {
    const id = try TrustAnchorId.parse("32473.1");
    try testing.expectEqualSlices(u8, &.{ 0x81, 0xfd, 0x59, 0x01 }, id.bytes());
    try testing.expect(id.eql(&try TrustAnchorId.fromBytes(&.{ 0x81, 0xfd, 0x59, 0x01 })));
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("32473.1", try std.fmt.bufPrint(&buf, "{f}", .{id}));
}

test "IDs that are not IDs" {
    for ([_][]const u8{ "", &unhex("8081fd59"), &unhex("81fd5981"), &(@as([33]u8, @splat(1))) }) |b|
        try testing.expectError(error.InvalidTrustAnchorId, TrustAnchorId.fromBytes(b));
    for ([_][]const u8{ "", "1..2", "01.2", "1.-2", "x", "1." }) |t|
        try testing.expectError(error.InvalidTrustAnchorId, TrustAnchorId.parse(t));
}

test "an ID grows a component at a time, up to its limit" {
    var id = try TrustAnchorId.parse("32473");
    try id.append(1);
    try id.append(300);
    try testing.expect(id.eql(&try TrustAnchorId.parse("32473.1.300")));
    try testing.expectError(error.InvalidTrustAnchorId, id.append(@as(u256, 1) << 224));

    // 28 more bytes fit exactly; a 29th does not, and changes nothing.
    var full = try TrustAnchorId.parse("1");
    while (full.len < max_length) try full.append(1);
    try testing.expectEqual(max_length, full.len);
    try testing.expectError(error.InvalidTrustAnchorId, full.append(1));
    try testing.expectEqual(max_length, full.len);
    // The largest component, 32 bytes on its own, fits only an ID of one.
    var short = try TrustAnchorId.parse("1");
    try testing.expectError(error.InvalidTrustAnchorId, short.append((@as(u256, 1) << 224) - 1));
    try testing.expect(short.eql(&try TrustAnchorId.parse("1")));
}

test "the example pattern of Section 5.3.1" {
    const p = try Pattern.parse("32473.{123-456}.{789-}");
    try testing.expectEqualSlices(u8, &unhex("81fd5981fd597b8348861580"), p.bytes());
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("32473.{123-456}.{789-}", try std.fmt.bufPrint(&buf, "{f}", .{p}));
    try testing.expectError(error.InvalidPattern, Pattern.parse("1.{3-2}"));
    try testing.expectError(error.InvalidPattern, Pattern.fromBytes(&unhex("8042")));
}
