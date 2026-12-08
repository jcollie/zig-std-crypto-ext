// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! Trust anchor ID patterns against draft-ietf-tls-trust-anchor-ids-08
//! Appendix B: IDs each pattern contains, IDs it does not, including ones
//! that are not valid IDs at all, and the patterns of B.1 that are not valid
//! patterns. Every ID that is valid also round-trips through its dotted
//! decimal form, including components of 2^64 and above.

const std = @import("std");
const testing = std.testing;

const tai = @import("std_crypto_ext").trust_anchor_id;

fn unhex(comptime hex: []const u8) [hex.len / 2]u8 {
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

const Case = struct { pattern: []const u8, id: []const u8, contained: bool, text: ?[]const u8 = null };

const cases = [_]Case{
    // 32473.{123-456}.{789-}
    .{ .pattern = "81fd5981fd597b8348861580", .id = "81fd597b8615", .contained = true, .text = "32473.123.789" },
    .{ .pattern = "81fd5981fd597b8348861580", .id = "81fd59822c8704", .contained = true, .text = "32473.300.900" },
    .{ .pattern = "81fd5981fd597b8348861580", .id = "81fd598348868d1f", .contained = true, .text = "32473.456.99999" },
    .{ .pattern = "81fd5981fd597b8348861580", .id = "81fd59834881ffffffffffffffff7f", .contained = true, .text = "32473.456.18446744073709551615" },
    .{ .pattern = "81fd5981fd597b8348861580", .id = "81fd59834882808080808080808000", .contained = true, .text = "32473.456.18446744073709551616" },
    .{ .pattern = "81fd5981fd597b8348861580", .id = "81fd597b", .contained = false, .text = "32473.123" },
    .{ .pattern = "81fd5981fd597b8348861580", .id = "81fd597b861500", .contained = false, .text = "32473.123.789.0" },
    .{ .pattern = "81fd5981fd597b8348861580", .id = "81fd5a7b8615", .contained = false, .text = "32474.123.789" },
    .{ .pattern = "81fd5981fd597b8348861580", .id = "81fd5983748615", .contained = false, .text = "32473.500.789" },
    .{ .pattern = "81fd5981fd597b8348861580", .id = "81fd597b853c", .contained = false, .text = "32473.123.700" },
    .{ .pattern = "81fd5981fd597b8348861580", .id = "8081fd597b8615", .contained = false },
    .{ .pattern = "81fd5981fd597b8348861580", .id = "81fd597b8695", .contained = false },
    // 32473.{2^64+1 - 2^64+3}
    .{ .pattern = "81fd5981fd598280808080808080800182808080808080808003", .id = "81fd5982808080808080808001", .contained = true, .text = "32473.18446744073709551617" },
    .{ .pattern = "81fd5981fd598280808080808080800182808080808080808003", .id = "81fd5982808080808080808002", .contained = true, .text = "32473.18446744073709551618" },
    .{ .pattern = "81fd5981fd598280808080808080800182808080808080808003", .id = "81fd5982808080808080808003", .contained = true, .text = "32473.18446744073709551619" },
    .{ .pattern = "81fd5981fd598280808080808080800182808080808080808003", .id = "81fd5902", .contained = false, .text = "32473.2" },
    .{ .pattern = "81fd5981fd598280808080808080800182808080808080808003", .id = "81fd5982808080808080808000", .contained = false, .text = "32473.18446744073709551616" },
    .{ .pattern = "81fd5981fd598280808080808080800182808080808080808003", .id = "81fd5982808080808080808004", .contained = false, .text = "32473.18446744073709551620" },
    // B.1: patterns that are not patterns.
    .{ .pattern = "81fd59", .id = "81fd59", .contained = false, .text = "32473" },
    .{ .pattern = "81fd", .id = "81fd59", .contained = false, .text = "32473" },
    .{ .pattern = "81fd5981ffff", .id = "81fd59", .contained = false, .text = "32473" },
    .{ .pattern = "8042", .id = "00", .contained = false, .text = "0" },
};

test "Appendix B" {
    inline for (cases) |c| {
        const pattern = unhex(c.pattern);
        const id = unhex(c.id);
        try testing.expectEqual(c.contained, tai.patternContains(&pattern, &id));
        if (c.text) |text| {
            const parsed = try tai.TrustAnchorId.fromBytes(&id);
            try testing.expect(parsed.eql(&try tai.TrustAnchorId.parse(text)));
            var buf: [128]u8 = undefined;
            try testing.expectEqualStrings(text, try std.fmt.bufPrint(&buf, "{f}", .{parsed}));
            if (tai.Pattern.fromBytes(&pattern)) |p| {
                try testing.expectEqual(c.contained, p.contains(&parsed));
            } else |_| try testing.expect(!c.contained);
        } else {
            try testing.expectError(error.InvalidTrustAnchorId, tai.TrustAnchorId.fromBytes(&id));
        }
    }
}

test "Appendix B's patterns, from their text" {
    const p1 = try tai.Pattern.parse("32473.{123-456}.{789-}");
    try testing.expectEqualSlices(u8, &unhex("81fd5981fd597b8348861580"), p1.bytes());
    const p2 = try tai.Pattern.parse("32473.{18446744073709551617-18446744073709551619}");
    try testing.expectEqualSlices(u8, &unhex("81fd5981fd598280808080808080800182808080808080808003"), p2.bytes());
    for ([_][]const u8{ "81fd59", "81fd", "81fd5981ffff", "8042" }) |hex| {
        var b: [8]u8 = undefined;
        try testing.expectError(error.InvalidPattern, tai.Pattern.fromBytes(try std.fmt.hexToBytes(&b, hex)));
    }
}

test "Section 7.3's example property patterns" {
    // 2187.2.{100-200} and 32473.3.{42-}.{100-200}, as the example
    // CertificatePropertyList carries them.
    try testing.expectEqualSlices(u8, &unhex("910b910b0202648148"), (try tai.Pattern.parse("2187.2.{100-200}")).bytes());
    try testing.expectEqualSlices(u8, &unhex("81fd5981fd5903032a80648148"), (try tai.Pattern.parse("32473.3.{42-}.{100-200}")).bytes());
}

test "a pattern bound of any size prints exactly, and the empty pattern prints empty" {
    // {1-(2^259 - 1)}: a 37-byte maximum, past what a u256 holds and so past
    // anything an ID can be, which Section 8 still asks be accepted.
    const big = [_]u8{0x01} ++ @as([36]u8, @splat(0xff)) ++ [_]u8{0x7f};
    const p: tai.Pattern = try .fromBytes(&big);
    var buf: [256]u8 = undefined;
    try testing.expectEqualStrings(
        "{1-926336713898529563388567880069503262826159877325124512315660672063305037119487}",
        try std.fmt.bufPrint(&buf, "{f}", .{p}),
    );
    try testing.expect(p.contains(&try .parse("32473")));
    // Text that large is refused rather than mis-encoded.
    try testing.expectError(error.InvalidPattern, tai.Pattern.parse("{1-926336713898529563388567880069503262826159877325124512315660672063305037119487}"));

    const empty: tai.Pattern = try .fromBytes("");
    try testing.expectEqualStrings("", try std.fmt.bufPrint(&buf, "{f}", .{empty}));
    try testing.expectEqual(0, (try tai.Pattern.parse("")).bytes().len);
    try testing.expect(!empty.contains(&try .parse("1")));
}
