// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! The Merkle tree proofs against draft-ietf-plants-merkle-tree-certs-09
//! Appendix C: its accumulated test vectors over every subtree of every tree
//! up to 130 entries (C.1), and its large-tree vectors (C.2) -- the subtree
//! validity and covering cases from the text, and the inclusion and
//! consistency proofs from the draft's repository, which reach trees of
//! nearly 2^64 entries.
//!
//! An accumulated vector is a hash of every output, not the outputs, so the
//! proofs themselves come from `merkle_reference.zig`, which is checked
//! against the same accumulated hashes first. Each proof is then checked by
//! the library, and then refused in the ways Appendix C asks: one byte short,
//! one hash short, one byte long, one hash long, and against a hash with a
//! bit flipped.

const std = @import("std");
const testing = std.testing;
const Sha256 = std.crypto.hash.sha2.Sha256;

const merkle = @import("std_crypto_ext").merkle;
const T = merkle.Sha256;
const Subtree = merkle.Subtree;
const Digest = T.Digest;
const reference = @import("merkle_reference.zig");

var ref: reference.Reference = .{};

/// The draft's trees go to 130 entries; `max_size` is one past.
const last_size = reference.max_size - 1;

fn expectAccumulated(h: *Sha256, comptime expected: []const u8) !void {
    try testing.expectEqualStrings(expected, &std.fmt.bytesToHex(h.finalResult(), .lower));
}

fn hex(d: *const Digest) [2 * T.digest_length]u8 {
    return std.fmt.bytesToHex(d.*, .lower);
}

/// Every way of lengthening or shortening `proof` that Appendix C names, each
/// handed to `check`, which must fail on all of them.
fn expectMangledRefused(proof: []const u8, context: anytype, comptime check: fn (@TypeOf(context), []const u8) anyerror!void) !void {
    var buf: [130 * 32]u8 = undefined;
    const junk: Digest = @splat(0x5a);
    if (proof.len > 0) {
        try expectRefused(check(context, proof[0 .. proof.len - 1]));
        try expectRefused(check(context, proof[0 .. proof.len - T.digest_length]));
    }
    @memcpy(buf[0..proof.len], proof);
    buf[proof.len] = 0x5a;
    try expectRefused(check(context, buf[0 .. proof.len + 1]));
    @memcpy(buf[proof.len..][0..T.digest_length], &junk);
    try expectRefused(check(context, buf[0 .. proof.len + T.digest_length]));
}

fn expectRefused(result: anyerror!void) !void {
    if (result) |_| return error.TestUnexpectedResult else |_| {}
}

test "C.1.1: subtree hashes and validity" {
    var h = Sha256.init(.{});
    for (0..last_size + 1) |end| for (0..end + 1) |start| {
        const s: Subtree = .{ .start = start, .end = end };
        if (!s.isValid()) continue;
        var line: [128]u8 = undefined;
        h.update(try std.fmt.bufPrint(&line, "[{d}, {d}) {s}\n", .{ start, end, hex(&ref.mth(start, end)) }));
    };
    try expectAccumulated(&h, "b82806ad4265bb151c1119c0f4db437bb4d1a1f887b3a7fba1cd4ebf552e3e81");
}

const InclusionCase = struct { s: Subtree, index: u64, entry: Digest };

fn checkInclusion(c: InclusionCase, proof: []const u8) anyerror!void {
    try T.verifyInclusion(c.s, c.index, &c.entry, proof, &ref.mth(c.s.start, c.s.end));
}

/// Appendix C asks that a mangled proof fail to *evaluate*, not merely that
/// what it evaluates to be wrong: a proof a hash short has to be refused for
/// its length before any hash is compared.
fn evaluateInclusion(c: InclusionCase, proof: []const u8) anyerror!void {
    _ = try T.evaluateInclusion(c.s, c.index, &c.entry, proof);
}

test "C.1.2: subtree inclusion proofs" {
    var h = Sha256.init(.{});
    for (0..last_size + 1) |end| for (0..end + 1) |start| {
        const s: Subtree = .{ .start = start, .end = end };
        if (!s.isValid()) continue;
        for (start..end) |index| {
            const proof = ref.inclusion(start, end, index);
            var line: [64]u8 = undefined;
            h.update(try std.fmt.bufPrint(&line, "{d} [{d}, {d})", .{ index, start, end }));
            for (proof.hashes[0..proof.len]) |*p| {
                h.update(" ");
                h.update(&hex(p));
            }
            h.update("\n");

            const c: InclusionCase = .{ .s = s, .index = index, .entry = ref.mth(index, index + 1) };
            try testing.expectEqual(ref.mth(start, end), try T.evaluateInclusion(s, index, &c.entry, proof.bytes()));
            try checkInclusion(c, proof.bytes());
            try expectMangledRefused(proof.bytes(), c, evaluateInclusion);
        }
    };
    try expectAccumulated(&h, "ac2a8f989e44d99e399db448050ff5f19757df53cfb716aa81015d3955d8163f");
}

const ConsistencyCase = struct { s: Subtree, n: u64, node: Digest, root: Digest };

fn checkConsistency(c: ConsistencyCase, proof: []const u8) anyerror!void {
    try T.verifyConsistency(c.s, c.n, &c.node, &c.root, proof);
}

test "C.1.3: subtree consistency proofs" {
    var h = Sha256.init(.{});
    for (0..last_size + 1) |n| for (0..n + 1) |end| for (0..end + 1) |start| {
        const s: Subtree = .{ .start = start, .end = end };
        if (!s.isValid()) continue;
        const proof = ref.consistency(start, end, n);
        var line: [64]u8 = undefined;
        h.update(try std.fmt.bufPrint(&line, "[{d}, {d}) {d}", .{ start, end, n }));
        for (proof.hashes[0..proof.len]) |*p| {
            h.update(" ");
            h.update(&hex(p));
        }
        h.update("\n");

        const c: ConsistencyCase = .{ .s = s, .n = n, .node = ref.mth(start, end), .root = ref.mth(0, n) };
        try checkConsistency(c, proof.bytes());
        try expectMangledRefused(proof.bytes(), c, checkConsistency);
        var flipped = c;
        flipped.node[0] ^= 1;
        try expectRefused(checkConsistency(flipped, proof.bytes()));
        if (start != end) {
            flipped = c;
            flipped.root[31] ^= 0x80;
            try expectRefused(checkConsistency(flipped, proof.bytes()));
        }
    };
    try expectAccumulated(&h, "10fa99b37bf9bf9ffa26b412fbd98bd75363256d0b75d61bc4538b9c9c5a0a74");
}

test "C.1.4: efficient covering subtrees" {
    var h = Sha256.init(.{});
    for (0..last_size + 1) |end| for (0..end + 1) |start| {
        const pair = merkle.coveringSubtrees(start, end);
        var line: [64]u8 = undefined;
        h.update(try std.fmt.bufPrint(&line, "[{d}, {d}) [{d}, {d})\n", .{
            pair[0].start, pair[0].end, pair[1].start, pair[1].end,
        }));
        // What Section 4.5.1 promises of them, checked rather than trusted.
        try testing.expect(pair[0].isValid() and pair[1].isValid());
        try testing.expect(pair[0].start <= start and pair[0].end == pair[1].start and pair[1].end == end);
    };
    try expectAccumulated(&h, "7fd9c8b926e9d2b5cf831560e8ce295a5ef97ad5c5ede4ea0dea28a8c8fc8bb0");
}

test "C.2.1: subtree validity in very large trees" {
    const p = struct {
        fn two(e: u6) u64 {
            return @as(u64, 1) << e;
        }
    }.two;
    const max = std.math.maxInt(u64);
    for ([_]u64{ p(47) + 1, p(48) - 1, p(62) + 1, p(63) - 1, p(63) + 1, max }) |end|
        try testing.expect((Subtree{ .start = 0, .end = end }).isValid());
    for ([_][2]u64{
        .{ p(46), p(47) + 1 }, .{ p(46), p(48) - 1 }, .{ p(61), p(62) + 1 },
        .{ p(61), p(63) - 1 }, .{ p(62), p(63) + 1 }, .{ p(62), max },
    }) |r| try testing.expect(!(Subtree{ .start = r[0], .end = r[1] }).isValid());
}

test "C.2.4: covering subtrees in very large trees" {
    const cases = [_][3][2]u64{
        .{ .{ 0x0, 0x800000000000 }, .{ 0x0, 0x400000000000 }, .{ 0x400000000000, 0x800000000000 } },
        .{ .{ 0x500000000000, 0xd00000000000 }, .{ 0x400000000000, 0x800000000000 }, .{ 0x800000000000, 0xd00000000000 } },
        .{ .{ 0x7fffffffffff, 0x800000000001 }, .{ 0x7fffffffffff, 0x800000000000 }, .{ 0x800000000000, 0x800000000001 } },
    };
    for (cases) |c| {
        const pair = merkle.coveringSubtrees(c[0][0], c[0][1]);
        try testing.expectEqual(Subtree{ .start = c[1][0], .end = c[1][1] }, pair[0]);
        try testing.expectEqual(Subtree{ .start = c[2][0], .end = c[2][1] }, pair[1]);
    }
    // And the extremes, which must neither overflow nor trip an assertion.
    const max = std.math.maxInt(u64);
    _ = merkle.coveringSubtrees(0, max);
    _ = merkle.coveringSubtrees(max - 1, max);
}

fn base64(out: []u8, text: []const u8) ![]u8 {
    const d = std.base64.standard.Decoder;
    const len = try d.calcSizeForSlice(text);
    try d.decode(out[0..len], text);
    return out[0..len];
}

fn digest(text: []const u8) !Digest {
    var out: Digest = undefined;
    if ((try base64(&out, text)).len != T.digest_length) return error.BadVector;
    return out;
}

test "C.2.2: subtree inclusion proofs in very large trees" {
    const Case = struct { Index: []const u8, Start: []const u8, End: []const u8, EntryHash: []const u8, SubtreeHash: []const u8, Proof: []const u8 };
    const parsed = try std.json.parseFromSlice([]Case, testing.allocator, @embedFile("vectors/plants/large_inclusion_proofs.json"), .{});
    defer parsed.deinit();
    try testing.expect(parsed.value.len > 0);
    for (parsed.value) |v| {
        const c: InclusionCase = .{
            .s = .{ .start = try std.fmt.parseInt(u64, v.Start, 10), .end = try std.fmt.parseInt(u64, v.End, 10) },
            .index = try std.fmt.parseInt(u64, v.Index, 10),
            .entry = try digest(v.EntryHash),
        };
        var buf: [64 * 32]u8 = undefined;
        const proof = try base64(&buf, v.Proof);
        const want = try digest(v.SubtreeHash);
        try T.verifyInclusion(c.s, c.index, &c.entry, proof, &want);
        var wrong = want;
        wrong[0] ^= 1;
        try testing.expectError(error.HashMismatch, T.verifyInclusion(c.s, c.index, &c.entry, proof, &wrong));
    }
}

test "C.2.3: subtree consistency proofs in very large trees" {
    const Case = struct { Start: []const u8, End: []const u8, TreeSize: []const u8, SubtreeHash: []const u8, TreeHash: []const u8, Proof: []const u8 };
    const parsed = try std.json.parseFromSlice([]Case, testing.allocator, @embedFile("vectors/plants/large_consistency_proofs.json"), .{});
    defer parsed.deinit();
    try testing.expect(parsed.value.len > 0);
    for (parsed.value) |v| {
        const c: ConsistencyCase = .{
            .s = .{ .start = try std.fmt.parseInt(u64, v.Start, 10), .end = try std.fmt.parseInt(u64, v.End, 10) },
            .n = try std.fmt.parseInt(u64, v.TreeSize, 10),
            .node = try digest(v.SubtreeHash),
            .root = try digest(v.TreeHash),
        };
        var buf: [128 * 32]u8 = undefined;
        const proof = try base64(&buf, v.Proof);
        try checkConsistency(c, proof);
        try expectMangledRefused(proof, c, checkConsistency);
    }
}
