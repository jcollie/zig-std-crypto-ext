// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! Merkle trees as RFC 9162 defines them, and the **subtrees** of
//! draft-ietf-plants-merkle-tree-certs-09 Section 4: checking an **inclusion
//! proof** that ties an entry to a subtree, checking a consistency proof that
//! ties a subtree to a whole tree, and choosing the two subtrees that cover an
//! interval.
//!
//! This is the relying party's half. Nothing here builds a tree or produces a
//! proof -- that is a log's work, and a log is out of scope -- so every input
//! is assumed to have come from someone else: a proof's length, a subtree's
//! bounds and an index are all checked rather than asserted, and a tree size
//! anywhere in `u64` is handled without overflow.
//!
//! RFC 9162's own proofs are special cases. An RFC 9162 inclusion proof for
//! entry `m` of a tree of size `n` is a subtree inclusion proof for `m` in
//! `[0, n)`, and an RFC 9162 consistency proof from size `m` to size `n` is a
//! subtree consistency proof for `[0, m)` in a tree of size `n`.
//!
//! **Tracks a draft.** The subtree definitions come from
//! draft-ietf-plants-merkle-tree-certs-09 and may change, in a minor release,
//! until it is an RFC. The RFC 9162 arithmetic will not.
//!
//! Everything here is public data: a proof, a tree size and a hash are all
//! things a log publishes. Nothing is constant-time, and nothing has to be.

const std = @import("std");
const testing = std.testing;

/// A range `[start, end)` of a tree's entries.
///
/// Only some ranges are subtrees: `start` must be a multiple of the range's
/// size rounded up to a power of two, which is what lets a subtree be proven
/// consistent with the tree it came from. `isValid` says whether one is. Every
/// `[0, n)` is one, and so is every empty range.
pub const Subtree = struct {
    start: u64,
    end: u64,

    /// draft-ietf-plants-merkle-tree-certs-09 Section 4.1, overflow included:
    /// a size above 2^63 rounds up to 2^64, which does not fit, and only a
    /// range starting at zero is aligned to it.
    pub fn isValid(s: Subtree) bool {
        if (s.start > s.end) return false;
        const n = s.end - s.start;
        if (n > @as(u64, 1) << 63) return s.start == 0;
        return s.start & (bitCeil(n) - 1) == 0;
    }

    pub fn size(s: Subtree) u64 {
        return s.end - s.start;
    }

    pub fn contains(s: Subtree, index: u64) bool {
        return s.start <= index and index < s.end;
    }
};

/// The smallest power of two at least `x`, for `x` at most 2^63.
fn bitCeil(x: u64) u64 {
    if (x <= 1) return 1;
    return @as(u64, 1) << @intCast(64 - @clz(x - 1));
}

/// The number of bits needed to write `x`: zero for zero.
fn bitLength(x: u64) u7 {
    return 64 - @as(u7, @clz(x));
}

/// The two subtrees that together cover `[start, end)` with as little to
/// spare as possible, from draft-ietf-plants-merkle-tree-certs-09 Section
/// 4.5.1.
///
/// The left one may begin before `start`; the right one ends exactly at
/// `end`, and starts where the left one ends. Either may be empty. Neither is
/// larger than `end - start` rounded up to a power of two. This is how a CA
/// chooses what to sign and how a landmark's subtrees are found, so a relying
/// party needs it to work out which subtrees to expect.
///
/// Asserts that `start <= end`.
pub fn coveringSubtrees(start: u64, end: u64) [2]Subtree {
    std.debug.assert(start <= end);
    if (end - start <= 1) return .{
        .{ .start = start, .end = end },
        .{ .start = end, .end = end },
    };
    const last = end - 1;
    // Where the paths to `start` and `last` part: the two halves sit either
    // side of it.
    const split: u6 = @intCast(bitLength(start ^ last) - 1);
    const mask = (@as(u64, 1) << split) - 1;
    const mid = last & ~mask;
    // Push the left subtree's start as far right as it will go: just before
    // `start`'s path leaves the right edge of what is left of the tree.
    const left_split: u6 = @intCast(bitLength(~start & mask));
    const left_start = start & ~((@as(u64, 1) << left_split) - 1);
    return .{
        .{ .start = left_start, .end = mid },
        .{ .start = mid, .end = end },
    };
}

pub const Error = error{
    /// The range is not a subtree, or does not fit the tree it is said to be
    /// part of.
    InvalidSubtree,
    /// The entry the proof is for lies outside the subtree.
    IndexOutsideSubtree,
    /// The proof is not a whole number of hashes, or has too many or too few
    /// of them for the tree it describes.
    MalformedProof,
    /// The proof is well formed and does not lead to the hash it had to.
    HashMismatch,
};

/// The tree hashing of RFC 9162 Section 2.1.1 over `Hash`, and the proofs
/// over trees hashed that way.
///
/// `Hash` is anything shaped like `std.crypto.hash.sha2.Sha256`. Merkle tree
/// certificates use SHA-256, which is `Sha256` below.
pub fn Tree(comptime Hash: type) type {
    return struct {
        pub const digest_length = Hash.digest_length;
        pub const Digest = [digest_length]u8;

        /// The hash of a tree with no entries: the hash of the empty string.
        pub fn emptyHash() Digest {
            var out: Digest = undefined;
            Hash.hash("", &out, .{});
            return out;
        }

        /// The hash of one entry, `HASH(0x00 || entry)`.
        pub fn leafHash(entry: []const u8) Digest {
            var h = Hash.init(.{});
            h.update(&.{0x00});
            h.update(entry);
            return h.finalResult();
        }

        /// The hash of an interior node, `HASH(0x01 || left || right)`.
        pub fn nodeHash(left: *const Digest, right: *const Digest) Digest {
            var h = Hash.init(.{});
            h.update(&.{0x01});
            h.update(left);
            h.update(right);
            return h.finalResult();
        }

        /// Hashes as a proof carries them: back to back, with nothing between.
        fn hashes(proof: []const u8) Error![]const Digest {
            if (proof.len % digest_length != 0) return error.MalformedProof;
            return std.mem.bytesAsSlice(Digest, proof);
        }

        /// The subtree hash an inclusion proof leads to, from
        /// draft-ietf-plants-merkle-tree-certs-09 Section 4.3.2.
        ///
        /// `proof` is the proof's hashes back to back, as an `MTCProof`'s
        /// `inclusion_proof` holds them. Failing means the proof is not one at
        /// all; succeeding means only that it describes *some* subtree hash,
        /// which the caller has to compare with one it trusts. Use
        /// `verifyInclusion` when the hash to compare with is in hand.
        pub fn evaluateInclusion(
            subtree: Subtree,
            index: u64,
            entry_hash: *const Digest,
            proof: []const u8,
        ) Error!Digest {
            if (!subtree.isValid()) return error.InvalidSubtree;
            if (!subtree.contains(index)) return error.IndexOutsideSubtree;
            var fnode = index - subtree.start;
            var snode = subtree.end - subtree.start - 1;
            var r = entry_hash.*;
            for (try hashes(proof)) |*p| {
                if (snode == 0) return error.MalformedProof;
                if (fnode & 1 == 1 or fnode == snode) {
                    r = nodeHash(p, &r);
                    while (fnode & 1 == 0 and fnode != 0) {
                        fnode >>= 1;
                        snode >>= 1;
                    }
                } else {
                    r = nodeHash(&r, p);
                }
                fnode >>= 1;
                snode >>= 1;
            }
            if (snode != 0) return error.MalformedProof;
            return r;
        }

        /// Checks that an inclusion proof ties the entry with `entry_hash`,
        /// at `index`, to `subtree`, whose hash is `subtree_hash`.
        /// draft-ietf-plants-merkle-tree-certs-09 Section 4.3.3, which is RFC
        /// 9162 Section 2.1.3.2 when `subtree` starts at zero.
        pub fn verifyInclusion(
            subtree: Subtree,
            index: u64,
            entry_hash: *const Digest,
            proof: []const u8,
            subtree_hash: *const Digest,
        ) Error!void {
            const got = try evaluateInclusion(subtree, index, entry_hash, proof);
            if (!std.mem.eql(u8, &got, subtree_hash)) return error.HashMismatch;
        }

        /// Checks that `subtree`, whose hash is `subtree_hash`, is part of the
        /// tree of `tree_size` entries whose hash is `tree_hash`.
        /// draft-ietf-plants-merkle-tree-certs-09 Section 4.4.3, which is RFC
        /// 9162 Section 2.1.4.2 when `subtree` starts at zero.
        pub fn verifyConsistency(
            subtree: Subtree,
            tree_size: u64,
            subtree_hash: *const Digest,
            tree_hash: *const Digest,
            proof: []const u8,
        ) Error!void {
            if (!subtree.isValid() or subtree.end > tree_size) return error.InvalidSubtree;
            var rest = try hashes(proof);
            if (subtree.start == subtree.end) {
                if (rest.len != 0) return error.MalformedProof;
                if (!std.mem.eql(u8, subtree_hash, &emptyHash())) return error.HashMismatch;
                return;
            }

            var fnode = subtree.start;
            var snode = subtree.end - 1;
            var tnode = tree_size - 1;
            if (snode == tnode) {
                while (fnode != snode) {
                    fnode >>= 1;
                    snode >>= 1;
                    tnode >>= 1;
                }
            } else {
                while (fnode != snode and snode & 1 == 1) {
                    fnode >>= 1;
                    snode >>= 1;
                    tnode >>= 1;
                }
            }

            // `fr` rebuilds the subtree's hash and `sr` the tree's, from the
            // same starting node.
            var fr: Digest = undefined;
            var sr: Digest = undefined;
            if (fnode == snode) {
                fr = subtree_hash.*;
                sr = subtree_hash.*;
            } else {
                if (rest.len == 0) return error.MalformedProof;
                fr = rest[0];
                sr = rest[0];
                rest = rest[1..];
            }

            for (rest) |*c| {
                if (tnode == 0) return error.MalformedProof;
                if (snode & 1 == 1 or snode == tnode) {
                    if (fnode < snode) fr = nodeHash(c, &fr);
                    sr = nodeHash(c, &sr);
                    while (snode & 1 == 0 and snode != 0) {
                        fnode >>= 1;
                        snode >>= 1;
                        tnode >>= 1;
                    }
                } else {
                    sr = nodeHash(&sr, c);
                }
                fnode >>= 1;
                snode >>= 1;
                tnode >>= 1;
            }

            if (tnode != 0) return error.MalformedProof;
            if (!std.mem.eql(u8, &fr, subtree_hash)) return error.HashMismatch;
            if (!std.mem.eql(u8, &sr, tree_hash)) return error.HashMismatch;
        }
    };
}

/// Merkle trees over SHA-256, which is what Merkle tree certificates use and
/// what RFC 9162 logs use in practice.
pub const Sha256 = Tree(std.crypto.hash.sha2.Sha256);

test "a range is a subtree when it is aligned to its size" {
    // The examples of Section 4.2.
    try testing.expect((Subtree{ .start = 4, .end = 8 }).isValid());
    try testing.expect((Subtree{ .start = 8, .end = 13 }).isValid());
    try testing.expect(!(Subtree{ .start = 5, .end = 9 }).isValid());
    try testing.expect(!(Subtree{ .start = 2, .end = 1 }).isValid());
    // Every empty range, and every range from zero.
    try testing.expect((Subtree{ .start = 7, .end = 7 }).isValid());
    try testing.expect((Subtree{ .start = 0, .end = std.math.maxInt(u64) }).isValid());
}

test "a single entry is its own subtree, proven by no hashes" {
    const h = Sha256.leafHash("entry");
    try Sha256.verifyInclusion(.{ .start = 3, .end = 4 }, 3, &h, "", &h);
    try testing.expectError(error.IndexOutsideSubtree, Sha256.verifyInclusion(.{ .start = 3, .end = 4 }, 4, &h, "", &h));
    try testing.expectError(error.InvalidSubtree, Sha256.verifyInclusion(.{ .start = 3, .end = 5 }, 3, &h, "", &h));
    try testing.expectError(error.MalformedProof, Sha256.verifyInclusion(.{ .start = 3, .end = 4 }, 3, &h, &h, &h));
    try testing.expectError(error.MalformedProof, Sha256.verifyInclusion(.{ .start = 3, .end = 4 }, 3, &h, "x", &h));
}

test "covering subtrees" {
    // Figure 10: [5, 13) is covered by [4, 8) and [8, 13).
    const pair = coveringSubtrees(5, 13);
    try testing.expectEqual(Subtree{ .start = 4, .end = 8 }, pair[0]);
    try testing.expectEqual(Subtree{ .start = 8, .end = 13 }, pair[1]);
}
