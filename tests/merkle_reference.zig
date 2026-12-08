// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! A Merkle tree written straight from the definitions, to produce the proofs
//! `src/merkle.zig` checks.
//!
//! The library is only the relying party's half: it never builds a tree. The
//! draft's accumulated test vectors are hashes of proofs, not proofs, so
//! testing against them needs something that makes proofs -- this, kept as
//! close to the draft's recursive definitions as possible so that it is
//! obviously right, and itself checked against the accumulated hashes before
//! anything is checked against it.
//!
//! Over the draft's test tree: entry `i` is the single byte `i`, for trees of
//! up to `max_size` entries.

const std = @import("std");
const merkle = @import("std_crypto_ext").merkle;
const T = merkle.Sha256;
pub const Digest = T.Digest;

pub const max_size = 131;

/// The largest power of two smaller than `n`, for `n` above 1.
fn split(n: u64) u64 {
    return @as(u64, 1) << @intCast(63 - @clz(n - 1));
}

pub const Proof = struct {
    hashes: [32]Digest = undefined,
    len: usize = 0,

    fn append(p: *Proof, h: Digest) void {
        p.hashes[p.len] = h;
        p.len += 1;
    }

    pub fn bytes(p: *const Proof) []const u8 {
        return std.mem.sliceAsBytes(p.hashes[0..p.len]);
    }
};

/// MTH(D[start:end]), remembered, since every proof below asks for the same
/// few hundred of them over and over.
pub const Reference = struct {
    memo: [max_size + 1][max_size + 1]?Digest = @splat(@splat(null)),

    pub fn mth(r: *Reference, start: u64, end: u64) Digest {
        if (r.memo[start][end]) |h| return h;
        const n = end - start;
        const h = switch (n) {
            0 => T.emptyHash(),
            1 => T.leafHash(&.{@intCast(start)}),
            else => blk: {
                const k = split(n);
                const left = r.mth(start, start + k);
                const right = r.mth(start + k, end);
                break :blk T.nodeHash(&left, &right);
            },
        };
        r.memo[start][end] = h;
        return h;
    }

    /// PATH(m, D[start:end]), RFC 9162 Section 2.1.3.1, in the order the
    /// recursion appends: deepest first.
    fn path(r: *Reference, out: *Proof, m: u64, start: u64, end: u64) void {
        const n = end - start;
        if (n <= 1) return;
        const k = split(n);
        if (m < k) {
            r.path(out, m, start, start + k);
            out.append(r.mth(start + k, end));
        } else {
            r.path(out, m - k, start + k, end);
            out.append(r.mth(start, start + k));
        }
    }

    /// A subtree inclusion proof, draft Section 4.3.
    pub fn inclusion(r: *Reference, start: u64, end: u64, index: u64) Proof {
        var p: Proof = .{};
        r.path(&p, index - start, start, end);
        return p;
    }

    /// SUBTREE_SUBPROOF(start, end, D[base:base+n], b), draft Section 4.4.1.
    fn subproof(r: *Reference, out: *Proof, start: u64, end: u64, base: u64, n: u64, b: bool) void {
        if (start == 0 and end == n) {
            if (!b) out.append(r.mth(base, base + n));
            return;
        }
        const k = split(n);
        if (end <= k) {
            r.subproof(out, start, end, base, k, b);
            out.append(r.mth(base + k, base + n));
        } else if (k <= start) {
            r.subproof(out, start - k, end - k, base + k, n - k, b);
            out.append(r.mth(base, base + k));
        } else {
            r.subproof(out, 0, end - k, base + k, n - k, false);
            out.append(r.mth(base, base + k));
        }
    }

    /// A subtree consistency proof, draft Section 4.4.1.
    pub fn consistency(r: *Reference, start: u64, end: u64, n: u64) Proof {
        var p: Proof = .{};
        if (start != end) r.subproof(&p, start, end, 0, n, true);
        return p;
    }
};
