// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! Verifying LMS and HSS signatures: the Leighton-Micali hash-based
//! signatures of RFC 8554, with the parameter sets RFC 9858 and NIST SP
//! 800-208 add.
//!
//! LMS is a *stateful* hash-based signature: every signature uses up one of
//! a tree's one-time keys, and a key used twice can be forged with. That
//! makes signing a matter of storage the signer cannot get wrong, and SP
//! 800-208 requires it to happen inside a hardware cryptographic module. What
//! software needs is the other half -- checking a firmware image or a boot
//! loader that was signed somewhere else -- so this is a **verifier only**,
//! with no secret key type and no signer.
//! `docs/adr/0002-lms-verify-only.md` has the reasoning.
//!
//! ```zig
//! const pk = try lms.PublicKey.fromBytes(public_key_bytes);
//! try lms.verify(signature_bytes, firmware_image, pk);
//! ```
//!
//! An HSS public key and signature are what RFC 8554 section 6 defines and
//! what a firmware signing service hands out: a stack of 1 to 8 LMS trees,
//! each signing the public key of the one below, the last signing the
//! message. `verify` takes them as the bytes they arrive as. A bare LMS key
//! and signature, without the HSS framing, are `LmsPublicKey` and
//! `verifyLms`.
//!
//! Every parameter set RFC 8554 and RFC 9858 define is supported: SHA-256,
//! SHA-256/192, SHAKE256/256 and SHAKE256/192, trees of height 5, 10, 15, 20
//! and 25, and Winternitz parameters 1, 2, 4 and 8, in any combination of
//! tree and one-time signature that uses the same hash function for both.
//! A tree and its one-time signatures on different hashes is refused: no
//! specification defines what that would mean.
//!
//! Verification uses only public data, so nothing here needs to be
//! constant-time and nothing is.

const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const Sha256 = crypto.hash.sha2.Sha256;
const Shake256 = crypto.hash.sha3.Shake256;
const testing = std.testing;

const pq_keys = @import("pq_keys.zig");

pub const SignatureVerificationError = crypto.errors.SignatureVerificationError;

/// What can be wrong with a public key's bytes.
pub const ParseError = error{
    /// The bytes are not the length their own type codes say they must be.
    InvalidEncoding,
    /// A type code this does not know, a tree and one-time signature that
    /// use different hashes, or an HSS level count outside 1 to 8.
    UnsupportedKeyType,
};

/// The hash function a parameter set uses, and how much of it.
pub const Hash = enum {
    sha256,
    sha256_192,
    shake256_256,
    shake256_192,

    pub fn length(self: Hash) usize {
        return switch (self) {
            .sha256, .shake256_256 => 32,
            .sha256_192, .shake256_192 => 24,
        };
    }
};

/// The longest hash output: what every buffer here is sized by.
const max_n = 32;

/// An LM-OTS parameter set (RFC 8554 Table 1, RFC 9858 Table 1).
pub const LmOtsType = struct {
    code: u32,
    hash: Hash,
    /// The Winternitz parameter: bits per chain digit.
    w: u5,
    /// The number of chains.
    p: u16,
    /// The checksum's left shift.
    ls: u4,

    pub fn fromCode(code: u32) ?LmOtsType {
        if (code < 1 or code > 16) return null;
        const i = code - 1;
        const hash: Hash = @fromBackingInt(@intCast(i / 4));
        const ws = [4]u5{ 1, 2, 4, 8 };
        const n32_p = [4]u16{ 265, 133, 67, 34 };
        const n24_p = [4]u16{ 200, 101, 51, 26 };
        const n32_ls = [4]u4{ 7, 6, 4, 0 };
        const n24_ls = [4]u4{ 8, 6, 4, 0 };
        const n32 = hash.length() == 32;
        return .{
            .code = code,
            .hash = hash,
            .w = ws[i % 4],
            .p = if (n32) n32_p[i % 4] else n24_p[i % 4],
            .ls = if (n32) n32_ls[i % 4] else n24_ls[i % 4],
        };
    }

    pub fn n(self: LmOtsType) usize {
        return self.hash.length();
    }

    /// type ‖ C ‖ y[0] ‖ … ‖ y[p-1]
    pub fn signatureLength(self: LmOtsType) usize {
        return 4 + self.n() * (@as(usize, self.p) + 1);
    }
};

/// An LMS parameter set (RFC 8554 Table 2, RFC 9858 Table 2).
pub const LmsType = struct {
    code: u32,
    hash: Hash,
    /// The tree's height.
    h: u5,

    pub fn fromCode(code: u32) ?LmsType {
        if (code < 5 or code > 24) return null;
        const i = code - 5;
        const hs = [5]u5{ 5, 10, 15, 20, 25 };
        return .{ .code = code, .hash = @fromBackingInt(@intCast(i / 5)), .h = hs[i % 5] };
    }

    pub fn m(self: LmsType) usize {
        return self.hash.length();
    }
};

const d_pblc = 0x8080;
const d_mesg = 0x8181;
const d_leaf = 0x8282;
const d_intr = 0x8383;

/// One of the four hashes, truncated to its length.
const Hasher = union(enum) {
    sha256: Sha256,
    shake: Shake256,

    fn init(hash: Hash) Hasher {
        return switch (hash) {
            .sha256, .sha256_192 => .{ .sha256 = .init(.{}) },
            .shake256_256, .shake256_192 => .{ .shake = .init(.{}) },
        };
    }

    fn update(self: *Hasher, data: []const u8) void {
        switch (self.*) {
            inline else => |*h| h.update(data),
        }
    }

    fn final(self: *Hasher, out: []u8) void {
        switch (self.*) {
            .sha256 => |*h| {
                var full: [32]u8 = undefined;
                h.final(&full);
                @memcpy(out, full[0..out.len]);
            },
            .shake => |*h| h.squeeze(out),
        }
    }
};

fn u32str(x: u32) [4]u8 {
    var b: [4]u8 = undefined;
    mem.writeInt(u32, &b, x, .big);
    return b;
}

fn u16str(x: u16) [2]u8 {
    var b: [2]u8 = undefined;
    mem.writeInt(u16, &b, x, .big);
    return b;
}

/// coef (RFC 8554 section 3.1.3): the i-th w-bit digit of s, big-endian.
fn coef(s: []const u8, i: usize, w: u5) u8 {
    const per_byte = 8 / @as(usize, w);
    const byte = s[i * w / 8];
    const shift: u3 = @intCast(8 - (@as(usize, w) * (i % per_byte) + w));
    const mask: u8 = @intCast((@as(u16, 1) << @intCast(w)) - 1);
    return (byte >> shift) & mask;
}

// -- LM-OTS ------------------------------------------------------------------

/// Algorithm 4b: the one-time public key a signature implies, given Q's
/// hasher already holding `I ‖ q ‖ D_MESG ‖ C` and the message.
fn otsCandidate(
    ots: LmOtsType,
    id: *const [16]u8,
    q: u32,
    sig: []const u8,
    msg_hash: *Hasher,
    out: []u8,
) void {
    const n = ots.n();
    // Q ‖ Cksm(Q), with room for the checksum's two bytes.
    var qc: [max_n + 2]u8 = undefined;
    msg_hash.final(qc[0..n]);
    const digits = n * 8 / ots.w;
    var sum: u16 = 0;
    const max_digit: u16 = (@as(u16, 1) << @intCast(ots.w)) - 1;
    for (0..digits) |i| sum += max_digit - coef(qc[0..n], i, ots.w);
    qc[n..][0..2].* = u16str(sum << ots.ls);

    var pub_hash: Hasher = .init(ots.hash);
    pub_hash.update(id);
    pub_hash.update(&u32str(q));
    pub_hash.update(&u16str(d_pblc));
    const ys = sig[4 + n ..];
    for (0..ots.p) |i| {
        const a = coef(qc[0 .. n + 2], i, ots.w);
        var tmp: [max_n]u8 = undefined;
        @memcpy(tmp[0..n], ys[i * n ..][0..n]);
        var j: u16 = a;
        while (j < max_digit) : (j += 1) {
            var h: Hasher = .init(ots.hash);
            h.update(id);
            h.update(&u32str(q));
            h.update(&u16str(@intCast(i)));
            h.update(&[1]u8{@intCast(j)});
            h.update(tmp[0..n]);
            h.final(tmp[0..n]);
        }
        pub_hash.update(tmp[0..n]);
    }
    pub_hash.final(out);
}

// -- LMS ---------------------------------------------------------------------

/// An LMS public key: `type ‖ otstype ‖ I ‖ T[1]` (RFC 8554 section 5.3).
pub const LmsPublicKey = struct {
    lms: LmsType,
    ots: LmOtsType,
    id: [16]u8,
    root: [max_n]u8,

    pub fn encodedLength(self: LmsPublicKey) usize {
        return 24 + self.lms.m();
    }

    /// Reads a key from the front of `bytes`, which may go on.
    fn parsePrefix(bytes: []const u8) ParseError!LmsPublicKey {
        if (bytes.len < 8) return error.InvalidEncoding;
        const lms = LmsType.fromCode(mem.readInt(u32, bytes[0..4], .big)) orelse return error.UnsupportedKeyType;
        const ots = LmOtsType.fromCode(mem.readInt(u32, bytes[4..8], .big)) orelse return error.UnsupportedKeyType;
        if (lms.hash != ots.hash) return error.UnsupportedKeyType;
        const m = lms.m();
        if (bytes.len < 24 + m) return error.InvalidEncoding;
        var pk: LmsPublicKey = .{ .lms = lms, .ots = ots, .id = bytes[8..24].*, .root = @splat(0) };
        @memcpy(pk.root[0..m], bytes[24..][0..m]);
        return pk;
    }

    pub fn fromBytes(bytes: []const u8) ParseError!LmsPublicKey {
        const pk = try parsePrefix(bytes);
        if (bytes.len != pk.encodedLength()) return error.InvalidEncoding;
        return pk;
    }

    /// The key's encoding into `buf`, which must be at least
    /// `encodedLength()` long.
    pub fn toBytes(self: LmsPublicKey, buf: []u8) []u8 {
        const len = self.encodedLength();
        buf[0..4].* = u32str(self.lms.code);
        buf[4..8].* = u32str(self.ots.code);
        buf[8..24].* = self.id;
        @memcpy(buf[24..len], self.root[0..self.lms.m()]);
        return buf[0..len];
    }

    /// The length of an LMS signature under this key, which its type codes
    /// fix: q ‖ LM-OTS signature ‖ type ‖ path.
    pub fn signatureLength(self: LmsPublicKey) usize {
        return 4 + self.ots.signatureLength() + 4 + @as(usize, self.lms.h) * self.lms.m();
    }
};

/// An LMS signature checked for shape against a key, with the message still
/// to be hashed into it.
const LmsCheck = struct {
    pk: LmsPublicKey,
    sig: []const u8,
    q: u32,
    msg_hash: Hasher,

    /// Algorithm 6a, steps 1 to 2h, and the start of Q.
    fn init(sig: []const u8, pk: LmsPublicKey) SignatureVerificationError!LmsCheck {
        if (sig.len != pk.signatureLength()) return error.SignatureVerificationFailed;
        const q = mem.readInt(u32, sig[0..4], .big);
        if (mem.readInt(u32, sig[4..8], .big) != pk.ots.code) return error.SignatureVerificationFailed;
        const ots_end = 4 + pk.ots.signatureLength();
        if (mem.readInt(u32, sig[ots_end..][0..4], .big) != pk.lms.code) return error.SignatureVerificationFailed;
        if (q >= @as(u64, 1) << pk.lms.h) return error.SignatureVerificationFailed;

        var h: Hasher = .init(pk.ots.hash);
        h.update(&pk.id);
        h.update(&u32str(q));
        h.update(&u16str(d_mesg));
        h.update(sig[8..][0..pk.ots.n()]); // C
        return .{ .pk = pk, .sig = sig, .q = q, .msg_hash = h };
    }

    fn update(self: *LmsCheck, data: []const u8) void {
        self.msg_hash.update(data);
    }

    /// Algorithm 6a from step 3: the root the signature implies, compared
    /// with the key's.
    fn finish(self: *LmsCheck) SignatureVerificationError!void {
        const pk = &self.pk;
        const m = pk.lms.m();
        var kc: [max_n]u8 = undefined;
        otsCandidate(pk.ots, &pk.id, self.q, self.sig[4..][0..pk.ots.signatureLength()], &self.msg_hash, kc[0..pk.ots.n()]);

        var node_num: u32 = (@as(u32, 1) << pk.lms.h) + self.q;
        var tmp: [max_n]u8 = undefined;
        var h: Hasher = .init(pk.lms.hash);
        h.update(&pk.id);
        h.update(&u32str(node_num));
        h.update(&u16str(d_leaf));
        h.update(kc[0..pk.ots.n()]);
        h.final(tmp[0..m]);

        const path = self.sig[4 + pk.ots.signatureLength() + 4 ..];
        var i: usize = 0;
        while (node_num > 1) : (i += 1) {
            const sibling = path[i * m ..][0..m];
            var hi: Hasher = .init(pk.lms.hash);
            hi.update(&pk.id);
            hi.update(&u32str(node_num / 2));
            hi.update(&u16str(d_intr));
            if (node_num & 1 == 1) {
                hi.update(sibling);
                hi.update(tmp[0..m]);
            } else {
                hi.update(tmp[0..m]);
                hi.update(sibling);
            }
            hi.final(tmp[0..m]);
            node_num /= 2;
        }
        if (!mem.eql(u8, tmp[0..m], pk.root[0..m])) return error.SignatureVerificationFailed;
    }
};

/// Verifies a bare LMS signature (RFC 8554 section 5.4.2).
pub fn verifyLms(sig: []const u8, msg: []const u8, pk: LmsPublicKey) SignatureVerificationError!void {
    var check: LmsCheck = try .init(sig, pk);
    check.update(msg);
    return check.finish();
}

// -- HSS ---------------------------------------------------------------------

/// The most levels an HSS key may have.
pub const max_levels = 8;

/// An HSS public key: `L ‖ pub[0]` (RFC 8554 section 6.1).
pub const PublicKey = struct {
    levels: u32,
    top: LmsPublicKey,

    pub fn encodedLength(self: PublicKey) usize {
        return 4 + self.top.encodedLength();
    }

    pub fn fromBytes(bytes: []const u8) ParseError!PublicKey {
        if (bytes.len < 4) return error.InvalidEncoding;
        const levels = mem.readInt(u32, bytes[0..4], .big);
        if (levels < 1 or levels > max_levels) return error.UnsupportedKeyType;
        return .{ .levels = levels, .top = try LmsPublicKey.fromBytes(bytes[4..]) };
    }

    pub fn toBytes(self: PublicKey, buf: []u8) []u8 {
        buf[0..4].* = u32str(self.levels);
        return buf[0 .. 4 + self.top.toBytes(buf[4..]).len];
    }

    /// SubjectPublicKeyInfo, as RFC 9802 has it; `pq_keys.hss` is the same
    /// with the buffer lengths.
    pub fn fromDer(bytes: []const u8) pq_keys.ParseError!PublicKey {
        return pq_keys.hss.publicKeyFromDer(bytes);
    }

    pub fn fromPem(der_buf: []u8, text: []const u8) pq_keys.PemError!PublicKey {
        return pq_keys.hss.publicKeyFromPem(der_buf, text);
    }

    pub fn writeDer(self: PublicKey, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        return pq_keys.hss.writePublicKeyDer(writer, self);
    }

    pub fn writePem(self: PublicKey, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        return pq_keys.hss.writePublicKeyPem(writer, self);
    }
};

/// The longest HSS public key: the encoding of any `PublicKey` fits.
pub const max_public_key_length = 4 + 24 + max_n;

/// Verifies an HSS signature over a message streamed through `update`.
///
/// `init` checks every level above the last -- each LMS public key signed
/// by the one above -- so a signature whose chain is broken is refused
/// before any of the message is read. The signature must outlive the
/// verifier.
pub const Verifier = struct {
    last: LmsCheck,

    pub fn init(sig: []const u8, pk: PublicKey) SignatureVerificationError!Verifier {
        if (sig.len < 4) return error.SignatureVerificationFailed;
        const nspk = mem.readInt(u32, sig[0..4], .big);
        // Nspk is one less than the key's levels; compared that way round
        // because Nspk comes off the wire and adding to it can overflow.
        if (nspk != pk.levels - 1) return error.SignatureVerificationFailed;

        var key = pk.top;
        var rest = sig[4..];
        for (0..nspk) |_| {
            const sig_len = key.signatureLength();
            if (rest.len < sig_len) return error.SignatureVerificationFailed;
            const lms_sig = rest[0..sig_len];
            const next = LmsPublicKey.parsePrefix(rest[sig_len..]) catch
                return error.SignatureVerificationFailed;
            const next_bytes = rest[sig_len..][0..next.encodedLength()];
            try verifyLms(lms_sig, next_bytes, key);
            key = next;
            rest = rest[sig_len + next_bytes.len ..];
        }
        return .{ .last = try .init(rest, key) };
    }

    pub fn update(self: *Verifier, data: []const u8) void {
        self.last.update(data);
    }

    pub fn verify(self: *Verifier) SignatureVerificationError!void {
        return self.last.finish();
    }
};

/// Verifies an HSS signature (RFC 8554 section 6.3).
pub fn verify(sig: []const u8, msg: []const u8, pk: PublicKey) SignatureVerificationError!void {
    var v: Verifier = try .init(sig, pk);
    v.update(msg);
    return v.verify();
}

// -- tests -------------------------------------------------------------------
//
// The RFCs' test cases and NIST's ACVP vectors are in `tests/lms.zig`.

test "every type code maps to its table row" {
    const w1 = LmOtsType.fromCode(1).?;
    try testing.expectEqual(@as(u16, 265), w1.p);
    try testing.expectEqual(Hash.sha256, w1.hash);
    const shake24_w8 = LmOtsType.fromCode(16).?;
    try testing.expectEqual(Hash.shake256_192, shake24_w8.hash);
    try testing.expectEqual(@as(u16, 26), shake24_w8.p);
    try testing.expectEqual(@as(u5, 8), shake24_w8.w);
    try testing.expectEqual(@as(?LmOtsType, null), LmOtsType.fromCode(0));
    try testing.expectEqual(@as(?LmOtsType, null), LmOtsType.fromCode(17));

    const h25 = LmsType.fromCode(24).?;
    try testing.expectEqual(Hash.shake256_192, h25.hash);
    try testing.expectEqual(@as(u5, 25), h25.h);
    try testing.expectEqual(@as(?LmsType, null), LmsType.fromCode(4));
    try testing.expectEqual(@as(?LmsType, null), LmsType.fromCode(25));
}

test "the checksum shift fills sixteen bits exactly" {
    // RFC 8554 section 4.1: u = ceil(8n/w), v = ceil((floor(lg((2^w-1)u))+1)/w),
    // p = u + v, and ls = 16 - v*w.
    for (1..17) |code| {
        const t = LmOtsType.fromCode(@intCast(code)).?;
        const u = (8 * t.n() + t.w - 1) / t.w;
        const max_sum = ((@as(usize, 1) << t.w) - 1) * u;
        const bits = std.math.log2_int(usize, max_sum) + 1;
        const v = (bits + t.w - 1) / t.w;
        try testing.expectEqual(@as(usize, t.p), u + v);
        try testing.expectEqual(@as(usize, t.ls), 16 - v * t.w);
    }
}

test "coef" {
    const s = [_]u8{ 0x12, 0x34 };
    try testing.expectEqual(@as(u8, 0x1), coef(&s, 0, 4));
    try testing.expectEqual(@as(u8, 0x4), coef(&s, 3, 4));
    try testing.expectEqual(@as(u8, 0x34), coef(&s, 1, 8));
    try testing.expectEqual(@as(u8, 0), coef(&s, 0, 1));
    try testing.expectEqual(@as(u8, 1), coef(&s, 3, 1));
    try testing.expectEqual(@as(u8, 0b00), coef(&s, 0, 2));
    try testing.expectEqual(@as(u8, 0b01), coef(&s, 1, 2));
}

test "keys whose tree and one-time signatures disagree on the hash are refused" {
    var bytes: [4 + 24 + 32]u8 = @splat(0);
    bytes[0..4].* = u32str(1);
    bytes[4..8].* = u32str(5); // LMS_SHA256_M32_H5
    bytes[8..12].* = u32str(9); // LMOTS_SHAKE_N32_W1
    try testing.expectError(error.UnsupportedKeyType, PublicKey.fromBytes(&bytes));
    bytes[8..12].* = u32str(4); // LMOTS_SHA256_N32_W8
    _ = try PublicKey.fromBytes(&bytes);
    try testing.expectError(error.InvalidEncoding, PublicKey.fromBytes(bytes[0 .. bytes.len - 1]));
    bytes[0..4].* = u32str(9);
    try testing.expectError(error.UnsupportedKeyType, PublicKey.fromBytes(&bytes));
}
