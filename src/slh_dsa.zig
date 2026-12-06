// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! SLH-DSA, the stateless hash-based signature of FIPS 205, in all twelve of
//! its parameter sets, and HashSLH-DSA, its pre-hash form.
//!
//! SLH-DSA rests on nothing but the hash function under it: no lattice, no
//! number theory, nothing a cryptanalytic surprise could undermine short of
//! breaking SHA-2 or SHAKE. That is why it is the conservative post-quantum
//! choice, and why it is slow and its signatures large. The parameter sets
//! trade one against the other: an `s` set has a signature about half the
//! size of the matching `f` set's and takes roughly ten to twenty times as
//! long to sign. Verification is fast for both.
//!
//! ```zig
//! const Slh = std_crypto_ext.slh_dsa.SLHDSA_SHAKE_128f;
//!
//! const kp: Slh.KeyPair = .generate(io);
//! const sig = try kp.signWithContext(message, null, "my protocol v1");
//! try sig.verifyWithContext(message, kp.public_key, "my protocol v1");
//! ```
//!
//! **Pure SLH-DSA signs a slice, not a stream.** It derives its randomizer
//! from the message and then hashes the message again under it, so a
//! streaming signer would have to hold the whole message anyway. Verification
//! does stream: `Signature.verifier` returns a `Verifier` to `update` with
//! the message in parts. A message too large to hold is what HashSLH-DSA is
//! for: `HashSLHDSA(Params, Hash)` signs a digest of it and streams on both
//! sides. `docs/adr/0004-slh-dsa-one-shot-signer.md` has the reasoning.
//!
//! Signing is hedged when given `n` bytes of fresh randomness as `noise` and
//! deterministic when given null, in which case FIPS 205 uses the public
//! seed in their place.
//!
//! **This is a plain implementation of the specification.** It computes one
//! hash at a time, with no multi-lane hashing, so it is several times slower
//! than an implementation that runs four or eight SHA-256 or Keccak lanes at
//! once. The secret key only ever flows into the hash functions, and every
//! branch and every address depends on the message digest, which the
//! signature reveals anyway, so it is constant-time wherever the hash
//! functions are.

const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const sha2 = crypto.hash.sha2;
const sha3 = crypto.hash.sha3;
const testing = std.testing;

const pq_keys = @import("pq_keys.zig");
const preHashDigest = @import("prehash.zig").preHashDigest;

const ContextTooLongError = crypto.errors.ContextTooLongError;
const SignatureVerificationError = crypto.errors.SignatureVerificationError;

/// Which family instantiates the hash functions.
pub const Family = enum { sha2, shake };

/// One parameter set of FIPS 205's Table 2. `lg_w` is 4 in every one.
pub const Params = struct {
    name: []const u8,
    family: Family,
    n: usize,
    h: usize,
    d: usize,
    a: usize,
    k: usize,
    m: usize,
    /// The last arc of the parameter set's OID under 2.16.840.1.101.3.4.3,
    /// for RFC 9909's key encodings.
    oid_arc: u8,
};

pub const SLHDSA_SHA2_128s = SlhDsa(.{ .name = "SLH-DSA-SHA2-128s", .family = .sha2, .n = 16, .h = 63, .d = 7, .a = 12, .k = 14, .m = 30, .oid_arc = 20 });
pub const SLHDSA_SHAKE_128s = SlhDsa(.{ .name = "SLH-DSA-SHAKE-128s", .family = .shake, .n = 16, .h = 63, .d = 7, .a = 12, .k = 14, .m = 30, .oid_arc = 26 });
pub const SLHDSA_SHA2_128f = SlhDsa(.{ .name = "SLH-DSA-SHA2-128f", .family = .sha2, .n = 16, .h = 66, .d = 22, .a = 6, .k = 33, .m = 34, .oid_arc = 21 });
pub const SLHDSA_SHAKE_128f = SlhDsa(.{ .name = "SLH-DSA-SHAKE-128f", .family = .shake, .n = 16, .h = 66, .d = 22, .a = 6, .k = 33, .m = 34, .oid_arc = 27 });
pub const SLHDSA_SHA2_192s = SlhDsa(.{ .name = "SLH-DSA-SHA2-192s", .family = .sha2, .n = 24, .h = 63, .d = 7, .a = 14, .k = 17, .m = 39, .oid_arc = 22 });
pub const SLHDSA_SHAKE_192s = SlhDsa(.{ .name = "SLH-DSA-SHAKE-192s", .family = .shake, .n = 24, .h = 63, .d = 7, .a = 14, .k = 17, .m = 39, .oid_arc = 28 });
pub const SLHDSA_SHA2_192f = SlhDsa(.{ .name = "SLH-DSA-SHA2-192f", .family = .sha2, .n = 24, .h = 66, .d = 22, .a = 8, .k = 33, .m = 42, .oid_arc = 23 });
pub const SLHDSA_SHAKE_192f = SlhDsa(.{ .name = "SLH-DSA-SHAKE-192f", .family = .shake, .n = 24, .h = 66, .d = 22, .a = 8, .k = 33, .m = 42, .oid_arc = 29 });
pub const SLHDSA_SHA2_256s = SlhDsa(.{ .name = "SLH-DSA-SHA2-256s", .family = .sha2, .n = 32, .h = 64, .d = 8, .a = 14, .k = 22, .m = 47, .oid_arc = 24 });
pub const SLHDSA_SHAKE_256s = SlhDsa(.{ .name = "SLH-DSA-SHAKE-256s", .family = .shake, .n = 32, .h = 64, .d = 8, .a = 14, .k = 22, .m = 47, .oid_arc = 30 });
pub const SLHDSA_SHA2_256f = SlhDsa(.{ .name = "SLH-DSA-SHA2-256f", .family = .sha2, .n = 32, .h = 68, .d = 17, .a = 9, .k = 35, .m = 49, .oid_arc = 25 });
pub const SLHDSA_SHAKE_256f = SlhDsa(.{ .name = "SLH-DSA-SHAKE-256f", .family = .shake, .n = 32, .h = 68, .d = 17, .a = 9, .k = 35, .m = 49, .oid_arc = 31 });

/// Every parameter set, for code that has to walk them.
pub const all = .{
    SLHDSA_SHA2_128s, SLHDSA_SHAKE_128s, SLHDSA_SHA2_128f, SLHDSA_SHAKE_128f,
    SLHDSA_SHA2_192s, SLHDSA_SHAKE_192s, SLHDSA_SHA2_192f, SLHDSA_SHAKE_192f,
    SLHDSA_SHA2_256s, SLHDSA_SHAKE_256s, SLHDSA_SHA2_256f, SLHDSA_SHAKE_256f,
};

// -- addresses ---------------------------------------------------------------

/// ADRS (FIPS 205, section 4.2): 32 bytes saying where in the hypertree a
/// hash is being computed, so that no two calls hash the same input.
const Adrs = struct {
    bytes: [32]u8 = @splat(0),

    const wots_hash = 0;
    const wots_pk = 1;
    const tree = 2;
    const fors_tree = 3;
    const fors_roots = 4;
    const wots_prf = 5;
    const fors_prf = 6;

    fn setLayer(self: *Adrs, l: u32) void {
        mem.writeInt(u32, self.bytes[0..4], l, .big);
    }

    /// The tree address is 12 bytes; no parameter set needs more than 64
    /// bits of it, so the top four stay zero.
    fn setTree(self: *Adrs, t: u64) void {
        @memset(self.bytes[4..8], 0);
        mem.writeInt(u64, self.bytes[8..16], t, .big);
    }

    fn setTypeAndClear(self: *Adrs, y: u32) void {
        mem.writeInt(u32, self.bytes[16..20], y, .big);
        @memset(self.bytes[20..32], 0);
    }

    fn setKeyPair(self: *Adrs, i: u32) void {
        mem.writeInt(u32, self.bytes[20..24], i, .big);
    }

    fn keyPair(self: Adrs) u32 {
        return mem.readInt(u32, self.bytes[20..24], .big);
    }

    /// The chain address and the tree height share a word.
    fn setChain(self: *Adrs, i: u32) void {
        mem.writeInt(u32, self.bytes[24..28], i, .big);
    }

    fn setTreeHeight(self: *Adrs, i: u32) void {
        self.setChain(i);
    }

    /// So do the hash address and the tree index.
    fn setHash(self: *Adrs, i: u32) void {
        mem.writeInt(u32, self.bytes[28..32], i, .big);
    }

    fn setTreeIndex(self: *Adrs, i: u32) void {
        self.setHash(i);
    }

    fn treeIndex(self: Adrs) u32 {
        return mem.readInt(u32, self.bytes[28..32], .big);
    }

    /// ADRSc (section 11.2): the 22-byte form the SHA2 parameter sets hash.
    fn compressed(self: *const Adrs) [22]u8 {
        return .{self.bytes[3]} ++ self.bytes[8..16].* ++ .{self.bytes[19]} ++ self.bytes[20..32].*;
    }
};

/// base_2b (Algorithm 4): `out.len` values of `b` bits each, big-endian,
/// from the front of `x`.
fn base2b(x: []const u8, comptime b: usize, out: []u32) void {
    var in: usize = 0;
    var bits: usize = 0;
    var total: u64 = 0;
    for (out) |*o| {
        while (bits < b) {
            total = (total << 8) | x[in];
            in += 1;
            bits += 8;
        }
        bits -= b;
        o.* = @intCast((total >> @intCast(bits)) & ((1 << b) - 1));
        total &= (@as(u64, 1) << @intCast(bits)) - 1;
    }
}

/// toInt over at most eight bytes.
fn toInt(x: []const u8) u64 {
    var v: u64 = 0;
    for (x) |b| v = (v << 8) | b;
    return v;
}

// -- the scheme --------------------------------------------------------------

pub fn SlhDsa(comptime p: Params) type {
    const n = p.n;
    const hp = p.h / p.d; // h′, the height of one XMSS tree
    const w = 16;
    const len1 = 2 * n;
    const len2 = 3;
    const len = len1 + len2;
    const sig_length = (1 + p.k * (1 + p.a) + p.h + p.d * len) * n;
    const md_bytes = (p.k * p.a + 7) / 8;
    const tree_bits = p.h - hp;
    const tree_bytes = (tree_bits + 7) / 8;
    const leaf_bytes = (hp + 7) / 8;
    comptime std.debug.assert(md_bytes + tree_bytes + leaf_bytes == p.m);

    // The hashes. For SHA2 everything starts with PK.seed padded to a whole
    // block, so that block's state is computed once per key and copied.
    const Small = sha2.Sha256;
    const Big = if (n == 16) sha2.Sha256 else sha2.Sha512;

    return struct {
        const Self = @This();

        /// RFC 9909's DER and PEM encodings of this parameter set's keys,
        /// with their buffer lengths, under the pure SLH-DSA OID.
        pub const Keys = pq_keys.SlhKeys(Self, p.oid_arc);

        pub const params = p;
        pub const name = p.name;
        /// The length of the security parameter: of every hash output, of
        /// each half of a key, and of `noise`.
        pub const n_length = n;
        pub const noise_length = n;
        /// SK.seed ‖ SK.prf ‖ PK.seed, which key generation starts from.
        pub const seed_length = 3 * n;

        pub const PublicKey = struct {
            pub const encoded_length = 2 * n;

            seed: [n]u8,
            root: [n]u8,

            pub fn toBytes(self: PublicKey) [encoded_length]u8 {
                return self.seed ++ self.root;
            }

            pub fn fromBytes(bytes: [encoded_length]u8) PublicKey {
                return .{ .seed = bytes[0..n].*, .root = bytes[n..].* };
            }

            /// SubjectPublicKeyInfo under this parameter set's pure SLH-DSA
            /// OID, as RFC 9909 has it. `pq_keys` has the same for the
            /// HashSLH-DSA OIDs.
            pub fn fromDer(bytes: []const u8) pq_keys.ParseError!PublicKey {
                return Keys.publicKeyFromDer(bytes);
            }

            pub fn fromPem(der_buf: []u8, text: []const u8) pq_keys.PemError!PublicKey {
                return Keys.publicKeyFromPem(der_buf, text);
            }

            pub fn writeDer(self: PublicKey, writer: *std.Io.Writer) std.Io.Writer.Error!void {
                return Keys.writePublicKeyDer(writer, self);
            }

            pub fn writePem(self: PublicKey, writer: *std.Io.Writer) std.Io.Writer.Error!void {
                return Keys.writePublicKeyPem(writer, self);
            }
        };

        pub const SecretKey = struct {
            pub const encoded_length = 4 * n;

            seed: [n]u8,
            prf: [n]u8,
            pk_seed: [n]u8,
            pk_root: [n]u8,

            pub fn toBytes(self: SecretKey) [encoded_length]u8 {
                return self.seed ++ self.prf ++ self.pk_seed ++ self.pk_root;
            }

            /// The bytes as FIPS 205 lays them out. `PK.root` is taken on
            /// trust: checking it means recomputing the top tree, which is
            /// most of the cost of key generation.
            pub fn fromBytes(bytes: [encoded_length]u8) SecretKey {
                return .{
                    .seed = bytes[0..n].*,
                    .prf = bytes[n .. 2 * n].*,
                    .pk_seed = bytes[2 * n .. 3 * n].*,
                    .pk_root = bytes[3 * n ..].*,
                };
            }

            pub fn publicKey(self: SecretKey) PublicKey {
                return .{ .seed = self.pk_seed, .root = self.pk_root };
            }

            /// PKCS#8 under this parameter set's pure SLH-DSA OID, as RFC
            /// 9909 has it.
            pub fn fromDer(bytes: []const u8) pq_keys.ParseError!SecretKey {
                return Keys.privateKeyFromDer(bytes);
            }

            pub fn fromPem(der_buf: []u8, text: []const u8) pq_keys.PemError!SecretKey {
                return Keys.privateKeyFromPem(der_buf, text);
            }

            pub fn writeDer(self: SecretKey, writer: *std.Io.Writer) std.Io.Writer.Error!void {
                return Keys.writePrivateKeyDer(writer, self);
            }

            pub fn writePem(self: SecretKey, writer: *std.Io.Writer) std.Io.Writer.Error!void {
                return Keys.writePrivateKeyPem(writer, self);
            }
        };

        pub const KeyPair = struct {
            public_key: PublicKey,
            secret_key: SecretKey,

            pub fn generate(io: std.Io) KeyPair {
                var seed: [seed_length]u8 = undefined;
                io.random(&seed);
                defer crypto.secureZero(u8, &seed);
                return generateDeterministic(seed);
            }

            /// slh_keygen_internal (Algorithm 18), from SK.seed ‖ SK.prf ‖
            /// PK.seed.
            pub fn generateDeterministic(seed: [seed_length]u8) KeyPair {
                var sk: SecretKey = .{
                    .seed = seed[0..n].*,
                    .prf = seed[n .. 2 * n].*,
                    .pk_seed = seed[2 * n ..].*,
                    .pk_root = undefined,
                };
                const ctx: Ctx = .init(&sk.pk_seed, &sk.seed);
                var adrs: Adrs = .{};
                adrs.setLayer(p.d - 1);
                sk.pk_root = ctx.xmssNode(0, hp, &adrs);
                return .{ .public_key = sk.publicKey(), .secret_key = sk };
            }

            pub fn sign(self: KeyPair, msg: []const u8, noise: ?[noise_length]u8) Signature {
                return signWithContextInner(&self.secret_key, msg, noise, "");
            }

            pub fn signWithContext(
                self: KeyPair,
                msg: []const u8,
                noise: ?[noise_length]u8,
                context: []const u8,
            ) ContextTooLongError!Signature {
                if (context.len > 255) return error.ContextTooLong;
                return signWithContextInner(&self.secret_key, msg, noise, context);
            }
        };

        pub const Signature = struct {
            pub const encoded_length = sig_length;

            bytes: [sig_length]u8,

            pub fn toBytes(self: Signature) [encoded_length]u8 {
                return self.bytes;
            }

            /// Any bytes of the right length are a signature to check;
            /// whether they are a valid one is `verify`'s to say.
            pub fn fromBytes(bytes: [encoded_length]u8) Signature {
                return .{ .bytes = bytes };
            }

            pub fn verify(self: *const Signature, msg: []const u8, public_key: PublicKey) SignatureVerificationError!void {
                return self.verifyWithContext(msg, public_key, "");
            }

            /// A context longer than 255 bytes cannot have been signed, so it
            /// fails verification.
            pub fn verifyWithContext(
                self: *const Signature,
                msg: []const u8,
                public_key: PublicKey,
                context: []const u8,
            ) SignatureVerificationError!void {
                var v = self.verifierWithContext(public_key, context) catch
                    return error.SignatureVerificationFailed;
                v.update(msg);
                return v.verify();
            }

            pub fn verifier(self: *const Signature, public_key: PublicKey) Verifier {
                return Verifier.initPrefix(self, public_key, &.{ 0, 0 }, "", "");
            }

            pub fn verifierWithContext(
                self: *const Signature,
                public_key: PublicKey,
                context: []const u8,
            ) ContextTooLongError!Verifier {
                if (context.len > 255) return error.ContextTooLong;
                return Verifier.initPrefix(self, public_key, &.{ 0, @intCast(context.len) }, context, "");
            }
        };

        /// Verifies a signature over a message streamed through `update`.
        /// The signature must outlive it.
        pub const Verifier = struct {
            signature: *const Signature,
            public_key: PublicKey,
            h: MsgHash,

            /// `pre` and `ctx` and `oid` are what goes in front of the
            /// message: M′ = pre ‖ ctx ‖ oid ‖ M.
            fn initPrefix(
                signature: *const Signature,
                public_key: PublicKey,
                pre: *const [2]u8,
                ctx: []const u8,
                oid: []const u8,
            ) Verifier {
                var h: MsgHash = .init(signature.bytes[0..n], &public_key.seed, &public_key.root);
                h.update(pre);
                h.update(ctx);
                h.update(oid);
                return .{ .signature = signature, .public_key = public_key, .h = h };
            }

            pub fn update(self: *Verifier, data: []const u8) void {
                self.h.update(data);
            }

            /// slh_verify_internal (Algorithm 20), from the digest on.
            pub fn verify(self: *Verifier) SignatureVerificationError!void {
                var digest: [p.m]u8 = undefined;
                self.h.final(&digest);
                const sig = &self.signature.bytes;
                const ctx: Ctx = .init(&self.public_key.seed, null);

                const split = splitDigest(&digest);
                var adrs: Adrs = .{};
                adrs.setTree(split.tree);
                adrs.setTypeAndClear(Adrs.fors_tree);
                adrs.setKeyPair(split.leaf);
                const fors_sig = sig[n..][0 .. p.k * (1 + p.a) * n];
                const pk_fors = ctx.forsPkFromSig(fors_sig, split.md, &adrs);
                const ht_sig = sig[n + fors_sig.len ..];
                const root = ctx.htRoot(&pk_fors, ht_sig, split.tree, split.leaf);
                if (!mem.eql(u8, &root, &self.public_key.root)) return error.SignatureVerificationFailed;
            }
        };

        // -- signing -------------------------------------------------------

        /// slh_sign_internal (Algorithm 19), with the message M′ given in
        /// parts, which is how `M′ = 0 ‖ |ctx| ‖ ctx ‖ M` and the pre-hash
        /// form are signed without assembling M′.
        fn signParts(sk: *const SecretKey, parts: []const []const u8, noise: ?[n]u8) Signature {
            var sig: Signature = undefined;
            const opt_rand = noise orelse sk.pk_seed;

            // R = PRF_msg(SK.prf, opt_rand, M′).
            const r = sig.bytes[0..n];
            prfMsg(&sk.prf, &opt_rand, parts, r);

            var h: MsgHash = .init(r, &sk.pk_seed, &sk.pk_root);
            for (parts) |part| h.update(part);
            var digest: [p.m]u8 = undefined;
            h.final(&digest);
            const split = splitDigest(&digest);

            const ctx: Ctx = .init(&sk.pk_seed, &sk.seed);
            var adrs: Adrs = .{};
            adrs.setTree(split.tree);
            adrs.setTypeAndClear(Adrs.fors_tree);
            adrs.setKeyPair(split.leaf);
            const fors_sig = sig.bytes[n..][0 .. p.k * (1 + p.a) * n];
            ctx.forsSign(split.md, &adrs, fors_sig);
            const pk_fors = ctx.forsPkFromSig(fors_sig, split.md, &adrs);
            ctx.htSign(&pk_fors, split.tree, split.leaf, sig.bytes[n + fors_sig.len ..]);
            return sig;
        }

        /// SLH-DSA's own entry points, without the M′ wrapping: the
        /// "internal" interface FIPS 205 defines for testing and for
        /// protocols that build M′ themselves. Prefer `KeyPair.sign` and
        /// `Signature.verify`.
        pub fn signInternal(msg: []const u8, sk: *const SecretKey, noise: ?[noise_length]u8) Signature {
            return signParts(sk, &.{msg}, noise);
        }

        pub fn verifyInternal(sig: *const Signature, msg: []const u8, public_key: PublicKey) SignatureVerificationError!void {
            var v: Verifier = .{
                .signature = sig,
                .public_key = public_key,
                .h = .init(sig.bytes[0..n], &public_key.seed, &public_key.root),
            };
            v.update(msg);
            return v.verify();
        }

        // Pure signing: M′ = 0 ‖ |ctx| ‖ ctx ‖ M, in parts.
        fn signWithContextInner(sk: *const SecretKey, msg: []const u8, noise: ?[n]u8, context: []const u8) Signature {
            const pre = [2]u8{ 0, @intCast(context.len) };
            return signParts(sk, &.{ &pre, context, msg }, noise);
        }

        const Split = struct { md: *const [md_bytes]u8, tree: u64, leaf: u32 };

        /// Lines 7 to 10 of Algorithm 19: the FORS message, and which tree
        /// and which leaf of it sign.
        fn splitDigest(digest: *const [p.m]u8) Split {
            const tree = toInt(digest[md_bytes..][0..tree_bytes]);
            const leaf = toInt(digest[md_bytes + tree_bytes ..][0..leaf_bytes]);
            return .{
                .md = digest[0..md_bytes],
                .tree = if (tree_bits == 64) tree else tree & ((@as(u64, 1) << @intCast(tree_bits)) - 1),
                .leaf = @intCast(leaf & ((@as(u64, 1) << @intCast(hp)) - 1)),
            };
        }

        // -- the message hashes -------------------------------------------

        /// PRF_msg(SK.prf, opt_rand, M), over M in parts.
        fn prfMsg(prf: *const [n]u8, opt_rand: *const [n]u8, parts: []const []const u8, out: *[n]u8) void {
            switch (p.family) {
                .shake => {
                    var h: sha3.Shake256 = .init(.{});
                    h.update(prf);
                    h.update(opt_rand);
                    for (parts) |part| h.update(part);
                    h.squeeze(out);
                },
                .sha2 => {
                    const Hmac = crypto.auth.hmac.Hmac(Big);
                    var mac: Hmac = .init(prf);
                    mac.update(opt_rand);
                    for (parts) |part| mac.update(part);
                    var full: [Hmac.mac_length]u8 = undefined;
                    mac.final(&full);
                    out.* = full[0..n].*;
                },
            }
        }

        /// H_msg(R, PK.seed, PK.root, M), streaming M.
        const MsgHash = struct {
            r: [n]u8,
            pk_seed: [n]u8,
            inner: switch (p.family) {
                .shake => sha3.Shake256,
                .sha2 => Big,
            },

            fn init(r: *const [n]u8, pk_seed: *const [n]u8, pk_root: *const [n]u8) MsgHash {
                var inner: @FieldType(MsgHash, "inner") = .init(.{});
                inner.update(r);
                inner.update(pk_seed);
                inner.update(pk_root);
                return .{ .r = r.*, .pk_seed = pk_seed.*, .inner = inner };
            }

            fn update(self: *MsgHash, data: []const u8) void {
                self.inner.update(data);
            }

            fn final(self: *MsgHash, out: *[p.m]u8) void {
                switch (p.family) {
                    .shake => self.inner.squeeze(out),
                    .sha2 => {
                        // MGF1-SHA-x(R ‖ PK.seed ‖ SHA-x(R ‖ PK.seed ‖ PK.root ‖ M), m)
                        var inner_digest: [Big.digest_length]u8 = undefined;
                        self.inner.final(&inner_digest);
                        var counter: u32 = 0;
                        var off: usize = 0;
                        while (off < p.m) : (counter += 1) {
                            var h: Big = .init(.{});
                            h.update(&self.r);
                            h.update(&self.pk_seed);
                            h.update(&inner_digest);
                            var c: [4]u8 = undefined;
                            mem.writeInt(u32, &c, counter, .big);
                            h.update(&c);
                            var block: [Big.digest_length]u8 = undefined;
                            h.final(&block);
                            const take = @min(block.len, p.m - off);
                            @memcpy(out[off..][0..take], block[0..take]);
                            off += take;
                        }
                    },
                }
            }
        };

        // -- the tweakable hashes and the trees ----------------------------

        /// PK.seed, SK.seed when signing, and the hash states PK.seed sets
        /// up, for F, H, T_l and PRF.
        const Ctx = struct {
            pk_seed: *const [n]u8,
            sk_seed: ?*const [n]u8,
            /// For SHA2, the states after PK.seed ‖ toByte(0, 64 − n) and
            /// PK.seed ‖ toByte(0, 128 − n): one whole block each.
            small: Small,
            big: Big,

            fn init(pk_seed: *const [n]u8, sk_seed: ?*const [n]u8) Ctx {
                var small: Small = .init(.{});
                var big: Big = .init(.{});
                if (p.family == .sha2) {
                    const zeros: [128]u8 = @splat(0);
                    small.update(pk_seed);
                    small.update(zeros[0 .. Small.block_length - n]);
                    if (Big == Small) {
                        big = small;
                    } else {
                        big.update(pk_seed);
                        big.update(zeros[0 .. Big.block_length - n]);
                    }
                }
                return .{ .pk_seed = pk_seed, .sk_seed = sk_seed, .small = small, .big = big };
            }

            /// F, PRF: one n-byte input, always the small hash.
            fn f(self: *const Ctx, adrs: *const Adrs, m1: *const [n]u8) [n]u8 {
                return self.thash(false, adrs, &.{m1});
            }

            /// H and T_l: the big hash for SHA2 at n = 24 or 32.
            fn hMany(self: *const Ctx, adrs: *const Adrs, parts: []const []const u8) [n]u8 {
                return self.thash(true, adrs, parts);
            }

            fn prf(self: *const Ctx, adrs: *const Adrs) [n]u8 {
                return self.thash(false, adrs, &.{self.sk_seed.?});
            }

            fn thash(self: *const Ctx, comptime big: bool, adrs: *const Adrs, parts: []const []const u8) [n]u8 {
                var out: [n]u8 = undefined;
                switch (p.family) {
                    .shake => {
                        var h: sha3.Shake256 = .init(.{});
                        h.update(self.pk_seed);
                        h.update(&adrs.bytes);
                        for (parts) |part| h.update(part);
                        h.squeeze(&out);
                    },
                    .sha2 => {
                        const H = if (big) Big else Small;
                        var h: H = if (big) self.big else self.small;
                        h.update(&adrs.compressed());
                        for (parts) |part| h.update(part);
                        var full: [H.digest_length]u8 = undefined;
                        h.final(&full);
                        out = full[0..n].*;
                    },
                }
                return out;
            }

            // WOTS+ (section 5) --------------------------------------------

            /// chain (Algorithm 5).
            fn chain(self: *const Ctx, x: [n]u8, i: u32, s: u32, adrs: *Adrs) [n]u8 {
                var tmp = x;
                var j = i;
                while (j < i + s) : (j += 1) {
                    adrs.setHash(j);
                    tmp = self.f(adrs, &tmp);
                }
                return tmp;
            }

            /// The secret value at the start of chain `i`.
            fn wotsSk(self: *const Ctx, adrs: *const Adrs, i: u32) [n]u8 {
                var sk_adrs = adrs.*;
                sk_adrs.setTypeAndClear(Adrs.wots_prf);
                sk_adrs.setKeyPair(adrs.keyPair());
                sk_adrs.setChain(i);
                return self.prf(&sk_adrs);
            }

            /// T_len over the chain ends, which is the WOTS+ public key.
            fn wotsCompress(self: *const Ctx, adrs: *const Adrs, ends: *const [len][n]u8) [n]u8 {
                var pk_adrs = adrs.*;
                pk_adrs.setTypeAndClear(Adrs.wots_pk);
                pk_adrs.setKeyPair(adrs.keyPair());
                return self.hMany(&pk_adrs, &.{mem.sliceAsBytes(ends)});
            }

            /// wots_pkGen (Algorithm 6).
            fn wotsPkGen(self: *const Ctx, adrs: *Adrs) [n]u8 {
                var ends: [len][n]u8 = undefined;
                for (&ends, 0..) |*e, i| {
                    const sk = self.wotsSk(adrs, @intCast(i));
                    adrs.setChain(@intCast(i));
                    e.* = self.chain(sk, 0, w - 1, adrs);
                }
                return self.wotsCompress(adrs, &ends);
            }

            /// The base-w digits of a message and its checksum (lines 1 to 7
            /// of Algorithm 7).
            fn wotsDigits(msg: *const [n]u8) [len]u32 {
                var digits: [len]u32 = undefined;
                base2b(msg, 4, digits[0..len1]);
                var csum: u32 = 0;
                for (digits[0..len1]) |d| csum += w - 1 - d;
                // Shifted so the three checksum digits fill twelve bits from
                // the top of two bytes.
                csum <<= 4;
                const cbytes = [2]u8{ @truncate(csum >> 8), @truncate(csum) };
                base2b(&cbytes, 4, digits[len1..]);
                return digits;
            }

            /// wots_sign (Algorithm 7).
            fn wotsSign(self: *const Ctx, msg: *const [n]u8, adrs: *Adrs, out: *[len * n]u8) void {
                const digits = wotsDigits(msg);
                for (digits, 0..) |d, i| {
                    const sk = self.wotsSk(adrs, @intCast(i));
                    adrs.setChain(@intCast(i));
                    out[i * n ..][0..n].* = self.chain(sk, 0, d, adrs);
                }
            }

            /// wots_pkFromSig (Algorithm 8).
            fn wotsPkFromSig(self: *const Ctx, sig: *const [len * n]u8, msg: *const [n]u8, adrs: *Adrs) [n]u8 {
                const digits = wotsDigits(msg);
                var ends: [len][n]u8 = undefined;
                for (digits, 0..) |d, i| {
                    adrs.setChain(@intCast(i));
                    ends[i] = self.chain(sig[i * n ..][0..n].*, d, w - 1 - d, adrs);
                }
                return self.wotsCompress(adrs, &ends);
            }

            // XMSS (section 6) ---------------------------------------------

            /// xmss_node (Algorithm 9).
            fn xmssNode(self: *const Ctx, i: u32, z: u32, adrs: *Adrs) [n]u8 {
                if (z == 0) {
                    adrs.setTypeAndClear(Adrs.wots_hash);
                    adrs.setKeyPair(i);
                    return self.wotsPkGen(adrs);
                }
                const l = self.xmssNode(2 * i, z - 1, adrs);
                const r = self.xmssNode(2 * i + 1, z - 1, adrs);
                adrs.setTypeAndClear(Adrs.tree);
                adrs.setTreeHeight(z);
                adrs.setTreeIndex(i);
                return self.hMany(adrs, &.{ &l, &r });
            }

            const xmss_sig_length = (len + hp) * n;

            /// xmss_sign (Algorithm 10).
            fn xmssSign(self: *const Ctx, msg: *const [n]u8, idx: u32, adrs: *Adrs, out: *[xmss_sig_length]u8) void {
                for (0..hp) |j| {
                    const sibling = (idx >> @intCast(j)) ^ 1;
                    out[(len + j) * n ..][0..n].* = self.xmssNode(sibling, @intCast(j), adrs);
                }
                adrs.setTypeAndClear(Adrs.wots_hash);
                adrs.setKeyPair(idx);
                self.wotsSign(msg, adrs, out[0 .. len * n]);
            }

            /// xmss_pkFromSig (Algorithm 11).
            fn xmssPkFromSig(self: *const Ctx, idx: u32, sig: *const [xmss_sig_length]u8, msg: *const [n]u8, adrs: *Adrs) [n]u8 {
                adrs.setTypeAndClear(Adrs.wots_hash);
                adrs.setKeyPair(idx);
                var node = self.wotsPkFromSig(sig[0 .. len * n], msg, adrs);
                adrs.setTypeAndClear(Adrs.tree);
                adrs.setTreeIndex(idx);
                for (0..hp) |k| {
                    adrs.setTreeHeight(@intCast(k + 1));
                    const auth = sig[(len + k) * n ..][0..n];
                    if ((idx >> @intCast(k)) & 1 == 0) {
                        adrs.setTreeIndex(adrs.treeIndex() / 2);
                        node = self.hMany(adrs, &.{ &node, auth });
                    } else {
                        adrs.setTreeIndex((adrs.treeIndex() - 1) / 2);
                        node = self.hMany(adrs, &.{ auth, &node });
                    }
                }
                return node;
            }

            // The hypertree (section 7) -----------------------------------

            /// ht_sign (Algorithm 12).
            fn htSign(self: *const Ctx, msg: *const [n]u8, tree: u64, leaf: u32, out: []u8) void {
                var idx_tree = tree;
                var idx_leaf = leaf;
                var root = msg.*;
                for (0..p.d) |j| {
                    var adrs: Adrs = .{};
                    adrs.setLayer(@intCast(j));
                    adrs.setTree(idx_tree);
                    const xsig = out[j * xmss_sig_length ..][0..xmss_sig_length];
                    self.xmssSign(&root, idx_leaf, &adrs, xsig);
                    if (j + 1 < p.d) {
                        root = self.xmssPkFromSig(idx_leaf, xsig, &root, &adrs);
                        idx_leaf = @intCast(idx_tree & ((1 << hp) - 1));
                        idx_tree >>= hp;
                    }
                }
            }

            /// ht_verify (Algorithm 13), up to the comparison with PK.root,
            /// which the caller makes.
            fn htRoot(self: *const Ctx, msg: *const [n]u8, sig: []const u8, tree: u64, leaf: u32) [n]u8 {
                var idx_tree = tree;
                var idx_leaf = leaf;
                var node = msg.*;
                for (0..p.d) |j| {
                    var adrs: Adrs = .{};
                    adrs.setLayer(@intCast(j));
                    adrs.setTree(idx_tree);
                    node = self.xmssPkFromSig(idx_leaf, sig[j * xmss_sig_length ..][0..xmss_sig_length], &node, &adrs);
                    idx_leaf = @intCast(idx_tree & ((1 << hp) - 1));
                    idx_tree >>= hp;
                }
                return node;
            }

            // FORS (section 8) ---------------------------------------------

            /// fors_skGen (Algorithm 14).
            fn forsSk(self: *const Ctx, adrs: *const Adrs, idx: u32) [n]u8 {
                var sk_adrs = adrs.*;
                sk_adrs.setTypeAndClear(Adrs.fors_prf);
                sk_adrs.setKeyPair(adrs.keyPair());
                sk_adrs.setTreeIndex(idx);
                return self.prf(&sk_adrs);
            }

            /// fors_node (Algorithm 15).
            fn forsNode(self: *const Ctx, i: u32, z: u32, adrs: *Adrs) [n]u8 {
                if (z == 0) {
                    const sk = self.forsSk(adrs, i);
                    adrs.setTreeHeight(0);
                    adrs.setTreeIndex(i);
                    return self.f(adrs, &sk);
                }
                const l = self.forsNode(2 * i, z - 1, adrs);
                const r = self.forsNode(2 * i + 1, z - 1, adrs);
                adrs.setTreeHeight(z);
                adrs.setTreeIndex(i);
                return self.hMany(adrs, &.{ &l, &r });
            }

            /// fors_sign (Algorithm 16).
            fn forsSign(self: *const Ctx, md: *const [md_bytes]u8, adrs: *Adrs, out: []u8) void {
                var indices: [p.k]u32 = undefined;
                base2b(md, p.a, &indices);
                for (indices, 0..) |index, i| {
                    const base: u32 = @intCast(i << p.a);
                    const tree_sig = out[i * (1 + p.a) * n ..][0 .. (1 + p.a) * n];
                    tree_sig[0..n].* = self.forsSk(adrs, base + index);
                    for (0..p.a) |j| {
                        const s = (index >> @intCast(j)) ^ 1;
                        const node_index = (@as(u32, @intCast(i)) << @intCast(p.a - j)) + s;
                        tree_sig[(1 + j) * n ..][0..n].* = self.forsNode(node_index, @intCast(j), adrs);
                    }
                }
            }

            /// fors_pkFromSig (Algorithm 17).
            fn forsPkFromSig(self: *const Ctx, sig: []const u8, md: *const [md_bytes]u8, adrs: *Adrs) [n]u8 {
                var indices: [p.k]u32 = undefined;
                base2b(md, p.a, &indices);
                var roots: [p.k][n]u8 = undefined;
                for (indices, 0..) |index, i| {
                    const tree_sig = sig[i * (1 + p.a) * n ..][0 .. (1 + p.a) * n];
                    adrs.setTreeHeight(0);
                    adrs.setTreeIndex(@as(u32, @intCast(i << p.a)) + index);
                    var node = self.f(adrs, tree_sig[0..n]);
                    for (0..p.a) |j| {
                        const auth = tree_sig[(1 + j) * n ..][0..n];
                        adrs.setTreeHeight(@intCast(j + 1));
                        if ((index >> @intCast(j)) & 1 == 0) {
                            adrs.setTreeIndex(adrs.treeIndex() / 2);
                            node = self.hMany(adrs, &.{ &node, auth });
                        } else {
                            adrs.setTreeIndex((adrs.treeIndex() - 1) / 2);
                            node = self.hMany(adrs, &.{ auth, &node });
                        }
                    }
                    roots[i] = node;
                }
                var pk_adrs = adrs.*;
                pk_adrs.setTypeAndClear(Adrs.fors_roots);
                pk_adrs.setKeyPair(adrs.keyPair());
                return self.hMany(&pk_adrs, &.{mem.sliceAsBytes(&roots)});
            }
        };

        // The building blocks the timing targets measure, which are the
        // places SK.seed is used. Not part of the API.
        pub const timing = struct {
            /// A whole WOTS+ chain from the secret at its start.
            pub fn wotsChain(pk_seed: *const [n]u8, sk_seed: *const [n]u8) [n]u8 {
                const ctx: Ctx = .init(pk_seed, sk_seed);
                var adrs: Adrs = .{};
                const sk = ctx.wotsSk(&adrs, 0);
                return ctx.chain(sk, 0, w - 1, &adrs);
            }

            /// One FORS leaf: its secret, hashed.
            pub fn forsLeaf(pk_seed: *const [n]u8, sk_seed: *const [n]u8) [n]u8 {
                const ctx: Ctx = .init(pk_seed, sk_seed);
                var adrs: Adrs = .{};
                adrs.setTypeAndClear(Adrs.fors_tree);
                return ctx.forsNode(0, 0, &adrs);
            }

            /// PRF alone.
            pub fn prf(pk_seed: *const [n]u8, sk_seed: *const [n]u8) [n]u8 {
                const ctx: Ctx = .init(pk_seed, sk_seed);
                const adrs: Adrs = .{};
                return ctx.prf(&adrs);
            }
        };

        comptime {
            std.debug.assert(Signature.encoded_length == sig_length);
        }
    };
}

/// HashSLH-DSA (FIPS 205, section 10.2) over the parameter set `S` -- one
/// of the `SLHDSA_*` types -- and the pre-hash digest `Hash`, chosen from
/// the twelve FIPS 205 approves; anything else is a compile error. FIPS 205
/// asks that the digest be at least as strong as the parameter set, which is
/// the caller's choice and is not enforced.
pub fn HashSLHDSA(comptime S: type, comptime Hash: type) type {
    const digest = preHashDigest(Hash);
    const n = S.n_length;

    return struct {
        pub const PublicKey = S.PublicKey;
        pub const SecretKey = S.SecretKey;
        pub const KeyPair = S.KeyPair;
        pub const Signature = S.Signature;
        pub const noise_length = S.noise_length;
        pub const digest_length = digest.length;

        fn signDigestInner(d: *const [digest_length]u8, sk: *const SecretKey, noise: ?[n]u8, context: []const u8) Signature {
            const pre = [2]u8{ 1, @intCast(context.len) };
            return S.signParts(sk, &.{ &pre, context, &digest.oid, d }, noise);
        }

        /// Signs a message streamed through `update`.
        pub const Signer = struct {
            hash: Hash,
            secret_key: *const SecretKey,
            noise: ?[n]u8,
            context: [255]u8,
            context_len: u8,

            /// The secret key must outlive the signer.
            pub fn init(secret_key: *const SecretKey, noise: ?[noise_length]u8, context: []const u8) ContextTooLongError!Signer {
                if (context.len > 255) return error.ContextTooLong;
                var s: Signer = .{
                    .hash = .init(.{}),
                    .secret_key = secret_key,
                    .noise = noise,
                    .context = undefined,
                    .context_len = @intCast(context.len),
                };
                @memcpy(s.context[0..context.len], context);
                return s;
            }

            pub fn update(self: *Signer, data: []const u8) void {
                self.hash.update(data);
            }

            pub fn finalize(self: *Signer) Signature {
                var d: [digest_length]u8 = undefined;
                self.hash.final(&d);
                return signDigestInner(&d, self.secret_key, self.noise, self.context[0..self.context_len]);
            }
        };

        /// Verifies a signature over a message streamed through `update`.
        /// The signature must outlive it.
        pub const Verifier = struct {
            hash: Hash,
            signature: *const Signature,
            public_key: PublicKey,
            context: [255]u8,
            context_len: u8,

            pub fn init(signature: *const Signature, public_key: PublicKey, context: []const u8) ContextTooLongError!Verifier {
                if (context.len > 255) return error.ContextTooLong;
                var v: Verifier = .{
                    .hash = .init(.{}),
                    .signature = signature,
                    .public_key = public_key,
                    .context = undefined,
                    .context_len = @intCast(context.len),
                };
                @memcpy(v.context[0..context.len], context);
                return v;
            }

            pub fn update(self: *Verifier, data: []const u8) void {
                self.hash.update(data);
            }

            pub fn verify(self: *Verifier) SignatureVerificationError!void {
                var d: [digest_length]u8 = undefined;
                self.hash.final(&d);
                return verifyDigest(self.signature, &d, self.public_key, self.context[0..self.context_len]);
            }
        };

        pub fn signer(secret_key: *const SecretKey, noise: ?[noise_length]u8) Signer {
            return Signer.init(secret_key, noise, "") catch unreachable;
        }

        pub fn signerWithContext(secret_key: *const SecretKey, noise: ?[noise_length]u8, context: []const u8) ContextTooLongError!Signer {
            return .init(secret_key, noise, context);
        }

        pub fn sign(msg: []const u8, secret_key: *const SecretKey, noise: ?[noise_length]u8) Signature {
            return signWithContext(msg, secret_key, noise, "") catch unreachable;
        }

        pub fn signWithContext(msg: []const u8, secret_key: *const SecretKey, noise: ?[noise_length]u8, context: []const u8) ContextTooLongError!Signature {
            var s: Signer = try .init(secret_key, noise, context);
            s.update(msg);
            return s.finalize();
        }

        /// Signs a digest computed elsewhere, which must be `Hash` of the
        /// message.
        pub fn signDigest(d: *const [digest_length]u8, secret_key: *const SecretKey, noise: ?[noise_length]u8, context: []const u8) ContextTooLongError!Signature {
            if (context.len > 255) return error.ContextTooLong;
            return signDigestInner(d, secret_key, noise, context);
        }

        pub fn verifier(signature: *const Signature, public_key: PublicKey) Verifier {
            return Verifier.init(signature, public_key, "") catch unreachable;
        }

        pub fn verifierWithContext(signature: *const Signature, public_key: PublicKey, context: []const u8) ContextTooLongError!Verifier {
            return .init(signature, public_key, context);
        }

        pub fn verify(signature: *const Signature, msg: []const u8, public_key: PublicKey) SignatureVerificationError!void {
            return verifyWithContext(signature, msg, public_key, "");
        }

        pub fn verifyWithContext(signature: *const Signature, msg: []const u8, public_key: PublicKey, context: []const u8) SignatureVerificationError!void {
            var v = Verifier.init(signature, public_key, context) catch
                return error.SignatureVerificationFailed;
            v.update(msg);
            return v.verify();
        }

        pub fn verifyDigest(signature: *const Signature, d: *const [digest_length]u8, public_key: PublicKey, context: []const u8) SignatureVerificationError!void {
            if (context.len > 255) return error.SignatureVerificationFailed;
            const pre = [2]u8{ 1, @intCast(context.len) };
            var v = S.Verifier.initPrefix(signature, public_key, &pre, context, &digest.oid);
            v.update(d);
            return v.verify();
        }
    };
}

// -- tests -------------------------------------------------------------------
//
// NIST's ACVP vectors, for every parameter set, are in `tests/slh_dsa.zig`.
// These are the properties, on the fast sets only: a Debug build signs an
// `s` set slowly enough to dominate `zig build test`.

test "a signature verifies, and not over another message or context" {
    inline for (.{ SLHDSA_SHA2_128f, SLHDSA_SHAKE_128f }) |S| {
        const kp: S.KeyPair = .generateDeterministic(@splat(0x11));
        const sig = try kp.signWithContext("message", null, "ctx");
        try sig.verifyWithContext("message", kp.public_key, "ctx");
        try testing.expectError(error.SignatureVerificationFailed, sig.verifyWithContext("messagf", kp.public_key, "ctx"));
        try testing.expectError(error.SignatureVerificationFailed, sig.verifyWithContext("message", kp.public_key, "ctY"));
        try testing.expectError(error.SignatureVerificationFailed, sig.verify("message", kp.public_key));
    }
}

test "verification streams" {
    const S = SLHDSA_SHAKE_128f;
    const kp: S.KeyPair = .generateDeterministic(@splat(0x12));
    const sig = kp.sign("a message in three parts", null);
    var v = sig.verifier(kp.public_key);
    v.update("a message ");
    v.update("in three");
    v.update(" parts");
    try v.verify();
}

test "hedged signing differs from deterministic, and both verify" {
    const S = SLHDSA_SHA2_128f;
    const kp: S.KeyPair = .generateDeterministic(@splat(0x13));
    const det = kp.sign("m", null);
    const hedged = kp.sign("m", @splat(0x99));
    try testing.expect(!mem.eql(u8, &det.bytes, &hedged.bytes));
    try det.verify("m", kp.public_key);
    try hedged.verify("m", kp.public_key);
}

test "a flipped bit anywhere in R, FORS or the hypertree is refused" {
    const S = SLHDSA_SHA2_128f;
    const kp: S.KeyPair = .generateDeterministic(@splat(0x14));
    const sig = kp.sign("m", null);
    // R, then the first and last FORS bytes, then the first and last
    // hypertree bytes.
    const fors_end = S.n_length + S.params.k * (1 + S.params.a) * S.n_length;
    for ([_]usize{ 0, S.n_length, fors_end - 1, fors_end, sig.bytes.len - 1 }) |at| {
        var bad = sig;
        bad.bytes[at] ^= 1;
        try testing.expectError(error.SignatureVerificationFailed, bad.verify("m", kp.public_key));
    }
}

test "pure and pre-hash signatures do not verify as each other" {
    const S = SLHDSA_SHAKE_128f;
    const H = HashSLHDSA(S, sha2.Sha256);
    const kp: S.KeyPair = .generateDeterministic(@splat(0x15));
    const pure = kp.sign("m", null);
    const pre = H.sign("m", &kp.secret_key, null);
    try testing.expectError(error.SignatureVerificationFailed, pre.verify("m", kp.public_key));
    try testing.expectError(error.SignatureVerificationFailed, H.verify(&pure, "m", kp.public_key));
    try H.verify(&pre, "m", kp.public_key);
}

test "signing a digest is signing the message that hashed to it, and streams" {
    const S = SLHDSA_SHA2_128f;
    const H = HashSLHDSA(S, sha3.Shake128);
    const kp: S.KeyPair = .generateDeterministic(@splat(0x16));
    var d: [H.digest_length]u8 = undefined;
    sha3.Shake128.hash("message", &d, .{});
    const from_digest = try H.signDigest(&d, &kp.secret_key, null, "c");
    var s = try H.signerWithContext(&kp.secret_key, null, "c");
    s.update("mess");
    s.update("age");
    const streamed = s.finalize();
    try testing.expectEqualSlices(u8, &from_digest.bytes, &streamed.bytes);
    try H.verifyWithContext(&streamed, "message", kp.public_key, "c");
    try H.verifyDigest(&from_digest, &d, kp.public_key, "c");
}

test "the sizes are FIPS 205 Table 2's" {
    const sizes = .{
        .{ SLHDSA_SHA2_128s, 32, 7856 },  .{ SLHDSA_SHA2_128f, 32, 17088 },
        .{ SLHDSA_SHA2_192s, 48, 16224 }, .{ SLHDSA_SHA2_192f, 48, 35664 },
        .{ SLHDSA_SHA2_256s, 64, 29792 }, .{ SLHDSA_SHA2_256f, 64, 49856 },
        .{ SLHDSA_SHAKE_128s, 32, 7856 }, .{ SLHDSA_SHAKE_256f, 64, 49856 },
    };
    inline for (sizes) |c| {
        try testing.expectEqual(@as(usize, c[1]), c[0].PublicKey.encoded_length);
        try testing.expectEqual(@as(usize, c[2]), c[0].Signature.encoded_length);
    }
}

test "base_2b" {
    var out: [4]u32 = undefined;
    base2b(&.{ 0xab, 0xcd }, 4, &out);
    try testing.expectEqualSlices(u32, &.{ 0xa, 0xb, 0xc, 0xd }, &out);
    var six: [2]u32 = undefined;
    base2b(&.{ 0b1010_1111, 0b0100_0000 }, 6, &six);
    try testing.expectEqualSlices(u32, &.{ 0b101011, 0b110100 }, &six);
}
