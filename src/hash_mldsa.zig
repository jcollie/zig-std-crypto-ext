// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! HashML-DSA, the pre-hash form of ML-DSA (FIPS 204, section 5.4).
//!
//! `std.crypto.sign.mldsa` signs the message itself: a *pure* signature. A
//! pre-hash signature is made over a digest of the message instead, with
//! the digest algorithm's OID bound into what is signed, so a message too
//! large to pass through the signer twice, or one already hashed elsewhere
//! -- by a hardware module, or a protocol that carries only digests -- can
//! still be signed. The two are deliberately incompatible: FIPS 204 puts a
//! different domain separator in front of each, so a pre-hash signature
//! never verifies as a pure one, nor the other way round.
//!
//! ```zig
//! const HashMLDSA = std_crypto_ext.hash_mldsa.HashMLDSA65(std.crypto.hash.sha2.Sha512);
//!
//! const kp: HashMLDSA.KeyPair = .generate(io);
//! const sig = try HashMLDSA.sign(message, &kp.secret_key, null);
//! try HashMLDSA.verify(sig, message, kp.public_key);
//! ```
//!
//! The keys and signatures are `std`'s own ML-DSA types, so one key signs
//! both ways, and a key generated, stored or parsed as `std` does it is a
//! key here. The lattice arithmetic is `std`'s as well: this builds `std`'s
//! `Signer` or `Verifier` and replaces the SHAKE256 state, its `h` field,
//! that μ is squeezed from, with one holding the pre-hash prefix rather than
//! the pure one. That field is not documented API, so the ACVP vectors in
//! `tests/hash_mldsa.zig` are what notice if a later Zig changes it --
//! `docs/adr/0003-pre-hash-uses-std-key-types.md` has the reasoning.
//!
//! **The digest is chosen at compile time**, from the list FIPS 204 approves
//! for HashML-DSA: SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224,
//! SHA-512/256, SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128 (to 256
//! bits) and SHAKE256 (to 512 bits). Anything else is a compile error rather
//! than a pairing no other implementation will verify. FIPS 204 asks that the
//! digest be at least as strong as the parameter set; that is the caller's
//! choice to make and is not enforced, since the standard does not forbid
//! the others.
//!
//! Signing is hedged when given 32 bytes of fresh randomness as `noise` and
//! deterministic when given null, exactly as in `std`.

const std = @import("std");
const crypto = std.crypto;
const mldsa = crypto.sign.mldsa;
const sha2 = crypto.hash.sha2;
const sha3 = crypto.hash.sha3;
const testing = std.testing;

const ContextTooLongError = crypto.errors.ContextTooLongError;
const SignatureVerificationError = crypto.errors.SignatureVerificationError;

pub fn HashMLDSA44(comptime Hash: type) type {
    return HashMLDSA(mldsa.MLDSA44, Hash);
}

pub fn HashMLDSA65(comptime Hash: type) type {
    return HashMLDSA(mldsa.MLDSA65, Hash);
}

pub fn HashMLDSA87(comptime Hash: type) type {
    return HashMLDSA(mldsa.MLDSA87, Hash);
}

/// HashML-DSA over the `std` ML-DSA parameter set `MLDSA` and the pre-hash
/// digest `Hash`.
pub fn HashMLDSA(comptime MLDSA: type, comptime Hash: type) type {
    const digest = preHashDigest(Hash);

    return struct {
        pub const PublicKey = MLDSA.PublicKey;
        pub const SecretKey = MLDSA.SecretKey;
        pub const KeyPair = MLDSA.KeyPair;
        pub const Signature = MLDSA.Signature;

        /// Bytes of randomness that make a signature hedged.
        pub const noise_length = MLDSA.noise_length;
        /// The length of the pre-hash digest, for `signDigest` and
        /// `verifyDigest`.
        pub const digest_length = digest.length;

        /// The SHAKE256 state μ is squeezed from, holding everything the
        /// pre-hash form puts in front of the digest:
        /// `tr ‖ 1 ‖ len(ctx) ‖ ctx ‖ OID`.
        fn prefix(tr: []const u8, context: []const u8) ContextTooLongError!sha3.Shake256 {
            if (context.len > 255) return error.ContextTooLong;
            var h: sha3.Shake256 = .init(.{});
            h.update(tr);
            // The domain separator: 1 for a pre-hash signature, where a pure
            // one has 0.
            h.update(&.{ 1, @intCast(context.len) });
            h.update(context);
            h.update(&digest.oid);
            return h;
        }

        /// Signs a message streamed through `update`.
        pub const Signer = struct {
            hash: Hash,
            h: sha3.Shake256,
            inner: MLDSA.Signer,

            /// The secret key must outlive the signer, as with `std`'s.
            pub fn init(
                secret_key: *const SecretKey,
                noise: ?[noise_length]u8,
                context: []const u8,
            ) ContextTooLongError!Signer {
                return .{
                    .hash = .init(.{}),
                    .h = try prefix(&secret_key.tr, context),
                    .inner = try .init(secret_key, noise, ""),
                };
            }

            pub fn update(self: *Signer, data: []const u8) void {
                self.hash.update(data);
            }

            pub fn finalize(self: *Signer) Signature {
                var d: [digest_length]u8 = undefined;
                self.hash.final(&d);
                return finish(&self.inner, self.h, &d);
            }
        };

        /// Verifies a signature over a message streamed through `update`.
        pub const Verifier = struct {
            hash: Hash,
            h: sha3.Shake256,
            inner: MLDSA.Verifier,

            pub fn init(
                signature: Signature,
                public_key: PublicKey,
                context: []const u8,
            ) ContextTooLongError!Verifier {
                return .{
                    .hash = .init(.{}),
                    .h = try prefix(&public_key.tr, context),
                    .inner = try .init(signature, public_key, ""),
                };
            }

            pub fn update(self: *Verifier, data: []const u8) void {
                self.hash.update(data);
            }

            pub fn verify(self: *Verifier) SignatureVerificationError!void {
                var d: [digest_length]u8 = undefined;
                self.hash.final(&d);
                return check(&self.inner, self.h, &d);
            }
        };

        // The one place `std`'s internals are touched: μ is squeezed from
        // `h` and nothing else, so a state holding the pre-hash prefix and
        // the digest makes `std`'s pure signer a pre-hash one.
        fn finish(inner: *MLDSA.Signer, h: sha3.Shake256, d: *const [digest_length]u8) Signature {
            inner.h = h;
            inner.h.update(d);
            return inner.finalize();
        }

        fn check(inner: *MLDSA.Verifier, h: sha3.Shake256, d: *const [digest_length]u8) SignatureVerificationError!void {
            inner.h = h;
            inner.h.update(d);
            return inner.verify();
        }

        pub fn signer(secret_key: *const SecretKey, noise: ?[noise_length]u8) Signer {
            return Signer.init(secret_key, noise, "") catch unreachable;
        }

        pub fn signerWithContext(
            secret_key: *const SecretKey,
            noise: ?[noise_length]u8,
            context: []const u8,
        ) ContextTooLongError!Signer {
            return .init(secret_key, noise, context);
        }

        pub fn sign(msg: []const u8, secret_key: *const SecretKey, noise: ?[noise_length]u8) Signature {
            return signWithContext(msg, secret_key, noise, "") catch unreachable;
        }

        pub fn signWithContext(
            msg: []const u8,
            secret_key: *const SecretKey,
            noise: ?[noise_length]u8,
            context: []const u8,
        ) ContextTooLongError!Signature {
            var s: Signer = try .init(secret_key, noise, context);
            s.update(msg);
            return s.finalize();
        }

        /// Signs a digest computed elsewhere, which must be `Hash` of the
        /// message: a signature over it verifies with `verify` on the
        /// message.
        pub fn signDigest(
            d: *const [digest_length]u8,
            secret_key: *const SecretKey,
            noise: ?[noise_length]u8,
            context: []const u8,
        ) ContextTooLongError!Signature {
            var inner: MLDSA.Signer = try .init(secret_key, noise, "");
            return finish(&inner, try prefix(&secret_key.tr, context), d);
        }

        pub fn verifier(signature: Signature, public_key: PublicKey) Verifier {
            return Verifier.init(signature, public_key, "") catch unreachable;
        }

        pub fn verifierWithContext(
            signature: Signature,
            public_key: PublicKey,
            context: []const u8,
        ) ContextTooLongError!Verifier {
            return .init(signature, public_key, context);
        }

        pub fn verify(signature: Signature, msg: []const u8, public_key: PublicKey) SignatureVerificationError!void {
            return verifyWithContext(signature, msg, public_key, "");
        }

        /// A context longer than 255 bytes cannot have been signed, so it
        /// fails verification rather than being an error of its own, as in
        /// `std`.
        pub fn verifyWithContext(
            signature: Signature,
            msg: []const u8,
            public_key: PublicKey,
            context: []const u8,
        ) SignatureVerificationError!void {
            var v = Verifier.init(signature, public_key, context) catch
                return error.SignatureVerificationFailed;
            v.update(msg);
            return v.verify();
        }

        pub fn verifyDigest(
            signature: Signature,
            d: *const [digest_length]u8,
            public_key: PublicKey,
            context: []const u8,
        ) SignatureVerificationError!void {
            var inner = MLDSA.Verifier.init(signature, public_key, "") catch unreachable;
            const h = prefix(&public_key.tr, context) catch
                return error.SignatureVerificationFailed;
            return check(&inner, h, d);
        }
    };
}

/// What FIPS 204 binds into a pre-hash signature for a digest: its OID, as
/// a whole DER element, and how many bytes of it are signed.
const PreHashDigest = struct {
    oid: [11]u8,
    length: usize,
};

/// The digests FIPS 204 approves for HashML-DSA, and nothing else. Their
/// OIDs all sit under NIST's hash algorithms arc, 2.16.840.1.101.3.4.2.
fn preHashDigest(comptime Hash: type) PreHashDigest {
    const arc: u8 = switch (Hash) {
        sha2.Sha256 => 1,
        sha2.Sha384 => 2,
        sha2.Sha512 => 3,
        sha2.Sha224 => 4,
        sha2.Sha512_224 => 5,
        sha2.Sha512_256 => 6,
        sha3.Sha3_224 => 7,
        sha3.Sha3_256 => 8,
        sha3.Sha3_384 => 9,
        sha3.Sha3_512 => 10,
        sha3.Shake128 => 11,
        sha3.Shake256 => 12,
        else => @compileError("FIPS 204 does not approve " ++ @typeName(Hash) ++
            " for HashML-DSA. (SHA-512/224 and SHA-512/256 are sha2.Sha512_224 and" ++
            " sha2.Sha512_256; sha2.Sha512T224 and Sha512T256 are truncations with" ++
            " the wrong initial value.)"),
    };
    const length = switch (Hash) {
        // The XOFs have no length of their own; FIPS 204 fixes these.
        sha3.Shake128 => 32,
        sha3.Shake256 => 64,
        else => Hash.digest_length,
    };
    return .{
        .oid = .{ 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, arc },
        .length = length,
    };
}

// -- tests -------------------------------------------------------------------
//
// The ACVP vectors are in `tests/hash_mldsa.zig`, since they are data files
// outside this module. These are the properties no vector states.

const test_seed: [32]u8 = @splat(0x42);

test "a pre-hash signature verifies, for every parameter set" {
    inline for (.{ mldsa.MLDSA44, mldsa.MLDSA65, mldsa.MLDSA87 }) |M| {
        const H = HashMLDSA(M, sha2.Sha512);
        const kp: H.KeyPair = try .generateDeterministic(test_seed);
        const sig = H.sign("message", &kp.secret_key, null);
        try H.verify(sig, "message", kp.public_key);
        try testing.expectError(error.SignatureVerificationFailed, H.verify(sig, "messagf", kp.public_key));
    }
}

test "pure and pre-hash signatures do not verify as each other" {
    const H = HashMLDSA65(sha2.Sha256);
    const kp: H.KeyPair = try .generateDeterministic(test_seed);

    const pure = try kp.sign("message", null);
    try pure.verify("message", kp.public_key);
    try testing.expectError(error.SignatureVerificationFailed, H.verify(pure, "message", kp.public_key));

    const pre = H.sign("message", &kp.secret_key, null);
    try testing.expectError(error.SignatureVerificationFailed, pre.verify("message", kp.public_key));
}

test "the digest is bound in: a signature under one hash fails under another" {
    const A = HashMLDSA44(sha2.Sha256);
    const B = HashMLDSA44(sha3.Sha3_256);
    const kp: A.KeyPair = try .generateDeterministic(test_seed);
    // Same digest length, so only the OID and the digest itself differ.
    const sig = A.sign("message", &kp.secret_key, null);
    try testing.expectError(error.SignatureVerificationFailed, B.verify(sig, "message", kp.public_key));
}

test "the context is bound in" {
    const H = HashMLDSA44(sha2.Sha384);
    const kp: H.KeyPair = try .generateDeterministic(test_seed);
    const sig = try H.signWithContext("message", &kp.secret_key, null, "ctx");
    try H.verifyWithContext(sig, "message", kp.public_key, "ctx");
    try testing.expectError(error.SignatureVerificationFailed, H.verifyWithContext(sig, "message", kp.public_key, "ctY"));
    try testing.expectError(error.SignatureVerificationFailed, H.verify(sig, "message", kp.public_key));
}

test "a context longer than 255 bytes is refused, and cannot verify" {
    const H = HashMLDSA44(sha2.Sha256);
    const kp: H.KeyPair = try .generateDeterministic(test_seed);
    const long: [256]u8 = @splat('c');
    try testing.expectError(error.ContextTooLong, H.signWithContext("m", &kp.secret_key, null, &long));
    const sig = try H.signWithContext("m", &kp.secret_key, null, long[0..255]);
    try H.verifyWithContext(sig, "m", kp.public_key, long[0..255]);
    try testing.expectError(error.SignatureVerificationFailed, H.verifyWithContext(sig, "m", kp.public_key, &long));
}

test "signing a digest is signing the message that hashed to it" {
    inline for (.{ sha2.Sha224, sha3.Sha3_512, sha3.Shake128, sha3.Shake256 }) |Hash| {
        const H = HashMLDSA87(Hash);
        const kp: H.KeyPair = try .generateDeterministic(test_seed);
        var d: [H.digest_length]u8 = undefined;
        var hash: Hash = .init(.{});
        hash.update("message");
        hash.final(&d);

        const from_digest = try H.signDigest(&d, &kp.secret_key, null, "c");
        const from_message = try H.signWithContext("message", &kp.secret_key, null, "c");
        try testing.expectEqualSlices(u8, &from_message.toBytes(), &from_digest.toBytes());
        try H.verifyWithContext(from_digest, "message", kp.public_key, "c");
        try H.verifyDigest(from_message, &d, kp.public_key, "c");
    }
}

test "streaming is signing the join of the parts" {
    const H = HashMLDSA65(sha3.Sha3_384);
    const kp: H.KeyPair = try .generateDeterministic(test_seed);
    var s = H.signer(&kp.secret_key, null);
    s.update("mes");
    s.update("");
    s.update("sage");
    const streamed = s.finalize();
    const whole = H.sign("message", &kp.secret_key, null);
    try testing.expectEqualSlices(u8, &whole.toBytes(), &streamed.toBytes());

    var v = H.verifier(streamed, kp.public_key);
    v.update("me");
    v.update("ssage");
    try v.verify();
}

test "hedged signing differs from deterministic and still verifies" {
    const H = HashMLDSA44(sha2.Sha512_256);
    const kp: H.KeyPair = try .generateDeterministic(test_seed);
    const det = H.sign("message", &kp.secret_key, null);
    const hedged = H.sign("message", &kp.secret_key, @splat(7));
    try testing.expect(!std.mem.eql(u8, &det.toBytes(), &hedged.toBytes()));
    try H.verify(hedged, "message", kp.public_key);
}

test "the OIDs are NIST's hash algorithm arcs" {
    try testing.expectEqualSlices(
        u8,
        "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01",
        &preHashDigest(sha2.Sha256).oid,
    );
    try testing.expectEqual(@as(usize, 64), preHashDigest(sha3.Shake256).length);
    try testing.expectEqual(@as(usize, 28), preHashDigest(sha2.Sha512_224).length);
}
