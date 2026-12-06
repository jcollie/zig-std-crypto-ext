// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! PKCS#8 and SubjectPublicKeyInfo, DER and PEM, for `std`'s post-quantum
//! keys: ML-DSA as RFC 9881 has it and ML-KEM as RFC 9935 has it.
//!
//! `std.crypto.sign.mldsa` and `std.crypto.kem.ml_kem` read and write their
//! keys as the raw byte strings FIPS 204 and FIPS 203 define and nothing
//! else, so a key from OpenSSL, a certificate or a key file has nowhere to go
//! in. These are those encodings, for `std`'s own types; since this library
//! cannot add methods to them, each parameter set gets a namespace of
//! functions instead -- `pq_keys.mldsa65.privateKeyFromPem(...)`.
//!
//! ```zig
//! const keys = std_crypto_ext.pq_keys.mldsa65;
//!
//! // A new key, kept as the seed it came from.
//! const private = keys.generate(io);
//! var pem_buf: [keys.private_key_pem_length]u8 = undefined;
//! var w: std.Io.Writer = .fixed(&pem_buf);
//! try keys.writePrivateKeyPem(&w, private.seed.?);
//!
//! // And back.
//! var der_buf: [keys.max_private_key_der_length]u8 = undefined;
//! const again = try keys.privateKeyFromPem(&der_buf, w.buffered());
//! const sig = try again.key_pair.sign(message, null);
//! ```
//!
//! **A private key is written as its seed, and only as its seed.** FIPS 204
//! and 203 both allow a private key to be stored as the short seed key
//! generation started from, and RFC 9881 and RFC 9935 recommend it: 32 bytes
//! for ML-DSA and 64 for ML-KEM, where the expanded key is 2.5 to 4.9 KB, and
//! the expansion is one-way, so a key kept only expanded can never have its
//! seed back. `std`'s `KeyPair.generate` discards the seed, which is why
//! `generate` here exists: it returns the seed alongside the key pair, so a
//! new key can always be stored. A key read from a file that held only the
//! expanded form has no seed, can be used, and cannot be written back.
//!
//! **All three private key forms are read**: seed, expanded, and both. They
//! are told apart by their tag, as the RFCs require, never by their length.
//! A key carrying both, or carrying a public key in PKCS#8's optional
//! `publicKey` field, is checked for agreeing with itself and refused with
//! `error.InconsistentKey` if it does not; the RFCs' own deliberately
//! inconsistent keys are among the tests. An expanded key with no seed is
//! checked as far as `std` makes possible:
//!
//! * ML-DSA: `tr`, the hash of the public key that the secret key carries,
//!   must be the hash of the public key its `s1` and `s2` imply; and a
//!   signature it makes must verify. **A wrong `t0` is not caught.**
//!   Checking it means recomputing `t = A·s1 + s2`, and `std` keeps that
//!   arithmetic private. RFC 9881's own example of such a key (C.4, the
//!   third) is read without complaint, and its signature over the
//!   pairwise test message verifies. A key with a seed is not affected: it
//!   is regenerated from the seed, and the expanded form beside it compared
//!   whole.
//! * ML-KEM: the hash of the encapsulation key that the decapsulation key
//!   carries must be its hash, and a secret encapsulated to the key must
//!   decapsulate with it.
//!
//! What is written is DER of the shortest form: PKCS#8 version 1 with no
//! public key and no attributes, and an `AlgorithmIdentifier` with no
//! parameters, which RFC 9881 and RFC 9935 require to be absent. That is also
//! what OpenSSL 3.5 writes by default. Versions 1 and 2 of PKCS#8 are both
//! read; attributes are skipped.

const std = @import("std");
const crypto = std.crypto;
const mldsa = crypto.sign.mldsa;
const ml_kem = crypto.kem.ml_kem;
const sha3 = crypto.hash.sha3;
const testing = std.testing;
const Io = std.Io;

const der = @import("der");
const pem = @import("pem");

/// What can go wrong reading a key out of bytes somebody else wrote.
pub const ParseError = error{
    /// The bytes are not well-formed DER, or not the structure expected.
    MalformedDer,
    /// Well-formed, but a key of another algorithm or parameter set, or a
    /// PKCS#8 version this does not know.
    UnsupportedKeyType,
    /// The right algorithm, but bytes `std` will not take as a key of it: a
    /// field of the wrong length, or an encoding that is not canonical.
    InvalidKey,
    /// The parts of the key disagree with each other: a seed that does not
    /// generate the expanded key beside it, a public key that is not the
    /// private key's, or an expanded key that fails its own consistency
    /// checks.
    InconsistentKey,
};

/// What can go wrong turning PEM text into a key.
pub const PemError = ParseError || pem.Error;

const private_label = "PRIVATE KEY";
const public_label = "PUBLIC KEY";

/// An OBJECT IDENTIFIER under NIST's algorithm arc, 2.16.840.1.101.3.4, as
/// its DER contents: `group` is 3 for signatures and 4 for KEMs.
fn nistOid(group: u8, arc: u8) [9]u8 {
    return .{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, group, arc };
}

pub const mldsa44 = MlDsaKeys(mldsa.MLDSA44, 17);
pub const mldsa65 = MlDsaKeys(mldsa.MLDSA65, 18);
pub const mldsa87 = MlDsaKeys(mldsa.MLDSA87, 19);

pub const mlkem512 = MlKemKeys(ml_kem.MLKem512, 1);
pub const mlkem768 = MlKemKeys(ml_kem.MLKem768, 2);
pub const mlkem1024 = MlKemKeys(ml_kem.MLKem1024, 3);

/// RFC 9881's encodings for one ML-DSA parameter set.
fn MlDsaKeys(comptime M: type, comptime arc: u8) type {
    return Keys(.{
        .oid = nistOid(3, arc),
        .seed_length = M.seed_length,
        .Expanded = M.SecretKey,
        .PublicKey = M.PublicKey,
        .KeyPair = M.KeyPair,
        .fromSeed = struct {
            fn f(seed: [M.seed_length]u8) M.KeyPair {
                // Fails for no seed: ML-DSA's key generation has no rejection.
                return M.KeyPair.generateDeterministic(seed) catch unreachable;
            }
        }.f,
        .fromExpanded = struct {
            fn f(bytes: *const [M.SecretKey.encoded_length]u8) ParseError!M.KeyPair {
                const sk = M.SecretKey.fromBytes(bytes.*) catch return error.InvalidKey;
                const kp = M.KeyPair.fromSecretKey(sk) catch return error.InvalidKey;
                // `fromSecretKey` recomputes t1 from s1 and s2 but copies tr
                // from the secret key unchecked, so check it: tr is the hash
                // of the public key, and here the public key is the one the
                // secret vectors imply.
                var tr: [kp.public_key.tr.len]u8 = undefined;
                sha3.Shake256.hash(&kp.public_key.toBytes(), &tr, .{});
                if (!crypto.timing_safe.eql([tr.len]u8, tr, sk.tr)) return error.InconsistentKey;
                // And a signature it makes has to verify, which is as near as
                // `std`'s public API comes to checking t0.
                const msg = "pq_keys pairwise consistency test";
                const sig = kp.sign(msg, null) catch return error.InvalidKey;
                sig.verify(msg, kp.public_key) catch return error.InconsistentKey;
                return kp;
            }
        }.f,
        .publicKeyOf = struct {
            fn f(kp: M.KeyPair) M.PublicKey {
                return kp.public_key;
            }
        }.f,
        .publicKeyFromBytes = struct {
            fn f(bytes: *const [M.PublicKey.encoded_length]u8) ParseError!M.PublicKey {
                return M.PublicKey.fromBytes(bytes.*) catch error.InvalidKey;
            }
        }.f,
    });
}

/// RFC 9935's encodings for one ML-KEM parameter set.
fn MlKemKeys(comptime K: type, comptime arc: u8) type {
    return Keys(.{
        .oid = nistOid(4, arc),
        .seed_length = K.seed_length,
        .Expanded = K.SecretKey,
        .PublicKey = K.PublicKey,
        .KeyPair = K.KeyPair,
        .fromSeed = struct {
            fn f(seed: [K.seed_length]u8) K.KeyPair {
                return K.KeyPair.generateDeterministic(seed) catch unreachable;
            }
        }.f,
        .fromExpanded = struct {
            fn f(bytes: *const [K.SecretKey.encoded_length]u8) ParseError!K.KeyPair {
                const sk = K.SecretKey.fromBytes(bytes) catch return error.InvalidKey;
                // The decapsulation key carries its encapsulation key and that
                // key's hash; FIPS 203's input check is that the two agree.
                // FIPS 203 lays it out as dk_PKE ‖ ek ‖ H(ek) ‖ z, with the
                // hash and z 32 bytes each.
                const ek_end = K.SecretKey.encoded_length - 64;
                const ek = bytes[ek_end - K.PublicKey.encoded_length .. ek_end];
                const pk = K.PublicKey.fromBytes(ek) catch return error.InvalidKey;
                if (!crypto.timing_safe.eql([pk.hpk.len]u8, pk.hpk, sk.hpk)) return error.InconsistentKey;
                // And the pairwise test: a secret encapsulated to the public
                // half comes back out of the private half.
                const coins: [K.encaps_seed_length]u8 = @splat(0x5c);
                const e = pk.encapsDeterministic(&coins);
                const ss = sk.decaps(&e.ciphertext) catch return error.InconsistentKey;
                if (!crypto.timing_safe.eql([ss.len]u8, ss, e.shared_secret)) return error.InconsistentKey;
                return .{ .secret_key = sk, .public_key = pk };
            }
        }.f,
        .publicKeyOf = struct {
            fn f(kp: K.KeyPair) K.PublicKey {
                return kp.public_key;
            }
        }.f,
        .publicKeyFromBytes = struct {
            fn f(bytes: *const [K.PublicKey.encoded_length]u8) ParseError!K.PublicKey {
                return K.PublicKey.fromBytes(bytes) catch error.InvalidKey;
            }
        }.f,
    });
}

/// The encodings, given what differs between schemes.
fn Keys(comptime s: anytype) type {
    const seed_length = s.seed_length;
    const oid: [s.oid.len]u8 = s.oid;
    const expanded_length = s.Expanded.encoded_length;
    const public_length = s.PublicKey.encoded_length;

    // The fixed-shape DER this writes and the largest this reads, computed
    // from the element lengths rather than counted by hand.
    const alg_id_length = der.elementLength(der.elementLength(oid.len));
    const version_length = der.elementLength(1);
    const seed_choice_length = der.elementLength(seed_length);
    const private_der_length = der.elementLength(
        version_length + alg_id_length + der.elementLength(seed_choice_length),
    );
    const public_der_length = der.elementLength(alg_id_length + der.elementLength(public_length + 1));
    const both_length = der.elementLength(der.elementLength(seed_length) + der.elementLength(expanded_length));
    const max_private_der_length = der.elementLength(
        version_length + alg_id_length + der.elementLength(both_length) +
            // A version 2 key's public key, as `[1]` over a BIT STRING.
            der.elementLength(public_length + 1) +
            // Attributes, which nobody writes for these keys, given room
            // enough for a few.
            1024,
    );

    return struct {
        pub const Seed = [seed_length]u8;
        pub const KeyPair = s.KeyPair;
        pub const PublicKey = s.PublicKey;

        /// The length of the PKCS#8 DER `writePrivateKeyDer` writes.
        pub const private_key_der_length = private_der_length;
        /// The length of the SubjectPublicKeyInfo DER `writePublicKeyDer`
        /// writes.
        pub const public_key_der_length = public_der_length;
        /// The length of the PEM `writePrivateKeyPem` writes.
        pub const private_key_pem_length = pem.encodedLength(private_label, private_der_length);
        /// The length of the PEM `writePublicKeyPem` writes.
        pub const public_key_pem_length = pem.encodedLength(public_label, public_der_length);
        /// A buffer this long holds the DER of any private key this reads,
        /// for `privateKeyFromPem`.
        pub const max_private_key_der_length = max_private_der_length;
        /// A buffer this long holds the DER of any public key this reads,
        /// for `publicKeyFromPem`.
        pub const max_public_key_der_length = public_der_length;

        /// A private key as read: the key pair, and the seed it came from
        /// when the encoding carried one. Without a seed it cannot be
        /// written back.
        pub const PrivateKey = struct {
            seed: ?Seed,
            key_pair: KeyPair,
        };

        /// A new key, with the seed kept so that it can be stored.
        pub fn generate(io: Io) PrivateKey {
            var seed: Seed = undefined;
            io.random(&seed);
            return fromSeed(seed);
        }

        pub fn fromSeed(seed: Seed) PrivateKey {
            return .{ .seed = seed, .key_pair = s.fromSeed(seed) };
        }

        // -- reading -----------------------------------------------------

        /// A private key from PKCS#8 DER, in any of its three forms.
        pub fn privateKeyFromDer(bytes: []const u8) ParseError!PrivateKey {
            var outer: der.Reader = .init(bytes);
            var info = try outer.takeSequence();
            try outer.finish();

            const version = try info.takeUnsignedInteger();
            // 0 is PKCS#8's PrivateKeyInfo; 1 is RFC 5958's
            // OneAsymmetricKey, which may carry the public key.
            if (version.len != 1 or version[0] > 1) return error.UnsupportedKeyType;
            try takeAlgorithmIdentifier(&info);
            const choice = try info.take(der.tag.octet_string);

            // Attributes, `[0]`, are skipped; the public key, `[1]`, is kept
            // to be checked against the private key.
            if (info.peek() == der.tag.contextConstructed(0)) _ = try info.takeAny();
            var public_bytes: ?[]const u8 = null;
            if (info.peek() == der.tag.contextPrimitive(1)) {
                if (version[0] != 1) return error.MalformedDer;
                const bits = try info.take(der.tag.contextPrimitive(1));
                if (bits.len < 1 or bits[0] != 0) return error.MalformedDer;
                public_bytes = bits[1..];
            }
            try info.finish();

            const key = try fromChoice(choice);
            if (public_bytes) |p| {
                if (p.len != public_length) return error.InvalidKey;
                const given = try s.publicKeyFromBytes(p[0..public_length]);
                const ours = s.publicKeyOf(key.key_pair);
                if (!std.mem.eql(u8, &given.toBytes(), &ours.toBytes())) return error.InconsistentKey;
            }
            return key;
        }

        /// A private key from PEM text. `der_buf` receives the DER and
        /// holds private key material on return; it is worth wiping.
        /// `max_private_key_der_length` is always enough.
        pub fn privateKeyFromPem(der_buf: []u8, text: []const u8) PemError!PrivateKey {
            return privateKeyFromDer(try pem.decode(der_buf, text, &.{private_label}));
        }

        /// A public key from SubjectPublicKeyInfo DER.
        pub fn publicKeyFromDer(bytes: []const u8) ParseError!PublicKey {
            var outer: der.Reader = .init(bytes);
            var spki = try outer.takeSequence();
            try outer.finish();
            try takeAlgorithmIdentifier(&spki);
            const key = try spki.takeBitString();
            try spki.finish();
            if (key.len != public_length) return error.InvalidKey;
            return s.publicKeyFromBytes(key[0..public_length]);
        }

        pub fn publicKeyFromPem(der_buf: []u8, text: []const u8) PemError!PublicKey {
            return publicKeyFromDer(try pem.decode(der_buf, text, &.{public_label}));
        }

        /// The `AlgorithmIdentifier`: this parameter set's OID and nothing
        /// after it, since both RFCs require the parameters to be absent.
        fn takeAlgorithmIdentifier(r: *der.Reader) ParseError!void {
            var alg = try r.takeSequence();
            if (!std.mem.eql(u8, try alg.takeOid(), &oid)) return error.UnsupportedKeyType;
            try alg.finish();
        }

        /// The private key CHOICE, told apart by its tag: `[0]` for the
        /// seed, OCTET STRING for the expanded key, SEQUENCE for both.
        fn fromChoice(bytes: []const u8) ParseError!PrivateKey {
            var r: der.Reader = .init(bytes);
            switch (r.peek() orelse return error.MalformedDer) {
                der.tag.contextPrimitive(0) => {
                    const seed = try r.take(der.tag.contextPrimitive(0));
                    try r.finish();
                    if (seed.len != seed_length) return error.InvalidKey;
                    return fromSeed(seed[0..seed_length].*);
                },
                der.tag.octet_string => {
                    const expanded = try r.take(der.tag.octet_string);
                    try r.finish();
                    if (expanded.len != expanded_length) return error.InvalidKey;
                    return .{ .seed = null, .key_pair = try s.fromExpanded(expanded[0..expanded_length]) };
                },
                der.tag.sequence => {
                    var both = try r.takeSequence();
                    try r.finish();
                    const seed = try both.take(der.tag.octet_string);
                    const expanded = try both.take(der.tag.octet_string);
                    try both.finish();
                    if (seed.len != seed_length or expanded.len != expanded_length) return error.InvalidKey;
                    const key = fromSeed(seed[0..seed_length].*);
                    // The seed is the key; the expanded form beside it has to
                    // be exactly what the seed generates.
                    const regenerated = key.key_pair.secret_key.toBytes();
                    if (!crypto.timing_safe.eql([expanded_length]u8, regenerated, expanded[0..expanded_length].*)) {
                        return error.InconsistentKey;
                    }
                    return key;
                },
                else => return error.MalformedDer,
            }
        }

        // -- writing -----------------------------------------------------

        /// PKCS#8 version 1 DER holding the seed, `private_key_der_length`
        /// bytes of it.
        pub fn writePrivateKeyDer(w: *Io.Writer, seed: Seed) Io.Writer.Error!void {
            try der.writeHeader(w, der.tag.sequence, version_length + alg_id_length + der.elementLength(seed_choice_length));
            try der.writeUnsignedInteger(w, &.{0});
            try writeAlgorithmIdentifier(w);
            try der.writeHeader(w, der.tag.octet_string, seed_choice_length);
            try der.writeElement(w, der.tag.contextPrimitive(0), &seed);
        }

        /// SubjectPublicKeyInfo DER, `public_key_der_length` bytes of it.
        pub fn writePublicKeyDer(w: *Io.Writer, public_key: PublicKey) Io.Writer.Error!void {
            try der.writeHeader(w, der.tag.sequence, alg_id_length + der.elementLength(public_length + 1));
            try writeAlgorithmIdentifier(w);
            try der.writeBitString(w, &public_key.toBytes());
        }

        pub fn writePrivateKeyPem(w: *Io.Writer, seed: Seed) Io.Writer.Error!void {
            var buf: [private_der_length]u8 = undefined;
            var dw: Io.Writer = .fixed(&buf);
            writePrivateKeyDer(&dw, seed) catch unreachable;
            defer crypto.secureZero(u8, &buf);
            try pem.encode(w, private_label, &buf);
        }

        pub fn writePublicKeyPem(w: *Io.Writer, public_key: PublicKey) Io.Writer.Error!void {
            var buf: [public_der_length]u8 = undefined;
            var dw: Io.Writer = .fixed(&buf);
            writePublicKeyDer(&dw, public_key) catch unreachable;
            try pem.encode(w, public_label, &buf);
        }

        fn writeAlgorithmIdentifier(w: *Io.Writer) Io.Writer.Error!void {
            try der.writeHeader(w, der.tag.sequence, der.elementLength(oid.len));
            try der.writeElement(w, der.tag.oid, &oid);
        }
    };
}

// -- tests -------------------------------------------------------------------
//
// The RFCs' own example keys are in `tests/pq_keys.zig`. These are the
// properties of writing.

test "a written private key reads back as the same key" {
    inline for (.{ mldsa44, mldsa65, mldsa87, mlkem512, mlkem768, mlkem1024 }) |keys| {
        const seed: keys.Seed = @splat(0x33);
        const key = keys.fromSeed(seed);

        var buf: [keys.private_key_der_length]u8 = undefined;
        var w: Io.Writer = .fixed(&buf);
        try keys.writePrivateKeyDer(&w, seed);
        try testing.expectEqual(buf.len, w.buffered().len);
        const back = try keys.privateKeyFromDer(&buf);
        try testing.expectEqualSlices(u8, &seed, &back.seed.?);
        try testing.expectEqualSlices(
            u8,
            &key.key_pair.secret_key.toBytes(),
            &back.key_pair.secret_key.toBytes(),
        );

        var text: [keys.private_key_pem_length]u8 = undefined;
        var tw: Io.Writer = .fixed(&text);
        try keys.writePrivateKeyPem(&tw, seed);
        try testing.expectEqual(text.len, tw.buffered().len);
        var der_buf: [keys.max_private_key_der_length]u8 = undefined;
        const from_pem = try keys.privateKeyFromPem(&der_buf, &text);
        try testing.expectEqualSlices(u8, &seed, &from_pem.seed.?);
    }
}

test "a written public key reads back as the same key" {
    inline for (.{ mldsa44, mldsa65, mldsa87, mlkem512, mlkem768, mlkem1024 }) |keys| {
        const pk = keys.fromSeed(@splat(0x44)).key_pair.public_key;
        var buf: [keys.public_key_der_length]u8 = undefined;
        var w: Io.Writer = .fixed(&buf);
        try keys.writePublicKeyDer(&w, pk);
        try testing.expectEqual(buf.len, w.buffered().len);
        const back = try keys.publicKeyFromDer(&buf);
        try testing.expectEqualSlices(u8, &pk.toBytes(), &back.toBytes());

        var text: [keys.public_key_pem_length]u8 = undefined;
        var tw: Io.Writer = .fixed(&text);
        try keys.writePublicKeyPem(&tw, pk);
        var der_buf: [keys.max_public_key_der_length]u8 = undefined;
        const from_pem = try keys.publicKeyFromPem(&der_buf, &text);
        try testing.expectEqualSlices(u8, &pk.toBytes(), &from_pem.toBytes());
    }
}

test "a key of one parameter set is not read as another's" {
    var buf: [mldsa44.private_key_der_length]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try mldsa44.writePrivateKeyDer(&w, @splat(1));
    try testing.expectError(error.UnsupportedKeyType, mldsa65.privateKeyFromDer(&buf));
    try testing.expectError(error.UnsupportedKeyType, mlkem512.privateKeyFromDer(&buf));
}

test "the ML-DSA-44 seed key is the 54 bytes RFC 9881 shows" {
    // Section 6: the seed CHOICE is 34 bytes, `80 20` and the seed.
    try testing.expectEqual(@as(usize, 54), mldsa44.private_key_der_length);
    try testing.expectEqual(@as(usize, 86), mlkem512.private_key_der_length);
}
