// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! SLH-DSA and HashSLH-DSA against NIST's ACVP vectors, for every parameter
//! set. `vectors/acvp/README.md` says which tests these are.
//!
//! Signature generation is checked against the SHA-256 of NIST's
//! signature rather than the signature itself, which would be up to 50 KB
//! of hex a test: matching the digest is matching byte for byte. Each
//! generated signature is also verified, which is what exercises the
//! verifier on every parameter set; the verification vectors add the
//! refusals.
//!
//! This binary is built ReleaseSafe whatever `-Doptimize` says: a Debug
//! build signs the `s` parameter sets too slowly for a test suite.

const std = @import("std");
const testing = std.testing;
const sha2 = std.crypto.hash.sha2;
const sha3 = std.crypto.hash.sha3;

const slh_dsa = @import("std_crypto_ext").slh_dsa;

const KeyGen = struct {
    parameterSet: []const u8,
    tcId: u32,
    skSeed: []const u8,
    skPrf: []const u8,
    pkSeed: []const u8,
    sk: []const u8,
    pk: []const u8,
};

const SigGen = struct {
    group: u32,
    tcId: u32,
    parameterSet: []const u8,
    interface: []const u8,
    preHash: []const u8,
    hashAlg: []const u8,
    sk: []const u8,
    message: []const u8,
    context: []const u8,
    rnd: ?[]const u8,
    signatureLength: usize,
    signatureSha256: []const u8,
};

const SigVer = struct {
    group: u32,
    tcId: u32,
    parameterSet: []const u8,
    interface: []const u8,
    preHash: []const u8,
    hashAlg: []const u8,
    pk: []const u8,
    message: []const u8,
    context: []const u8,
    signature: []const u8,
    testPassed: bool,
    reason: []const u8,
};

const hashes = .{
    .{ "SHA2-224", sha2.Sha224 },
    .{ "SHA2-256", sha2.Sha256 },
    .{ "SHA2-384", sha2.Sha384 },
    .{ "SHA2-512", sha2.Sha512 },
    .{ "SHA2-512/224", sha2.Sha512_224 },
    .{ "SHA2-512/256", sha2.Sha512_256 },
    .{ "SHA3-224", sha3.Sha3_224 },
    .{ "SHA3-256", sha3.Sha3_256 },
    .{ "SHA3-384", sha3.Sha3_384 },
    .{ "SHA3-512", sha3.Sha3_512 },
    .{ "SHAKE-128", sha3.Shake128 },
    .{ "SHAKE-256", sha3.Shake256 },
};

fn unhex(gpa: std.mem.Allocator, hex: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, hex.len / 2);
    errdefer gpa.free(out);
    _ = try std.fmt.hexToBytes(out, hex);
    return out;
}

fn fixed(comptime n: usize, bytes: []const u8) ![n]u8 {
    if (bytes.len != n) return error.WrongLength;
    return bytes[0..n].*;
}

/// Runs `body(S, test)` with `S` the parameter set a test names.
fn dispatch(t: anytype, comptime body: anytype) !void {
    inline for (slh_dsa.all) |S| {
        if (std.mem.eql(u8, t.parameterSet, S.name)) return body(S, t);
    }
    std.debug.print("tcId {d}: no parameter set {s}\n", .{ t.tcId, t.parameterSet });
    return error.UnknownParameters;
}

/// Runs `body(H)` with `H` the `HashSLHDSA` a test names.
fn withHash(comptime S: type, name: []const u8, comptime body: anytype, args: anytype) !void {
    inline for (hashes) |h| {
        if (std.mem.eql(u8, name, h[0])) return @call(.auto, body, .{slh_dsa.HashSLHDSA(S, h[1])} ++ args);
    }
    return error.UnknownHash;
}

fn keyGenOne(comptime S: type, t: KeyGen) !void {
    const gpa = testing.allocator;
    const seed_hex = try std.mem.concat(gpa, u8, &.{ t.skSeed, t.skPrf, t.pkSeed });
    defer gpa.free(seed_hex);
    const seed = try unhex(gpa, seed_hex);
    defer gpa.free(seed);
    const kp: S.KeyPair = .generateDeterministic(try fixed(S.seed_length, seed));
    const sk = try unhex(gpa, t.sk);
    defer gpa.free(sk);
    const pk = try unhex(gpa, t.pk);
    defer gpa.free(pk);
    try testing.expectEqualSlices(u8, sk, &kp.secret_key.toBytes());
    try testing.expectEqualSlices(u8, pk, &kp.public_key.toBytes());
}

fn sigGenOne(comptime S: type, t: SigGen) !void {
    const gpa = testing.allocator;
    const sk_bytes = try unhex(gpa, t.sk);
    defer gpa.free(sk_bytes);
    const msg = try unhex(gpa, t.message);
    defer gpa.free(msg);
    const ctx = try unhex(gpa, t.context);
    defer gpa.free(ctx);
    var want: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, t.signatureSha256);

    const sk: S.SecretKey = .fromBytes(try fixed(S.SecretKey.encoded_length, sk_bytes));
    var noise: ?[S.noise_length]u8 = null;
    if (t.rnd) |rnd_hex| {
        const rnd = try unhex(gpa, rnd_hex);
        defer gpa.free(rnd);
        noise = try fixed(S.noise_length, rnd);
    }

    const sig = try gpa.create(S.Signature);
    defer gpa.destroy(sig);
    if (std.mem.eql(u8, t.interface, "internal")) {
        sig.* = S.signInternal(msg, &sk, noise);
        try S.verifyInternal(sig, msg, sk.publicKey());
    } else if (std.mem.eql(u8, t.preHash, "pure")) {
        const kp: S.KeyPair = .{ .secret_key = sk, .public_key = sk.publicKey() };
        sig.* = try kp.signWithContext(msg, noise, ctx);
        try sig.verifyWithContext(msg, sk.publicKey(), ctx);
    } else {
        try withHash(S, t.hashAlg, preHashSign, .{ sig, msg, &sk, noise, ctx });
    }

    try testing.expectEqual(t.signatureLength, S.Signature.encoded_length);
    var got: [32]u8 = undefined;
    sha2.Sha256.hash(&sig.bytes, &got, .{});
    testing.expectEqualSlices(u8, &want, &got) catch |err| {
        std.debug.print("sigGen tgId {d} tcId {d} ({s}, {s}, {s})\n", .{ t.group, t.tcId, t.parameterSet, t.interface, t.hashAlg });
        return err;
    };
}

fn preHashSign(comptime H: type, sig: *H.Signature, msg: []const u8, sk: *const H.SecretKey, noise: ?[H.noise_length]u8, ctx: []const u8) !void {
    sig.* = try H.signWithContext(msg, sk, noise, ctx);
    try H.verifyWithContext(sig, msg, sk.publicKey(), ctx);
}

fn sigVerOne(comptime S: type, t: SigVer) !void {
    const gpa = testing.allocator;
    const pk_bytes = try unhex(gpa, t.pk);
    defer gpa.free(pk_bytes);
    const msg = try unhex(gpa, t.message);
    defer gpa.free(msg);
    const ctx = try unhex(gpa, t.context);
    defer gpa.free(ctx);
    const sig_bytes = try unhex(gpa, t.signature);
    defer gpa.free(sig_bytes);

    const pk: S.PublicKey = .fromBytes(try fixed(S.PublicKey.encoded_length, pk_bytes));
    // A signature of the wrong length is refused before anything else.
    const accepted = if (fixed(S.Signature.encoded_length, sig_bytes)) |bytes| blk: {
        const sig = try gpa.create(S.Signature);
        defer gpa.destroy(sig);
        sig.* = .fromBytes(bytes);
        const result = if (std.mem.eql(u8, t.interface, "internal"))
            S.verifyInternal(sig, msg, pk)
        else if (std.mem.eql(u8, t.preHash, "pure"))
            sig.verifyWithContext(msg, pk, ctx)
        else
            preHashVerifyAny(S, t.hashAlg, sig, msg, pk, ctx);
        break :blk if (result) |_| true else |_| false;
    } else |_| false;

    if (accepted != t.testPassed) {
        std.debug.print("sigVer tgId {d} tcId {d} ({s}): {s}, but this {s} it\n", .{
            t.group, t.tcId, t.parameterSet, t.reason, if (accepted) "accepted" else "refused",
        });
        return error.TestUnexpectedResult;
    }
}

fn preHashVerifyAny(comptime S: type, name: []const u8, sig: *const S.Signature, msg: []const u8, pk: S.PublicKey, ctx: []const u8) !void {
    inline for (hashes) |h| {
        if (std.mem.eql(u8, name, h[0])) return slh_dsa.HashSLHDSA(S, h[1]).verifyWithContext(sig, msg, pk, ctx);
    }
    return error.UnknownHash;
}

test "ACVP SLH-DSA key generation" {
    const parsed = try std.json.parseFromSlice([]KeyGen, testing.allocator, @embedFile("vectors/acvp/slh-dsa-keygen.json"), .{});
    defer parsed.deinit();
    try testing.expectEqual(@as(usize, 12), parsed.value.len);
    for (parsed.value) |t| try dispatch(t, keyGenOne);
}

test "ACVP SLH-DSA signature generation" {
    const parsed = try std.json.parseFromSlice([]SigGen, testing.allocator, @embedFile("vectors/acvp/slh-dsa-siggen.json"), .{});
    defer parsed.deinit();
    try testing.expect(parsed.value.len > 0);
    for (parsed.value) |t| try dispatch(t, sigGenOne);
}

test "ACVP SLH-DSA signature verification" {
    const parsed = try std.json.parseFromSlice([]SigVer, testing.allocator, @embedFile("vectors/acvp/slh-dsa-sigver.json"), .{});
    defer parsed.deinit();
    var valid: usize = 0;
    for (parsed.value) |t| {
        try dispatch(t, sigVerOne);
        valid += @intFromBool(t.testPassed);
    }
    try testing.expect(valid > 0 and valid < parsed.value.len);
}

test "OpenSSL's SLH-DSA signatures verify" {
    const pq_keys = @import("std_crypto_ext").pq_keys;
    const message = @embedFile("vectors/openssl/slh-dsa-message.txt");
    inline for (.{
        .{ pq_keys.slhdsa_sha2_128f, "slh-dsa-sha2-128f" },
        .{ pq_keys.slhdsa_shake_256s, "slh-dsa-shake-256s" },
    }) |c| {
        const keys = c[0];
        var buf: [keys.max_public_key_der_length]u8 = undefined;
        const pk = try keys.publicKeyFromPem(&buf, @embedFile("vectors/openssl/" ++ c[1] ++ "-public.pem"));
        try verifyFor(keys, pk, @embedFile("vectors/openssl/" ++ c[1] ++ ".sig"), message);
    }
}

fn verifyFor(comptime keys: type, pk: keys.PublicKey, sig_bytes: []const u8, message: []const u8) !void {
    inline for (slh_dsa.all) |S| {
        if (S.PublicKey == keys.PublicKey) {
            const sig = try testing.allocator.create(S.Signature);
            defer testing.allocator.destroy(sig);
            sig.* = .fromBytes(try fixed(S.Signature.encoded_length, sig_bytes));
            try sig.verify(message, pk);
            try testing.expectError(error.SignatureVerificationFailed, sig.verify(message[1..], pk));
            return;
        }
    }
    return error.UnknownParameters;
}
