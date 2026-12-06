// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! HashML-DSA against NIST's ACVP vectors: signatures generated here must
//! match NIST's byte for byte, and NIST's verdict on each signature must be
//! this library's. `vectors/acvp/README.md` says which tests these are.
//!
//! Matching byte for byte is also what holds `hash_mldsa.zig` to its one
//! dependency on `std`'s internals: if a later Zig derived μ from anything
//! but the `h` field it replaces, every signature here would come out wrong.

const std = @import("std");
const testing = std.testing;
const mldsa = std.crypto.sign.mldsa;
const sha2 = std.crypto.hash.sha2;
const sha3 = std.crypto.hash.sha3;

const hash_mldsa = @import("std_crypto_ext").hash_mldsa;

const siggen_json = @embedFile("vectors/acvp/ml-dsa-prehash-siggen.json");
const sigver_json = @embedFile("vectors/acvp/ml-dsa-prehash-sigver.json");

const SigGen = struct {
    group: u32,
    tcId: u32,
    parameterSet: []const u8,
    hashAlg: []const u8,
    pk: []const u8,
    sk: []const u8,
    context: []const u8,
    message: []const u8,
    rnd: ?[]const u8,
    signature: []const u8,
};

const SigVer = struct {
    group: u32,
    tcId: u32,
    parameterSet: []const u8,
    hashAlg: []const u8,
    pk: []const u8,
    context: []const u8,
    message: []const u8,
    signature: []const u8,
    testPassed: bool,
    reason: []const u8,
};

const parameter_sets = .{
    .{ "ML-DSA-44", mldsa.MLDSA44 },
    .{ "ML-DSA-65", mldsa.MLDSA65 },
    .{ "ML-DSA-87", mldsa.MLDSA87 },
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

/// Runs `body(H, test)` with `H` the `HashMLDSA` type a test names.
fn dispatch(test_case: anytype, comptime body: anytype) !void {
    var matched = false;
    inline for (parameter_sets) |ps| {
        if (std.mem.eql(u8, test_case.parameterSet, ps[0])) {
            inline for (hashes) |h| {
                if (std.mem.eql(u8, test_case.hashAlg, h[0])) {
                    try body(hash_mldsa.HashMLDSA(ps[1], h[1]), test_case);
                    matched = true;
                }
            }
        }
    }
    if (!matched) {
        std.debug.print("tgId {d} tcId {d}: no {s} with {s}\n", .{
            test_case.group, test_case.tcId, test_case.parameterSet, test_case.hashAlg,
        });
        return error.UnknownParameters;
    }
}

fn sigGenOne(comptime H: type, t: SigGen) !void {
    const gpa = testing.allocator;
    const sk_bytes = try unhex(gpa, t.sk);
    defer gpa.free(sk_bytes);
    const pk_bytes = try unhex(gpa, t.pk);
    defer gpa.free(pk_bytes);
    const msg = try unhex(gpa, t.message);
    defer gpa.free(msg);
    const ctx = try unhex(gpa, t.context);
    defer gpa.free(ctx);
    const want = try unhex(gpa, t.signature);
    defer gpa.free(want);

    const sk: H.SecretKey = try .fromBytes(try fixed(H.SecretKey.encoded_length, sk_bytes));
    const pk: H.PublicKey = try .fromBytes(try fixed(H.PublicKey.encoded_length, pk_bytes));
    var noise: ?[H.noise_length]u8 = null;
    if (t.rnd) |rnd_hex| {
        const rnd = try unhex(gpa, rnd_hex);
        defer gpa.free(rnd);
        noise = try fixed(H.noise_length, rnd);
    }

    const sig = try H.signWithContext(msg, &sk, noise, ctx);
    testing.expectEqualSlices(u8, want, &sig.toBytes()) catch |err| {
        std.debug.print("sigGen tgId {d} tcId {d} ({s}, {s})\n", .{ t.group, t.tcId, t.parameterSet, t.hashAlg });
        return err;
    };
    try H.verifyWithContext(sig, msg, pk, ctx);
}

fn sigVerOne(comptime H: type, t: SigVer) !void {
    const gpa = testing.allocator;
    const pk_bytes = try unhex(gpa, t.pk);
    defer gpa.free(pk_bytes);
    const msg = try unhex(gpa, t.message);
    defer gpa.free(msg);
    const ctx = try unhex(gpa, t.context);
    defer gpa.free(ctx);
    const sig_bytes = try unhex(gpa, t.signature);
    defer gpa.free(sig_bytes);

    const pk: H.PublicKey = try .fromBytes(try fixed(H.PublicKey.encoded_length, pk_bytes));
    // A signature modified past what its encoding allows is refused before
    // any arithmetic, which is a verification failure all the same.
    const accepted = if (H.Signature.fromBytes(try fixed(H.Signature.encoded_length, sig_bytes))) |sig|
        if (H.verifyWithContext(sig, msg, pk, ctx)) |_| true else |_| false
    else |_|
        false;
    if (accepted != t.testPassed) {
        std.debug.print("sigVer tgId {d} tcId {d} ({s}, {s}): {s}, but this {s} it\n", .{
            t.group,  t.tcId,                                  t.parameterSet, t.hashAlg,
            t.reason, if (accepted) "accepted" else "refused",
        });
        return error.TestUnexpectedResult;
    }
}

test "ACVP HashML-DSA signature generation" {
    const parsed = try std.json.parseFromSlice([]SigGen, testing.allocator, siggen_json, .{});
    defer parsed.deinit();
    try testing.expect(parsed.value.len > 0);
    for (parsed.value) |t| try dispatch(t, sigGenOne);
}

test "ACVP HashML-DSA signature verification" {
    const parsed = try std.json.parseFromSlice([]SigVer, testing.allocator, sigver_json, .{});
    defer parsed.deinit();
    try testing.expect(parsed.value.len > 0);
    var valid: usize = 0;
    for (parsed.value) |t| {
        try dispatch(t, sigVerOne);
        valid += @intFromBool(t.testPassed);
    }
    // Both verdicts have to be exercised, or this proves only one of them.
    try testing.expect(valid > 0 and valid < parsed.value.len);
}
