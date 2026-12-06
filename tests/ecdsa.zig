// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! The vendored ECDSA and P-521: against Project Wycheproof's P-521 vectors,
//! DER and raw, valid and every kind of invalid; against an OpenSSL
//! signature, whose DER needs the long-form length std cannot read; and
//! against std's own ECDSA on P-256 and P-384, which it must match byte for
//! byte, since for those curves nothing in the vendored copy should differ.

const std = @import("std");
const testing = std.testing;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Sha384 = std.crypto.hash.sha2.Sha384;

const ext = @import("std_crypto_ext");
const ecdsa = ext.ecdsa;
const P521 = ext.P521;
const Scheme = ecdsa.EcdsaP521Sha512;

const Case = struct {
    tcId: u32,
    comment: []const u8,
    flags: []const []const u8,
    key: []const u8,
    msg: []const u8,
    sig: []const u8,
    result: []const u8,
};

fn unhex(gpa: std.mem.Allocator, hex: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, hex.len / 2);
    errdefer gpa.free(out);
    _ = try std.fmt.hexToBytes(out, hex);
    return out;
}

fn run(comptime file: []const u8, comptime der: bool) !void {
    const gpa = testing.allocator;
    const parsed = try std.json.parseFromSlice([]Case, gpa, @embedFile("vectors/wycheproof/" ++ file), .{});
    defer parsed.deinit();
    var valid: usize = 0;
    for (parsed.value) |c| {
        const key = try unhex(gpa, c.key);
        defer gpa.free(key);
        const msg = try unhex(gpa, c.msg);
        defer gpa.free(msg);
        const sig_bytes = try unhex(gpa, c.sig);
        defer gpa.free(sig_bytes);

        const pk = try Scheme.PublicKey.fromSec1(key);
        const accepted = blk: {
            const sig = if (der)
                Scheme.Signature.fromDer(sig_bytes) catch break :blk false
            else if (sig_bytes.len == Scheme.Signature.encoded_length)
                Scheme.Signature.fromBytes(sig_bytes[0..Scheme.Signature.encoded_length].*)
            else
                break :blk false;
            sig.verify(msg, pk) catch break :blk false;
            break :blk true;
        };
        const want = std.mem.eql(u8, c.result, "valid");
        if (accepted != want) {
            std.debug.print("{s} tcId {d} ({s}): expected {s}, got {s}\n", .{
                file, c.tcId, c.comment, c.result, if (accepted) "accepted" else "refused",
            });
            return error.TestUnexpectedResult;
        }
        valid += @intFromBool(want);
    }
    try testing.expect(valid > 0 and valid < parsed.value.len);
}

test "Wycheproof ECDSA P-521 SHA-512, DER signatures" {
    try run("ecdsa_secp521r1_sha512_test.json", true);
}

test "Wycheproof ECDSA P-521 SHA-512, raw r and s" {
    try run("ecdsa_secp521r1_sha512_p1363_test.json", false);
}

test "an OpenSSL P-521 signature verifies" {
    const pk = try Scheme.PublicKey.fromSec1(@embedFile("vectors/openssl/p521-public.bin"));
    const der_sig = @embedFile("vectors/openssl/p521-sha512.sig");
    // The long form std's fromDer refuses.
    try testing.expectEqualSlices(u8, "\x30\x81", der_sig[0..2]);
    try testing.expectError(error.InvalidEncoding, std.crypto.sign.ecdsa.EcdsaP384Sha384.Signature.fromDer(der_sig));
    const sig = try Scheme.Signature.fromDer(der_sig);
    const msg = @embedFile("vectors/openssl/p521-message.txt");
    try sig.verify(msg, pk);
    try testing.expectError(error.SignatureVerificationFailed, sig.verify(msg[1..], pk));

    // And written back as the same DER.
    var buf: [Scheme.Signature.der_encoded_length_max]u8 = undefined;
    try testing.expectEqualSlices(u8, der_sig, sig.toDer(&buf));
}

test "P-521 signs and verifies, deterministic and hedged, through DER" {
    const kp: Scheme.KeyPair = try .generateDeterministic(@splat(0x21));
    for ([_]?[Scheme.noise_length]u8{ null, @splat(0x77) }) |noise| {
        const sig = try kp.sign("message", noise);
        try sig.verify("message", kp.public_key);
        try testing.expectError(error.SignatureVerificationFailed, sig.verify("messagf", kp.public_key));
        var buf: [Scheme.Signature.der_encoded_length_max]u8 = undefined;
        const d = sig.toDer(&buf);
        const back = try Scheme.Signature.fromDer(d);
        try testing.expectEqualSlices(u8, &sig.toBytes(), &back.toBytes());
    }
    // Deterministic signing is deterministic.
    const a = try kp.sign("message", null);
    const b = try kp.sign("message", null);
    try testing.expectEqualSlices(u8, &a.toBytes(), &b.toBytes());
}

test "for P-256 and P-384 the vendored ECDSA is std's, byte for byte" {
    inline for (.{
        .{ std.crypto.ecc.P256, Sha256, std.crypto.sign.ecdsa.EcdsaP256Sha256 },
        .{ std.crypto.ecc.P384, Sha384, std.crypto.sign.ecdsa.EcdsaP384Sha384 },
    }) |c| {
        const Ours = ecdsa.Ecdsa(c[0], c[1]);
        const Theirs = c[2];
        for (0..8) |i| {
            var seed: [Ours.KeyPair.seed_length]u8 = @splat(@intCast(i + 1));
            seed[0] = 0x5a;
            const ours_kp: Ours.KeyPair = try .generateDeterministic(seed);
            const theirs_kp: Theirs.KeyPair = try .generateDeterministic(seed);
            const msg = "differential";
            const s1 = try ours_kp.sign(msg, null);
            const s2 = try theirs_kp.sign(msg, null);
            try testing.expectEqualSlices(u8, &s2.toBytes(), &s1.toBytes());
            var b1: [Ours.Signature.der_encoded_length_max]u8 = undefined;
            var b2: [Theirs.Signature.der_encoded_length_max]u8 = undefined;
            try testing.expectEqualSlices(u8, s2.toDer(&b2), s1.toDer(&b1));
            try (try Theirs.Signature.fromDer(s1.toDer(&b1))).verify(msg, theirs_kp.public_key);
        }
    }
}
