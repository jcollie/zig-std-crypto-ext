// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! `pq_keys` against keys other implementations wrote: the example keys in
//! RFC 9881 and RFC 9935 Appendix C, including the deliberately inconsistent
//! ones in C.4, and keys OpenSSL 3.5 generated in its default form.

const std = @import("std");
const testing = std.testing;
const Io = std.Io;

const pq_keys = @import("std_crypto_ext").pq_keys;

const rfc_cases = .{
    .{ pq_keys.mldsa44, "rfc9881/ml-dsa-44" },
    .{ pq_keys.mldsa65, "rfc9881/ml-dsa-65" },
    .{ pq_keys.mldsa87, "rfc9881/ml-dsa-87" },
    .{ pq_keys.mlkem512, "rfc9935/ml-kem-512" },
    .{ pq_keys.mlkem768, "rfc9935/ml-kem-768" },
    .{ pq_keys.mlkem1024, "rfc9935/ml-kem-1024" },
};

const openssl_cases = .{
    .{ pq_keys.mldsa44, "openssl/ml-dsa-44" },
    .{ pq_keys.mldsa65, "openssl/ml-dsa-65" },
    .{ pq_keys.mldsa87, "openssl/ml-dsa-87" },
    .{ pq_keys.mlkem512, "openssl/ml-kem-512" },
    .{ pq_keys.mlkem768, "openssl/ml-kem-768" },
    .{ pq_keys.mlkem1024, "openssl/ml-kem-1024" },
};

fn vector(comptime name: []const u8) []const u8 {
    return @embedFile("vectors/" ++ name ++ ".pem");
}

test "the RFC examples: three forms of one key, and its public key" {
    inline for (rfc_cases) |c| {
        const keys = c[0];
        var buf: [keys.max_private_key_der_length]u8 = undefined;

        const seed = try keys.privateKeyFromPem(&buf, vector(c[1] ++ "-seed"));
        const expanded = try keys.privateKeyFromPem(&buf, vector(c[1] ++ "-expanded"));
        const both = try keys.privateKeyFromPem(&buf, vector(c[1] ++ "-both"));

        // The seed is there exactly when the form carries one: the RFCs'
        // examples all use 00 01 02 ... as the seed.
        try testing.expect(seed.seed != null and both.seed != null and expanded.seed == null);
        for (seed.seed.?, 0..) |b, i| try testing.expectEqual(@as(u8, @truncate(i)), b);
        try testing.expectEqualSlices(u8, &seed.seed.?, &both.seed.?);

        const sk = seed.key_pair.secret_key.toBytes();
        try testing.expectEqualSlices(u8, &sk, &expanded.key_pair.secret_key.toBytes());
        try testing.expectEqualSlices(u8, &sk, &both.key_pair.secret_key.toBytes());

        var pbuf: [keys.max_public_key_der_length]u8 = undefined;
        const public = try keys.publicKeyFromPem(&pbuf, vector(c[1] ++ "-public"));
        const want = public.toBytes();
        try testing.expectEqualSlices(u8, &want, &seed.key_pair.public_key.toBytes());
        try testing.expectEqualSlices(u8, &want, &expanded.key_pair.public_key.toBytes());
    }
}

test "the RFC examples are written back byte for byte" {
    inline for (rfc_cases) |c| {
        const keys = c[0];
        var buf: [keys.max_private_key_der_length]u8 = undefined;
        const key = try keys.privateKeyFromPem(&buf, vector(c[1] ++ "-seed"));

        var text: [keys.private_key_pem_length]u8 = undefined;
        var w: Io.Writer = .fixed(&text);
        try keys.writePrivateKeyPem(&w, key.seed.?);
        try testing.expectEqualStrings(vector(c[1] ++ "-seed"), w.buffered());

        var ptext: [keys.public_key_pem_length]u8 = undefined;
        var pw: Io.Writer = .fixed(&ptext);
        try keys.writePublicKeyPem(&pw, key.key_pair.public_key);
        try testing.expectEqualStrings(vector(c[1] ++ "-public"), pw.buffered());
    }
}

test "RFC 9881 C.4: inconsistent ML-DSA keys are refused" {
    var buf: [pq_keys.mldsa44.max_private_key_der_length]u8 = undefined;
    // A seed and an expanded key that the seed does not generate.
    try testing.expectError(
        error.InconsistentKey,
        pq_keys.mldsa44.privateKeyFromPem(&buf, vector("rfc9881/bad-ml-dsa-44-both-mismatch")),
    );
    // An expanded key whose tr is not the hash of its public key.
    try testing.expectError(
        error.InconsistentKey,
        pq_keys.mldsa44.privateKeyFromPem(&buf, vector("rfc9881/bad-ml-dsa-44-expanded-tr")),
    );
    // An expanded key whose t0 is not the one s1 and s2 imply is *not*
    // caught, and this says so rather than leaving it out: recomputing t0
    // needs arithmetic `std` keeps private, and the key's signature over the
    // pairwise test message verifies. If a later `std` makes the check
    // possible, this is the test to turn round.
    const t0_key = try pq_keys.mldsa44.privateKeyFromPem(&buf, vector("rfc9881/bad-ml-dsa-44-expanded-t0"));
    try testing.expect(t0_key.seed == null);
}

test "RFC 9935 C.4.1: inconsistent ML-KEM keys are refused" {
    var buf: [pq_keys.mlkem512.max_private_key_der_length]u8 = undefined;
    inline for (.{ "both-mismatch", "expanded-s", "expanded-hek", "both-z" }) |name| {
        testing.expectError(
            error.InconsistentKey,
            pq_keys.mlkem512.privateKeyFromPem(&buf, vector("rfc9935/bad-ml-kem-512-" ++ name)),
        ) catch |err| {
            std.debug.print("bad-ml-kem-512-{s}\n", .{name});
            return err;
        };
    }
}

test "OpenSSL's keys, in its default form, and their public keys" {
    inline for (openssl_cases) |c| {
        const keys = c[0];
        var buf: [keys.max_private_key_der_length]u8 = undefined;
        const key = try keys.privateKeyFromPem(&buf, vector(c[1]));
        // OpenSSL 3.5 writes both the seed and the expanded key.
        try testing.expect(key.seed != null);

        var pbuf: [keys.max_public_key_der_length]u8 = undefined;
        const public = try keys.publicKeyFromPem(&pbuf, vector(c[1] ++ "-public"));
        try testing.expectEqualSlices(u8, &public.toBytes(), &key.key_pair.public_key.toBytes());
    }
}

test "a private key is not read as a public key, nor the other way round" {
    var buf: [pq_keys.mldsa65.max_private_key_der_length]u8 = undefined;
    try testing.expectError(
        error.MalformedPem,
        pq_keys.mldsa65.publicKeyFromPem(&buf, vector("rfc9881/ml-dsa-65-seed")),
    );
    try testing.expectError(
        error.MalformedPem,
        pq_keys.mldsa65.privateKeyFromPem(&buf, vector("rfc9881/ml-dsa-65-public")),
    );
}

test "a version 2 key with the right public key is read, and with the wrong one refused" {
    const keys = pq_keys.mldsa44;
    var buf: [keys.max_private_key_der_length]u8 = undefined;
    const key = try keys.privateKeyFromPem(&buf, vector("rfc9881/ml-dsa-44-seed"));

    // Rebuild the seed key as OneAsymmetricKey version 1 with `[1]` holding
    // a public key: first this key's, then another's.
    for ([_]bool{ true, false }) |own| {
        const pk = if (own) key.key_pair.public_key else keys.fromSeed(@splat(9)).key_pair.public_key;
        const pk_bytes = pk.toBytes();
        var out: [keys.max_private_key_der_length]u8 = undefined;
        var w: Io.Writer = .fixed(&out);
        const inner = "\x02\x01\x01" ++ "\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11" ++
            "\x04\x22\x80\x20";
        const body_len = inner.len + 32 + 4 + 1 + pk_bytes.len;
        try w.writeAll(&.{ 0x30, 0x82, @intCast(body_len >> 8), @intCast(body_len & 0xff) });
        try w.writeAll(inner);
        try w.writeAll(&key.seed.?);
        const bits_len = pk_bytes.len + 1;
        try w.writeAll(&.{ 0x81, 0x82, @intCast(bits_len >> 8), @intCast(bits_len & 0xff), 0x00 });
        try w.writeAll(&pk_bytes);

        if (own) {
            _ = try keys.privateKeyFromDer(w.buffered());
        } else {
            try testing.expectError(error.InconsistentKey, keys.privateKeyFromDer(w.buffered()));
        }
    }
}
