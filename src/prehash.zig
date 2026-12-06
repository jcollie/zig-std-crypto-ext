// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! The digests a pre-hash signature may be computed over, shared by
//! HashML-DSA (FIPS 204, section 5.4) and HashSLH-DSA (FIPS 205, section
//! 10.2), which bind the same OIDs in the same way.

const std = @import("std");
const sha2 = std.crypto.hash.sha2;
const sha3 = std.crypto.hash.sha3;
const testing = std.testing;

/// What FIPS 204 and FIPS 205 bind into a pre-hash signature for a digest: its OID, as
/// a whole DER element, and how many bytes of it are signed.
pub const PreHashDigest = struct {
    oid: [11]u8,
    length: usize,
};

/// The digests FIPS 204 approves for HashML-DSA and FIPS 205 for
/// HashSLH-DSA, and nothing else. Their
/// OIDs all sit under NIST's hash algorithms arc, 2.16.840.1.101.3.4.2.
pub fn preHashDigest(comptime Hash: type) PreHashDigest {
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
        else => @compileError("FIPS 204 and FIPS 205 do not approve " ++ @typeName(Hash) ++
            " for a pre-hash signature. (SHA-512/224 and SHA-512/256 are sha2.Sha512_224 and" ++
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

test "the OIDs are NIST's hash algorithm arcs" {
    try testing.expectEqualSlices(
        u8,
        "\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01",
        &preHashDigest(sha2.Sha256).oid,
    );
    try testing.expectEqual(@as(usize, 64), preHashDigest(sha3.Shake256).length);
    try testing.expectEqual(@as(usize, 28), preHashDigest(sha2.Sha512_224).length);
}
