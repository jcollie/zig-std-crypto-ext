// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! X.509 certificates of every kind a chain may mix, ML-DSA included:
//! parsing, checking one certificate against its issuer, checking a host
//! name, and putting certificates `std` cannot parse into a
//! `std.crypto.Certificate.Bundle`.
//!
//! Zig 0.17's `std.crypto.Certificate` does not know ML-DSA's OIDs, so a
//! certificate with an ML-DSA key or signature (RFC 9881) fails to parse with
//! `error.CertificateHasUnrecognizedObjectId`, and `Bundle` silently drops
//! one. Its signature checks are private, so a certificate `std` cannot parse
//! cannot have even its classical signature checked through `std`. This is
//! the whole of that path, in `std`'s shape and with `std`'s error names:
//!
//! ```zig
//! const leaf = try x509.parse(leaf_der);
//! const ca = try x509.parse(ca_der);
//! try x509.verify(leaf, ca, now_sec);
//! try x509.verifyHostName(leaf, "example.com");
//! ```
//!
//! Supported:
//!
//! * Signature algorithms: sha1/224/256/384/512WithRSAEncryption (PKCS#1
//!   v1.5), ecdsa-with-SHA224/256/384/512, Ed25519, id-ml-dsa-44/65/87
//!   (pure ML-DSA, empty context, as RFC 9881 has it). RSASSA-PSS, md2 and
//!   md5 are recognized and parse, and verify with
//!   `error.CertificateSignatureAlgorithmUnsupported`.
//! * Public keys: rsaEncryption up to 4096 bits, id-ecPublicKey on P-256,
//!   P-384 and P-521, Ed25519, ML-DSA-44/65/87. P-521, which `std` refuses
//!   with `error.CertificateSignatureNamedCurveUnsupported`, goes through
//!   this library's `ecdsa` and `P521`.
//!
//! **This parser is strict DER**, through the same reader as every key
//! format in this library: definite, minimal lengths, and nothing after the
//! certificate. It also requires the TBSCertificate's signature algorithm to
//! equal the certificate's, which RFC 5280 section 4.1.1.2 mandates and
//! `std` does not check.

const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const Allocator = mem.Allocator;
const Io = std.Io;
const testing = std.testing;

const der = @import("der");
const ecdsa = @import("ecdsa.zig");
const rsa = @import("rsa.zig");

const StdCertificate = crypto.Certificate;

/// Merkle tree certificates, verified against a trust store rather than an
/// issuer. Tracks draft-ietf-plants-merkle-tree-certs-09.
pub const mtc = @import("x509_mtc.zig");
pub const Bundle = StdCertificate.Bundle;

/// What can be wrong with a certificate's bytes. The names are `std`'s, so
/// code mapping them to TLS alerts maps these the same way.
pub const ParseError = error{
    /// A length that runs past its container or the input, a length that is
    /// not DER's shortest form, or bytes after the certificate.
    CertificateFieldHasInvalidLength,
    /// An element of the wrong type where the structure needs another.
    CertificateFieldHasWrongDataType,
    /// An algorithm, key type or curve this does not know.
    CertificateHasUnrecognizedObjectId,
    /// A UTCTime or GeneralizedTime that is not a time.
    CertificateTimeInvalid,
    /// A version other than 1, 2 or 3.
    UnsupportedCertificateVersion,
    /// A BIT STRING that is not a whole number of bytes.
    CertificateHasInvalidBitString,
    /// The TBSCertificate's signature algorithm differs from the
    /// certificate's.
    CertificateSignatureAlgorithmMismatch,
    /// Two extensions with the same OID, which RFC 5280 section 4.2 rules
    /// out.
    CertificateHasDuplicateExtension,
};

pub const SignatureAlgorithm = enum {
    md2WithRSAEncryption,
    md5WithRSAEncryption,
    sha1WithRSAEncryption,
    sha224WithRSAEncryption,
    sha256WithRSAEncryption,
    sha384WithRSAEncryption,
    sha512WithRSAEncryption,
    rsassa_pss,
    ecdsa_with_SHA224,
    ecdsa_with_SHA256,
    ecdsa_with_SHA384,
    ecdsa_with_SHA512,
    ed25519,
    ml_dsa_44,
    ml_dsa_65,
    ml_dsa_87,
    /// id-alg-mtcProof: a Merkle tree certificate, whose "signature" is an
    /// inclusion proof and cosignatures. It verifies only through
    /// `x509.mtc.verify`, against a trust store, never against an issuer.
    mtc_proof,
    /// id-alg-unsigned (RFC 9925): a certificate that carries no signature,
    /// as a trust anchor may. Nothing verifies it.
    unsigned,
};

pub const NamedCurve = enum { p256, p384, p521 };

pub const PublicKeyAlgorithm = union(enum) {
    rsa,
    ec: NamedCurve,
    ed25519,
    ml_dsa_44,
    ml_dsa_65,
    ml_dsa_87,
};

pub const Version = enum { v1, v2, v3 };

/// A parsed certificate: every slice points into the buffer it was parsed
/// from, which must outlive it.
pub const Certificate = struct {
    /// The whole certificate's DER.
    raw: []const u8,
    version: Version,
    /// The TBSCertificate, tag and length included: what the signature is
    /// over.
    tbs: []const u8,
    /// The issuer and subject Names as `std` gives them and `Bundle.find`
    /// keys them: the contents of each Name's SEQUENCE, without its tag and
    /// length.
    issuer: []const u8,
    subject: []const u8,
    /// Unix seconds.
    not_before: i64,
    not_after: i64,
    public_key_algorithm: PublicKeyAlgorithm,
    /// The subjectPublicKey BIT STRING's bytes: a PKCS#1 RSAPublicKey, a
    /// SEC1 point, or the raw Ed25519 or ML-DSA key.
    public_key: []const u8,
    /// The whole SubjectPublicKeyInfo.
    spki: []const u8,
    signature_algorithm: SignatureAlgorithm,
    signature: []const u8,
    /// The subject's commonName attribute's value, or empty.
    common_name: []const u8,
    /// The subjectAltName extension's GeneralNames, as the contents of its
    /// SEQUENCE, or empty when there is no such extension.
    subject_alt_name: []const u8,
    /// The basicConstraints extension, or null when there is none.
    basic_constraints: ?BasicConstraints = null,
    /// The keyUsage extension's bits, bit 0 (digitalSignature) as the
    /// least significant, or null when there is no such extension.
    key_usage: ?u16 = null,
    /// The nameConstraints extension, as the contents of its SEQUENCE, or
    /// empty when there is no such extension. `parse` has checked its
    /// structure; `checkPath` applies it.
    name_constraints: []const u8 = "",
    /// Whether an extension marked critical is one this module does not
    /// process. RFC 5280 section 4.2 says such a certificate is to be
    /// rejected, and `checkPath` does.
    unhandled_critical_extension: bool = false,

    /// The subjectAltName's dNSName entries, in order.
    pub fn dnsNames(self: *const Certificate) GeneralNameIterator {
        return .{ .r = .init(self.subject_alt_name), .tag = general_name_dns };
    }
};

pub const BasicConstraints = struct {
    ca: bool,
    /// pathLenConstraint: how many intermediate CAs, not counting
    /// self-issued ones, may follow this one. Null is no limit.
    path_len: ?u32,
};

/// keyUsage's keyCertSign bit, in `Certificate.key_usage`.
pub const key_usage_key_cert_sign: u16 = 1 << 5;

const general_name_dns = 0x82; // [2] IMPLICIT IA5String
const general_name_ip = 0x87; // [7] IMPLICIT OCTET STRING

pub const GeneralNameIterator = struct {
    r: der.Reader,
    tag: u8,

    /// The next entry of the kind asked for; malformed GeneralNames end the
    /// iteration.
    pub fn next(self: *GeneralNameIterator) ?[]const u8 {
        while (!self.r.atEnd()) {
            const e = self.r.takeAny() catch return null;
            if (e.tag == self.tag) return e.contents;
        }
        return null;
    }
};

// -- OIDs, as DER contents ----------------------------------------------------

const oid = struct {
    const rsa_encryption = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
    const md2_rsa = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x02";
    const md5_rsa = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x04";
    const sha1_rsa = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05";
    const rsassa_pss = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a";
    const sha256_rsa = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b";
    const sha384_rsa = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c";
    const sha512_rsa = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d";
    const sha224_rsa = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0e";
    const ec_public_key = "\x2a\x86\x48\xce\x3d\x02\x01";
    const p256 = "\x2a\x86\x48\xce\x3d\x03\x01\x07";
    const p384 = "\x2b\x81\x04\x00\x22";
    const p521 = "\x2b\x81\x04\x00\x23";
    const ecdsa_sha224 = "\x2a\x86\x48\xce\x3d\x04\x03\x01";
    const ecdsa_sha256 = "\x2a\x86\x48\xce\x3d\x04\x03\x02";
    const ecdsa_sha384 = "\x2a\x86\x48\xce\x3d\x04\x03\x03";
    const ecdsa_sha512 = "\x2a\x86\x48\xce\x3d\x04\x03\x04";
    const ed25519 = "\x2b\x65\x70";
    const ml_dsa_44 = "\x60\x86\x48\x01\x65\x03\x04\x03\x11";
    const ml_dsa_65 = "\x60\x86\x48\x01\x65\x03\x04\x03\x12";
    const ml_dsa_87 = "\x60\x86\x48\x01\x65\x03\x04\x03\x13";
    /// 1.3.6.1.5.5.7.6.67, draft-ietf-plants-merkle-tree-certs.
    const mtc_proof = "\x2b\x06\x01\x05\x05\x07\x06\x43";
    /// 1.3.6.1.5.5.7.6.36, RFC 9925.
    const unsigned = "\x2b\x06\x01\x05\x05\x07\x06\x24";
    const common_name = "\x55\x04\x03";
    const subject_alt_name = "\x55\x1d\x11";
    const subject_key_identifier = "\x55\x1d\x0e";
    const key_usage = "\x55\x1d\x0f";
    const basic_constraints = "\x55\x1d\x13";
    const name_constraints = "\x55\x1d\x1e";
    const authority_key_identifier = "\x55\x1d\x23";
    const ext_key_usage = "\x55\x1d\x25";
};

// -- parsing -----------------------------------------------------------------

/// One element of the given tag, as a reader over its contents.
fn expect(r: *der.Reader, tag: u8) ParseError![]const u8 {
    const t = r.peek() orelse return error.CertificateFieldHasInvalidLength;
    if (t != tag) return error.CertificateFieldHasWrongDataType;
    return r.take(tag) catch error.CertificateFieldHasInvalidLength;
}

fn expectSeq(r: *der.Reader) ParseError!der.Reader {
    return .init(try expect(r, der.tag.sequence));
}

fn finish(r: der.Reader) ParseError!void {
    if (!r.atEnd()) return error.CertificateFieldHasInvalidLength;
}

/// The element's whole encoding, tag and length included.
fn takeWhole(r: *der.Reader) ParseError![]const u8 {
    const start = r.i;
    _ = r.takeAny() catch return error.CertificateFieldHasInvalidLength;
    return r.buf[start..r.i];
}

fn takeBitString(r: *der.Reader) ParseError![]const u8 {
    const raw = try expect(r, der.tag.bit_string);
    if (raw.len < 1 or raw[0] != 0) return error.CertificateHasInvalidBitString;
    return raw[1..];
}

/// A signature AlgorithmIdentifier, given as the contents of its SEQUENCE:
/// what a structure that names a signing algorithm -- a Merkle tree CA's
/// extension, say -- carries.
pub fn parseSignatureAlgorithmIdentifier(contents: []const u8) ParseError!SignatureAlgorithm {
    return parseSignatureAlgorithm(contents);
}

/// The signature AlgorithmIdentifier. RSA's parameters are NULL or absent;
/// ECDSA's, Ed25519's and ML-DSA's must be absent; RSASSA-PSS's are kept
/// unread, since it is not verified.
fn parseSignatureAlgorithm(bytes: []const u8) ParseError!SignatureAlgorithm {
    var r: der.Reader = .init(bytes);
    const o = try expect(&r, der.tag.oid);
    const Entry = struct { []const u8, SignatureAlgorithm, enum { null_or_absent, absent, any } };
    const table = [_]Entry{
        .{ oid.md2_rsa, .md2WithRSAEncryption, .null_or_absent },
        .{ oid.md5_rsa, .md5WithRSAEncryption, .null_or_absent },
        .{ oid.sha1_rsa, .sha1WithRSAEncryption, .null_or_absent },
        .{ oid.sha224_rsa, .sha224WithRSAEncryption, .null_or_absent },
        .{ oid.sha256_rsa, .sha256WithRSAEncryption, .null_or_absent },
        .{ oid.sha384_rsa, .sha384WithRSAEncryption, .null_or_absent },
        .{ oid.sha512_rsa, .sha512WithRSAEncryption, .null_or_absent },
        .{ oid.rsassa_pss, .rsassa_pss, .any },
        .{ oid.ecdsa_sha224, .ecdsa_with_SHA224, .absent },
        .{ oid.ecdsa_sha256, .ecdsa_with_SHA256, .absent },
        .{ oid.ecdsa_sha384, .ecdsa_with_SHA384, .absent },
        .{ oid.ecdsa_sha512, .ecdsa_with_SHA512, .absent },
        .{ oid.ed25519, .ed25519, .absent },
        .{ oid.ml_dsa_44, .ml_dsa_44, .absent },
        .{ oid.ml_dsa_65, .ml_dsa_65, .absent },
        .{ oid.ml_dsa_87, .ml_dsa_87, .absent },
        .{ oid.mtc_proof, .mtc_proof, .absent },
        .{ oid.unsigned, .unsigned, .absent },
    };
    for (table) |e| {
        if (!mem.eql(u8, o, e[0])) continue;
        switch (e[2]) {
            .absent => try finish(r),
            .null_or_absent => if (!r.atEnd()) {
                if ((try expect(&r, der.tag.null_)).len != 0) return error.CertificateFieldHasInvalidLength;
                try finish(r);
            },
            .any => {},
        }
        return e[1];
    }
    return error.CertificateHasUnrecognizedObjectId;
}

fn parsePublicKeyAlgorithm(bytes: []const u8) ParseError!PublicKeyAlgorithm {
    var r: der.Reader = .init(bytes);
    const o = try expect(&r, der.tag.oid);
    if (mem.eql(u8, o, oid.rsa_encryption)) {
        if (!r.atEnd()) {
            if ((try expect(&r, der.tag.null_)).len != 0) return error.CertificateFieldHasInvalidLength;
        }
        try finish(r);
        return .rsa;
    }
    if (mem.eql(u8, o, oid.ec_public_key)) {
        // RFC 5480: namedCurve only.
        const curve = try expect(&r, der.tag.oid);
        try finish(r);
        if (mem.eql(u8, curve, oid.p256)) return .{ .ec = .p256 };
        if (mem.eql(u8, curve, oid.p384)) return .{ .ec = .p384 };
        if (mem.eql(u8, curve, oid.p521)) return .{ .ec = .p521 };
        return error.CertificateHasUnrecognizedObjectId;
    }
    const absent = [_]struct { []const u8, PublicKeyAlgorithm }{
        .{ oid.ed25519, .ed25519 },
        .{ oid.ml_dsa_44, .ml_dsa_44 },
        .{ oid.ml_dsa_65, .ml_dsa_65 },
        .{ oid.ml_dsa_87, .ml_dsa_87 },
    };
    for (absent) |e| {
        if (mem.eql(u8, o, e[0])) {
            try finish(r);
            return e[1];
        }
    }
    return error.CertificateHasUnrecognizedObjectId;
}

fn digits(s: []const u8) ParseError!u32 {
    var v: u32 = 0;
    for (s) |c| {
        if (c < '0' or c > '9') return error.CertificateTimeInvalid;
        v = v * 10 + (c - '0');
    }
    return v;
}

/// Howard Hinnant's days_from_civil: days since 1970-01-01, exact over the
/// whole proleptic Gregorian calendar.
fn daysFromCivil(y_in: i64, m: u32, d: u32) i64 {
    const y = if (m <= 2) y_in - 1 else y_in;
    const era = @divFloor(y, 400);
    const yoe = y - era * 400;
    const mp: i64 = if (m > 2) m - 3 else m + 9;
    const doy = @divFloor(153 * mp + 2, 5) + d - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    return era * 146097 + doe - 719468;
}

fn daysInMonth(y: i64, m: u32) u32 {
    return switch (m) {
        2 => if (@mod(y, 4) == 0 and (@mod(y, 100) != 0 or @mod(y, 400) == 0)) 29 else 28,
        4, 6, 9, 11 => 30,
        else => 31,
    };
}

/// UTCTime (YYMMDDHHMMSSZ, years 1950 to 2049) or GeneralizedTime
/// (YYYYMMDDHHMMSS and anything after, as `std` accepts it), as Unix
/// seconds.
fn parseTime(r: *der.Reader) ParseError!i64 {
    const t = r.peek() orelse return error.CertificateFieldHasInvalidLength;
    const bytes = r.take(t) catch return error.CertificateFieldHasInvalidLength;
    var year: i64 = undefined;
    var rest: []const u8 = undefined;
    switch (t) {
        0x17 => {
            if (bytes.len != 13 or bytes[12] != 'Z') return error.CertificateTimeInvalid;
            const yy = try digits(bytes[0..2]);
            year = if (yy < 50) 2000 + @as(i64, yy) else 1900 + @as(i64, yy);
            rest = bytes[2..12];
        },
        0x18 => {
            if (bytes.len < 15) return error.CertificateTimeInvalid;
            year = try digits(bytes[0..4]);
            rest = bytes[4..14];
        },
        else => return error.CertificateFieldHasWrongDataType,
    }
    const month = try digits(rest[0..2]);
    const day = try digits(rest[2..4]);
    const hour = try digits(rest[4..6]);
    const minute = try digits(rest[6..8]);
    const second = try digits(rest[8..10]);
    if (month < 1 or month > 12) return error.CertificateTimeInvalid;
    if (day < 1 or day > daysInMonth(year, month)) return error.CertificateTimeInvalid;
    if (hour > 23 or minute > 59 or second > 59) return error.CertificateTimeInvalid;
    return daysFromCivil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second;
}

/// The value of the commonName attribute in a Name's contents, or empty.
/// Unrecognized attributes are skipped, as `std` skips them.
fn findCommonName(name: []const u8) ParseError![]const u8 {
    var cn: []const u8 = "";
    var rdns: der.Reader = .init(name);
    while (!rdns.atEnd()) {
        var rdn: der.Reader = .init(try expect(&rdns, 0x31)); // SET
        while (!rdn.atEnd()) {
            var atav = try expectSeq(&rdn);
            const ty = try expect(&atav, der.tag.oid);
            const value = atav.takeAny() catch return error.CertificateFieldHasInvalidLength;
            try finish(atav);
            if (mem.eql(u8, ty, oid.common_name)) cn = value.contents;
        }
    }
    return cn;
}

/// A DER BOOLEAN: one byte, zero or 0xff.
fn parseBoolean(r: *der.Reader) ParseError!bool {
    const b = try expect(r, 0x01);
    if (b.len != 1 or (b[0] != 0 and b[0] != 0xff)) return error.CertificateFieldHasInvalidLength;
    return b[0] != 0;
}

/// RFC 5280 section 4.2.1.10's NameConstraints, given as its SEQUENCE's
/// contents: `[0] permittedSubtrees` and `[1] excludedSubtrees`, each a
/// non-empty SEQUENCE OF GeneralSubtree, each a SEQUENCE holding one
/// GeneralName and, optionally, `[0] minimum` and `[1] maximum`. Which
/// kinds of name it constrains is `checkPath`'s concern.
fn checkNameConstraintsShape(nc: []const u8) ParseError!void {
    var r: der.Reader = .init(nc);
    if (r.atEnd()) return error.CertificateFieldHasInvalidLength;
    inline for (.{ 0, 1 }) |n| {
        if (r.peek() == der.tag.contextConstructed(n)) {
            var subtrees: der.Reader = .init(try expect(&r, der.tag.contextConstructed(n)));
            if (subtrees.atEnd()) return error.CertificateFieldHasInvalidLength;
            while (!subtrees.atEnd()) {
                var subtree = try expectSeq(&subtrees);
                _ = subtree.takeAny() catch return error.CertificateFieldHasInvalidLength;
                while (!subtree.atEnd()) _ = subtree.takeAny() catch return error.CertificateFieldHasInvalidLength;
            }
        }
    }
    try finish(r);
}

/// Parses a certificate that is the whole of `bytes`.
pub fn parse(bytes: []const u8) ParseError!Certificate {
    var outer: der.Reader = .init(bytes);
    const cert = try parsePrefix(&outer);
    try finish(outer);
    return cert;
}

/// Parses the certificate that starts at `buffer[index]`, which may be
/// followed by others, as in `Bundle.bytes`.
pub fn parseAt(buffer: []const u8, index: u32) ParseError!Certificate {
    if (index >= buffer.len) return error.CertificateFieldHasInvalidLength;
    var r: der.Reader = .init(buffer[index..]);
    return parsePrefix(&r);
}

fn parsePrefix(outer: *der.Reader) ParseError!Certificate {
    const start = outer.i;
    var certificate = try expectSeq(outer);
    const raw = outer.buf[start..outer.i];

    const tbs_start = certificate.i;
    var tbs = try expectSeq(&certificate);
    const tbs_bytes = certificate.buf[tbs_start..certificate.i];
    const outer_alg = try expect(&certificate, der.tag.sequence);
    const signature = try takeBitString(&certificate);
    try finish(certificate);

    // version [0] EXPLICIT INTEGER DEFAULT v1
    var version: Version = .v1;
    if (tbs.peek() == der.tag.contextConstructed(0)) {
        var v: der.Reader = .init(try expect(&tbs, der.tag.contextConstructed(0)));
        const n = v.takeUnsignedInteger() catch return error.CertificateFieldHasInvalidLength;
        try finish(v);
        if (n.len != 1 or n[0] > 2) return error.UnsupportedCertificateVersion;
        version = @fromBackingInt(@intCast(n[0]));
    }
    _ = try expect(&tbs, der.tag.integer); // serialNumber
    const tbs_alg = try expect(&tbs, der.tag.sequence);
    if (!mem.eql(u8, tbs_alg, outer_alg)) return error.CertificateSignatureAlgorithmMismatch;
    const signature_algorithm = try parseSignatureAlgorithm(outer_alg);

    const issuer = try expect(&tbs, der.tag.sequence);
    var validity = try expectSeq(&tbs);
    const not_before = try parseTime(&validity);
    const not_after = try parseTime(&validity);
    try finish(validity);
    const subject = try expect(&tbs, der.tag.sequence);

    const spki_start = tbs.i;
    var spki = try expectSeq(&tbs);
    const spki_bytes = tbs.buf[spki_start..tbs.i];
    const public_key_algorithm = try parsePublicKeyAlgorithm(try expect(&spki, der.tag.sequence));
    const public_key = try takeBitString(&spki);
    try finish(spki);

    // issuerUniqueID [1] and subjectUniqueID [2], ignored; then
    // extensions [3].
    var subject_alt_name: []const u8 = "";
    var basic_constraints: ?BasicConstraints = null;
    var key_usage: ?u16 = null;
    var name_constraints: []const u8 = "";
    var unhandled_critical_extension = false;
    if (version != .v1) {
        if (tbs.peek() == der.tag.contextPrimitive(1)) _ = tbs.takeAny() catch return error.CertificateFieldHasInvalidLength;
        if (tbs.peek() == der.tag.contextPrimitive(2)) _ = tbs.takeAny() catch return error.CertificateFieldHasInvalidLength;
        if (tbs.peek() == der.tag.contextConstructed(3)) {
            var wrapper: der.Reader = .init(try expect(&tbs, der.tag.contextConstructed(3)));
            var extensions = try expectSeq(&wrapper);
            try finish(wrapper);
            const all_extensions = extensions;
            while (!extensions.atEnd()) {
                const ext_start = extensions.i;
                var ext = try expectSeq(&extensions);
                const ext_id = try expect(&ext, der.tag.oid);
                // RFC 5280 section 4.2: "A certificate MUST NOT include more
                // than one instance of a particular extension."
                var earlier = all_extensions;
                while (earlier.i < ext_start) {
                    var e = try expectSeq(&earlier);
                    if (mem.eql(u8, try expect(&e, der.tag.oid), ext_id)) return error.CertificateHasDuplicateExtension;
                }
                const critical = if (ext.peek() == 0x01) try parseBoolean(&ext) else false;
                const value = try expect(&ext, der.tag.octet_string);
                try finish(ext);
                var v: der.Reader = .init(value);
                if (mem.eql(u8, ext_id, oid.subject_alt_name)) {
                    subject_alt_name = try expect(&v, der.tag.sequence);
                } else if (mem.eql(u8, ext_id, oid.basic_constraints)) {
                    var bc = try expectSeq(&v);
                    const ca = if (bc.peek() == 0x01) try parseBoolean(&bc) else false;
                    var path_len: ?u32 = null;
                    if (bc.peek() == der.tag.integer) {
                        const n = bc.takeUnsignedInteger() catch return error.CertificateFieldHasInvalidLength;
                        if (n.len > 4) return error.CertificateFieldHasInvalidLength;
                        var x: u32 = 0;
                        for (n) |b| x = x << 8 | b;
                        path_len = x;
                    }
                    try finish(bc);
                    basic_constraints = .{ .ca = ca, .path_len = path_len };
                } else if (mem.eql(u8, ext_id, oid.key_usage)) {
                    // A BIT STRING of up to nine bits, named from the most
                    // significant bit of the first byte.
                    const bits = try expect(&v, der.tag.bit_string);
                    if (bits.len < 2 or bits.len > 3 or bits[0] > 7) return error.CertificateHasInvalidBitString;
                    var x: u16 = 0;
                    for (bits[1..], 0..) |b, i| x |= @as(u16, @bitReverse(b)) << @intCast(8 * i);
                    key_usage = x;
                } else if (mem.eql(u8, ext_id, oid.name_constraints)) {
                    name_constraints = try expect(&v, der.tag.sequence);
                    try checkNameConstraintsShape(name_constraints);
                } else {
                    if (critical and !mem.eql(u8, ext_id, oid.ext_key_usage) and
                        !mem.eql(u8, ext_id, oid.subject_key_identifier) and
                        !mem.eql(u8, ext_id, oid.authority_key_identifier))
                        unhandled_critical_extension = true;
                    v.i = value.len;
                }
                try finish(v);
            }
        }
    }
    try finish(tbs);

    return .{
        .raw = raw,
        .version = version,
        .tbs = tbs_bytes,
        .issuer = issuer,
        .subject = subject,
        .not_before = not_before,
        .not_after = not_after,
        .public_key_algorithm = public_key_algorithm,
        .public_key = public_key,
        .spki = spki_bytes,
        .signature_algorithm = signature_algorithm,
        .signature = signature,
        .common_name = try findCommonName(subject),
        .subject_alt_name = subject_alt_name,
        .basic_constraints = basic_constraints,
        .key_usage = key_usage,
        .name_constraints = name_constraints,
        .unhandled_critical_extension = unhandled_critical_extension,
    };
}

// -- verifying ---------------------------------------------------------------

/// `std.crypto.Certificate.Parsed.VerifyError`, the same names.
pub const VerifyError = StdCertificate.Parsed.VerifyError;

/// Checks that `issuer` issued `subject`: the names match byte for byte, as
/// in `std`; `now_sec` is within the subject's validity; and the subject's
/// signature over its TBSCertificate verifies under the issuer's key, by
/// the subject's signature algorithm. Nothing about the issuer itself --
/// its validity, its basic constraints -- is checked; that is the chain
/// builder's.
pub fn verify(subject: Certificate, issuer: Certificate, now_sec: i64) VerifyError!void {
    if (!mem.eql(u8, subject.issuer, issuer.subject)) return error.CertificateIssuerMismatch;
    if (now_sec < subject.not_before) return error.CertificateNotYetValid;
    if (now_sec > subject.not_after) return error.CertificateExpired;
    return verifySignature(subject.signature_algorithm, subject.tbs, subject.signature, issuer.public_key_algorithm, issuer.public_key);
}

/// A signature by `algorithm` over `message` under a key as a certificate
/// carries it.
pub fn verifySignature(
    algorithm: SignatureAlgorithm,
    message: []const u8,
    sig: []const u8,
    key_algorithm: PublicKeyAlgorithm,
    key: []const u8,
) VerifyError!void {
    const sha2 = crypto.hash.sha2;
    switch (algorithm) {
        .md2WithRSAEncryption, .md5WithRSAEncryption, .rsassa_pss => return error.CertificateSignatureAlgorithmUnsupported,
        // Neither is a signature by a key: one is checked against a trust
        // store by `mtc.verify`, the other is not checked at all.
        .mtc_proof, .unsigned => return error.CertificateSignatureAlgorithmUnsupported,
        inline .sha1WithRSAEncryption,
        .sha224WithRSAEncryption,
        .sha256WithRSAEncryption,
        .sha384WithRSAEncryption,
        .sha512WithRSAEncryption,
        => |a| {
            if (key_algorithm != .rsa) return error.CertificateSignatureAlgorithmMismatch;
            const Hash = switch (a) {
                .sha1WithRSAEncryption => crypto.hash.Sha1,
                .sha224WithRSAEncryption => sha2.Sha224,
                .sha256WithRSAEncryption => sha2.Sha256,
                .sha384WithRSAEncryption => sha2.Sha384,
                .sha512WithRSAEncryption => sha2.Sha512,
                else => unreachable,
            };
            const pk = rsa.PublicKey.fromPkcs1Der(key) catch return error.CertificatePublicKeyInvalid;
            rsa.pkcs1v1_5.Signer(Hash).verify(sig, message, pk) catch return error.CertificateSignatureInvalid;
        },
        inline .ecdsa_with_SHA224, .ecdsa_with_SHA256, .ecdsa_with_SHA384, .ecdsa_with_SHA512 => |a| {
            const curve = switch (key_algorithm) {
                .ec => |c| c,
                else => return error.CertificateSignatureAlgorithmMismatch,
            };
            const Hash = switch (a) {
                .ecdsa_with_SHA224 => sha2.Sha224,
                .ecdsa_with_SHA256 => sha2.Sha256,
                .ecdsa_with_SHA384 => sha2.Sha384,
                .ecdsa_with_SHA512 => sha2.Sha512,
                else => unreachable,
            };
            switch (curve) {
                inline .p256, .p384, .p521 => |c| {
                    // P-256 and P-384 through std's ECDSA; P-521 through
                    // this library's, which std has no curve for.
                    const Ecdsa = switch (c) {
                        .p256 => crypto.sign.ecdsa.Ecdsa(crypto.ecc.P256, Hash),
                        .p384 => crypto.sign.ecdsa.Ecdsa(crypto.ecc.P384, Hash),
                        .p521 => ecdsa.Ecdsa(@import("p521.zig").P521, Hash),
                    };
                    const s = Ecdsa.Signature.fromDer(sig) catch return error.CertificateSignatureInvalid;
                    const pk = Ecdsa.PublicKey.fromSec1(key) catch return error.CertificatePublicKeyInvalid;
                    s.verify(message, pk) catch return error.CertificateSignatureInvalid;
                },
            }
        },
        .ed25519 => {
            if (key_algorithm != .ed25519) return error.CertificateSignatureAlgorithmMismatch;
            const Ed25519 = crypto.sign.Ed25519;
            if (key.len != Ed25519.PublicKey.encoded_length) return error.CertificatePublicKeyInvalid;
            if (sig.len != Ed25519.Signature.encoded_length) return error.CertificateSignatureInvalidLength;
            const pk = Ed25519.PublicKey.fromBytes(key[0..Ed25519.PublicKey.encoded_length].*) catch
                return error.CertificatePublicKeyInvalid;
            const s = Ed25519.Signature.fromBytes(sig[0..Ed25519.Signature.encoded_length].*);
            s.verify(message, pk) catch return error.CertificateSignatureInvalid;
        },
        inline .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => |a| {
            const M, const want: PublicKeyAlgorithm = switch (a) {
                .ml_dsa_44 => .{ crypto.sign.mldsa.MLDSA44, .ml_dsa_44 },
                .ml_dsa_65 => .{ crypto.sign.mldsa.MLDSA65, .ml_dsa_65 },
                .ml_dsa_87 => .{ crypto.sign.mldsa.MLDSA87, .ml_dsa_87 },
                else => unreachable,
            };
            if (@as(std.meta.Tag(PublicKeyAlgorithm), key_algorithm) != want) return error.CertificateSignatureAlgorithmMismatch;
            if (key.len != M.PublicKey.encoded_length) return error.CertificatePublicKeyInvalid;
            if (sig.len != M.Signature.encoded_length) return error.CertificateSignatureInvalidLength;
            const pk = M.PublicKey.fromBytes(key[0..M.PublicKey.encoded_length].*) catch
                return error.CertificatePublicKeyInvalid;
            const s = M.Signature.fromBytes(sig[0..M.Signature.encoded_length].*) catch
                return error.CertificateSignatureInvalid;
            // RFC 9881: pure ML-DSA, with the context left empty.
            s.verify(message, pk) catch return error.CertificateSignatureInvalid;
        },
    }
}

pub const VerifyHostNameError = StdCertificate.Parsed.VerifyHostNameError;

/// `std.crypto.Certificate.Parsed.verifyHostName`'s rules: when the
/// certificate has a subjectAltName, a dNSName or iPAddress in it must
/// match, and the common name is not consulted; otherwise the common name
/// must. Names compare without regard to ASCII case, and `*.` as the whole
/// leftmost label matches exactly one label.
pub fn verifyHostName(cert: Certificate, host_name: []const u8) VerifyHostNameError!void {
    if (cert.subject_alt_name.len == 0) {
        if (checkHostName(host_name, cert.common_name)) return;
        return error.CertificateHostMismatch;
    }
    var r: der.Reader = .init(cert.subject_alt_name);
    while (!r.atEnd()) {
        const name = r.takeAny() catch return error.CertificateFieldHasInvalidLength;
        switch (name.tag) {
            general_name_dns => if (checkHostName(host_name, name.contents)) return,
            general_name_ip => if (checkIpAddress(host_name, name.contents)) return,
            else => {},
        }
    }
    return error.CertificateHostMismatch;
}

fn checkHostName(host_name: []const u8, dns_name: []const u8) bool {
    if (host_name.len == 0 or dns_name.len == 0) return false;
    if (std.ascii.eqlIgnoreCase(dns_name, host_name)) return true;
    if (dns_name.len >= 3 and mem.startsWith(u8, dns_name, "*.")) {
        const suffix = dns_name[2..];
        if (mem.findScalar(u8, suffix, '*') != null) return false;
        const dot = mem.findScalar(u8, host_name, '.') orelse return false;
        return std.ascii.eqlIgnoreCase(suffix, host_name[dot + 1 ..]);
    }
    return false;
}

fn checkIpAddress(host_name: []const u8, ip: []const u8) bool {
    switch (ip.len) {
        4 => {
            const a = Io.net.Ip4Address.parse(host_name, 0) catch return false;
            return mem.eql(u8, &a.bytes, ip);
        },
        16 => {
            const a = Io.net.Ip6Address.parse(host_name, 0) catch return false;
            return mem.eql(u8, &a.bytes, ip);
        },
        else => return false,
    }
}

// -- bundles -------------------------------------------------------------------
//
// `std.crypto.Certificate.Bundle` is the type a TLS library built on `std`
// already hands around, so certificates `std` cannot parse go into it rather
// than into a bundle of this library's own. It keys its map by the subject
// Name's position in `bytes`, through a hash context that `Bundle.zig` keeps
// private; the type is still reachable through the map's own method, and is
// built here exactly as `Bundle.parseCert` builds it. That is a dependency on
// `std`'s internals, and the tests check that `Bundle.find` sees what is
// added this way and that `std`'s own loading still works beside it.

const Map = @FieldType(Bundle, "map");
const MapContext = @typeInfo(@TypeOf(Map.getOrPutContext)).@"fn".param_types[3].?;
const Slice = StdCertificate.der.Element.Slice;

pub const AddError = Allocator.Error || ParseError || error{CertificateAuthorityBundleTooBig};

/// Adds one DER certificate to `bundle`, whatever its algorithms, appending
/// it to `bundle.bytes` and indexing it by subject so `Bundle.find` returns
/// it -- unless it has expired by `now_sec`, or a certificate with the same
/// subject Name is already there, in which case it is dropped, as `std`'s
/// own loading drops both. The first certificate with a given subject wins.
///
/// **A bundle holding a certificate `std` cannot parse must not be given to
/// `std`'s verification**: `Bundle.verify`, `std.crypto.tls.Client` or
/// `std.http.Client`. They look the issuer up with `Bundle.find` and parse
/// it with `catch unreachable`, on the understanding that everything in a
/// bundle parses under `std`; an issuer lookup that lands on an ML-DSA
/// certificate is a panic in a safe build and undefined behaviour in a fast
/// one. Use `verifyWithBundle`.
pub fn addCertificate(bundle: *Bundle, gpa: Allocator, cert_der: []const u8, now_sec: i64) AddError!void {
    const cert = try parse(cert_der);
    if (now_sec > cert.not_after) return;
    if (bundle.find(cert.subject) != null) return;
    const start = std.math.cast(u32, bundle.bytes.items.len) orelse return error.CertificateAuthorityBundleTooBig;
    _ = std.math.cast(u32, start + cert_der.len) orelse return error.CertificateAuthorityBundleTooBig;
    try bundle.bytes.appendSlice(gpa, cert_der);
    errdefer bundle.bytes.items.len = start;
    const subject_start: u32 = start + @as(u32, @intCast(@intFromPtr(cert.subject.ptr) - @intFromPtr(cert_der.ptr)));
    const key: Slice = .{ .start = subject_start, .end = subject_start + @as(u32, @intCast(cert.subject.len)) };
    const gop = try bundle.map.getOrPutContext(gpa, key, MapContext{ .cb = bundle });
    gop.value_ptr.* = start;
}

/// Whether `std.crypto.Certificate.parse` can take this certificate: its
/// signature algorithm and key are ones `std` knows.
fn stdCanParse(cert: Certificate) bool {
    const sig_ok = switch (cert.signature_algorithm) {
        .ml_dsa_44, .ml_dsa_65, .ml_dsa_87, .rsassa_pss, .mtc_proof, .unsigned => false,
        else => true,
    };
    const key_ok = switch (cert.public_key_algorithm) {
        .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => false,
        else => true,
    };
    return sig_ok and key_ok;
}

pub const AddPemError = AddError || std.base64.Error || error{MissingEndCertificateMarker};

/// Adds every `CERTIFICATE` block in PEM text, in order. A certificate
/// `std` can parse goes in exactly as `std`'s own loaders put it, through
/// `Bundle.parseCert`; one it cannot -- an ML-DSA key or signature -- goes
/// in through `addCertificate`, and **the warning there applies to the
/// bundle from then on**. Either way the first certificate with a given
/// subject Name wins, and expired ones are dropped: when a classical CA and
/// an ML-DSA CA share a subject Name, whichever comes first in the text is
/// the one `Bundle.find` and `verifyWithBundle` use.
pub fn addCertsFromPem(bundle: *Bundle, gpa: Allocator, text: []const u8, now_sec: i64) AddPemError!void {
    const begin = "-----BEGIN CERTIFICATE-----";
    const end = "-----END CERTIFICATE-----";
    const decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");
    var i: usize = 0;
    while (mem.findPos(u8, text, i, begin)) |b| {
        const body = b + begin.len;
        const e = mem.findPos(u8, text, body, end) orelse return error.MissingEndCertificateMarker;
        i = e + end.len;
        const encoded = text[body..e];
        const max = decoder.calcSizeUpperBound(encoded.len);
        const start = std.math.cast(u32, bundle.bytes.items.len) orelse return error.CertificateAuthorityBundleTooBig;
        _ = std.math.cast(u32, start + max) orelse return error.CertificateAuthorityBundleTooBig;
        try bundle.bytes.ensureUnusedCapacity(gpa, max);
        const len = try decoder.decode(bundle.bytes.allocatedSlice()[start..][0..max], encoded);
        const cert_der = bundle.bytes.allocatedSlice()[start..][0..len];
        const cert = parse(cert_der) catch |err| switch (err) {
            // As `std` does: a certificate of a kind nobody knows is
            // skipped, and the rest of the bundle still loads.
            error.CertificateHasUnrecognizedObjectId => continue,
            else => |x| return x,
        };
        if (stdCanParse(cert)) {
            bundle.bytes.items.len = start + len;
            bundle.parseCert(gpa, start, now_sec) catch |err| {
                bundle.bytes.items.len = start;
                return switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                    // std rejects what this parser took, or the other way
                    // round; say so in this parser's terms.
                    else => error.CertificateFieldHasInvalidLength,
                };
            };
        } else {
            // `addCertificate` appends, so give it a copy of bytes that
            // are past the end of the list and may be overwritten.
            const copy = try gpa.dupe(u8, cert_der);
            defer gpa.free(copy);
            try addCertificate(bundle, gpa, copy, now_sec);
        }
    }
}

pub const AddFileError = AddPemError || Io.Dir.ReadFileAllocError;

/// `addCertsFromPem` over a file, at most `max_bytes` of it.
pub fn addCertsFromFilePath(
    bundle: *Bundle,
    gpa: Allocator,
    io: Io,
    dir: Io.Dir,
    sub_path: []const u8,
    now_sec: i64,
    max_bytes: usize,
) AddFileError!void {
    const text = try dir.readFileAlloc(io, sub_path, gpa, .limited(max_bytes));
    defer gpa.free(text);
    return addCertsFromPem(bundle, gpa, text, now_sec);
}

/// `addCertsFromFilePath` for an absolute path.
pub fn addCertsFromFilePathAbsolute(
    bundle: *Bundle,
    gpa: Allocator,
    io: Io,
    abs_path: []const u8,
    now_sec: i64,
    max_bytes: usize,
) AddFileError!void {
    std.debug.assert(std.fs.path.isAbsolute(abs_path));
    return addCertsFromFilePath(bundle, gpa, io, .cwd(), abs_path, now_sec, max_bytes);
}

pub const BundleVerifyError = VerifyError || error{CertificateIssuerNotFound};

/// `Bundle.verify` for any subject, whatever the bundle holds: the issuer is
/// found by `Bundle.find` and parsed with this module's parser, which takes
/// every certificate `std`'s does and the ML-DSA ones it does not. Use this,
/// and never `std`'s `Bundle.verify`, `std.crypto.tls.Client` or
/// `std.http.Client`, on a bundle that `addCertificate` or
/// `addCertsFromPem` has put such a certificate into: see
/// `addCertificate`.
///
/// It checks one link and nothing about the trust anchor it ends at: a path
/// wants `anchorFor` and then `checkPath`.
pub fn verifyWithBundle(bundle: Bundle, subject: Certificate, now_sec: i64) BundleVerifyError!void {
    _ = try anchorFor(bundle, subject, now_sec);
}

/// `verifyWithBundle`, returning the certificate in `bundle` that issued
/// `subject`, so that it can end the path given to `checkPath`. It points
/// into `bundle.bytes`.
pub fn anchorFor(bundle: Bundle, subject: Certificate, now_sec: i64) BundleVerifyError!Certificate {
    const index = bundle.find(subject.issuer) orelse return error.CertificateIssuerNotFound;
    // Everything in a bundle was parsed on the way in, by `std` or by this.
    const issuer = parseAt(bundle.bytes.items, index) catch return error.CertificateIssuerNotFound;
    try verify(subject, issuer, now_sec);
    return issuer;
}

// -- paths ---------------------------------------------------------------------

pub const PathError = error{
    /// A certificate that issued another is not a CA: it has no
    /// basicConstraints with cA set (RFC 5280 section 6.1.4 (k)).
    CertificateIssuerNotCa,
    /// A certificate that issued another has a keyUsage without
    /// keyCertSign (section 6.1.4 (n)).
    CertificateIssuerKeyUsageInvalid,
    /// More intermediate CAs below a CA than its pathLenConstraint allows
    /// (section 6.1.4 (l) and (m)).
    CertificatePathTooLong,
    /// A critical extension this module does not process (section 4.2).
    CertificateHasUnhandledCriticalExtension,
    /// A name outside a CA's permitted subtrees, or inside its excluded
    /// ones (section 4.2.1.10).
    CertificateNameNotPermitted,
    /// A name constraint on a kind of name other than a DNS name or an IP
    /// address, which this module cannot check and so does not pass.
    CertificateNameConstraintUnsupported,
};

/// RFC 5280 section 6.1's checks on a path that has already been checked
/// link by link with `verify` or `anchorFor`, all but the signatures and
/// validity those check: `path[0]` is the end entity, each certificate is
/// issued by the one after it, and the last is the trust anchor. A path of
/// one, a trusted certificate on its own, is checked only for unhandled
/// critical extensions.
///
/// - Every certificate's critical extensions are ones this module
///   processes.
/// - Every issuer, the trust anchor included, is a CA: basicConstraints
///   with cA set. A trust anchor without basicConstraints passes if it is a
///   version 1 certificate or its keyUsage allows keyCertSign, as OpenSSL
///   has it; an intermediate does not.
/// - An issuer with a keyUsage has keyCertSign in it.
/// - No issuer has more intermediates below it than its pathLenConstraint;
///   self-issued intermediates are not counted.
/// - Every issuer's nameConstraints, the trust anchor's included, hold for
///   every certificate below it but self-issued intermediates: for the DNS
///   names and IP addresses in its subjectAltName, and for an end entity
///   without one, for its common name taken as a DNS name, since that is
///   what `verifyHostName` matches then. A constraint on any other kind of
///   name fails with `error.CertificateNameConstraintUnsupported`.
///
/// Certificate policies are not processed, so a critical policy extension
/// fails as unhandled.
pub fn checkPath(path: []const Certificate) PathError!void {
    for (path) |c| if (c.unhandled_critical_extension) return error.CertificateHasUnhandledCriticalExtension;
    var below: u32 = 0;
    for (path[@min(1, path.len)..], 1..) |ca, i| {
        if (ca.basic_constraints) |bc| {
            if (!bc.ca) return error.CertificateIssuerNotCa;
            if (bc.path_len) |max| if (below > max) return error.CertificatePathTooLong;
        } else {
            const anchor = i == path.len - 1;
            const signs = if (ca.key_usage) |ku| ku & key_usage_key_cert_sign != 0 else false;
            if (!anchor or !(ca.version == .v1 or signs)) return error.CertificateIssuerNotCa;
        }
        if (ca.key_usage) |ku| if (ku & key_usage_key_cert_sign == 0) return error.CertificateIssuerKeyUsageInvalid;
        if (ca.name_constraints.len != 0) {
            for (path[0..i], 0..) |sub, j| {
                if (j != 0 and selfIssued(sub)) continue;
                try checkNames(ca.name_constraints, sub, j == 0);
            }
        }
        if (!selfIssued(ca)) below +|= 1;
    }
}

fn selfIssued(c: Certificate) bool {
    return mem.eql(u8, c.issuer, c.subject);
}

/// `sub`'s names against one CA's NameConstraints, whose shape `parse` has
/// checked.
fn checkNames(nc: []const u8, sub: Certificate, end_entity: bool) PathError!void {
    var r: der.Reader = .init(nc);
    const permitted = if (r.peek() == der.tag.contextConstructed(0)) r.take(der.tag.contextConstructed(0)) catch unreachable else "";
    const excluded = if (r.peek() == der.tag.contextConstructed(1)) r.take(der.tag.contextConstructed(1)) catch unreachable else "";

    // Every constraint first, so that one this cannot check fails whatever
    // names the certificate has.
    for ([_][]const u8{ permitted, excluded }) |subtrees| {
        var it: der.Reader = .init(subtrees);
        while (!it.atEnd()) {
            var subtree: der.Reader = .init(it.take(der.tag.sequence) catch unreachable);
            const base = subtree.takeAny() catch unreachable;
            // minimum and maximum: RFC 5280 has minimum be zero and
            // maximum absent, and DER leaves the default unwritten.
            if (!subtree.atEnd()) return error.CertificateNameConstraintUnsupported;
            switch (base.tag) {
                general_name_dns => {},
                general_name_ip => if (base.contents.len != 8 and base.contents.len != 32)
                    return error.CertificateNameConstraintUnsupported,
                else => return error.CertificateNameConstraintUnsupported,
            }
        }
    }

    if (sub.subject_alt_name.len == 0) {
        if (end_entity and sub.common_name.len != 0)
            try checkName(permitted, excluded, general_name_dns, sub.common_name);
        return;
    }
    var names: der.Reader = .init(sub.subject_alt_name);
    while (!names.atEnd()) {
        const name = names.takeAny() catch return error.CertificateNameNotPermitted;
        switch (name.tag) {
            general_name_dns, general_name_ip => try checkName(permitted, excluded, name.tag, name.contents),
            else => {},
        }
    }
}

/// One name: outside every excluded subtree of its kind, and inside one of
/// the permitted ones if there are any of its kind.
fn checkName(permitted: []const u8, excluded: []const u8, kind: u8, name: []const u8) PathError!void {
    var it: der.Reader = .init(excluded);
    while (!it.atEnd()) {
        var subtree: der.Reader = .init(it.take(der.tag.sequence) catch unreachable);
        const base = subtree.takeAny() catch unreachable;
        if (base.tag != kind) continue;
        const hit = if (kind == general_name_dns) dnsExcluded(name, base.contents) else ipWithin(name, base.contents);
        if (hit) return error.CertificateNameNotPermitted;
    }
    var constrained = false;
    it = .init(permitted);
    while (!it.atEnd()) {
        var subtree: der.Reader = .init(it.take(der.tag.sequence) catch unreachable);
        const base = subtree.takeAny() catch unreachable;
        if (base.tag != kind) continue;
        constrained = true;
        const hit = if (kind == general_name_dns) dnsWithin(name, base.contents) else ipWithin(name, base.contents);
        if (hit) return;
    }
    if (constrained) return error.CertificateNameNotPermitted;
}

/// RFC 5280 section 4.2.1.10, as OpenSSL reads it: a constraint is a domain
/// and everything under it, or with a leading dot, only what is under it.
/// The empty constraint is every name. A wildcard is taken literally, so
/// `*.example.com` is under `example.com`.
fn dnsWithin(name: []const u8, constraint: []const u8) bool {
    if (constraint.len == 0) return true;
    if (name.len < constraint.len) return false;
    const tail = name[name.len - constraint.len ..];
    if (!std.ascii.eqlIgnoreCase(tail, constraint)) return false;
    if (constraint[0] == '.') return name.len > constraint.len;
    return name.len == constraint.len or name[name.len - constraint.len - 1] == '.';
}

/// `dnsWithin`, and also a wildcard that could stand for a name inside the
/// constraint: `*.example.com` against an excluded `foo.example.com`, which
/// OpenSSL lets through.
fn dnsExcluded(name: []const u8, constraint: []const u8) bool {
    if (dnsWithin(name, constraint)) return true;
    if (!mem.startsWith(u8, name, "*.") or constraint.len == 0 or constraint[0] == '.') return false;
    const base = name[2..];
    const dot = mem.findScalar(u8, constraint, '.') orelse return false;
    return dot > 0 and std.ascii.eqlIgnoreCase(constraint[dot + 1 ..], base);
}

/// An address against an address and mask of the same family.
fn ipWithin(ip: []const u8, constraint: []const u8) bool {
    if (constraint.len != 2 * ip.len) return false;
    const net = constraint[0..ip.len];
    const mask = constraint[ip.len..];
    for (ip, net, mask) |a, n, m| if (a & m != n & m) return false;
    return true;
}

// -- tests -------------------------------------------------------------------
//
// Certificates from OpenSSL, and parity with `std`, are in `tests/x509.zig`.

test "days_from_civil" {
    try testing.expectEqual(@as(i64, 0), daysFromCivil(1970, 1, 1));
    try testing.expectEqual(@as(i64, 11016), daysFromCivil(2000, 2, 29));
    try testing.expectEqual(@as(i64, -1), daysFromCivil(1969, 12, 31));
    try testing.expectEqual(@as(i64, 56978), daysFromCivil(2126, 1, 1));
}

test "times" {
    var r: der.Reader = .init("\x17\x0d" ++ "491231235959Z");
    try testing.expectEqual(@as(i64, 2524607999), try parseTime(&r));
    r = .init("\x17\x0d" ++ "500101000000Z");
    try testing.expectEqual(@as(i64, -631152000), try parseTime(&r));
    r = .init("\x18\x0f" ++ "21260101000000Z");
    try testing.expectEqual(@as(i64, 56978 * 86400), try parseTime(&r));
    for ([_][]const u8{ "\x17\x0d" ++ "490230000000Z", "\x17\x0d" ++ "491231245959Z", "\x17\x0b" ++ "4912312359Z", "\x17\x0d" ++ "4912312359590", "\x18\x0e" ++ "2126010100000Z" }) |bad| {
        r = .init(bad);
        try testing.expectError(error.CertificateTimeInvalid, parseTime(&r));
    }
}

test "DNS name constraints" {
    try testing.expect(dnsWithin("example.com", "example.com"));
    try testing.expect(dnsWithin("www.EXAMPLE.com", "example.COM"));
    try testing.expect(!dnsWithin("notexample.com", "example.com"));
    try testing.expect(!dnsWithin("example.com", ".example.com"));
    try testing.expect(dnsWithin("a.example.com", ".example.com"));
    try testing.expect(dnsWithin("anything", ""));
    try testing.expect(dnsWithin("*.example.com", "example.com"));
    try testing.expect(!dnsWithin("*.example.com", "foo.example.com"));
    try testing.expect(dnsExcluded("*.example.com", "foo.example.com"));
    try testing.expect(!dnsExcluded("*.example.com", "a.foo.example.com"));
    try testing.expect(!dnsExcluded("*.example.com", ".foo.example.com"));
    try testing.expect(!dnsExcluded("www.example.com", "foo.example.com"));
}

test "IP address constraints" {
    try testing.expect(ipWithin("\x0a\x01\x02\x03", "\x0a\x00\x00\x00\xff\x00\x00\x00"));
    try testing.expect(!ipWithin("\x0b\x01\x02\x03", "\x0a\x00\x00\x00\xff\x00\x00\x00"));
    try testing.expect(!ipWithin("\x0a\x01\x02\x03", &@as([32]u8, @splat(0x0a))));
}

test "host names, as std has them" {
    try testing.expect(checkHostName("ziglang.org", "Ziglang.org"));
    try testing.expect(checkHostName("bar.ziglang.org", "*.ziglang.org"));
    try testing.expect(!checkHostName("foo.bar.ziglang.org", "*.ziglang.org"));
    try testing.expect(!checkHostName("ziglang.org", "*.ziglang.org"));
    try testing.expect(!checkHostName("foo.ziglang.org", "f*.ziglang.org"));
    try testing.expect(!checkHostName("a.b.c", "*.*.c"));
    try testing.expect(!checkHostName("", "a"));
    try testing.expect(checkIpAddress("127.0.0.1", "\x7f\x00\x00\x01"));
    try testing.expect(!checkIpAddress("127.0.0.2", "\x7f\x00\x00\x01"));
}
