// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! `x509` against certificates OpenSSL 3.5 issued (`vectors/x509/make.sh`):
//! ML-DSA roots and chains, mixed ML-DSA and ECDSA chains in both
//! directions, classical RSA and ECDSA chains checked for parity with
//! `std.crypto.Certificate`, and the bundle loaders.

const std = @import("std");
const testing = std.testing;
const Allocator = std.mem.Allocator;

const x509 = @import("std_crypto_ext").x509;
const StdCertificate = std.crypto.Certificate;

/// 2027-01-01T00:00:00Z: inside every fixture's validity but expired.pem's.
const now: i64 = 1798761600;

fn pem(comptime name: []const u8) []const u8 {
    return @embedFile("vectors/x509/" ++ name ++ ".pem");
}

/// The DER of a fixture, decoded into `buf`.
fn derOf(buf: []u8, text: []const u8) []u8 {
    const begin = "-----BEGIN CERTIFICATE-----";
    const end = "-----END CERTIFICATE-----";
    const b = std.mem.find(u8, text, begin).? + begin.len;
    const e = std.mem.findPos(u8, text, b, end).?;
    const decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");
    const len = decoder.decode(buf, text[b..e]) catch unreachable;
    return buf[0..len];
}

const all = .{
    "mldsa44-root",   "mldsa65-root",      "mldsa87-root", "p256-ca",        "p384-ca",
    "rsa-ca",         "ed25519-root",      "shared-p256",  "shared-mldsa44", "mldsa-by-mldsa",
    "mldsa-by-p256",  "p256-by-mldsa",     "rsa-by-rsa",   "p384-by-p384",   "expired",
    "by-shared-p256", "by-shared-mldsa44", "cn-only",      "p521-ca",        "p521-by-p521",
    "mldsa-by-p521",
};

test "every fixture parses, and every truncation of it is an error" {
    var buf: [16384]u8 = undefined;
    inline for (all) |name| {
        const cert_der = derOf(&buf, pem(name));
        const cert = try x509.parse(cert_der);
        try testing.expectEqual(cert_der.len, cert.raw.len);
        for (0..cert_der.len) |i| {
            if (x509.parse(cert_der[0..i])) |_| {
                std.debug.print("{s}: a truncation to {d} of {d} bytes parsed\n", .{ name, i, cert_der.len });
                return error.TestUnexpectedResult;
            } else |_| {}
        }
    }
}

test "the algorithms are what OpenSSL was asked for" {
    var buf: [16384]u8 = undefined;
    const Case = struct { []const u8, x509.SignatureAlgorithm, std.meta.Tag(x509.PublicKeyAlgorithm) };
    inline for (.{
        Case{ pem("mldsa44-root"), .ml_dsa_44, .ml_dsa_44 },
        Case{ pem("mldsa65-root"), .ml_dsa_65, .ml_dsa_65 },
        Case{ pem("mldsa87-root"), .ml_dsa_87, .ml_dsa_87 },
        Case{ pem("p256-ca"), .ecdsa_with_SHA256, .ec },
        Case{ pem("p384-ca"), .ecdsa_with_SHA384, .ec },
        Case{ pem("rsa-ca"), .sha256WithRSAEncryption, .rsa },
        Case{ pem("ed25519-root"), .ed25519, .ed25519 },
        Case{ pem("mldsa-by-p256"), .ecdsa_with_SHA256, .ml_dsa_44 },
        Case{ pem("p256-by-mldsa"), .ml_dsa_87, .ec },
    }) |c| {
        const cert = try x509.parse(derOf(&buf, c[0]));
        try testing.expectEqual(c[1], cert.signature_algorithm);
        try testing.expectEqual(c[2], @as(std.meta.Tag(x509.PublicKeyAlgorithm), cert.public_key_algorithm));
        try testing.expectEqual(x509.Version.v3, cert.version);
    }
}

fn verifyPair(comptime subject: []const u8, comptime issuer: []const u8, at: i64) x509.VerifyError!void {
    var sbuf: [16384]u8 = undefined;
    var ibuf: [16384]u8 = undefined;
    const s = x509.parse(derOf(&sbuf, pem(subject))) catch unreachable;
    const i = x509.parse(derOf(&ibuf, pem(issuer))) catch unreachable;
    return x509.verify(s, i, at);
}

test "roots verify under their own keys, and chains under their issuers" {
    inline for (.{ "mldsa44-root", "mldsa65-root", "mldsa87-root", "p256-ca", "p384-ca", "rsa-ca", "ed25519-root" }) |root| {
        try verifyPair(root, root, now);
    }
    try verifyPair("mldsa-by-mldsa", "mldsa65-root", now);
    try verifyPair("mldsa-by-p256", "p256-ca", now);
    try verifyPair("p256-by-mldsa", "mldsa87-root", now);
    try verifyPair("rsa-by-rsa", "rsa-ca", now);
    try verifyPair("p384-by-p384", "p384-ca", now);
    try verifyPair("cn-only", "mldsa44-root", now);
    try verifyPair("p521-ca", "p521-ca", now);
    try verifyPair("p521-by-p521", "p521-ca", now);
    try verifyPair("mldsa-by-p521", "p521-ca", now);
}

test "P-521, which std parses and will not verify, verifies here" {
    var sbuf: [16384]u8 = undefined;
    var ibuf: [16384]u8 = undefined;
    const sder = derOf(&sbuf, pem("p521-by-p521"));
    const ider = derOf(&ibuf, pem("p521-ca"));
    const theirs = try StdCertificate.parse(.{ .buffer = sder, .index = 0 });
    const std_issuer = try StdCertificate.parse(.{ .buffer = ider, .index = 0 });
    try testing.expectError(error.CertificateSignatureNamedCurveUnsupported, theirs.verify(std_issuer, now));
    const ours = try x509.parse(sder);
    try testing.expectEqual(x509.SignatureAlgorithm.ecdsa_with_SHA512, ours.signature_algorithm);
    try testing.expectEqual(x509.NamedCurve.p521, ours.public_key_algorithm.ec);
    try x509.verify(ours, try x509.parse(ider), now);
}

test "the errors std names, where std would give them" {
    try testing.expectError(error.CertificateExpired, verifyPair("expired", "mldsa44-root", now));
    try testing.expectError(error.CertificateNotYetValid, verifyPair("mldsa-by-mldsa", "mldsa65-root", now - 2 * 365 * 86400));
    try testing.expectError(error.CertificateIssuerMismatch, verifyPair("mldsa-by-mldsa", "mldsa44-root", now));
    // The same subject Name, so only the key's algorithm differs.
    try testing.expectError(error.CertificateSignatureAlgorithmMismatch, verifyPair("by-shared-mldsa44", "shared-p256", now));
    try testing.expectError(error.CertificateSignatureAlgorithmMismatch, verifyPair("by-shared-p256", "shared-mldsa44", now));
}

test "a changed byte in the signature or the signed bytes is refused" {
    var sbuf: [16384]u8 = undefined;
    var ibuf: [16384]u8 = undefined;
    inline for (.{
        .{ "mldsa-by-mldsa", "mldsa65-root" },
        .{ "mldsa-by-p256", "p256-ca" },
        .{ "p256-by-mldsa", "mldsa87-root" },
        .{ "rsa-by-rsa", "rsa-ca" },
        .{ "p384-by-p384", "p384-ca" },
        .{ "p521-by-p521", "p521-ca" },
    }) |c| {
        const sder = derOf(&sbuf, pem(c[0]));
        const issuer = try x509.parse(derOf(&ibuf, pem(c[1])));
        // The last byte is inside the signature; a byte of the validity is
        // inside what it signs, and changes no structure.
        const original = try x509.parse(sder);
        const in_sig = sder.len - 1;
        const in_tbs = @intFromPtr(original.subject.ptr) - @intFromPtr(sder.ptr) + original.subject.len - 1;
        for ([_]usize{ in_sig, in_tbs }) |at| {
            sder[at] ^= 1;
            defer sder[at] ^= 1;
            const tampered = try x509.parse(sder);
            try testing.expectError(error.CertificateSignatureInvalid, x509.verify(tampered, issuer, now));
        }
    }
}

test "classical certificates parse and verify as std has them" {
    var sbuf: [16384]u8 = undefined;
    var ibuf: [16384]u8 = undefined;
    inline for (.{
        .{ "rsa-by-rsa", "rsa-ca" },
        .{ "p384-by-p384", "p384-ca" },
        .{ "rsa-ca", "rsa-ca" },
        .{ "p256-ca", "p256-ca" },
        .{ "ed25519-root", "ed25519-root" },
    }) |c| {
        const sder = derOf(&sbuf, pem(c[0]));
        const ider = derOf(&ibuf, pem(c[1]));
        const ours = try x509.parse(sder);
        const theirs = try StdCertificate.parse(.{ .buffer = sder, .index = 0 });
        try testing.expectEqualSlices(u8, theirs.issuer(), ours.issuer);
        try testing.expectEqualSlices(u8, theirs.subject(), ours.subject);
        try testing.expectEqualSlices(u8, theirs.commonName(), ours.common_name);
        // std gives the GeneralNames SEQUENCE whole; this, its contents.
        if (theirs.subjectAltName().len == 0) {
            try testing.expectEqual(@as(usize, 0), ours.subject_alt_name.len);
        } else {
            var r: @import("der").Reader = .init(theirs.subjectAltName());
            try testing.expectEqualSlices(u8, try r.take(0x30), ours.subject_alt_name);
        }
        try testing.expectEqualSlices(u8, theirs.signature(), ours.signature);
        try testing.expectEqualSlices(u8, theirs.message(), ours.tbs);
        try testing.expectEqualSlices(u8, theirs.pubKey(), ours.public_key);
        try testing.expectEqual(@as(i64, @intCast(theirs.validity.not_before)), ours.not_before);
        try testing.expectEqual(@as(i64, @intCast(theirs.validity.not_after)), ours.not_after);

        const std_issuer = try StdCertificate.parse(.{ .buffer = ider, .index = 0 });
        try theirs.verify(std_issuer, now);
        try x509.verify(ours, try x509.parse(ider), now);
    }
}

test "std cannot parse the ML-DSA ones, which is why this exists" {
    var buf: [16384]u8 = undefined;
    inline for (.{ "mldsa44-root", "mldsa-by-p256", "p256-by-mldsa" }) |name| {
        const d = derOf(&buf, pem(name));
        try testing.expectError(error.CertificateHasUnrecognizedObjectId, StdCertificate.parse(.{ .buffer = d, .index = 0 }));
    }
}

test "host names" {
    var buf: [16384]u8 = undefined;
    const c = try x509.parse(derOf(&buf, pem("mldsa-by-mldsa")));
    try x509.verifyHostName(c, "mldsa.example");
    try x509.verifyHostName(c, "MLDSA.Example");
    try x509.verifyHostName(c, "a.wild.example");
    try x509.verifyHostName(c, "192.0.2.7");
    try testing.expectError(error.CertificateHostMismatch, x509.verifyHostName(c, "b.a.wild.example"));
    try testing.expectError(error.CertificateHostMismatch, x509.verifyHostName(c, "wild.example"));
    try testing.expectError(error.CertificateHostMismatch, x509.verifyHostName(c, "192.0.2.8"));
    try testing.expectError(error.CertificateHostMismatch, x509.verifyHostName(c, "other.example"));
    var it = c.dnsNames();
    try testing.expectEqualStrings("mldsa.example", it.next().?);
    try testing.expectEqualStrings("*.wild.example", it.next().?);
    try testing.expectEqual(@as(?[]const u8, null), it.next());

    // With no subjectAltName the common name is used; with one it is not.
    var buf2: [16384]u8 = undefined;
    const cn = try x509.parse(derOf(&buf2, pem("cn-only")));
    try x509.verifyHostName(cn, "cn-only.example");
    try testing.expectError(error.CertificateHostMismatch, x509.verifyHostName(c, "mldsa.example.org"));

    // std agrees on a classical certificate.
    const rsa_der = derOf(&buf, pem("rsa-by-rsa"));
    const theirs = try StdCertificate.parse(.{ .buffer = rsa_der, .index = 0 });
    const ours = try x509.parse(rsa_der);
    for ([_][]const u8{ "rsa.example", "x.rsa.example", "example" }) |host| {
        const a = if (theirs.verifyHostName(host)) |_| true else |_| false;
        const b = if (x509.verifyHostName(ours, host)) |_| true else |_| false;
        try testing.expectEqual(a, b);
    }
}

fn joined(gpa: Allocator, comptime names: anytype) ![]u8 {
    var list: std.ArrayList(u8) = .empty;
    inline for (names) |name| try list.appendSlice(gpa, pem(name));
    return list.toOwnedSlice(gpa);
}

test "a bundle takes both kinds, in file order, and verifies through either" {
    const gpa = testing.allocator;
    const text = try joined(gpa, .{ "mldsa65-root", "p256-ca", "mldsa87-root", "rsa-ca", "expired", "p384-ca", "mldsa44-root" });
    defer gpa.free(text);

    var bundle: x509.Bundle = .empty;
    defer bundle.deinit(gpa);
    try x509.addCertsFromPem(&bundle, gpa, text, now);

    // Every CA, and not the expired leaf, in the order the file has them.
    var buf: [16384]u8 = undefined;
    var offset: u32 = 0;
    inline for (.{ "mldsa65-root", "p256-ca", "mldsa87-root", "rsa-ca", "p384-ca", "mldsa44-root" }) |name| {
        const want = derOf(&buf, pem(name));
        const at = bundle.find((try x509.parse(want)).subject).?;
        try testing.expectEqual(offset, at);
        try testing.expectEqualSlices(u8, want, bundle.bytes.items[at..][0..want.len]);
        offset += @intCast(want.len);
    }
    try testing.expectEqual(offset, @as(u32, @intCast(bundle.bytes.items.len)));

    var lbuf: [16384]u8 = undefined;
    inline for (.{ "mldsa-by-mldsa", "mldsa-by-p256", "p256-by-mldsa", "rsa-by-rsa", "p384-by-p384", "cn-only" }) |leaf| {
        try x509.verifyWithBundle(bundle, try x509.parse(derOf(&lbuf, pem(leaf))), now);
    }
    try testing.expectError(
        error.CertificateIssuerNotFound,
        x509.verifyWithBundle(bundle, try x509.parse(derOf(&lbuf, pem("by-shared-p256"))), now),
    );
}

test "std's own loading still works beside what this adds" {
    const gpa = testing.allocator;
    var bundle: x509.Bundle = .empty;
    defer bundle.deinit(gpa);
    // Enough certificates, alternating kinds, to make the map grow and
    // rehash several times through both paths.
    for (0..3) |_| {
        const text = try joined(gpa, .{ "mldsa44-root", "rsa-ca", "mldsa65-root", "p256-ca", "mldsa87-root", "p384-ca", "ed25519-root", "shared-mldsa44" });
        defer gpa.free(text);
        try x509.addCertsFromPem(&bundle, gpa, text, now);
    }
    var buf: [16384]u8 = undefined;
    inline for (.{ "mldsa44-root", "rsa-ca", "mldsa65-root", "p256-ca", "mldsa87-root", "p384-ca", "ed25519-root", "shared-mldsa44" }) |name| {
        try testing.expect(bundle.find((try x509.parse(derOf(&buf, pem(name)))).subject) != null);
    }
    // Duplicates were dropped: eight certificates, once each.
    try testing.expectEqual(@as(u32, 8), bundle.map.count());

    // And std's own Bundle.verify, on a classical subject whose issuer is
    // classical, is unaffected.
    var lbuf: [16384]u8 = undefined;
    const leaf_der = derOf(&lbuf, pem("rsa-by-rsa"));
    try bundle.verify(try StdCertificate.parse(.{ .buffer = leaf_der, .index = 0 }), now);
}

test "two CAs with one subject Name: the first in the file wins" {
    const gpa = testing.allocator;
    var lbuf: [16384]u8 = undefined;
    const by_p256 = try x509.parse(derOf(&lbuf, pem("by-shared-p256")));
    var lbuf2: [16384]u8 = undefined;
    const by_mldsa = try x509.parse(derOf(&lbuf2, pem("by-shared-mldsa44")));

    {
        const text = try joined(gpa, .{ "shared-p256", "shared-mldsa44" });
        defer gpa.free(text);
        var bundle: x509.Bundle = .empty;
        defer bundle.deinit(gpa);
        try x509.addCertsFromPem(&bundle, gpa, text, now);
        try testing.expectEqual(@as(u32, 1), bundle.map.count());
        try x509.verifyWithBundle(bundle, by_p256, now);
        try testing.expectError(error.CertificateSignatureAlgorithmMismatch, x509.verifyWithBundle(bundle, by_mldsa, now));
    }
    {
        const text = try joined(gpa, .{ "shared-mldsa44", "shared-p256" });
        defer gpa.free(text);
        var bundle: x509.Bundle = .empty;
        defer bundle.deinit(gpa);
        try x509.addCertsFromPem(&bundle, gpa, text, now);
        try testing.expectEqual(@as(u32, 1), bundle.map.count());
        try x509.verifyWithBundle(bundle, by_mldsa, now);
        try testing.expectError(error.CertificateSignatureAlgorithmMismatch, x509.verifyWithBundle(bundle, by_p256, now));
    }
}

test "addCertificate and the file loader" {
    const gpa = testing.allocator;
    var bundle: x509.Bundle = .empty;
    defer bundle.deinit(gpa);
    var buf: [16384]u8 = undefined;
    const root = derOf(&buf, pem("mldsa44-root"));
    try x509.addCertificate(&bundle, gpa, root, now);
    try x509.addCertificate(&bundle, gpa, root, now); // a duplicate, dropped
    try testing.expectEqual(root.len, bundle.bytes.items.len);
    var ebuf: [16384]u8 = undefined;
    try x509.addCertificate(&bundle, gpa, derOf(&ebuf, pem("expired")), now); // expired, dropped
    try testing.expectEqual(root.len, bundle.bytes.items.len);

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const cas = try joined(gpa, .{ "mldsa65-root", "p256-ca" });
    defer gpa.free(cas);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "cas.pem", .data = cas });
    try x509.addCertsFromFilePath(&bundle, gpa, testing.io, tmp.dir, "cas.pem", now, 1 << 20);
    var lbuf: [16384]u8 = undefined;
    try x509.verifyWithBundle(bundle, try x509.parse(derOf(&lbuf, pem("mldsa-by-mldsa"))), now);
    try x509.verifyWithBundle(bundle, try x509.parse(derOf(&lbuf, pem("mldsa-by-p256"))), now);
}

const paths = @import("vectors/x509/path/cases.zig");

/// The certificates of a PEM file, in order, decoded into `buf`.
fn certsOf(buf: []u8, out: []x509.Certificate, text: []const u8) ![]x509.Certificate {
    const begin = "-----BEGIN CERTIFICATE-----";
    const end = "-----END CERTIFICATE-----";
    const decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");
    var n: usize = 0;
    var used: usize = 0;
    var at: usize = 0;
    while (std.mem.findPos(u8, text, at, begin)) |b| {
        const e = std.mem.findPos(u8, text, b, end).?;
        const len = try decoder.decode(buf[used..], text[b + begin.len .. e]);
        out[n] = try x509.parse(buf[used..][0..len]);
        used += len;
        n += 1;
        at = e + end.len;
    }
    return out[0..n];
}

test "checkPath agrees with OpenSSL on every path in vectors/x509/path" {
    // Where this module refuses what OpenSSL takes, and why.
    const stricter = .{
        // A wildcard that stands for a name the CA excluded: OpenSSL
        // compares the name as written, and `*.example.com` is not
        // `foo.example.com`.
        .{ "nc-dns-wildcard-over-excluded", error.CertificateNameNotPermitted },
        // An email constraint, which this module cannot check, and so
        // does not pass.
        .{ "nc-email", error.CertificateNameConstraintUnsupported },
    };
    var buf: [8192]u8 = undefined;
    var certs: [4]x509.Certificate = undefined;
    var checked: usize = 0;
    inline for (paths.cases) |case| {
        const path = try certsOf(&buf, &certs, @embedFile("vectors/x509/path/" ++ case.name ++ ".pem"));
        for (path[0 .. path.len - 1], path[1..]) |subject, issuer| try x509.verify(subject, issuer, now);
        const got = x509.checkPath(path);
        const want: ?anyerror = comptime for (stricter) |s| {
            if (std.mem.eql(u8, s[0], case.name)) break s[1];
        } else null;
        if (want) |err| {
            // Still a difference: OpenSSL takes it.
            try testing.expectEqual(@as(?[]const u8, null), case.openssl);
            try testing.expectError(err, got);
        } else if (case.openssl) |reason| {
            // The same failure, for the same reason.
            const Reason = struct { []const u8, []const anyerror };
            const same = for ([_]Reason{
                .{ "invalid CA certificate", &.{ error.CertificateIssuerNotCa, error.CertificateIssuerKeyUsageInvalid } },
                .{ "path length constraint exceeded", &.{error.CertificatePathTooLong} },
                .{ "unhandled critical extension", &.{error.CertificateHasUnhandledCriticalExtension} },
                .{ "permitted subtree violation", &.{error.CertificateNameNotPermitted} },
                .{ "excluded subtree violation", &.{error.CertificateNameNotPermitted} },
            }) |r| {
                if (std.mem.eql(u8, r[0], reason)) {
                    const err = if (got) |_| break false else |e| e;
                    break std.mem.findScalar(anyerror, r[1], err) != null;
                }
            } else false;
            if (!same) {
                std.debug.print("{s}: OpenSSL said \"{s}\", checkPath {any}\n", .{ case.name, reason, got });
                return error.TestUnexpectedResult;
            }
        } else got catch |err| {
            std.debug.print("{s}: OpenSSL verified it, checkPath said {t}\n", .{ case.name, err });
            return err;
        };
        checked += 1;
    }
    try testing.expectEqual(paths.cases.len, checked);
}
