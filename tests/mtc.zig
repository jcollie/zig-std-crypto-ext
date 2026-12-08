// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! Merkle tree certificates from `tools/mtc_fixtures.zig`, verified against
//! trust stores built the way a relying party would build them: the CA from
//! its certificate, the other cosigners and the landmark from
//! `fixtures.json`. Each broken certificate has to fail, and fail for the
//! reason it was broken.

const std = @import("std");
const testing = std.testing;

const ext = @import("std_crypto_ext");
const x509 = ext.x509;
const mtc = x509.mtc;
const der = @import("der");

/// 2027-01-01: inside every fixture's validity but the expired one's.
const now: i64 = 1798761600;

/// The DER of `vectors/mtc/<name>.pem`, which the caller frees.
fn derOf(comptime name: []const u8) []const u8 {
    return decodePem(@embedFile("vectors/mtc/" ++ name ++ ".pem"));
}

/// The first CERTIFICATE block in `text`, past any other kind before it:
/// the demo's files open with a block of TLS certificate properties.
fn decodePem(text: []const u8) []const u8 {
    const label = "-----BEGIN CERTIFICATE-----\n";
    const begin = std.mem.find(u8, text, label).? + label.len;
    const end = std.mem.findPos(u8, text, begin, "-----END").?;
    const d = std.base64.standard.decoderWithIgnore("\n");
    var buf: [1 << 16]u8 = undefined;
    const n = d.decode(&buf, text[begin..end]) catch unreachable;
    return testing.allocator.dupe(u8, buf[0..n]) catch unreachable;
}

const Fixtures = struct {
    cosigners: []const struct { id: []const u8, algorithm: []const u8, public_key: []const u8 },
    landmark: struct { log_number: u16, start: u64, end: u64, hash: []const u8 },
};

/// Everything a test needs: the CA, the five other cosigners, the landmark.
const Setup = struct {
    parsed: std.json.Parsed(Fixtures),
    ca_der: []const u8,
    ca: mtc.AuthorityCertificate,
    witnesses: [5]mtc.Cosigner,
    keys: [5][]u8,
    landmark: mtc.TrustedSubtree,

    fn init(s: *Setup) !void {
        s.parsed = try std.json.parseFromSlice(Fixtures, testing.allocator, @embedFile("vectors/mtc/fixtures.json"), .{});
        errdefer s.parsed.deinit();
        s.ca_der = derOf("ca");
        s.ca = try mtc.parseAuthorityCertificate(s.ca_der);
        try testing.expectEqual(5, s.parsed.value.cosigners.len);
        for (&s.witnesses, &s.keys, s.parsed.value.cosigners) |*w, *k, c| {
            k.* = try testing.allocator.alloc(u8, c.public_key.len / 2);
            _ = try std.fmt.hexToBytes(k.*, c.public_key);
            const Pair = struct { x509.SignatureAlgorithm, x509.PublicKeyAlgorithm };
            const table = [_]struct { []const u8, Pair }{
                .{ "ed25519", .{ .ed25519, .ed25519 } },
                .{ "ecdsa_p256", .{ .ecdsa_with_SHA256, .{ .ec = .p256 } } },
                .{ "ecdsa_p384", .{ .ecdsa_with_SHA384, .{ .ec = .p384 } } },
                .{ "ml_dsa_65", .{ .ml_dsa_65, .ml_dsa_65 } },
                .{ "ml_dsa_87", .{ .ml_dsa_87, .ml_dsa_87 } },
            };
            const pair = for (table) |e| {
                if (std.mem.eql(u8, e[0], c.algorithm)) break e[1];
            } else return error.UnknownAlgorithm;
            w.* = .{ .id = try .parse(c.id), .algorithm = pair[0], .key_algorithm = pair[1], .public_key = k.* };
            try testing.expect(w.supported());
        }
        const l = s.parsed.value.landmark;
        s.landmark = .{
            .log_number = l.log_number,
            .subtree = .{ .start = l.start, .end = l.end },
            .hash = undefined,
            .not_after = now + 86400,
        };
        _ = try std.fmt.hexToBytes(&s.landmark.hash, l.hash);
    }

    fn deinit(s: *Setup) void {
        for (s.keys) |k| testing.allocator.free(k);
        testing.allocator.free(s.ca_der);
        s.parsed.deinit();
    }

    /// The CA as its certificate describes it, with `others` beside its own
    /// cosigner and `k` of them required.
    fn authority(s: *const Setup, buf: []mtc.Cosigner, others: []const mtc.Cosigner, k: usize) mtc.Authority {
        buf[0] = s.ca.cosigner;
        @memcpy(buf[1..][0..others.len], others);
        return .{
            .id = s.ca.id,
            .cosigners = buf[0 .. 1 + others.len],
            .required_cosigners = k,
            .min_serial = s.ca.min_serial,
            .max_serial = s.ca.max_serial,
        };
    }
};

/// What verifying the named fixture against `a` gives, less the parsed
/// certificate, which points into a buffer freed here.
const Outcome = struct { log_number: u16, index: u64, trusted_subtree: bool };

fn verifyAs(comptime name: []const u8, a: mtc.Authority) mtc.Error!Outcome {
    const cert = derOf(name);
    defer testing.allocator.free(cert);
    const v = try mtc.verify(cert, .{ .authorities = &.{a} }, now);
    return .{ .log_number = v.log_number, .index = v.index, .trusted_subtree = v.trusted_subtree };
}

test "the CA certificate describes the CA" {
    var s: Setup = undefined;
    try s.init();
    defer s.deinit();
    try testing.expect(s.ca.id.eql(&try .parse("32473.1")));
    try testing.expectEqual(.ml_dsa_44, s.ca.cosigner.algorithm);
    try testing.expectEqual(.ml_dsa_44, s.ca.cosigner.key_algorithm);
    try testing.expectEqual(@as(u64, 1) << 48, s.ca.min_serial);
    try testing.expectEqual((@as(u64, 2) << 48) - 1, s.ca.max_serial);
}

test "a certificate the CA alone signed verifies with the CA alone" {
    var s: Setup = undefined;
    try s.init();
    defer s.deinit();
    var buf: [6]mtc.Cosigner = undefined;
    const cert = derOf("ca-only");
    defer testing.allocator.free(cert);
    const a = s.authority(&buf, &.{}, 0);
    const v = try mtc.verify(cert, .{ .authorities = &.{a} }, now);
    try testing.expectEqual(1, v.log_number);
    try testing.expectEqual(10, v.index);
    try testing.expect(!v.trusted_subtree);
    try x509.verifyHostName(v.certificate, "e10.example");
    // And never as an ordinary certificate, though its issuer's name is the
    // CA certificate's subject.
    const ca = try x509.parse(s.ca_der);
    try testing.expectError(error.CertificateSignatureAlgorithmUnsupported, x509.verify(v.certificate, ca, now));
    // A policy asking for one more cosigner refuses it.
    try testing.expectError(error.CosignaturesInsufficient, verifyAs("ca-only", s.authority(&buf, &s.witnesses, 1)));
}

test "every cosigner algorithm verifies" {
    var s: Setup = undefined;
    try s.init();
    defer s.deinit();
    var buf: [6]mtc.Cosigner = undefined;
    _ = try verifyAs("all-cosigners", s.authority(&buf, &s.witnesses, 5));
    try testing.expectError(error.CosignaturesInsufficient, verifyAs("all-cosigners", s.authority(&buf, &s.witnesses, 6)));
    // One at a time, so that each signature is the one that counts.
    for (s.witnesses) |w| _ = try verifyAs("all-cosigners", s.authority(&buf, &.{w}, 1));
}

test "the CA's own signature is not optional" {
    var s: Setup = undefined;
    try s.init();
    defer s.deinit();
    var buf: [6]mtc.Cosigner = undefined;
    try testing.expectError(error.CosignaturesInsufficient, verifyAs("no-ca", s.authority(&buf, &s.witnesses, 0)));
    try testing.expectError(error.CosignaturesInsufficient, verifyAs("bad-ca-signature", s.authority(&buf, &s.witnesses, 0)));
    // The witness that did sign does not make up for it.
    try testing.expectError(error.CosignaturesInsufficient, verifyAs("bad-ca-signature", s.authority(&buf, &s.witnesses, 1)));
}

test "an unknown cosigner is skipped" {
    var s: Setup = undefined;
    try s.init();
    defer s.deinit();
    var buf: [6]mtc.Cosigner = undefined;
    _ = try verifyAs("grease", s.authority(&buf, &s.witnesses, 1));
}

test "a proof that is not well formed is refused" {
    var s: Setup = undefined;
    try s.init();
    defer s.deinit();
    var buf: [6]mtc.Cosigner = undefined;
    const a = s.authority(&buf, &s.witnesses, 0);
    try testing.expectError(error.MalformedProof, verifyAs("out-of-order", a));
    try testing.expectError(error.MalformedProof, verifyAs("trailing-byte", a));
    try testing.expectError(error.InclusionProofInvalid, verifyAs("short-inclusion-proof", a));
    // A proof that evaluates, to a subtree hash nobody signed.
    try testing.expectError(error.CosignaturesInsufficient, verifyAs("bad-inclusion-hash", a));
    // The right proof for another entry than the serial number names.
    try testing.expectError(error.CosignaturesInsufficient, verifyAs("wrong-index", a));
}

test "a landmark-relative certificate verifies against its trusted subtree" {
    var s: Setup = undefined;
    try s.init();
    defer s.deinit();
    var buf: [6]mtc.Cosigner = undefined;
    var a = s.authority(&buf, &.{}, 0);
    // It carries no cosignatures at all.
    try testing.expectError(error.CosignaturesInsufficient, verifyAs("landmark", a));

    a.trusted_subtrees = &.{s.landmark};
    const v = try verifyAs("landmark", a);
    try testing.expect(v.trusted_subtree);
    try testing.expectEqual(3, v.index);

    var wrong = s.landmark;
    wrong.hash[0] ^= 1;
    a.trusted_subtrees = &.{wrong};
    try testing.expectError(error.SubtreeHashMismatch, verifyAs("landmark", a));

    var aged = s.landmark;
    aged.not_after = now - 1;
    a.trusted_subtrees = &.{aged};
    try testing.expectError(error.CosignaturesInsufficient, verifyAs("landmark", a));

    var other_log = s.landmark;
    other_log.log_number = 2;
    a.trusted_subtrees = &.{other_log};
    try testing.expectError(error.CosignaturesInsufficient, verifyAs("landmark", a));
}

test "log entry extensions travel in the proof" {
    var s: Setup = undefined;
    try s.init();
    defer s.deinit();
    var buf: [6]mtc.Cosigner = undefined;
    const v = try verifyAs("entry-extensions", s.authority(&buf, &s.witnesses, 1));
    try testing.expectEqual(13, v.index);
}

test "validity, revocation and the issuer are checked" {
    var s: Setup = undefined;
    try s.init();
    defer s.deinit();
    var buf: [6]mtc.Cosigner = undefined;
    var a = s.authority(&buf, &.{}, 0);
    try testing.expectError(error.CertificateExpired, verifyAs("expired", a));
    // Log 2 is past the CA certificate's maxSerial, and log 0 before its
    // minSerial; and with no minSerial at all, there is no log 0.
    try testing.expectError(error.CertificateRevoked, verifyAs("log-2", a));
    try testing.expectError(error.CertificateRevoked, verifyAs("log-0", a));
    var unbounded = a;
    unbounded.min_serial = 0;
    try testing.expectError(error.SerialNumberInvalid, verifyAs("log-0", unbounded));
    a.revoked = &.{.{ .first = (1 << 48) | 10, .last = (1 << 48) | 10 }};
    try testing.expectError(error.CertificateRevoked, verifyAs("ca-only", a));
    a.revoked = &.{.{ .first = (1 << 48) | 11, .last = (1 << 48) | 20 }};
    _ = try verifyAs("ca-only", a);

    const cert = derOf("ca-only");
    defer testing.allocator.free(cert);
    try testing.expectError(error.CertificateNotYetValid, mtc.verify(cert, .{ .authorities = &.{a} }, 1767225599));
    try testing.expectError(error.CertificateIssuerNotFound, mtc.verify(cert, .{ .authorities = &.{} }, now));
    var stranger = a;
    stranger.id = try .parse("32473.2");
    try testing.expectError(error.CertificateIssuerNotFound, mtc.verify(cert, .{ .authorities = &.{stranger} }, now));
}

test "an ordinary certificate is not a Merkle tree certificate" {
    const cert = decodePem(@embedFile("vectors/x509/ed25519-root.pem"));
    defer testing.allocator.free(cert);
    try testing.expectError(error.NotMerkleTreeCertificate, mtc.verify(cert, .{ .authorities = &.{} }, now));
    try testing.expectError(error.CertificateIssuerInvalid, mtc.parseAuthorityCertificate(cert));
}

// -- the draft's demo implementation ------------------------------------------
//
// Certificates from another implementation: the PLANTS working group's Go
// demo, run with its own `mtc.json` (see `vectors/plants/demo/README.md`).
// Each is verified against the two stores the demo's own verifier was run
// with, and must get the demo's answer in both:
//
// - the CA alone, which is what the demo checks with no policy file;
// - `policy.txt`: the CA and one cosigner run by another operator, its
//   trusted subtrees, and serial numbers from 1:2100 up revoked. The demo
//   expresses the first as groups of operators; here it is the CA plus one
//   of the others, with 32473.3.2 left out because it is the CA's own
//   operator's and so cannot count as independent of it.

const demo_dir = "vectors/plants/demo/";

const DemoCase = struct { []const u8, ?mtc.Error, ?mtc.Error };

/// Each certificate, and how it fares with the CA alone and with the
/// policy: null where the demo accepted it, and otherwise the reason it is
/// refused here.
const demo_cases = [_]DemoCase{
    .{ "cert_10_0", null, null },
    .{ "cert_10_1", error.CertificateHasInvalidBitString, error.CertificateHasInvalidBitString }, // a nonzero unused-bits count
    .{ "cert_10_2", error.CosignaturesInsufficient, error.CosignaturesInsufficient }, // a bit flipped in the inclusion proof
    .{ "cert_10_3", null, error.CosignaturesInsufficient }, // the CA's cosignature alone
    .{ "cert_10_4", null, null },
    .{ "cert_10_5", null, error.CosignaturesInsufficient }, // the CA and its own operator's cosigner
    .{ "cert_10_6", null, null },
    .{ "cert_10_7", null, null },
    .{ "cert_10_8", error.CosignaturesInsufficient, error.CosignaturesInsufficient }, // everyone but the CA
    .{ "cert_10_9", null, null },
    .{ "cert_10_10", error.CosignaturesInsufficient, error.CosignaturesInsufficient }, // no cosignatures, no trusted subtree
    .{ "cert_10_11", null, null }, // a subtree other than the covering one
    .{ "cert_10_12", error.CosignaturesInsufficient, null }, // landmark-relative
    .{ "cert_10_13", error.CosignaturesInsufficient, null }, // landmark-relative, with unknown cosigners
    .{ "cert_10_14", null, null }, // with unknown cosigners
    .{ "cert_32_0", null, null },
    .{ "cert_32_1", error.CosignaturesInsufficient, null },
    .{ "cert_33_0", null, null },
    .{ "cert_33_1", error.CosignaturesInsufficient, null },
    .{ "cert_2034_0", null, null },
    .{ "cert_2034_1", error.CosignaturesInsufficient, null },
    .{ "cert_2035_0", null, null },
    .{ "cert_2035_1", error.CosignaturesInsufficient, null },
    .{ "cert_2035_2", error.CosignaturesInsufficient, error.SubtreeHashMismatch }, // a landmark proof with a bit flipped
    .{ "cert_2078_0", null, null },
    .{ "cert_2078_1", error.CosignaturesInsufficient, null },
    .{ "cert_2121_0", null, error.CertificateRevoked }, // revoked by the policy
    .{ "cert_2121_1", error.CosignaturesInsufficient, error.CertificateRevoked },
};

/// `policy.txt` read into what `mtc.Authority` holds, the keys and hashes
/// decoded into `arena`.
const DemoPolicy = struct {
    cosigners: std.ArrayList(mtc.Cosigner) = .empty,
    trusted: std.ArrayList(mtc.TrustedSubtree) = .empty,
    revoked: std.ArrayList(mtc.SerialRange) = .empty,

    fn read(arena: std.mem.Allocator, text: []const u8) !DemoPolicy {
        var p: DemoPolicy = .{};
        var lines = std.mem.splitScalar(u8, text, '\n');
        while (lines.next()) |line| {
            var words = std.mem.tokenizeAny(u8, line, " \t");
            const command = words.next() orelse continue;
            if (std.mem.eql(u8, command, "cosigner")) {
                const id: ext.TrustAnchorId = try .parse(words.next().?);
                // The CA's own operator's, which the policy's groups do not
                // let count beside the CA.
                if (id.eql(&try .parse("32473.3.2"))) continue;
                const alg = words.next().?;
                const pair: struct { x509.SignatureAlgorithm, x509.PublicKeyAlgorithm } =
                    if (std.mem.eql(u8, alg, "ecdsa_p256_sha256")) .{ .ecdsa_with_SHA256, .{ .ec = .p256 } } else if (std.mem.eql(u8, alg, "mldsa44")) .{ .ml_dsa_44, .ml_dsa_44 } else if (std.mem.eql(u8, alg, "mldsa65")) .{ .ml_dsa_65, .ml_dsa_65 } else if (std.mem.eql(u8, alg, "mldsa87")) .{ .ml_dsa_87, .ml_dsa_87 } else return error.UnknownAlgorithm;
                const b64 = words.next().?;
                const spki = try arena.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(b64));
                try std.base64.standard.Decoder.decode(spki, b64);
                var r: der.Reader = .init(spki);
                var seq = try r.takeSequence();
                _ = try seq.takeAny();
                const key = try seq.takeBitString();
                try p.cosigners.append(arena, .{ .id = id, .algorithm = pair[0], .key_algorithm = pair[1], .public_key = key });
            } else if (std.mem.eql(u8, command, "trusted-subtree")) {
                _ = words.next(); // the CA, which is the one CA
                var t: mtc.TrustedSubtree = .{
                    .log_number = try std.fmt.parseInt(u16, words.next().?, 10),
                    .subtree = .{
                        .start = try std.fmt.parseInt(u64, words.next().?, 10),
                        .end = try std.fmt.parseInt(u64, words.next().?, 10),
                    },
                    .hash = undefined,
                    .not_after = std.math.maxInt(i64),
                };
                try std.base64.standard.Decoder.decode(&t.hash, words.next().?);
                try p.trusted.append(arena, t);
            } else if (std.mem.eql(u8, command, "revoke-range")) {
                _ = words.next();
                try p.revoked.append(arena, .{ .first = try demoSerial(words.next().?), .last = try demoSerial(words.next().?) });
            }
        }
        return p;
    }
};

/// `LOG:INDEX`, a combined serial number, or `max`, which the demo means as
/// 2^64 and which a `u64` range ends one before.
fn demoSerial(s: []const u8) !u64 {
    if (std.mem.eql(u8, s, "max")) return std.math.maxInt(u64);
    if (std.mem.findScalar(u8, s, ':')) |colon| {
        const log = try std.fmt.parseInt(u64, s[0..colon], 10);
        return log << 48 | try std.fmt.parseInt(u48, s[colon + 1 ..], 10);
    }
    return std.fmt.parseInt(u64, s, 10);
}

test "the draft's demo certificates verify as the demo verifies them" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const ca_der = decodePem(@embedFile(demo_dir ++ "ca_cert.pem"));
    defer testing.allocator.free(ca_der);
    const ca = try mtc.parseAuthorityCertificate(ca_der);
    try testing.expect(ca.id.eql(&try .parse("32473.1")));

    var policy: DemoPolicy = try .read(arena, @embedFile(demo_dir ++ "policy.txt"));
    try testing.expectEqual(6, policy.cosigners.items.len);
    try testing.expectEqual(6, policy.trusted.items.len);
    try testing.expectEqual(1, policy.revoked.items.len);
    try policy.cosigners.insert(arena, 0, ca.cosigner);

    const alone: mtc.Authority = .{
        .id = ca.id,
        .cosigners = &.{ca.cosigner},
        .min_serial = ca.min_serial,
        .max_serial = ca.max_serial,
    };
    const with_policy: mtc.Authority = .{
        .id = ca.id,
        .cosigners = policy.cosigners.items,
        .required_cosigners = 1,
        .trusted_subtrees = policy.trusted.items,
        .min_serial = ca.min_serial,
        .max_serial = ca.max_serial,
        .revoked = policy.revoked.items,
    };

    var wrong: usize = 0;
    inline for (demo_cases) |c| {
        const cert = decodePem(@embedFile(demo_dir ++ c[0] ++ ".pem"));
        defer testing.allocator.free(cert);
        for ([_]mtc.Authority{ alone, with_policy }, [_]?mtc.Error{ c[1], c[2] }, [_][]const u8{ "alone", "policy" }) |a, want, store| {
            const got: ?mtc.Error = if (mtc.verify(cert, .{ .authorities = &.{a} }, now)) |_| null else |err| err;
            const same = if (got) |g| (if (want) |w| g == w else false) else want == null;
            if (!same) {
                std.debug.print("{s} with the {s} store: {?t}, expected {?t}\n", .{ c[0], store, got, want });
                wrong += 1;
            }
        }
    }
    try testing.expectEqual(0, wrong);
}
