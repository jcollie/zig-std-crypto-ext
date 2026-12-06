// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! The LMS and HSS verifier against the test cases in RFC 8554 Appendix F
//! (two-level HSS over SHA-256) and RFC 9858 Appendix A (SHA-256/192,
//! SHAKE256/192 and SHAKE256/256, heights 5 and 20, W of 4 and 8), and
//! against NIST's ACVP LMS signature verification vectors (SHA-256/192,
//! W of 1 and 2, height 10), including their refusals.

const std = @import("std");
const testing = std.testing;

const lms = @import("std_crypto_ext").lms;

const RfcCase = struct {
    name: []const u8,
    public_key: []const u8,
    message: []const u8,
    signature: []const u8,
};

const AcvpCase = struct {
    source: []const u8,
    group: u32,
    tcId: u32,
    lmsMode: []const u8,
    lmOtsMode: []const u8,
    publicKey: []const u8,
    message: []const u8,
    signature: []const u8,
    testPassed: bool,
    reason: []const u8,
};

fn unhex(gpa: std.mem.Allocator, hex: []const u8) ![]u8 {
    const out = try gpa.alloc(u8, hex.len / 2);
    errdefer gpa.free(out);
    _ = try std.fmt.hexToBytes(out, hex);
    return out;
}

test "RFC 8554 and RFC 9858 test cases verify, and nothing near them does" {
    const gpa = testing.allocator;
    const parsed = try std.json.parseFromSlice([]RfcCase, gpa, @embedFile("vectors/lms/rfc-test-cases.json"), .{});
    defer parsed.deinit();
    try testing.expectEqual(@as(usize, 6), parsed.value.len);

    for (parsed.value) |c| {
        const pk_bytes = try unhex(gpa, c.public_key);
        defer gpa.free(pk_bytes);
        const msg = try unhex(gpa, c.message);
        defer gpa.free(msg);
        const sig = try unhex(gpa, c.signature);
        defer gpa.free(sig);

        const pk = try lms.PublicKey.fromBytes(pk_bytes);
        var round: [lms.max_public_key_length]u8 = undefined;
        try testing.expectEqualSlices(u8, pk_bytes, pk.toBytes(&round));

        lms.verify(sig, msg, pk) catch |err| {
            std.debug.print("{s}: {}\n", .{ c.name, err });
            return err;
        };

        // Streamed in two parts.
        var v: lms.Verifier = try .init(sig, pk);
        v.update(msg[0 .. msg.len / 2]);
        v.update(msg[msg.len / 2 ..]);
        try v.verify();

        // A bit flipped in the message, and at the start, middle and end of
        // the signature -- past the counts and type codes, which have tests
        // of their own -- must all be refused.
        msg[0] ^= 1;
        try testing.expectError(error.SignatureVerificationFailed, lms.verify(sig, msg, pk));
        msg[0] ^= 1;
        for ([_]usize{ 8, sig.len / 2, sig.len - 1 }) |at| {
            sig[at] ^= 0x40;
            try testing.expectError(error.SignatureVerificationFailed, lms.verify(sig, msg, pk));
            sig[at] ^= 0x40;
        }
        // Truncated, or with a byte too many.
        try testing.expectError(error.SignatureVerificationFailed, lms.verify(sig[0 .. sig.len - 1], msg, pk));
        const longer = try gpa.alloc(u8, sig.len + 1);
        defer gpa.free(longer);
        @memcpy(longer[0..sig.len], sig);
        longer[sig.len] = 0;
        try testing.expectError(error.SignatureVerificationFailed, lms.verify(longer, msg, pk));
    }
}

test "an HSS signature with the wrong level count is refused" {
    const gpa = testing.allocator;
    const parsed = try std.json.parseFromSlice([]RfcCase, gpa, @embedFile("vectors/lms/rfc-test-cases.json"), .{});
    defer parsed.deinit();
    const c = parsed.value[0]; // two levels
    const pk_bytes = try unhex(gpa, c.public_key);
    defer gpa.free(pk_bytes);
    const msg = try unhex(gpa, c.message);
    defer gpa.free(msg);
    const sig = try unhex(gpa, c.signature);
    defer gpa.free(sig);
    const pk = try lms.PublicKey.fromBytes(pk_bytes);
    for ([_]u32{ 0, 2, 0xffff_ffff }) |nspk| {
        std.mem.writeInt(u32, sig[0..4], nspk, .big);
        try testing.expectError(error.SignatureVerificationFailed, lms.verify(sig, msg, pk));
    }
}

test "ACVP LMS signature verification" {
    const gpa = testing.allocator;
    const parsed = try std.json.parseFromSlice([]AcvpCase, gpa, @embedFile("vectors/acvp/lms-sigver.json"), .{});
    defer parsed.deinit();
    var valid: usize = 0;
    for (parsed.value) |t| {
        const pk_bytes = try unhex(gpa, t.publicKey);
        defer gpa.free(pk_bytes);
        const msg = try unhex(gpa, t.message);
        defer gpa.free(msg);
        const sig = try unhex(gpa, t.signature);
        defer gpa.free(sig);

        const pk = try lms.LmsPublicKey.fromBytes(pk_bytes);
        const accepted = if (lms.verifyLms(sig, msg, pk)) |_| true else |_| false;
        if (accepted != t.testPassed) {
            std.debug.print("ACVP {s} tgId {d} tcId {d} ({s}, {s}): {s}, but this {s} it\n", .{
                t.source,                                t.group, t.tcId, t.lmsMode, t.lmOtsMode, t.reason,
                if (accepted) "accepted" else "refused",
            });
            return error.TestUnexpectedResult;
        }
        valid += @intFromBool(t.testPassed);
    }
    try testing.expect(valid > 0 and valid < parsed.value.len);
}

// The self-signed HSS certificate in RFC 9802 Appendix C: its public key
// read through the SubjectPublicKeyInfo encoding, and then its own
// signature over its TBSCertificate verified with that key.
test "RFC 9802's HSS certificate verifies under its own key" {
    const der_mod = @import("der");
    const pem_mod = @import("pem");
    var buf: [8192]u8 = undefined;
    const cert = try pem_mod.decode(&buf, @embedFile("vectors/rfc9802/hss-ca.pem"), &.{"CERTIFICATE"});

    var outer: der_mod.Reader = .init(cert);
    var certificate = try outer.takeSequence();
    const tbs_start = certificate.i;
    var tbs = try certificate.takeSequence();
    const tbs_bytes = certificate.buf[tbs_start..certificate.i];
    _ = try certificate.takeSequence(); // signatureAlgorithm
    const signature = try certificate.takeBitString();

    // TBSCertificate: [0] version, serial, signature, issuer, validity,
    // subject, and then the SubjectPublicKeyInfo.
    _ = try tbs.takeAny();
    for (0..5) |_| _ = try tbs.takeAny();
    const spki_start = tbs.i;
    _ = try tbs.takeSequence();
    const spki = tbs.buf[spki_start..tbs.i];

    const pk = try lms.PublicKey.fromDer(spki);
    try testing.expectEqual(@as(u32, 1), pk.levels);
    try lms.verify(signature, tbs_bytes, pk);

    // And written back as the same SubjectPublicKeyInfo.
    var out: [@import("std_crypto_ext").pq_keys.hss.max_public_key_der_length]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    try pk.writeDer(&w);
    try testing.expectEqualSlices(u8, spki, w.buffered());
}
