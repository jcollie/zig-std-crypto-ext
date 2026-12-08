// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! Merkle tree certificates (draft-ietf-plants-merkle-tree-certs-09): the
//! relying party's half, for standalone certificates and for certificates
//! relative to a trusted subtree.
//!
//! A Merkle tree certificate is an X.509 certificate whose signature is not
//! a signature. Its signatureValue holds an `MTCProof`: an inclusion proof
//! that the certificate's contents are an entry in one of the CA's issuance
//! logs, and cosignatures over the subtree that proof leads to. So it is
//! verified against what the relying party trusts -- cosigners' keys,
//! subtrees it already knows, serial numbers it has revoked -- and never
//! against an issuer certificate, which is why this has an entry point of its
//! own rather than going through `x509.verify`:
//!
//! ```zig
//! const ca = try x509.mtc.parseAuthorityCertificate(ca_der);
//! const store: x509.mtc.TrustStore = .{ .authorities = &.{.{
//!     .id = ca.id,
//!     .cosigners = &.{ca.cosigner},
//!     .min_serial = ca.min_serial,
//!     .max_serial = ca.max_serial,
//! }} };
//! const v = try x509.mtc.verify(leaf_der, store, now_sec);
//! try x509.verifyHostName(v.certificate, "example.com");
//! ```
//!
//! Nothing here does I/O. A trust store is handed in already loaded; fetching
//! landmarks or anything else from a log is somebody else's job.
//!
//! **Tracks a draft**, so this may change in a minor release.
//!
//! What is checked, in the draft's Section 7.2 order: the proof decodes
//! exactly, with its cosignatures in strictly increasing order; the serial
//! number is a log number and an index, in no revoked range; the entry the
//! certificate stands for, hashed in one pass from the TBSCertificate,
//! evaluates through the inclusion proof to a subtree hash; and that hash is
//! either a trusted subtree's or is signed by the CA cosigner and by as many
//! other cosigners as the authority requires. The certificate's validity
//! period is checked too, since nothing else will check it. Host names are
//! the caller's, with `x509.verifyHostName`.
//!
//! The CA's log hash is SHA-256, the only one the draft defines. Cosigners
//! may sign with Ed25519, ML-DSA-44, ML-DSA-65, ML-DSA-87, ECDSA P-256 with
//! SHA-256 or ECDSA P-384 with SHA-384, each by its X.509 rules; a
//! cosignature from any other cosigner, or one nobody is configured with --
//! a GREASE one, say -- is skipped.

const std = @import("std");
const mem = std.mem;
const testing = std.testing;
const Sha256 = std.crypto.hash.sha2.Sha256;

const der = @import("der");
const x509 = @import("x509.zig");
const merkle = @import("merkle.zig");
const tai = @import("trust_anchor_id.zig");

pub const TrustAnchorId = tai.TrustAnchorId;
pub const Subtree = merkle.Subtree;
/// The log's hash: SHA-256, the only one the draft defines.
pub const Tree = merkle.Sha256;
pub const Digest = Tree.Digest;

/// A party whose signature over a subtree the relying party will count: the
/// CA cosigner, whose ID is the CA's own, or any other.
pub const Cosigner = struct {
    id: TrustAnchorId,
    /// How it signs, as an X.509 signature algorithm.
    algorithm: x509.SignatureAlgorithm,
    key_algorithm: x509.PublicKeyAlgorithm,
    /// The key as a certificate carries it: the raw Ed25519 or ML-DSA key,
    /// or a SEC1 point. Borrowed.
    public_key: []const u8,

    /// Whether this is one of the algorithm and key pairs a cosignature may
    /// use here. A cosigner that is not never counts.
    pub fn supported(c: *const Cosigner) bool {
        return switch (c.algorithm) {
            .ed25519 => c.key_algorithm == .ed25519,
            .ml_dsa_44 => c.key_algorithm == .ml_dsa_44,
            .ml_dsa_65 => c.key_algorithm == .ml_dsa_65,
            .ml_dsa_87 => c.key_algorithm == .ml_dsa_87,
            .ecdsa_with_SHA256 => switch (c.key_algorithm) {
                .ec => |curve| curve == .p256,
                else => false,
            },
            .ecdsa_with_SHA384 => switch (c.key_algorithm) {
                .ec => |curve| curve == .p384,
                else => false,
            },
            else => false,
        };
    }
};

/// A subtree the relying party already knows the hash of -- a landmark's,
/// checked against its cosigners when it was loaded -- so that a certificate
/// proving inclusion in it needs no cosignatures (Section 7.4).
pub const TrustedSubtree = struct {
    log_number: u16,
    subtree: Subtree,
    hash: Digest,
    /// Unix seconds after which it is no longer trusted. Landmarks age out
    /// as the certificates relative to them expire.
    not_after: i64,
    /// The number of the landmark it is one of the two subtrees of, if it is
    /// a landmark subtree (Section 6.4.1). It changes nothing about which
    /// certificates verify; it is what `Authority.advertised` tells a server
    /// to say which landmark-relative certificates this relying party takes.
    landmark: ?u64 = null,
};

/// The trust anchor ID of landmark `landmark` of log `log_number`,
/// `{caID landmarks(1) N L}`: the ID of a certificate relative to it
/// (Sections 5.1 and 8.2). Fails if it would not fit in a trust anchor ID.
pub fn landmarkId(ca: TrustAnchorId, log_number: u16, landmark: u64) tai.Error!TrustAnchorId {
    return extendId(ca, 1, log_number, landmark);
}

/// The trust anchor ID of the landmark group `{caID landmarkGroups(2) N L}`
/// (Section 8.2.1): every standalone certificate of the CA, and every
/// certificate relative to landmarks 0 through `landmark` of log
/// `log_number`. One of these says all a relying party knows of a log.
pub fn landmarkGroupId(ca: TrustAnchorId, log_number: u16, landmark: u64) tai.Error!TrustAnchorId {
    return extendId(ca, 2, log_number, landmark);
}

fn extendId(ca: TrustAnchorId, arc: u8, log_number: u16, landmark: u64) tai.Error!TrustAnchorId {
    var id = ca;
    try id.append(arc);
    try id.append(log_number);
    try id.append(landmark);
    return id;
}

/// The serial numbers `first` through `last`, both included.
pub const SerialRange = struct {
    first: u64,
    last: u64,

    pub fn contains(r: SerialRange, serial: u64) bool {
        return r.first <= serial and serial <= r.last;
    }
};

/// What a relying party trusts of one Merkle tree CA (Section 7.1).
pub const Authority = struct {
    /// The CA ID, which is also its cosigner's ID.
    id: TrustAnchorId,
    /// The CA cosigner, whose ID is `id`, and every other cosigner whose
    /// signature counts toward `required_cosigners`. A certificate without
    /// a valid signature from the CA cosigner is never accepted on
    /// cosignatures.
    cosigners: []const Cosigner,
    /// How many cosigners other than the CA's must also have signed: the
    /// "k" of a CA-plus-k-of-n policy. Zero is the policy of an ordinary
    /// X.509 relying party, which trusts the CA's signature alone.
    required_cosigners: usize = 0,
    trusted_subtrees: []const TrustedSubtree = &.{},
    /// Serial numbers outside `min_serial` to `max_serial` are revoked, as a
    /// CA certificate's minSerial and maxSerial say (Section 7.1).
    min_serial: u64 = 0,
    max_serial: u64 = std.math.maxInt(u64),
    /// Further revoked serial numbers (Section 7.5).
    revoked: []const SerialRange = &.{},

    pub fn isRevoked(a: *const Authority, serial: u64) bool {
        if (serial < a.min_serial or serial > a.max_serial) return true;
        for (a.revoked) |r| if (r.contains(serial)) return true;
        return false;
    }

    /// The trust anchor IDs a relying party should ask for to be sent this
    /// CA's certificates at `now_sec`, as Section 8.2.1 recommends: for
    /// each log with a landmark subtree still trusted, the landmark group of
    /// the newest such landmark, in the order the logs first appear in
    /// `trusted_subtrees`; or, if there are none, the CA ID alone. Each group
    /// takes in the CA ID, so a server holding only a standalone certificate
    /// still sends it.
    pub fn advertised(a: *const Authority, now_sec: i64) Advertised {
        return .{ .authority = a, .now_sec = now_sec };
    }
};

/// What `Authority.advertised` returns.
pub const Advertised = struct {
    authority: *const Authority,
    now_sec: i64,
    next_subtree: usize = 0,
    any: bool = false,
    done: bool = false,

    pub fn next(it: *Advertised) ?TrustAnchorId {
        const subtrees = it.authority.trusted_subtrees;
        while (it.next_subtree < subtrees.len) {
            const i = it.next_subtree;
            it.next_subtree += 1;
            const t = &subtrees[i];
            if (!it.live(t)) continue;
            // A log is answered at its first live landmark subtree.
            const first = for (subtrees[0..i]) |*e| {
                if (e.log_number == t.log_number and it.live(e)) break false;
            } else true;
            if (!first) continue;
            var newest = t.landmark.?;
            for (subtrees[i + 1 ..]) |*e| {
                if (e.log_number == t.log_number and it.live(e)) newest = @max(newest, e.landmark.?);
            }
            // A CA ID too long to extend has no landmark groups to ask for.
            const id = landmarkGroupId(it.authority.id, t.log_number, newest) catch continue;
            it.any = true;
            return id;
        }
        if (it.any or it.done) return null;
        it.done = true;
        return it.authority.id;
    }

    fn live(it: *const Advertised, t: *const TrustedSubtree) bool {
        return t.landmark != null and it.now_sec <= t.not_after;
    }
};

/// Every Merkle tree CA the relying party trusts. Borrowed throughout.
pub const TrustStore = struct {
    authorities: []const Authority,

    pub fn find(store: TrustStore, id: []const u8) ?*const Authority {
        for (store.authorities) |*a| if (mem.eql(u8, a.id.bytes(), id)) return a;
        return null;
    }
};

pub const Error = x509.ParseError || error{
    /// The certificate's signature algorithm is not id-alg-mtcProof.
    NotMerkleTreeCertificate,
    /// The issuer is not a CA ID written as a distinguished name.
    CertificateIssuerInvalid,
    /// No authority in the trust store has the issuer's CA ID. The same
    /// name `x509.verifyWithBundle` uses for an issuer it cannot find.
    CertificateIssuerNotFound,
    /// The signatureValue is not exactly one MTCProof, or its cosignatures
    /// are out of order or repeated.
    MalformedProof,
    /// The serial number is negative, larger than 64 bits, or names log 0.
    SerialNumberInvalid,
    CertificateRevoked,
    CertificateNotYetValid,
    CertificateExpired,
    /// The inclusion proof does not evaluate: a subtree that is not one, an
    /// index outside it, or a proof of the wrong length.
    InclusionProofInvalid,
    /// The proof leads to a trusted subtree, with another hash.
    SubtreeHashMismatch,
    /// The CA cosigner did not sign the subtree, or too few others did.
    CosignaturesInsufficient,
};

/// How a certificate was found good.
pub const Verified = struct {
    certificate: x509.Certificate,
    authority: *const Authority,
    log_number: u16,
    index: u64,
    subtree: Subtree,
    /// Whether a trusted subtree vouched for it, rather than cosignatures.
    trusted_subtree: bool,
};

/// Verifies a Merkle tree certificate against `store`, at `now_sec`.
pub fn verify(cert_der: []const u8, store: TrustStore, now_sec: i64) Error!Verified {
    const cert = try x509.parse(cert_der);
    if (cert.signature_algorithm != .mtc_proof) return error.NotMerkleTreeCertificate;
    const tbs = try readTbs(cert.tbs);

    // Steps 2 through 6: the proof, the serial number, the authority.
    const proof = try Proof.parse(cert.signature);
    const ca_id = try caIdFromName(cert.issuer);
    const authority = store.find(ca_id) orelse return error.CertificateIssuerNotFound;
    if (authority.isRevoked(tbs.serial)) return error.CertificateRevoked;
    const log_number: u16 = @intCast(tbs.serial >> 48);
    if (log_number == 0) return error.SerialNumberInvalid;
    const index = tbs.serial & 0xffff_ffff_ffff;

    if (now_sec < cert.not_before) return error.CertificateNotYetValid;
    if (now_sec > cert.not_after) return error.CertificateExpired;

    // Steps 7 through 10.
    var h = Sha256.init(.{});
    h.update(&.{0x00});
    writeLogEntry(&h, tbs, proof.extensions);
    const entry_hash = h.finalResult();
    const subtree_hash = Tree.evaluateInclusion(proof.subtree, index, &entry_hash, proof.inclusion_proof) catch
        return error.InclusionProofInvalid;

    var verified: Verified = .{
        .certificate = cert,
        .authority = authority,
        .log_number = log_number,
        .index = index,
        .subtree = proof.subtree,
        .trusted_subtree = false,
    };

    // Step 11.
    for (authority.trusted_subtrees) |t| {
        if (t.log_number != log_number or !std.meta.eql(t.subtree, proof.subtree)) continue;
        if (now_sec > t.not_after) continue;
        if (!mem.eql(u8, &t.hash, &subtree_hash)) return error.SubtreeHashMismatch;
        verified.trusted_subtree = true;
        return verified;
    }

    // Step 12.
    var ca_signed = false;
    var others: usize = 0;
    var it = proof.cosignatures();
    while (it.next()) |c| {
        const cosigner = for (authority.cosigners) |*k| {
            if (mem.eql(u8, k.id.bytes(), c.cosigner_id)) break k;
        } else continue;
        if (!verifyCosignature(cosigner, authority.id, log_number, proof.subtree, &subtree_hash, c.signature)) continue;
        if (cosigner.id.eql(&authority.id)) ca_signed = true else others += 1;
    }
    if (!ca_signed or others < authority.required_cosigners) return error.CosignaturesInsufficient;
    return verified;
}

// -- the certificate as a log entry ------------------------------------------

/// The parts of a TBSCertificate a log entry is made of, each with its tag
/// and length.
const Tbs = struct {
    serial: u64,
    /// The `[0]` version wrapper, or empty when the version is v1.
    version: []const u8,
    issuer: []const u8,
    validity: []const u8,
    subject: []const u8,
    spki: []const u8,
    spki_algorithm: []const u8,
    /// Everything after the SubjectPublicKeyInfo: unique IDs and extensions.
    rest: []const u8,
};

/// Splits a TBSCertificate, tag and length included, into the pieces
/// Section 7.2 hashes. `x509.parse` has already checked its structure.
fn readTbs(tbs_der: []const u8) Error!Tbs {
    var outer: der.Reader = .init(tbs_der);
    var r: der.Reader = .init(outer.take(der.tag.sequence) catch return error.CertificateFieldHasInvalidLength);
    var t: Tbs = undefined;
    t.version = if (r.peek() == der.tag.contextConstructed(0)) try whole(&r) else "";
    t.serial = try serialNumber(r.take(der.tag.integer) catch return error.CertificateFieldHasInvalidLength);
    _ = try whole(&r); // signature, which x509.parse matched with the outer one
    t.issuer = try whole(&r);
    t.validity = try whole(&r);
    t.subject = try whole(&r);
    const spki_start = r.i;
    var spki = r.takeSequence() catch return error.CertificateFieldHasInvalidLength;
    t.spki = r.buf[spki_start..r.i];
    t.spki_algorithm = try whole(&spki);
    t.rest = r.buf[r.i..];
    return t;
}

fn whole(r: *der.Reader) Error![]const u8 {
    const start = r.i;
    _ = r.takeAny() catch return error.CertificateFieldHasInvalidLength;
    return r.buf[start..r.i];
}

/// A DER INTEGER's contents as a serial number in 0 to 2^64 - 1 (step 3).
fn serialNumber(raw: []const u8) Error!u64 {
    if (raw.len == 0) return error.CertificateFieldHasInvalidLength;
    if (raw[0] & 0x80 != 0) return error.SerialNumberInvalid;
    if (raw.len > 1 and raw[0] == 0 and raw[1] & 0x80 == 0) return error.CertificateFieldHasInvalidLength;
    const v = if (raw[0] == 0 and raw.len > 1) raw[1..] else raw;
    if (v.len > 8) return error.SerialNumberInvalid;
    var n: u64 = 0;
    for (v) |b| n = (n << 8) | b;
    return n;
}

/// Writes the MTCLogEntry the certificate stands for, in Section 7.2's
/// single pass: the entry extensions from the proof, the type
/// `tbs_cert_entry`, and the TBSCertificateLogEntry's fields, which are the
/// TBSCertificate's with the serial number and signature algorithm left
/// out and the public key replaced by its hash. `sink` has `update`.
fn writeLogEntry(sink: anytype, tbs: Tbs, extensions: []const u8) void {
    var len: [2]u8 = undefined;
    mem.writeInt(u16, &len, @intCast(extensions.len), .big);
    sink.update(&len);
    sink.update(extensions);
    sink.update(&.{ 0x00, 0x01 }); // tbs_cert_entry
    sink.update(tbs.version);
    sink.update(tbs.issuer);
    sink.update(tbs.validity);
    sink.update(tbs.subject);
    sink.update(tbs.spki_algorithm);
    var spki_hash: Digest = undefined;
    Sha256.hash(tbs.spki, &spki_hash, .{});
    sink.update(&.{ der.tag.octet_string, Tree.digest_length });
    sink.update(&spki_hash);
    sink.update(tbs.rest);
}

// -- names -------------------------------------------------------------------

/// 1.3.6.1.5.5.7.25.3, id-rdna-trustAnchorID.
const rdna_trust_anchor_id = "\x2b\x06\x01\x05\x05\x07\x19\x03";
const relative_oid_tag: u8 = 0x0d;

/// The CA ID in a Name's contents, which must be the one RDN of one
/// trustAnchorID attribute that draft-ietf-tls-trust-anchor-ids-08 Section
/// 4.1 defines.
pub fn caIdFromName(name: []const u8) Error![]const u8 {
    var rdns: der.Reader = .init(name);
    var rdn: der.Reader = .init(rdns.take(0x31) catch return error.CertificateIssuerInvalid);
    rdns.finish() catch return error.CertificateIssuerInvalid;
    var atav = rdn.takeSequence() catch return error.CertificateIssuerInvalid;
    rdn.finish() catch return error.CertificateIssuerInvalid;
    const ty = atav.take(der.tag.oid) catch return error.CertificateIssuerInvalid;
    if (!mem.eql(u8, ty, rdna_trust_anchor_id)) return error.CertificateIssuerInvalid;
    const id = atav.take(relative_oid_tag) catch return error.CertificateIssuerInvalid;
    atav.finish() catch return error.CertificateIssuerInvalid;
    _ = TrustAnchorId.fromBytes(id) catch return error.CertificateIssuerInvalid;
    return id;
}

// -- the proof ---------------------------------------------------------------

/// An MTCProof, decoded (Section 6.2). Every slice points into the
/// certificate.
pub const Proof = struct {
    extensions: []const u8,
    subtree: Subtree,
    inclusion_proof: []const u8,
    /// The `signatures` vector's contents, checked by `parse`.
    signatures: []const u8,

    /// Decodes exactly one MTCProof: no bytes left over, and cosigner IDs
    /// strictly increasing, shorter before longer.
    pub fn parse(bytes: []const u8) error{MalformedProof}!Proof {
        var r: Reader = .{ .in = bytes };
        var p: Proof = undefined;
        p.extensions = try r.vector(2);
        p.subtree = .{ .start = try r.int(6), .end = try r.int(6) };
        p.inclusion_proof = try r.vector(2);
        p.signatures = try r.vector(3);
        if (r.in.len != 0) return error.MalformedProof;

        var it = p.cosignatures();
        var previous: ?[]const u8 = null;
        while (true) {
            const c = it.nextChecked() catch return error.MalformedProof;
            const id = (c orelse break).cosigner_id;
            if (previous) |prev| if (!idLess(prev, id)) return error.MalformedProof;
            previous = id;
        }
        return p;
    }

    pub fn cosignatures(p: *const Proof) CosignatureIterator {
        return .{ .rest = p.signatures };
    }
};

pub const Cosignature = struct {
    /// Up to 255 bytes, and not necessarily a valid trust anchor ID: an
    /// unknown cosigner's is just skipped.
    cosigner_id: []const u8,
    signature: []const u8,
};

pub const CosignatureIterator = struct {
    rest: []const u8,

    /// The next cosignature, of a proof `Proof.parse` has accepted.
    pub fn next(it: *CosignatureIterator) ?Cosignature {
        return it.nextChecked() catch null;
    }

    fn nextChecked(it: *CosignatureIterator) error{MalformedProof}!?Cosignature {
        if (it.rest.len == 0) return null;
        var r: Reader = .{ .in = it.rest };
        const id = try r.vector(1);
        if (id.len == 0) return error.MalformedProof;
        const signature = try r.vector(2);
        it.rest = r.in;
        return .{ .cosigner_id = id, .signature = signature };
    }
};

/// Section 6.2's order: shorter IDs first, then bytewise.
fn idLess(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return a.len < b.len;
    return mem.order(u8, a, b) == .lt;
}

/// TLS presentation-language reading.
const Reader = struct {
    in: []const u8,

    fn int(r: *Reader, comptime n: usize) error{MalformedProof}!u64 {
        if (r.in.len < n) return error.MalformedProof;
        var v: u64 = 0;
        for (r.in[0..n]) |b| v = (v << 8) | b;
        r.in = r.in[n..];
        return v;
    }

    fn vector(r: *Reader, comptime len_bytes: usize) error{MalformedProof}![]const u8 {
        const len = try r.int(len_bytes);
        if (r.in.len < len) return error.MalformedProof;
        defer r.in = r.in[len..];
        return r.in[0..len];
    }
};

// -- cosignatures ------------------------------------------------------------

/// The longest CosignedSubtree: the label, two names of up to 255 bytes with
/// their lengths, the timestamp, start, end and hash.
const max_message_len = 12 + 2 * (1 + 255) + 3 * 8 + Tree.digest_length;

/// Writes the CosignedSubtree a cosigner signs for a subtree of the log
/// `log_number` of the CA `ca_id` (Section 5.3.1), with a zero timestamp, as
/// every cosignature in a certificate has. Fails when a name would not fit
/// its 255 bytes.
pub fn cosignedSubtree(
    buf: *[max_message_len]u8,
    cosigner_id: TrustAnchorId,
    ca_id: TrustAnchorId,
    log_number: u16,
    subtree: Subtree,
    subtree_hash: *const Digest,
) error{NameTooLong}![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    w.writeAll("subtree/v1\n\x00") catch unreachable;
    writeName(&w, "oid/1.3.6.1.4.1.{f}", .{cosigner_id}) catch return error.NameTooLong;
    w.writeInt(u64, 0, .big) catch unreachable;
    writeName(&w, "oid/1.3.6.1.4.1.{f}.0.{d}", .{ ca_id, log_number }) catch return error.NameTooLong;
    w.writeInt(u64, subtree.start, .big) catch unreachable;
    w.writeInt(u64, subtree.end, .big) catch unreachable;
    w.writeAll(subtree_hash) catch unreachable;
    return w.buffered();
}

/// A `<1..2^8-1>` string, formatted in place behind its length byte.
fn writeName(w: *std.Io.Writer, comptime fmt: []const u8, args: anytype) error{WriteFailed}!void {
    const len_at = w.end;
    try w.writeByte(0);
    try w.print(fmt, args);
    const n = w.end - len_at - 1;
    if (n > 255) return error.WriteFailed;
    w.buffer[len_at] = @intCast(n);
}

fn verifyCosignature(
    cosigner: *const Cosigner,
    ca_id: TrustAnchorId,
    log_number: u16,
    subtree: Subtree,
    subtree_hash: *const Digest,
    signature: []const u8,
) bool {
    if (!cosigner.supported()) return false;
    var buf: [max_message_len]u8 = undefined;
    const message = cosignedSubtree(&buf, cosigner.id, ca_id, log_number, subtree, subtree_hash) catch return false;
    x509.verifySignature(cosigner.algorithm, message, signature, cosigner.key_algorithm, cosigner.public_key) catch return false;
    return true;
}

// -- CA certificates ---------------------------------------------------------

/// What a CA certificate (Section 5.5) says about a Merkle tree CA, for
/// building an `Authority` from. Slices point into the certificate.
pub const AuthorityCertificate = struct {
    id: TrustAnchorId,
    /// The CA cosigner: the certificate's key, signing by the extension's
    /// algorithm.
    cosigner: Cosigner,
    min_serial: u64,
    max_serial: u64,
};

pub const AuthorityCertificateError = x509.ParseError || error{
    /// The subject is not a CA ID written as a distinguished name.
    CertificateIssuerInvalid,
    /// No critical id-pe-mtcCertificationAuthority-SHA256 extension, or one
    /// that does not decode.
    NotMerkleTreeAuthority,
    /// Not marked as a CA that signs certificates: basicConstraints cA and
    /// keyUsage keyCertSign are both required.
    NotCertificateAuthority,
    /// The extension's algorithm is not one a cosigner may use here, or does
    /// not suit the certificate's key.
    CertificateSignatureAlgorithmUnsupported,
};

/// 1.3.6.1.5.5.7.1.38, id-pe-mtcCertificationAuthority-SHA256.
const pe_mtc_ca_sha256 = "\x2b\x06\x01\x05\x05\x07\x01\x26";
const basic_constraints = "\x55\x1d\x13";
const key_usage = "\x55\x1d\x0f";

/// Reads a Merkle tree CA certificate. Its own signature, if it has one, is
/// not checked: it is a trust anchor, and the draft recommends it be
/// unsigned (RFC 9925).
pub fn parseAuthorityCertificate(cert_der: []const u8) AuthorityCertificateError!AuthorityCertificate {
    const cert = try x509.parse(cert_der);
    const id = TrustAnchorId.fromBytes(caIdFromName(cert.subject) catch return error.CertificateIssuerInvalid) catch
        return error.CertificateIssuerInvalid;
    const tbs = readTbs(cert.tbs) catch return error.CertificateFieldHasInvalidLength;

    var mtc_ext: ?[]const u8 = null;
    var is_ca = false;
    var cert_sign = false;
    var r: der.Reader = .init(tbs.rest);
    while (!r.atEnd()) {
        const el = r.takeAny() catch return error.CertificateFieldHasInvalidLength;
        if (el.tag != der.tag.contextConstructed(3)) continue;
        var wrapper: der.Reader = .init(el.contents);
        var exts = wrapper.takeSequence() catch return error.CertificateFieldHasInvalidLength;
        while (!exts.atEnd()) {
            var ext = exts.takeSequence() catch return error.CertificateFieldHasInvalidLength;
            const ext_id = ext.take(der.tag.oid) catch return error.CertificateFieldHasInvalidLength;
            var critical = false;
            if (ext.peek() == 0x01) {
                const b = ext.take(0x01) catch return error.CertificateFieldHasInvalidLength;
                critical = b.len == 1 and b[0] == 0xff;
            }
            const value = ext.take(der.tag.octet_string) catch return error.CertificateFieldHasInvalidLength;
            if (mem.eql(u8, ext_id, pe_mtc_ca_sha256)) {
                if (!critical) return error.NotMerkleTreeAuthority;
                mtc_ext = value;
            } else if (mem.eql(u8, ext_id, basic_constraints)) {
                var v: der.Reader = .init(value);
                var seq = v.takeSequence() catch return error.CertificateFieldHasInvalidLength;
                if (seq.peek() == 0x01) {
                    const b = seq.take(0x01) catch return error.CertificateFieldHasInvalidLength;
                    is_ca = b.len == 1 and b[0] == 0xff;
                }
            } else if (mem.eql(u8, ext_id, key_usage)) {
                var v: der.Reader = .init(value);
                const bits = v.take(der.tag.bit_string) catch return error.CertificateFieldHasInvalidLength;
                // keyCertSign is bit 5: 0x04 in the first byte of bits.
                cert_sign = bits.len >= 2 and bits[1] & 0x04 != 0;
            }
        }
    }
    if (!is_ca or !cert_sign) return error.NotCertificateAuthority;

    // MTCCertificationAuthority ::= SEQUENCE { sigAlg, minSerial, maxSerial }
    var v: der.Reader = .init(mtc_ext orelse return error.NotMerkleTreeAuthority);
    var seq = v.takeSequence() catch return error.NotMerkleTreeAuthority;
    v.finish() catch return error.NotMerkleTreeAuthority;
    const algorithm = x509.parseSignatureAlgorithmIdentifier(seq.take(der.tag.sequence) catch return error.NotMerkleTreeAuthority) catch
        return error.CertificateSignatureAlgorithmUnsupported;
    const min_serial = serialNumber(seq.take(der.tag.integer) catch return error.NotMerkleTreeAuthority) catch
        return error.NotMerkleTreeAuthority;
    const max_serial = serialNumber(seq.take(der.tag.integer) catch return error.NotMerkleTreeAuthority) catch
        return error.NotMerkleTreeAuthority;
    seq.finish() catch return error.NotMerkleTreeAuthority;
    if (min_serial < 1 << 48 or min_serial > max_serial) return error.NotMerkleTreeAuthority;

    const cosigner: Cosigner = .{
        .id = id,
        .algorithm = algorithm,
        .key_algorithm = cert.public_key_algorithm,
        .public_key = cert.public_key,
    };
    if (!cosigner.supported()) return error.CertificateSignatureAlgorithmUnsupported;
    return .{ .id = id, .cosigner = cosigner, .min_serial = min_serial, .max_serial = max_serial };
}

// -- tests -------------------------------------------------------------------

test "a cosigner's algorithm must suit its key, and be one of six" {
    const key = "";
    const id: TrustAnchorId = try .parse("1");
    const Case = struct { x509.SignatureAlgorithm, x509.PublicKeyAlgorithm, bool };
    for ([_]Case{
        .{ .ed25519, .ed25519, true },
        .{ .ml_dsa_44, .ml_dsa_44, true },
        .{ .ml_dsa_65, .ml_dsa_65, true },
        .{ .ml_dsa_87, .ml_dsa_87, true },
        .{ .ecdsa_with_SHA256, .{ .ec = .p256 }, true },
        .{ .ecdsa_with_SHA384, .{ .ec = .p384 }, true },
        .{ .ecdsa_with_SHA256, .{ .ec = .p384 }, false },
        .{ .ecdsa_with_SHA384, .{ .ec = .p256 }, false },
        .{ .ecdsa_with_SHA512, .{ .ec = .p521 }, false },
        .{ .ml_dsa_44, .ml_dsa_65, false },
        .{ .ed25519, .ml_dsa_44, false },
        .{ .sha256WithRSAEncryption, .rsa, false },
        .{ .mtc_proof, .ed25519, false },
    }) |c| {
        const cosigner: Cosigner = .{ .id = id, .algorithm = c[0], .key_algorithm = c[1], .public_key = key };
        try testing.expectEqual(c[2], cosigner.supported());
    }
}

/// Collects what `writeLogEntry` writes.
const Collect = struct {
    buf: [1024]u8 = undefined,
    len: usize = 0,

    fn update(c: *Collect, b: []const u8) void {
        @memcpy(c.buf[c.len..][0..b.len], b);
        c.len += b.len;
    }
};

fn unhex(comptime s: []const u8) [s.len / 2]u8 {
    var out: [s.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

// The draft repository's demo (ietf-plants-wg/merkle-tree-certs, demo/
// encode_test.go at e41014c9): a draft-07 TBSCertificate and the log entry it
// is, with and without entry extensions. The wire format has not changed
// since draft-07.
const demo_tbs = unhex("3081a8a003020102020204d2300a06082b0601050507064330143112301006082b060105050719030d0481fd5901301e170d3230303130313030303030305a170d3230313233313233353935395a30003059301306072a8648ce3d020106082a8648ce3d03010703420004e62b69e2bf659f97be2f1e0d948a4cd5976bb7a91e0d46fbdda9a91e9ddcba5a01e7d697a80a18f9c3c4a31e56e27c8348db161a1cf51d7ef1942d4bcf7222c1");
const demo_entry = unhex("0001a00302010230143112301006082b060105050719030d0481fd5901301e170d3230303130313030303030305a170d3230313233313233353935395a3000301306072a8648ce3d020106082a8648ce3d0301070420b3aea0f0a50538874f2b4c912f2676bd25ccc3dae700e20dcad42d3d5c074ca5");

test "a TBSCertificate becomes the log entry the draft's demo makes of it" {
    const tbs = try readTbs(&demo_tbs);
    try testing.expectEqual(1234, tbs.serial);
    var c: Collect = .{};
    writeLogEntry(&c, tbs, "");
    try testing.expectEqualSlices(u8, &(unhex("0000") ++ demo_entry), c.buf[0..c.len]);
    c = .{};
    writeLogEntry(&c, tbs, &unhex("00010000"));
    try testing.expectEqualSlices(u8, &(unhex("000400010000") ++ demo_entry), c.buf[0..c.len]);
}

test "an issuer is a CA ID, and nothing else" {
    // The demo TBSCertificate's issuer: 32473.1.
    const name = unhex("3112301006082b060105050719030d0481fd5901");
    try testing.expectEqualSlices(u8, &unhex("81fd5901"), try caIdFromName(&name));
    // Two attributes, a second RDN, another attribute type, an ID that is
    // not one.
    for ([_][]const u8{
        &unhex("3117301006082b060105050719030d0481fd59013003060100"),
        &unhex("3112301006082b060105050719030d0481fd59013100"),
        &unhex("3112301006082b060105050719040d0481fd5901"),
        &unhex("3112301006082b060105050719030d0481fd5981"),
        &unhex("310d300b0603550403130441204341"),
    }) |bad| try testing.expectError(error.CertificateIssuerInvalid, caIdFromName(bad));
}

test "serial numbers are 64-bit and non-negative" {
    try testing.expectEqual(0, try serialNumber(&.{0}));
    try testing.expectEqual(0xffff_ffff_ffff_ffff, try serialNumber(&unhex("00ffffffffffffffff")));
    try testing.expectError(error.SerialNumberInvalid, serialNumber(&unhex("010000000000000000")));
    try testing.expectError(error.SerialNumberInvalid, serialNumber(&unhex("ff")));
    try testing.expectError(error.CertificateFieldHasInvalidLength, serialNumber(&unhex("0001")));
}

// The demo's draft-07 CA certificate: unsigned, a P-256 CA cosigner, and
// serials from log 1 index 0 to log 5's last.
const demo_ca = unhex("3082012330820110a003020102020101300a06082b060105050706243010310e300c06082b060105050719010c00301e170d3230303130313030303030305a170d3230313233313233353935395a30143112301006082b060105050719030d0481fd59013059301306072a8648ce3d020106082a8648ce3d030107034200047a9ca793bbe3363b12fb1c28c7fe2d3e967231ece1346f70e75d656e7bee530550eaf1a1ba2aa16afb1a6b579965e90b4f25bf934c1a7e2afd484690f1329c6da3573055300e0603551d0f0101ff04040302020430120603551d130101ff040830060101ff020105302f06082b060105050701260101ff0420301e300a06082a8648ce3d040302020701000000000000020705ffffffffffff300a06082b06010505070624030100");

test "the draft demo's CA certificate describes its CA" {
    const ca = try parseAuthorityCertificate(&demo_ca);
    try testing.expect(ca.id.eql(&try .parse("32473.1")));
    try testing.expect(ca.cosigner.id.eql(&ca.id));
    try testing.expectEqual(.ecdsa_with_SHA256, ca.cosigner.algorithm);
    try testing.expectEqual(@as(u64, 1) << 48, ca.min_serial);
    try testing.expectEqual((@as(u64, 6) << 48) - 1, ca.max_serial);
}

test "a proof decodes exactly, cosigners in order" {
    // No extensions, the subtree [4, 8), a one-hash proof, and cosignatures
    // from 32473.1 (four bytes) then 32473.2.1 (five).
    const good = unhex("0000" ++ "000000000004" ++ "000000000008" ++ "0020" ++ "1111111111111111111111111111111111111111111111111111111111111111" ++
        "000011" ++ "0481fd5901" ++ "0001aa" ++ "0581fd590201" ++ "0001bb");
    const p = try Proof.parse(&good);
    try testing.expectEqual(Subtree{ .start = 4, .end = 8 }, p.subtree);
    var it = p.cosignatures();
    try testing.expectEqualSlices(u8, &unhex("81fd5901"), it.next().?.cosigner_id);
    try testing.expectEqualSlices(u8, &unhex("bb"), it.next().?.signature);
    try testing.expectEqual(@as(?Cosignature, null), it.next());

    const bad = [_][]const u8{
        // A byte left over.
        &(good ++ unhex("00")),
        // Cut short.
        good[0 .. good.len - 1],
        // Longer ID first.
        &unhex("0000" ++ "000000000004" ++ "000000000008" ++ "0000" ++ "000011" ++ "0581fd590201" ++ "0001bb" ++ "0481fd5901" ++ "0001aa"),
        // The same ID twice.
        &unhex("0000" ++ "000000000004" ++ "000000000008" ++ "0000" ++ "000010" ++ "0481fd5901" ++ "0001aa" ++ "0481fd5901" ++ "0001aa"),
        // An empty ID.
        &unhex("0000" ++ "000000000004" ++ "000000000008" ++ "0000" ++ "000003" ++ "00" ++ "0000"),
    };
    for (bad) |b| try testing.expectError(error.MalformedProof, Proof.parse(b));
}

test "a cosigned subtree is laid out as Section 5.3.1 says" {
    var buf: [max_message_len]u8 = undefined;
    const hash: Digest = @splat(0xab);
    const m = try cosignedSubtree(&buf, try .parse("32473.2.1"), try .parse("32473.1"), 1, .{ .start = 4, .end = 8 }, &hash);
    try testing.expectEqualSlices(u8, "subtree/v1\n\x00" ++
        "\x19oid/1.3.6.1.4.1.32473.2.1" ++
        "\x00\x00\x00\x00\x00\x00\x00\x00" ++
        "\x1boid/1.3.6.1.4.1.32473.1.0.1" ++
        "\x00\x00\x00\x00\x00\x00\x00\x04" ++ "\x00\x00\x00\x00\x00\x00\x00\x08" ++ &hash, m);
}

test "the landmark IDs of Section 8.2's example" {
    const ca = try TrustAnchorId.parse("32473.100");
    try testing.expect((try landmarkId(ca, 8, 42)).eql(&try TrustAnchorId.parse("32473.100.1.8.42")));
    try testing.expect((try landmarkGroupId(ca, 8, 42)).eql(&try TrustAnchorId.parse("32473.100.2.8.42")));
    // The demo's patterns for a certificate relative to landmark 2 of log 1,
    // and for a standalone one, from its CERTIFICATE PROPERTIES.
    const demo = try TrustAnchorId.parse("32473.1");
    const relative = try tai.Pattern.parse("32473.1.2.1.{2-}");
    const standalone = try tai.Pattern.parse("32473.1.2.{0-}.{0-}");
    try testing.expect(relative.contains(&try landmarkGroupId(demo, 1, 2)));
    try testing.expect(relative.contains(&try landmarkGroupId(demo, 1, 7)));
    try testing.expect(!relative.contains(&try landmarkGroupId(demo, 1, 1)));
    try testing.expect(!relative.contains(&try landmarkGroupId(demo, 2, 2)));
    try testing.expect(standalone.contains(&try landmarkGroupId(demo, 2, 1)));
    var long = try TrustAnchorId.parse("1");
    while (long.len < tai.max_length - 3) try long.append(1);
    try testing.expectError(error.InvalidTrustAnchorId, landmarkGroupId(long, 300, 1));
}

test "an authority advertises its newest live landmark per log, or its CA ID" {
    const zero: Digest = @splat(0);
    const ca = try TrustAnchorId.parse("32473.100");
    const subtree: Subtree = .{ .start = 0, .end = 16 };
    const subtrees = [_]TrustedSubtree{
        .{ .log_number = 8, .subtree = subtree, .hash = zero, .not_after = 100, .landmark = 41 },
        .{ .log_number = 3, .subtree = subtree, .hash = zero, .not_after = 100, .landmark = 5 },
        .{ .log_number = 8, .subtree = subtree, .hash = zero, .not_after = 100, .landmark = 42 },
        .{ .log_number = 8, .subtree = subtree, .hash = zero, .not_after = 50, .landmark = 43 },
        // Not a landmark's, so it says nothing about what to ask for.
        .{ .log_number = 9, .subtree = subtree, .hash = zero, .not_after = 100 },
    };
    var a: Authority = .{ .id = ca, .cosigners = &.{}, .trusted_subtrees = &subtrees };

    const expect = struct {
        fn run(auth: *const Authority, now: i64, want: []const []const u8) !void {
            var it = auth.advertised(now);
            for (want) |w| try testing.expect(it.next().?.eql(&try TrustAnchorId.parse(w)));
            try testing.expectEqual(null, it.next());
            try testing.expectEqual(null, it.next());
        }
    }.run;
    try expect(&a, 50, &.{ "32473.100.2.8.43", "32473.100.2.3.5" });
    try expect(&a, 51, &.{ "32473.100.2.8.42", "32473.100.2.3.5" });
    try expect(&a, 101, &.{"32473.100"});
    a.trusted_subtrees = subtrees[3..];
    try expect(&a, 51, &.{"32473.100"});
    a.trusted_subtrees = &.{};
    try expect(&a, 0, &.{"32473.100"});
}
