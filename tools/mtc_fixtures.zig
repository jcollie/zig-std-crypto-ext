// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! Writes the Merkle tree certificates `tests/mtc.zig` verifies: a
//! deterministic CA, issuance log and set of cosigners, and the certificates
//! they make, good and broken.
//!
//! ```console
//! $ zig build mtc-fixtures
//! ```
//!
//! writes `tests/vectors/mtc/`, which is committed. Every key comes from a
//! fixed seed and every signature is deterministic, so running it again
//! writes the same bytes, and a change to the output is a change to this
//! file.
//!
//! It is written from draft-ietf-plants-merkle-tree-certs-09 as a CA would
//! read it, and shares no code with `x509.mtc` beyond the Merkle hash
//! functions themselves: the log entry is built from its fields here rather
//! than from a TBSCertificate, the tree and its proofs are computed by the
//! draft's recursive definitions, and the MTCProof and CosignedSubtree are
//! laid out by hand. It is not a CA. Nothing here is for issuing anything.
//!
//! The CA is 32473.1, whose cosigner signs with ML-DSA-44. Five more
//! cosigners, 32473.2.1 to 32473.2.5, sign with Ed25519, ECDSA P-256, ECDSA
//! P-384, ML-DSA-65 and ML-DSA-87. Log 1 holds twenty entries: a null entry
//! at index 0, then one certificate for `eN.example` at each index N, of
//! which entry 13 carries a log entry extension and entry 14 has expired.
//! Standalone checkpoints fall at tree sizes 8, 13 and 20, and the subtree
//! [0, 16) is a landmark a relying party may trust.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Sha256 = std.crypto.hash.sha2.Sha256;

const ext = @import("std_crypto_ext");
const der = @import("der");
const T = ext.merkle.Sha256;
const Digest = T.Digest;
const Subtree = ext.merkle.Subtree;
const TrustAnchorId = ext.TrustAnchorId;

const Ed25519 = std.crypto.sign.Ed25519;
const EcdsaP256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const EcdsaP384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const mldsa = std.crypto.sign.mldsa;

// -- what is made ------------------------------------------------------------

const ca_id = "32473.1";
const log_number: u64 = 1;
const tree_size = 20;
const checkpoints = [_]u64{ 0, 8, 13, 20 };
const landmark: Subtree = .{ .start = 0, .end = 16 };

/// 2026-01-01 and 2036-01-01, and 2026-06-01 for the entry that has expired.
const not_before = "260101000000Z";
const not_after = "360101000000Z";
const expired_not_after = "260601000000Z";

const Algorithm = enum { ml_dsa_44, ed25519, ecdsa_p256, ecdsa_p384, ml_dsa_65, ml_dsa_87 };

const cosigner_defs = [_]struct { []const u8, Algorithm }{
    .{ ca_id, .ml_dsa_44 },
    .{ "32473.2.1", .ed25519 },
    .{ "32473.2.2", .ecdsa_p256 },
    .{ "32473.2.3", .ecdsa_p384 },
    .{ "32473.2.4", .ml_dsa_65 },
    .{ "32473.2.5", .ml_dsa_87 },
};
const witnesses = [_][]const u8{ "32473.2.1", "32473.2.2", "32473.2.3", "32473.2.4", "32473.2.5" };

/// The log entry extension entry 13 carries: an unassigned type, two bytes.
const entry_13_extensions = "\xfa\xfa\x00\x02\xab\xcd";

const Case = struct {
    name: []const u8,
    index: u64,
    /// Which checkpoint interval's covering subtree, or the landmark.
    landmark: bool = false,
    cosigners: []const []const u8 = &.{},
    /// Damage done after the certificate is otherwise right.
    damage: enum { none, ca_signature, out_of_order, inclusion_hash, inclusion_short, trailing_byte } = .none,
    grease: bool = false,
    /// A serial number other than the entry's own.
    serial: ?u64 = null,
};

const cases = [_]Case{
    .{ .name = "all-cosigners", .index = 9, .cosigners = &(.{ca_id} ++ witnesses) },
    .{ .name = "ca-only", .index = 10, .cosigners = &.{ca_id} },
    .{ .name = "no-ca", .index = 9, .cosigners = &witnesses },
    .{ .name = "bad-ca-signature", .index = 9, .cosigners = &.{ ca_id, "32473.2.1" }, .damage = .ca_signature },
    .{ .name = "grease", .index = 11, .cosigners = &.{ ca_id, "32473.2.1" }, .grease = true },
    .{ .name = "out-of-order", .index = 9, .cosigners = &.{ ca_id, "32473.2.1" }, .damage = .out_of_order },
    .{ .name = "bad-inclusion-hash", .index = 9, .cosigners = &.{ca_id}, .damage = .inclusion_hash },
    .{ .name = "short-inclusion-proof", .index = 9, .cosigners = &.{ca_id}, .damage = .inclusion_short },
    .{ .name = "trailing-byte", .index = 10, .cosigners = &.{ca_id}, .damage = .trailing_byte },
    .{ .name = "landmark", .index = 3, .landmark = true },
    .{ .name = "entry-extensions", .index = 13, .cosigners = &.{ ca_id, "32473.2.1" } },
    .{ .name = "expired", .index = 14, .cosigners = &.{ca_id} },
    .{ .name = "wrong-index", .index = 10, .cosigners = &.{ca_id}, .serial = (log_number << 48) | 11 },
    .{ .name = "log-2", .index = 10, .cosigners = &.{ca_id}, .serial = (2 << 48) | 10 },
    .{ .name = "log-0", .index = 10, .cosigners = &.{ca_id}, .serial = 10 },
};

// -- keys --------------------------------------------------------------------

fn seed(comptime n: usize, name: []const u8) [n]u8 {
    var h = std.crypto.hash.sha2.Sha512.init(.{});
    h.update("zig-std-crypto-ext mtc fixture ");
    h.update(name);
    return h.finalResult()[0..n].*;
}

/// One cosigner's keys. The ML-DSA key pairs are large, so they live on the
/// heap.
const Signer = struct {
    id: TrustAnchorId,
    algorithm: Algorithm,
    key: union(enum) {
        ed25519: Ed25519.KeyPair,
        ecdsa_p256: EcdsaP256.KeyPair,
        ecdsa_p384: EcdsaP384.KeyPair,
        ml_dsa_44: *mldsa.MLDSA44.KeyPair,
        ml_dsa_65: *mldsa.MLDSA65.KeyPair,
        ml_dsa_87: *mldsa.MLDSA87.KeyPair,
    },

    fn init(arena: Allocator, id_text: []const u8, algorithm: Algorithm) !Signer {
        return .{
            .id = try .parse(id_text),
            .algorithm = algorithm,
            .key = switch (algorithm) {
                .ed25519 => .{ .ed25519 = try .generateDeterministic(seed(32, id_text)) },
                .ecdsa_p256 => .{ .ecdsa_p256 = try .generateDeterministic(seed(EcdsaP256.KeyPair.seed_length, id_text)) },
                .ecdsa_p384 => .{ .ecdsa_p384 = try .generateDeterministic(seed(EcdsaP384.KeyPair.seed_length, id_text)) },
                inline .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => |a| blk: {
                    const M = switch (a) {
                        .ml_dsa_44 => mldsa.MLDSA44,
                        .ml_dsa_65 => mldsa.MLDSA65,
                        .ml_dsa_87 => mldsa.MLDSA87,
                        else => unreachable,
                    };
                    const kp = try arena.create(M.KeyPair);
                    kp.* = try .generateDeterministic(seed(32, id_text));
                    break :blk @unionInit(@FieldType(Signer, "key"), @tagName(a), kp);
                },
            },
        };
    }

    /// The raw key, as a certificate's subjectPublicKey carries it.
    fn publicKey(s: Signer, arena: Allocator) ![]const u8 {
        return switch (s.key) {
            .ed25519 => |k| arena.dupe(u8, &k.public_key.toBytes()),
            .ecdsa_p256 => |k| arena.dupe(u8, &k.public_key.toUncompressedSec1()),
            .ecdsa_p384 => |k| arena.dupe(u8, &k.public_key.toUncompressedSec1()),
            inline .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => |k| arena.dupe(u8, &k.public_key.toBytes()),
        };
    }

    /// Deterministic: Ed25519 always is, ECDSA with no noise follows RFC
    /// 6979, and ML-DSA with no noise is FIPS 204's deterministic variant.
    /// ML-DSA is pure, with the empty context, as X.509 uses it.
    fn sign(s: Signer, arena: Allocator, message: []const u8) ![]const u8 {
        return switch (s.key) {
            .ed25519 => |k| arena.dupe(u8, &(try k.sign(message, null)).toBytes()),
            .ecdsa_p256 => |k| blk: {
                var buf: [EcdsaP256.Signature.der_encoded_length_max]u8 = undefined;
                break :blk arena.dupe(u8, (try k.sign(message, null)).toDer(&buf));
            },
            .ecdsa_p384 => |k| blk: {
                var buf: [EcdsaP384.Signature.der_encoded_length_max]u8 = undefined;
                break :blk arena.dupe(u8, (try k.sign(message, null)).toDer(&buf));
            },
            inline .ml_dsa_44, .ml_dsa_65, .ml_dsa_87 => |k| arena.dupe(u8, &(try k.sign(message, null)).toBytes()),
        };
    }
};

// -- DER ---------------------------------------------------------------------

const Der = struct {
    arena: Allocator,

    fn tlv(d: Der, t: u8, parts: []const []const u8) ![]const u8 {
        const contents = try std.mem.concat(d.arena, u8, parts);
        var out: Io.Writer.Allocating = .init(d.arena);
        try der.writeElement(&out.writer, t, contents);
        return out.written();
    }

    fn seq(d: Der, parts: []const []const u8) ![]const u8 {
        return d.tlv(der.tag.sequence, parts);
    }

    fn oid(d: Der, contents: []const u8) ![]const u8 {
        return d.tlv(der.tag.oid, &.{contents});
    }

    fn uint(d: Der, v: u64) ![]const u8 {
        var be: [8]u8 = undefined;
        std.mem.writeInt(u64, &be, v, .big);
        var out: Io.Writer.Allocating = .init(d.arena);
        try der.writeUnsignedInteger(&out.writer, &be);
        return out.written();
    }

    fn bitString(d: Der, bytes: []const u8) ![]const u8 {
        var out: Io.Writer.Allocating = .init(d.arena);
        try der.writeBitString(&out.writer, bytes);
        return out.written();
    }
};

const oids = struct {
    const mtc_proof = "\x2b\x06\x01\x05\x05\x07\x06\x43";
    const unsigned = "\x2b\x06\x01\x05\x05\x07\x06\x24";
    const rdna_unsigned = "\x2b\x06\x01\x05\x05\x07\x19\x01";
    const rdna_trust_anchor_id = "\x2b\x06\x01\x05\x05\x07\x19\x03";
    const pe_mtc_ca_sha256 = "\x2b\x06\x01\x05\x05\x07\x01\x26";
    const ec_public_key = "\x2a\x86\x48\xce\x3d\x02\x01";
    const p256 = "\x2a\x86\x48\xce\x3d\x03\x01\x07";
    const p384 = "\x2b\x81\x04\x00\x22";
    const ecdsa_sha256 = "\x2a\x86\x48\xce\x3d\x04\x03\x02";
    const ecdsa_sha384 = "\x2a\x86\x48\xce\x3d\x04\x03\x03";
    const ed25519 = "\x2b\x65\x70";
    const ml_dsa_44 = "\x60\x86\x48\x01\x65\x03\x04\x03\x11";
    const ml_dsa_65 = "\x60\x86\x48\x01\x65\x03\x04\x03\x12";
    const ml_dsa_87 = "\x60\x86\x48\x01\x65\x03\x04\x03\x13";
    const subject_alt_name = "\x55\x1d\x11";
    const key_usage = "\x55\x1d\x0f";
    const basic_constraints = "\x55\x1d\x13";
};

/// A CA ID as a distinguished name (draft-ietf-tls-trust-anchor-ids-08
/// Section 4.1): one RDN of one trustAnchorID attribute, a RELATIVE-OID.
fn caName(d: Der, id: TrustAnchorId) ![]const u8 {
    return d.seq(&.{try d.tlv(0x31, &.{try d.seq(&.{
        try d.oid(oids.rdna_trust_anchor_id),
        try d.tlv(0x0d, &.{id.bytes()}),
    })})});
}

fn validity(d: Der, before: []const u8, after: []const u8) ![]const u8 {
    return d.seq(&.{ try d.tlv(0x17, &.{before}), try d.tlv(0x17, &.{after}) });
}

fn extension(d: Der, id: []const u8, critical: bool, value: []const u8) ![]const u8 {
    const crit: []const u8 = if (critical) "\x01\x01\xff" else "";
    return d.seq(&.{ try d.oid(id), crit, try d.tlv(der.tag.octet_string, &.{value}) });
}

fn algorithmIdentifier(d: Der, a: Algorithm) ![]const u8 {
    return d.seq(&.{try d.oid(switch (a) {
        .ed25519 => oids.ed25519,
        .ecdsa_p256 => oids.ecdsa_sha256,
        .ecdsa_p384 => oids.ecdsa_sha384,
        .ml_dsa_44 => oids.ml_dsa_44,
        .ml_dsa_65 => oids.ml_dsa_65,
        .ml_dsa_87 => oids.ml_dsa_87,
    })});
}

fn spki(d: Der, s: Signer) ![]const u8 {
    const alg = switch (s.algorithm) {
        .ecdsa_p256 => try d.seq(&.{ try d.oid(oids.ec_public_key), try d.oid(oids.p256) }),
        .ecdsa_p384 => try d.seq(&.{ try d.oid(oids.ec_public_key), try d.oid(oids.p384) }),
        else => try algorithmIdentifier(d, s.algorithm),
    };
    return d.seq(&.{ alg, try d.bitString(try s.publicKey(d.arena)) });
}

// -- the log -----------------------------------------------------------------

/// One certificate's worth of an entry: the fields a TBSCertificate and a
/// TBSCertificateLogEntry share, each whole.
const Entry = struct {
    version: []const u8,
    issuer: []const u8,
    validity: []const u8,
    subject: []const u8,
    spki: []const u8,
    spki_algorithm: []const u8,
    extensions: []const u8,
    /// The MTCLogEntry's own extensions.
    entry_extensions: []const u8,
    /// The MTCLogEntry, as it is hashed into the log.
    bytes: []const u8,
};

fn makeEntry(d: Der, ca: TrustAnchorId, subject_key: Signer, index: u64) !Entry {
    var host_buf: [32]u8 = undefined;
    const host = try std.fmt.bufPrint(&host_buf, "e{d}.example", .{index});
    const key = try spki(d, subject_key);
    var key_reader: der.Reader = .init(key);
    var key_seq = try key_reader.takeSequence();
    const key_alg_start = key_seq.i;
    _ = try key_seq.takeAny();

    var e: Entry = .{
        .version = try d.tlv(der.tag.contextConstructed(0), &.{try d.uint(2)}),
        .issuer = try caName(d, ca),
        .validity = try validity(d, not_before, if (index == 14) expired_not_after else not_after),
        .subject = try d.seq(&.{}),
        .spki = key,
        .spki_algorithm = key_seq.buf[key_alg_start..key_seq.i],
        .extensions = try d.tlv(der.tag.contextConstructed(3), &.{try d.seq(&.{
            try extension(d, oids.subject_alt_name, false, try d.seq(&.{try d.tlv(0x82, &.{host})})),
        })}),
        .entry_extensions = if (index == 13) entry_13_extensions else "",
        .bytes = undefined,
    };

    // MTCLogEntry: extensions, type tbs_cert_entry, then the contents of a
    // TBSCertificateLogEntry -- built from its own definition, not from a
    // TBSCertificate.
    var spki_hash: Digest = undefined;
    Sha256.hash(e.spki, &spki_hash, .{});
    var len: [2]u8 = undefined;
    std.mem.writeInt(u16, &len, @intCast(e.entry_extensions.len), .big);
    e.bytes = try std.mem.concat(d.arena, u8, &.{
        &len,                                            e.entry_extensions,
        "\x00\x01",                                      e.version,
        e.issuer,                                        e.validity,
        e.subject,                                       e.spki_algorithm,
        try d.tlv(der.tag.octet_string, &.{&spki_hash}), e.extensions,
    });
    return e;
}

/// RFC 9162 Section 2.1.1's split: the largest power of two below n.
fn split(n: u64) u64 {
    return @as(u64, 1) << @intCast(63 - @clz(n - 1));
}

const Log = struct {
    leaves: [tree_size]Digest,

    fn mth(l: *const Log, start: u64, end: u64) Digest {
        const n = end - start;
        if (n == 0) return T.emptyHash();
        if (n == 1) return l.leaves[start];
        const k = split(n);
        return T.nodeHash(&l.mth(start, start + k), &l.mth(start + k, end));
    }

    /// The draft's Section 4.3 subtree inclusion proof: RFC 9162's PATH for
    /// the entry within the subtree's own entries.
    fn path(l: *const Log, out: *std.ArrayList(u8), arena: Allocator, m: u64, start: u64, end: u64) !void {
        const n = end - start;
        if (n <= 1) return;
        const k = split(n);
        if (m < k) {
            try l.path(out, arena, m, start, start + k);
            try out.appendSlice(arena, &l.mth(start + k, end));
        } else {
            try l.path(out, arena, m - k, start + k, end);
            try out.appendSlice(arena, &l.mth(start, start + k));
        }
    }
};

/// The covering subtree of the checkpoint interval holding `index`.
fn standaloneSubtree(index: u64) Subtree {
    for (checkpoints[0 .. checkpoints.len - 1], checkpoints[1..]) |a, b| {
        if (index < a or index >= b) continue;
        for (ext.merkle.coveringSubtrees(a, b)) |s| if (s.contains(index)) return s;
    }
    unreachable;
}

/// Section 5.3.1's CosignedSubtree, with a zero timestamp, laid out by hand.
fn cosignedSubtree(arena: Allocator, cosigner: TrustAnchorId, subtree: Subtree, hash: *const Digest) ![]const u8 {
    const name = try std.fmt.allocPrint(arena, "oid/1.3.6.1.4.1.{f}", .{cosigner});
    const origin = try std.fmt.allocPrint(arena, "oid/1.3.6.1.4.1.{s}.0.{d}", .{ ca_id, log_number });
    var nums: [24]u8 = undefined;
    std.mem.writeInt(u64, nums[0..8], 0, .big);
    std.mem.writeInt(u64, nums[8..16], subtree.start, .big);
    std.mem.writeInt(u64, nums[16..24], subtree.end, .big);
    return std.mem.concat(arena, u8, &.{
        "subtree/v1\n\x00",
        &.{@intCast(name.len)},
        name,
        nums[0..8],
        &.{@intCast(origin.len)},
        origin,
        nums[8..24],
        hash,
    });
}

fn bigEndian(comptime n: usize, v: u64) [n]u8 {
    var out: [n]u8 = undefined;
    std.mem.writeInt(@Int(.unsigned, n * 8), &out, @intCast(v), .big);
    return out;
}

fn idLess(_: void, a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return a.len < b.len;
    return std.mem.order(u8, a, b) == .lt;
}

const Sig = struct { id: []const u8, sig: []const u8 };

fn sigLess(_: void, a: Sig, b: Sig) bool {
    return idLess({}, a.id, b.id);
}

fn certificate(d: Der, signers: []const Signer, log: *const Log, entries: []const Entry, c: Case) ![]const u8 {
    const e = entries[c.index];
    const subtree = if (c.landmark) landmark else standaloneSubtree(c.index);
    const subtree_hash = log.mth(subtree.start, subtree.end);

    var proof: std.ArrayList(u8) = .empty;
    try log.path(&proof, d.arena, c.index - subtree.start, subtree.start, subtree.end);
    switch (c.damage) {
        .inclusion_hash => proof.items[0] ^= 1,
        .inclusion_short => proof.items.len -= T.digest_length,
        else => {},
    }

    var sigs: std.ArrayList(Sig) = .empty;
    for (c.cosigners) |id_text| {
        const s = for (signers) |s| {
            if (s.id.eql(&try TrustAnchorId.parse(id_text))) break s;
        } else unreachable;
        var sig = try s.sign(d.arena, try cosignedSubtree(d.arena, s.id, subtree, &subtree_hash));
        if (c.damage == .ca_signature and std.mem.eql(u8, id_text, ca_id)) {
            const copy = try d.arena.dupe(u8, sig);
            copy[copy.len / 2] ^= 1;
            sig = copy;
        }
        // `s` is this iteration's copy, so its ID has to be copied out.
        try sigs.append(d.arena, .{ .id = try d.arena.dupe(u8, s.id.bytes()), .sig = sig });
    }
    if (c.grease) {
        const grease: TrustAnchorId = try .parse("32473.99.1");
        try sigs.append(d.arena, .{ .id = try d.arena.dupe(u8, grease.bytes()), .sig = "grease" });
    }
    std.mem.sort(Sig, sigs.items, {}, sigLess);
    if (c.damage == .out_of_order) std.mem.reverse(Sig, sigs.items);

    var sig_list: std.ArrayList(u8) = .empty;
    for (sigs.items) |s| {
        try sig_list.append(d.arena, @intCast(s.id.len));
        try sig_list.appendSlice(d.arena, s.id);
        try sig_list.appendSlice(d.arena, &bigEndian(2, s.sig.len));
        try sig_list.appendSlice(d.arena, s.sig);
    }
    const mtc_proof = try std.mem.concat(d.arena, u8, &.{
        &bigEndian(2, e.entry_extensions.len),          e.entry_extensions,
        &bigEndian(6, subtree.start),                   &bigEndian(6, subtree.end),
        &bigEndian(2, proof.items.len),                 proof.items,
        &bigEndian(3, sig_list.items.len),              sig_list.items,
        if (c.damage == .trailing_byte) "\x00" else "",
    });

    const alg = try d.seq(&.{try d.oid(oids.mtc_proof)});
    const tbs = try d.seq(&.{
        e.version,
        try d.uint(c.serial orelse (log_number << 48) | c.index),
        alg,
        e.issuer,
        e.validity,
        e.subject,
        e.spki,
        e.extensions,
    });
    return d.seq(&.{ tbs, alg, try d.bitString(mtc_proof) });
}

/// Section 5.5's CA certificate, unsigned as RFC 9925 has it.
fn caCertificate(d: Der, ca: Signer) ![]const u8 {
    const unsigned = try d.seq(&.{try d.oid(oids.unsigned)});
    const mtc_ext = try d.seq(&.{
        try algorithmIdentifier(d, ca.algorithm),
        try d.uint(log_number << 48),
        try d.uint(((log_number + 1) << 48) - 1),
    });
    const tbs = try d.seq(&.{
        try d.tlv(der.tag.contextConstructed(0), &.{try d.uint(2)}),
        try d.uint(1),
        unsigned,
        // RFC 9925's issuer for an unsigned certificate.
        try d.seq(&.{try d.tlv(0x31, &.{try d.seq(&.{ try d.oid(oids.rdna_unsigned), try d.tlv(0x0c, &.{""}) })})}),
        try validity(d, not_before, not_after),
        try caName(d, ca.id),
        try spki(d, ca),
        try d.tlv(der.tag.contextConstructed(3), &.{try d.seq(&.{
            try extension(d, oids.key_usage, true, "\x03\x02\x02\x04"),
            try extension(d, oids.basic_constraints, true, "\x30\x03\x01\x01\xff"),
            try extension(d, oids.pe_mtc_ca_sha256, true, mtc_ext),
        })}),
    });
    return d.seq(&.{ tbs, unsigned, try d.bitString("") });
}

// -- output ------------------------------------------------------------------

fn pem(arena: Allocator, label: []const u8, bytes: []const u8) ![]const u8 {
    const enc = std.base64.standard.Encoder;
    const b64 = try arena.alloc(u8, enc.calcSize(bytes.len));
    _ = enc.encode(b64, bytes);
    var out: Io.Writer.Allocating = .init(arena);
    try out.writer.print("-----BEGIN {s}-----\n", .{label});
    var i: usize = 0;
    while (i < b64.len) : (i += 64) try out.writer.print("{s}\n", .{b64[i..@min(i + 64, b64.len)]});
    try out.writer.print("-----END {s}-----\n", .{label});
    return out.written();
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var arena_state: std.heap.ArenaAllocator = .init(init.gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const d: Der = .{ .arena = arena };

    var args: std.process.Args.Iterator = .init(init.minimal.args);
    _ = args.skip();
    const out_path = args.next() orelse "tests/vectors/mtc";
    const cwd = Io.Dir.cwd();
    try cwd.createDirPath(io, out_path);
    var dir = try cwd.openDir(io, out_path, .{});
    defer dir.close(io);

    var signers: [cosigner_defs.len]Signer = undefined;
    for (&signers, cosigner_defs) |*s, def| s.* = try .init(arena, def[0], def[1]);
    const ca = signers[0];
    // The certificates' own key. Its ID is only a seed; it is no cosigner.
    const subject_key: Signer = try .init(arena, "32473.100", .ecdsa_p256);

    var entries: [tree_size]Entry = undefined;
    var log: Log = undefined;
    log.leaves[0] = T.leafHash("\x00\x00\x00\x00"); // null_entry, no extensions
    for (1..tree_size) |i| {
        entries[i] = try makeEntry(d, ca.id, subject_key, i);
        log.leaves[i] = T.leafHash(entries[i].bytes);
    }

    try dir.writeFile(io, .{ .sub_path = "ca.pem", .data = try pem(arena, "CERTIFICATE", try caCertificate(d, ca)) });
    for (cases) |c| {
        const name = try std.fmt.allocPrint(arena, "{s}.pem", .{c.name});
        const cert = try certificate(d, &signers, &log, &entries, c);
        try dir.writeFile(io, .{ .sub_path = name, .data = try pem(arena, "CERTIFICATE", cert) });
    }

    // What a relying party is configured with, beyond the CA certificate.
    var json: Io.Writer.Allocating = .init(arena);
    const w = &json.writer;
    try w.writeAll("{\n  \"cosigners\": [\n");
    for (signers[1..], 0..) |s, i| {
        try w.print("    {{ \"id\": \"{f}\", \"algorithm\": \"{t}\", \"public_key\": \"{x}\" }}{s}\n", .{
            s.id, s.algorithm, try s.publicKey(arena), if (i + 2 < signers.len) "," else "",
        });
    }
    try w.print("  ],\n  \"landmark\": {{ \"log_number\": {d}, \"start\": {d}, \"end\": {d}, \"hash\": \"{x}\" }}\n}}\n", .{
        log_number, landmark.start, landmark.end, &log.mth(landmark.start, landmark.end),
    });
    try dir.writeFile(io, .{ .sub_path = "fixtures.json", .data = json.written() });
}
