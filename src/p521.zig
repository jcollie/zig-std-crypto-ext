// SPDX-FileCopyrightText: © Zig contributors
// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT
//
// Vendored from Zig 0.17.0's `lib/std/crypto/pcurves/p384.zig`, for P-521,
// which `std` does not have. What changed is listed at the top of the file's
// doc comment or beside the change.

//! P-521, also known as secp521r1: `std`'s P-384 curve with P-521's
//! constants and widths. The formulas are the same complete ones for a = -3
//! curves; scalars and coordinates are 66 bytes, so the window loops start at
//! bit 524 and the signed-digit recodings have 133 digits.

const std = @import("std");
const crypto = std.crypto;
const mem = std.mem;
const meta = std.meta;

const EncodingError = crypto.errors.EncodingError;
const IdentityElementError = crypto.errors.IdentityElementError;
const NonCanonicalError = crypto.errors.NonCanonicalError;
const NotSquareError = crypto.errors.NotSquareError;

/// Group operations over P521.
pub const P521 = struct {
    /// The underlying prime field.
    pub const Fe = @import("p521/field.zig").Fe;
    /// Field arithmetic mod the order of the main subgroup.
    pub const scalar = @import("p521/scalar.zig");

    x: Fe,
    y: Fe,
    z: Fe = Fe.one,

    is_base: bool = false,

    /// The P521 base point.
    pub const basePoint = P521{
        .x = Fe.fromInt(2661740802050217063228768716723360960729859168756973147706671368418802944996427808491545080627771902352094241225065558662157113545570916814161637315895999846) catch unreachable,
        .y = Fe.fromInt(3757180025770020463545507224491183603594455134769762486694567779615544477440556316691234405012945539562144444537289428522585666729196580810124344277578376784) catch unreachable,
        .z = Fe.one,
        .is_base = true,
    };

    /// The P521 neutral element.
    pub const identityElement = P521{ .x = Fe.zero, .y = Fe.one, .z = Fe.zero };

    pub const B = Fe.fromInt(1093849038073734274511112390766805569936207598951683748994586394495953116150735016013708737573759623248592132296706313309438452531591012912142327488478985984) catch unreachable;

    /// Reject the neutral element.
    pub fn rejectIdentity(p: P521) IdentityElementError!void {
        const affine_0 = @intFromBool(p.x.equivalent(AffineCoordinates.identityElement.x)) & (@intFromBool(p.y.isZero()) | @intFromBool(p.y.equivalent(AffineCoordinates.identityElement.y)));
        const is_identity = @intFromBool(p.z.isZero()) | affine_0;
        if (is_identity != 0) {
            return error.IdentityElement;
        }
    }

    /// Create a point from affine coordinates after checking that they match the curve equation.
    pub fn fromAffineCoordinates(p: AffineCoordinates) EncodingError!P521 {
        const x = p.x;
        const y = p.y;
        const x3AxB = x.sq().mul(x).sub(x).sub(x).sub(x).add(B);
        const yy = y.sq();
        if (!x3AxB.equivalent(yy)) {
            return error.InvalidEncoding;
        }
        return .{ .x = x, .y = y, .z = Fe.one };
    }

    /// Create a point from serialized affine coordinates.
    pub fn fromSerializedAffineCoordinates(xs: [66]u8, ys: [66]u8, endian: std.lang.Endian) (NonCanonicalError || EncodingError)!P521 {
        const x = try Fe.fromBytes(xs, endian);
        const y = try Fe.fromBytes(ys, endian);
        return fromAffineCoordinates(.{ .x = x, .y = y });
    }

    /// Recover the Y coordinate from the X coordinate.
    pub fn recoverY(x: Fe, is_odd: bool) NotSquareError!Fe {
        const x3AxB = x.sq().mul(x).sub(x).sub(x).sub(x).add(B);
        var y = try x3AxB.sqrt();
        const yn = y.neg();
        y.cMov(yn, @intFromBool(is_odd) ^ @intFromBool(y.isOdd()));
        return y;
    }

    /// Deserialize a SEC1-encoded point.
    pub fn fromSec1(s: []const u8) (EncodingError || NotSquareError || NonCanonicalError)!P521 {
        if (s.len < 1) return error.InvalidEncoding;
        const encoding_type = s[0];
        const encoded = s[1..];
        switch (encoding_type) {
            0 => {
                if (encoded.len != 0) return error.InvalidEncoding;
                return P521.identityElement;
            },
            2, 3 => {
                if (encoded.len != 66) return error.InvalidEncoding;
                const x = try Fe.fromBytes(encoded[0..66].*, .big);
                const y_is_odd = (encoding_type == 3);
                const y = try recoverY(x, y_is_odd);
                return P521{ .x = x, .y = y };
            },
            4 => {
                if (encoded.len != 132) return error.InvalidEncoding;
                const x = try Fe.fromBytes(encoded[0..66].*, .big);
                const y = try Fe.fromBytes(encoded[66..132].*, .big);
                return P521.fromAffineCoordinates(.{ .x = x, .y = y });
            },
            else => return error.InvalidEncoding,
        }
    }

    /// Serialize a point using the compressed SEC-1 format.
    pub fn toCompressedSec1(p: P521) [67]u8 {
        var out: [67]u8 = undefined;
        const xy = p.affineCoordinates();
        out[0] = if (xy.y.isOdd()) 3 else 2;
        out[1..].* = xy.x.toBytes(.big);
        return out;
    }

    /// Serialize a point using the uncompressed SEC-1 format.
    pub fn toUncompressedSec1(p: P521) [133]u8 {
        var out: [133]u8 = undefined;
        out[0] = 4;
        const xy = p.affineCoordinates();
        out[1..67].* = xy.x.toBytes(.big);
        out[67..133].* = xy.y.toBytes(.big);
        return out;
    }

    /// Return a random point.
    pub fn random(io: std.Io) P521 {
        const n = scalar.random(io, .little);
        return basePoint.mul(n, .little) catch unreachable;
    }

    /// Flip the sign of the X coordinate.
    pub fn neg(p: P521) P521 {
        return .{ .x = p.x, .y = p.y.neg(), .z = p.z };
    }

    /// Double a P521 point.
    // Algorithm 6 from https://eprint.iacr.org/2015/1060.pdf
    pub fn dbl(p: P521) P521 {
        var t0 = p.x.sq();
        var t1 = p.y.sq();
        var t2 = p.z.sq();
        var t3 = p.x.mul(p.y);
        t3 = t3.dbl();
        var Z3 = p.x.mul(p.z);
        Z3 = Z3.add(Z3);
        var Y3 = B.mul(t2);
        Y3 = Y3.sub(Z3);
        var X3 = Y3.dbl();
        Y3 = X3.add(Y3);
        X3 = t1.sub(Y3);
        Y3 = t1.add(Y3);
        Y3 = X3.mul(Y3);
        X3 = X3.mul(t3);
        t3 = t2.dbl();
        t2 = t2.add(t3);
        Z3 = B.mul(Z3);
        Z3 = Z3.sub(t2);
        Z3 = Z3.sub(t0);
        t3 = Z3.dbl();
        Z3 = Z3.add(t3);
        t3 = t0.dbl();
        t0 = t3.add(t0);
        t0 = t0.sub(t2);
        t0 = t0.mul(Z3);
        Y3 = Y3.add(t0);
        t0 = p.y.mul(p.z);
        t0 = t0.dbl();
        Z3 = t0.mul(Z3);
        X3 = X3.sub(Z3);
        Z3 = t0.mul(t1);
        Z3 = Z3.dbl().dbl();
        return .{
            .x = X3,
            .y = Y3,
            .z = Z3,
        };
    }

    /// Add P521 points, the second being specified using affine coordinates.
    // Algorithm 5 from https://eprint.iacr.org/2015/1060.pdf
    pub fn addMixed(p: P521, q: AffineCoordinates) P521 {
        var t0 = p.x.mul(q.x);
        var t1 = p.y.mul(q.y);
        var t3 = q.x.add(q.y);
        var t4 = p.x.add(p.y);
        t3 = t3.mul(t4);
        t4 = t0.add(t1);
        t3 = t3.sub(t4);
        t4 = q.y.mul(p.z);
        t4 = t4.add(p.y);
        var Y3 = q.x.mul(p.z);
        Y3 = Y3.add(p.x);
        var Z3 = B.mul(p.z);
        var X3 = Y3.sub(Z3);
        Z3 = X3.dbl();
        X3 = X3.add(Z3);
        Z3 = t1.sub(X3);
        X3 = t1.add(X3);
        Y3 = B.mul(Y3);
        t1 = p.z.dbl();
        var t2 = t1.add(p.z);
        Y3 = Y3.sub(t2);
        Y3 = Y3.sub(t0);
        t1 = Y3.dbl();
        Y3 = t1.add(Y3);
        t1 = t0.dbl();
        t0 = t1.add(t0);
        t0 = t0.sub(t2);
        t1 = t4.mul(Y3);
        t2 = t0.mul(Y3);
        Y3 = X3.mul(Z3);
        Y3 = Y3.add(t2);
        X3 = t3.mul(X3);
        X3 = X3.sub(t1);
        Z3 = t4.mul(Z3);
        t1 = t3.mul(t0);
        Z3 = Z3.add(t1);
        var ret = P521{
            .x = X3,
            .y = Y3,
            .z = Z3,
        };
        ret.cMov(p, @intFromBool(q.x.isZero()));
        return ret;
    }

    /// Add P521 points.
    // Algorithm 4 from https://eprint.iacr.org/2015/1060.pdf
    pub fn add(p: P521, q: P521) P521 {
        var t0 = p.x.mul(q.x);
        var t1 = p.y.mul(q.y);
        var t2 = p.z.mul(q.z);
        var t3 = p.x.add(p.y);
        var t4 = q.x.add(q.y);
        t3 = t3.mul(t4);
        t4 = t0.add(t1);
        t3 = t3.sub(t4);
        t4 = p.y.add(p.z);
        var X3 = q.y.add(q.z);
        t4 = t4.mul(X3);
        X3 = t1.add(t2);
        t4 = t4.sub(X3);
        X3 = p.x.add(p.z);
        var Y3 = q.x.add(q.z);
        X3 = X3.mul(Y3);
        Y3 = t0.add(t2);
        Y3 = X3.sub(Y3);
        var Z3 = B.mul(t2);
        X3 = Y3.sub(Z3);
        Z3 = X3.dbl();
        X3 = X3.add(Z3);
        Z3 = t1.sub(X3);
        X3 = t1.add(X3);
        Y3 = B.mul(Y3);
        t1 = t2.dbl();
        t2 = t1.add(t2);
        Y3 = Y3.sub(t2);
        Y3 = Y3.sub(t0);
        t1 = Y3.dbl();
        Y3 = t1.add(Y3);
        t1 = t0.dbl();
        t0 = t1.add(t0);
        t0 = t0.sub(t2);
        t1 = t4.mul(Y3);
        t2 = t0.mul(Y3);
        Y3 = X3.mul(Z3);
        Y3 = Y3.add(t2);
        X3 = t3.mul(X3);
        X3 = X3.sub(t1);
        Z3 = t4.mul(Z3);
        t1 = t3.mul(t0);
        Z3 = Z3.add(t1);
        return .{
            .x = X3,
            .y = Y3,
            .z = Z3,
        };
    }

    /// Subtract P521 points.
    pub fn sub(p: P521, q: P521) P521 {
        return p.add(q.neg());
    }

    /// Subtract P521 points, the second being specified using affine coordinates.
    pub fn subMixed(p: P521, q: AffineCoordinates) P521 {
        return p.addMixed(q.neg());
    }

    /// Return affine coordinates.
    pub fn affineCoordinates(p: P521) AffineCoordinates {
        const affine_0 = @intFromBool(p.x.equivalent(AffineCoordinates.identityElement.x)) & (@intFromBool(p.y.isZero()) | @intFromBool(p.y.equivalent(AffineCoordinates.identityElement.y)));
        const is_identity = @intFromBool(p.z.isZero()) | affine_0;
        const zinv = p.z.invert();
        var ret = AffineCoordinates{
            .x = p.x.mul(zinv),
            .y = p.y.mul(zinv),
        };
        ret.cMov(AffineCoordinates.identityElement, is_identity);
        return ret;
    }

    /// Return true if both coordinate sets represent the same point.
    pub fn equivalent(a: P521, b: P521) bool {
        if (a.sub(b).rejectIdentity()) {
            return false;
        } else |_| {
            return true;
        }
    }

    fn cMov(p: *P521, a: P521, c: u1) void {
        p.x.cMov(a.x, c);
        p.y.cMov(a.y, c);
        p.z.cMov(a.z, c);
    }

    fn pcSelect(comptime n: usize, pc: *const [n]P521, b: u8) P521 {
        var t = P521.identityElement;
        comptime var i: u8 = 1;
        inline while (i < pc.len) : (i += 1) {
            t.cMov(pc[i], @as(u1, @truncate((@as(usize, b ^ i) -% 1) >> 8)));
        }
        return t;
    }

    fn slide(s: [66]u8) [2 * 66 + 1]i8 {
        var e: [2 * 66 + 1]i8 = undefined;
        for (s, 0..) |x, i| {
            e[i * 2 + 0] = @as(i8, @as(u4, @truncate(x)));
            e[i * 2 + 1] = @as(i8, @as(u4, @truncate(x >> 4)));
        }
        // Now e[0..131] is between 0 and 15, and e[131] between 0 and 1,
        // since a 521-bit scalar leaves only the lowest bit of byte 65.
        var carry: i8 = 0;
        for (e[0..132]) |*x| {
            x.* += carry;
            carry = (x.* + 8) >> 4;
            x.* -= carry * 16;
            std.debug.assert(x.* >= -8 and x.* <= 8);
        }
        e[132] = carry;
        // Now, e[*] is between -8 and 8, including e[64]
        std.debug.assert(carry >= -8 and carry <= 8);
        return e;
    }

    fn pcMul(pc: *const [9]P521, s: [66]u8, comptime vartime: bool) IdentityElementError!P521 {
        std.debug.assert(vartime);
        const e = slide(s);
        var q = P521.identityElement;
        var pos = e.len - 1;
        while (true) : (pos -= 1) {
            const slot = e[pos];
            if (slot > 0) {
                q = q.add(pc[@as(usize, @intCast(slot))]);
            } else if (slot < 0) {
                q = q.sub(pc[@as(usize, @intCast(-slot))]);
            }
            if (pos == 0) break;
            q = q.dbl().dbl().dbl().dbl();
        }
        try q.rejectIdentity();
        return q;
    }

    fn pcMul16(pc: *const [16]P521, s: [66]u8, comptime vartime: bool) IdentityElementError!P521 {
        var q = P521.identityElement;
        var pos: usize = 524;
        while (true) : (pos -= 4) {
            const slot = @as(u4, @truncate((s[pos >> 3] >> @as(u3, @truncate(pos)))));
            if (vartime) {
                if (slot != 0) {
                    q = q.add(pc[slot]);
                }
            } else {
                q = q.add(pcSelect(16, pc, slot));
            }
            if (pos == 0) break;
            q = q.dbl().dbl().dbl().dbl();
        }
        try q.rejectIdentity();
        return q;
    }

    fn precompute(p: P521, comptime count: usize) [1 + count]P521 {
        var pc: [1 + count]P521 = undefined;
        pc[0] = P521.identityElement;
        pc[1] = p;
        var i: usize = 2;
        while (i <= count) : (i += 1) {
            pc[i] = if (i % 2 == 0) pc[i / 2].dbl() else pc[i - 1].add(p);
        }
        return pc;
    }

    const basePointPc = pc: {
        // Nine 64-bit limbs to P-384's six: more branches at comptime.
        @setEvalBranchQuota(4_000_000);
        break :pc precompute(P521.basePoint, 15);
    };

    /// Multiply an elliptic curve point by a scalar.
    /// Return error.IdentityElement if the result is the identity element.
    pub fn mul(p: P521, s_: [66]u8, endian: std.lang.Endian) IdentityElementError!P521 {
        const s = if (endian == .little) s_ else Fe.orderSwap(s_);
        if (p.is_base) {
            return pcMul16(&basePointPc, s, false);
        }
        try p.rejectIdentity();
        const pc = precompute(p, 15);
        return pcMul16(&pc, s, false);
    }

    /// Multiply an elliptic curve point by a *PUBLIC* scalar *IN VARIABLE TIME*
    /// This can be used for signature verification.
    pub fn mulPublic(p: P521, s_: [66]u8, endian: std.lang.Endian) IdentityElementError!P521 {
        const s = if (endian == .little) s_ else Fe.orderSwap(s_);
        if (p.is_base) {
            return pcMul16(&basePointPc, s, true);
        }
        try p.rejectIdentity();
        const pc = precompute(p, 8);
        return pcMul(&pc, s, true);
    }

    /// Double-base multiplication of public parameters - Compute (p1*s1)+(p2*s2) *IN VARIABLE TIME*
    /// This can be used for signature verification.
    pub fn mulDoubleBasePublic(p1: P521, s1_: [66]u8, p2: P521, s2_: [66]u8, endian: std.lang.Endian) IdentityElementError!P521 {
        const s1 = if (endian == .little) s1_ else Fe.orderSwap(s1_);
        const s2 = if (endian == .little) s2_ else Fe.orderSwap(s2_);
        try p1.rejectIdentity();
        var pc1_array: [9]P521 = undefined;
        const pc1 = if (p1.is_base) basePointPc[0..9] else pc: {
            pc1_array = precompute(p1, 8);
            break :pc &pc1_array;
        };
        try p2.rejectIdentity();
        var pc2_array: [9]P521 = undefined;
        const pc2 = if (p2.is_base) basePointPc[0..9] else pc: {
            pc2_array = precompute(p2, 8);
            break :pc &pc2_array;
        };
        const e1 = slide(s1);
        const e2 = slide(s2);
        var q = P521.identityElement;
        var pos: usize = 2 * 66;
        while (true) : (pos -= 1) {
            const slot1 = e1[pos];
            if (slot1 > 0) {
                q = q.add(pc1[@as(usize, @intCast(slot1))]);
            } else if (slot1 < 0) {
                q = q.sub(pc1[@as(usize, @intCast(-slot1))]);
            }
            const slot2 = e2[pos];
            if (slot2 > 0) {
                q = q.add(pc2[@as(usize, @intCast(slot2))]);
            } else if (slot2 < 0) {
                q = q.sub(pc2[@as(usize, @intCast(-slot2))]);
            }
            if (pos == 0) break;
            q = q.dbl().dbl().dbl().dbl();
        }
        try q.rejectIdentity();
        return q;
    }
};

/// A point in affine coordinates.
pub const AffineCoordinates = struct {
    x: P521.Fe,
    y: P521.Fe,

    /// Identity element in affine coordinates.
    pub const identityElement = AffineCoordinates{ .x = P521.identityElement.x, .y = P521.identityElement.y };

    pub fn neg(p: AffineCoordinates) AffineCoordinates {
        return .{ .x = p.x, .y = p.y.neg() };
    }

    fn cMov(p: *AffineCoordinates, a: AffineCoordinates, c: u1) void {
        p.x.cMov(a.x, c);
        p.y.cMov(a.y, c);
    }
};

// -- tests ---------------------------------------------------------------------
//
// k*G for these k was computed in Python, from the constants above checked
// against each other (G on the curve, n*G the identity) rather than copied
// through this file.

const testing = std.testing;

const kat = [_][3][]const u8{
    .{ "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001", "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66", "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650" },
    .{ "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002", "00433c219024277e7e682fcb288148c282747403279b1ccc06352c6e5505d769be97b3b204da6ef55507aa104a3a35c5af41cf2fa364d60fd967f43e3933ba6d783d", "00f4bb8cc7f86db26700a7f3eceeeed3f0b5c6b5107c4da97740ab21a29906c42dbbb3e377de9f251f6b93937fa99a3248f4eafcbe95edc0f4f71be356d661f41b02" },
    .{ "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003", "01a73d352443de29195dd91d6a64b5959479b52a6e5b123d9ab9e5ad7a112d7a8dd1ad3f164a3a4832051da6bd16b59fe21baeb490862c32ea05a5919d2ede37ad7d", "013e9b03b97dfa62ddd9979f86c6cab814f2f1557fa82a9d0317d2f8ab1fa355ceec2e2dd4cf8dc575b02d5aced1dec3c70cf105c9bc93a590425f588ca1ee86c0e5" },
    .{ "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386408", "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66", "00e7c6d6958765c43ffba375a04bd382e426670abbb6a864bb97e85042e8d8c199d368118d66a10bd9bf3aaf46fec052f89ecac38f795d8d3dbf77416b89602e99af" },
    .{ "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000003039", "018e51e7474c7ffb554b25ee2bd8e4e60377fa0a647343878e2bfb06357d4b19ca7b3051cb42296f9b99261f412ccc40ccafadb906eafdf6df245b5f94b657bf8046", "00d95ea22044f5301cad0fd58e7d4cb628639556c52180692276a4f64ee1e04f0875281c1d5e1270796f3bbf6b3a47604dbe92b6f474f369706da1ecb600c47cfe35" },
    .{ "01d34555fb5392e7309264d92b8eabf9da38b4894309664ff4e0edd9b938e4a60b7390ec0e3d2ee5c58bfd72f0c4a4f265642f8e44038b205ae96611eb45bf0be62c", "00f97c312bf3f2360850c24ef7d7605ecc010fcea1b915df175880859429f96a85976a98f643ae0ca57567eebed7f304e9210357e0aa793bd865de5082f9be11cdaf", "002d7b1e8e28ca919b71fa25f6bd2828680d7c0b36f49a86f77d6f9908a1a9d472b2c232367eee7bc742020459ef418d8ccd7708a12661b72abf30649c84fc66bdf2" },
};

fn unhex66(hex: []const u8) [66]u8 {
    var out: [66]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

test "k*G for known k, through every multiplication" {
    for (kat) |c| {
        const k = unhex66(c[0]);
        const want_x = try P521.Fe.fromBytes(unhex66(c[1]), .big);
        const want_y = try P521.Fe.fromBytes(unhex66(c[2]), .big);
        for ([_]P521{
            try P521.basePoint.mul(k, .big),
            try P521.basePoint.mulPublic(k, .big),
            // Not through the base point's precomputed table.
            try P521.basePoint.add(P521.identityElement).mul(k, .big),
            try P521.basePoint.add(P521.identityElement).mulPublic(k, .big),
            try P521.mulDoubleBasePublic(P521.basePoint, k, P521.basePoint, @splat(0), .big),
        }) |q| {
            const a = q.affineCoordinates();
            try testing.expect(a.x.equivalent(want_x));
            try testing.expect(a.y.equivalent(want_y));
        }
    }
}

test "the order times the base point is the identity" {
    const n = scalar_mod.field_order;
    var nb: [66]u8 = undefined;
    std.mem.writeInt(u528, &nb, n, .big);
    try testing.expectError(error.IdentityElement, P521.basePoint.mul(nb, .big));
}

test "SEC1 round trips, compressed and not" {
    const q = try P521.basePoint.mul(unhex66(kat[5][0]), .big);
    try testing.expect((try P521.fromSec1(&q.toUncompressedSec1())).equivalent(q));
    try testing.expect((try P521.fromSec1(&q.toCompressedSec1())).equivalent(q));
    var bad = q.toUncompressedSec1();
    bad[132] ^= 1;
    try testing.expectError(error.InvalidEncoding, P521.fromSec1(&bad));
}

test "square roots and inverses in the field" {
    const x = try P521.Fe.fromBytes(unhex66(kat[5][1]), .big);
    const x2 = x.sq();
    const r = try x2.sqrt();
    try testing.expect(r.equivalent(x) or r.equivalent(x.neg()));
    try testing.expect(x.mul(x.invert()).equivalent(P521.Fe.one));
}

const scalar_mod = @import("p521/scalar.zig");

test "scalars" {
    const S = scalar_mod.Scalar;
    const a = S.fromBytesWide(132, @splat(0xff), .little);
    // (2^1056 - 1) mod n, from Python.
    const want = comptime blk: {
        @setEvalBranchQuota(100000);
        const n = scalar_mod.field_order;
        break :blk ((1 << 1056) - 1) % n;
    };
    var wb: [66]u8 = undefined;
    std.mem.writeInt(u528, &wb, want, .little);
    try testing.expectEqualSlices(u8, &wb, &a.toBytes(.little));
    try testing.expect(a.mul(a.invert()).equivalent(S.one));
}
