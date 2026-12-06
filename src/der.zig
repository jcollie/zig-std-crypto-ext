// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! A strict DER reader and a small DER writer, for key files.
//!
//! Not part of the public API: `rsa.zig` and the post-quantum key encodings
//! use it, and `build.zig` makes it a module of its own so that the fuzz
//! targets can too.
//!
//! `std.crypto.Certificate.der` exists and is public, but everything it
//! returns is shaped for certificates: its errors are named
//! `CertificateFieldHas...`, which is a strange thing for a private key file
//! to tell you about, and its `Element` model hands back indices into the
//! original buffer rather than slices. What is needed here is small enough
//! that a reader of its own is clearer than a translation layer.
//!
//! The reader is *strict* DER and not BER. Definite lengths only, the
//! shortest possible length encoding only, single-byte tags only, and
//! INTEGERs in their minimal form. Being strict is free -- every key this
//! will ever see was written by OpenSSL or something imitating it -- and it
//! means malformed input is rejected at the door rather than somewhere
//! further in. It also means DER is canonical here: an element the reader
//! accepts is written back by the writer byte for byte, which the fuzz
//! targets check.
//!
//! The writer exists because emitting PKCS#8 and SubjectPublicKeyInfo needs
//! one, and those are small structures of fixed shape. So it is a handful of
//! functions writing to a `std.Io.Writer`, plus `elementLength` for the
//! caller to compute the length of a SEQUENCE before writing what goes in it.
//! There is no tree to build and nothing allocates.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;

/// The only thing that goes wrong reading DER: the bytes are not well-formed
/// DER, or are not the structure the caller asked for.
pub const Error = error{MalformedDer};

pub const tag = struct {
    pub const integer: u8 = 0x02;
    pub const bit_string: u8 = 0x03;
    pub const octet_string: u8 = 0x04;
    pub const null_: u8 = 0x05;
    pub const oid: u8 = 0x06;
    pub const sequence: u8 = 0x30;

    /// `[n] IMPLICIT`, for a primitive type: what ML-DSA's and ML-KEM's
    /// private key CHOICE uses for its seed.
    pub fn contextPrimitive(comptime n: u5) u8 {
        comptime std.debug.assert(n < 31);
        return 0x80 | @as(u8, n);
    }

    /// `[n]` constructed: an EXPLICIT tag, or an IMPLICIT one over a
    /// constructed type.
    pub fn contextConstructed(comptime n: u5) u8 {
        comptime std.debug.assert(n < 31);
        return 0xa0 | @as(u8, n);
    }
};

// -- reading -----------------------------------------------------------------

/// One element: its tag and its contents.
pub const Element = struct {
    tag: u8,
    contents: []const u8,
};

/// Reads elements one after another out of a buffer. A SEQUENCE is read by
/// taking it, which gives another `Reader` over its contents.
pub const Reader = struct {
    buf: []const u8,
    i: usize = 0,

    pub fn init(buf: []const u8) Reader {
        return .{ .buf = buf };
    }

    pub fn atEnd(self: Reader) bool {
        return self.i >= self.buf.len;
    }

    /// Fails unless every byte has been read: bytes after a structure belong
    /// to nothing, and accepting them is how two parsers come to disagree.
    pub fn finish(self: Reader) Error!void {
        if (!self.atEnd()) return error.MalformedDer;
    }

    /// The tag of the next element, without reading it; null at the end.
    pub fn peek(self: Reader) ?u8 {
        return if (self.atEnd()) null else self.buf[self.i];
    }

    /// The next element, whatever its tag.
    pub fn takeAny(self: *Reader) Error!Element {
        if (self.atEnd()) return error.MalformedDer;
        const t = self.buf[self.i];
        // The high-tag-number form, where the tag runs on into more bytes.
        // Nothing in a key file uses it.
        if (t & 0x1f == 0x1f) return error.MalformedDer;
        self.i += 1;
        const len = try self.takeLength();
        if (self.buf.len - self.i < len) return error.MalformedDer;
        defer self.i += len;
        return .{ .tag = t, .contents = self.buf[self.i..][0..len] };
    }

    /// The contents of the next element, which must carry tag `t`.
    pub fn take(self: *Reader, t: u8) Error![]const u8 {
        if (self.peek() != t) return error.MalformedDer;
        return (try self.takeAny()).contents;
    }

    /// The next element, a SEQUENCE, as a reader over its contents.
    pub fn takeSequence(self: *Reader) Error!Reader {
        return .init(try self.take(tag.sequence));
    }

    /// A non-negative INTEGER's value, big-endian, with the sign byte
    /// removed.
    ///
    /// DER writes integers two's-complement, so a value whose top bit is set
    /// gains a leading zero to keep it positive. Every value a key file holds
    /// is non-negative, so that byte is noise and is stripped -- but only
    /// where it is legitimately there, since a leading zero in front of a
    /// byte that did not need one is a non-minimal encoding. Zero comes back
    /// as the one byte `0`, for the caller to reject if zero is not allowed.
    pub fn takeUnsignedInteger(self: *Reader) Error![]const u8 {
        const raw = try self.take(tag.integer);
        if (raw.len == 0) return error.MalformedDer;
        if (raw[0] & 0x80 != 0) return error.MalformedDer; // negative
        if (raw.len == 1) return raw;
        if (raw[0] == 0 and raw[1] & 0x80 == 0) return error.MalformedDer;
        return if (raw[0] == 0) raw[1..] else raw;
    }

    /// A BIT STRING holding a whole number of bytes, which is the only kind
    /// a key file has, as those bytes.
    pub fn takeBitString(self: *Reader) Error![]const u8 {
        const raw = try self.take(tag.bit_string);
        // The first content byte counts the unused bits in the last byte.
        if (raw.len < 1 or raw[0] != 0) return error.MalformedDer;
        return raw[1..];
    }

    /// An OBJECT IDENTIFIER's contents, for comparing against a constant.
    pub fn takeOid(self: *Reader) Error![]const u8 {
        const raw = try self.take(tag.oid);
        // Each arc is base-128 with the top bit as a continuation flag, so
        // the last byte must end an arc; and a leading 0x80 would pad an arc
        // with a zero digit, which DER forbids.
        if (raw.len == 0 or raw[raw.len - 1] & 0x80 != 0) return error.MalformedDer;
        var start = true;
        for (raw) |b| {
            if (start and b == 0x80) return error.MalformedDer;
            start = b & 0x80 == 0;
        }
        return raw;
    }

    pub fn takeNull(self: *Reader) Error!void {
        if ((try self.take(tag.null_)).len != 0) return error.MalformedDer;
    }

    fn takeLength(self: *Reader) Error!usize {
        if (self.atEnd()) return error.MalformedDer;
        const first = self.buf[self.i];
        self.i += 1;
        if (first < 0x80) return first;
        const n = first & 0x7f;
        // 0x80 is BER's indefinite length, which DER forbids; and a length
        // needing more bytes than a `usize` has is not a key, it is an attack
        // on this parser.
        if (n == 0 or n > @sizeOf(usize)) return error.MalformedDer;
        if (self.buf.len - self.i < n) return error.MalformedDer;
        const bytes = self.buf[self.i..][0..n];
        self.i += n;
        // DER requires the shortest encoding: no leading zero byte, and
        // nothing below 0x80 that could have been written in one byte.
        if (bytes[0] == 0) return error.MalformedDer;
        var len: usize = 0;
        for (bytes) |b| len = (len << 8) | b;
        if (len < 0x80) return error.MalformedDer;
        return len;
    }
};

// -- writing -----------------------------------------------------------------

/// How many bytes the length of an element with `content_len` bytes of
/// contents takes.
pub fn lengthLength(content_len: usize) usize {
    if (content_len < 0x80) return 1;
    return 1 + (@bitSizeOf(usize) - @clz(content_len) + 7) / 8;
}

/// The whole size of an element -- tag, length and contents -- with
/// `content_len` bytes of contents.
pub fn elementLength(content_len: usize) usize {
    return 1 + lengthLength(content_len) + content_len;
}

/// A tag and the length of the contents that will follow it.
pub fn writeHeader(w: *Io.Writer, t: u8, content_len: usize) Io.Writer.Error!void {
    try w.writeByte(t);
    if (content_len < 0x80) return w.writeByte(@intCast(content_len));
    const n = lengthLength(content_len) - 1;
    try w.writeByte(0x80 | @as(u8, @intCast(n)));
    var i = n;
    while (i > 0) {
        i -= 1;
        try w.writeByte(@truncate(content_len >> @intCast(i * 8)));
    }
}

/// A whole element.
pub fn writeElement(w: *Io.Writer, t: u8, contents: []const u8) Io.Writer.Error!void {
    try writeHeader(w, t, contents.len);
    try w.writeAll(contents);
}

/// The contents length of the INTEGER `writeUnsignedInteger` writes for
/// `value`: leading zeros dropped, and a zero put back where the top bit
/// would otherwise make it negative.
pub fn unsignedIntegerContentLength(value: []const u8) usize {
    const v = stripZeros(value);
    if (v.len == 0) return 1;
    return v.len + @intFromBool(v[0] & 0x80 != 0);
}

/// A non-negative INTEGER from its big-endian value, in minimal form.
pub fn writeUnsignedInteger(w: *Io.Writer, value: []const u8) Io.Writer.Error!void {
    const v = stripZeros(value);
    try writeHeader(w, tag.integer, unsignedIntegerContentLength(value));
    if (v.len == 0 or v[0] & 0x80 != 0) try w.writeByte(0);
    try w.writeAll(v);
}

/// A BIT STRING of whole bytes.
pub fn writeBitString(w: *Io.Writer, bytes: []const u8) Io.Writer.Error!void {
    try writeHeader(w, tag.bit_string, bytes.len + 1);
    try w.writeByte(0);
    try w.writeAll(bytes);
}

fn stripZeros(value: []const u8) []const u8 {
    var i: usize = 0;
    while (i < value.len and value[i] == 0) i += 1;
    return value[i..];
}

// -- tests -------------------------------------------------------------------

/// The `AlgorithmIdentifier` of an RSA key, as OpenSSL writes it.
const rsa_alg_id = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00";

test "an AlgorithmIdentifier reads as one" {
    var r: Reader = .init(rsa_alg_id);
    var seq = try r.takeSequence();
    try r.finish();
    try testing.expectEqualSlices(u8, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01", try seq.takeOid());
    try seq.takeNull();
    try seq.finish();
}

test "an AlgorithmIdentifier writes as OpenSSL writes it" {
    const oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
    var buf: [32]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try writeHeader(&w, tag.sequence, elementLength(oid.len) + elementLength(0));
    try writeElement(&w, tag.oid, oid);
    try writeElement(&w, tag.null_, "");
    try testing.expectEqualSlices(u8, rsa_alg_id, w.buffered());
}

test "lengths are written in the shortest form and read back" {
    const lengths = [_]usize{ 0, 1, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x10000, 0x123456 };
    const contents = try testing.allocator.alloc(u8, 0x123456);
    defer testing.allocator.free(contents);
    @memset(contents, 0xa5);
    const buf = try testing.allocator.alloc(u8, 0x123456 + 8);
    defer testing.allocator.free(buf);
    for (lengths) |len| {
        var w: Io.Writer = .fixed(buf);
        try writeElement(&w, tag.octet_string, contents[0..len]);
        try testing.expectEqual(elementLength(len), w.buffered().len);
        var r: Reader = .init(w.buffered());
        try testing.expectEqual(len, (try r.take(tag.octet_string)).len);
        try r.finish();
    }
    // The boundaries, by hand.
    var w: Io.Writer = .fixed(buf);
    try writeHeader(&w, tag.octet_string, 0x7f);
    try writeHeader(&w, tag.octet_string, 0x80);
    try writeHeader(&w, tag.octet_string, 0x100);
    try testing.expectEqualSlices(u8, "\x04\x7f\x04\x81\x80\x04\x82\x01\x00", w.buffered());
}

test "lengths that are not the shortest encoding are refused" {
    const bad = [_][]const u8{
        "\x04\x80", // indefinite
        "\x04\x81\x05" ++ "aaaaa", // fits in one byte
        "\x04\x82\x00\x80", // leading zero
        "\x04\x89\x01\x00\x00\x00\x00\x00\x00\x00\x00", // wider than usize
        "\x04\x05abc", // longer than what is there
        "\x04", // no length at all
        "\x1f\x01\x00", // high tag number form
    };
    for (bad) |b| {
        var r: Reader = .init(b);
        try testing.expectError(error.MalformedDer, r.takeAny());
    }
}

test "integers round-trip in minimal form" {
    const cases = [_]struct { value: []const u8, der: []const u8, read: []const u8 }{
        .{ .value = "", .der = "\x02\x01\x00", .read = "\x00" },
        .{ .value = "\x00\x00", .der = "\x02\x01\x00", .read = "\x00" },
        .{ .value = "\x01", .der = "\x02\x01\x01", .read = "\x01" },
        .{ .value = "\x7f", .der = "\x02\x01\x7f", .read = "\x7f" },
        .{ .value = "\x80", .der = "\x02\x02\x00\x80", .read = "\x80" },
        .{ .value = "\x00\x01\x00", .der = "\x02\x02\x01\x00", .read = "\x01\x00" },
        .{ .value = "\xff\xff", .der = "\x02\x03\x00\xff\xff", .read = "\xff\xff" },
    };
    for (cases) |c| {
        var buf: [8]u8 = undefined;
        var w: Io.Writer = .fixed(&buf);
        try writeUnsignedInteger(&w, c.value);
        try testing.expectEqualSlices(u8, c.der, w.buffered());
        try testing.expectEqual(elementLength(unsignedIntegerContentLength(c.value)), c.der.len);
        var r: Reader = .init(c.der);
        try testing.expectEqualSlices(u8, c.read, try r.takeUnsignedInteger());
    }
}

test "integers that are negative or padded are refused" {
    for ([_][]const u8{ "\x02\x00", "\x02\x01\x80", "\x02\x02\x00\x7f", "\x02\x02\xff\x00" }) |b| {
        var r: Reader = .init(b);
        try testing.expectError(error.MalformedDer, r.takeUnsignedInteger());
    }
}

test "bit strings carry whole bytes only" {
    var buf: [8]u8 = undefined;
    var w: Io.Writer = .fixed(&buf);
    try writeBitString(&w, "\xab\xcd");
    try testing.expectEqualSlices(u8, "\x03\x03\x00\xab\xcd", w.buffered());
    var r: Reader = .init(w.buffered());
    try testing.expectEqualSlices(u8, "\xab\xcd", try r.takeBitString());

    for ([_][]const u8{ "\x03\x00", "\x03\x02\x01\xfe" }) |b| {
        var bad: Reader = .init(b);
        try testing.expectError(error.MalformedDer, bad.takeBitString());
    }
}

test "object identifiers must end their last arc and not pad any" {
    for ([_][]const u8{ "\x06\x00", "\x06\x02\x2a\x86", "\x06\x02\x80\x01", "\x06\x03\x2a\x80\x01" }) |b| {
        var r: Reader = .init(b);
        try testing.expectError(error.MalformedDer, r.takeOid());
    }
    var r: Reader = .init("\x06\x03\x2a\x86\x48");
    try testing.expectEqualSlices(u8, "\x2a\x86\x48", try r.takeOid());
}

test "a tag other than the one asked for is refused" {
    var r: Reader = .init("\x04\x00");
    try testing.expectError(error.MalformedDer, r.take(tag.integer));
    try testing.expectError(error.MalformedDer, r.takeSequence());
    try testing.expectEqual(@as(?u8, tag.octet_string), r.peek());
}

test "context tags" {
    try testing.expectEqual(@as(u8, 0x80), tag.contextPrimitive(0));
    try testing.expectEqual(@as(u8, 0xa1), tag.contextConstructed(1));
}
