// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! PEM, the base64 armour around a DER key (RFC 7468).
//!
//! Not part of the public API: `rsa.zig` and the post-quantum key encodings
//! use it, and `build.zig` makes it a module of its own so that the fuzz
//! targets can too.

const std = @import("std");
const Io = std.Io;
const testing = std.testing;

/// What can go wrong turning PEM text into DER.
pub const Error = error{
    /// No `-----BEGIN ...-----` and `-----END ...-----` pair was found, or
    /// they do not agree, or the label is not one the caller accepts.
    MalformedPem,
    /// The base64 between the markers is not valid base64.
    InvalidBase64,
    /// The decoded DER is larger than the buffer given.
    BufferTooSmall,
};

const begin_prefix = "-----BEGIN ";
const end_prefix = "-----END ";
const marker_suffix = "-----";
const line_length = 64;

/// Decodes the base64 body of a PEM block into `out`, returning the DER.
///
/// `labels` is the set of labels accepted after `BEGIN`; the `END` marker must
/// carry the same one. Anything before the `BEGIN` line is ignored, which is
/// what lets this read a file OpenSSL has written a human-readable dump of the
/// key into above the block.
pub fn decode(out: []u8, text: []const u8, labels: []const []const u8) Error![]u8 {
    const begin = std.mem.find(u8, text, begin_prefix) orelse return error.MalformedPem;
    const label_start = begin + begin_prefix.len;
    const label_end = std.mem.findPos(u8, text, label_start, marker_suffix) orelse
        return error.MalformedPem;
    const label = text[label_start..label_end];

    for (labels) |candidate| {
        if (std.mem.eql(u8, label, candidate)) break;
    } else return error.MalformedPem;

    const body_start = label_end + marker_suffix.len;
    const end = std.mem.findPos(u8, text, body_start, end_prefix) orelse
        return error.MalformedPem;
    // The END marker has to name the same thing the BEGIN marker did, and
    // then close, otherwise this is two overlapping blocks rather than one --
    // or a line that merely begins the way an END line does.
    const end_marker = end + end_prefix.len;
    if (end_marker + label.len + marker_suffix.len > text.len) return error.MalformedPem;
    if (!std.mem.eql(u8, text[end_marker..][0..label.len], label)) return error.MalformedPem;
    if (!std.mem.eql(u8, text[end_marker + label.len ..][0..marker_suffix.len], marker_suffix)) {
        return error.MalformedPem;
    }

    // The base64 is wrapped at 64 columns and the line endings may be CRLF,
    // since a key is as likely to have come through a mail message as off a
    // disk. The decoder is told to step over both rather than the text being
    // repacked first, and that is not a shortcut: repacking the base64 into
    // `out` before decoding it there means `out` has to hold the base64, a
    // third longer than the DER, and a buffer sized for the DER is then too
    // small for the largest key. Decoding straight from the text also means
    // nothing is ever decoded over itself.
    const decoder = std.base64.standard.decoderWithIgnore(" \t\r\n");
    const der_len = decoder.decode(out, text[body_start..end]) catch |err| switch (err) {
        error.NoSpaceLeft => return error.BufferTooSmall,
        error.InvalidCharacter, error.InvalidPadding => return error.InvalidBase64,
    };
    return out[0..der_len];
}

/// The length of what `encode` writes for `der_len` bytes under `label`.
pub fn encodedLength(label: []const u8, der_len: usize) usize {
    const b64 = std.base64.standard.Encoder.calcSize(der_len);
    const lines = (b64 + line_length - 1) / line_length;
    return begin_prefix.len + label.len + marker_suffix.len + 1 +
        b64 + lines +
        end_prefix.len + label.len + marker_suffix.len + 1;
}

/// Writes `der` as a PEM block under `label`, in RFC 7468's strict form:
/// 64 columns, LF line endings, a final newline.
pub fn encode(w: *Io.Writer, label: []const u8, der: []const u8) Io.Writer.Error!void {
    try w.print(begin_prefix ++ "{s}" ++ marker_suffix ++ "\n", .{label});
    // 48 bytes of DER make exactly one 64-column line.
    const chunk = line_length / 4 * 3;
    var i: usize = 0;
    while (i < der.len) : (i += chunk) {
        const part = der[i..@min(i + chunk, der.len)];
        var line: [line_length]u8 = undefined;
        try w.writeAll(std.base64.standard.Encoder.encode(&line, part));
        try w.writeByte('\n');
    }
    try w.print(end_prefix ++ "{s}" ++ marker_suffix ++ "\n", .{label});
}

test "encode then decode is the identity, across line boundaries" {
    var der: [200]u8 = undefined;
    for (&der, 0..) |*b, i| b.* = @truncate(i *% 37);
    for ([_]usize{ 0, 1, 47, 48, 49, 96, 200 }) |n| {
        var text: [512]u8 = undefined;
        var w: Io.Writer = .fixed(&text);
        try encode(&w, "PRIVATE KEY", der[0..n]);
        try testing.expectEqual(encodedLength("PRIVATE KEY", n), w.buffered().len);
        var out: [200]u8 = undefined;
        const got = try decode(&out, w.buffered(), &.{"PRIVATE KEY"});
        try testing.expectEqualSlices(u8, der[0..n], got);
    }
}

test "lines are 64 columns" {
    const der: [100]u8 = @splat(0xff);
    var text: [512]u8 = undefined;
    var w: Io.Writer = .fixed(&text);
    try encode(&w, "PUBLIC KEY", &der);
    var lines = std.mem.splitScalar(u8, w.buffered(), '\n');
    try testing.expectEqualStrings("-----BEGIN PUBLIC KEY-----", lines.next().?);
    try testing.expectEqual(@as(usize, 64), lines.next().?.len);
    try testing.expectEqual(@as(usize, 64), lines.next().?.len);
    try testing.expectEqual(@as(usize, 8), lines.next().?.len);
    try testing.expectEqualStrings("-----END PUBLIC KEY-----", lines.next().?);
    try testing.expectEqualStrings("", lines.next().?);
    try testing.expectEqual(@as(?[]const u8, null), lines.next());
}

test "a label the caller did not ask for is refused" {
    const text = "-----BEGIN PUBLIC KEY-----\nAA==\n-----END PUBLIC KEY-----\n";
    var out: [4]u8 = undefined;
    try testing.expectError(error.MalformedPem, decode(&out, text, &.{"PRIVATE KEY"}));
}
