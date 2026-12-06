// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! How much stack reading the largest post-quantum private key takes, held
//! to a bound so that it cannot quietly grow again.
//!
//! An ML-DSA-87 key pair is 173 KB, most of it the matrix `std` caches in
//! both halves, and `std`'s own key generation from a seed takes about
//! 0.75 MB of stack built ReleaseSafe. Reading one through `pq_keys` once took
//! more than twice that, from key pairs copied through return values, and
//! overflowed an 8 MB stack in a Debug build. Each case here runs on a
//! thread with a fixed stack: one too small is a crash, not a failed
//! expectation, which is what makes this a test at all.
//!
//! Built ReleaseSafe whatever `-Doptimize` says, since stack use differs by
//! mode and the bounds are for that one. Measured on x86-64 with Zig 0.17.0:
//! the `Into` forms take what `std`'s key generation takes, about 0.7 MB for
//! a seed and 0.9 MB for an expanded key, whose pairwise test signs; the
//! by-value forms, about 0.25 MB more.

const std = @import("std");
const testing = std.testing;

const keys = @import("std_crypto_ext").pq_keys.mldsa87;

const into_bound = 1024 * 1024;
const value_bound = 1536 * 1024;

const forms = .{
    @embedFile("vectors/rfc9881/ml-dsa-87-seed.pem"),
    @embedFile("vectors/rfc9881/ml-dsa-87-expanded.pem"),
    @embedFile("vectors/rfc9881/ml-dsa-87-both.pem"),
    @embedFile("vectors/openssl/ml-dsa-87.pem"),
};

fn readInto(text: []const u8, out: *keys.PrivateKey, ok: *bool) void {
    var buf: [keys.max_private_key_der_length]u8 = undefined;
    keys.privateKeyFromPemInto(&buf, text, out) catch return;
    ok.* = true;
}

fn readValue(text: []const u8, out: *keys.PrivateKey, ok: *bool) void {
    var buf: [keys.max_private_key_der_length]u8 = undefined;
    out.* = keys.privateKeyFromPem(&buf, text) catch return;
    ok.* = true;
}

fn onThread(comptime f: anytype, stack: usize, text: []const u8) !void {
    const key = try testing.allocator.create(keys.PrivateKey);
    defer testing.allocator.destroy(key);
    var ok = false;
    const t = try std.Thread.spawn(.{ .stack_size = stack }, f, .{ text, key, &ok });
    t.join();
    try testing.expect(ok);
}

test "an ML-DSA-87 private key reads in place within 1 MiB of stack" {
    inline for (forms) |text| try onThread(readInto, into_bound, text);
}

test "an ML-DSA-87 private key reads by value within 1.5 MiB of stack" {
    inline for (forms) |text| try onThread(readValue, value_bound, text);
}
