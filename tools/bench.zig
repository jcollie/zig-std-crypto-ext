// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! How long SLH-DSA takes on the machine at hand: key generation, signing
//! and verification for every parameter set, built ReleaseFast.
//!
//!     zig build bench
//!     zig build bench -- --seconds 5
//!
//! Each operation runs until at least `--seconds` (default 1) have passed and
//! at least three times, and the mean is printed. Signing is deterministic,
//! over a 32-byte message, which is the same work as hedged signing.

const std = @import("std");
const lib = @import("std_crypto_ext");
const slh_dsa = lib.slh_dsa;

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var seconds: f64 = 1;
    var args: std.process.Args.Iterator = .init(init.minimal.args);
    _ = args.skip();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--seconds")) {
            seconds = std.fmt.parseFloat(f64, args.next() orelse "") catch seconds;
        } else {
            std.debug.print("usage: bench [--seconds S]\n", .{});
            std.process.exit(2);
        }
    }
    const budget: u64 = @intFromFloat(seconds * std.time.ns_per_s);

    std.debug.print("{s:<20} {s:>12} {s:>12} {s:>12} {s:>10}\n", .{ "", "keygen", "sign", "verify", "sig bytes" });
    inline for (slh_dsa.all) |S| {
        const msg: [32]u8 = @splat(0x4d);
        var kp: S.KeyPair = undefined;
        const keygen = try timeIt(io, budget, struct {
            fn f(out: *S.KeyPair) void {
                out.* = .generateDeterministic(@splat(0x01));
            }
        }.f, .{&kp});

        const sig = try init.gpa.create(S.Signature);
        defer init.gpa.destroy(sig);
        const sign = try timeIt(io, budget, struct {
            fn f(k: *const S.KeyPair, m: *const [32]u8, out: *S.Signature) void {
                out.* = k.sign(m, null);
            }
        }.f, .{ &kp, &msg, sig });

        const verify = try timeIt(io, budget, struct {
            fn f(s: *const S.Signature, m: *const [32]u8, pk: S.PublicKey) void {
                s.verify(m, pk) catch unreachable;
            }
        }.f, .{ sig, &msg, kp.public_key });

        var b0: [16]u8 = undefined;
        var b1: [16]u8 = undefined;
        var b2: [16]u8 = undefined;
        std.debug.print("{s:<20} {s:>12} {s:>12} {s:>12} {d:>10}\n", .{
            S.name, duration(&b0, keygen), duration(&b1, sign), duration(&b2, verify), S.Signature.encoded_length,
        });
    }
}

/// The mean time of `f(args)` in nanoseconds, over at least three runs and
/// at least `budget` nanoseconds.
fn timeIt(io: std.Io, budget: u64, comptime f: anytype, args: anytype) !u64 {
    const start = std.Io.Clock.awake.now(io);
    var runs: u64 = 0;
    while (true) {
        @call(.auto, f, args);
        runs += 1;
        const elapsed: u64 = @intCast(start.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds());
        if (runs >= 3 and elapsed >= budget) return elapsed / runs;
    }
}

/// A time in the unit that keeps it between 1 and 1000.
fn duration(buf: []u8, ns_int: u64) []const u8 {
    const ns: f64 = @floatFromInt(ns_int);
    return (if (ns >= 1e9)
        std.fmt.bufPrint(buf, "{d:.2} s", .{ns / 1e9})
    else if (ns >= 1e6)
        std.fmt.bufPrint(buf, "{d:.2} ms", .{ns / 1e6})
    else
        std.fmt.bufPrint(buf, "{d:.1} us", .{ns / 1e3})) catch unreachable;
}
