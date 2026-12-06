// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

//! Run the fuzz targets in `tests/fuzz.zig` against input this makes up.
//!
//! Zig has a fuzzer of its own and those targets are written for it, and on
//! 0.17 it works: `zig build fuzz --fuzz` runs them with coverage feedback,
//! because `build.zig` compiles that test binary with LLVM. This is the other
//! way to run them -- a loop that makes an input, hands it to a target, and
//! says so when one comes back with an error. It has no coverage feedback and
//! a corpus of mutated seeds instead, and what it buys is a run that is the
//! same on every machine for a given seed and iteration count, which is what
//! the workflow wants from a fuzz step that has to pass or fail.
//!
//! ```console
//! $ zig build fuzz-run                                # a minute of each
//! $ zig build fuzz-run -- --seconds 300 --target cfb
//! $ zig build fuzz-run -- --seed 12345                # exactly again
//! $ zig build fuzz-run -- --input fuzz-findings/x.bin --target cfb
//! ```
//!
//! # What an input is
//!
//! Not a file: a `std.testing.Smith` reads it as a stream of answers, and the
//! encoding is worth knowing before writing a generator for it.
//!
//! * `smith.slice(buf)` reads **four** bytes as a little-endian `u32` length,
//!   then that many bytes of content. A length larger than `buf.len` is not
//!   reduced into range -- it yields an *empty* slice. So a string of random
//!   bytes gives almost every target nothing at all to parse, and a generator
//!   that does not write a plausible length is fuzzing nothing.
//! * `smith.value(T)` reads **eight** bytes as a little-endian `u64` and, if
//!   that value is outside the asked-for range, returns the range's minimum
//!   rather than reducing it. For an `i64` every value is in range; for a
//!   `bool` only 0 and 1 are, so random bytes make it false every time.
//!
//! Every target here reads one `slice` and takes its key, IV and plaintext
//! out of it, so `makeInput` writes one length-prefixed chunk, a mutation of
//! one of the target's own seeds, and a random tail for anything asked after
//! it. That corpus is the whole of what stands in for coverage feedback.
//!
//! The length is capped at the target's own buffer size, which `Target` has to
//! carry for the reason above: a length larger than the buffer yields nothing
//! rather than a truncation, and getting it wrong is silent -- the target
//! runs, reports no failure, and was handed the empty string every time.
//!
//! The mutations lean towards the bytes a cipher is most likely to mishandle:
//! all zeros and all ones, and the bytes the weak keys are made of, so that a
//! mutated key lands on or one bit off a weak one more often than chance
//! would put it there.
//!
//! # The watchdog
//!
//! Nothing here can loop -- a mode walks its input once and a block takes
//! sixteen rounds -- but "cannot" is what a fuzzer is for. A thread watches
//! the clock, and an iteration that outlasts `--timeout` seconds is reported
//! as a hang with the input that caused it. There is no way to unwind out of
//! it, so that ends the run.

const std = @import("std");
const targets = @import("fuzz_targets");

const Smith = std.testing.Smith;

/// Milliseconds on a clock that only goes forwards while the machine is up.
fn nowMs(io: std.Io) i64 {
    return @intCast(@divFloor(std.Io.Timestamp.now(io, .awake).nanoseconds, std.time.ns_per_ms));
}

/// What the watchdog needs to see, written before each iteration begins.
///
/// Everything but `timeout_s` and `dir`, which are set once before the
/// watchdog exists, is shared between the loop and the watchdog under
/// `mutex`. The loop takes it for the few nanoseconds it spends copying the
/// next input in; the watchdog takes it for the whole of writing a report,
/// so that the report is of one input and not of the tail of one and the
/// head of the next. Neither ever holds it while a target is running.
const Watch = struct {
    mutex: std.Io.Mutex = .init,
    /// When the running iteration started, or zero between iterations.
    started_ms: i64 = 0,
    /// A copy of the input it is running, which is what a hang has to
    /// report. A copy rather than a slice of the loop's buffer, so that the
    /// watchdog never reads memory the main thread may be reallocating.
    input_buffer: [4096]u8 = undefined,
    input_len: usize = 0,
    target: []const u8 = "",
    timeout_s: u32 = 10,
    dir: []const u8 = "",

    /// The loop is about to run `bytes` against `target`.
    fn begin(w: *Watch, io: std.Io, target: []const u8, bytes: []const u8) void {
        w.mutex.lockUncancelable(io);
        defer w.mutex.unlock(io);
        const n = @min(bytes.len, w.input_buffer.len);
        @memcpy(w.input_buffer[0..n], bytes[0..n]);
        w.input_len = n;
        w.target = target;
        w.started_ms = nowMs(io);
    }

    /// The iteration came back.
    fn end(w: *Watch, io: std.Io) void {
        w.mutex.lockUncancelable(io);
        defer w.mutex.unlock(io);
        w.started_ms = 0;
    }

    /// Only under the lock.
    fn input(w: *const Watch) []const u8 {
        return w.input_buffer[0..w.input_len];
    }
};

var watch: Watch = .{};

pub fn main(init: std.process.Init) !void {
    const io = init.io;

    // Two allocators, and they have to be two. The targets are written to run
    // against the testing allocator, which cannot be named outside a test
    // build; this is the same thing by another route, a debug allocator whose
    // outstanding allocations are counted after every input, since a leak is
    // one of the things being fuzzed for. Nothing else may allocate from it --
    // the loop's own buffer would be indistinguishable from a target's leak --
    // so everything here uses the process allocator instead.
    var checked: std.heap.DebugAllocator(.{}) = .init;
    defer _ = checked.deinit();
    targets.backing = checked.allocator();
    const gpa = init.gpa;

    var seconds: u32 = 60;
    var iterations: ?u64 = null;
    var seed: u64 = @bitCast(@as(i64, @truncate(std.Io.Timestamp.now(io, .real).nanoseconds)));
    var only: ?[]const u8 = null;
    var input_path: ?[]const u8 = null;
    var dir: []const u8 = "fuzz-findings";
    var timeout_s: u32 = 10;

    var args: std.process.Args.Iterator = .init(init.minimal.args);
    _ = args.skip();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--seconds")) {
            seconds = std.fmt.parseInt(u32, args.next() orelse "60", 10) catch 60;
        } else if (std.mem.eql(u8, arg, "--iterations")) {
            iterations = std.fmt.parseInt(u64, args.next() orelse "0", 10) catch null;
        } else if (std.mem.eql(u8, arg, "--seed")) {
            seed = std.fmt.parseInt(u64, args.next() orelse "0", 10) catch seed;
        } else if (std.mem.eql(u8, arg, "--target")) {
            only = args.next();
        } else if (std.mem.eql(u8, arg, "--input")) {
            input_path = args.next();
        } else if (std.mem.eql(u8, arg, "--findings")) {
            dir = args.next() orelse dir;
        } else if (std.mem.eql(u8, arg, "--timeout")) {
            timeout_s = std.fmt.parseInt(u32, args.next() orelse "10", 10) catch 10;
        } else {
            std.debug.print(
                \\usage: fuzz [--target NAME] [--seconds N | --iterations N] [--seed S]
                \\            [--timeout S] [--findings DIR] [--input FILE]
                \\
                \\Targets: {s}
                \\
            , .{targetNames()});
            std.process.exit(2);
        }
    }

    watch.timeout_s = timeout_s;
    watch.dir = dir;

    const thread = try std.Thread.spawn(.{}, watchdog, .{io});
    thread.detach();

    // One input, from a file, and nothing else: this is how a finding is
    // looked at again after it has been fixed.
    if (input_path) |path| {
        const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(1 << 20));
        defer gpa.free(bytes);
        const name = only orelse targets.all[0].name;
        const target = find(name) orelse {
            std.debug.print("no target called {s}; there are: {s}\n", .{ name, targetNames() });
            std.process.exit(2);
        };
        watch.begin(io, target.name, bytes);
        target.run(bytes) catch |err| {
            std.debug.print("{s}: {t}\n", .{ target.name, err });
            show(bytes);
            std.process.exit(1);
        };
        std.debug.print("{s}: that input is fine now\n", .{target.name});
        return;
    }

    var prng: std.Random.DefaultPrng = .init(seed);
    const random = prng.random();
    var buffer: std.ArrayList(u8) = .empty;
    defer buffer.deinit(gpa);

    std.debug.print("seed {d}\n", .{seed});
    var failures: usize = 0;
    for (targets.all) |target| {
        if (only) |name| if (!std.mem.eql(u8, name, target.name)) continue;

        var runs: u64 = 0;
        const deadline = nowMs(io) + @as(i64, seconds) * 1000;
        // A count is a count of cheap inputs: a target whose every input
        // signs or verifies gets proportionally fewer, so that a fixed
        // `--iterations` takes minutes rather than hours. `--seconds` is
        // already fair and is left alone.
        const budget: ?u64 = if (iterations) |n| @max(1, n / target.cost) else null;
        while (if (budget) |n| runs < n else nowMs(io) < deadline) : (runs += 1) {
            try makeInput(gpa, &buffer, random, target);
            watch.begin(io, target.name, buffer.items);
            const result = target.run(buffer.items);
            watch.end(io);
            if (checked.detectLeaks() != 0) {
                std.debug.print("\n{s}: leaked\n", .{target.name});
                try report(io, dir, target.name, buffer.items);
                std.process.exit(1);
            }
            result catch |err| {
                failures += 1;
                std.debug.print("\n{s}: {t}\n", .{ target.name, err });
                try report(io, dir, target.name, buffer.items);
                // Keep going: one shape of failure is usually many inputs, and
                // stopping at the first says less than a handful does.
                if (failures >= 10) {
                    std.debug.print("ten failures; stopping\n", .{});
                    std.process.exit(1);
                }
            };
        }
        std.debug.print("{s}: {d} runs\n", .{ target.name, runs });
    }
    if (failures != 0) std.process.exit(1);
}

fn find(name: []const u8) ?targets.Target {
    for (targets.all) |t| if (std.mem.eql(u8, t.name, name)) return t;
    return null;
}

fn targetNames() []const u8 {
    comptime var names: []const u8 = "";
    inline for (targets.all, 0..) |t, i| {
        names = names ++ (if (i == 0) "" else ", ") ++ t.name;
    }
    return names;
}

/// Make the next input: one length-prefixed chunk and a random tail.
///
/// The length is capped at `target.content_max` rather than at some number
/// chosen here, because `Smith.slice` answers a length larger than its buffer
/// with an *empty* slice rather than a truncated one. Getting that wrong is
/// silent: the target runs, reports no failure, and has been handed nothing.
fn makeInput(
    gpa: std.mem.Allocator,
    out: *std.ArrayList(u8),
    random: std.Random,
    target: targets.Target,
) !void {
    out.clearRetainingCapacity();

    var content: std.ArrayList(u8) = .empty;
    defer content.deinit(gpa);

    if (target.corpus.len == 0 or random.uintLessThan(u8, 8) == 0) {
        // Sometimes nothing but noise, so that the shapes nobody thought of
        // are reachable at all.
        const len = random.uintLessThan(usize, target.content_max);
        try content.ensureUnusedCapacity(gpa, len);
        for (0..len) |_| content.appendAssumeCapacity(random.int(u8));
    } else {
        const seed = target.corpus[random.uintLessThan(usize, target.corpus.len)];
        try content.appendSlice(gpa, seed);
        // Splicing: a second seed stuck on the end, often cut short, is how
        // a key from one seed meets a plaintext length from another, which a
        // single mutated seed rarely produces.
        if (random.uintLessThan(u8, 4) == 0) {
            const other = target.corpus[random.uintLessThan(usize, target.corpus.len)];
            const take = if (other.len == 0) 0 else random.uintLessThan(usize, other.len) + 1;
            try content.appendSlice(gpa, other[0..take]);
        }
        const rounds = 1 + random.uintLessThan(usize, 8);
        for (0..rounds) |_| try mutate(gpa, &content, random);
    }
    if (content.items.len > target.content_max) {
        content.shrinkRetainingCapacity(target.content_max);
    }

    var length: [4]u8 = undefined;
    std.mem.writeInt(u32, &length, @intCast(content.items.len), .little);
    try out.appendSlice(gpa, &length);
    try out.appendSlice(gpa, content.items);

    // And a tail, for whatever a target asks after its slices: an `i64` reads
    // eight bytes from here.
    const tail = 16 + random.uintLessThan(usize, 48);
    try out.ensureUnusedCapacity(gpa, tail);
    for (0..tail) |_| out.appendAssumeCapacity(random.int(u8));
}

fn mutate(gpa: std.mem.Allocator, content: *std.ArrayList(u8), random: std.Random) !void {
    if (content.items.len == 0) {
        try content.append(gpa, random.int(u8));
        return;
    }
    switch (random.uintLessThan(u8, 8)) {
        // A byte, replaced. The commonest useful mutation, and the one that
        // turns a length into a nearly-right length.
        0, 1 => content.items[random.uintLessThan(usize, content.items.len)] = random.int(u8),
        // A byte, replaced by one of the ones a cipher is most likely to
        // mishandle.
        2, 3 => content.items[random.uintLessThan(usize, content.items.len)] =
            interesting[random.uintLessThan(usize, interesting.len)],
        4 => try content.insert(gpa, random.uintLessThan(usize, content.items.len), random.int(u8)),
        5 => try content.insert(
            gpa,
            random.uintLessThan(usize, content.items.len),
            interesting[random.uintLessThan(usize, interesting.len)],
        ),
        // A run on the end, which is how an input grows another element.
        6 => for (0..1 + random.uintLessThan(usize, 16)) |_| {
            try content.append(gpa, interesting[random.uintLessThan(usize, interesting.len)]);
        },
        else => _ = content.orderedRemove(random.uintLessThan(usize, content.items.len)),
    }
}

/// The bytes an input is nudged towards.
///
/// All zeros and all ones, which are real keys and real blocks; the bytes the
/// four weak keys are made of, so that a mutated key lands on or beside one;
/// and a byte with only its parity bit set, which the cipher must ignore.
const interesting = [_]u8{
    0x00, 0xff,
    0x01, 0xfe,
    0xe0, 0xf1,
    0x1f, 0x0e,
    0x80, 0x7f,
};

/// Print a failing input and write it where it can be fed back.
fn report(io: std.Io, dir: []const u8, target: []const u8, input: []const u8) !void {
    show(input);

    var name: [128]u8 = undefined;
    const path = std.fmt.bufPrint(&name, "{s}/{s}-{x:0>16}.bin", .{
        dir,
        target,
        std.hash.Wyhash.hash(0, input),
    }) catch return;

    std.Io.Dir.cwd().createDirPath(io, dir) catch {};
    var file = std.Io.Dir.cwd().createFile(io, path, .{}) catch |err| {
        std.debug.print("(could not write {s}: {t})\n", .{ path, err });
        return;
    };
    defer file.close(io);
    file.writeStreamingAll(io, input) catch {};
    std.debug.print(
        "written to {s}, and `--input {s} --target {s}` runs it again\n",
        .{ path, path, target },
    );
}

/// The input, in hex, and then what a target actually reads out of it.
///
/// The second half earns its lines: an input is a stream of answers rather
/// than a file, so the bytes alone do not say what the parser was given, and
/// that is the first thing anybody wants to see.
fn show(input: []const u8) void {
    std.debug.print("input, {d} bytes:\n ", .{input.len});
    for (input, 0..) |b, i| {
        if (i != 0 and i % 32 == 0) std.debug.print("\n ", .{});
        std.debug.print(" {x:0>2}", .{b});
    }
    std.debug.print("\n", .{});

    var smith: Smith = .{ .in = input };
    var buffer: [4096]u8 = undefined;
    const text = buffer[0..smith.slice(&buffer)];
    std.debug.print("which reads as {d} bytes:\n", .{text.len});
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        std.debug.print("  |{f}\n", .{std.ascii.hexEscape(line, .lower)});
    }
}

/// Watch for an iteration that never ends.
fn watchdog(io: std.Io) void {
    while (true) {
        std.Io.sleep(io, .fromMilliseconds(500), .awake) catch return;
        // Held from here to the exit, so that what is reported is the input
        // that was running when the decision was made and the loop cannot
        // swap in the next one under the report. The loop only ever wants
        // the lock between iterations, and a hang means there is no next
        // iteration coming.
        watch.mutex.lockUncancelable(io);
        const started = watch.started_ms;
        if (started == 0) {
            watch.mutex.unlock(io);
            continue;
        }
        const elapsed = nowMs(io) - started;
        if (elapsed < @as(i64, watch.timeout_s) * 1000) {
            watch.mutex.unlock(io);
            continue;
        }

        std.debug.print(
            "\n{s}: no answer after {d} seconds, which is a hang\n",
            .{ watch.target, @divTrunc(elapsed, 1000) },
        );
        show(watch.input());
        var name: [128]u8 = undefined;
        const path = std.fmt.bufPrint(&name, "{s}/{s}-hang-{x:0>16}.bin", .{
            watch.dir,
            watch.target,
            std.hash.Wyhash.hash(0, watch.input()),
        }) catch std.process.exit(3);
        std.Io.Dir.cwd().createDirPath(io, watch.dir) catch {};
        if (std.Io.Dir.cwd().createFile(io, path, .{})) |file| {
            defer file.close(io);
            file.writeStreamingAll(io, watch.input()) catch {};
            std.debug.print("written to {s}\n", .{path});
        } else |_| {}
        std.process.exit(3);
    }
}
