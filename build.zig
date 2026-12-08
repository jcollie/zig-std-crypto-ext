// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
// SPDX-License-Identifier: MIT

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    // One module, and no dependencies at all -- the one in build.zig.zon is
    // test vectors, fetched only for the tests. A block cipher and its modes
    // need nothing but `std`, and keeping it that way is most of the point of
    // pulling this out of a protocol library. Anything that knows where a key
    // *came from* -- a password localised to an engine ID, a session key --
    // belongs to the protocol above, not here.
    const mod = b.addModule("std_crypto_ext", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        // Without this the module is Debug whatever -Doptimize says, and the
        // tests would never see the cipher as a release build compiles it --
        // which is the build in which its constant-time claim has to hold.
        .optimize = optimize,
    });
    const encodings = addEncodings(b, mod);

    // A test executable covers one module, so each needs its own. Missing one
    // out would not fail: its tests would simply never run.
    const test_step = b.step("test", "Run tests");
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = mod })).step);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = encodings.der })).step);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{ .root_module = encodings.pem })).step);

    // CPace against the draft's own test vectors, from the CFRG's repository
    // for it: a lazy dependency, fetched for these tests and never for
    // anything that only uses the library.
    if (b.lazyDependency("cpace_draft", .{})) |draft| {
        const cpace_tests = b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path("tests/cpace.zig"),
                .target = target,
                .optimize = optimize,
                .imports = &.{.{ .name = "std_crypto_ext", .module = mod }},
            }),
        });
        cpace_tests.root_module.addAnonymousImport("cpace_vectors", .{ .root_source_file = draft.path("testvectors.json") });
        cpace_tests.root_module.addAnonymousImport("cpace_vectors_md", .{ .root_source_file = draft.path("testvectors.md") });
        test_step.dependOn(&b.addRunArtifact(cpace_tests).step);
    }

    // Tests against vectors that are files in `tests/`, and so outside the
    // library module's reach: HashML-DSA against NIST's ACVP vectors, and the
    // post-quantum key encodings against the RFCs' example keys and
    // OpenSSL's, and the LMS verifier against the RFCs' test cases and
    // NIST's.
    for ([_][]const u8{ "tests/hash_mldsa.zig", "tests/pq_keys.zig", "tests/lms.zig", "tests/x509.zig", "tests/ecdsa.zig", "tests/merkle.zig", "tests/trust_anchor_id.zig", "tests/mtc.zig" }) |path| {
        test_step.dependOn(&b.addRunArtifact(b.addTest(.{
            .root_module = b.createModule(.{
                .root_source_file = b.path(path),
                .target = target,
                .optimize = optimize,
                .imports = &.{
                    .{ .name = "std_crypto_ext", .module = mod },
                    // For pulling a certificate apart, in tests/lms.zig.
                    .{ .name = "der", .module = encodings.der },
                    .{ .name = "pem", .module = encodings.pem },
                },
            }),
        })).step);
    }

    // SLH-DSA against NIST's ACVP vectors. ReleaseSafe whatever -Doptimize
    // says, with the library built the same way beside it, because a Debug
    // build signs the `s` parameter sets too slowly for a test suite; safe
    // rather than fast, so every check that makes a failure a failure stays.
    const slh_mod = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = .ReleaseSafe,
    });
    _ = addEncodings(b, slh_mod);
    // The stack an ML-DSA-87 private key takes to read, held to a bound in
    // the same ReleaseSafe build, since the bound is for that mode.
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/stack.zig"),
            .target = target,
            .optimize = .ReleaseSafe,
            .imports = &.{.{ .name = "std_crypto_ext", .module = slh_mod }},
        }),
    })).step);
    test_step.dependOn(&b.addRunArtifact(b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/slh_dsa.zig"),
            .target = target,
            .optimize = .ReleaseSafe,
            .imports = &.{.{ .name = "std_crypto_ext", .module = slh_mod }},
        }),
    })).step);

    // The fuzz targets: what the ciphers and modes must do with keys and data
    // nobody chose.
    // `src/ff.zig` is a carried patch of a standard library file, so what it
    // owes is agreement with the thing it replaces. Its own module, because
    // it imports both this library and `std.crypto.ff` and compares them.
    const ff_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("tests/ff.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "std_crypto_ext", .module = mod }},
        }),
    });
    test_step.dependOn(&b.addRunArtifact(ff_tests).step);

    // They are ordinary tests as well as fuzz tests, so `zig build test`
    // exercises the same properties on the seeds checked in beside them.
    const fuzz_mod = b.createModule(.{
        .root_source_file = b.path("tests/fuzz.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "std_crypto_ext", .module = mod }},
    });
    // The DER and PEM code is private to the library, and reached here as the
    // library's own modules rather than exported for the fuzz targets' sake.
    fuzz_mod.addImport("der", encodings.der);
    fuzz_mod.addImport("pem", encodings.pem);
    // Zig's fuzzer takes one test at a time and keeps a coverage file per
    // test, so naming a target is what you want when a finding is being
    // chased: `zig build fuzz --fuzz -Dfuzz-filter=cfb`.
    const fuzz_filter = b.option(
        []const u8,
        "fuzz-filter",
        "Fuzz or test only the targets whose name contains this",
    );
    // LLVM, because the self-hosted backend Debug uses by default emits no
    // coverage instrumentation: under it the fuzzer's table of program
    // counters comes back empty and `--fuzz` fails in the build runner rather
    // than fuzzing anything. `build.zig` cannot see whether `--fuzz` was
    // passed, so it is always on.
    const fuzz_tests = b.addTest(.{
        .root_module = fuzz_mod,
        .filters = if (fuzz_filter) |f| &.{f} else &.{},
        .use_llvm = true,
    });
    test_step.dependOn(&b.addRunArtifact(fuzz_tests).step);

    // A step of its own for `zig build fuzz --fuzz`, which needs a run step
    // holding nothing else: the fuzzer takes over the terminal and runs until
    // it is stopped, so it must not be reached by `zig build test`.
    const fuzz_step = b.step("fuzz", "The fuzz targets: add --fuzz to fuzz them");
    fuzz_step.dependOn(&b.addRunArtifact(fuzz_tests).step);

    // The loop that drives those same targets without Zig's fuzzer: no
    // coverage feedback, but the same run on every machine for a given seed,
    // which is what CI wants. `tools/fuzz.zig` says more. Optimised, because
    // a fuzzer's whole job is how many inputs it gets through, and
    // ReleaseSafe keeps every check that makes a failure a failure.
    const fuzz_run = b.addExecutable(.{
        .name = "zig-std-crypto-ext-fuzz",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/fuzz.zig"),
            .target = b.graph.host,
            .optimize = .ReleaseSafe,
            .imports = &.{.{ .name = "fuzz_targets", .module = fuzz_mod }},
        }),
    });
    const run_fuzz = b.addRunArtifact(fuzz_run);
    run_fuzz.stdio = .inherit;
    run_fuzz.addPassthruArgs();
    const fuzz_run_step = b.step("fuzz-run", "Fuzz the targets with a loop of our own");
    fuzz_run_step.dependOn(&run_fuzz.step);

    // Nothing else builds it, so without this it could stop compiling and
    // `zig build test` would not notice.
    const check_step = b.step("check", "Compile everything without running it");
    check_step.dependOn(&fuzz_run.step);

    // How long SLH-DSA takes here, for every parameter set: ReleaseFast for
    // the host, like the timing tool, since a Debug build's numbers say
    // nothing about anyone's deployment. `tools/bench.zig` says more.
    const bench_lib = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = b.graph.host,
        .optimize = .ReleaseFast,
    });
    _ = addEncodings(b, bench_lib);
    const bench = b.addExecutable(.{
        .name = "zig-std-crypto-ext-bench",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/bench.zig"),
            .target = b.graph.host,
            .optimize = .ReleaseFast,
            .imports = &.{.{ .name = "std_crypto_ext", .module = bench_lib }},
        }),
    });
    const run_bench = b.addRunArtifact(bench);
    run_bench.stdio = .inherit;
    run_bench.addPassthruArgs();
    const bench_step = b.step("bench", "Time SLH-DSA key generation, signing and verification");
    bench_step.dependOn(&run_bench.step);
    check_step.dependOn(&bench.step);

    // The Merkle tree certificates `tests/mtc.zig` verifies, from a
    // deterministic CA, log and cosigners: `zig build mtc-fixtures` rewrites
    // `tests/vectors/mtc/`, which is committed. `tools/mtc_fixtures.zig` says
    // what is in it.
    const mtc_fixtures = b.addExecutable(.{
        .name = "mtc-fixtures",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/mtc_fixtures.zig"),
            .target = b.graph.host,
            .optimize = .ReleaseSafe,
            .imports = &.{
                .{ .name = "std_crypto_ext", .module = mod },
                .{ .name = "der", .module = encodings.der },
            },
        }),
    });
    const run_mtc_fixtures = b.addRunArtifact(mtc_fixtures);
    run_mtc_fixtures.setCwd(b.path("."));
    run_mtc_fixtures.has_side_effects = true;
    const mtc_fixtures_step = b.step("mtc-fixtures", "Rewrite the Merkle tree certificate test vectors");
    mtc_fixtures_step.dependOn(&run_mtc_fixtures.step);
    check_step.dependOn(&mtc_fixtures.step);

    // The constant-time claim, measured: `zig build timing` times the cipher
    // and the key helpers on fixed and on random inputs and asks a t-test
    // whether it can tell them apart. `tools/timing.zig` says how and what
    // the numbers mean.
    //
    // It gets a library of its own rather than `mod`, because `mod` is built
    // at whatever `-Doptimize` says, Debug by default, and a Debug build is
    // not the one whose timing anybody cares about. This one is ReleaseFast
    // for the host always, since the cycle counter it reads is the machine's.
    const timing_des = b.createModule(.{
        .root_source_file = b.path("src/root.zig"),
        .target = b.graph.host,
        .optimize = .ReleaseFast,
    });
    _ = addEncodings(b, timing_des);
    const timing = b.addExecutable(.{
        .name = "zig-std-crypto-ext-timing",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/timing.zig"),
            .target = b.graph.host,
            .optimize = .ReleaseFast,
            .imports = &.{.{ .name = "des", .module = timing_des }},
        }),
    });
    const run_timing = b.addRunArtifact(timing);
    run_timing.stdio = .inherit;
    run_timing.addPassthruArgs();
    const timing_step = b.step("timing", "Measure that the cipher and key helpers are constant-time");
    timing_step.dependOn(&run_timing.step);
    // Its statistics have tests of their own, and the check step keeps it
    // compiling.
    test_step.dependOn(&b.addRunArtifact(
        b.addTest(.{ .root_module = timing.root_module }),
    ).step);
    check_step.dependOn(&timing.step);

    // -- documentation -------------------------------------------------------
    //
    // Zig emits the API documentation as a side effect of compiling, so the
    // module is built as a library purely to get at it. What comes out is not
    // a page but a program: a WebAssembly viewer, its javascript, and a tar of
    // the sources it reads from.
    const library = b.addLibrary(.{ .name = "std_crypto_ext", .root_module = mod });
    const install_docs = b.addInstallDirectory(.{
        .source_dir = library.getEmittedDocs(),
        .install_dir = .prefix,
        .install_subdir = "docs",
    });
    const docs_step = b.step("docs", "Build the API documentation into zig-out/docs");
    docs_step.dependOn(&install_docs.step);

    // That viewer fetches `sources.tar` and `main.wasm` at runtime, which a
    // browser refuses to do from a `file://` page, so reading the docs
    // locally means serving them. It is the same reason `zig std` runs a
    // server rather than opening a file.
    const docs_port = b.option(u16, "docs-port", "Port for `zig build docs-serve` (default 8000)") orelse 8000;

    const docs_server = b.addExecutable(.{
        .name = "docs-server",
        .root_module = b.createModule(.{
            .root_source_file = b.path("tools/docs_server.zig"),
            // Always built for the machine running the build, never for
            // whatever -Dtarget the library is being built for.
            .target = b.graph.host,
            .optimize = .Debug,
        }),
    });

    const run_docs_server = b.addRunArtifact(docs_server);
    run_docs_server.step.dependOn(&install_docs.step);
    run_docs_server.addDirectoryArg(library.getEmittedDocs());
    run_docs_server.addArg(b.fmt("{d}", .{docs_port}));
    // The server runs until interrupted, so its output has to reach the
    // terminal rather than being captured by the build runner.
    run_docs_server.stdio = .inherit;

    const docs_serve_step = b.step("docs-serve", "Serve the API documentation over HTTP");
    docs_serve_step.dependOn(&run_docs_server.step);

    // The server has tests of its own; without this they would never run.
    test_step.dependOn(&b.addRunArtifact(
        b.addTest(.{ .root_module = docs_server.root_module }),
    ).step);
    check_step.dependOn(&docs_server.step);
}

/// The DER reader and writer, and PEM, as modules of their own imported by
/// the library: private to it, since they are not exported, but reachable
/// by the fuzz targets, which a file inside the library's module would not
/// be -- Zig lets a file belong to only one module. Built for the target and
/// optimisation of the library they are given to.
fn addEncodings(b: *std.Build, lib: *std.Build.Module) struct {
    der: *std.Build.Module,
    pem: *std.Build.Module,
} {
    const der = b.createModule(.{
        .root_source_file = b.path("src/der.zig"),
        .target = lib.resolved_target,
        .optimize = lib.optimize,
    });
    const pem = b.createModule(.{
        .root_source_file = b.path("src/pem.zig"),
        .target = lib.resolved_target,
        .optimize = lib.optimize,
    });
    lib.addImport("der", der);
    lib.addImport("pem", pem);
    return .{ .der = der, .pem = pem };
}
