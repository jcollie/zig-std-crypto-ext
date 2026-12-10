<!--
SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
SPDX-License-Identifier: MIT
-->

# Contributing

Issues and pull requests go to the Tangled mirror,
<https://tangled.org/jcollie.dev/zig-std-crypto-ext>. This file is what a
change has to satisfy before it lands.

## Building and testing

Everything runs inside the Nix development shell, which pins the Zig
release, `reuse`, and the tools the tests use:

```console
$ nix develop -c zig build test --summary all   # every test, every vector
$ nix develop -c zig build check                 # compile what nothing runs
$ nix develop -c zig fmt --exclude zig-pkg --check .
$ nix develop -c reuse lint
```

All four pass on every commit. The rest are run when a change touches what
they measure:

```console
$ nix develop -c zig build fuzz-run -- --seconds 60      # every fuzz target
$ nix develop -c zig build fuzz-run -- --target NAME --seconds 60
$ nix develop -c zig build fuzz --fuzz -Dfuzz-filter=NAME  # Zig's own fuzzer
$ nix develop -c zig build timing     # dudect, for anything touching a secret
$ nix develop -c zig build bench      # SLH-DSA timings, for the README table
$ nix develop -c zig build docs-serve # the API documentation, locally
```

A finding from either fuzzer is a bug to fix, with the input added to that
target's seeds so the ordinary test run keeps checking it.

## What a change carries

**Known-answer vectors from somewhere else.** A round trip proves almost
nothing; an implementation that is self-consistent and wrong round-trips
perfectly. Every algorithm here is pinned by vectors from its specification,
from NIST's ACVP server, or from an independent implementation such as
OpenSSL, and new code is held to the same. Vectors live in `tests/vectors/`,
with a README there saying where each set came from, how it was trimmed and
how to reproduce it, and an entry in `REUSE.toml` for its licence. Where the
vectors themselves would be large, check a digest of the expected output
instead, as `tests/slh_dsa.zig` does. Where what is checked is a decision
rather than a computation — whether a certificate path is valid, say — the
independent implementation's verdict is the vector: `tests/vectors/x509/path/
make.sh` issues the paths and records what `openssl verify` said of each, and
the test requires the same answer for the same reason, listing by name the
few cases where this library is deliberately stricter.

**A mutation check.** Before trusting a new test, break the code it covers
and see the test fail.

**Fuzz targets** in `tests/fuzz.zig` for anything that parses bytes someone
else chose, and for any signature verifier: forgeries made by altering a real
signature must be refused. A target that takes a structured input from a
`Smith` has its seeds laid out the way the target reads them; the comment at
the top of that file explains the encoding.

**Timing targets** in `tools/timing.zig` for anything that handles a secret,
with the path through the code held fixed so the only difference between the
classes is the secret. The README's "What it does promise" section says what
each part of the library promises and what is measured.

**Documentation in the doc comments**, which is where most of the
explanation lives and from which the API documentation is generated, and a
README update: the table under "What is here", the tests section, and the
references cited for anything a change is written from.

## Decisions

Decisions that are hard to reverse and would surprise a reader are recorded
in `docs/adr/`. Read them before changing what they cover: why LMS has no
signer, why HashML-DSA reaches into a field of `std`'s ML-DSA signer, why
pure SLH-DSA signs a slice, why X.509 lives here. A change that reverses one
writes a new ADR saying why. `GLOSSARY.md` holds the terms the post-quantum
code uses; use them, and add to it rather than inventing synonyms.

## Code from the standard library

Code taken from Zig's standard library is either *vendored* (a copy with
something added, like `src/argon2.zig`) or a *carried patch* (a copy with
something corrected, like `src/ff.zig`). Either way the file says which Zig
release it came from and what changed, and a carried patch has a
differential test against the original. Where this library depends on a
detail of `std` that is not public API — the `h` field in `hash_mldsa.zig`,
`Bundle`'s map context in `x509.zig` — a test exists that fails when that
detail changes.

## Generated code

`src/p521/p521_64.zig` and `p521_scalar_64.zig` are fiat-crypto output, not
code to edit by hand. Each file's header gives the release binary that made
it, its SHA-256, the exact command, and the two edits Zig 0.17 needed; to
change the arithmetic, regenerate with that command and reapply them.

## Licensing

New files are MIT, with an SPDX header, or an entry in `REUSE.toml` for
files that cannot carry one. `reuse lint` must pass.
