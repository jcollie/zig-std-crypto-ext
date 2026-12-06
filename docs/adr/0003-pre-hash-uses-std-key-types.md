<!--
SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
SPDX-License-Identifier: MIT
-->

# Pre-hash ML-DSA reuses std's Signer and Verifier by replacing their μ state

`std.crypto.sign.mldsa` offers only **pure signatures**: its `Signer` and
`Verifier` absorb `tr ‖ 0 ‖ len(ctx) ‖ ctx` into a SHAKE256 state, the field
`h`, from which μ is squeezed. HashML-DSA differs from pure ML-DSA only in what
that state absorbs (`tr ‖ 1 ‖ len(ctx) ‖ ctx ‖ OID ‖ PH(M)`). So the pre-hash
API builds `std`'s own `Signer` or `Verifier` and replaces `h` with a state
holding the pre-hash prefix, and `std`'s `finalize` and `verify` do the lattice
arithmetic. Keys and signatures are `std`'s types, and `std`'s fixes to that
arithmetic arrive with the next Zig.

This depends on a field `std` does not document. If `std` changes how μ is
derived, the ACVP vectors and the test that a pure ML-DSA signature does not
verify as a pre-hash one fail, so the dependency breaks at the next upgrade
rather than silently.

## Considered Options

- **A private vendored copy of `ml_dsa.zig`**, trimmed to signing with a
  different prefix, converting `std`'s keys through `toBytes`/`fromBytes`.
  Rejected once the field swap was found: about 3,600 lines carried and kept
  in step with `std` by hand, as `ff.zig` is, to change four bytes of input.
- **Exposing that copy's own key types.** Rejected: it would give users two
  incompatible ML-DSA keys for the same bytes.

## Consequences

A `std` signer that accepted a **pre-hash digest**, or exposed μ, would remove
the dependency on `h` with no change to this library's public API. Proposing
that upstream is a separate decision, outside this work.
