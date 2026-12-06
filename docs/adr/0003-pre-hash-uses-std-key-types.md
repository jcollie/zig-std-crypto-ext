<!--
SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
SPDX-License-Identifier: MIT
-->

# Pre-hash ML-DSA takes std's key types over a private vendored core

`std.crypto.sign.mldsa` builds the **pure signature** prefix itself and exposes
neither the prefix nor μ, so HashML-DSA cannot be built on its public API and
needs a vendored copy of `ml_dsa.zig`. That copy stays private, reduced to
what signing and verifying with a different prefix needs; the public API
accepts and returns `std.crypto.sign.mldsa` key types, converting through
their `toBytes`/`fromBytes`. One ML-DSA key is then one type whether it signs
pure or pre-hash, at the cost of an unpack per signer.

## Considered Options

- **Exposing the vendored copy's own key types.** Rejected: it gives users two
  incompatible ML-DSA keys for the same bytes.

## Consequences

The vendored core exists only because `std` hides the prefix. A `std` signer
that accepts a **pre-hash digest**, or exposes μ, would let it be deleted and
the public API kept as it is. Proposing that upstream is left as a separate
decision, outside this work.
