<!--
SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
SPDX-License-Identifier: MIT
-->

# X.509 certificate parsing and verification live here

Zig 0.17's `std.crypto.Certificate` cannot parse a certificate with an ML-DSA
key or signature at all, its `Bundle` silently drops one, and the signature
checks it does have are private, so a TLS library that has to accept ML-DSA
certificates (zig-tls, for draft-ietf-tls-mldsa) has nowhere to go. This
library already reads ML-DSA keys (`pq_keys`) and has a strict DER reader, so
an `x509` module that parses and verifies certificates of every kind a chain
may mix -- RSA, ECDSA, Ed25519 and ML-DSA -- goes here, beside them, rather
than in the TLS library. It keeps `std.crypto.Certificate.Bundle` as the
bundle type, so a TLS library built on `std` does not change its own API.

## Considered Options

- **Upstream in Zig**: the right long-term home, and what ADR 0001 first
  said. Not available on any schedule a TLS library can wait for.
- **In zig-tls**: rejected by its owner; certificate handling is useful
  without TLS, and the key parsing it needs is here.

## Consequences

TLS itself stays out: this library verifies one certificate against its
issuer and a host name, and building and trusting a chain is the caller's.
