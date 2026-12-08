<!--
SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
SPDX-License-Identifier: MIT
-->

# Merkle tree certificates verify against a trust store, here

Merkle tree certificates (draft-ietf-plants-merkle-tree-certs-09) are X.509
certificates whose signature is an inclusion proof and a set of
cosignatures, so they are verified against what the relying party trusts --
cosigner keys, trusted subtrees, revoked serial ranges -- and never against
an issuer certificate's key. Following
`0005-x509-certificates-live-here.md`, they live in `x509`, in an `x509.mtc`
namespace with its own entry point and an **MTC trust store** beside
`Bundle`, and the RFC 9162 Merkle tree arithmetic is a module of its own
that `x509.mtc` uses. The trust store is handed in already loaded: nothing
here fetches landmarks or does I/O, which is a separate `zig-tlog`
library's job.

## Considered Options

- **In zig-tls**: rejected for the reason 0005 gives; a certificate is
  useful without TLS, and Merkle proofs are useful without either.
- **Through `verify(subject, issuer, now)`**: rejected; an MTC has no issuer
  certificate to pass, and pretending it has one would make the trust
  decision invisible.
- **Fetching landmarks here**: rejected; it needs the network and tracks the
  C2SP tlog specifications, which change on their own schedule.

## Consequences

`x509.mtc` tracks a draft and may break in a minor release until it becomes
an RFC. Issuing certificates, running a log and cosigning are out of scope;
the fixture generator in `tools/` exists only to make test vectors.
