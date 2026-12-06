<!--
SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
SPDX-License-Identifier: MIT
-->

# LMS and HSS are verify-only

LMS and HSS are **stateful hash-based signatures**: signing twice from the same
state breaks the key, so a correct signer depends on durable, atomic storage
this library cannot see, and SP 800-208 requires their signing to happen in a
hardware cryptographic module anyway. What software needs is the other half,
checking firmware and boot images signed elsewhere. So this library verifies
every SP 800-208 parameter set and has no secret key type or signer; tests use
RFC 8554 Appendix F and NIST ACVP signature verification vectors.

## Considered Options

- **A signer that forces the caller to persist the advanced state before
  releasing a signature** (reserve, persist, sign). Rejected: it moves the
  hard part to the caller while looking safe, and contradicts SP 800-208.
