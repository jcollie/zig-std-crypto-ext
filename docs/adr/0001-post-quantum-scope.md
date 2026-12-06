<!--
SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
SPDX-License-Identifier: MIT
-->

# Post-quantum gaps live here, and stop at the primitives

Zig 0.17's `std.crypto` already ships ML-KEM, ML-DSA and hybrid KEMs, so this
library adds only what `std` leaves out: SLH-DSA (FIPS 205), LMS/HSS (RFC 8554,
SP 800-208), HashML-DSA (FIPS 204 §5.4), and the PKCS#8/SPKI encodings of
post-quantum keys. They live in this library rather than a new one because its
purpose is "what `std.crypto` leaves out", and the DER reader, vendoring
practice, fuzz and timing harnesses are already here; the README's "everything
here is obsolete" framing gives way to say so.

## Considered Options

- **XMSS / XMSS^MT (RFC 8391)**: out. NIST approves it alongside LMS in
  SP 800-208 and it sees far less deployment; LMS covers the need.
- **FN-DSA / Falcon (FIPS 206)**: out until FIPS 206 is published final. It
  was still unpublished in December 2026.
- **ML-DSA in X.509 chains and TLS**: out. It would mean forking
  `std.crypto.Certificate` and `std.crypto.tls`, which belongs upstream in Zig
  rather than in a library beside it.
