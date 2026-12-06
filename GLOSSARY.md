<!--
SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
SPDX-License-Identifier: MIT
-->

# std-crypto-ext

The ciphers, signatures and constructions `std.crypto` leaves out: legacy
algorithms kept alive by deployed equipment, and the missing halves of things
`std` only partly provides.

## Signatures

**Parameter set**:
One named, fixed choice of sizes and hash functions for a signature or KEM
scheme, such as ML-DSA-65 or SLH-DSA-SHA2-128s.
_Avoid_: variant, level, mode

**Pure signature**:
A signature computed over the message itself, prefixed by a **context string**.
_Avoid_: plain, raw

**Pre-hash signature**:
A signature computed over a digest of the message, with the digest
algorithm's OID bound into what is signed. HashML-DSA and HashSLH-DSA are the
pre-hash forms of ML-DSA and SLH-DSA, and never verify as a **pure
signature**.
_Avoid_: prehashed, digest signature, "HashML" as a noun

**Context string**:
Up to 255 bytes of caller-chosen domain separation bound into a **pure
signature** or **pre-hash signature** by FIPS 204 and FIPS 205. Empty when
the protocol does not name one.
_Avoid_: label, tag, domain

**Stateless hash-based signature**:
A hash-based scheme whose secret key never changes between signatures.
SLH-DSA is the one in scope.

**Stateful hash-based signature**:
A hash-based scheme built from one-time keys, whose secret key must advance
after every signature and is broken by reusing a state. LMS and HSS are the
ones in scope.
_Avoid_: HBS (ambiguous between the two)

## Keys

**Seed form**:
A post-quantum private key encoded as only the short random seed it is
generated from; everything else is rederived on load.
_Avoid_: compact key, short key

**Expanded form**:
A post-quantum private key encoded as the full secret key the scheme operates
on, as FIPS 204 and FIPS 203 serialize it.
_Avoid_: full key, raw key

**Pre-hash digest**:
The message digest a **pre-hash signature** is computed over, from one of the
hash functions FIPS 204 and FIPS 205 approve for it.
_Avoid_: PH, message hash
