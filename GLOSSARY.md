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

## Merkle Tree Certificates

**Issuance log**:
An append-only log of certificate entries run by one CA, to which only that
CA adds. Its **subtrees** are what **cosigners** sign.
_Avoid_: CT log, transparency log (when the MTC log is meant)

**Subtree**:
An aligned range of an **issuance log**'s entries, `[start, end)` with
`start` a multiple of the range's size rounded up to a power of two, named by
its Merkle tree hash.
_Avoid_: batch, tree head

**Inclusion proof**:
The sibling hashes that tie one log entry to the hash of a **subtree** that
contains it.
_Avoid_: audit path, Merkle path

**Cosigner**:
A party, identified by a **trust anchor ID**, that signs **subtrees** of an
**issuance log**. The CA is always one; witnesses may be others.
_Avoid_: witness (for the CA's own signature), signer

**Cosignature**:
A **cosigner**'s signature over one **subtree**.
_Avoid_: witness signature, co-signature

**Trust anchor ID**:
A short relative OID naming a trust anchor: a CA, a **cosigner**, or a
**landmark**.
_Avoid_: CA ID (except where the draft means a CA's specifically), anchor name

**Landmark**:
A tree size an **issuance log** commits to in advance, whose **subtrees**
are distributed to relying parties ahead of time and expire.
_Avoid_: checkpoint, batch

**Trusted subtree**:
A **subtree** a relying party already holds and trusts without any
**cosignature**, typically one between two **landmarks**.
_Avoid_: pinned root, landmark subtree (as a synonym for the landmark itself)

**Standalone certificate**:
A Merkle tree certificate carrying an **inclusion proof** and the
**cosignatures** that make it verifiable with only the **cosigners**' keys.
_Avoid_: full certificate, signed MTC

**Landmark-relative certificate**:
A Merkle tree certificate carrying only an **inclusion proof** to a
**trusted subtree**, and no **cosignatures**.
_Avoid_: signatureless certificate, compact certificate

**MTC trust store**:
What a relying party trusts Merkle tree certificates against: its
**cosigners**, its **trusted subtrees**, and the serial ranges revoked.
_Avoid_: bundle (that is the X.509 root set), trust list
