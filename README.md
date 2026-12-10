<!--
SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
SPDX-License-Identifier: MIT
-->

# zig-std-crypto-ext

The ciphers, modes, signatures and constructions `std.crypto` leaves out:
**DES**, **Triple DES**, **AES-192**, **CBC, CFB and ECB** generic over any
block cipher, **RSA signing**, libsodium's **XChaCha20 secretbox and box**
with the **HChaCha20** underneath them, the **CPace** PAKE, and the
password-hash primitives **MD4**, **crypt(3) DES** and **Argon2 version 1.0**,
the NIST curve **P-521** with
**ECDSA** over it, which `std` has no curve for; and, around `std`'s
post-quantum algorithms, the hash-based signatures
**SLH-DSA** and **LMS/HSS** (verification) that `std` lacks, the pre-hash forms **HashML-DSA** and
**HashSLH-DSA**, and the **PKCS#8 and SubjectPublicKeyInfo** encodings of
ML-DSA, ML-KEM and SLH-DSA keys; **X.509 certificate** parsing and
verification that takes ML-DSA alongside RSA, ECDSA and Ed25519; and the
**Merkle tree** inclusion and consistency proofs of Certificate Transparency
and of Merkle tree certificates, **Merkle tree certificate** verification
against a relying party's trust store, and the **trust anchor IDs** TLS uses
to say which certificate authorities it trusts.

Named for what it is rather than for its first occupant — it started as
`zig-des`, and DES is now the smaller half of it.

The API documentation is generated from the doc comments, which carry most of
the explanation, and is published at
**<https://jeff.jcollie.page/zig-std-crypto-ext/>**.

```console
$ git clone https://git.jcollie.dev/jeff/zig-std-crypto-ext.git
$ cd zig-std-crypto-ext
$ nix develop -c zig build test
```

## Where this lives

Four homes, with the same history in each.

* Forgejo, at <https://git.jcollie.dev/jeff/zig-std-crypto-ext>, which is where the
  workflow runs and where the documentation is published from.
* GitHub, at <https://github.com/jcollie/zig-std-crypto-ext>.
* [Tangled](https://tangled.org/), at
  <https://tangled.org/jcollie.dev/zig-std-crypto-ext>.
* [Radicle](https://radicle.xyz/), as `rad:z2UqY7wXCc4xUHRfeaDepK33Kch1Z`. A
  Radicle repository is only findable by its ID, so that string is the whole
  address:

  ```console
  $ rad clone rad:z2UqY7wXCc4xUHRfeaDepK33Kch1Z
  ```

## Reporting issues and contributing

Report problems and send pull requests to the Tangled mirror,
<https://tangled.org/jcollie.dev/zig-std-crypto-ext>. `CONTRIBUTING.md` says
what a change needs: vectors from an independent source, fuzz and timing
targets where they apply, and the checks every commit passes.

## Why this exists

⚠️ **Most of what is here is obsolete, and that is the point.** Single DES has a
56-bit key and has been brute-forceable since 1998 [8]. Two-key Triple DES has
a meet-in-the-middle attack [9], and the 64-bit block gives a birthday bound
around 32 GiB under one key however long the key is [10]. CBC and CFB
authenticate nothing and CBC has a long history of padding oracles. **Nothing
new should choose any of it.**

What keeps it alive is equipment that already exists. SNMPv3's
`usmDESPrivProtocol` (RFC 3414 [6]) is DES-CBC and is still the default privacy
protocol on a great deal of network hardware, so a manager that cannot speak it
cannot talk to those devices at all. Kerberos 4, PKCS#12, MS-CHAP and a good
deal of banking hardware are in the same position. `std.crypto` quite reasonably
declines to ship any of this; this library is where it goes instead, clearly
labelled.

The modes are here for a second reason: `std.crypto.modes` has only counter
mode, and RFC 3826 [7] specifies **AES**-128 in full-block CFB for SNMPv3. So one
library has to supply a cipher `std` omits and a mode `std` omits, for two
different ciphers — which is why `modes` is generic over the cipher rather than
tied to DES.

**The two ChaCha pieces are here for a third reason, and neither is
obsolete.** HChaCha20 `std` implements and keeps private, inside
`XChaCha20Poly1305`; the XChaCha20 secretbox it does not have at all, because
it ships the RFC 8439 AEAD [15] and the NaCl secretbox over XSalsa20 and not
the combination of NaCl's construction with XChaCha20 — which is the one
libsodium's `crypto_box_curve25519xchacha20poly1305` is, and the one DNSCrypt's
es-version 2 is [16]. Those two constructions take the same key and the same
nonce, are both called "XChaCha20-Poly1305", and produce different bytes, so
reaching for the one in `std` yields a box no peer will open.

**The password primitives are here because old password hashes outlive the
systems that wrote them.** A password database is migrated rather than
replaced, and a hash can only be upgraded when its user next logs in. So
something has to verify the old ones in the meantime. The NT hash is MD4 [22],
the traditional Unix `crypt` is a salted DES [21], and Argon2 hashes written
before 2016 are version 1.0 [24]. `std` has none of the three.

**RSA is here for a different reason, and it is not obsolete.** Zig 0.17 does
ship RSA, but only half of it and only as an implementation detail of
something else: `std.crypto.Certificate.rsa` has a public key and a verifier
because checking a certificate chain needs them. There is no private key type
anywhere in the standard library and nothing that can produce a signature. A
protocol that has to *sign* — DKIM, JWS `RS256`, a certificate request — has
nowhere to go. So this library supplies the missing half, and the PKCS#1 and
PKCS#8 key parsing that has to come with it, since a private key arrives as
DER inside PEM and `std` will not decode that either.

**The post-quantum pieces are here for the same reason as RSA.** Zig 0.17
ships ML-KEM, ML-DSA and the hybrid KEMs, and ships them well, so this library
does not repeat them. What `std` lacks is around their edges. Its ML-DSA signs
only the message itself, and FIPS 204 also defines HashML-DSA [27], which
signs a digest with the digest algorithm bound in, for a message too large to
hold or one already hashed elsewhere. `hash_mldsa` is that, built on `std`'s
own keys and arithmetic. And `std` reads and writes these keys only as the
raw byte strings of FIPS 204 and FIPS 203 [29], when a key from OpenSSL, a
certificate or a key file arrives as PKCS#8 or SubjectPublicKeyInfo inside
PEM, as RFC 9881 [30] and RFC 9935 [31] specify. `pq_keys` is those
encodings, for `std`'s own key types.

SLH-DSA [32] is a gap of a different size: `std` has no hash-based signature
at all. It is the conservative post-quantum signature, resting on nothing but
the security of SHA-2 or SHAKE, which is why it is chosen where a signature
has to stay trustworthy for decades — firmware, root certificates, archives —
and why it is slow and its signatures are large. `slh_dsa` is all twelve of
FIPS 205's parameter sets and HashSLH-DSA, with RFC 9909's key encodings
[33].

LMS and its multi-tree form HSS [34] are the other standardized hash-based
signatures, and the ones already in hardware: firmware and boot loaders are
signed with them today, and CNSA 2.0 names them for exactly that. They are
*stateful* — every signature spends one of a tree's one-time keys, and
spending one twice breaks the key — which is why NIST SP 800-208 [35]
requires the signing to happen inside a hardware module. So `lms` is a
**verifier only**, for every parameter set RFC 8554 and RFC 9858 [36]
define, with RFC 9802's public key encoding [37];
`docs/adr/0002-lms-verify-only.md` has the reasoning.

**X.509 is here because `std.crypto.Certificate` stops at ML-DSA.** It does
not know RFC 9881's OIDs [30], so a certificate with an ML-DSA key or
signature fails to parse, its `Bundle` drops one without a word, and since
its signature checks are private, a certificate it cannot parse cannot have
even its classical signature checked through it. A TLS library that has to
accept ML-DSA certificate chains has nowhere to go. `x509` parses and checks
certificates of every kind a chain mixes, with `std`'s error names, and puts
the ones `std` rejects into `std`'s own `Bundle` type;
`docs/adr/0005-x509-certificates-live-here.md` has why it is here rather
than in a TLS library.

**P-521 is here because `std` stops at P-384.** It has P-256 and P-384 and
refuses P-521 outright, in certificates as anywhere else, though P-521 is a
NIST curve [39] that certificates and TLS still meet. `P521` is `std`'s own P-384
code with P-521's constants, over field arithmetic generated by fiat-crypto
[40] exactly as `std`'s is; `ecdsa` is `std`'s ECDSA, vendored because three
details of it assume a scalar fits in 64 bytes.

## What it does promise

Obsolete is not the same as careless, and two things are deliberately true of
this code.

**The cipher is constant-time in the key and the data.** The tables are only
ever read at constant indices, every loop runs a fixed number of times, and
the S-boxes — the one place a DES implementation normally reads memory at a
key-dependent address, which is the cache-timing attack of Tsunoo et al. [11] — are
evaluated with masks and a shift rather than a lookup. The key helpers are
written the same way, since the key is what they are given. That rests on
integer compare, mask and variable shift being constant-time, which they are
on x86-64 and AArch64, and on the compiler not turning a mask back into a
branch, which nothing forbids, so like every such claim made in a language
without constant-time semantics it is best-effort. It is not bitsliced.
Because it is best-effort it is also measured: `zig build timing` runs the
test from dudect [12] against the release build on the machine at hand, and the
section on tests below says how to read it.

**AES-192 has exactly the timing `std`'s own AES has.** It is not written
out in software: the rounds are `std.crypto.core.aes.Block`'s `encrypt` and
`encryptLast`, which are single instructions on x86-64 with AES-NI and on
AArch64 with the crypto extension, and the key schedule's S-box goes through
the same instruction. Only the schedule's bookkeeping is this library's. So it
is constant-time wherever `std.crypto.core.aes.has_hardware_support` is true
and falls back to `std`'s software AES wherever it is not — which is decided
by the CPU the build was given, not the one it runs on, and `-Dcpu=baseline`
on x86-64 has no AES-NI. An earlier version indexed a 256-byte S-box by the
state, the cache-timing leak of Bernstein and of Osvik, Shamir and Tromer,
next door to a DES that goes to some lengths to avoid exactly that.

**The modes' length checks are assertions.** `dst.len >= src.len`, and a whole
number of blocks for CBC and ECB, are checked in a Debug or ReleaseSafe build
and not at all in ReleaseFast or ReleaseSmall, where a violation reads past
`src` and writes past `dst`. A ciphertext length that came off the wire is
checked by the caller before it gets here, which is how `std.crypto`'s own
modes behave too. The doc comment on `modes` spells out the rest: `dst` is the
same slice as `src` or does not overlap it, and the mode's temporaries are
zeroed on return while the contexts, being the caller's, are not.

**RSA's private exponentiation is constant-time and uses the CRT; it is not
blinded.** The arithmetic is `ff`'s Montgomery arithmetic — the same `std`
verifies certificates with — which is constant time in both the base and the
exponent, the defence that matters against a remote timing attack. When the
key carries the second representation, which every PKCS#1 and PKCS#8 key
does, signing is two exponentiations modulo numbers half the width of `n`
rather than one modulo `n`: 3.9 ms for a 2048-bit signature where the direct
route takes 13, and 27 ms against 101 at 4096 bits.

That is only safe with the check that comes with it. **Every signature is
verified before it is released**, because a CRT signer that gets one half
wrong — a fault in the hardware, or a key whose components disagree — emits a
signature from which `gcd(s^e - m, n)` is one of the primes, which is the
whole private key from one bad signature. The check costs about a fiftieth of
the signature and a mismatch returns `error.SigningFailed` with the buffer
wiped.

It still does not blind the input, because blinding needs a modular inverse
and `ff` exposes none; the CRT needs no inversion, because the key carries
`qinv` already. It is appropriate for signing with a key on a machine you
trust, and it is not a replacement for an HSM. The doc comment on `rsa` gives
the numbers and the reasoning.

**HashML-DSA adds no secret-dependent work to `std`'s ML-DSA.** What this
library computes is the digest of the message and the prefix in front of it,
both public; the signing arithmetic over the secret key is `std`'s, unchanged.
So it has no timing target of its own. ML-DSA signing is in any case not
constant-time by design: it repeats until a candidate signature passes its
rejection checks, and how many tries that takes varies with the key and the
message, which FIPS 204 accepts because the rejected candidates reveal
nothing.

**`pq_keys` checks an expanded ML-DSA key less thoroughly than one with a
seed.** A key with a seed is regenerated from it, and anything beside the seed
has to match the result exactly. An ML-DSA key stored only in expanded form is
checked by hashing the public key its `s1` and `s2` imply against the `tr` it
carries, and by having it sign a test message that must then verify. That
catches two of the three inconsistent keys RFC 9881 gives as examples. The
third has a wrong `t0`, and catching it means recomputing `t = A·s1 + s2`,
arithmetic `std` keeps private; it is read without complaint, its signature
over the test message verifies, and a test says so. ML-KEM's expanded keys
have no such gap: all four of RFC 9935's inconsistent examples are refused. The
parsing branches on the DER's structure and never on the key bytes inside it,
and the comparisons of secret material are `std.crypto.timing_safe.eql`, so
there is nothing here for `zig build timing` to measure.

**SLH-DSA is constant-time wherever SHA-2 and SHAKE are.** The secret key
only ever flows into the hash functions, and every branch and every address
depends on the message digest, which the signature publishes. `zig build
timing` measures the three places SK.seed is used — a WOTS+ chain, a FORS
leaf and the PRF, in SHA2 and SHAKE — with the path through the hypertree
held still. Signing as a whole is not measured, because its path is not
still: which chains run how far is chosen by a digest that depends on the
key, so a fixed key and a random one take different times for a reason that
reveals nothing the signature does not.

**SLH-DSA is a plain implementation, and slow.** It computes one hash at a
time; implementations that run four or eight lanes of SHA-256 or Keccak at
once are several times faster. Building a SHA2 parameter set's hashes on a
copy of the state after PK.seed's padded block, which FIPS 205's padding is
designed for, is the only optimization. `zig build bench` measures it. On a
Ryzen 7 5800X, which has the SHA extensions, built ReleaseFast, it gave:

| | keygen | sign | verify | signature |
| --- | ---: | ---: | ---: | ---: |
| SLH-DSA-SHA2-128s | 16.9 ms | 125 ms | 129 µs | 7,856 B |
| SLH-DSA-SHA2-128f | 264 µs | 5.94 ms | 355 µs | 17,088 B |
| SLH-DSA-SHA2-192s | 24.0 ms | 259 ms | 239 µs | 16,224 B |
| SLH-DSA-SHA2-192f | 366 µs | 10.9 ms | 579 µs | 35,664 B |
| SLH-DSA-SHA2-256s | 15.9 ms | 248 ms | 352 µs | 29,792 B |
| SLH-DSA-SHA2-256f | 1.01 ms | 23.6 ms | 680 µs | 49,856 B |
| SLH-DSA-SHAKE-128s | 80.8 ms | 602 ms | 546 µs | 7,856 B |
| SLH-DSA-SHAKE-128f | 1.21 ms | 28.3 ms | 1.68 ms | 17,088 B |
| SLH-DSA-SHAKE-192s | 112 ms | 1.01 s | 817 µs | 16,224 B |
| SLH-DSA-SHAKE-192f | 1.77 ms | 46.1 ms | 2.51 ms | 35,664 B |
| SLH-DSA-SHAKE-256s | 81.4 ms | 931 ms | 1.26 ms | 29,792 B |
| SLH-DSA-SHAKE-256f | 5.12 ms | 108 ms | 3.15 ms | 49,856 B |

The SHAKE sets are four to five times slower than the SHA2 ones here because
this CPU computes SHA-256 in hardware and Keccak in software.

**P-521 is constant-time in the secret scalar.** Its field and scalar
arithmetic is fiat-crypto's, generated from a verified specification into
straight-line code with no secret-dependent branches or memory accesses, and
its point multiplication is `std`'s fixed-window ladder with a constant-time
table lookup. `zig build timing` measures multiplication of the base point,
through its precomputed table, and of any other point, with a fixed scalar
against random ones; at about four million cycles a multiplication, those two
take 30,000 samples a class rather than the run's default, and a first run's
borderline result on the other-point case cleared at 60,000.

**The LMS verifier has nothing to keep secret.** It reads only a public key,
a signature and a message, so it is not written to be constant-time and is not
measured.

**Neither do the Merkle tree proofs.** A proof, a tree size and a hash are
all things a log publishes, so `merkle` is not constant-time either. What it
does promise is that none of them can make it misbehave: every bound is
checked rather than asserted, and any tree size in `u64` is handled without
overflow.

## What is here

| | |
| --- | --- |
| `Des` | Single DES. `initEnc`/`initDec` return contexts with a `block_length` and `encrypt`/`decrypt` over one block. |
| `Des3` | Triple DES in EDE order, three-key and two-key (`initEnc2`). Three equal keys make it identical to single DES, which is what the middle decryption is for. |
| `modes.cbcEncrypt`, `cbcDecrypt` | Cipher Block Chaining. Whole blocks only; choosing a padding is the caller's business, because the padding belongs to whatever specification sent them here. |
| `modes.cfbEncrypt`, `cfbDecrypt` | Cipher Feedback with full-block feedback — "CFB128" for a 128-bit cipher. A stream mode, so any length, and it runs the cipher *forwards* in both directions, so both take an encryption context. |
| `modes.ecbEncrypt`, `ecbDecrypt` | Each block alone. Leaks which plaintext blocks are equal; present because key-wrapping constructions and test vectors are stated in terms of it. |
| `Aes192` | AES-192, the key size `std.crypto` omits — it ships `Aes128` and `Aes256` and nothing between. Built from `std`'s own hardware rounds, so it has `std`'s timing; only the key schedule is written here. **Encryption only**, because CFB and CTR never run a cipher backwards; `initDec` is deliberately absent, so asking for it is a compile error rather than a surprise. |
| `weak_keys`, `isWeak` | The four keys for which DES is an involution. A password-derived key can be one by accident, and `usmDESPrivProtocol` derives its key from a password. |
| `hasOddParity`, `setOddParity` | The parity convention DES keys are distributed under. The cipher ignores the parity bits entirely — that is what "56-bit key" means. |
| `rsa.SecretKey` | An RSA private key, read from PKCS#1 or PKCS#8 DER or from the PEM around either — `fromPem` tells the two apart by looking — or built by `fromComponents` from bare `n`, `e` and `d`, as an OpenPGP key carries them. Held by value, so the DER it came from can be wiped. |
| `rsa.PublicKey` | An RSA public key, from a `SubjectPublicKeyInfo` or a bare PKCS#1 `RSAPublicKey`, DER or PEM. Both shapes are accepted because formats that carry one are inconsistent about which they mean. |
| `rsa.pkcs1v1_5.Signer(Hash)` | RFC 8017 RSASSA-PKCS1-v1_5, over SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512. `sign`/`verify` over a message, `signConcat`/`verifyConcat` over its pieces, and `signDigest`/`verifyDigest` for a protocol that hashes something which never exists as contiguous bytes. |
| `rsa.SecretKey.Crt` | RFC 8017 §3.2's second representation — the two primes and the three values derived from them — kept when the key carried them, which every PKCS#1 and PKCS#8 key does. Signing then costs a quarter of what it otherwise would, and every signature is verified before release. |
| `hChaCha20` | The key derivation `std.crypto` has and does not hand over: it is a private function inside the ChaCha implementation, reached only by `XChaCha20Poly1305`. libsodium's XChaCha20 box applies it a second time, to turn an X25519 shared point into the key the box is opened with, so a caller outside `std` needs it — DNSCrypt's es-version 2 is exactly that construction [14]. |
| `XChaCha20SecretBox`, `XChaCha20Box` | libsodium's `crypto_secretbox_xchacha20poly1305` and `crypto_box_curve25519xchacha20poly1305`: the NaCl secretbox construction with XChaCha20 in it, tag first. `std` has the RFC 8439 AEAD of that name [15] and the NaCl secretbox over XSalsa20, and not this third combination — which is what DNSCrypt's es-version 2 uses [16], and produces different bytes from the AEAD under the same key and nonce. Every vector came from libsodium itself [17]. |
| `CPace` | The balanced PAKE the CFRG recommends [18], in its CPACE-X25519-SHA512 suite and initiator-responder mode, with the draft's explicit key confirmation: two parties who share a PIN end with the same 64-byte key if and only if the PINs matched, and an attacker gets one guess a run. `std` has X25519 [19], the Elligator2 map, SHA-512 and HMAC, and not the protocol. The confirmation MAC, which the draft leaves open, is HMAC-SHA512 as the Python `cpace` package has it [20], because Sendspin pairs over that package. Checked against the draft's own vectors, fetched from the CFRG's repository for the tests, including its low-order and non-canonical points. |
| `crypt3` | The DES inside the traditional Unix `crypt(3)`: DES with its expansion E perturbed by a 12- or 24-bit salt, applied a given number of times. It is not DES, and a `crypt` built from `Des` produces hashes no Unix can read [21]. The key packing, the zero block, the 25 passes and crypt's own base64 belong to the caller, because `crypt`, `bigcrypt`, `crypt16` and BSDi's `_` format each do them differently. The salt is applied by masks, so the timing is `Des`'s. |
| `Md4` | RFC 1320 MD4 [22], in `std.crypto.hash.Md5`'s shape so that `Hmac(Md4)` works. MD4 is broken far worse than MD5. It is here because the NT password hash is MD4 over UTF-16LE, and so are the Windows cached domain credentials. |
| `argon2.kdf` | Argon2d, Argon2i and Argon2id at **version 1.0 or 1.3**. `std.crypto.pwhash.argon2` computes only 1.3 [23]. Version 1.0 hashes, written by the reference implementation before 2016 [24], cannot be checked without it. It is `std`'s kdf vendored, with the version as a parameter, and it takes `std`'s own `Params` and `Mode`. |
| `hash_mldsa.HashMLDSA44(Hash)`, `HashMLDSA65`, `HashMLDSA87` | FIPS 204 HashML-DSA [27]: ML-DSA over a digest of the message rather than the message, with the digest's OID bound into the signature, so it never verifies as a pure ML-DSA signature or the other way round. The keys and signatures are `std.crypto.sign.mldsa`'s own types, so one key signs both ways, and so is the lattice arithmetic; this supplies only the different prefix. `Hash` is any of the twelve digests FIPS 204 approves, from SHA-224 to SHAKE256, and anything else is a compile error. Streaming `Signer` and `Verifier`, context strings, hedged or deterministic signing, and `signDigest`/`verifyDigest` for a digest computed elsewhere. Checked against NIST's ACVP vectors [28]. |
| `pq_keys.mldsa44`, `mldsa65`, `mldsa87`, `mlkem512`, `mlkem768`, `mlkem1024` | PKCS#8 private keys and SubjectPublicKeyInfo public keys, DER or PEM, for `std.crypto.sign.mldsa` and `std.crypto.kem.ml_kem` keys, as RFC 9881 [30] and RFC 9935 [31] have them. All three private key forms are read — seed, expanded and both — and a key that carries both, or a public key beside its private key, is refused if the parts disagree. Keys are written as the seed alone, the form both RFCs recommend and OpenSSL writes by default; `generate` keeps the seed that `std`'s own `generate` throws away, so a new key can always be stored. A key pair is large — 173 KB for ML-DSA-87 — so every function that makes one has an `Into` form, `privateKeyFromPemInto` and the like, that builds it in place and takes no more stack than `std`'s own key generation; a test holds that to a bound. Checked against the RFCs' example keys, written back byte for byte, their deliberately inconsistent ones, and keys from OpenSSL [13]. |
| `slh_dsa.SLHDSA_SHA2_128s` … `SLHDSA_SHAKE_256f` | FIPS 205 SLH-DSA [32], all twelve parameter sets, SHA2 and SHAKE at 128, 192 and 256 bits, small (`s`) or fast (`f`). Shaped like `std.crypto.sign.mldsa`: `KeyPair.generate` and `generateDeterministic`, `sign` and `signWithContext`, `Signature.verify` and a streaming `verifier`. Pure SLH-DSA signs a slice rather than a stream, because it reads the message twice; see `docs/adr/0004-slh-dsa-one-shot-signer.md`. The keys read and write themselves as RFC 9909 DER and PEM [33]. Checked against NIST's ACVP vectors [28] and OpenSSL [13]. |
| `slh_dsa.HashSLHDSA(Params, Hash)` | FIPS 205 HashSLH-DSA, over any of the twelve digests FIPS 205 approves, with the same API as `hash_mldsa`: streaming on both sides, so it is the one to use for a message too large to hold. |
| `pq_keys.slhdsa_sha2_128s` …, `pq_keys.hash_slhdsa_sha2_128s_with_sha256` … | RFC 9909's encodings of an SLH-DSA key under its parameter set's pure OID, and under the OID that binds it to HashSLH-DSA with one digest; RFC 9909 forbids using a key under one for signatures of the other. The private key is FIPS 205's raw 4n bytes, since SLH-DSA has no shorter seed form. |
| `lms.verify`, `lms.Verifier`, `lms.PublicKey` | RFC 8554 HSS signature verification [34], one to eight levels, over every parameter set RFC 8554 and RFC 9858 [36] define: SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192, tree heights 5 to 25, Winternitz 1, 2, 4 and 8. Keys and signatures are taken as the bytes they arrive as; the verifier streams the message, and refuses a broken chain of trees before reading any of it. A tree and its one-time signatures on different hashes is refused. **No signer**, by design. `PublicKey` reads and writes RFC 9802's SubjectPublicKeyInfo [37]. |
| `lms.verifyLms`, `lms.LmsPublicKey` | The same for a bare LMS tree, without HSS's framing. |
| `pq_keys.hss` | RFC 9802's SubjectPublicKeyInfo for HSS public keys, under `id-alg-hss-lms-hashsig`, with the buffer lengths. |
| `x509.parse`, `x509.Certificate` | An X.509 certificate (RFC 5280 [38]) as a view into its DER: the TBSCertificate, issuer and subject Names (as `std` and `Bundle.find` key them), validity in Unix seconds from UTCTime or GeneralizedTime, the public key and its algorithm, the signature and its algorithm, the subject's common name and its subjectAltName, and the basicConstraints, keyUsage and nameConstraints extensions and whether any critical extension is one it does not process. Signatures by RSA PKCS#1 v1.5 (SHA-1 to SHA-512), ECDSA (SHA-224 to SHA-512), Ed25519 and ML-DSA-44/65/87; keys RSA up to 4096 bits, ECDSA on P-256, P-384 and P-521, Ed25519 and ML-DSA. RSASSA-PSS, md2 and md5 parse and are refused at verification as unsupported, as are id-alg-mtcProof, which `x509.mtc` verifies instead, and RFC 9925's id-alg-unsigned [47]. Strict DER, every length checked. |
| `x509.verify`, `x509.verifyHostName` | One certificate against its issuer — names, validity, signature — and against a host name, by `std.crypto.Certificate.Parsed`'s rules and with its error names. |
| `x509.checkPath` | RFC 5280 section 6.1's checks on a whole path, end entity to trust anchor, beyond the signatures and validity `verify` checks link by link: every issuer is a CA (basicConstraints cA, and keyCertSign if it has a keyUsage), no pathLenConstraint is exceeded, no certificate has a critical extension this does not process, and every CA's nameConstraints hold for the DNS names and IP addresses of every certificate below it, and for an end entity with no subjectAltName, its common name. A name constraint of any other kind fails rather than passing unchecked, and certificate policies are not processed. **Checking each link with `verify` is not enough without this**: without it, any end-entity certificate can issue another. |
| `x509.addCertsFromPem`, `addCertsFromFilePath`, `addCertificate`, `verifyWithBundle`, `anchorFor` | Load certificates of both kinds into a `std.crypto.Certificate.Bundle`, in file order, the first of a subject Name winning and expired ones dropped, as `std` does; and verify against it, `anchorFor` returning the trust anchor that issued the certificate so a path can end with it. **A bundle holding an ML-DSA certificate must not reach `std`'s `Bundle.verify`, `std.crypto.tls.Client` or `std.http.Client`**, which parse an issuer they find with `catch unreachable`; use `verifyWithBundle`. |
| `P521`, `p521` | The NIST P-521 curve [39], also known as secp521r1, in `std.crypto.ecc.P384`'s shape: SEC1 encoding, constant-time `mul`, variable-time `mulPublic` and `mulDoubleBasePublic`, and the field and scalar types. `std`'s P-384 code with P-521's constants; its field and scalar arithmetic generated by fiat-crypto's v0.1.6 release [40] with the flags `std`'s own records. |
| `ecdsa.Ecdsa(Curve, Hash)`, `ecdsa.EcdsaP521Sha512` | `std.crypto.sign.ecdsa`, vendored with three fixes that make it work for P-521: scalar reduction at any width, nonce candidates masked to the order's bit length, and strict DER through this library's reader and writer, with the long-form lengths a P-521 signature needs and `std`'s cannot read. For P-256 and P-384 its signatures are `std`'s, byte for byte. |
| `merkle.Sha256`, `merkle.Tree(Hash)` | RFC 9162 Merkle tree hashing [42], and the relying party's checks over it: `verifyInclusion` and `evaluateInclusion` for an entry in a subtree, and `verifyConsistency` for a subtree in a tree, from draft-ietf-plants-merkle-tree-certs-09 Section 4 [43]. RFC 9162's own inclusion and consistency proofs are the case of a subtree starting at zero. Proofs are taken as their hashes back to back, as a certificate carries them. Nothing here builds a tree or makes a proof. **Tracks a draft**, so it may change in a minor release. |
| `merkle.Subtree`, `merkle.coveringSubtrees` | A range of a tree's entries, and whether it is a subtree; and the two subtrees that cover any interval, as a CA chooses what to sign. |
| `x509.mtc.verify`, `x509.mtc.TrustStore` | A Merkle tree certificate of draft-ietf-plants-merkle-tree-certs-09 [43], verified against a trust store and never against an issuer certificate: the log entry rebuilt from the certificate and hashed, its inclusion proof evaluated to a subtree hash, and that hash either matched against a subtree the relying party already trusts, such as a landmark, or checked against cosignatures. The store holds each CA's ID, its cosigners (Ed25519, ECDSA P-256 with SHA-256, ECDSA P-384 with SHA-384, and ML-DSA-44/65/87), how many cosigners besides the CA's own it requires, the subtrees it trusts with when each stops being trusted, and the serial numbers revoked. Cosignatures from cosigners the store does not know are skipped. The caller loads the store; nothing here reads a file or the network. **Tracks a draft**, so it may change in a minor release. |
| `x509.mtc.landmarkId`, `x509.mtc.landmarkGroupId`, `x509.mtc.Authority.advertised` | The trust anchor IDs the draft gives landmarks (`32473.100.1.8.42`, landmark 42 of log 8) and landmark groups (`32473.100.2.8.42`, the CA's standalone certificates and those relative to landmarks up to 42 of log 8), and the IDs a relying party should ask a TLS server for, as the draft's Section 8.2.1 recommends: the landmark group of the newest landmark it still trusts in each log, or the CA's ID if it trusts none. A trusted subtree records which landmark it belongs to for this. |
| `x509.mtc.parseAuthorityCertificate` | The CA certificate of the draft's Section 5.5, usually unsigned as RFC 9925 has it [47]: the CA's ID, its cosigner key and algorithm, and the serial numbers it may issue, as the start of an `x509.mtc.Authority`. |
| `TrustAnchorId`, `trust_anchor_id.Pattern`, `trust_anchor_id.patternContains` | The trust anchor IDs of draft-ietf-tls-trust-anchor-ids-08 [46], a relative object identifier of at most 32 bytes, in binary and as dotted decimal text (`32473.1`), extended a component at a time; and the patterns of its Section 5.3.1, a range for each component (`32473.{100-200}.{7-}`), with the byte-for-byte procedure that decides whether one contains an ID. Every bound a pattern can hold prints exactly, however large. Nothing here speaks TLS. **Tracks a draft**, so it may change in a minor release. |
| `ff` | `std.crypto.ff` with one function put right — the only thing here that corrects the standard library rather than adding to it. See below. |

### The carried patches

`ff` is not an addition. It is `std.crypto.ff` vendored from Zig 0.17.0 with
two changes, and the intent is that both go upstream and the file then goes
away.

**A branch on every nibble of the secret exponent.** The constant-time
selects that `ff` is built on mask with a value computed from a `bool`, and
LLVM can see through it: it hoists the condition out of `cmov`'s loop over
the limbs and branches around the copy instead. So the window-table lookup
and the conditional multiply in the secret-exponent ladder branch on each
nibble of the exponent, which is the thing `powWithEncodedExponent` exists to
keep secret, and RSA signing here goes through exactly that path. The fix is
to pass the mask through an empty `asm` statement the optimizer cannot see
into. It is Zig issue #37023 [25], and this is the same change as the pull
request that fixes it [26].

It shows two ways. Welch's t between a fixed and a random three-byte secret
exponent, from `zig build timing`, is 20 to 60 without the barrier and about
2 with it, where ten is the threshold at which the harness calls a leak; the
barrier costs about 8% of an exponentiation. And with the exponent marked
undefined, Valgrind's memcheck reports branches on it inside `cmov`, reached
from both the table lookup and the multiply, without the barrier and none with
it.

**Half the squarings, spent on leading zeros.** `Modulus.pow` serializes the secret exponent before handing it to the
exponentiation ladder, and it sizes that buffer by `Fe.encoded_bytes` — the
*type's* maximum width — rather than by the modulus's own. The ladder spends
four squarings on every nibble it is given, so the difference between the two
is squarings of leading zeros, and the cost is linear in how far the type
overshoots the key. An RSA implementation that supports 4096-bit keys
instantiates `Modulus(4096)` for all of them, so every 2048-bit key pays
twice. One private exponentiation, ReleaseFast:

| | `std.crypto.ff` | `ff` here |
| --- | --- | --- |
| `Modulus(4096)`, 2048-bit modulus | 26.1 ms | 13.1 ms |
| `Modulus(2048)`, 2048-bit modulus | 12.8 ms | 12.8 ms |
| `Modulus(1024)`, 1024-bit modulus | 1.8 ms | 1.8 ms |

Constant time is unaffected: the new length depends on the modulus, which is
public, and not on the exponent, which is not. `powPublic` beside it already
trims this way and goes further, stripping leading zero *bits* — which the
secret path must not do, because that length would depend on the secret.

`rsa` here does not benefit, because it never calls `pow`: it serializes the
exponent to exactly the modulus length itself and calls
`powWithEncodedExponent`, which was the right thing to do and is the reason
the bug was invisible from inside this library. What found it was a TLS
implementation elsewhere that does call `pow`, and spends 26 ms of a
handshake on it.

`tests/ff.zig` is differential rather than exemplary: the same exponentiations
through both implementations, at the widths where the patch changes the work
and at the widths where it must not. The second set is not ceremony — sizing
the exponent by the limb count rather than the bit length asks for more bytes
than the buffer has when the modulus fills the type, and that is how the first
version of the patch was caught.

**A secret exponent and the branchy path.** `powWithEncodedExponentInternal`
chooses between a constant-time walk over a precomputation table and a
short-exponent loop that branches on the exponent's bits. In Zig 0.16.0 the
test that chooses read `public and e.len < 3 or (e.len == 3 and ...)`, which
`and` binding tighter than `or` turns into `(public and short) or (three bytes
and small)`, so a three-byte *secret* exponent with a small top nibble took
the path that branches on the secret. 0.17.0 parenthesises it, and
`zig build timing` keeps checking that it stays that way, by the same dudect
method as everything else in that harness: Welch's t between a fixed and a
random three-byte secret exponent is about 2400 with the 0.16.0 test and about
1 with the parentheses, where ten is the threshold at which the harness calls
a leak. The same measurement is what found the branch described above, which
Zig 0.17.0's code generation exposed: it is the reason the harness measures
the compiled code and not the source.

The fixed class in that measurement is an ordinary three-byte exponent rather
than zeros, and that is not a detail. Zeros make it the exponent 1, which is
degenerate: nearly every step of the ladder is then multiplying by one, and
the test ends up comparing a trivial exponentiation with a normal one rather
than one secret with another.

## Using it

It needs Zig 0.17.0. The development shell and the Nix package take the
official release binary from
[zig-overlay](https://git.jcollie.dev/jeff/zig-overlay).

```console
$ zig fetch --save git+https://git.jcollie.dev/jeff/zig-std-crypto-ext.git
```

For Zig 0.16.0, use the `zig-0.16` branch, which holds the last of this
library to build with it:

```console
$ zig fetch --save git+https://git.jcollie.dev/jeff/zig-std-crypto-ext.git#zig-0.16
```

The `v0.1.1` tag is the same thing as a fixed point. Avoid `v0.1.0`: its `ff`
lacks the value barrier described under the carried patches, so RSA signing
there branches on the private exponent.

```zig
const des = @import("std_crypto_ext");

// DES-CBC, as SNMPv3 privacy uses it.
var ciphertext: [24]u8 = undefined;
des.modes.cbcEncrypt(
    des.Des.EncryptCtx, des.Des.initEnc(key), &ciphertext, plaintext, iv,
);

// And the same mode machinery over AES, because it is generic over the
// cipher rather than tied to this library's.
const aes = std.crypto.core.aes;
des.modes.cfbEncrypt(
    aes.AesEncryptCtx(aes.Aes128), aes.Aes128.initEnc(aes_key),
    &out, plaintext, aes_iv,
);
```

```zig
const rsa = @import("std_crypto_ext").rsa;
const Sha256 = std.crypto.hash.sha2.Sha256;

var der: [rsa.max_secret_key_der]u8 = undefined;
const sk = try rsa.SecretKey.fromPem(&der, pem_text);

var buf: [rsa.max_modulus_len]u8 = undefined;
const sig = try rsa.pkcs1v1_5.Signer(Sha256).sign(&buf, message, sk);
try rsa.pkcs1v1_5.Signer(Sha256).verify(sig, message, sk.publicKey());
```

```zig
const HashMLDSA = @import("std_crypto_ext").hash_mldsa.HashMLDSA65(std.crypto.hash.sha2.Sha512);

const kp: HashMLDSA.KeyPair = .generate(io);
const sig = try HashMLDSA.signWithContext(message, &kp.secret_key, null, "my protocol v1");
try HashMLDSA.verifyWithContext(sig, message, kp.public_key, "my protocol v1");
```

```zig
const keys = @import("std_crypto_ext").pq_keys.mldsa65;

// Read a key OpenSSL wrote, in whichever of the three forms it chose.
var der: [keys.max_private_key_der_length]u8 = undefined;
const private = try keys.privateKeyFromPem(&der, pem_text);
const sig = try private.key_pair.sign(message, null);

// A new key, written as its seed.
const fresh = keys.generate(io);
var out: [keys.private_key_pem_length]u8 = undefined;
var w: std.Io.Writer = .fixed(&out);
try keys.writePrivateKeyPem(&w, fresh.seed.?);
```

```zig
const Slh = @import("std_crypto_ext").slh_dsa.SLHDSA_SHA2_128s;

const kp: Slh.KeyPair = .generate(io);
const sig = try kp.signWithContext(message, null, "firmware v1");
try sig.verifyWithContext(message, kp.public_key, "firmware v1");

// The key as RFC 9909 PKCS#8 PEM.
var pem_out: [Slh.Keys.private_key_pem_length]u8 = undefined;
var pw: std.Io.Writer = .fixed(&pem_out);
try kp.secret_key.writePem(&pw);
```

```zig
const x509 = @import("std_crypto_ext").x509;

// Trust anchors of any kind, into std's own Bundle type.
var roots: x509.Bundle = .empty;
defer roots.deinit(gpa);
try x509.addCertsFromFilePath(&roots, gpa, io, .cwd(), "roots.pem", now_sec, 1 << 20);

// A leaf, perhaps ML-DSA-signed, issued by an intermediate the peer sent,
// which a trust anchor issued: each link, then the path as a whole.
const leaf = try x509.parse(leaf_der);
const intermediate = try x509.parse(intermediate_der);
try x509.verify(leaf, intermediate, now_sec);
const anchor = try x509.anchorFor(roots, intermediate, now_sec);
try x509.checkPath(&.{ leaf, intermediate, anchor });
try x509.verifyHostName(leaf, "example.com");
```

The contexts are shaped like `std.crypto.core.aes`'s so that they read the same
way as the cipher next door. That is a familiarity argument and not an
interoperability one: `std.crypto.modes.ctr` reaches into
`BlockCipher.block.parallel.optimal_parallel_blocks` to batch blocks, which only
AES defines, so it cannot take a cipher from here. The modes in this library
depend on nothing but `block_length` and `encrypt`/`decrypt`, which is what
makes them genuinely generic.

## Tests

```console
$ nix develop -c zig build test --summary all
$ nix develop -c zig build fuzz --fuzz          # Zig's fuzzer, until interrupted
$ nix develop -c zig build fuzz-run -- --seconds 60
$ nix develop -c zig build timing
$ nix develop -c zig build bench               # SLH-DSA, every parameter set
```

**Every vector was cross-checked against OpenSSL's legacy provider** [13], not
transcribed and trusted:

```console
$ openssl enc -provider legacy -provider default -des-ecb -nopad -K <key> -in pt.bin
```

That is not belt-and-braces. A DES that is self-consistent and *wrong* is easy
to write — index the S-boxes with the raw six input bits rather than the
published row and column and it still round-trips perfectly — and that is
precisely the bug that occurred here. A round-trip test proves almost nothing,
so the known-answer tests are the real ones: FIPS 46-3 [1], the NBS samples
[2], Rivest's sixteen-step cycle [3], NIST SP 800-67's Appendix B for Triple
DES [4], and NIST SP 800-38A F.3.13 for AES-128-CFB [5], with the DES-CFB and
two-key Triple DES answers taken from OpenSSL. One of the four NBS values was
wrong when first written, and OpenSSL is what settled which of us was. Rivest's
cycle is the one that earns its place: sixteen encryptions and decryptions
chained through each other, which he showed detects every single-fault error
in an implementation with one comparison at the end.

**The RSA vectors were made by OpenSSL too, and for the same reason.** PKCS#1
v1.5 is deterministic, so "byte for byte identical to what OpenSSL signed" is
a test that can actually be written — with PSS it could not be — and the suite
asserts exactly that for 1024- and 2048-bit keys under SHA-1 and SHA-256, in
both directions: OpenSSL's signatures verify here, and this library's
signatures are bit-identical to OpenSSL's. Alongside those are the tests that
a vector cannot reach: that flipping *any single bit* of a signature is
rejected, which is what catches a comparison that stops early or only compares
part of the buffer; that truncating the key DER at any offset is an error
rather than a key missing its tail; that a key too small, an exponent that
is even or 1, and a modulus too short for the hash are each refused rather
than used; and that a modulus *too large* is refused too, which matters more
than it sounds: `std.crypto.ff`'s field is sized in 63-bit limbs and so
quietly accepts up to 4158 bits, and a key in the gap above 4096 used to parse
and then index the 512-byte signature buffers past their end. A 4096-bit key,
the top of the range, is in the suite alongside the 1024- and 2048-bit ones,
because that is the size at which `fromPem` used to run out of the buffer
whose size it documents.

The fuzz targets are round-trip properties over the *modes*, where there is
real room to be wrong — an off-by-one on a final partial block, a chaining
value read after being overwritten by an in-place operation, a keystream that
wrongly depends on how much plaintext follows. They also assert the properties
no single vector can: that the parity bits never change the ciphertext, that
three equal keys make 3DES into DES, and that a weak key is an involution, for
every key and block rather than for one. The key parsers get targets of
their own, since a DER reader is the one thing here that reads bytes somebody
else wrote: the property is the weak one — return a key or an error, but stay
inside the buffer and terminate — seeded with a real key so that mutations
reach past the first tag. The verifier gets the strong one: every input is a
forgery, and every one has to be refused.

Beneath the key parsers, the DER reader and writer and the PEM armour that
every key format here shares get targets of their own, with stronger
properties than the parsers' because they make a stronger claim. The reader is
strict DER, so DER is canonical: every element it accepts on arbitrary bytes,
the writer writes back byte for byte, which is what a non-minimal length or
integer slipping through would break. The writer's output reads back as what
it was given, for any tag, length and integer. And PEM decodes its own
encoding of any bytes back to those bytes.

HashML-DSA is checked against NIST's ACVP vectors [28]: signatures generated
here match NIST's byte for byte, deterministic and hedged, over every approved
digest and every parameter set, and NIST's verdict on each signature in its
verification set is this library's. That is also the guard on the one thing
`hash_mldsa` takes on trust from `std` — that μ is squeezed from the `h` field
it replaces — since signing with the wrong prefix fails every one of them.
Its fuzz targets sign any message under any context and check that the
signature verifies, verifies the same from the digest, and fails as a pure
signature and under another context; and flip bytes in a real signature,
which must then be refused.

The key encodings are checked against every example key in RFC 9881 and RFC
9935 Appendix C. The seed, expanded and both forms of each must read as the
same key with the example public key; writing the seed key and its public key
back must reproduce the RFC's PEM byte for byte; and the deliberately
inconsistent keys of C.4 must be refused, apart from the one ML-DSA key the
section above says cannot be caught. Keys OpenSSL 3.5 generated in its default
form, which carries both seed and expanded key, must read with the public key
OpenSSL derived. The fuzz targets read arbitrary bytes as private and public
keys, DER and PEM: a private key that is read is written back from its seed
and read again as the same key, and a public key that is read is written back
as exactly the bytes it came from, which strict DER and a fixed shape make the
only correct answer.

SLH-DSA is checked against NIST's ACVP vectors [28] for all twelve parameter
sets: key generation, signature generation through the internal, pure and
pre-hash interfaces, deterministic and hedged, with HashSLH-DSA over all
twelve digests, and verification, including every kind of bad signature the
vectors have — modified R, FORS or hypertree, modified message, too short
and too long. Generated signatures are compared with the SHA-256 of NIST's,
which is a byte-for-byte comparison without checking in 50 KB of hex a test,
and each is then verified, which exercises the verifier on every parameter
set. That test binary is built ReleaseSafe whatever `-Doptimize` says, since
a Debug build signs the `s` sets too slowly for a test suite. RFC 9909's
example key is read and written back byte for byte, and signatures OpenSSL
3.5 made verify here. Its fuzz targets sign any message under any context,
pure and pre-hash, and check each verifies, streamed in two parts, and does
not verify as the other; and flip bytes in a real signature, which must be
refused.

The LMS verifier is checked against every test case in RFC 8554 Appendix F
and RFC 9858 Appendix A — two-level HSS over SHA-256, and single trees over
SHA-256/192, SHAKE256/192 and SHAKE256/256 at heights 5 and 20 — and NIST's
ACVP LMS verification vectors [28], valid and altered. Each RFC signature must
verify, streamed and whole, and must be refused with a bit flipped in its
message or anywhere in it, one byte short, one byte long, or claiming the
wrong number of levels. RFC 9802's example certificate is the end-to-end
check: its key is read from its SubjectPublicKeyInfo and written back byte
for byte, and its own HSS signature over its TBSCertificate verifies with
that key. Its fuzz targets give any bytes as a key and as a signature, which
must be taken apart without reading past them and refused, and change bytes
anywhere in RFC 8554's two-level signature, which must be refused.

P-521 is checked from the bottom up. The curve's constants were checked
against each other before use — the base point on the curve, the order times
it the identity — and k·G for chosen k, computed independently in Python, must
come out of every multiplication path; then SEC1 round trips, square roots,
inverses and scalar reduction. ECDSA over it is checked against all of
Project Wycheproof's P-521 SHA-512 vectors [41], DER and raw r‖s, 232 valid
and 310 invalid by every kind of malformation, each with Wycheproof's verdict;
against a signature OpenSSL made, whose DER `std` cannot read and which is
written back byte for byte; and, for P-256 and P-384, against `std`'s own
ECDSA, whose deterministic signatures the vendored copy must reproduce
exactly. Changing the curve's constant or the square root's exponent fails
them. Its fuzz targets read any bytes as a point and a DER signature — what
parses writes back as itself, and never verifies — and change bytes in a real
signature, which must be refused.

`x509` is checked against certificates OpenSSL 3.5 issued for it, by
`tests/vectors/x509/make.sh`: self-signed ML-DSA-44, -65 and -87 roots; ML-DSA
leaves under ML-DSA and under ECDSA CAs, and an ECDSA leaf under an ML-DSA CA;
classical RSA, ECDSA and Ed25519, whose parsed fields, verification and host
name results must match `std.crypto.Certificate`'s exactly; a tampered
signature and tampered signed bytes; an expired certificate; wildcard, IP
address and common-name host names; and two CAs, one classical and one
ML-DSA, that share a subject Name. Every truncation of every one of them must
be an error. The bundle tests load both kinds together, through enough
growth of the map to rehash it several times through `std`'s path and this
one, and check every certificate is found, in file order, with `std`'s own
`Bundle.verify` still working on the classical ones. `checkPath` is checked against OpenSSL's own verdicts on forty-eight paths
`tests/vectors/x509/path/make.sh` issues and asks `openssl verify` about:
issuers that are not CAs or may not sign certificates, at each depth and at
the root; path lengths at and past their limits; unknown critical extensions
on each certificate; and DNS, IPv4 and IPv6 name constraints, permitted and
excluded, on an intermediate and on the root, against subjectAltNames, an
intermediate's own names and a common name. Each failure must be for the
reason OpenSSL gives. Two paths it refuses where OpenSSL does not, and the
test says which and why: a wildcard that stands for an excluded name, and an
email constraint, which it cannot check. The fuzz target parses
any bytes, checks each as a path of its own, and loads any text as a PEM
bundle and checks every entry is found by its subject and parses again.

`merkle` is checked against draft-ietf-plants-merkle-tree-certs-09 Appendix C
[43]. Its accumulated vectors [44] hash every subtree, every inclusion proof
and every consistency proof of every tree up to 130 entries, and the covering
subtrees of every interval; a reference tree in `tests/merkle_reference.zig`,
written from the draft's recursive definitions, reproduces all four hashes,
and each of its proofs is then checked by the library and refused one byte
short, one hash short, one byte long, one hash long, and against a hash with
a bit flipped. The large-tree vectors from the draft's repository [45] reach
trees of nearly 2^64 entries. Two fuzz targets give it start, end, index and
tree size anywhere in `u64` with any proof, which must not panic or loop, and
alter bytes of real proofs, which must not verify.

`x509.mtc` is checked against the draft's demo implementation [45]: its log
entry encoding test, with and without log entry extensions, and the
certificates it writes from its example configuration, standalone and
landmark-relative, good and broken. Each of those is verified with the CA
alone and with the demo's example policy, translated into a trust store, and
must be accepted or refused exactly as the demo's own verifier did, refusals
for the reason expected. Its certificates come from `tools/mtc_fixtures.zig`, a
deterministic CA, issuance log and five witnesses, written from the draft as a
CA would read it and sharing nothing with the verifier but the Merkle hash
functions: `zig build mtc-fixtures` rewrites `tests/vectors/mtc/`, byte for
byte the same each time. `tests/mtc.zig` verifies them against stores that
require from none to all five witnesses, trust the landmark subtree or not, a
wrong hash for it, one that has stopped being trusted, and one for another
log, and with serial numbers revoked. It checks that each witness's algorithm
verifies alone; and that a certificate without the CA's own cosignature, or
with that cosignature damaged, is refused whatever the witnesses signed, as is
one whose cosignatures are out of order, whose proof has a byte left over,
is a hash short or has a bit flipped, whose serial number names another entry
or log, or that has expired. A cosigner the store has never heard of is
skipped. Two fuzz targets read any bytes as a proof, and change bytes of a real
certificate, which must then never verify.

`trust_anchor_id` is checked against draft-ietf-tls-trust-anchor-ids-08 [46]:
every case of its Appendix B, IDs and patterns that are not well formed, and
the patterns of its Section 7.3 example, in text and in binary. The fuzz
target hands any two byte strings to the matching procedure, and checks that
whatever is accepted as an ID or a pattern prints as text that reads back to
the same bytes, and that an ID's own text, read as a pattern, contains it.

The XChaCha20 box gets a target of its own, and two of its three properties are
things no vector can say. Its construction has a seam in the middle — the first
32 bytes of the message ride in the block that also carries the Poly1305 key, and
everything after them comes from block 1 — so the lengths either side of 32 are
where an off-by-one would live, and a fuzzer walks all of them. And the subkey
derivation is checked *differentially against `std`'s own copy of the function it
will not export*: `XChaCha20Poly1305` derives its subkey with the private
`hchacha20` inside `ChaChaImpl`, so if this library's `hChaCha20` and that one
ever disagree by an index or a byte order, two ciphertexts computed from
arbitrary input stop matching. The same target asserts the trap in the other
direction, that the box and that AEAD never agree on anything.

`zig build timing` measures the constant-time claim instead of trusting it.
It is the test from dudect [12]: DES, Triple DES, AES-192, the key helpers,
and DES-CBC and AES-192-CFB over a few blocks are each timed on a fixed input
and on random ones, hundreds of thousands of times in a random order, and
Welch's t-test asks whether the two timing distributions can be told apart. A |t| above 10 is a leak, and at these sample counts that is a
difference of about one cycle held consistently. A function whose running time
*is* its input runs first, and the run fails if that control is not detected,
so that a clean result means something. It reads the machine it runs on and
the compiler that built it, which is exactly what the claim depends on and
exactly what a disassembly read once cannot keep checking. Before the S-boxes
were rewritten it reported the table lookup as a leak at |t| of 20; it now
reports every function within a few units of zero.

## The API documentation

```console
$ nix develop -c zig build docs         # into zig-out/docs
$ nix develop -c zig build docs-serve   # http://127.0.0.1:8000
```

## References cited

1. National Institute of Standards and Technology, *Data Encryption Standard
   (DES)*, FIPS PUB 46-3, 25 October 1999; withdrawn 19 May 2005.
   <https://csrc.nist.gov/pubs/fips/46-3/final>. The tables, and the first
   known answer.
2. Jason Gait, *Validating the Correctness of Hardware Implementations of the
   NBS Data Encryption Standard*, NBS Special Publication 500-20, National
   Bureau of Standards, 1977, revised 1980.
   <https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nbsspecialpublication500-20e1980.pdf>.
   The NBS sample vectors.
3. Ronald L. Rivest, *Testing Implementations of DES*, 23 February 1985.
   <https://people.csail.mit.edu/rivest/pubs/Riv85.txt>. The sixteen-step
   cycle from `9474B8E8C73BCA7D` to `1B1A2DDB4C642438`.
4. Elaine Barker and Nicky Mouha, *Recommendation for the Triple Data
   Encryption Algorithm (TDEA) Block Cipher*, NIST Special Publication 800-67
   Revision 2, November 2017. <https://doi.org/10.6028/NIST.SP.800-67r2>.
   Appendix B, the Triple DES known answer.
5. Morris Dworkin, *Recommendation for Block Cipher Modes of Operation:
   Methods and Techniques*, NIST Special Publication 800-38A, December 2001.
   <https://doi.org/10.6028/NIST.SP.800-38A>. CBC, CFB and ECB as specified,
   and the AES-128-CFB128 vector in F.3.13.
6. Uri Blumenthal and Bert Wijnen, *User-based Security Model (USM) for
   version 3 of the Simple Network Management Protocol (SNMPv3)*, RFC 3414,
   December 2002. <https://www.rfc-editor.org/rfc/rfc3414>.
7. Uri Blumenthal, Fabio Maino and Keith McCloghrie, *The Advanced Encryption
   Standard (AES) Cipher Algorithm in the SNMP User-based Security Model*,
   RFC 3826, June 2004. <https://www.rfc-editor.org/rfc/rfc3826>.
8. Electronic Frontier Foundation, *Cracking DES: Secrets of Encryption
   Research, Wiretap Politics & Chip Design*, O'Reilly, May 1998,
   ISBN 1-56592-520-3. The machine that made 56 bits a matter of days.
9. Paul C. van Oorschot and Michael J. Wiener, "A Known-Plaintext Attack on
   Two-Key Triple Encryption", *Advances in Cryptology — EUROCRYPT '90*,
   Lecture Notes in Computer Science 473, pp. 318–325, 1991.
   <https://doi.org/10.1007/3-540-46877-3_29>.
10. Karthikeyan Bhargavan and Gaëtan Leurent, "On the Practical (In-)Security
    of 64-bit Block Ciphers", *Proceedings of the 2016 ACM SIGSAC Conference
    on Computer and Communications Security*, pp. 456–467, October 2016.
    <https://doi.org/10.1145/2976749.2978423>. The birthday bound, known as
    Sweet32.
11. Yukiyasu Tsunoo, Teruo Saito, Tomoyasu Suzaki, Maki Shigeri and Hiroshi
    Miyauchi, "Cryptanalysis of DES Implemented on Computers with Cache",
    *Cryptographic Hardware and Embedded Systems — CHES 2003*, Lecture Notes
    in Computer Science 2779, pp. 62–76, 2003.
    <https://doi.org/10.1007/978-3-540-45238-6_6>. Key recovery from the
    S-box lookups' cache behaviour, which is what the constant-time S-boxes
    are for.
12. Oscar Reparaz, Josep Balasch and Ingrid Verbauwhede, "Dude, is my code
    constant time?", *Design, Automation & Test in Europe (DATE) 2017*; IACR
    Cryptology ePrint Archive, Report 2016/1123.
    <https://eprint.iacr.org/2016/1123>. The test that `zig build timing`
    runs.
13. The OpenSSL Project, *OpenSSL* 3.6.3, `openssl enc` with the legacy
    provider. <https://www.openssl.org/>. The independent implementation
    every vector was checked against.
14. Scott Arciszewski, *XChaCha: eXtended-nonce ChaCha and
    AEAD_XChaCha20_Poly1305*, Internet-Draft draft-irtf-cfrg-xchacha-03,
    10 January 2020.
    <https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03>. §2.2
    defines HChaCha20 and §2.2.1 is the vector `hchacha20.zig` is pinned by;
    §2.3 is the subkey-and-nonce split the differential test against `std`'s
    own copy relies on.
15. Yoav Nir and Adam Langley, *ChaCha20 and Poly1305 for IETF Protocols*,
    RFC 8439, June 2018. <https://www.rfc-editor.org/rfc/rfc8439>. The AEAD
    that `XChaCha20SecretBox` is **not**, and §2.3 the ChaCha20 quarter-round
    and constants `hchacha20.zig` is written from.
16. Frank Denis, *DNSCrypt*, Internet-Draft
    draft-denis-dprive-dnscrypt, work in progress.
    <https://dnscrypt.github.io/dnscrypt-protocol/>. Its Appendix 1 names the
    `XChaCha20_DJB-Poly1305` construction and says in as many words that it is
    the NaCl secretbox layout rather than RFC 8439's AEAD, which is why this
    library holds it.
17. Frank Denis and contributors, *libsodium* 1.0.22.
    <https://doc.libsodium.org/>. `crypto_secretbox_xchacha20poly1305_easy`
    and `crypto_box_curve25519xchacha20poly1305_beforenm`, called through
    `ctypes`, produced every number in `xchacha20_secretbox.zig`'s tests.
18. Michel Abdalla, Björn Haase and Julia Hesse, *CPace, a balanced
    composable PAKE*, Internet-Draft draft-irtf-cfrg-cpace-21, IRTF, April
    2026, work in progress.
    <https://datatracker.ietf.org/doc/draft-irtf-cfrg-cpace/>. The protocol,
    the X25519 suite and its key confirmation; its `testvectors.json` and
    `testvectors.md`, from <https://github.com/cfrg/draft-irtf-cfrg-cpace>,
    are what `tests/cpace.zig` checks against.
19. Adam Langley, Mike Hamburg and Sean Turner, *Elliptic Curves for
    Security*, RFC 7748, January 2016.
    <https://www.rfc-editor.org/info/rfc7748>. X25519, and the clearing of
    bit 255 that the draft's non-canonical points test.
20. Artur Pragacz, *cpace* 0.1.0, a Python implementation of CPace.
    <https://github.com/arturpragacz/cpace-py>. The confirmation tags for
    the draft's inputs, which the draft does not give, came from it.

21. Robert Morris and Ken Thompson, "Password Security: A Case History",
    *Communications of the ACM* 22(11), pp. 594–597, November 1979.
    <https://doi.org/10.1145/359168.359172>. The salted DES of `crypt(3)`,
    and why the salt perturbs E rather than being mixed into the key. The
    vectors are from passlib 1.9.3's pure-Python `des_encrypt_int_block`.
22. Ronald L. Rivest, *The MD4 Message-Digest Algorithm*, RFC 1320, April
    1992. <https://www.rfc-editor.org/info/rfc1320>. The algorithm and the
    A.5 test suite; the other MD4 answers came from OpenSSL [13].
23. Alex Biryukov, Daniel Dinu, Dmitry Khovratovich and Simon Josefsson,
    *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work
    Applications*, RFC 9106, September 2021.
    <https://www.rfc-editor.org/info/rfc9106>. Version 1.3.
24. Alex Biryukov, Daniel Dinu and Dmitry Khovratovich, *Argon2 reference
    implementation*, through argon2-cffi 25.1.0.
    <https://github.com/P-H-C/phc-winner-argon2>. Both versions; every
    Argon2 vector in `argon2.zig` came from it.
25. MartinMolnar, *std.crypto.ff: powWithEncodedExponent branches on the
    secret exponent (constant-time select/eql compiled to jumps)*, Zig issue
    #37023, 30 September 2026.
    <https://codeberg.org/ziglang/zig/issues/37023>. Found with valgrind's
    memcheck, the exponent marked undefined; the same method confirmed it here.
26. Frank Denis, *crypto.ff: hide constant-time selection masks from
    optimizer*, Zig pull request #37025, 30 September 2026.
    <https://codeberg.org/ziglang/zig/pulls/37025>. The value barrier
    `src/ff.zig` carries.
27. National Institute of Standards and Technology, *Module-Lattice-Based
    Digital Signature Standard*, FIPS 204, 13 August 2024.
    <https://doi.org/10.6028/NIST.FIPS.204>. Section 5.4 and Algorithms 4 and
    5 define HashML-DSA, and Table 1 the digests it may use.
28. National Institute of Standards and Technology, *Automated Cryptographic
    Validation Protocol server*, commit `c719d09b`.
    <https://github.com/usnistgov/ACVP-Server>. The ML-DSA signature
    generation and verification vectors in `tests/vectors/acvp/`, a subset
    whose selection `tests/vectors/acvp/README.md` describes.
29. National Institute of Standards and Technology, *Module-Lattice-Based
    Key-Encapsulation Mechanism Standard*, FIPS 203, 13 August 2024.
    <https://doi.org/10.6028/NIST.FIPS.203>. The seed `d ‖ z` and the
    layout of the decapsulation key, whose embedded encapsulation key and
    its hash `pq_keys` checks.
30. Jake Massimo, Panos Kampanakis, Sean Turner and Bas Westerbaan,
    *Internet X.509 Public Key Infrastructure -- Algorithm Identifiers for the
    Module-Lattice-Based Digital Signature Algorithm (ML-DSA)*, RFC 9881,
    October 2025. <https://www.rfc-editor.org/info/rfc9881>. The OIDs, the
    private key CHOICE, and the example keys in Appendix C.
31. Sean Turner, Panos Kampanakis, Jake Massimo and Bas Westerbaan,
    *Internet X.509 Public Key Infrastructure - Algorithm Identifiers for the
    Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM)*, RFC 9935,
    March 2026. <https://www.rfc-editor.org/info/rfc9935>. Likewise for
    ML-KEM.
32. National Institute of Standards and Technology, *Stateless Hash-Based
    Digital Signature Standard*, FIPS 205, 13 August 2024.
    <https://doi.org/10.6028/NIST.FIPS.205>. Algorithms 1 to 23, from which
    `slh_dsa.zig` is written, and Table 2's parameter sets.
33. Kaveh Bashiri, Scott Fluhrer, Stefan-Lukas Gazdag, Daniel Van Geest and
    Stavros Kousidis, *Internet X.509 Public Key Infrastructure -- Algorithm
    Identifiers for the Stateless Hash-Based Digital Signature Algorithm
    (SLH-DSA)*, RFC 9909, December 2025.
    <https://www.rfc-editor.org/info/rfc9909>. The OIDs, the key encodings,
    and the example key in Appendix C.
34. David McGrew, Michael Curcio and Scott Fluhrer, *Leighton-Micali
    Hash-Based Signatures*, RFC 8554, April 2019.
    <https://www.rfc-editor.org/info/rfc8554>. LM-OTS, LMS and HSS, the
    algorithms `lms.zig` verifies by, and the test cases in Appendix F.
35. David A. Cooper, Daniel C. Apon, Quynh H. Dang, Michael S. Davidson,
    Morris J. Dworkin and Carl A. Miller, *Recommendation for Stateful
    Hash-Based Signature Schemes*, NIST Special Publication 800-208, October
    2020. <https://doi.org/10.6028/NIST.SP.800-208>. The parameter sets
    beyond RFC 8554's, and the requirement that signing happen in hardware.
36. Scott Fluhrer and Quynh Dang, *Additional Parameter Sets for HSS/LMS
    Hash-Based Signatures*, RFC 9858, October 2025.
    <https://www.rfc-editor.org/info/rfc9858>. SP 800-208's SHA-256/192,
    SHAKE256/256 and SHAKE256/192 parameter sets as IETF type codes, and the
    test cases in Appendix A.
37. Daniel Van Geest, Kaveh Bashiri, Scott Fluhrer, Stefan-Lukas Gazdag and
    Stavros Kousidis, *Use of the HSS and XMSS Hash-Based Signature
    Algorithms in Internet X.509 Public Key Infrastructure*, RFC 9802, June
    2025. <https://www.rfc-editor.org/info/rfc9802>. The OID, the
    SubjectPublicKeyInfo, and the self-signed HSS certificate in Appendix C.
38. David Cooper, Stefan Santesson, Stephen Farrell, Sharon Boeyen, Russell
    Housley and Tim Polk, *Internet X.509 Public Key Infrastructure
    Certificate and Certificate Revocation List (CRL) Profile*, RFC 5280, May
    2008. <https://www.rfc-editor.org/info/rfc5280>. The certificate
    structure `x509` parses, and section 4.1.1.2's requirement that the two
    signature algorithms agree.
39. Lily Chen, Dustin Moody, Karen Randall, Andrew Regenscheid and Angela
    Robinson, *Recommendations for Discrete Logarithm-Based Cryptography:
    Elliptic Curve Domain Parameters*, NIST Special Publication 800-186,
    February 2023.
    <https://doi.org/10.6028/NIST.SP.800-186>. P-521's parameters; and
    FIPS 186-5, *Digital Signature Standard*, February 2023,
    <https://doi.org/10.6028/NIST.FIPS.186-5>, for ECDSA over it.
40. Andres Erbsen, Jade Philipoom, Jason Gross, Robert Sloan and Adam
    Chlipala, "Simple High-Level Code For Cryptographic Arithmetic — With
    Proofs, Without Compromises", *2019 IEEE Symposium on Security and
    Privacy*, pp. 1202–1219. <https://doi.org/10.1109/SP.2019.00005>.
    fiat-crypto, whose v0.1.6 release generated `src/p521/p521_64.zig` and
    `p521_scalar_64.zig`: <https://github.com/mit-plv/fiat-crypto>.
41. Project Wycheproof, <https://github.com/C2SP/wycheproof>, commit
    `c0cfeee0`. The P-521 ECDSA vectors in `tests/vectors/wycheproof/`.
42. Ben Laurie, Eran Messeri and Rob Stradling, *Certificate Transparency
    Version 2.0*, RFC 9162, December 2021.
    <https://www.rfc-editor.org/info/rfc9162>. Section 2.1's Merkle tree
    hash and its inclusion and consistency proofs.
43. David Benjamin, Devon O'Brien, Bas Westerbaan, Luke Valenta and Filippo
    Valsorda, *Merkle Tree Certificates*,
    draft-ietf-plants-merkle-tree-certs-09, 2 December 2026.
    <https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09>.
    Section 4's subtrees and their proofs, and the test vectors of
    Appendix C.
44. Filippo Valsorda, "Accumulated Test Vectors", October 2024.
    <https://words.filippo.io/accumulated/>. The technique behind the
    draft's Appendix C.1.
45. IETF PLANTS Working Group, *Large Inclusion Proof Test Vectors* and
    *Large Consistency Proof Test Vectors*, in
    <https://github.com/ietf-plants-wg/merkle-tree-certs>, commit
    `e41014c9`. The files in `tests/vectors/plants/`; and the demo
    implementation, whose log entry encoding test, `demo/encode_test.go`,
    `src/x509_mtc.zig` reproduces, and whose certificates are in
    `tests/vectors/plants/demo/`.
46. Bob Beck, David Benjamin, Devon O'Brien and Kyle Nekritz, *TLS Trust
    Anchor Identifiers*, draft-ietf-tls-trust-anchor-ids-08, 2 December
    2026. <https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08>.
    The trust anchor IDs and patterns of Sections 4 and 5.3.1, and the
    examples of Appendix B and Section 7.3.
47. David Benjamin, *Unsigned X.509 Certificates*, RFC 9925, February
    2026. <https://www.rfc-editor.org/info/rfc9925>. The unsigned CA
    certificate of a Merkle tree certificate authority.

## Licence

MIT. See `LICENSES/MIT.txt`.
