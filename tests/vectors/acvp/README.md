<!--
SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
SPDX-License-Identifier: MIT
-->

# ACVP test vectors

Test vectors from the National Institute of Standards and Technology's
Automated Cryptographic Validation Protocol server,
<https://github.com/usnistgov/ACVP-Server>, at commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`. They are NIST-developed software,
under the notice in `LICENSES/NIST-Software.txt`.

They are a subset, and reshaped. As that notice asks, here is what was changed
and when.

## `ml-dsa-prehash-siggen.json`, `ml-dsa-prehash-sigver.json`

Changed on 2026-12-05 from `gen-val/json-files/ML-DSA-sigGen-FIPS204/internalProjection.json`
and `gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json`.

- Only the HashML-DSA groups (`"preHash": "preHash"`) are kept. Pure ML-DSA is
  `std.crypto.sign.mldsa`'s to test.
- Each test is flattened into one object carrying its group's `parameterSet`
  and `tgId` (as `group`), and the fields a test reads.
- **Signature generation:** for each pre-hash digest, the deterministic test
  with the shortest message; for each parameter set, the same; and for each
  parameter set, the hedged test (with `rnd`) with the shortest message. 15
  tests, covering every digest and every parameter set.
- **Signature verification:** for each parameter set and each kind of test
  (valid; modified message; modified commitment, hint or `z`), the test with
  the shortest message. 15 tests.

They are reproduced from the full files by:

```console
$ jq -c '[.testGroups[] | select(.preHash=="preHash") | . as $g | .tests[]
    | {group: $g.tgId, parameterSet: $g.parameterSet, deterministic: $g.deterministic,
       tcId, hashAlg, pk, sk, context, message, rnd: (.rnd // null), signature}]
  | ((map(select(.deterministic)) | group_by(.hashAlg) | map(min_by(.message | length)))
   + (map(select(.deterministic)) | group_by(.parameterSet) | map(min_by(.message | length)))
   + (map(select(.deterministic | not)) | group_by(.parameterSet) | map(min_by(.message | length))))
  | unique_by(.group * 1000 + .tcId) | map(del(.deterministic))' \
  ML-DSA-sigGen-FIPS204/internalProjection.json > ml-dsa-prehash-siggen.json
$ jq -c '[.testGroups[] | select(.preHash=="preHash") | . as $g | .tests[]
    | {group: $g.tgId, parameterSet: $g.parameterSet, tcId, hashAlg, pk, context,
       message, signature, testPassed, reason}]
  | group_by(.parameterSet + .reason) | map(min_by(.message | length))' \
  ML-DSA-sigVer-FIPS204/internalProjection.json > ml-dsa-prehash-sigver.json
```

## `slh-dsa-keygen.json`, `slh-dsa-siggen.json`, `slh-dsa-sigver.json`

Changed on 2026-12-05 from `gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json`,
`SLH-DSA-sigGen-FIPS205/internalProjection.json` and
`SLH-DSA-sigVer-FIPS205/internalProjection.json`.

- **Key generation:** the first test of each of the twelve groups, one per
  parameter set.
- **Signature generation:** for each parameter set, the deterministic test of
  the internal interface with the shortest message; for each `f` parameter
  set, the hedged pure test with the shortest message; and for each of the
  twelve pre-hash digests, the `f`-set pre-hash test with the shortest
  message. 30 tests. **The signature is replaced by its SHA-256**
  (`signatureSha256`, with its length as `signatureLength`): a signature is
  up to 49,856 bytes, and matching the digest is matching it byte for byte.
- **Signature verification:** for each kind of test (valid; modified message;
  modified R, FORS or hypertree; too short; too long) and each hash family,
  the test with the shortest signature and then the shortest message. 14
  tests, with the signatures kept whole.

```console
$ jq -c '[.testGroups[] | .parameterSet as $p | .tests[0]
    | {parameterSet: $p, tcId, skSeed, skPrf, pkSeed, sk, pk}]' \
  SLH-DSA-keyGen-FIPS205/internalProjection.json > slh-dsa-keygen.json
$ jq -c '[.testGroups[] | . as $g | .tests[]
    | {group: $g.tgId, parameterSet: $g.parameterSet, interface: $g.signatureInterface,
       preHash: $g.preHash, deterministic: $g.deterministic, tcId, hashAlg, sk, message,
       context: (.context // ""), rnd: (.additionalRandomness // null),
       signatureLength: (.signature | length / 2), signature}]
  | ((map(select(.interface == "internal" and .deterministic)) | group_by(.parameterSet)
        | map(min_by(.message | length)))
   + (map(select(.interface == "external" and .preHash == "pure" and (.deterministic | not)
        and (.parameterSet | endswith("f")))) | group_by(.parameterSet) | map(min_by(.message | length)))
   + (map(select(.preHash == "preHash" and (.parameterSet | endswith("f"))))
        | group_by(.hashAlg) | map(min_by(.message | length))))
  | map(del(.deterministic))' SLH-DSA-sigGen-FIPS205/internalProjection.json \
  | python3 -c 'import hashlib, json, sys
v = json.load(sys.stdin)
for t in v:
    t["signatureSha256"] = hashlib.sha256(bytes.fromhex(t.pop("signature"))).hexdigest()
json.dump(v, sys.stdout, separators=(",", ":"))' > slh-dsa-siggen.json
$ jq -c '[.testGroups[] | . as $g | .tests[]
    | {group: $g.tgId, parameterSet: $g.parameterSet, interface: $g.signatureInterface,
       preHash: $g.preHash, tcId, hashAlg, pk, message, context: (.context // ""),
       signature, testPassed, reason}]
  | group_by(.reason + (.parameterSet | split("-")[2]))
  | map(min_by((.signature | length) * 1000000 + (.message | length)))' \
  SLH-DSA-sigVer-FIPS205/internalProjection.json > slh-dsa-sigver.json
```

## `lms-sigver.json`

Changed on 2026-12-05 from `gen-val/json-files/LMS-sigVer-1.0/internalProjection.json`
and `LMS-sigVer-SP800-208/internalProjection.json`: every test of both, each
flattened into one object carrying its group's modes and public key, and the
file's `revision` as `source`.

```console
$ jq -c -s '[.[] as $f | $f.testGroups[] | . as $g | .tests[]
    | {source: ($f.revision // ""), group: $g.tgId, lmsMode: $g.lmsMode, lmOtsMode: $g.lmOtsMode,
       publicKey: $g.publicKey, tcId, message, signature, testPassed, reason}]' \
  LMS-sigVer-1.0/internalProjection.json LMS-sigVer-SP800-208/internalProjection.json > lms-sigver.json
```
