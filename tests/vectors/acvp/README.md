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
