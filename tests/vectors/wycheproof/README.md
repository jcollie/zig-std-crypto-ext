<!--
SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
SPDX-License-Identifier: MIT
-->

# Wycheproof test vectors

From Project Wycheproof, <https://github.com/C2SP/wycheproof>, at commit
`c0cfeee0654850a5f407628a00381e6e685227cd`, under the Apache License 2.0.

Each file is the `testvectors_v1` file of the same name, flattened into one
object a test, carrying its group's uncompressed public key as `key`:

```console
$ jq -c '[.testGroups[] | .publicKey.uncompressed as $pk | .tests[]
    | {tcId, comment, flags, key: $pk, msg, sig, result}]' \
  testvectors_v1/ecdsa_secp521r1_sha512_test.json > ecdsa_secp521r1_sha512_test.json
```

and likewise for `ecdsa_secp521r1_sha512_p1363_test.json`.
