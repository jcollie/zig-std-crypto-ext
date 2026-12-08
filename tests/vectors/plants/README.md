<!--
SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
SPDX-License-Identifier: MIT
-->

# Merkle tree certificate test vectors

The large-tree inclusion and consistency proofs that
draft-ietf-plants-merkle-tree-certs-09 Appendix C.2.2 and C.2.3 point to,
from the PLANTS working group's repository for the draft,
<https://github.com/ietf-plants-wg/merkle-tree-certs>, at commit
`e41014c939a513f7a961d5f2336dea259951cb5d`, unchanged:

```console
$ c=e41014c939a513f7a961d5f2336dea259951cb5d
$ for f in large_inclusion_proofs.json large_consistency_proofs.json; do
>   curl -sfLO https://raw.githubusercontent.com/ietf-plants-wg/merkle-tree-certs/$c/demo/$f
> done
```

Numbers are decimal strings, so that a `u64` survives JSON; hashes and
proofs are base64, a proof being its hashes back to back. The same vectors
are in `.txt` form beside them in that repository.

The accumulated vectors of Appendix C.1 are four hashes in the draft's text
and are written into `tests/merkle.zig` directly.
