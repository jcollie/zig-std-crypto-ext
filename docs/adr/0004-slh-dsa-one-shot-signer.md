<!--
SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
SPDX-License-Identifier: MIT
-->

# Pure SLH-DSA signs a slice, not a stream

This library shapes its signature APIs like `std.crypto.sign.mldsa`, with a
streaming `Signer` and `Verifier`. **Pure** SLH-DSA cannot have the streaming
`Signer`: FIPS 205 derives the randomizer from the message
(`R = PRF_msg(SK.prf, opt_rand, M)`) and then hashes the message again under
it, so signing reads the message twice and a streaming signer would only be a
hidden buffer of the whole message. It therefore signs a `[]const u8` in one
call, and keeps a streaming `Verifier`, since there `R` comes from the
signature. A caller with a message too large to hold uses HashSLH-DSA, which
streams on both sides.
