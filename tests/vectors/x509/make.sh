#!/usr/bin/env bash
# SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
# SPDX-License-Identifier: MIT
#
# Regenerates the certificates tests/x509.zig checks, with OpenSSL 3.5 or
# later (the first with ML-DSA). Valid until 2126 so they do not expire under
# the tests, which exercises GeneralizedTime, except expired.pem, whose
# validity ended in 2001. The keys are left beside them, so that a
# certificate can be reissued without changing its issuer, and are not
# committed: rerunning without them makes a new set, which the tests accept
# just as well.
set -euo pipefail
cd "$(dirname "$0")"

nb=20260101000000Z
na=21260101000000Z

key() { # name algorithm [pkeyopt]
    [ -f "$1.key" ] || openssl genpkey -algorithm "$2" ${3:+-pkeyopt "$3"} -out "$1.key"
}

root() { # name subject [digest]
    openssl req -new -x509 -key "$1.key" -subj "$2" ${3:+-"$3"} \
        -not_before $nb -not_after $na -set_serial 1 \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign \
        -out "$1.pem"
}

leaf() { # name key subject issuer san [digest] [not_before not_after]
    openssl req -new -key "$2.key" -subj "$3" -out "$1.csr"
    openssl x509 -req -in "$1.csr" -CA "$4.pem" -CAkey "$4.key" ${6:+-"$6"} \
        -not_before "${7:-$nb}" -not_after "${8:-$na}" -set_serial 2 \
        -extfile <(printf 'subjectAltName=%s\nbasicConstraints=critical,CA:FALSE\n' "$5") \
        -out "$1.pem"
    rm "$1.csr"
}

key mldsa44-root ML-DSA-44
key mldsa65-root ML-DSA-65
key mldsa87-root ML-DSA-87
key mldsa44-leaf ML-DSA-44
key p256-ca EC ec_paramgen_curve:P-256
key p256-leaf EC ec_paramgen_curve:P-256
key p384-ca EC ec_paramgen_curve:P-384
key p384-leaf EC ec_paramgen_curve:P-384
key rsa-ca RSA rsa_keygen_bits:2048
key rsa-leaf RSA rsa_keygen_bits:2048
key ed25519-root ED25519
key mldsa65-leaf ML-DSA-65
key shared-p256 EC ec_paramgen_curve:P-256
key shared-mldsa44 ML-DSA-44
key p521-ca EC ec_paramgen_curve:P-521
key p521-leaf EC ec_paramgen_curve:P-521

root mldsa44-root "/CN=ML-DSA-44 Root"
root mldsa65-root "/CN=ML-DSA-65 Root"
root mldsa87-root "/CN=ML-DSA-87 Root"
root p256-ca "/CN=P-256 CA" sha256
root p384-ca "/CN=P-384 CA" sha384
root p521-ca "/CN=P-521 CA" sha512
root rsa-ca "/CN=RSA CA" sha256
root ed25519-root "/CN=Ed25519 Root"
# Two CAs with one subject Name, a classical and an ML-DSA one.
root shared-p256 "/CN=Shared CA" sha256
root shared-mldsa44 "/CN=Shared CA"

# ML-DSA CA -> ML-DSA leaf, with a wildcard and an IP address.
leaf mldsa-by-mldsa mldsa44-leaf "/CN=mldsa.example" mldsa65-root "DNS:mldsa.example,DNS:*.wild.example,IP:192.0.2.7"
# ECDSA CA -> ML-DSA leaf.
leaf mldsa-by-p256 mldsa44-leaf "/CN=mixed.example" p256-ca "DNS:mixed.example" sha256
# ML-DSA CA -> ECDSA leaf.
leaf p256-by-mldsa p256-leaf "/CN=ecdsa.example" mldsa87-root "DNS:ecdsa.example"
# Classical chains, for parity with std.
leaf rsa-by-rsa rsa-leaf "/CN=rsa.example" rsa-ca "DNS:rsa.example" sha256
leaf p384-by-p384 p384-leaf "/CN=p384.example" p384-ca "DNS:p384.example" sha384
# P-521, which std cannot verify: a CA and a leaf, and an ML-DSA leaf under it.
leaf p521-by-p521 p521-leaf "/CN=p521.example" p521-ca "DNS:p521.example" sha512
leaf mldsa-by-p521 mldsa44-leaf "/CN=mldsa521.example" p521-ca "DNS:mldsa521.example" sha512
# Expired.
leaf expired mldsa65-leaf "/CN=expired.example" mldsa44-root "DNS:expired.example" "" 20000101000000Z 20010101000000Z
# One leaf from each of the two CAs that share a subject Name.
leaf by-shared-p256 p256-leaf "/CN=shared1.example" shared-p256 "DNS:shared1.example" sha256
leaf by-shared-mldsa44 p256-leaf "/CN=shared2.example" shared-mldsa44 "DNS:shared2.example"
# No subjectAltName: the common name is what host names are checked against.
openssl req -new -key mldsa65-leaf.key -subj "/CN=cn-only.example" -out cn-only.csr
openssl x509 -req -in cn-only.csr -CA mldsa44-root.pem -CAkey mldsa44-root.key \
    -not_before $nb -not_after $na -set_serial 3 -out cn-only.pem
rm cn-only.csr
