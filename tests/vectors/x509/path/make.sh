#!/usr/bin/env bash
# SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>
# SPDX-License-Identifier: MIT
#
# Regenerates the paths tests/x509.zig holds `x509.checkPath` to, and
# OpenSSL's verdict on each, in cases.zig. Each case is one PEM file: the end
# entity, the intermediates from the one that issued it upward, and the root
# last. OpenSSL is asked about it with `openssl verify`, the root as the only
# trusted certificate and the intermediates as untrusted ones, at the time
# the tests check at.
#
# The keys are left beside the certificates and are not committed, as in
# ../make.sh: rerunning without them makes a new set, which the tests take
# just as well.
set -euo pipefail
cd "$(dirname "$0")"

nb=20260101000000Z
na=21260101000000Z
# 2027-01-01T00:00:00Z, tests/x509.zig's `now`.
at=1798761600

for k in root ca1 ca2 leaf; do
    [ -f "$k.key" ] || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$k.key"
done

serial=1
issue() { # out subject key issuer-pem|self issuer-key extensions
    openssl req -new -key "$3.key" -subj "$2" -out tmp.csr
    printf '%b\n' "$6" >tmp.ext
    if [ "$4" = self ]; then
        set -- "$1" "$2" "$3" "$4" "$5" "$6" -key "$3.key"
    else
        set -- "$1" "$2" "$3" "$4" "$5" "$6" -CA "$4" -CAkey "$5.key"
    fi
    openssl x509 -req -in tmp.csr "${@:7}" -extfile tmp.ext \
        -not_before $nb -not_after $na -set_serial $serial -out "$1" 2>/dev/null
    serial=$((serial + 1))
}

ca='basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign'
ee='basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature'
www='subjectAltName=DNS:www.example.com'
# A CA with a pathLenConstraint of $1.
pl() { printf 'basicConstraints=critical,CA:TRUE,pathlen:%s\\nkeyUsage=critical,keyCertSign,cRLSign' "$1"; }

cases=()
# path name root-extensions [intermediate-extensions...] leaf-extensions
# The intermediates are listed from the root down. The leaf's subject is
# $leaf_cn, which is not a host name unless a case says so, so that OpenSSL
# does not take it for one.
leaf_cn="Test Leaf"
path() {
    local name=$1 exts=("${@:2}") n=$(($# - 1))
    local issuer=self issuer_key=root keys=(ca1 ca2) files=()
    issue tmp-0.pem "/CN=$name Root" root self root "${exts[0]}"
    files=(tmp-0.pem)
    issuer=tmp-0.pem
    for ((i = 1; i < n - 1; i++)); do
        issue "tmp-$i.pem" "/CN=$name CA $i" "${keys[i - 1]}" "$issuer" "$issuer_key" "${exts[i]}"
        files=("tmp-$i.pem" "${files[@]}")
        issuer=tmp-$i.pem
        issuer_key=${keys[i - 1]}
    done
    issue tmp-leaf.pem "/CN=$leaf_cn" leaf "$issuer" "$issuer_key" "${exts[n - 1]}"
    cat tmp-leaf.pem "${files[@]}" >"$name.pem"

    local untrusted=()
    if ((n > 2)); then
        cat "${files[@]:0:n-2}" >tmp-untrusted.pem
        untrusted=(-untrusted tmp-untrusted.pem)
    fi
    local out
    if out=$(openssl verify -attime $at -CAfile tmp-0.pem "${untrusted[@]}" tmp-leaf.pem 2>&1); then
        cases+=("    .{ .name = \"$name\", .openssl = null },")
    else
        out=$(printf '%s\n' "$out" | sed -n 's/^error [0-9]* at [0-9]* depth lookup: //p' | head -1)
        cases+=("    .{ .name = \"$name\", .openssl = \"$out\" },")
    fi
    rm -f tmp-*.pem
}

path ok "$ca" "$ca" "$ee\n$www"
path root-only "$ca" "$ee\n$www"

# basicConstraints and keyUsage on the issuers.
path leaf-as-issuer "$ca" "$ee" "$ee\n$www"
path int-no-basic-constraints "$ca" 'keyUsage=critical,keyCertSign' "$ee\n$www"
path int-no-extensions "$ca" 'subjectKeyIdentifier=hash' "$ee\n$www"
path int-key-usage-without-cert-sign "$ca" 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature' "$ee\n$www"
path int-no-key-usage "$ca" 'basicConstraints=critical,CA:TRUE' "$ee\n$www"
path root-not-ca "$ee" "$ca" "$ee\n$www"
path root-no-basic-constraints 'keyUsage=critical,keyCertSign' "$ca" "$ee\n$www"
path root-key-usage-without-cert-sign 'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature' "$ca" "$ee\n$www"

# pathLenConstraint.
path pathlen0 "$ca" "$(pl 0)" "$ee\n$www"
path pathlen0-exceeded "$ca" "$(pl 0)" "$ca" "$ee\n$www"
path pathlen1 "$ca" "$(pl 1)" "$ca" "$ee\n$www"
path root-pathlen0-exceeded "$(pl 0)" "$ca" "$ee\n$www"
path root-pathlen1 "$(pl 1)" "$ca" "$ee\n$www"

# Critical extensions.
path leaf-unknown-critical "$ca" "$ca" "$ee\n$www\n1.2.3.4=critical,ASN1:NULL"
path int-unknown-critical "$ca" "$ca\n1.2.3.4=critical,ASN1:NULL" "$ee\n$www"
path root-unknown-critical "$ca\n1.2.3.4=critical,ASN1:NULL" "$ca" "$ee\n$www"
path leaf-unknown-noncritical "$ca" "$ca" "$ee\n$www\n1.2.3.4=ASN1:NULL"
path leaf-critical-eku "$ca" "$ca" "$ee\n$www\nextendedKeyUsage=critical,serverAuth"
path leaf-critical-san "$ca" "$ca" "$ee\nsubjectAltName=critical,DNS:www.example.com"

# nameConstraints on DNS names.
nc() { printf '%s\\nnameConstraints=critical,%s' "$ca" "$1"; }
path nc-dns-within "$ca" "$(nc permitted\;DNS:example.com)" "$ee\n$www"
path nc-dns-exact "$ca" "$(nc permitted\;DNS:example.com)" "$ee\nsubjectAltName=DNS:example.com"
path nc-dns-outside "$ca" "$(nc permitted\;DNS:example.com)" "$ee\nsubjectAltName=DNS:www.example.org"
path nc-dns-not-a-label "$ca" "$(nc permitted\;DNS:example.com)" "$ee\nsubjectAltName=DNS:notexample.com"
path nc-dns-dot-exact "$ca" "$(nc permitted\;DNS:.example.com)" "$ee\nsubjectAltName=DNS:example.com"
path nc-dns-dot-within "$ca" "$(nc permitted\;DNS:.example.com)" "$ee\n$www"
path nc-dns-case "$ca" "$(nc permitted\;DNS:EXAMPLE.com)" "$ee\n$www"
path nc-dns-second-name-outside "$ca" "$(nc permitted\;DNS:example.com)" "$ee\nsubjectAltName=DNS:www.example.com,DNS:www.example.org"
path nc-dns-excluded "$ca" "$(nc excluded\;DNS:bad.example.com)" "$ee\nsubjectAltName=DNS:bad.example.com"
path nc-dns-excluded-below "$ca" "$(nc excluded\;DNS:bad.example.com)" "$ee\nsubjectAltName=DNS:a.bad.example.com"
path nc-dns-excluded-sibling "$ca" "$(nc excluded\;DNS:bad.example.com)" "$ee\nsubjectAltName=DNS:good.example.com"
path nc-dns-permitted-and-excluded "$ca" "$(nc permitted\;DNS:example.com,excluded\;DNS:bad.example.com)" "$ee\nsubjectAltName=DNS:bad.example.com"
path nc-dns-wildcard-within "$ca" "$(nc permitted\;DNS:example.com)" "$ee\nsubjectAltName=DNS:*.example.com"
path nc-dns-wildcard-over-excluded "$ca" "$(nc excluded\;DNS:foo.example.com)" "$ee\nsubjectAltName=DNS:*.example.com"
path nc-dns-ip-only-leaf "$ca" "$(nc permitted\;DNS:example.com)" "$ee\nsubjectAltName=IP:10.1.2.3"
path nc-root "$(nc permitted\;DNS:example.com)" "$ca" "$ee\nsubjectAltName=DNS:www.example.org"
path nc-root-within "$(nc permitted\;DNS:example.com)" "$ca" "$ee\n$www"
path nc-intermediate-name "$ca" "$(nc permitted\;DNS:example.com)" "$ca\nsubjectAltName=DNS:ca.example.org" "$ee\n$www"
leaf_cn=www.example.com
path nc-cn-within "$ca" "$(nc permitted\;DNS:example.com)" "$ee"
leaf_cn=www.example.org
path nc-cn-outside "$ca" "$(nc permitted\;DNS:example.com)" "$ee"
leaf_cn="Test Leaf"

# nameConstraints on IP addresses.
path nc-ip-within "$ca" "$(nc permitted\;IP:10.0.0.0/255.0.0.0)" "$ee\nsubjectAltName=IP:10.1.2.3"
path nc-ip-outside "$ca" "$(nc permitted\;IP:10.0.0.0/255.0.0.0)" "$ee\nsubjectAltName=IP:11.1.2.3"
path nc-ip-excluded "$ca" "$(nc excluded\;IP:10.0.0.0/255.0.0.0)" "$ee\nsubjectAltName=IP:10.1.2.3"
path nc-ip6-within "$ca" "$(nc permitted\;IP:2001:db8::/ffff:ffff::)" "$ee\nsubjectAltName=IP:2001:db8::1"
path nc-ip6-outside "$ca" "$(nc permitted\;IP:2001:db8::/ffff:ffff::)" "$ee\nsubjectAltName=IP:2001:db9::1"
path nc-ip-dns-only-leaf "$ca" "$(nc permitted\;IP:10.0.0.0/255.0.0.0)" "$ee\n$www"

# A kind of name this module does not check.
path nc-email "$ca" "$(nc excluded\;email:.example.com)" "$ee\n$www"

rm -f tmp.csr tmp.ext
# REUSE-IgnoreStart
{
    echo '// SPDX-FileCopyrightText: © 2026 Jeffrey C. Ollie <jeff@ocjtech.us>'
    echo '// SPDX-License-Identifier: MIT'
    echo
    echo "//! Generated by make.sh with $(openssl version | cut -d' ' -f1-2): each path, and"
    echo '//! what `openssl verify` said of it, null being that it verified.'
    echo
    echo 'pub const Case = struct { name: []const u8, openssl: ?[]const u8 };'
    echo
    echo 'pub const cases = [_]Case{'
    printf '%s\n' "${cases[@]}"
    echo '};'
} >cases.zig
# REUSE-IgnoreEnd
