#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Build the post-quantum TLS stack QuantaVirt's QEMU links against
# (nettle, leancrypto, GnuTLS with ML-KEM) and install it into PREFIX.
# Versions and source checksums come from configs/quantavirt/profile.sh;
# a tarball whose checksum differs is refused.
#
# Usage: build-pqtls.sh PREFIX [WORKDIR]

set -euo pipefail

prefix=${1:?usage: build-pqtls.sh PREFIX [WORKDIR]}
work=${2:-$(mktemp -d)}
here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../../configs/quantavirt/profile.sh
. "$here/../../configs/quantavirt/profile.sh"

jobs=${JOBS:-$(nproc)}
mkdir -p "$work" "$prefix"
cd "$work"

fetch() {
    local url=$1 sha=$2 out=$3
    curl -fsSL --retry 5 --retry-delay 10 -o "$out" "$url"
    echo "$sha  $out" | sha256sum -c -
}

fetch "$NETTLE_URL" "$NETTLE_SHA256" nettle.tar.gz
fetch "$LEANCRYPTO_URL" "$LEANCRYPTO_SHA256" leancrypto.tar.gz
fetch "$GNUTLS_URL" "$GNUTLS_SHA256" gnutls.tar.xz
tar xf nettle.tar.gz
tar xf leancrypto.tar.gz
tar xf gnutls.tar.xz

(cd "nettle-$NETTLE_VERSION" &&
 ./configure --prefix="$prefix" --libdir="$prefix/lib" \
     --disable-documentation --disable-openssl --disable-static &&
 make -j"$jobs" && make install)

(cd "leancrypto-$LEANCRYPTO_VERSION" &&
 meson setup build --prefix="$prefix" --libdir=lib \
     --buildtype=release -Dapps=disabled -Dtests=disabled &&
 meson compile -C build -j "$jobs" && meson install -C build)

export PKG_CONFIG_PATH="$prefix/lib/pkgconfig"
export LDFLAGS="${LDFLAGS:-} -Wl,-rpath,$prefix/lib"
(cd "gnutls-$GNUTLS_VERSION" &&
 ./configure --prefix="$prefix" --libdir="$prefix/lib" \
     --with-leancrypto --without-p11-kit --without-tpm --without-tpm2 \
     --without-brotli --disable-doc --disable-tests --disable-guile \
     --without-idn --with-included-unistring --disable-static --disable-cxx &&
 make -j"$jobs" && make install)

"$prefix/bin/gnutls-cli" --version | head -1
"$prefix/bin/gnutls-cli" --list | grep -c MLKEM
