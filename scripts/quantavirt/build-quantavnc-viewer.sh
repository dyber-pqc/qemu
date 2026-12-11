#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Build the QuantaVNC viewer (https://github.com/dyber-pqc/QuantaVNC) for
# the VNC interop test in tests/quantavirt/vnc-pq-tls.py, and install it
# as PREFIX/bin/vncviewer.
#
# The viewer is built the way QuantaVNC ships it, with liboqs (which also
# makes its VeNCrypt X509 types offer X25519MLKEM768), against Ubuntu's
# own GnuTLS and nettle and without an rpath. The test then runs the same
# binary twice: with LD_LIBRARY_PATH pointing at the post-quantum GnuTLS
# from build-pqtls.sh, and with the distro GnuTLS, which has no ML-KEM.
#
# QuantaVNC and liboqs are pinned to commits; a checkout that resolves to
# anything else is refused.
#
# Usage: build-quantavnc-viewer.sh PREFIX [WORKDIR]

set -euo pipefail

QUANTAVNC_REPO=https://github.com/dyber-pqc/QuantaVNC.git
QUANTAVNC_COMMIT=3b8eb2019e25dd330354d8e5d6f8652df07ca880

LIBOQS_REPO=https://github.com/open-quantum-safe/liboqs.git
LIBOQS_TAG=0.16.0
LIBOQS_COMMIT=5a1a854b0dc9f2141bdc771c555ee60c37950183

prefix=${1:?usage: build-quantavnc-viewer.sh PREFIX [WORKDIR]}
work=${2:-$(mktemp -d)}
jobs=${JOBS:-$(nproc)}
mkdir -p "$work" "$prefix/bin"
cd "$work"

fetch_commit() {
    local repo=$1 ref=$2 commit=$3 dir=$4
    rm -rf "$dir"
    git init -q "$dir"
    git -C "$dir" fetch -q --depth 1 "$repo" "$ref"
    git -C "$dir" checkout -q FETCH_HEAD
    local got
    got=$(git -C "$dir" rev-parse HEAD)
    if [ "$got" != "$commit" ]; then
        echo "$repo $ref is $got, expected $commit" >&2
        exit 1
    fi
}

# liboqs: static, only the algorithms QuantaVNC uses, no OpenSSL (the
# viewer links liboqs alone, so it must not need libcrypto).
fetch_commit "$LIBOQS_REPO" "refs/tags/$LIBOQS_TAG" "$LIBOQS_COMMIT" liboqs
cmake -S liboqs -B liboqs/build -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$work/oqs" \
    -DBUILD_SHARED_LIBS=OFF \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DOQS_BUILD_ONLY_LIB=ON \
    -DOQS_USE_OPENSSL=OFF \
    -DOQS_DIST_BUILD=ON \
    -DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87"
ninja -C liboqs/build -j "$jobs" install

fetch_commit "$QUANTAVNC_REPO" "$QUANTAVNC_COMMIT" "$QUANTAVNC_COMMIT" quantavnc
# Ubuntu's GnuTLS and nettle: no PKG_CONFIG_PATH into the PQ prefix here.
env -u PKG_CONFIG_PATH cmake -S quantavnc -B quantavnc/build -G Ninja \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_PREFIX_PATH="$work/oqs" \
    -DCMAKE_SKIP_RPATH=ON \
    -DBUILD_VIEWER=ON \
    -DENABLE_GNUTLS=ON \
    -DENABLE_NETTLE=ON \
    -DENABLE_PQC=ON \
    -DENABLE_NLS=OFF \
    -DENABLE_H264=OFF \
    -DENABLE_WAYLAND=OFF \
    -DENABLE_SELINUX=OFF \
    -DENABLE_SYSTEMD=OFF \
    -DENABLE_PWQUALITY=OFF \
    -DINSTALL_SYSTEMD_UNITS=OFF
grep -q 'HAVE_LIBOQS' quantavnc/build/CMakeCache.txt ||
    grep -rq 'DHAVE_LIBOQS' quantavnc/build/build.ninja || {
    echo "QuantaVNC configured without liboqs" >&2
    exit 1
}
ninja -C quantavnc/build -j "$jobs" vncviewer

install -m 0755 quantavnc/build/vncviewer/vncviewer "$prefix/bin/vncviewer"
echo "QuantaVNC $QUANTAVNC_COMMIT, liboqs $LIBOQS_TAG"
ldd "$prefix/bin/vncviewer" | grep -E 'gnutls|nettle|hogweed|oqs' || true
