#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Build the QuantaVirt QEMU release package: the post-quantum TLS stack and
# QEMU, configured by configs/quantavirt/profile.sh, installed into
# QUANTAVIRT_PREFIX, cut down to what the agent uses, made relocatable, and
# packed into a deterministic tarball with a build manifest.
#
# Run as root in the pinned build container (QUANTAVIRT_BUILD_IMAGE), from a
# git checkout.  Two runs of the same commit must give byte-identical
# tarballs; .github/workflows/quantavirt-package.yml checks that.
#
# Usage: build-package.sh OUTDIR
#
# Environment: JOBS (default nproc), SOURCE_DATE_EPOCH (default: the commit
# time of HEAD), QUANTAVIRT_PROFILE (release or dev, default release).

set -euo pipefail

outdir=$(mkdir -p "${1:?usage: build-package.sh OUTDIR}" && cd "$1" && pwd)
src=$(cd "$(dirname "$0")/../.." && pwd)
# shellcheck source=../../configs/quantavirt/profile.sh
. "$src/configs/quantavirt/profile.sh"

export JOBS=${JOBS:-$(nproc)}
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$src" log -1 --format=%ct)}
export SOURCE_DATE_EPOCH
export LC_ALL=C.UTF-8 TZ=UTC
# Code generators written in Python must not depend on the string hash seed.
export PYTHONHASHSEED=0
umask 022

prefix=$QUANTAVIRT_PREFIX
commit=$(git -C "$src" rev-parse HEAD)
version=$(cat "$src/VERSION")
describe=$(git -C "$src" describe --tags --always --dirty 2>/dev/null ||
           echo "$commit")
arch=$(uname -m)
name="quantavirt-qemu-${version}-${commit:0:12}-ubuntu24.04-${arch}"
if [ "$QUANTAVIRT_PROFILE" != release ]; then
    name+="-$QUANTAVIRT_PROFILE"
fi

if [ -e "$prefix" ] && [ -n "$(ls -A "$prefix")" ]; then
    echo "$prefix is not empty; build in a fresh container" >&2
    exit 1
fi

# No debug information anywhere: it records the absolute build directory,
# which would make the build depend on where it ran.  Source paths in the
# code itself are mapped away for the same reason.
hardening="-fstack-clash-protection -fcf-protection=full"

# 1. Post-quantum TLS stack, installed straight into the prefix.
pqwork=$(mktemp -d)
CFLAGS="-O2 $hardening -ffile-prefix-map=$pqwork=." \
LDFLAGS="-Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack" \
    "$src/scripts/quantavirt/build-pqtls.sh" "$prefix" "$pqwork"

# 2. QEMU.  The build directory sits inside the source tree, so the
# compiler sees only relative source paths and the binaries do not depend
# on where the tree was checked out.
build="$src/build-package"
rm -rf "$build"
mkdir "$build"
(cd "$build" &&
 PKG_CONFIG_PATH="$prefix/lib/pkgconfig" \
 ../configure "${QUANTAVIRT_CONFIGURE_OPTS[@]}" \
     --prefix="$prefix" --enable-strip --disable-debug-info \
     --enable-leancrypto \
     --with-pkgversion="quantavirt-${commit:0:12}" \
     --extra-cflags="-ffile-prefix-map=$src=." \
     --extra-ldflags="-Wl,-rpath,$prefix/lib")
make -C "$build" -j"$JOBS"
make -C "$build" install

# 3. Cut the tree down to the package.
stage=$(mktemp -d)/$name
mkdir -p "$stage"
cp -a "$prefix/." "$stage/"
cd "$stage"

keep_bin=" ${QUANTAVIRT_BINARIES[*]} "
for f in bin/*; do
    case "$keep_bin" in
        *" $(basename "$f") "*) ;;
        *) rm -f "$f" ;;
    esac
done
rm -rf libexec include share/doc share/man share/info share/locale \
       share/applications share/icons lib/pkgconfig
find lib -name '*.a' -delete
find lib -name '*.la' -delete

# Relocatable: libraries are found next to the binaries, wherever the tree
# is unpacked.
for f in bin/*; do
    patchelf --set-rpath '$ORIGIN/../lib' "$f"
done
find lib -maxdepth 1 -type f -name '*.so*' | while read -r f; do
    strip --strip-unneeded "$f"
    patchelf --set-rpath '$ORIGIN' "$f"
done

# 4. Manifest: what went in, enough to rebuild and to audit.
mkdir -p share/quantavirt
{
    echo "name: $name"
    echo "profile: $QUANTAVIRT_PROFILE"
    echo "qemu-version: $version"
    echo "git-describe: $describe"
    echo "git-commit: $commit"
    echo "source-date-epoch: $SOURCE_DATE_EPOCH"
    echo "build-image: $QUANTAVIRT_BUILD_IMAGE"
    echo "apt-snapshot: $QUANTAVIRT_APT_SNAPSHOT"
    echo "prefix: $prefix"
    echo "compiler: $(cc --version | head -1)"
    echo "configure:"
    printf '  %s\n' "${QUANTAVIRT_CONFIGURE_OPTS[@]}"
    echo "bundled:"
    echo "  nettle $NETTLE_VERSION sha256:$NETTLE_SHA256"
    echo "  leancrypto $LEANCRYPTO_VERSION sha256:$LEANCRYPTO_SHA256"
    echo "  gnutls $GNUTLS_VERSION sha256:$GNUTLS_SHA256"
    echo "runtime-packages:"
    printf '  %s\n' "${QUANTAVIRT_RUNTIME_PACKAGES[@]}"
    echo "build-packages:"
    { dpkg-query -W -f '  ${Package}=${Version}\n' \
          "${QUANTAVIRT_BUILD_PACKAGES[@]}" 2>/dev/null || true; } | sort
} > share/quantavirt/BUILD-MANIFEST
find . -type f ! -path ./share/quantavirt/SHA256SUMS -print0 |
    sort -z | xargs -0 sha256sum > share/quantavirt/SHA256SUMS

# 5. Deterministic tarball: sorted, fixed owner, mode and time.
find . -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
cd ..
tar --sort=name --format=gnu --owner=0 --group=0 --numeric-owner \
    --mode='u+rwX,go+rX,go-w' --mtime="@$SOURCE_DATE_EPOCH" \
    -cf - "$name" | xz -T1 -9e > "$outdir/$name.tar.xz"
cp "$stage/share/quantavirt/BUILD-MANIFEST" "$outdir/$name.manifest"
cp "$stage/share/quantavirt/SHA256SUMS" "$outdir/$name.files.sha256"
(cd "$outdir" && sha256sum "$name.tar.xz" > "$name.tar.xz.sha256")
cat "$outdir/$name.tar.xz.sha256"
