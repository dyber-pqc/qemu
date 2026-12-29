#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Dyber, Inc.
#
# Build the EDK II images QuantaVirt ships (x86_64 q35 and aarch64 virt, each
# with and without Secure Boot) from the pinned roms/edk2, the way QEMU builds
# its own edk2-*.fd blobs (roms/edk2-build.py), with the QuantaVirt boot logo
# in place of the TianoCore one.
#
# EDK II records each module's build path in its debug directory, so the build
# always runs in /var/tmp/quantavirt-edk2/qemu; that directory is replaced.
#
# Usage: build-firmware.sh OUTDIR
#
# Needs roms/edk2 with its submodules, and on Ubuntu 24.04: build-essential
# python3 uuid-dev acpica-tools nasm bzip2 gcc-aarch64-linux-gnu.
#
# Environment: JOBS (default nproc).

set -euo pipefail

out=$(mkdir -p "${1:?usage: build-firmware.sh OUTDIR}" && cd "$1" && pwd)
src=$(cd "$(dirname "$0")/../.." && pwd)
build=/var/tmp/quantavirt-edk2/qemu
images=(
    edk2-x86_64-code.fd
    edk2-x86_64-secure-code.fd
    edk2-aarch64-code.fd
    edk2-aarch64-secure-code.fd
)

if [ ! -e "$src/roms/edk2/MdeModulePkg/Logo/Logo.bmp" ]; then
    echo "roms/edk2 is missing: git submodule update --init roms/edk2, then" \
         "its own submodules" >&2
    exit 1
fi

SOURCE_DATE_EPOCH=$(git -C "$src/roms/edk2" log -1 --format=%ct)
export SOURCE_DATE_EPOCH

rm -rf "$build"
mkdir -p "$build/pc-bios"
cp -a "$src/roms" "$build/roms"
cp "$src/roms/quantavirt/Logo.bmp" "$build/roms/edk2/MdeModulePkg/Logo/Logo.bmp"

cd "$build/roms"
stable=$(sed -n 's/^EDK2_STABLE = //p' edk2-version)
date=$(sed -n 's/^EDK2_DATE = //p' edk2-version)
# --match selects by substring: each of these is a plain and a secure build.
python3 edk2-build.py --config edk2-build.config \
    --match ovmf.x86_64 --match armvirt.aa64 \
    --version-override "$stable" --release-date "$date" \
    --jobs "${JOBS:-$(nproc)}" --silent --no-logs

cd ../pc-bios
for f in "${images[@]}"; do
    bzip2 -9 -c "$f" > "$out/$f.bz2"
done
sha256sum "${images[@]}"
