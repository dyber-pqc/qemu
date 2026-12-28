# SPDX-License-Identifier: GPL-2.0-or-later
#
# QuantaVirt build profile: the single description of what a QuantaVirt
# QEMU contains and how it is built.  Sourced (bash) by
# scripts/quantavirt/*.sh and by .github/workflows/quantavirt-*.yml, so
# the configuration CI tests is the configuration that ships.
#
# Every feature is off unless listed here (--without-default-features).
# What is on is what the QuantaVirt agent uses:
#   q35/virt machines with KVM (TCG for tests and foreign architectures),
#   MIPS (32/64-bit, both byte orders) for emulating embedded devices,
#   qcow2/raw on local files, Ceph RBD, CD-ROM images, user-mode
#   networking with hostfwd (slirp), VNC with TLS, QMP, the NBD server
#   (backup exports), qemu-img/qemu-io/qemu-nbd, zstd (qcow2 and multifd
#   compression), the seccomp sandbox, and TPM 2.0 devices with the
#   emulator (swtpm, quantatpm-sim) and passthrough backends.
# Gone, among others: every other disk format (vmdk, vdi, vhdx, vpc,
# vvfat, dmg, cloop, bochs, qed, parallels, qcow1), curl/ssh/iscsi/nfs/
# gluster block backends, vhost-user and vhost-vdpa, l2tpv3/vde/netmap/
# passt, io_uring, audio, USB passthrough, smartcards, every display
# other than VNC, the guest agent, 9p, plugins, documentation.
#
# QUANTAVIRT_PROFILE picks one of two profiles:
#   release (default)  what QuantaVirt hosts run;
#   dev                the same plus qemu-system-arm, whose ast2600-evb
#                      machine runs BMC firmware. For evaluation and
#                      development, see docs/quantavirt/quantatpm.md.

QUANTAVIRT_PROFILE=${QUANTAVIRT_PROFILE:-release}

QUANTAVIRT_TARGETS=x86_64-softmmu,aarch64-softmmu
QUANTAVIRT_TARGETS+=,mips-softmmu,mipsel-softmmu,mips64-softmmu,mips64el-softmmu
case "$QUANTAVIRT_PROFILE" in
    release) ;;
    dev) QUANTAVIRT_TARGETS+=,arm-softmmu ;;
    *) echo "unknown QUANTAVIRT_PROFILE '$QUANTAVIRT_PROFILE'" >&2; exit 1 ;;
esac

QUANTAVIRT_CONFIGURE_OPTS=(
    --target-list="$QUANTAVIRT_TARGETS"
    --without-default-features
    --enable-system
    --enable-tools
    --enable-kvm
    --enable-tcg
    --enable-seccomp
    --enable-tpm
    --enable-gnutls
    --disable-nettle
    --disable-gcrypt
    --enable-pixman
    --enable-vnc
    --enable-slirp
    --enable-rbd
    --enable-zstd
    --enable-fdt=system
    --enable-malloc-trim
    --audio-drv-list=
    --disable-docs
    --disable-rust
    # Hardening beyond QEMU's defaults (which already give PIE, full
    # RELRO, -fstack-protector-strong and _FORTIFY_SOURCE).
    --extra-cflags="-fstack-clash-protection -fcf-protection=full"
    --extra-ldflags="-Wl,-z,noexecstack"
)

# Programs shipped in the package (everything else QEMU installs into
# bin/ or libexec/ is dropped, for example the setuid-capable
# qemu-bridge-helper, qemu-pr-helper and qemu-vmsr-helper).
QUANTAVIRT_BINARIES=(
    qemu-system-x86_64
    qemu-system-aarch64
    qemu-system-mips
    qemu-system-mipsel
    qemu-system-mips64
    qemu-system-mips64el
    qemu-img
    qemu-io
    qemu-nbd
    qemu-storage-daemon
)
if [ "$QUANTAVIRT_PROFILE" = dev ]; then
    QUANTAVIRT_BINARIES+=(qemu-system-arm)
fi

# Post-quantum TLS stack bundled into the package: Ubuntu 24.04's GnuTLS
# (3.8.3) has no ML-KEM.  Versions and source checksums are pinned.
NETTLE_VERSION=3.10.2
NETTLE_URL="https://ftp.gnu.org/gnu/nettle/nettle-${NETTLE_VERSION}.tar.gz"
NETTLE_SHA256=fe9ff51cb1f2abb5e65a6b8c10a92da0ab5ab6eaf26e7fc2b675c45f1fb519b5

LEANCRYPTO_VERSION=1.9.1
LEANCRYPTO_URL="https://github.com/smuellerDD/leancrypto/archive/refs/tags"
LEANCRYPTO_URL+="/v${LEANCRYPTO_VERSION}.tar.gz"
LEANCRYPTO_SHA256=c3fe73e0e164d69e8c88c64b1649513f8e4f41c2f541614a9c4298f6368aa194

GNUTLS_VERSION=3.8.14
GNUTLS_URL="https://www.gnupg.org/ftp/gcrypt/gnutls/v3.8"
GNUTLS_URL+="/gnutls-${GNUTLS_VERSION}.tar.xz"
GNUTLS_SHA256=7e2d258071f5db9620aa7ff34259331d004f7beafa3eb18560cfaf60acfbf02a

# Build environment for release packages: the container image, pinned by
# digest, and the Ubuntu archive snapshot apt installs from, so two
# builds of the same commit see the same compiler and libraries.
QUANTAVIRT_BUILD_IMAGE="ubuntu:24.04@sha256:"
QUANTAVIRT_BUILD_IMAGE+="168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391"
QUANTAVIRT_APT_SNAPSHOT=20261201T000000Z

# Installation prefix inside the package.  The tree is relocatable: the
# binaries find their libraries through $ORIGIN and their firmware
# relative to the binary, so it can be unpacked anywhere.
QUANTAVIRT_PREFIX=/opt/quantavirt/qemu

QUANTAVIRT_BUILD_PACKAGES=(
    build-essential ninja-build meson python3-venv pkg-config git
    flex bison m4 bzip2 xz-utils curl ca-certificates patchelf file
    libglib2.0-dev libpixman-1-dev libfdt-dev zlib1g-dev libzstd-dev
    libseccomp-dev libslirp-dev librbd-dev libtasn1-6-dev libgmp-dev
)

# What a host must have installed to run the package (Ubuntu 24.04).
# tests/quantavirt/smoke-package.sh runs the package in a container with
# only these installed, so this list is checked on every CI run.
QUANTAVIRT_RUNTIME_PACKAGES=(
    libglib2.0-0t64 libpixman-1-0 libfdt1 zlib1g libzstd1 libseccomp2
    libslirp0 librbd1 libtasn1-6 libgmp10
)
