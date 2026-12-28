#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Make a small Linux guest for tests/functional/x86_64/test_q35_quantatpm.py:
# Ubuntu's kernel and an initrd with busybox, tpm2-tools and our TPM checks.
#
# usage: build-tpm-guest.sh OUTDIR
#
# Needs an Ubuntu host with busybox-static, tpm2-tools, libtss2-tcti-device,
# cpio and a C compiler. Writes OUTDIR/vmlinuz and OUTDIR/initrd.

set -euo pipefail

out=$(mkdir -p "${1:?usage: build-tpm-guest.sh OUTDIR}" && cd "$1" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
root=$work/root

# The TPM drivers are built into this kernel; no modules are needed.
kernel=$(apt-cache depends linux-image-virtual |
         sed -n 's/^ *Depends: \(linux-image-[0-9].*\)$/\1/p' | head -1)
(cd "$work" && apt-get download "$kernel" && dpkg -x "$kernel"_*.deb kernel)
cp "$work"/kernel/boot/vmlinuz-* "$out/vmlinuz"

mkdir -p "$root"/{bin,dev,etc,proc,sys,tmp,root,usr}
ln -s ../bin "$root/usr/bin"
ln -s bin "$root/sbin"
cp "$(command -v busybox)" "$root/bin/busybox"
cp /usr/bin/tpm2 "$root/bin/tpm2"
install -m 755 "$here/tpm-guest-check.sh" "$root/bin/tpm-guest-check"
cc -O2 -Wall -Werror -static -o "$root/bin/tpm-pqc-check" "$here/tpm-pqc-check.c"

# tpm2 loads its transport with dlopen, which ldd does not show
tcti=$(ldconfig -p | sed -n 's/.*libtss2-tcti-device\.so\.0 .*=> //p' | head -1)
for f in /usr/bin/tpm2 "$tcti"; do
    ldd "$f" | grep -o '/[^ ]*' || true
    echo "$f"
done | sort -u | grep '\.so' | while read -r lib; do
    mkdir -p "$root$(dirname "$lib")"
    cp -L "$lib" "$root$lib"
done
echo 'root:x:0:0:root:/root:/bin/sh' > "$root/etc/passwd"

cat > "$root/init" <<'INIT'
#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin HOME=/root PS1='# '
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
mount -t tmpfs tmp /tmp
for i in 1 2 3 4 5 6 7 8 9 10; do
    [ -c /dev/tpmrm0 ] && break
    sleep 1
done
echo "tpm guest: ready"
exec setsid cttyhack sh
INIT
chmod 755 "$root/init"
(cd "$root" && find . | cpio --quiet -o -H newc -R 0:0) | gzip -1 > "$out/initrd"
ls -l "$out"
