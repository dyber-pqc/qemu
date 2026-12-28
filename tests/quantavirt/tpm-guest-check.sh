#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Check a TPM 2.0 from inside a Linux guest. Run it as root.
#
# usage: tpm-guest-check [STEP...]     (default: info pcrs quote)
#
#   info        what the TPM says it is
#   pcrs        the firmware measured something into PCR 0
#   quote       endorsement key, attestation key, quote, and its verification
#   has-pqc     whether the TPM has ML-KEM and ML-DSA
#   mlkem-1024  ML-KEM-1024 encapsulate and decapsulate
#   mldsa-65    ML-DSA-65 create, sign, verify
#   mldsa-87    the same for ML-DSA-87. Its signatures are larger than the
#               CRB buffer, which Linux drivers cannot do yet, so this step
#               unbinds the driver for a moment and needs /dev/mem.
#   save        make a persistent key; note its name and the PCRs in /tmp
#   compare     check that they are still the same (after a live migration)
#
# It needs tpm2-tools, and for the last algorithms tpm-pqc-check, built from
# tpm-pqc-check.c next to this file.

set -eu

tcti=${TPM2TOOLS_TCTI:-}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
key=0x81000100
noted=/tmp/tpm-guest-check.noted

# The first TPM, unless TPM_DEVICE names one. After mldsa-87 the kernel may
# call the same TPM tpm1, so look again for every step.
find_tpm() {
    dev=${TPM_DEVICE:-}
    for node in /dev/tpmrm*; do
        [ -n "$dev" ] || dev=$node
    done
    export TPM2TOOLS_TCTI="${tcti:-device:$dev}"
    [ -c "$dev" ]
}

info() {
    tpm2 getcap properties-fixed > "$work/props"
    grep -A 2 -e MANUFACTURER -e VENDOR_STRING -e FIRMWARE_VERSION "$work/props"
    tpm2 getrandom --hex 16
    echo
}

pcrs() {
    tpm2 pcrread sha256
    pcr0=$(tpm2 pcrread sha256:0 | tr 'A-F' 'a-f' | sed -n 's/.*0x\([0-9a-f]\{64\}\).*/\1/p')
    [ -n "$pcr0" ]
    [ "$pcr0" != "$(printf '%064d' 0)" ]
}

quote() {
    nonce=$(tpm2 getrandom --hex 16)
    tpm2 createek -c "$work/ek.ctx" -G ecc -u "$work/ek.pub"
    tpm2 createak -C "$work/ek.ctx" -c "$work/ak.ctx" -G ecc -g sha256 -s ecdsa \
        -u "$work/ak.pub" -n "$work/ak.name" > /dev/null
    tpm2 quote -c "$work/ak.ctx" -l sha256:0,1,2,3,4,5,6,7 -q "$nonce" \
        -m "$work/msg" -s "$work/sig" -o "$work/pcrs" > /dev/null
    tpm2 checkquote -u "$work/ak.pub" -m "$work/msg" -s "$work/sig" \
        -f "$work/pcrs" -q "$nonce" > /dev/null
    # A verifier that asked with another nonce must refuse it
    if tpm2 checkquote -u "$work/ak.pub" -m "$work/msg" -s "$work/sig" \
           -f "$work/pcrs" -q 00 > /dev/null 2>&1; then
        echo "a quote with the wrong nonce was accepted"
        return 1
    fi
}

fingerprint() {
    tpm2 pcrread sha256 &&
        tpm2 readpublic -c $key -n "$work/name" > /dev/null &&
        od -An -tx1 "$work/name"
}

save() {
    tpm2 createprimary -C o -G ecc -c "$work/primary.ctx" > /dev/null
    tpm2 evictcontrol -C o -c $key > /dev/null 2>&1 || true
    tpm2 evictcontrol -C o -c "$work/primary.ctx" $key > /dev/null
    fingerprint > $noted
}

compare() {
    fingerprint > "$work/now"
    cat "$work/now"
    cmp $noted "$work/now"
}

has_pqc() {
    if tpm-pqc-check --device "$dev" has-pqc; then
        echo "post-quantum algorithms: yes"
    else
        echo "post-quantum algorithms: no"
    fi
}

mldsa_87() {
    # The driver's link in sysfs: /sys/bus/acpi/drivers/tpm_crb, or
    # /sys/bus/platform/drivers/tpm_crb on newer kernels
    for link in /sys/bus/*/drivers/tpm_crb/MSFT0101*; do
        [ -e "$link" ] || { echo "this TPM is not a CRB device"; return 1; }
        break
    done
    driver=${link%/*}
    name=${link##*/}
    echo "$name" > "$driver/unbind"
    rc=0
    tpm-pqc-check --crb mldsa-87 || rc=$?
    echo "$name" > "$driver/bind"
    tries=0
    until find_tpm; do
        [ $tries -lt 20 ] || { echo "the driver did not come back"; return 1; }
        sleep 1
        tries=$((tries + 1))
    done
    return $rc
}

run() {
    find_tpm || [ -n "$tcti" ] || { echo "no TPM device"; return 1; }
    case $1 in
        info|pcrs|quote|save|compare) "$1" ;;
        has-pqc) has_pqc ;;
        mlkem-1024|mldsa-65) tpm-pqc-check --device "$dev" "$1" ;;
        mldsa-87) mldsa_87 ;;
        *) echo "unknown step"; return 1 ;;
    esac
}

[ $# -gt 0 ] || set -- info pcrs quote
failed=0
for step in "$@"; do
    # A subshell, so that set -e ends the step and not the script
    set +e
    (set -e; run "$step")
    rc=$?
    set -e
    if [ $rc -eq 0 ]; then
        echo "$step: passed"
    else
        echo "$step: FAILED"
        failed=1
    fi
done
exit $failed
