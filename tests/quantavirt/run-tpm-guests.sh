#!/bin/bash
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Run the functional tests that boot a guest with a TPM.
#
# usage: run-tpm-guests.sh BUILDDIR
#
# Environment: QUANTATPM_SIM, the TPM program (default quantatpm-sim);
# QUANTATPM_GUEST, made by build-tpm-guest.sh; QUANTATPM_REQUIRE_PQC=1 to
# fail when the TPM has no post-quantum algorithms.

set -euo pipefail

build=$(cd "${1:?usage: run-tpm-guests.sh BUILDDIR}" && pwd)
src=$(cd "$(dirname "$0")/../.." && pwd)

# configure has put what the tests import into pyvenv
export MESON_BUILD_ROOT=$build
export PYTHONPATH=$src/python:$src/tests/functional
export QEMU_TEST_QEMU_IMG=$build/qemu-img
failed=0
for t in arm/test_aspeed_ast2600_quantatpm x86_64/test_q35_quantatpm; do
    QEMU_TEST_QEMU_BINARY=$build/qemu-system-${t%%/*} \
        "$build/pyvenv/bin/python3" "$src/tests/functional/$t.py" |
        tee "$build/tpm-guest.tap" || failed=1
    # A missing program or image must not look like success
    if grep -E '^not ok|^ok .*# SKIP' "$build/tpm-guest.tap" |
            grep -v 'the TPM has no ML-KEM and ML-DSA'; then
        failed=1
    fi
    grep -qE '^ok ' "$build/tpm-guest.tap" || failed=1
done
if [ $failed != 0 ]; then
    find "$build/tests/functional" -name console.log | while read -r log; do
        echo "=== $log"
        tail -60 "$log"
    done
fi
exit $failed
