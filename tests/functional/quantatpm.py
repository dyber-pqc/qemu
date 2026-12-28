# Helper for the tests that need a TPM 2.0 process
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# QUANTATPM_SIM names the program to run: quantatpm-sim by default, or
# swtpm, which takes the same options.

import os
import subprocess
import tempfile

from qemu_test import which


def start_tpm(test, vm, device):
    """
    Start a new TPM and attach it to @vm as @device ("tpm-crb", ...).
    The TPM ends when QEMU does.
    """
    program = os.environ.get('QUANTATPM_SIM', 'quantatpm-sim')
    if not which(program):
        test.skipTest(f'{program} is not installed')

    # In /tmp, not the build directory: AppArmor may confine swtpm to it
    state = tempfile.TemporaryDirectory(prefix='qemu_tpm_')
    test.addCleanup(state.cleanup)
    path = os.path.join(state.name, 'socket')
    subprocess.run([program, 'socket', '-d', '--tpm2',
                    '--tpmstate', f'dir={state.name}',
                    '--ctrl', f'type=unixio,path={path}'], check=True)
    vm.add_args('-chardev', f'socket,id=chrtpm,path={path}',
                '-tpmdev', 'emulator,id=tpm0,chardev=chrtpm',
                '-device', f'{device},tpmdev=tpm0')
