#!/usr/bin/env python3
#
# Boot a Linux guest on q35 with UEFI firmware and a QuantaTPM simulator
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# QUANTATPM_GUEST is a directory made by tests/quantavirt/build-tpm-guest.sh.
# QUANTATPM_REQUIRE_PQC=1 fails the post-quantum test, instead of skipping
# it, when the TPM has no ML-KEM and ML-DSA.

import os
import shutil

from migration import MigrationTest
from quantatpm import start_tpm
from qemu_test import (exec_command, exec_command_and_wait_for_pattern,
                       skipIfMissingEnv, wait_for_console_pattern)


@skipIfMissingEnv('QUANTATPM_GUEST')
class Q35QuantaTPM(MigrationTest):

    timeout = 120
    tpm_device = 'tpm-crb'

    def setUp(self):
        super().setUp()
        self.set_machine('q35')
        self.require_device('tpm-crb')

    def configure_machine(self, vm):
        guest = os.environ['QUANTATPM_GUEST']
        code = self.build_file('pc-bios', 'edk2-x86_64-code.fd')
        variables = self.scratch_file(f'vars-{len(self._vms)}.fd')
        shutil.copy(self.build_file('pc-bios', 'edk2-i386-vars.fd'), variables)
        start_tpm(self, vm, self.tpm_device)
        vm.set_console()
        vm.add_args('-accel', 'kvm', '-accel', 'tcg', '-m', '1G',
                    '-nodefaults', '-no-reboot',
                    '-drive', f'if=pflash,format=raw,readonly=on,file={code}',
                    '-drive', f'if=pflash,format=raw,file={variables}',
                    '-kernel', os.path.join(guest, 'vmlinuz'),
                    '-initrd', os.path.join(guest, 'initrd'),
                    '-append', 'console=ttyS0 quiet panic=-1')

    def boot(self, vm):
        vm.launch()
        wait_for_console_pattern(self, 'tpm guest: ready', 'Kernel panic',
                                 vm=vm)

    def check(self, what, vm=None):
        """Run one step of tpm-guest-check.sh in the guest."""
        exec_command_and_wait_for_pattern(self, f'tpm-guest-check {what}',
                                          f'{what}: passed', f'{what}: FAILED',
                                          vm=vm or self.vm)

    def test_crb(self):
        self.configure_machine(self.vm)
        self.boot(self.vm)
        self.check('info')
        self.check('pcrs')
        self.check('quote')

    def test_tis(self):
        self.tpm_device = 'tpm-tis'
        self.configure_machine(self.vm)
        self.boot(self.vm)
        self.check('info')
        self.check('pcrs')
        self.check('quote')

    def test_pqc(self):
        self.configure_machine(self.vm)
        self.boot(self.vm)
        out = exec_command_and_wait_for_pattern(
            self, 'tpm-guest-check has-pqc', 'has-pqc: passed')
        if b'post-quantum algorithms: no' in out:
            if os.environ.get('QUANTATPM_REQUIRE_PQC'):
                self.fail('the TPM has no ML-KEM and ML-DSA')
            self.skipTest('the TPM has no ML-KEM and ML-DSA')
        self.check('mlkem-1024')
        self.check('mldsa-65')
        # Larger than the CRB's buffer: needs chunked transfers
        self.check('mldsa-87')
        # The kernel driver is bound again and still works
        self.check('quote')

    # Live migration: test_migration drives these

    def launch_source_vm(self, vm):
        self.boot(vm)
        self.check('save', vm)

    def assert_dest_vm(self, vm):
        exec_command(self, '', vm=vm)
        self.check('compare', vm)
        self.check('quote', vm)

    def test_migration(self):
        self.migration_with_unix()


if __name__ == '__main__':
    MigrationTest.main()
