#!/usr/bin/env python3
#
# Boot BMC firmware on the AST2600 with a QuantaTPM simulator on I2C bus 12
#
# SPDX-License-Identifier: GPL-2.0-or-later

from aspeed import AspeedTest
from quantatpm import start_tpm
from qemu_test import Asset, exec_command_and_wait_for_pattern


class AST2600QuantaTPM(AspeedTest):

    # The image test_aspeed_ast2600_buildroot_tpm.py uses
    ASSET_FLASH = Asset(
        ('https://github.com/legoater/qemu-aspeed-boot/raw/master/'
         'images/ast2600-evb/buildroot-2023.02-tpm/flash.img'),
        'a46009ae8a5403a0826d607215e731a8c68d27c14c41e55331706b8f9c7bd997')

    def test_ast2600_evb_tpm_tis_i2c(self):
        self.set_machine('ast2600-evb')
        image = self.ASSET_FLASH.fetch()
        start_tpm(self, self.vm,
                  'tpm-tis-i2c,bus=aspeed.i2c.bus.12,address=0x2e')
        self.do_test_arm_aspeed_buildroot_start(image, '0xf00',
                                                'Aspeed AST2600 EVB')

        exec_command_and_wait_for_pattern(self,
            'echo tpm_tis_i2c 0x2e > /sys/bus/i2c/devices/i2c-12/new_device',
            'tpm_tis_i2c 12-002e: 2.0 TPM (device-id 0x1, rev-id 1)')
        # What U-Boot's measured boot leaves in PCR 0: the value depends on
        # the image alone, so it is the same with every correct TPM
        exec_command_and_wait_for_pattern(self,
            'cat /sys/class/tpm/tpm0/pcr-sha256/0',
            'B804724EA13F52A9072BA87FE8FDCC497DFC9DF9AA15B9088694639C431688E0')

        self.do_test_arm_aspeed_buildroot_poweroff()


if __name__ == '__main__':
    AspeedTest.main()
