# QuantaTPM in a BMC VM

Part of the [QuantaTPM guide](quantatpm.md), which covers installing QEMU and
the simulator. This page is about BMC firmware on the ASPEED AST2600, with the
TPM on an I2C bus.

You need `qemu-system-arm`. It is in the `-dev` package and in builds with
`QUANTAVIRT_PROFILE=dev`, not in the release package.

## Start it

`IMAGE` is a complete flash image for the AST2600 evaluation board, for
example an OpenBMC build for `evb-ast2600`:

```sh
mkdir -p ~/bmc-tpm
quantatpm-sim socket --tpm2 --tpmstate dir=$HOME/bmc-tpm \
    --ctrl type=unixio,path=$HOME/bmc-tpm/sock -d

qemu-system-arm -M ast2600-evb -nographic \
    -drive file=IMAGE,if=mtd,format=raw -snapshot \
    -net nic -net user,hostfwd=tcp:127.0.0.1:2222-:22 \
    -chardev socket,id=chrtpm,path=$HOME/bmc-tpm/sock \
    -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-tis-i2c,tpmdev=tpm0,bus=aspeed.i2c.bus.12,address=0x2e
```

* `-snapshot` leaves the image file unchanged. Leave it out to keep what the
  BMC writes to its flash.
* `-nographic` shows the BMC's console. Leave QEMU with Ctrl-A, then X.
* The image must be as large as the board's flash chip. Pad a smaller one
  with `truncate -s 64M IMAGE`, or whatever size QEMU asks for.
* There is no KVM for this machine on an x86-64 host. The small image
  described [below](#a-ready-made-image-to-start-with) takes about half a
  minute to boot, a full OpenBMC longer.

## Bus and address

The TPM can sit on any of the AST2600's I2C buses, `aspeed.i2c.bus.0` to
`aspeed.i2c.bus.15`. QEMU counts from 0, as Linux does. 0x2e is the usual
address of an I2C TPM. Bus 12 is what this guide and its test use; for your
board, take the bus from its schematic or device tree.

Other ASPEED machines of QEMU (`qemu-system-arm -M help | grep -i ast`) take
the same `-device` option. Only `ast2600-evb` is tested.

## Tell Linux about it

The kernel needs `CONFIG_TCG_TIS_I2C`. The device is found in one of two ways.

**From the device tree.** This is how a product does it:

```dts
&i2c12 {
    status = "okay";

    tpm@2e {
        compatible = "tcg,tpm-tis-i2c";
        reg = <0x2e>;
    };
};
```

Upstream device trees add the chip's own name in front, for example
`"nuvoton,npct75x", "tcg,tpm-tis-i2c"`. The generic name is enough for the
driver. In the upstream kernel's `aspeed-g6.dtsi` the labels count from 0, so
`i2c12` is bus 12. Vendor kernels may differ.

**By hand**, for an image whose device tree does not name the TPM:

```sh
echo tpm_tis_i2c 0x2e > /sys/bus/i2c/devices/i2c-12/new_device
dmesg | grep 2.0.TPM  # tpm_tis_i2c 12-002e: 2.0 TPM (device-id 0x1, rev-id 1)
```

Then:

```sh
cat /sys/class/tpm/tpm0/tpm_version_major       # 2
cat /sys/class/tpm/tpm0/pcr-sha256/0
```

## Measured boot in U-Boot

PCR 0 is not zero if U-Boot was built with measured boot. It needs, at least:

| Option | For |
|---|---|
| `CONFIG_TPM`, `CONFIG_TPM_V2` | TPM 2.0 commands |
| `CONFIG_TPM2_TIS_I2C` | The I2C interface |
| `CONFIG_MEASURED_BOOT` | Measuring the kernel, initrd and device tree |

U-Boot takes the TPM from its own device tree, so it has to be named there
too. To pass the event log to Linux, the tree reserves memory for it and the
TPM node refers to it with `memory-region`.

On U-Boot's command line, the TPM can be checked before Linux starts:

```
ast# tpm2 init
ast# tpm2 startup TPM2_SU_CLEAR
ast# tpm2 get_capability 0x6 0x105 0x83000000 1
Capabilities read from TPM:
Property 0x00000105: 0x5153494d
```

That property is the manufacturer, and the value is `QSIM` in ASCII.

## Post-quantum commands on a BMC

The interface's buffer is 4,096 bytes. All ML-KEM sizes fit, and so do
ML-DSA-44 and ML-DSA-65 signatures. An ML-DSA-87 signature has 4,627 bytes and
does not: the answer is `TPM_RC_SIZE` (0x95). **Use ML-DSA-65.**

Every byte crosses the I2C bus. On a real board at 400 kHz a transfer of
3,309 bytes takes about 75 ms, plus protocol overhead. QEMU does not model
that, so do not take timing from it.

[`tpm-pqc-check.c`](../../tests/quantavirt/tpm-pqc-check.c) is a single C file
without dependencies, which suits a BMC better than Python:

```sh
arm-linux-gnueabihf-gcc -O2 -static -o tpm-pqc-check tpm-pqc-check.c
# copy it to the BMC, then there:
./tpm-pqc-check has-pqc && ./tpm-pqc-check mlkem-1024
./tpm-pqc-check mldsa-65
```

[Post-quantum commands](quantatpm-pqc.md) explains what it sends.

## A ready-made image to start with

QEMU's functional tests use a small Buildroot image for this board whose
U-Boot measures the boot. With a QEMU source tree and build, the following
fetches it, boots it with the TPM and checks PCR 0:

```sh
tests/quantavirt/run-tpm-guests.sh build
```

[Testing](quantatpm-testing.md) says what that needs. Afterwards the image is
in `~/.cache/qemu/download`, under its checksum's name:
`a46009ae8a5403a0826d607215e731a8c68d27c14c41e55331706b8f9c7bd997`. Copy it,
and use it as `IMAGE` above.
