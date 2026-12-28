# QuantaTPM in a virtual machine

QuantaTPM is Dyber's TPM 2.0 with post-quantum algorithms. This guide shows
how to run it in a server or BMC virtual machine, so firmware and OS teams
can work with it before they have the part.

There are two ways:

* **`quantatpm-sim`**, a simulator that runs as a process on the host. QEMU
  talks to it exactly as it does to `swtpm`.
* **Passthrough** of an evaluation module in the host.

> `quantatpm-sim` is a test tool. It is not a hardware root of trust, it
> keeps its keys unencrypted on the host's disk, and it is not FIPS or
> Common Criteria evaluated. It identifies itself: the manufacturer property
> is `QSIM`, and its endorsement certificates come from a throwaway test CA.
> Do not put real secrets in it.

## 1. Install

On Ubuntu 24.04 (x86-64):

1. **QEMU.** Take the `-dev` package from the
   [releases](https://github.com/dyber-pqc/qemu/releases). It has the TPM
   devices and `qemu-system-arm` for BMC images; the package without `-dev`
   has the TPM devices only. Check it against its `.sha256` file and unpack
   it anywhere:

   ```sh
   sudo apt install libglib2.0-0t64 libpixman-1-0 libfdt1 zlib1g libzstd1 \
       libseccomp2 libslirp0 librbd1 libtasn1-6 libgmp10
   tar xf quantavirt-qemu-*-dev.tar.xz
   export PATH="$PWD/$(ls -d quantavirt-qemu-*-dev)/bin:$PATH"
   ```

   Or build it: `. configs/quantavirt/profile.sh` with
   `QUANTAVIRT_PROFILE=dev`, then
   `../configure "${QUANTAVIRT_CONFIGURE_OPTS[@]}"`.

2. **`quantatpm-sim`.** Dyber supplies it to evaluation customers. It needs
   OpenSSL 3 (`libssl3t64`). Put it somewhere on `PATH`.

## 2. Start the simulator

One process and one state directory per VM:

```sh
mkdir -p ~/vm1-tpm
quantatpm-sim socket --tpm2 --tpmstate dir=$HOME/vm1-tpm \
    --ctrl type=unixio,path=$HOME/vm1-tpm/sock -d
```

The directory holds the TPM's seeds, persistent keys and NV memory. Keep it
to keep the TPM; delete it to get a new one. The process ends when the VM
does, so start it again before each VM start. `--log file=PATH` writes one
line per TPM command.

## 3. Start a VM

### BMC: AST2600

`IMAGE` is a flash image for the AST2600 evaluation board, such as an OpenBMC
build. The TPM sits on I2C bus 12 at address 0x2e:

```sh
qemu-system-arm -M ast2600-evb -nographic \
    -drive file=IMAGE,if=mtd,format=raw -snapshot \
    -chardev socket,id=chrtpm,path=$HOME/vm1-tpm/sock \
    -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-tis-i2c,tpmdev=tpm0,bus=aspeed.i2c.bus.12,address=0x2e
```

If the image's device tree does not name the TPM, bind it by hand:

```sh
echo tpm_tis_i2c 0x2e > /sys/bus/i2c/devices/i2c-12/new_device
dmesg | tail -1       # tpm_tis_i2c 12-002e: 2.0 TPM (device-id 0x1, rev-id 1)
cat /sys/class/tpm/tpm0/pcr-sha256/0
```

PCR 0 is not zero if U-Boot was built with measured boot.

### Server: q35 with UEFI

```sh
FW=$(dirname "$(command -v qemu-system-x86_64)")/../share/qemu
cp $FW/edk2-i386-vars.fd vm1-vars.fd
qemu-system-x86_64 -M q35 -accel kvm -cpu host -m 4G -smp 4 \
    -drive if=pflash,format=raw,readonly=on,file=$FW/edk2-x86_64-code.fd \
    -drive if=pflash,format=raw,file=vm1-vars.fd \
    -drive file=DISK.qcow2,if=virtio \
    -chardev socket,id=chrtpm,path=$HOME/vm1-tpm/sock \
    -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-crb,tpmdev=tpm0
```

`-device tpm-tis,tpmdev=tpm0` gives the older TIS interface instead.

### Passthrough of an evaluation module

The host's TPM device goes to one VM, and the host must not use it meanwhile
(stop `tpm2-abrmd` and anything else that has it open):

```sh
qemu-system-x86_64 ... \
    -tpmdev passthrough,id=tpm0,path=/dev/tpm0,cancel-path=/dev/null \
    -device tpm-crb,tpmdev=tpm0
```

The user running QEMU needs access to `/dev/tpm0`. The host's firmware and
kernel have already used this TPM, so its PCRs hold the host's boot, not only
the guest's. A VM with a passthrough TPM cannot be live migrated.

Passthrough has not been tested with a QuantaTPM module yet.

## 4. Check it from the guest

[`tpm-guest-check.sh`](../../tests/quantavirt/tpm-guest-check.sh) needs
`tpm2-tools`. As root in the guest:

```sh
sh tpm-guest-check.sh                 # info, pcrs, quote
```

`info` must show the manufacturer `QSIM` with the simulator. `pcrs` checks
that the firmware measured the boot, and `quote` creates an endorsement and an
attestation key, quotes PCRs 0 to 7 and verifies the quote. Each step ends in
`passed` or `FAILED`.

## 5. Post-quantum commands

They are those of the TCG TPM 2.0 Library Specification, version 1.85. No
vendor commands are needed.

| To do | Command |
|---|---|
| Make an ML-KEM or ML-DSA key | `TPM2_CreatePrimary`, `TPM2_Create`, `TPM2_CreateLoaded` with `TPM_ALG_MLKEM` (0x00A0) or `TPM_ALG_MLDSA` (0x00A1) |
| Agree on a secret | `TPM2_Encapsulate` (0x1A7), `TPM2_Decapsulate` (0x1A8) |
| Sign a message | `TPM2_SignSequenceStart` (0x1AA), `TPM2_SequenceUpdate`, `TPM2_SignSequenceComplete` (0x1A4) |
| Verify a message | `TPM2_VerifySequenceStart` (0x1A9), `TPM2_SequenceUpdate`, `TPM2_VerifySequenceComplete` (0x1A3) |
| Sign or verify a digest | `TPM2_SignDigest` (0x1A6), `TPM2_VerifyDigestSignature` (0x1A5) |
| Quote with an ML-DSA key | `TPM2_Quote` |

`TPM2_Sign` and `TPM2_VerifySignature` do not support ML-DSA; that is the
specification's choice. With a pure ML-DSA key, `TPM2_Quote` hashes the
selected PCRs with the key's name algorithm. The specification leaves that
open, so other TPMs may differ.

`tpm2-tools` does not know these commands yet.
[`tpm-pqc-check.c`](../../tests/quantavirt/tpm-pqc-check.c) is a small program
that sends them through `/dev/tpmrm0`; use it as an example.

```sh
cc -O2 -static -o /usr/local/bin/tpm-pqc-check tpm-pqc-check.c
sh tpm-guest-check.sh has-pqc mlkem-1024 mldsa-65
```

### Sizes

A command or response has to fit the interface's buffer:

| Interface | Buffer | ML-KEM-1024 | ML-DSA-65 signature (3,309 B) | ML-DSA-87 signature (4,627 B) |
|---|---|---|---|---|
| `tpm-crb` | 3,968 bytes, larger in chunks | yes | yes | in chunks only |
| `tpm-tis`, `tpm-tis-i2c` | 4,096 bytes | yes | yes | no |

ML-DSA-87 keys can be made on every interface, but signing with one needs
`tpm-crb` and a driver that transfers in chunks. Linux's does not yet. To try
it, `sh tpm-guest-check.sh mldsa-87` unbinds the driver and drives the
registers itself. Afterwards the kernel may call the same TPM `/dev/tpm1`
and `/dev/tpmrm1`. On a BMC, use ML-DSA-65.

## 6. Live migration and snapshots

Start a second simulator with its own empty state directory on the
destination, give the destination QEMU the same options plus `-incoming`, and
migrate as usual. PCRs, sessions, loaded and persistent keys and NV memory
move with the VM. Both sides must run the same version of `quantatpm-sim`.
Afterwards the TPM lives in the destination's directory: delete the source's,
so that two copies of one TPM never run.

## 7. If something goes wrong

* `Could not connect to 'chrtpm'`: the simulator is not running. It ends with
  each VM.
* `quantatpm-sim: cannot lock ...: in use`, or QEMU's `TPM result for
  CMD_INIT: 0x9`: another simulator uses the same state directory.
* No `/dev/tpm0` in the guest: check `dmesg | grep -i tpm`, and that the guest
  kernel has `CONFIG_TCG_CRB` or `CONFIG_TCG_TIS` (server), or
  `CONFIG_TCG_TIS_I2C` (BMC).
* `TPM error 0x95` (`TPM_RC_SIZE`): the answer does not fit the interface;
  see the sizes above.

## How this is tested

* `tests/functional/arm/test_aspeed_ast2600_quantatpm.py`: an AST2600 image
  binds the TPM on bus 12, and PCR 0 has the value U-Boot's measurements give.
* `tests/functional/x86_64/test_q35_quantatpm.py`: UEFI and Linux on q35 with
  the CRB and TIS interfaces, quotes, ML-KEM-1024, ML-DSA-65, ML-DSA-87 and
  live migration.

`QUANTATPM_SIM` names the TPM program. This repository's CI runs the tests
with `swtpm`, which has no post-quantum algorithms, so that test is skipped
here. Dyber has run all of them with `quantatpm-sim` on Ubuntu 24.04, and
QEMU's own `swtpm` device tests (`tests/qtest/tpm-*-swtpm-test`) with
`quantatpm-sim` in place of `swtpm`. All of those pass; their clean-up then
stops, because it deletes only `swtpm`'s state file.
