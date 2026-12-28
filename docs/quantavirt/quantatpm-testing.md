# Testing with QuantaTPM

Part of the [QuantaTPM guide](quantatpm.md). There are two kinds of tests: a
check script for any guest, and automated tests that boot whole VMs.

## In any Linux guest: tpm-guest-check.sh

[`tpm-guest-check.sh`](../../tests/quantavirt/tpm-guest-check.sh) needs a POSIX
shell, `tpm2-tools` and root. The post-quantum steps also need
[`tpm-pqc-check`](../../tests/quantavirt/tpm-pqc-check.c) on the `PATH`:

```sh
cc -O2 -static -o /usr/local/bin/tpm-pqc-check tpm-pqc-check.c
sh tpm-guest-check.sh info pcrs quote has-pqc mlkem-1024 mldsa-65
```

| Step | Checks |
|---|---|
| `info` | The TPM answers; prints manufacturer and version |
| `pcrs` | The firmware measured something into PCR 0 |
| `quote` | Endorsement key, attestation key, quote; the quote verifies, and fails with another nonce |
| `has-pqc` | Prints whether the TPM has ML-KEM and ML-DSA |
| `mlkem-1024` | Both sides get the same secret; a changed ciphertext gives another |
| `mldsa-65` | A signature verifies; a changed one does not |
| `mldsa-87` | The same with chunked transfers. CRB only; takes the driver away for a moment |
| `save`, `compare` | Notes PCRs and a persistent key, and checks later that they are the same. Run `save` before a migration and `compare` after it. |

Without arguments it runs `info`, `pcrs` and `quote`. Each step ends in
`passed` or `FAILED`, and the exit status is 0 only if all passed.

The environment variable `TPM_DEVICE` selects a device, for example
`/dev/tpmrm1`.

## Automated tests

| File | Guest | Checks |
|---|---|---|
| `tests/functional/arm/test_aspeed_ast2600_quantatpm.py` | AST2600 with U-Boot and Buildroot | The TPM appears on I2C bus 12, and PCR 0 has the value that U-Boot's measurements of this image give |
| `tests/functional/x86_64/test_q35_quantatpm.py` | q35 with UEFI and Linux | CRB and TIS: `info`, `pcrs`, `quote`. CRB: the post-quantum steps, and live migration |

They need a QEMU build with `qemu-system-x86_64` and `qemu-system-arm` (see
[Install](quantatpm.md#qemu)) and a guest, which a script makes from
Ubuntu's kernel, busybox and `tpm2-tools`:

```sh
sudo apt install busybox-static tpm2-tools libtss2-tcti-device0t64 cpio
tests/quantavirt/build-tpm-guest.sh "$HOME/tpm-guest"

export QUANTATPM_GUEST=$HOME/tpm-guest
export QUANTATPM_SIM=quantatpm-sim          # or swtpm
export QUANTATPM_REQUIRE_PQC=1              # not with swtpm
tests/quantavirt/run-tpm-guests.sh build
```

| Variable | Meaning |
|---|---|
| `QUANTATPM_SIM` | The TPM program, a name on the `PATH` or a path. Default `quantatpm-sim`. |
| `QUANTATPM_GUEST` | The directory `build-tpm-guest.sh` wrote |
| `QUANTATPM_REQUIRE_PQC=1` | Fail, not skip, if the TPM has no post-quantum algorithms |

The first run downloads the AST2600 image (its checksum is in the test).
Later runs use the copy in `~/.cache/qemu/download`. Without `/dev/kvm` the
x86 guests are emulated, which takes longer but works.

`run-tpm-guests.sh` treats a skipped test as a failure, except for the
post-quantum test without `QUANTATPM_REQUIRE_PQC`. So a missing program
cannot look like success. If a test fails, it prints the end of the guest's
console.

## Boot the test guest by hand

The guest that `build-tpm-guest.sh` makes is a kernel and an initrd, and
starts a shell on the serial console. It is the quickest way to try something:

```sh
FW=build/pc-bios
cp $FW/edk2-i386-vars.fd /tmp/vars.fd
mkdir -p /tmp/guest-tpm
quantatpm-sim socket --tpm2 --tpmstate dir=/tmp/guest-tpm \
    --ctrl type=unixio,path=/tmp/guest-tpm/sock -d
build/qemu-system-x86_64 -M q35 -accel kvm -accel tcg -m 1G -nographic \
    -drive if=pflash,format=raw,readonly=on,file=$FW/edk2-x86_64-code.fd \
    -drive if=pflash,format=raw,file=/tmp/vars.fd \
    -kernel $HOME/tpm-guest/vmlinuz -initrd $HOME/tpm-guest/initrd \
    -append 'console=ttyS0 quiet' \
    -chardev socket,id=chrtpm,path=/tmp/guest-tpm/sock \
    -tpmdev emulator,id=tpm0,chardev=chrtpm -device tpm-crb,tpmdev=tpm0
```

At the prompt, `tpm-guest-check`, `tpm-pqc-check` and `tpm2` are ready to use:

```
# tpm-guest-check
# tpm-guest-check mlkem-1024 mldsa-65 mldsa-87
# tpm2 pcrread sha256
```

## In your own CI

A test that needs a TPM can follow the same pattern: start the simulator with
a temporary directory, boot, run `tpm-guest-check`, and look for `FAILED` on
the console. Give each job its own directory and socket. Keep the simulator's
log as an artifact: it shows which command failed.

## What runs in this repository

This repository's CI runs the automated tests with `swtpm`, because
`quantatpm-sim` is not public. `swtpm` has no post-quantum algorithms, so that
one test is skipped here.

Dyber has run all of them with `quantatpm-sim` on Ubuntu 24.04, and QEMU's
own `swtpm` device tests (`tests/qtest/tpm-*-swtpm-test`) with
`quantatpm-sim` in place of `swtpm`. All of those pass; their clean-up then
stops, because it deletes only `swtpm`'s state file.
