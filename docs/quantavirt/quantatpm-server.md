# QuantaTPM in a server VM

Part of the [QuantaTPM guide](quantatpm.md), which covers installing QEMU and
the simulator. This page is about x86-64 server VMs with UEFI.

## A complete example

This script starts the simulator and a VM, and gives each VM its own TPM and
UEFI variables:

```sh
#!/bin/sh
# usage: server-vm.sh NAME DISK.qcow2
set -e
vm=$HOME/vms/$1
fw=$(dirname "$(command -v qemu-system-x86_64)")/../share/qemu
mkdir -p "$vm/tpm"
[ -f "$vm/vars.fd" ] || cp "$fw/edk2-i386-vars.fd" "$vm/vars.fd"

quantatpm-sim socket --tpm2 --tpmstate dir="$vm/tpm" \
    --ctrl type=unixio,path="$vm/tpm/sock",terminate \
    --log file="$vm/tpm/log" -d

exec qemu-system-x86_64 -name "$1" -M q35 -accel kvm -cpu host -m 4G -smp 4 \
    -drive if=pflash,format=raw,readonly=on,file="$fw/edk2-x86_64-code.fd" \
    -drive if=pflash,format=raw,file="$vm/vars.fd" \
    -drive file="$2",if=virtio \
    -netdev user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22 \
    -device virtio-net-pci,netdev=net0 \
    -chardev socket,id=chrtpm,path="$vm/tpm/sock" \
    -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-crb,tpmdev=tpm0 \
    -nographic
```

Notes:

* `edk2-i386-vars.fd` is the right variable store for the x86-64 firmware too;
  the name is historical.
* Without `/dev/kvm`, use `-accel tcg -cpu max`.
* `-nographic` puts the serial console on the terminal. The guest needs
  `console=ttyS0` on its kernel command line. Without the option, QEMU opens a
  VNC server on port 5900 of the local host.
* `terminate` makes the simulator exit even if QEMU is killed.

## CRB or TIS

| | `tpm-crb` | `tpm-tis` |
|---|---|---|
| Interface | Command Response Buffer | FIFO, the older one |
| Linux driver | `CONFIG_TCG_CRB` | `CONFIG_TCG_TIS` |
| Buffer | 3,968 bytes, more in chunks | 4,096 bytes |
| ML-KEM, all sizes | yes | yes |
| ML-DSA-44, ML-DSA-65 | yes | yes |
| ML-DSA-87 signatures | with a driver that transfers in chunks | no |

Take `tpm-crb` unless you need to test the other. Both drivers are built into
the kernels of common distributions. The guest's firmware finds the interface
by itself and describes it to the operating system with an ACPI `TPM2` table.

## Measured boot

The EDK II firmware in this package measures each boot into PCRs 0 to 7:

| PCR | Contents |
|---|---|
| 0 | Firmware code and version |
| 1 | Firmware configuration, boot order |
| 2, 3 | Option ROMs and their configuration |
| 4 | Boot loader or kernel image |
| 5 | Boot loader configuration, partition table |
| 6 | Platform-specific events |
| 7 | Secure Boot state and keys |
| 8 and up | Used by the operating system; for example 8 and 9 by GRUB, 9 by the kernel's EFI stub for the initrd, 10 by Linux IMA |

SeaBIOS, which QEMU uses without the two `pflash` drives, is a legacy BIOS and
outside the scope of this guide.

```sh
tpm2_pcrread sha256:0,1,2,3,4,5,6,7
cat /sys/class/tpm/tpm0/pcr-sha256/0            # the same, without tools
```

If PCRs 0 to 7 are zero, the firmware did not find the TPM. PCRs 17 to 22 are
all ones; that is their reset value.

### The event log

The kernel shows what was measured:

```sh
sudo tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements
```

At the end, `tpm2_eventlog` prints the PCR values that follow from the log.
They must equal those from `tpm2_pcrread` for the PCRs that only firmware
uses. A difference means that something was measured without a log entry, or
that the log was changed.

### Predictable values

The same firmware, configuration, disk and kernel give the same PCR values at
every start. They change when one of these does, and also with the VM's
virtual hardware, so an attestation policy made for one VM may not fit
another with a different disk or number of CPUs.

## Attestation in short

A quote is a signed statement about PCRs. With classical keys and
`tpm2-tools`:

```sh
tpm2_createek -c ek.ctx -G ecc -u ek.pub
tpm2_createak -C ek.ctx -c ak.ctx -G ecc -g sha256 -s ecdsa -u ak.pub -n ak.name
tpm2_quote -c ak.ctx -l sha256:0,1,2,3,4,5,6,7 -q 00112233 \
    -m quote.msg -s quote.sig -o quote.pcrs
```

The verifier has the public key and its own nonce:

```sh
tpm2_checkquote -u ak.pub -m quote.msg -s quote.sig -f quote.pcrs -q 00112233
```

For the same with ML-DSA, see
[Post-quantum commands](quantatpm-pqc.md#a-quote-signed-with-ml-dsa).

The simulator has endorsement certificates in NV memory, where tools expect
them:

```sh
tpm2_nvread -C o 0x1c00002 | openssl x509 -inform der -noout -subject -issuer
tpm2_nvread -C o 0x1c0000a | openssl x509 -inform der -noout -subject -issuer
```

Subject and issuer say that this is a simulator. No CA stands behind them, on
purpose. For tests, tell your verifier to accept this one endorsement key.

## Passthrough of an evaluation module

The host's TPM device goes to one VM, and the host must not use it meanwhile
(stop `tpm2-abrmd` and anything else that has it open):

```sh
sudo fuser -v /dev/tpm0 /dev/tpmrm0             # should show nothing
qemu-system-x86_64 ... \
    -tpmdev passthrough,id=tpm0,path=/dev/tpm0,cancel-path=/dev/null \
    -device tpm-crb,tpmdev=tpm0
```

Things to know:

* The user running QEMU needs read and write access to `/dev/tpm0`, which
  usually only `tss` and `root` have. For a test, give it to yourself until
  the next boot: `sudo setfacl -m u:$USER:rw /dev/tpm0`.
* The host's firmware and kernel have already used this TPM. Its PCRs hold the
  host's boot, and the guest's measurements come on top. They cannot be
  predicted from the guest alone.
* What the guest does stays in the TPM: keys, NV memory, `TPM2_Clear`, wrong
  passwords. Do not pass through a TPM that the host's disk encryption
  depends on.
* Do not live migrate or snapshot such a VM. The TPM's state stays in the
  chip, and QEMU does not stop you.
* A real TPM's buffer may be smaller than the simulator's, and the host's
  driver may limit it further. Ask it:
  `tpm2_getcap properties-fixed | grep -A 1 RESPONSE_SIZE`.

Passthrough has not been tested with a QuantaTPM module yet.

## Other guests

* **libvirt.** Its `<tpm>` element with an `emulator` back end starts `swtpm`
  itself. Version 9.0 and later can also connect to a TPM process somebody
  else started (`<backend type='external'>`). Nobody has tried that with
  `quantatpm-sim`.
* **aarch64.** The `virt` machine takes the same back end with
  `-device tpm-tis-device,tpmdev=tpm0`. Not tested with `quantatpm-sim`.
* **Windows.** Not tested.
