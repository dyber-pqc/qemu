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

## The pages

| Page | What is in it |
|---|---|
| This one | How it fits together, installing, the first VM |
| [Server VMs](quantatpm-server.md) | q35 with UEFI, CRB or TIS, measured boot and the event log, Linux, passthrough |
| [BMC VMs](quantatpm-bmc.md) | AST2600, the TPM on I2C, U-Boot, device tree, OpenBMC |
| [Post-quantum commands](quantatpm-pqc.md) | ML-KEM and ML-DSA through TPM commands: formats, sizes, an example client, checking results with OpenSSL |
| [Operations](quantatpm-operations.md) | The TPM's state: lifetime, backup, snapshots, live migration, security |
| [Testing](quantatpm-testing.md) | The guest check tool, the automated tests, running one by hand |
| [Troubleshooting](quantatpm-troubleshooting.md) | Messages and what to do about them |

## How it fits together

```
        guest                             host
 +--------------------+
 | tpm2-tools, your   |
 | software           |
 | Linux TPM driver   |
 | UEFI or U-Boot     |
 +---------+----------+
           | registers (CRB, TIS) or I2C
 +---------+----------+    Unix socket    +----------------------+
 | QEMU: tpm-crb,     |                   | quantatpm-sim        |
 | tpm-tis or         +-------------------+  one process per VM  |
 | tpm-tis-i2c        |                   |                      |
 +--------------------+                   +----------+-----------+
                                                     |
                                          state directory: keys,
                                          NV memory, one per VM
```

QEMU emulates the interface a driver sees; the TPM behind it is another
process. Neither the guest's firmware nor its drivers need any change: to
them this is an ordinary TPM 2.0 that also has ML-KEM and ML-DSA.

What you can develop and test this way:

* Firmware: finding the TPM, startup, measured boot.
* Operating systems: drivers, event log, disk encryption and attestation with
  the classical algorithms.
* Applications that use the post-quantum commands of the TCG TPM 2.0 Library
  Specification, version 1.85.
* Buffer handling, because post-quantum keys and signatures are large.

What it cannot tell you: the part's speed, its electrical behavior and
timing on the bus, or its resistance to attack.

## 1. Install

You need an x86-64 machine with Ubuntu 24.04. `/dev/kvm` makes server VMs
fast; without it they work, slowly. BMC VMs do not use it.

### QEMU

**Package.** [Releases](https://github.com/dyber-pqc/qemu/releases) newer
than `quantavirt-v11.1.4-3` have the TPM devices, and come with a second
package that has `-dev` in its name and adds `qemu-system-arm` for BMC images.
If there is none yet, build from source as described below. Check a package
against its `.sha256` file and unpack it anywhere:

```sh
sudo apt install libglib2.0-0t64 libpixman-1-0 libfdt1 zlib1g libzstd1 \
    libseccomp2 libslirp0 librbd1 libtasn1-6 libgmp10
sha256sum -c quantavirt-qemu-*-dev.tar.xz.sha256
tar xf quantavirt-qemu-*-dev.tar.xz
export PATH="$PWD/$(ls -d quantavirt-qemu-*-dev)/bin:$PATH"
```

**From source.** `bash` is needed for the profile:

```sh
git clone -b quantavirt https://github.com/dyber-pqc/qemu.git
cd qemu
export QUANTAVIRT_PROFILE=dev
. configs/quantavirt/profile.sh
sudo apt install "${QUANTAVIRT_BUILD_PACKAGES[@]}" libgnutls28-dev
mkdir build
cd build
../configure "${QUANTAVIRT_CONFIGURE_OPTS[@]}" \
    --target-list=x86_64-softmmu,arm-softmmu
make -j"$(nproc)"
export PATH="$PWD:$PATH"
```

Check that it has the devices:

```sh
qemu-system-x86_64 -device help | grep tpm      # tpm-crb, tpm-tis
qemu-system-arm -device help | grep tpm         # tpm-tis-i2c
qemu-system-x86_64 -tpmdev help                 # passthrough, emulator
```

### The simulator

Dyber supplies `quantatpm-sim` to evaluation customers; it is not part of
this repository. It needs OpenSSL 3 (`libssl3t64`). Put it somewhere on
`PATH`:

```sh
sudo install -m 755 quantatpm-sim /usr/local/bin/
quantatpm-sim --version
```

Without it you can still try everything in this guide except the post-quantum
commands: install `swtpm` and use that name in place of `quantatpm-sim`. The
options are the same.

## 2. Start the simulator

One process and one state directory per VM:

```sh
mkdir -p ~/vm1-tpm
quantatpm-sim socket --tpm2 --tpmstate dir=$HOME/vm1-tpm \
    --ctrl type=unixio,path=$HOME/vm1-tpm/sock -d
```

| Option | Meaning |
|---|---|
| `--tpmstate dir=DIR` | The TPM's keys and NV memory. An empty directory becomes a new TPM. |
| `--ctrl type=unixio,path=P` | The socket QEMU connects to |
| `-d` | Go to the background once the socket is ready |
| `--log file=F` | Write one line per TPM command to F |
| `--pid file=F` | Write the process ID to F |

The process ends when the VM does, so start it again before each VM start.
[Operations](quantatpm-operations.md) says more about the state directory.

## 3. Start a VM

Three options attach the TPM to any machine that has a place for it: a
`-chardev` for the socket, a `-tpmdev` for the back end, and a `-device` for
the interface the guest sees.

| Machine | Interface | `-device` |
|---|---|---|
| Server, `q35` | CRB; the best choice | `tpm-crb,tpmdev=tpm0` |
| Server, `q35` | TIS, as on older boards | `tpm-tis,tpmdev=tpm0` |
| BMC, `ast2600-evb` | TIS over I2C | `tpm-tis-i2c,tpmdev=tpm0,bus=aspeed.i2c.bus.12,address=0x2e` |

A server, where `DISK.qcow2` is an installed system with UEFI boot:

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

In a build directory the firmware is in `pc-bios`: use `FW=pc-bios` there.
See [Server VMs](quantatpm-server.md) for the details.

A BMC, where `IMAGE` is a flash image for the AST2600 evaluation board:

```sh
qemu-system-arm -M ast2600-evb -nographic \
    -drive file=IMAGE,if=mtd,format=raw -snapshot \
    -chardev socket,id=chrtpm,path=$HOME/vm1-tpm/sock \
    -tpmdev emulator,id=tpm0,chardev=chrtpm \
    -device tpm-tis-i2c,tpmdev=tpm0,bus=aspeed.i2c.bus.12,address=0x2e
```

See [BMC VMs](quantatpm-bmc.md).

## 4. Check it from the guest

```sh
dmesg | grep -i tpm
cat /sys/class/tpm/tpm0/tpm_version_major       # 2
tpm2_getcap properties-fixed | grep -A 2 MANUFACTURER
```

The manufacturer is `QSIM` with the simulator. For a real check, copy
[`tpm-guest-check.sh`](../../tests/quantavirt/tpm-guest-check.sh) to the guest
and run it as root. It needs `tpm2-tools`:

```sh
sh tpm-guest-check.sh                 # info, pcrs, quote
```

`pcrs` checks that the firmware measured the boot. `quote` creates an
endorsement and an attestation key, quotes PCRs 0 to 7 and verifies the quote.
Each step ends in `passed` or `FAILED`.

## 5. Try the post-quantum commands

`tpm2-tools` does not know them yet.
[`tpm-pqc-example.py`](../../tests/quantavirt/tpm-pqc-example.py) needs only
Python 3. As root in the guest:

```sh
python3 tpm-pqc-example.py kem
python3 tpm-pqc-example.py sign /etc/hostname
python3 tpm-pqc-example.py quote 00112233
```

The first creates an ML-KEM-1024 key and agrees on a secret with it, the
second signs a file with ML-DSA-65, and the third makes a quote signed with
ML-DSA-65. [Post-quantum commands](quantatpm-pqc.md) explains what they send
and how to verify the signatures without a TPM.

## What has been tested

| | `quantatpm-sim` | `swtpm` |
|---|---|---|
| q35, UEFI, Linux 6.8, `tpm-crb` | yes | yes, in this repository's CI |
| q35, UEFI, Linux 6.8, `tpm-tis` | yes | yes, in CI |
| AST2600, U-Boot, Linux, `tpm-tis-i2c` | yes | yes, in CI |
| ML-KEM-1024, ML-DSA-65, ML-DSA-87 in a guest | yes | has no such algorithms |
| Live migration | yes | yes, in CI |
| Snapshots | yes | no |
| Passthrough of a QuantaTPM module | not yet | |
| Windows guests, libvirt, `aarch64` guests | no | no |

"No" means that nobody has tried, not that it fails.
