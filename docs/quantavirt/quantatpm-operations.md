# Operating VMs with a simulated TPM

Part of the [QuantaTPM guide](quantatpm.md). This page is about the TPM's
state: where it lives, how to back it up, and how it moves with a VM.

## The state directory

| | |
|---|---|
| `quantatpm-sim.state` | Seeds, persistent keys, NV memory, lockout counters, clock |
| `.lock` | Locked while the TPM is powered on. Never needs deleting. |

What is not there: PCRs, sessions and loaded keys. Those are in memory, end
with the VM, and move with it in a migration or snapshot.

* **An empty directory becomes a new TPM** with a new endorsement key.
* **Keep the directory to keep the TPM.** If the guest has sealed something to
  its TPM, such as a disk key, and you delete the directory, that is lost.
* **One TPM, one VM.** A second simulator refuses a directory that is in use.
* The file is written after every command that changes it, before the command
  is answered. Killing the process loses nothing the guest was told is done.

## Start and stop

The simulator ends when the VM does, so whatever starts the VM starts the
simulator first. It returns with `-d` once its socket is ready; no waiting is
needed. If QEMU is killed, the simulator powers the TPM off and waits for a new
connection. Add `,terminate` to `--ctrl` to make it exit in that case too:

```sh
quantatpm-sim socket --tpm2 --tpmstate dir=$HOME/vm1-tpm \
    --ctrl type=unixio,path=$HOME/vm1-tpm/sock,terminate -d
```

Resetting the guest resets the TPM, which clears the PCRs. The simulator
implements the TPM's part of suspend and resume (ACPI S3), but nobody has tried
that with a whole guest.

## Backup and copy

With the VM off, copy the directory. The state file is one self-contained
file, so that is a complete backup.

Do not run two copies of a VM with the same TPM, unless that is the point of a
test: both have the same endorsement key and the same secrets.

## Snapshots

`savevm` stores the TPM in the VM's snapshot, with PCRs, sessions and
persistent state. All writable disks have to be in a format that has
snapshots, the UEFI variables included:

```sh
qemu-img convert -O qcow2 $FW/edk2-i386-vars.fd vm1-vars.qcow2
qemu-system-x86_64 ... \
    -drive if=pflash,format=raw,readonly=on,file=$FW/edk2-x86_64-code.fd \
    -drive if=pflash,format=qcow2,file=vm1-vars.qcow2 \
    -monitor stdio
```

```
(qemu) savevm before
(qemu) loadvm before
```

To start from the snapshot, add `-loadvm before` to QEMU's options. The
simulator has to be started as always.

**`loadvm` replaces the state in the TPM's directory** by the one in the
snapshot. Keys made persistent and NV data written since then are gone, and
NV counters and the TPM's clock go back. A real TPM's never do. If you test
software that relies on a counter to detect rollback, remember this.

A snapshot holds the TPM's private keys. Treat the disk image accordingly.

## Live migration

The destination needs a simulator and a state directory of its own, and the
same machine type and devices as the source:

```sh
# on the destination
mkdir -p ~/vm1-tpm
quantatpm-sim socket --tpm2 --tpmstate dir=$HOME/vm1-tpm \
    --ctrl type=unixio,path=$HOME/vm1-tpm/sock -d
qemu-system-x86_64 ...the source's options... -incoming tcp:0.0.0.0:4444
```

```
# in the source's monitor
(qemu) migrate -d tcp:DESTINATION:4444
(qemu) info migrate
```

Then quit the source. To try it on one machine, use a second directory and
`unix:/tmp/migration.sock` for both addresses.

* **The stream holds the TPM's private keys.** Over a network, protect it
  with TLS; see [README.md](README.md) for the migration options of this
  fork.
* **Both sides must run the same build of `quantatpm-sim`.** The destination
  refuses state of a different size, and the VM goes on at the source. It
  cannot detect every difference, so compare the files' checksums.
* **Do not share the TPM's directory** between source and destination. The
  source holds it until it quits, so the destination could not start the TPM.
* With `tpm-crb`, use the current machine type (`q35`) or `pc-q35-11.1` and
  later. QEMU refuses to migrate the chunk feature with older ones.
* Afterwards the TPM lives in the destination's directory. Delete the
  source's, so that two copies of one TPM never run.

A guest that is in the middle of a signature or a policy session does not
notice the move.

## Log

`--log file=F` writes a line for each TPM command:

```
cc 000001a9 size 27 -> rc 00000000 size 14
```

That is the command code, the command's size, the response code and the
response's size. Parameters are not logged. A guest writes a few hundred lines
during a boot. `tpm2_rc_decode 0x1db` explains a response code.

## Security

`quantatpm-sim` is a test tool, and its protection is that of the files:

* The state file has every private key in it, unencrypted, readable only by
  its owner.
* Whoever can connect to the control socket can read all of that too. The
  socket's mode is 0660; put it into a directory only you can enter.
* Do not make the TCP variants of the sockets reachable from other machines.
* Run it as the user who runs QEMU. It needs no privileges.

Use throwaway keys, and keep simulated TPMs out of production attestation
services. A verifier can recognize one by the manufacturer `QSIM` and by its
endorsement certificate.
