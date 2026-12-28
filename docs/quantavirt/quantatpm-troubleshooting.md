# Troubleshooting a QuantaTPM VM

Part of the [QuantaTPM guide](quantatpm.md).

Three things to look at first:

1. Is the simulator running? `pgrep -a quantatpm-sim`
2. Do commands reach it? Start it with `--log file=PATH`.
3. What does the guest say? `dmesg | grep -i tpm`

## QEMU does not start

| Message | What to do |
|---|---|
| `Could not connect to 'chrtpm'`, or `Failed to connect to …sock` | The simulator is not running. It ends with each VM; start it again. |
| `TPM result for CMD_INIT: 0x9` | Another simulator uses the same state directory. Give each VM its own. |
| `-tpmdev` or `tpm-crb` is unknown | This QEMU has no TPM support. Use a package newer than `quantavirt-v11.1.4-3`, or build it. |
| `qemu-system-arm: not found` | It is only in the `-dev` package. |
| `Bus 'aspeed.i2c.bus.12' not found` | The machine is not an AST2600. Check `-M`. |
| `at most one TPM device is permitted` | Two `-device tpm-…` options |

## The simulator does not start

| Message | What to do |
|---|---|
| `cannot lock DIR: in use` | Another simulator has this TPM powered on. |
| `cannot lock DIR: No such file or directory` | Create the directory. |
| `… is damaged or not a state file` | Restore a backup, or delete the file for a new TPM. |
| `socket path too long` | Unix socket paths have at most 107 characters. |
| `libcrypto.so.3: cannot open shared object file` | `sudo apt install libssl3t64` |

## No TPM in the guest

* **Kernel options.** `CONFIG_TCG_CRB` for `tpm-crb`, `CONFIG_TCG_TIS` for
  `tpm-tis`, `CONFIG_TCG_TIS_I2C` for `tpm-tis-i2c`. See
  `zgrep TCG /proc/config.gz` or `/boot/config-*`.
* **BMC.** The device tree has to name the TPM, or bind it by hand; see
  [Tell Linux about it](quantatpm-bmc.md#tell-linux-about-it). Check bus and
  address against QEMU's `-device` option.
* **The log has only `cc 00000181`.** That is QEMU's own check at the start.
  The guest has not tried to use the TPM.
* **Permission denied** on `/dev/tpmrm0`: be root, or join the group `tss`.

## PCRs

* **PCRs 0 to 7 are zero on a server.** The VM did not boot with the UEFI
  firmware, or not with the one in this package. Check both `pflash` drives.
* **PCR 0 is zero on a BMC.** Its U-Boot has no measured boot, or its own
  device tree does not name the TPM.
* **PCRs 17 to 22 are all ones.** That is their normal value.
* **PCR values changed without a change to the guest.** Firmware measures the
  virtual hardware and the boot order too. Compare the event logs.

## Commands fail

| Code | Name | Usual reason |
|---|---|---|
| 0x95 | `TPM_RC_SIZE` | The answer does not fit the interface: ML-DSA-87. See [Sizes](quantatpm-pqc.md#sizes). |
| 0x100 | `TPM_RC_INITIALIZE` | No firmware has started the TPM. Without QEMU, use `--flags not-need-init,startup-clear`. |
| 0x143 | `TPM_RC_COMMAND_CODE` | The TPM does not have this command. `swtpm` has none of the post-quantum ones. |
| 0x18B | `TPM_RC_HANDLE`, handle 1 | No such persistent key or NV index |
| 0x1DB | `TPM_RC_SIGNATURE`, parameter 1 | Wrong signature, message, key or context string |
| 0x2D2 | `TPM_RC_SCHEME`, parameter 2 | `TPM2_Sign` with an ML-DSA key; use a [sequence](quantatpm-pqc.md#ml-dsa) |
| 0x902 | `TPM_RC_OBJECT_MEMORY` | Too many loaded keys. Use `/dev/tpmrm0`, or `tpm2_flushcontext -t`. |
| 0x921 | `TPM_RC_LOCKOUT` | Too many wrong passwords. `tpm2_dictionarylockout -c` |
| 0x98E | `TPM_RC_AUTH_FAIL`, session 1 | Wrong password |

`tpm2_rc_decode CODE` explains any other.

* **`openssl pkeyutl` reports a verification failure** for a signature from
  the example: pass the context string, `-pkeyopt context-string:example`.
  Quotes have none.
* **OpenSSL cannot read `key.pem`.** ML-DSA needs OpenSSL 3.5 or later;
  Ubuntu 24.04 has 3.0.
* **`tpm2_checkquote` rejects a quote with RSA-PSS.** Version 5.6 cannot check
  these, whichever TPM made them. Use `rsassa` or `ecdsa`.
* **`/dev/tpmrm0` is gone after `mldsa-87`.** The kernel calls it
  `/dev/tpmrm1` now. A reboot undoes that.

## Migration and snapshots

| What happens | Reason |
|---|---|
| The destination reports an error loading the TPM's state | Different builds of `quantatpm-sim` on the two sides |
| `The tpm-crb device does not support chunk migration …` | The machine type is older than 11.1 |
| `savevm` complains about a device without snapshot support | A writable drive in raw format, often the UEFI variables; see [Snapshots](quantatpm-operations.md#snapshots) |
| Persistent keys are missing after `loadvm` | They were made after the snapshot |

## Reporting a problem

Please include the versions (`qemu-system-x86_64 --version`,
`quantatpm-sim --version`), both command lines, the simulator's log and the
guest's `dmesg | grep -i tpm`. Do not send the state directory: it contains
private keys.
