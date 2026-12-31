<p align="center">
  <img src="dyber-logo-256.png" alt="Dyber" width="128" />
  <h1 align="center">QuantaVirt QEMU</h1>
  <p align="center">
    Post-quantum QEMU for the QuantaVirt hypervisor platform
    <br />
    <em>by <a href="https://dyber.org">Dyber, Inc.</a></em>
  </p>
</p>

<p align="center">
  <a href="https://github.com/dyber-pqc/qemu/actions/workflows/quantavirt-ci.yml"><img src="https://github.com/dyber-pqc/qemu/actions/workflows/quantavirt-ci.yml/badge.svg?branch=quantavirt" alt="QuantaVirt CI"></a>
  <a href="https://github.com/dyber-pqc/qemu/actions/workflows/quantavirt-package.yml"><img src="https://github.com/dyber-pqc/qemu/actions/workflows/quantavirt-package.yml/badge.svg?branch=quantavirt" alt="Reproducible package"></a>
  <a href="../COPYING"><img src="https://img.shields.io/badge/license-GPL--2.0-blue.svg" alt="License: GPL-2.0"></a>
  <a href="https://csrc.nist.gov/pubs/fips/203/final"><img src="https://img.shields.io/badge/PQC-X25519MLKEM768-green.svg" alt="PQC: X25519MLKEM768"></a>
  <a href="https://csrc.nist.gov/projects/post-quantum-cryptography"><img src="https://img.shields.io/badge/NIST-FIPS%20203-orange.svg" alt="NIST FIPS 203"></a>
  <a href="https://gitlab.com/qemu-project/qemu/-/tags/v11.1.5"><img src="https://img.shields.io/badge/based%20on-QEMU%2011.1.5-lightgrey.svg" alt="Based on QEMU 11.1.5"></a>
</p>

---

**QuantaVirt QEMU** is the device model and emulator that
[QuantaVirt](https://github.com/dyber-pqc/QuantaVirt) runs virtual machines
with. It is [QEMU](https://www.qemu.org) 11.1.5 plus a small set of
patches that make every network channel QEMU opens (live migration, VNC,
NBD disk export, chardev sockets) **post-quantum, verifiably**, and a
hardened build that contains only what QuantaVirt uses.

Stock QEMU can be pointed at a post-quantum TLS group, but it never checks
what was actually negotiated: a typo or a classical-only peer silently
gets a classical session, open to "harvest now, decrypt later". This fork
refuses that session and reports what every session used.

## What it adds to QEMU

| | Upstream QEMU 11.1 | QuantaVirt QEMU |
|---|---|---|
| **Post-quantum key exchange** | Possible through a priority string, never checked | `require-pq-kex=on`: TLS 1.3 with a hybrid ML-KEM group (X25519MLKEM768 first) or the handshake fails. Classical-only, TLS 1.2 and pure ML-KEM peers are refused |
| **Verified boot images** | Loaders ignore `-add-fd`; a firmware name in the working directory overrides QEMU's own | Every kernel, initrd, DTB and firmware accepts `/dev/fdset/N`; `sealed-boot-images=on` loads only sealed memfds or QEMU's own firmware; `query-boot-images` reports the SHA-256 of each image |
| **Proof of what was negotiated** | None | `query-tls-capabilities`; `tls-kex-group` in `query-vnc`, `query-migrate` and `info vnc`; a trace event for every TLS session |
| **Disk passphrases** | Plain, or AES-256-CBC under a master key the sender must share with the host | `secret_mlkem`: sealed with HPKE to the host's ML-KEM-768 public key and bound to the VM, so the sender holds no host secret |
| **TLS library** | The distro GnuTLS: 3.8.3 on Ubuntu 24.04, no ML-KEM | GnuTLS 3.8.14 with leancrypto, bundled and pinned by checksum |
| **Attack surface** | Default build: dozens of disk formats, network backends, displays, audio, USB passthrough | Only what QuantaVirt uses: qcow2/raw/RBD, slirp, VNC, QMP, NBD server, seccomp |
| **Hardening** | Distro defaults | PIE, full RELRO, stack clash and CET protection on every binary |
| **Builds** | Distro packages | One relocatable tarball from a pinned container and package snapshot, built twice and compared byte for byte |
| **At power-on** | The SeaBIOS text or the TianoCore logo | The Dyber duck, for BIOS and UEFI VMs; `-boot menu=off` turns it off for BIOS |

Apart from that boot picture, which adds two to three seconds to the start
of a PC VM, all of it is opt-in or additive. Every upstream command line still
works.

## Use it

Require post-quantum key exchange on any TLS channel:

```sh
qemu-system-x86_64 \
  -object tls-creds-x509,id=tls0,dir=/etc/pki/qemu,endpoint=server,require-pq-kex=on \
  -vnc 127.0.0.1:1,tls-creds=tls0 \
  -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny \
  ...
```

Ask a running QEMU what it can do and what it negotiated (QMP):

```json
{ "execute": "query-tls-capabilities" }
{ "return": { "library-version": "3.8.14", "pq-kex-available": true,
              "pq-kex-groups": [ "X25519-MLKEM768", "SECP256R1-MLKEM768",
                                 "SECP384R1-MLKEM1024" ] } }

{ "execute": "query-migrate" }
{ "return": { "status": "completed", "tls-kex-group": "X25519-MLKEM768", ... } }
```

Build the release package (Ubuntu 24.04, as root in a fresh container):

```sh
scripts/quantavirt/build-package.sh out/
```

The tarball unpacks anywhere, for example as `/opt/quantavirt/qemu`. Its
`share/quantavirt/BUILD-MANIFEST` lists the commit, toolchain, bundled
sources and the runtime packages the host needs.

## What CI proves

Every push builds the QuantaVirt profile against both GnuTLS versions and
checks, with real peers:

- X25519-MLKEM768 is negotiated over certificates and pre-shared keys,
  and classical-only and TLS 1.2 peers are refused, on both ends;
- a live migration with `require-pq-kex` reports X25519-MLKEM768 on source
  and destination, and a classical source is refused;
- QEMU's VNC server refuses a classical VeNCrypt client and accepts
  `gnutls-cli` with X25519-MLKEM768; the chardev socket does the same;
- on x86_64 and aarch64, a kernel sealed in a memfd boots through
  `/dev/fdset` with `sealed-boot-images=on` and `query-boot-images`
  reports its SHA-256, while plain files, unsealed memfds and a firmware
  file planted in the working directory are refused.

The release package is built twice, from different directories with
different job counts, and must match byte for byte. It is then unpacked
in a clean container with only its runtime libraries, where every binary
must be PIE with full RELRO, a non-executable stack, stack protector,
`_FORTIFY_SOURCE`, `$ORIGIN` runpaths, the bundled GnuTLS and no build
paths, only the features the profile enables may be present, and the
QuantaVirt agent's own command line has to boot SeaBIOS under `-sandbox`
with seccomp in force, report post-quantum TLS over QMP, and refuse an
`exec:` migration.

## Roadmap

The ranked plan, with effort, risk and how each item is tested, is in
[docs/quantavirt/README.md](../docs/quantavirt/README.md):

1. Required post-quantum TLS for every QEMU TLS channel (done)
2. QMP reporting of TLS and post-quantum state (done)
3. Hardened build profile and reproducible release package (done)
4. Verified boot images: kernels, initrds and firmware handed over as
   sealed memfds through `/dev/fdset`, `sealed-boot-images=on`, and
   `query-boot-images` with the SHA-256 of everything loaded (done)
5. ML-KEM-wrapped secrets for disk encryption keys: `secret_mlkem`
   opens a disk passphrase sealed with HPKE to the host's ML-KEM-768 key
   (done)
6. QuantaVNC post-quantum security types in QEMU's VNC server
7. Post-quantum virtio-crypto for guests, then Dyber's QUAC 100
   accelerator

## Branches

- `quantavirt` (default): the latest QEMU stable release plus the
  QuantaVirt patch series, rebased onto each new stable tag.
- `master`: an untouched mirror of upstream QEMU.

## License and upstream

QEMU is licensed under the GNU GPL version 2, with some parts under other
compatible licenses; see [COPYING](../COPYING) and
[LICENSE](../LICENSE). QuantaVirt's changes keep the same licenses.
Changes that are useful outside QuantaVirt are offered upstream. QEMU
itself is documented at [qemu.org](https://www.qemu.org), and its own
README is [README.rst](../README.rst).

QuantaVirt QEMU is an independent project by Dyber, Inc. and is not
affiliated with or endorsed by the QEMU project.
