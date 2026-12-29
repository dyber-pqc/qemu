# QuantaVirt QEMU

This is QuantaVirt's build of [QEMU](https://www.qemu.org/), maintained by
Dyber, Inc. on the `quantavirt` branch of
[`dyber-pqc/qemu`](https://github.com/dyber-pqc/qemu). It is QEMU's latest
stable release plus a short series of patches that add post-quantum
protection, mainly to the network channels QEMU itself owns.

QuantaVirt's management plane (QuantaCenter and the per-host
`quantavirt-agent`) launches VMs with `qemu-system-x86_64`. Until now that
was whatever QEMU the host distribution shipped. This fork gives the agent a
QEMU it can rely on for the things below.

## Why a fork

QuantaVirt's own Rust control plane already negotiates hybrid
X25519MLKEM768 TLS. QEMU opens its own sockets, though: live migration, the
VNC server, NBD and chardev sockets. Upstream QEMU can be *configured* to
prefer a post-quantum group, through the GnuTLS `priority` string of a
`tls-creds-*` object, if it is linked against a GnuTLS that has one. But it
cannot *guarantee* one:

* QEMU never checks which key exchange was negotiated, so a typo in the
  priority string, a distro GnuTLS policy, or a peer that only speaks
  classical TLS silently gives a classical session.
* Nothing records the group that was negotiated, so an operator cannot
  audit it.
* Distribution GnuTLS builds (Ubuntu 24.04 ships 3.8.3; Debian 13 ships
  3.8.9 without leancrypto) have no hybrid groups at all.

A fork lets QuantaVirt fix that now, ship a build that is known to have a
post-quantum GnuTLS, and carry further post-quantum work that upstream may
take later or never.

## Branches and rebase policy

* `master` is a plain mirror of upstream `qemu/qemu` `master`. Nothing
  QuantaVirt-specific is committed there.
* `quantavirt` (the default branch) is **the latest upstream stable release
  tag plus the QuantaVirt patch series**. It currently starts at
  **v11.1.4**.
* The patch series stays small and self-contained. New code goes into new
  files where possible (`crypto/tlspq.c`,
  `tests/unit/test-crypto-tlssession-pq.c`, `tests/quantavirt/`), and edits
  to upstream files are small hooks.
* When upstream tags a new stable release `vX.Y.Z` (not a release
  candidate), rebase the series onto it:

  ```sh
  git fetch upstream --tags
  git switch quantavirt
  git rebase --onto vX.Y.Z vOLD.Y.Z quantavirt
  # fix conflicts, build, run CI locally if possible
  git push --force-with-lease origin quantavirt
  ```

  Release tags are `quantavirt-vX.Y.Z-N`: the upstream release the
  series sits on, then N counting QuantaVirt releases on that base
  (`quantavirt-v11.1.4-1`, `quantavirt-v11.1.4-2`, ...). Tags are never
  moved or deleted, so every release stays reproducible from its tag
  after the branch is rebased. Update the "currently starts at" line
  above in the same push as the rebase.
* Stable point releases (vX.Y.1, vX.Y.2, ...) carry security fixes, so
  rebase onto them promptly. Move to a new major release once its `.1` or
  `.2` is out.
* Every QuantaVirt commit is one logical change, with a message saying
  what it does and why, so that it can be dropped or sent upstream on its
  own.

## License and what goes upstream

QEMU is GPL-2.0-or-later as a whole, with some files under compatible
licenses (the `crypto/` subsystem is LGPL-2.1-or-later). This fork keeps
every existing license header unchanged. New files carry an
`SPDX-License-Identifier` that matches their subsystem (LGPL-2.1-or-later
in `crypto/`, GPL-2.0-or-later elsewhere) and a Dyber copyright line.
Anything distributed from this fork is distributed under those licenses,
with source.

What we offer upstream (via the qemu-devel mailing list, per
<https://www.qemu.org/contribute/>):

* generic mechanisms that are useful without QuantaVirt: the
  `require-pq-kex` policy and the negotiated-group trace event and query,
  fd-passing for boot images, QMP introspection of TLS state;
* test improvements and bug fixes found while doing this work.

What stays here:

* QuantaVirt-specific defaults, CI, packaging and this document;
* protocol additions upstream is unlikely to accept: QuantaVNC's custom RFB
  security types, vendor-range virtio-crypto algorithms, QUAC 100 support.

## Roadmap

Ranked by value to QuantaVirt over effort. Each item was checked against
the QEMU v11.1.4 source. Where upstream already does the thing, the item
has been reshaped or dropped, and that is noted.

### 1. Required post-quantum TLS for every QEMU TLS channel (done)

**Status: implemented** (`require-pq-kex` property, this branch).

Every QEMU TLS user (`chardev/char-socket.c`, `migration/tls.c`,
`nbd/client.c`, `nbd/server.c`, `ui/vnc-auth-vencrypt.c`, `ui/vnc-ws.c`)
creates its session through `qcrypto_tls_session_new()` in
`crypto/tlssession.c`. One change there covers migration, VNC (VeNCrypt and
WebSocket), NBD (QEMU's NBD client and server, `qemu-nbd`,
`qemu-storage-daemon`) and chardev TLS.

```
-object tls-creds-x509,id=tls0,dir=/etc/pki/qemu,endpoint=server,require-pq-kex=on
```

With `require-pq-kex=on`:

* The session's priority string is limited to TLS 1.3 and to the hybrid
  ML-KEM groups the linked GnuTLS offers (X25519-MLKEM768 first, then
  SECP256R1-MLKEM768 and SECP384R1-MLKEM1024). Pure-PSK `psk_ke` handshakes,
  which do no key exchange, are disabled.
  Pure ML-KEM groups (`MLKEM768`, `MLKEM1024`, which GnuTLS 3.8.10+ also
  offers) are not accepted: the session must stay at least as strong as
  classical TLS even if ML-KEM were broken.
* After the handshake QEMU reads the negotiated group back and refuses the
  session unless it is a hybrid ML-KEM group. This check does not trust
  the priority string.
* The negotiated group is logged by the `qcrypto_tls_session_kex` trace
  event (`-trace qcrypto_tls_session_kex`) for every TLS session, whether
  or not PQ is required, and is available to code via
  `qcrypto_tls_session_get_kex_group()`.
* If GnuTLS has no hybrid group, session creation fails with an error
  that says so. QEMU never falls back to classical when PQ is required.
  Anonymous credentials are refused, because TLS 1.3 has no anonymous
  mode.

GnuTLS requirement: hybrid groups need **GnuTLS 3.8.10 or newer built
`--with-leancrypto`** (3.8.8 and 3.8.9 had them experimentally through
liboqs). QuantaVirt builds link GnuTLS 3.8.14 + leancrypto 1.9.1, as CI
does.

Tests (CI runs them against both GnuTLS builds; the handshake cases
need the post-quantum one and are skipped on the distro build):

* `tests/unit/test-crypto-tlssession-pq.c`: both sides required (hybrid
  group negotiated); server-only required with a client that offers
  hybrid and classical (like rustls); classical-only peer refused, on
  either side; TLS 1.2-only peer refused, on either side; PSK with
  `psk_dhe_ke` over a hybrid group; PSK classical peer refused; anonymous
  credentials refused; and "no hybrid group in GnuTLS" gives a clear error.
* `tests/qtest/migration/tls-tests.c`: live migration with both ends
  required (`/migration/precopy/tcp/tls/psk/pq-require`), and a
  destination that requires PQ refusing a classical-only source
  (`.../pq-classical-src`).
* `tests/quantavirt/pq-tls-chardev.sh`: the real `qemu-system-x86_64`
  with a TLS chardev socket, probed by the independent `gnutls-cli`
  client. Classical and TLS 1.2 clients are refused, an X25519MLKEM768
  client gets through, and QEMU's trace log shows
  `group=X25519-MLKEM768 post_quantum=1`.
* `tests/quantavirt/vnc-pq-tls.py`: the same for the VNC server over
  VeNCrypt X509 (see item 2).

Known gap: upstream GnuTLS issue #1828 (a server that lists both hybrid
and classical groups may pick classical unless FFDHE is also listed) does
not affect `require-pq-kex`, because only hybrid groups are listed. It is
why "prefer PQ but allow classical" is not offered as a mode yet.

### 2. QMP: expose TLS and post-quantum state (done)

**Status: implemented.** **Upstreamable:** yes.

Upstream has no way to ask a running QEMU which key exchange a migration
or VNC client negotiated: `query-migrate` and `query-vnc` report neither
cipher nor group. This branch adds:

* `query-tls-capabilities`: the GnuTLS version, the hybrid ML-KEM groups
  it offers (most preferred first), and `pq-kex-available`. The agent
  calls it once per host and refuses to place PQ-required VMs on hosts
  that report `false`.
* `tls-kex-group` in each `query-vnc` client (and in the VNC client
  events), plus a `tls_kex_group` line in HMP `info vnc`.
* `tls-kex-group` in `query-migrate`, on the source once the outgoing
  TLS handshake completes, and on the destination for the most recent
  incoming TLS channel.

*Tests:* `tests/qtest/quantavirt-tls-test.c` checks
`query-tls-capabilities` against the GnuTLS the test is linked with, and
checks that `object-add` accepts `require-pq-kex` and `qom-get` reads it
back, for x86_64 and aarch64. The PQ migration qtest checks that
`query-migrate` reports an ML-KEM group on both ends.
`tests/quantavirt/vnc-pq-tls.py` drives the real VNC server: a classical
VeNCrypt X509 client is accepted with PQ off and shown in `query-vnc`,
the same client is refused with `require-pq-kex=on`, and `gnutls-cli`
offering X25519MLKEM768 is accepted and reported as `X25519-MLKEM768`.

Still open: the TLS protocol version and cipher next to the group, and
the group per multifd channel.

### 3. Hardened build profile and reproducible release package (done)

**Upstreamable:** no (QuantaVirt policy).

Upstream has every mechanism (`-sandbox`, configure switches,
`SOURCE_DATE_EPOCH`) but no fixed policy, and a distro QEMU is built for
everyone: dozens of disk formats, network backends and displays the agent
never uses, and on Ubuntu 24.04 a GnuTLS without ML-KEM. This fork ships
one configuration.

* **Profile:** `configs/quantavirt/profile.sh` is the single description,
  read by CI, the package build and the release workflow. It configures
  `--without-default-features` and turns on only what the agent uses:
  q35/virt with KVM (TCG for tests), qcow2/raw on files, Ceph RBD, CD-ROM
  images, user-mode networking with `hostfwd` (slirp), VNC, QMP, the NBD
  server for backup exports, `qemu-img`/`qemu-io`/`qemu-nbd`, zstd,
  seccomp, and TPM 2.0 devices with the emulator and passthrough backends
  (see [quantatpm.md](quantatpm.md)). Everything else is not compiled:
  vmdk, vdi, vhdx, vpc, vvfat,
  dmg, cloop, bochs, qed, parallels and qcow1; curl, ssh, iSCSI, NFS and
  Gluster backends; vhost-user and vhost-vdpa; l2tpv3, vde, netmap and
  passt; io_uring; audio; USB passthrough; smartcards; every display other
  than VNC; the guest agent; 9p; plugins. Extra hardening flags:
  `-fstack-clash-protection -fcf-protection=full`, non-executable stack,
  on top of QEMU's PIE, full RELRO, stack protector and FORTIFY.
  The upstream-default CI build had no slirp at all, so the agent's
  `-netdev user,...,hostfwd=...` would not have started there.
  `QUANTAVIRT_PROFILE=dev` adds `qemu-system-arm`, whose `ast2600-evb`
  machine runs BMC firmware. It is a separate package, with `-dev` in its
  name, for evaluation and development.
* **Package:** `scripts/quantavirt/build-package.sh` builds nettle,
  leancrypto and GnuTLS (versions and source SHA-256 pinned in the
  profile, a mismatching tarball is refused) and QEMU into
  `/opt/quantavirt/qemu`, keeps only `qemu-system-x86_64`,
  `qemu-system-aarch64`, the MIPS emulators (`qemu-system-mips`,
  `-mipsel`, `-mips64`, `-mips64el`, for MIPS devices on the Malta
  board), `qemu-img`, `qemu-io`, `qemu-nbd` and
  `qemu-storage-daemon` (no `qemu-bridge-helper`, `qemu-pr-helper`), makes
  the tree relocatable (`$ORIGIN` runpaths; QEMU finds its firmware
  relative to the binary) and writes `share/quantavirt/BUILD-MANIFEST`
  (commit, source date, build image digest, apt snapshot, compiler,
  configure options, bundled sources, runtime and build package versions)
  and `SHA256SUMS` for every file.
* **Reproducible:** release builds run in `ubuntu:24.04` pinned by digest,
  install from a fixed Ubuntu archive snapshot, use the commit time as
  `SOURCE_DATE_EPOCH`, carry no debug information (it records the build
  directory) and map source paths away. The tarball is sorted with fixed
  owner, mode and time, and compressed single-threaded.
* **Runtime:** the agent's `-sandbox
  on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny`
  needs no QEMU change; the smoke test runs exactly that.

*Tests:* `.github/workflows/quantavirt-package.yml` builds the package
twice, from different source directories with different parallelism, and
requires byte-identical tarballs (on a mismatch it prints the differing
files and a diffoscope report). `tests/quantavirt/smoke-package.py`
unpacks the package into an unusual directory in a clean container that
has only the profile's runtime packages, and checks: all libraries resolve
and GnuTLS comes from the package; PIE, BIND_NOW, RELRO, non-executable
stack, stack protector, FORTIFY and `$ORIGIN` runpaths on every ELF file,
and no build paths inside; the feature set (what is needed is present,
what is removed is absent); the agent's own x86_64 command line under
`-sandbox` boots SeaBIOS to the boot menu, listens on the `hostfwd` port,
has the seccomp filter and no_new_privs in force, reports post-quantum
TLS through `query-tls-capabilities`, and cannot spawn a program (an
`exec:` migration never runs its command); the aarch64 `virt` machine
runs under the same sandbox, also with the Secure Boot firmware its
descriptor names; and each MIPS emulator runs a Malta board under it.
Pushing a `quantavirt-v*` tag publishes the tarball, checksums and
manifest as a GitHub release.

### 4. Verified boot images: sealed memfds through `/dev/fdset` (done)

**Upstreamable:** yes (`qemu_open()` in the loaders, `query-boot-images`);
the policy is QuantaVirt's.

QEMU has no image signature checking, and upstream would not take a
QuantaVirt signature format into its loaders. Checking signatures in the
agent instead leaves a race: the file can change between the agent's check
and QEMU's read. Passing QEMU a descriptor to the checked file
(`-add-fd`) is not enough either: anyone with write access can change the
file in place, and the descriptor then reads the new bytes (the test below
shows this). Upstream's loaders also ignored `-add-fd`, calling plain
`open()`, `fopen()`, `g_file_get_contents()` and `g_mapped_file_new()`,
and `qemu_find_file()` tries a bare firmware name such as `bios-256k.bin`
in the working directory before QEMU's own firmware directory.

What this fork does:

* **One way to open boot images.** `hw/core/boot-image.c` opens every
  kernel, initrd, device tree, firmware image, option ROM, `-shim` and
  `-fw_cfg file=` through `qemu_open()`, so all of them accept
  `/dev/fdset/N`, and rewinds the descriptor (fdset descriptors share one
  offset). The loaders in `hw/core/loader.c`, `hw/i386/x86-common.c`,
  `hw/arm/boot.c`, `hw/nvram/fw_cfg.c` and `system/vl.c` use it.
* **`-machine ...,sealed-boot-images=on`.** Every boot image must be a
  memfd sealed with `F_SEAL_WRITE`, `F_SEAL_GROW` and `F_SEAL_SHRINK`
  (its bytes can never change again, not even through the agent's own
  descriptor), or a file in QEMU's own firmware directories. Anything
  else, including a firmware name planted in the working directory, is
  refused and QEMU does not start.
* **`query-boot-images`** (QMP) lists every image QEMU loaded: path,
  size, SHA-256, whether it was sealed, whether it came from QEMU's
  firmware directory. The agent compares the hashes with what it
  verified.

The agent's side: read the image, verify its ML-DSA-65 signature
(QuantaVirt's manifest format, as for its secure-boot manifests), copy
the verified bytes into a `memfd_create(MFD_ALLOW_SEALING)`, seal it,
reopen it read-only through `/proc/self/fd/N`, pass that with
`-add-fd fd=N,set=1 -kernel /dev/fdset/1`, start QEMU with
`sealed-boot-images=on`, and check `query-boot-images`.

Optional later: a `-object image-verifier` that checks ML-DSA signatures
inside QEMU for deployments without the agent.

*Test:* `tests/quantavirt/boot-image-fdset.py` generates its own kernels
(a 32-bit PVH ELF for x86_64 that prints on the debug console, a raw
AArch64 image that prints on the PL011) and checks: a sealed memfd boots
through `/dev/fdset` with the policy on, cannot be written after it was
sealed, and `query-boot-images` reports its SHA-256; a plain file and an
unsealed memfd are refused; without the policy a file boots as upstream
and is reported unsealed; a file changed in place after its descriptor was
taken boots changed (why sealing is needed); a `bios-256k.bin` planted in
the working directory replaces the firmware upstream and is refused with
the policy; and the same sealed boot works on the aarch64 `virt` machine.

### 5. ML-KEM-wrapped secrets for disk encryption keys

**Effort:** medium. **Risk:** medium. **Upstreamable:** maybe.

Reshaped from "an ML-KEM key slot for the LUKS driver". QEMU's LUKS
driver (`crypto/block-luks.c`) is compatible with cryptsetup, and its data
encryption (AES-256-XTS) is symmetric, so it is not what quantum computers
threaten. What is exposed is how the passphrase reaches QEMU. Today that
is a `secret` object, given inline, from a file, from the kernel keyring
(`secret_keyring`), or AES-256-CBC encrypted under another secret. Adding
an ML-KEM key slot to the on-disk format would break cryptsetup
compatibility for no gain.

**Done.** A `secret_mlkem` object (`crypto/secret_mlkem.c`, beside
`secret_keyring.c`) holds a secret sealed to the host's ML-KEM-768 public
key and opens it with the private key, which comes from any other secret
object (a file, the kernel keyring through `secret_keyring`, or inline).
The unwrapped secret is then an ordinary secret, so LUKS, TLS, iSCSI or
RBD take it unchanged:

```
-object secret_keyring,id=hostkey,serial=1729,format=base64
-object secret_mlkem,id=disk0pw,key-secret=hostkey,context=VM-UUID,file=/run/disk0.wrapped
-blockdev driver=luks,key-secret=disk0pw,...
```

* **Format:** single-shot HPKE (RFC 9180, base mode) with the ML-KEM-768
  KEM of draft-ietf-hpke-pq (KEM id 0x0041, private key = the 64-byte FIPS
  203 seed `d || z`), HKDF-SHA256 and AES-256-GCM. The blob is an 11-byte
  header (`QVSM`, version 1, KEM/KDF/AEAD ids, big-endian), the 1088-byte
  encapsulation, then the sealed secret and its 16-byte tag. The header is
  the AAD; the HPKE `info` is `QuantaVirt secret_mlkem v1`, a zero byte and
  the `context` property, so a secret wrapped for one VM's UUID does not
  open for another. Other versions and suites are refused.
  `docs/system/secrets.rst` has the table.
* **Crypto layer:** `crypto/hpke.c` / `include/crypto/hpke.h`. GnuTLS
  3.8.14 runs ML-KEM through leancrypto but has no public KEM API, so QEMU
  links leancrypto (the same library already bundled for GnuTLS) for
  ML-KEM-768 and uses GnuTLS for HKDF and AES-GCM. New meson option
  `leancrypto` (`--enable-leancrypto`, on in the package and the CI's PQ
  leg); without it the key schedule still builds and `secret_mlkem` does
  not exist. Key material is cleared with `gnutls_memset`.
* **QuantaCenter's side:** generate a 64-byte seed per host, keep the
  public key, and wrap each VM's disk passphrase with
  `qcrypto_secret_mlkem_wrap()`'s format (any HPKE implementation with
  ML-KEM-768 can produce it). Not done yet: that is QuantaVirt code.

*Test:* `tests/unit/test-crypto-hpke.c`. Both CI legs check the HPKE key
schedule and AES-128-GCM against the ML-KEM-768 vector of
draft-ietf-hpke-pq-05 (appendix A.2). With leancrypto it also checks the
whole vector (public key from the seed, decapsulation, open), a round trip
with AES-256-GCM, and that another key, other info and a short key are
refused; `secret_mlkem` from `data` and from `file`; that a wrong context,
missing context, wrong key, unknown key, changed ciphertext, AES-128 header
and truncated blob all fail; and a LUKS volume created and opened with a
`secret_mlkem` passphrase, which a plain secret with the same passphrase
also opens and another passphrase does not. The CI step fails if any of
these is skipped, and the package smoke test checks the object is built.

### 6. QuantaVNC post-quantum security types in QEMU's VNC server

**Effort:** large. **Risk:** medium. **Upstreamable:** unlikely.

**Status: interop confirmed; the QuantaVNC-only types are not started.**

Most of the benefit already arrives with item 1. QEMU's VNC server speaks
VeNCrypt (`ui/vnc-auth-vencrypt.c`), and with `require-pq-kex=on` its TLS
is post-quantum. QuantaVNC's PQTLS/PQX509 types use the same idea.

CI now checks this with the real viewer. The PQ job builds the QuantaVNC
viewer (`scripts/quantavirt/build-quantavnc-viewer.sh`: pinned QuantaVNC
commit, liboqs 0.16.0, built as QuantaVNC ships it), and
`tests/quantavirt/vnc-pq-tls.py` runs it under Xvfb against
`-vnc ...,tls-creds=...` with `require-pq-kex=on`:

* with GnuTLS 3.8.14 + leancrypto, the viewer connects with the standard
  VeNCrypt `X509None` type, finishes the RFB initialisation, and both the
  viewer and `query-vnc` report X25519-MLKEM768;
* the same binary on Ubuntu 24.04's GnuTLS 3.8.3, which has no ML-KEM,
  falls back to classical groups and is refused.

So a QuantaVNC viewer gets a post-quantum console from QEMU today, as
long as the GnuTLS it loads has the hybrid groups and it is set to the
standard `X509*` VeNCrypt types. QEMU does not offer QuantaVNC's own
subtypes (`PQTLS*`, `PQX509*`, 280-285); a viewer limited to those does
not connect. Since QuantaVNC 3b8eb20 (the commit CI builds), the viewer
can also refuse a classical server by itself: with `-PQCMode=required`
the `X509*` types are limited to TLS 1.3 with a hybrid ML-KEM group and
the negotiated group is checked. CI runs the viewer both ways: with the
default (`preferred`, X25519-MLKEM768 offered first) against
`require-pq-kex=on`, and with `-PQCMode=required` against servers with
`require-pq-kex=off`. With `required` the viewer connects with
X25519-MLKEM768 to a server that offers it, refuses a classical-only
server that the default viewer connects to, and on a GnuTLS without
hybrid groups stops before the TLS handshake.

What remains is QuantaVNC's non-TLS `PQKEM*` types (ML-KEM + X25519 in
the RFB handshake, ML-DSA server signatures, AES-256-EAX framing). Porting
them means a new auth module beside `vnc-auth-vencrypt.c`, ML-DSA and
ML-KEM primitives in QEMU's crypto layer (see item 5), and EAX mode, which
QEMU's cipher API does not have (it offers ECB, CBC, XTS, CTR).

*Test:* the VeNCrypt X509 + PQ TLS interop and the downgrade test
(server requires PQ, client offers classical only, refused) are in CI as
checks D and E of `tests/quantavirt/vnc-pq-tls.py`, and the viewer's own
`PQCMode=required` as check F. The PQKEM types will
need the same against the viewer with `-SecurityTypes PQKEMNone`.

### 7. Post-quantum virtio-crypto for guests, then QUAC 100

**Effort:** large. **Risk:** high. **Upstreamable:** only after a virtio
spec change.

**Status: stage 1 done (host side: device protocol, builtin backend,
tests). No guest driver; QUAC 100 is a plan only.**

Upstream virtio-crypto (`hw/virtio/virtio-crypto.c`, backends
`cryptodev-builtin`, `cryptodev-lkcf`, `cryptodev-vhost-user`) has an
asymmetric service for RSA only. ML-KEM is a KEM, and ML-DSA/SLH-DSA are
signature-only, so they do not fit the akcipher service; the virtio TC
has assigned nothing for them. QuantaVirt adds two experimental services
behind an opt-in device property, declared in a QuantaVirt-owned header
(`include/hw/virtio/virtio-crypto-pq.h`); the upstream standard header is
not touched. `docs/quantavirt/pq-virtio-crypto.md` describes the wire
format.

```
-object cryptodev-backend-builtin-pq,id=pq0
-device virtio-crypto-pci,cryptodev=pq0,x-quantavirt-pq=on
```

**Identifiers** (experimental, not assigned by the virtio TC; they may
collide with a future spec and will change if it is ever standardised):

| What | Value |
| --- | --- |
| Feature bit `VIRTIO_CRYPTO_F_QV_PQ` | 23 |
| Service `VIRTIO_CRYPTO_SERVICE_QV_KEM` / `_QV_SIG` | 24 / 25 (bits in `crypto_services`) |
| Control opcodes | create session `(service << 8) \| 0x02`, destroy `\| 0x03` |
| KEM data opcodes | KEYGEN `0x1800`, ENCAPS `0x1801`, DECAPS `0x1802` |
| SIG data opcodes | KEYGEN `0x1900`, SIGN `0x1901`, VERIFY `0x1902` |
| KEM algorithms | ML-KEM-768 = 1, ML-KEM-1024 = 2 (FIPS 203) |
| SIG algorithms | ML-DSA-65 = 1 (FIPS 204), SLH-DSA-SHAKE-128s = 2 (FIPS 205) |
| Config space | `{le32 kem_algo, le32 sig_algo}` masks at offset 56 |
| QAPI service names | `__com.dyber_kem`, `__com.dyber_sig` (`query-cryptodev`) |

* **Device:** `x-quantavirt-pq` (default off) offers the feature bit and
  grows the config space to 64 bytes. The PQ service bits and the algorithm
  masks read as zero, and every PQ request gets `VIRTIO_CRYPTO_NOTSUPP`,
  unless the driver accepted bit 23; a device without the property is
  upstream virtio-crypto. Realize fails if the property is on and the
  backend has no PQ services. The parser is `hw/virtio/virtio-crypto-pq.c`:
  every guest length is checked against the backend's `max_size` (1 MiB
  for builtin) and against the guest's own buffers before anything is
  allocated, a request that lies about its buffers marks the device
  `NEEDS_RESET` as virtio-crypto does for its standard requests, request
  buffers are zeroed before they are freed, and on any status but OK
  only the status byte is written back.
* **Sessions:** a session holds one key (or none) and fixes what it can
  do: no key for KEYGEN, the public key for ENCAPS/VERIFY, the private key
  for DECAPS/SIGN. Keys must have the exact FIPS length. Up to 256 PQ
  sessions per backend; their ids are tagged so they never collide with
  the parent backend's.
* **Operations:** key generation from the device's DRBG or from a guest
  seed (FIPS 203 `d || z`, FIPS 204 `xi`, FIPS 205 `SK.seed || SK.prf ||
  PK.seed`); encapsulation; decapsulation (with FIPS 203 implicit
  rejection, and the dk hash check); pure ML-DSA/SLH-DSA signing with a
  context string of up to 255 bytes, hedged by default or deterministic
  with `VIRTIO_CRYPTO_QV_SIGN_F_DETERMINISTIC`; verification
  (`VIRTIO_CRYPTO_KEY_REJECTED` for a bad signature). An encapsulation
  key that fails the FIPS 203 modulus check gives `VIRTIO_CRYPTO_ERR`.
* **Backend:** `cryptodev-backend-builtin-pq` is `cryptodev-builtin` with
  the PQ services added (everything else goes to the parent). It is built
  with `--enable-leancrypto` (`CONFIG_QCRYPTO_PQ`, same condition as item
  5). The primitives are leancrypto 1.9.1's, called through
  `crypto/pqc.c` (`include/crypto/pqc.h`); nothing is implemented here.
  The session and operation logic (`backends/cryptodev-pq.c`) has no QOM
  dependency so the unit test drives it directly. Secret buffers are
  cleared before they are freed.
* **Parameter choices:** ML-KEM-1024 was cheap (same code), so it is
  there. leancrypto implements SLH-DSA with SHAKE only, so the SLH-DSA set
  is SLH-DSA-SHAKE-128s (small signatures, slow signing). No HashML-DSA /
  HashSLH-DSA (pre-hash) variants.

*Test:*

* `tests/unit/test-cryptodev-pq.c` (built with leancrypto) runs 21 NIST
  ACVP vectors through the backend's session and operation code:
  key generation for all four algorithms; ML-KEM-768 and -1024
  encapsulation and decapsulation, including an implicit-rejection case;
  the FIPS 203 encapsulation- and decapsulation-key checks; ML-DSA-65 and
  SLH-DSA-SHAKE-128s signing, deterministic and hedged, with context; and
  verification, valid and with a modified message, hint, FORS signature
  and an oversized signature. Vectors are from ACVP-Server commit
  `c719d09ba78c58c8a2083f0967c23fafb2e088bc`
  (`gen-val/json-files/*/internalProjection.json`), extracted by
  `scripts/quantavirt/gen-pq-kat.py` into `tests/unit/pq-kat-vectors.h`.
  The hedged and encapsulation vectors fix the randomness, so for those
  the test installs an RNG returning the vector's bytes
  (`lc_rng_set_seeded`). It also checks round trips, wrong key lengths
  and types, short output buffers, context and flag limits, every
  wrong-session combination, closed and forged session ids, the 256
  session limit, and that a failed operation leaves the output untouched.
* `tests/qtest/virtio-crypto-pq-test.c` drives `virtio-crypto-pci` on x86
  through its virtqueues, as a guest driver would: the vectors again where
  the guest can fix every input (seeded key generation, decapsulation,
  deterministic signing, verification, key checks); round trips with
  device-generated keys; status codes for bad requests; the config space
  and `query-cryptodev`; `NEEDS_RESET` for lengths that do not match the
  guest's buffers or exceed `max_size`; and the negatives: a device
  without the property, and one whose driver did not accept bit 23, show
  no PQ service and refuse PQ requests, and `x-quantavirt-pq=on` with
  plain `cryptodev-builtin` fails. In builds without leancrypto only the
  negatives run; CI checks the rest are skipped there, and that nothing
  is skipped in the PQ build.

*Not covered:*

* **No guest driver.** Nothing in a Linux guest uses these services yet;
  the qtest plays the driver. A Linux `virtio_crypto` patch (new
  `crypto_kem`/`crypto_sig` algorithms, or a misc device) is the next
  step if guests are to use it.
* Encapsulation and hedged signing through the device are checked by
  round trip only: the guest cannot choose their randomness, so their
  vectors run in the unit test.
* Not standardised: no virtio TC proposal has been made, and nothing was
  posted to QEMU lists.
* Only the builtin backend; `cryptodev-vhost-user` and `cryptodev-lkcf`
  do not forward the PQ services. Not tested with KVM or on aarch64
  (`virtio-crypto-device`), only x86 TCG under qtest.
* No migration: virtio-crypto is marked unmigratable upstream, and that
  is unchanged, so a guest with this device cannot be live-migrated.

**QUAC 100 plan.** The guest-visible protocol above is backend-neutral, so
the card is a host-side change only; guests do not change.

* Preferred: a `cryptodev-backend-quac100` that implements the same
  three backend requests as builtin-pq (create session with
  `u.pq_sess_info`, `do_op` with algtype `__com.dyber_pq` and
  `u.pq_op_info`, close session; see `include/system/cryptodev-pq.h`),
  calls the card's host library, and completes asynchronously through
  the existing `cb`/`opaque` path, so QEMU's main loop never waits on the
  card. It advertises only the algorithms the card does in the same
  `qv_kem_algo`/`qv_sig_algo` masks, and could fall back to leancrypto
  for the rest.
* Alternative, if the card's driver must stay out of the QEMU process:
  `cryptodev-vhost-user` to a host daemon that owns the card. That needs
  the vhost-user crypto session messages extended for the PQ services
  (they carry only sym and akcipher sessions today), so it is more work
  on both sides.
* Either way the qtest and the unit test vectors apply unchanged; a
  QUAC 100 CI leg needs the card, so it would run on a self-hosted
  runner.

### Not pursued

* "Required PQ TLS" as an upstream default: it would break every
  existing deployment on distro GnuTLS, so it stays an explicit
  per-credentials opt-in. QuantaVirt turns it on from the agent.
* A "prefer PQ" mode: blocked by GnuTLS issue #1828 (see item 1).

## Boot picture

VMs show the Dyber duck at power-on, before their own system loads.

* **BIOS (i440fx, q35):** QEMU installs `pc-bios/quantavirt-splash.jpg` and
  hands it to SeaBIOS for 1.5 seconds. SeaBIOS shows a picture only while its
  boot menu waits, so ESC opens that menu meanwhile. `-boot menu=off` turns
  the picture and the menu off. Any other `menu=`, `splash=` or
  `splash-time=` replaces the default, and `-nographic` and `-kernel` skip
  it. QEMU takes the picture only from its own firmware directory.
* **UEFI:** the `edk2-x86_64-code.fd`, `edk2-x86_64-secure-code.fd`,
  `edk2-aarch64-code.fd` and `edk2-aarch64-secure-code.fd` in this tree have
  the duck (`roms/quantavirt/Logo.bmp`) in place of the TianoCore logo. They
  are built here from QEMU's pinned EDK II and `roms/edk2-build.config`. A
  distribution's OVMF shows its own logo.
* **Cost:** a VM starts about 1.7 seconds later with SeaBIOS. On q35 and
  i440fx, EDK II waits for the same time, rounded up to 2 seconds. The
  aarch64 `virt` machine does not wait.
* **TPM:** firmware is measured into PCR 0, so a VM that moves to these
  images gets a new PCR 0, as with every firmware update. Secrets sealed to
  the old value have to be sealed again.

`scripts/quantavirt/make-boot-logo.py` draws both pictures from the logo.
After changing `Logo.bmp`, push to a `quantavirt-*` branch and commit the
images the `quantavirt-firmware.yml` workflow built.

*Tests:* `tests/quantavirt/boot-splash.py` compares the screen of real VMs
with the logo: SeaBIOS by default, with `menu=off`, with `-nographic` and with
a picture planted in the working directory, and each of the four EDK II
images. CI runs it on the release package. `fw_cfg-test` checks the options.

## TPMs in virtual machines

A guide to running server and BMC VMs with a post-quantum TPM 2.0:

* [quantatpm.md](quantatpm.md): start here; installing and the first VM
* [quantatpm-server.md](quantatpm-server.md): q35 with UEFI, measured boot,
  attestation, passthrough
* [quantatpm-bmc.md](quantatpm-bmc.md): AST2600 with the TPM on I2C
* [quantatpm-pqc.md](quantatpm-pqc.md): ML-KEM and ML-DSA through TPM
  commands, with an example client
* [quantatpm-operations.md](quantatpm-operations.md): state, backup,
  snapshots, live migration, security
* [quantatpm-testing.md](quantatpm-testing.md): checking a guest, and the
  automated tests
* [quantatpm-troubleshooting.md](quantatpm-troubleshooting.md): messages and
  response codes

## How the QuantaVirt agent should use this build

* Install: unpack the release tarball anywhere (for example as
  `/opt/quantavirt/qemu`); on Ubuntu 24.04 install the runtime packages
  listed in its `share/quantavirt/BUILD-MANIFEST`. Nothing else, GnuTLS
  included, comes from the host.
* Prefer this QEMU: look for `qemu-system-x86_64` (and `qemu-img`) under
  the QuantaVirt install prefix or a configured path before falling back
  to `PATH`, and probe it with `qemu-system-x86_64 -object
  tls-creds-x509,help`. The property `require-pq-kex` is listed only by
  this build; `query-tls-capabilities` then says whether post-quantum TLS
  is usable.
* UEFI: the package ships `share/qemu/edk2-x86_64-code.fd`; the agent can
  use it instead of searching `/usr/share/OVMF`. For Secure Boot it ships
  `edk2-x86_64-secure-code.fd` (q35 with SMM) and, from
  `quantavirt-v11.1.4-3`, `edk2-aarch64-secure-code.fd` (aarch64 `virt`,
  with `edk2-arm-vars.fd` as its empty variable store; firmware descriptor
  `50-edk2-aarch64-secure.json`). QEMU's own aarch64 build has no Secure
  Boot. The QuantaVirt QEMU build is `[build.armvirt.aa64.secure]` in
  `roms/edk2-build.config` (ArmVirtQemu with `SECURE_BOOT_ENABLE` and the
  3 MiB layout, from the pinned `roms/edk2`). The
  `quantavirt-firmware.yml` workflow builds these four images twice and
  requires both builds and the committed blobs to be identical.
* VNC: today the agent starts `-vnc :N` without TLS. With this build it
  should create `tls-creds-x509,...,require-pq-kex=on` and start
  `-vnc :N,tls-creds=...` (VeNCrypt X509) for QuantaVNC viewers.
* Migration: the agent already tunnels migration through its own rustls
  X25519MLKEM768 tunnel and keeps QEMU on a local socket. QEMU's own
  `tls-creds` + `require-pq-kex` on the migration channel adds a second,
  independent PQ layer if wanted.

## CI

`.github/workflows/quantavirt-ci.yml` builds the profile
(`configs/quantavirt/profile.sh`) on ubuntu-24.04 twice: against the
distro GnuTLS 3.8.3, and against GnuTLS 3.8.14 + leancrypto 1.9.1 built
from source and cached. Each build runs `make check-unit`, the PQ TLS unit
test in verbose mode, the migration TLS qtests (`--full`, TLS paths only),
the post-quantum virtio-crypto unit test and qtest (item 7), and, for the
PQ build, the end-to-end chardev check. Actions are pinned by
commit SHA. Upstream's `repo-lockdown` workflow, which closes every pull
request with a "this is a read-only mirror" comment, is removed on this
branch.

`.github/workflows/quantavirt-package.yml` builds the release package
twice in the pinned container, requires the two builds to be identical,
smoke-tests the package in a clean container, and on a `quantavirt-v*` tag
publishes it as a GitHub release (roadmap item 3).
