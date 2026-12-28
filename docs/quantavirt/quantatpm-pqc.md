# Post-quantum commands of a TPM

Part of the [QuantaTPM guide](quantatpm.md). This page is for people who
write software that uses ML-KEM and ML-DSA through a TPM. Everything here
follows the TCG TPM 2.0 Library Specification, version 1.85; no vendor
commands are needed.

## Overview

| To do | Command |
|---|---|
| Find out what a TPM can do | `TPM2_GetCapability` |
| Make an ML-KEM or ML-DSA key | `TPM2_CreatePrimary`, `TPM2_Create`, `TPM2_CreateLoaded` |
| Agree on a secret | `TPM2_Encapsulate` (0x1A7), `TPM2_Decapsulate` (0x1A8) |
| Sign a message | `TPM2_SignSequenceStart` (0x1AA), `TPM2_SequenceUpdate` (0x15C), `TPM2_SignSequenceComplete` (0x1A4) |
| Verify a message | `TPM2_VerifySequenceStart` (0x1A9), `TPM2_SequenceUpdate`, `TPM2_VerifySequenceComplete` (0x1A3) |
| Sign or verify a digest | `TPM2_SignDigest` (0x1A6), `TPM2_VerifyDigestSignature` (0x1A5) |
| Attest with an ML-DSA key | `TPM2_Quote`, `TPM2_Certify` and the other attestation commands |

`TPM2_Sign` and `TPM2_VerifySignature` do not support ML-DSA. That is the
specification's choice: ML-DSA signs messages, not digests, and a message may
be larger than one command.

| Algorithm | Number | Parameter sets |
|---|---|---|
| `TPM_ALG_MLKEM` | 0x00A0 | 1: ML-KEM-512, 2: 768, 3: 1024 |
| `TPM_ALG_MLDSA` | 0x00A1 | 1: ML-DSA-44, 2: 65, 3: 87 |
| `TPM_ALG_HASH_MLDSA` | 0x00A2 | The same sets, for messages hashed beforehand |

## Client software

`tpm2-tools` and the usual libraries do not know these commands yet, so the
examples build them byte by byte. There are two in this repository:

| Example | Language | Use |
|---|---|---|
| [`tpm-pqc-example.py`](../../tests/quantavirt/tpm-pqc-example.py) | Python 3, no packages | Read this first. It writes keys and signatures to files. |
| [`tpm-pqc-check.c`](../../tests/quantavirt/tpm-pqc-check.c) | C, one file | A self-check that runs anywhere; also shows chunked CRB transfers |

Both talk to `/dev/tpmrm0`: open it, write one whole command with one
`write()`, and read the response with one `read()`. Use `tpmrm0` and not
`tpm0`: the kernel's resource manager then swaps keys in and out, and cleans
up when your program ends.

To try the Python example without a VM, start the simulator with a TCP
socket:

```sh
mkdir -p /tmp/qtpm
quantatpm-sim socket --tpm2 --tpmstate dir=/tmp/qtpm \
    --server type=tcp,port=2321 --ctrl type=tcp,port=2322 \
    --flags not-need-init,startup-clear -d
python3 tpm-pqc-example.py --tpm 127.0.0.1:2321 kem
```

## The format of a command

All integers are big-endian.

| Command | Bytes | Response | Bytes |
|---|---|---|---|
| Tag: 0x8001, or 0x8002 with authorization | 2 | Tag, the same | 2 |
| Size of the whole command | 4 | Size of the whole response | 4 |
| Command code | 4 | Response code, 0 for success | 4 |
| Handles | 4 each | Handle, if the command returns one | 4 |
| Size of the authorization area (tag 0x8002) | 4 | Size of the parameters (tag 0x8002) | 4 |
| Authorizations | | Parameters | |
| Parameters | | Authorizations (tag 0x8002) | |

An authorization with an empty password is these nine bytes, once per handle
that needs one:

```
40 00 00 09   TPM_RS_PW
00 00         no nonce
00            no attributes
00 00         empty password
```

Below, "sized" means a 16-bit size followed by that many bytes, which the
specification calls a TPM2B. If a command fails, the response is only the
ten-byte header.

## Creating a key

`TPM2_CreatePrimary` (0x131) takes one handle, the hierarchy, with an
authorization. Its parameters are:

| Parameter | For a key without password |
|---|---|
| `inSensitive` (sized) | `00 04 00 00 00 00` |
| `inPublic` (sized) | The template below |
| `outsideInfo` (sized) | `00 00` |
| `creationPCR` | `00 00 00 00` |

The template, field by field:

| Field | ML-KEM-1024 | ML-DSA-65 |
|---|---|---|
| Type (2) | `00 A0` | `00 A1` |
| Name algorithm (2) | `00 0B`, SHA-256 | `00 0B` |
| Attributes (4) | `00 02 00 72` | `00 04 00 72` |
| Policy (sized) | `00 00` | `00 00` |
| Symmetric algorithm (2) | `00 10`, none | |
| Parameter set (2) | `00 03` | `00 02` |
| `allowExternalMu` (1) | | `00` |
| Unique (sized) | `00 00` | `00 00` |

The attributes are `fixedTPM`, `fixedParent`, `sensitiveDataOrigin` and
`userWithAuth` (0x72), plus `decrypt` (bit 17) for ML-KEM or `sign` (bit 18)
for ML-DSA. Variations:

* **An attestation key** has `restricted` (bit 16) too: `00 05 00 72`. It
  signs only what the TPM made itself, such as quotes.
* **An ML-KEM storage key**, a parent for other keys, has `restricted` and
  needs AES as the symmetric algorithm: attributes `00 03 00 72`, then
  `00 06 01 00 00 43` (AES, 256 bits, CFB) in place of `00 10`.
* **HashML-DSA** has the hash algorithm (2 bytes) in place of
  `allowExternalMu`.

The response has the new key's handle, then the same template with `unique`
filled in: that is the raw public key of FIPS 203 or FIPS 204.

A primary key is derived from the TPM's seed and the template. The same
template gives the same key until the TPM is cleared, so there is no need to
store it.

## ML-KEM

```
sender (needs the public key)          owner of the key
TPM2_Encapsulate(key)
  -> secret, ciphertext   ---------->  TPM2_Decapsulate(key, ciphertext)
                                         -> the same secret
```

* `TPM2_Encapsulate` takes the key's handle and nothing else. No
  authorization is needed, because it only uses the public part. It returns
  the shared secret and then the ciphertext, both sized.
* `TPM2_Decapsulate` takes the key's handle, authorized, and the sized
  ciphertext. It returns the sized secret.

The sender rarely has a TPM. Any FIPS 203 implementation can encapsulate to
the raw public key.

**A changed ciphertext is not an error.** `TPM2_Decapsulate` then returns
another secret, as FIPS 203 demands. Confirm the key before you rely on it:
derive keys from the secret and check a MAC. And never use the secret as an
encryption key directly; put it through a key derivation function together with
the ciphertext and the context.

## ML-DSA

Signing takes three steps, because the message may be long:

1. **`TPM2_SignSequenceStart`**: the key's handle, without authorization; a
   sized password for the sequence, here empty; the sized context string.
   Returns a handle for the sequence.
2. **`TPM2_SequenceUpdate`**: the sequence's handle, authorized; up to 1,024
   bytes of the message, sized. Repeat as often as needed.
3. **`TPM2_SignSequenceComplete`**: the handles of the sequence and of the
   key, both authorized; the sized rest of the message, which may be empty.
   Returns the signature: algorithm (2), then the sized signature of FIPS 204.

Verifying is the same with `TPM2_VerifySequenceStart`, which has one more
sized field, a hint, between password and context; it is empty for ML-DSA. The
whole message goes through `TPM2_SequenceUpdate`, and
`TPM2_VerifySequenceComplete` takes the signature: the handles of the sequence,
authorized, and of the key, not authorized. A wrong signature gives 0x1DB
(`TPM_RC_SIGNATURE`).

**The context string** is part of what is signed. Use a different one for each
purpose, such as `example-firmware-v1`, so that a signature made for one cannot
be used for another. The verifier needs the same string. It has at most 255
bytes and is not secret.

**Randomness.** Two signatures over the same message differ. Do not compare
signatures; verify them.

### Digests

`TPM2_SignDigest` signs something already hashed. For a HashML-DSA key that is
a digest made with the key's hash algorithm. For a pure ML-DSA key it is the
64-byte value mu that FIPS 204 defines, and the key must have been created
with `allowExternalMu` set.

Most software should not need this. HashML-DSA and ML-DSA signatures are not
interchangeable, and with an external mu the TPM cannot know what it signs.

### Checking a signature with OpenSSL

OpenSSL 3.5 and later has ML-DSA. The Python example writes the public key in
the format OpenSSL reads:

```sh
python3 tpm-pqc-example.py sign FILE            # key.pem, signature.bin
openssl pkeyutl -verify -pubin -inkey key.pem -rawin -in FILE \
    -sigfile signature.bin -pkeyopt context-string:example
```

`example` is the context string the script uses. Without it OpenSSL reports
a verification failure, as it should.

## A quote signed with ML-DSA

`TPM2_Quote` works with an ML-DSA attestation key as with any other. Pass
`TPM_ALG_NULL` as the scheme. The signature covers the returned attestation
structure, with an empty context string:

```sh
python3 tpm-pqc-example.py quote 00112233       # key.pem, quote.bin, signature.bin
openssl pkeyutl -verify -pubin -inkey key.pem -rawin -in quote.bin \
    -sigfile signature.bin
```

A verifier must do more than check the signature. `quote()` in the example has
these steps as well:

1. The structure starts with 0xFF544347, which marks it as made by a TPM, and
   the type 0x8018, a quote.
2. `extraData` is the nonce the verifier sent. Otherwise the quote may be old.
3. The PCR digest equals the hash of the PCR values the verifier was given.

What remains is to know that the key belongs to a TPM you trust. For that,
tie the attestation key to the TPM's endorsement key, with
`TPM2_MakeCredential` and `TPM2_ActivateCredential`, as with classical keys.

**Which hash?** A pure ML-DSA key has no hash algorithm for the PCR digest,
and the specification does not name one. `quantatpm-sim` uses the key's name
algorithm, SHA-256 in these examples. Other TPMs may differ, so a verifier
should not hard-code this without checking.

## Sizes

In bytes:

| | Public key | Ciphertext | Signature | Shared secret |
|---|---|---|---|---|
| ML-KEM-512 | 800 | 768 | | 32 |
| ML-KEM-768 | 1,184 | 1,088 | | 32 |
| ML-KEM-1024 | 1,568 | 1,568 | | 32 |
| ML-DSA-44 | 1,312 | | 2,420 | |
| ML-DSA-65 | 1,952 | | 3,309 | |
| ML-DSA-87 | 2,592 | | 4,627 | |
| For comparison: ECDSA P-256 | 64 | | 64 | |
| RSA-2048 | 256 | | 256 | |

A command or response has to fit the interface's buffer, with some 30 bytes
for header and authorization:

| Interface | Buffer | ML-KEM-1024 | ML-DSA-65 signature | ML-DSA-87 signature |
|---|---|---|---|---|
| `tpm-crb` | 3,968 bytes, larger in chunks | yes | yes | in chunks only |
| `tpm-tis`, `tpm-tis-i2c` | 4,096 bytes | yes | yes | no |

If it does not fit, the command fails with 0x95 (`TPM_RC_SIZE`). A signature
sequence is used up by then, so start again with another key. Ask the TPM
for its limit with property 0x11F (`TPM_PT_MAX_RESPONSE_SIZE`).

### ML-DSA-87 and chunks

ML-DSA-87 keys can be made on every interface, but signing with one needs
`tpm-crb` and a driver that transfers in chunks. Linux's does not yet. To try
it anyway:

```sh
sh tpm-guest-check.sh mldsa-87
```

This unbinds the kernel's driver, drives the registers itself through
`/dev/mem`, and binds the driver again. Afterwards the kernel may call the same
TPM `/dev/tpm1` and `/dev/tpmrm1`. `crb_transfer()` in `tpm-pqc-check.c` shows
what a driver has to do:

1. Write as much of the command as fits. If more follows, set
   `nextChunk` in the start register and wait until it reads as 0.
2. After the last piece, set `start` and wait.
3. Read the response's first ten bytes for its size, then the rest,
   with `nextChunk` between two pieces.

Unless you need security category 5, use ML-DSA-65: it works on every
interface with today's drivers.

## Speed

The simulator does each of these operations in a few milliseconds on a PC.
That is the speed of the PC. It says nothing about the part; do not derive
time-outs from it.
