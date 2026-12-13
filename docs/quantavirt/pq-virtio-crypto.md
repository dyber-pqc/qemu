# Post-quantum virtio-crypto (QuantaVirt extension)

**Experimental. Not part of the virtio specification.** The feature bit,
service numbers, opcodes and algorithm numbers below were chosen by
QuantaVirt, not assigned by the virtio TC. They may collide with a future
specification and will change if the extension is ever standardised.
Upstream QEMU and the upstream Linux `virtio_crypto` driver know nothing
of them. The C definitions are in `include/hw/virtio/virtio-crypto-pq.h`,
which uses fixed-size types only so a guest driver can copy it. Status and
coverage are in item 7 of `README.md`.

All fields are little-endian, as in the rest of virtio-crypto (VIRTIO 1.2
section 5.9). Everything not described here is standard virtio-crypto.

## Enabling it

```
-object cryptodev-backend-builtin-pq,id=pq0
-device virtio-crypto-pci,cryptodev=pq0,x-quantavirt-pq=on
```

`x-quantavirt-pq` defaults to off; the device is then upstream
virtio-crypto. With it on, the backend must provide the PQ services, or
the device fails to realize.

## Feature bit and configuration

* `VIRTIO_CRYPTO_F_QV_PQ` = **23**. Offered only with `x-quantavirt-pq=on`.
* `crypto_services` gets bits **24** (`VIRTIO_CRYPTO_SERVICE_QV_KEM`) and
  **25** (`VIRTIO_CRYPTO_SERVICE_QV_SIG`).
* The configuration space grows from 56 to 64 bytes. At offset 56:

  ```c
  struct virtio_crypto_qv_pq_config {
      le32 kem_algo;      /* bit (1 << algorithm) per KEM available */
      le32 sig_algo;      /* bit (1 << algorithm) per signature available */
  };
  ```

Until the driver accepts bit 23, the two service bits and both masks read
as zero, and every PQ request (control or data) is answered with
`VIRTIO_CRYPTO_NOTSUPP` (`VIRTIO_CRYPTO_ERR` for destroy-session, as for
any failed destroy).

## Algorithms

| Service | Value | Algorithm | pk | sk | ct / sig | Seed |
| --- | --- | --- | --- | --- | --- | --- |
| KEM | 1 | ML-KEM-768 (FIPS 203) | 1184 | 2400 | ct 1088, ss 32 | 64: `d \|\| z` |
| KEM | 2 | ML-KEM-1024 (FIPS 203) | 1568 | 3168 | ct 1568, ss 32 | 64: `d \|\| z` |
| SIG | 1 | ML-DSA-65 (FIPS 204) | 1952 | 4032 | sig 3309 | 32: `xi` |
| SIG | 2 | SLH-DSA-SHAKE-128s (FIPS 205) | 32 | 64 | sig 7856 | 48: `SK.seed \|\| SK.prf \|\| PK.seed` |

Keys are the FIPS encodings (ek/dk for ML-KEM). Signing and verification
are the pure `ML-DSA.Sign` / `SLH-DSA.Sign` of FIPS 204/205 with a context
string of 0 to 255 bytes; the pre-hash variants are not offered.

## Opcodes

`VIRTIO_CRYPTO_OPCODE(service, op)` is `service << 8 | op`.

| Queue | Opcode | Value |
| --- | --- | --- |
| control | `VIRTIO_CRYPTO_QV_KEM_CREATE_SESSION` | `0x1802` |
| control | `VIRTIO_CRYPTO_QV_KEM_DESTROY_SESSION` | `0x1803` |
| control | `VIRTIO_CRYPTO_QV_SIG_CREATE_SESSION` | `0x1902` |
| control | `VIRTIO_CRYPTO_QV_SIG_DESTROY_SESSION` | `0x1903` |
| data | `VIRTIO_CRYPTO_QV_KEM_KEYGEN` | `0x1800` |
| data | `VIRTIO_CRYPTO_QV_KEM_ENCAPS` | `0x1801` |
| data | `VIRTIO_CRYPTO_QV_KEM_DECAPS` | `0x1802` |
| data | `VIRTIO_CRYPTO_QV_SIG_KEYGEN` | `0x1900` |
| data | `VIRTIO_CRYPTO_QV_SIG_SIGN` | `0x1901` |
| data | `VIRTIO_CRYPTO_QV_SIG_VERIFY` | `0x1902` |

## Sessions (control queue)

Create: device-readable `struct virtio_crypto_ctrl_header`, then this in
place of the 56-byte `virtio_crypto_op_ctrl_req.u`, then `keylen` bytes of
key; device-writable `struct virtio_crypto_session_input` (16 bytes).

```c
struct virtio_crypto_qv_pq_session_para {
    le32 algo;          /* table above */
    le32 keytype;       /* 0 none, 1 public, 2 private */
    le32 keylen;        /* 0, or exactly the pk/sk length */
    le32 padding;
};
struct virtio_crypto_qv_pq_create_session_req {
    struct virtio_crypto_qv_pq_session_para para;
    u8 padding[40];
};
```

The key type decides what the session can do:

| Key | KEM session | SIG session |
| --- | --- | --- |
| none | KEYGEN | KEYGEN |
| public | ENCAPS | VERIFY |
| private | DECAPS | SIGN |

Errors: unknown algorithm gives `NOTSUPP`; a wrong key type or length,
a key over 8192 bytes, or a full session table (256 per backend) gives
`ERR`. Destroy uses the standard `struct virtio_crypto_destroy_session_req`
and a one-byte status.

## Operations (data queue)

Device-readable: `struct virtio_crypto_op_header` (opcode, session id),
then this in place of the 48-byte `virtio_crypto_op_data_req.u`, then
`src_data_len` bytes of src, then `aux_data_len` bytes of aux.
Device-writable: `dst_data_len` bytes of dst, then the one-byte
`struct virtio_crypto_inhdr`.

```c
struct virtio_crypto_qv_pq_data_para {
    le32 src_data_len;
    le32 aux_data_len;
    le32 dst_data_len;
    le32 ctx_len;       /* SIGN/VERIFY: context length at the start of src */
    le32 flags;         /* SIGN: bit 0 = deterministic; otherwise 0 */
    le32 padding;
};
struct virtio_crypto_qv_pq_data_req {
    struct virtio_crypto_qv_pq_data_para para;
    u8 padding[24];
};
```

| Op | src | aux | dst (output) |
| --- | --- | --- | --- |
| KEM_KEYGEN | empty, or the seed | empty | ek \|\| dk |
| KEM_ENCAPS | empty | empty | ct \|\| shared secret |
| KEM_DECAPS | ct | empty | shared secret |
| SIG_KEYGEN | empty, or the seed | empty | pk \|\| sk |
| SIG_SIGN | ctx \|\| message | empty | signature |
| SIG_VERIFY | ctx \|\| message | signature | nothing |

An empty src for KEYGEN means the device draws the seed from its DRBG. A
seed lets a driver re-create a key; it is as secret as the private key.
Signing is hedged (FIPS 204/205 randomised) unless
`VIRTIO_CRYPTO_QV_SIGN_F_DETERMINISTIC` is set. Decapsulation of a
modified ciphertext returns the FIPS 203 implicit-rejection secret with
status OK, as the standard requires.

`dst_data_len` may be larger than the output. The used length is the
output length plus one (the status byte). On any status other than OK
nothing is written to dst.

| Status | Meaning |
| --- | --- |
| `VIRTIO_CRYPTO_OK` | done |
| `VIRTIO_CRYPTO_BADMSG` | a length, `ctx_len` or `flags` is wrong for the operation, or dst is too small |
| `VIRTIO_CRYPTO_INVSESS` | no such session, or its service or key type does not allow the operation |
| `VIRTIO_CRYPTO_KEY_REJECTED` | VERIFY: the signature is not valid (a signature of the wrong length included) |
| `VIRTIO_CRYPTO_NOTSUPP` | bit 23 was not negotiated |
| `VIRTIO_CRYPTO_ERR` | the operation failed, e.g. an ML-KEM key that fails the FIPS 203 input checks |

A request whose lengths exceed the backend's `max_size` (1 MiB for the
builtin backend), or do not fit the buffers the driver supplied, is a
driver bug: the device sets `VIRTIO_CONFIG_S_NEEDS_RESET` and returns
nothing, as virtio-crypto does for its standard requests.

## For backend writers

A cryptodev backend provides the services by setting
`QCRYPTODEV_BACKEND_SERVICE_TYPE___COM_DYBER_KEM` / `_SIG` in
`conf.crypto_services` and the algorithm masks in `conf.qv_kem_algo` /
`conf.qv_sig_algo`, and handling: `create_session` with op_code
`VIRTIO_CRYPTO_QV_*_CREATE_SESSION` and `u.pq_sess_info`; `do_op` with
algtype `__com.dyber_pq` and `u.pq_op_info`; `close_session`. The device
has already copied src/aux and sized dst; the backend sets
`pq_op_info->dst_len` to the output length and must not exceed
`dst_size`. See `include/system/cryptodev-pq.h` and
`backends/cryptodev-builtin-pq.c`.
