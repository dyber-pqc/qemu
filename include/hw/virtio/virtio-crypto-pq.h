/*
 * QuantaVirt post-quantum extension to virtio-crypto: wire format
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * *** NOT PART OF THE VIRTIO SPECIFICATION. ***
 *
 * These are experimental, QuantaVirt-only additions to the virtio-crypto
 * device (VIRTIO 1.2, section 5.9).  Nothing here is assigned by the
 * virtio TC: the feature bit, service numbers, opcodes and algorithm
 * numbers may collide with a future specification and will change if
 * the extension is ever standardised.  Upstream QEMU, the Linux driver
 * and other devices know nothing of them.
 *
 * The device offers them only when it is created with
 * "x-quantavirt-pq=on" and its cryptodev backend implements them
 * (cryptodev-backend-builtin-pq).  A driver sees them only after it
 * accepts VIRTIO_CRYPTO_F_QV_PQ; a driver that does not, sees a standard
 * virtio-crypto device.  docs/quantavirt/pq-virtio-crypto.md describes
 * the protocol in prose.
 *
 * All fields are little-endian, as in the rest of virtio-crypto.  This
 * header only uses fixed-size types, so a guest driver can copy it.
 */

#ifndef HW_VIRTIO_CRYPTO_PQ_H
#define HW_VIRTIO_CRYPTO_PQ_H

#include "standard-headers/linux/virtio_crypto.h"

/*
 * Device feature bit.  Bits 0-23 are device-specific; the standard
 * virtio-crypto bits are 0-5 (VIRTIO_CRYPTO_F_REVISION_1 ...).  23 is the
 * highest, the least likely to be assigned.
 */
#define VIRTIO_CRYPTO_F_QV_PQ               23

/*
 * Services: bit numbers in virtio_crypto_config.crypto_services, and the
 * service half of the opcodes.  The standard services are 0-4; 24-31 are
 * treated as an experimental range by this extension.
 */
#define VIRTIO_CRYPTO_SERVICE_QV_KEM        24
#define VIRTIO_CRYPTO_SERVICE_QV_SIG        25

/* Control virtqueue opcodes (same op numbers as the standard services) */
#define VIRTIO_CRYPTO_QV_KEM_CREATE_SESSION \
    VIRTIO_CRYPTO_OPCODE(VIRTIO_CRYPTO_SERVICE_QV_KEM, 0x02)
#define VIRTIO_CRYPTO_QV_KEM_DESTROY_SESSION \
    VIRTIO_CRYPTO_OPCODE(VIRTIO_CRYPTO_SERVICE_QV_KEM, 0x03)
#define VIRTIO_CRYPTO_QV_SIG_CREATE_SESSION \
    VIRTIO_CRYPTO_OPCODE(VIRTIO_CRYPTO_SERVICE_QV_SIG, 0x02)
#define VIRTIO_CRYPTO_QV_SIG_DESTROY_SESSION \
    VIRTIO_CRYPTO_OPCODE(VIRTIO_CRYPTO_SERVICE_QV_SIG, 0x03)

/* Data virtqueue opcodes */
#define VIRTIO_CRYPTO_QV_KEM_KEYGEN \
    VIRTIO_CRYPTO_OPCODE(VIRTIO_CRYPTO_SERVICE_QV_KEM, 0x00)
#define VIRTIO_CRYPTO_QV_KEM_ENCAPS \
    VIRTIO_CRYPTO_OPCODE(VIRTIO_CRYPTO_SERVICE_QV_KEM, 0x01)
#define VIRTIO_CRYPTO_QV_KEM_DECAPS \
    VIRTIO_CRYPTO_OPCODE(VIRTIO_CRYPTO_SERVICE_QV_KEM, 0x02)
#define VIRTIO_CRYPTO_QV_SIG_KEYGEN \
    VIRTIO_CRYPTO_OPCODE(VIRTIO_CRYPTO_SERVICE_QV_SIG, 0x00)
#define VIRTIO_CRYPTO_QV_SIG_SIGN \
    VIRTIO_CRYPTO_OPCODE(VIRTIO_CRYPTO_SERVICE_QV_SIG, 0x01)
#define VIRTIO_CRYPTO_QV_SIG_VERIFY \
    VIRTIO_CRYPTO_OPCODE(VIRTIO_CRYPTO_SERVICE_QV_SIG, 0x02)

/*
 * Algorithms.  The value goes in virtio_crypto_qv_pq_session_para.algo;
 * bit (1 << value) is set in the config masks below.
 */
#define VIRTIO_CRYPTO_QV_NO_ALGO                    0
#define VIRTIO_CRYPTO_QV_KEM_ML_KEM_768             1   /* FIPS 203 */
#define VIRTIO_CRYPTO_QV_KEM_ML_KEM_1024            2   /* FIPS 203 */
#define VIRTIO_CRYPTO_QV_SIG_ML_DSA_65              1   /* FIPS 204 */
#define VIRTIO_CRYPTO_QV_SIG_SLH_DSA_SHAKE_128S     2   /* FIPS 205 */

/* Sizes in bytes (FIPS 203/204/205), part of the protocol */
#define VIRTIO_CRYPTO_QV_ML_KEM_768_PK_LEN          1184
#define VIRTIO_CRYPTO_QV_ML_KEM_768_SK_LEN          2400
#define VIRTIO_CRYPTO_QV_ML_KEM_768_CT_LEN          1088
#define VIRTIO_CRYPTO_QV_ML_KEM_1024_PK_LEN         1568
#define VIRTIO_CRYPTO_QV_ML_KEM_1024_SK_LEN         3168
#define VIRTIO_CRYPTO_QV_ML_KEM_1024_CT_LEN         1568
#define VIRTIO_CRYPTO_QV_ML_KEM_SS_LEN              32
#define VIRTIO_CRYPTO_QV_ML_KEM_SEED_LEN            64  /* d || z */
#define VIRTIO_CRYPTO_QV_ML_DSA_65_PK_LEN           1952
#define VIRTIO_CRYPTO_QV_ML_DSA_65_SK_LEN           4032
#define VIRTIO_CRYPTO_QV_ML_DSA_65_SIG_LEN          3309
#define VIRTIO_CRYPTO_QV_ML_DSA_SEED_LEN            32  /* xi */
#define VIRTIO_CRYPTO_QV_SLH_DSA_SHAKE_128S_PK_LEN  32
#define VIRTIO_CRYPTO_QV_SLH_DSA_SHAKE_128S_SK_LEN  64
#define VIRTIO_CRYPTO_QV_SLH_DSA_SHAKE_128S_SIG_LEN 7856
/* SK.seed || SK.prf || PK.seed */
#define VIRTIO_CRYPTO_QV_SLH_DSA_SHAKE_128S_SEED_LEN 48

/* FIPS 204/205: the signature context string is at most 255 bytes */
#define VIRTIO_CRYPTO_QV_MAX_CTX_LEN                255

/*
 * Configuration space: struct virtio_crypto_qv_pq_config follows
 * struct virtio_crypto_config (at offset 56) when the device was created
 * with x-quantavirt-pq=on.  Its fields, and the QV service bits in
 * crypto_services, read as zero until the driver accepted
 * VIRTIO_CRYPTO_F_QV_PQ.
 */
struct virtio_crypto_qv_pq_config {
    uint32_t kem_algo;      /* 1 << VIRTIO_CRYPTO_QV_KEM_* */
    uint32_t sig_algo;      /* 1 << VIRTIO_CRYPTO_QV_SIG_* */
};

/*
 * Session key type.  A session holds one key, or none.  Which operations
 * a session allows follows from it:
 *
 *   KEM  NONE:    KEM_KEYGEN          SIG  NONE:    SIG_KEYGEN
 *   KEM  PUBLIC:  KEM_ENCAPS          SIG  PUBLIC:  SIG_VERIFY
 *   KEM  PRIVATE: KEM_DECAPS          SIG  PRIVATE: SIG_SIGN
 *
 * The key is the FIPS encoding: ek/dk for ML-KEM, pk/sk for ML-DSA and
 * SLH-DSA, of exactly the length above.
 */
#define VIRTIO_CRYPTO_QV_KEY_TYPE_NONE      0
#define VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC    VIRTIO_CRYPTO_AKCIPHER_KEY_TYPE_PUBLIC
#define VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE   VIRTIO_CRYPTO_AKCIPHER_KEY_TYPE_PRIVATE

/*
 * Control request: struct virtio_crypto_ctrl_header, then this (in place
 * of virtio_crypto_op_ctrl_req.u), then keylen bytes of key, all
 * device-readable.  Device-writable: struct virtio_crypto_session_input.
 * Destroying a session uses struct virtio_crypto_destroy_session_req.
 */
struct virtio_crypto_qv_pq_session_para {
    uint32_t algo;
    uint32_t keytype;
    uint32_t keylen;
    uint32_t padding;
};

struct virtio_crypto_qv_pq_create_session_req {
    struct virtio_crypto_qv_pq_session_para para;
    uint8_t padding[40];
};

/*
 * Data request.  Device-readable: struct virtio_crypto_op_header, this
 * (in place of virtio_crypto_op_data_req.u), src_data_len bytes of src,
 * aux_data_len bytes of aux.  Device-writable: dst_data_len bytes of dst,
 * then struct virtio_crypto_inhdr.
 *
 *   op          src                       aux         dst (output)
 *   KEM_KEYGEN  empty, or seed (d || z)   empty       ek || dk
 *   KEM_ENCAPS  empty                     empty       ct || shared secret
 *   KEM_DECAPS  ct                        empty       shared secret
 *   SIG_KEYGEN  empty, or seed            empty       pk || sk
 *   SIG_SIGN    ctx || message            empty       signature
 *   SIG_VERIFY  ctx || message            signature   nothing
 *
 * ctx_len is the length of the context string at the start of src
 * (SIG_SIGN, SIG_VERIFY only; at most 255).  Signing and verifying are
 * the "pure" ML-DSA.Sign/SLH-DSA.Sign of FIPS 204/205 with that context.
 * An empty src for KEYGEN means the device draws the seed.  A seed is the
 * FIPS key-generation input; it lets a driver re-create a key, and it is
 * as secret as the private key.
 *
 * dst_data_len may be larger than the output; the used length the device
 * reports is the output length plus one (the status byte).  On any status
 * other than VIRTIO_CRYPTO_OK nothing is written to dst.
 *
 * Status:
 *   VIRTIO_CRYPTO_OK
 *   VIRTIO_CRYPTO_BADMSG        a length, ctx_len or flags is wrong for
 *                               the operation (including dst too small)
 *   VIRTIO_CRYPTO_INVSESS       no such session, or the session's service
 *                               or key type does not allow the operation
 *   VIRTIO_CRYPTO_KEY_REJECTED  SIG_VERIFY: the signature is not valid
 *                               (a signature of the wrong length included)
 *   VIRTIO_CRYPTO_NOTSUPP       VIRTIO_CRYPTO_F_QV_PQ was not negotiated
 *   VIRTIO_CRYPTO_ERR           the operation failed (for example an
 *                               ML-KEM key that fails the FIPS 203
 *                               input checks)
 */
#define VIRTIO_CRYPTO_QV_SIGN_F_DETERMINISTIC   (1u << 0)

struct virtio_crypto_qv_pq_data_para {
    uint32_t src_data_len;
    uint32_t aux_data_len;
    uint32_t dst_data_len;
    uint32_t ctx_len;
    uint32_t flags;         /* SIG_SIGN: VIRTIO_CRYPTO_QV_SIGN_F_*; else 0 */
    uint32_t padding;
};

struct virtio_crypto_qv_pq_data_req {
    struct virtio_crypto_qv_pq_data_para para;
    uint8_t padding[24];
};

#endif /* HW_VIRTIO_CRYPTO_PQ_H */
