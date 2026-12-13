/*
 * QuantaVirt post-quantum cryptodev services (experimental)
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The backend side of the post-quantum virtio-crypto extension
 * (include/hw/virtio/virtio-crypto-pq.h): what the device hands a
 * backend, and the session table and operations that
 * cryptodev-backend-builtin-pq runs on leancrypto.  Another backend (a
 * QUAC 100 card, say) implements the same three requests:
 * create_session with op_code VIRTIO_CRYPTO_QV_*_CREATE_SESSION and
 * u.pq_sess_info, do_op with algtype __com.dyber_pq and u.pq_op_info,
 * and close_session.
 */

#ifndef CRYPTODEV_PQ_H
#define CRYPTODEV_PQ_H

#include "qapi/error.h"

/**
 * CryptoDevBackendPQSessionInfo:
 *
 * @algo: VIRTIO_CRYPTO_QV_KEM_* or VIRTIO_CRYPTO_QV_SIG_*, depending on
 *        the session's service (from the create-session opcode)
 * @keytype: VIRTIO_CRYPTO_QV_KEY_TYPE_*
 * @keylen: length of @key
 * @key: the key, as the guest gave it (owned by the device)
 */
typedef struct CryptoDevBackendPQSessionInfo {
    uint32_t algo;
    uint32_t keytype;
    uint32_t keylen;
    uint8_t *key;
} CryptoDevBackendPQSessionInfo;

/**
 * CryptoDevBackendPQOpInfo:
 *
 * One data request; see struct virtio_crypto_qv_pq_data_para.  The
 * device has copied @src and @aux from the guest and checked that the
 * guest's buffer holds @dst_len bytes.  The backend writes its output to
 * @dst and sets @dst_len to the output length.  @dst_size is the size of
 * @dst, set by the device; the device never copies more than that back.
 * All three buffers may hold secrets; the device clears them when the
 * request is done.
 */
typedef struct CryptoDevBackendPQOpInfo {
    uint32_t flags;
    uint32_t ctx_len;
    uint32_t src_len;
    uint32_t aux_len;
    uint32_t dst_len;
    uint32_t dst_size;
    uint8_t *src;
    uint8_t *aux;
    uint8_t *dst;
} CryptoDevBackendPQOpInfo;

/* Session ids of PQ sessions carry this tag, so they never collide with
 * the ids the parent (builtin) backend hands out for its own sessions. */
#define CRYPTODEV_PQ_SESSION_ID_TAG     0x5156505100000000ULL   /* "QVPQ" */
#define CRYPTODEV_PQ_SESSION_ID_MASK    0xffffffff00000000ULL
#define CRYPTODEV_PQ_MAX_SESSIONS       256

typedef struct CryptoDevPQSession CryptoDevPQSession;

typedef struct CryptoDevPQState {
    CryptoDevPQSession *sessions[CRYPTODEV_PQ_MAX_SESSIONS];
} CryptoDevPQState;

/**
 * cryptodev_pq_algos:
 * @kem_algo: output, mask of 1 << VIRTIO_CRYPTO_QV_KEM_* available
 * @sig_algo: output, mask of 1 << VIRTIO_CRYPTO_QV_SIG_* available
 */
void cryptodev_pq_algos(uint32_t *kem_algo, uint32_t *sig_algo);

/**
 * cryptodev_pq_is_session_id:
 * Returns: true if @session_id belongs to a PQ session
 */
static inline bool cryptodev_pq_is_session_id(uint64_t session_id)
{
    return (session_id & CRYPTODEV_PQ_SESSION_ID_MASK) ==
           CRYPTODEV_PQ_SESSION_ID_TAG;
}

/**
 * cryptodev_pq_create_session:
 * @s: session table
 * @op_code: VIRTIO_CRYPTO_QV_KEM_CREATE_SESSION or _SIG_CREATE_SESSION
 * @info: algorithm and key; the key is copied
 * @session_id: output
 * @errp: error object
 *
 * Returns: VIRTIO_CRYPTO_OK, or a negative VIRTIO_CRYPTO_* status
 */
int cryptodev_pq_create_session(CryptoDevPQState *s, uint32_t op_code,
                                const CryptoDevBackendPQSessionInfo *info,
                                uint64_t *session_id, Error **errp);

/**
 * cryptodev_pq_close_session:
 * Returns: VIRTIO_CRYPTO_OK, or -VIRTIO_CRYPTO_INVSESS
 */
int cryptodev_pq_close_session(CryptoDevPQState *s, uint64_t session_id);

/**
 * cryptodev_pq_operation:
 * @s: session table
 * @op_code: a VIRTIO_CRYPTO_QV_* data opcode
 * @session_id: the session
 * @op: buffers; on success op->dst_len is set to the output length
 * @errp: error object
 *
 * Returns: VIRTIO_CRYPTO_OK, or a negative VIRTIO_CRYPTO_* status; see
 * include/hw/virtio/virtio-crypto-pq.h for which status means what
 */
int cryptodev_pq_operation(CryptoDevPQState *s, uint32_t op_code,
                           uint64_t session_id, CryptoDevBackendPQOpInfo *op,
                           Error **errp);

/**
 * cryptodev_pq_cleanup:
 * Close every session in @s.
 */
void cryptodev_pq_cleanup(CryptoDevPQState *s);

#endif /* CRYPTODEV_PQ_H */
