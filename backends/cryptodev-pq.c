/*
 * QuantaVirt post-quantum cryptodev services: sessions and operations
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * The part of cryptodev-backend-builtin-pq that does not depend on QOM,
 * so tests/unit/test-cryptodev-pq.c can drive it directly.  Every length
 * a guest controls is checked here against the algorithm's exact sizes
 * before any buffer is touched; nothing is written to dst unless the
 * operation succeeded.
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "crypto/pqc.h"
#include "system/cryptodev-pq.h"
#include "hw/virtio/virtio-crypto-pq.h"

struct CryptoDevPQSession {
    uint32_t service;           /* VIRTIO_CRYPTO_SERVICE_QV_* */
    uint32_t algo;              /* VIRTIO_CRYPTO_QV_KEM_* / _SIG_* */
    QCryptoPQAlg alg;
    uint32_t keytype;
    uint32_t keylen;
    uint8_t *key;
};

/* Map a guest (service, algo) pair to the crypto layer's algorithm */
static bool cryptodev_pq_alg(uint32_t service, uint32_t algo,
                             QCryptoPQAlg *alg)
{
    if (service == VIRTIO_CRYPTO_SERVICE_QV_KEM) {
        switch (algo) {
        case VIRTIO_CRYPTO_QV_KEM_ML_KEM_768:
            *alg = QCRYPTO_PQ_ALG_ML_KEM_768;
            break;
        case VIRTIO_CRYPTO_QV_KEM_ML_KEM_1024:
            *alg = QCRYPTO_PQ_ALG_ML_KEM_1024;
            break;
        default:
            return false;
        }
    } else if (service == VIRTIO_CRYPTO_SERVICE_QV_SIG) {
        switch (algo) {
        case VIRTIO_CRYPTO_QV_SIG_ML_DSA_65:
            *alg = QCRYPTO_PQ_ALG_ML_DSA_65;
            break;
        case VIRTIO_CRYPTO_QV_SIG_SLH_DSA_SHAKE_128S:
            *alg = QCRYPTO_PQ_ALG_SLH_DSA_SHAKE_128S;
            break;
        default:
            return false;
        }
    } else {
        return false;
    }
    return qcrypto_pq_alg_supported(*alg);
}

void cryptodev_pq_algos(uint32_t *kem_algo, uint32_t *sig_algo)
{
    static const uint32_t kem[] = {
        VIRTIO_CRYPTO_QV_KEM_ML_KEM_768, VIRTIO_CRYPTO_QV_KEM_ML_KEM_1024,
    };
    static const uint32_t sig[] = {
        VIRTIO_CRYPTO_QV_SIG_ML_DSA_65, VIRTIO_CRYPTO_QV_SIG_SLH_DSA_SHAKE_128S,
    };
    QCryptoPQAlg alg;
    size_t i;

    *kem_algo = 0;
    *sig_algo = 0;
    for (i = 0; i < ARRAY_SIZE(kem); i++) {
        if (cryptodev_pq_alg(VIRTIO_CRYPTO_SERVICE_QV_KEM, kem[i], &alg)) {
            *kem_algo |= 1u << kem[i];
        }
    }
    for (i = 0; i < ARRAY_SIZE(sig); i++) {
        if (cryptodev_pq_alg(VIRTIO_CRYPTO_SERVICE_QV_SIG, sig[i], &alg)) {
            *sig_algo |= 1u << sig[i];
        }
    }
}

static void cryptodev_pq_session_free(CryptoDevPQSession *sess)
{
    if (sess->key) {
        qcrypto_pq_memzero(sess->key, sess->keylen);
        g_free(sess->key);
    }
    qcrypto_pq_memzero(sess, sizeof(*sess));
    g_free(sess);
}

int cryptodev_pq_create_session(CryptoDevPQState *s, uint32_t op_code,
                                const CryptoDevBackendPQSessionInfo *info,
                                uint64_t *session_id, Error **errp)
{
    const QCryptoPQAlgInfo *ainfo;
    CryptoDevPQSession *sess;
    uint32_t service, want;
    QCryptoPQAlg alg;
    size_t i;

    switch (op_code) {
    case VIRTIO_CRYPTO_QV_KEM_CREATE_SESSION:
        service = VIRTIO_CRYPTO_SERVICE_QV_KEM;
        break;
    case VIRTIO_CRYPTO_QV_SIG_CREATE_SESSION:
        service = VIRTIO_CRYPTO_SERVICE_QV_SIG;
        break;
    default:
        error_setg(errp, "not a post-quantum create-session opcode: 0x%x",
                   op_code);
        return -VIRTIO_CRYPTO_NOTSUPP;
    }

    if (!cryptodev_pq_alg(service, info->algo, &alg)) {
        error_setg(errp, "unsupported post-quantum %s algorithm %u",
                   service == VIRTIO_CRYPTO_SERVICE_QV_KEM ? "KEM" :
                   "signature", info->algo);
        return -VIRTIO_CRYPTO_NOTSUPP;
    }
    ainfo = qcrypto_pq_alg_info(alg);

    switch (info->keytype) {
    case VIRTIO_CRYPTO_QV_KEY_TYPE_NONE:
        want = 0;
        break;
    case VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC:
        want = ainfo->pk_len;
        break;
    case VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE:
        want = ainfo->sk_len;
        break;
    default:
        error_setg(errp, "%s: unknown key type %u", ainfo->name,
                   info->keytype);
        return -VIRTIO_CRYPTO_ERR;
    }
    if (info->keylen != want || (want && !info->key)) {
        error_setg(errp, "%s: key is %u bytes, not %u", ainfo->name,
                   info->keylen, want);
        return -VIRTIO_CRYPTO_ERR;
    }

    for (i = 0; i < CRYPTODEV_PQ_MAX_SESSIONS; i++) {
        if (!s->sessions[i]) {
            break;
        }
    }
    if (i == CRYPTODEV_PQ_MAX_SESSIONS) {
        error_setg(errp, "all %d post-quantum sessions are in use",
                   CRYPTODEV_PQ_MAX_SESSIONS);
        return -VIRTIO_CRYPTO_NOSPC;
    }

    sess = g_new0(CryptoDevPQSession, 1);
    sess->service = service;
    sess->algo = info->algo;
    sess->alg = alg;
    sess->keytype = info->keytype;
    sess->keylen = info->keylen;
    sess->key = want ? g_memdup2(info->key, want) : NULL;
    s->sessions[i] = sess;

    *session_id = CRYPTODEV_PQ_SESSION_ID_TAG | i;
    return VIRTIO_CRYPTO_OK;
}

static CryptoDevPQSession *cryptodev_pq_find(CryptoDevPQState *s,
                                             uint64_t session_id)
{
    uint64_t index = session_id & ~CRYPTODEV_PQ_SESSION_ID_MASK;

    if (!cryptodev_pq_is_session_id(session_id) ||
        index >= CRYPTODEV_PQ_MAX_SESSIONS) {
        return NULL;
    }
    return s->sessions[index];
}

int cryptodev_pq_close_session(CryptoDevPQState *s, uint64_t session_id)
{
    CryptoDevPQSession *sess = cryptodev_pq_find(s, session_id);

    if (!sess) {
        return -VIRTIO_CRYPTO_INVSESS;
    }
    s->sessions[session_id & ~CRYPTODEV_PQ_SESSION_ID_MASK] = NULL;
    cryptodev_pq_session_free(sess);
    return VIRTIO_CRYPTO_OK;
}

void cryptodev_pq_cleanup(CryptoDevPQState *s)
{
    size_t i;

    for (i = 0; i < CRYPTODEV_PQ_MAX_SESSIONS; i++) {
        if (s->sessions[i]) {
            cryptodev_pq_session_free(s->sessions[i]);
            s->sessions[i] = NULL;
        }
    }
}

/* Which opcodes a session allows, from its service and key type */
static bool cryptodev_pq_op_allowed(const CryptoDevPQSession *sess,
                                    uint32_t op_code)
{
    switch (op_code) {
    case VIRTIO_CRYPTO_QV_KEM_KEYGEN:
    case VIRTIO_CRYPTO_QV_KEM_ENCAPS:
    case VIRTIO_CRYPTO_QV_KEM_DECAPS:
        if (sess->service != VIRTIO_CRYPTO_SERVICE_QV_KEM) {
            return false;
        }
        break;
    case VIRTIO_CRYPTO_QV_SIG_KEYGEN:
    case VIRTIO_CRYPTO_QV_SIG_SIGN:
    case VIRTIO_CRYPTO_QV_SIG_VERIFY:
        if (sess->service != VIRTIO_CRYPTO_SERVICE_QV_SIG) {
            return false;
        }
        break;
    default:
        return false;
    }

    switch (op_code) {
    case VIRTIO_CRYPTO_QV_KEM_KEYGEN:
    case VIRTIO_CRYPTO_QV_SIG_KEYGEN:
        return sess->keytype == VIRTIO_CRYPTO_QV_KEY_TYPE_NONE;
    case VIRTIO_CRYPTO_QV_KEM_ENCAPS:
    case VIRTIO_CRYPTO_QV_SIG_VERIFY:
        return sess->keytype == VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC;
    default:
        return sess->keytype == VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE;
    }
}

static int cryptodev_pq_keygen(CryptoDevPQSession *sess,
                               CryptoDevBackendPQOpInfo *op, Error **errp)
{
    const QCryptoPQAlgInfo *ainfo = qcrypto_pq_alg_info(sess->alg);
    size_t out_len = ainfo->pk_len + ainfo->sk_len;
    g_autofree uint8_t *out = NULL;

    if ((op->src_len != 0 && op->src_len != ainfo->seed_len) ||
        op->aux_len != 0 || op->dst_len < out_len) {
        error_setg(errp, "%s key generation: seed %u bytes (want 0 or %zu), "
                   "output buffer %u bytes (want %zu)", ainfo->name,
                   op->src_len, ainfo->seed_len, op->dst_len, out_len);
        return -VIRTIO_CRYPTO_BADMSG;
    }

    out = g_malloc(out_len);
    if (qcrypto_pq_keygen(sess->alg, op->src_len ? op->src : NULL,
                          op->src_len, out, out + ainfo->pk_len, errp) < 0) {
        qcrypto_pq_memzero(out, out_len);
        return -VIRTIO_CRYPTO_ERR;
    }
    memcpy(op->dst, out, out_len);
    qcrypto_pq_memzero(out, out_len);
    op->dst_len = out_len;
    return VIRTIO_CRYPTO_OK;
}

static int cryptodev_pq_encaps(CryptoDevPQSession *sess,
                               CryptoDevBackendPQOpInfo *op, Error **errp)
{
    const QCryptoPQAlgInfo *ainfo = qcrypto_pq_alg_info(sess->alg);
    size_t out_len = ainfo->ct_len + ainfo->ss_len;
    g_autofree uint8_t *out = NULL;

    if (op->src_len != 0 || op->aux_len != 0 || op->dst_len < out_len) {
        error_setg(errp, "%s encapsulation: output buffer %u bytes "
                   "(want %zu), no input", ainfo->name, op->dst_len, out_len);
        return -VIRTIO_CRYPTO_BADMSG;
    }

    out = g_malloc(out_len);
    if (qcrypto_pq_kem_encaps(sess->alg, sess->key, out, out + ainfo->ct_len,
                              errp) < 0) {
        qcrypto_pq_memzero(out, out_len);
        return -VIRTIO_CRYPTO_ERR;
    }
    memcpy(op->dst, out, out_len);
    qcrypto_pq_memzero(out, out_len);
    op->dst_len = out_len;
    return VIRTIO_CRYPTO_OK;
}

static int cryptodev_pq_decaps(CryptoDevPQSession *sess,
                               CryptoDevBackendPQOpInfo *op, Error **errp)
{
    const QCryptoPQAlgInfo *ainfo = qcrypto_pq_alg_info(sess->alg);
    uint8_t ss[32];

    QEMU_BUILD_BUG_ON(sizeof(ss) != VIRTIO_CRYPTO_QV_ML_KEM_SS_LEN);
    if (op->src_len != ainfo->ct_len || op->aux_len != 0 ||
        op->dst_len < ainfo->ss_len || ainfo->ss_len != sizeof(ss)) {
        error_setg(errp, "%s decapsulation: ciphertext %u bytes (want %zu), "
                   "output buffer %u bytes (want %zu)", ainfo->name,
                   op->src_len, ainfo->ct_len, op->dst_len, ainfo->ss_len);
        return -VIRTIO_CRYPTO_BADMSG;
    }

    if (qcrypto_pq_kem_decaps(sess->alg, sess->key, op->src, ss, errp) < 0) {
        qcrypto_pq_memzero(ss, sizeof(ss));
        return -VIRTIO_CRYPTO_ERR;
    }
    memcpy(op->dst, ss, sizeof(ss));
    qcrypto_pq_memzero(ss, sizeof(ss));
    op->dst_len = sizeof(ss);
    return VIRTIO_CRYPTO_OK;
}

static int cryptodev_pq_check_ctx(const QCryptoPQAlgInfo *ainfo,
                                  const CryptoDevBackendPQOpInfo *op,
                                  Error **errp)
{
    if (op->ctx_len > VIRTIO_CRYPTO_QV_MAX_CTX_LEN ||
        op->ctx_len > op->src_len) {
        error_setg(errp, "%s: context is %u bytes, input %u bytes",
                   ainfo->name, op->ctx_len, op->src_len);
        return -VIRTIO_CRYPTO_BADMSG;
    }
    return 0;
}

static int cryptodev_pq_sign(CryptoDevPQSession *sess,
                             CryptoDevBackendPQOpInfo *op, Error **errp)
{
    const QCryptoPQAlgInfo *ainfo = qcrypto_pq_alg_info(sess->alg);
    g_autofree uint8_t *sig = NULL;
    int ret;

    ret = cryptodev_pq_check_ctx(ainfo, op, errp);
    if (ret < 0) {
        return ret;
    }
    if (op->aux_len != 0 || op->dst_len < ainfo->sig_len ||
        (op->flags & ~VIRTIO_CRYPTO_QV_SIGN_F_DETERMINISTIC)) {
        error_setg(errp, "%s signing: output buffer %u bytes (want %zu), "
                   "flags 0x%x", ainfo->name, op->dst_len, ainfo->sig_len,
                   op->flags);
        return -VIRTIO_CRYPTO_BADMSG;
    }

    sig = g_malloc(ainfo->sig_len);
    if (qcrypto_pq_sign(sess->alg, sess->key, op->src, op->ctx_len,
                        op->src + op->ctx_len, op->src_len - op->ctx_len,
                        op->flags & VIRTIO_CRYPTO_QV_SIGN_F_DETERMINISTIC,
                        sig, errp) < 0) {
        return -VIRTIO_CRYPTO_ERR;
    }
    memcpy(op->dst, sig, ainfo->sig_len);
    op->dst_len = ainfo->sig_len;
    return VIRTIO_CRYPTO_OK;
}

static int cryptodev_pq_verify(CryptoDevPQSession *sess,
                               CryptoDevBackendPQOpInfo *op, Error **errp)
{
    const QCryptoPQAlgInfo *ainfo = qcrypto_pq_alg_info(sess->alg);
    int ret;

    ret = cryptodev_pq_check_ctx(ainfo, op, errp);
    if (ret < 0) {
        return ret;
    }
    if (op->flags != 0) {
        error_setg(errp, "%s verification: flags 0x%x", ainfo->name,
                   op->flags);
        return -VIRTIO_CRYPTO_BADMSG;
    }

    /* A signature of the wrong length is an invalid signature */
    if (qcrypto_pq_verify(sess->alg, sess->key, op->src, op->ctx_len,
                          op->src + op->ctx_len, op->src_len - op->ctx_len,
                          op->aux, op->aux_len, errp) < 0) {
        return -VIRTIO_CRYPTO_KEY_REJECTED;
    }
    op->dst_len = 0;
    return VIRTIO_CRYPTO_OK;
}

int cryptodev_pq_operation(CryptoDevPQState *s, uint32_t op_code,
                           uint64_t session_id, CryptoDevBackendPQOpInfo *op,
                           Error **errp)
{
    CryptoDevPQSession *sess = cryptodev_pq_find(s, session_id);

    if (!sess) {
        error_setg(errp, "no post-quantum session 0x%" PRIx64, session_id);
        return -VIRTIO_CRYPTO_INVSESS;
    }
    if (!cryptodev_pq_op_allowed(sess, op_code)) {
        error_setg(errp, "opcode 0x%x is not allowed on session 0x%" PRIx64
                   " (service %u, key type %u)", op_code, session_id,
                   sess->service, sess->keytype);
        return -VIRTIO_CRYPTO_INVSESS;
    }
    /* Lengths must match their buffers (the device guarantees this) */
    if ((op->src_len && !op->src) || (op->aux_len && !op->aux) ||
        (op->dst_len && !op->dst)) {
        error_setg(errp, "malformed post-quantum request");
        return -VIRTIO_CRYPTO_BADMSG;
    }

    switch (op_code) {
    case VIRTIO_CRYPTO_QV_KEM_KEYGEN:
    case VIRTIO_CRYPTO_QV_SIG_KEYGEN:
        if (op->flags || op->ctx_len) {
            error_setg(errp, "key generation takes no flags or context");
            return -VIRTIO_CRYPTO_BADMSG;
        }
        return cryptodev_pq_keygen(sess, op, errp);
    case VIRTIO_CRYPTO_QV_KEM_ENCAPS:
    case VIRTIO_CRYPTO_QV_KEM_DECAPS:
        if (op->flags || op->ctx_len) {
            error_setg(errp, "KEM operations take no flags or context");
            return -VIRTIO_CRYPTO_BADMSG;
        }
        if (op_code == VIRTIO_CRYPTO_QV_KEM_ENCAPS) {
            return cryptodev_pq_encaps(sess, op, errp);
        }
        return cryptodev_pq_decaps(sess, op, errp);
    case VIRTIO_CRYPTO_QV_SIG_SIGN:
        return cryptodev_pq_sign(sess, op, errp);
    case VIRTIO_CRYPTO_QV_SIG_VERIFY:
        return cryptodev_pq_verify(sess, op, errp);
    default:
        g_assert_not_reached();
    }
}
