/*
 * QEMU Crypto post-quantum KEM and signature primitives (leancrypto)
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "crypto/pqc.h"

#include <leancrypto.h>

static const QCryptoPQAlgInfo qcrypto_pq_algs[QCRYPTO_PQ_ALG__MAX] = {
    [QCRYPTO_PQ_ALG_ML_KEM_768] = {
        .name = "ML-KEM-768", .is_kem = true,
        .pk_len = 1184, .sk_len = 2400, .ct_len = 1088, .ss_len = 32,
        .seed_len = 64,
    },
    [QCRYPTO_PQ_ALG_ML_KEM_1024] = {
        .name = "ML-KEM-1024", .is_kem = true,
        .pk_len = 1568, .sk_len = 3168, .ct_len = 1568, .ss_len = 32,
        .seed_len = 64,
    },
    [QCRYPTO_PQ_ALG_ML_DSA_65] = {
        .name = "ML-DSA-65",
        .pk_len = 1952, .sk_len = 4032, .sig_len = 3309, .seed_len = 32,
    },
    [QCRYPTO_PQ_ALG_SLH_DSA_SHAKE_128S] = {
        .name = "SLH-DSA-SHAKE-128s",
        .pk_len = 32, .sk_len = 64, .sig_len = 7856, .seed_len = 48,
    },
};

static const uint8_t qcrypto_pq_empty[1];

const QCryptoPQAlgInfo *qcrypto_pq_alg_info(QCryptoPQAlg alg)
{
    g_assert(alg < QCRYPTO_PQ_ALG__MAX);
    return &qcrypto_pq_algs[alg];
}

static enum lc_kyber_type qcrypto_pq_kyber_type(QCryptoPQAlg alg)
{
    return alg == QCRYPTO_PQ_ALG_ML_KEM_1024 ? LC_KYBER_1024 : LC_KYBER_768;
}

bool qcrypto_pq_alg_supported(QCryptoPQAlg alg)
{
    const QCryptoPQAlgInfo *info;

    if (alg >= QCRYPTO_PQ_ALG__MAX) {
        return false;
    }
    info = &qcrypto_pq_algs[alg];

    /* The library reports 0 for parameter sets it was built without */
    switch (alg) {
    case QCRYPTO_PQ_ALG_ML_KEM_768:
    case QCRYPTO_PQ_ALG_ML_KEM_1024: {
        enum lc_kyber_type t = qcrypto_pq_kyber_type(alg);

        return lc_kyber_pk_size(t) == info->pk_len &&
               lc_kyber_sk_size(t) == info->sk_len &&
               lc_kyber_ct_size(t) == info->ct_len &&
               lc_kyber_ss_size(t) == info->ss_len;
    }
    case QCRYPTO_PQ_ALG_ML_DSA_65:
        return lc_dilithium_pk_size(LC_DILITHIUM_65) == info->pk_len &&
               lc_dilithium_sk_size(LC_DILITHIUM_65) == info->sk_len &&
               lc_dilithium_sig_size(LC_DILITHIUM_65) == info->sig_len;
    case QCRYPTO_PQ_ALG_SLH_DSA_SHAKE_128S:
        return lc_sphincs_pk_size(LC_SPHINCS_SHAKE_128s) == info->pk_len &&
               lc_sphincs_sk_size(LC_SPHINCS_SHAKE_128s) == info->sk_len &&
               lc_sphincs_sig_size(LC_SPHINCS_SHAKE_128s) == info->sig_len;
    default:
        return false;
    }
}

void qcrypto_pq_memzero(void *buf, size_t len)
{
    volatile uint8_t *p = buf;

    while (len--) {
        *p++ = 0;
    }
}

/* Free a leancrypto key or context structure, clearing it first */
#define QCRYPTO_PQ_FREE(p) do {                     \
        if (p) {                                    \
            qcrypto_pq_memzero((p), sizeof(*(p)));  \
            g_free(p);                              \
        }                                           \
    } while (0)

/* Copy a leancrypto object's bytes out, checking the length */
static int qcrypto_pq_copy_out(const char *what, int ret, uint8_t *ptr,
                               size_t len, uint8_t *out, size_t out_len,
                               Error **errp)
{
    if (ret < 0) {
        error_setg(errp, "cannot read the %s: %s", what, strerror(-ret));
        return -1;
    }
    if (len != out_len) {
        error_setg(errp, "the %s is %zu bytes, not %zu", what, len, out_len);
        return -1;
    }
    memcpy(out, ptr, len);
    return 0;
}

/*
 * SLH-DSA has no "key pair from seed" entry point (leancrypto follows
 * FIPS 205, whose key generation draws SK.seed || SK.prf || PK.seed from
 * an RNG in one call), so a given seed is supplied through an RNG that
 * returns exactly those bytes, once.
 */
typedef struct QCryptoPQSeedRng {
    const uint8_t *buf;
    size_t len = 0;
} QCryptoPQSeedRng;

static int qcrypto_pq_seed_rng_generate(void *state, const uint8_t *addtl,
                                        size_t addtl_len, uint8_t *out,
                                        size_t out_len)
{
    QCryptoPQSeedRng *s = state;

    if (!out || out_len > s->len) {
        return -EINVAL;
    }
    memcpy(out, s->buf, out_len);
    s->buf += out_len;
    s->len -= out_len;
    return 0;
}

static int qcrypto_pq_seed_rng_seed(void *state, const uint8_t *seed,
                                    size_t seed_len, const uint8_t *pers,
                                    size_t pers_len)
{
    return -EOPNOTSUPP;
}

static void qcrypto_pq_seed_rng_zero(void *state)
{
    QCryptoPQSeedRng *s = state;

    s->buf = NULL;
    s->len = 0;
}

static const struct lc_rng qcrypto_pq_seed_rng = {
    .generate = qcrypto_pq_seed_rng_generate,
    .seed = qcrypto_pq_seed_rng_seed,
    .zero = qcrypto_pq_seed_rng_zero,
};

static int qcrypto_pq_kem_keygen(QCryptoPQAlg alg, const uint8_t *seed,
                                 size_t seed_len, uint8_t *pk, uint8_t *sk,
                                 Error **errp)
{
    const QCryptoPQAlgInfo *info = qcrypto_pq_alg_info(alg);
    struct lc_kyber_pk *lpk = g_new0(struct lc_kyber_pk, 1);
    struct lc_kyber_sk *lsk = g_new0(struct lc_kyber_sk, 1);
    uint8_t *p = NULL;
    size_t len = 0;
    int ret;

    if (seed) {
        ret = lc_kyber_keypair_from_seed(lpk, lsk, seed, seed_len,
                                         qcrypto_pq_kyber_type(alg));
    } else {
        ret = lc_kyber_keypair(lpk, lsk, lc_seeded_rng,
                               qcrypto_pq_kyber_type(alg));
    }
    if (ret < 0) {
        error_setg(errp, "%s key generation failed: %s", info->name,
                   strerror(-ret));
        goto out;
    }
    ret = lc_kyber_pk_ptr(&p, &len, lpk);
    ret = qcrypto_pq_copy_out("encapsulation key", ret, p, len,
                              pk, info->pk_len, errp);
    if (ret == 0) {
        ret = lc_kyber_sk_ptr(&p, &len, lsk);
        ret = qcrypto_pq_copy_out("decapsulation key", ret, p, len,
                                  sk, info->sk_len, errp);
    }

out:
    QCRYPTO_PQ_FREE(lpk);
    QCRYPTO_PQ_FREE(lsk);
    return ret < 0 ? -1 : 0;
}

static int qcrypto_pq_dsa_keygen(QCryptoPQAlg alg, const uint8_t *seed,
                                 size_t seed_len, uint8_t *pk, uint8_t *sk,
                                 Error **errp)
{
    const QCryptoPQAlgInfo *info = qcrypto_pq_alg_info(alg);
    struct lc_dilithium_pk *lpk = g_new0(struct lc_dilithium_pk, 1);
    struct lc_dilithium_sk *lsk = g_new0(struct lc_dilithium_sk, 1);
    uint8_t *p = NULL;
    size_t len = 0;
    int ret;

    if (seed) {
        ret = lc_dilithium_keypair_from_seed(lpk, lsk, seed, seed_len,
                                             LC_DILITHIUM_65);
    } else {
        ret = lc_dilithium_keypair(lpk, lsk, lc_seeded_rng, LC_DILITHIUM_65);
    }
    if (ret < 0) {
        error_setg(errp, "%s key generation failed: %s", info->name,
                   strerror(-ret));
        goto out;
    }
    ret = lc_dilithium_pk_ptr(&p, &len, lpk);
    ret = qcrypto_pq_copy_out("public key", ret, p, len,
                              pk, info->pk_len, errp);
    if (ret == 0) {
        ret = lc_dilithium_sk_ptr(&p, &len, lsk);
        ret = qcrypto_pq_copy_out("private key", ret, p, len,
                                  sk, info->sk_len, errp);
    }

out:
    QCRYPTO_PQ_FREE(lpk);
    QCRYPTO_PQ_FREE(lsk);
    return ret < 0 ? -1 : 0;
}

static int qcrypto_pq_slh_keygen(QCryptoPQAlg alg, const uint8_t *seed,
                                 size_t seed_len, uint8_t *pk, uint8_t *sk,
                                 Error **errp)
{
    const QCryptoPQAlgInfo *info = qcrypto_pq_alg_info(alg);
    struct lc_sphincs_pk *lpk = g_new0(struct lc_sphincs_pk, 1);
    struct lc_sphincs_sk *lsk = g_new0(struct lc_sphincs_sk, 1);
    QCryptoPQSeedRng state = { .buf = seed, .len = seed_len };
    struct lc_rng_ctx seed_rng = {
        .rng = &qcrypto_pq_seed_rng,
        .rng_state = &state,
    };
    uint8_t *p = NULL;
    size_t len = 0;
    int ret;

    ret = lc_sphincs_keypair(lpk, lsk, seed ? &seed_rng : lc_seeded_rng,
                             LC_SPHINCS_SHAKE_128s);
    if (ret < 0) {
        error_setg(errp, "%s key generation failed: %s", info->name,
                   strerror(-ret));
        goto out;
    }
    if (seed && state.len != 0) {
        error_setg(errp, "%s key generation used %zu of the %zu seed bytes",
                   info->name, seed_len - state.len, seed_len);
        ret = -1;
        goto out;
    }
    ret = lc_sphincs_pk_ptr(&p, &len, lpk);
    ret = qcrypto_pq_copy_out("public key", ret, p, len,
                              pk, info->pk_len, errp);
    if (ret == 0) {
        ret = lc_sphincs_sk_ptr(&p, &len, lsk);
        ret = qcrypto_pq_copy_out("private key", ret, p, len,
                                  sk, info->sk_len, errp);
    }

out:
    QCRYPTO_PQ_FREE(lpk);
    QCRYPTO_PQ_FREE(lsk);
    return ret < 0 ? -1 : 0;
}

int qcrypto_pq_keygen(QCryptoPQAlg alg, const uint8_t *seed, size_t seed_len,
                      uint8_t *pk, uint8_t *sk, Error **errp)
{
    const QCryptoPQAlgInfo *info;

    if (!qcrypto_pq_alg_supported(alg)) {
        error_setg(errp, "post-quantum algorithm %d is not available", alg);
        return -1;
    }
    info = qcrypto_pq_alg_info(alg);
    if (seed && seed_len != info->seed_len) {
        error_setg(errp, "%s key generation seed is %zu bytes, not %zu",
                   info->name, seed_len, info->seed_len);
        return -1;
    }

    switch (alg) {
    case QCRYPTO_PQ_ALG_ML_KEM_768:
    case QCRYPTO_PQ_ALG_ML_KEM_1024:
        return qcrypto_pq_kem_keygen(alg, seed, seed_len, pk, sk, errp);
    case QCRYPTO_PQ_ALG_ML_DSA_65:
        return qcrypto_pq_dsa_keygen(alg, seed, seed_len, pk, sk, errp);
    case QCRYPTO_PQ_ALG_SLH_DSA_SHAKE_128S:
        return qcrypto_pq_slh_keygen(alg, seed, seed_len, pk, sk, errp);
    default:
        g_assert_not_reached();
    }
}

static int qcrypto_pq_check_kem(QCryptoPQAlg alg, Error **errp)
{
    if (!qcrypto_pq_alg_supported(alg) || !qcrypto_pq_alg_info(alg)->is_kem) {
        error_setg(errp, "post-quantum KEM %d is not available", alg);
        return -1;
    }
    return 0;
}

int qcrypto_pq_kem_encaps(QCryptoPQAlg alg, const uint8_t *pk,
                          uint8_t *ct, uint8_t *ss, Error **errp)
{
    const QCryptoPQAlgInfo *info;
    struct lc_kyber_pk *lpk = NULL;
    struct lc_kyber_ct *lct = NULL;
    struct lc_kyber_ss *lss = NULL;
    uint8_t *p = NULL;
    size_t len = 0;
    int ret;

    if (qcrypto_pq_check_kem(alg, errp) < 0) {
        return -1;
    }
    info = qcrypto_pq_alg_info(alg);
    lpk = g_new0(struct lc_kyber_pk, 1);
    lct = g_new0(struct lc_kyber_ct, 1);
    lss = g_new0(struct lc_kyber_ss, 1);

    ret = lc_kyber_pk_load(lpk, pk, info->pk_len);
    if (ret == 0 && lc_kyber_pk_type(lpk) != qcrypto_pq_kyber_type(alg)) {
        ret = -EINVAL;
    }
    if (ret == 0) {
        /* Includes the FIPS 203 section 7.2 modulus check of the key */
        ret = lc_kyber_enc(lct, lss, lpk);
    }
    if (ret < 0) {
        error_setg(errp, "%s encapsulation failed: %s", info->name,
                   strerror(-ret));
        goto out;
    }
    ret = lc_kyber_ct_ptr(&p, &len, lct);
    ret = qcrypto_pq_copy_out("ciphertext", ret, p, len,
                              ct, info->ct_len, errp);
    if (ret == 0) {
        ret = lc_kyber_ss_ptr(&p, &len, lss);
        ret = qcrypto_pq_copy_out("shared secret", ret, p, len,
                                  ss, info->ss_len, errp);
    }

out:
    QCRYPTO_PQ_FREE(lpk);
    QCRYPTO_PQ_FREE(lct);
    QCRYPTO_PQ_FREE(lss);
    return ret < 0 ? -1 : 0;
}

int qcrypto_pq_kem_decaps(QCryptoPQAlg alg, const uint8_t *sk,
                          const uint8_t *ct, uint8_t *ss, Error **errp)
{
    const QCryptoPQAlgInfo *info;
    struct lc_kyber_sk *lsk = NULL;
    struct lc_kyber_ct *lct = NULL;
    struct lc_kyber_ss *lss = NULL;
    uint8_t *p = NULL;
    size_t len = 0;
    int ret;

    if (qcrypto_pq_check_kem(alg, errp) < 0) {
        return -1;
    }
    info = qcrypto_pq_alg_info(alg);
    lsk = g_new0(struct lc_kyber_sk, 1);
    lct = g_new0(struct lc_kyber_ct, 1);
    lss = g_new0(struct lc_kyber_ss, 1);

    ret = lc_kyber_sk_load(lsk, sk, info->sk_len);
    if (ret == 0 && lc_kyber_sk_type(lsk) != qcrypto_pq_kyber_type(alg)) {
        ret = -EINVAL;
    }
    if (ret == 0) {
        ret = lc_kyber_ct_load(lct, ct, info->ct_len);
    }
    if (ret == 0) {
        /* Includes the FIPS 203 section 7.3 hash check of the key */
        ret = lc_kyber_dec(lss, lct, lsk);
    }
    if (ret < 0) {
        error_setg(errp, "%s decapsulation failed: %s", info->name,
                   strerror(-ret));
        goto out;
    }
    ret = lc_kyber_ss_ptr(&p, &len, lss);
    ret = qcrypto_pq_copy_out("shared secret", ret, p, len,
                              ss, info->ss_len, errp);

out:
    QCRYPTO_PQ_FREE(lsk);
    QCRYPTO_PQ_FREE(lct);
    QCRYPTO_PQ_FREE(lss);
    return ret < 0 ? -1 : 0;
}

static int qcrypto_pq_check_sig(QCryptoPQAlg alg, size_t ctx_len,
                                Error **errp)
{
    if (!qcrypto_pq_alg_supported(alg) || qcrypto_pq_alg_info(alg)->is_kem) {
        error_setg(errp, "post-quantum signature %d is not available", alg);
        return -1;
    }
    if (ctx_len > 255) {
        error_setg(errp, "signature context is %zu bytes, at most 255",
                   ctx_len);
        return -1;
    }
    return 0;
}

static int qcrypto_pq_dsa_sign(const QCryptoPQAlgInfo *info,
                               const uint8_t *sk,
                               const uint8_t *ctx, size_t ctx_len,
                               const uint8_t *msg, size_t msg_len,
                               bool deterministic, uint8_t *sig,
                               Error **errp)
{
    struct lc_dilithium_sk *lsk = g_new0(struct lc_dilithium_sk, 1);
    struct lc_dilithium_sig *lsig = g_new0(struct lc_dilithium_sig, 1);
    struct lc_dilithium_ctx *dctx = NULL;
    uint8_t *p = NULL;
    size_t len = 0;
    int ret;

    ret = lc_dilithium_sk_load(lsk, sk, info->sk_len);
    if (ret == 0 && lc_dilithium_sk_type(lsk) != LC_DILITHIUM_65) {
        ret = -EINVAL;
    }
    if (ret == 0) {
        ret = lc_dilithium_ctx_alloc(&dctx);
    }
    if (ret == 0) {
        lc_dilithium_ctx_userctx(dctx, ctx, ctx_len);
        ret = lc_dilithium_sign_ctx(lsig, dctx, msg, msg_len, lsk,
                                    deterministic ? NULL : lc_seeded_rng);
    }
    if (ret < 0) {
        error_setg(errp, "%s signing failed: %s", info->name, strerror(-ret));
        goto out;
    }
    ret = lc_dilithium_sig_ptr(&p, &len, lsig);
    ret = qcrypto_pq_copy_out("signature", ret, p, len,
                              sig, info->sig_len, errp);

out:
    if (dctx) {
        lc_dilithium_ctx_zero_free(dctx);
    }
    QCRYPTO_PQ_FREE(lsk);
    QCRYPTO_PQ_FREE(lsig);
    return ret < 0 ? -1 : 0;
}

static int qcrypto_pq_slh_sign(const QCryptoPQAlgInfo *info,
                               const uint8_t *sk,
                               const uint8_t *ctx, size_t ctx_len,
                               const uint8_t *msg, size_t msg_len,
                               bool deterministic, uint8_t *sig,
                               Error **errp)
{
    struct lc_sphincs_sk *lsk = g_new0(struct lc_sphincs_sk, 1);
    struct lc_sphincs_sig *lsig = g_new0(struct lc_sphincs_sig, 1);
    struct lc_sphincs_ctx *sctx = NULL;
    uint8_t *p = NULL;
    size_t len = 0;
    int ret;

    /* 128s and 128f keys have the same size: say which one this is */
    ret = lc_sphincs_sk_load(lsk, sk, info->sk_len);
    if (ret == 0) {
        ret = lc_sphincs_sk_set_keytype_small(lsk);
    }
    if (ret == 0 && lc_sphincs_sk_type(lsk) != LC_SPHINCS_SHAKE_128s) {
        ret = -EINVAL;
    }
    if (ret == 0) {
        ret = lc_sphincs_ctx_alloc(&sctx);
    }
    if (ret == 0) {
        lc_sphincs_ctx_userctx(sctx, ctx, ctx_len);
        ret = lc_sphincs_sign_ctx(lsig, sctx, msg, msg_len, lsk,
                                  deterministic ? NULL : lc_seeded_rng);
    }
    if (ret < 0) {
        error_setg(errp, "%s signing failed: %s", info->name, strerror(-ret));
        goto out;
    }
    ret = lc_sphincs_sig_ptr(&p, &len, lsig);
    ret = qcrypto_pq_copy_out("signature", ret, p, len,
                              sig, info->sig_len, errp);

out:
    if (sctx) {
        lc_sphincs_ctx_zero_free(sctx);
    }
    QCRYPTO_PQ_FREE(lsk);
    QCRYPTO_PQ_FREE(lsig);
    return ret < 0 ? -1 : 0;
}

int qcrypto_pq_sign(QCryptoPQAlg alg, const uint8_t *sk,
                    const uint8_t *ctx, size_t ctx_len,
                    const uint8_t *msg, size_t msg_len,
                    bool deterministic, uint8_t *sig, Error **errp)
{
    if (qcrypto_pq_check_sig(alg, ctx_len, errp) < 0) {
        return -1;
    }
    /* leancrypto wants valid pointers even for empty strings */
    ctx = ctx_len ? ctx : qcrypto_pq_empty;
    msg = msg_len ? msg : qcrypto_pq_empty;

    if (alg == QCRYPTO_PQ_ALG_ML_DSA_65) {
        return qcrypto_pq_dsa_sign(qcrypto_pq_alg_info(alg), sk, ctx, ctx_len,
                                   msg, msg_len, deterministic, sig, errp);
    }
    return qcrypto_pq_slh_sign(qcrypto_pq_alg_info(alg), sk, ctx, ctx_len,
                               msg, msg_len, deterministic, sig, errp);
}

static int qcrypto_pq_dsa_verify(const QCryptoPQAlgInfo *info,
                                 const uint8_t *pk,
                                 const uint8_t *ctx, size_t ctx_len,
                                 const uint8_t *msg, size_t msg_len,
                                 const uint8_t *sig, Error **errp)
{
    struct lc_dilithium_pk *lpk = g_new0(struct lc_dilithium_pk, 1);
    struct lc_dilithium_sig *lsig = g_new0(struct lc_dilithium_sig, 1);
    struct lc_dilithium_ctx *dctx = NULL;
    int ret;

    ret = lc_dilithium_pk_load(lpk, pk, info->pk_len);
    if (ret == 0 && lc_dilithium_pk_type(lpk) != LC_DILITHIUM_65) {
        ret = -EINVAL;
    }
    if (ret == 0) {
        ret = lc_dilithium_sig_load(lsig, sig, info->sig_len);
    }
    if (ret == 0) {
        ret = lc_dilithium_ctx_alloc(&dctx);
    }
    if (ret == 0) {
        lc_dilithium_ctx_userctx(dctx, ctx, ctx_len);
        ret = lc_dilithium_verify_ctx(lsig, dctx, msg, msg_len, lpk);
    }
    if (ret < 0) {
        error_setg(errp, "%s signature not valid: %s", info->name,
                   strerror(-ret));
    }

    if (dctx) {
        lc_dilithium_ctx_zero_free(dctx);
    }
    QCRYPTO_PQ_FREE(lpk);
    QCRYPTO_PQ_FREE(lsig);
    return ret < 0 ? -1 : 0;
}

static int qcrypto_pq_slh_verify(const QCryptoPQAlgInfo *info,
                                 const uint8_t *pk,
                                 const uint8_t *ctx, size_t ctx_len,
                                 const uint8_t *msg, size_t msg_len,
                                 const uint8_t *sig, Error **errp)
{
    struct lc_sphincs_pk *lpk = g_new0(struct lc_sphincs_pk, 1);
    struct lc_sphincs_sig *lsig = g_new0(struct lc_sphincs_sig, 1);
    struct lc_sphincs_ctx *sctx = NULL;
    int ret;

    ret = lc_sphincs_pk_load(lpk, pk, info->pk_len);
    if (ret == 0) {
        ret = lc_sphincs_pk_set_keytype_small(lpk);
    }
    if (ret == 0 && lc_sphincs_pk_type(lpk) != LC_SPHINCS_SHAKE_128s) {
        ret = -EINVAL;
    }
    if (ret == 0) {
        ret = lc_sphincs_sig_load(lsig, sig, info->sig_len);
    }
    if (ret == 0 && lc_sphincs_sig_type(lsig) != LC_SPHINCS_SHAKE_128s) {
        ret = -EINVAL;
    }
    if (ret == 0) {
        ret = lc_sphincs_ctx_alloc(&sctx);
    }
    if (ret == 0) {
        lc_sphincs_ctx_userctx(sctx, ctx, ctx_len);
        ret = lc_sphincs_verify_ctx(lsig, sctx, msg, msg_len, lpk);
    }
    if (ret < 0) {
        error_setg(errp, "%s signature not valid: %s", info->name,
                   strerror(-ret));
    }

    if (sctx) {
        lc_sphincs_ctx_zero_free(sctx);
    }
    QCRYPTO_PQ_FREE(lpk);
    QCRYPTO_PQ_FREE(lsig);
    return ret < 0 ? -1 : 0;
}

int qcrypto_pq_verify(QCryptoPQAlg alg, const uint8_t *pk,
                      const uint8_t *ctx, size_t ctx_len,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *sig, size_t sig_len, Error **errp)
{
    const QCryptoPQAlgInfo *info;

    if (qcrypto_pq_check_sig(alg, ctx_len, errp) < 0) {
        return -1;
    }
    info = qcrypto_pq_alg_info(alg);
    if (sig_len != info->sig_len) {
        error_setg(errp, "%s signature is %zu bytes, not %zu",
                   info->name, sig_len, info->sig_len);
        return -1;
    }
    ctx = ctx_len ? ctx : qcrypto_pq_empty;
    msg = msg_len ? msg : qcrypto_pq_empty;

    if (alg == QCRYPTO_PQ_ALG_ML_DSA_65) {
        return qcrypto_pq_dsa_verify(info, pk, ctx, ctx_len, msg, msg_len,
                                     sig, errp);
    }
    return qcrypto_pq_slh_verify(info, pk, ctx, ctx_len, msg, msg_len,
                                 sig, errp);
}
