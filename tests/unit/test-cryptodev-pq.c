/*
 * Post-quantum cryptodev backend: known-answer and bounds tests
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Runs NIST ACVP vectors (tests/unit/pq-kat-vectors.h) for ML-KEM-768,
 * ML-KEM-1024, ML-DSA-65 and SLH-DSA-SHAKE-128s through the session and
 * operation code of cryptodev-backend-builtin-pq (backends/cryptodev-pq.c),
 * exactly as the device calls it, plus round trips with fresh keys and
 * the length, context, flag and session checks a guest can trip.
 *
 * The ACVP encapsulation and hedged-signing vectors fix the randomness
 * (m, rnd, opt_rand).  The backend always takes it from leancrypto's
 * seeded DRBG, so for those cases the test installs (lc_rng_set_seeded)
 * an RNG that returns the vector's bytes, for the one call.
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "crypto/init.h"
#include "crypto/pqc.h"
#include "system/cryptodev-pq.h"
#include "hw/virtio/virtio-crypto-pq.h"

#include <leancrypto.h>

#include "pq-kat-vectors.h"

typedef struct {
    const char *name;
    uint32_t service;
    uint32_t algo;
    QCryptoPQAlg alg;
} PQAlgMap;

static const PQAlgMap pq_algs[] = {
    { "ML-KEM-768", VIRTIO_CRYPTO_SERVICE_QV_KEM,
      VIRTIO_CRYPTO_QV_KEM_ML_KEM_768, QCRYPTO_PQ_ALG_ML_KEM_768 },
    { "ML-KEM-1024", VIRTIO_CRYPTO_SERVICE_QV_KEM,
      VIRTIO_CRYPTO_QV_KEM_ML_KEM_1024, QCRYPTO_PQ_ALG_ML_KEM_1024 },
    { "ML-DSA-65", VIRTIO_CRYPTO_SERVICE_QV_SIG,
      VIRTIO_CRYPTO_QV_SIG_ML_DSA_65, QCRYPTO_PQ_ALG_ML_DSA_65 },
    { "SLH-DSA-SHAKE-128s", VIRTIO_CRYPTO_SERVICE_QV_SIG,
      VIRTIO_CRYPTO_QV_SIG_SLH_DSA_SHAKE_128S,
      QCRYPTO_PQ_ALG_SLH_DSA_SHAKE_128S },
};

static const PQAlgMap *pq_alg(const char *name)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(pq_algs); i++) {
        if (g_str_equal(pq_algs[i].name, name)) {
            return &pq_algs[i];
        }
    }
    g_assert_not_reached();
}

static uint8_t *unhex(const char *hex, size_t *len)
{
    size_t n = strlen(hex), i;
    uint8_t *buf;

    g_assert(n % 2 == 0);
    buf = g_malloc0(n / 2 + 1);
    for (i = 0; i < n / 2; i++) {
        int hi = g_ascii_xdigit_value(hex[2 * i]);
        int lo = g_ascii_xdigit_value(hex[2 * i + 1]);

        g_assert(hi >= 0 && lo >= 0);
        buf[i] = hi << 4 | lo;
    }
    *len = n / 2;
    return buf;
}

static uint32_t create_op(uint32_t service)
{
    return service == VIRTIO_CRYPTO_SERVICE_QV_KEM ?
           VIRTIO_CRYPTO_QV_KEM_CREATE_SESSION :
           VIRTIO_CRYPTO_QV_SIG_CREATE_SESSION;
}

/* Create a session, asserting the expected status; returns its id */
static uint64_t open_session(CryptoDevPQState *s, const PQAlgMap *a,
                             uint32_t keytype, const uint8_t *key,
                             size_t keylen, int expect)
{
    CryptoDevBackendPQSessionInfo info = {
        .algo = a->algo,
        .keytype = keytype,
        .keylen = keylen,
        .key = (uint8_t *)key,
    };
    uint64_t id = UINT64_MAX;
    Error *err = NULL;
    int ret;

    ret = cryptodev_pq_create_session(s, create_op(a->service), &info,
                                      &id, &err);
    g_assert_cmpint(ret, ==, expect);
    if (ret == VIRTIO_CRYPTO_OK) {
        g_assert_null(err);
        g_assert_true(cryptodev_pq_is_session_id(id));
    } else {
        error_free(err);
    }
    return id;
}

/*
 * Run one operation.  dst is dst_len bytes filled with 0xa5; on failure
 * it must come back untouched.
 */
static int run_op(CryptoDevPQState *s, uint32_t op_code, uint64_t id,
                  const uint8_t *src, size_t src_len, uint32_t ctx_len,
                  const uint8_t *aux, size_t aux_len, uint32_t flags,
                  uint8_t *dst, size_t *dst_len)
{
    CryptoDevBackendPQOpInfo op = {
        .flags = flags,
        .ctx_len = ctx_len,
        .src_len = src_len,
        .aux_len = aux_len,
        .dst_len = *dst_len,
        .dst_size = *dst_len,
        .src = (uint8_t *)src,
        .aux = (uint8_t *)aux,
        .dst = dst,
    };
    g_autofree uint8_t *before = g_memdup2(dst, *dst_len);
    Error *err = NULL;
    int ret;

    ret = cryptodev_pq_operation(s, op_code, id, &op, &err);
    if (ret == VIRTIO_CRYPTO_OK) {
        g_assert_null(err);
        g_assert_cmpuint(op.dst_len, <=, *dst_len);
        *dst_len = op.dst_len;
    } else {
        if (g_test_verbose()) {
            g_test_message("status %d: %s", -ret,
                           err ? error_get_pretty(err) : "(no message)");
        }
        error_free(err);
        if (*dst_len) {
            g_assert(memcmp(before, dst, *dst_len) == 0);
        }
    }
    return ret;
}

static uint8_t *dst_buf(size_t len)
{
    uint8_t *buf = g_malloc(len + 1);

    memset(buf, 0xa5, len + 1);
    return buf;
}

/* An RNG that returns fixed bytes, standing in for lc_seeded_rng */
typedef struct {
    const uint8_t *buf;
    size_t len;
} KatRng;

static int kat_rng_generate(void *state, const uint8_t *addtl,
                            size_t addtl_len, uint8_t *out, size_t out_len)
{
    KatRng *r = state;

    if (!out || out_len > r->len) {
        return -EINVAL;
    }
    memcpy(out, r->buf, out_len);
    r->buf += out_len;
    r->len -= out_len;
    return 0;
}

static int kat_rng_seed(void *state, const uint8_t *seed, size_t seed_len,
                        const uint8_t *pers, size_t pers_len)
{
    return -EOPNOTSUPP;
}

static void kat_rng_zero(void *state)
{
}

static const struct lc_rng kat_rng = {
    .generate = kat_rng_generate,
    .seed = kat_rng_seed,
    .zero = kat_rng_zero,
};

static KatRng kat_rng_state;
static struct lc_rng_ctx kat_rng_ctx = {
    .rng = &kat_rng,
    .rng_state = &kat_rng_state,
};

static void kat_rng_begin(const uint8_t *buf, size_t len)
{
    kat_rng_state.buf = buf;
    kat_rng_state.len = len;
    g_assert(lc_rng_set_seeded(&kat_rng_ctx) == 0);
}

/* Returns the number of bytes not consumed */
static size_t kat_rng_end(void)
{
    /* NULL: back to leancrypto's own seeded DRBG */
    g_assert(lc_rng_set_seeded(NULL) == 0);
    return kat_rng_state.len;
}

/* --- known-answer tests ------------------------------------------------ */

static void test_kat_keygen(const void *opaque)
{
    const PQKatKeyGen *v = opaque;
    const PQAlgMap *a = pq_alg(v->name);
    const QCryptoPQAlgInfo *info = qcrypto_pq_alg_info(a->alg);
    CryptoDevPQState s = {};
    size_t seed_len, pk_len, sk_len, out_len;
    g_autofree uint8_t *seed = unhex(v->seed, &seed_len);
    g_autofree uint8_t *pk = unhex(v->pk, &pk_len);
    g_autofree uint8_t *sk = unhex(v->sk, &sk_len);
    g_autofree uint8_t *out = NULL;
    uint32_t op = a->service == VIRTIO_CRYPTO_SERVICE_QV_KEM ?
                  VIRTIO_CRYPTO_QV_KEM_KEYGEN : VIRTIO_CRYPTO_QV_SIG_KEYGEN;
    uint64_t id;

    g_test_message("%s", v->source);
    g_assert_cmpuint(seed_len, ==, info->seed_len);
    g_assert_cmpuint(pk_len, ==, info->pk_len);
    g_assert_cmpuint(sk_len, ==, info->sk_len);

    id = open_session(&s, a, VIRTIO_CRYPTO_QV_KEY_TYPE_NONE, NULL, 0,
                      VIRTIO_CRYPTO_OK);
    /* A larger output buffer than needed is fine */
    out_len = pk_len + sk_len + 7;
    out = dst_buf(out_len);
    g_assert_cmpint(run_op(&s, op, id, seed, seed_len, 0, NULL, 0, 0,
                           out, &out_len), ==, VIRTIO_CRYPTO_OK);
    g_assert_cmpuint(out_len, ==, pk_len + sk_len);
    g_assert(memcmp(out, pk, pk_len) == 0);
    g_assert(memcmp(out + pk_len, sk, sk_len) == 0);

    g_assert_cmpint(cryptodev_pq_close_session(&s, id), ==, VIRTIO_CRYPTO_OK);
    cryptodev_pq_cleanup(&s);
}

static void test_kat_encaps(const void *opaque)
{
    const PQKatEncaps *v = opaque;
    const PQAlgMap *a = pq_alg(v->name);
    CryptoDevPQState s = {};
    size_t pk_len, m_len, ct_len, ss_len, out_len;
    g_autofree uint8_t *pk = unhex(v->pk, &pk_len);
    g_autofree uint8_t *m = unhex(v->m, &m_len);
    g_autofree uint8_t *ct = unhex(v->ct, &ct_len);
    g_autofree uint8_t *ss = unhex(v->ss, &ss_len);
    g_autofree uint8_t *out = NULL;
    uint64_t id;
    int ret;

    g_test_message("%s", v->source);
    id = open_session(&s, a, VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC, pk, pk_len,
                      VIRTIO_CRYPTO_OK);

    /* Once with the real DRBG, so any lazy self-test has run */
    out_len = ct_len + ss_len;
    out = dst_buf(out_len);
    g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_KEM_ENCAPS, id, NULL, 0, 0,
                           NULL, 0, 0, out, &out_len), ==, VIRTIO_CRYPTO_OK);

    out_len = ct_len + ss_len;
    memset(out, 0xa5, out_len);
    kat_rng_begin(m, m_len);
    ret = run_op(&s, VIRTIO_CRYPTO_QV_KEM_ENCAPS, id, NULL, 0, 0, NULL, 0, 0,
                 out, &out_len);
    g_assert_cmpuint(kat_rng_end(), ==, 0);
    g_assert_cmpint(ret, ==, VIRTIO_CRYPTO_OK);
    g_assert_cmpuint(out_len, ==, ct_len + ss_len);
    g_assert(memcmp(out, ct, ct_len) == 0);
    g_assert(memcmp(out + ct_len, ss, ss_len) == 0);

    cryptodev_pq_cleanup(&s);
}

static void test_kat_decaps(const void *opaque)
{
    const PQKatDecaps *v = opaque;
    const PQAlgMap *a = pq_alg(v->name);
    CryptoDevPQState s = {};
    size_t sk_len, ct_len, ss_len, out_len;
    g_autofree uint8_t *sk = unhex(v->sk, &sk_len);
    g_autofree uint8_t *ct = unhex(v->ct, &ct_len);
    g_autofree uint8_t *ss = unhex(v->ss, &ss_len);
    g_autofree uint8_t *out = NULL;
    uint64_t id;

    g_test_message("%s (%s ciphertext)", v->source,
                   v->valid_ct ? "valid" : "modified: implicit rejection");
    id = open_session(&s, a, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE, sk, sk_len,
                      VIRTIO_CRYPTO_OK);
    out_len = ss_len;
    out = dst_buf(out_len);
    g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_KEM_DECAPS, id, ct, ct_len, 0,
                           NULL, 0, 0, out, &out_len), ==, VIRTIO_CRYPTO_OK);
    g_assert_cmpuint(out_len, ==, ss_len);
    g_assert(memcmp(out, ss, ss_len) == 0);
    cryptodev_pq_cleanup(&s);
}

/* FIPS 203 7.2/7.3: an ek failing the modulus check, a dk failing the
 * hash check; the session is created (only the length is checked then)
 * but the operation must fail without output. */
static void test_kat_keycheck(const void *opaque)
{
    const PQKatKeyCheck *v = opaque;
    const PQAlgMap *a = pq_alg(v->name);
    const QCryptoPQAlgInfo *info = qcrypto_pq_alg_info(a->alg);
    CryptoDevPQState s = {};
    size_t key_len, out_len;
    g_autofree uint8_t *key = unhex(v->key, &key_len);
    g_autofree uint8_t *ct = g_malloc0(info->ct_len);
    g_autofree uint8_t *out = NULL;
    uint64_t id;

    g_test_message("%s", v->source);
    id = open_session(&s, a, v->is_public ? VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC :
                      VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE, key, key_len,
                      VIRTIO_CRYPTO_OK);
    out_len = info->ct_len + info->ss_len;
    out = dst_buf(out_len);
    if (v->is_public) {
        g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_KEM_ENCAPS, id, NULL, 0,
                               0, NULL, 0, 0, out, &out_len),
                        ==, -VIRTIO_CRYPTO_ERR);
    } else {
        g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_KEM_DECAPS, id, ct,
                               info->ct_len, 0, NULL, 0, 0, out, &out_len),
                        ==, -VIRTIO_CRYPTO_ERR);
    }
    cryptodev_pq_cleanup(&s);
}

static void test_kat_sign(const void *opaque)
{
    const PQKatSign *v = opaque;
    const PQAlgMap *a = pq_alg(v->name);
    CryptoDevPQState s = {};
    size_t sk_len, ctx_len, msg_len, rnd_len, sig_len, out_len;
    g_autofree uint8_t *sk = unhex(v->sk, &sk_len);
    g_autofree uint8_t *ctx = unhex(v->ctx, &ctx_len);
    g_autofree uint8_t *msg = unhex(v->msg, &msg_len);
    g_autofree uint8_t *rnd = unhex(v->rnd, &rnd_len);
    g_autofree uint8_t *sig = unhex(v->sig, &sig_len);
    g_autofree uint8_t *src = g_malloc(ctx_len + msg_len + 1);
    g_autofree uint8_t *out = NULL;
    uint32_t flags = v->deterministic ? VIRTIO_CRYPTO_QV_SIGN_F_DETERMINISTIC
                                      : 0;
    uint64_t id;
    int ret;

    g_test_message("%s (%s, context %zu bytes, message %zu bytes)",
                   v->source, v->deterministic ? "deterministic" : "hedged",
                   ctx_len, msg_len);
    memcpy(src, ctx, ctx_len);
    memcpy(src + ctx_len, msg, msg_len);
    id = open_session(&s, a, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE, sk, sk_len,
                      VIRTIO_CRYPTO_OK);
    out_len = sig_len;
    out = dst_buf(out_len);

    if (!v->deterministic) {
        /* Real DRBG first (lazy self-tests), then the vector's randomness */
        g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_SIG_SIGN, id, src,
                               ctx_len + msg_len, ctx_len, NULL, 0, flags,
                               out, &out_len), ==, VIRTIO_CRYPTO_OK);
        memset(out, 0xa5, sig_len);
        out_len = sig_len;
        kat_rng_begin(rnd, rnd_len);
    }
    ret = run_op(&s, VIRTIO_CRYPTO_QV_SIG_SIGN, id, src, ctx_len + msg_len,
                 ctx_len, NULL, 0, flags, out, &out_len);
    if (!v->deterministic) {
        g_assert_cmpuint(kat_rng_end(), ==, 0);
    }
    g_assert_cmpint(ret, ==, VIRTIO_CRYPTO_OK);
    g_assert_cmpuint(out_len, ==, sig_len);
    g_assert(memcmp(out, sig, sig_len) == 0);
    cryptodev_pq_cleanup(&s);
}

static void test_kat_verify(const void *opaque)
{
    const PQKatVerify *v = opaque;
    const PQAlgMap *a = pq_alg(v->name);
    CryptoDevPQState s = {};
    size_t pk_len, ctx_len, msg_len, sig_len, out_len = 0;
    g_autofree uint8_t *pk = unhex(v->pk, &pk_len);
    g_autofree uint8_t *ctx = unhex(v->ctx, &ctx_len);
    g_autofree uint8_t *msg = unhex(v->msg, &msg_len);
    g_autofree uint8_t *sig = unhex(v->sig, &sig_len);
    g_autofree uint8_t *src = g_malloc(ctx_len + msg_len + 1);
    uint64_t id;

    g_test_message("%s", v->source);
    memcpy(src, ctx, ctx_len);
    memcpy(src + ctx_len, msg, msg_len);
    id = open_session(&s, a, VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC, pk, pk_len,
                      VIRTIO_CRYPTO_OK);
    g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_SIG_VERIFY, id, src,
                           ctx_len + msg_len, ctx_len, sig, sig_len, 0,
                           NULL, &out_len), ==,
                    v->valid ? VIRTIO_CRYPTO_OK : -VIRTIO_CRYPTO_KEY_REJECTED);
    cryptodev_pq_cleanup(&s);
}

/* --- round trips with fresh keys ----------------------------------------- */

static void keygen(CryptoDevPQState *s, const PQAlgMap *a,
                   uint8_t **pk, uint8_t **sk)
{
    const QCryptoPQAlgInfo *info = qcrypto_pq_alg_info(a->alg);
    size_t out_len = info->pk_len + info->sk_len;
    g_autofree uint8_t *out = dst_buf(out_len);
    uint32_t op = a->service == VIRTIO_CRYPTO_SERVICE_QV_KEM ?
                  VIRTIO_CRYPTO_QV_KEM_KEYGEN : VIRTIO_CRYPTO_QV_SIG_KEYGEN;
    uint64_t id;

    id = open_session(s, a, VIRTIO_CRYPTO_QV_KEY_TYPE_NONE, NULL, 0,
                      VIRTIO_CRYPTO_OK);
    g_assert_cmpint(run_op(s, op, id, NULL, 0, 0, NULL, 0, 0, out, &out_len),
                    ==, VIRTIO_CRYPTO_OK);
    g_assert_cmpuint(out_len, ==, info->pk_len + info->sk_len);
    *pk = g_memdup2(out, info->pk_len);
    *sk = g_memdup2(out + info->pk_len, info->sk_len);
    g_assert_cmpint(cryptodev_pq_close_session(s, id), ==, VIRTIO_CRYPTO_OK);
}

static void test_round_trip_kem(const void *opaque)
{
    const PQAlgMap *a = opaque;
    const QCryptoPQAlgInfo *info = qcrypto_pq_alg_info(a->alg);
    CryptoDevPQState s = {};
    g_autofree uint8_t *pk = NULL, *sk = NULL, *enc = NULL, *ss = NULL;
    size_t enc_len = info->ct_len + info->ss_len, ss_len = info->ss_len;
    uint64_t pub, priv;

    keygen(&s, a, &pk, &sk);
    pub = open_session(&s, a, VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC, pk,
                       info->pk_len, VIRTIO_CRYPTO_OK);
    priv = open_session(&s, a, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE, sk,
                        info->sk_len, VIRTIO_CRYPTO_OK);
    enc = dst_buf(enc_len);
    ss = dst_buf(ss_len);
    g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_KEM_ENCAPS, pub, NULL, 0, 0,
                           NULL, 0, 0, enc, &enc_len), ==, VIRTIO_CRYPTO_OK);
    g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_KEM_DECAPS, priv, enc,
                           info->ct_len, 0, NULL, 0, 0, ss, &ss_len),
                    ==, VIRTIO_CRYPTO_OK);
    g_assert_cmpuint(ss_len, ==, info->ss_len);
    g_assert(memcmp(enc + info->ct_len, ss, info->ss_len) == 0);

    /* A flipped ciphertext bit gives a different (implicit) secret */
    enc[0] ^= 1;
    ss_len = info->ss_len;
    g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_KEM_DECAPS, priv, enc,
                           info->ct_len, 0, NULL, 0, 0, ss, &ss_len),
                    ==, VIRTIO_CRYPTO_OK);
    g_assert(memcmp(enc + info->ct_len, ss, info->ss_len) != 0);
    cryptodev_pq_cleanup(&s);
}

static void test_round_trip_sig(const void *opaque)
{
    const PQAlgMap *a = opaque;
    const QCryptoPQAlgInfo *info = qcrypto_pq_alg_info(a->alg);
    CryptoDevPQState s = {};
    g_autofree uint8_t *pk = NULL, *sk = NULL, *sig = NULL, *sig2 = NULL;
    static const char src[] = "QuantaVirt context" "message to sign";
    size_t ctx_len = strlen("QuantaVirt context");
    size_t src_len = strlen(src), sig_len = info->sig_len, none = 0;
    uint8_t *tampered;
    uint64_t pub, priv;
    int det;

    keygen(&s, a, &pk, &sk);
    pub = open_session(&s, a, VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC, pk,
                       info->pk_len, VIRTIO_CRYPTO_OK);
    priv = open_session(&s, a, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE, sk,
                        info->sk_len, VIRTIO_CRYPTO_OK);
    sig = dst_buf(sig_len);
    sig2 = dst_buf(sig_len);

    for (det = 0; det <= 1; det++) {
        uint32_t flags = det ? VIRTIO_CRYPTO_QV_SIGN_F_DETERMINISTIC : 0;

        sig_len = info->sig_len;
        g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_SIG_SIGN, priv,
                               (const uint8_t *)src, src_len, ctx_len,
                               NULL, 0, flags, sig, &sig_len),
                        ==, VIRTIO_CRYPTO_OK);
        g_assert_cmpuint(sig_len, ==, info->sig_len);
        g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_SIG_VERIFY, pub,
                               (const uint8_t *)src, src_len, ctx_len,
                               sig, sig_len, 0, NULL, &none),
                        ==, VIRTIO_CRYPTO_OK);
        /* Another context, or none, does not verify */
        g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_SIG_VERIFY, pub,
                               (const uint8_t *)src, src_len, ctx_len - 1,
                               sig, sig_len, 0, NULL, &none),
                        ==, -VIRTIO_CRYPTO_KEY_REJECTED);
        g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_SIG_VERIFY, pub,
                               (const uint8_t *)src + ctx_len,
                               src_len - ctx_len, 0,
                               sig, sig_len, 0, NULL, &none),
                        ==, -VIRTIO_CRYPTO_KEY_REJECTED);
        /* A changed signature does not verify */
        tampered = g_memdup2(sig, sig_len);
        tampered[sig_len / 2] ^= 0x10;
        g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_SIG_VERIFY, pub,
                               (const uint8_t *)src, src_len, ctx_len,
                               tampered, sig_len, 0, NULL, &none),
                        ==, -VIRTIO_CRYPTO_KEY_REJECTED);
        g_free(tampered);
    }

    /* Deterministic signing gives the same signature twice */
    sig_len = info->sig_len;
    g_assert_cmpint(run_op(&s, VIRTIO_CRYPTO_QV_SIG_SIGN, priv,
                           (const uint8_t *)src, src_len, ctx_len, NULL, 0,
                           VIRTIO_CRYPTO_QV_SIGN_F_DETERMINISTIC,
                           sig2, &sig_len), ==, VIRTIO_CRYPTO_OK);
    g_assert(memcmp(sig, sig2, sig_len) == 0);
    cryptodev_pq_cleanup(&s);
}

/* --- requests a guest can get wrong -------------------------------------- */

static void test_sessions(void)
{
    const PQAlgMap *kem = pq_alg("ML-KEM-768");
    const PQAlgMap *dsa = pq_alg("ML-DSA-65");
    CryptoDevBackendPQSessionInfo info = { .algo = 99 };
    g_autofree uint8_t *key = g_malloc0(8192);
    uint64_t ids[CRYPTODEV_PQ_MAX_SESSIONS], id;
    CryptoDevPQState s = {};
    Error *err = NULL;
    size_t i;

    /* Unknown algorithm, unknown opcode */
    g_assert_cmpint(cryptodev_pq_create_session(&s,
                        VIRTIO_CRYPTO_QV_KEM_CREATE_SESSION, &info, &id, &err),
                    ==, -VIRTIO_CRYPTO_NOTSUPP);
    error_free(g_steal_pointer(&err));
    info.algo = 0;
    g_assert_cmpint(cryptodev_pq_create_session(&s,
                        VIRTIO_CRYPTO_QV_SIG_CREATE_SESSION, &info, &id, &err),
                    ==, -VIRTIO_CRYPTO_NOTSUPP);
    error_free(g_steal_pointer(&err));
    info.algo = 3;
    g_assert_cmpint(cryptodev_pq_create_session(&s,
                        VIRTIO_CRYPTO_QV_KEM_CREATE_SESSION, &info, &id, &err),
                    ==, -VIRTIO_CRYPTO_NOTSUPP);
    error_free(g_steal_pointer(&err));
    g_assert_cmpint(cryptodev_pq_create_session(&s,
                        VIRTIO_CRYPTO_AKCIPHER_CREATE_SESSION, &info, &id,
                        &err), ==, -VIRTIO_CRYPTO_NOTSUPP);
    error_free(g_steal_pointer(&err));

    /* Key lengths must be exact; key type must be known */
    open_session(&s, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC, key, 1183,
                 -VIRTIO_CRYPTO_ERR);
    open_session(&s, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC, key, 1185,
                 -VIRTIO_CRYPTO_ERR);
    open_session(&s, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE, key, 1184,
                 -VIRTIO_CRYPTO_ERR);
    open_session(&s, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_NONE, key, 32,
                 -VIRTIO_CRYPTO_ERR);
    open_session(&s, dsa, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE, key, 8192,
                 -VIRTIO_CRYPTO_ERR);
    open_session(&s, dsa, 3, key, 1952, -VIRTIO_CRYPTO_ERR);
    open_session(&s, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC, NULL, 1184,
                 -VIRTIO_CRYPTO_ERR);

    /* The table is bounded, ids are tagged, a closed id is gone */
    for (i = 0; i < CRYPTODEV_PQ_MAX_SESSIONS; i++) {
        ids[i] = open_session(&s, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_NONE, NULL,
                              0, VIRTIO_CRYPTO_OK);
    }
    open_session(&s, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_NONE, NULL, 0,
                 -VIRTIO_CRYPTO_NOSPC);
    for (i = 0; i < CRYPTODEV_PQ_MAX_SESSIONS; i++) {
        g_assert_cmpint(cryptodev_pq_close_session(&s, ids[i]),
                        ==, VIRTIO_CRYPTO_OK);
    }
    g_assert_cmpint(cryptodev_pq_close_session(&s, ids[0]),
                    ==, -VIRTIO_CRYPTO_INVSESS);
    g_assert_cmpint(cryptodev_pq_close_session(&s, 0),
                    ==, -VIRTIO_CRYPTO_INVSESS);
    g_assert_cmpint(cryptodev_pq_close_session(&s,
                        CRYPTODEV_PQ_SESSION_ID_TAG | 256),
                    ==, -VIRTIO_CRYPTO_INVSESS);
    g_assert_cmpint(cryptodev_pq_close_session(&s, UINT64_MAX),
                    ==, -VIRTIO_CRYPTO_INVSESS);

    /* Sessions left open are freed by cleanup */
    open_session(&s, dsa, VIRTIO_CRYPTO_QV_KEY_TYPE_NONE, NULL, 0,
                 VIRTIO_CRYPTO_OK);
    cryptodev_pq_cleanup(&s);
    for (i = 0; i < CRYPTODEV_PQ_MAX_SESSIONS; i++) {
        g_assert_null(s.sessions[i]);
    }
}

static void test_bad_requests(void)
{
    const PQAlgMap *kem = pq_alg("ML-KEM-768");
    const PQAlgMap *dsa = pq_alg("ML-DSA-65");
    const QCryptoPQAlgInfo *kinfo = qcrypto_pq_alg_info(kem->alg);
    const QCryptoPQAlgInfo *dinfo = qcrypto_pq_alg_info(dsa->alg);
    CryptoDevPQState s = {};
    g_autofree uint8_t *kpk = NULL, *ksk = NULL, *dpk = NULL, *dsk = NULL;
    g_autofree uint8_t *buf = g_malloc0(8192);
    g_autofree uint8_t *out = dst_buf(8192);
    uint64_t kgen, kpub, kpriv, dgen, dpub, dpriv;
    size_t len;

    keygen(&s, kem, &kpk, &ksk);
    keygen(&s, dsa, &dpk, &dsk);
    kgen = open_session(&s, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_NONE, NULL, 0,
                        VIRTIO_CRYPTO_OK);
    kpub = open_session(&s, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC, kpk,
                        kinfo->pk_len, VIRTIO_CRYPTO_OK);
    kpriv = open_session(&s, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE, ksk,
                         kinfo->sk_len, VIRTIO_CRYPTO_OK);
    dgen = open_session(&s, dsa, VIRTIO_CRYPTO_QV_KEY_TYPE_NONE, NULL, 0,
                        VIRTIO_CRYPTO_OK);
    dpub = open_session(&s, dsa, VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC, dpk,
                        dinfo->pk_len, VIRTIO_CRYPTO_OK);
    dpriv = open_session(&s, dsa, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE, dsk,
                         dinfo->sk_len, VIRTIO_CRYPTO_OK);

#define OP(op, id, src, src_len, ctx_len, aux, aux_len, flags, dlen) \
    (len = (dlen), run_op(&s, op, id, src, src_len, ctx_len, aux, aux_len, \
                          flags, out, &len))

    /* No such session; wrong service or key type for the operation */
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_KEYGEN, 0, NULL, 0, 0, NULL, 0, 0,
                       8192), ==, -VIRTIO_CRYPTO_INVSESS);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_KEYGEN,
                       CRYPTODEV_PQ_SESSION_ID_TAG | 200, NULL, 0, 0, NULL, 0,
                       0, 8192), ==, -VIRTIO_CRYPTO_INVSESS);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_KEYGEN, kgen, NULL, 0, 0, NULL, 0,
                       0, 8192), ==, -VIRTIO_CRYPTO_INVSESS);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_ENCAPS, kpriv, NULL, 0, 0, NULL, 0,
                       0, 8192), ==, -VIRTIO_CRYPTO_INVSESS);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_DECAPS, kpub, buf, kinfo->ct_len,
                       0, NULL, 0, 0, 8192), ==, -VIRTIO_CRYPTO_INVSESS);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_KEYGEN, kpub, NULL, 0, 0, NULL, 0,
                       0, 8192), ==, -VIRTIO_CRYPTO_INVSESS);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_SIGN, dpub, buf, 1, 0, NULL, 0, 0,
                       8192), ==, -VIRTIO_CRYPTO_INVSESS);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_VERIFY, dpriv, buf, 1, 0, buf,
                       dinfo->sig_len, 0, 0), ==, -VIRTIO_CRYPTO_INVSESS);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_SIGN, kpriv, buf, 1, 0, NULL, 0, 0,
                       8192), ==, -VIRTIO_CRYPTO_INVSESS);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_AKCIPHER_SIGN, dpriv, buf, 1, 0, NULL, 0,
                       0, 8192), ==, -VIRTIO_CRYPTO_INVSESS);

    /* Key generation: seed length, output size, stray input */
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_KEYGEN, kgen, buf, 63, 0, NULL, 0,
                       0, 8192), ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_KEYGEN, kgen, buf, 65, 0, NULL, 0,
                       0, 8192), ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_KEYGEN, kgen, NULL, 0, 0, NULL, 0,
                       0, kinfo->pk_len + kinfo->sk_len - 1),
                    ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_KEYGEN, kgen, NULL, 0, 0, buf, 1,
                       0, 8192), ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_KEYGEN, kgen, NULL, 0, 0, NULL, 0,
                       1, 8192), ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_KEYGEN, dgen, buf, 31, 0, NULL, 0,
                       0, 8192), ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_KEYGEN, dgen, buf, 32, 1, NULL, 0,
                       0, 8192), ==, -VIRTIO_CRYPTO_BADMSG);

    /* Encapsulation/decapsulation sizes */
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_ENCAPS, kpub, NULL, 0, 0, NULL, 0,
                       0, kinfo->ct_len + kinfo->ss_len - 1),
                    ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_ENCAPS, kpub, buf, 1, 0, NULL, 0,
                       0, 8192), ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_DECAPS, kpriv, buf,
                       kinfo->ct_len - 1, 0, NULL, 0, 0, 8192),
                    ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_DECAPS, kpriv, buf,
                       kinfo->ct_len + 1, 0, NULL, 0, 0, 8192),
                    ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_DECAPS, kpriv, buf, kinfo->ct_len,
                       0, NULL, 0, 0, kinfo->ss_len - 1),
                    ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_DECAPS, kpriv, buf, kinfo->ct_len,
                       1, NULL, 0, 0, 8192), ==, -VIRTIO_CRYPTO_BADMSG);

    /* Signing: context bounds, flags, output size */
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_SIGN, dpriv, buf, 300, 256, NULL,
                       0, 0, 8192), ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_SIGN, dpriv, buf, 10, 11, NULL, 0,
                       0, 8192), ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_SIGN, dpriv, buf, 10, 0, NULL, 0,
                       2, 8192), ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_SIGN, dpriv, buf, 10, 0, buf, 1,
                       0, 8192), ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_SIGN, dpriv, buf, 10, 0, NULL, 0,
                       0, dinfo->sig_len - 1), ==, -VIRTIO_CRYPTO_BADMSG);
    /* 255 bytes of context is the most there can be, and fine */
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_SIGN, dpriv, buf, 255, 255, NULL,
                       0, 0, 8192), ==, VIRTIO_CRYPTO_OK);
    g_assert_cmpuint(len, ==, dinfo->sig_len);

    /* Verification: bounds, then wrong-length signatures are invalid */
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_VERIFY, dpub, buf, 300, 256, buf,
                       dinfo->sig_len, 0, 0), ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_VERIFY, dpub, buf, 1, 0, buf,
                       dinfo->sig_len, 1, 0), ==, -VIRTIO_CRYPTO_BADMSG);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_VERIFY, dpub, buf, 1, 0, buf, 0,
                       0, 0), ==, -VIRTIO_CRYPTO_KEY_REJECTED);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_VERIFY, dpub, buf, 1, 0, buf,
                       dinfo->sig_len - 1, 0, 0),
                    ==, -VIRTIO_CRYPTO_KEY_REJECTED);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_VERIFY, dpub, buf, 1, 0, buf,
                       dinfo->sig_len + 1, 0, 0),
                    ==, -VIRTIO_CRYPTO_KEY_REJECTED);
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_SIG_VERIFY, dpub, buf, 1, 0, buf,
                       dinfo->sig_len, 0, 0), ==, -VIRTIO_CRYPTO_KEY_REJECTED);

    /* A length without a buffer is refused, not dereferenced */
    g_assert_cmpint(OP(VIRTIO_CRYPTO_QV_KEM_DECAPS, kpriv, NULL,
                       kinfo->ct_len, 0, NULL, 0, 0, 8192),
                    ==, -VIRTIO_CRYPTO_BADMSG);
#undef OP

    cryptodev_pq_cleanup(&s);
}

static void test_algos(void)
{
    uint32_t kem, sig;

    cryptodev_pq_algos(&kem, &sig);
    g_assert_cmphex(kem, ==, (1u << VIRTIO_CRYPTO_QV_KEM_ML_KEM_768) |
                             (1u << VIRTIO_CRYPTO_QV_KEM_ML_KEM_1024));
    g_assert_cmphex(sig, ==, (1u << VIRTIO_CRYPTO_QV_SIG_ML_DSA_65) |
                             (1u << VIRTIO_CRYPTO_QV_SIG_SLH_DSA_SHAKE_128S));
}

static char *test_name(const char *kind, const char *alg, const char *source)
{
    const char *tc = strstr(source, "tcId ");
    g_autofree char *id = g_strndup(tc + 5, strspn(tc + 5, "0123456789"));

    return g_strdup_printf("/cryptodev-pq/kat/%s/%s/tc%s", kind, alg, id);
}

int main(int argc, char **argv)
{
    size_t i;

    g_test_init(&argc, &argv, NULL);
    g_assert(qcrypto_init(NULL) == 0);

    g_test_add_func("/cryptodev-pq/algos", test_algos);
    for (i = 0; i < ARRAY_SIZE(pq_kat_keygen); i++) {
        g_autofree char *n = test_name("keygen", pq_kat_keygen[i].name,
                                       pq_kat_keygen[i].source);
        g_test_add_data_func(n, &pq_kat_keygen[i], test_kat_keygen);
    }
    for (i = 0; i < ARRAY_SIZE(pq_kat_encaps); i++) {
        g_autofree char *n = test_name("encaps", pq_kat_encaps[i].name,
                                       pq_kat_encaps[i].source);
        g_test_add_data_func(n, &pq_kat_encaps[i], test_kat_encaps);
    }
    for (i = 0; i < ARRAY_SIZE(pq_kat_decaps); i++) {
        g_autofree char *n = test_name("decaps", pq_kat_decaps[i].name,
                                       pq_kat_decaps[i].source);
        g_test_add_data_func(n, &pq_kat_decaps[i], test_kat_decaps);
    }
    for (i = 0; i < ARRAY_SIZE(pq_kat_keycheck); i++) {
        g_autofree char *n = test_name("keycheck", pq_kat_keycheck[i].name,
                                       pq_kat_keycheck[i].source);
        g_test_add_data_func(n, &pq_kat_keycheck[i], test_kat_keycheck);
    }
    for (i = 0; i < ARRAY_SIZE(pq_kat_sign); i++) {
        g_autofree char *n = test_name("sign", pq_kat_sign[i].name,
                                       pq_kat_sign[i].source);
        g_test_add_data_func(n, &pq_kat_sign[i], test_kat_sign);
    }
    for (i = 0; i < ARRAY_SIZE(pq_kat_verify); i++) {
        g_autofree char *n = test_name("verify", pq_kat_verify[i].name,
                                       pq_kat_verify[i].source);
        g_test_add_data_func(n, &pq_kat_verify[i], test_kat_verify);
    }
    for (i = 0; i < ARRAY_SIZE(pq_algs); i++) {
        g_autofree char *n = g_strdup_printf("/cryptodev-pq/round-trip/%s",
                                             pq_algs[i].name);
        g_test_add_data_func(n, &pq_algs[i],
                             pq_algs[i].service == VIRTIO_CRYPTO_SERVICE_QV_KEM
                             ? test_round_trip_kem : test_round_trip_sig);
    }
    g_test_add_func("/cryptodev-pq/sessions", test_sessions);
    g_test_add_func("/cryptodev-pq/bad-requests", test_bad_requests);

    return g_test_run();
}
