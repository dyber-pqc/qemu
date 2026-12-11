/*
 * QEMU Crypto HPKE (RFC 9180) with ML-KEM-768
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "crypto/hpke.h"

#include <gnutls/gnutls.h>
#include <gnutls/crypto.h>

#ifdef CONFIG_SECRET_MLKEM
#include <leancrypto.h>
#endif

#define HPKE_HASH_LEN 32        /* HKDF-SHA256 */

/* Clear key material in a way the compiler cannot drop. */
static void hpke_wipe(void *p, size_t len)
{
    gnutls_memset(p, 0, len);
}

size_t qcrypto_hpke_aead_key_len(uint16_t aead_id)
{
    switch (aead_id) {
    case QCRYPTO_HPKE_AEAD_AES_128_GCM:
        return 16;
    case QCRYPTO_HPKE_AEAD_AES_256_GCM:
        return 32;
    default:
        return 0;
    }
}

static gnutls_cipher_algorithm_t hpke_gnutls_aead(uint16_t aead_id)
{
    return aead_id == QCRYPTO_HPKE_AEAD_AES_128_GCM ?
        GNUTLS_CIPHER_AES_128_GCM : GNUTLS_CIPHER_AES_256_GCM;
}

/* suite_id = "HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || ... */
static void hpke_suite_id(GByteArray *buf, uint16_t kem_id, uint16_t aead_id)
{
    const uint16_t ids[] = {
        kem_id, QCRYPTO_HPKE_KDF_HKDF_SHA256, aead_id,
    };
    size_t i;

    g_byte_array_append(buf, (const guint8 *)"HPKE", 4);
    for (i = 0; i < ARRAY_SIZE(ids); i++) {
        uint8_t be[2] = { ids[i] >> 8, ids[i] & 0xff };
        g_byte_array_append(buf, be, 2);
    }
}

/* LabeledExtract(salt, label, ikm), RFC 9180 section 4 */
static int hpke_labeled_extract(uint16_t kem_id, uint16_t aead_id,
                                const uint8_t *salt, size_t salt_len,
                                const char *label,
                                const uint8_t *ikm, size_t ikm_len,
                                uint8_t *prk, Error **errp)
{
    static const uint8_t no_salt;
    g_autoptr(GByteArray) labeled = g_byte_array_new();
    gnutls_datum_t key, s;
    int ret;

    g_byte_array_append(labeled, (const guint8 *)"HPKE-v1", 7);
    hpke_suite_id(labeled, kem_id, aead_id);
    g_byte_array_append(labeled, (const guint8 *)label, strlen(label));
    if (ikm_len) {
        g_byte_array_append(labeled, ikm, ikm_len);
    }

    /* An empty salt is HashLen zero bytes; HMAC treats both the same. */
    key.data = labeled->data;
    key.size = labeled->len;
    s.data = (unsigned char *)(salt_len ? salt : &no_salt);
    s.size = salt_len;
    ret = gnutls_hkdf_extract(GNUTLS_MAC_SHA256, &key, &s, prk);
    hpke_wipe(labeled->data, labeled->len);
    if (ret < 0) {
        error_setg(errp, "HKDF-Extract failed: %s", gnutls_strerror(ret));
        return -1;
    }
    return 0;
}

/* LabeledExpand(prk, label, info, L), RFC 9180 section 4 */
static int hpke_labeled_expand(uint16_t kem_id, uint16_t aead_id,
                               const uint8_t *prk, const char *label,
                               const uint8_t *info, size_t info_len,
                               uint8_t *out, size_t out_len, Error **errp)
{
    g_autoptr(GByteArray) labeled = g_byte_array_new();
    uint8_t be_len[2] = { out_len >> 8, out_len & 0xff };
    gnutls_datum_t key = { (unsigned char *)prk, HPKE_HASH_LEN };
    gnutls_datum_t in;
    int ret;

    g_byte_array_append(labeled, be_len, 2);
    g_byte_array_append(labeled, (const guint8 *)"HPKE-v1", 7);
    hpke_suite_id(labeled, kem_id, aead_id);
    g_byte_array_append(labeled, (const guint8 *)label, strlen(label));
    if (info_len) {
        g_byte_array_append(labeled, info, info_len);
    }

    in.data = labeled->data;
    in.size = labeled->len;
    ret = gnutls_hkdf_expand(GNUTLS_MAC_SHA256, &key, &in, out, out_len);
    if (ret < 0) {
        error_setg(errp, "HKDF-Expand failed: %s", gnutls_strerror(ret));
        return -1;
    }
    return 0;
}

int qcrypto_hpke_key_schedule(uint16_t kem_id, uint16_t aead_id,
                              const uint8_t *shared_secret,
                              size_t shared_secret_len,
                              const uint8_t *info, size_t info_len,
                              uint8_t *key, uint8_t *base_nonce,
                              Error **errp)
{
    size_t key_len = qcrypto_hpke_aead_key_len(aead_id);
    uint8_t psk_id_hash[HPKE_HASH_LEN];
    uint8_t info_hash[HPKE_HASH_LEN];
    uint8_t ctx[1 + 2 * HPKE_HASH_LEN];
    uint8_t secret[HPKE_HASH_LEN];
    int ret = -1;

    if (!key_len) {
        error_setg(errp, "HPKE AEAD 0x%04x is not supported", aead_id);
        return -1;
    }
    if (!shared_secret_len) {
        error_setg(errp, "HPKE shared secret is empty");
        return -1;
    }

    /* mode_base: no PSK, so psk and psk_id are empty. */
    if (hpke_labeled_extract(kem_id, aead_id, NULL, 0, "psk_id_hash",
                             NULL, 0, psk_id_hash, errp) < 0 ||
        hpke_labeled_extract(kem_id, aead_id, NULL, 0, "info_hash",
                             info, info_len, info_hash, errp) < 0) {
        goto out;
    }
    ctx[0] = 0x00;                                      /* mode_base */
    memcpy(ctx + 1, psk_id_hash, HPKE_HASH_LEN);
    memcpy(ctx + 1 + HPKE_HASH_LEN, info_hash, HPKE_HASH_LEN);

    if (hpke_labeled_extract(kem_id, aead_id,
                             shared_secret, shared_secret_len, "secret",
                             NULL, 0, secret, errp) < 0 ||
        hpke_labeled_expand(kem_id, aead_id, secret, "key",
                            ctx, sizeof(ctx), key, key_len, errp) < 0 ||
        hpke_labeled_expand(kem_id, aead_id, secret, "base_nonce",
                            ctx, sizeof(ctx), base_nonce,
                            QCRYPTO_HPKE_NONCE_LEN, errp) < 0) {
        goto out;
    }
    ret = 0;

 out:
    hpke_wipe(secret, sizeof(secret));
    return ret;
}

static int hpke_aead_init(gnutls_aead_cipher_hd_t *hd, uint16_t aead_id,
                          const uint8_t *key, Error **errp)
{
    size_t key_len = qcrypto_hpke_aead_key_len(aead_id);
    gnutls_datum_t k = { (unsigned char *)key, key_len };
    int ret;

    if (!key_len) {
        error_setg(errp, "HPKE AEAD 0x%04x is not supported", aead_id);
        return -1;
    }
    ret = gnutls_aead_cipher_init(hd, hpke_gnutls_aead(aead_id), &k);
    if (ret < 0) {
        error_setg(errp, "Cannot set up AES-GCM: %s", gnutls_strerror(ret));
        return -1;
    }
    return 0;
}

int qcrypto_hpke_aead_seal(uint16_t aead_id, const uint8_t *key,
                           const uint8_t *nonce,
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *pt, size_t pt_len,
                           uint8_t **ct, size_t *ct_len,
                           Error **errp)
{
    gnutls_aead_cipher_hd_t hd;
    size_t len = pt_len + QCRYPTO_HPKE_TAG_LEN;
    g_autofree uint8_t *out = g_malloc(len);
    int ret;

    if (hpke_aead_init(&hd, aead_id, key, errp) < 0) {
        return -1;
    }
    ret = gnutls_aead_cipher_encrypt(hd, nonce, QCRYPTO_HPKE_NONCE_LEN,
                                     aad, aad_len, QCRYPTO_HPKE_TAG_LEN,
                                     pt, pt_len, out, &len);
    gnutls_aead_cipher_deinit(hd);
    if (ret < 0) {
        error_setg(errp, "AES-GCM encryption failed: %s",
                   gnutls_strerror(ret));
        return -1;
    }
    *ct = g_steal_pointer(&out);
    *ct_len = len;
    return 0;
}

int qcrypto_hpke_aead_open(uint16_t aead_id, const uint8_t *key,
                           const uint8_t *nonce,
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ct, size_t ct_len,
                           uint8_t **pt, size_t *pt_len,
                           Error **errp)
{
    gnutls_aead_cipher_hd_t hd;
    g_autofree uint8_t *out = NULL;
    size_t len = ct_len;
    int ret;

    if (ct_len < QCRYPTO_HPKE_TAG_LEN) {
        error_setg(errp, "HPKE ciphertext is too short");
        return -1;
    }
    if (hpke_aead_init(&hd, aead_id, key, errp) < 0) {
        return -1;
    }
    out = g_malloc(ct_len);
    ret = gnutls_aead_cipher_decrypt(hd, nonce, QCRYPTO_HPKE_NONCE_LEN,
                                     aad, aad_len, QCRYPTO_HPKE_TAG_LEN,
                                     ct, ct_len, out, &len);
    gnutls_aead_cipher_deinit(hd);
    if (ret < 0) {
        hpke_wipe(out, ct_len);
        error_setg(errp, "HPKE decryption failed: the data was not sealed "
                   "to this key and info, or has been modified");
        return -1;
    }
    *pt = g_steal_pointer(&out);
    *pt_len = len;
    return 0;
}

#ifdef CONFIG_SECRET_MLKEM

bool qcrypto_hpke_mlkem768_supported(void)
{
    return true;
}

/* Expand the seed d || z into the leancrypto key pair (FIPS 203). */
static int hpke_mlkem768_keypair(const uint8_t *sk, size_t sk_len,
                                 struct lc_kyber_pk *lpk,
                                 struct lc_kyber_sk *lsk, Error **errp)
{
    if (sk_len != QCRYPTO_MLKEM768_SK_LEN) {
        error_setg(errp, "ML-KEM-768 private key must be %d bytes "
                   "(seed d || z), not %zu",
                   QCRYPTO_MLKEM768_SK_LEN, sk_len);
        return -1;
    }
    if (lc_kyber_keypair_from_seed(lpk, lsk, sk, sk_len, LC_KYBER_768) < 0) {
        error_setg(errp, "Cannot derive the ML-KEM-768 key pair");
        return -1;
    }
    return 0;
}

int qcrypto_hpke_mlkem768_public_key(const uint8_t *sk, size_t sk_len,
                                     uint8_t *pk, Error **errp)
{
    g_autofree struct lc_kyber_pk *lpk = g_new0(struct lc_kyber_pk, 1);
    g_autofree struct lc_kyber_sk *lsk = g_new0(struct lc_kyber_sk, 1);
    uint8_t *p;
    size_t len;
    int ret = -1;

    if (hpke_mlkem768_keypair(sk, sk_len, lpk, lsk, errp) < 0) {
        goto out;
    }
    if (lc_kyber_pk_ptr(&p, &len, lpk) < 0 ||
        len != QCRYPTO_MLKEM768_PK_LEN) {
        error_setg(errp, "Unexpected ML-KEM-768 public key");
        goto out;
    }
    memcpy(pk, p, len);
    ret = 0;

 out:
    hpke_wipe(lsk, sizeof(*lsk));
    return ret;
}

int qcrypto_hpke_mlkem768_decap(const uint8_t *sk, size_t sk_len,
                                const uint8_t *enc, size_t enc_len,
                                uint8_t *shared_secret, Error **errp)
{
    g_autofree struct lc_kyber_pk *lpk = g_new0(struct lc_kyber_pk, 1);
    g_autofree struct lc_kyber_sk *lsk = g_new0(struct lc_kyber_sk, 1);
    g_autofree struct lc_kyber_ct *lct = g_new0(struct lc_kyber_ct, 1);
    g_autofree struct lc_kyber_ss *lss = g_new0(struct lc_kyber_ss, 1);
    uint8_t *p;
    size_t len;
    int ret = -1;

    if (enc_len != QCRYPTO_MLKEM768_ENC_LEN) {
        error_setg(errp, "ML-KEM-768 encapsulation must be %d bytes, not %zu",
                   QCRYPTO_MLKEM768_ENC_LEN, enc_len);
        return -1;
    }
    if (hpke_mlkem768_keypair(sk, sk_len, lpk, lsk, errp) < 0) {
        goto out;
    }
    if (lc_kyber_ct_load(lct, enc, enc_len) < 0 ||
        lc_kyber_dec(lss, lct, lsk) < 0 ||
        lc_kyber_ss_ptr(&p, &len, lss) < 0 ||
        len != QCRYPTO_MLKEM768_SS_LEN) {
        error_setg(errp, "ML-KEM-768 decapsulation failed");
        goto out;
    }
    memcpy(shared_secret, p, len);
    ret = 0;

 out:
    hpke_wipe(lsk, sizeof(*lsk));
    hpke_wipe(lss, sizeof(*lss));
    return ret;
}

static int hpke_mlkem768_encap(const uint8_t *pk, size_t pk_len,
                               uint8_t *enc, uint8_t *shared_secret,
                               Error **errp)
{
    g_autofree struct lc_kyber_pk *lpk = g_new0(struct lc_kyber_pk, 1);
    g_autofree struct lc_kyber_ct *lct = g_new0(struct lc_kyber_ct, 1);
    g_autofree struct lc_kyber_ss *lss = g_new0(struct lc_kyber_ss, 1);
    uint8_t *p, *s;
    size_t len, slen;
    int ret = -1;

    if (pk_len != QCRYPTO_MLKEM768_PK_LEN) {
        error_setg(errp, "ML-KEM-768 public key must be %d bytes, not %zu",
                   QCRYPTO_MLKEM768_PK_LEN, pk_len);
        return -1;
    }
    if (lc_kyber_pk_load(lpk, pk, pk_len) < 0 ||
        lc_kyber_enc(lct, lss, lpk) < 0 ||
        lc_kyber_ct_ptr(&p, &len, lct) < 0 ||
        lc_kyber_ss_ptr(&s, &slen, lss) < 0 ||
        len != QCRYPTO_MLKEM768_ENC_LEN || slen != QCRYPTO_MLKEM768_SS_LEN) {
        error_setg(errp, "ML-KEM-768 encapsulation failed");
        goto out;
    }
    memcpy(enc, p, len);
    memcpy(shared_secret, s, slen);
    ret = 0;

 out:
    hpke_wipe(lss, sizeof(*lss));
    return ret;
}

#else /* !CONFIG_SECRET_MLKEM */

bool qcrypto_hpke_mlkem768_supported(void)
{
    return false;
}

static void hpke_no_mlkem(Error **errp)
{
    error_setg(errp, "QEMU was built without ML-KEM support (leancrypto)");
}

int qcrypto_hpke_mlkem768_public_key(const uint8_t *sk, size_t sk_len,
                                     uint8_t *pk, Error **errp)
{
    hpke_no_mlkem(errp);
    return -1;
}

int qcrypto_hpke_mlkem768_decap(const uint8_t *sk, size_t sk_len,
                                const uint8_t *enc, size_t enc_len,
                                uint8_t *shared_secret, Error **errp)
{
    hpke_no_mlkem(errp);
    return -1;
}

static int hpke_mlkem768_encap(const uint8_t *pk, size_t pk_len,
                               uint8_t *enc, uint8_t *shared_secret,
                               Error **errp)
{
    hpke_no_mlkem(errp);
    return -1;
}

#endif /* !CONFIG_SECRET_MLKEM */

int qcrypto_hpke_mlkem768_seal(uint16_t aead_id,
                               const uint8_t *pk, size_t pk_len,
                               const uint8_t *info, size_t info_len,
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *pt, size_t pt_len,
                               uint8_t *enc,
                               uint8_t **ct, size_t *ct_len,
                               Error **errp)
{
    uint8_t ss[QCRYPTO_MLKEM768_SS_LEN];
    uint8_t key[QCRYPTO_HPKE_MAX_KEY_LEN];
    uint8_t nonce[QCRYPTO_HPKE_NONCE_LEN];
    int ret = -1;

    if (hpke_mlkem768_encap(pk, pk_len, enc, ss, errp) < 0 ||
        qcrypto_hpke_key_schedule(QCRYPTO_HPKE_KEM_ML_KEM_768, aead_id,
                                  ss, sizeof(ss), info, info_len,
                                  key, nonce, errp) < 0 ||
        qcrypto_hpke_aead_seal(aead_id, key, nonce, aad, aad_len,
                               pt, pt_len, ct, ct_len, errp) < 0) {
        goto out;
    }
    ret = 0;

 out:
    hpke_wipe(ss, sizeof(ss));
    hpke_wipe(key, sizeof(key));
    return ret;
}

int qcrypto_hpke_mlkem768_open(uint16_t aead_id,
                               const uint8_t *sk, size_t sk_len,
                               const uint8_t *enc, size_t enc_len,
                               const uint8_t *info, size_t info_len,
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *ct, size_t ct_len,
                               uint8_t **pt, size_t *pt_len,
                               Error **errp)
{
    uint8_t ss[QCRYPTO_MLKEM768_SS_LEN];
    uint8_t key[QCRYPTO_HPKE_MAX_KEY_LEN];
    uint8_t nonce[QCRYPTO_HPKE_NONCE_LEN];
    int ret = -1;

    if (qcrypto_hpke_mlkem768_decap(sk, sk_len, enc, enc_len, ss, errp) < 0 ||
        qcrypto_hpke_key_schedule(QCRYPTO_HPKE_KEM_ML_KEM_768, aead_id,
                                  ss, sizeof(ss), info, info_len,
                                  key, nonce, errp) < 0 ||
        qcrypto_hpke_aead_open(aead_id, key, nonce, aad, aad_len,
                               ct, ct_len, pt, pt_len, errp) < 0) {
        goto out;
    }
    ret = 0;

 out:
    hpke_wipe(ss, sizeof(ss));
    hpke_wipe(key, sizeof(key));
    return ret;
}
