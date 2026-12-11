/*
 * QEMU Crypto HPKE (RFC 9180) with ML-KEM-768, and secret_mlkem objects
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/module.h"
#include "qom/object_interfaces.h"
#include "crypto/init.h"
#include "crypto/hpke.h"
#include "crypto/random.h"
#include "crypto/secret.h"
#include "crypto/block.h"
#include "qemu/buffer.h"
#ifdef CONFIG_SECRET_MLKEM
#include "crypto/secret_mlkem.h"
#endif

#include "hpke-mlkem768-kat.h"

#define KAT_AEAD QCRYPTO_HPKE_AEAD_AES_128_GCM

/*
 * Key schedule and AEAD against the draft-ietf-hpke-pq-05 A.2 vector,
 * starting from its shared secret: no ML-KEM needed.
 */
static void test_key_schedule_kat(void)
{
    uint8_t key[QCRYPTO_HPKE_MAX_KEY_LEN];
    uint8_t nonce[QCRYPTO_HPKE_NONCE_LEN];
    g_autofree uint8_t *pt = NULL;
    g_autofree uint8_t *ct = NULL;
    g_autofree uint8_t *bad = NULL;
    size_t pt_len, ct_len;
    Error *err = NULL;

    g_assert_cmpint(qcrypto_hpke_aead_key_len(KAT_AEAD), ==, sizeof(kat_key));
    g_assert_cmpint(qcrypto_hpke_key_schedule(
                        QCRYPTO_HPKE_KEM_ML_KEM_768, KAT_AEAD,
                        kat_shared_secret, sizeof(kat_shared_secret),
                        kat_info, sizeof(kat_info),
                        key, nonce, &error_abort), ==, 0);
    g_assert(memcmp(key, kat_key, sizeof(kat_key)) == 0);
    g_assert(memcmp(nonce, kat_base_nonce, sizeof(kat_base_nonce)) == 0);

    /* AES-GCM is deterministic for a given key and nonce. */
    g_assert_cmpint(qcrypto_hpke_aead_seal(KAT_AEAD, key, nonce,
                                           kat_enc0_aad, sizeof(kat_enc0_aad),
                                           kat_enc0_pt, sizeof(kat_enc0_pt),
                                           &ct, &ct_len, &error_abort), ==, 0);
    g_assert_cmpint(ct_len, ==, sizeof(kat_enc0_ct));
    g_assert(memcmp(ct, kat_enc0_ct, ct_len) == 0);

    g_assert_cmpint(qcrypto_hpke_aead_open(KAT_AEAD, key, nonce,
                                           kat_enc0_aad, sizeof(kat_enc0_aad),
                                           kat_enc0_ct, sizeof(kat_enc0_ct),
                                           &pt, &pt_len, &error_abort), ==, 0);
    g_assert_cmpint(pt_len, ==, sizeof(kat_enc0_pt));
    g_assert(memcmp(pt, kat_enc0_pt, pt_len) == 0);

    /* Any changed byte, or other AAD, must be refused. */
    bad = g_memdup2(kat_enc0_ct, sizeof(kat_enc0_ct));
    bad[3] ^= 1;
    g_assert_cmpint(qcrypto_hpke_aead_open(KAT_AEAD, key, nonce,
                                           kat_enc0_aad, sizeof(kat_enc0_aad),
                                           bad, sizeof(kat_enc0_ct),
                                           &pt, &pt_len, &err), ==, -1);
    error_free_or_abort(&err);
    g_assert_cmpint(qcrypto_hpke_aead_open(KAT_AEAD, key, nonce,
                                           (const uint8_t *)"Count-1", 7,
                                           kat_enc0_ct, sizeof(kat_enc0_ct),
                                           &pt, &pt_len, &err), ==, -1);
    error_free_or_abort(&err);

    /* Unsupported AEAD (ChaCha20-Poly1305 is 0x0003). */
    g_assert_cmpint(qcrypto_hpke_key_schedule(
                        QCRYPTO_HPKE_KEM_ML_KEM_768, 0x0003,
                        kat_shared_secret, sizeof(kat_shared_secret),
                        kat_info, sizeof(kat_info),
                        key, nonce, &err), ==, -1);
    error_free_or_abort(&err);
}

#ifndef CONFIG_SECRET_MLKEM
static void test_mlkem_unavailable(void)
{
    uint8_t pk[QCRYPTO_MLKEM768_PK_LEN];
    Error *err = NULL;

    g_assert_false(qcrypto_hpke_mlkem768_supported());
    g_assert_cmpint(qcrypto_hpke_mlkem768_public_key(kat_skrm,
                                                     sizeof(kat_skrm),
                                                     pk, &err), ==, -1);
    error_free_or_abort(&err);
}
#endif

#ifdef CONFIG_SECRET_MLKEM

/* The whole A.2 vector: key derivation, decapsulation, open. */
static void test_mlkem768_kat(void)
{
    uint8_t pk[QCRYPTO_MLKEM768_PK_LEN];
    uint8_t ss[QCRYPTO_MLKEM768_SS_LEN];
    g_autofree uint8_t *pt = NULL;
    size_t pt_len;

    g_assert_true(qcrypto_hpke_mlkem768_supported());

    g_assert_cmpint(qcrypto_hpke_mlkem768_public_key(
                        kat_skrm, sizeof(kat_skrm), pk, &error_abort), ==, 0);
    g_assert(memcmp(pk, kat_pkrm, sizeof(kat_pkrm)) == 0);

    g_assert_cmpint(qcrypto_hpke_mlkem768_decap(
                        kat_skrm, sizeof(kat_skrm),
                        kat_enc, sizeof(kat_enc), ss, &error_abort), ==, 0);
    g_assert(memcmp(ss, kat_shared_secret, sizeof(ss)) == 0);

    g_assert_cmpint(qcrypto_hpke_mlkem768_open(
                        KAT_AEAD, kat_skrm, sizeof(kat_skrm),
                        kat_enc, sizeof(kat_enc),
                        kat_info, sizeof(kat_info),
                        kat_enc0_aad, sizeof(kat_enc0_aad),
                        kat_enc0_ct, sizeof(kat_enc0_ct),
                        &pt, &pt_len, &error_abort), ==, 0);
    g_assert_cmpint(pt_len, ==, sizeof(kat_enc0_pt));
    g_assert(memcmp(pt, kat_enc0_pt, pt_len) == 0);
}

static void new_key(uint8_t *sk, uint8_t *pk)
{
    g_assert_cmpint(qcrypto_random_bytes(sk, QCRYPTO_MLKEM768_SK_LEN,
                                         &error_abort), ==, 0);
    g_assert_cmpint(qcrypto_hpke_mlkem768_public_key(
                        sk, QCRYPTO_MLKEM768_SK_LEN, pk, &error_abort), ==, 0);
}

/* Seal and open with AES-256-GCM, the suite secret_mlkem uses. */
static void test_mlkem768_round_trip(void)
{
    static const uint8_t msg[] = "disk passphrase";
    static const uint8_t info[] = "info";
    static const uint8_t aad[] = "aad";
    uint8_t sk[QCRYPTO_MLKEM768_SK_LEN], pk[QCRYPTO_MLKEM768_PK_LEN];
    uint8_t sk2[QCRYPTO_MLKEM768_SK_LEN], pk2[QCRYPTO_MLKEM768_PK_LEN];
    uint8_t enc[QCRYPTO_MLKEM768_ENC_LEN];
    g_autofree uint8_t *ct = NULL;
    g_autofree uint8_t *pt = NULL;
    size_t ct_len, pt_len;
    Error *err = NULL;

    new_key(sk, pk);
    new_key(sk2, pk2);

    g_assert_cmpint(qcrypto_hpke_mlkem768_seal(
                        QCRYPTO_HPKE_AEAD_AES_256_GCM, pk, sizeof(pk),
                        info, sizeof(info), aad, sizeof(aad),
                        msg, sizeof(msg), enc, &ct, &ct_len,
                        &error_abort), ==, 0);
    g_assert_cmpint(ct_len, ==, sizeof(msg) + QCRYPTO_HPKE_TAG_LEN);

    g_assert_cmpint(qcrypto_hpke_mlkem768_open(
                        QCRYPTO_HPKE_AEAD_AES_256_GCM, sk, sizeof(sk),
                        enc, sizeof(enc), info, sizeof(info),
                        aad, sizeof(aad), ct, ct_len, &pt, &pt_len,
                        &error_abort), ==, 0);
    g_assert_cmpint(pt_len, ==, sizeof(msg));
    g_assert(memcmp(pt, msg, pt_len) == 0);
    g_clear_pointer(&pt, g_free);

    /* Another key: implicit rejection, then the AEAD refuses. */
    g_assert_cmpint(qcrypto_hpke_mlkem768_open(
                        QCRYPTO_HPKE_AEAD_AES_256_GCM, sk2, sizeof(sk2),
                        enc, sizeof(enc), info, sizeof(info),
                        aad, sizeof(aad), ct, ct_len, &pt, &pt_len,
                        &err), ==, -1);
    error_free_or_abort(&err);

    /* Other info. */
    g_assert_cmpint(qcrypto_hpke_mlkem768_open(
                        QCRYPTO_HPKE_AEAD_AES_256_GCM, sk, sizeof(sk),
                        enc, sizeof(enc), (const uint8_t *)"inf0", 5,
                        aad, sizeof(aad), ct, ct_len, &pt, &pt_len,
                        &err), ==, -1);
    error_free_or_abort(&err);

    /* A private key that is not a 64-byte seed. */
    g_assert_cmpint(qcrypto_hpke_mlkem768_open(
                        QCRYPTO_HPKE_AEAD_AES_256_GCM, sk, 32,
                        enc, sizeof(enc), info, sizeof(info),
                        aad, sizeof(aad), ct, ct_len, &pt, &pt_len,
                        &err), ==, -1);
    error_free_or_abort(&err);
}

/* The host key: a plain secret holding the base64 encoded seed. */
static Object *host_key(const char *id, const uint8_t *sk)
{
    g_autofree char *b64 = g_base64_encode(sk, QCRYPTO_MLKEM768_SK_LEN);

    return object_new_with_props(TYPE_QCRYPTO_SECRET,
                                 object_get_objects_root(), id,
                                 &error_abort,
                                 "data", b64, "format", "base64", NULL);
}

static char *wrap_b64(const uint8_t *pk, const char *context, const char *msg)
{
    g_autofree uint8_t *blob = NULL;
    size_t blob_len;

    g_assert_cmpint(qcrypto_secret_mlkem_wrap(pk, QCRYPTO_MLKEM768_PK_LEN,
                                              context,
                                              (const uint8_t *)msg,
                                              strlen(msg), &blob, &blob_len,
                                              &error_abort), ==, 0);
    g_assert_cmpint(blob_len, ==, QCRYPTO_SECRET_MLKEM_HEADER_LEN +
                    QCRYPTO_MLKEM768_ENC_LEN + strlen(msg) +
                    QCRYPTO_HPKE_TAG_LEN);
    /* The documented header: "QVSM", 1, 0x0041, 0x0001, 0x0002. */
    g_assert(memcmp(blob, "QVSM\x01\x00\x41\x00\x01\x00\x02", 11) == 0);
    return g_base64_encode(blob, blob_len);
}

static Object *mlkem_secret(const char *id, const char *b64,
                            const char *key, const char *context,
                            Error **errp)
{
    return object_new_with_props(TYPE_QCRYPTO_SECRET_MLKEM,
                                 object_get_objects_root(), id, errp,
                                 "data", b64, "key-secret", key,
                                 context ? "context" : NULL, context,
                                 NULL);
}

static void test_secret_mlkem(void)
{
    uint8_t sk[QCRYPTO_MLKEM768_SK_LEN], pk[QCRYPTO_MLKEM768_PK_LEN];
    uint8_t sk2[QCRYPTO_MLKEM768_SK_LEN], pk2[QCRYPTO_MLKEM768_PK_LEN];
    g_autofree char *b64 = NULL;
    g_autofree char *value = NULL;
    g_autofree uint8_t *raw = NULL;
    g_autofree char *path = NULL;
    Object *key, *key2, *sec;
    size_t raw_len;
    Error *err = NULL;
    int fd;

    new_key(sk, pk);
    new_key(sk2, pk2);
    key = host_key("hostkey", sk);
    key2 = host_key("otherkey", sk2);

    b64 = wrap_b64(pk, "vm-0001", "123456");

    /* Inline, base64. */
    sec = mlkem_secret("sec0", b64, "hostkey", "vm-0001", &error_abort);
    value = qcrypto_secret_lookup_as_utf8("sec0", &error_abort);
    g_assert_cmpstr(value, ==, "123456");
    object_unparent(sec);

    /* From a binary file. */
    raw = g_base64_decode(b64, &raw_len);
    fd = g_file_open_tmp("qemu-secret-mlkem-XXXXXX", &path, NULL);
    g_assert(fd >= 0);
    close(fd);
    g_assert(g_file_set_contents(path, (char *)raw, raw_len, NULL));
    sec = object_new_with_props(TYPE_QCRYPTO_SECRET_MLKEM,
                                object_get_objects_root(), "sec0",
                                &error_abort,
                                "file", path, "key-secret", "hostkey",
                                "context", "vm-0001", NULL);
    g_clear_pointer(&value, g_free);
    value = qcrypto_secret_lookup_as_utf8("sec0", &error_abort);
    g_assert_cmpstr(value, ==, "123456");
    object_unparent(sec);

    /* Wrong context, missing context, wrong key: refused. */
    g_assert_null(mlkem_secret("sec0", b64, "hostkey", "vm-0002", &err));
    error_free_or_abort(&err);
    g_assert_null(mlkem_secret("sec0", b64, "hostkey", NULL, &err));
    error_free_or_abort(&err);
    g_assert_null(mlkem_secret("sec0", b64, "otherkey", "vm-0001", &err));
    error_free_or_abort(&err);
    g_assert_null(mlkem_secret("sec0", b64, "nosuchkey", "vm-0001", &err));
    error_free_or_abort(&err);

    /* Changed ciphertext, changed header, truncated: refused. */
    raw[raw_len - 1] ^= 1;
    g_free(b64);
    b64 = g_base64_encode(raw, raw_len);
    g_assert_null(mlkem_secret("sec0", b64, "hostkey", "vm-0001", &err));
    error_free_or_abort(&err);
    raw[raw_len - 1] ^= 1;
    raw[10] = 0x01;                     /* AES-128-GCM is not accepted */
    g_free(b64);
    b64 = g_base64_encode(raw, raw_len);
    g_assert_null(mlkem_secret("sec0", b64, "hostkey", "vm-0001", &err));
    error_free_or_abort(&err);
    raw[10] = 0x02;
    g_free(b64);
    b64 = g_base64_encode(raw, QCRYPTO_SECRET_MLKEM_HEADER_LEN +
                          QCRYPTO_MLKEM768_ENC_LEN + 15);
    g_assert_null(mlkem_secret("sec0", b64, "hostkey", "vm-0001", &err));
    error_free_or_abort(&err);

    /* data and file together, or neither. */
    g_assert_null(object_new_with_props(TYPE_QCRYPTO_SECRET_MLKEM,
                                        object_get_objects_root(), "sec0",
                                        &err, "data", b64, "file", path,
                                        "key-secret", "hostkey", NULL));
    error_free_or_abort(&err);
    g_assert_null(object_new_with_props(TYPE_QCRYPTO_SECRET_MLKEM,
                                        object_get_objects_root(), "sec0",
                                        &err, "key-secret", "hostkey", NULL));
    error_free_or_abort(&err);

    unlink(path);
    object_unparent(key);
    object_unparent(key2);
}

#if (defined(_WIN32) || defined RUSAGE_THREAD) || defined(CONFIG_LINUX)
static int luks_hdr_read(QCryptoBlock *block, size_t offset, uint8_t *buf,
                      size_t buflen, void *opaque, Error **errp)
{
    Buffer *header = opaque;

    g_assert_cmpint(offset + buflen, <=, header->capacity);
    memcpy(buf, header->buffer + offset, buflen);
    return 0;
}

static int luks_hdr_init(QCryptoBlock *block, size_t headerlen, void *opaque,
                      Error **errp)
{
    Buffer *header = opaque;

    g_assert_cmpint(header->capacity, ==, 0);
    buffer_reserve(header, headerlen);
    return 0;
}

static int luks_hdr_write(QCryptoBlock *block, size_t offset,
                       const uint8_t *buf, size_t buflen, void *opaque,
                       Error **errp)
{
    Buffer *header = opaque;

    g_assert_cmpint(buflen + offset, <=, header->capacity);
    memcpy(header->buffer + offset, buf, buflen);
    header->offset = offset + buflen;
    return 0;
}

/*
 * A LUKS volume whose passphrase arrives wrapped: created and opened with
 * the secret_mlkem object; the unwrapped passphrase is the real one.
 */
static void test_secret_mlkem_luks(void)
{
    uint8_t sk[QCRYPTO_MLKEM768_SK_LEN], pk[QCRYPTO_MLKEM768_PK_LEN];
    QCryptoBlockCreateOptions create = {
        .format = QCRYPTO_BLOCK_FORMAT_LUKS,
        .u.luks = {
            .key_secret = (char *)"disk0",
            .has_iter_time = true,
            .iter_time = 10,
        },
    };
    QCryptoBlockOpenOptions open = {
        .format = QCRYPTO_BLOCK_FORMAT_LUKS,
        .u.luks = {
            .key_secret = (char *)"disk0",
        },
    };
    g_autofree char *b64 = NULL;
    QCryptoBlock *blk;
    Object *key, *sec;
    Buffer header;
    Error *err = NULL;

    new_key(sk, pk);
    key = host_key("hostkey", sk);
    b64 = wrap_b64(pk, "vm-0001", "luks passphrase");

    memset(&header, 0, sizeof(header));
    buffer_init(&header, "header");

    sec = mlkem_secret("disk0", b64, "hostkey", "vm-0001", &error_abort);
    blk = qcrypto_block_create(&create, NULL, luks_hdr_init, luks_hdr_write,
                               &header, 0, &error_abort);
    g_assert(blk);
    qcrypto_block_free(blk);
    blk = qcrypto_block_open(&open, NULL, luks_hdr_read, &header, 0,
                             &error_abort);
    g_assert(blk);
    qcrypto_block_free(blk);
    object_unparent(sec);

    /* The same passphrase as a plain secret opens it too... */
    sec = object_new_with_props(TYPE_QCRYPTO_SECRET,
                                object_get_objects_root(), "disk0",
                                &error_abort, "data", "luks passphrase",
                                NULL);
    blk = qcrypto_block_open(&open, NULL, luks_hdr_read, &header, 0,
                             &error_abort);
    g_assert(blk);
    qcrypto_block_free(blk);
    object_unparent(sec);

    /* ...and another one does not. */
    sec = object_new_with_props(TYPE_QCRYPTO_SECRET,
                                object_get_objects_root(), "disk0",
                                &error_abort, "data", "123456", NULL);
    blk = qcrypto_block_open(&open, NULL, luks_hdr_read, &header, 0, &err);
    g_assert_null(blk);
    error_free_or_abort(&err);
    object_unparent(sec);

    buffer_free(&header);
    object_unparent(key);
}
#endif

#endif /* CONFIG_SECRET_MLKEM */

int main(int argc, char **argv)
{
    module_call_init(MODULE_INIT_QOM);
    g_test_init(&argc, &argv, NULL);

    g_assert(qcrypto_init(NULL) == 0);

    g_test_add_func("/crypto/hpke/key-schedule-kat", test_key_schedule_kat);
#ifdef CONFIG_SECRET_MLKEM
    g_test_add_func("/crypto/hpke/mlkem768-kat", test_mlkem768_kat);
    g_test_add_func("/crypto/hpke/mlkem768-round-trip",
                    test_mlkem768_round_trip);
    g_test_add_func("/crypto/secret-mlkem/unwrap", test_secret_mlkem);
#if (defined(_WIN32) || defined RUSAGE_THREAD) || defined(CONFIG_LINUX)
    g_test_add_func("/crypto/secret-mlkem/luks", test_secret_mlkem_luks);
#endif
#else
    g_test_add_func("/crypto/hpke/mlkem768-unavailable",
                    test_mlkem_unavailable);
#endif

    return g_test_run();
}
