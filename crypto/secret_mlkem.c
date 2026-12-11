/*
 * QEMU crypto secret support: secrets wrapped to an ML-KEM-768 key
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qemu/base64.h"
#include "qom/object_interfaces.h"
#include "crypto/hpke.h"
#include "crypto/secret_mlkem.h"

#include <gnutls/gnutls.h>

#define MLKEM_AEAD QCRYPTO_HPKE_AEAD_AES_256_GCM

static void secret_mlkem_header(uint8_t *hdr)
{
    memcpy(hdr, QCRYPTO_SECRET_MLKEM_MAGIC, 4);
    hdr[4] = QCRYPTO_SECRET_MLKEM_VERSION;
    hdr[5] = QCRYPTO_HPKE_KEM_ML_KEM_768 >> 8;
    hdr[6] = QCRYPTO_HPKE_KEM_ML_KEM_768 & 0xff;
    hdr[7] = QCRYPTO_HPKE_KDF_HKDF_SHA256 >> 8;
    hdr[8] = QCRYPTO_HPKE_KDF_HKDF_SHA256 & 0xff;
    hdr[9] = MLKEM_AEAD >> 8;
    hdr[10] = MLKEM_AEAD & 0xff;
}

/* info = "QuantaVirt secret_mlkem v1" || 0x00 || context */
static GByteArray *secret_mlkem_info(const char *context)
{
    GByteArray *info = g_byte_array_new();
    const uint8_t sep = 0;

    g_byte_array_append(info, (const guint8 *)QCRYPTO_SECRET_MLKEM_INFO,
                        strlen(QCRYPTO_SECRET_MLKEM_INFO));
    g_byte_array_append(info, &sep, 1);
    if (context) {
        g_byte_array_append(info, (const guint8 *)context, strlen(context));
    }
    return info;
}

int qcrypto_secret_mlkem_wrap(const uint8_t *pk, size_t pk_len,
                              const char *context,
                              const uint8_t *secret, size_t secret_len,
                              uint8_t **blob, size_t *blob_len,
                              Error **errp)
{
    g_autoptr(GByteArray) info = secret_mlkem_info(context);
    uint8_t hdr[QCRYPTO_SECRET_MLKEM_HEADER_LEN];
    uint8_t enc[QCRYPTO_MLKEM768_ENC_LEN];
    g_autofree uint8_t *ct = NULL;
    size_t ct_len;
    uint8_t *out;

    secret_mlkem_header(hdr);
    if (qcrypto_hpke_mlkem768_seal(MLKEM_AEAD, pk, pk_len,
                                   info->data, info->len,
                                   hdr, sizeof(hdr),
                                   secret, secret_len,
                                   enc, &ct, &ct_len, errp) < 0) {
        return -1;
    }

    *blob_len = sizeof(hdr) + sizeof(enc) + ct_len;
    out = g_malloc(*blob_len);
    memcpy(out, hdr, sizeof(hdr));
    memcpy(out + sizeof(hdr), enc, sizeof(enc));
    memcpy(out + sizeof(hdr) + sizeof(enc), ct, ct_len);
    *blob = out;
    return 0;
}

static void
qcrypto_secret_mlkem_load_data(QCryptoSecretCommon *sec_common,
                               uint8_t **output,
                               size_t *outputlen,
                               Error **errp)
{
    QCryptoSecretMLKEM *secret = QCRYPTO_SECRET_MLKEM(sec_common);
    const char *id = object_get_canonical_path_component(OBJECT(secret));
    uint8_t hdr[QCRYPTO_SECRET_MLKEM_HEADER_LEN];
    g_autoptr(GByteArray) info = NULL;
    g_autofree uint8_t *blob = NULL;
    size_t blob_len = 0;
    uint8_t *sk = NULL;
    size_t sk_len = 0;
    Error *local_err = NULL;

    *output = NULL;
    *outputlen = 0;

    if (!secret->key_secret) {
        error_setg(errp, "'key-secret' must be provided");
        return;
    }
    if (secret->file && secret->data) {
        error_setg(errp, "'file' and 'data' are mutually exclusive");
        return;
    }
    if (secret->file) {
        GError *gerr = NULL;
        gchar *contents;
        gsize len;

        if (!g_file_get_contents(secret->file, &contents, &len, &gerr)) {
            error_setg(errp, "Unable to read %s: %s",
                       secret->file, gerr->message);
            g_error_free(gerr);
            return;
        }
        blob = (uint8_t *)contents;
        blob_len = len;
    } else if (secret->data) {
        blob = qbase64_decode(secret->data, -1, &blob_len, errp);
        if (!blob) {
            return;
        }
    } else {
        error_setg(errp, "Either 'file' or 'data' must be provided");
        return;
    }

    secret_mlkem_header(hdr);
    if (blob_len < sizeof(hdr) + QCRYPTO_MLKEM768_ENC_LEN +
        QCRYPTO_HPKE_TAG_LEN) {
        error_setg(errp, "Wrapped secret '%s' is too short", id);
        return;
    }
    if (memcmp(blob, QCRYPTO_SECRET_MLKEM_MAGIC, 4) != 0) {
        error_setg(errp, "'%s' is not a QuantaVirt wrapped secret", id);
        return;
    }
    if (memcmp(blob, hdr, sizeof(hdr)) != 0) {
        error_setg(errp, "Wrapped secret '%s' uses an unsupported version "
                   "or algorithm (only version 1, ML-KEM-768, HKDF-SHA256, "
                   "AES-256-GCM)", id);
        return;
    }

    if (qcrypto_secret_lookup(secret->key_secret, &sk, &sk_len, errp) < 0) {
        return;
    }

    info = secret_mlkem_info(secret->context);
    if (qcrypto_hpke_mlkem768_open(MLKEM_AEAD, sk, sk_len,
                                   blob + sizeof(hdr),
                                   QCRYPTO_MLKEM768_ENC_LEN,
                                   info->data, info->len,
                                   hdr, sizeof(hdr),
                                   blob + sizeof(hdr) +
                                   QCRYPTO_MLKEM768_ENC_LEN,
                                   blob_len - sizeof(hdr) -
                                   QCRYPTO_MLKEM768_ENC_LEN,
                                   output, outputlen, &local_err) < 0) {
        error_propagate_prepend(errp, local_err,
                                "Unable to unwrap secret '%s' with key '%s'"
                                " (wrong key or context?): ",
                                id, secret->key_secret);
    }
    gnutls_memset(sk, 0, sk_len);    /* cannot be optimized away */
    g_free(sk);
}


static void
qcrypto_secret_mlkem_prop_set_data(Object *obj, const char *value,
                                   Error **errp)
{
    QCryptoSecretMLKEM *secret = QCRYPTO_SECRET_MLKEM(obj);

    g_free(secret->data);
    secret->data = g_strdup(value);
}

static char *
qcrypto_secret_mlkem_prop_get_data(Object *obj, Error **errp)
{
    return g_strdup(QCRYPTO_SECRET_MLKEM(obj)->data);
}

static void
qcrypto_secret_mlkem_prop_set_file(Object *obj, const char *value,
                                   Error **errp)
{
    QCryptoSecretMLKEM *secret = QCRYPTO_SECRET_MLKEM(obj);

    g_free(secret->file);
    secret->file = g_strdup(value);
}

static char *
qcrypto_secret_mlkem_prop_get_file(Object *obj, Error **errp)
{
    return g_strdup(QCRYPTO_SECRET_MLKEM(obj)->file);
}

static void
qcrypto_secret_mlkem_prop_set_key_secret(Object *obj, const char *value,
                                         Error **errp)
{
    QCryptoSecretMLKEM *secret = QCRYPTO_SECRET_MLKEM(obj);

    g_free(secret->key_secret);
    secret->key_secret = g_strdup(value);
}

static char *
qcrypto_secret_mlkem_prop_get_key_secret(Object *obj, Error **errp)
{
    return g_strdup(QCRYPTO_SECRET_MLKEM(obj)->key_secret);
}

static void
qcrypto_secret_mlkem_prop_set_context(Object *obj, const char *value,
                                      Error **errp)
{
    QCryptoSecretMLKEM *secret = QCRYPTO_SECRET_MLKEM(obj);

    g_free(secret->context);
    secret->context = g_strdup(value);
}

static char *
qcrypto_secret_mlkem_prop_get_context(Object *obj, Error **errp)
{
    return g_strdup(QCRYPTO_SECRET_MLKEM(obj)->context);
}


static void
qcrypto_secret_mlkem_finalize(Object *obj)
{
    QCryptoSecretMLKEM *secret = QCRYPTO_SECRET_MLKEM(obj);

    g_free(secret->data);
    g_free(secret->file);
    g_free(secret->key_secret);
    g_free(secret->context);
}

static void
qcrypto_secret_mlkem_class_init(ObjectClass *oc, const void *data)
{
    QCryptoSecretCommonClass *sic = QCRYPTO_SECRET_COMMON_CLASS(oc);

    sic->load_data = qcrypto_secret_mlkem_load_data;

    object_class_property_add_str(oc, "data",
                                  qcrypto_secret_mlkem_prop_get_data,
                                  qcrypto_secret_mlkem_prop_set_data);
    object_class_property_set_description(oc, "data",
        "the wrapped secret, base64 encoded");
    object_class_property_add_str(oc, "file",
                                  qcrypto_secret_mlkem_prop_get_file,
                                  qcrypto_secret_mlkem_prop_set_file);
    object_class_property_set_description(oc, "file",
        "file holding the wrapped secret (binary)");
    object_class_property_add_str(oc, "key-secret",
                                  qcrypto_secret_mlkem_prop_get_key_secret,
                                  qcrypto_secret_mlkem_prop_set_key_secret);
    object_class_property_set_description(oc, "key-secret",
        "ID of the secret holding the 64-byte ML-KEM-768 private key");
    object_class_property_add_str(oc, "context",
                                  qcrypto_secret_mlkem_prop_get_context,
                                  qcrypto_secret_mlkem_prop_set_context);
    object_class_property_set_description(oc, "context",
        "context the secret was wrapped for, e.g. the VM's UUID");
}


static const TypeInfo qcrypto_secret_mlkem_info = {
    .parent = TYPE_QCRYPTO_SECRET_COMMON,
    .name = TYPE_QCRYPTO_SECRET_MLKEM,
    .instance_size = sizeof(QCryptoSecretMLKEM),
    .instance_finalize = qcrypto_secret_mlkem_finalize,
    .class_init = qcrypto_secret_mlkem_class_init,
};


static void
qcrypto_secret_mlkem_register_types(void)
{
    type_register_static(&qcrypto_secret_mlkem_info);
}


type_init(qcrypto_secret_mlkem_register_types);
