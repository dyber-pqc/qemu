/*
 * QEMU crypto secret support: secrets wrapped to an ML-KEM-768 key
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef QCRYPTO_SECRET_MLKEM_H
#define QCRYPTO_SECRET_MLKEM_H

#include "qom/object.h"
#include "crypto/secret_common.h"

#define TYPE_QCRYPTO_SECRET_MLKEM "secret_mlkem"
OBJECT_DECLARE_SIMPLE_TYPE(QCryptoSecretMLKEM, QCRYPTO_SECRET_MLKEM)

/*
 * Wrapped secret, version 1 (all integers big-endian):
 *
 *   magic    4 bytes   "QVSM"
 *   version  1 byte    1
 *   kem_id   2 bytes   0x0041 ML-KEM-768
 *   kdf_id   2 bytes   0x0001 HKDF-SHA256
 *   aead_id  2 bytes   0x0002 AES-256-GCM
 *   enc      1088 bytes  HPKE encapsulation (ML-KEM-768 ciphertext)
 *   ct       rest        HPKE ciphertext of the secret, with 16-byte tag
 *
 * The secret is sealed with single-shot HPKE base mode (RFC 9180) to the
 * host's ML-KEM-768 public key, with
 *
 *   info = "QuantaVirt secret_mlkem v1" || 0x00 || context
 *   aad  = the 11-byte header
 *
 * where context is the object's "context" property (empty if unset), so
 * a secret wrapped for one VM does not open for another.
 */
#define QCRYPTO_SECRET_MLKEM_MAGIC        "QVSM"
#define QCRYPTO_SECRET_MLKEM_VERSION      1
#define QCRYPTO_SECRET_MLKEM_HEADER_LEN   11
#define QCRYPTO_SECRET_MLKEM_INFO         "QuantaVirt secret_mlkem v1"

struct QCryptoSecretMLKEM {
    QCryptoSecretCommon parent;
    char *data;
    char *file;
    char *key_secret;
    char *context;
};

/**
 * qcrypto_secret_mlkem_wrap:
 * @pk: the host's ML-KEM-768 public key
 * @pk_len: length of @pk
 * @context: the context to bind the secret to, or NULL
 * @secret: the secret to wrap
 * @secret_len: length of @secret
 * @blob: filled with the newly allocated wrapped secret
 * @blob_len: filled with the length of @blob
 * @errp: pointer to a NULL-initialized error object
 *
 * Produce the wrapped form that a secret_mlkem object opens with the
 * matching private key and the same context.
 *
 * Returns: 0 on success, -1 on error
 */
int qcrypto_secret_mlkem_wrap(const uint8_t *pk, size_t pk_len,
                              const char *context,
                              const uint8_t *secret, size_t secret_len,
                              uint8_t **blob, size_t *blob_len,
                              Error **errp);

#endif /* QCRYPTO_SECRET_MLKEM_H */
