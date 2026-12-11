/*
 * QEMU Crypto HPKE (RFC 9180) with ML-KEM-768
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef QCRYPTO_HPKE_H
#define QCRYPTO_HPKE_H

/*
 * Single-shot HPKE in base mode (RFC 9180, section 6.1): one message per
 * encapsulation, so the nonce is the base nonce.  The KEM is ML-KEM-768
 * as specified for HPKE by draft-ietf-hpke-pq (KEM id 0x0041, private
 * keys in the 64-byte seed format d || z), the KDF is HKDF-SHA256, and
 * the AEAD is AES-128-GCM or AES-256-GCM.
 *
 * The key schedule and AEAD come from GnuTLS and are always available
 * when QEMU is built with GnuTLS; ML-KEM needs leancrypto
 * (qcrypto_hpke_mlkem768_supported()).
 */

#define QCRYPTO_HPKE_KEM_ML_KEM_768    0x0041
#define QCRYPTO_HPKE_KDF_HKDF_SHA256   0x0001
#define QCRYPTO_HPKE_AEAD_AES_128_GCM  0x0001
#define QCRYPTO_HPKE_AEAD_AES_256_GCM  0x0002

#define QCRYPTO_HPKE_MAX_KEY_LEN       32
#define QCRYPTO_HPKE_NONCE_LEN         12
#define QCRYPTO_HPKE_TAG_LEN           16

#define QCRYPTO_MLKEM768_SK_LEN        64     /* seed d || z */
#define QCRYPTO_MLKEM768_PK_LEN        1184
#define QCRYPTO_MLKEM768_ENC_LEN       1088
#define QCRYPTO_MLKEM768_SS_LEN        32

/**
 * qcrypto_hpke_aead_key_len:
 * @aead_id: HPKE AEAD identifier
 *
 * Returns: the key length of @aead_id, or 0 if it is not supported
 */
size_t qcrypto_hpke_aead_key_len(uint16_t aead_id);

/**
 * qcrypto_hpke_key_schedule:
 * @kem_id: HPKE KEM identifier (part of the suite id)
 * @aead_id: HPKE AEAD identifier
 * @shared_secret: the KEM shared secret
 * @shared_secret_len: length of @shared_secret
 * @info: application info bound into the key schedule
 * @info_len: length of @info
 * @key: buffer for the AEAD key, qcrypto_hpke_aead_key_len() bytes
 * @base_nonce: buffer for the QCRYPTO_HPKE_NONCE_LEN byte base nonce
 * @errp: pointer to a NULL-initialized error object
 *
 * The base-mode key schedule of RFC 9180 section 5.1 with HKDF-SHA256.
 *
 * Returns: 0 on success, -1 on error
 */
int qcrypto_hpke_key_schedule(uint16_t kem_id, uint16_t aead_id,
                              const uint8_t *shared_secret,
                              size_t shared_secret_len,
                              const uint8_t *info, size_t info_len,
                              uint8_t *key, uint8_t *base_nonce,
                              Error **errp);

/**
 * qcrypto_hpke_aead_seal:
 * @aead_id: HPKE AEAD identifier
 * @key: the AEAD key
 * @nonce: the QCRYPTO_HPKE_NONCE_LEN byte nonce
 * @aad: additional authenticated data
 * @aad_len: length of @aad
 * @pt: plaintext
 * @pt_len: length of @pt
 * @ct: filled with the newly allocated ciphertext and tag
 * @ct_len: filled with the length of @ct
 * @errp: pointer to a NULL-initialized error object
 *
 * Returns: 0 on success, -1 on error
 */
int qcrypto_hpke_aead_seal(uint16_t aead_id, const uint8_t *key,
                           const uint8_t *nonce,
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *pt, size_t pt_len,
                           uint8_t **ct, size_t *ct_len,
                           Error **errp);

/**
 * qcrypto_hpke_aead_open:
 *
 * The inverse of qcrypto_hpke_aead_seal().  Fails if the tag does not
 * verify.
 *
 * Returns: 0 on success, -1 on error
 */
int qcrypto_hpke_aead_open(uint16_t aead_id, const uint8_t *key,
                           const uint8_t *nonce,
                           const uint8_t *aad, size_t aad_len,
                           const uint8_t *ct, size_t ct_len,
                           uint8_t **pt, size_t *pt_len,
                           Error **errp);

/**
 * qcrypto_hpke_mlkem768_supported:
 *
 * Returns: true if QEMU was built with ML-KEM support (leancrypto)
 */
bool qcrypto_hpke_mlkem768_supported(void);

/**
 * qcrypto_hpke_mlkem768_public_key:
 * @sk: the QCRYPTO_MLKEM768_SK_LEN byte private key (seed d || z)
 * @sk_len: length of @sk
 * @pk: buffer for the QCRYPTO_MLKEM768_PK_LEN byte public key
 * @errp: pointer to a NULL-initialized error object
 *
 * Returns: 0 on success, -1 on error
 */
int qcrypto_hpke_mlkem768_public_key(const uint8_t *sk, size_t sk_len,
                                     uint8_t *pk, Error **errp);

/**
 * qcrypto_hpke_mlkem768_decap:
 * @sk: the private key (seed d || z)
 * @sk_len: length of @sk
 * @enc: the QCRYPTO_MLKEM768_ENC_LEN byte encapsulation
 * @enc_len: length of @enc
 * @shared_secret: buffer for the QCRYPTO_MLKEM768_SS_LEN byte secret
 * @errp: pointer to a NULL-initialized error object
 *
 * ML-KEM decapsulation never reports a wrong key: it returns a
 * pseudorandom secret instead (implicit rejection), which makes the
 * following AEAD open fail.
 *
 * Returns: 0 on success, -1 on error
 */
int qcrypto_hpke_mlkem768_decap(const uint8_t *sk, size_t sk_len,
                                const uint8_t *enc, size_t enc_len,
                                uint8_t *shared_secret, Error **errp);

/**
 * qcrypto_hpke_mlkem768_seal:
 * @aead_id: HPKE AEAD identifier
 * @pk: the recipient's QCRYPTO_MLKEM768_PK_LEN byte public key
 * @pk_len: length of @pk
 * @info: application info bound into the key schedule
 * @info_len: length of @info
 * @aad: additional authenticated data
 * @aad_len: length of @aad
 * @pt: plaintext
 * @pt_len: length of @pt
 * @enc: buffer for the QCRYPTO_MLKEM768_ENC_LEN byte encapsulation
 * @ct: filled with the newly allocated ciphertext and tag
 * @ct_len: filled with the length of @ct
 * @errp: pointer to a NULL-initialized error object
 *
 * Returns: 0 on success, -1 on error
 */
int qcrypto_hpke_mlkem768_seal(uint16_t aead_id,
                               const uint8_t *pk, size_t pk_len,
                               const uint8_t *info, size_t info_len,
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *pt, size_t pt_len,
                               uint8_t *enc,
                               uint8_t **ct, size_t *ct_len,
                               Error **errp);

/**
 * qcrypto_hpke_mlkem768_open:
 *
 * The inverse of qcrypto_hpke_mlkem768_seal(), with the recipient's
 * private key (seed d || z).
 *
 * Returns: 0 on success, -1 on error
 */
int qcrypto_hpke_mlkem768_open(uint16_t aead_id,
                               const uint8_t *sk, size_t sk_len,
                               const uint8_t *enc, size_t enc_len,
                               const uint8_t *info, size_t info_len,
                               const uint8_t *aad, size_t aad_len,
                               const uint8_t *ct, size_t ct_len,
                               uint8_t **pt, size_t *pt_len,
                               Error **errp);

#endif /* QCRYPTO_HPKE_H */
