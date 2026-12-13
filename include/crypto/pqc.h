/*
 * QEMU Crypto post-quantum KEM and signature primitives
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) through
 * leancrypto.  Nothing here implements the algorithms; this only maps
 * QEMU's buffers onto the library.  Available when QEMU is built with
 * leancrypto (CONFIG_QCRYPTO_PQ).
 */

#ifndef QCRYPTO_PQC_H
#define QCRYPTO_PQC_H

typedef enum QCryptoPQAlg {
    QCRYPTO_PQ_ALG_ML_KEM_768,
    QCRYPTO_PQ_ALG_ML_KEM_1024,
    QCRYPTO_PQ_ALG_ML_DSA_65,
    QCRYPTO_PQ_ALG_SLH_DSA_SHAKE_128S,
    QCRYPTO_PQ_ALG__MAX,
} QCryptoPQAlg;

typedef struct QCryptoPQAlgInfo {
    const char *name;           /* FIPS name, e.g. "ML-KEM-768" */
    bool is_kem;
    size_t pk_len;
    size_t sk_len;
    size_t ct_len;              /* KEM only */
    size_t ss_len;              /* KEM only */
    size_t sig_len;             /* signatures only */
    size_t seed_len;            /* key generation seed */
} QCryptoPQAlgInfo;

/**
 * qcrypto_pq_alg_info:
 * @alg: the algorithm
 *
 * Returns: the sizes of @alg's keys, ciphertexts and signatures, which
 * are the FIPS encodings.  Never NULL for a valid @alg.
 */
const QCryptoPQAlgInfo *qcrypto_pq_alg_info(QCryptoPQAlg alg);

/**
 * qcrypto_pq_alg_supported:
 * @alg: the algorithm
 *
 * Returns: true if the library QEMU is linked with provides @alg, with
 * the sizes qcrypto_pq_alg_info() reports.
 */
bool qcrypto_pq_alg_supported(QCryptoPQAlg alg);

/**
 * qcrypto_pq_keygen:
 * @alg: the algorithm
 * @seed: key generation seed of info->seed_len bytes, or NULL to draw one
 *        from the library's seeded DRBG
 * @seed_len: length of @seed
 * @pk: output, info->pk_len bytes
 * @sk: output, info->sk_len bytes
 * @errp: error object
 *
 * The seed is FIPS 203's d || z for ML-KEM, FIPS 204's xi for ML-DSA and
 * FIPS 205's SK.seed || SK.prf || PK.seed for SLH-DSA.
 *
 * Returns: 0 on success, -1 on error
 */
int qcrypto_pq_keygen(QCryptoPQAlg alg, const uint8_t *seed, size_t seed_len,
                      uint8_t *pk, uint8_t *sk, Error **errp);

/**
 * qcrypto_pq_kem_encaps:
 * @alg: a KEM algorithm
 * @pk: encapsulation key, info->pk_len bytes
 * @ct: output ciphertext, info->ct_len bytes
 * @ss: output shared secret, info->ss_len bytes
 * @errp: error object
 *
 * The encapsulation randomness comes from the library's seeded DRBG.
 * An encapsulation key that fails the FIPS 203 modulus check is refused.
 *
 * Returns: 0 on success, -1 on error
 */
int qcrypto_pq_kem_encaps(QCryptoPQAlg alg, const uint8_t *pk,
                          uint8_t *ct, uint8_t *ss, Error **errp);

/**
 * qcrypto_pq_kem_decaps:
 * @alg: a KEM algorithm
 * @sk: decapsulation key, info->sk_len bytes
 * @ct: ciphertext, info->ct_len bytes
 * @ss: output shared secret, info->ss_len bytes
 * @errp: error object
 *
 * A decapsulation key that fails the FIPS 203 hash check is refused.  An
 * invalid ciphertext is not an error: as FIPS 203 requires, @ss is then
 * the implicit-rejection value.
 *
 * Returns: 0 on success, -1 on error
 */
int qcrypto_pq_kem_decaps(QCryptoPQAlg alg, const uint8_t *sk,
                          const uint8_t *ct, uint8_t *ss, Error **errp);

/**
 * qcrypto_pq_sign:
 * @alg: a signature algorithm
 * @sk: private key, info->sk_len bytes
 * @ctx: context string (may be NULL if @ctx_len is 0)
 * @ctx_len: length of @ctx, at most 255
 * @msg: message (may be NULL if @msg_len is 0)
 * @msg_len: length of @msg
 * @deterministic: true for the deterministic variant, false for hedged
 *                 signing with randomness from the library's seeded DRBG
 * @sig: output, info->sig_len bytes
 * @errp: error object
 *
 * Pure ML-DSA.Sign (FIPS 204 algorithm 2) or SLH-DSA.Sign (FIPS 205
 * algorithm 22) with context @ctx.
 *
 * Returns: 0 on success, -1 on error
 */
int qcrypto_pq_sign(QCryptoPQAlg alg, const uint8_t *sk,
                    const uint8_t *ctx, size_t ctx_len,
                    const uint8_t *msg, size_t msg_len,
                    bool deterministic, uint8_t *sig, Error **errp);

/**
 * qcrypto_pq_verify:
 * @alg: a signature algorithm
 * @pk: public key, info->pk_len bytes
 * @ctx: context string (may be NULL if @ctx_len is 0)
 * @ctx_len: length of @ctx, at most 255
 * @msg: message (may be NULL if @msg_len is 0)
 * @msg_len: length of @msg
 * @sig: signature
 * @sig_len: length of @sig; anything but info->sig_len is invalid
 * @errp: error object
 *
 * Returns: 0 if the signature is valid, -1 if not or on error
 */
int qcrypto_pq_verify(QCryptoPQAlg alg, const uint8_t *pk,
                      const uint8_t *ctx, size_t ctx_len,
                      const uint8_t *msg, size_t msg_len,
                      const uint8_t *sig, size_t sig_len, Error **errp);

/**
 * qcrypto_pq_memzero:
 * @buf: buffer
 * @len: its length
 *
 * Clear key material in a way the compiler does not remove.
 */
void qcrypto_pq_memzero(void *buf, size_t len);

#endif /* QCRYPTO_PQC_H */
