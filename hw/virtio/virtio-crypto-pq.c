/*
 * virtio-crypto: QuantaVirt post-quantum extension (experimental)
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Parses the post-quantum control and data requests of
 * include/hw/virtio/virtio-crypto-pq.h and hands them to the cryptodev
 * backend.  Off unless the device has x-quantavirt-pq=on, and invisible
 * to a driver that did not accept VIRTIO_CRYPTO_F_QV_PQ.
 *
 * Guest-controlled lengths are checked before anything is allocated
 * (against the backend's max_size, as for the standard services, and
 * against the guest's own buffers).  Request buffers are cleared before
 * they are freed, and on failure only the status byte goes back.
 */

#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "qemu/iov.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "hw/virtio/virtio.h"
#include "hw/virtio/virtio-crypto.h"
#include "hw/virtio/virtio-crypto-pq.h"

#define VIRTIO_CRYPTO_QV_SERVICES \
    ((1u << VIRTIO_CRYPTO_SERVICE_QV_KEM) | (1u << VIRTIO_CRYPTO_SERVICE_QV_SIG))

#define CRYPTODEV_QV_SERVICES \
    ((1u << QCRYPTODEV_BACKEND_SERVICE_TYPE___COM_DYBER_KEM) | \
     (1u << QCRYPTODEV_BACKEND_SERVICE_TYPE___COM_DYBER_SIG))

/* Longest session key accepted; the longest today is ML-DSA-65's 4032 */
#define VIRTIO_CRYPTO_QV_MAX_KEY_LEN 8192

static void virtio_crypto_pq_wipe_free(uint8_t *buf, size_t len)
{
    volatile uint8_t *p = buf;
    size_t i;

    if (!buf) {
        return;
    }
    for (i = 0; i < len; i++) {
        p[i] = 0;
    }
    g_free(buf);
}

bool virtio_crypto_pq_negotiated(VirtIOCrypto *vcrypto)
{
    return vcrypto->qv_pq &&
           virtio_vdev_has_feature(VIRTIO_DEVICE(vcrypto),
                                   VIRTIO_CRYPTO_F_QV_PQ);
}

bool virtio_crypto_pq_realize(VirtIOCrypto *vcrypto, Error **errp)
{
    if (!vcrypto->qv_pq) {
        return true;
    }
    if (!(vcrypto->cryptodev->conf.crypto_services & CRYPTODEV_QV_SERVICES)) {
        error_setg(errp, "x-quantavirt-pq=on needs a cryptodev backend with "
                   "the post-quantum services (cryptodev-backend-builtin-pq)");
        return false;
    }
    vcrypto->config_size = MAX(vcrypto->config_size,
                               sizeof(struct virtio_crypto_config) +
                               sizeof(struct virtio_crypto_qv_pq_config));
    return true;
}

uint64_t virtio_crypto_pq_get_features(VirtIOCrypto *vcrypto,
                                       uint64_t features)
{
    if (vcrypto->qv_pq) {
        virtio_add_feature(&features, VIRTIO_CRYPTO_F_QV_PQ);
    }
    return features;
}

uint32_t virtio_crypto_pq_init_services(uint32_t qservices)
{
    uint32_t vservices = 0;

    if (qservices & (1u << QCRYPTODEV_BACKEND_SERVICE_TYPE___COM_DYBER_KEM)) {
        vservices |= 1u << VIRTIO_CRYPTO_SERVICE_QV_KEM;
    }
    if (qservices & (1u << QCRYPTODEV_BACKEND_SERVICE_TYPE___COM_DYBER_SIG)) {
        vservices |= 1u << VIRTIO_CRYPTO_SERVICE_QV_SIG;
    }
    return vservices;
}

uint32_t virtio_crypto_pq_visible_services(VirtIOCrypto *vcrypto,
                                           uint32_t services)
{
    if (!virtio_crypto_pq_negotiated(vcrypto)) {
        services &= ~VIRTIO_CRYPTO_QV_SERVICES;
    }
    return services;
}

void virtio_crypto_pq_get_config(VirtIOCrypto *vcrypto, uint8_t *config)
{
    struct virtio_crypto_qv_pq_config cfg = {};
    size_t off = sizeof(struct virtio_crypto_config);

    if (vcrypto->config_size < off + sizeof(cfg)) {
        return;
    }
    if (virtio_crypto_pq_negotiated(vcrypto)) {
        stl_le_p(&cfg.kem_algo, vcrypto->cryptodev->conf.qv_kem_algo);
        stl_le_p(&cfg.sig_algo, vcrypto->cryptodev->conf.qv_sig_algo);
    }
    memcpy(config + off, &cfg, sizeof(cfg));
}

int virtio_crypto_pq_create_session(VirtIOCrypto *vcrypto,
                                    const struct virtio_crypto_op_ctrl_req *ctrl,
                                    uint32_t opcode,
                                    struct iovec *iov, unsigned int out_num,
                                    CryptoDevBackendSessionInfo *info)
{
    VirtIODevice *vdev = VIRTIO_DEVICE(vcrypto);
    CryptoDevBackendPQSessionInfo *pq = &info->u.pq_sess_info;
    struct virtio_crypto_qv_pq_create_session_req req;
    uint32_t keylen;

    QEMU_BUILD_BUG_ON(sizeof(req) != sizeof(ctrl->u));

    info->op_code = opcode;
    if (!virtio_crypto_pq_negotiated(vcrypto)) {
        return -VIRTIO_CRYPTO_NOTSUPP;
    }

    memcpy(&req, &ctrl->u, sizeof(req));
    pq->algo = ldl_le_p(&req.para.algo);
    pq->keytype = ldl_le_p(&req.para.keytype);
    keylen = ldl_le_p(&req.para.keylen);

    if (keylen > VIRTIO_CRYPTO_QV_MAX_KEY_LEN) {
        error_report("virtio-crypto post-quantum session key is too long: %u",
                     keylen);
        return -VIRTIO_CRYPTO_ERR;
    }
    if (keylen) {
        pq->key = g_malloc(keylen);
        pq->keylen = keylen;
        if (iov_to_buf(iov, out_num, 0, pq->key, keylen) != keylen) {
            virtio_error(vdev, "virtio-crypto post-quantum session key "
                         "incorrect");
            return -EFAULT;
        }
    }
    return 0;
}

void virtio_crypto_pq_free_session_info(CryptoDevBackendSessionInfo *info)
{
    CryptoDevBackendPQSessionInfo *pq = &info->u.pq_sess_info;

    virtio_crypto_pq_wipe_free(pq->key, pq->keylen);
    pq->key = NULL;
    pq->keylen = 0;
}

int virtio_crypto_pq_handle_data_req(VirtIOCryptoReq *request,
                                     const struct virtio_crypto_op_data_req *req,
                                     struct iovec *iov, unsigned int out_num)
{
    VirtIOCrypto *vcrypto = request->vcrypto;
    VirtIODevice *vdev = VIRTIO_DEVICE(vcrypto);
    struct virtio_crypto_qv_pq_data_req pqreq;
    CryptoDevBackendPQOpInfo *op;
    uint64_t total;

    QEMU_BUILD_BUG_ON(sizeof(pqreq) != sizeof(req->u));

    if (!virtio_crypto_pq_negotiated(vcrypto)) {
        return -VIRTIO_CRYPTO_NOTSUPP;
    }

    memcpy(&pqreq, &req->u, sizeof(pqreq));
    op = g_new0(CryptoDevBackendPQOpInfo, 1);
    /* From here on virtio_crypto_free_request() frees it on every path */
    request->op_info.u.pq_op_info = op;
    op->src_len = ldl_le_p(&pqreq.para.src_data_len);
    op->aux_len = ldl_le_p(&pqreq.para.aux_data_len);
    op->dst_len = ldl_le_p(&pqreq.para.dst_data_len);
    op->ctx_len = ldl_le_p(&pqreq.para.ctx_len);
    op->flags = ldl_le_p(&pqreq.para.flags);

    total = (uint64_t)op->src_len + op->aux_len + op->dst_len;
    if (total > vcrypto->conf.max_size) {
        virtio_error(vdev, "virtio-crypto post-quantum request is too large");
        goto fault;
    }
    if (iov_size(request->in_iov, request->in_num) < op->dst_len) {
        virtio_error(vdev, "virtio-crypto post-quantum dst buffer is "
                     "shorter than dst_data_len");
        goto fault;
    }
    if (iov_size(iov, out_num) < (uint64_t)op->src_len + op->aux_len) {
        virtio_error(vdev, "virtio-crypto post-quantum src/aux buffers are "
                     "shorter than src_data_len + aux_data_len");
        goto fault;
    }

    if (op->src_len) {
        op->src = g_malloc(op->src_len);
        if (iov_to_buf(iov, out_num, 0, op->src, op->src_len) !=
            op->src_len) {
            virtio_error(vdev, "virtio-crypto post-quantum src data "
                         "incorrect");
            goto fault;
        }
        iov_discard_front(&iov, &out_num, op->src_len);
    }
    if (op->aux_len) {
        op->aux = g_malloc(op->aux_len);
        if (iov_to_buf(iov, out_num, 0, op->aux, op->aux_len) !=
            op->aux_len) {
            virtio_error(vdev, "virtio-crypto post-quantum aux data "
                         "incorrect");
            goto fault;
        }
        iov_discard_front(&iov, &out_num, op->aux_len);
    }
    if (op->dst_len) {
        op->dst = g_malloc0(op->dst_len);
        op->dst_size = op->dst_len;
    }
    return 0;

fault:
    /* virtio_crypto_free_request() wipes and frees what was copied */
    return -EFAULT;
}

uint8_t virtio_crypto_pq_complete(VirtIOCryptoReq *req, uint8_t status)
{
    CryptoDevBackendPQOpInfo *op = req->op_info.u.pq_op_info;
    VirtIODevice *vdev = VIRTIO_DEVICE(req->vcrypto);

    /* The status byte only, unless there is output to return */
    req->in_len = sizeof(struct virtio_crypto_inhdr);
    if (status != VIRTIO_CRYPTO_OK || !op || !op->dst || !op->dst_len) {
        return status;
    }
    if (op->dst_len > op->dst_size) {
        error_report("virtio-crypto: backend output (%u bytes) overflows "
                     "the %u byte buffer", op->dst_len, op->dst_size);
        return VIRTIO_CRYPTO_ERR;
    }
    if (iov_from_buf(req->in_iov, req->in_num, 0, op->dst, op->dst_len) !=
        op->dst_len) {
        virtio_error(vdev, "virtio-crypto post-quantum dst data incorrect");
        return VIRTIO_CRYPTO_ERR;
    }
    req->in_len += op->dst_len;
    return status;
}

void virtio_crypto_pq_free_op(CryptoDevBackendPQOpInfo *op)
{
    if (!op) {
        return;
    }
    virtio_crypto_pq_wipe_free(op->src, op->src_len);
    virtio_crypto_pq_wipe_free(op->aux, op->aux_len);
    virtio_crypto_pq_wipe_free(op->dst, op->dst_size);
    g_free(op);
}
