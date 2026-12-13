/*
 * cryptodev-backend-builtin-pq: the builtin cryptodev backend plus the
 * QuantaVirt post-quantum KEM and signature services (experimental)
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 *   -object cryptodev-backend-builtin-pq,id=cryptodev0
 *   -device virtio-crypto-pci,cryptodev=cryptodev0,x-quantavirt-pq=on
 *
 * Everything cryptodev-backend-builtin does (AES, RSA) still works; the
 * post-quantum sessions (ML-KEM-768/1024, ML-DSA-65, SLH-DSA-SHAKE-128s,
 * through leancrypto) live in their own table with tagged session ids.
 * See include/hw/virtio/virtio-crypto-pq.h for the guest interface.
 */

#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "qom/object.h"
#include "system/cryptodev.h"
#include "system/cryptodev-builtin.h"
#include "system/cryptodev-pq.h"
#include "hw/virtio/virtio-crypto-pq.h"

#define TYPE_CRYPTODEV_BACKEND_BUILTIN_PQ "cryptodev-backend-builtin-pq"

OBJECT_DECLARE_SIMPLE_TYPE(CryptoDevBackendBuiltinPQ,
                           CRYPTODEV_BACKEND_BUILTIN_PQ)

struct CryptoDevBackendBuiltinPQ {
    CryptoDevBackendBuiltin parent_obj;

    CryptoDevPQState pq;
};

/* cryptodev-backend-builtin's own methods */
static CryptoDevBackendClass *cryptodev_builtin_pq_parent;

static void cryptodev_builtin_pq_init(CryptoDevBackend *backend, Error **errp)
{
    ERRP_GUARD();
    uint32_t kem, sig;

    cryptodev_builtin_pq_parent->init(backend, errp);
    if (*errp) {
        return;
    }

    cryptodev_pq_algos(&kem, &sig);
    if (!kem && !sig) {
        error_setg(errp, "%s: the linked leancrypto provides none of the "
                   "post-quantum algorithms", TYPE_CRYPTODEV_BACKEND_BUILTIN_PQ);
        return;
    }
    backend->conf.qv_kem_algo = kem;
    backend->conf.qv_sig_algo = sig;
    if (kem) {
        backend->conf.crypto_services |=
            1u << QCRYPTODEV_BACKEND_SERVICE_TYPE___COM_DYBER_KEM;
    }
    if (sig) {
        backend->conf.crypto_services |=
            1u << QCRYPTODEV_BACKEND_SERVICE_TYPE___COM_DYBER_SIG;
    }
}

static void cryptodev_builtin_pq_cleanup(CryptoDevBackend *backend,
                                         Error **errp)
{
    CryptoDevBackendBuiltinPQ *s = CRYPTODEV_BACKEND_BUILTIN_PQ(backend);

    cryptodev_pq_cleanup(&s->pq);
    cryptodev_builtin_pq_parent->cleanup(backend, errp);
}

static int cryptodev_builtin_pq_create_session(
           CryptoDevBackend *backend,
           CryptoDevBackendSessionInfo *sess_info,
           uint32_t queue_index,
           CryptoDevCompletionFunc cb,
           void *opaque)
{
    CryptoDevBackendBuiltinPQ *s = CRYPTODEV_BACKEND_BUILTIN_PQ(backend);
    Error *local_err = NULL;
    int status;

    if (sess_info->op_code != VIRTIO_CRYPTO_QV_KEM_CREATE_SESSION &&
        sess_info->op_code != VIRTIO_CRYPTO_QV_SIG_CREATE_SESSION) {
        return cryptodev_builtin_pq_parent->create_session(
                   backend, sess_info, queue_index, cb, opaque);
    }

    status = cryptodev_pq_create_session(&s->pq, sess_info->op_code,
                                         &sess_info->u.pq_sess_info,
                                         &sess_info->session_id, &local_err);
    if (local_err) {
        error_report_err(local_err);
    }
    if (cb) {
        cb(opaque, status);
    }
    return 0;
}

static int cryptodev_builtin_pq_close_session(
           CryptoDevBackend *backend,
           uint64_t session_id,
           uint32_t queue_index,
           CryptoDevCompletionFunc cb,
           void *opaque)
{
    CryptoDevBackendBuiltinPQ *s = CRYPTODEV_BACKEND_BUILTIN_PQ(backend);
    int ret;

    if (!cryptodev_pq_is_session_id(session_id)) {
        return cryptodev_builtin_pq_parent->close_session(
                   backend, session_id, queue_index, cb, opaque);
    }

    ret = cryptodev_pq_close_session(&s->pq, session_id);
    if (ret < 0) {
        return ret;
    }
    if (cb) {
        cb(opaque, VIRTIO_CRYPTO_OK);
    }
    return 0;
}

static int cryptodev_builtin_pq_operation(CryptoDevBackend *backend,
                                          CryptoDevBackendOpInfo *op_info)
{
    CryptoDevBackendBuiltinPQ *s = CRYPTODEV_BACKEND_BUILTIN_PQ(backend);
    Error *local_err = NULL;
    int status;

    if (op_info->algtype != QCRYPTODEV_BACKEND_ALGO_TYPE___COM_DYBER_PQ) {
        return cryptodev_builtin_pq_parent->do_op(backend, op_info);
    }

    status = cryptodev_pq_operation(&s->pq, op_info->op_code,
                                    op_info->session_id,
                                    op_info->u.pq_op_info, &local_err);
    if (local_err) {
        error_report_err(local_err);
    }
    if (op_info->cb) {
        op_info->cb(op_info->opaque, status);
    }
    return 0;
}

static void cryptodev_builtin_pq_class_init(ObjectClass *oc, const void *data)
{
    CryptoDevBackendClass *bc = CRYPTODEV_BACKEND_CLASS(oc);

    cryptodev_builtin_pq_parent = CRYPTODEV_BACKEND_CLASS(
        object_class_by_name(TYPE_CRYPTODEV_BACKEND_BUILTIN));

    bc->init = cryptodev_builtin_pq_init;
    bc->cleanup = cryptodev_builtin_pq_cleanup;
    bc->create_session = cryptodev_builtin_pq_create_session;
    bc->close_session = cryptodev_builtin_pq_close_session;
    bc->do_op = cryptodev_builtin_pq_operation;
}

static const TypeInfo cryptodev_builtin_pq_info = {
    .name = TYPE_CRYPTODEV_BACKEND_BUILTIN_PQ,
    .parent = TYPE_CRYPTODEV_BACKEND_BUILTIN,
    .class_init = cryptodev_builtin_pq_class_init,
    .instance_size = sizeof(CryptoDevBackendBuiltinPQ),
};

static void cryptodev_builtin_pq_register_types(void)
{
    type_register_static(&cryptodev_builtin_pq_info);
}

type_init(cryptodev_builtin_pq_register_types);
