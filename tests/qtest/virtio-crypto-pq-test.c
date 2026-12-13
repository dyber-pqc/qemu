/*
 * QTest for the QuantaVirt post-quantum virtio-crypto extension
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * Drives virtio-crypto-pci from the guest side, through its control and
 * data virtqueues, as a guest driver would: feature negotiation, the
 * configuration space, session create/destroy, and every post-quantum
 * operation (include/hw/virtio/virtio-crypto-pq.h) with
 * cryptodev-backend-builtin-pq behind it.  The NIST ACVP vectors of
 * tests/unit/pq-kat-vectors.h are checked end to end where the guest
 * protocol fixes all inputs (seeded key generation, decapsulation,
 * deterministic signing, verification).
 *
 * The tests that need no post-quantum backend (a device without
 * x-quantavirt-pq, which must look and behave like upstream
 * virtio-crypto) also run in builds without leancrypto; the rest skip.
 */

#include "qemu/osdep.h"
#include "qemu/bswap.h"
#include "libqtest.h"
#include "qobject/qdict.h"
#include "qobject/qlist.h"
#include "qobject/qstring.h"
#include "libqos/libqos-pc.h"
#include "libqos/qgraph.h"
#include "libqos/virtio.h"
#include "libqos/virtio-pci.h"
#include "standard-headers/linux/virtio_config.h"
#include "standard-headers/linux/virtio_ids.h"
#include "standard-headers/linux/virtio_crypto.h"
#include "hw/virtio/virtio-crypto-pq.h"

#include "../unit/pq-kat-vectors.h"

#define PQ_TIMEOUT_US   (60 * 1000 * 1000)
#define PQ_BACKEND      "cryptodev-backend-builtin-pq"
#define PQ_FILL         0x5a
#define PQ_CONFIG_OFF   sizeof(struct virtio_crypto_config)   /* 56 */
#define PQ_SESSION_TAG  0x5156505100000000ULL

typedef struct {
    QOSState *qs;
    QTestState *qts;
    QVirtioPCIDevice *dev;
    QVirtioDevice *vdev;
    QVirtQueue *dataq, *ctrlq;
    uint64_t offered;
} PQDev;

typedef struct {
    const char *name;
    uint32_t service;
    uint32_t algo;
    uint32_t pk_len, sk_len, ct_len, sig_len, seed_len;
} PQAlg;

static const PQAlg pq_algs[] = {
    { "ML-KEM-768", VIRTIO_CRYPTO_SERVICE_QV_KEM,
      VIRTIO_CRYPTO_QV_KEM_ML_KEM_768,
      VIRTIO_CRYPTO_QV_ML_KEM_768_PK_LEN, VIRTIO_CRYPTO_QV_ML_KEM_768_SK_LEN,
      VIRTIO_CRYPTO_QV_ML_KEM_768_CT_LEN, 0,
      VIRTIO_CRYPTO_QV_ML_KEM_SEED_LEN },
    { "ML-KEM-1024", VIRTIO_CRYPTO_SERVICE_QV_KEM,
      VIRTIO_CRYPTO_QV_KEM_ML_KEM_1024,
      VIRTIO_CRYPTO_QV_ML_KEM_1024_PK_LEN, VIRTIO_CRYPTO_QV_ML_KEM_1024_SK_LEN,
      VIRTIO_CRYPTO_QV_ML_KEM_1024_CT_LEN, 0,
      VIRTIO_CRYPTO_QV_ML_KEM_SEED_LEN },
    { "ML-DSA-65", VIRTIO_CRYPTO_SERVICE_QV_SIG,
      VIRTIO_CRYPTO_QV_SIG_ML_DSA_65,
      VIRTIO_CRYPTO_QV_ML_DSA_65_PK_LEN, VIRTIO_CRYPTO_QV_ML_DSA_65_SK_LEN,
      0, VIRTIO_CRYPTO_QV_ML_DSA_65_SIG_LEN,
      VIRTIO_CRYPTO_QV_ML_DSA_SEED_LEN },
    { "SLH-DSA-SHAKE-128s", VIRTIO_CRYPTO_SERVICE_QV_SIG,
      VIRTIO_CRYPTO_QV_SIG_SLH_DSA_SHAKE_128S,
      VIRTIO_CRYPTO_QV_SLH_DSA_SHAKE_128S_PK_LEN,
      VIRTIO_CRYPTO_QV_SLH_DSA_SHAKE_128S_SK_LEN,
      0, VIRTIO_CRYPTO_QV_SLH_DSA_SHAKE_128S_SIG_LEN,
      VIRTIO_CRYPTO_QV_SLH_DSA_SHAKE_128S_SEED_LEN },
};

static const PQAlg *pq_alg(const char *name)
{
    size_t i;

    for (i = 0; i < ARRAY_SIZE(pq_algs); i++) {
        if (g_str_equal(pq_algs[i].name, name)) {
            return &pq_algs[i];
        }
    }
    g_assert_not_reached();
}

static bool is_kem(const PQAlg *a)
{
    return a->service == VIRTIO_CRYPTO_SERVICE_QV_KEM;
}

static uint8_t *unhex(const char *hex, uint32_t *len)
{
    size_t n = strlen(hex), i;
    uint8_t *buf;

    g_assert(n % 2 == 0);
    buf = g_malloc0(n / 2 + 1);
    for (i = 0; i < n / 2; i++) {
        buf[i] = g_ascii_xdigit_value(hex[2 * i]) << 4 |
                 g_ascii_xdigit_value(hex[2 * i + 1]);
    }
    *len = n / 2;
    return buf;
}

/* --- device setup -------------------------------------------------------- */

static bool pq_backend_available(void)
{
    static int available = -1;

    if (available < 0) {
        QTestState *qts = qtest_init("-machine none");
        QDict *resp = qtest_qmp(qts, "{'execute': 'qom-list-types',"
                                " 'arguments': {'implements':"
                                " 'cryptodev-backend'}}");
        QListEntry *e;

        available = 0;
        QLIST_FOREACH_ENTRY(qdict_get_qlist(resp, "return"), e) {
            QDict *t = qobject_to(QDict, qlist_entry_obj(e));

            if (g_str_equal(qdict_get_str(t, "name"), PQ_BACKEND)) {
                available = 1;
            }
        }
        qobject_unref(resp);
        qtest_quit(qts);
    }
    return available;
}

static bool need_pq_backend(void)
{
    if (!pq_backend_available()) {
        g_test_skip(PQ_BACKEND " not built (needs --enable-leancrypto)");
        return false;
    }
    return true;
}

/*
 * Boot a PC with a virtio-crypto-pci device at 04.0 and bring it up as a
 * driver would.  @ack_pq: accept VIRTIO_CRYPTO_F_QV_PQ if it is offered.
 */
static PQDev *pq_start(const char *backend, bool qv_pq, bool ack_pq,
                       const char *extra)
{
    PQDev *d = g_new0(PQDev, 1);
    uint64_t features;

    d->qs = qtest_pc_boot("-object %s,id=c0 -device virtio-crypto-pci,"
                          "id=vc0,cryptodev=c0,addr=04.0%s %s", backend,
                          qv_pq ? ",x-quantavirt-pq=on" : "", extra ?: "");
    d->qts = d->qs->qts;
    d->dev = virtio_pci_new(d->qs->pcibus,
                            &(QPCIAddress) { .devfn = QPCI_DEVFN(4, 0) });
    g_assert_nonnull(d->dev);
    d->vdev = &d->dev->vdev;
    g_assert_cmpint(d->vdev->device_type, ==, VIRTIO_ID_CRYPTO);

    qvirtio_pci_device_enable(d->dev);
    qvirtio_start_device(d->vdev);
    features = qvirtio_get_features(d->vdev);
    d->offered = features;
    features &= (1ull << VIRTIO_F_VERSION_1) |
                (ack_pq ? 1ull << VIRTIO_CRYPTO_F_QV_PQ : 0);
    qvirtio_set_features(d->vdev, features);
    d->dataq = qvirtqueue_setup(d->vdev, &d->qs->alloc, 0);
    d->ctrlq = qvirtqueue_setup(d->vdev, &d->qs->alloc, 1);
    qvirtio_set_driver_ok(d->vdev);
    return d;
}

static void pq_stop(PQDev *d)
{
    qvirtqueue_cleanup(d->vdev->bus, d->dataq, &d->qs->alloc);
    qvirtqueue_cleanup(d->vdev->bus, d->ctrlq, &d->qs->alloc);
    qos_object_destroy((QOSGraphObject *)d->dev);
    qtest_shutdown(d->qs);
    g_free(d);
}

static uint64_t guest_buf(PQDev *d, const void *data, size_t len, int fill)
{
    uint64_t addr = guest_alloc(&d->qs->alloc, len);

    if (data) {
        qtest_memwrite(d->qts, addr, data, len);
    } else {
        qtest_memset(d->qts, addr, fill, len);
    }
    return addr;
}

/* --- control queue --------------------------------------------------------- */

static uint32_t create_session(PQDev *d, const PQAlg *a, uint32_t keytype,
                               const uint8_t *key, uint32_t keylen,
                               uint32_t send_keylen, uint64_t *id)
{
    struct virtio_crypto_op_ctrl_req ctrl = {};
    struct virtio_crypto_qv_pq_create_session_req *r = (void *)&ctrl.u;
    struct virtio_crypto_session_input in;
    uint64_t req_addr, key_addr = 0, in_addr;
    uint32_t head, len;

    QEMU_BUILD_BUG_ON(sizeof(*r) != sizeof(ctrl.u));
    ctrl.header.opcode = cpu_to_le32(is_kem(a) ?
                                     VIRTIO_CRYPTO_QV_KEM_CREATE_SESSION :
                                     VIRTIO_CRYPTO_QV_SIG_CREATE_SESSION);
    ctrl.header.algo = cpu_to_le32(a->algo);
    r->para.algo = cpu_to_le32(a->algo);
    r->para.keytype = cpu_to_le32(keytype);
    r->para.keylen = cpu_to_le32(keylen);

    req_addr = guest_buf(d, &ctrl, sizeof(ctrl), 0);
    in_addr = guest_buf(d, NULL, sizeof(in), 0xff);
    head = qvirtqueue_add(d->qts, d->ctrlq, req_addr, sizeof(ctrl), false,
                          true);
    if (send_keylen) {
        key_addr = guest_buf(d, key, send_keylen, 0);
        qvirtqueue_add(d->qts, d->ctrlq, key_addr, send_keylen, false, true);
    }
    qvirtqueue_add(d->qts, d->ctrlq, in_addr, sizeof(in), true, false);
    qvirtqueue_kick(d->qts, d->vdev, d->ctrlq, head);
    qvirtio_wait_used_elem(d->qts, d->vdev, d->ctrlq, head, &len,
                           PQ_TIMEOUT_US);
    g_assert_cmpuint(len, ==, sizeof(in));

    qtest_memread(d->qts, in_addr, &in, sizeof(in));
    if (id) {
        *id = le64_to_cpu(in.session_id);
    }
    guest_free(&d->qs->alloc, req_addr);
    guest_free(&d->qs->alloc, in_addr);
    if (key_addr) {
        guest_free(&d->qs->alloc, key_addr);
    }
    return le32_to_cpu(in.status);
}

static uint64_t open_session(PQDev *d, const PQAlg *a, uint32_t keytype,
                             const uint8_t *key, uint32_t keylen)
{
    uint64_t id = 0;

    g_assert_cmpuint(create_session(d, a, keytype, key, keylen, keylen, &id),
                     ==, VIRTIO_CRYPTO_OK);
    g_assert_cmphex(id & 0xffffffff00000000ULL, ==, PQ_SESSION_TAG);
    return id;
}

static uint8_t destroy_session(PQDev *d, const PQAlg *a, uint64_t id)
{
    struct virtio_crypto_op_ctrl_req ctrl = {};
    uint64_t req_addr, in_addr;
    uint32_t head, len;
    uint8_t status;

    ctrl.header.opcode = cpu_to_le32(is_kem(a) ?
                                     VIRTIO_CRYPTO_QV_KEM_DESTROY_SESSION :
                                     VIRTIO_CRYPTO_QV_SIG_DESTROY_SESSION);
    ctrl.u.destroy_session.session_id = cpu_to_le64(id);
    req_addr = guest_buf(d, &ctrl, sizeof(ctrl), 0);
    in_addr = guest_buf(d, NULL, 1, 0xff);
    head = qvirtqueue_add(d->qts, d->ctrlq, req_addr, sizeof(ctrl), false,
                          true);
    qvirtqueue_add(d->qts, d->ctrlq, in_addr, 1, true, false);
    qvirtqueue_kick(d->qts, d->vdev, d->ctrlq, head);
    qvirtio_wait_used_elem(d->qts, d->vdev, d->ctrlq, head, &len,
                           PQ_TIMEOUT_US);
    status = qtest_readb(d->qts, in_addr);
    guest_free(&d->qs->alloc, req_addr);
    guest_free(&d->qs->alloc, in_addr);
    return status;
}

/* --- data queue ------------------------------------------------------------ */

typedef struct {
    uint32_t opcode;
    uint64_t session;
    const uint8_t *src;
    uint32_t src_len;
    uint32_t ctx_len;
    const uint8_t *aux;
    uint32_t aux_len;
    uint32_t flags;
    uint32_t dst_len;       /* dst_data_len and the size of the guest buffer */
    uint32_t dst_buf_len;   /* if set, the guest buffer's real size */
    uint32_t src_buf_len;   /* if set, the guest src buffer's real size */
    /* results */
    uint8_t *dst;           /* dst_len bytes, freed by pq_req_done */
    uint32_t used;          /* used length the device reported */
} PQReq;

/* Submit a data request, wait for it, return the status byte */
static uint8_t pq_data(PQDev *d, PQReq *r)
{
    struct virtio_crypto_op_data_req req = {};
    struct virtio_crypto_qv_pq_data_req *p = (void *)&req.u;
    uint64_t req_addr, src_addr = 0, aux_addr = 0, dst_addr = 0, st_addr;
    uint32_t head, src_buf = r->src_buf_len ?: r->src_len;
    uint32_t dst_buf = r->dst_buf_len ?: r->dst_len;
    uint32_t i;
    uint8_t status;

    QEMU_BUILD_BUG_ON(sizeof(*p) != sizeof(req.u));
    req.header.opcode = cpu_to_le32(r->opcode);
    req.header.session_id = cpu_to_le64(r->session);
    p->para.src_data_len = cpu_to_le32(r->src_len);
    p->para.aux_data_len = cpu_to_le32(r->aux_len);
    p->para.dst_data_len = cpu_to_le32(r->dst_len);
    p->para.ctx_len = cpu_to_le32(r->ctx_len);
    p->para.flags = cpu_to_le32(r->flags);

    req_addr = guest_buf(d, &req, sizeof(req), 0);
    head = qvirtqueue_add(d->qts, d->dataq, req_addr, sizeof(req), false,
                          true);
    if (src_buf) {
        src_addr = guest_buf(d, r->src, src_buf, 0);
        qvirtqueue_add(d->qts, d->dataq, src_addr, src_buf, false, true);
    }
    if (r->aux_len) {
        aux_addr = guest_buf(d, r->aux, r->aux_len, 0);
        qvirtqueue_add(d->qts, d->dataq, aux_addr, r->aux_len, false, true);
    }
    if (dst_buf) {
        dst_addr = guest_buf(d, NULL, dst_buf, PQ_FILL);
        qvirtqueue_add(d->qts, d->dataq, dst_addr, dst_buf, true, true);
    }
    st_addr = guest_buf(d, NULL, 1, 0xff);
    qvirtqueue_add(d->qts, d->dataq, st_addr, 1, true, false);
    qvirtqueue_kick(d->qts, d->vdev, d->dataq, head);
    qvirtio_wait_used_elem(d->qts, d->vdev, d->dataq, head, &r->used,
                           PQ_TIMEOUT_US);

    status = qtest_readb(d->qts, st_addr);
    g_free(r->dst);
    r->dst = NULL;
    if (dst_buf) {
        r->dst = g_malloc(dst_buf);
        qtest_memread(d->qts, dst_addr, r->dst, dst_buf);
    }
    if (status != VIRTIO_CRYPTO_OK) {
        /* Nothing but the status comes back from a failed request */
        g_assert_cmpuint(r->used, ==, 1);
        for (i = 0; i < dst_buf; i++) {
            g_assert_cmphex(r->dst[i], ==, PQ_FILL);
        }
    } else {
        g_assert_cmpuint(r->used, >=, 1);
        g_assert_cmpuint(r->used - 1, <=, r->dst_len);
    }

    guest_free(&d->qs->alloc, req_addr);
    guest_free(&d->qs->alloc, st_addr);
    if (src_addr) {
        guest_free(&d->qs->alloc, src_addr);
    }
    if (aux_addr) {
        guest_free(&d->qs->alloc, aux_addr);
    }
    if (dst_addr) {
        guest_free(&d->qs->alloc, dst_addr);
    }
    return status;
}

static void pq_req_done(PQReq *r)
{
    g_free(r->dst);
    r->dst = NULL;
}

static uint32_t keygen_op(const PQAlg *a)
{
    return is_kem(a) ? VIRTIO_CRYPTO_QV_KEM_KEYGEN : VIRTIO_CRYPTO_QV_SIG_KEYGEN;
}

/* Generate a key pair in the device; returns pk || sk */
static uint8_t *pq_keygen(PQDev *d, const PQAlg *a, const uint8_t *seed,
                          uint32_t seed_len)
{
    uint64_t id = open_session(d, a, VIRTIO_CRYPTO_QV_KEY_TYPE_NONE, NULL, 0);
    PQReq r = {
        .opcode = keygen_op(a), .session = id,
        .src = seed, .src_len = seed_len,
        .dst_len = a->pk_len + a->sk_len,
    };
    uint8_t *out;

    g_assert_cmpuint(pq_data(d, &r), ==, VIRTIO_CRYPTO_OK);
    g_assert_cmpuint(r.used, ==, 1 + a->pk_len + a->sk_len);
    out = g_steal_pointer(&r.dst);
    g_assert_cmpuint(destroy_session(d, a, id), ==, VIRTIO_CRYPTO_OK);
    return out;
}

/* --- tests: what a guest without the extension sees ------------------------ */

static void check_standard_device(PQDev *d)
{
    uint32_t services = qvirtio_config_readl(d->vdev, 8);
    const PQAlg *kem = pq_alg("ML-KEM-768");
    const PQAlg *sig = pq_alg("ML-DSA-65");
    PQReq r = {
        .opcode = VIRTIO_CRYPTO_QV_KEM_KEYGEN, .session = PQ_SESSION_TAG,
        .dst_len = kem->pk_len + kem->sk_len,
    };
    uint64_t id = 0;

    /* The builtin backend's standard services are there */
    g_assert_cmphex(services & (1u << VIRTIO_CRYPTO_SERVICE_CIPHER), !=, 0);
    /* ... and no post-quantum service, and nothing post-quantum works */
    g_assert_cmphex(services & (1u << VIRTIO_CRYPTO_SERVICE_QV_KEM), ==, 0);
    g_assert_cmphex(services & (1u << VIRTIO_CRYPTO_SERVICE_QV_SIG), ==, 0);
    g_assert_cmpuint(create_session(d, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_NONE,
                                    NULL, 0, 0, &id),
                     ==, VIRTIO_CRYPTO_NOTSUPP);
    g_assert_cmpuint(create_session(d, sig, VIRTIO_CRYPTO_QV_KEY_TYPE_NONE,
                                    NULL, 0, 0, &id),
                     ==, VIRTIO_CRYPTO_NOTSUPP);
    g_assert_cmpuint(pq_data(d, &r), ==, VIRTIO_CRYPTO_NOTSUPP);
    pq_req_done(&r);
    r.opcode = VIRTIO_CRYPTO_QV_SIG_SIGN;
    r.src = (const uint8_t *)"abc";
    r.src_len = 3;
    g_assert_cmpuint(pq_data(d, &r), ==, VIRTIO_CRYPTO_NOTSUPP);
    pq_req_done(&r);
    g_assert_cmpuint(destroy_session(d, kem, PQ_SESSION_TAG),
                     ==, VIRTIO_CRYPTO_ERR);
}

/* x-quantavirt-pq off (the default): an upstream virtio-crypto device */
static void test_off(void)
{
    PQDev *d = pq_start("cryptodev-backend-builtin", false, true, NULL);

    g_assert_cmphex(d->offered & (1ull << VIRTIO_CRYPTO_F_QV_PQ), ==, 0);
    check_standard_device(d);
    pq_stop(d);
}

/* The PQ backend behind a device without x-quantavirt-pq: the same */
static void test_off_pq_backend(void)
{
    PQDev *d;

    if (!need_pq_backend()) {
        return;
    }
    d = pq_start(PQ_BACKEND, false, true, NULL);
    g_assert_cmphex(d->offered & (1ull << VIRTIO_CRYPTO_F_QV_PQ), ==, 0);
    check_standard_device(d);
    pq_stop(d);
}

/* Offered but not accepted by the driver: invisible and refused */
static void test_not_acked(void)
{
    PQDev *d;

    if (!need_pq_backend()) {
        return;
    }
    d = pq_start(PQ_BACKEND, true, false, NULL);
    g_assert_cmphex(d->offered & (1ull << VIRTIO_CRYPTO_F_QV_PQ), !=, 0);
    check_standard_device(d);
    g_assert_cmphex(qvirtio_config_readl(d->vdev, PQ_CONFIG_OFF), ==, 0);
    g_assert_cmphex(qvirtio_config_readl(d->vdev, PQ_CONFIG_OFF + 4), ==, 0);
    pq_stop(d);
}

/* x-quantavirt-pq=on needs a backend that has the services */
static void test_needs_pq_backend(void)
{
    QTestState *qts = qtest_init("-object cryptodev-backend-builtin,id=c1");
    QDict *resp;

    resp = qtest_qmp(qts, "{'execute': 'device_add', 'arguments':"
                     " {'driver': 'virtio-crypto-pci', 'id': 'vc1',"
                     " 'cryptodev': 'c1', 'x-quantavirt-pq': true}}");
    g_assert(qdict_haskey(resp, "error"));
    g_assert_nonnull(strstr(qdict_get_str(qdict_get_qdict(resp, "error"),
                                          "desc"), "x-quantavirt-pq=on"));
    qobject_unref(resp);
    qtest_quit(qts);
}

/* --- tests: the extension ---------------------------------------------- */

static PQDev *pq_start_on(void)
{
    PQDev *d = pq_start(PQ_BACKEND, true, true, NULL);

    g_assert_cmphex(d->offered & (1ull << VIRTIO_CRYPTO_F_QV_PQ), !=, 0);
    return d;
}

static void test_config(void)
{
    PQDev *d;
    uint32_t services;

    if (!need_pq_backend()) {
        return;
    }
    d = pq_start_on();
    services = qvirtio_config_readl(d->vdev, 8);
    g_assert_cmphex(services & (1u << VIRTIO_CRYPTO_SERVICE_CIPHER), !=, 0);
    g_assert_cmphex(services & (1u << VIRTIO_CRYPTO_SERVICE_QV_KEM), !=, 0);
    g_assert_cmphex(services & (1u << VIRTIO_CRYPTO_SERVICE_QV_SIG), !=, 0);
    g_assert_cmphex(qvirtio_config_readl(d->vdev, PQ_CONFIG_OFF), ==,
                    (1u << VIRTIO_CRYPTO_QV_KEM_ML_KEM_768) |
                    (1u << VIRTIO_CRYPTO_QV_KEM_ML_KEM_1024));
    g_assert_cmphex(qvirtio_config_readl(d->vdev, PQ_CONFIG_OFF + 4), ==,
                    (1u << VIRTIO_CRYPTO_QV_SIG_ML_DSA_65) |
                    (1u << VIRTIO_CRYPTO_QV_SIG_SLH_DSA_SHAKE_128S));
    pq_stop(d);
}

static void test_query_cryptodev(void)
{
    QTestState *qts;
    QDict *resp, *info;
    QListEntry *e;
    bool kem = false, sig = false, cipher = false;

    if (!need_pq_backend()) {
        return;
    }
    qts = qtest_init("-object " PQ_BACKEND ",id=c0");
    resp = qtest_qmp(qts, "{'execute': 'query-cryptodev'}");
    info = qobject_to(QDict, qlist_peek(qdict_get_qlist(resp, "return")));
    g_assert_nonnull(info);
    g_assert_cmpstr(qdict_get_str(info, "id"), ==, "c0");
    QLIST_FOREACH_ENTRY(qdict_get_qlist(info, "service"), e) {
        const char *s = qstring_get_str(qobject_to(QString,
                                                   qlist_entry_obj(e)));

        kem |= g_str_equal(s, "__com.dyber_kem");
        sig |= g_str_equal(s, "__com.dyber_sig");
        cipher |= g_str_equal(s, "cipher");
    }
    g_assert_true(kem && sig && cipher);
    qobject_unref(resp);
    qtest_quit(qts);
}

/* NIST ACVP vectors, end to end through the virtqueues */
static void test_kat(void)
{
    PQDev *d;
    size_t i;

    if (!need_pq_backend()) {
        return;
    }
    d = pq_start_on();

    for (i = 0; i < ARRAY_SIZE(pq_kat_keygen); i++) {
        const PQKatKeyGen *v = &pq_kat_keygen[i];
        const PQAlg *a = pq_alg(v->name);
        uint32_t seed_len, pk_len, sk_len;
        g_autofree uint8_t *seed = unhex(v->seed, &seed_len);
        g_autofree uint8_t *pk = unhex(v->pk, &pk_len);
        g_autofree uint8_t *sk = unhex(v->sk, &sk_len);
        g_autofree uint8_t *out = NULL;

        g_test_message("keygen %s: %s", v->name, v->source);
        out = pq_keygen(d, a, seed, seed_len);
        g_assert(memcmp(out, pk, pk_len) == 0);
        g_assert(memcmp(out + pk_len, sk, sk_len) == 0);
    }

    for (i = 0; i < ARRAY_SIZE(pq_kat_decaps); i++) {
        const PQKatDecaps *v = &pq_kat_decaps[i];
        const PQAlg *a = pq_alg(v->name);
        uint32_t sk_len, ct_len, ss_len;
        g_autofree uint8_t *sk = unhex(v->sk, &sk_len);
        g_autofree uint8_t *ct = unhex(v->ct, &ct_len);
        g_autofree uint8_t *ss = unhex(v->ss, &ss_len);
        uint64_t id;
        PQReq r = { .opcode = VIRTIO_CRYPTO_QV_KEM_DECAPS,
                    .dst_len = ss_len };

        g_test_message("decaps %s: %s", v->name, v->source);
        id = open_session(d, a, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE, sk, sk_len);
        r.session = id;
        r.src = ct;
        r.src_len = ct_len;
        g_assert_cmpuint(pq_data(d, &r), ==, VIRTIO_CRYPTO_OK);
        g_assert_cmpuint(r.used, ==, 1 + ss_len);
        g_assert(memcmp(r.dst, ss, ss_len) == 0);
        pq_req_done(&r);
        g_assert_cmpuint(destroy_session(d, a, id), ==, VIRTIO_CRYPTO_OK);
    }

    for (i = 0; i < ARRAY_SIZE(pq_kat_keycheck); i++) {
        const PQKatKeyCheck *v = &pq_kat_keycheck[i];
        const PQAlg *a = pq_alg(v->name);
        uint32_t key_len;
        g_autofree uint8_t *key = unhex(v->key, &key_len);
        g_autofree uint8_t *ct = g_malloc0(a->ct_len);
        uint64_t id;
        PQReq r = { .dst_len = a->ct_len + 32 };

        g_test_message("key check %s: %s", v->name, v->source);
        id = open_session(d, a, v->is_public ? VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC
                          : VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE, key, key_len);
        r.session = id;
        if (v->is_public) {
            r.opcode = VIRTIO_CRYPTO_QV_KEM_ENCAPS;
        } else {
            r.opcode = VIRTIO_CRYPTO_QV_KEM_DECAPS;
            r.src = ct;
            r.src_len = a->ct_len;
        }
        g_assert_cmpuint(pq_data(d, &r), ==, VIRTIO_CRYPTO_ERR);
        pq_req_done(&r);
        g_assert_cmpuint(destroy_session(d, a, id), ==, VIRTIO_CRYPTO_OK);
    }

    for (i = 0; i < ARRAY_SIZE(pq_kat_sign); i++) {
        const PQKatSign *v = &pq_kat_sign[i];
        const PQAlg *a = pq_alg(v->name);
        uint32_t sk_len, ctx_len, msg_len, sig_len;
        g_autofree uint8_t *sk = NULL, *ctx = NULL, *msg = NULL, *sig = NULL;
        g_autofree uint8_t *src = NULL;
        uint64_t id;
        PQReq r = { .opcode = VIRTIO_CRYPTO_QV_SIG_SIGN,
                    .flags = VIRTIO_CRYPTO_QV_SIGN_F_DETERMINISTIC };

        if (!v->deterministic) {
            continue;   /* the guest cannot choose the randomness */
        }
        g_test_message("sign %s: %s", v->name, v->source);
        sk = unhex(v->sk, &sk_len);
        ctx = unhex(v->ctx, &ctx_len);
        msg = unhex(v->msg, &msg_len);
        sig = unhex(v->sig, &sig_len);
        src = g_malloc(ctx_len + msg_len + 1);
        memcpy(src, ctx, ctx_len);
        memcpy(src + ctx_len, msg, msg_len);
        id = open_session(d, a, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE, sk, sk_len);
        r.session = id;
        r.src = src;
        r.src_len = ctx_len + msg_len;
        r.ctx_len = ctx_len;
        r.dst_len = sig_len;
        g_assert_cmpuint(pq_data(d, &r), ==, VIRTIO_CRYPTO_OK);
        g_assert_cmpuint(r.used, ==, 1 + sig_len);
        g_assert(memcmp(r.dst, sig, sig_len) == 0);
        pq_req_done(&r);
        g_assert_cmpuint(destroy_session(d, a, id), ==, VIRTIO_CRYPTO_OK);
    }

    for (i = 0; i < ARRAY_SIZE(pq_kat_verify); i++) {
        const PQKatVerify *v = &pq_kat_verify[i];
        const PQAlg *a = pq_alg(v->name);
        uint32_t pk_len, ctx_len, msg_len, sig_len;
        g_autofree uint8_t *pk = unhex(v->pk, &pk_len);
        g_autofree uint8_t *ctx = unhex(v->ctx, &ctx_len);
        g_autofree uint8_t *msg = unhex(v->msg, &msg_len);
        g_autofree uint8_t *sig = unhex(v->sig, &sig_len);
        g_autofree uint8_t *src = g_malloc(ctx_len + msg_len + 1);
        uint64_t id;
        PQReq r = { .opcode = VIRTIO_CRYPTO_QV_SIG_VERIFY };

        g_test_message("verify %s: %s", v->name, v->source);
        memcpy(src, ctx, ctx_len);
        memcpy(src + ctx_len, msg, msg_len);
        id = open_session(d, a, VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC, pk, pk_len);
        r.session = id;
        r.src = src;
        r.src_len = ctx_len + msg_len;
        r.ctx_len = ctx_len;
        r.aux = sig;
        r.aux_len = sig_len;
        g_assert_cmpuint(pq_data(d, &r), ==,
                         v->valid ? VIRTIO_CRYPTO_OK :
                         VIRTIO_CRYPTO_KEY_REJECTED);
        pq_req_done(&r);
        g_assert_cmpuint(destroy_session(d, a, id), ==, VIRTIO_CRYPTO_OK);
    }

    pq_stop(d);
}

/* Fresh keys from the device's own randomness, used both ways */
static void test_round_trip(void)
{
    PQDev *d;
    size_t i;

    if (!need_pq_backend()) {
        return;
    }
    d = pq_start_on();

    for (i = 0; i < ARRAY_SIZE(pq_algs); i++) {
        const PQAlg *a = &pq_algs[i];
        g_autofree uint8_t *keys = pq_keygen(d, a, NULL, 0);
        g_autofree uint8_t *keys2 = pq_keygen(d, a, NULL, 0);
        uint64_t pub = open_session(d, a, VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC,
                                    keys, a->pk_len);
        uint64_t priv = open_session(d, a, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE,
                                     keys + a->pk_len, a->sk_len);

        g_test_message("round trip %s", a->name);
        /* Two key generations do not give the same key */
        g_assert(memcmp(keys, keys2, a->pk_len) != 0);

        if (is_kem(a)) {
            PQReq enc = { .opcode = VIRTIO_CRYPTO_QV_KEM_ENCAPS,
                          .session = pub, .dst_len = a->ct_len + 32 + 100 };
            PQReq dec = { .opcode = VIRTIO_CRYPTO_QV_KEM_DECAPS,
                          .session = priv, .dst_len = 32 };

            g_assert_cmpuint(pq_data(d, &enc), ==, VIRTIO_CRYPTO_OK);
            g_assert_cmpuint(enc.used, ==, 1 + a->ct_len + 32);
            dec.src = enc.dst;
            dec.src_len = a->ct_len;
            g_assert_cmpuint(pq_data(d, &dec), ==, VIRTIO_CRYPTO_OK);
            g_assert(memcmp(dec.dst, enc.dst + a->ct_len, 32) == 0);
            pq_req_done(&dec);
            pq_req_done(&enc);
        } else {
            static const char src[] = "QuantaVirt" "attested message";
            PQReq s = { .opcode = VIRTIO_CRYPTO_QV_SIG_SIGN, .session = priv,
                        .src = (const uint8_t *)src, .src_len = strlen(src),
                        .ctx_len = strlen("QuantaVirt"),
                        .dst_len = a->sig_len };
            PQReq v = { .opcode = VIRTIO_CRYPTO_QV_SIG_VERIFY,
                        .session = pub, .src = s.src, .src_len = s.src_len,
                        .ctx_len = s.ctx_len, .aux_len = a->sig_len };
            g_autofree uint8_t *sig1 = NULL;
            int det;

            for (det = 0; det <= 1; det++) {
                s.flags = det ? VIRTIO_CRYPTO_QV_SIGN_F_DETERMINISTIC : 0;
                g_assert_cmpuint(pq_data(d, &s), ==, VIRTIO_CRYPTO_OK);
                g_assert_cmpuint(s.used, ==, 1 + a->sig_len);
                v.aux = s.dst;
                g_assert_cmpuint(pq_data(d, &v), ==, VIRTIO_CRYPTO_OK);
                /* a changed signature, a changed context */
                s.dst[a->sig_len / 3] ^= 0x01;
                g_assert_cmpuint(pq_data(d, &v), ==,
                                 VIRTIO_CRYPTO_KEY_REJECTED);
                s.dst[a->sig_len / 3] ^= 0x01;
                v.ctx_len = s.ctx_len - 1;
                g_assert_cmpuint(pq_data(d, &v), ==,
                                 VIRTIO_CRYPTO_KEY_REJECTED);
                v.ctx_len = s.ctx_len;
                pq_req_done(&v);
            }
            /* deterministic: the same signature again */
            sig1 = g_steal_pointer(&s.dst);
            g_assert_cmpuint(pq_data(d, &s), ==, VIRTIO_CRYPTO_OK);
            g_assert(memcmp(sig1, s.dst, a->sig_len) == 0);
            pq_req_done(&s);
        }
        g_assert_cmpuint(destroy_session(d, a, pub), ==, VIRTIO_CRYPTO_OK);
        g_assert_cmpuint(destroy_session(d, a, priv), ==, VIRTIO_CRYPTO_OK);
    }
    pq_stop(d);
}

/* Requests a guest can get wrong: refused with a status, nothing leaked */
static void test_bad_requests(void)
{
    const PQAlg *kem = pq_alg("ML-KEM-768");
    const PQAlg *dsa = pq_alg("ML-DSA-65");
    const PQAlg bogus = { "bogus", VIRTIO_CRYPTO_SERVICE_QV_SIG, 7 };
    g_autofree uint8_t *kkeys = NULL, *dkeys = NULL;
    g_autofree uint8_t *zeros = g_malloc0(16384);
    uint64_t kpub, kpriv, dpriv, dpub, id = 0;
    PQReq r = {};
    PQDev *d;

    if (!need_pq_backend()) {
        return;
    }
    d = pq_start_on();
    kkeys = pq_keygen(d, kem, NULL, 0);
    dkeys = pq_keygen(d, dsa, NULL, 0);

    /* Sessions: unknown algorithm, wrong key lengths, oversized key */
    g_assert_cmpuint(create_session(d, &bogus, VIRTIO_CRYPTO_QV_KEY_TYPE_NONE,
                                    NULL, 0, 0, &id),
                     ==, VIRTIO_CRYPTO_NOTSUPP);
    g_assert_cmpuint(create_session(d, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC,
                                    kkeys, kem->pk_len - 1, kem->pk_len - 1,
                                    &id), ==, VIRTIO_CRYPTO_ERR);
    g_assert_cmpuint(create_session(d, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE,
                                    kkeys, kem->pk_len, kem->pk_len, &id),
                     ==, VIRTIO_CRYPTO_ERR);
    g_assert_cmpuint(create_session(d, dsa, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE,
                                    zeros, 16384, 16384, &id),
                     ==, VIRTIO_CRYPTO_ERR);
    g_assert_cmpuint(create_session(d, dsa, 9, zeros, 32, 32, &id),
                     ==, VIRTIO_CRYPTO_ERR);

    kpub = open_session(d, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC, kkeys,
                        kem->pk_len);
    kpriv = open_session(d, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE,
                         kkeys + kem->pk_len, kem->sk_len);
    dpub = open_session(d, dsa, VIRTIO_CRYPTO_QV_KEY_TYPE_PUBLIC, dkeys,
                        dsa->pk_len);
    dpriv = open_session(d, dsa, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE,
                         dkeys + dsa->pk_len, dsa->sk_len);

#define BAD(expect, ...) do {                                   \
        r = (PQReq) { __VA_ARGS__ };                            \
        g_assert_cmpuint(pq_data(d, &r), ==, (expect));         \
        pq_req_done(&r);                                        \
    } while (0)

    /* Output buffer one byte short: refused, buffer untouched */
    BAD(VIRTIO_CRYPTO_BADMSG, .opcode = VIRTIO_CRYPTO_QV_KEM_ENCAPS,
        .session = kpub, .dst_len = kem->ct_len + 31);
    BAD(VIRTIO_CRYPTO_BADMSG, .opcode = VIRTIO_CRYPTO_QV_KEM_DECAPS,
        .session = kpriv, .src = zeros, .src_len = kem->ct_len,
        .dst_len = 31);
    BAD(VIRTIO_CRYPTO_BADMSG, .opcode = VIRTIO_CRYPTO_QV_SIG_SIGN,
        .session = dpriv, .src = zeros, .src_len = 10,
        .dst_len = dsa->sig_len - 1);
    /* Ciphertext and seed lengths are exact */
    BAD(VIRTIO_CRYPTO_BADMSG, .opcode = VIRTIO_CRYPTO_QV_KEM_DECAPS,
        .session = kpriv, .src = zeros, .src_len = kem->ct_len - 1,
        .dst_len = 32);
    BAD(VIRTIO_CRYPTO_BADMSG, .opcode = VIRTIO_CRYPTO_QV_KEM_DECAPS,
        .session = kpriv, .src = zeros, .src_len = kem->ct_len + 1,
        .dst_len = 32);
    /* Context too long, longer than src; unknown flags */
    BAD(VIRTIO_CRYPTO_BADMSG, .opcode = VIRTIO_CRYPTO_QV_SIG_SIGN,
        .session = dpriv, .src = zeros, .src_len = 300, .ctx_len = 256,
        .dst_len = dsa->sig_len);
    BAD(VIRTIO_CRYPTO_BADMSG, .opcode = VIRTIO_CRYPTO_QV_SIG_SIGN,
        .session = dpriv, .src = zeros, .src_len = 4, .ctx_len = 5,
        .dst_len = dsa->sig_len);
    BAD(VIRTIO_CRYPTO_BADMSG, .opcode = VIRTIO_CRYPTO_QV_SIG_SIGN,
        .session = dpriv, .src = zeros, .src_len = 4, .flags = 0x80,
        .dst_len = dsa->sig_len);
    BAD(VIRTIO_CRYPTO_BADMSG, .opcode = VIRTIO_CRYPTO_QV_SIG_VERIFY,
        .session = dpub, .src = zeros, .src_len = 4, .flags = 1,
        .aux = zeros, .aux_len = dsa->sig_len);
    /* The wrong session for the operation */
    BAD(VIRTIO_CRYPTO_INVSESS, .opcode = VIRTIO_CRYPTO_QV_KEM_DECAPS,
        .session = kpub, .src = zeros, .src_len = kem->ct_len,
        .dst_len = 32);
    BAD(VIRTIO_CRYPTO_INVSESS, .opcode = VIRTIO_CRYPTO_QV_SIG_SIGN,
        .session = kpriv, .src = zeros, .src_len = 4,
        .dst_len = dsa->sig_len);
    BAD(VIRTIO_CRYPTO_INVSESS, .opcode = VIRTIO_CRYPTO_QV_SIG_SIGN,
        .session = dpub, .src = zeros, .src_len = 4,
        .dst_len = dsa->sig_len);
    BAD(VIRTIO_CRYPTO_INVSESS, .opcode = VIRTIO_CRYPTO_QV_KEM_ENCAPS,
        .session = PQ_SESSION_TAG | 255, .dst_len = kem->ct_len + 32);
    /* Signatures of the wrong length, or garbage, are invalid */
    BAD(VIRTIO_CRYPTO_KEY_REJECTED, .opcode = VIRTIO_CRYPTO_QV_SIG_VERIFY,
        .session = dpub, .src = zeros, .src_len = 4,
        .aux = zeros, .aux_len = dsa->sig_len - 1);
    BAD(VIRTIO_CRYPTO_KEY_REJECTED, .opcode = VIRTIO_CRYPTO_QV_SIG_VERIFY,
        .session = dpub, .src = zeros, .src_len = 4,
        .aux = zeros, .aux_len = dsa->sig_len);

    /* A destroyed session is gone, and destroying it again fails */
    g_assert_cmpuint(destroy_session(d, kem, kpub), ==, VIRTIO_CRYPTO_OK);
    BAD(VIRTIO_CRYPTO_INVSESS, .opcode = VIRTIO_CRYPTO_QV_KEM_ENCAPS,
        .session = kpub, .dst_len = kem->ct_len + 32);
    g_assert_cmpuint(destroy_session(d, kem, kpub), ==, VIRTIO_CRYPTO_ERR);
#undef BAD

    /* The device still works after all of that */
    g_free(pq_keygen(d, kem, NULL, 0));
    pq_stop(d);
}

/*
 * A request whose lengths do not match its buffers is a driver bug the
 * device does not try to recover from: it marks itself broken
 * (VIRTIO_CONFIG_S_NEEDS_RESET), as virtio-crypto does for its standard
 * requests, without reading or writing past the guest's buffers.
 */
static void check_needs_reset(PQReq *bad)
{
    QVirtioDevice *vdev;
    gint64 start;
    PQDev *d;
    uint32_t head;
    uint64_t addr[4];
    struct virtio_crypto_op_data_req req = {};
    struct virtio_crypto_qv_pq_data_req *p = (void *)&req.u;
    const PQAlg *kem = pq_alg("ML-KEM-768");
    g_autofree uint8_t *keys = NULL;
    uint64_t priv;
    uint32_t i;
    int n = 0;

    d = pq_start_on();
    vdev = d->vdev;
    keys = pq_keygen(d, kem, NULL, 0);
    priv = open_session(d, kem, VIRTIO_CRYPTO_QV_KEY_TYPE_PRIVATE,
                        keys + kem->pk_len, kem->sk_len);

    req.header.opcode = cpu_to_le32(VIRTIO_CRYPTO_QV_KEM_DECAPS);
    req.header.session_id = cpu_to_le64(priv);
    p->para.src_data_len = cpu_to_le32(bad->src_len);
    p->para.dst_data_len = cpu_to_le32(bad->dst_len);
    addr[n] = guest_buf(d, &req, sizeof(req), 0);
    head = qvirtqueue_add(d->qts, d->dataq, addr[n++], sizeof(req), false,
                          true);
    addr[n] = guest_buf(d, NULL, bad->src_buf_len, 0);
    qvirtqueue_add(d->qts, d->dataq, addr[n++], bad->src_buf_len, false,
                   true);
    addr[n] = guest_buf(d, NULL, bad->dst_buf_len, PQ_FILL);
    qvirtqueue_add(d->qts, d->dataq, addr[n++], bad->dst_buf_len, true, true);
    addr[n] = guest_buf(d, NULL, 1, 0xff);
    qvirtqueue_add(d->qts, d->dataq, addr[n++], 1, true, false);
    qvirtqueue_kick(d->qts, vdev, d->dataq, head);

    start = g_get_monotonic_time();
    while (!(vdev->bus->get_status(vdev) & VIRTIO_CONFIG_S_NEEDS_RESET)) {
        g_assert(g_get_monotonic_time() - start <= PQ_TIMEOUT_US);
    }
    /* No status was written back */
    g_assert_cmphex(qtest_readb(d->qts, addr[3]), ==, 0xff);
    for (i = 0; i < bad->dst_buf_len; i++) {
        g_assert_cmphex(qtest_readb(d->qts, addr[2] + i), ==, PQ_FILL);
    }
    pq_stop(d);
}

static void test_malformed(void)
{
    const PQAlg *kem = pq_alg("ML-KEM-768");

    if (!need_pq_backend()) {
        return;
    }
    /* src_data_len longer than the src the driver supplied */
    check_needs_reset(&(PQReq) { .src_len = kem->ct_len, .src_buf_len = 100,
                                 .dst_len = 32, .dst_buf_len = 32 });
    /* dst_data_len longer than the writable buffer */
    check_needs_reset(&(PQReq) { .src_len = kem->ct_len,
                                 .src_buf_len = kem->ct_len,
                                 .dst_len = 4096, .dst_buf_len = 32 });
    /* Lengths beyond what the device accepts at all */
    check_needs_reset(&(PQReq) { .src_len = UINT32_MAX, .src_buf_len = 16,
                                 .dst_len = UINT32_MAX, .dst_buf_len = 16 });
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);

    if (!qtest_has_device("virtio-crypto-pci")) {
        g_test_skip("virtio-crypto-pci not available");
        return g_test_run();
    }

    qtest_add_func("/virtio-crypto-pq/off", test_off);
    qtest_add_func("/virtio-crypto-pq/off-pq-backend", test_off_pq_backend);
    qtest_add_func("/virtio-crypto-pq/not-acked", test_not_acked);
    qtest_add_func("/virtio-crypto-pq/needs-pq-backend",
                   test_needs_pq_backend);
    qtest_add_func("/virtio-crypto-pq/config", test_config);
    qtest_add_func("/virtio-crypto-pq/query-cryptodev", test_query_cryptodev);
    qtest_add_func("/virtio-crypto-pq/kat", test_kat);
    qtest_add_func("/virtio-crypto-pq/round-trip", test_round_trip);
    qtest_add_func("/virtio-crypto-pq/bad-requests", test_bad_requests);
    qtest_add_func("/virtio-crypto-pq/malformed", test_malformed);

    return g_test_run();
}
