/*
 * QEMU crypto TLS session: post-quantum key exchange policy tests
 *
 * Copyright (c) 2026 Dyber, Inc.
 * Socket I/O helpers derived from test-crypto-tlssession.c,
 * Copyright (C) 2015 Red Hat, Inc.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 *
 * These tests cover the QuantaVirt "require-pq-kex" property of the
 * tls-creds objects.  When the GnuTLS library offers hybrid ML-KEM
 * groups (GnuTLS >= 3.8.10 built with leancrypto) the handshake tests
 * run; otherwise they are skipped, and only the "unavailable" test
 * runs.  Set QEMU_TEST_REQUIRE_PQ_TLS=1 to make a missing hybrid group
 * a test failure instead, so a CI job cannot silently skip them.
 */

#include "qemu/osdep.h"

#include "crypto-tls-x509-helpers.h"
#include "crypto-tls-psk-helpers.h"
#include "crypto/tlscredsx509.h"
#include "crypto/tlscredspsk.h"
#include "crypto/tlscredsanon.h"
#include "crypto/tlssession.h"
#include "crypto/tlspq.h"
#include "qom/object_interfaces.h"
#include "qapi/error.h"
#include "qemu/module.h"
#include "qemu/sockets.h"

#define WORKDIR "tests/test-crypto-tlssession-pq-work/"
#define PSKFILE WORKDIR "keys.psk"
#define KEYFILE WORKDIR "key-ctx.pem"
#define CACERT WORKDIR "ca-cert-ctx.pem"
#define SERVER_DIR WORKDIR "server/"
#define CLIENT_DIR WORKDIR "client/"

/* A peer that only knows classical (EC)DHE groups */
#define PRIO_CLASSICAL \
    "NORMAL:-GROUP-ALL:+GROUP-X25519:+GROUP-SECP256R1:+GROUP-SECP384R1"
/* A peer that cannot do TLS 1.3 at all */
#define PRIO_TLS12 "NORMAL:-VERS-ALL:+VERS-TLS1.2"
/* A peer that only offers pure ML-KEM, with no classical half */
#define PRIO_PURE_MLKEM \
    "NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+GROUP-MLKEM768"

static ssize_t
testWrite(const void *buf, size_t len, void *opaque, Error **errp)
{
    int *fd = opaque;
    int ret;

    ret = write(*fd, buf, len);
    if (ret < 0) {
        if (errno == EAGAIN) {
            return QCRYPTO_TLS_SESSION_ERR_BLOCK;
        } else {
            error_setg_errno(errp, errno, "unable to write");
            return -1;
        }
    }
    return ret;
}

static ssize_t
testRead(void *buf, size_t len, void *opaque, Error **errp)
{
    int *fd = opaque;
    int ret;

    ret = read(*fd, buf, len);
    if (ret < 0) {
        if (errno == EAGAIN) {
            return QCRYPTO_TLS_SESSION_ERR_BLOCK;
        } else {
            error_setg_errno(errp, errno, "unable to read");
            return -1;
        }
    }
    return ret;
}

typedef enum {
    CREDS_X509,
    CREDS_PSK,
} TestCredsType;

typedef struct {
    TestCredsType type;
    const char *server_prio;
    bool server_require;
    const char *client_prio;
    bool client_require;
    /* Client offers the first hybrid group and classical X25519 */
    bool client_mixed;
    bool expect_success;
    /* Skip unless GnuTLS knows this group */
    const char *need_group;
} PQTestData;

static QCryptoTLSCreds *
test_creds_new(TestCredsType type, QCryptoTLSCredsEndpoint endpoint,
               const char *prio, bool require)
{
    bool server = endpoint == QCRYPTO_TLS_CREDS_ENDPOINT_SERVER;
    Object *creds;

    if (type == CREDS_X509) {
        creds = object_new_with_props(
            TYPE_QCRYPTO_TLS_CREDS_X509, object_get_objects_root(),
            server ? "pqtestserver" : "pqtestclient", &error_abort,
            "endpoint", server ? "server" : "client",
            "dir", server ? SERVER_DIR : CLIENT_DIR,
            "verify-peer", "yes",
            "priority", prio,
            "require-pq-kex", require ? "on" : "off",
            NULL);
    } else {
        creds = object_new_with_props(
            TYPE_QCRYPTO_TLS_CREDS_PSK, object_get_objects_root(),
            server ? "pqtestserver" : "pqtestclient", &error_abort,
            "endpoint", server ? "server" : "client",
            "dir", WORKDIR,
            "priority", prio,
            "require-pq-kex", require ? "on" : "off",
            NULL);
    }
    return QCRYPTO_TLS_CREDS(creds);
}

/*
 * Drive both ends of the handshake over a socketpair.  Returns true
 * if both completed and passed the credential checks; false as soon
 * as either side reports an error.
 */
static bool
test_run_handshake(QCryptoTLSSession *serverSess,
                   QCryptoTLSSession *clientSess)
{
    bool serverShake = false;
    bool clientShake = false;
    int iterations = 0;
    Error *err = NULL;

    do {
        int rv;

        g_assert_cmpint(++iterations, <, 100000);
        if (!serverShake) {
            rv = qcrypto_tls_session_handshake(serverSess, &err);
            if (rv < 0) {
                g_test_message("server handshake: %s",
                               error_get_pretty(err));
                error_free(err);
                return false;
            }
            serverShake = rv == QCRYPTO_TLS_HANDSHAKE_COMPLETE;
        }
        if (!clientShake) {
            rv = qcrypto_tls_session_handshake(clientSess, &err);
            if (rv < 0) {
                g_test_message("client handshake: %s",
                               error_get_pretty(err));
                error_free(err);
                return false;
            }
            clientShake = rv == QCRYPTO_TLS_HANDSHAKE_COMPLETE;
        }
    } while (!serverShake || !clientShake);

    g_assert_cmpint(qcrypto_tls_session_check_credentials(serverSess,
                                                          &error_abort),
                    ==, 0);
    g_assert_cmpint(qcrypto_tls_session_check_credentials(clientSess,
                                                          &error_abort),
                    ==, 0);
    return true;
}

static bool library_has_group(const char *want)
{
    const gnutls_group_t *groups = gnutls_group_list();
    size_t i;

    for (i = 0; groups && groups[i]; i++) {
        const char *name = gnutls_group_get_name(groups[i]);
        if (name && g_str_equal(name, want)) {
            return true;
        }
    }
    return false;
}

static bool test_skip_unless_available(void)
{
    if (!qcrypto_tls_pq_kex_available()) {
        g_test_skip("GnuTLS offers no hybrid ML-KEM group");
        return true;
    }
    return false;
}

static void test_pq_session(const void *opaque)
{
    const PQTestData *data = opaque;
    QCryptoTLSCreds *serverCreds, *clientCreds;
    QCryptoTLSSession *serverSess, *clientSess;
    g_autofree char *mixed_prio = NULL;
    const char *client_prio = data->client_prio;
    int channel[2];
    Error *err = NULL;
    bool ok;

    if ((data->server_require || data->client_require ||
         data->client_mixed) && test_skip_unless_available()) {
        return;
    }
    if (data->need_group && !library_has_group(data->need_group)) {
        g_test_skip("GnuTLS does not offer the group this test needs");
        return;
    }

    if (data->client_mixed) {
        g_auto(GStrv) groups = qcrypto_tls_pq_kex_groups();
        mixed_prio = g_strdup_printf("NORMAL:-GROUP-ALL:+GROUP-%s"
                                     ":+GROUP-X25519", groups[0]);
        client_prio = mixed_prio;
    }

    g_assert(qemu_socketpair(AF_UNIX, SOCK_STREAM, 0, channel) == 0);
    qemu_set_blocking(channel[0], false, &error_abort);
    qemu_set_blocking(channel[1], false, &error_abort);

    serverCreds = test_creds_new(data->type,
                                 QCRYPTO_TLS_CREDS_ENDPOINT_SERVER,
                                 data->server_prio, data->server_require);
    clientCreds = test_creds_new(data->type,
                                 QCRYPTO_TLS_CREDS_ENDPOINT_CLIENT,
                                 client_prio, data->client_require);

    serverSess = qcrypto_tls_session_new(serverCreds, NULL, NULL,
                                         QCRYPTO_TLS_CREDS_ENDPOINT_SERVER,
                                         &error_abort);
    clientSess = qcrypto_tls_session_new(
        clientCreds, data->type == CREDS_X509 ? "qemu.org" : NULL, NULL,
        QCRYPTO_TLS_CREDS_ENDPOINT_CLIENT,
        data->need_group ? &err : &error_abort);
    if (!clientSess) {
        /*
         * GnuTLS 3.8.14 lists pure ML-KEM groups but refuses a priority
         * string offering only them, so such a peer cannot even be
         * built.  Nothing to test then.
         */
        g_test_message("client session: %s", error_get_pretty(err));
        g_test_skip("GnuTLS cannot build a peer offering only that group");
        error_free(err);
        qcrypto_tls_session_free(serverSess);
        object_unparent(OBJECT(serverCreds));
        object_unparent(OBJECT(clientCreds));
        close(channel[0]);
        close(channel[1]);
        return;
    }

    qcrypto_tls_session_set_callbacks(serverSess, testWrite, testRead,
                                      &channel[0]);
    qcrypto_tls_session_set_callbacks(clientSess, testWrite, testRead,
                                      &channel[1]);

    ok = test_run_handshake(serverSess, clientSess);
    g_assert_cmpint(ok, ==, data->expect_success);

    if (ok) {
        g_autofree char *sgroup = qcrypto_tls_session_get_kex_group(
            serverSess);
        g_autofree char *cgroup = qcrypto_tls_session_get_kex_group(
            clientSess);

        g_test_message("negotiated group: server=%s client=%s",
                       sgroup ? sgroup : "<none>",
                       cgroup ? cgroup : "<none>");
        g_assert_nonnull(sgroup);
        g_assert_cmpstr(sgroup, ==, cgroup);
        if (data->server_require || data->client_require) {
            g_assert_true(qcrypto_tls_pq_kex_is_hybrid_group(sgroup));
        }
    }

    qcrypto_tls_session_free(serverSess);
    qcrypto_tls_session_free(clientSess);
    object_unparent(OBJECT(serverCreds));
    object_unparent(OBJECT(clientCreds));
    close(channel[0]);
    close(channel[1]);
}

/* With no hybrid group in GnuTLS, requiring one must fail loudly. */
static void test_pq_unavailable(void)
{
    QCryptoTLSCreds *creds;
    QCryptoTLSSession *sess;
    Error *err = NULL;

    if (qcrypto_tls_pq_kex_available()) {
        g_test_skip("GnuTLS offers hybrid ML-KEM groups");
        return;
    }

    creds = test_creds_new(CREDS_X509, QCRYPTO_TLS_CREDS_ENDPOINT_SERVER,
                           "NORMAL", true);
    sess = qcrypto_tls_session_new(creds, NULL, NULL,
                                   QCRYPTO_TLS_CREDS_ENDPOINT_SERVER, &err);
    g_assert_null(sess);
    g_assert_nonnull(err);
    g_test_message("%s", error_get_pretty(err));
    g_assert_nonnull(strstr(error_get_pretty(err), "no hybrid ML-KEM group"));
    error_free(err);
    object_unparent(OBJECT(creds));
}

/* TLS 1.3 has no anonymous mode, so anon creds cannot be PQ. */
static void test_pq_anon_refused(void)
{
    Object *creds;
    QCryptoTLSSession *sess;
    Error *err = NULL;

    creds = object_new_with_props(
        TYPE_QCRYPTO_TLS_CREDS_ANON, object_get_objects_root(),
        "pqtestanon", &error_abort,
        "endpoint", "server",
        "require-pq-kex", "on",
        NULL);
    sess = qcrypto_tls_session_new(QCRYPTO_TLS_CREDS(creds), NULL, NULL,
                                   QCRYPTO_TLS_CREDS_ENDPOINT_SERVER, &err);
    g_assert_null(sess);
    g_assert_nonnull(err);
    error_free(err);
    object_unparent(creds);
}

static void test_pq_groups(void)
{
    g_auto(GStrv) groups = qcrypto_tls_pq_kex_groups();
    size_t i;

    g_assert_nonnull(groups);
    for (i = 0; groups[i]; i++) {
        g_test_message("hybrid group: %s", groups[i]);
        g_assert_true(qcrypto_tls_pq_kex_is_hybrid_group(groups[i]));
    }
    g_assert_cmpint(i > 0, ==, qcrypto_tls_pq_kex_available());

    g_assert_true(qcrypto_tls_pq_kex_is_hybrid_group("X25519-MLKEM768"));
    g_assert_true(qcrypto_tls_pq_kex_is_hybrid_group("SECP384R1-MLKEM1024"));
    g_assert_false(qcrypto_tls_pq_kex_is_hybrid_group("X25519"));
    g_assert_false(qcrypto_tls_pq_kex_is_hybrid_group("MLKEM768"));
    g_assert_false(qcrypto_tls_pq_kex_is_hybrid_group("MLKEM1024"));
    g_assert_false(qcrypto_tls_pq_kex_is_hybrid_group("FFDHE2048"));
    g_assert_false(qcrypto_tls_pq_kex_is_hybrid_group(NULL));
}

static void link_or_die(const char *from, const char *to)
{
    unlink(to);
    g_assert(link(from, to) == 0);
}

#define ADD_TEST(path, ...)                                             \
    do {                                                                \
        static const PQTestData d = { __VA_ARGS__ };                    \
        g_test_add_data_func("/qcrypto/tlssession-pq/" path, &d,        \
                             test_pq_session);                          \
    } while (0)

int main(int argc, char **argv)
{
    int ret;

    module_call_init(MODULE_INIT_QOM);
    g_test_init(&argc, &argv, NULL);

    if (getenv("QEMU_TEST_REQUIRE_PQ_TLS") &&
        !qcrypto_tls_pq_kex_available()) {
        g_printerr("QEMU_TEST_REQUIRE_PQ_TLS is set, but GnuTLS %s "
                   "offers no hybrid ML-KEM group\n",
                   gnutls_check_version(NULL));
        return EXIT_FAILURE;
    }

    g_mkdir_with_parents(SERVER_DIR, 0700);
    g_mkdir_with_parents(CLIENT_DIR, 0700);

    test_tls_init(KEYFILE);
    test_tls_psk_init(PSKFILE);

    TLS_ROOT_REQ_SIMPLE(cacertreq, CACERT);
    TLS_CERT_REQ_SIMPLE_SERVER(servercertreq, cacertreq,
                               SERVER_DIR QCRYPTO_TLS_CREDS_X509_SERVER_CERT,
                               "qemu.org", NULL);
    TLS_CERT_REQ_SIMPLE_CLIENT(clientcertreq, cacertreq,
                               QCRYPTO_TLS_TEST_CLIENT_NAME,
                               CLIENT_DIR QCRYPTO_TLS_CREDS_X509_CLIENT_CERT);
    link_or_die(CACERT, SERVER_DIR QCRYPTO_TLS_CREDS_X509_CA_CERT);
    link_or_die(CACERT, CLIENT_DIR QCRYPTO_TLS_CREDS_X509_CA_CERT);
    link_or_die(KEYFILE, SERVER_DIR QCRYPTO_TLS_CREDS_X509_SERVER_KEY);
    link_or_die(KEYFILE, CLIENT_DIR QCRYPTO_TLS_CREDS_X509_CLIENT_KEY);

    g_test_add_func("/qcrypto/tlssession-pq/groups", test_pq_groups);
    g_test_add_func("/qcrypto/tlssession-pq/unavailable",
                    test_pq_unavailable);
    g_test_add_func("/qcrypto/tlssession-pq/anon-refused",
                    test_pq_anon_refused);

    /* Neither side requires PQ: still works, group is recorded */
    ADD_TEST("x509/no-policy", CREDS_X509,
             "NORMAL", false, "NORMAL", false, false, true);
    /* Both sides require PQ */
    ADD_TEST("x509/both-require", CREDS_X509,
             "NORMAL", true, "NORMAL", true, false, true);
    /* Only the server requires it; client is plain NORMAL + hybrid */
    ADD_TEST("x509/server-require-client-mixed", CREDS_X509,
             "NORMAL", true, NULL, false, true, true);
    /* A classical-only peer is refused, whichever side requires PQ */
    ADD_TEST("x509/server-require-client-classical", CREDS_X509,
             "NORMAL", true, PRIO_CLASSICAL, false, false, false);
    ADD_TEST("x509/client-require-server-classical", CREDS_X509,
             PRIO_CLASSICAL, false, "NORMAL", true, false, false);
    /* A TLS 1.2-only peer is refused */
    ADD_TEST("x509/server-require-client-tls12", CREDS_X509,
             "NORMAL", true, PRIO_TLS12, false, false, false);
    ADD_TEST("x509/client-require-server-tls12", CREDS_X509,
             PRIO_TLS12, false, "NORMAL", true, false, false);
    /* Pure ML-KEM (no classical half) is not accepted as hybrid */
    ADD_TEST("x509/server-require-client-pure-mlkem", CREDS_X509,
             "NORMAL", true, PRIO_PURE_MLKEM, false, false, false,
             "MLKEM768");
    /* PSK: psk_dhe_ke over a hybrid group; psk_ke-only peer refused */
    ADD_TEST("psk/both-require", CREDS_PSK,
             "NORMAL", true, "NORMAL", true, false, true);
    ADD_TEST("psk/server-require-client-classical", CREDS_PSK,
             "NORMAL", true, PRIO_CLASSICAL, false, false, false);

    ret = g_test_run();

    test_tls_discard_cert(&clientcertreq);
    test_tls_discard_cert(&servercertreq);
    test_tls_discard_cert(&cacertreq);
    unlink(SERVER_DIR QCRYPTO_TLS_CREDS_X509_CA_CERT);
    unlink(CLIENT_DIR QCRYPTO_TLS_CREDS_X509_CA_CERT);
    unlink(SERVER_DIR QCRYPTO_TLS_CREDS_X509_SERVER_KEY);
    unlink(CLIENT_DIR QCRYPTO_TLS_CREDS_X509_CLIENT_KEY);
    rmdir(SERVER_DIR);
    rmdir(CLIENT_DIR);
    test_tls_psk_cleanup(PSKFILE);
    test_tls_cleanup(KEYFILE);
    rmdir(WORKDIR);

    return ret == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
