/*
 * QTest: QuantaVirt post-quantum TLS reporting over QMP
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "libqtest.h"
#include "qobject/qdict.h"
#include "qobject/qlist.h"
#include "qobject/qstring.h"
#include <gnutls/gnutls.h>

/* Same rule as qcrypto_tls_pq_kex_is_hybrid_group() */
static bool group_is_hybrid(const char *name)
{
    const char *kem = name ? strstr(name, "-MLKEM") : NULL;

    return kem && kem != name;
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

static bool library_has_hybrid(void)
{
    const gnutls_group_t *groups = gnutls_group_list();
    size_t i;

    for (i = 0; groups && groups[i]; i++) {
        if (group_is_hybrid(gnutls_group_get_name(groups[i]))) {
            return true;
        }
    }
    return false;
}

/*
 * query-tls-capabilities must describe the GnuTLS QEMU runs with.  The
 * test binary is linked against the same library, so compare with it.
 */
static void test_query_tls_capabilities(void)
{
    QTestState *qts = qtest_init("-machine none");
    QDict *ret = qtest_qmp_assert_success_ref(
        qts, "{ 'execute': 'query-tls-capabilities' }");
    QList *groups = qdict_get_qlist(ret, "pq-kex-groups");
    bool avail = qdict_get_bool(ret, "pq-kex-available");
    const QListEntry *entry;
    size_t n = 0;

    g_test_message("library-version=%s pq-kex-available=%d",
                   qdict_get_str(ret, "library-version"), avail);
    g_assert_cmpstr(qdict_get_str(ret, "library-version"), ==,
                    gnutls_check_version(NULL));
    g_assert_cmpint(avail, ==, library_has_hybrid());

    QLIST_FOREACH_ENTRY(groups, entry) {
        const char *name =
            qstring_get_str(qobject_to(QString, qlist_entry_obj(entry)));

        g_test_message("pq-kex-groups[%zu]=%s", n, name);
        g_assert_true(group_is_hybrid(name));
        if (n == 0 && library_has_group("X25519-MLKEM768")) {
            g_assert_cmpstr(name, ==, "X25519-MLKEM768");
        }
        n++;
    }
    g_assert_cmpint(avail, ==, n > 0);

    qobject_unref(ret);
    qtest_quit(qts);
}

/* The QAPI schema accepts require-pq-kex and QOM reports it back */
static void test_require_pq_kex_property(void)
{
    QTestState *qts = qtest_init("-machine none");
    QDict *ret;

    qtest_qmp_assert_success(qts,
                             "{ 'execute': 'object-add',"
                             "  'arguments': { 'qom-type': 'tls-creds-anon',"
                             "                 'id': 'tls0',"
                             "                 'endpoint': 'server',"
                             "                 'require-pq-kex': true } }");
    ret = qtest_qmp(qts, "{ 'execute': 'qom-get',"
                         "  'arguments': { 'path': '/objects/tls0',"
                         "                 'property': 'require-pq-kex' } }");
    g_assert_true(qdict_get_bool(ret, "return"));
    qobject_unref(ret);

    /* Default is off */
    qtest_qmp_assert_success(qts,
                             "{ 'execute': 'object-add',"
                             "  'arguments': { 'qom-type': 'tls-creds-anon',"
                             "                 'id': 'tls1',"
                             "                 'endpoint': 'server' } }");
    ret = qtest_qmp(qts, "{ 'execute': 'qom-get',"
                         "  'arguments': { 'path': '/objects/tls1',"
                         "                 'property': 'require-pq-kex' } }");
    g_assert_false(qdict_get_bool(ret, "return"));
    qobject_unref(ret);

    qtest_quit(qts);
}

int main(int argc, char **argv)
{
    g_test_init(&argc, &argv, NULL);

    qtest_add_func("/quantavirt/tls/query-tls-capabilities",
                   test_query_tls_capabilities);
    qtest_add_func("/quantavirt/tls/require-pq-kex-property",
                   test_require_pq_kex_property);

    return g_test_run();
}
