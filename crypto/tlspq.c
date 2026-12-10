/*
 * QEMU crypto TLS post-quantum key exchange policy
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "crypto/tlspq.h"
#include "qapi/qapi-commands-crypto.h"

#ifdef CONFIG_GNUTLS
#include <gnutls/gnutls.h>
#endif

/*
 * Preferred order.  X25519MLKEM768 is the hybrid that every major
 * TLS stack (including QuantaVirt's own rustls based agent) offers
 * first, so put it first.  Any other hybrid group the library knows
 * about is appended after these.
 */
static const char *const qcrypto_tls_pq_kex_preferred[] = {
    "X25519-MLKEM768",
    "SECP256R1-MLKEM768",
    "SECP384R1-MLKEM1024",
    NULL,
};

/*
 * A hybrid group pairs a classical (EC)DH group with ML-KEM, and GnuTLS
 * names it "<classical>-MLKEM<n>".  GnuTLS 3.8.10+ also offers pure
 * ML-KEM groups ("MLKEM768", "MLKEM1024"); those are deliberately not
 * accepted, so the session keeps classical security even if ML-KEM or
 * its implementation turns out to be broken.
 */
bool qcrypto_tls_pq_kex_is_hybrid_group(const char *name)
{
    g_autofree char *upper = NULL;
    const char *kem;

    if (!name) {
        return false;
    }
    upper = g_ascii_strup(name, -1);
    kem = strstr(upper, "-MLKEM");
    return kem != NULL && kem != upper;
}

#ifdef CONFIG_GNUTLS

char **qcrypto_tls_pq_kex_groups(void)
{
    const gnutls_group_t *groups = gnutls_group_list();
    g_autoptr(GPtrArray) avail = g_ptr_array_new();
    GPtrArray *ret = g_ptr_array_new();
    size_t i, j;

    for (i = 0; groups && groups[i]; i++) {
        const char *name = gnutls_group_get_name(groups[i]);
        if (qcrypto_tls_pq_kex_is_hybrid_group(name)) {
            g_ptr_array_add(avail, (gpointer)name);
        }
    }

    for (i = 0; qcrypto_tls_pq_kex_preferred[i]; i++) {
        for (j = 0; j < avail->len; j++) {
            const char *name = g_ptr_array_index(avail, j);
            if (name && g_ascii_strcasecmp(name,
                                           qcrypto_tls_pq_kex_preferred[i])
                == 0) {
                g_ptr_array_add(ret, g_strdup(name));
                g_ptr_array_index(avail, j) = NULL;
            }
        }
    }
    for (j = 0; j < avail->len; j++) {
        const char *name = g_ptr_array_index(avail, j);
        if (name) {
            g_ptr_array_add(ret, g_strdup(name));
        }
    }

    g_ptr_array_add(ret, NULL);
    return (char **)g_ptr_array_free(ret, false);
}

char *qcrypto_tls_pq_kex_priority(const char *base, Error **errp)
{
    g_auto(GStrv) groups = qcrypto_tls_pq_kex_groups();
    GString *prio;
    size_t i;

    if (!groups[0]) {
        error_setg(errp,
                   "post-quantum TLS key exchange is required, but GnuTLS "
                   "%s offers no hybrid ML-KEM group (GnuTLS 3.8.10 or "
                   "newer built with leancrypto is needed)",
                   gnutls_check_version(NULL));
        return NULL;
    }

    /*
     * Hybrid groups only exist in TLS 1.3.  Drop the plain PSK key
     * exchange too: in TLS 1.3 it maps to the psk_ke mode, which
     * performs no key exchange at all.  ECDHE-PSK and DHE-PSK
     * (psk_dhe_ke) stay, and are limited to the hybrid groups.
     */
    prio = g_string_new(base);
    g_string_append(prio, ":-VERS-ALL:+VERS-TLS1.3:-PSK:-GROUP-ALL");
    for (i = 0; groups[i]; i++) {
        g_string_append_printf(prio, ":+GROUP-%s", groups[i]);
    }
    return g_string_free(prio, false);
}

#else /* ! CONFIG_GNUTLS */

char **qcrypto_tls_pq_kex_groups(void)
{
    return g_new0(char *, 1);
}

char *qcrypto_tls_pq_kex_priority(const char *base G_GNUC_UNUSED,
                                  Error **errp)
{
    error_setg(errp, "TLS requires GNUTLS support");
    return NULL;
}

#endif /* ! CONFIG_GNUTLS */

bool qcrypto_tls_pq_kex_available(void)
{
    g_auto(GStrv) groups = qcrypto_tls_pq_kex_groups();

    return groups[0] != NULL;
}

TlsCapabilities *qmp_query_tls_capabilities(Error **errp)
{
    TlsCapabilities *caps = g_new0(TlsCapabilities, 1);
    g_auto(GStrv) groups = qcrypto_tls_pq_kex_groups();
    strList **tail = &caps->pq_kex_groups;
    size_t i;

#ifdef CONFIG_GNUTLS
    caps->library_version = g_strdup(gnutls_check_version(NULL));
#else
    caps->library_version = g_strdup("");
#endif
    for (i = 0; groups[i]; i++) {
        QAPI_LIST_APPEND(tail, g_strdup(groups[i]));
    }
    caps->pq_kex_available = groups[0] != NULL;
    return caps;
}
