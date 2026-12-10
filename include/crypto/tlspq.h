/*
 * QEMU crypto TLS post-quantum key exchange policy
 *
 * Copyright (c) 2026 Dyber, Inc.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#ifndef QCRYPTO_TLSPQ_H
#define QCRYPTO_TLSPQ_H

/*
 * QuantaVirt extension: helpers used when a tls-creds object has
 * "require-pq-kex=on".  The TLS session is then restricted to TLS 1.3
 * with hybrid ML-KEM key exchange groups (for example X25519MLKEM768,
 * RFC 10024), and a handshake that ends up with any other key exchange
 * is refused.
 */

/**
 * qcrypto_tls_pq_kex_is_hybrid_group:
 * @name: a GnuTLS group name, as returned by gnutls_group_get_name(),
 *        or NULL
 *
 * Returns: true if @name is a post-quantum hybrid key exchange group,
 * that is a classical (EC)DH group combined with ML-KEM such as
 * "X25519-MLKEM768".  Pure ML-KEM groups ("MLKEM768") return false.
 */
bool qcrypto_tls_pq_kex_is_hybrid_group(const char *name);

/**
 * qcrypto_tls_pq_kex_groups:
 *
 * List the post-quantum hybrid key exchange groups offered by the
 * GnuTLS library QEMU is running with, most preferred first.
 *
 * Returns: a NULL terminated list of group names, to be released
 * with g_strfreev(); the list is empty when the library offers none.
 */
char **qcrypto_tls_pq_kex_groups(void);

/**
 * qcrypto_tls_pq_kex_available:
 *
 * Returns: true if the GnuTLS library offers at least one
 * post-quantum hybrid key exchange group.
 */
bool qcrypto_tls_pq_kex_available(void);

/**
 * qcrypto_tls_pq_kex_priority:
 * @base: the GnuTLS priority string the credentials would use
 * @errp: pointer to a NULL-initialized error object
 *
 * Build a priority string from @base that only allows TLS 1.3, only
 * allows the hybrid groups from qcrypto_tls_pq_kex_groups(), and
 * disables pure-PSK (psk_ke) handshakes that skip key exchange.
 *
 * Returns: the new priority string, to be released with g_free(),
 * or NULL with @errp set if GnuTLS offers no hybrid group.
 */
char *qcrypto_tls_pq_kex_priority(const char *base, Error **errp);

#endif /* QCRYPTO_TLSPQ_H */
