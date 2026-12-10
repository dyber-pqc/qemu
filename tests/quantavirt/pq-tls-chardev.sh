#!/usr/bin/env bash
#
# QuantaVirt end-to-end check of require-pq-kex on a real QEMU binary.
#
# Starts qemu-system-* with a TLS chardev socket server whose tls-creds
# object has require-pq-kex=on, then connects with gnutls-cli:
#   1. offering only classical groups       -> must be refused
#   2. offering a TLS 1.2-only handshake    -> must be refused
#   3. offering the X25519MLKEM768 hybrid   -> must succeed
# and checks that QEMU's qcrypto_tls_session_kex trace event logged the
# negotiated hybrid group.
#
# Usage: pq-tls-chardev.sh QEMU_BINARY GNUTLS_BIN_DIR
#
# Copyright (c) 2026 Dyber, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later

set -euo pipefail

QEMU=$1
GNUTLS_BIN=$2
CERTTOOL="$GNUTLS_BIN/certtool"
CLI="$GNUTLS_BIN/gnutls-cli"

work=$(mktemp -d)
qemu_pid=
cleanup() {
    if [ -n "$qemu_pid" ]; then
        kill "$qemu_pid" 2>/dev/null || true
        wait "$qemu_pid" 2>/dev/null || true
    fi
    rm -rf "$work"
}
trap cleanup EXIT

creds="$work/creds"
mkdir -p "$creds"

cat > "$work/ca.info" <<EOF
cn = QuantaVirt test CA
ca
cert_signing_key
expiration_days = 2
EOF
cat > "$work/server.info" <<EOF
organization = QuantaVirt
cn = localhost
dns_name = localhost
ip_address = 127.0.0.1
tls_www_server
signing_key
encryption_key
expiration_days = 2
EOF

"$CERTTOOL" --generate-privkey --outfile "$work/ca-key.pem" 2>/dev/null
"$CERTTOOL" --generate-self-signed --load-privkey "$work/ca-key.pem" \
    --template "$work/ca.info" --outfile "$creds/ca-cert.pem" 2>/dev/null
"$CERTTOOL" --generate-privkey --outfile "$creds/server-key.pem" 2>/dev/null
"$CERTTOOL" --generate-certificate --load-privkey "$creds/server-key.pem" \
    --load-ca-certificate "$creds/ca-cert.pem" \
    --load-ca-privkey "$work/ca-key.pem" \
    --template "$work/server.info" --outfile "$creds/server-cert.pem" \
    2>/dev/null

port=$((20000 + RANDOM % 20000))
log="$work/qemu.log"
tlsopts="verify-peer=off,require-pq-kex=on"
sockopts="server=on,wait=off,tls-creds=tls0"

"$QEMU" -machine none -display none -nodefaults \
    -trace "qcrypto_tls_session_kex" \
    -object "tls-creds-x509,id=tls0,dir=$creds,endpoint=server,$tlsopts" \
    -chardev "socket,id=c0,host=127.0.0.1,port=$port,$sockopts" \
    -monitor none -serial none -parallel none \
    >"$log" 2>&1 &
qemu_pid=$!

for _ in $(seq 1 100); do
    if ss -ltn | grep -q "127.0.0.1:$port "; then
        break
    fi
    if ! kill -0 "$qemu_pid" 2>/dev/null; then
        echo "QEMU exited early:"; cat "$log"; exit 1
    fi
    sleep 0.1
done

connect() {
    local prio=$1
    timeout 20 "$CLI" --x509cafile "$creds/ca-cert.pem" \
        --priority "$prio" -p "$port" localhost </dev/null 2>&1
}

fail=0

echo "== classical-only client (must be refused)"
classical="NORMAL:-GROUP-ALL:+GROUP-X25519:+GROUP-SECP256R1"
if out=$(connect "$classical"); then
    echo "$out"
    echo "FAIL: classical-only client completed a handshake"
    fail=1
else
    echo "$out" | grep -i -E "handshake|error|fail" | head -5
    echo "ok: refused"
fi

echo "== TLS 1.2-only client (must be refused)"
if out=$(connect "NORMAL:-VERS-ALL:+VERS-TLS1.2"); then
    echo "$out"
    echo "FAIL: TLS 1.2 client completed a handshake"
    fail=1
else
    echo "$out" | grep -i -E "handshake|error|fail" | head -5
    echo "ok: refused"
fi

echo "== hybrid X25519MLKEM768 client (must succeed)"
hybrid="NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+GROUP-X25519-MLKEM768"
if out=$(connect "$hybrid"); then
    echo "$out" | grep -E "Description|Handshake was completed" || true
    if echo "$out" | grep -q "MLKEM768"; then
        echo "ok: hybrid group negotiated"
    else
        echo "$out"
        echo "FAIL: handshake completed but MLKEM768 not reported"
        fail=1
    fi
else
    echo "$out"
    echo "FAIL: hybrid client was refused"
    fail=1
fi

# Give QEMU a moment to flush its trace output
sleep 0.5
echo "== QEMU log"
cat "$log"
want="qcrypto_tls_session_kex .*group=X25519-MLKEM768 .*post_quantum=1"
if grep -E "$want required=1" "$log" >/dev/null; then
    echo "ok: QEMU logged the negotiated hybrid group"
else
    echo "FAIL: QEMU did not log the negotiated hybrid group"
    fail=1
fi
if grep -E "qcrypto_tls_session_kex .*post_quantum=0" "$log" >/dev/null; then
    echo "FAIL: QEMU logged a classical key exchange on a PQ-required socket"
    fail=1
fi

exit $fail
