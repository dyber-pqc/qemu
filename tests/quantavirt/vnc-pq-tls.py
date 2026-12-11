#!/usr/bin/env python3
#
# QuantaVirt end-to-end check of require-pq-kex on QEMU's VNC server.
#
# Starts qemu-system-x86_64 with a VeNCrypt X509 VNC server and checks:
#
#   A. require-pq-kex=off: a classical TLS client (Python's OpenSSL)
#      connects, and query-vnc reports the key exchange group it
#      negotiated in "tls-kex-group".
#   B. require-pq-kex=on: the same classical client is refused.
#   C. (--gnutls-cli) require-pq-kex=on: gnutls-cli offering
#      X25519MLKEM768 completes the handshake, and query-vnc reports
#      X25519-MLKEM768.
#   D. (--quantavnc) require-pq-kex=on: the QuantaVNC viewer, run under
#      Xvfb with a post-quantum GnuTLS (--pq-libdir), connects with
#      VeNCrypt X509None, completes the RFB initialisation, and both
#      ends report X25519-MLKEM768.
#   E. (--quantavnc) require-pq-kex=on: the same viewer binary with the
#      distro GnuTLS, which has no ML-KEM and so offers classical groups
#      only, is refused.
#
# For C, this script does the plain-text RFB/VeNCrypt preamble itself
# and then relays the socket to gnutls-cli, which only speaks TLS.
# D and E use the real viewer end to end (scripts/quantavirt/
# build-quantavnc-viewer.sh builds it).
#
# Copyright (c) 2026 Dyber, Inc.
# SPDX-License-Identifier: GPL-2.0-or-later

import argparse
import json
import os
import random
import select
import signal
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

VENCRYPT = 19
VENCRYPT_X509NONE = 260


def log(msg):
    print(msg, flush=True)


def recvn(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError('connection closed after %d of %d bytes'
                                  % (len(buf), n))
        buf += chunk
    return buf


def vencrypt_preamble(sock):
    """Plain-text RFB 3.8 + VeNCrypt 0.2 negotiation up to the TLS start"""
    version = recvn(sock, 12)
    if not version.startswith(b'RFB 003.'):
        raise RuntimeError('not an RFB server: %r' % version)
    sock.sendall(b'RFB 003.008\n')
    ntypes = recvn(sock, 1)[0]
    if ntypes == 0:
        reason_len = struct.unpack('>I', recvn(sock, 4))[0]
        raise RuntimeError('server refused: %r' % recvn(sock, reason_len))
    types = recvn(sock, ntypes)
    if VENCRYPT not in types:
        raise RuntimeError('VeNCrypt not offered: %r' % list(types))
    sock.sendall(bytes([VENCRYPT]))
    recvn(sock, 2)                      # server VeNCrypt version
    sock.sendall(bytes([0, 2]))
    if recvn(sock, 1)[0] != 0:
        raise RuntimeError('VeNCrypt version 0.2 refused')
    nsub = recvn(sock, 1)[0]
    subtypes = struct.unpack('>%dI' % nsub, recvn(sock, 4 * nsub))
    if VENCRYPT_X509NONE not in subtypes:
        raise RuntimeError('X509None not offered: %r' % (subtypes,))
    sock.sendall(struct.pack('>I', VENCRYPT_X509NONE))
    if recvn(sock, 1)[0] != 1:
        raise RuntimeError('X509None subtype refused')


class QMP:
    def __init__(self, path):
        deadline = time.time() + 30
        while True:
            try:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.connect(path)
                break
            except OSError:
                self.sock.close()
                if time.time() > deadline:
                    raise
                time.sleep(0.1)
        self.file = self.sock.makefile('rw')
        self._read()                    # greeting
        self.cmd('qmp_capabilities')

    def _read(self):
        while True:
            line = self.file.readline()
            if not line:
                raise ConnectionError('QMP connection closed')
            msg = json.loads(line)
            if 'event' not in msg:
                return msg

    def cmd(self, name, **args):
        self.file.write(json.dumps({'execute': name, 'arguments': args}))
        self.file.write('\n')
        self.file.flush()
        rsp = self._read()
        if 'error' in rsp:
            raise RuntimeError('%s: %s' % (name, rsp['error']))
        return rsp['return']

    def close(self):
        self.sock.close()


def free_vnc_display():
    for _ in range(100):
        display = random.randint(100, 2000)
        s = socket.socket()
        try:
            s.bind(('127.0.0.1', 5900 + display))
            return display
        except OSError:
            continue
        finally:
            s.close()
    raise RuntimeError('no free VNC port')


def make_certs(certtool, work):
    creds = os.path.join(work, 'creds')
    os.makedirs(creds)
    with open(os.path.join(work, 'ca.info'), 'w') as f:
        f.write('cn = QuantaVirt test CA\nca\ncert_signing_key\n'
                'expiration_days = 2\n')
    with open(os.path.join(work, 'server.info'), 'w') as f:
        f.write('organization = QuantaVirt\ncn = localhost\n'
                'dns_name = localhost\nip_address = 127.0.0.1\n'
                'tls_www_server\nsigning_key\nencryption_key\n'
                'expiration_days = 2\n')

    def run(*args):
        subprocess.run([certtool] + list(args), check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    cakey = os.path.join(work, 'ca-key.pem')
    run('--generate-privkey', '--outfile', cakey)
    run('--generate-self-signed', '--load-privkey', cakey,
        '--template', os.path.join(work, 'ca.info'),
        '--outfile', os.path.join(creds, 'ca-cert.pem'))
    run('--generate-privkey', '--outfile',
        os.path.join(creds, 'server-key.pem'))
    run('--generate-certificate',
        '--load-privkey', os.path.join(creds, 'server-key.pem'),
        '--load-ca-certificate', os.path.join(creds, 'ca-cert.pem'),
        '--load-ca-privkey', cakey,
        '--template', os.path.join(work, 'server.info'),
        '--outfile', os.path.join(creds, 'server-cert.pem'))
    return creds


class Qemu:
    def __init__(self, binary, work, creds, require, name):
        self.display = free_vnc_display()
        self.port = 5900 + self.display
        qmp_path = os.path.join(work, name + '.qmp')
        self.log_path = os.path.join(work, name + '.log')
        tls = ('tls-creds-x509,id=tls0,dir=%s,endpoint=server,'
               'verify-peer=off,require-pq-kex=%s'
               % (creds, 'on' if require else 'off'))
        args = [binary, '-machine', 'pc', '-accel', 'tcg', '-S',
                '-nodefaults', '-vga', 'std',
                '-trace', 'qcrypto_tls_session_kex',
                '-trace', 'vnc_msg_client_set_encodings',
                '-object', tls,
                '-vnc', '127.0.0.1:%d,tls-creds=tls0' % self.display,
                '-qmp', 'unix:%s,server=on,wait=off' % qmp_path,
                '-monitor', 'none', '-serial', 'none', '-parallel', 'none']
        self.logf = open(self.log_path, 'w')
        self.proc = subprocess.Popen(args, stdout=self.logf,
                                     stderr=subprocess.STDOUT)
        self.qmp = QMP(qmp_path)

    def vnc_clients(self):
        return self.qmp.cmd('query-vnc').get('clients', [])

    def wait_kex_group(self, timeout=10):
        deadline = time.time() + timeout
        while time.time() < deadline:
            for client in self.vnc_clients():
                if client.get('tls-kex-group'):
                    return client['tls-kex-group']
            time.sleep(0.1)
        return None

    def stop(self):
        try:
            self.qmp.cmd('quit')
        except Exception:
            pass
        self.qmp.close()
        try:
            self.proc.wait(10)
        except subprocess.TimeoutExpired:
            self.proc.kill()
        self.logf.close()
        with open(self.log_path) as f:
            return f.read()


def python_client(port, cafile):
    """Classical TLS VeNCrypt client; returns after ServerInit"""
    sock = socket.create_connection(('127.0.0.1', port), timeout=20)
    vencrypt_preamble(sock)
    ctx = ssl.create_default_context(cafile=cafile)
    tls = ctx.wrap_socket(sock, server_hostname='localhost')
    if struct.unpack('>I', recvn(tls, 4))[0] != 0:
        raise RuntimeError('security result: failed')
    tls.sendall(b'\x01')                # ClientInit, shared
    width, height = struct.unpack('>HH', recvn(tls, 4))
    recvn(tls, 16)                      # pixel format
    name_len = struct.unpack('>I', recvn(tls, 4))[0]
    recvn(tls, name_len)
    return tls, (width, height)


def relay(a, b, stop):
    socks = [a, b]
    try:
        while not stop.is_set():
            ready, _, _ = select.select(socks, [], [], 0.2)
            for s in ready:
                data = s.recv(65536)
                if not data:
                    return
                (b if s is a else a).sendall(data)
    except OSError:
        return


def gnutls_cli_client(cli, port, cafile, priority, qemu):
    """VeNCrypt preamble here, TLS by gnutls-cli through a local relay.

    Returns (completed, gnutls-cli output, kex group seen by query-vnc).
    """
    upstream = socket.create_connection(('127.0.0.1', port), timeout=20)
    vencrypt_preamble(upstream)
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen(1)
    lport = listener.getsockname()[1]
    proc = subprocess.Popen(
        [cli, '--x509cafile', cafile, '--verify-hostname', 'localhost',
         '--priority', priority, '-p', str(lport), '127.0.0.1'],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT)
    killer = threading.Timer(60, proc.kill)
    killer.start()
    listener.settimeout(30)
    downstream, _ = listener.accept()
    stop = threading.Event()
    t = threading.Thread(target=relay, args=(downstream, upstream, stop))
    t.start()

    output = b''
    completed = False
    deadline = time.time() + 30
    while time.time() < deadline:
        line = proc.stdout.readline()
        if not line:
            break
        output += line
        if b'Handshake was completed' in line:
            completed = True
            break
    group = qemu.wait_kex_group() if completed else None
    proc.stdin.close()                  # gnutls-cli sends close_notify
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    output += proc.stdout.read() or b''
    killer.cancel()
    stop.set()
    t.join()
    for s in (downstream, upstream, listener):
        s.close()
    return completed, output.decode(errors='replace'), group


def quantavnc_client(xvfb_run, viewer, port, cafile, libdir, work,
                     qemu=None, timeout=40):
    """Run the QuantaVNC viewer against port until it finishes the RFB
    initialisation, exits, or timeout passes.

    libdir, if set, goes into the viewer's LD_LIBRARY_PATH (the
    post-quantum GnuTLS); otherwise it uses the system libraries.
    Returns (log, initialised, kex group seen by query-vnc).
    """
    home = tempfile.mkdtemp(dir=work)
    env = dict(os.environ, HOME=home)
    env.pop('LD_LIBRARY_PATH', None)
    run_env = ['env']
    if libdir:
        run_env.append('LD_LIBRARY_PATH=' + libdir)
    cmd = [xvfb_run, '-a'] + run_env + [
        viewer, '-SecurityTypes', 'X509None', '-X509CA', cafile,
        '-AlertOnFatalError=0', '-ReconnectOnError=0',
        '-Log', '*:stderr:100', 'localhost::%d' % port]
    log('$ ' + ' '.join(cmd))
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT,
                            start_new_session=True)
    lines = []
    initialised = threading.Event()

    def reader():
        for raw in proc.stdout:
            line = raw.decode(errors='replace').rstrip()
            lines.append(line)
            if 'Initialisation done' in line:
                initialised.set()

    t = threading.Thread(target=reader)
    t.start()
    deadline = time.time() + timeout
    while time.time() < deadline and proc.poll() is None:
        if initialised.wait(0.2):
            break
    group = None
    if initialised.is_set() and qemu:
        group = qemu.wait_kex_group()
        time.sleep(1)                   # let SetEncodings reach QEMU
    if proc.poll() is None:
        os.killpg(proc.pid, signal.SIGTERM)
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
    t.join(10)
    return '\n'.join(lines), initialised.is_set(), group


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('qemu')
    ap.add_argument('--certtool', default=shutil.which('certtool'))
    ap.add_argument('--gnutls-cli', default=None,
                    help='gnutls-cli with hybrid ML-KEM groups; '
                         'enables check C')
    ap.add_argument('--quantavnc', default=None,
                    help='QuantaVNC vncviewer binary; enables D and E')
    ap.add_argument('--pq-libdir', default=None,
                    help='directory holding a GnuTLS with hybrid ML-KEM '
                         'groups, for the viewer in check D')
    ap.add_argument('--xvfb-run', default=shutil.which('xvfb-run'))
    opts = ap.parse_args()
    if opts.quantavnc and not (opts.pq_libdir and opts.xvfb_run):
        ap.error('--quantavnc needs --pq-libdir and xvfb-run')

    work = tempfile.mkdtemp()
    failures = []
    try:
        creds = make_certs(opts.certtool, work)
        cafile = os.path.join(creds, 'ca-cert.pem')

        log('== A: require-pq-kex=off, classical client')
        q = Qemu(opts.qemu, work, creds, False, 'off')
        try:
            tls, size = python_client(q.port, cafile)
            group = q.wait_kex_group()
            log('connected (%s, %dx%d), query-vnc tls-kex-group=%s'
                % (tls.version(), size[0], size[1], group))
            if not group:
                failures.append('A: query-vnc did not report tls-kex-group')
            tls.close()
        except Exception as e:
            failures.append('A: classical client failed: %r' % e)
        log(q.stop())

        log('== B: require-pq-kex=on, classical client must be refused')
        q = Qemu(opts.qemu, work, creds, True, 'on')
        try:
            tls, _ = python_client(q.port, cafile)
            failures.append('B: classical client was accepted')
            tls.close()
        except Exception as e:
            log('refused: %r' % e)

        if opts.gnutls_cli:
            log('== C: require-pq-kex=on, gnutls-cli X25519MLKEM768')
            prio = ('NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:'
                    '+GROUP-X25519-MLKEM768')
            completed, output, group = gnutls_cli_client(
                opts.gnutls_cli, q.port, cafile, prio, q)
            log('\n'.join(l for l in output.splitlines()
                          if 'Description' in l or 'Handshake' in l
                          or 'rror' in l))
            log('query-vnc tls-kex-group=%s' % group)
            if not completed:
                failures.append('C: hybrid handshake did not complete')
            elif group != 'X25519-MLKEM768':
                failures.append('C: query-vnc reported %r' % group)

        if opts.quantavnc:
            log('== D: require-pq-kex=on, QuantaVNC viewer, PQ GnuTLS')
            vlog, initialised, group = quantavnc_client(
                opts.xvfb_run, opts.quantavnc, q.port, cafile,
                opts.pq_libdir, work, qemu=q)
            log(vlog)
            log('query-vnc tls-kex-group=%s' % group)
            # The viewer wraps long log lines; the session description
            # may be on the line after "TLS handshake completed with".
            vlines = vlog.splitlines() + ['']
            handshake = [l.strip() + ' ' + vlines[i + 1].strip()
                         for i, l in enumerate(vlines[:-1])
                         if 'TLS handshake completed with' in l]
            if not initialised:
                failures.append('D: QuantaVNC did not finish the RFB '
                                'initialisation')
            elif group != 'X25519-MLKEM768':
                failures.append('D: query-vnc reported %r' % group)
            if not any('MLKEM768' in l for l in handshake):
                failures.append('D: QuantaVNC did not report a hybrid '
                                'handshake: %r' % handshake)

            log('== E: require-pq-kex=on, QuantaVNC viewer, distro '
                'GnuTLS (classical only) must be refused')
            vlog, initialised, _ = quantavnc_client(
                opts.xvfb_run, opts.quantavnc, q.port, cafile,
                None, work)
            log(vlog)
            if initialised or 'Authentication success' in vlog:
                failures.append('E: classical QuantaVNC viewer was '
                                'accepted')
            if 'PQC groups not supported by GnuTLS' not in vlog:
                failures.append('E: the viewer did not fall back to '
                                'classical groups; check the GnuTLS it '
                                'loaded')
        qlog = q.stop()
        log(qlog)
        if opts.gnutls_cli and not any(
                'group=X25519-MLKEM768' in l and 'post_quantum=1' in l
                for l in qlog.splitlines()):
            failures.append('C: QEMU did not log the hybrid group')
        if opts.quantavnc and 'vnc_msg_client_set_encodings' not in qlog:
            failures.append('D: QEMU never saw SetEncodings from the '
                            'viewer')
        if any('post_quantum=0' in l and 'required=1' in l
               for l in qlog.splitlines()):
            failures.append('B: QEMU completed a classical handshake '
                            'on a PQ-required server')
    finally:
        shutil.rmtree(work, ignore_errors=True)

    for f in failures:
        log('FAIL: ' + f)
    if not failures:
        log('all VNC checks passed')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
