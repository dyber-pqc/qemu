#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Smoke test for a QuantaVirt QEMU package (scripts/quantavirt/build-package.sh).
#
# Unpacks the tarball into an unusual directory (the tree must be
# relocatable), then checks, without anything but the profile's runtime
# packages installed:
#
#  * every program resolves all its libraries, and GnuTLS comes from the
#    package;
#  * ELF hardening: PIE, full RELRO, non-executable stack, stack protector,
#    FORTIFY, $ORIGIN-relative runpaths, no build paths left in binaries;
#  * the feature set: what the agent needs is there, what the profile
#    removes is gone;
#  * the QuantaVirt agent's own command line (vm_launcher.rs, TCG variant)
#    with -sandbox: SeaBIOS runs and tries to boot, user networking listens
#    on the hostfwd port, QMP answers, seccomp is in force, post-quantum TLS
#    is available, and a command QEMU is asked to spawn never runs;
#  * the aarch64 emulator starts under the same sandbox, also with the
#    Secure Boot EDK II build its firmware descriptor points to;
#  * each MIPS emulator starts a Malta board under the same sandbox.
#
# Usage: smoke-package.py PACKAGE.tar.xz

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

# Keep in step with SANDBOX_OPTS in QuantaVirt's vm_launcher.rs.
SANDBOX = 'on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny'

failures = []


def check(cond, what):
    print(('ok:   ' if cond else 'FAIL: ') + what, flush=True)
    if not cond:
        failures.append(what)
    return cond


def run(*args, **kw):
    return subprocess.run(args, capture_output=True, text=True, **kw)


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class QMP:
    def __init__(self, path, timeout=30):
        deadline = time.time() + timeout
        while True:
            try:
                self.sock = socket.socket(socket.AF_UNIX)
                self.sock.connect(path)
                break
            except OSError:
                self.sock.close()
                if time.time() > deadline:
                    raise
                time.sleep(0.2)
        self.sock.settimeout(30)
        self.buf = b''
        self.recv()                                 # greeting
        self.cmd('qmp_capabilities')

    def recv(self):
        while b'\n' not in self.buf:
            data = self.sock.recv(65536)
            if not data:
                raise EOFError('QMP connection closed')
            self.buf += data
        line, self.buf = self.buf.split(b'\n', 1)
        return json.loads(line)

    def cmd(self, name, args=None):
        msg = {'execute': name}
        if args is not None:
            msg['arguments'] = args
        self.sock.sendall(json.dumps(msg).encode() + b'\n')
        while True:
            resp = self.recv()
            if 'return' in resp or 'error' in resp:
                return resp


def proc_status(pid):
    fields = {}
    with open(f'/proc/{pid}/status') as f:
        for line in f:
            key, _, val = line.partition(':')
            fields[key] = val.strip()
    return fields


def check_libraries(tree):
    progs = sorted(os.listdir(f'{tree}/bin'))
    for prog in progs:
        out = run('ldd', f'{tree}/bin/{prog}').stdout
        check('not found' not in out, f'{prog}: all libraries resolve')
        if prog.startswith('qemu-system'):
            # The path may contain spaces (the test unpacks into one).
            m = re.search(r'libgnutls\.so\S* => (.+?) \(0x', out)
            # ldd reports it through the runpath: .../bin/../lib/...
            check(m and os.path.realpath(m.group(1)).startswith(
                      os.path.realpath(tree) + '/lib/'),
                  f'{prog}: GnuTLS comes from the package '
                  f'({m.group(1) if m else "not linked"})')


def elf_files(tree):
    for d in ('bin', 'lib'):
        for name in sorted(os.listdir(f'{tree}/{d}')):
            path = f'{tree}/{d}/{name}'
            if os.path.isfile(path) and not os.path.islink(path):
                with open(path, 'rb') as f:
                    if f.read(4) == b'\x7fELF':
                        yield d, name, path


def check_hardening(tree):
    for d, name, path in elf_files(tree):
        hdr = run('readelf', '-hW', path).stdout
        prog = run('readelf', '-lW', path).stdout
        dyn = run('readelf', '-dW', path).stdout
        check('DYN' in hdr, f'{d}/{name}: position independent')
        check('GNU_RELRO' in prog, f'{d}/{name}: RELRO')
        check(re.search(r'BIND_NOW|\bNOW\b', dyn) is not None,
              f'{d}/{name}: BIND_NOW (full RELRO)')
        stack = [l for l in prog.splitlines() if 'GNU_STACK' in l]
        check(stack and 'RWE' not in stack[0],
              f'{d}/{name}: non-executable stack')
        m = re.search(r'\((?:RUNPATH|RPATH)\)\s+Library (?:runpath|rpath): \[(.*)\]',
                      dyn)
        want = '$ORIGIN/../lib' if d == 'bin' else '$ORIGIN'
        check(m and m.group(1) == want,
              f'{d}/{name}: runpath {m.group(1) if m else None!r} == {want!r}')
        if d == 'bin':
            syms = run('readelf', '--dyn-syms', '-W', path).stdout
            check('__stack_chk_fail' in syms, f'{name}: stack protector')
            check(re.search(r'__\w+_chk\b', syms) is not None,
                  f'{name}: _FORTIFY_SOURCE')
        with open(path, 'rb') as f:
            data = f.read()
        leaks = [p for p in (b'/__w/', b'build-package', b'/home/runner',
                             b'/tmp/tmp') if p in data]
        check(not leaks, f'{d}/{name}: no build paths embedded {leaks}')


def check_features(tree):
    qemu = f'{tree}/bin/qemu-system-x86_64'

    netdevs = run(qemu, '-netdev', 'help').stdout
    check(re.search(r'^user$', netdevs, re.M) is not None,
          'user-mode networking (slirp) is built in')
    for gone in ('vhost-vdpa', 'l2tpv3', 'vde', 'passt', 'af-xdp', 'netmap'):
        check(re.search(rf'^{gone}$', netdevs, re.M) is None,
              f'netdev {gone} is not built')
    # -netdev help lists vhost-user on every POSIX host, built or not:
    # ask for one and look for QEMU's "not compiled in" error instead.
    # (A null chardev parses and never blocks; a built vhost-user would
    # reject it as "not a unix socket".)
    out = run(qemu, '-M', 'none', '-display', 'none',
              '-chardev', 'null,id=c0',
              '-netdev', 'vhost-user,id=n0,chardev=c0', timeout=60)
    msg = (out.stdout + out.stderr).strip()
    check('not compiled into this binary' in msg,
          f'netdev vhost-user is not built ({msg[:120]})')

    accels = run(qemu, '-accel', 'help').stdout
    check('kvm' in accels and 'tcg' in accels, 'KVM and TCG accelerators')

    displays = run(qemu, '-display', 'help').stdout
    for gone in ('gtk', 'sdl', 'curses', 'egl-headless', 'dbus', 'spice-app'):
        check(gone not in displays, f'display {gone} is not built')

    tls = run(qemu, '-object', 'tls-creds-x509,help').stdout
    check('require-pq-kex' in tls, 'tls-creds-x509 has require-pq-kex')
    mlkem = run(qemu, '-object', 'secret_mlkem,help').stdout
    check('key-secret' in mlkem, 'secret_mlkem (ML-KEM wrapped secrets)')

    devices = run(qemu, '-device', 'help').stdout
    for gone in ('usb-host', 'usb-redir', 'ccid-card', 'virtio-9p-pci',
                 'vhost-user-fs-pci'):
        check(f'"{gone}"' not in devices, f'device {gone} is not built')
    for need in ('virtio-net-pci', 'virtio-blk-pci', 'ide-cd', 'tpm-crb',
                 'tpm-tis'):
        check(f'"{need}"' in devices, f'device {need} is built')
    out = run(qemu, '-tpmdev', 'help')
    backends = out.stdout + out.stderr
    for need in ('emulator', 'passthrough'):
        check(need in backends, f'TPM backend {need} is built')

    # The dev profile adds the Arm emulator for BMC images
    arm = f'{tree}/bin/qemu-system-arm'
    if os.path.basename(os.path.realpath(tree)).endswith('-dev'):
        check('ast2600-evb' in run(arm, '-machine', 'help').stdout,
              'qemu-system-arm has the ast2600-evb machine')
        check('"tpm-tis-i2c"' in run(arm, '-device', 'help').stdout,
              'qemu-system-arm has the I2C TPM')
    else:
        check(not os.path.exists(arm), 'no qemu-system-arm in a release')

    help_text = run(f'{tree}/bin/qemu-img', '--help').stdout
    # "Supported image formats:", a blank line, then the names on the
    # following lines, up to the next blank line.
    m = re.search(r'Supported (?:image )?formats:\s*(.*?)(?:\n\s*\n|\Z)',
                  help_text, re.S)
    formats = set(m.group(1).split()) if m else set()
    print(f'      qemu-img formats: {" ".join(sorted(formats))}')
    for need in ('qcow2', 'raw', 'file', 'rbd', 'nbd'):
        check(need in formats, f'block driver {need} is built')
    for gone in ('vmdk', 'vdi', 'vhdx', 'vpc', 'vvfat', 'dmg', 'cloop',
                 'bochs', 'qed', 'parallels', 'qcow', 'curl', 'http',
                 'https', 'ssh', 'iscsi', 'nfs', 'gluster', 'blkio'):
        check(gone not in formats, f'block driver {gone} is not built')

    ver = run(qemu, '--version').stdout
    check('quantavirt-' in ver, f'version names the QuantaVirt build: '
          f'{ver.splitlines()[0] if ver else ""}')


def check_agent_cmdline(tree, work):
    qemu = f'{tree}/bin/qemu-system-x86_64'
    qmp_path = f'{work}/qmp.sock'
    bios_log = f'{work}/bios.log'
    marker = f'{work}/spawned'
    hostfwd = free_port()
    vnc = free_port() - 5900
    if vnc < 0:
        vnc = 1
    # The agent's command line without KVM (vm_launcher.rs), plus a debug
    # console so SeaBIOS's progress can be read.
    args = [qemu,
            '-machine', 'q35', '-cpu', 'qemu64',
            '-name', 'guest=smoke',
            '-smp', '1', '-m', '256',
            '-boot', 'd',
            '-vnc', f'127.0.0.1:{vnc}',
            '-sandbox', SANDBOX,
            '-qmp', f'unix:{qmp_path},server,nowait',
            '-pidfile', f'{work}/qemu.pid',
            '-netdev', f'user,id=net0,hostfwd=tcp::{hostfwd}-:22',
            '-device', 'virtio-net-pci,netdev=net0',
            '-chardev', f'file,id=bios,path={bios_log}',
            '-device', 'isa-debugcon,iobase=0x402,chardev=bios']
    print('      ' + ' '.join(args[1:]))
    log = open(f'{work}/qemu-x86_64.log', 'w')
    proc = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
    try:
        qmp = QMP(qmp_path)
        status = qmp.cmd('query-status')['return']
        check(status['status'] == 'running', f'VM is running ({status})')

        st = proc_status(proc.pid)
        check(st.get('Seccomp') == '2', f'seccomp filter installed '
              f'(Seccomp: {st.get("Seccomp")})')
        check(st.get('NoNewPrivs') == '1', 'no_new_privs set')

        text = ''
        deadline = time.time() + 120
        while time.time() < deadline:
            with open(bios_log, errors='replace') as f:
                text = f.read()
            if 'SeaBIOS (version' in text and 'Booting from' in text:
                break
            time.sleep(1)
        check('SeaBIOS (version' in text, 'SeaBIOS started')
        check('Booting from' in text, 'firmware reached the boot menu: ' +
              ', '.join(sorted(set(re.findall(r'Booting from [^.\n]*', text)))))

        with socket.socket() as s:
            s.settimeout(5)
            try:
                s.connect(('127.0.0.1', hostfwd))
                fwd = True
            except OSError:
                fwd = False
        check(fwd, f'slirp hostfwd listens on port {hostfwd}')

        caps = qmp.cmd('query-tls-capabilities').get('return', {})
        check(caps.get('pq-kex-available') is True,
              f'post-quantum TLS available (GnuTLS {caps.get("library-version")}, '
              f'{caps.get("pq-kex-groups")})')

        # spawn=deny: QEMU must not be able to start a program.
        qmp.cmd('migrate', {'uri': f'exec:touch {marker}'})
        state = None
        for _ in range(50):
            state = qmp.cmd('query-migrate')['return'].get('status')
            if state in ('failed', 'completed', 'cancelled'):
                break
            time.sleep(0.2)
        time.sleep(1)
        check(not os.path.exists(marker),
              f'sandbox refused to spawn a command (migration {state})')
        check(proc.poll() is None, 'QEMU survived the refused spawn')

        qmp.cmd('quit')
        proc.wait(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        log.close()
        with open(f'{work}/qemu-x86_64.log') as f:
            out = f.read().strip()
        if out:
            print('      QEMU output:\n' + out)


def check_aarch64(tree, work):
    qmp_path = f'{work}/qmp-arm.sock'
    proc = subprocess.Popen(
        [f'{tree}/bin/qemu-system-aarch64',
         '-machine', 'virt', '-cpu', 'cortex-a57', '-m', '256',
         '-nodefaults', '-display', 'none',
         '-sandbox', SANDBOX,
         '-qmp', f'unix:{qmp_path},server,nowait'],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        qmp = QMP(qmp_path)
        status = qmp.cmd('query-status')['return']
        check(status['status'] == 'running', 'aarch64 virt machine runs '
              'under the sandbox')
        check(proc_status(proc.pid).get('Seccomp') == '2',
              'aarch64: seccomp filter installed')
        qmp.cmd('quit')
        proc.wait(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
        out = proc.communicate()[0].strip()
        if out:
            print('      QEMU output:\n' + out)


def sandboxed_runs(argv, label, work, sock):
    """Start QEMU with argv under the sandbox; check QMP says running."""
    qmp_path = f'{work}/{sock}'
    proc = subprocess.Popen(
        argv + ['-nodefaults', '-display', 'none', '-sandbox', SANDBOX,
                '-qmp', f'unix:{qmp_path},server,nowait'],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        qmp = QMP(qmp_path)
        status = qmp.cmd('query-status')['return']
        check(status['status'] == 'running',
              f'{label}: runs under the sandbox')
        check(proc_status(proc.pid).get('Seccomp') == '2',
              f'{label}: seccomp filter installed')
        qmp.cmd('quit')
        proc.wait(timeout=30)
    finally:
        if proc.poll() is None:
            proc.kill()
        out = proc.communicate()[0].strip()
        if out:
            print('      QEMU output:\n' + out)


def check_aarch64_secure(tree, work):
    share = f'{tree}/share/qemu'
    desc = f'{share}/firmware/50-edk2-aarch64-secure.json'
    check(os.path.isfile(desc), 'aarch64 Secure Boot firmware descriptor')
    if not os.path.isfile(desc):
        return
    with open(desc) as f:
        d = json.load(f)
    check('secure-boot' in d['features'],
          'aarch64 descriptor declares secure-boot')
    code = d['mapping']['executable']['filename']
    template = d['mapping']['nvram-template']['filename']
    # The descriptor names the install prefix; the tree is unpacked elsewhere.
    code = f'{share}/{os.path.basename(code)}'
    template = f'{share}/{os.path.basename(template)}'
    check(os.path.getsize(code) == 64 << 20,
          'aarch64 Secure Boot firmware is a 64 MiB flash image')
    vars_copy = f'{work}/aarch64-secure-vars.fd'
    shutil.copyfile(template, vars_copy)
    sandboxed_runs(
        [f'{tree}/bin/qemu-system-aarch64',
         '-machine', 'virt', '-cpu', 'cortex-a57', '-m', '256',
         '-drive', f'if=pflash,format=raw,unit=0,readonly=on,file={code}',
         '-drive', f'if=pflash,format=raw,unit=1,file={vars_copy}'],
        'aarch64 virt with Secure Boot firmware', work, 'qmp-arm-sb.sock')


def check_mips(tree, work):
    # Malta loads a boot ROM at start (QEMU refuses an empty file); zeros
    # are MIPS no-ops, enough to run.
    empty = f'{work}/zero-bios.bin'
    with open(empty, 'wb') as f:
        f.write(bytes(64 << 10))
    for target in ('mips', 'mipsel', 'mips64', 'mips64el'):
        sandboxed_runs(
            [f'{tree}/bin/qemu-system-{target}', '-machine', 'malta',
             '-m', '128', '-bios', empty],
            f'{target} malta', work, f'qmp-{target}.sock')


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    tarball = os.path.abspath(sys.argv[1])
    work = tempfile.mkdtemp(prefix='qv-smoke-')
    # Deliberately not /opt/quantavirt: the tree must work wherever it lands.
    dest = os.path.join(work, 'somewhere else', 'unpacked')
    os.makedirs(dest)
    with tarfile.open(tarball) as tf:
        tf.extractall(dest, filter='tar')
    (top,) = os.listdir(dest)
    tree = os.path.join(dest, top)
    print(f'unpacked to {tree}')

    print('== libraries')
    check_libraries(tree)
    if shutil.which('readelf'):
        print('== ELF hardening')
        check_hardening(tree)
    else:
        check(False, 'readelf (binutils) is needed for the hardening checks')
    print('== feature set')
    check_features(tree)
    print('== QuantaVirt agent command line, x86_64, sandboxed')
    check_agent_cmdline(tree, work)
    print('== aarch64, sandboxed')
    check_aarch64(tree, work)
    print('== aarch64 with Secure Boot firmware, sandboxed')
    check_aarch64_secure(tree, work)
    print('== MIPS, sandboxed')
    check_mips(tree, work)

    if failures:
        print(f'\n{len(failures)} check(s) failed:')
        for f in failures:
            print('  ' + f)
        return 1
    print('\nall package checks passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
