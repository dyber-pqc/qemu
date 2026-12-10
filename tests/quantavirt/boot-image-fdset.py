#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Verified boot images (QuantaVirt roadmap item 4): QEMU loads kernels from
# /dev/fdset/N, sealed-boot-images=on accepts only sealed memfds or QEMU's
# own firmware, and query-boot-images reports what was loaded.
#
# The kernels are generated here, so no toolchain is needed:
#  * x86_64: a 32-bit PVH ELF that writes a message to the debug console
#    (port 0x402), booted through SeaBIOS and pvh.bin;
#  * aarch64: a raw image that writes a message to the virt board's PL011.
#
# Usage: boot-image-fdset.py QEMU_X86_64 [QEMU_AARCH64]

import fcntl
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

failures = []
SEALS = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_GROW


def check(cond, what):
    print(('ok:   ' if cond else 'FAIL: ') + what, flush=True)
    if not cond:
        failures.append(what)
    return cond


# --- test kernels -----------------------------------------------------------

def pvh_kernel(msg):
    """A 32-bit ELF with a Xen PVH entry note that prints msg to port 0x402."""
    base = 0x100000
    code = bytes.fromhex('fc' '66ba0204') + b'\xbe'      # cld; mov dx,0x402
    code += struct.pack('<I', base + 22)                  # mov esi,msg
    code += bytes.fromhex('ac' '84c0' '7403' 'ee' 'ebf8'  # lodsb..out..jmp
                          'fa' 'f4' 'ebfc')               # cli; hlt; jmp
    assert len(code) == 22
    payload = code + msg + b'\0'
    note = struct.pack('<III', 4, 4, 18) + b'Xen\0' + struct.pack('<I', base)
    ehdr = (b'\x7fELF' + bytes([1, 1, 1, 0]) + bytes(8) +
            struct.pack('<HHIIIIIHHHHHH', 2, 3, 1, base, 52, 0, 0,
                        52, 32, 2, 40, 0, 0))
    load = struct.pack('<IIIIIIII', 1, 0x1000, base, base,
                       len(payload), len(payload), 5, 0x1000)
    pnote = struct.pack('<IIIIIIII', 4, 0x80, 0, 0, len(note), len(note),
                        4, 4)
    image = bytearray(0x1000 + len(payload))
    image[0:52] = ehdr
    image[52:84] = load
    image[84:116] = pnote
    image[0x80:0x80 + len(note)] = note
    image[0x1000:] = payload
    return bytes(image)


def aarch64_kernel(msg):
    """A raw AArch64 image that prints msg on the virt board's PL011."""
    words = [0xD2A12001,   # movz x1, #0x0900, lsl #16   (UART at 0x09000000)
             0x100000E2,   # adr  x2, msg
             0x38401440,   # ldrb w0, [x2], #1
             0x34000060,   # cbz  w0, done
             0x39000020,   # strb w0, [x1]
             0x17FFFFFD,   # b    loop
             0xD503207F,   # done: wfi
             0x17FFFFFF]   # b    done
    return struct.pack('<8I', *words) + msg + b'\0'


# --- helpers ----------------------------------------------------------------

def sealed_memfd(data, seal=True):
    """A memfd holding data; returns a read-only fd for -add-fd."""
    fd = os.memfd_create('boot-image', os.MFD_ALLOW_SEALING)
    os.write(fd, data)
    if seal:
        fcntl.fcntl(fd, fcntl.F_ADD_SEALS, SEALS | fcntl.F_SEAL_SEAL)
    # -add-fd hands out descriptors whose access mode matches the
    # request; QEMU opens boot images read-only.
    ro = os.open(f'/proc/self/fd/{fd}', os.O_RDONLY)
    return fd, ro


class QMP:
    def __init__(self, path, proc, timeout=20):
        deadline = time.time() + timeout
        while True:
            try:
                self.sock = socket.socket(socket.AF_UNIX)
                self.sock.connect(path)
                break
            except OSError:
                self.sock.close()
                if time.time() > deadline or proc.poll() is not None:
                    raise
                time.sleep(0.1)
        self.sock.settimeout(20)
        self.buf = b''
        self.recv()
        self.cmd('qmp_capabilities')

    def recv(self):
        while b'\n' not in self.buf:
            data = self.sock.recv(65536)
            if not data:
                raise EOFError('QMP closed')
            self.buf += data
        line, self.buf = self.buf.split(b'\n', 1)
        return json.loads(line)

    def cmd(self, name, args=None):
        msg = {'execute': name}
        if args:
            msg['arguments'] = args
        self.sock.sendall(json.dumps(msg).encode() + b'\n')
        while True:
            resp = self.recv()
            if 'return' in resp or 'error' in resp:
                return resp


class Run:
    """One QEMU run; collects console output, stderr and boot images."""

    def __init__(self, work, name, argv, pass_fds=(), cwd=None, expect=None,
                 timeout=30):
        self.log = os.path.join(work, f'{name}.console')
        sock = os.path.join(work, f'{name}.qmp')
        open(self.log, 'w').close()
        argv = [a.replace('@LOG@', self.log) for a in argv]
        argv += ['-qmp', f'unix:{sock},server=on,wait=off']
        self.proc = subprocess.Popen(argv, pass_fds=pass_fds, cwd=cwd,
                                     stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, text=True)
        self.images = None
        self.console = ''
        self.output = ''
        try:
            qmp = QMP(sock, self.proc)
        except (OSError, EOFError):
            self.proc.wait(timeout=30)
            self.output = self.proc.stdout.read()
            return
        deadline = time.time() + timeout
        while time.time() < deadline:
            with open(self.log, 'rb') as f:
                self.console = f.read().decode(errors='replace')
            if expect is None or expect in self.console:
                break
            time.sleep(0.2)
        self.images = qmp.cmd('query-boot-images').get('return')
        qmp.cmd('quit')
        self.proc.wait(timeout=30)
        self.output = self.proc.stdout.read()

    @property
    def refused(self):
        return self.images is None and self.proc.returncode != 0

    def image(self, path):
        for img in self.images or []:
            if img['path'] == path:
                return img
        return None


def x86_argv(qemu, machine_opts=''):
    return [qemu, '-machine', 'q35' + machine_opts, '-accel', 'tcg',
            '-m', '128', '-nodefaults', '-display', 'none',
            '-chardev', 'file,id=dbg,path=@LOG@',
            '-device', 'isa-debugcon,iobase=0x402,chardev=dbg']


# --- tests ------------------------------------------------------------------

def test_x86(qemu, work):
    good = b'QUANTAVIRT-VERIFIED-KERNEL'
    evil = b'QUANTAVIRT-TAMPERED-KERNEL'
    kernel = pvh_kernel(good)
    digest = hashlib.sha256(kernel).hexdigest()

    print('== x86_64: sealed memfd through /dev/fdset, policy on')
    memfd, ro = sealed_memfd(kernel)
    try:
        os.pwrite(memfd, b'X', 0x1000 + 22)
        tamper = 'write succeeded'
    except OSError as e:
        tamper = e.strerror
    check(tamper != 'write succeeded',
          f'the sealed memfd cannot be changed after verification ({tamper})')
    r = Run(work, 'x86-sealed',
            x86_argv(qemu, ',sealed-boot-images=on') +
            ['-add-fd', f'fd={ro},set=1', '-kernel', '/dev/fdset/1'],
            pass_fds=[ro], expect=good.decode())
    check(good.decode() in r.console,
          'the verified kernel booted and printed its message')
    img = r.image('/dev/fdset/1')
    check(img is not None and img['sealed'] and img['sha256'] == digest
          and img['size'] == len(kernel),
          f'query-boot-images reports the sealed kernel with its SHA-256 '
          f'({img})')
    fw = [i for i in r.images or [] if i['qemu-data-dir']]
    check(any(i['path'].endswith('bios-256k.bin') for i in fw),
          'firmware from QEMU\'s own directory is allowed and reported: ' +
          ', '.join(os.path.basename(i['path']) for i in fw))
    os.close(ro)
    os.close(memfd)

    print('== x86_64: policy on, plain file path')
    path = os.path.join(work, 'kernel.elf')
    with open(path, 'wb') as f:
        f.write(kernel)
    r = Run(work, 'x86-plain', x86_argv(qemu, ',sealed-boot-images=on') +
            ['-kernel', path])
    check(r.refused and 'not a sealed memfd' in r.output,
          f'a plain kernel file is refused: {r.output.strip()[:160]}')

    print('== x86_64: policy on, unsealed memfd')
    memfd, ro = sealed_memfd(kernel, seal=False)
    r = Run(work, 'x86-unsealed', x86_argv(qemu, ',sealed-boot-images=on') +
            ['-add-fd', f'fd={ro},set=1', '-kernel', '/dev/fdset/1'],
            pass_fds=[ro])
    check(r.refused and 'not a sealed memfd' in r.output,
          'an unsealed memfd is refused')
    os.close(ro)
    os.close(memfd)

    print('== x86_64: policy off, plain file (upstream behaviour, reported)')
    r = Run(work, 'x86-default', x86_argv(qemu) + ['-kernel', path],
            expect=good.decode())
    img = r.image(path)
    check(good.decode() in r.console and img is not None and
          not img['sealed'] and img['sha256'] == digest,
          'without the policy a file still boots, reported as not sealed')

    print('== x86_64: why sealing matters: an fd to a file is not enough')
    fd = os.open(path, os.O_RDONLY)
    with open(path, 'r+b') as f:            # changed after "verification"
        f.seek(0x1000 + 22)
        f.write(evil)
    r = Run(work, 'x86-tamper', x86_argv(qemu) +
            ['-add-fd', f'fd={fd},set=1', '-kernel', '/dev/fdset/1'],
            pass_fds=[fd], expect=evil.decode())
    check(evil.decode() in r.console,
          'a file changed in place after its fd was taken is loaded '
          'changed (so the agent must pass a sealed copy)')
    os.close(fd)

    print('== x86_64: planted firmware in the working directory')
    plant = os.path.join(work, 'plant')
    os.makedirs(plant, exist_ok=True)
    with open(os.path.join(plant, 'bios-256k.bin'), 'wb') as f:
        f.write(b'\xf4' * (256 * 1024))
    r = Run(work, 'x86-plant', x86_argv(qemu) + ['-kernel', path],
            cwd=plant, expect=good.decode(), timeout=8)
    check(good.decode() not in r.console,
          'upstream behaviour: a bios-256k.bin in the working directory '
          'replaces the real firmware')
    r = Run(work, 'x86-plant-policy',
            x86_argv(qemu, ',sealed-boot-images=on') + ['-kernel', path],
            cwd=plant)
    check(r.refused and 'bios-256k.bin' in r.output,
          f'with the policy it is refused: {r.output.strip()[:160]}')


def test_aarch64(qemu, work):
    msg = b'QUANTAVIRT-AARCH64-VERIFIED'
    kernel = aarch64_kernel(msg)
    print('== aarch64: sealed memfd through /dev/fdset, policy on')
    memfd, ro = sealed_memfd(kernel)
    r = Run(work, 'arm-sealed',
            [qemu, '-machine', 'virt,sealed-boot-images=on', '-accel', 'tcg',
             '-cpu', 'cortex-a57', '-m', '128', '-nodefaults',
             '-display', 'none', '-serial', 'file:@LOG@',
             '-add-fd', f'fd={ro},set=1', '-kernel', '/dev/fdset/1'],
            pass_fds=[ro], expect=msg.decode())
    check(msg.decode() in r.console, 'the verified aarch64 kernel ran')
    img = r.image('/dev/fdset/1')
    check(img is not None and img['sealed'] and
          img['sha256'] == hashlib.sha256(kernel).hexdigest(),
          f'query-boot-images reports it sealed with its SHA-256 ({img})')
    if r.output.strip():
        print('      QEMU output: ' + r.output.strip()[:300])
    os.close(ro)
    os.close(memfd)


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    work = tempfile.mkdtemp(prefix='qv-bootimg-')
    test_x86(os.path.abspath(sys.argv[1]), work)
    if len(sys.argv) > 2:
        test_aarch64(os.path.abspath(sys.argv[2]), work)
    if failures:
        print(f'\n{len(failures)} check(s) failed:')
        for f in failures:
            print('  ' + f)
        return 1
    print('\nall boot image checks passed')
    return 0


if __name__ == '__main__':
    sys.exit(main())
