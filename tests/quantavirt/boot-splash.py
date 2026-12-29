#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Dyber, Inc.
#
# Checks the picture a VM shows at power-on, by comparing its screen with
# roms/quantavirt/Logo.bmp (the BIOS splash has the same picture in the same
# place):
#
#  * q35 with SeaBIOS shows it without any option, and then goes on booting;
#  * -boot menu=off, -nographic and a file of the same name planted
#    in the working directory show nothing;
#  * q35 and aarch64 virt show it with each EDK II image QuantaVirt ships.
#
# Usage: boot-splash.py BINDIR [DATADIR] [--save DIR]
#   BINDIR   holds qemu-system-x86_64 and qemu-system-aarch64
#   DATADIR  holds the firmware (default: BINDIR/../share/qemu)

import argparse
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LOGO = os.path.join(HERE, '../../roms/quantavirt/Logo.bmp')
SPLASH = 'quantavirt-splash.jpg'

failures = []


def check(cond, what):
    print(('ok:   ' if cond else 'FAIL: ') + what, flush=True)
    if not cond:
        failures.append(what)


def read_bmp(path):
    """An uncompressed 8-bit BMP as (width, height, [(r, g, b), ...])."""
    with open(path, 'rb') as f:
        data = f.read()
    offset, header, width, height, _, bpp, comp = \
        struct.unpack_from('<IIiiHHI', data, 10)
    assert data[:2] == b'BM' and bpp == 8 and comp == 0 and height > 0
    palette = [(data[p + 2], data[p + 1], data[p])
               for p in range(14 + header, offset, 4)]
    stride = (width + 3) & ~3
    pixels = []
    for y in range(height - 1, -1, -1):
        row = data[offset + y * stride:offset + y * stride + width]
        pixels += [palette[i] for i in row]
    return width, height, pixels


def read_ppm(path):
    with open(path, 'rb') as f:
        data = f.read()
    fields = data.split(None, 4)
    assert fields[0] == b'P6' and fields[3] == b'255'
    width, height = int(fields[1]), int(fields[2])
    return width, height, data[len(data) - width * height * 3:]


def shows_logo(screen, logo):
    """Is the logo in the middle of the screen? JPEG changes colours a bit."""
    sw, sh, sdata = screen
    lw, lh, pixels = logo
    if sw < lw or sh < lh:
        return False
    # EDK II rounds the position its own way: allow a few pixels.
    for dy in (0, 1, -1):
        for dx in (0, 1, -1):
            left, top = (sw - lw) // 2 + dx, (sh - lh) // 2 + dy
            total = count = 0
            for y in range(0, lh, 5):
                for x in range(0, lw, 5):
                    p = ((top + y) * sw + left + x) * 3
                    want = pixels[y * lw + x]
                    total += sum(abs(sdata[p + c] - want[c]) for c in range(3))
                    count += 3
            if total / count < 8:
                return True
    return False


class VM:
    def __init__(self, args, work, cwd=None):
        self.work = work
        path = os.path.join(work, 'qmp.sock')
        if os.path.exists(path):
            os.unlink(path)
        self.proc = subprocess.Popen(
            args + ['-display', 'none', '-net', 'none',
                    '-qmp', f'unix:{path},server=on,wait=off'], cwd=cwd)
        deadline = time.time() + 30
        while True:
            self.sock = socket.socket(socket.AF_UNIX)
            try:
                self.sock.connect(path)
                break
            except OSError:
                self.sock.close()
                if time.time() > deadline or self.proc.poll() is not None:
                    raise
                time.sleep(0.1)
        self.file = self.sock.makefile('rw')
        self.file.readline()
        self.cmd('qmp_capabilities')

    def cmd(self, name, **args):
        self.file.write(json.dumps({'execute': name, 'arguments': args}) + '\n')
        self.file.flush()
        while True:
            reply = json.loads(self.file.readline())
            if 'error' in reply:
                raise RuntimeError(reply['error'])
            if 'return' in reply:
                return reply['return']

    def screen(self, device=None):
        path = os.path.join(self.work, 'screen.ppm')
        self.cmd('screendump', filename=path,
                 **({'device': device} if device else {}))
        return read_ppm(path)

    def close(self):
        self.proc.kill()
        self.proc.wait()
        self.sock.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('bindir')
    parser.add_argument('datadir', nargs='?')
    parser.add_argument('--save', help='keep the screens that show it here')
    opts = parser.parse_args()
    bindir = os.path.abspath(opts.bindir)
    data = os.path.abspath(opts.datadir or f'{bindir}/../share/qemu')
    x86 = [f'{bindir}/qemu-system-x86_64', '-L', data, '-M', 'q35',
           '-m', '256']
    arm = [f'{bindir}/qemu-system-aarch64', '-L', data, '-M', 'virt',
           '-cpu', 'cortex-a57', '-m', '512',
           '-device', 'virtio-gpu-pci,id=gpu']
    logo = read_bmp(LOGO)

    with tempfile.TemporaryDirectory() as work:
        def wait_logo(vm, seconds, name, device=None):
            deadline = time.time() + seconds
            while time.time() < deadline:
                try:
                    if shows_logo(vm.screen(device), logo):
                        if opts.save:
                            os.makedirs(opts.save, exist_ok=True)
                            shutil.copy(f'{work}/screen.ppm',
                                        f'{opts.save}/{name}.ppm')
                        return True
                except RuntimeError:
                    pass            # no surface yet
                time.sleep(0.2)
            return False

        def bios_log(name):
            return ['-chardev', f'file,id=bios,path={work}/{name}.log',
                    '-device', 'isa-debugcon,iobase=0x402,chardev=bios']

        def booted(name, seconds):
            deadline = time.time() + seconds
            while time.time() < deadline:
                with open(f'{work}/{name}.log', errors='replace') as f:
                    if 'Booting from' in f.read():
                        return True
                time.sleep(0.1)
            return False

        vm = VM(x86 + bios_log('bios'), work)
        check(wait_logo(vm, 60, 'bios'), 'q35, SeaBIOS: shows the picture')
        check(booted('bios', 60), 'q35, SeaBIOS: goes on booting')
        vm.close()

        planted = os.path.join(work, 'cwd')
        os.mkdir(planted)
        shutil.copy(os.path.join(data, SPLASH), planted)
        for name, args, cwd in (
                ('menu-off', ['-boot', 'menu=off'], None),
                ('nographic', ['-nographic', '-serial', 'null',
                               '-monitor', 'none'], None),
                ('planted', [], planted)):
            vm = VM(x86 + args + bios_log(name), work, cwd)
            # Until it boots: the picture would come before that.
            seen = False
            deadline = time.time() + 60
            while time.time() < deadline and not booted(name, 0.1):
                seen = seen or shows_logo(vm.screen(), logo)
            check(booted(name, 1) and not seen,
                  f'q35, SeaBIOS, {name}: boots without the picture')
            vm.close()

        def flash(code, template):
            nvram = os.path.join(work, code + '.vars')
            shutil.copy(os.path.join(data, template), nvram)
            return ['-drive', 'if=pflash,unit=0,format=raw,readonly=on,'
                              f'file={data}/{code}',
                    '-drive', f'if=pflash,unit=1,format=raw,file={nvram}']

        smm = ['-machine', 'smm=on',
               '-global', 'driver=cfi.pflash01,property=secure,value=on']
        for name, args, device in (
                ('x86_64', x86 + flash('edk2-x86_64-code.fd',
                                       'edk2-i386-vars.fd'), None),
                ('x86_64-secure', x86 + smm +
                 flash('edk2-x86_64-secure-code.fd', 'edk2-i386-vars.fd'),
                 None),
                ('aarch64', arm + flash('edk2-aarch64-code.fd',
                                        'edk2-arm-vars.fd'), 'gpu'),
                ('aarch64-secure', arm + flash('edk2-aarch64-secure-code.fd',
                                               'edk2-arm-vars.fd'), 'gpu')):
            vm = VM(args, work)
            check(wait_logo(vm, 180, name, device),
                  f'EDK II {name}: shows the picture')
            vm.close()

    if failures:
        print(f'{len(failures)} check(s) failed')
        sys.exit(1)


main()
