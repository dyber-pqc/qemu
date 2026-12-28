#!/usr/bin/env python3
#
# Example client for a TPM's post-quantum commands (TCG TPM 2.0 Library v1.85)
#
# SPDX-License-Identifier: GPL-2.0-or-later
#
# It needs nothing but Python, builds every command by hand, and leaves its
# results in files, so that something other than the TPM can check them. See
# docs/quantavirt/quantatpm-pqc.md, which explains the commands.
#
#   tpm-pqc-example.py [--tpm TPM] kem
#   tpm-pqc-example.py [--tpm TPM] sign FILE
#   tpm-pqc-example.py [--tpm TPM] quote NONCE_HEX
#
# TPM is a device (default /dev/tpmrm0) or HOST:PORT, the --server socket of
# a simulator that runs without QEMU.

import argparse
import base64
import hashlib
import os
import socket
import struct

NO_SESSIONS, SESSIONS = 0x8001, 0x8002
OWNER, ENDORSEMENT, PASSWORD = 0x40000001, 0x4000000b, 0x40000009
NULL, SHA256, MLKEM, MLDSA = 0x0010, 0x000b, 0x00a0, 0x00a1

# fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth
COMMON = 1 << 1 | 1 << 4 | 1 << 5 | 1 << 6
RESTRICTED, DECRYPT, SIGN = 1 << 16, 1 << 17, 1 << 18

CONTEXT = b'example'        # FIPS 204 context string, up to 255 bytes
MAX_BUFFER = 1024           # most data one command takes (TPM2B_MAX_BUFFER)


def sized(data):
    """A TPM2B: a 16-bit size and the data."""
    return struct.pack('>H', len(data)) + data


def unsized(data):
    """Split a TPM2B off the front of data."""
    size, = struct.unpack_from('>H', data)
    return data[2:2 + size], data[2 + size:]


class TPM:
    def __init__(self, where):
        self.file = self.sock = None
        if ':' in where:
            host, port = where.rsplit(':', 1)
            self.sock = socket.create_connection((host, int(port)))
        else:
            # Unbuffered: the driver wants a command in a single write
            self.file = open(where, 'r+b', buffering=0)

    def transfer(self, command):
        if self.file:
            self.file.write(command)
            return self.file.read(16384)
        self.sock.sendall(command)
        response = b''
        while len(response) < 10 or \
                len(response) < struct.unpack_from('>I', response, 2)[0]:
            part = self.sock.recv(16384)
            if not part:
                raise SystemExit('the TPM closed the connection')
            response += part
        return response

    def run(self, code, handles=(), params=b'', auths=0, returns_handle=False):
        """
        Send a command. Its first `auths` handles are authorized with an
        empty password. Return the response's (handle and) parameters.
        """
        body = b''.join(struct.pack('>I', h) for h in handles)
        if auths:
            area = struct.pack('>IHBH', PASSWORD, 0, 0, 0) * auths
            body += struct.pack('>I', len(area)) + area
        body += params
        response = self.transfer(
            struct.pack('>HII', SESSIONS if auths else NO_SESSIONS,
                        10 + len(body), code) + body)
        _, size, rc = struct.unpack_from('>HII', response)
        if rc:
            raise SystemExit(f'command {code:#x} failed: TPM error {rc:#x}')
        out, handle = response[10:size], None
        if returns_handle:
            handle, = struct.unpack_from('>I', out)
            out = out[4:]
        if auths:                               # drop size and session area
            size, = struct.unpack_from('>I', out)
            out = out[4:4 + size]
        return (handle, out) if returns_handle else out

    def create_primary(self, hierarchy, algorithm, attributes, parameters):
        """Return the new key's handle and its raw FIPS 203/204 public key."""
        template = struct.pack('>HHIH', algorithm, SHA256,
                               COMMON | attributes, 0) + parameters + sized(b'')
        handle, out = self.run(
            0x131, [hierarchy],
            sized(sized(b'') + sized(b''))      # no password, no data
            + sized(template)
            + sized(b'') + struct.pack('>I', 0),
            auths=1, returns_handle=True)
        public, _ = unsized(out)
        return handle, unsized(public[len(template) - 2:])[0]

    def flush(self, handle):
        self.run(0x165, params=struct.pack('>I', handle))


def kem(tpm):
    # parameters: no symmetric algorithm (not a storage key), ML-KEM-1024
    key, public = tpm.create_primary(OWNER, MLKEM, DECRYPT,
                                     struct.pack('>HH', NULL, 3))
    secret, rest = unsized(tpm.run(0x1a7, [key]))
    ciphertext, _ = unsized(rest)
    again, _ = unsized(tpm.run(0x1a8, [key], sized(ciphertext), auths=1))
    tpm.flush(key)
    if again != secret:
        raise SystemExit('the shared secrets differ')
    print(f'ML-KEM-1024: public key {len(public)}, ciphertext '
          f'{len(ciphertext)}, shared secret {len(secret)} bytes')


def write_public_key(raw):
    """ML-DSA-65 as a SubjectPublicKeyInfo, the form OpenSSL reads."""
    der = bytes.fromhex('308207b2300b0609608648016503040312038207a100') + raw
    text = base64.encodebytes(der).decode()
    with open('key.pem', 'w', encoding='ascii') as file:
        file.write(f'-----BEGIN PUBLIC KEY-----\n{text}'
                   '-----END PUBLIC KEY-----\n')


def write(name, data):
    with open(name, 'wb') as file:
        file.write(data)


def sign(tpm, path):
    with open(path, 'rb') as file:
        message = file.read()
    # parameters: ML-DSA-65, no external mu
    key, public = tpm.create_primary(OWNER, MLDSA, SIGN,
                                     struct.pack('>HB', 2, 0))

    def feed(sequence):
        for at in range(0, len(message), MAX_BUFFER):
            tpm.run(0x15c, [sequence], sized(message[at:at + MAX_BUFFER]),
                    auths=1)

    # Empty password for the sequence, then the context string
    sequence, _ = tpm.run(0x1aa, [key], sized(b'') + sized(CONTEXT),
                          returns_handle=True)
    feed(sequence)
    signature = tpm.run(0x1a4, [sequence, key], sized(b''), auths=2)

    # Verify with the TPM too. The extra field is a hint other schemes need.
    sequence, _ = tpm.run(0x1a9, [key], sized(b'') + sized(b'') +
                          sized(CONTEXT), returns_handle=True)
    feed(sequence)
    tpm.run(0x1a3, [sequence, key], signature, auths=1)
    tpm.flush(key)

    write_public_key(public)
    raw, _ = unsized(signature[2:])             # after the algorithm
    write('signature.bin', raw)
    print(f'ML-DSA-65: signed {len(message)} bytes; wrote key.pem and '
          f'signature.bin ({len(raw)} bytes)')


def quote(tpm, nonce):
    # A restricted key only signs what the TPM made itself
    key, public = tpm.create_primary(ENDORSEMENT, MLDSA, SIGN | RESTRICTED,
                                     struct.pack('>HB', 2, 0))
    selection = struct.pack('>IHB3s', 1, SHA256, 3, b'\xff\0\0')    # PCRs 0-7
    out = tpm.run(0x158, [key], sized(nonce) + struct.pack('>H', NULL) +
                  selection, auths=1)
    attest, rest = unsized(out)
    signature, _ = unsized(rest[2:])
    values = tpm.run(0x17e, params=selection)
    tpm.flush(key)

    # What a verifier does with the attestation, except for the signature
    magic, kind = struct.unpack_from('>IH', attest)
    _, rest = unsized(attest[6:])               # name of the signing key
    extra, rest = unsized(rest)
    rest = rest[17 + 8:]                        # clock, firmware version
    digest, _ = unsized(rest[len(selection):])
    # Response: update counter, selection, count, then the values
    pcrs, values = [], values[4 + len(selection) + 4:]
    while values:
        value, values = unsized(values)
        pcrs.append(value)
    if (magic, kind) != (0xff544347, 0x8018) or extra != nonce or \
            digest != hashlib.sha256(b''.join(pcrs)).digest():
        raise SystemExit('the quote is wrong')
    for number, value in enumerate(pcrs):
        print(f'PCR {number}: {value.hex()}')

    write_public_key(public)
    write('quote.bin', attest)
    write('signature.bin', signature)
    print('wrote key.pem, quote.bin and signature.bin')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--tpm', default='/dev/tpmrm0')
    commands = parser.add_subparsers(dest='command', required=True)
    commands.add_parser('kem')
    commands.add_parser('sign').add_argument('file', type=os.path.abspath)
    commands.add_parser('quote').add_argument('nonce', type=bytes.fromhex)
    args = parser.parse_args()
    tpm = TPM(args.tpm)
    if args.command == 'kem':
        kem(tpm)
    elif args.command == 'sign':
        sign(tpm, args.file)
    else:
        quote(tpm, args.nonce)


if __name__ == '__main__':
    main()
