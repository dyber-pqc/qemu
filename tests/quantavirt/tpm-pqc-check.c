/*
 * Exercise a TPM's post-quantum commands from a Linux guest
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 *
 * TCG TPM 2.0 Library v1.85 adds ML-KEM and ML-DSA, and tpm2-tools does not
 * know them yet, so this program builds the commands itself. It is also the
 * example docs/quantavirt/quantatpm.md refers to.
 *
 *   cc -O2 -Wall -static -o tpm-pqc-check tpm-pqc-check.c
 *
 *   tpm-pqc-check [--device /dev/tpmrm0] has-pqc | mlkem-1024 | mldsa-65
 *   tpm-pqc-check --crb mldsa-87
 *
 * --crb talks to the CRB registers through /dev/mem, with the kernel's
 * driver unbound. An ML-DSA-87 signature is 4,627 bytes, more than the CRB
 * buffer, so it takes the interface's chunked transfers, which Linux does
 * not support yet.
 */

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define ALG_NULL   0x0010
#define ALG_SHA256 0x000B
#define ALG_MLKEM  0x00A0
#define ALG_MLDSA  0x00A1

#define ST_NO_SESSIONS 0x8001
#define ST_SESSIONS    0x8002
#define RH_OWNER 0x40000001
#define RS_PW    0x40000009

#define CC_CREATE_PRIMARY           0x131
#define CC_SEQUENCE_UPDATE          0x15C
#define CC_FLUSH_CONTEXT            0x165
#define CC_GET_CAPABILITY           0x17A
#define CC_VERIFY_SEQUENCE_COMPLETE 0x1A3
#define CC_SIGN_SEQUENCE_COMPLETE   0x1A4
#define CC_ENCAPSULATE              0x1A7
#define CC_DECAPSULATE              0x1A8
#define CC_VERIFY_SEQUENCE_START    0x1A9
#define CC_SIGN_SEQUENCE_START      0x1AA

#define BUF_MAX 16384

static uint8_t cmd[BUF_MAX], rsp[BUF_MAX];
static size_t cmd_len, rsp_len, rsp_pos;
static int tpm_fd = -1;
static volatile uint8_t *crb;

static void die(const char *what)
{
    fprintf(stderr, "tpm-pqc-check: %s\n", what);
    exit(1);
}

/* ---- Building a command, reading a response ---- */

static void put(const void *data, size_t len)
{
    if (len > sizeof(cmd) - cmd_len) {
        die("command too large");
    }
    memcpy(cmd + cmd_len, data, len);
    cmd_len += len;
}

static void put_int(uint32_t v, int bytes)
{
    uint8_t b[4] = { v >> 24, v >> 16, v >> 8, v };
    put(b + 4 - bytes, bytes);
}

static void put_2b(const void *data, size_t len)
{
    put_int(len, 2);
    put(data, len);
}

static void begin(uint16_t tag, uint32_t code)
{
    cmd_len = 0;
    put_int(tag, 2);
    put_int(0, 4);
    put_int(code, 4);
}

/* Empty-password authorizations */
static void put_auths(int count)
{
    put_int(9 * count, 4);
    while (count--) {
        put_int(RS_PW, 4);
        put_int(0, 2);      /* nonce */
        put_int(0, 1);      /* attributes */
        put_int(0, 2);      /* password */
    }
}

static const uint8_t *get(size_t len)
{
    const uint8_t *p = rsp + rsp_pos;

    if (len > rsp_len - rsp_pos) {
        die("response too short");
    }
    rsp_pos += len;
    return p;
}

static uint32_t get_int(int bytes)
{
    const uint8_t *p = get(bytes);
    uint32_t v = 0;

    while (bytes--) {
        v = v << 8 | *p++;
    }
    return v;
}

static const uint8_t *get_2b(size_t *len)
{
    *len = get_int(2);
    return get(*len);
}

/* ---- Transports ---- */

/* The registers of locality 0, TCG PC Client Platform TPM Profile */
#define CRB_BASE       0xFED40000
#define CRB_LOC_CTRL   0x08
#define CRB_LOC_STS    0x0C
#define CRB_INTF_ID    0x30
#define CRB_CTRL_REQ   0x40
#define CRB_CTRL_STS   0x44
#define CRB_CTRL_START 0x4C
#define CRB_CMD_SIZE   0x58
#define CRB_BUFFER     0x80

#define CRB_CAP_CHUNK  (1u << 10)
#define START_INVOKE     1u
#define START_NEXT_CHUNK 4u

static uint32_t crb_read(unsigned reg)
{
    return *(volatile uint32_t *)(crb + reg);
}

static void crb_write(unsigned reg, uint32_t val)
{
    *(volatile uint32_t *)(crb + reg) = val;
}

static void crb_wait(unsigned reg, uint32_t mask, uint32_t want)
{
    for (int i = 0; i < 60000; i++) {
        if ((crb_read(reg) & mask) == want) {
            return;
        }
        usleep(1000);
    }
    die("the CRB interface does not answer");
}

static void crb_open(void)
{
    int fd = open("/dev/mem", O_RDWR | O_SYNC);

    if (fd < 0) {
        die("cannot open /dev/mem");
    }
    crb = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, CRB_BASE);
    if (crb == MAP_FAILED) {
        die("cannot map the CRB registers");
    }
    if (!(crb_read(CRB_INTF_ID) & CRB_CAP_CHUNK)) {
        die("this CRB has no chunked transfers");
    }
    crb_write(CRB_LOC_CTRL, 1);             /* request locality 0 */
    crb_wait(CRB_LOC_STS, 1, 1);
}

static void crb_transfer(void)
{
    uint32_t size = crb_read(CRB_CMD_SIZE);
    size_t done, n;

    crb_write(CRB_CTRL_REQ, 1);             /* command ready */
    crb_wait(CRB_CTRL_REQ, 1, 0);
    for (done = 0; done < cmd_len; done += n) {
        n = cmd_len - done < size ? cmd_len - done : size;
        for (size_t i = 0; i < n; i++) {
            crb[CRB_BUFFER + i] = cmd[done + i];
        }
        if (done + n < cmd_len) {
            crb_write(CRB_CTRL_START, START_NEXT_CHUNK);
            crb_wait(CRB_CTRL_START, START_NEXT_CHUNK, 0);
        }
    }
    crb_write(CRB_CTRL_START, START_INVOKE);
    crb_wait(CRB_CTRL_START, START_INVOKE, 0);
    if (crb_read(CRB_CTRL_STS) & 1) {
        die("the CRB interface reports a fatal error");
    }
    for (int i = 0; i < 10; i++) {
        rsp[i] = crb[CRB_BUFFER + i];
    }
    rsp_len = (size_t)rsp[2] << 24 | rsp[3] << 16 | rsp[4] << 8 | rsp[5];
    if (rsp_len < 10 || rsp_len > sizeof(rsp)) {
        die("bad response size");
    }
    for (done = 0; done < rsp_len; done += n) {
        if (done) {
            crb_write(CRB_CTRL_START, START_NEXT_CHUNK);
            crb_wait(CRB_CTRL_START, START_NEXT_CHUNK, 0);
        }
        n = rsp_len - done < size ? rsp_len - done : size;
        for (size_t i = 0; i < n; i++) {
            rsp[done + i] = crb[CRB_BUFFER + i];
        }
    }
    crb_write(CRB_CTRL_REQ, 2);             /* go idle */
    crb_wait(CRB_CTRL_REQ, 2, 0);
}

static void dev_transfer(void)
{
    ssize_t n = write(tpm_fd, cmd, cmd_len);

    if (n != (ssize_t)cmd_len) {
        die(n < 0 ? strerror(errno) : "short write");
    }
    n = read(tpm_fd, rsp, sizeof(rsp));
    if (n < 10) {
        die(n < 0 ? strerror(errno) : "short read");
    }
    rsp_len = n;
}

/*
 * Send the command and return the response code. On success the response
 * position is after the handle, if there is one, and the parameter size.
 */
static uint32_t transact(uint32_t *handle)
{
    uint32_t rc, len = cmd_len;
    uint8_t size[4] = { len >> 24, len >> 16, len >> 8, len };

    memcpy(cmd + 2, size, 4);
    if (crb) {
        crb_transfer();
    } else {
        dev_transfer();
    }
    rsp_pos = 0;
    len = get_int(2);
    get_int(4);
    rc = get_int(4);
    if (rc == 0) {
        if (handle) {
            *handle = get_int(4);
        }
        if (len == ST_SESSIONS) {
            get_int(4);
        }
    }
    return rc;
}

static void must(const char *what, uint32_t *handle)
{
    uint32_t rc = transact(handle);

    if (rc) {
        fprintf(stderr, "tpm-pqc-check: %s failed: TPM error 0x%x\n", what, rc);
        exit(1);
    }
}

/* ---- Commands ---- */

static int has_alg(uint16_t alg)
{
    begin(ST_NO_SESSIONS, CC_GET_CAPABILITY);
    put_int(0, 4);          /* TPM_CAP_ALGS */
    put_int(alg, 4);
    put_int(1, 4);
    must("TPM2_GetCapability", NULL);
    get_int(1);
    get_int(4);
    return get_int(4) == 1 && get_int(2) == alg;
}

/* An unrestricted ML-KEM decryption key or ML-DSA signing key */
static uint32_t create_key(uint16_t alg, uint16_t set)
{
    /* fixedTPM, fixedParent, sensitiveDataOrigin, userWithAuth, usage */
    uint32_t attrs = 0x72 | (alg == ALG_MLKEM ? 1u << 17 : 1u << 18);
    uint32_t key;

    begin(ST_SESSIONS, CC_CREATE_PRIMARY);
    put_int(RH_OWNER, 4);
    put_auths(1);
    put_int(4, 2);          /* inSensitive: no password, no data */
    put_int(0, 2);
    put_int(0, 2);
    put_int(alg == ALG_MLKEM ? 16 : 15, 2);     /* inPublic */
    put_int(alg, 2);
    put_int(ALG_SHA256, 2);
    put_int(attrs, 4);
    put_int(0, 2);          /* no policy */
    if (alg == ALG_MLKEM) {
        put_int(ALG_NULL, 2);       /* symmetric: storage keys only */
        put_int(set, 2);
    } else {
        put_int(set, 2);
        put_int(0, 1);              /* allowExternalMu */
    }
    put_int(0, 2);          /* unique */
    put_int(0, 2);          /* outsideInfo */
    put_int(0, 4);          /* creationPCR */
    must("TPM2_CreatePrimary", &key);
    return key;
}

static void flush_key(uint32_t handle)
{
    begin(ST_NO_SESSIONS, CC_FLUSH_CONTEXT);
    put_int(handle, 4);
    must("TPM2_FlushContext", NULL);
}

static void mlkem(uint16_t set, size_t want_ct)
{
    uint32_t key = create_key(ALG_MLKEM, set);
    uint8_t secret[32], ct[2048];
    const uint8_t *p;
    size_t len, ct_len;

    begin(ST_NO_SESSIONS, CC_ENCAPSULATE);
    put_int(key, 4);
    must("TPM2_Encapsulate", NULL);
    p = get_2b(&len);
    if (len != sizeof(secret)) {
        die("the shared secret is not 32 bytes");
    }
    memcpy(secret, p, len);
    p = get_2b(&ct_len);
    if (ct_len != want_ct) {
        die("wrong ciphertext size");
    }
    memcpy(ct, p, ct_len);

    for (int broken = 0; broken < 2; broken++) {
        ct[7] ^= broken;
        begin(ST_SESSIONS, CC_DECAPSULATE);
        put_int(key, 4);
        put_auths(1);
        put_2b(ct, ct_len);
        must("TPM2_Decapsulate", NULL);
        p = get_2b(&len);
        if (len != sizeof(secret) ||
            (memcmp(p, secret, len) != 0) != broken) {
            die(broken ? "a changed ciphertext gave the same secret"
                       : "the shared secrets differ");
        }
    }
    flush_key(key);
    printf("ciphertext %zu bytes, shared secret %zu bytes\n", ct_len,
           sizeof(secret));
}

static uint32_t sequence(uint32_t code, uint32_t key, const void *msg,
                         size_t len)
{
    uint32_t seq;

    begin(ST_NO_SESSIONS, code);
    put_int(key, 4);
    put_int(0, 2);          /* password of the sequence */
    if (code == CC_VERIFY_SEQUENCE_START) {
        put_int(0, 2);      /* hint, for other schemes */
    }
    put_2b("example", 7);   /* FIPS 204 context string */
    must("starting a sequence", &seq);

    begin(ST_SESSIONS, CC_SEQUENCE_UPDATE);
    put_int(seq, 4);
    put_auths(1);
    put_2b(msg, len);
    must("TPM2_SequenceUpdate", NULL);
    return seq;
}

static void mldsa(uint16_t set, size_t want_sig)
{
    static uint8_t sig[8192];
    static const char msg[] = "a message signed by the TPM";
    uint32_t key = create_key(ALG_MLDSA, set);
    uint32_t seq = sequence(CC_SIGN_SEQUENCE_START, key, msg, sizeof(msg));
    size_t len;
    const uint8_t *p;

    begin(ST_SESSIONS, CC_SIGN_SEQUENCE_COMPLETE);
    put_int(seq, 4);
    put_int(key, 4);
    put_auths(2);
    put_int(0, 2);          /* no more data */
    must("TPM2_SignSequenceComplete", NULL);
    if (get_int(2) != ALG_MLDSA) {
        die("not an ML-DSA signature");
    }
    p = get_2b(&len);
    if (len != want_sig) {
        die("wrong signature size");
    }
    memcpy(sig, p, len);

    for (int broken = 0; broken < 2; broken++) {
        uint32_t rc;

        sig[99] ^= broken;
        seq = sequence(CC_VERIFY_SEQUENCE_START, key, msg, sizeof(msg));
        begin(ST_SESSIONS, CC_VERIFY_SEQUENCE_COMPLETE);
        put_int(seq, 4);
        put_int(key, 4);
        put_auths(1);
        put_int(ALG_MLDSA, 2);
        put_2b(sig, len);
        rc = transact(NULL);
        if ((rc != 0) != broken) {
            die(broken ? "a changed signature was accepted"
                       : "the signature was refused");
        }
        if (rc) {
            flush_key(seq);
        }
    }
    flush_key(key);
    printf("signature %zu bytes\n", len);
}

int main(int argc, char **argv)
{
    const char *dev = "/dev/tpmrm0", *what = NULL;
    int use_crb = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--device") && i + 1 < argc) {
            dev = argv[++i];
        } else if (!strcmp(argv[i], "--crb")) {
            use_crb = 1;
        } else if (!what) {
            what = argv[i];
        } else {
            die("too many arguments");
        }
    }
    if (!what) {
        die("usage: tpm-pqc-check [--device DEV | --crb] "
            "has-pqc | mlkem-1024 | mldsa-65 | mldsa-87");
    }
    if (use_crb) {
        crb_open();
    } else {
        tpm_fd = open(dev, O_RDWR);
        if (tpm_fd < 0) {
            die(strerror(errno));
        }
    }

    if (!strcmp(what, "has-pqc")) {
        return has_alg(ALG_MLKEM) && has_alg(ALG_MLDSA) ? 0 : 1;
    } else if (!strcmp(what, "mlkem-1024")) {
        mlkem(3, 1568);
    } else if (!strcmp(what, "mldsa-65")) {
        mldsa(2, 3309);
    } else if (!strcmp(what, "mldsa-87")) {
        mldsa(3, 4627);
    } else {
        die("unknown check");
    }
    return 0;
}
