/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Boot images: opening through qemu_open(), the sealed-boot-images policy,
 * and the record behind query-boot-images.  QuantaVirt extension; see
 * include/hw/core/boot-image.h and docs/quantavirt/README.md.
 */

#include "qemu/osdep.h"
#include "qapi/error.h"
#include "qapi/clone-visitor.h"
#include "qapi/qapi-commands-machine.h"
#include "qapi/qapi-visit-machine.h"
#include "qemu/datadir.h"
#include "qemu/error-report.h"
#include "qemu/units.h"
#include "crypto/hash.h"
#include "hw/core/boards.h"
#include "hw/core/boot-image.h"
#include "trace.h"

/* Every image loaded, in order, for query-boot-images. */
static GPtrArray *boot_images;

/* Images refused by the policy, so each is reported once. */
static GHashTable *refused;

/*
 * A memfd sealed like this can never change again: no writes through any
 * file descriptor or mapping, no truncation, no growth.  Seals can only be
 * added, so whoever handed QEMU the descriptor cannot undo them either.
 */
static bool boot_image_fd_is_sealed(int fd)
{
#ifdef F_GET_SEALS
    const int need = F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW;
    int seals = fcntl(fd, F_GET_SEALS);

    return seals >= 0 && (seals & need) == need;
#else
    return false;
#endif
}

/* SHA-256 and size of the whole file; leaves the offset at the start. */
static char *boot_image_hash(int fd, uint64_t *size, Error **errp)
{
    g_autoptr(QCryptoHash) hash = NULL;
    g_autofree uint8_t *buf = NULL;
    char *digest = NULL;
    ssize_t n;

    hash = qcrypto_hash_new(QCRYPTO_HASH_ALGO_SHA256, errp);
    if (!hash) {
        return NULL;
    }
    if (lseek(fd, 0, SEEK_SET) < 0) {
        error_setg_errno(errp, errno, "cannot seek");
        return NULL;
    }
    buf = g_malloc(64 * KiB);
    *size = 0;
    while ((n = read(fd, buf, 64 * KiB)) != 0) {
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            error_setg_errno(errp, errno, "cannot read");
            return NULL;
        }
        if (qcrypto_hash_update(hash, buf, n, errp) < 0) {
            return NULL;
        }
        *size += n;
    }
    if (qcrypto_hash_finalize_digest(hash, &digest, errp) < 0) {
        return NULL;
    }
    if (lseek(fd, 0, SEEK_SET) < 0) {
        g_free(digest);
        error_setg_errno(errp, errno, "cannot seek");
        return NULL;
    }
    return digest;
}

static void boot_image_record(const char *path, uint64_t size,
                              const char *sha256, bool sealed, bool data_dir)
{
    BootImageInfo *info;
    guint i;

    if (!boot_images) {
        boot_images = g_ptr_array_new();
    }
    /* Loaders often open the same image more than once (header, body). */
    for (i = 0; i < boot_images->len; i++) {
        info = g_ptr_array_index(boot_images, i);
        if (g_str_equal(info->path, path) &&
            g_str_equal(info->sha256, sha256)) {
            return;
        }
    }
    info = g_new0(BootImageInfo, 1);
    info->path = g_strdup(path);
    info->size = size;
    info->sha256 = g_strdup(sha256);
    info->sealed = sealed;
    info->qemu_data_dir = data_dir;
    g_ptr_array_add(boot_images, info);
}

int boot_image_open(const char *path, Error **errp)
{
    bool fdset = g_str_has_prefix(path, "/dev/fdset/");
    bool sealed, data_dir;
    g_autofree char *sha256 = NULL;
    uint64_t size;
    Error *local_err = NULL;
    int fd;

    fd = qemu_open(path, O_RDONLY | O_BINARY, errp);
    if (fd < 0) {
        return -1;
    }

    sealed = boot_image_fd_is_sealed(fd);
    data_dir = !fdset && qemu_data_dir_contains(path);

    if (current_machine && current_machine->sealed_boot_images &&
        !sealed && !data_dir) {
        error_setg(errp, "boot image '%s' is not sealed: with "
                   "sealed-boot-images=on, images must be passed as "
                   "/dev/fdset/N backed by a memfd with F_SEAL_WRITE, "
                   "F_SEAL_GROW and F_SEAL_SHRINK, or be QEMU's own "
                   "firmware files", path);
        /*
         * Many legacy loaders drop the error, and some try several
         * formats in turn: report each refused image once.
         */
        if (!refused) {
            refused = g_hash_table_new_full(g_str_hash, g_str_equal,
                                            g_free, NULL);
        }
        if (g_hash_table_add(refused, g_strdup(path))) {
            error_report("boot image '%s' refused: not a sealed memfd "
                         "(sealed-boot-images=on)", path);
        }
        qemu_close(fd);
        return -1;
    }

    sha256 = boot_image_hash(fd, &size, &local_err);
    if (!sha256) {
        error_propagate_prepend(errp, local_err, "boot image '%s': ", path);
        qemu_close(fd);
        return -1;
    }
    trace_boot_image_open(path, size, sha256, sealed, data_dir);
    boot_image_record(path, size, sha256, sealed, data_dir);
    return fd;
}

FILE *boot_image_fopen(const char *path, Error **errp)
{
    int fd = boot_image_open(path, errp);
    int plain;
    FILE *f;

    if (fd < 0) {
        return NULL;
    }
    /*
     * fclose() calls close(), not qemu_close(): give stdio a plain
     * duplicate and release the fdset one here.
     */
    plain = qemu_dup(fd);
    qemu_close(fd);
    if (plain < 0) {
        error_setg_errno(errp, errno, "boot image '%s'", path);
        return NULL;
    }
    f = fdopen(plain, "rb");
    if (!f) {
        error_setg_errno(errp, errno, "boot image '%s'", path);
        close(plain);
    }
    return f;
}

bool boot_image_get_contents(const char *path, char **contents,
                             gsize *length, Error **errp)
{
    g_autofree char *buf = NULL;
    gsize len = 0, alloc = 64 * KiB;
    ssize_t n;
    int fd;

    fd = boot_image_open(path, errp);
    if (fd < 0) {
        return false;
    }
    buf = g_malloc(alloc + 1);
    while ((n = read(fd, buf + len, alloc - len)) != 0) {
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            error_setg_errno(errp, errno, "cannot read boot image '%s'",
                             path);
            qemu_close(fd);
            return false;
        }
        len += n;
        if (len == alloc) {
            alloc *= 2;
            buf = g_realloc(buf, alloc + 1);
        }
    }
    qemu_close(fd);
    buf[len] = '\0';
    *contents = g_steal_pointer(&buf);
    *length = len;
    return true;
}

GMappedFile *boot_image_map(const char *path, Error **errp)
{
    g_autoptr(GError) gerr = NULL;
    GMappedFile *mapped;
    int fd;

    fd = boot_image_open(path, errp);
    if (fd < 0) {
        return NULL;
    }
    mapped = g_mapped_file_new_from_fd(fd, false, &gerr);
    qemu_close(fd);                 /* the mapping stays valid */
    if (!mapped) {
        error_setg(errp, "cannot map boot image '%s': %s", path,
                   gerr->message);
    }
    return mapped;
}

BootImageInfoList *qmp_query_boot_images(Error **errp)
{
    BootImageInfoList *head = NULL, **tail = &head;
    guint i;

    for (i = 0; boot_images && i < boot_images->len; i++) {
        BootImageInfo *info = g_ptr_array_index(boot_images, i);

        QAPI_LIST_APPEND(tail, QAPI_CLONE(BootImageInfo, info));
    }
    return head;
}
