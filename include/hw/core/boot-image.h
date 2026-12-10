/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Boot images: kernels, initrds, device trees, firmware, option ROMs and
 * other files QEMU loads into a guest at machine creation.
 *
 * Every loader opens them through these functions, so that
 *  - they are opened with qemu_open(), which accepts /dev/fdset/N: a
 *    management layer can verify an image and hand QEMU exactly the bytes
 *    it verified;
 *  - the machine's sealed-boot-images policy is enforced: with it on, an
 *    image must be a memfd sealed against writes, growing and shrinking,
 *    or a file in QEMU's own firmware directories;
 *  - each image is recorded (path, size, SHA-256, sealed) for the
 *    query-boot-images QMP command.
 */

#ifndef HW_CORE_BOOT_IMAGE_H
#define HW_CORE_BOOT_IMAGE_H

/**
 * boot_image_open:
 * @path: file name, or /dev/fdset/N
 * @errp: pointer to a NULL-initialized error object
 *
 * Open a boot image read-only, positioned at its start.  Close the
 * result with qemu_close().
 *
 * Returns: a file descriptor, or -1 with @errp set.
 */
int boot_image_open(const char *path, Error **errp);

/**
 * boot_image_fopen:
 * @path: file name, or /dev/fdset/N
 * @errp: pointer to a NULL-initialized error object
 *
 * Like boot_image_open(), as a stdio stream to be closed with fclose().
 *
 * Returns: a stream, or NULL with @errp set.
 */
FILE *boot_image_fopen(const char *path, Error **errp);

/**
 * boot_image_get_contents:
 * @path: file name, or /dev/fdset/N
 * @contents: set to the image's contents, freed with g_free()
 * @length: set to the image's length
 * @errp: pointer to a NULL-initialized error object
 *
 * Read a whole boot image, like g_file_get_contents().  The contents
 * are NUL-terminated (not counted in @length).
 *
 * Returns: true on success, false with @errp set.
 */
bool boot_image_get_contents(const char *path, char **contents,
                             gsize *length, Error **errp);

/**
 * boot_image_map:
 * @path: file name, or /dev/fdset/N
 * @errp: pointer to a NULL-initialized error object
 *
 * Map a boot image read-only, like g_mapped_file_new().
 *
 * Returns: the mapping, released with g_mapped_file_unref(), or NULL
 * with @errp set.
 */
GMappedFile *boot_image_map(const char *path, Error **errp);

#endif
