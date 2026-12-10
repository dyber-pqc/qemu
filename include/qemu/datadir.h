#ifndef QEMU_DATADIR_H
#define QEMU_DATADIR_H

typedef enum {
    QEMU_FILE_TYPE_BIOS,
    QEMU_FILE_TYPE_DTB,
    QEMU_FILE_TYPE_KEYMAP,
} QemuFileType;

/**
 * qemu_find_file:
 * @type: QEMU_FILE_TYPE_BIOS (for BIOS, VGA BIOS)
 *        QEMU_FILE_TYPE_DTB (for device tree blobs)
 *        or QEMU_FILE_TYPE_KEYMAP (for keymaps).
 * @name: Relative or absolute file name
 *
 * If @name exists on disk as an absolute path, or a path relative
 * to the current directory, then returns @name unchanged.
 * Otherwise searches for @name file in the data directories, either
 * configured at build time (DATADIR) or registered with the -L command
 * line option.
 *
 * The caller must use g_free() to free the returned data when it is
 * no longer required.
 *
 * Returns: a path that can access @name, or NULL if no matching file exists.
 */
char *qemu_find_file(QemuFileType type, const char *name);
void qemu_add_default_firmwarepath(void);

/**
 * qemu_data_dir_contains:
 * @path: a file name
 *
 * Returns: whether @path names a file inside one of QEMU's firmware
 * data directories (the build-time DATADIR, the firmware path, or a
 * directory added with -L), or a subdirectory of one.
 */
bool qemu_data_dir_contains(const char *path);
void qemu_add_data_dir(char *path);
void qemu_list_data_dirs(void);

#endif
