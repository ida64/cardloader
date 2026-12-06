/* fs_setup.h - CardLoader's FS KIP on the SD card.
 *
 * fusee loads sdmc:/atmosphere/kips/cardloader_fs.kip in place of the
 * console's FS at boot. This builds it on the console from the installed
 * package2 (BCPKG2-1-Normal-Main, read through BIS) and the hook host
 * embedded in this app (core/fskip.c), records which package2 it came from,
 * and tells whether that is still the installed one.
 *
 * package2 is encrypted with package2_key_XX, which spl never hands out and
 * Lockpick_RCM cannot derive for 23.5.0. The build takes FS from hekate's
 * Tools > Dump Package1/2 (sdmc:/backup/<eMMC id>/pkg/main/pkg2) when that
 * dump is of the installed package2, else decrypts package2 with
 * sdmc:/switch/prod.keys. A KIP built from another package2 must be removed
 * before rebooting into it: fusee would load the old FS on the new firmware.
 */
#ifndef SWITCHER_FS_SETUP_H
#define SWITCHER_FS_SETUP_H

#include <stdbool.h>
#include <stddef.h>

#define FS_SETUP_KEYS_PATH "sdmc:/switch/prod.keys"
#define FS_SETUP_PATH_MAX  256

typedef enum {
    FS_KIP_NONE,    /* not installed */
    FS_KIP_CURRENT, /* built from the installed package2 */
    FS_KIP_STALE,   /* built from another package2: remove or rebuild before rebooting */
    FS_KIP_UNKNOWN, /* installed, but its source cannot be checked */
} fs_kip_state_t;

typedef struct {
    fs_kip_state_t state;
    bool emummc; /* emuMMC active: fusee stops the boot on a modified FS */
    int nogc;    /* [stratosphere] nogc in stratosphere.ini: 1, 0, or -1 when unset */
    bool keys;   /* FS_SETUP_KEYS_PATH exists */
    char dump[FS_SETUP_PATH_MAX]; /* hekate's FS KIP for the installed package2, or "" */
    char detail[160];
} fs_setup_status_t;

/* Reads one BIS sector and a few SD files (the hekate dump's FS KIP once):
 * safe to call at startup. */
void fs_setup_status(fs_setup_status_t *s);

/* Why building is not allowed now, or NULL. */
const char *fs_setup_blocker(const fs_setup_status_t *s);

/* Builds and writes the KIP and its source record. Blocks for a few
 * seconds. msg receives the outcome either way. */
bool fs_setup_install(char *msg, size_t cap);

/* Deletes the KIP and its record. */
bool fs_setup_remove(char *msg, size_t cap);

#endif /* SWITCHER_FS_SETUP_H */
