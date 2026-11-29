/* mkfskip - build CardLoader's FS KIP on a computer.
 *
 *   build/mkfskip <package2> <prod.keys> <hookhost.bin> <SD root>
 *
 * <package2>: the console's package2, e.g. nx/package2 from the
 * BootImagePackage (0100000000000819, or 010000000000081B with exFAT) of the
 * installed firmware. Writes <SD root>/atmosphere/kips/cardloader_fs.kip and
 * the record of its source, <SD root>/switch/CardLoader/fs_kip.src, the same
 * files the switcher app's Setup screen writes on the console.
 */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "crypto.h"
#include "fskip.h"
#include "hh_payload.h"
#include "kip.h"
#include "pkg2.h"

static uint8_t *slurp(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        fprintf(stderr, "%s: %s\n", path, strerror(errno));
        return NULL;
    }
    uint8_t *buf = NULL;
    long n = -1;
    if (fseek(f, 0, SEEK_END) == 0 && (n = ftell(f)) >= 0 && fseek(f, 0, SEEK_SET) == 0) {
        buf = malloc((size_t)n + 1);
        if (buf && fread(buf, 1, (size_t)n, f) != (size_t)n) {
            free(buf);
            buf = NULL;
        }
    }
    fclose(f);
    if (!buf) {
        fprintf(stderr, "%s: read failed\n", path);
        return NULL;
    }
    *len = (size_t)n;
    return buf;
}

/* mkdir -p for the directories of root + rel. */
static int make_parents(const char *root, const char *rel, char *path, size_t cap)
{
    if ((size_t)snprintf(path, cap, "%s%s", root, rel) >= cap)
        return -1;
    for (char *p = path + strlen(root) + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = 0;
        if (mkdir(path, 0755) != 0 && errno != EEXIST) {
            fprintf(stderr, "%s: %s\n", path, strerror(errno));
            return -1;
        }
        *p = '/';
    }
    return 0;
}

static int write_file(const char *root, const char *rel, const void *data, size_t len)
{
    char path[4096];
    if (make_parents(root, rel, path, sizeof(path)))
        return -1;
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(data, 1, len, f) != len || fclose(f) != 0) {
        fprintf(stderr, "%s: write failed\n", path);
        return -1;
    }
    printf("wrote %s (%zu bytes)\n", path, len);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 5) {
        fprintf(stderr, "usage: %s <package2> <prod.keys> <hookhost.bin> <SD root>\n", argv[0]);
        return 2;
    }
    size_t pkg_len, keys_len, hh_len;
    uint8_t *pkg = slurp(argv[1], &pkg_len);
    char *keys_text = (char *)slurp(argv[2], &keys_len);
    uint8_t *hh = slurp(argv[3], &hh_len);
    if (!pkg || !keys_text || !hh)
        return 1;

    pkg2_keys_t keys;
    if (pkg2_keys_parse(keys_text, keys_len, &keys) == 0) {
        fprintf(stderr, "%s: no package2_key_XX entries\n", argv[2]);
        return 1;
    }
    pkg2_header_t h;
    const uint8_t *ini, *kip;
    size_t ini_len, kip_len;
    int rc;
    if (pkg_len < PKG2_HEADER_SIZE || (rc = pkg2_header_open(pkg, &keys, &h)) != 0 ||
        (rc = pkg2_find_ini1(pkg, pkg_len, &h, &ini, &ini_len)) != 0) {
        fprintf(stderr, "%s: %s\n", argv[1], pkg_len < PKG2_HEADER_SIZE ? "too short" : pkg2_strerror(rc));
        return 1;
    }
    if (ini1_find(ini, ini_len, FSKIP_PROGRAM_ID, &kip, &kip_len) != 0) {
        fprintf(stderr, "%s: no FS in the INI1\n", argv[1]);
        return 1;
    }
    const fskip_fs_t *fs = fskip_identify(kip, kip_len);
    if (!fs) {
        fprintf(stderr, "%s\n", fskip_strerror(FSKIP_ERR_UNKNOWN_FS));
        return 1;
    }

    const fskip_payload_t payload = {
        .image = hh,
        .image_size = hh_len,
        .total = HH_PAYLOAD_TOTAL,
        .text_size = HH_PAYLOAD_TEXT_SIZE,
        .exec = HH_OFF_EXEC_TRAMP,
        .presence = HH_OFF_PRESENCE_TRAMP,
        .entry = HH_OFF_ENTRY_TRAMP,
    };
    const size_t cap = fskip_size(kip, kip_len, &payload);
    uint8_t *out = malloc(cap);
    size_t out_len = 0;
    if (!out || (rc = fskip_build(kip, kip_len, fs, &payload, out, cap, &out_len)) != 0) {
        fprintf(stderr, "%s\n", out ? fskip_strerror(rc) : "out of memory");
        return 1;
    }

    uint8_t pkg2_hash[32], fs_hash[32];
    char record[FSKIP_SRC_SIZE];
    gc_sha256(pkg, PKG2_HEADER_SIZE, pkg2_hash);
    gc_sha256(kip, kip_len, fs_hash);
    fskip_source_format(record, pkg2_hash, fs_hash);
    printf("FS %s (package2_key_%02x)\n", fs->name, h.generation);
    if (write_file(argv[4], FSKIP_KIP_PATH, out, out_len) || write_file(argv[4], FSKIP_SRC_PATH, record, strlen(record)))
        return 1;
    return 0;
}
