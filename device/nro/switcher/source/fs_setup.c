#include "fs_setup.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <switch.h>

#include "crypto.h"
#include "fskip.h"
#include "hh_payload.h"
#include "hookhost_bin.h"
#include "kip.h"
#include "pkg2.h"

#define SD(path)          "sdmc:" path
#define STRATOSPHERE_INI  "sdmc:/atmosphere/config/stratosphere.ini"
#define HEKATE_BACKUP     "sdmc:/backup"
#define PKG2_OFFSET       0x4000u /* after the 16 KiB BootConfig */
#define PKG2_PARTITION    0x800000u
#define BIS_ALIGN         0x200u
/* Exosphere's spl extension: non-zero while emuMMC is active. */
#define SPL_CONFIG_EXOSPHERE_EMUMMC_TYPE ((SplConfigItem)65007)

static bool exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static char *slurp(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    char *buf = NULL;
    long n = -1;
    if (fseek(f, 0, SEEK_END) == 0 && (n = ftell(f)) >= 0 && fseek(f, 0, SEEK_SET) == 0) {
        buf = malloc((size_t)n + 1);
        if (buf && fread(buf, 1, (size_t)n, f) != (size_t)n) {
            free(buf);
            buf = NULL;
        }
    }
    fclose(f);
    if (buf) {
        buf[n] = 0;
        *len = (size_t)n;
    }
    return buf;
}

/* fusee's IsNogcEnabled, first half: [stratosphere] nogc, on iff it starts
 * with '1'. -1 when the key is absent (fusee then decides from the fuses). */
static int read_nogc(void)
{
    size_t len;
    char *text = slurp(STRATOSPHERE_INI, &len);
    if (!text)
        return -1;
    int value = -1;
    bool in_section = false;
    for (char *line = strtok(text, "\n"); line; line = strtok(NULL, "\n")) {
        while (*line == ' ' || *line == '\t')
            line++;
        if (*line == '[') {
            in_section = strncmp(line, "[stratosphere]", 14) == 0;
            continue;
        }
        if (!in_section || strncmp(line, "nogc", 4) != 0)
            continue;
        char *p = line + 4;
        while (*p == ' ' || *p == '\t')
            p++;
        if (*p++ != '=')
            continue;
        while (*p == ' ' || *p == '\t')
            p++;
        value = *p == '1';
    }
    free(text);
    return value;
}

static bool emummc_active(void)
{
    u64 type = 0;
    if (R_FAILED(splInitialize()))
        return false;
    const Result rc = splGetConfig(SPL_CONFIG_EXOSPHERE_EMUMMC_TYPE, &type);
    splExit();
    return R_SUCCEEDED(rc) && type != 0;
}

/* Reads [offset, offset + len) of the package2 in BCPKG2-1-Normal-Main. */
static Result read_package2(u64 offset, void *buf, size_t len)
{
    FsStorage st;
    Result rc = fsOpenBisStorage(&st, FsBisPartitionId_BootConfigAndPackage2Part1);
    if (R_SUCCEEDED(rc)) {
        rc = fsStorageRead(&st, PKG2_OFFSET + offset, buf, len);
        fsStorageClose(&st);
    }
    return rc;
}

/* a + b into out; false when it does not fit. */
static bool join(char *out, size_t cap, const char *a, const char *b)
{
    const int n = snprintf(out, cap, "%s%s", a, b);
    return n >= 0 && (size_t)n < cap;
}

/* Whether dir/pkg2_encr.bin starts with this package2 header. */
static bool same_package2(const char *dir, const u8 raw[PKG2_HEADER_SIZE])
{
    char path[FS_SETUP_PATH_MAX];
    if (!join(path, sizeof(path), dir, "/pkg2_encr.bin"))
        return false;
    FILE *f = fopen(path, "rb");
    if (!f)
        return false;
    u8 head[PKG2_HEADER_SIZE];
    const bool same = fread(head, 1, sizeof(head), f) == sizeof(head) && memcmp(head, raw, sizeof(head)) == 0;
    fclose(f);
    return same;
}

/* The first dir/ini/<name>.kip1 that is a known FS build. */
static char *known_fs_kip(const char *dir, char *path, size_t path_cap, size_t *len)
{
    char ini[FS_SETUP_PATH_MAX];
    if (!join(ini, sizeof(ini), dir, "/ini/"))
        return NULL;
    DIR *d = opendir(ini);
    if (!d)
        return NULL;
    char *kip = NULL;
    struct dirent *e;
    while (!kip && (e = readdir(d)) != NULL) {
        const size_t n = strlen(e->d_name);
        if (n < 5 || strcmp(e->d_name + n - 5, ".kip1") != 0 || !join(path, path_cap, ini, e->d_name))
            continue;
        kip = slurp(path, len);
        if (kip && !fskip_identify((const u8 *)kip, *len)) {
            free(kip);
            kip = NULL;
        }
    }
    closedir(d);
    return kip;
}

/* hekate's Tools > Dump Package1/2 decrypts package2 with keys it derives
 * itself and writes sdmc:/backup/<eMMC id>/pkg/main/pkg2/pkg2_encr.bin (the
 * package as stored) and ini/<name>.kip1 (each INI1 KIP as stored). That is
 * FS without prod.keys, which Lockpick_RCM cannot produce for 23.5.0. Only a
 * dump of the installed package2 counts, and only a KIP fskip_identify knows.
 * Returns the KIP (malloc'd) and its path, or NULL. */
static char *hekate_fs_kip(const u8 raw[PKG2_HEADER_SIZE], char *path, size_t path_cap, size_t *len)
{
    path[0] = 0;
    DIR *backup = opendir(HEKATE_BACKUP);
    if (!backup)
        return NULL;
    char *kip = NULL;
    struct dirent *e;
    while (!kip && (e = readdir(backup)) != NULL) {
        if (e->d_name[0] == '.')
            continue;
        char dir[FS_SETUP_PATH_MAX];
        const int n = snprintf(dir, sizeof(dir), HEKATE_BACKUP "/%s/pkg/main/pkg2", e->d_name);
        if (n > 0 && (size_t)n < sizeof(dir) && same_package2(dir, raw))
            kip = known_fs_kip(dir, path, path_cap, len);
    }
    closedir(backup);
    if (!kip)
        path[0] = 0;
    return kip;
}

void fs_setup_status(fs_setup_status_t *s)
{
    memset(s, 0, sizeof(*s));
    s->emummc = emummc_active();
    s->nogc = read_nogc();
    s->keys = exists(FS_SETUP_KEYS_PATH);

    u8 raw[PKG2_HEADER_SIZE];
    const Result rc = read_package2(0, raw, sizeof(raw));
    if (R_SUCCEEDED(rc)) {
        size_t len;
        free(hekate_fs_kip(raw, s->dump, sizeof(s->dump), &len));
    }

    if (!exists(SD(FSKIP_KIP_PATH))) {
        s->state = FS_KIP_NONE;
        snprintf(s->detail, sizeof(s->detail), "Not installed: the console boots its own FS.");
        return;
    }
    size_t len;
    char *record = slurp(SD(FSKIP_SRC_PATH), &len);
    u8 hash[32];
    if (R_SUCCEEDED(rc))
        gc_sha256(raw, sizeof(raw), hash);
    if (!record || R_FAILED(rc)) {
        s->state = FS_KIP_UNKNOWN;
        if (!record)
            snprintf(s->detail, sizeof(s->detail), "Installed, but %s is missing: rebuild it.", FSKIP_SRC_PATH);
        else
            snprintf(s->detail, sizeof(s->detail), "Installed; package2 unreadable (0x%x).", rc);
    } else if (fskip_source_matches(record, len, hash)) {
        s->state = FS_KIP_CURRENT;
        snprintf(s->detail, sizeof(s->detail), "Installed for this firmware.");
    } else {
        s->state = FS_KIP_STALE;
        snprintf(s->detail, sizeof(s->detail),
                 "Built for another firmware: rebuild or remove it before rebooting.");
    }
    free(record);
}

/* One screen line each; README explains the nogc trade-off. */
const char *fs_setup_blocker(const fs_setup_status_t *s)
{
    if (s->emummc)
        return "emuMMC is on: fusee refuses a modified FS under emuMMC.";
    if (s->nogc == 1)
        return "nogc is on: fusee refuses a modified FS. Set nogc = 0 in stratosphere.ini.";
    if (s->nogc < 0)
        return "Set nogc = 0 in stratosphere.ini: unset, fusee may enable nogc and refuse FS.";
    if (!s->dump[0] && !s->keys)
        return "No FS source: in hekate, Tools > Dump Package1/2, then Install.";
    return NULL;
}

/* Writes path via path.tmp, so a failed write never leaves half a KIP. */
static bool write_atomic(const char *path, const void *data, size_t len)
{
    char tmp[256];
    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    FILE *f = fopen(tmp, "wb");
    if (!f)
        return false;
    const bool ok = fwrite(data, 1, len, f) == len;
    if (fclose(f) != 0 || !ok) {
        unlink(tmp);
        return false;
    }
    unlink(path);
    return rename(tmp, path) == 0;
}

bool fs_setup_install(char *msg, size_t cap)
{
    fs_setup_status_t s;
    fs_setup_status(&s);
    const char *blocker = fs_setup_blocker(&s);
    if (blocker) {
        snprintf(msg, cap, "%s", blocker);
        return false;
    }

    bool ok = false;
    char *keys_text = NULL, *dump_kip = NULL;
    u8 *pkg = NULL, *out = NULL;
    const u8 *kip;
    size_t kip_len;
    int err;

    u8 raw[PKG2_HEADER_SIZE];
    Result rc = read_package2(0, raw, sizeof(raw));
    if (R_FAILED(rc)) {
        snprintf(msg, cap, "Cannot read package2 from BIS (0x%x).", rc);
        goto done;
    }
    u8 pkg2_hash[32];
    gc_sha256(raw, sizeof(raw), pkg2_hash);

    char dump_path[FS_SETUP_PATH_MAX];
    if ((dump_kip = hekate_fs_kip(raw, dump_path, sizeof(dump_path), &kip_len)) != NULL) {
        kip = (const u8 *)dump_kip;
    } else {
        size_t keys_len;
        pkg2_keys_t keys;
        keys_text = slurp(FS_SETUP_KEYS_PATH, &keys_len);
        if (!keys_text || pkg2_keys_parse(keys_text, keys_len, &keys) == 0) {
            snprintf(msg, cap, "No hekate dump of this package2 and no package2_key entries in %s.",
                     FS_SETUP_KEYS_PATH);
            goto done;
        }
        pkg2_header_t h;
        err = pkg2_header_open(raw, &keys, &h);
        if (err == PKG2_ERR_KEY) {
            snprintf(msg, cap, "prod.keys lacks this firmware's package2_key: in hekate, Tools > Dump Package1/2.");
            goto done;
        }
        if (err || h.total_size > PKG2_PARTITION - PKG2_OFFSET) {
            snprintf(msg, cap, "%s", pkg2_strerror(err ? err : PKG2_ERR_FORMAT));
            goto done;
        }
        const size_t read_len = (h.total_size + BIS_ALIGN - 1) & ~(size_t)(BIS_ALIGN - 1);
        pkg = malloc(read_len);
        if (!pkg || R_FAILED(rc = read_package2(0, pkg, read_len))) {
            snprintf(msg, cap, pkg ? "Cannot read package2 from BIS (0x%x)." : "Out of memory.", rc);
            goto done;
        }
        const u8 *ini;
        size_t ini_len;
        if ((err = pkg2_find_ini1(pkg, read_len, &h, &ini, &ini_len)) != 0) {
            snprintf(msg, cap, "%s", pkg2_strerror(err));
            goto done;
        }
        if (ini1_find(ini, ini_len, FSKIP_PROGRAM_ID, &kip, &kip_len) != 0) {
            snprintf(msg, cap, "No FS in the package2's INI1.");
            goto done;
        }
    }
    const fskip_fs_t *fs = fskip_identify(kip, kip_len);
    if (!fs) {
        snprintf(msg, cap, "%s", fskip_strerror(FSKIP_ERR_UNKNOWN_FS));
        goto done;
    }

    const fskip_payload_t payload = {
        .image = hookhost_bin,
        .image_size = hookhost_bin_size,
        .total = HH_PAYLOAD_TOTAL,
        .text_size = HH_PAYLOAD_TEXT_SIZE,
        .exec = HH_OFF_EXEC_TRAMP,
        .presence = HH_OFF_PRESENCE_TRAMP,
        .entry = HH_OFF_ENTRY_TRAMP,
    };
    const size_t out_cap = fskip_size(kip, kip_len, &payload);
    size_t out_len = 0;
    out = malloc(out_cap);
    if (!out) {
        snprintf(msg, cap, "Out of memory.");
        goto done;
    }
    if ((err = fskip_build(kip, kip_len, fs, &payload, out, out_cap, &out_len)) != 0) {
        snprintf(msg, cap, "%s", fskip_strerror(err));
        goto done;
    }

    u8 fs_hash[32];
    char record[FSKIP_SRC_SIZE];
    gc_sha256(kip, kip_len, fs_hash);
    fskip_source_format(record, pkg2_hash, fs_hash);
    mkdir("sdmc:/atmosphere", 0777);
    mkdir("sdmc:/atmosphere/kips", 0777);
    mkdir("sdmc:/switch", 0777);
    mkdir("sdmc:/switch/CardLoader", 0777);
    /* Record first: the xci sysmodule deletes a KIP whose record names another
     * package2, and a stale record must not meet the new KIP. A failed write
     * leaves neither file, so no record ever vouches for an old KIP. */
    if (!write_atomic(SD(FSKIP_SRC_PATH), record, strlen(record)) ||
        !write_atomic(SD(FSKIP_KIP_PATH), out, out_len)) {
        snprintf(msg, cap, "Writing the FS KIP failed (%s).", strerror(errno));
        unlink(SD(FSKIP_KIP_PATH));
        unlink(SD(FSKIP_SRC_PATH));
        goto done;
    }
    snprintf(msg, cap, "Installed for FS %s. Reboot to load it.", fs->name);
    ok = true;

done:
    free(out);
    free(pkg);
    free(keys_text);
    free(dump_kip);
    return ok;
}

bool fs_setup_remove(char *msg, size_t cap)
{
    const bool had = exists(SD(FSKIP_KIP_PATH));
    unlink(SD(FSKIP_SRC_PATH));
    if (had && unlink(SD(FSKIP_KIP_PATH)) != 0) {
        snprintf(msg, cap, "Removing %s failed (%s).", FSKIP_KIP_PATH, strerror(errno));
        return false;
    }
    snprintf(msg, cap, had ? "Removed. The next boot uses the console's own FS." : "Nothing installed.");
    return true;
}
