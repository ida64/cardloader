/* fskip.h - CardLoader's FS: the console's own FS KIP with the hook host in
 * front of it, loaded by fusee from sdmc:/atmosphere/kips/.
 *
 * Layout, the same one fusee uses to put emummc inside FS:
 *
 *   .text  [hook host image, HH_PAYLOAD_TOTAL bytes][FS .text]
 *   .rodata, .data, .bss   FS's, each moved up by HH_PAYLOAD_TOTAL
 *
 * The process enters at offset 0, the hook host's hh_start, which gives its
 * own .rodata and .data/.bss their permissions (svcSetProcessMemoryPermission,
 * added to FS's capabilities) and branches to FS's entry. FS itself is
 * unchanged apart from
 *
 *   crt0+0x30         BL memset      -> BL hh_entry_tramp (hook host init)
 *   ASIC executor     SUB SP, ...    -> B  hh_exec_tramp
 *   inserted predicate STP X29, ...  -> B  hh_presence_tramp
 *   InitialData check BL             -> MOV W0, #0
 *   card cert verify  BL             -> MOV W0, #0
 *   card header verify (x2) BL       -> MOV W0, #0
 *   game card random  BL csrng, ...  -> fill with 0x11, return success
 *
 * Every branch is PC-relative, so the KIP works at whatever address the
 * kernel picks. FS is identified by the SHA-256 of its KIP (the hash fusee
 * uses); anything else is refused.
 */
#ifndef FSKIP_H
#define FSKIP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "kip.h"

#define FSKIP_PROGRAM_ID 0x0100000000000000ULL
/* Paths below the SD root. fusee loads every .kip in the kips directory and
 * the first one with FS's program id replaces Nintendo's. */
#define FSKIP_KIP_PATH "/atmosphere/kips/cardloader_fs.kip"
/* Which package2 the KIP was built from (fskip_source_format). */
#define FSKIP_SRC_PATH "/switch/CardLoader/fs_kip.src"

typedef struct {
    const char *name;
    uint8_t sha256[32]; /* of the KIP as stored in the INI1 */
    uint32_t shift;     /* hook sites relative to the FAT32 build */
} fskip_fs_t;

extern const fskip_fs_t FSKIP_FS_BUILDS[];
extern const size_t FSKIP_FS_BUILD_COUNT;

/* The hook host as linked by device/hookhost (offsets from hh_payload.h). */
typedef struct {
    const uint8_t *image; /* flat image, linked at 0: hh_start at 0, MOD0 offset at +4 */
    size_t image_size;
    uint32_t total;       /* HH_PAYLOAD_TOTAL: mapped size, page-aligned */
    uint32_t text_size;   /* HH_PAYLOAD_TEXT_SIZE */
    uint32_t exec;        /* HH_OFF_EXEC_TRAMP */
    uint32_t presence;    /* HH_OFF_PRESENCE_TRAMP */
    uint32_t entry;       /* HH_OFF_ENTRY_TRAMP */
} fskip_payload_t;

enum {
    FSKIP_ERR_NOT_FS = -10,     /* the KIP is not FS */
    FSKIP_ERR_UNKNOWN_FS = -11, /* FS build without known hook sites */
    FSKIP_ERR_SITES = -12,      /* a hook site does not hold the expected instruction */
    FSKIP_ERR_PAYLOAD = -13,    /* hook host image inconsistent with its offsets */
    FSKIP_ERR_CAPS = -14,       /* no capability slot for the extra syscall */
    FSKIP_ERR_SPACE = -15,      /* output buffer too small */
};

/* The known build this KIP is, or NULL. */
const fskip_fs_t *fskip_identify(const uint8_t *kip, size_t len);

/* Bytes fskip_build writes for this FS KIP; 0 if it does not parse. */
size_t fskip_size(const uint8_t *fs_kip, size_t len, const fskip_payload_t *p);

/* Builds the hooked KIP (uncompressed) into out. fs is the build the caller
 * identified the KIP as. */
int fskip_build(const uint8_t *fs_kip, size_t len, const fskip_fs_t *fs, const fskip_payload_t *p,
                uint8_t *out, size_t cap, size_t *out_len);

const char *fskip_strerror(int rc);

/* The FSKIP_SRC_PATH record: "pkg2 <hex>\nfs <hex>\n", where pkg2 is the
 * SHA-256 of the package's first PKG2_HEADER_SIZE bytes (signature and
 * encrypted header, unique per package2) and fs that of the FS KIP. */
#define FSKIP_SRC_SIZE 140
void fskip_source_format(char out[FSKIP_SRC_SIZE], const uint8_t pkg2_hash[32], const uint8_t fs_hash[32]);
/* Whether a record names this package2. */
bool fskip_source_matches(const char *text, size_t len, const uint8_t pkg2_hash[32]);

#endif /* FSKIP_H */
