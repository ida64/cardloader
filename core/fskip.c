#include "fskip.h"

#include <string.h>

#include "crypto.h"

/* fusee's FsVersion_23_5_0 / FsVersion_23_5_0_Exfat, full digests. */
const fskip_fs_t FSKIP_FS_BUILDS[] = {
    { "23.5.0",
      { 0x01, 0xED, 0x6B, 0x87, 0x4C, 0x1F, 0xEF, 0x41, 0x4B, 0x23, 0xE2, 0xB5, 0x2F, 0xD7, 0x75, 0xE5,
        0x60, 0x72, 0x1B, 0xB9, 0x3F, 0xD7, 0x16, 0xD4, 0xEA, 0x66, 0x47, 0x9C, 0xC2, 0x3A, 0x48, 0x31 },
      0 },
    { "23.5.0 exFAT",
      { 0x7B, 0x90, 0x28, 0x37, 0xF2, 0x00, 0x27, 0x49, 0x74, 0x15, 0xE2, 0xAD, 0x51, 0x53, 0x4E, 0x6E,
        0xF8, 0x3C, 0x8F, 0xC1, 0xE2, 0x42, 0x27, 0x1C, 0x42, 0x9C, 0xDC, 0x8F, 0x3E, 0x66, 0xCB, 0x47 },
      0xB200 },
};
const size_t FSKIP_FS_BUILD_COUNT = sizeof(FSKIP_FS_BUILDS) / sizeof(FSKIP_FS_BUILDS[0]);

/* FS 23.5.0 (FAT32) .text offsets and the instruction each must hold. */
#define SITE_EXECUTOR  0x18C3B0u /* SUB SP, SP, #0x100: ASIC transaction executor */
#define SITE_PRESENCE  0x18F280u /* STP X29, X30, [SP, #-0x10]!: inserted predicate */
#define SITE_INITDATA  0x187A1Cu /* BL sub_191390: InitialData check */
#define SITE_CARD_CERT 0x187B30u /* BL sub_18FDC0: card certificate RSA verify */
#define SITE_HDR_SIG   0x187088u /* BL sub_18FCF0: card header RSA verify (page 0, Nintendo key) */
#define SITE_HDR_SIG2  0x18728Cu /* BL sub_18FCF0: second header verify, key from the card (header 0x10F bit 7) */
#define SITE_CRT0_BSS  0x30u     /* crt0's BL memset over .bss, in every build */
#define SITE_GC_RANDOM 0x190480u /* game card random wrapper, the words below */

static const struct {
    uint32_t offset, insn;
} SITES[] = {
    { SITE_EXECUTOR, 0xD10403FFu },
    { SITE_PRESENCE, 0xA9BF7BFDu },
    { SITE_INITDATA, 0x9400265Du },
    { SITE_CARD_CERT, 0x940020A4u },
    { SITE_HDR_SIG, 0x9400231Au },
    { SITE_HDR_SIG2, 0x94002299u },
};

/* Result wrapper(void *, void *buf, size_t size) around the csrng client: its
 * only callers, all in the game card code, fill 0x20-byte host randoms. From
 * the BL on it becomes a fill with 0x11 that returns success, so the host
 * random of the card session is the constant the hook host assumes
 * (core/lotus3.h). */
static const uint32_t GC_RANDOM[] = {
    0xA9BF7BFDu, /* STP X29, X30, [SP, #-0x10]! */
    0x910003FDu, /* MOV X29, SP */
    0xAA0103E0u, /* MOV X0, X1 */
    0xAA0203E1u, /* MOV X1, X2 */
    0x94000000u, /* BL csrng GenerateRandomBytes (target not compared) */
    0x7100001Fu, /* CMP W0, #0 */
    0x529B0048u, /* MOV W8, #0xD802 */
    0x72A00288u, /* MOVK W8, #0x14, LSL #16 */
    0x1A8803E0u, /* CSEL W0, WZR, W8, EQ */
    0xA8C17BFDu, /* LDP X29, X30, [SP], #0x10 */
    0xD65F03C0u, /* RET */
};
#define GC_RANDOM_CALL 4 /* index of the BL; the fill replaces it and the result conversion */
static const uint32_t GC_RANDOM_FILL[] = {
    0x52800228u, /* MOV W8, #0x11 */
    0x38001408u, /* STRB W8, [X0], #1 */
    0xF1000421u, /* SUBS X1, X1, #1 */
    0x54FFFFC1u, /* B.NE STRB */
    0x2A1F03E0u, /* MOV W0, WZR */
};

#define INSN_B         0x14000000u
#define INSN_BL        0x94000000u
#define INSN_BL_MASK   0xFC000000u
#define INSN_MOV_W0_0  0x52800000u
#define SVC_SET_PROCESS_MEMORY_PERMISSION 0x73u

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void wr32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* B/BL from text offset `from` to `to`; both within the KIP's .text. */
static uint32_t branch(uint32_t op, uint32_t from, uint32_t to)
{
    const int64_t delta = ((int64_t)to - (int64_t)from) / 4;
    return op | ((uint32_t)delta & 0x03FFFFFFu);
}

/* Enables one syscall: set its bit in the matching EnableSystemCalls
 * descriptor (low bits 01111, index in bits 29-31, 24-bit mask in 5-28),
 * or add a descriptor in a free slot. */
static int enable_svc(uint32_t caps[KIP_CAPS], unsigned svc)
{
    const uint32_t index = svc / 24, bit = 1u << (5 + svc % 24);
    for (unsigned i = 0; i < KIP_CAPS; i++) {
        if (caps[i] != KIP_CAP_EMPTY && (caps[i] & 0x1Fu) == 0x0Fu && caps[i] >> 29 == index) {
            caps[i] |= bit;
            return 0;
        }
    }
    for (unsigned i = 0; i < KIP_CAPS; i++) {
        if (caps[i] == KIP_CAP_EMPTY) {
            caps[i] = index << 29 | bit | 0x0Fu;
            return 0;
        }
    }
    return FSKIP_ERR_CAPS;
}

const fskip_fs_t *fskip_identify(const uint8_t *kip, size_t len)
{
    uint8_t digest[32];
    gc_sha256(kip, len, digest);
    for (size_t i = 0; i < FSKIP_FS_BUILD_COUNT; i++)
        if (memcmp(digest, FSKIP_FS_BUILDS[i].sha256, 32) == 0)
            return &FSKIP_FS_BUILDS[i];
    return NULL;
}

size_t fskip_size(const uint8_t *fs_kip, size_t len, const fskip_payload_t *p)
{
    kip_header_t h;
    size_t n;
    if (kip_parse(fs_kip, len, &h, &n))
        return 0;
    return KIP_HEADER_SIZE + (size_t)p->total + h.seg[KIP_RX].size + h.seg[KIP_RO].size + h.seg[KIP_RW].size;
}

/* Besides the offsets fitting the image: FS's crt0 registers every executable
 * Code region as a module through the MOD0 header whose offset is the word at
 * +4, and stops for good on a region without one, so the image needs it. */
static bool payload_ok(const fskip_payload_t *p)
{
    if (!p->image || p->image_size < 8)
        return false;
    const uint32_t mod0 = rd32(p->image + 4);
    return mod0 % 4 == 0 && (uint64_t)mod0 + 0x1C <= p->image_size && memcmp(p->image + mod0, "MOD0", 4) == 0 &&
           p->total % KIP_PAGE_SIZE == 0 && p->image_size <= p->total && p->text_size <= p->total &&
           p->exec + 4 <= p->text_size && p->presence + 4 <= p->text_size && p->entry + 4 <= p->text_size;
}

int fskip_build(const uint8_t *fs_kip, size_t len, const fskip_fs_t *fs, const fskip_payload_t *p,
                uint8_t *out, size_t cap, size_t *out_len)
{
    kip_header_t h;
    size_t n;
    int rc = kip_parse(fs_kip, len, &h, &n);
    if (rc)
        return rc;
    if (h.program_id != FSKIP_PROGRAM_ID)
        return FSKIP_ERR_NOT_FS;
    if (!payload_ok(p))
        return FSKIP_ERR_PAYLOAD;
    const size_t size = fskip_size(fs_kip, len, p);
    if (cap < size)
        return FSKIP_ERR_SPACE;

    /* FS's segments, decompressed into place; .text after the hook host. */
    uint8_t *text = out + KIP_HEADER_SIZE;
    uint8_t *fs_text = text + p->total;
    uint8_t *ro = fs_text + h.seg[KIP_RX].size;
    uint8_t *rw = ro + h.seg[KIP_RO].size;
    uint8_t *const segs[KIP_SEGMENTS] = { fs_text, ro, rw };
    rc = kip_unpack(fs_kip, &h, segs);
    if (rc)
        return rc;

    const uint32_t fs_text_size = h.seg[KIP_RX].size;
    for (size_t i = 0; i < sizeof(SITES) / sizeof(SITES[0]); i++) {
        const uint32_t at = SITES[i].offset + fs->shift;
        if (at + 4 > fs_text_size || rd32(fs_text + at) != SITES[i].insn)
            return FSKIP_ERR_SITES;
    }
    if ((rd32(fs_text + SITE_CRT0_BSS) & INSN_BL_MASK) != INSN_BL)
        return FSKIP_ERR_SITES;
    const uint32_t gc_random = SITE_GC_RANDOM + fs->shift;
    if (gc_random + sizeof(GC_RANDOM) > fs_text_size)
        return FSKIP_ERR_SITES;
    for (size_t i = 0; i < sizeof(GC_RANDOM) / sizeof(GC_RANDOM[0]); i++) {
        const uint32_t mask = i == GC_RANDOM_CALL ? INSN_BL_MASK : 0xFFFFFFFFu;
        if ((rd32(fs_text + gc_random + 4 * i) & mask) != GC_RANDOM[i])
            return FSKIP_ERR_SITES;
    }

    /* Header: FS's, with .text grown by the hook host and the rest moved up.
     * Uncompressed, as fusee leaves the segments it patches. */
    kip_header_t o = h;
    o.flags &= (uint8_t)~(KIP_FLAG_COMPRESSED(KIP_RX) | KIP_FLAG_COMPRESSED(KIP_RO) | KIP_FLAG_COMPRESSED(KIP_RW));
    o.seg[KIP_RX].size = p->total + fs_text_size;
    o.seg[KIP_RO].address += p->total;
    o.seg[KIP_RW].address += p->total;
    o.bss_address += p->total;
    for (int s = 0; s < KIP_SEGMENTS; s++)
        o.seg[s].compressed_size = o.seg[s].size;
    rc = enable_svc(o.caps, SVC_SET_PROCESS_MEMORY_PERMISSION);
    if (rc)
        return rc;
    memcpy(out, &o, sizeof(o));

    memcpy(text, p->image, p->image_size);
    memset(text + p->image_size, 0, p->total - p->image_size);

    /* Offsets below are within the new .text: FS at p->total. */
    const uint32_t base = p->total;
    wr32(fs_text + SITE_CRT0_BSS, branch(INSN_BL, base + SITE_CRT0_BSS, p->entry));
    wr32(fs_text + SITE_EXECUTOR + fs->shift, branch(INSN_B, base + SITE_EXECUTOR + fs->shift, p->exec));
    wr32(fs_text + SITE_PRESENCE + fs->shift, branch(INSN_B, base + SITE_PRESENCE + fs->shift, p->presence));
    wr32(fs_text + SITE_INITDATA + fs->shift, INSN_MOV_W0_0);
    wr32(fs_text + SITE_CARD_CERT + fs->shift, INSN_MOV_W0_0);
    /* Rebuilt or converted images (merged updates, NSP -> XCI) lost Nintendo's
     * header signature; without these FS resets the card after page 0
     * (2002-2554) and reports it unreadable. */
    wr32(fs_text + SITE_HDR_SIG + fs->shift, INSN_MOV_W0_0);
    wr32(fs_text + SITE_HDR_SIG2 + fs->shift, INSN_MOV_W0_0);
    for (size_t i = 0; i < sizeof(GC_RANDOM_FILL) / sizeof(GC_RANDOM_FILL[0]); i++)
        wr32(fs_text + gc_random + 4 * (GC_RANDOM_CALL + i), GC_RANDOM_FILL[i]);

    *out_len = size;
    return 0;
}

const char *fskip_strerror(int rc)
{
    switch (rc) {
    case KIP_ERR_FORMAT:
        return "FS KIP is malformed";
    case KIP_ERR_LAYOUT:
        return "FS KIP segments are out of order";
    case KIP_ERR_COMPRESS:
        return "FS KIP does not decompress";
    case FSKIP_ERR_NOT_FS:
        return "KIP is not FS";
    case FSKIP_ERR_UNKNOWN_FS:
        return "this FS build is not supported (CardLoader needs FS 23.5.0)";
    case FSKIP_ERR_SITES:
        return "FS hook sites do not match";
    case FSKIP_ERR_PAYLOAD:
        return "hook host image does not match its layout";
    case FSKIP_ERR_CAPS:
        return "no free capability slot in the FS KIP";
    case FSKIP_ERR_SPACE:
        return "output buffer too small";
    default:
        return "FS KIP error";
    }
}

static void hex(char *out, const uint8_t *b, size_t n)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[b[i] >> 4];
        out[2 * i + 1] = digits[b[i] & 15];
    }
}

void fskip_source_format(char out[FSKIP_SRC_SIZE], const uint8_t pkg2_hash[32], const uint8_t fs_hash[32])
{
    char *p = out;
    memcpy(p, "pkg2 ", 5);
    hex(p + 5, pkg2_hash, 32);
    p += 5 + 64;
    memcpy(p, "\nfs ", 4);
    hex(p + 4, fs_hash, 32);
    p += 4 + 64;
    memcpy(p, "\n", 2);
}

bool fskip_source_matches(const char *text, size_t len, const uint8_t pkg2_hash[32])
{
    char want[5 + 64];
    memcpy(want, "pkg2 ", 5);
    hex(want + 5, pkg2_hash, 32);
    return len >= sizeof(want) && memcmp(text, want, sizeof(want)) == 0;
}
