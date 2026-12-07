/* KIP/BLZ parsing, the hooked FS KIP builder, and (with firmware present)
 * the whole path from a package2 to the KIP fusee loads.
 *
 * Firmware checks need, from the environment:
 *   CL_KEYS        prod.keys with the package2_key for the firmware
 *   CL_PKG2        nx/package2 of BootImagePackage 0100000000000819 (23.5.0)
 *   CL_PKG2_EXFAT  optional, the same from 010000000000081B
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "crypto.h"
#include "fskip.h"
#include "kip.h"
#include "pkg2.h"

static int fails;

static void chk(const char *what, int ok)
{
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok)
        fails++;
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void wr32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        p[i] = (uint8_t)(v >> (8 * i));
}

/* Target of a B/BL at text offset `at`, or -1 if it is neither. */
static int64_t branch_target(uint32_t insn, uint32_t at, uint32_t op)
{
    if ((insn & 0xFC000000u) != op)
        return -1;
    int64_t imm = insn & 0x03FFFFFFu;
    if (imm & 0x02000000)
        imm -= 0x04000000;
    return (int64_t)at + imm * 4;
}

/* ---- BLZ ------------------------------------------------------------- */

/* Greedy encoder for the decoder's format: output is produced from the end,
 * a reference copies seg_ofs bytes further on (already produced). Writes the
 * compressed stream plus footer; returns its size. */
static size_t blz_encode(const uint8_t *in, size_t n, uint8_t *out)
{
    uint8_t *stream = malloc(n * 2 + 64);
    size_t len = 0; /* stream bytes, built back to front then reversed */
    size_t pos = n;
    while (pos) {
        uint8_t control = 0;
        uint8_t group[8 * 2];
        size_t glen = 0;
        for (int bit = 0; bit < 8 && pos; bit++) {
            size_t best = 0, best_ofs = 0;
            for (size_t ofs = 3; ofs <= 0xFFF + 3 && pos + ofs <= n; ofs++) {
                size_t l = 0;
                while (l < 18 && l < pos && l < ofs && in[pos - 1 - l] == in[pos - 1 - l + ofs])
                    l++;
                if (l > best)
                    best = l, best_ofs = ofs;
            }
            if (best >= 3) {
                const uint16_t seg = (uint16_t)((best - 3) << 12 | (best_ofs - 3));
                control |= (uint8_t)(0x80 >> bit);
                group[glen++] = (uint8_t)(seg >> 8); /* read back as [lo, hi] */
                group[glen++] = (uint8_t)seg;
                pos -= best;
            } else {
                group[glen++] = in[--pos];
            }
        }
        stream[len++] = control;
        memcpy(stream + len, group, glen);
        len += glen;
    }
    for (size_t i = 0; i < len; i++)
        out[i] = stream[len - 1 - i];
    free(stream);
    const uint32_t total = (uint32_t)(len + 12);
    wr32(out + len, total);
    wr32(out + len + 4, 12);
    wr32(out + len + 8, (uint32_t)(n - total));
    return total;
}

static void test_blz(void)
{
    printf("-- BLZ\n");
    enum { N = 8192 };
    uint8_t *plain = malloc(N), *buf = malloc(N + 64);
    for (size_t i = 0; i < N; i++)
        plain[i] = (uint8_t)((i % 61) * 7 + (i / 1024));
    const size_t comp = blz_encode(plain, N, buf);
    chk("test stream compresses", comp < N / 2);
    chk("round trip", kip_blz_uncompress(buf, comp, N) == 0 && memcmp(buf, plain, N) == 0);

    blz_encode(plain, N, buf);
    chk("declared size mismatch rejected", kip_blz_uncompress(buf, comp, N + 1) == KIP_ERR_COMPRESS);
    wr32(buf + comp - 12, (uint32_t)comp + 1);
    chk("total beyond buffer rejected", kip_blz_uncompress(buf, comp, N) == KIP_ERR_COMPRESS);
    blz_encode(plain, N, buf);
    wr32(buf + comp - 8, 4);
    chk("short footer rejected", kip_blz_uncompress(buf, comp, N) == KIP_ERR_COMPRESS);

    /* Four stream bytes (a literal-only control, three literals), then the
     * input runs out with output still owed. */
    uint8_t tiny[16 + 0x100] = { 0 };
    wr32(tiny + 4, 16);
    wr32(tiny + 8, 12);
    wr32(tiny + 12, 0x100);
    chk("exhausted stream rejected", kip_blz_uncompress(tiny, 16, sizeof(tiny)) == KIP_ERR_COMPRESS);
    free(plain);
    free(buf);
}

/* ---- synthetic FS ---------------------------------------------------- */

#define FAKE_TEXT 0x19C004u /* reaches past the exFAT-shifted sites */
#define FAKE_RO   0x1800u
#define FAKE_RW   0x900u
#define FAKE_BSS  0x3000u

typedef struct {
    uint8_t *kip;
    size_t len;
} blob_t;

/* FS's game card random wrapper (core/fskip.c), with any BL target. */
static const uint32_t GC_RANDOM[] = { 0xA9BF7BFDu, 0x910003FDu, 0xAA0103E0u, 0xAA0203E1u, 0x9400B12Cu, 0x7100001Fu,
                                      0x529B0048u, 0x72A00288u, 0x1A8803E0u, 0xA8C17BFDu, 0xD65F03C0u };
#define GC_RANDOM_AT 0x190480u

/* An uncompressed KIP shaped like FS: the expected words at the hook sites
 * (shifted), a BL at crt0+0x30, recognisable bytes elsewhere. */
static blob_t fake_fs(uint32_t shift, uint64_t program_id, uint32_t svc_group4_cap)
{
    blob_t b;
    b.len = KIP_HEADER_SIZE + FAKE_TEXT + FAKE_RO + FAKE_RW;
    b.kip = malloc(b.len);
    kip_header_t h;
    memset(&h, 0, sizeof(h));
    memcpy(h.magic, "KIP1", 4);
    memcpy(h.name, "FS", 2);
    h.program_id = program_id;
    h.flags = 0x78; /* uncompressed, 64-bit, secure memory, immortal */
    h.seg[KIP_RX] = (kip_segment_t){ 0, FAKE_TEXT, FAKE_TEXT, 0x8 };
    h.seg[KIP_RO] = (kip_segment_t){ 0x19D000, FAKE_RO, FAKE_RO, 0x8000 };
    h.seg[KIP_RW] = (kip_segment_t){ 0x19F000, FAKE_RW, FAKE_RW, 0 };
    h.bss_address = 0x1A0000;
    h.bss_size = FAKE_BSS;
    for (unsigned i = 0; i < KIP_CAPS; i++)
        h.caps[i] = KIP_CAP_EMPTY;
    h.caps[0] = 0x1FFFFFCFu; /* syscalls 0x00-0x17 */
    if (svc_group4_cap)
        h.caps[1] = svc_group4_cap;
    memcpy(b.kip, &h, sizeof(h));
    uint8_t *t = b.kip + KIP_HEADER_SIZE;
    for (size_t i = 0; i < FAKE_TEXT + FAKE_RO + FAKE_RW; i++)
        t[i] = (uint8_t)(i * 13 + 5);
    wr32(t + 0x30, 0x94001234u);
    wr32(t + 0x18C3B0 + shift, 0xD10403FFu);
    wr32(t + 0x18F280 + shift, 0xA9BF7BFDu);
    wr32(t + 0x187A1C + shift, 0x9400265Du);
    wr32(t + 0x187B30 + shift, 0x940020A4u);
    wr32(t + 0x187088 + shift, 0x9400231Au);
    wr32(t + 0x18728C + shift, 0x94002299u);
    for (size_t i = 0; i < sizeof(GC_RANDOM) / sizeof(GC_RANDOM[0]); i++)
        wr32(t + GC_RANDOM_AT + shift + 4 * i, GC_RANDOM[i]);
    return b;
}

static uint8_t g_payload[0x9000];

/* Like hh_start: "b +8", the MOD0 offset, and a MOD0 header there. */
static fskip_payload_t fake_payload(void)
{
    for (size_t i = 0; i < sizeof(g_payload); i++)
        g_payload[i] = (uint8_t)(0xC0 ^ i);
    wr32(g_payload, 0x14000002u);
    wr32(g_payload + 4, 0x30);
    memcpy(g_payload + 0x30, "MOD0", 4);
    return (fskip_payload_t){ g_payload, sizeof(g_payload), 0x10000, 0x7000, 0x50, 0x68, 0x7C };
}

static bool has_svc(const kip_header_t *h, unsigned svc)
{
    for (unsigned i = 0; i < KIP_CAPS; i++) {
        const uint32_t c = h->caps[i];
        if (c != KIP_CAP_EMPTY && (c & 0x1F) == 0x0F && c >> 29 == svc / 24 && (c >> (5 + svc % 24) & 1))
            return true;
    }
    return false;
}

/* Checks an output KIP against its source: layout, payload, FS bytes equal
 * except the patched words, and what those words became. */
static void check_output(const uint8_t *src, size_t src_len, const uint8_t *out, size_t out_len,
                         const fskip_payload_t *p, uint32_t shift)
{
    kip_header_t s, o;
    size_t sn, on;
    chk("source parses", kip_parse(src, src_len, &s, &sn) == 0);
    chk("output parses (kernel layout rules)", kip_parse(out, out_len, &o, &on) == 0);
    chk("output size is header + stored segments (fusee)", on == out_len);
    chk("output uncompressed", (o.flags & 7) == 0 && (o.flags & ~7) == (s.flags & ~7));
    chk(".text grows by the hook host", o.seg[KIP_RX].size == s.seg[KIP_RX].size + p->total);
    chk(".rodata/.data/.bss move up", o.seg[KIP_RO].address == s.seg[KIP_RO].address + p->total &&
                                          o.seg[KIP_RW].address == s.seg[KIP_RW].address + p->total &&
                                          o.bss_address == s.bss_address + p->total &&
                                          o.bss_size == s.bss_size);
    chk("svcSetProcessMemoryPermission enabled", has_svc(&o, 0x73));
    int other_caps = 1;
    for (unsigned i = 0; i < KIP_CAPS; i++)
        if (s.caps[i] != o.caps[i] && !(s.caps[i] == KIP_CAP_EMPTY || ((s.caps[i] & 0x1F) == 0x0F && s.caps[i] >> 29 == 4)))
            other_caps = 0;
    chk("other capabilities unchanged", other_caps);

    const uint8_t *text = out + KIP_HEADER_SIZE;
    chk("hook host first", memcmp(text, p->image, p->image_size) == 0);
    int zero = 1;
    for (size_t i = p->image_size; i < p->total; i++)
        zero &= text[i] == 0;
    chk("hook host padded with zeros", zero);

    uint8_t *segs[KIP_SEGMENTS];
    for (int i = 0; i < KIP_SEGMENTS; i++)
        segs[i] = malloc(s.seg[i].size);
    chk("source unpacks", kip_unpack(src, &s, segs) == 0);
    const uint8_t *fs = text + p->total;
    const uint32_t rng = GC_RANDOM_AT + shift + 16; /* from the BL on */
    const uint32_t patched[] = { 0x30,      0x18C3B0 + shift, 0x18F280 + shift, 0x187A1C + shift, 0x187B30 + shift,
                                 0x187088 + shift, 0x18728C + shift,
                                 rng,       rng + 4,          rng + 8,          rng + 12,         rng + 16 };
    const size_t npatched = sizeof(patched) / sizeof(patched[0]);
    int same = 1;
    for (uint32_t off = 0; off < s.seg[KIP_RX].size; off += 4) {
        bool hit = false;
        for (size_t k = 0; k < npatched; k++)
            hit |= off == patched[k];
        size_t n = s.seg[KIP_RX].size - off < 4 ? s.seg[KIP_RX].size - off : 4;
        if (!hit && memcmp(fs + off, segs[KIP_RX] + off, n) != 0)
            same = 0;
    }
    chk("FS .text unchanged outside the hook sites", same);
    const uint8_t *ro = fs + s.seg[KIP_RX].size;
    chk("FS .rodata unchanged", memcmp(ro, segs[KIP_RO], s.seg[KIP_RO].size) == 0);
    chk("FS .data unchanged", memcmp(ro + s.seg[KIP_RO].size, segs[KIP_RW], s.seg[KIP_RW].size) == 0);

    const uint32_t base = p->total;
    chk("crt0+0x30 BL hh_entry_tramp", branch_target(rd32(fs + 0x30), base + 0x30, 0x94000000u) == p->entry);
    chk("executor B hh_exec_tramp",
        branch_target(rd32(fs + patched[1]), base + patched[1], 0x14000000u) == p->exec);
    chk("presence B hh_presence_tramp",
        branch_target(rd32(fs + patched[2]), base + patched[2], 0x14000000u) == p->presence);
    chk("InitialData check MOV W0,#0", rd32(fs + patched[3]) == 0x52800000u);
    chk("card cert verify MOV W0,#0", rd32(fs + patched[4]) == 0x52800000u);
    chk("card header verify MOV W0,#0", rd32(fs + patched[5]) == 0x52800000u);
    chk("second card header verify MOV W0,#0", rd32(fs + patched[6]) == 0x52800000u);
    /* What the wrapper now runs: MOV W8,#0x11; STRB W8,[X0],#1; SUBS X1,X1,#1;
     * B.NE STRB; MOV W0,WZR. X0/X1 are the caller's buffer/size after the
     * wrapper's two MOVs, which stay. */
    const uint32_t fill[] = { 0x52800228u, 0x38001408u, 0xF1000421u, 0x54FFFFC1u, 0x2A1F03E0u };
    int filled = rd32(fs + rng - 8) == 0xAA0103E0u && rd32(fs + rng - 4) == 0xAA0203E1u;
    for (size_t i = 0; i < 5; i++)
        filled &= rd32(fs + rng + 4 * i) == fill[i];
    chk("game card random fills 0x11 and succeeds", filled);
    chk("wrapper epilogue kept", rd32(fs + rng + 20) == 0xA8C17BFDu && rd32(fs + rng + 24) == 0xD65F03C0u);
    for (int i = 0; i < KIP_SEGMENTS; i++)
        free(segs[i]);
}

static void test_build_synthetic(void)
{
    const fskip_payload_t p = fake_payload();
    for (size_t v = 0; v < FSKIP_FS_BUILD_COUNT; v++) {
        const fskip_fs_t *fs = &FSKIP_FS_BUILDS[v];
        printf("-- synthetic FS, %s sites\n", fs->name);
        blob_t b = fake_fs(fs->shift, FSKIP_PROGRAM_ID, 0x8010000Fu);
        const size_t cap = fskip_size(b.kip, b.len, &p);
        uint8_t *out = malloc(cap);
        size_t n = 0;
        chk("build", fskip_build(b.kip, b.len, fs, &p, out, cap, &n) == 0);
        check_output(b.kip, b.len, out, n, &p, fs->shift);
        chk("existing syscall descriptor extended", rd32(out + 0x80 + 4) == (0x8010000Fu | 1u << (5 + 19)));
        chk("buffer one byte short", fskip_build(b.kip, b.len, fs, &p, out, cap - 1, &n) == FSKIP_ERR_SPACE);
        free(out);
        free(b.kip);
    }

    printf("-- synthetic FS, refusals\n");
    const fskip_fs_t *fat = &FSKIP_FS_BUILDS[0];
    blob_t b = fake_fs(0, FSKIP_PROGRAM_ID, 0);
    const size_t cap = fskip_size(b.kip, b.len, &p);
    uint8_t *out = malloc(cap);
    size_t n;
    chk("descriptor added when none covers 0x73", fskip_build(b.kip, b.len, fat, &p, out, cap, &n) == 0 &&
                                                       rd32(out + 0x80 + 4) == (4u << 29 | 1u << (5 + 19) | 0x0F));
    chk("exFAT sites absent", fskip_build(b.kip, b.len, &FSKIP_FS_BUILDS[1], &p, out, cap, &n) == FSKIP_ERR_SITES);
    wr32(b.kip + KIP_HEADER_SIZE + 0x30, 0xD503201Fu);
    chk("crt0 without BL refused", fskip_build(b.kip, b.len, fat, &p, out, cap, &n) == FSKIP_ERR_SITES);
    free(b.kip);

    b = fake_fs(0, FSKIP_PROGRAM_ID, 0);
    wr32(b.kip + KIP_HEADER_SIZE + GC_RANDOM_AT + 4 * 6, 0x52800000u); /* another Result */
    chk("other game card random wrapper refused", fskip_build(b.kip, b.len, fat, &p, out, cap, &n) == FSKIP_ERR_SITES);
    free(b.kip);

    b = fake_fs(0, 0x0100000000000001ULL, 0);
    chk("not FS refused", fskip_build(b.kip, b.len, fat, &p, out, cap, &n) == FSKIP_ERR_NOT_FS);
    free(b.kip);

    b = fake_fs(0, FSKIP_PROGRAM_ID, 0);
    for (unsigned i = 0; i < KIP_CAPS; i++)
        wr32(b.kip + 0x80 + 4 * i, 0x0000003Fu);
    chk("no capability slot refused", fskip_build(b.kip, b.len, fat, &p, out, cap, &n) == FSKIP_ERR_CAPS);
    free(b.kip);

    b = fake_fs(0, FSKIP_PROGRAM_ID, 0);
    fskip_payload_t bad = p;
    bad.total = 0x10800;
    chk("unaligned payload refused", fskip_build(b.kip, b.len, fat, &bad, out, cap, &n) == FSKIP_ERR_PAYLOAD);
    bad = p;
    bad.exec = bad.text_size;
    chk("trampoline outside .text refused", fskip_build(b.kip, b.len, fat, &bad, out, cap, &n) == FSKIP_ERR_PAYLOAD);
    wr32(g_payload + 4, 0x128FFFC0u); /* an instruction where FS reads the MOD0 offset */
    chk("payload without a MOD0 offset refused", fskip_build(b.kip, b.len, fat, &p, out, cap, &n) == FSKIP_ERR_PAYLOAD);
    wr32(g_payload + 4, 0x34);
    chk("MOD0 offset to no MOD0 refused", fskip_build(b.kip, b.len, fat, &p, out, cap, &n) == FSKIP_ERR_PAYLOAD);
    wr32(g_payload + 4, 0x30);
    kip_header_t h;
    memcpy(&h, b.kip, sizeof(h));
    h.seg[KIP_RO].address = 0x19C000; /* overlaps the end of .text */
    memcpy(b.kip, &h, sizeof(h));
    chk("overlapping segments refused", fskip_build(b.kip, b.len, fat, &p, out, cap, &n) == KIP_ERR_LAYOUT);
    chk("unknown hash not identified", fskip_identify(b.kip, b.len) == NULL);
    free(b.kip);
    free(out);
}

static void test_keys_and_source(void)
{
    printf("-- key file, source record\n");
    const char text[] =
        "master_key_00 = 00112233445566778899aabbccddeeff\n"
        "package2_key_00 = 000102030405060708090A0B0C0D0E0F\r\n"
        "  package2_key_16=ffeeddccbbaa99887766554433221100  \n"
        "package2_key_17 = 0011\n"
        "package2_key_source = 00112233445566778899aabbccddeeff\n";
    pkg2_keys_t k;
    chk("two package2 keys", pkg2_keys_parse(text, sizeof(text) - 1, &k) == 2);
    chk("generations 0x00 and 0x16", k.have == (1u | 1u << 0x16));
    chk("key bytes", k.key[0][10] == 0x0A && k.key[0x16][0] == 0xFF);

    uint8_t a[32], f[32];
    for (int i = 0; i < 32; i++)
        a[i] = (uint8_t)i, f[i] = (uint8_t)(0xF0 + i);
    char rec[FSKIP_SRC_SIZE];
    fskip_source_format(rec, a, f);
    chk("record text", strncmp(rec, "pkg2 000102", 11) == 0 && strstr(rec, "\nfs f0f1f2") != NULL &&
                           rec[strlen(rec) - 1] == '\n');
    chk("record matches its package2", fskip_source_matches(rec, strlen(rec), a));
    a[31] ^= 1;
    chk("record rejects another package2", !fskip_source_matches(rec, strlen(rec), a));
}

/* ---- firmware -------------------------------------------------------- */

static uint8_t *slurp(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *b = malloc((size_t)n + 1);
    if (fread(b, 1, (size_t)n, f) != (size_t)n) {
        free(b);
        b = NULL;
    }
    fclose(f);
    *len = (size_t)n;
    return b;
}

static void test_firmware(const char *env, const fskip_fs_t *want)
{
    const char *keys_path = getenv("CL_KEYS"), *pkg2_path = getenv(env);
    printf("-- firmware %s (%s)\n", want->name, env);
    if (!keys_path || !pkg2_path) {
        printf("skip (CL_KEYS / %s not set)\n", env);
        return;
    }
    size_t klen, plen;
    char *ktext = (char *)slurp(keys_path, &klen);
    uint8_t *pkg = slurp(pkg2_path, &plen);
    if (!ktext || !pkg) {
        chk("firmware files readable", 0);
        return;
    }
    pkg2_keys_t keys;
    pkg2_keys_parse(ktext, klen, &keys);
    pkg2_header_t h;
    int rc = pkg2_header_open(pkg, &keys, &h);
    chk("package2 header decrypts", rc == 0);
    if (rc) {
        printf("     %s\n", pkg2_strerror(rc));
        return;
    }
    printf("     package2_key_%02x, %zu bytes\n", h.generation, h.total_size);
    chk("package2 size", h.total_size <= plen);
    const uint8_t *ini;
    size_t ini_len;
    chk("INI1 found", pkg2_find_ini1(pkg, plen, &h, &ini, &ini_len) == 0);
    const uint8_t *kip;
    size_t kip_len;
    chk("FS in INI1", ini1_find(ini, ini_len, FSKIP_PROGRAM_ID, &kip, &kip_len) == 0);
    chk("FS identified", fskip_identify(kip, kip_len) == want);

    const fskip_payload_t p = fake_payload();
    const size_t cap = fskip_size(kip, kip_len, &p);
    uint8_t *out = malloc(cap);
    size_t n = 0;
    rc = fskip_build(kip, kip_len, want, &p, out, cap, &n);
    chk("hooked KIP built", rc == 0);
    if (rc == 0)
        check_output(kip, kip_len, out, n, &p, want->shift);
    free(out);
    free(pkg);
    free(ktext);
}

int main(void)
{
    test_blz();
    test_build_synthetic();
    test_keys_and_source();
    test_firmware("CL_PKG2", &FSKIP_FS_BUILDS[0]);
    test_firmware("CL_PKG2_EXFAT", &FSKIP_FS_BUILDS[1]);
    if (fails) {
        printf("\n%d FAILURE(S)\n", fails);
        return 1;
    }
    printf("\nall KIP checks pass\n");
    return 0;
}
