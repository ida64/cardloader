#include "pkg2.h"

#include <string.h>

#include "crypto.h"

#define META_SECTION_CTR  0x10u /* 4 x 16-byte counters */
#define META_MAGIC        0x50u /* "PK21" */
#define META_SECTION_SIZE 0x60u /* 4 x u32 */
#define META_SECTION_HASH 0x80u /* 4 x SHA-256 of the encrypted section */

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static int hexval(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static bool is_blank(char c)
{
    return c == ' ' || c == '\t' || c == '\r';
}

/* One "package2_key_XX = <32 hex>" line; anything else is ignored. */
static void parse_line(const char *p, const char *end, pkg2_keys_t *k, int *found)
{
    static const char prefix[] = "package2_key_";
    const size_t plen = sizeof(prefix) - 1;
    while (p < end && is_blank(*p))
        p++;
    if ((size_t)(end - p) < plen + 2 || memcmp(p, prefix, plen) != 0)
        return;
    p += plen;
    const int hi = hexval(p[0]), lo = hexval(p[1]);
    if (hi < 0 || lo < 0)
        return;
    const unsigned gen = (unsigned)(hi << 4 | lo);
    p += 2;
    while (p < end && is_blank(*p))
        p++;
    if (p == end || *p++ != '=')
        return;
    while (p < end && is_blank(*p))
        p++;
    uint8_t key[16];
    for (int i = 0; i < 16; i++) {
        if (end - p < 2)
            return;
        const int a = hexval(p[0]), b = hexval(p[1]);
        if (a < 0 || b < 0)
            return;
        key[i] = (uint8_t)(a << 4 | b);
        p += 2;
    }
    while (p < end && is_blank(*p))
        p++;
    if (p != end || gen >= PKG2_KEY_GENERATIONS)
        return;
    memcpy(k->key[gen], key, 16);
    if (!(k->have & 1u << gen))
        (*found)++;
    k->have |= 1u << gen;
}

int pkg2_keys_parse(const char *text, size_t len, pkg2_keys_t *k)
{
    memset(k, 0, sizeof(*k));
    int found = 0;
    const char *p = text, *end = text + len;
    while (p < end) {
        const char *eol = memchr(p, '\n', (size_t)(end - p));
        if (!eol)
            eol = end;
        parse_line(p, eol, k, &found);
        p = eol + 1;
    }
    return found;
}

int pkg2_header_open(const uint8_t raw[PKG2_HEADER_SIZE], const pkg2_keys_t *k, pkg2_header_t *h)
{
    for (unsigned gen = 0; gen < PKG2_KEY_GENERATIONS; gen++) {
        if (!(k->have & 1u << gen))
            continue;
        uint8_t ctr[16];
        memcpy(ctr, raw + 0x100, 16);
        gc_aes128_ctr(k->key[gen], ctr, raw + 0x100, h->meta, 0x100);
        if (memcmp(h->meta + META_MAGIC, "PK21", 4) != 0)
            continue;
        h->generation = gen;
        memcpy(h->key, k->key[gen], 16);
        uint64_t total = PKG2_HEADER_SIZE;
        for (unsigned s = 0; s < PKG2_SECTIONS; s++) {
            h->section_size[s] = rd32(h->meta + META_SECTION_SIZE + 4 * s);
            total += h->section_size[s];
        }
        h->total_size = (size_t)total;
        return 0;
    }
    return PKG2_ERR_KEY;
}

int pkg2_find_ini1(uint8_t *pkg2, size_t len, const pkg2_header_t *h, const uint8_t **ini, size_t *ini_len)
{
    const size_t size = h->section_size[0];
    if (len < h->total_size || size < 0x10 || size % 4)
        return PKG2_ERR_FORMAT;
    uint8_t *kernel = pkg2 + PKG2_HEADER_SIZE;

    uint8_t digest[32];
    gc_sha256(kernel, size, digest);
    if (memcmp(digest, h->meta + META_SECTION_HASH, 32) != 0)
        return PKG2_ERR_HASH;
    uint8_t ctr[16];
    memcpy(ctr, h->meta + META_SECTION_CTR, 16);
    gc_aes128_ctr(h->key, ctr, kernel, kernel, size);

    /* 17.0.0+: the reset vector branches to the init code; within the next
     * 0x1000 bytes a word holds the INI1's offset relative to itself,
     * followed by a zero word. */
    const size_t words = size / 4;
    const size_t branch = rd32(kernel) & 0x00FFFFFFu;
    for (size_t i = branch; i < branch + 0x1000 / 4 && i + 1 < words; i++) {
        const uint64_t off = (uint64_t)i * 4 + rd32(kernel + 4 * i);
        if (rd32(kernel + 4 * (i + 1)) == 0 && off + 16 <= size && memcmp(kernel + off, "INI1", 4) == 0) {
            *ini = kernel + off;
            *ini_len = size - (size_t)off;
            return 0;
        }
    }
    return PKG2_ERR_NO_INI1;
}

const char *pkg2_strerror(int rc)
{
    switch (rc) {
    case PKG2_ERR_KEY:
        return "no package2_key in the key file decrypts this package2";
    case PKG2_ERR_FORMAT:
        return "package2 is truncated or malformed";
    case PKG2_ERR_HASH:
        return "package2 kernel section fails its hash";
    case PKG2_ERR_NO_INI1:
        return "no INI1 in the package2 kernel";
    default:
        return "package2 error";
    }
}
