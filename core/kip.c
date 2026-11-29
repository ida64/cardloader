#include "kip.h"

#include <string.h>

_Static_assert(sizeof(kip_header_t) == KIP_HEADER_SIZE, "KIP header layout");

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static uint64_t page_up(uint64_t v)
{
    return (v + KIP_PAGE_SIZE - 1) & ~(uint64_t)(KIP_PAGE_SIZE - 1);
}

int kip_parse(const uint8_t *data, size_t len, kip_header_t *h, size_t *kip_len)
{
    if (len < KIP_HEADER_SIZE)
        return KIP_ERR_FORMAT;
    memcpy(h, data, sizeof(*h));
    if (memcmp(h->magic, "KIP1", 4) != 0)
        return KIP_ERR_FORMAT;

    uint64_t total = KIP_HEADER_SIZE;
    for (int s = 0; s < KIP_SEGMENTS; s++) {
        const kip_segment_t *g = &h->seg[s];
        if (!(h->flags & KIP_FLAG_COMPRESSED(s)) && g->compressed_size != g->size)
            return KIP_ERR_FORMAT;
        total += g->compressed_size;
    }
    if (total > len)
        return KIP_ERR_FORMAT;

    /* mesosphere's MakeCreateProcessParameter: .text at 0, page-aligned
     * segments in order, .bss after .data. */
    const kip_segment_t *rx = &h->seg[KIP_RX], *ro = &h->seg[KIP_RO], *rw = &h->seg[KIP_RW];
    if (rx->address != 0 || ro->address % KIP_PAGE_SIZE || rw->address % KIP_PAGE_SIZE)
        return KIP_ERR_LAYOUT;
    if (page_up(rx->size) > ro->address || (uint64_t)ro->address + page_up(ro->size) > rw->address ||
        (uint64_t)rw->address + rw->size > h->bss_address)
        return KIP_ERR_LAYOUT;
    *kip_len = (size_t)total;
    return 0;
}

int kip_blz_uncompress(uint8_t *buf, size_t comp_size, size_t out_size)
{
    if (comp_size < 12)
        return KIP_ERR_COMPRESS;
    const uint8_t *end = buf + comp_size;
    const uint32_t total = rd32(end - 12);
    const uint32_t footer = rd32(end - 8);
    const uint32_t additional = rd32(end - 4);
    if (total > comp_size || footer < 12 || footer > total || (uint64_t)comp_size + additional != out_size)
        return KIP_ERR_COMPRESS;

    /* Bytes before start are an uncompressed prefix and stay where they are.
     * Output grows downward from start + total + additional; every index
     * below stays inside [0, total + additional). */
    uint8_t *start = buf + (comp_size - total);
    const uint64_t limit = (uint64_t)total + additional;
    uint32_t cmp = total - footer;
    uint64_t out = limit;
    while (out) {
        if (cmp < 1)
            return KIP_ERR_COMPRESS;
        uint8_t control = start[--cmp];
        for (int i = 0; i < 8 && out; i++, control <<= 1) {
            if (control & 0x80) {
                if (cmp < 2)
                    return KIP_ERR_COMPRESS;
                cmp -= 2;
                const uint32_t seg = (uint32_t)start[cmp] | (uint32_t)start[cmp + 1] << 8;
                const uint32_t seg_ofs = (seg & 0xFFF) + 3;
                uint64_t seg_size = (seg >> 12) + 3;
                if (seg_size > out)
                    seg_size = out;
                if (out + seg_ofs > limit)
                    return KIP_ERR_COMPRESS;
                out -= seg_size;
                for (uint64_t j = 0; j < seg_size; j++)
                    start[out + j] = start[out + seg_ofs + j];
            } else {
                if (cmp < 1)
                    return KIP_ERR_COMPRESS;
                start[--out] = start[--cmp];
            }
        }
    }
    return 0;
}

int kip_unpack(const uint8_t *data, const kip_header_t *h, uint8_t *const out[KIP_SEGMENTS])
{
    const uint8_t *src = data + KIP_HEADER_SIZE;
    for (int s = 0; s < KIP_SEGMENTS; s++) {
        const kip_segment_t *g = &h->seg[s];
        if (g->compressed_size > g->size)
            return KIP_ERR_COMPRESS;
        memcpy(out[s], src, g->compressed_size);
        if (h->flags & KIP_FLAG_COMPRESSED(s)) {
            int rc = kip_blz_uncompress(out[s], g->compressed_size, g->size);
            if (rc)
                return rc;
        }
        src += g->compressed_size;
    }
    return 0;
}

int ini1_find(const uint8_t *ini, size_t len, uint64_t program_id, const uint8_t **kip, size_t *kip_len)
{
    if (len < 16 || memcmp(ini, "INI1", 4) != 0)
        return KIP_ERR_FORMAT;
    const uint32_t size = rd32(ini + 4);
    const uint32_t count = rd32(ini + 8);
    if (size < 16 || size > len)
        return KIP_ERR_FORMAT;
    size_t off = 16;
    for (uint32_t i = 0; i < count; i++) {
        kip_header_t h;
        size_t n;
        int rc = kip_parse(ini + off, size - off, &h, &n);
        if (rc)
            return rc;
        if (h.program_id == program_id) {
            *kip = ini + off;
            *kip_len = n;
            return 0;
        }
        off += n;
    }
    return KIP_ERR_NOT_FOUND;
}
