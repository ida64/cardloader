/* kip.h - KIP1 initial processes and the INI1 that carries them.
 *
 * A KIP is a 0x100-byte header followed by its .text, .rodata and .data
 * segments, each optionally BLZ-compressed (Nintendo's backward LZ). The
 * kernel maps .text at 0 and the others at their header addresses, in that
 * order, followed by .bss. Layout and checks follow fusee and mesosphere's
 * KInitialProcessReader.
 */
#ifndef KIP_H
#define KIP_H

#include <stddef.h>
#include <stdint.h>

#define KIP_HEADER_SIZE 0x100u
#define KIP_PAGE_SIZE   0x1000u
#define KIP_CAPS        32u
#define KIP_CAP_EMPTY   0xFFFFFFFFu

enum { KIP_RX, KIP_RO, KIP_RW, KIP_SEGMENTS };

/* flags: bit n set = segment n is BLZ-compressed. */
#define KIP_FLAG_COMPRESSED(seg) (1u << (seg))

typedef struct {
    uint32_t address;
    uint32_t size;            /* decompressed */
    uint32_t compressed_size; /* bytes in the file */
    uint32_t extra;           /* rx: affinity mask, ro: stack size, rw: reserved */
} kip_segment_t;

typedef struct {
    char magic[4]; /* "KIP1" */
    char name[12];
    uint64_t program_id;
    uint32_t version;
    uint8_t priority;
    uint8_t ideal_core;
    uint8_t reserved_1e;
    uint8_t flags;
    kip_segment_t seg[KIP_SEGMENTS];
    uint32_t bss_address;
    uint32_t bss_size;
    uint32_t reserved[10];
    uint32_t caps[KIP_CAPS];
} kip_header_t;

enum {
    KIP_ERR_FORMAT = -1,   /* not a KIP, or sizes do not fit the buffer */
    KIP_ERR_LAYOUT = -2,   /* segments overlap or are out of order */
    KIP_ERR_COMPRESS = -3, /* BLZ stream inconsistent with the header */
    KIP_ERR_NOT_FOUND = -4,
};

/* Validates the header and the segment layout. *kip_len: header plus the
 * three stored segments, which may be less than len (KIPs inside an INI1). */
int kip_parse(const uint8_t *data, size_t len, kip_header_t *h, size_t *kip_len);

/* Decompresses (or copies) each segment into out[seg], which must hold
 * h->seg[seg].size bytes. data is the KIP as validated by kip_parse. */
int kip_unpack(const uint8_t *data, const kip_header_t *h, uint8_t *const out[KIP_SEGMENTS]);

/* In-place BLZ decompression: buf holds comp_size compressed bytes and has
 * room for out_size, which must equal what the stream's footer declares. */
int kip_blz_uncompress(uint8_t *buf, size_t comp_size, size_t out_size);

/* Finds a process in an INI1 blob. */
int ini1_find(const uint8_t *ini, size_t len, uint64_t program_id, const uint8_t **kip, size_t *kip_len);

#endif /* KIP_H */
