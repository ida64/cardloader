/* msc.h - USB Mass Storage: Bulk-Only Transport and the SCSI block commands
 * a read-only reader needs (INQUIRY, TEST UNIT READY, REQUEST SENSE, READ
 * CAPACITY 10/16, READ 10/16), over transport callbacks.
 *
 * The platform owns the USB side: it finds the interface (class 8, subclass
 * 6, protocol 0x50), opens its bulk endpoints and supplies DMA-capable
 * buffers. A logical unit then reads as a gc_bdev_t of 512-byte sectors.
 * Only 512-byte logical blocks are supported: partition tables on 4 KiB
 * native drives count in 4 KiB units, which core/fat.c does not translate.
 *
 * Not thread-safe; BOT allows one command at a time per device anyway.
 */
#ifndef GC_MSC_H
#define GC_MSC_H

#include "gc.h"

#define GC_MSC_EIO      (-1) /* transport failed, even after reset recovery */
#define GC_MSC_ESTALL   (-2) /* returned by the transport: endpoint halted */
#define GC_MSC_ESENSE   (-3) /* command failed; m->sense holds key/ASC/ASCQ */
#define GC_MSC_EUNSUP   (-4) /* not a direct-access device, or blocks != 512 */
#define GC_MSC_ENOTREADY (-5) /* the unit never became ready */
#define GC_MSC_EINVAL   (-6)

#define GC_MSC_CMD_BUF 0x1000 /* minimum size of the command buffer */

typedef struct {
    /* Bulk transfers: 0, GC_MSC_ESTALL, or another negative value; *done is
     * the number of bytes moved. buf is always inside the buffers handed to
     * gc_msc_init. */
    int (*bulk_out)(void *ctx, const void *buf, uint32_t len, uint32_t *done);
    int (*bulk_in)(void *ctx, void *buf, uint32_t len, uint32_t *done);
    /* CLEAR_FEATURE(ENDPOINT_HALT) on the bulk-in (in = true) or -out endpoint. */
    int (*clear_halt)(void *ctx, bool in);
    /* Class request Bulk-Only Mass Storage Reset. */
    int (*reset)(void *ctx);
    /* Waits between readiness polls; may be NULL. */
    void (*sleep_ms)(void *ctx, uint32_t ms);
    void *ctx;
} gc_msc_io_t;

typedef struct {
    gc_msc_io_t io;
    uint8_t lun;
    uint32_t tag;
    uint8_t *cmd;          /* >= GC_MSC_CMD_BUF bytes: CBW, CSW, small replies */
    uint8_t *data;         /* bulk data buffer */
    uint32_t data_size;    /* multiple of 512 */
    uint32_t block_size;
    uint64_t block_count;
    uint8_t sense[3];      /* key, ASC, ASCQ of the last failed command */
    char vendor[9];
    char product[17];
} gc_msc_t;

/* Brings the unit up: INQUIRY, TEST UNIT READY (retried while the unit
 * reports it is becoming ready), READ CAPACITY. */
int gc_msc_init(gc_msc_t *m, const gc_msc_io_t *io, uint8_t lun, uint8_t *cmd, uint8_t *data, uint32_t data_size);

/* count 512-byte sectors from sector; the gc_bdev_t read function (ctx is
 * the gc_msc_t). */
int gc_msc_read(void *msc, void *buf, uint64_t sector, uint32_t count);

#endif /* GC_MSC_H */
