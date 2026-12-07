/* USB Mass Storage (BOT + SCSI) against a simulated device: bring-up with a
 * unit that needs time, READ(10)/READ(16) choice, and the recovery paths
 * (data-phase stall, a broken CSW). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "msc.h"

static int fails;

static void chk(const char *what, int ok)
{
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok)
        fails++;
}

static uint32_t be32(const uint8_t *p) { return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]; }
static void put32be(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }

/* Sector s holds (s, byte index) everywhere: content is a function of the
 * LBA, so a 4 TiB disk needs no memory. */
static uint8_t sector_byte(uint64_t s, uint32_t i)
{
    return (uint8_t)((s * 131u) ^ (s >> 32) ^ i);
}

enum { WANT_CBW, IN_DATA, OUT_DATA, WANT_CSW };

typedef struct {
    /* Device. */
    uint64_t blocks;
    uint32_t block_size;
    uint8_t device_type;
    int tur_busy;          /* TEST UNIT READY failures before it passes */
    uint8_t tur_sense;     /* sense key they report */
    int stall_read_once;   /* stall the next READ's data phase (then UNIT ATTENTION) */
    int bad_csw_once;      /* corrupt the next CSW signature */
    /* BOT state. */
    int phase;
    uint32_t tag, residue;
    uint8_t status;
    uint8_t reply[0x20000];
    uint32_t reply_len, reply_pos;
    uint8_t sense_key;
    int stall_data;
    /* Observed. */
    int resets, halts_in, halts_out, sleeps;
    uint8_t last_read_op;
    int cmds;
} sim_t;

static sim_t g_dev;

static void fail_cmd(sim_t *d, uint8_t key)
{
    d->status = 1;
    d->sense_key = key;
}

static void handle(sim_t *d, const uint8_t *cb, uint32_t len)
{
    d->status = 0;
    d->reply_len = 0;
    d->reply_pos = 0;
    d->stall_data = 0;
    d->cmds++;
    memset(d->reply, 0, len < sizeof(d->reply) ? len : sizeof(d->reply));
    switch (cb[0]) {
    case 0x12: /* INQUIRY */
        d->reply[0] = d->device_type;
        memcpy(d->reply + 8, "ACME    ", 8);
        memcpy(d->reply + 16, "Flash Stick     ", 16);
        d->reply_len = 36;
        break;
    case 0x00: /* TEST UNIT READY */
        if (d->tur_busy > 0) {
            d->tur_busy--;
            fail_cmd(d, d->tur_sense);
        }
        break;
    case 0x03: /* REQUEST SENSE */
        d->reply[0] = 0x70;
        d->reply[2] = d->sense_key;
        d->reply[12] = d->sense_key == 6 ? 0x28 : 0x04;
        d->reply_len = 18;
        d->sense_key = 0;
        break;
    case 0x25: { /* READ CAPACITY(10) */
        uint64_t last = d->blocks - 1;
        put32be(d->reply, last > 0xFFFFFFFFu ? 0xFFFFFFFFu : (uint32_t)last);
        put32be(d->reply + 4, d->block_size);
        d->reply_len = 8;
        break;
    }
    case 0x9E: /* READ CAPACITY(16) */
        put32be(d->reply, (uint32_t)((d->blocks - 1) >> 32));
        put32be(d->reply + 4, (uint32_t)(d->blocks - 1));
        put32be(d->reply + 8, d->block_size);
        d->reply_len = 32;
        break;
    case 0x28:
    case 0x88: { /* READ(10) / READ(16) */
        uint64_t lba;
        uint32_t n;
        if (cb[0] == 0x28) {
            lba = be32(cb + 2);
            n = (uint32_t)cb[7] << 8 | cb[8];
        } else {
            lba = (uint64_t)be32(cb + 2) << 32 | be32(cb + 6);
            n = be32(cb + 10);
        }
        d->last_read_op = cb[0];
        if (d->stall_read_once) {
            d->stall_read_once = 0;
            d->stall_data = 1;
            fail_cmd(d, 6);
            break;
        }
        if (lba + n > d->blocks || n * 512u > sizeof(d->reply)) {
            fail_cmd(d, 5);
            break;
        }
        for (uint32_t s = 0; s < n; s++)
            for (uint32_t i = 0; i < 512; i++)
                d->reply[s * 512 + i] = sector_byte(lba + s, i);
        d->reply_len = n * 512;
        break;
    }
    default:
        fail_cmd(d, 5);
        break;
    }
    if (d->reply_len > len)
        d->reply_len = len;
    d->residue = len - d->reply_len;
}

static int sim_out(void *ctx, const void *buf, uint32_t len, uint32_t *done)
{
    sim_t *d = (sim_t *)ctx;
    const uint8_t *p = (const uint8_t *)buf;
    *done = 0;
    if (d->phase != WANT_CBW || len != 31 || gc_rd32(p) != 0x43425355u)
        return GC_MSC_ESTALL;
    d->tag = gc_rd32(p + 4);
    const uint32_t xfer = gc_rd32(p + 8);
    handle(d, p + 15, xfer);
    d->phase = xfer ? ((p[12] & 0x80) ? IN_DATA : OUT_DATA) : WANT_CSW;
    *done = len;
    return 0;
}

static int sim_in(void *ctx, void *buf, uint32_t len, uint32_t *done)
{
    sim_t *d = (sim_t *)ctx;
    *done = 0;
    if (d->phase == IN_DATA) {
        d->phase = WANT_CSW;
        if (d->stall_data)
            return GC_MSC_ESTALL;
        uint32_t n = d->reply_len < len ? d->reply_len : len;
        memcpy(buf, d->reply, n);
        *done = n;
        return 0;
    }
    if (d->phase != WANT_CSW || len < 13)
        return GC_MSC_ESTALL;
    uint8_t *w = (uint8_t *)buf;
    gc_wr32(w, d->bad_csw_once ? 0xDEADBEEFu : 0x53425355u);
    d->bad_csw_once = 0;
    gc_wr32(w + 4, d->tag);
    gc_wr32(w + 8, d->residue);
    w[12] = d->status;
    *done = 13;
    d->phase = WANT_CBW;
    return 0;
}

static int sim_halt(void *ctx, bool in)
{
    sim_t *d = (sim_t *)ctx;
    if (in)
        d->halts_in++;
    else
        d->halts_out++;
    return 0;
}

static int sim_reset(void *ctx)
{
    sim_t *d = (sim_t *)ctx;
    d->resets++;
    d->phase = WANT_CBW;
    return 0;
}

static void sim_sleep(void *ctx, uint32_t ms)
{
    (void)ms;
    ((sim_t *)ctx)->sleeps++;
}

static const gc_msc_io_t g_io = { sim_out, sim_in, sim_halt, sim_reset, sim_sleep, &g_dev };
static uint8_t g_cmd[GC_MSC_CMD_BUF], g_data[0x2000]; /* 16 sectors per command */

static void dev_reset(uint64_t blocks)
{
    memset(&g_dev, 0, sizeof(g_dev));
    g_dev.blocks = blocks;
    g_dev.block_size = 512;
    g_dev.phase = WANT_CBW;
}

static int sectors_ok(const uint8_t *buf, uint64_t first, uint32_t count)
{
    for (uint32_t s = 0; s < count; s++)
        for (uint32_t i = 0; i < 512; i++)
            if (buf[s * 512 + i] != sector_byte(first + s, i))
                return 0;
    return 1;
}

int main(void)
{
    gc_msc_t m;
    static uint8_t buf[0x10000];

    dev_reset(0x100000); /* 512 MiB */
    g_dev.tur_busy = 3;
    g_dev.tur_sense = 2;
    int rc = gc_msc_init(&m, &g_io, 0, g_cmd, g_data, sizeof(g_data));
    chk("init waits out NOT READY", rc == 0 && g_dev.sleeps == 3);
    chk("inquiry strings trimmed", strcmp(m.vendor, "ACME") == 0 && strcmp(m.product, "Flash Stick") == 0);
    chk("capacity from READ CAPACITY(10)", m.block_size == 512 && m.block_count == 0x100000);
    chk("read across the 16-sector buffer", gc_msc_read(&m, buf, 5, 40) == 0 && sectors_ok(buf, 5, 40));
    chk("small disk reads with READ(10)", g_dev.last_read_op == 0x28);
    chk("last sector", gc_msc_read(&m, buf, 0xFFFFF, 1) == 0 && sectors_ok(buf, 0xFFFFF, 1));
    chk("past the end refused", gc_msc_read(&m, buf, 0xFFFFF, 2) == GC_MSC_EINVAL);
    gc_bdev_t dev = { gc_msc_read, &m };
    chk("works as a gc_bdev_t", gc_bdev_read(&dev, buf, 77, 3) == 0 && sectors_ok(buf, 77, 3));

    g_dev.stall_read_once = 1;
    int halts = g_dev.halts_in;
    chk("data-phase stall: halt cleared, sense read, retried",
        gc_msc_read(&m, buf, 100, 8) == 0 && sectors_ok(buf, 100, 8) && g_dev.halts_in == halts + 1 &&
            g_dev.resets == 0);

    g_dev.bad_csw_once = 1;
    chk("broken CSW fails the read", gc_msc_read(&m, buf, 200, 4) == GC_MSC_EIO);
    chk("and runs reset recovery", g_dev.resets == 1 && g_dev.halts_in >= halts + 2 && g_dev.halts_out == 1);
    chk("next read works", gc_msc_read(&m, buf, 200, 4) == 0 && sectors_ok(buf, 200, 4));

    dev_reset(0x200000000ull); /* 8 TiB: more than READ CAPACITY(10) can say */
    g_dev.tur_busy = 1;
    g_dev.tur_sense = 6;
    rc = gc_msc_init(&m, &g_io, 0, g_cmd, g_data, sizeof(g_data));
    chk("UNIT ATTENTION on power-on, then capacity from READ CAPACITY(16)",
        rc == 0 && m.block_count == 0x200000000ull);
    chk("read straddling LBA 2^32 uses READ(16)",
        gc_msc_read(&m, buf, 0xFFFFFFF8ull, 16) == 0 && sectors_ok(buf, 0xFFFFFFF8ull, 16) && g_dev.last_read_op == 0x88);
    chk("read below 2^32 uses READ(10)", gc_msc_read(&m, buf, 0x10, 1) == 0 && g_dev.last_read_op == 0x28);

    dev_reset(0x1000);
    g_dev.block_size = 4096;
    chk("4 KiB logical blocks refused", gc_msc_init(&m, &g_io, 0, g_cmd, g_data, sizeof(g_data)) == GC_MSC_EUNSUP);
    dev_reset(0x1000);
    g_dev.device_type = 5;
    chk("CD-ROM refused", gc_msc_init(&m, &g_io, 0, g_cmd, g_data, sizeof(g_data)) == GC_MSC_EUNSUP);
    dev_reset(0x1000);
    g_dev.tur_busy = 1000;
    g_dev.tur_sense = 2;
    chk("unit that never becomes ready", gc_msc_init(&m, &g_io, 0, g_cmd, g_data, sizeof(g_data)) == GC_MSC_ENOTREADY);
    dev_reset(0x1000);
    g_dev.tur_busy = 1;
    g_dev.tur_sense = 3; /* medium error: not a readiness condition */
    chk("other TUR failure is not waited out", gc_msc_init(&m, &g_io, 0, g_cmd, g_data, sizeof(g_data)) == GC_MSC_ENOTREADY &&
                                               g_dev.sleeps == 0);

    if (fails)
        printf("%d failure(s)\n", fails);
    else
        printf("PASS\n");
    return fails ? 1 : 0;
}
