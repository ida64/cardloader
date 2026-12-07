/* msc.c - see msc.h. */
#include "msc.h"

#define CBW_SIG 0x43425355u /* "USBC" */
#define CSW_SIG 0x53425355u /* "USBS" */
#define CBW_LEN 31u
#define CSW_LEN 13u

#define SENSE_NOT_READY       2u
#define SENSE_UNIT_ATTENTION  6u
#define READY_TRIES           30u
#define READY_WAIT_MS         100u

static uint32_t rd32be(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void wr32be(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void wr64be(uint8_t *p, uint64_t v)
{
    wr32be(p, (uint32_t)(v >> 32));
    wr32be(p + 4, (uint32_t)v);
}

/* BOT 5.3.4: reset, then clear both halts. */
static void reset_recovery(gc_msc_t *m)
{
    m->io.reset(m->io.ctx);
    m->io.clear_halt(m->io.ctx, true);
    m->io.clear_halt(m->io.ctx, false);
}

/* One CBW / data / CSW exchange. Data, if any, moves through m->data.
 * 0: passed; GC_MSC_ESENSE: the device reports a failed command;
 * GC_MSC_EIO: the transport broke (recovery has run). */
static int transfer(gc_msc_t *m, const uint8_t *cb, uint8_t cb_len, bool in, uint32_t len, uint32_t *moved)
{
    uint8_t *w = m->cmd;
    uint32_t done = 0;
    *moved = 0;
    memset(w, 0, CBW_LEN);
    gc_wr32(w, CBW_SIG);
    gc_wr32(w + 4, ++m->tag);
    gc_wr32(w + 8, len);
    w[12] = in ? 0x80 : 0x00;
    w[13] = m->lun;
    w[14] = cb_len;
    memcpy(w + 15, cb, cb_len);
    if (m->io.bulk_out(m->io.ctx, w, CBW_LEN, &done) != 0 || done != CBW_LEN) {
        reset_recovery(m);
        return GC_MSC_EIO;
    }

    if (len) {
        int rc = in ? m->io.bulk_in(m->io.ctx, m->data, len, &done)
                    : m->io.bulk_out(m->io.ctx, m->data, len, &done);
        if (rc == GC_MSC_ESTALL) {
            /* The device ends the data phase early; its CSW follows. */
            m->io.clear_halt(m->io.ctx, in);
            done = 0;
        } else if (rc != 0) {
            reset_recovery(m);
            return GC_MSC_EIO;
        }
        *moved = done;
    }

    int rc = m->io.bulk_in(m->io.ctx, w, CSW_LEN, &done);
    if (rc == GC_MSC_ESTALL) {
        m->io.clear_halt(m->io.ctx, true);
        rc = m->io.bulk_in(m->io.ctx, w, CSW_LEN, &done);
    }
    if (rc != 0 || done != CSW_LEN || gc_rd32(w) != CSW_SIG || gc_rd32(w + 4) != m->tag || w[12] > 1) {
        reset_recovery(m); /* no valid CSW, or phase error */
        return GC_MSC_EIO;
    }
    return w[12] == 0 ? 0 : GC_MSC_ESENSE;
}

/* A command; on failure REQUEST SENSE fills m->sense. */
static int command(gc_msc_t *m, const uint8_t *cb, uint8_t cb_len, uint32_t len, uint32_t *moved)
{
    memset(m->sense, 0, sizeof(m->sense));
    int rc = transfer(m, cb, cb_len, true, len, moved);
    if (rc != GC_MSC_ESENSE)
        return rc;
    const uint8_t rs[6] = { 0x03, 0, 0, 0, 18, 0 };
    uint32_t got = 0;
    if (transfer(m, rs, sizeof(rs), true, 18, &got) == 0 && got >= 14) {
        m->sense[0] = m->data[2] & 0x0F;
        m->sense[1] = m->data[12];
        m->sense[2] = m->data[13];
    }
    return GC_MSC_ESENSE;
}

/* A command that a pending UNIT ATTENTION (media change, power on) may
 * fail once. */
static int command_retry(gc_msc_t *m, const uint8_t *cb, uint8_t cb_len, uint32_t len, uint32_t *moved)
{
    int rc = command(m, cb, cb_len, len, moved);
    if (rc == GC_MSC_ESENSE && m->sense[0] == SENSE_UNIT_ATTENTION)
        rc = command(m, cb, cb_len, len, moved);
    return rc;
}

static void copy_trimmed(char *dst, const uint8_t *src, size_t n)
{
    memcpy(dst, src, n);
    dst[n] = 0;
    while (n && (dst[n - 1] == ' ' || dst[n - 1] == 0))
        dst[--n] = 0;
}

int gc_msc_init(gc_msc_t *m, const gc_msc_io_t *io, uint8_t lun, uint8_t *cmd, uint8_t *data, uint32_t data_size)
{
    if (!m || !io || !cmd || !data || data_size < 0x200 || data_size % GC_SECTOR_SIZE)
        return GC_MSC_EINVAL;
    memset(m, 0, sizeof(*m));
    m->io = *io;
    m->lun = lun;
    m->cmd = cmd;
    m->data = data;
    m->data_size = data_size;

    uint32_t got;
    const uint8_t inquiry[6] = { 0x12, 0, 0, 0, 36, 0 };
    int rc = command_retry(m, inquiry, sizeof(inquiry), 36, &got);
    if (rc)
        return rc;
    if (got < 32 || (m->data[0] & 0x1F) != 0x00 || (m->data[0] >> 5) != 0)
        return GC_MSC_EUNSUP;
    copy_trimmed(m->vendor, m->data + 8, 8);
    copy_trimmed(m->product, m->data + 16, 16);

    const uint8_t tur[6] = { 0x00 };
    for (uint32_t i = 0;; i++) {
        rc = command(m, tur, sizeof(tur), 0, &got);
        if (rc == 0)
            break;
        if (rc != GC_MSC_ESENSE)
            return rc;
        if ((m->sense[0] != SENSE_NOT_READY && m->sense[0] != SENSE_UNIT_ATTENTION) || i + 1 == READY_TRIES)
            return GC_MSC_ENOTREADY;
        if (m->io.sleep_ms)
            m->io.sleep_ms(m->io.ctx, READY_WAIT_MS);
    }

    const uint8_t cap10[10] = { 0x25 };
    rc = command_retry(m, cap10, sizeof(cap10), 8, &got);
    if (rc)
        return rc;
    if (got < 8)
        return GC_MSC_EIO;
    uint64_t last = rd32be(m->data);
    m->block_size = rd32be(m->data + 4);
    if (last == 0xFFFFFFFFu) {
        uint8_t cap16[16] = { 0x9E, 0x10 };
        wr32be(cap16 + 10, 32);
        rc = command_retry(m, cap16, sizeof(cap16), 32, &got);
        if (rc)
            return rc;
        if (got < 12)
            return GC_MSC_EIO;
        last = (uint64_t)rd32be(m->data) << 32 | rd32be(m->data + 4);
        m->block_size = rd32be(m->data + 8);
    }
    if (m->block_size != GC_SECTOR_SIZE)
        return GC_MSC_EUNSUP;
    m->block_count = last + 1;
    return 0;
}

int gc_msc_read(void *msc, void *buf, uint64_t sector, uint32_t count)
{
    gc_msc_t *m = (gc_msc_t *)msc;
    if (!m || !buf || sector > m->block_count || count > m->block_count - sector)
        return GC_MSC_EINVAL;
    uint8_t *dst = (uint8_t *)buf;
    const uint32_t per = m->data_size / GC_SECTOR_SIZE;
    while (count) {
        const uint32_t n = count < per ? count : per;
        uint8_t cb[16] = { 0 };
        uint8_t cb_len;
        if (sector + n - 1 <= 0xFFFFFFFFu) {
            cb[0] = 0x28; /* READ(10) */
            wr32be(cb + 2, (uint32_t)sector);
            cb[7] = (uint8_t)(n >> 8);
            cb[8] = (uint8_t)n;
            cb_len = 10;
        } else {
            cb[0] = 0x88; /* READ(16) */
            wr64be(cb + 2, sector);
            wr32be(cb + 10, n);
            cb_len = 16;
        }
        uint32_t got = 0;
        int rc = command_retry(m, cb, cb_len, n * GC_SECTOR_SIZE, &got);
        if (rc)
            return rc;
        if (got != n * GC_SECTOR_SIZE)
            return GC_MSC_EIO;
        memcpy(dst, m->data, got);
        dst += got;
        sector += n;
        count -= n;
    }
    return 0;
}
