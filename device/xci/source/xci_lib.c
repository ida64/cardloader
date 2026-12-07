/* xci_lib.c - see xci_lib.h. */
#include "xci_lib.h"

#include <string.h>

static bool ends_with(const char *s, const char *suffix)
{
    size_t n = strlen(s), m = strlen(suffix);
    return n >= m && strcmp(s + n - m, suffix) == 0;
}

static const char *last_component(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

/* dst = a + b, bounded. */
static bool join(char *dst, size_t cap, const char *a, const char *b)
{
    size_t na = strlen(a), nb = strlen(b);
    if (na + nb + 1 > cap)
        return false;
    memcpy(dst, a, na);
    memcpy(dst + na, b, nb + 1);
    return true;
}

/* Part index of a split part name ("name.xc0" .. "name.xc9"), or -1. */
static int part_index(const char *s)
{
    size_t n = strlen(s);
    if (n < 4 || memcmp(s + n - 4, ".xc", 3) != 0 || s[n - 1] < '0' || s[n - 1] > '9')
        return -1;
    int i = s[n - 1] - '0';
    return i < XCI_MAX_PARTS ? i : -1;
}

int xci_resolve(const char *dir, const char *in, xci_ref_t *out)
{
    memset(out, 0, sizeof(*out));
    if (!in || !in[0] || strstr(in, "..") || ends_with(in, "/"))
        return XciError_InvalidPath;
    const char *colon = strstr(in, ":/");
    if (colon && colon > in && !memchr(in, '/', (size_t)(colon - in))) {
        /* Absolute: "sdmc:/..." or a drive's "ums0:/...". */
        if (strlen(in) + 1 > sizeof(out->path))
            return XciError_InvalidPath;
        memcpy(out->path, in, strlen(in) + 1);
    } else {
        /* Names live directly in the library directory. */
        if (strchr(in, '/') || strchr(in, ':'))
            return XciError_InvalidPath;
        if (!join(out->path, sizeof(out->path), dir, in))
            return XciError_InvalidPath;
    }
    if (ends_with(out->path, ".xci")) {
        out->split = false;
    } else {
        /* Split: "name" or any "name.xcN" means name.xc0, name.xc1, ... */
        if (part_index(out->path) >= 0)
            out->path[strlen(out->path) - 4] = 0;
        out->split = true;
    }
    const char *name = last_component(out->path);
    if (!name[0] || strlen(name) + 1 > XCI_NAME_MAX)
        return XciError_InvalidPath;
    return 0;
}

typedef struct {
    XciImageEntry e;
    bool has0;
} scan_item_t;

typedef struct {
    scan_item_t items[XCI_MAX_IMAGES];
    uint32_t count;
} scan_t;

static scan_item_t *scan_find(scan_t *sc, const char *name)
{
    for (uint32_t i = 0; i < sc->count; i++)
        if (strcmp(sc->items[i].e.name, name) == 0)
            return &sc->items[i];
    if (sc->count == XCI_MAX_IMAGES)
        return NULL;
    scan_item_t *it = &sc->items[sc->count++];
    memset(it, 0, sizeof(*it));
    memcpy(it->e.name, name, strlen(name) + 1);
    return it;
}

static void scan_add(void *cookie, const char *file, uint64_t size)
{
    scan_t *sc = (scan_t *)cookie;
    size_t n = strlen(file);
    /* Dot files are hidden; macOS leaves "._name.xci" AppleDouble files
     * beside every image it copies. */
    if (file[0] == '.' || n < 5 || n + 1 > XCI_NAME_MAX)
        return;
    char base[XCI_NAME_MAX];
    if (ends_with(file, ".xci")) {
        scan_item_t *it = scan_find(sc, file);
        if (it) {
            it->e.size = size;
            it->e.parts = 1;
            it->has0 = true;
        }
    } else if (part_index(file) >= 0) {
        memcpy(base, file, n - 4);
        base[n - 4] = 0;
        scan_item_t *it = scan_find(sc, base);
        if (it) {
            it->e.size += size;
            it->e.parts++;
            if (part_index(file) == 0)
                it->has0 = true;
        }
    }
}

/* Where an entry's files are: the SD library or <volume>:/xci/ on a drive. */
static bool entry_path(const xci_server_t *s, const XciImageEntry *e, char *out, size_t cap)
{
    char dir[XCI_VOLUME_MAX + sizeof(XCI_DRIVE_LIBRARY)];
    if (!e->volume[0])
        return join(out, cap, s->dir, e->name);
    return join(dir, sizeof(dir), e->volume, ":" XCI_DRIVE_LIBRARY) && join(out, cap, dir, e->name);
}

/* Appends dir's images, tagged with volume. A missing directory adds none. */
static void scan_dir(const xci_fs_t *fs, const char *dir, const char *volume, xci_catalog_t *cat, int *rc)
{
    static scan_t sc; /* 64 entries: keep it off small sysmodule stacks */
    memset(&sc, 0, sizeof(sc));
    if (fs->list(fs->ctx, dir, scan_add, &sc) != 0) {
        *rc = XciError_ListFailed;
        return;
    }
    /* Parts without a .xc0 are not an image. */
    for (uint32_t i = 0; i < sc.count && cat->count < XCI_MAX_IMAGES; i++) {
        if (!sc.items[i].has0)
            continue;
        XciImageEntry *e = &cat->entries[cat->count++];
        *e = sc.items[i].e;
        memcpy(e->volume, volume, strlen(volume) + 1);
    }
}

static int entry_cmp(const XciImageEntry *a, const XciImageEntry *b)
{
    int c = strcmp(a->name, b->name);
    return c ? c : strcmp(a->volume, b->volume);
}

int xci_catalog_scan(const xci_fs_t *fs, const char *dir, xci_catalog_t *cat)
{
    memset(cat, 0, sizeof(*cat));
    /* The SD library must be readable; drives without /xci/ just add nothing. */
    int rc = 0;
    scan_dir(fs, dir, "", cat, &rc);
    if (rc != 0)
        return rc;
    if (fs->drives) {
        static char names[XCI_MAX_DRIVES][XCI_VOLUME_MAX];
        const uint32_t n = fs->drives(fs->ctx, names, XCI_MAX_DRIVES);
        for (uint32_t i = 0; i < n; i++) {
            char ddir[XCI_VOLUME_MAX + sizeof(XCI_DRIVE_LIBRARY)];
            int drc = 0;
            if (join(ddir, sizeof(ddir), names[i], ":" XCI_DRIVE_LIBRARY))
                scan_dir(fs, ddir, names[i], cat, &drc);
        }
    }
    for (uint32_t i = 1; i < cat->count; i++) {
        XciImageEntry e = cat->entries[i];
        uint32_t j = i;
        for (; j > 0 && entry_cmp(&cat->entries[j - 1], &e) > 0; j--)
            cat->entries[j] = cat->entries[j - 1];
        cat->entries[j] = e;
    }
    return 0;
}

int xci_image_open(const xci_fs_t *fs, const xci_ref_t *ref, xci_image_t *img)
{
    memset(img, 0, sizeof(*img));
    img->ref = *ref;
    /* Images outside sdmc: live on a drive: its mount name. */
    const char *colon = strstr(ref->path, ":/");
    if (colon && strncmp(ref->path, "sdmc:", 5) != 0 && (size_t)(colon - ref->path) < XCI_VOLUME_MAX)
        memcpy(img->volume, ref->path, (size_t)(colon - ref->path));
    const char *name = last_component(ref->path);
    memcpy(img->name, name, strlen(name) + 1);

    char path[XCI_PATH_MAX + 4];
    uint64_t size;
    if (!ref->split) {
        if (fs->open(fs->ctx, ref->path, &img->part[0], &size) != 0)
            return XciError_OpenFailed;
        img->total = img->part_end[0] = size;
        img->parts = 1;
    } else {
        /* .xc0, .xc1, ... up to the first one missing; the header below
         * decides whether they are all there. */
        for (uint32_t i = 0; i < XCI_MAX_PARTS; i++) {
            const char ext[] = { '.', 'x', 'c', (char)('0' + i), 0 };
            join(path, sizeof(path), ref->path, ext);
            if (fs->open(fs->ctx, path, &img->part[i], &size) != 0)
                break;
            img->total += size;
            img->part_end[i] = img->total;
            img->parts++;
        }
        if (img->parts == 0)
            return XciError_OpenFailed;
    }
    img->open = true;

    /* Card header: "HEAD" at 0x100, or at 0x1100 behind a CardKeyArea. */
    uint8_t hdr[0x11C];
    uint64_t base = 0;
    bool ok = xci_image_read(fs, img, 0, hdr, sizeof(hdr)) == 0 && memcmp(hdr + 0x100, "HEAD", 4) == 0;
    if (!ok) {
        base = 0x1000;
        ok = xci_image_read(fs, img, base, hdr, sizeof(hdr)) == 0 && memcmp(hdr + 0x100, "HEAD", 4) == 0;
    }
    if (!ok) {
        xci_image_close(fs, img);
        return XciError_NotAnImage;
    }
    /* ValidDataEndAddress: the last 0x200-byte page holding data. A trimmed
     * image ends right after it; anything shorter lost a part or its tail,
     * and FS would fail reading the game. */
    const uint64_t valid_end = (uint64_t)hdr[0x118] | (uint64_t)hdr[0x119] << 8 |
                               (uint64_t)hdr[0x11A] << 16 | (uint64_t)hdr[0x11B] << 24;
    if (img->total < base + (valid_end + 1) * 0x200) {
        xci_image_close(fs, img);
        return XciError_Incomplete;
    }
    return 0;
}

void xci_image_close(const xci_fs_t *fs, xci_image_t *img)
{
    for (uint32_t i = 0; i < img->parts; i++)
        fs->close(fs->ctx, img->part[i]);
    memset(img, 0, sizeof(*img));
}

int xci_image_read(const xci_fs_t *fs, const xci_image_t *img, uint64_t off, void *buf, size_t n)
{
    if (!img->open || off > img->total || n > img->total - off)
        return -1;
    uint8_t *dst = (uint8_t *)buf;
    for (uint32_t i = 0; i < img->parts && n > 0; i++) {
        if (off >= img->part_end[i])
            continue;
        const uint64_t start = i ? img->part_end[i - 1] : 0;
        size_t take = n;
        if (take > img->part_end[i] - off)
            take = (size_t)(img->part_end[i] - off);
        int rc = fs->read(fs->ctx, img->part[i], off - start, dst, take);
        if (rc != 0)
            return rc;
        dst += take;
        off += take;
        n -= take;
    }
    return n ? -1 : 0;
}

void xci_server_init(xci_server_t *s, const xci_fs_t *fs, const char *dir)
{
    memset(s, 0, sizeof(*s));
    s->fs = fs;
    size_t n = strlen(dir);
    if (n + 2 > sizeof(s->dir))
        n = sizeof(s->dir) - 2;
    memcpy(s->dir, dir, n);
    if (n == 0 || s->dir[n - 1] != '/')
        s->dir[n++] = '/';
    s->dir[n] = 0;
}

void xci_server_boot(xci_server_t *s, hh_window_t *w)
{
    w->total = 0;
    s->gen = w->swap_req;
}

int xci_server_select(xci_server_t *s, hh_window_t *w, const char *name_or_path)
{
    if (__atomic_load_n(&w->swap_req, __ATOMIC_ACQUIRE) !=
        __atomic_load_n(&w->swap_done, __ATOMIC_ACQUIRE))
        return XciError_Busy;
    xci_ref_t ref;
    int rc = xci_resolve(s->dir, name_or_path, &ref);
    if (rc != 0)
        return rc;
    xci_image_t img;
    rc = xci_image_open(s->fs, &ref, &img);
    if (rc != 0)
        return rc;
    s->staged = img;
    s->gen++;
    __atomic_store_n(&w->swap_req, s->gen, __ATOMIC_RELEASE);
    return 0;
}

int xci_server_select_index(xci_server_t *s, hh_window_t *w, uint32_t index)
{
    static xci_catalog_t cat;
    int rc = xci_catalog_scan(s->fs, s->dir, &cat);
    if (rc != 0)
        return rc;
    if (index >= cat.count)
        return XciError_InvalidIndex;
    char path[XCI_PATH_MAX];
    if (!entry_path(s, &cat.entries[index], path, sizeof(path)))
        return XciError_InvalidPath;
    return xci_server_select(s, w, path);
}

int xci_server_eject_volume(xci_server_t *s, hh_window_t *w, const char *volume)
{
    if (s->probe.open && strcmp(s->probe.volume, volume) == 0)
        xci_image_close(s->fs, &s->probe);
    const xci_image_t *t = s->staged.open ? &s->staged : &s->cur;
    if (!t->open || strcmp(t->volume, volume) != 0)
        return 0;
    if (__atomic_load_n(&w->swap_req, __ATOMIC_ACQUIRE) !=
        __atomic_load_n(&w->swap_done, __ATOMIC_ACQUIRE))
        return XciError_Busy;
    /* A swap to nothing: the card comes out, and stays out. */
    memset(&s->staged, 0, sizeof(s->staged));
    s->gen++;
    __atomic_store_n(&w->swap_req, s->gen, __ATOMIC_RELEASE);
    return 0;
}

int xci_server_read_image(xci_server_t *s, const char *name_or_path, uint64_t off, void *buf, size_t n)
{
    xci_ref_t ref;
    int rc = xci_resolve(s->dir, name_or_path, &ref);
    if (rc != 0)
        return rc;
    if (!s->probe.open || strcmp(s->probe.ref.path, ref.path) != 0) {
        if (s->probe.open)
            xci_image_close(s->fs, &s->probe);
        rc = xci_image_open(s->fs, &ref, &s->probe);
        if (rc != 0)
            return rc;
    }
    return xci_image_read(s->fs, &s->probe, off, buf, n) == 0 ? 0 : XciError_OpenFailed;
}

static bool serve_pages(xci_server_t *s, hh_window_t *w, uint32_t page, uint32_t count)
{
    if (count == 0 || count > HH_WINDOW_DATA_SIZE / HH_WINDOW_PAGE_SIZE)
        return false;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t off = (uint64_t)(page + i) * HH_WINDOW_PAGE_SIZE;
        uint8_t *dst = w->data + (size_t)i * HH_WINDOW_PAGE_SIZE;
        if (off >= s->cur.total)
            return false;
        size_t n = HH_WINDOW_PAGE_SIZE;
        if (n > s->cur.total - off)
            n = (size_t)(s->cur.total - off);
        memset(dst, 0, HH_WINDOW_PAGE_SIZE);
        int rc = xci_image_read(s->fs, &s->cur, off, dst, n);
        if (rc != 0) {
            s->read_failures++;
            s->read_error = rc;
            return false;
        }
    }
    return true;
}

bool xci_server_step(xci_server_t *s, hh_window_t *w)
{
    bool did = false;
    uint32_t req = __atomic_load_n(&w->req, __ATOMIC_ACQUIRE);
    if (req != s->served) {
        bool ok = serve_pages(s, w, w->card_page, w->count);
        s->served = req;
        __atomic_store_n(&w->status, ok ? req : (req | HH_WINDOW_ERROR), __ATOMIC_RELEASE);
        did = true;
    }
    /* The hook acknowledged the removal: no read of the old image remains. */
    uint32_t sreq = __atomic_load_n(&w->swap_req, __ATOMIC_ACQUIRE);
    if (sreq != __atomic_load_n(&w->swap_done, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&w->swap_ack, __ATOMIC_ACQUIRE) == sreq) {
        xci_image_close(s->fs, &s->cur);
        s->cur = s->staged;
        memset(&s->staged, 0, sizeof(s->staged));
        w->total = s->cur.total;
        __atomic_store_n(&w->swap_done, sreq, __ATOMIC_RELEASE);
        did = true;
    }
    return did;
}

static const xci_image_t *target(const xci_server_t *s)
{
    return s->staged.open ? &s->staged : &s->cur;
}

void xci_server_mark_current(const xci_server_t *s, xci_catalog_t *cat)
{
    const xci_image_t *t = target(s);
    char path[XCI_PATH_MAX + XCI_NAME_MAX];
    for (uint32_t i = 0; i < cat->count; i++) {
        XciImageEntry *e = &cat->entries[i];
        e->flags &= ~XCI_IMAGE_FLAG_CURRENT;
        if (!t->open || !entry_path(s, e, path, sizeof(path)))
            continue;
        /* Split entries are named by their base, like ref.path. */
        if (strcmp(path, t->ref.path) == 0)
            e->flags |= XCI_IMAGE_FLAG_CURRENT;
    }
}

void xci_server_current(const xci_server_t *s, XciImageEntry *out)
{
    const xci_image_t *t = target(s);
    memset(out, 0, sizeof(*out));
    if (!t->open)
        return;
    memcpy(out->name, t->name, sizeof(out->name));
    memcpy(out->volume, t->volume, sizeof(out->volume));
    out->size = t->total;
    out->parts = t->parts;
    out->flags = XCI_IMAGE_FLAG_CURRENT;
}
