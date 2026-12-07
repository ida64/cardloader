#include <stratosphere.hpp>
#include <switch.h>
#include "xci_usb.hpp"
extern "C" {
#include "fat.h"
#include "image.h"
#include "msc.h"
}

namespace ams::xci::usb {

    namespace {

        constexpr size_t MaxDrives = XCI_MAX_DRIVES;
        constexpr size_t DataSize  = 0x10000; /* per SCSI read: 128 sectors */
        constexpr size_t MaxFiles  = 2 * XCI_MAX_PARTS + 1; /* current + staged parts, a probe */
        constexpr u8 ClassMassStorage = 0x08, SubclassScsi = 0x06, ProtocolBulkOnly = 0x50;
        constexpr TimeSpan PollPeriod = TimeSpan::FromMilliSeconds(200);

        struct Drive {
            bool used;          /* slot taken: sessions open or files still refer to it */
            bool live;          /* listed and readable */
            bool gone;          /* unplugged; reads fail */
            bool eject_pending; /* the library has not let go of it yet */
            int open_files;
            u8 if_num;
            u8 *cmd;            /* the slot's control/command buffer */
            UsbHsClientIfSession ifs;
            UsbHsClientEpSession ep_in, ep_out;
            gc_msc_t msc;
            gc_fat_t fat;
            char name[XCI_VOLUME_MAX];
        };

        struct File {
            Drive *drive;
            gc_image_t img;
        };

        alignas(0x1000) u8 g_cmd[MaxDrives][GC_MSC_CMD_BUF];
        alignas(0x1000) u8 g_data[MaxDrives][DataSize];
        Drive g_drives[MaxDrives];
        File g_files[MaxFiles];
        bool g_file_used[MaxFiles];
        /* Interfaces that are not usable disks: usb:hs offers them again
         * after we let go, so remember them until they are unplugged. */
        s32 g_rejected[8];
        size_t g_rejected_next;

        bool IsRejected(s32 id) {
            for (s32 r : g_rejected) {
                if (r == id) {
                    return true;
                }
            }
            return false;
        }

        void Reject(s32 id) {
            g_rejected[g_rejected_next++ % util::size(g_rejected)] = id;
        }

        os::SdkMutex *g_lock;
        RemovedFn g_removed;
        LogFn g_log;
        Event g_available;
        UsbHsInterfaceFilter g_filter;
        UsbHsInterface g_ifaces[8];

        os::ThreadType g_thread;
        alignas(os::ThreadStackAlignment) u8 g_thread_stack[0x4000];

        /* usb:hs reports a halted endpoint as a failed transfer; the BOT code
         * then clears the halt and, if that is not enough, resets. */
        int BulkOut(void *ctx, const void *buf, uint32_t len, uint32_t *done) {
            Drive *d = static_cast<Drive *>(ctx);
            u32 n = 0;
            const Result rc = usbHsEpPostBuffer(std::addressof(d->ep_out), const_cast<void *>(buf), len, std::addressof(n));
            *done = n;
            return R_SUCCEEDED(rc) ? 0 : GC_MSC_ESTALL;
        }

        int BulkIn(void *ctx, void *buf, uint32_t len, uint32_t *done) {
            Drive *d = static_cast<Drive *>(ctx);
            u32 n = 0;
            const Result rc = usbHsEpPostBuffer(std::addressof(d->ep_in), buf, len, std::addressof(n));
            *done = n;
            return R_SUCCEEDED(rc) ? 0 : GC_MSC_ESTALL;
        }

        int Control(Drive *d, u8 type, u8 request, u16 value, u16 index, u16 length, u32 *done) {
            u32 n = 0;
            const Result rc = usbHsIfCtrlXfer(std::addressof(d->ifs), type, request, value, index, length,
                                              d->cmd, std::addressof(n));
            if (done) {
                *done = n;
            }
            return R_SUCCEEDED(rc) ? 0 : -1;
        }

        int ClearHalt(void *ctx, bool in) {
            Drive *d = static_cast<Drive *>(ctx);
            const u8 ep = in ? d->ep_in.desc.bEndpointAddress : d->ep_out.desc.bEndpointAddress;
            return Control(d, 0x02 /* standard, endpoint */, 0x01 /* CLEAR_FEATURE */, 0 /* ENDPOINT_HALT */, ep, 0, nullptr);
        }

        int Reset(void *ctx) {
            Drive *d = static_cast<Drive *>(ctx);
            return Control(d, 0x21 /* class, interface */, 0xFF /* Bulk-Only Mass Storage Reset */, 0, d->if_num, 0, nullptr);
        }

        void Sleep(void *, uint32_t ms) {
            os::SleepThread(TimeSpan::FromMilliSeconds(ms));
        }

        /* Reads stop at a drive that is gone: its sessions are closed. */
        int BdevRead(void *ctx, void *buf, uint64_t sector, uint32_t count) {
            Drive *d = static_cast<Drive *>(ctx);
            return d->gone ? -1 : gc_msc_read(std::addressof(d->msc), buf, sector, count);
        }

        const char *FsName(int type) {
            switch (type) {
                case GC_FAT_12: return "FAT12";
                case GC_FAT_16: return "FAT16";
                case GC_FAT_32: return "FAT32";
                case GC_FAT_EX: return "exFAT";
                default:        return "?";
            }
        }

        void CloseSessions(Drive *d) {
            usbHsEpClose(std::addressof(d->ep_in));
            usbHsEpClose(std::addressof(d->ep_out));
            usbHsIfClose(std::addressof(d->ifs));
        }

        const usb_endpoint_descriptor *FindBulk(const UsbHsInterfaceInfo &info, bool in) {
            const usb_endpoint_descriptor *lists[2] = { info.input_endpoint_descs, info.output_endpoint_descs };
            for (const auto *list : lists) {
                for (int i = 0; i < 15; i++) {
                    const usb_endpoint_descriptor &e = list[i];
                    if (e.bLength != 0 && (e.bmAttributes & 0x3) == USB_TRANSFER_TYPE_BULK &&
                        ((e.bEndpointAddress & USB_ENDPOINT_IN) != 0) == in) {
                        return std::addressof(e);
                    }
                }
            }
            return nullptr;
        }

        /* Takes the interface, finds a logical unit with a FAT volume and
         * publishes it. Runs on the watcher without the library lock: the
         * slot is not visible to anyone else until it is published. */
        void Attach(UsbHsInterface *iface) {
            size_t slot = 0;
            {
                std::scoped_lock lk(*g_lock);
                while (slot < MaxDrives && g_drives[slot].used) {
                    slot++;
                }
                if (slot == MaxDrives) {
                    g_log("usb: %04x:%04x ignored, %u drives already in use\n", iface->device_desc.idVendor,
                          iface->device_desc.idProduct, static_cast<unsigned>(MaxDrives));
                    return;
                }
            }
            Drive *d = std::addressof(g_drives[slot]);
            std::memset(d, 0, sizeof(*d));
            d->cmd = g_cmd[slot];
            Result rc = usbHsAcquireUsbIf(std::addressof(d->ifs), iface);
            if (R_FAILED(rc)) {
                g_log("usb: acquire interface %d failed rc=0x%x\n", iface->inf.ID, rc.GetValue());
                Reject(iface->inf.ID);
                return;
            }
            d->if_num = d->ifs.inf.inf.interface_desc.bInterfaceNumber;
            const usb_endpoint_descriptor *in = FindBulk(d->ifs.inf.inf, true), *out = FindBulk(d->ifs.inf.inf, false);
            if (!in || !out ||
                R_FAILED(rc = usbHsIfOpenUsbEp(std::addressof(d->ifs), std::addressof(d->ep_in), 1, DataSize, const_cast<usb_endpoint_descriptor *>(in))) ||
                R_FAILED(rc = usbHsIfOpenUsbEp(std::addressof(d->ifs), std::addressof(d->ep_out), 1, DataSize, const_cast<usb_endpoint_descriptor *>(out)))) {
                g_log("usb: interface %d: no bulk endpoints (rc=0x%x)\n", iface->inf.ID, rc.GetValue());
                CloseSessions(d);
                Reject(iface->inf.ID);
                return;
            }

            /* GET MAX LUN; devices with one unit may stall it. */
            u32 got = 0;
            u8 max_lun = 0;
            if (Control(d, 0xA1, 0xFE, 0, d->if_num, 1, std::addressof(got)) == 0 && got == 1) {
                max_lun = std::min<u8>(g_cmd[slot][0], 15);
            }
            const gc_msc_io_t io = { BulkOut, BulkIn, ClearHalt, Reset, Sleep, d };
            const gc_bdev_t bdev = { BdevRead, d };
            int mrc = GC_MSC_EUNSUP, frc = GC_FAT_EUNSUP;
            for (u8 lun = 0; lun <= max_lun; lun++) {
                mrc = gc_msc_init(std::addressof(d->msc), std::addressof(io), lun, g_cmd[slot], g_data[slot], DataSize);
                if (mrc == 0 && (frc = gc_fat_mount(std::addressof(d->fat), std::addressof(bdev))) == 0) {
                    break;
                }
            }
            if (mrc != 0 || frc != 0) {
                g_log("usb: %04x:%04x not mounted (msc %d, fat %d)%s\n", iface->device_desc.idVendor,
                      iface->device_desc.idProduct, mrc, frc,
                      mrc == GC_MSC_EUNSUP ? ": not a disk, or not 512-byte sectors" : "");
                CloseSessions(d);
                Reject(iface->inf.ID);
                return;
            }

            std::scoped_lock lk(*g_lock);
            util::SNPrintf(d->name, sizeof(d->name), "ums%u", static_cast<unsigned>(slot));
            d->used = true;
            d->live = true;
            g_log("usb: %s %s %s, %lu MiB, %s\n", d->name, d->msc.vendor, d->msc.product,
                  static_cast<unsigned long>(d->msc.block_count >> 11), FsName(d->fat.type));
        }

        /* usb:hs dropped interfaces it no longer has: those drives are gone. */
        void Detach() {
            s32 total = 0;
            if (R_FAILED(usbHsQueryAcquiredInterfaces(g_ifaces, sizeof(g_ifaces), std::addressof(total)))) {
                total = 0;
            }
            for (auto &d : g_drives) {
                if (!d.used || d.gone) {
                    continue;
                }
                bool present = false;
                for (s32 i = 0; i < total; i++) {
                    present = present || g_ifaces[i].inf.ID == usbHsIfGetID(std::addressof(d.ifs));
                }
                if (present) {
                    continue;
                }
                {
                    /* No read is in flight once the lock is ours. */
                    std::scoped_lock lk(*g_lock);
                    d.gone = true;
                    d.live = false;
                    d.eject_pending = true;
                    g_log("usb: %s removed\n", d.name);
                }
                CloseSessions(std::addressof(d));
            }
        }

        /* Lets the library eject images of departed drives, then frees their
         * slots once no file refers to them. */
        void Retire() {
            std::scoped_lock lk(*g_lock);
            for (auto &d : g_drives) {
                if (d.eject_pending && g_removed(d.name)) {
                    d.eject_pending = false;
                }
                if (d.used && d.gone && !d.eject_pending && d.open_files == 0) {
                    d.used = false;
                }
            }
        }

        void AttachAvailable() {
            s32 total = 0;
            if (R_FAILED(usbHsQueryAvailableInterfaces(std::addressof(g_filter), g_ifaces, sizeof(g_ifaces), std::addressof(total)))) {
                return;
            }
            for (s32 i = 0; i < total; i++) {
                if (!IsRejected(g_ifaces[i].inf.ID)) {
                    Attach(std::addressof(g_ifaces[i]));
                }
            }
        }

        void WatcherThread(void *) {
            Event *changed = usbHsGetInterfaceStateChangeEvent();
            AttachAvailable();
            while (true) {
                s32 index = -1;
                const svc::Handle handles[2] = { g_available.revent, changed->revent };
                const Result rc = svc::WaitSynchronization(std::addressof(index), handles, 2, PollPeriod.GetNanoSeconds());
                if (R_SUCCEEDED(rc) && index == 0) {
                    eventClear(std::addressof(g_available));
                    AttachAvailable();
                } else if (R_SUCCEEDED(rc) && index == 1) {
                    eventClear(changed);
                    Detach();
                }
                Retire();
            }
        }

        Drive *FindDrive(const char *path, const char **rest) {
            const char *colon = std::strchr(path, ':');
            if (!colon) {
                return nullptr;
            }
            const size_t n = colon - path;
            for (auto &d : g_drives) {
                if (d.live && std::strlen(d.name) == n && std::memcmp(d.name, path, n) == 0) {
                    *rest = colon + 1;
                    return std::addressof(d);
                }
            }
            return nullptr;
        }

    }

    void Initialize(os::SdkMutex *lock, RemovedFn removed, LogFn log) {
        g_lock = lock;
        std::fill(std::begin(g_rejected), std::end(g_rejected), -1);
        g_removed = removed;
        g_log = log;
        Result rc = usbHsInitialize();
        if (R_FAILED(rc)) {
            g_log("usb: usb:hs unavailable rc=0x%x, SD card only\n", rc.GetValue());
            return;
        }
        /* [7.0.0+] the filter must be unique system-wide; the bcdDevice bound
         * (which every device passes) keeps it apart from other mass-storage
         * users' filters. */
        g_filter.Flags = UsbHsInterfaceFilterFlags_bInterfaceClass | UsbHsInterfaceFilterFlags_bInterfaceSubClass |
                         UsbHsInterfaceFilterFlags_bInterfaceProtocol | UsbHsInterfaceFilterFlags_bcdDevice_Min;
        g_filter.bInterfaceClass = ClassMassStorage;
        g_filter.bInterfaceSubClass = SubclassScsi;
        g_filter.bInterfaceProtocol = ProtocolBulkOnly;
        g_filter.bcdDevice_Min = 0;
        rc = usbHsCreateInterfaceAvailableEvent(std::addressof(g_available), true, 0, std::addressof(g_filter));
        if (R_FAILED(rc)) {
            g_log("usb: interface event failed rc=0x%x, SD card only\n", rc.GetValue());
            usbHsExit();
            return;
        }
        R_ABORT_UNLESS(os::CreateThread(std::addressof(g_thread), WatcherThread, nullptr, g_thread_stack, sizeof(g_thread_stack), 16, -2));
        os::SetThreadNamePointer(std::addressof(g_thread), "xci-usb");
        os::StartThread(std::addressof(g_thread));
    }

    bool IsDrivePath(const char *path) {
        return std::strncmp(path, "ums", 3) == 0 && std::strchr(path, ':') != nullptr;
    }

    int Open(const char *path, void **file, uint64_t *size) {
        const char *rest;
        Drive *d = FindDrive(path, std::addressof(rest));
        if (!d) {
            return -1;
        }
        size_t slot = 0;
        while (slot < MaxFiles && g_file_used[slot]) {
            slot++;
        }
        if (slot == MaxFiles) {
            return -1;
        }
        static gc_run_t runs[GC_MAX_RUNS];
        size_t n = 0;
        uint64_t sz = 0;
        if (gc_fat_stat(std::addressof(d->fat), rest, std::addressof(sz)) != 0 ||
            gc_fat_runs(std::addressof(d->fat), rest, runs, GC_MAX_RUNS, std::addressof(n)) != 0) {
            return -1;
        }
        File *f = std::addressof(g_files[slot]);
        const gc_bdev_t bdev = { BdevRead, d };
        if (gc_image_init(std::addressof(f->img), std::addressof(bdev), runs, n, sz) != 0) {
            return -1;
        }
        f->drive = d;
        g_file_used[slot] = true;
        d->open_files++;
        *file = f;
        *size = sz;
        return 0;
    }

    void Close(void *file) {
        File *f = static_cast<File *>(file);
        f->drive->open_files--;
        g_file_used[f - g_files] = false;
    }

    int Read(void *file, uint64_t off, void *buf, size_t n) {
        File *f = static_cast<File *>(file);
        return gc_image_read(std::addressof(f->img), off, buf, n);
    }

    int List(const char *dir, void (*add)(void *cookie, const char *name, uint64_t size), void *cookie) {
        const char *rest;
        Drive *d = FindDrive(dir, std::addressof(rest));
        return d ? gc_fat_list(std::addressof(d->fat), rest, add, cookie) : -1;
    }

    uint32_t Drives(char (*names)[XCI_VOLUME_MAX], uint32_t max) {
        uint32_t n = 0;
        for (auto &d : g_drives) {
            if (d.live && n < max) {
                util::Strlcpy(names[n++], d.name, XCI_VOLUME_MAX);
            }
        }
        return n;
    }

}
