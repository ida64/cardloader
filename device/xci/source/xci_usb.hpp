/* xci_usb.hpp - USB drives as image sources: usb:hs Bulk-Only Mass Storage
 * (core/msc.c) with core/fat.c on top, mounted as "ums0", "ums1", ...
 *
 * Every function but Initialize must be called with the library lock held
 * (the lock passed to Initialize). The watcher thread takes that lock itself
 * whenever it publishes or retires a drive.
 */
#pragma once
#include <stratosphere.hpp>
#include "xci_ipc.h"

namespace ams::xci::usb {

    /* Called by the watcher, with the library lock held, when a drive leaves.
     * Returns false to be asked again later (a swap is still running). */
    using RemovedFn = bool (*)(const char *volume);
    using LogFn = void (*)(const char *fmt, ...);

    /* Starts usb:hs and the watcher thread. A failure is logged and leaves
     * the SD card as the only source. */
    void Initialize(os::SdkMutex *lock, RemovedFn removed, LogFn log);

    /* "ums0:/..." and the like. */
    bool IsDrivePath(const char *path);

    int Open(const char *path, void **file, uint64_t *size);
    void Close(void *file);
    int Read(void *file, uint64_t off, void *buf, size_t n);
    int List(const char *dir, void (*add)(void *cookie, const char *name, uint64_t size), void *cookie);
    uint32_t Drives(char (*names)[XCI_VOLUME_MAX], uint32_t max);

    /* The drive dropped off with console sleep and may still come back:
     * reads of its images should wait rather than fail. */
    bool Asleep(const char *volume);

}
