/* hh.h - hook-host payload for FS 23.5.0.
 *
 * Linked at 0 as a flat image (hh.ld) that core/fskip.c places in front of
 * FS inside FS's KIP; FS's crt0 and hook sites branch into it.
 */
#ifndef HH_H
#define HH_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#include "hh_window.h"

/* Start the private thread that maps the xci sysmodule's shared page window,
 * calls ready(window) on that thread, then poll(window) every
 * HH_SWAP_POLL_MS. Never blocks; a no-op once the thread exists. */
void hh_window_start(void (*ready)(hh_window_t *), void (*poll)(hh_window_t *));

/* Monotonic milliseconds (system tick). */
uint32_t hh_now_ms(void);

#endif /* HH_H */
