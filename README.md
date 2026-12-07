# CardLoader

CardLoader lets the Nintendo Switch load XCI game images from the SD card.

<img width="640" height="360" alt="image" src="https://github.com/user-attachments/assets/2835f56f-ac89-4165-b28a-54905a0d3772" />
<img width="640" height="360" alt="image" src="https://github.com/user-attachments/assets/551f2e06-2c04-45c9-baff-2d5354b2554f" />

## Host build and tests

Requires a C11 compiler and Python 3.

```sh
make check   # unit tests
make demo    # build a synthetic XCI on a FAT32 image, run a full card activation
```

`build/test_kip` also checks the FS KIP against real firmware when given `CL_KEYS` (a prod.keys file),
`CL_PKG2` (`nx/package2` of BootImagePackage `0100000000000819`) and optionally `CL_PKG2_EXFAT`
(`010000000000081B`).

## Device build

Device builds use the `devkitpro/devkita64:libnx26` Docker image; the hook host layout step also needs
`llvm-objdump` on the host.

```sh
# hook host payload (build/hookhost.bin, device/hookhost/hh_payload.h)
make device

# xci sysmodule (inside an Atmosphère checkout)
ATMO=/path/to/Atmosphere sh device/xci/build.sh

# front ends; the switcher app embeds the hook host to build the FS KIP
make nro-switch
make tesla
```

## Installing the FS hook

1. In hekate, Tools > Dump Package1/2. It decrypts package2 itself and writes the FS KIP to
   `sdmc:/backup/<eMMC id>/pkg/main/pkg2/ini/`. Lockpick_RCM cannot derive the `package2_key` of 23.5.0, and spl
   never releases package2 keys; a `sdmc:/switch/prod.keys` that has the key also works. Redo the dump after a
   system update: only a dump of the installed package2 is used.
2. Set `nogc = 0` under `[stratosphere]` in `sdmc:/atmosphere/config/stratosphere.ini`. fusee stops the boot when it
   cannot identify FS while nogc is on, and with the key unset it turns nogc on by itself on consoles whose fuses are
   behind the firmware. nogc = 0 lets FS update the game card controller firmware on such consoles, which cannot be
   undone.
3. Boot without emuMMC: fusee also stops the boot on an unidentified FS when emuMMC is on.
4. Open the CardLoader app, press X (Setup), then A (Install). It takes FS from the hekate dump (or decrypts package2
   from `BCPKG2-1-Normal-Main` with the keys), writes `sdmc:/atmosphere/kips/cardloader_fs.kip` and records its
   source in `sdmc:/switch/CardLoader/fs_kip.src`.
   Reboot.

From a computer instead: `make build/mkfskip`, then
`build/mkfskip <package2> <prod.keys> build/hookhost.bin <SD root>` writes the same two files.

**Before a system update, remove the KIP** (Setup, Y). fusee loads whatever is in `atmosphere/kips/`, so a KIP built
for the old firmware would run the old FS on the new one. As a backstop, the xci sysmodule compares the installed
package2 with the KIP's source record at start and every 2 seconds, and deletes the KIP (and logs it) as soon as they
differ; an update writes package2 shortly before it reboots, so this narrows the risk but cannot rule out a reboot
that comes first. The app also opens Setup by itself when the KIP does not match. Deleting
`atmosphere/kips/cardloader_fs.kip` from the SD card on a computer always restores the console's FS.

## Usage

Put images in `sdmc:/xci/`. Open CardLoader (the app or the overlay) and select a game. The slot starts empty at boot.
The sysmodule logs to `sdmc:/switch/CardLoader/xci.log`.

### USB drives

Images can be placed in `/xci/` on a USB drive (FAT32 or exFAT, MBR or GPT, 512-byte sectors).
