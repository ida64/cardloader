# CardLoader

CardLoader lets the Nintendo Switch load XCI game images from the SD card.

<img width="640" height="360" alt="image" src="https://github.com/user-attachments/assets/2835f56f-ac89-4165-b28a-54905a0d3772" />
<img width="640" height="360" alt="image" src="https://github.com/user-attachments/assets/551f2e06-2c04-45c9-baff-2d5354b2554f" />


Target: FS 23.5.0 (FAT32 and exFAT builds) on Atmosphère 1.12.2, with stock Atmosphère: no kernel or package3
changes.

## How it hooks FS

fusee loads every KIP in `sdmc:/atmosphere/kips/`, and a KIP with FS's program id replaces the console's FS.
CardLoader's FS KIP is the console's own FS with the hook host (`device/hookhost`) in front of it, the same layout
fusee uses to put emummc inside FS. The hook host enters first, sets its own memory permissions, then runs FS; FS's
crt0 and the game card hook sites branch into it (`core/fskip.h` has the details). The KIP is built from the
installed firmware's package2 and never distributed.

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

1. Dump the console's keys with Lockpick_RCM so `sdmc:/switch/prod.keys` holds the `package2_key` of the installed
   firmware (23.5.0 needs `package2_key_16`). spl never releases package2 keys, so a key file is the only source.
2. Set `nogc = 0` under `[stratosphere]` in `sdmc:/atmosphere/config/stratosphere.ini`. fusee stops the boot when it
   cannot identify FS while nogc is on, and with the key unset it turns nogc on by itself on consoles whose fuses are
   behind the firmware. nogc = 0 lets FS update the game card controller firmware on such consoles, which cannot be
   undone.
3. Boot without emuMMC: fusee also stops the boot on an unidentified FS when emuMMC is on.
4. Open the CardLoader app, press X (Setup), then A (Install). It reads package2 from `BCPKG2-1-Normal-Main`,
   writes `sdmc:/atmosphere/kips/cardloader_fs.kip` and records its source in `sdmc:/switch/CardLoader/fs_kip.src`.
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

Put images in `sdmc:/xci/`, either as `name.xci` or split as `name.xc0` + `name.xc1`. Open CardLoader (the app or the
overlay) and select a game. The slot starts empty at boot. The sysmodule logs to `sdmc:/switch/CardLoader/xci.log`.

## FS Patch

System module patch for gamecard fs rng is available at https://github.com/ida64/sys-patch but is not upstream yet.
