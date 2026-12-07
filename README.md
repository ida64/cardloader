# CardLoader

CardLoader lets the Nintendo Switch load XCI game images from the SD card or a USB drive.

<img width="640" height="360" alt="image" src="https://github.com/user-attachments/assets/2835f56f-ac89-4165-b28a-54905a0d3772" />
<img width="640" height="360" alt="image" src="https://github.com/user-attachments/assets/551f2e06-2c04-45c9-baff-2d5354b2554f" />

## Build

Host (C11, Python 3):

```sh
make check   # unit tests
make demo    # synthetic XCI on a FAT32 image, full card activation
```

Device (`devkitpro/devkita64:libnx26` Docker image, `llvm-objdump` on the host):

```sh
make device                                     # hook host payload
ATMO=/path/to/Atmosphere sh device/xci/build.sh # xci sysmodule
make nro-switch                                 # app (embeds the hook host)
make tesla                                      # overlay
```

## Install

1. hekate: Tools > Dump Package1/2 (redo after every system update).
2. `sdmc:/atmosphere/config/stratosphere.ini`: `nogc = 0` under `[stratosphere]`. On consoles whose fuses are behind
   the firmware this lets FS update the game card controller firmware, which cannot be undone.
3. Boot without emuMMC.
4. CardLoader app: X (Setup), A (Install), reboot.

**Before a system update, remove the KIP** (Setup, Y), or delete `atmosphere/kips/cardloader_fs.kip` from the SD card.

## Usage

Put images in `sdmc:/xci/` or `/xci/` on a USB drive (FAT32 or exFAT, MBR or GPT, 512-byte sectors). Open CardLoader
(the app or the overlay) and select a game. Log: `sdmc:/switch/CardLoader/xci.log`.
