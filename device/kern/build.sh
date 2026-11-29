#!/bin/sh
# Build mesosphere with the FS hook host from source.
#
#   ATMD=/path/to/Atmosphere sh device/kern/build.sh <mesosphere.bin out>
#
# Copy the output to sdmc:/atmosphere/mesosphere.bin; fusee loads that file in
# place of the kernel inside package3, so package3 itself stays stock. The
# Atmosphere tree must be at the revision of the fusee on the SD card
# (3e8915011 for 23.5.0/1.12.2).
set -e
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
ATMD=${ATMD:-/tmp/atmosphere}
MESO="$ATMD/libraries/libmesosphere"

test -d "$MESO" || { echo "no libmesosphere under $ATMD" >&2; exit 1; }

# 1. FS hook in the kernel's initial-process creation.
cp "$ROOT/device/kern/kern_initial_process.cpp" "$MESO/source/kern_initial_process.cpp"

# 2. Payload. The kernel jumps to offsets inside it (trampolines, runtime), so
# hh_payload.h must be regenerated from this build before the kernel compiles.
docker run --rm -v "$ROOT":/work -w /work devkitpro/devkita64:libnx26 \
    bash -lc 'CC=aarch64-none-elf-gcc sh device/hookhost/build.sh'
python3 "$ROOT/tools/gen_hh_layout.py"
cp "$ROOT/device/hookhost/hh_payload.h"        "$MESO/include/kern_hh_payload.h"

# 3. Payload blob from build/hookhost.bin as kernel data (g_hh_payload).
python3 "$ROOT/tools/gen_kernel_data.py"

# 4. Kernel.
docker run --rm -v "$ATMD":/ams -w /ams/mesosphere devkitpro/devkita64:libnx26 \
    bash -lc 'make -j8'

# 5. Kernel image for sdmc:/atmosphere/mesosphere.bin.
cp "$ATMD/mesosphere/out/nintendo_nx_arm64_armv8a/release/mesosphere.bin" "$1"
echo "built $1: copy it to sdmc:/atmosphere/mesosphere.bin"
