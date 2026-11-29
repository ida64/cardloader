ENTRY(hh_start)
SECTIONS
{
    . = 0;
    /* The process enters at offset 0 (hh_start) and FS reaches the other
     * trampolines by PC-relative branches, so they are the --gc-sections
     * roots besides the entry point. */
    .text   : { KEEP(*(.text.hh_start)) KEEP(*(.text.hh_tramp)) *(.text .text.*) }
    /* Fixed layout: text 0x0, ro 0x7000, data+bss 0x8000..0x10000, then FS.
     * The whole image sits in the KIP's .text; hh_start makes 0x7000.. read
     * only and 0x8000.. read/write. Each part may shrink but never grow, and
     * the image is padded to 0x10000. */
    ASSERT(. <= 0x7000, "hookhost .text exceeds 0x7000")
    . = 0x7000;
    hh_ro_start = .;
    .rodata : { *(.rodata .rodata.*) }
    ASSERT(. <= 0x8000, "hookhost .rodata exceeds 0x1000")
    . = 0x8000;
    hh_data_start = .;
    .data   : { *(.data .data.*) }
    ASSERT(. <= 0x9000, "hookhost .data exceeds 0x1000")
    . = 0x9000;
    .bss    : { *(.bss .bss.*) *(COMMON) . = 0x7000; }
    ASSERT(. == 0x10000, "hookhost image must end at 0x10000")
    hh_fs_image = .;
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame) }
}
