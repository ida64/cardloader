/* hh_tramp.S - process entry and AArch64 detour trampolines.
 *
 * FS's executor uses the normal AAPCS64 convention: x0..x7 are arguments and
 * the 9th argument ("mode", a byte) is on the stack. Callees may clobber
 * x0..x18; x19..x28, x29 and x30 must survive. We only need to preserve
 * x29/x30 across the C call and forward the stack argument.
 *
 * The callers store mode with STRB into an uninitialised slot and the
 * executor reads it with LDRB (FS 23.5.0 0x18A6B0 / 0x18C3D0), so bytes 1..7
 * of the slot are stack garbage: load the byte only. A 64-bit load made reads
 * look like mode != 2, so they were never sealed (2002-2655).
 */

/* Process entry: the FS KIP's .text starts with this image (hh.ld), all of
 * it mapped read/execute. Give .rodata and .data/.bss their permissions
 * (svcSetProcessMemoryPermission on the current process, enabled in the
 * KIP's capabilities, as emummc does), then enter FS's crt0 with the
 * kernel's x0/x1/x30 untouched. Without them the hook host cannot run at
 * all, so a failure stops here, where the crash report points.
 *
 * FS's crt0 (23.5.0 fs+0x2F3D0) walks every executable Code region of the
 * process and registers it as a module through its MOD0 header (the word at
 * +4 is its offset); a region without one stops FS in a `b .` loop. So the
 * image carries a MOD0: a dynamic section with an empty symbol table (FS
 * then looks its startup symbols up in every module by ELF hash, so the
 * hash table needs one empty bucket), an empty bss range (FS clears it
 * after hh_entry_c has run, which would wipe the hook host's state), and
 * room for the module object FS links into its list. */
    .section .text.hh_start, "ax", %progbits

    .global hh_start
    .type   hh_start, %function
hh_start:
    b       2f
    .word   hh_mod0 - hh_start
2:  stp     x0, x1, [sp, #-32]!
    stp     x2, x3, [sp, #16]
    mov     w0, #0xFFFF8001      /* current process */
    adr     x1, hh_ro_start
    adr     x2, hh_data_start
    sub     x2, x2, x1
    mov     x3, #1               /* R */
    svc     #0x73
    cbnz    w0, 1f
    mov     w0, #0xFFFF8001
    adr     x1, hh_data_start
    adr     x2, hh_fs_image
    sub     x2, x2, x1
    mov     x3, #3               /* RW */
    svc     #0x73
    cbnz    w0, 1f
    ldp     x2, x3, [sp, #16]
    ldp     x0, x1, [sp], #32
    b       hh_fs_image
1:  brk     #0x73
    .size   hh_start, .-hh_start

    .balign 4
hh_mod0:
    .ascii  "MOD0"
    .word   hh_dynamic - hh_mod0
    .word   hh_module_object - hh_mod0  /* bss start = end: nothing to clear */
    .word   hh_module_object - hh_mod0
    .word   0                           /* no eh_frame_hdr */
    .word   0
    .word   hh_module_object - hh_mod0

/* d_ptr values are link addresses, i.e. offsets from the image base, which is
 * how FS resolves them for every module. */
    .section .rodata.hh_dynamic, "a", %progbits
    .balign 8
hh_dynamic:
    .quad   4, hh_hash                  /* DT_HASH */
    .quad   5, hh_strtab                /* DT_STRTAB */
    .quad   6, hh_symtab                /* DT_SYMTAB */
    .quad   10, 1                       /* DT_STRSZ */
    .quad   11, 24                      /* DT_SYMENT */
    .quad   0, 0                        /* DT_NULL */
hh_symtab:
    .quad   0, 0, 0                     /* the null symbol */
hh_hash:
    .word   1, 1                        /* nbucket, nchain */
    .word   0                           /* bucket[0]: empty */
    .word   0                           /* chain[0] */
hh_strtab:
    .byte   0

/* nnSdk's module object; FS's own is 0xD0 bytes (fs+0x2F40C). */
    .section .bss.hh_module, "aw", %nobits
    .balign 16
hh_module_object:
    .space  0x100

    .section .text.hh_tramp, "ax", %progbits

    .global hh_exec_tramp
    .type   hh_exec_tramp, %function
hh_exec_tramp:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    ldrb    w7, [sp, #16]        /* mode: caller's stack byte, x7 replaced */
    bl      hh_exec_c
    ldp     x29, x30, [sp], #16
    ret
    .size   hh_exec_tramp, .-hh_exec_tramp

    .global hh_presence_tramp
    .type   hh_presence_tramp, %function
hh_presence_tramp:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    bl      hh_presence_c
    ldp     x29, x30, [sp], #16
    ret
    .size   hh_presence_tramp, .-hh_presence_tramp

/* Called from FS crt0 in place of the bss memset. x0=bss, x1=0, x2=size.
 * Runs the hook host, then performs the memset. */
    .global hh_entry_tramp
    .type   hh_entry_tramp, %function
hh_entry_tramp:
    stp     x29, x30, [sp, #-16]!
    mov     x29, sp
    stp     x0, x1, [sp, #-16]!
    stp     x2, x3, [sp, #-16]!
    bl      hh_entry_c
    ldp     x2, x3, [sp], #16
    ldp     x0, x1, [sp], #16
    bl      memset
    ldp     x29, x30, [sp], #16
    ret
    .size   hh_entry_tramp, .-hh_entry_tramp
