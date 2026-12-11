/* SPDX-License-Identifier: MIT
 * Android arm64 Image for the PLQ110 checkpoint build. LK owns the complete
 * decompressed Image at entry. Only the FD is relocated. Its XNUP trailer
 * stays inside XBL's reserved Kernel range until DXE copies it into owned RAM.
 */
.text
.p2align 4
head:
    b       start
    nop
    .quad   0xa7000000             /* reference BootShim text_offset */
    .quad   assets - head + 0x400000 + XNUP_BYTES
    .quad   0, 0, 0, 0
    .ascii  "ARM\x64"
    .long   0
start:
    mrs     x9, CurrentEL
    cmp     x9, #4
    b.ne    reset
    mrs     x9, sctlr_el1
    tbnz    x9, #0, reset         /* physical addresses only */
    tbnz    x9, #2, reset
    adr     x4, head
    mov     x9, #0xa8000000
    cmp     x4, x9
    b.lo    reset
    adr     x4, assets
    add     x11, x4, #0x400, lsl #12
    ldr     x12, =XNUP_BYTES
    adds    x10, x11, x12
    b.cs    reset
    mov     x9, #0xb8000000
    cmp     x10, x9
    b.hi    reset
    ldr     w10, [x11]
    ldr     w9, =0x50554e58       /* XNUP */
    cmp     w10, w9
    b.ne    reset
    ldr     w10, [x11, #4]
    add     x10, x10, #8
    cmp     x10, x12
    b.ne    reset
    mov     x5, #0xa7000000
    mov     x6, #0x400000
copy_fd:
    ldp     x2, x3, [x4], #16
    stp     x2, x3, [x5], #16
    subs    x6, x6, #16
    b.ne    copy_fd
    sub     x5, x5, #1, lsl #12  /* FD's dedicated mailbox page */
    ldr     x9, =0x314c494154364341
    ldr     x10, [x5]
    cmp     x9, x10
    b.ne    reset
    stp     x11, x12, [x5, #8]
    dsb     sy
    ic      iallu
    dsb     sy
    isb
    mov     x5, #0xa7000000
    br      x5
reset:
    ldr     w0, =0x84000009      /* PSCI SYSTEM_RESET into the unchanged slot */
    smc     #0
1:  wfi
    b       1b
    .ltorg
    .balign 16
assets:
