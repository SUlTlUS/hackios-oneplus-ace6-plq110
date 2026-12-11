/* Only on the cold boot CPU. Both hooks use direct branches (no stack, LR,
 * atomics, firmware, checkpoints, MMIO or translation changes). Never borrow
 * the existing four-word loader slot. Entry without a grant proceeds normally.
 * MOV64 is the same no-literal-pool immediate materialization as start.s. */
.text
.p2align 2
.globl _plq110_entry_phys
_plq110_entry_phys:
    cbz x6, Lplx_entry_done
    MOV64 x9, PLX_ENTRY_GRANT
    cmp x6, x9
    b.ne Lplx_entry_done
    mvn x9, x9
    cmp x7, x9
    b.ne Lplx_entry_done
    mrs x9, CurrentEL
    cmp x9, #4
    b.ne Lplx_entry_done
    mrs x9, MPIDR_EL1
    mov x10, #0x80000000
    cmp x9, x10
    b.ne Lplx_entry_done
    mrs x9, SCTLR_EL1
    tbnz x9, #0, Lplx_entry_done
    tbnz x9, #2, Lplx_entry_done
    tbnz x9, #12, Lplx_entry_done
    mrs x9, DAIF
    and x9, x9, #0x3c0
    cmp x9, #0x3c0
    b.ne Lplx_entry_done
    adrp x9, _loader_stub_slot@PAGE
    add x9, x9, _loader_stub_slot@PAGEOFF
    ldr x10, [x9]
    MOV64 x11, 0x545352444c554e58
    cmp x10, x11
    b.ne Lplx_entry_done
    ldr x10, [x9,#8]
    cbnz x10, Lplx_entry_done
    ldr x10, [x9,#16]
    MOV64 x11, 0x3153424536514c50
    cmp x10, x11
    b.ne Lplx_entry_done
    ldr x10, [x9,#24]
    MOV64 x11, 0x18fc000000
    cmp x10, x11
    b.ne Lplx_entry_done
    MOV64 x9, PLX_ARGS_PA
    cmp x20, x9
    b.ne Lplx_entry_done
    ldr w9, [x20]
    mov w10, #2
    movk w10, #2, lsl #16
    cmp x9, x10
    b.ne Lplx_entry_done
    ldr x9, [x20,#8]
    MOV64 x10, 0xfffffff004000000
    cmp x9, x10
    b.ne Lplx_entry_done
    ldr x9, [x20,#16]
    mov x10, #0x900000000
    cmp x9, x10
    b.ne Lplx_entry_done
    ldr x9, [x20,#24]
    mov x10, #0x180000000
    cmp x9, x10
    b.ne Lplx_entry_done
    ldr x9, [x20,#32]
    add x10, x20, #4, lsl #12
    cmp x9, x10
    b.ne Lplx_entry_done
    ldr x9, [x20,#40]
    mov x10, #0xfc800000
    cmp x9, x10
    b.ne Lplx_entry_done
    ldr x9, [x20,#48]
    cbnz x9, Lplx_entry_done
    ldr x9, [x20,#56]
    mov x10, #5088
    cmp x9, x10
    b.ne Lplx_entry_done
    ldr x9, [x20,#64]
    cmp x9, #1272
    b.ne Lplx_entry_done
    ldr x9, [x20,#72]
    cmp x9, #2800
    b.ne Lplx_entry_done
    ldr x9, [x20,#80]
    cmp x9, #32
    b.ne Lplx_entry_done
    adrp x9, _plq110_entry_record@PAGE
    add x9, x9, _plq110_entry_record@PAGEOFF
    ldr x10, [x9]
    cbnz x10, Lplx_entry_done
    mov x8, #1
    str x8, [x9]
    mov w7, #24                     // the first bar is white
    b Lplx_phys_row_start

.p2align 2
.globl _plq110_entry_tables
_plq110_entry_tables:
    cbnz x21, Lplx_tables_done
    mrs x9, SCTLR_EL1
    tbnz x9, #0, Lplx_tables_done
    tbnz x9, #2, Lplx_tables_done
    tbnz x9, #12, Lplx_tables_done
    adrp x9, _plq110_entry_record@PAGE
    add x9, x9, _plq110_entry_record@PAGEOFF
    ldr x10, [x9]
    cmp x10, #1
    b.ne Lplx_tables_done
    mrs x10, TTBR0_EL1
    mrs x11, TTBR1_EL1
    and x10, x10, #0x0000fffffffff000
    and x11, x11, #0x0000fffffffff000
    cmp x10, x25
    b.ne Lplx_tables_done
    add x12, x25, PGBYTES
    cmp x11, x12
    b.ne Lplx_tables_done
    str x10, [x9,#8]
    str x11, [x9,#16]
    mov x8, #3
    str x8, [x9]
    mov w7, #56                     // second white bar, gap 8
Lplx_phys_row_start:
    MOV64 x12, (0xfc800000 + 884 * 5088 + 160 * 4)
    mov w3, #20
    mov w4, #0xffffff
    mov w10, #5088
Lplx_row:
    mov w5, #0
Lplx_pixel:
    cmp w5, w7
    csel w11, w4, wzr, lo
    sub w13, w5, #24
    cmp w13, #8
    csel w11, wzr, w11, lo
    str w11, [x12,w5,uxtw #2]
    add w5, w5, #1
    cmp w5, #192
    b.lo Lplx_pixel
    add x12, x12, x10
    subs w3, w3, #1
    b.ne Lplx_row
    dsb sy
    cmp w8, #1
    b.eq Lplx_entry_done
    b Lplx_tables_done
.globl _plq110_entry_phys_end
_plq110_entry_phys_end:
