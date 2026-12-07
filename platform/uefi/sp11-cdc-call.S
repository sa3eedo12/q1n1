/* SPDX-License-Identifier: MIT */
/* Assembly trampoline and I/D cache sync for SP11 CDC-ACM EL2 payload launch
 * (sp11-cdc-proxy.h). Compiled only when Q1N1_SP11_CDC_PROXY=1; empty otherwise. */
#if Q1N1_SP11_CDC_PROXY
#if !SNAP_PLATFORM_SP11
#error "Q1N1_SP11_CDC_PROXY=1 requires SNAP_PLATFORM_SP11=1"
#endif
.text
.p2align 4

/* uint64_t sp11_cdc_payload_trampoline(uint64_t entry, const void *args, uint64_t stack_top)
 *
 * Calls entry(args) with SP at 16-byte-aligned stack_top and returns x0.
 * Preserves x18-x30 on q1n1's own stack and keeps q1n1's SP in memory so a
 * payload that returns with modified callee-saved registers cannot break return. */
.globl sp11_cdc_payload_trampoline
sp11_cdc_payload_trampoline:
    stp x29, x30, [sp, #-112]!
    mov x29, sp
    stp x18, x19, [sp, #16]
    stp x20, x21, [sp, #32]
    stp x22, x23, [sp, #48]
    stp x24, x25, [sp, #64]
    stp x26, x27, [sp, #80]
    str x28, [sp, #96]
    adrp x9, sp11_cdc_saved_sp
    add x9, x9, :lo12:sp11_cdc_saved_sp
    mov x10, sp
    str x10, [x9]
    and x2, x2, #0xfffffffffffffff0
    mov x16, x0
    mov x0, x1
    mov sp, x2
    blr x16
    adrp x9, sp11_cdc_saved_sp
    add x9, x9, :lo12:sp11_cdc_saved_sp
    ldr x10, [x9]
    mov sp, x10
    ldp x18, x19, [sp, #16]
    ldp x20, x21, [sp, #32]
    ldp x22, x23, [sp, #48]
    ldp x24, x25, [sp, #64]
    ldp x26, x27, [sp, #80]
    ldr x28, [sp, #96]
    ldp x29, x30, [sp], #112
    ret

/* void sp11_cdc_payload_sync_code(uint64_t base, uint64_t bytes)
 *
 * Clean D-cache to PoU and invalidate I-cache over [base, base + bytes) using
 * CTR_EL0 DminLine/IminLine so uploaded flat payloads execute freshly written bytes. */
.globl sp11_cdc_payload_sync_code
sp11_cdc_payload_sync_code:
    mrs x9, ctr_el0
    ubfx x10, x9, #16, #4
    and x11, x9, #15
    mov x12, #4
    lsl x10, x12, x10
    lsl x11, x12, x11
    add x13, x0, x1
    sub x14, x10, #1
    bic x15, x0, x14
1:  cmp x15, x13
    b.hs 2f
    dc cvau, x15
    add x15, x15, x10
    b 1b
2:  dsb ish
    sub x14, x11, #1
    bic x15, x0, x14
3:  cmp x15, x13
    b.hs 4f
    ic ivau, x15
    add x15, x15, x11
    b 3b
4:  dsb ish
    isb
    ret

.bss
.p2align 3
sp11_cdc_saved_sp:
    .space 8
#endif /* Q1N1_SP11_CDC_PROXY */
