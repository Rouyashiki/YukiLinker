// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#if !defined(__riscv) || __riscv_xlen != 64
#error "call_barrier.S is the riscv64 barrier"
#endif

// ABI trampoline for the exception bridge; unwind through this frame to its catch.
.text
.p2align 2
.hidden yuki_call_module_raw
.global yuki_call_module_raw
.type yuki_call_module_raw, %function
yuki_call_module_raw:
.cfi_startproc
    addi sp, sp, -16
    .cfi_def_cfa_offset 16
    sd   ra, 8(sp)
    sd   s0, 0(sp)
    .cfi_offset ra, -8
    .cfi_offset s0, -16
    addi s0, sp, 16
    mv   t0, a0
    mv   a0, a1
    mv   a1, a2
    mv   a2, a3
    mv   a3, a4
    jalr ra, 0(t0)
    ld   ra, 8(sp)
    ld   s0, 0(sp)
    addi sp, sp, 16
    .cfi_restore ra
    .cfi_restore s0
    .cfi_def_cfa_offset 0
    ret
.cfi_endproc
.size yuki_call_module_raw, . - yuki_call_module_raw

.section .note.GNU-stack, "", @progbits
