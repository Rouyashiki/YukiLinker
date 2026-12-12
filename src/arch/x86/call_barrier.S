// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "asm.h"

// ABI trampoline for the exception bridge; unwind through this frame to its catch.
.text
.p2align 4
.hidden yuki_call_module_raw
.globl yuki_call_module_raw
.type yuki_call_module_raw, @function
yuki_call_module_raw:
.cfi_startproc
    YUKI_ENDBR
#if defined(__x86_64__)
    movq %rdi, %rax
    movq %rsi, %rdi
    movq %rdx, %rsi
    movq %rcx, %rdx
    movq %r8, %rcx
    subq $8, %rsp
    .cfi_adjust_cfa_offset 8
    call *%rax
    addq $8, %rsp
    .cfi_adjust_cfa_offset -8
#else
    movl 4(%esp), %eax
    // Four arguments and padding preserve the caller's 16-byte stack alignment.
    subl $12, %esp
    .cfi_adjust_cfa_offset 12
    // Successive pushes put a3, a2, a1 and a0 at the same displacement.
    .rept 4
    pushl 32(%esp)
    .cfi_adjust_cfa_offset 4
    .endr
    call *%eax
    addl $28, %esp
    .cfi_adjust_cfa_offset -28
#endif
    ret
.cfi_endproc
.size yuki_call_module_raw, . - yuki_call_module_raw
