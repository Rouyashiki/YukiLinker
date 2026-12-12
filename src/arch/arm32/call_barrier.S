// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#if !defined(__arm__)
#error "call_barrier.S is the arm32 barrier"
#endif

// ABI trampoline for the exception bridge; unwind through this frame to its catch.
.syntax unified
.arm
.text
.p2align 2
.hidden yuki_call_module_raw
.global yuki_call_module_raw
.type yuki_call_module_raw, %function
yuki_call_module_raw:
.fnstart
    push {r4, lr}
    .save {r4, lr}
    mov r4, r0
    mov r0, r1
    mov r1, r2
    mov r2, r3
    ldr r3, [sp, #8]
    blx r4
    pop {r4, pc}
.fnend
.size yuki_call_module_raw, .-yuki_call_module_raw

.section .note.GNU-stack, "", %progbits
