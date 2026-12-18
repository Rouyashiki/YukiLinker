// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#if !defined(__arm__)
#error "src/arch/arm32/self_unmap.S is for armeabi-v7a"
#endif

.section .bss
.align 3
.global yukilinker_ret_ctx
.hidden yukilinker_ret_ctx
yukilinker_ret_ctx:
    .skip 10 * 4 + 8 * 8

.section .text
.align 2
.syntax unified

.thumb
.thumb_func
.global yukilinker_self_unmap_tail
.hidden yukilinker_self_unmap_tail
.type yukilinker_self_unmap_tail, %function
yukilinker_self_unmap_tail:
    mov  r3, r2
    adr.w r12, 1f
    ldr  r2, [r12]
    add  r12, r2
    ldmia.w r12!, {r4-r11}
    ldr  lr, [r12], #4
    ldr  sp, [r12], #4
    vldmia r12, {d8-d15}
    movs r2, #0
    str  r2, [r12, #-4]
    cmp  r3, #0
    beq  .Lretain_retired_core_arm
    bx   r3
.Lretain_retired_core_arm:
    movs r0, #0
    bx   lr
.align 2
1:
    .word yukilinker_ret_ctx - 1b
.size yukilinker_self_unmap_tail, .-yukilinker_self_unmap_tail

.align 2
.thumb_func
.global yukilinker_self_dlclose_tail
.hidden yukilinker_self_dlclose_tail
.type yukilinker_self_dlclose_tail, %function
yukilinker_self_dlclose_tail:
    adr.w r12, 1f
    ldr  r2, [r12]
    add  r12, r2
    ldmia.w r12!, {r4-r11}
    ldr  lr, [r12], #4
    ldr  sp, [r12], #4
    vldmia r12, {d8-d15}
    movs r2, #0
    str  r2, [r12, #-4]
    cmp  r1, #0
    beq  .Lretain_retired_core_dlclose_arm
    bx   r1
.Lretain_retired_core_dlclose_arm:
    movs r0, #0
    bx   lr
.align 2
1:
    .word yukilinker_ret_ctx - 1b
.size yukilinker_self_dlclose_tail, .-yukilinker_self_dlclose_tail

.section .note.GNU-stack,"",%progbits
