// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#if !defined(__aarch64__)
#error "src/arch/arm64/self_unmap.S is for arm64-v8a"
#endif

.section .bss
.align 3
.global yukilinker_ret_ctx
.hidden yukilinker_ret_ctx
yukilinker_ret_ctx:
    .skip 21 * 8

.section .text
.align 2

.global yukilinker_self_unmap_tail
.hidden yukilinker_self_unmap_tail
.type yukilinker_self_unmap_tail, %function
yukilinker_self_unmap_tail:
    hint #34
    adrp x16, yukilinker_ret_ctx
    add  x16, x16, :lo12:yukilinker_ret_ctx
    ldp  x19, x20, [x16, #0]
    ldp  x21, x22, [x16, #16]
    ldp  x23, x24, [x16, #32]
    ldp  x25, x26, [x16, #48]
    ldp  x27, x28, [x16, #64]
    ldp  x29, x30, [x16, #80]
    ldr  x17, [x16, #96]
    ldp  d8, d9, [x16, #104]
    ldp  d10, d11, [x16, #120]
    ldp  d12, d13, [x16, #136]
    ldp  d14, d15, [x16, #152]
    str  xzr, [x16, #96]
    mov  sp, x17
    cbz  x2, .Lretain_retired_core
    mov  x16, x2
    br   x16
.Lretain_retired_core:
    mov  w0, wzr
    ret
.size yukilinker_self_unmap_tail, .-yukilinker_self_unmap_tail

.global yukilinker_self_dlclose_tail
.hidden yukilinker_self_dlclose_tail
.type yukilinker_self_dlclose_tail, %function
yukilinker_self_dlclose_tail:
    hint #34
    adrp x16, yukilinker_ret_ctx
    add  x16, x16, :lo12:yukilinker_ret_ctx
    ldp  x19, x20, [x16, #0]
    ldp  x21, x22, [x16, #16]
    ldp  x23, x24, [x16, #32]
    ldp  x25, x26, [x16, #48]
    ldp  x27, x28, [x16, #64]
    ldp  x29, x30, [x16, #80]
    ldr  x17, [x16, #96]
    ldp  d8, d9, [x16, #104]
    ldp  d10, d11, [x16, #120]
    ldp  d12, d13, [x16, #136]
    ldp  d14, d15, [x16, #152]
    str  xzr, [x16, #96]
    mov  sp, x17
    cbz  x1, .Lretain_retired_core_dlclose
    mov  x16, x1
    br   x16
.Lretain_retired_core_dlclose:
    mov  w0, wzr
    ret
.size yukilinker_self_dlclose_tail, .-yukilinker_self_dlclose_tail

.section .note.GNU-stack,"",%progbits

// GNU_PROPERTY_AARCH64_FEATURE_1_AND: BTI (1) and PAC (2) only.
// Do not advertise GCS (4): the non-local sp/x30 restore does not unwind GCSPR_EL0.
#define YUKI_FEATURE_BTI 0
#define YUKI_FEATURE_PAC 0
#if defined(__ARM_FEATURE_BTI_DEFAULT) && __ARM_FEATURE_BTI_DEFAULT
#undef YUKI_FEATURE_BTI
#define YUKI_FEATURE_BTI 1
#endif
#if defined(__ARM_FEATURE_PAC_DEFAULT) && __ARM_FEATURE_PAC_DEFAULT
#undef YUKI_FEATURE_PAC
#define YUKI_FEATURE_PAC 2
#endif
#if YUKI_FEATURE_BTI | YUKI_FEATURE_PAC
.section .note.gnu.property, "a"
.balign 8
.long 4        // name size = "GNU\0"
.long 0x10     // desc size (16 bytes)
.long 5        // NT_GNU_PROPERTY_TYPE_0
.asciz "GNU"
.long 0xc0000000 // GNU_PROPERTY_AARCH64_FEATURE_1_AND
.long 4          // pr_datasz
.long YUKI_FEATURE_BTI | YUKI_FEATURE_PAC
.long 0          // padding
#endif
