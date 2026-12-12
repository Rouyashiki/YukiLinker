// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "../internal/call_barrier.hpp"

#if !defined(__cpp_exceptions) && !defined(__EXCEPTIONS)
#error "The external module exception bridge requires exceptions"
#endif

// The assembly trampoline preserves each supported native calling convention
// without introducing a mismatched C++ function-pointer call or a CFI type check.
extern "C" uintptr_t yuki_call_module_raw(const void*, uintptr_t, uintptr_t, uintptr_t, uintptr_t);

namespace __cxxabiv1 {
struct __cxa_eh_globals {
  void* caughtExceptions;
  unsigned int uncaughtExceptions;
};
extern "C" __cxa_eh_globals* __cxa_get_globals_fast() noexcept;
}  // namespace __cxxabiv1

namespace {
bool invoke(const void* function, uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3,
            uintptr_t* result) noexcept {
  try {
    *result = yuki_call_module_raw(function, a0, a1, a2, a3);
    return true;
  } catch (...) {
    // Do not inspect or copy an external exception object. Its destruction is
    // completed here while the caller still pins the supplying module.
    // Static libc++abi in both Core and module DSOs can mismatch C++ exception
    // runtime state across the DSO boundary, underflowing uncaughtExceptions to UINT_MAX.
    if (auto* globals = __cxxabiv1::__cxa_get_globals_fast();
        globals != nullptr && static_cast<int>(globals->uncaughtExceptions) < 0) {
      globals->uncaughtExceptions = 0;
    }
    return false;
  }
}
}  // namespace

extern "C" bool yuki_call_barrier(const void* function, uintptr_t a0, uintptr_t a1, uintptr_t a2,
                                  uintptr_t* result) noexcept {
  return invoke(function, a0, a1, a2, 0, result);
}

#if defined(YUKILINKER_BOOTSTRAP_BRIDGE)
// Bionic can enumerate this containing DSO even when Core itself is anonymous.
// The adopting Core keeps its bootstrap reference while this entry is callable.
extern "C" __attribute__((visibility("default"))) bool yuki_bootstrap_call_module_v1(
    const void* function, uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3,
    uintptr_t* result) noexcept {
  return invoke(function, a0, a1, a2, a3, result);
}
#endif
