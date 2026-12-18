// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#pragma once

#include <link.h>

#include <cstddef>

#if defined(__clang__)
#define YUKILINKER_CORE_NO_CFI_ICALL __attribute__((no_sanitize("cfi-icall")))
#else
#define YUKILINKER_CORE_NO_CFI_ICALL
#endif

namespace yukilinker::core::detail {

using PhdrVisitor = int (*)(struct dl_phdr_info*, size_t, void*);
using PhdrIterator = int (*)(PhdrVisitor, void*);

YUKILINKER_CORE_NO_CFI_ICALL inline int call_phdr_visitor(PhdrVisitor fn, struct dl_phdr_info* info,
                                                          size_t size, void* data) noexcept {
  return fn(info, size, data);
}

YUKILINKER_CORE_NO_CFI_ICALL inline int call_phdr_iterator(PhdrIterator fn, PhdrVisitor cb,
                                                           void* data) noexcept {
  return fn(cb, data);
}

// An anonymous Core still supplies the catch frames needed by module unwinders.
inline int iterate_with_core(const struct dl_phdr_info& core, PhdrIterator system,
                             PhdrVisitor callback, void* data) noexcept {
  struct State {
    PhdrVisitor callback;
    void* data;
    ElfW(Addr) core_bias;
    bool reported = false;
  } state{callback, data, core.dlpi_addr};
  const auto forward = [](struct dl_phdr_info* info, size_t size, void* opaque) -> int {
    auto& current = *static_cast<State*>(opaque);
    if (info->dlpi_addr == current.core_bias) current.reported = true;
    return call_phdr_visitor(current.callback, info, size, current.data);
  };
  const int result = call_phdr_iterator(system, forward, &state);
  if (result != 0 || state.reported) return result;
  auto own = core;
  return call_phdr_visitor(callback, &own, sizeof(own), data);
}

}  // namespace yukilinker::core::detail
