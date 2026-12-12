// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#pragma once

#include <cstddef>
#include <cstdint>

struct yukilinker_c_image_info;

// Only the bridge TU has exception cleanups. The result is written on success;
// an exception never unwinds into a runtime frame compiled without exceptions.
extern "C" bool yuki_call_barrier(const void* function, uintptr_t a0, uintptr_t a1, uintptr_t a2,
                                  uintptr_t* result) noexcept;

namespace yukilinker::internal {

[[nodiscard]] inline bool call_module(void (*function)()) {
  uintptr_t ignored;
  return yuki_call_barrier(reinterpret_cast<const void*>(function), 0, 0, 0, &ignored);
}

[[nodiscard]] inline bool call_module(void (*function)(void*), void* argument) {
  uintptr_t ignored;
  return yuki_call_barrier(reinterpret_cast<const void*>(function),
                           reinterpret_cast<uintptr_t>(argument), 0, 0, &ignored);
}

[[nodiscard]] inline bool call_module(uintptr_t function, uintptr_t a0, uintptr_t a1,
                                      uintptr_t* result) {
  return yuki_call_barrier(reinterpret_cast<const void*>(function), a0, a1, 0, result);
}

template <typename Info>
[[nodiscard]] inline bool call_module(int (*function)(Info*, size_t, void*), Info* info,
                                      size_t size, void* user, int* result) {
  uintptr_t value;
  if (!yuki_call_barrier(reinterpret_cast<const void*>(function), reinterpret_cast<uintptr_t>(info),
                         size, reinterpret_cast<uintptr_t>(user), &value))
    return false;
  *result = static_cast<int>(value);
  return true;
}

[[nodiscard]] inline bool call_module(int (*function)(void*, const char*, const char*), void* user,
                                      const char* requester, const char* name, int* result) {
  uintptr_t value;
  if (!yuki_call_barrier(reinterpret_cast<const void*>(function), reinterpret_cast<uintptr_t>(user),
                         reinterpret_cast<uintptr_t>(requester), reinterpret_cast<uintptr_t>(name),
                         &value))
    return false;
  *result = static_cast<int>(value);
  return true;
}

[[nodiscard]] inline bool call_module(int (*function)(const yukilinker_c_image_info*, void*),
                                      const yukilinker_c_image_info* info, void* user,
                                      int* result) {
  uintptr_t value;
  if (!yuki_call_barrier(reinterpret_cast<const void*>(function), reinterpret_cast<uintptr_t>(info),
                         reinterpret_cast<uintptr_t>(user), 0, &value))
    return false;
  *result = static_cast<int>(value);
  return true;
}

}  // namespace yukilinker::internal
