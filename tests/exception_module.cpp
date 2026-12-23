// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#if defined(YUKILINKER_TEST_EXCEPTION_DEAD_EXPORTS)
extern "C" int exception_answer() { return 42; }
#elif defined(YUKILINKER_TEST_EXCEPTION_HOST_IMPORT)
extern "C" int __cxa_uncaught_exceptions();  // NOLINT(bugprone-reserved-identifier)
extern "C" int exception_host_import_uncaught() { return __cxa_uncaught_exceptions(); }
#elif defined(YUKILINKER_TEST_EXCEPTION_WRAPPER)
extern "C" int exception_caught_count(int* cleaned);
extern "C" int exception_wrapper_call(int* cleaned) { return exception_caught_count(cleaned); }
#elif defined(YUKILINKER_TEST_SYS_UNWIND)
#include <unwind.h>

namespace {
_Unwind_Reason_Code count_sys_frame(_Unwind_Context*, void* opaque) {
  ++*static_cast<int*>(opaque);
  return _URC_NO_REASON;
}
}  // namespace

extern "C" int exception_sys_backtrace() {
  int frames = 0;
  _Unwind_Backtrace(count_sys_frame, &frames);
  return frames;
}
#elif defined(YUKILINKER_TEST_EXCEPTION_CONSUMER)
#include <stdint.h>

namespace {
struct Cleanup {
  int* count;
  ~Cleanup() {
    if (count) ++*count;
  }
};

[[noreturn]] void raise(int* count) {
  // Its destructor is the assertion target on the exception exit path.
  Cleanup cleanup{count};  // NOLINT(clang-analyzer-deadcode.DeadStores)
  throw 73;
}
}  // namespace

extern "C" {
int exception_caught_count(int* cleaned) {
  try {
    raise(cleaned);
  } catch (int value) {
    return value;
  }
}
uintptr_t exception_throw_escape(uintptr_t, uintptr_t, uintptr_t, uintptr_t opaque) {
  // The four-word bridge carries this round-tripped pointer as an ABI word.
  raise(reinterpret_cast<int*>(opaque));  // NOLINT(performance-no-int-to-ptr)
}
}
#else
#include <link.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <unwind.h>

#include "yukilinker.h"

// These declarations name the NDK's C++ ABI entry points and DSO cookie.
// NOLINTBEGIN(bugprone-reserved-identifier)
extern "C" int __cxa_atexit(void (*)(void*), void*, void*);
extern "C" int __cxa_thread_atexit_impl(void (*)(void*), void*, void*);
extern "C" void* __dso_handle;
// NOLINTEND(bugprone-reserved-identifier)

namespace {
int* state;
pthread_once_t once = PTHREAD_ONCE_INIT;

struct Cleanup {
  int* count;
  ~Cleanup() {
    if (count) ++*count;
  }
};

[[noreturn]] void raise(int* count) {
  // Its destructor is the assertion target on the exception exit path.
  Cleanup cleanup{count};  // NOLINT(clang-analyzer-deadcode.DeadStores)
  throw 73;
}

_Unwind_Reason_Code count_frame(_Unwind_Context*, void* opaque) {
  ++*static_cast<int*>(opaque);
  return _URC_NO_REASON;
}

__attribute__((constructor)) void initialize() {
  const char* mode = getenv("YUKILINKER_TEST_EXCEPTION_INIT");
  if (!mode) return;
  if (*mode == 'c') {
    try {
      raise(nullptr);
    } catch (int) {
      return;
    }
  }
  if (*mode == 'e') raise(nullptr);
}

__attribute__((destructor)) void finalize() {
  if (!state) return;
  ++state[2];
  if (state[0] == 1) raise(&state[3]);
}

void exit_callback(void* opaque) {
  auto* counts = static_cast<int*>(opaque);
  ++counts[4];
  if (counts[0] == 2) raise(&counts[3]);
}

void tls_callback(void* opaque) {
  auto* counts = static_cast<int*>(opaque);
  ++counts[5];
  if (counts[0] == 3) raise(&counts[3]);
}

void once_callback() {
  ++state[6];
  if (state[0] == 4) raise(&state[3]);
}

int phdr_callback(dl_phdr_info*, size_t, void* opaque) {
  auto* counts = static_cast<int*>(opaque);
  ++counts[7];
  if (counts[0] == 5) raise(&counts[3]);
  return 0;
}
}  // namespace

extern "C" {
uintptr_t exception_four(uintptr_t action, uintptr_t first, uintptr_t second, uintptr_t opaque) {
  // The four-word bridge carries this round-tripped pointer as an ABI word.
  auto* count = reinterpret_cast<int*>(opaque);  // NOLINT(performance-no-int-to-ptr)
  Cleanup cleanup{count};
  if (action == 1) {
    try {
      raise(nullptr);
    } catch (int value) {
      return static_cast<uintptr_t>(value);
    }
  }
  if (action == 2) raise(nullptr);
  return first + second;
}
void exception_configure(int* counts) { state = counts; }
int exception_answer() { return 42; }
int exception_backtrace() {
  int frames = 0;
  _Unwind_Backtrace(count_frame, &frames);
  return frames;
}
int exception_caught() {
  try {
    raise(&state[3]);
  } catch (int value) {
    return value;
  }
}
int exception_visit(const yukilinker_c_image_info*, void* opaque) {
  auto* counts = static_cast<int*>(opaque);
  ++counts[1];
  if (counts[0] == 6) raise(&counts[3]);
  return 0;
}
int exception_provider(void* opaque, const char*, const char*) {
  auto* counts = static_cast<int*>(opaque);
  ++counts[1];
  if (counts[0] == 7) raise(&counts[3]);
  return -1;
}
int exception_phdr(int* counts) { return dl_iterate_phdr(phdr_callback, counts); }
int exception_once() { return pthread_once(&once, once_callback); }
int exception_exit(int* counts) {
  return __cxa_atexit(exit_callback, counts, static_cast<void*>(&__dso_handle));
}
int exception_tls(int* counts) {
  return __cxa_thread_atexit_impl(tls_callback, counts, static_cast<void*>(&__dso_handle));
}
int exception_key(int* counts, pthread_key_t* key) {
  int result = pthread_key_create(key, tls_callback);
  return result ? result : pthread_setspecific(*key, counts);
}
int exception_key_delete(pthread_key_t key) { return pthread_key_delete(key); }
void* exception_resolve() {
  if (state && state[0] == 8) raise(&state[3]);
  return reinterpret_cast<void*>(exception_answer);
}
int exception_ifunc() __attribute__((ifunc("exception_resolve")));
}
#endif
