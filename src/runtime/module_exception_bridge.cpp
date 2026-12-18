// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <limits>

#include "../../include/yukilinker.h"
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
#if defined(__arm__)
  void* propagatingExceptions;
#endif
};
extern "C" __cxa_eh_globals* __cxa_get_globals_fast() noexcept;
}  // namespace __cxxabiv1

#if defined(__ANDROID__)
// Replace libc++abi's TLS-backed exception globals on Android so libyloader and
// anonymous Cores neither emit PT_TLS (riscv64) nor pull in compiler-rt emutls
// (whose __cxa_get_globals_fast eagerly allocates a pthread_key on every
// non-throwing barrier call and blocks multi-threaded Core retirement).
namespace {

std::atomic<uint64_t> g_eh_key_state{0ULL};
pthread_key_t g_eh_key{};

uint32_t eh_current_pid() noexcept {
  const pid_t pid = getpid();
  return pid > 0 ? static_cast<uint32_t>(pid) : 1U;
}

void eh_globals_dtor(void* ptr) noexcept { std::free(ptr); }

__attribute__((destructor(101))) void eh_globals_fini() noexcept {
  const uint32_t pid = eh_current_pid();
  uint64_t state = g_eh_key_state.load(std::memory_order_acquire);
  for (;;) {
    if (state == 3ULL) return;
    if (state == 0ULL) {
      if (g_eh_key_state.compare_exchange_weak(state, 3ULL, std::memory_order_acq_rel,
                                               std::memory_order_acquire)) {
        return;
      }
      continue;
    }
    if ((state & 3ULL) == 1ULL) {
      if (static_cast<uint32_t>(state >> 2) != pid) {
        if (g_eh_key_state.compare_exchange_weak(state, 3ULL, std::memory_order_acq_rel,
                                                 std::memory_order_acquire)) {
          return;
        }
        continue;
      }
      (void)sched_yield();
      state = g_eh_key_state.load(std::memory_order_acquire);
      continue;
    }
    if (g_eh_key_state.compare_exchange_weak(state, 3ULL, std::memory_order_acq_rel,
                                             std::memory_order_acquire)) {
      break;
    }
  }
  void* slot = pthread_getspecific(g_eh_key);
  if (slot != nullptr) {
    (void)pthread_setspecific(g_eh_key, nullptr);
    std::free(slot);
  }
  (void)pthread_key_delete(g_eh_key);
}

bool ensure_eh_key() noexcept {
  const uint32_t pid = eh_current_pid();
  for (;;) {
    uint64_t state = g_eh_key_state.load(std::memory_order_acquire);
    if (state == 2ULL) return true;
    if (state == 3ULL) return false;
    if ((state & 3ULL) == 1ULL) {
      if (static_cast<uint32_t>(state >> 2) != pid) {
        (void)g_eh_key_state.compare_exchange_weak(state, 0ULL, std::memory_order_acq_rel,
                                                   std::memory_order_acquire);
        continue;
      }
      (void)sched_yield();
      continue;
    }
    const uint64_t creating = (uint64_t{pid} << 2) | 1ULL;
    if (g_eh_key_state.compare_exchange_weak(state, creating, std::memory_order_acq_rel,
                                             std::memory_order_acquire)) {
      if (pthread_key_create(&g_eh_key, eh_globals_dtor) != 0) {
        g_eh_key_state.store(0ULL, std::memory_order_release);
        std::abort();
      }
      g_eh_key_state.store(2ULL, std::memory_order_release);
      return true;
    }
  }
}

}  // namespace

extern "C" __attribute__((visibility("hidden"))) __cxxabiv1::__cxa_eh_globals*
__cxa_get_globals_fast() noexcept {
  if (g_eh_key_state.load(std::memory_order_acquire) != 2ULL) return nullptr;
  return static_cast<__cxxabiv1::__cxa_eh_globals*>(pthread_getspecific(g_eh_key));
}

extern "C" __attribute__((visibility("hidden"))) __cxxabiv1::__cxa_eh_globals*
__cxa_get_globals() noexcept {
  if (!ensure_eh_key()) std::abort();
  auto* globals = static_cast<__cxxabiv1::__cxa_eh_globals*>(pthread_getspecific(g_eh_key));
  if (globals != nullptr) return globals;
  globals = static_cast<__cxxabiv1::__cxa_eh_globals*>(
      std::calloc(1U, sizeof(__cxxabiv1::__cxa_eh_globals)));
  if (globals == nullptr || pthread_setspecific(g_eh_key, globals) != 0) {
    std::free(globals);
    std::abort();
  }
  return globals;
}
#endif

namespace {

#if !defined(YUKILINKER_BOOTSTRAP)
constexpr size_t kActiveBoundarySlots = 64;
constexpr size_t kOverflowSlot = std::numeric_limits<size_t>::max();
static_assert(std::atomic<uint64_t>::is_always_lock_free,
              "exception boundary slot must be lock-free");

constexpr uint64_t pack_slot(pid_t tid, uint32_t depth) noexcept {
  return (static_cast<uint64_t>(static_cast<uint32_t>(tid)) << 32) | depth;
}

constexpr pid_t slot_tid(uint64_t value) noexcept {
  return static_cast<pid_t>(static_cast<uint32_t>(value >> 32));
}

constexpr uint32_t slot_depth(uint64_t value) noexcept {
  return static_cast<uint32_t>(value & UINT32_MAX);
}

struct OverflowLock {
  std::atomic<uint32_t> state{0U};

  [[nodiscard]] static uint32_t current_pid() noexcept {
    const pid_t pid = getpid();
    return pid > 0 ? static_cast<uint32_t>(pid) : 1U;
  }

  void lock() noexcept {
    const uint32_t pid = current_pid();
    for (;;) {
      uint32_t owner = state.load(std::memory_order_acquire);
      if (owner == 0U || owner != pid) {
        if (state.compare_exchange_weak(owner, pid, std::memory_order_acq_rel,
                                        std::memory_order_acquire)) {
          return;
        }
        continue;
      }
      (void)sched_yield();
    }
  }

  void unlock() noexcept { state.store(0U, std::memory_order_release); }
};

uint64_t async_signal_mask() noexcept {
  constexpr uint64_t kStandard = (uint64_t{1} << 31) - 1U;
  const int rt_min = SIGRTMIN;
  const int rt_max = SIGRTMAX;
  const uint64_t realtime = (rt_min >= 1 && rt_max <= 64 && rt_min <= rt_max)
                                ? ((UINT64_MAX << (rt_min - 1)) & (UINT64_MAX >> (64 - rt_max)))
                                : 0ULL;
  uint64_t bits = kStandard | realtime;
  constexpr int kUnmasked[] = {SIGKILL, SIGSTOP, SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGSYS};
  for (int sig : kUnmasked) {
    if (sig >= 1 && sig <= 64) bits &= ~(uint64_t{1} << (sig - 1));
  }
  return bits;
}

struct ScopedAsyncSignalMask {
  uint64_t saved = 0;
  bool active = false;
  ScopedAsyncSignalMask() noexcept {
    const uint64_t mask = async_signal_mask();
    if (syscall(SYS_rt_sigprocmask, SIG_BLOCK, &mask, &saved, sizeof(uint64_t)) == 0) {
      active = true;
    }
  }
  ~ScopedAsyncSignalMask() {
    if (active) {
      (void)syscall(SYS_rt_sigprocmask, SIG_SETMASK, &saved, nullptr, sizeof(uint64_t));
    }
  }
  ScopedAsyncSignalMask(const ScopedAsyncSignalMask&) = delete;
  ScopedAsyncSignalMask& operator=(const ScopedAsyncSignalMask&) = delete;
};

struct OverflowEntry {
  pid_t tid = 0;
  uint32_t depth = 0;
};

constexpr size_t kOverflowStaticSlots = 64;

std::atomic<uint64_t> g_active_slots[kActiveBoundarySlots]{};
OverflowLock g_overflow_lock{};
OverflowEntry g_overflow_static[kOverflowStaticSlots]{};
OverflowEntry* g_overflow_heap = nullptr;
size_t g_overflow_heap_cap = 0;
std::atomic<uint32_t> g_fork_owner_pid{0U};
std::atomic<pid_t> g_fork_owner_tid{0};
std::atomic<uint32_t> g_fork_lock_depth{0U};
std::atomic<uint32_t> g_last_adopted_child_pid{0U};
std::atomic<uint32_t> g_active_overflow{0};
std::atomic<bool> g_exception_caught{false};

struct ScopedOverflowLock {
  ScopedAsyncSignalMask mask{};
  bool locked = false;
  explicit ScopedOverflowLock(pid_t self) noexcept {
    if (g_fork_lock_depth.load(std::memory_order_acquire) != 0U &&
        g_fork_owner_pid.load(std::memory_order_relaxed) == OverflowLock::current_pid() &&
        g_fork_owner_tid.load(std::memory_order_relaxed) == self) {
      return;
    }
    g_overflow_lock.lock();
    locked = true;
  }
  ~ScopedOverflowLock() {
    if (locked) g_overflow_lock.unlock();
  }
  ScopedOverflowLock(const ScopedOverflowLock&) = delete;
  ScopedOverflowLock& operator=(const ScopedOverflowLock&) = delete;
};

pid_t current_tid() noexcept {
#if defined(__ANDROID__)
  return gettid();
#else
  return static_cast<pid_t>(syscall(SYS_gettid));
#endif
}

size_t slot_start(pid_t tid) noexcept {
  return static_cast<size_t>(static_cast<uint32_t>(tid)) % kActiveBoundarySlots;
}

bool overflow_enter(pid_t self) noexcept {
  ScopedOverflowLock guard(self);
  OverflowEntry* free_slot = nullptr;
  for (auto& entry : g_overflow_static) {
    if (entry.tid == self && entry.depth != 0) {
      if (entry.depth != UINT32_MAX) {
        ++entry.depth;
        g_active_overflow.fetch_add(1U, std::memory_order_acq_rel);
        return true;
      }
      g_active_overflow.fetch_add(1U, std::memory_order_acq_rel);
      return false;
    }
    if (free_slot == nullptr && entry.depth == 0) free_slot = &entry;
  }
  for (size_t i = 0; i < g_overflow_heap_cap; ++i) {
    OverflowEntry& entry = g_overflow_heap[i];
    if (entry.tid == self && entry.depth != 0) {
      if (entry.depth != UINT32_MAX) {
        ++entry.depth;
        g_active_overflow.fetch_add(1U, std::memory_order_acq_rel);
        return true;
      }
      g_active_overflow.fetch_add(1U, std::memory_order_acq_rel);
      return false;
    }
    if (free_slot == nullptr && entry.depth == 0) free_slot = &entry;
  }
  if (free_slot == nullptr) {
    constexpr size_t kMaxCap = std::numeric_limits<ptrdiff_t>::max() / sizeof(OverflowEntry);
    if (g_overflow_heap_cap < kMaxCap) {
      const size_t next_cap =
          g_overflow_heap_cap == 0
              ? 64U
              : (g_overflow_heap_cap > kMaxCap / 2 ? kMaxCap : g_overflow_heap_cap * 2);
      auto* grown = static_cast<OverflowEntry*>(
          std::realloc(static_cast<void*>(g_overflow_heap), next_cap * sizeof(OverflowEntry)));
      if (grown != nullptr) {
        std::memset(grown + g_overflow_heap_cap, 0,
                    (next_cap - g_overflow_heap_cap) * sizeof(OverflowEntry));
        free_slot = &grown[g_overflow_heap_cap];
        g_overflow_heap = grown;
        g_overflow_heap_cap = next_cap;
      }
    }
  }
  bool tracked = false;
  if (free_slot != nullptr) {
    free_slot->tid = self;
    free_slot->depth = 1U;
    tracked = true;
  }
  g_active_overflow.fetch_add(1U, std::memory_order_acq_rel);
  return tracked;
}

void overflow_leave(pid_t self, bool tracked) noexcept {
  ScopedOverflowLock guard(self);
  bool found = false;
  if (tracked) {
    for (auto& entry : g_overflow_static) {
      if (entry.tid == self && entry.depth != 0) {
        if (--entry.depth == 0) entry.tid = 0;
        found = true;
        break;
      }
    }
    if (!found) {
      for (size_t i = 0; i < g_overflow_heap_cap; ++i) {
        OverflowEntry& entry = g_overflow_heap[i];
        if (entry.tid == self && entry.depth != 0) {
          if (--entry.depth == 0) entry.tid = 0;
          found = true;
          break;
        }
      }
    }
  }
  if (!tracked || found) {
    const uint32_t count = g_active_overflow.load(std::memory_order_relaxed);
    if (count > 0U) g_active_overflow.store(count - 1U, std::memory_order_release);
  }
}

class ScopedBoundaryActive {
 public:
  ScopedBoundaryActive() noexcept {
    const pid_t self = current_tid();
    const size_t start = slot_start(self);
    for (size_t offset = 0; offset < kActiveBoundarySlots; ++offset) {
      const size_t index = (start + offset) % kActiveBoundarySlots;
      uint64_t val = g_active_slots[index].load(std::memory_order_acquire);
      while (slot_tid(val) == self) {
        const uint32_t depth = slot_depth(val);
        if (depth == 0 || depth == UINT32_MAX) break;
        if (g_active_slots[index].compare_exchange_weak(val, pack_slot(self, depth + 1),
                                                        std::memory_order_acq_rel,
                                                        std::memory_order_acquire)) {
          slot_index_ = index;
          return;
        }
      }
    }
    for (size_t offset = 0; offset < kActiveBoundarySlots; ++offset) {
      const size_t index = (start + offset) % kActiveBoundarySlots;
      uint64_t empty = 0;
      if (g_active_slots[index].compare_exchange_strong(
              empty, pack_slot(self, 1), std::memory_order_acq_rel, std::memory_order_relaxed)) {
        slot_index_ = index;
        return;
      }
      while (slot_tid(empty) == self) {
        const uint32_t depth = slot_depth(empty);
        if (depth == 0 || depth == UINT32_MAX) break;
        if (g_active_slots[index].compare_exchange_weak(empty, pack_slot(self, depth + 1),
                                                        std::memory_order_acq_rel,
                                                        std::memory_order_acquire)) {
          slot_index_ = index;
          return;
        }
      }
    }
    // Reclaim orphaned slots left by threads that exited without unwinding.
    const int saved_errno = errno;
    const pid_t tgid = getpid();
    for (size_t offset = 0; offset < kActiveBoundarySlots; ++offset) {
      const size_t index = (start + offset) % kActiveBoundarySlots;
      uint64_t val = g_active_slots[index].load(std::memory_order_acquire);
      const pid_t owner_tid = slot_tid(val);
      if (owner_tid != 0 && owner_tid != self && slot_depth(val) != 0 &&
          syscall(SYS_tgkill, tgid, owner_tid, 0) == -1 && errno == ESRCH) {
        if (g_active_slots[index].compare_exchange_strong(
                val, pack_slot(self, 1), std::memory_order_acq_rel, std::memory_order_relaxed)) {
          errno = saved_errno;
          slot_index_ = index;
          return;
        }
      }
    }
    errno = saved_errno;
    overflow_tracked_ = overflow_enter(self);
    slot_index_ = kOverflowSlot;
  }

  ~ScopedBoundaryActive() {
    if (slot_index_ == kOverflowSlot) {
      overflow_leave(current_tid(), overflow_tracked_);
      return;
    }
    const pid_t self = current_tid();
    uint64_t val = g_active_slots[slot_index_].load(std::memory_order_acquire);
    while (slot_tid(val) == self && slot_depth(val) > 0) {
      const uint32_t depth = slot_depth(val);
      const uint64_t next = depth == 1 ? 0 : pack_slot(self, depth - 1);
      if (g_active_slots[slot_index_].compare_exchange_weak(val, next, std::memory_order_acq_rel,
                                                            std::memory_order_acquire)) {
        return;
      }
    }
  }

  ScopedBoundaryActive(const ScopedBoundaryActive&) = delete;
  ScopedBoundaryActive& operator=(const ScopedBoundaryActive&) = delete;
  ScopedBoundaryActive(ScopedBoundaryActive&&) = delete;
  ScopedBoundaryActive& operator=(ScopedBoundaryActive&&) = delete;

 private:
  size_t slot_index_ = kOverflowSlot;
  bool overflow_tracked_ = false;
};
#endif

bool invoke(const void* function, uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3,
            uintptr_t* result) noexcept {
  if (function == nullptr) {
    if (result != nullptr) *result = 0;
    return false;
  }
  uintptr_t ignored = 0;
  uintptr_t* out = result != nullptr ? result : &ignored;
#if !defined(YUKILINKER_BOOTSTRAP)
  const ScopedBoundaryActive active;
#endif
  const auto* pre_globals = __cxxabiv1::__cxa_get_globals_fast();
  const unsigned int saved_uncaught = pre_globals != nullptr ? pre_globals->uncaughtExceptions : 0U;
  try {
    *out = yuki_call_module_raw(function, a0, a1, a2, a3);
    return true;
  } catch (...) {
#if !defined(YUKILINKER_BOOTSTRAP)
    g_exception_caught.store(true, std::memory_order_release);
#endif
    // Do not inspect or copy an external exception object. Its destruction is
    // completed here while the caller still pins the supplying module.
    // Static libc++abi in both Core and module DSOs can mismatch C++ exception
    // runtime state across the DSO boundary, corrupting uncaughtExceptions.
    if (auto* globals = __cxxabiv1::__cxa_get_globals_fast();
        globals != nullptr && globals->uncaughtExceptions != saved_uncaught) {
      globals->uncaughtExceptions = saved_uncaught;
    }
    return false;
  }
}

}  // namespace

extern "C" bool yuki_call_barrier(const void* function, uintptr_t a0, uintptr_t a1, uintptr_t a2,
                                  uintptr_t* result) noexcept {
  return invoke(function, a0, a1, a2, 0, result);
}

#if !defined(YUKILINKER_BOOTSTRAP)
extern "C" bool yukilinker_c_call_module(const void* function, uintptr_t a0, uintptr_t a1,
                                         uintptr_t a2, uintptr_t a3, uintptr_t* result) {
  return invoke(function, a0, a1, a2, a3, result);
}

extern "C" bool yukilinker_c_exception_boundary_active(void) {
  if (g_active_overflow.load(std::memory_order_acquire) != 0) return true;
  const pid_t self = current_tid();
  const size_t start = slot_start(self);
  for (size_t offset = 0; offset < kActiveBoundarySlots; ++offset) {
    const size_t index = (start + offset) % kActiveBoundarySlots;
    const uint64_t val = g_active_slots[index].load(std::memory_order_acquire);
    if (slot_tid(val) == self && slot_depth(val) != 0) return true;
  }
  return false;
}

extern "C" bool yukilinker_c_exception_caught(void) {
  return g_exception_caught.load(std::memory_order_acquire);
}

extern "C" __attribute__((visibility("hidden"))) void yukilinker_exception_abandon_current_thread(
    void) noexcept {
  const int saved_errno = errno;
  const pid_t self = current_tid();
  for (auto& slot : g_active_slots) {
    uint64_t val = slot.load(std::memory_order_acquire);
    while (slot_tid(val) == self && slot_depth(val) != 0) {
      if (slot.compare_exchange_weak(val, 0, std::memory_order_acq_rel,
                                     std::memory_order_acquire)) {
        break;
      }
    }
  }
  if (g_active_overflow.load(std::memory_order_acquire) != 0U) {
    ScopedOverflowLock guard(self);
    uint32_t removed = 0U;
    for (auto& entry : g_overflow_static) {
      if (entry.tid == self && entry.depth != 0) {
        removed += entry.depth;
        entry.tid = 0;
        entry.depth = 0;
      }
    }
    for (size_t i = 0; i < g_overflow_heap_cap; ++i) {
      OverflowEntry& entry = g_overflow_heap[i];
      if (entry.tid == self && entry.depth != 0) {
        removed += entry.depth;
        entry.tid = 0;
        entry.depth = 0;
      }
    }
    if (removed != 0U) {
      const uint32_t cur = g_active_overflow.load(std::memory_order_relaxed);
      g_active_overflow.store(cur > removed ? cur - removed : 0U, std::memory_order_release);
    }
  }
  errno = saved_errno;
}

extern "C" void yukilinker_c_exception_prepare_fork(void) {
#if defined(__ANDROID__)
  const uint32_t eh_pid = eh_current_pid();
  for (;;) {
    uint64_t eh_state = g_eh_key_state.load(std::memory_order_acquire);
    if ((eh_state & 3ULL) != 1ULL) break;
    if (static_cast<uint32_t>(eh_state >> 2) != eh_pid) {
      (void)g_eh_key_state.compare_exchange_weak(eh_state, 0ULL, std::memory_order_acq_rel,
                                                 std::memory_order_acquire);
      continue;
    }
    (void)sched_yield();
  }
#endif
  const uint32_t pid = OverflowLock::current_pid();
  const pid_t self = current_tid();
  const uint32_t depth = g_fork_lock_depth.load(std::memory_order_acquire);
  if (depth != 0U && g_fork_owner_pid.load(std::memory_order_relaxed) == pid &&
      g_fork_owner_tid.load(std::memory_order_relaxed) == self) {
    g_fork_lock_depth.store(depth + 1U, std::memory_order_release);
    return;
  }
  const ScopedAsyncSignalMask mask{};
  g_overflow_lock.lock();
  g_fork_owner_pid.store(pid, std::memory_order_relaxed);
  g_fork_owner_tid.store(self, std::memory_order_relaxed);
  g_fork_lock_depth.store(1U, std::memory_order_release);
}

extern "C" void yukilinker_c_exception_after_fork_parent(void) {
  const uint32_t pid = OverflowLock::current_pid();
  const pid_t self = current_tid();
  const uint32_t depth = g_fork_lock_depth.load(std::memory_order_acquire);
  if (depth == 0U || g_fork_owner_pid.load(std::memory_order_relaxed) != pid ||
      g_fork_owner_tid.load(std::memory_order_relaxed) != self) {
    return;
  }
  if (depth > 1U) {
    g_fork_lock_depth.store(depth - 1U, std::memory_order_release);
    return;
  }
  const ScopedAsyncSignalMask mask{};
  g_fork_owner_tid.store(0, std::memory_order_relaxed);
  g_fork_owner_pid.store(0U, std::memory_order_relaxed);
  g_fork_lock_depth.store(0U, std::memory_order_release);
  g_overflow_lock.unlock();
}

extern "C" void yukilinker_c_exception_after_fork_child(pid_t parent_tid) {
  const uint32_t cur_pid = OverflowLock::current_pid();
  const pid_t child_tid = current_tid();
  g_fork_lock_depth.store(0U, std::memory_order_release);
  g_fork_owner_tid.store(0, std::memory_order_relaxed);
  g_fork_owner_pid.store(0U, std::memory_order_relaxed);
  g_overflow_lock.state.store(0U, std::memory_order_release);
#if defined(__ANDROID__)
  uint64_t eh_state = g_eh_key_state.load(std::memory_order_acquire);
  if ((eh_state & 3ULL) == 1ULL && static_cast<uint32_t>(eh_state >> 2) != cur_pid) {
    (void)g_eh_key_state.compare_exchange_strong(eh_state, 0ULL, std::memory_order_acq_rel);
  }
#endif
  if (parent_tid == 0 && g_last_adopted_child_pid.load(std::memory_order_acquire) == cur_pid) {
    return;
  }
  for (auto& slot : g_active_slots) {
    const uint64_t val = slot.load(std::memory_order_relaxed);
    const pid_t tid = slot_tid(val);
    const uint32_t depth = slot_depth(val);
    if (depth != 0 && (tid == child_tid || (parent_tid != 0 && tid == parent_tid))) {
      slot.store(pack_slot(child_tid, depth), std::memory_order_release);
    } else {
      slot.store(0, std::memory_order_release);
    }
  }
  uint32_t surviving_count = 0U;
  for (auto& entry : g_overflow_static) {
    if (entry.depth != 0 &&
        (entry.tid == child_tid || (parent_tid != 0 && entry.tid == parent_tid))) {
      entry.tid = child_tid;
      surviving_count += entry.depth;
    } else {
      entry.tid = 0;
      entry.depth = 0;
    }
  }
  for (size_t i = 0; i < g_overflow_heap_cap; ++i) {
    OverflowEntry& entry = g_overflow_heap[i];
    if (entry.depth != 0 &&
        (entry.tid == child_tid || (parent_tid != 0 && entry.tid == parent_tid))) {
      entry.tid = child_tid;
      surviving_count += entry.depth;
    } else {
      entry.tid = 0;
      entry.depth = 0;
    }
  }
  g_active_overflow.store(surviving_count, std::memory_order_release);
  if (parent_tid != 0) {
    g_last_adopted_child_pid.store(cur_pid, std::memory_order_release);
  }
}
#endif

#if defined(YUKILINKER_BOOTSTRAP_BRIDGE) && defined(YUKILINKER_BOOTSTRAP_LEGACY_BRIDGE)
// Deprecated compatibility bridge for external callers using the old bootstrap export.
extern "C" __attribute__((visibility("default"))) bool yuki_bootstrap_call_module_v1(
    const void* function, uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3,
    uintptr_t* result) noexcept {
  return invoke(function, a0, a1, a2, a3, result);
}
#endif
