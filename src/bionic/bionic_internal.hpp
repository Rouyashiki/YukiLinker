// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#pragma once

#include <link.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>

#include <atomic>
#include <cstddef>
#include <cstdint>

#include "../../include/yukilinker.h"
#include "proc_maps.hpp"

#if defined(__clang__)
#define YUKILINKER_NO_CFI_ICALL __attribute__((no_sanitize("cfi-icall")))
#else
#define YUKILINKER_NO_CFI_ICALL
#endif

namespace yukilinker::bionic::detail {

struct BionicPidSpinLock {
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

struct ScopedBionicSpinLock {
  explicit ScopedBionicSpinLock(BionicPidSpinLock& lk) noexcept : lock_(lk) { lock_.lock(); }
  ~ScopedBionicSpinLock() { lock_.unlock(); }
  ScopedBionicSpinLock(const ScopedBionicSpinLock&) = delete;
  ScopedBionicSpinLock& operator=(const ScopedBionicSpinLock&) = delete;

 private:
  BionicPidSpinLock& lock_;
};

[[nodiscard]] bool lock_bionic_dl_mutex(bool init_if_needed, bool& locked) noexcept;
void unlock_bionic_dl_mutex() noexcept;

struct ScopedDlMutex {
  bool locked = false;
  bool ok = false;
  explicit ScopedDlMutex(bool init_if_needed) noexcept {
    ok = lock_bionic_dl_mutex(init_if_needed, locked);
  }
  ~ScopedDlMutex() {
    if (locked) unlock_bionic_dl_mutex();
  }
  ScopedDlMutex(const ScopedDlMutex&) = delete;
  ScopedDlMutex& operator=(const ScopedDlMutex&) = delete;
};

[[nodiscard]] inline size_t page_size() noexcept {
  const long sz = sysconf(_SC_PAGESIZE);
  return sz > 0 ? static_cast<size_t>(sz) : 4096U;
}

[[nodiscard]] inline uintptr_t page_down(uintptr_t addr, size_t pg) noexcept {
  return addr & ~(static_cast<uintptr_t>(pg) - 1U);
}

[[nodiscard]] inline uintptr_t page_up(uintptr_t addr, size_t pg) noexcept {
  return (addr + pg - 1U) & ~(static_cast<uintptr_t>(pg) - 1U);
}

[[nodiscard]] inline uintptr_t code_address(uintptr_t address) noexcept {
#if defined(__arm__)
  return address & ~uintptr_t{1};
#else
  return address;
#endif
}

[[nodiscard]] inline size_t instruction_size(uintptr_t address) noexcept {
#if defined(__arm__)
  return (address & 1U) != 0 ? 2U : 4U;
#elif defined(__i386__) || defined(__x86_64__)
  (void)address;
  return 1U;
#elif defined(__riscv) && (defined(__riscv_compressed) || defined(__riscv_zca))
  (void)address;
  return 2U;
#else
  (void)address;
  return 4U;
#endif
}

[[nodiscard]] int system_iterate_phdr(int (*callback)(struct dl_phdr_info*, size_t, void*),
                                      void* data) noexcept;

void log_info(const char* format, ...) noexcept __attribute__((format(printf, 1, 2)));
void log_error(const char* format, ...) noexcept __attribute__((format(printf, 1, 2)));

[[nodiscard]] bool resolve_loader(const ProcMaps& maps, yukilinker_c_bionic_loader_api& api,
                                  yukilinker_c_bionic_failure& failure) noexcept;

void reclaim_cfi_shadow_impl(uintptr_t range_start, size_t range_size) noexcept;

}  // namespace yukilinker::bionic::detail
