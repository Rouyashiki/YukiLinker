// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <sys/mman.h>
#include <unistd.h>
#if defined(__arm__)
#include <unwind.h>
#endif

#include <atomic>
#include <cstdint>
#include <cstring>

#include "../../include/yukilinker.h"
#include "../bionic/bionic_internal.hpp"
#include "core_phdr.hpp"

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

extern "C" __attribute__((weak)) void yukilinker_c_exception_prepare_fork(void);
extern "C" __attribute__((weak)) void yukilinker_c_exception_after_fork_parent(void);

namespace {

struct Key {
  void (*destroy)(void*) = nullptr;
  uint64_t generation = 0;
  pthread_key_t value{};
  bool live = false;
};

Key keys[PTHREAD_KEYS_MAX];
yukilinker::bionic::detail::BionicPidSpinLock key_lock{};
uint64_t next_generation = 1;
static_assert(std::atomic<uint64_t>::is_always_lock_free);
static_assert(sizeof(pid_t) == sizeof(uint32_t));
constexpr uint64_t kForkOwner = uint64_t{1} << 63;
std::atomic<uint64_t> key_admission{0};

class KeyOperation {
 public:
  KeyOperation() noexcept {
    uint64_t state = key_admission.load(std::memory_order_acquire);
    for (;;) {
      if ((state & kForkOwner) != 0) {
        const auto parent = static_cast<pid_t>((state & ~kForkOwner) >> 32);
        const auto thread = static_cast<pid_t>(state & UINT32_MAX);
        const pid_t process = getpid();
        const pid_t current = gettid();
        // The fork caller becomes the child's main thread before child handlers.
        admitted_ = process == parent ? current == thread : current == process;
        return;
      }
      if (state == kForkOwner - 1) return;
      if (key_admission.compare_exchange_weak(state, state + 1, std::memory_order_acq_rel,
                                              std::memory_order_acquire)) {
        admitted_ = counted_ = true;
        return;
      }
    }
  }
  ~KeyOperation() {
    if (counted_) key_admission.fetch_sub(1, std::memory_order_release);
  }
  KeyOperation(const KeyOperation&) = delete;
  KeyOperation& operator=(const KeyOperation&) = delete;
  KeyOperation(KeyOperation&&) = delete;
  KeyOperation& operator=(KeyOperation&&) = delete;
  explicit operator bool() const noexcept { return admitted_; }

 private:
  bool admitted_ = false;
  bool counted_ = false;
};

extern "C" __attribute__((visibility("hidden"))) const ElfW(Ehdr) __ehdr_start;

bool own_headers(struct dl_phdr_info& info) noexcept {
  const auto& header = __ehdr_start;
  if (memcmp(header.e_ident, ELFMAG, SELFMAG) != 0 || header.e_phentsize != sizeof(ElfW(Phdr)) ||
      header.e_phnum == 0 || header.e_phoff > SIZE_MAX - header.e_phnum * sizeof(ElfW(Phdr)))
    return false;
  const uintptr_t base = reinterpret_cast<uintptr_t>(&header);
  if (header.e_phoff > UINTPTR_MAX - base) return false;
  const auto* headers = reinterpret_cast<const ElfW(Phdr)*>(base + header.e_phoff);
  for (size_t i = 0; i < header.e_phnum; ++i) {
    const auto& ph = headers[i];
    if (ph.p_type != PT_LOAD || ph.p_offset != 0 || (ph.p_flags & PF_R) == 0) continue;
    if (ph.p_vaddr > base || ph.p_filesz < header.e_phoff + header.e_phnum * sizeof(ElfW(Phdr)))
      return false;
    info.dlpi_addr = base - ph.p_vaddr;
    info.dlpi_name = "";
    info.dlpi_phdr = headers;
    info.dlpi_phnum = header.e_phnum;
    return true;
  }
  return false;
}

struct RuntimeRetirement {
  uintptr_t base = 0;
  size_t span = 0;
  const uintptr_t* finalizers = nullptr;
  size_t remaining = 0;
  yukilinker_c_core_unmap_fn unmap = nullptr;
  bool closed = false;
  bool busy = false;
  Key final_key{};
};

RuntimeRetirement retirement;

YUKILINKER_NO_CFI_ICALL void invoke_finalizer(uintptr_t function) noexcept {
  reinterpret_cast<void (*)()>(function)();
}

YUKILINKER_NO_CFI_ICALL void invoke_key_destructor(void (*destroy)(void*), void* value) noexcept {
  destroy(value);
}

bool own_range(const struct dl_phdr_info& info, uintptr_t address, size_t bytes,
               unsigned flags) noexcept {
  for (size_t i = 0; i < info.dlpi_phnum; ++i) {
    const auto& ph = info.dlpi_phdr[i];
    if (ph.p_type != PT_LOAD || (ph.p_flags & flags) != flags ||
        ph.p_vaddr > UINTPTR_MAX - info.dlpi_addr)
      continue;
    const uintptr_t begin = info.dlpi_addr + ph.p_vaddr;
    if (address >= begin && address - begin <= ph.p_memsz &&
        bytes <= ph.p_memsz - (address - begin))
      return true;
  }
  return false;
}

int runtime_thread_state(Key* remaining = nullptr) noexcept {
  const KeyOperation operation;
  if (!operation) return -EBUSY;
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
  if (remaining != nullptr) *remaining = {};
  size_t count = 0;
  bool has_value = false;
  for (const auto& entry : keys) {
    if (!entry.live) continue;
    ++count;
    has_value |= pthread_getspecific(entry.value) != nullptr;
    if (remaining != nullptr) *remaining = entry;
  }
  if (count > 1) return -EBUSY;
  return has_value ? 1 : 0;
}

extern "C" int __real_pthread_key_create(pthread_key_t*, void (*)(void*));
extern "C" int __real_pthread_key_delete(pthread_key_t);

int finish_closed_key() noexcept {
  const KeyOperation operation;
  if (!operation) return EBUSY;
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
  int error = 0;
  for (auto& entry : keys) {
    if (!entry.live) continue;
    if (!retirement.final_key.live || entry.value != retirement.final_key.value ||
        entry.generation != retirement.final_key.generation ||
        pthread_getspecific(entry.value) != nullptr) {
      error = EBUSY;
      break;
    }
    error = __real_pthread_key_delete(entry.value);
    if (error != 0) break;
    entry.live = false;
  }
  return error;
}

}  // namespace

extern "C" __attribute__((visibility("hidden"))) int __wrap_pthread_key_create(
    pthread_key_t* key, void (*destroy)(void*)) {
  const KeyOperation operation;
  if (!operation) return EAGAIN;
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
  Key* free_slot = nullptr;
  for (auto& entry : keys) {
    if (!entry.live) {
      free_slot = &entry;
      break;
    }
  }
  int result = EAGAIN;
  if (free_slot != nullptr && next_generation != 0) {
    result = __real_pthread_key_create(key, destroy);
    if (result == 0) *free_slot = {destroy, next_generation++, *key, true};
  }
  return result;
}

extern "C" __attribute__((visibility("hidden"))) int __wrap_pthread_key_delete(pthread_key_t key) {
  const KeyOperation operation;
  if (!operation) return EBUSY;
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
  const int result = __real_pthread_key_delete(key);
  if (result == 0) {
    for (auto& entry : keys) {
      if (entry.live && entry.value == key) {
        entry.live = false;
        break;
      }
    }
  }
  return result;
}

extern "C" bool yukilinker_c_core_private_tsd_used(void) {
  const KeyOperation operation;
  if (!operation) return true;
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
  bool live = false;
  for (const auto& entry : keys) live = live || entry.live;
  return live;
}

extern "C" bool yukilinker_c_core_prepare_fork(void) {
  const uint64_t owner = kForkOwner | (uint64_t{static_cast<uint32_t>(getpid())} << 32) |
                         static_cast<uint32_t>(gettid());
  uint64_t empty = 0;
  if (!key_admission.compare_exchange_strong(empty, owner, std::memory_order_acq_rel)) return false;
  if (yukilinker_c_exception_prepare_fork != nullptr) yukilinker_c_exception_prepare_fork();
  return true;
}

extern "C" void yukilinker_c_core_after_fork_parent(void) {
  if (yukilinker_c_exception_after_fork_parent != nullptr)
    yukilinker_c_exception_after_fork_parent();
  key_admission.store(0, std::memory_order_release);
}

extern "C" void yukilinker_c_core_after_fork_child(void) {
  key_lock.state.store(0U, std::memory_order_release);
  const uint64_t state = key_admission.exchange(0, std::memory_order_acq_rel);
  const bool coordinated = (state & kForkOwner) != 0;
  if (!coordinated) retirement.busy = false;
  const pid_t parent_tid = coordinated ? static_cast<pid_t>(state & UINT32_MAX) : 0;
  yukilinker_c_exception_after_fork_child(parent_tid);
}

extern "C" int yukilinker_c_core_drain_current_thread_tsd(void) {
  const KeyOperation operation;
  if (!operation) return EBUSY;
  for (int round = 0; round < PTHREAD_DESTRUCTOR_ITERATIONS; ++round) {
    uint64_t ceiling = 0;
    {
      yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
      ceiling = next_generation - 1;
    }
    for (const Key& slot : keys) {
      int result = 0;
      Key entry{};
      void* value = nullptr;
      {
        yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
        entry = slot;
        value =
            entry.live && entry.generation <= ceiling ? pthread_getspecific(entry.value) : nullptr;
        if (value != nullptr && entry.destroy == nullptr) return EBUSY;
        if (value != nullptr) result = pthread_setspecific(entry.value, nullptr);
      }
      if (result != 0) return result;
      if (value != nullptr) invoke_key_destructor(entry.destroy, value);
    }
  }
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
  int result = 0;
  for (const auto& entry : keys) {
    if (entry.live && pthread_getspecific(entry.value) != nullptr) result = EBUSY;
  }
  return result;
}

extern "C" bool yukilinker_c_core_prepare_runtime_retirement(uintptr_t base, size_t span) {
  const KeyOperation operation;
  if (!operation) return false;
  {
    yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
    if (retirement.base != 0) return retirement.base == base && retirement.span == span;
  }
  struct dl_phdr_info info{};
  const long page = sysconf(_SC_PAGESIZE);
  if (!own_headers(info) || info.dlpi_addr != base || page <= 0 || span == 0 ||
      base % static_cast<uintptr_t>(page) != 0 || span % static_cast<size_t>(page) != 0 ||
      span > UINTPTR_MAX - base)
    return false;
  const ElfW(Dyn)* dynamic = nullptr;
  size_t dynamic_count = 0;
  for (size_t i = 0; i < info.dlpi_phnum; ++i) {
    const auto& ph = info.dlpi_phdr[i];
    if (ph.p_type == PT_TLS && ph.p_memsz != 0) return false;
    if ((ph.p_type == PT_LOAD || ph.p_type == PT_DYNAMIC || ph.p_type == PT_PHDR) &&
        (ph.p_vaddr > span || ph.p_memsz > span - ph.p_vaddr))
      return false;
    if (ph.p_type == PT_DYNAMIC) {
      const uintptr_t dyn_addr = base + ph.p_vaddr;
      if (dynamic != nullptr || dyn_addr % alignof(ElfW(Dyn)) != 0 ||
          ph.p_memsz % sizeof(ElfW(Dyn)) != 0 || !own_range(info, dyn_addr, ph.p_memsz, PF_R))
        return false;
      dynamic = reinterpret_cast<const ElfW(Dyn)*>(dyn_addr);
      dynamic_count = ph.p_memsz / sizeof(ElfW(Dyn));
    }
  }
  uintptr_t array = 0;
  uintptr_t strings = 0;
  size_t array_bytes = 0;
  size_t string_bytes = 0;
  size_t needed_count = 0;
  size_t needed[3]{};
  bool have_array = false;
  bool have_size = false;
  bool have_strings = false;
  bool have_string_size = false;
  bool terminated = false;
  for (size_t i = 0; i < dynamic_count; ++i) {
    const auto& entry = dynamic[i];
    if (entry.d_tag == DT_NULL) {
      terminated = true;
      break;
    }
    switch (entry.d_tag) {
      case DT_FINI:
        if (entry.d_un.d_ptr != 0) return false;
        break;
      case DT_FINI_ARRAY:
        if (have_array || entry.d_un.d_ptr > UINTPTR_MAX - base) return false;
        have_array = true;
        array = base + entry.d_un.d_ptr;
        break;
      case DT_FINI_ARRAYSZ:
        if (have_size) return false;
        have_size = true;
        array_bytes = entry.d_un.d_val;
        break;
      case DT_STRTAB:
        if (have_strings || entry.d_un.d_ptr > UINTPTR_MAX - base) return false;
        have_strings = true;
        strings = base + entry.d_un.d_ptr;
        break;
      case DT_STRSZ:
        if (have_string_size) return false;
        have_string_size = true;
        string_bytes = entry.d_un.d_val;
        break;
      case DT_NEEDED:
        if (needed_count == 3) return false;
        needed[needed_count++] = entry.d_un.d_val;
        break;
      default:
        break;
    }
  }
  if (!terminated || !have_array || !have_size || array % alignof(uintptr_t) != 0 ||
      array_bytes < 2 * sizeof(uintptr_t) || array_bytes > 64 * sizeof(uintptr_t) ||
      array_bytes % sizeof(uintptr_t) != 0 || !own_range(info, array, array_bytes, PF_R) ||
      !have_strings || !have_string_size || !own_range(info, strings, string_bytes, PF_R))
    return false;
  for (size_t i = 0; i < needed_count; ++i) {
    if (needed[i] >= string_bytes) return false;
    const auto* name = reinterpret_cast<const char*>(strings + needed[i]);
    if (memchr(name, 0, string_bytes - needed[i]) == nullptr ||
        (strcmp(name, "libc.so") != 0 && strcmp(name, "libdl.so") != 0 &&
         strcmp(name, "libm.so") != 0))
      return false;
  }
  const auto* fini = reinterpret_cast<const uintptr_t*>(array);
  const size_t fini_count = array_bytes / sizeof(uintptr_t);
  for (size_t i = 0; i < fini_count; ++i) {
    const uintptr_t address = fini[i];
    if (!own_range(info, address & ~uintptr_t{1}, 1, PF_X)) return false;
  }
  // Anonymous callers have no Bionic local group for RTLD_DEFAULT lookup; use the imported munmap.
  yukilinker_c_core_unmap_fn unmap = munmap;
  Dl_info provider{};
  if (unmap == nullptr || dladdr(reinterpret_cast<void*>(unmap), &provider) == 0 ||
      provider.dli_fname == nullptr || own_range(info, reinterpret_cast<uintptr_t>(unmap), 1, PF_X))
    return false;
  const char* name = strrchr(provider.dli_fname, '/');
  name = name == nullptr ? provider.dli_fname : name + 1;
  if (strcmp(name, "libc.so") != 0) return false;
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
  if (retirement.base != 0) return retirement.base == base && retirement.span == span;
  retirement = {base, span, fini, fini_count, unmap, false, false};
  return true;
}

extern "C" bool yukilinker_c_core_runtime_profile_ready(uintptr_t base, size_t span) {
  const KeyOperation operation;
  if (!operation) return false;
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
  return retirement.base != 0 && retirement.base == base && retirement.span == span;
}

extern "C" yukilinker_c_core_unmap_fn yukilinker_c_core_retirement_unmap(void) {
  const KeyOperation operation;
  if (!operation) return nullptr;
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
  return retirement.unmap;
}

extern "C" bool yukilinker_c_core_runtime_closed(void) {
  const KeyOperation operation;
  if (!operation) return false;
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
  return retirement.closed;
}

extern "C" int yukilinker_c_core_finish_runtime_retirement(void) {
  const KeyOperation operation;
  if (!operation) return EBUSY;
  bool already_closed = false;
  {
    yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
    if (retirement.base == 0) return EINVAL;
    if (retirement.busy) return EBUSY;
    already_closed = retirement.closed;
    retirement.busy = true;
  }

  auto clear_busy = [&]() noexcept {
    yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
    retirement.busy = false;
  };

  if (already_closed) {
    const int status = finish_closed_key();
    clear_busy();
    return status != 0 ? status : (yukilinker_c_handoff_release_dependencies() ? 0 : EBUSY);
  }
  const int thread_state = runtime_thread_state();
  if (thread_state < 0) {
    clear_busy();
    return -thread_state;
  }
  if (thread_state != 0) {
    const auto* eh = __cxxabiv1::__cxa_get_globals_fast();
    if (eh != nullptr && (eh->uncaughtExceptions != 0U || eh->caughtExceptions != nullptr
#if defined(__arm__)
                          || eh->propagatingExceptions != nullptr
#endif
                          )) {
      clear_busy();
      return EBUSY;
    }
  }
  for (;;) {
    uintptr_t function = 0;
    {
      yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
      if (retirement.remaining > 1) {
        function = retirement.finalizers[--retirement.remaining];
      }
    }
    if (function == 0) break;
    invoke_finalizer(function);
  }
  const int drained = yukilinker_c_core_drain_current_thread_tsd();
  Key final_key{};
  const int remaining = runtime_thread_state(&final_key);
  if (drained != 0 || remaining != 0) {
    {
      yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
      retirement.final_key = final_key;
      retirement.busy = false;
    }
    if (drained != 0) return drained;
    return remaining < 0 ? -remaining : EBUSY;
  }
  uintptr_t last_finalizer = 0;
  {
    yukilinker::bionic::detail::ScopedBionicSpinLock guard(key_lock);
    retirement.final_key = final_key;
    retirement.closed = true;
    retirement.remaining = 0;
    last_finalizer = retirement.finalizers[0];
  }
  invoke_finalizer(last_finalizer);
  clear_busy();
  if (yukilinker_c_core_private_tsd_used()) return EBUSY;
  return yukilinker_c_handoff_release_dependencies() ? 0 : EBUSY;
}

extern "C" bool yukilinker_c_core_adopt_anonymous_image(uintptr_t base, size_t span, void* loader) {
  return yukilinker_c_core_prepare_runtime_retirement(base, span) &&
         yukilinker_c_handoff_adopt_anonymous_loader(base, span, loader);
}

extern "C" int __real_dl_iterate_phdr(int (*)(struct dl_phdr_info*, size_t, void*), void*);

extern "C" int yukilinker_c_core_system_iterate_phdr(int (*callback)(struct dl_phdr_info*, size_t,
                                                                     void*),
                                                     void* data) {
  return __real_dl_iterate_phdr(callback, data);
}

extern "C" int yukilinker_c_core_linker_iterate_phdr(int (*callback)(struct dl_phdr_info*, size_t,
                                                                     void*),
                                                     void* data) {
  struct dl_phdr_info info{};
  if (!own_headers(info)) return __real_dl_iterate_phdr(callback, data);
  return yukilinker::core::detail::iterate_with_core(info, __real_dl_iterate_phdr, callback, data);
}

extern "C" int yukilinker_c_core_system_unwind_iterate_phdr(int (*callback)(struct dl_phdr_info*,
                                                                            size_t, void*),
                                                            void* data) {
  if (yukilinker_c_exception_boundary_active())
    return yukilinker_c_core_linker_iterate_phdr(callback, data);
  return __real_dl_iterate_phdr(callback, data);
}

extern "C" __attribute__((visibility("hidden"))) int __wrap_dl_iterate_phdr(
    int (*callback)(struct dl_phdr_info*, size_t, void*), void* data) {
  struct Call {
#if defined(__clang__)
    __attribute__((no_sanitize("cfi-icall")))
#endif
    static int run(int (*fn)(struct dl_phdr_info*, size_t, void*), struct dl_phdr_info* info,
                   size_t size, void* opaque) noexcept {
      return fn(info, size, opaque);
    }
  };
  struct dl_phdr_info info{};
  return own_headers(info) ? Call::run(callback, &info, sizeof(info), data) : 0;
}

#if defined(__arm__)
extern "C" _Unwind_Ptr __real_dl_unwind_find_exidx(_Unwind_Ptr, int*);

// clang-format off
extern "C" __attribute__((visibility("hidden")))
_Unwind_Ptr __wrap_dl_unwind_find_exidx(_Unwind_Ptr pc, int* count) {
  // clang-format on
  if (count == nullptr) return 0;
  *count = 0;
  struct dl_phdr_info info{};
  if (!own_headers(info)) return 0;
  const uintptr_t addr = pc & ~uintptr_t{1};
  bool contains = false;
  const ElfW(Phdr)* exidx = nullptr;
  for (size_t i = 0; i < info.dlpi_phnum; ++i) {
    const auto& ph = info.dlpi_phdr[i];
    if (ph.p_vaddr > UINTPTR_MAX - info.dlpi_addr) return 0;
    const uintptr_t begin = info.dlpi_addr + ph.p_vaddr;
    if (ph.p_type == PT_LOAD && addr >= begin && addr - begin < ph.p_memsz) contains = true;
    if (ph.p_type == PT_ARM_EXIDX) exidx = &ph;
  }
  if (!contains || exidx == nullptr || exidx->p_memsz == 0 || exidx->p_memsz % 8 != 0 ||
      exidx->p_memsz / 8 > INT_MAX ||
      !own_range(info, info.dlpi_addr + exidx->p_vaddr, exidx->p_memsz, PF_R))
    return 0;
  *count = static_cast<int>(exidx->p_memsz / 8);
  return info.dlpi_addr + exidx->p_vaddr;
}

extern "C" uintptr_t yukilinker_c_core_system_unwind_find_exidx(uintptr_t pc, int* count) {
  if (count != nullptr && yukilinker_c_exception_boundary_active()) {
    int own_count = 0;
    if (const _Unwind_Ptr exidx =
            __wrap_dl_unwind_find_exidx(static_cast<_Unwind_Ptr>(pc), &own_count);
        exidx != 0 && own_count > 0) {
      *count = own_count;
      return static_cast<uintptr_t>(exidx);
    }
  }
  return static_cast<uintptr_t>(__real_dl_unwind_find_exidx(static_cast<_Unwind_Ptr>(pc), count));
}
#endif
