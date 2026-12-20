// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <pthread.h>
#include <signal.h>
#include <sys/auxv.h>

#include <algorithm>
#include <atomic>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "../../include/yukilinker.h"
#include "bionic_internal.hpp"
#include "linker_syms.hpp"
#include "proc_maps.hpp"
#include "soinfo_layout.hpp"

extern "C" __attribute__((weak)) int yukilinker_c_core_system_iterate_phdr(
    int (*callback)(struct dl_phdr_info*, size_t, void*), void* data);

namespace yukilinker::bionic::detail {
namespace {

using IterateFn = int (*)(int (*)(struct dl_phdr_info*, size_t, void*), void*);

[[nodiscard]] IterateFn default_system_iterate_phdr() noexcept {
  return yukilinker_c_core_system_iterate_phdr != nullptr ? yukilinker_c_core_system_iterate_phdr
                                                          : ::dl_iterate_phdr;
}

struct LogSlot {
  yukilinker_c_host_log fn = nullptr;
  void* user = nullptr;
};

struct ScopedSignalBlock {
  sigset_t saved{};
  ScopedSignalBlock() noexcept {
    sigset_t all{};
    sigfillset(&all);
    (void)pthread_sigmask(SIG_BLOCK, &all, &saved);
  }
  ~ScopedSignalBlock() { (void)pthread_sigmask(SIG_SETMASK, &saved, nullptr); }
  ScopedSignalBlock(const ScopedSignalBlock&) = delete;
  ScopedSignalBlock& operator=(const ScopedSignalBlock&) = delete;
};

std::atomic<IterateFn> g_system_iterate_phdr{nullptr};
BionicPidSpinLock g_log_lock{};
LogSlot g_log_slots[2]{};
std::atomic<uint32_t> g_log_active{0U};

YUKILINKER_NO_CFI_ICALL void call_host_log(yukilinker_c_host_log fn, void* user, uint32_t level,
                                           const char* buffer, size_t len) noexcept {
  fn(user, level, buffer, len);
}

void emit_log(uint32_t level, const char* format, va_list args) noexcept {
  LogSlot slot{};
  {
    ScopedSignalBlock sig_guard;
    ScopedBionicSpinLock guard(g_log_lock);
    slot = g_log_slots[g_log_active.load(std::memory_order_acquire)];
  }
  if (slot.fn == nullptr || format == nullptr) return;
  char buffer[512];
  const int written = vsnprintf(buffer, sizeof(buffer), format, args);
  if (written <= 0) return;
  const size_t len = static_cast<size_t>(written) < sizeof(buffer) ? static_cast<size_t>(written)
                                                                   : sizeof(buffer) - 1;
  call_host_log(slot.fn, slot.user, level, buffer, len);
}

using realpath_fn = const char* (*)(void*);
using guard_fn = void (*)(void*);
using protect_data_fn = void (*)(void*, int);

constexpr int kMaxWalk = 2000;

size_t g_base_off = 0;
size_t g_size_off = 0;
size_t g_next_off = 0;
size_t g_ctor_off = 0;
size_t g_link_map_off = 0;
void (*g_soinfo_unload)(void*) = nullptr;
uint64_t* g_load_counter = nullptr;
uint64_t* g_unload_counter = nullptr;
void* g_dl_mutex = nullptr;
realpath_fn g_realpath_u = nullptr;
realpath_fn g_soname_u = nullptr;
guard_fn g_pdg_ctor_u = nullptr;
guard_fn g_pdg_dtor_u = nullptr;
protect_data_fn g_pdg_protect_u = nullptr;
size_t* g_pdg_ref_count = nullptr;
void* g_somain = nullptr;
void* g_solinker = nullptr;
void* g_vdso = nullptr;
void* g_solist_head = nullptr;
void** g_solist_head_slot = nullptr;
void** g_sonext_slot = nullptr;
std::atomic<bool> g_counter_done{false};
std::atomic<bool> g_counter_ok{false};
std::atomic<bool> g_unload_done{false};
std::atomic<bool> g_unload_ok{false};
BionicPidSpinLock g_init_lock{};

YUKILINKER_NO_CFI_ICALL void call_pdg(guard_fn fn, void* obj) noexcept { fn(obj); }
YUKILINKER_NO_CFI_ICALL void call_pdg_protect(protect_data_fn fn, void* obj, int prot) noexcept {
  fn(obj, prot);
}
YUKILINKER_NO_CFI_ICALL const char* call_soinfo_str(realpath_fn fn, void* si) noexcept {
  return fn(si);
}
YUKILINKER_NO_CFI_ICALL void call_soinfo_unload(void (*fn)(void*), void* si) noexcept { fn(si); }

[[nodiscard]] bool have_pdg_guard(bool allow_vma_probe) noexcept {
  if (g_pdg_ctor_u != nullptr && g_pdg_dtor_u != nullptr) return true;
  if (g_pdg_protect_u == nullptr) return false;
  return g_pdg_ref_count != nullptr || allow_vma_probe;
}

class ScopedProtectedDataGuard {
 public:
  ScopedProtectedDataGuard() noexcept {
    if (g_pdg_ctor_u != nullptr && g_pdg_dtor_u != nullptr) {
      call_pdg(g_pdg_ctor_u, guard_obj_);
      use_ctor_dtor_ = true;
      ok_ = true;
      return;
    }
    if (g_pdg_protect_u == nullptr) return;
    if (g_pdg_ref_count != nullptr) {
      if ((*g_pdg_ref_count)++ == 0)
        call_pdg_protect(g_pdg_protect_u, guard_obj_, PROT_READ | PROT_WRITE);
      use_ref_count_ = true;
      ok_ = true;
      return;
    }
    void* probe = g_somain != nullptr ? g_somain : g_solist_head;
    if (probe == nullptr) return;
    ProcMaps maps;
    if (!scan_proc_maps(maps)) return;
    const uintptr_t probe_addr = reinterpret_cast<uintptr_t>(probe);
    if (mapped_range(maps, probe_addr, sizeof(void*), PROT_READ | PROT_WRITE)) {
      use_vma_fallback_ = true;
      entered_writable_ = true;
      ok_ = true;
      return;
    }
    if (!mapped_range(maps, probe_addr, sizeof(void*), PROT_READ)) return;
    use_vma_fallback_ = true;
    entered_writable_ = false;
    call_pdg_protect(g_pdg_protect_u, guard_obj_, PROT_READ | PROT_WRITE);
    ok_ = true;
  }

  ~ScopedProtectedDataGuard() {
    if (!ok_) return;
    if (use_ctor_dtor_) {
      call_pdg(g_pdg_dtor_u, guard_obj_);
    } else if (use_ref_count_) {
      if (*g_pdg_ref_count > 0) {
        --(*g_pdg_ref_count);
        if (*g_pdg_ref_count == 0) call_pdg_protect(g_pdg_protect_u, guard_obj_, PROT_READ);
      }
    } else if (use_vma_fallback_ && !entered_writable_) {
      call_pdg_protect(g_pdg_protect_u, guard_obj_, PROT_READ);
    }
  }

  void reacquire_after_linker_call() noexcept {
    if (ok_ && use_vma_fallback_ && g_pdg_protect_u != nullptr)
      call_pdg_protect(g_pdg_protect_u, guard_obj_, PROT_READ | PROT_WRITE);
  }

  [[nodiscard]] bool ok() const noexcept { return ok_; }

  ScopedProtectedDataGuard(const ScopedProtectedDataGuard&) = delete;
  ScopedProtectedDataGuard& operator=(const ScopedProtectedDataGuard&) = delete;

 private:
  alignas(16) char guard_obj_[16]{};
  bool ok_ = false;
  bool use_ctor_dtor_ = false;
  bool use_ref_count_ = false;
  bool use_vma_fallback_ = false;
  bool entered_writable_ = false;
};

inline const char* u_realpath(void* si) noexcept {
  if (si == nullptr) return nullptr;
  if (g_realpath_u != nullptr) return call_soinfo_str(g_realpath_u, si);
  return reinterpret_cast<const link_map*>(reinterpret_cast<uintptr_t>(si) + g_link_map_off)
      ->l_name;
}

inline void* u_next(void* si) noexcept {
  return *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(si) + g_next_off);
}
inline void u_set_next(void* si, void* next) noexcept {
  *reinterpret_cast<void**>(reinterpret_cast<uintptr_t>(si) + g_next_off) = next;
}
inline size_t u_size(void* si) noexcept {
  return *reinterpret_cast<size_t*>(reinterpret_cast<uintptr_t>(si) + g_size_off);
}
inline void u_set_size(void* si, size_t v) noexcept {
  *reinterpret_cast<size_t*>(reinterpret_cast<uintptr_t>(si) + g_size_off) = v;
}
inline bool u_ctor(void* si) noexcept {
  return *reinterpret_cast<const bool*>(reinterpret_cast<uintptr_t>(si) + g_ctor_off);
}
inline void u_set_ctor(void* si, bool v) noexcept {
  *reinterpret_cast<bool*>(reinterpret_cast<uintptr_t>(si) + g_ctor_off) = v;
}

[[nodiscard]] bool is_pinned_soinfo(void* cur) noexcept {
  return cur != nullptr &&
         (cur == g_solinker || cur == g_somain || (g_vdso != nullptr && cur == g_vdso) ||
          (g_solist_head_slot != nullptr && cur == *g_solist_head_slot));
}

void resolve_counter_syms(const LinkerSyms& syms) noexcept {
  if (g_counter_done.load(std::memory_order_relaxed)) return;
  auto* const load_counter =
      reinterpret_cast<uint64_t*>(syms.find("__dl__ZL21g_module_load_counter"));
  auto* const unload_counter =
      reinterpret_cast<uint64_t*>(syms.find("__dl__ZL23g_module_unload_counter"));
  uintptr_t dl_mutex = syms.find("__dl__ZL10g_dl_mutex");
  if (dl_mutex == 0) dl_mutex = syms.find("__dl_g_dl_mutex");
  auto* pdg_ctor = reinterpret_cast<guard_fn>(syms.find("__dl__ZN18ProtectedDataGuardC2Ev"));
  if (pdg_ctor == nullptr)
    pdg_ctor = reinterpret_cast<guard_fn>(syms.find("__dl__ZN18ProtectedDataGuardC1Ev"));
  auto* pdg_dtor = reinterpret_cast<guard_fn>(syms.find("__dl__ZN18ProtectedDataGuardD2Ev"));
  if (pdg_dtor == nullptr)
    pdg_dtor = reinterpret_cast<guard_fn>(syms.find("__dl__ZN18ProtectedDataGuardD1Ev"));
  auto* pdg_protect =
      reinterpret_cast<protect_data_fn>(syms.find("__dl__ZN18ProtectedDataGuard12protect_dataEi"));
  auto* pdg_ref_count =
      reinterpret_cast<size_t*>(syms.find("__dl__ZN18ProtectedDataGuard10ref_count_E"));
  g_load_counter = load_counter;
  g_unload_counter = unload_counter;
  g_dl_mutex = reinterpret_cast<void*>(dl_mutex);
  g_pdg_ctor_u = pdg_ctor;
  g_pdg_dtor_u = pdg_dtor;
  g_pdg_protect_u = pdg_protect;
  g_pdg_ref_count = pdg_ref_count;
  bool counters_writable = false;
  if (load_counter != nullptr && unload_counter != nullptr) {
    ProcMaps maps;
    if (scan_proc_maps(maps)) {
      counters_writable = mapped_range(maps, reinterpret_cast<uintptr_t>(load_counter),
                                       sizeof(*load_counter), PROT_READ | PROT_WRITE) &&
                          mapped_range(maps, reinterpret_cast<uintptr_t>(unload_counter),
                                       sizeof(*unload_counter), PROT_READ | PROT_WRITE);
    }
  }
  g_counter_ok.store(counters_writable, std::memory_order_release);
  g_counter_done.store(true, std::memory_order_release);
}

bool ensure_counter_syms_initialized() noexcept {
  if (g_counter_done.load(std::memory_order_acquire)) return true;
  ScopedBionicSpinLock lock(g_init_lock);
  if (g_counter_done.load(std::memory_order_relaxed)) return true;
  LinkerSyms syms;
  if (syms.init()) resolve_counter_syms(syms);
  return g_counter_done.load(std::memory_order_acquire);
}

void rollback_unload_counters_guarded(uint64_t subs_before) noexcept {
  if (!g_counter_ok.load(std::memory_order_acquire) || g_load_counter == nullptr ||
      g_unload_counter == nullptr)
    return;
  const uint64_t subs_now = *g_unload_counter;
  const uint64_t delta = subs_now >= subs_before ? subs_now - subs_before : 0;
  if (delta > 0 && delta <= 8 && *g_load_counter >= delta && *g_unload_counter >= delta) {
    *g_load_counter -= delta;
    *g_unload_counter -= delta;
  }
}

enum class ProbeStatus : uint8_t {
  Ok,
  ElfUnavailable,
  LayoutInvalid,
};

struct ProbeInfo {
  ProbeStatus status = ProbeStatus::Ok;
  LayoutProbeResult reason = LayoutProbeResult::Valid;
  size_t main_size = 0;
  size_t linker_size = 0;
};

bool u_probe_offsets(const LayoutMemory& memory, void* somain, void* solinker, void* vdso,
                     const char* linker_path, SoinfoOffsets& out, ProbeInfo& info) noexcept {
  info = {};
  if (somain == nullptr || solinker == nullptr || linker_path == nullptr) {
    info.status = ProbeStatus::ElfUnavailable;
    return false;
  }
  LayoutImage main_image;
  LayoutImage linker_image;
  const size_t page = page_size();
  if (getauxval(AT_PHENT) != sizeof(ElfW(Phdr)) ||
      !main_layout_image(memory, getauxval(AT_PHDR), getauxval(AT_PHNUM), page, main_image) ||
      !linker_layout_image(memory, getauxval(AT_BASE), page, linker_image)) {
    info.status = ProbeStatus::ElfUnavailable;
    return false;
  }
  const auto result = probe_soinfo_offsets(
      memory, reinterpret_cast<uintptr_t>(somain), reinterpret_cast<uintptr_t>(solinker),
      reinterpret_cast<uintptr_t>(vdso), main_image, linker_image, linker_path, out);
  if (result != LayoutProbeResult::Valid) {
    info.status = ProbeStatus::LayoutInvalid;
    info.reason = result;
    info.main_size = main_image.size;
    info.linker_size = linker_image.size;
    return false;
  }
  return true;
}

bool u_init() noexcept {
  if (g_unload_done.load(std::memory_order_acquire))
    return g_unload_ok.load(std::memory_order_acquire);
  bool ok = false;
  bool missing_syms = false;
  bool have_head = false;
  bool have_somain = false;
  bool have_unload = false;
  bool have_rp = false;
  bool have_guard = false;
  bool have_dl_mutex = false;
  ProbeInfo probe_info{};
  size_t log_size_off = 0;
  size_t log_next_off = 0;
  size_t log_ctor_off = 0;
  void* log_unload_fn = nullptr;
  {
    ScopedBionicSpinLock lock(g_init_lock);
    if (g_unload_done.load(std::memory_order_relaxed))
      return g_unload_ok.load(std::memory_order_acquire);

    LinkerSyms syms;
    if (!syms.init()) return false;
    resolve_counter_syms(syms);

    const uintptr_t solinker_var = syms.find("__dl__ZL8solinker");
    uintptr_t solist_var = syms.find("__dl__ZL6solist");
    if (solist_var == 0) solist_var = syms.find("__dl__ZL11solist_head");
    uintptr_t sonext_var = syms.find("__dl__ZL6sonext");
    if (sonext_var == 0) sonext_var = syms.find("__dl__ZL11solist_tail");
    const uintptr_t probe_var = solinker_var != 0 ? solinker_var : solist_var;
    const uintptr_t head_var = solist_var != 0 ? solist_var : solinker_var;
    const uintptr_t somain_var = syms.find("__dl__ZL6somain");
    const uintptr_t vdso_var = syms.find("__dl__ZL4vdso");
    g_soinfo_unload =
        reinterpret_cast<void (*)(void*)>(syms.find("__dl__ZL13soinfo_unloadP6soinfo"));
    g_realpath_u = reinterpret_cast<realpath_fn>(syms.find("__dl__ZNK6soinfo12get_realpathEv"));
    g_soname_u = reinterpret_cast<realpath_fn>(syms.find("__dl__ZNK6soinfo10get_sonameEv"));

    have_head = head_var != 0;
    have_somain = somain_var != 0;
    have_unload = g_soinfo_unload != nullptr;
    have_rp = g_realpath_u != nullptr;
    have_guard = have_pdg_guard(/*allow_vma_probe=*/true);
    have_dl_mutex = g_dl_mutex != nullptr;
    if (probe_var == 0 || !have_head || !have_somain || !have_unload || !have_guard ||
        !have_dl_mutex) {
      missing_syms = true;
      g_unload_done.store(true, std::memory_order_release);
    } else {
      ProcMaps maps;
      if (!scan_proc_maps(maps)) return false;
      const LayoutMemory memory{maps};
      void* probe_head = nullptr;
      void* somain = nullptr;
      void* vdso = nullptr;
      if (!memory.read(probe_var, probe_head) || !memory.read(head_var, g_solist_head) ||
          !memory.read(somain_var, somain) || (vdso_var != 0 && !memory.read(vdso_var, vdso)) ||
          probe_head == nullptr || g_solist_head == nullptr || somain == nullptr) {
        g_unload_done.store(true, std::memory_order_release);
      } else {
        g_somain = somain;
        g_solinker = probe_head;
        g_vdso = vdso;
        g_solist_head_slot = reinterpret_cast<void**>(head_var);
        void* sonext = nullptr;
        if (sonext_var != 0 && memory.read(sonext_var, sonext) && sonext != nullptr)
          g_sonext_slot = reinterpret_cast<void**>(sonext_var);
        else
          g_sonext_slot = nullptr;
        SoinfoOffsets offsets{};
        bool probed =
            u_probe_offsets(memory, somain, probe_head, vdso, syms.path(), offsets, probe_info);
        if (!probed && solinker_var == 0 && probe_head == somain) {
          // Android 18 may expose somain as solist head with solinker stripped; walk somain
          // pointer slots to locate the unique linker soinfo candidate.
          void* resolved_linker = nullptr;
          SoinfoOffsets found_offsets{};
          size_t valid_candidates = 0;
          constexpr size_t kScanBytes = 1024;
          for (size_t off = 0; off + sizeof(void*) <= kScanBytes; off += sizeof(void*)) {
            uintptr_t cand = 0;
            if (!memory.field(reinterpret_cast<uintptr_t>(somain), off, cand) || cand == 0 ||
                cand == reinterpret_cast<uintptr_t>(somain) ||
                (vdso != nullptr && cand == reinterpret_cast<uintptr_t>(vdso)) ||
                cand % alignof(void*) != 0 || !memory.covers(cand, sizeof(void*)))
              continue;
            if (cand == reinterpret_cast<uintptr_t>(resolved_linker)) continue;
            SoinfoOffsets trial{};
            ProbeInfo trial_info{};
            if (u_probe_offsets(memory, somain, reinterpret_cast<void*>(cand), vdso, syms.path(),
                                trial, trial_info) &&
                trial.next == off) {
              resolved_linker = reinterpret_cast<void*>(cand);
              found_offsets = trial;
              ++valid_candidates;
            }
          }
          if (valid_candidates == 1) {
            probe_head = resolved_linker;
            g_solinker = resolved_linker;
            offsets = found_offsets;
            probe_info = {};
            probed = true;
          }
        }
        if (!probed) {
          g_unload_done.store(true, std::memory_order_release);
        } else {
          g_base_off = offsets.base;
          g_size_off = offsets.size;
          g_next_off = offsets.next;
          g_ctor_off = offsets.ctor;
          g_link_map_off = offsets.link_map;
          log_size_off = g_size_off;
          log_next_off = g_next_off;
          log_ctor_off = g_ctor_off;
          log_unload_fn = reinterpret_cast<void*>(g_soinfo_unload);
          g_unload_ok.store(true, std::memory_order_release);
          g_unload_done.store(true, std::memory_order_release);
          ok = true;
        }
      }
    }
  }
  if (missing_syms) {
    log_error("solist-unload: missing syms (head=%d somain=%d unload=%d rp=%d guard=%d mutex=%d)",
              have_head, have_somain, have_unload, have_rp, have_guard, have_dl_mutex);
  } else if (probe_info.status == ProbeStatus::ElfUnavailable) {
    log_error("solist-unload: cannot validate runtime ELF ranges");
  } else if (probe_info.status == ProbeStatus::LayoutInvalid) {
    log_error("solist-unload: layout validation failed reason=%u main_size=%zu linker_size=%zu",
              static_cast<unsigned>(probe_info.reason), probe_info.main_size,
              probe_info.linker_size);
  } else if (ok) {
    log_info("solist-unload: ready [size=%zu next=%zu ctor=%zu] unload=%p", log_size_off,
             log_next_off, log_ctor_off, log_unload_fn);
  }
  return ok;
}

bool u_contains(void* needle) noexcept {
  void* cur = g_solist_head_slot != nullptr ? *g_solist_head_slot : g_solist_head;
  for (int i = 0; i < kMaxWalk && cur != nullptr; ++i) {
    if (cur == needle) return true;
    cur = u_next(cur);
  }
  return false;
}

struct AnchorQuery {
  uintptr_t anchor = 0;
  size_t page = 0;
  bool found = false;
  uintptr_t min_addr = UINTPTR_MAX;
  uintptr_t max_addr = 0;
};

int query_anchor_callback(struct dl_phdr_info* info, size_t, void* data) noexcept {
  auto* query = static_cast<AnchorQuery*>(data);
  if (info == nullptr || info->dlpi_phdr == nullptr || info->dlpi_phnum == 0) return 0;
  bool match = false;
  uintptr_t low = UINTPTR_MAX;
  uintptr_t high = 0;
  const uintptr_t pg = query->page;
  for (size_t i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) & ph = info->dlpi_phdr[i];
    if (ph.p_type != PT_LOAD || ph.p_memsz == 0 || ph.p_vaddr > UINTPTR_MAX - info->dlpi_addr)
      continue;
    const uintptr_t seg_start = static_cast<uintptr_t>(info->dlpi_addr + ph.p_vaddr);
    if (ph.p_memsz > UINTPTR_MAX - seg_start) continue;
    const uintptr_t seg_end = seg_start + ph.p_memsz;
    if (query->anchor >= seg_start && query->anchor < seg_end) match = true;
    const uintptr_t aligned_start = seg_start & ~(pg - 1U);
    if (seg_end > UINTPTR_MAX - (pg - 1U)) continue;
    const uintptr_t aligned_end = (seg_end + pg - 1U) & ~(pg - 1U);
    low = std::min(aligned_start, low);
    high = std::max(aligned_end, high);
  }
  if (!match) return 0;
  query->found = true;
  query->min_addr = low;
  query->max_addr = high;
  return 1;
}

}  // namespace

bool lock_bionic_dl_mutex(bool init_if_needed, bool& locked) noexcept {
  locked = false;
  bool counter_ready = g_counter_done.load(std::memory_order_acquire);
  if (!counter_ready && init_if_needed) counter_ready = ensure_counter_syms_initialized();
  if (!counter_ready) return true;
  auto* dl_mutex = static_cast<pthread_mutex_t*>(g_dl_mutex);
  if (dl_mutex == nullptr) return true;
  if (pthread_mutex_lock(dl_mutex) != 0) return false;
  locked = true;
  return true;
}

void unlock_bionic_dl_mutex() noexcept {
  auto* dl_mutex = static_cast<pthread_mutex_t*>(g_dl_mutex);
  if (dl_mutex != nullptr) (void)pthread_mutex_unlock(dl_mutex);
}

YUKILINKER_NO_CFI_ICALL int system_iterate_phdr(int (*callback)(struct dl_phdr_info*, size_t,
                                                                void*),
                                                void* data) noexcept {
  IterateFn iterate = g_system_iterate_phdr.load(std::memory_order_acquire);
  if (iterate == nullptr) iterate = default_system_iterate_phdr();
  return iterate != nullptr ? iterate(callback, data) : 0;
}

void log_info(const char* format, ...) noexcept {
  va_list args;
  va_start(args, format);
  emit_log(4U, format, args);
  va_end(args);
}

void log_error(const char* format, ...) noexcept {
  va_list args;
  va_start(args, format);
  emit_log(6U, format, args);
  va_end(args);
}

}  // namespace yukilinker::bionic::detail

extern "C" bool yukilinker_c_bionic_configure(const yukilinker_c_bionic_config* config) {
  using namespace yukilinker::bionic::detail;
  if (config == nullptr || config->size < sizeof(yukilinker_c_bionic_config) ||
      config->version != YUKILINKER_C_BIONIC_CONFIG_VERSION)
    return false;
  g_system_iterate_phdr.store(config->system_iterate_phdr != nullptr
                                  ? config->system_iterate_phdr
                                  : default_system_iterate_phdr(),
                              std::memory_order_release);
  ScopedSignalBlock sig_guard;
  ScopedBionicSpinLock guard(g_log_lock);
  const uint32_t next = g_log_active.load(std::memory_order_relaxed) ^ 1U;
  g_log_slots[next] = {config->log, config->user};
  g_log_active.store(next, std::memory_order_release);
  return true;
}

extern "C" bool yukilinker_c_bionic_probe_soinfo_layout(yukilinker_c_bionic_soinfo_layout* out) {
  using namespace yukilinker::bionic::detail;
  if (out == nullptr) return false;
  *out = {};
  if (!u_init()) return false;
  out->base_offset = g_base_off;
  out->size_offset = g_size_off;
  out->next_offset = g_next_off;
  out->ctor_offset = g_ctor_off;
  out->valid = true;
  return true;
}

extern "C" bool yukilinker_c_bionic_prepare_linker(void) {
  using namespace yukilinker::bionic::detail;
  if (u_init()) return true;
  return g_counter_done.load(std::memory_order_acquire) &&
         g_counter_ok.load(std::memory_order_acquire);
}

extern "C" int yukilinker_c_bionic_hide_from_solist(const char* path_substr) {
  using namespace yukilinker::bionic::detail;
  if (path_substr == nullptr || path_substr[0] == '\0' || !u_init() ||
      g_solist_head_slot == nullptr) {
    log_error("solist: linker state unavailable; skip hiding");
    return 0;
  }
  ScopedDlMutex dl_lock(false);
  if (!dl_lock.ok) return 0;
  void* head = *g_solist_head_slot;
  if (head == nullptr) return 0;

  const char* head_path = u_realpath(head);
  const bool valid_head = head == g_solinker || head == g_somain ||
                          (g_vdso != nullptr && head == g_vdso) ||
                          (head_path != nullptr && strstr(head_path, "linker") != nullptr);
  if (!valid_head) {
    log_error("solist: head realpath '%s' unexpected; skip hiding",
              head_path != nullptr ? head_path : "(null)");
    return 0;
  }

  int hidden = 0;
  {
    ScopedProtectedDataGuard pdg_guard;
    if (!pdg_guard.ok()) {
      log_error("solist: protected data guard unavailable; skip hiding");
      return 0;
    }

    void* prev = nullptr;
    void* cur = head;
    for (int i = 0; i < kMaxWalk && cur != nullptr; ++i) {
      void* next = u_next(cur);
      const char* p = u_realpath(cur);
      if (p != nullptr && strstr(p, path_substr) != nullptr) {
        if (prev == nullptr || is_pinned_soinfo(cur)) {
          log_error("solist: refusing to unlink pinned entry '%s'", p);
          prev = cur;
        } else if (next == nullptr && (g_sonext_slot == nullptr || *g_sonext_slot != cur)) {
          log_error("solist: sonext mismatch; refusing to unlink tail '%s'", p);
          prev = cur;
        } else {
          log_info("solist: unlinking %s", p);
          u_set_next(prev, next);
          if (g_sonext_slot != nullptr && *g_sonext_slot == cur) *g_sonext_slot = prev;
          ++hidden;
        }
      } else {
        prev = cur;
      }
      cur = next;
    }
  }
  log_info("solist: hid %d entry(ies) matching '%s'", hidden, path_substr);
  return hidden;
}

extern "C" int yukilinker_c_bionic_drop_module_from_solist(const char* path_substr, bool dry_run,
                                                           bool keep_mapped) {
  using namespace yukilinker::bionic::detail;
  if (path_substr == nullptr || path_substr[0] == '\0' || !u_init()) return 0;
  ScopedDlMutex dl_lock(false);
  if (!dl_lock.ok) return 0;

  int n = 0;
  struct UnloadedRange {
    uintptr_t base = 0;
    size_t size = 0;
  };
  constexpr size_t kMaxReclaim = 32;
  UnloadedRange reclaimed[kMaxReclaim]{};
  size_t reclaim_count = 0;
  {
    ScopedProtectedDataGuard pdg_guard;
    if (!pdg_guard.ok()) {
      log_error("solist-unload: protected data guard unavailable; skip drop");
      return 0;
    }
    void* prev = nullptr;
    void* cur = g_solist_head_slot != nullptr ? *g_solist_head_slot : g_solist_head;
    for (int i = 0; i < kMaxWalk && cur != nullptr; ++i) {
      bool unloaded = false;
      const char* p = u_realpath(cur);
      const char* sn = g_soname_u != nullptr ? call_soinfo_str(g_soname_u, cur) : nullptr;
      const bool match = (p != nullptr && strstr(p, path_substr) != nullptr) ||
                         (sn != nullptr && strstr(sn, path_substr) != nullptr);
      if (!keep_mapped && !dry_run && p != nullptr && strncmp(p, "/system", 7) != 0 &&
          strncmp(p, "/apex", 5) != 0 && strncmp(p, "/vendor", 7) != 0 &&
          strncmp(p, "/product", 8) != 0 && strncmp(p, "/system_ext", 11) != 0)
        log_info("solist-scan: realpath=%s soname=%s size=%zu", p, sn != nullptr ? sn : "(null)",
                 u_size(cur));
      if (match && u_size(cur) > 0) {
        if (is_pinned_soinfo(cur)) {
          log_error("solist-unload: refusing to drop pinned entry '%s'",
                    p != nullptr ? p : "(null)");
        } else {
          const uintptr_t base =
              g_size_off >= sizeof(void*)
                  ? *reinterpret_cast<uintptr_t*>(reinterpret_cast<uintptr_t>(cur) + g_base_off)
                  : 0;
          const size_t size = u_size(cur);
          if (dry_run) {
            log_info("solist-unload[dry]: would drop realpath=%s soname=%s (size=%zu)",
                     p != nullptr ? p : "(null)", sn != nullptr ? sn : "(null)", size);
            ++n;
          } else {
            log_info("solist-unload: dropping realpath=%s soname=%s (munmap=%d)",
                     p != nullptr ? p : "(null)", sn != nullptr ? sn : "(null)", !keep_mapped);
            const bool saved_ctor = u_ctor(cur);
            const uint64_t subs_before =
                (g_counter_ok.load(std::memory_order_acquire) && g_unload_counter != nullptr)
                    ? *g_unload_counter
                    : 0;
            if (keep_mapped) u_set_size(cur, 0);
            u_set_ctor(cur, false);
            call_soinfo_unload(g_soinfo_unload, cur);
            pdg_guard.reacquire_after_linker_call();
            if (!u_contains(cur)) {
              unloaded = true;
              rollback_unload_counters_guarded(subs_before);
              if (!keep_mapped && base != 0 && size > 0 && reclaim_count < kMaxReclaim)
                reclaimed[reclaim_count++] = {base, size};
              ++n;
            } else {
              if (keep_mapped) u_set_size(cur, size);
              u_set_ctor(cur, saved_ctor);
            }
          }
        }
      }
      if (!unloaded) {
        prev = cur;
        cur = u_next(cur);
      } else if (prev != nullptr && u_contains(prev)) {
        cur = u_next(prev);
      } else {
        prev = nullptr;
        cur = g_solist_head_slot != nullptr ? *g_solist_head_slot : g_solist_head;
      }
    }
  }
  for (size_t idx = 0; idx < reclaim_count; ++idx)
    reclaim_cfi_shadow_impl(reclaimed[idx].base, reclaimed[idx].size);
  log_info("solist-unload: %s %d module seg(s) matching '%s'", dry_run ? "[dry] found" : "dropped",
           n, path_substr);
  return n;
}

extern "C" int yukilinker_c_bionic_drop_lib_containing(uintptr_t addr, bool keep_mapped) {
  using namespace yukilinker::bionic::detail;
  if (!u_init() || addr == 0 || g_size_off < sizeof(void*)) return 0;
  ScopedDlMutex dl_lock(false);
  if (!dl_lock.ok) return 0;
  const size_t base_off = g_base_off;

  int n = 0;
  uintptr_t unloaded_base = 0;
  size_t unloaded_size = 0;
  {
    ScopedProtectedDataGuard pdg_guard;
    if (!pdg_guard.ok()) {
      log_error("solist-unload: protected data guard unavailable; skip drop_lib_containing");
      return 0;
    }
    void* cur = g_solist_head_slot != nullptr ? *g_solist_head_slot : g_solist_head;
    for (int i = 0; i < kMaxWalk && cur != nullptr; ++i) {
      void* next = u_next(cur);
      const uintptr_t base =
          *reinterpret_cast<uintptr_t*>(reinterpret_cast<uintptr_t>(cur) + base_off);
      const size_t size = u_size(cur);
      if (size > 0 && base != 0 && addr >= base && addr - base < size) {
        if (is_pinned_soinfo(cur)) {
          const char* p = u_realpath(cur);
          log_error("solist-unload: refusing to drop pinned entry '%s'",
                    p != nullptr ? p : "(null)");
          break;
        }
        const char* p = u_realpath(cur);
        log_info("solist-unload: dropping loader realpath=%s base=%p size=%zu munmap=%d",
                 p != nullptr ? p : "(null)", reinterpret_cast<void*>(base), size, !keep_mapped);
        const bool saved_ctor = u_ctor(cur);
        const uint64_t subs_before =
            (g_counter_ok.load(std::memory_order_acquire) && g_unload_counter != nullptr)
                ? *g_unload_counter
                : 0;
        if (keep_mapped) u_set_size(cur, 0);
        u_set_ctor(cur, false);
        call_soinfo_unload(g_soinfo_unload, cur);
        pdg_guard.reacquire_after_linker_call();
        if (!u_contains(cur)) {
          rollback_unload_counters_guarded(subs_before);
          if (!keep_mapped) {
            unloaded_base = base;
            unloaded_size = size;
          }
          ++n;
        } else {
          if (keep_mapped) u_set_size(cur, size);
          u_set_ctor(cur, saved_ctor);
        }
        break;
      }
      cur = next;
    }
  }
  if (unloaded_base != 0 && unloaded_size > 0)
    reclaim_cfi_shadow_impl(unloaded_base, unloaded_size);
  log_info("solist-unload: drop_lib_containing(%p) -> %d", reinterpret_cast<void*>(addr), n);
  return n;
}

extern "C" int yukilinker_c_bionic_release_lib_containing(uintptr_t addr) {
  using namespace yukilinker::bionic::detail;
  if (!u_init() || addr == 0 || g_size_off < sizeof(void*)) return 0;
  ScopedDlMutex dl_lock(false);
  if (!dl_lock.ok) return 0;
  const size_t base_off = g_base_off;
  bool released = false;
  {
    ScopedProtectedDataGuard pdg_guard;
    if (!pdg_guard.ok()) {
      log_error("solist-unload: protected data guard unavailable; skip release_lib_containing");
      return 0;
    }
    void* cur = g_solist_head_slot != nullptr ? *g_solist_head_slot : g_solist_head;
    for (int i = 0; i < kMaxWalk && cur != nullptr; ++i) {
      const uintptr_t base =
          *reinterpret_cast<uintptr_t*>(reinterpret_cast<uintptr_t>(cur) + base_off);
      const size_t size = u_size(cur);
      if (size > 0 && base != 0 && addr >= base && addr - base < size) {
        if (is_pinned_soinfo(cur)) {
          const char* p = u_realpath(cur);
          log_error("solist-unload: refusing to release pinned entry '%s'",
                    p != nullptr ? p : "(null)");
          break;
        }
        const bool constructors_called = u_ctor(cur);
        const uint64_t subs_before =
            (g_counter_ok.load(std::memory_order_acquire) && g_unload_counter != nullptr)
                ? *g_unload_counter
                : 0;
        u_set_size(cur, 0);
        u_set_ctor(cur, false);
        call_soinfo_unload(g_soinfo_unload, cur);
        pdg_guard.reacquire_after_linker_call();
        released = !u_contains(cur);
        if (released) {
          rollback_unload_counters_guarded(subs_before);
        } else {
          u_set_size(cur, size);
          u_set_ctor(cur, constructors_called);
        }
        break;
      }
      cur = u_next(cur);
    }
  }
  log_info("solist-unload: release retained library released=%d", released ? 1 : 0);
  return released ? 1 : 0;
}

extern "C" bool yukilinker_c_bionic_close_and_clean(void* handle, uintptr_t anchor, bool quiet) {
  using namespace yukilinker::bionic::detail;
  if (handle == nullptr) return false;
  if (anchor == 0) return dlclose(handle) == 0;
  anchor = code_address(anchor);
  const bool counter_ready = ensure_counter_syms_initialized();

  ScopedDlMutex dl_lock(false);
  if (!dl_lock.locked) return dlclose(handle) == 0;

  AnchorQuery before{};
  before.anchor = anchor;
  before.page = page_size();
  if (before.page == 0 || (before.page & (before.page - 1)) != 0) before.page = 4096;
  (void)system_iterate_phdr(query_anchor_callback, &before);
  const bool track_counters = counter_ready && g_counter_ok.load(std::memory_order_acquire) &&
                              g_load_counter != nullptr && g_unload_counter != nullptr;
  const uint64_t subs_before = track_counters ? *g_unload_counter : 0;

  const int rc = dlclose(handle);
  if (rc != 0) return false;

  if (before.found) {
    AnchorQuery after{};
    after.anchor = anchor;
    after.page = before.page;
    (void)system_iterate_phdr(query_anchor_callback, &after);
    if (!after.found) {
      if (track_counters) {
        const uint64_t subs_now = *g_unload_counter;
        const uint64_t delta = subs_now >= subs_before ? subs_now - subs_before : 0;
        if (delta > 0 && delta <= 8 && *g_load_counter >= delta && *g_unload_counter >= delta) {
          *g_load_counter -= delta;
          *g_unload_counter -= delta;
        }
      }
      if (before.max_addr > before.min_addr)
        reclaim_cfi_shadow_impl(before.min_addr, before.max_addr - before.min_addr);
      if (!quiet)
        log_info("solist-clean: unloaded library base=%p size=%zu",
                 reinterpret_cast<void*>(before.min_addr),
                 before.max_addr > before.min_addr
                     ? static_cast<size_t>(before.max_addr - before.min_addr)
                     : 0U);
    }
  }

  return true;
}
