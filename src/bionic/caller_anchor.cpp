// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/stat.h>
#if defined(__ANDROID__)
#include <sys/system_properties.h>
#endif
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <limits>

#include "../../include/yukilinker.h"
#include "../internal/elf_arch.hpp"
#include "bionic_internal.hpp"
#include "linker_syms.hpp"
#include "proc_maps.hpp"

namespace yukilinker::bionic::detail {
namespace {

bool fail(yukilinker_c_bionic_failure& failure, uint32_t error, int system_error = 0) noexcept {
  failure.error = error;
  failure.system_error = system_error;
  return false;
}

yukilinker_c_bionic_identity identity_of(const struct stat& st) noexcept {
  return {static_cast<uint64_t>(st.st_dev), static_cast<uint64_t>(st.st_ino)};
}

struct CallerScan {
  const ProcMaps& maps;
  const yukilinker_c_bionic_object& expected;
  uint64_t file_size = 0;
  uintptr_t page = 0;
  uintptr_t reference = 0;
  yukilinker_c_bionic_caller_context& context;
  yukilinker_c_bionic_failure& failure;
  size_t candidates = 0;
  bool valid = true;
};

int collect_libc(struct dl_phdr_info* info, size_t info_size, void* opaque) noexcept {
  auto& scan = *static_cast<CallerScan*>(opaque);
  if (info_size < offsetof(struct dl_phdr_info, dlpi_phnum) + sizeof(info->dlpi_phnum)) {
    scan.valid = fail(scan.failure, YUKILINKER_C_BIONIC_INVALID_ELF);
    return 1;
  }
  if (info->dlpi_name == nullptr || info->dlpi_name[0] == '\0') return 0;
  struct stat st{};
  if (stat(info->dlpi_name, &st) != 0) return 0;
  if (!same_identity(identity_of(st), scan.expected.identity)) return 0;
  const uintptr_t phdr = reinterpret_cast<uintptr_t>(info->dlpi_phdr);
  if (info->dlpi_phnum == 0 || info->dlpi_phnum > 128 || phdr % alignof(ElfW(Phdr)) != 0 ||
      !mapped_range(scan.maps, phdr, info->dlpi_phnum * sizeof(ElfW(Phdr)), PROT_READ,
                    &scan.expected.identity)) {
    scan.valid = fail(scan.failure, YUKILINKER_C_BIONIC_INVALID_ELF);
    return 1;
  }

  yukilinker_c_bionic_caller_context context{};
  context.libc = scan.expected;
  context.libc.bias = info->dlpi_addr;
  uintptr_t lowest = UINTPTR_MAX;
  bool headers = false;
  bool contains_reference = false;
  for (size_t i = 0; i < info->dlpi_phnum; ++i) {
    const auto& ph = info->dlpi_phdr[i];
    if (ph.p_type != PT_LOAD) continue;
    uintptr_t start = 0;
    uintptr_t end = 0;
    if (ph.p_filesz > ph.p_memsz || ph.p_offset > scan.file_size ||
        ph.p_filesz > scan.file_size - ph.p_offset ||
        !add_address(info->dlpi_addr, ph.p_vaddr, start) || !add_address(start, ph.p_memsz, end) ||
        ph.p_offset % scan.page != ph.p_vaddr % scan.page) {
      scan.valid = fail(scan.failure, YUKILINKER_C_BIONIC_INVALID_ELF);
      return 1;
    }
    if (ph.p_memsz == 0) continue;
    const uintptr_t page_start = start & ~(scan.page - 1U);
    lowest = std::min(page_start, lowest);
    if ((ph.p_flags & PF_X) != 0 && scan.reference >= start && scan.reference - start < ph.p_filesz)
      contains_reference = true;
    if ((ph.p_flags & PF_R) == 0 || ph.p_filesz == 0) continue;
    if ((ph.p_flags & PF_W) != 0) {
      // Writable libc segments can be remapped anonymously (e.g. AArch64 MTE).
      if (!mapped_range(scan.maps, start, ph.p_filesz, PROT_READ)) {
        scan.valid = fail(scan.failure, YUKILINKER_C_BIONIC_IDENTITY_MISMATCH);
        return 1;
      }
      continue;
    }
    const uint64_t offset = ph.p_offset;
    if (!mapped_range(scan.maps, start, ph.p_filesz, PROT_READ, &scan.expected.identity, &offset)) {
      scan.valid = fail(scan.failure, YUKILINKER_C_BIONIC_IDENTITY_MISMATCH);
      return 1;
    }
    if (ph.p_offset == 0 && ph.p_filesz >= sizeof(ElfW(Ehdr))) {
      if (start % alignof(ElfW(Ehdr)) != 0) {
        scan.valid = fail(scan.failure, YUKILINKER_C_BIONIC_INVALID_ELF);
        return 1;
      }
      const auto& eh = *reinterpret_cast<const ElfW(Ehdr)*>(start);
      uintptr_t expected_phdr = 0;
      headers = memcmp(eh.e_ident, ELFMAG, SELFMAG) == 0 &&
                eh.e_ident[EI_CLASS] == (sizeof(void*) == 8 ? ELFCLASS64 : ELFCLASS32) &&
                eh.e_ident[EI_DATA] == ELFDATA2LSB && eh.e_ident[EI_VERSION] == EV_CURRENT &&
                eh.e_version == EV_CURRENT && eh.e_type == ET_DYN &&
                eh.e_machine == yukilinker::internal::arch::kMachine &&
                eh.e_ehsize == sizeof(ElfW(Ehdr)) && eh.e_phentsize == sizeof(ElfW(Phdr)) &&
                eh.e_phnum == info->dlpi_phnum && add_address(start, eh.e_phoff, expected_phdr) &&
                expected_phdr == phdr && eh.e_phoff <= ph.p_filesz &&
                info->dlpi_phnum * sizeof(ElfW(Phdr)) <= ph.p_filesz - eh.e_phoff;
      if (!headers) {
        scan.valid = fail(scan.failure, YUKILINKER_C_BIONIC_INVALID_ELF);
        return 1;
      }
    }
    if (context.anchor == 0 || start < context.anchor) {
      context.anchor = start;
      context.segment_end = end;
      context.file_offset = offset;
    }
  }
  if (!contains_reference) return 0;
  if (!headers || lowest == UINTPTR_MAX || context.anchor == 0) {
    scan.valid = fail(scan.failure, YUKILINKER_C_BIONIC_ANCHOR_UNAVAILABLE);
    return 1;
  }
  if (lowest != scan.expected.base) {
    scan.valid = fail(scan.failure, YUKILINKER_C_BIONIC_IDENTITY_MISMATCH);
    return 1;
  }
  if (++scan.candidates != 1) {
    scan.valid = fail(scan.failure, YUKILINKER_C_BIONIC_ANCHOR_AMBIGUOUS);
    return 1;
  }
  context.libc.base = lowest;
  scan.context.libc = context.libc;
  scan.context.anchor = context.anchor;
  scan.context.segment_end = context.segment_end;
  scan.context.file_offset = context.file_offset;
  return 0;
}

YUKILINKER_NO_CFI_ICALL int call_api_addr(int (*fn)(const void*, Dl_info*), const void* addr,
                                          Dl_info* info) noexcept {
  return fn(addr, info);
}

YUKILINKER_NO_CFI_ICALL int call_api_iterate(int (*fn)(int (*)(struct dl_phdr_info*, size_t, void*),
                                                       void*),
                                             int (*cb)(struct dl_phdr_info*, size_t, void*),
                                             void* data) noexcept {
  return fn(cb, data);
}

YUKILINKER_NO_CFI_ICALL void* call_api_open(
    void* (*fn)(const char*, int, const android_dlextinfo*, const void*), const char* path,
    int flags, const android_dlextinfo* info, const void* caller) noexcept {
  return fn(path, flags, info, caller);
}

YUKILINKER_NO_CFI_ICALL void* call_api_lookup(void* (*fn)(void*, const char*, const void*),
                                              void* handle, const char* name,
                                              const void* caller) noexcept {
  return fn(handle, name, caller);
}

using set_16kb_appcompat_fn = void (*)(bool);

YUKILINKER_NO_CFI_ICALL void call_api_set_16kb_appcompat(set_16kb_appcompat_fn fn,
                                                         bool enable) noexcept {
  fn(enable);
}

BionicPidSpinLock g_appcompat_toggle_lock;
uint32_t g_appcompat_pid = 0;
uint32_t g_appcompat_depth = 0;

struct DlLockState {
  void (*fn)(void*) noexcept = nullptr;
  void* ctx = nullptr;
  bool ran = false;
};

int run_under_dl_iterate_cb(struct dl_phdr_info*, size_t, void* data) noexcept {
  auto* state = static_cast<DlLockState*>(data);
  if (!state->ran) {
    state->ran = true;
    state->fn(state->ctx);
  }
  return 1;
}

bool run_under_bionic_dl_lock(pthread_mutex_t* dl_mutex, yukilinker_c_bionic_iterate iterate_fn,
                              void (*fn)(void*) noexcept, void* ctx) noexcept {
  if (dl_mutex != nullptr) {
    if (pthread_mutex_lock(dl_mutex) != 0) return false;
    fn(ctx);
    (void)pthread_mutex_unlock(dl_mutex);
    return true;
  }
  if (iterate_fn == nullptr) return false;
  DlLockState state{fn, ctx, false};
  (void)call_api_iterate(iterate_fn, run_under_dl_iterate_cb, &state);
  return state.ran;
}

constexpr uint64_t kDlextUseLibraryFdOffset = 0x20ULL;
#if defined(__ANDROID__)
static_assert(ANDROID_DLEXT_USE_LIBRARY_FD_OFFSET == kDlextUseLibraryFdOffset,
              "ANDROID_DLEXT_USE_LIBRARY_FD_OFFSET mismatch");
#endif

bool is_16kb_appcompat_fatal_policy() noexcept {
#if defined(__ANDROID__)
  char prop[PROP_VALUE_MAX] = {};
  if (__system_property_get("bionic.linker.16kb.app_compat.enabled", prop) > 0)
    return strcmp(prop, "fatal") == 0;
#endif
  return false;
}

bool find_caller(const yukilinker_c_bionic_loader_api& api, const ProcMaps& maps,
                 const void* libc_symbol, yukilinker_c_bionic_caller_context& context,
                 yukilinker_c_bionic_failure& failure) noexcept {
  failure.stage = YUKILINKER_C_BIONIC_STAGE_ANCHOR;
  context = {};
  context.api = api;
  if (api.iterate == nullptr || api.address_info == nullptr || libc_symbol == nullptr)
    return fail(failure, YUKILINKER_C_BIONIC_ANCHOR_UNAVAILABLE);
  Dl_info provider{};
  if (call_api_addr(api.address_info, libc_symbol, &provider) == 0 ||
      provider.dli_fname == nullptr || provider.dli_fbase == nullptr)
    return fail(failure, YUKILINKER_C_BIONIC_ANCHOR_UNAVAILABLE);

  const size_t path_len = strnlen(provider.dli_fname, PATH_MAX);
  if (path_len == 0 || path_len == PATH_MAX || provider.dli_fname[0] != '/')
    return fail(failure, YUKILINKER_C_BIONIC_IDENTITY_MISMATCH);
  struct stat st{};
  if (stat(provider.dli_fname, &st) != 0)
    return fail(failure, YUKILINKER_C_BIONIC_ANCHOR_UNAVAILABLE, errno);
  if (!S_ISREG(st.st_mode) || st.st_size <= 0)
    return fail(failure, YUKILINKER_C_BIONIC_IDENTITY_MISMATCH);

  const char* slash = strrchr(provider.dli_fname, '/');
  const char* basename = slash != nullptr ? slash + 1 : provider.dli_fname;
  if (strcmp(basename, "libc.so") != 0) return fail(failure, YUKILINKER_C_BIONIC_IDENTITY_MISMATCH);

  yukilinker_c_bionic_object expected{};
  expected.identity = identity_of(st);
  expected.bias = 0;
  expected.base = reinterpret_cast<uintptr_t>(provider.dli_fbase);
  if (path_len >= sizeof(expected.path))
    return fail(failure, YUKILINKER_C_BIONIC_ANCHOR_UNAVAILABLE, ENOMEM);
  memcpy(expected.path, provider.dli_fname, path_len);
  expected.path[path_len] = '\0';

  context.reference = code_address(reinterpret_cast<uintptr_t>(libc_symbol));
  bool found_reference = false;
  for (const auto& map : maps) {
    if (context.reference < map.start || context.reference >= map.end) continue;
    const uint64_t relative = context.reference - map.start;
    if (!identity_matches(expected.identity, map) || (map.perms & PROT_EXEC) == 0 ||
        relative > UINT64_MAX - map.offset)
      return fail(failure, YUKILINKER_C_BIONIC_IDENTITY_MISMATCH);
    context.reference_offset = map.offset + relative;
    found_reference = true;
    break;
  }
  if (!found_reference) return fail(failure, YUKILINKER_C_BIONIC_IDENTITY_MISMATCH);

  const long page = sysconf(_SC_PAGESIZE);
  if (page <= 0 || (page & (page - 1)) != 0) return fail(failure, YUKILINKER_C_BIONIC_INVALID_ELF);

  CallerScan scan{maps,
                  expected,
                  static_cast<uint64_t>(st.st_size),
                  static_cast<uintptr_t>(page),
                  context.reference,
                  context,
                  failure};
  const int result = call_api_iterate(api.iterate, collect_libc, &scan);
  if (!scan.valid) return false;
  if (result != 0 || scan.candidates != 1)
    return fail(failure, YUKILINKER_C_BIONIC_ANCHOR_UNAVAILABLE);

  Dl_info found{};
  if (call_api_addr(api.address_info, reinterpret_cast<const void*>(context.anchor), &found) == 0 ||
      reinterpret_cast<uintptr_t>(found.dli_fbase) != context.libc.base ||
      found.dli_fname == nullptr)
    return fail(failure, YUKILINKER_C_BIONIC_IDENTITY_MISMATCH);
  if (stat(found.dli_fname, &st) != 0)
    return fail(failure, YUKILINKER_C_BIONIC_IDENTITY_MISMATCH, errno);
  if (!same_identity(identity_of(st), expected.identity))
    return fail(failure, YUKILINKER_C_BIONIC_IDENTITY_MISMATCH);

  failure.error = YUKILINKER_C_BIONIC_NONE;
  return true;
}

bool validate_context(const yukilinker_c_bionic_caller_context& context, const ProcMaps& maps,
                      yukilinker_c_bionic_failure& failure) noexcept {
  failure.stage = YUKILINKER_C_BIONIC_STAGE_REVALIDATE;
  if (maps.empty()) return fail(failure, YUKILINKER_C_BIONIC_MAPS_UNAVAILABLE);
  const uintptr_t entries[5] = {reinterpret_cast<uintptr_t>(context.api.open),
                                reinterpret_cast<uintptr_t>(context.api.iterate),
                                reinterpret_cast<uintptr_t>(context.api.address_info),
                                reinterpret_cast<uintptr_t>(context.api.lookup),
                                reinterpret_cast<uintptr_t>(context.api.lookup_version)};
  for (size_t i = 0; i < 5; ++i) {
    const uintptr_t entry = entries[i];
    if (!mapped_range(maps, code_address(entry), instruction_size(entry), PROT_EXEC,
                      &context.api.linker.identity, &context.api.file_offsets[i]))
      return fail(failure, YUKILINKER_C_BIONIC_IDENTITY_MISMATCH);
  }
  if (context.anchor == 0 || context.anchor >= context.segment_end ||
      !mapped_range(maps, context.reference, 1, PROT_EXEC, &context.libc.identity,
                    &context.reference_offset) ||
      !mapped_range(maps, context.anchor, 1, PROT_READ, &context.libc.identity,
                    &context.file_offset))
    return fail(failure, YUKILINKER_C_BIONIC_IDENTITY_MISMATCH);
  failure.error = YUKILINKER_C_BIONIC_NONE;
  return true;
}

void copy_error_text(const char* source, char (&dest)[256]) noexcept {
  const char* text = source != nullptr ? source : "no linker error";
  const size_t len = strnlen(text, sizeof(dest) - 1);
  memcpy(dest, text, len);
  dest[len] = '\0';
}

bool fd_has_subpage_load_align(int fd, int64_t base_offset, size_t page) noexcept {
  if (fd < 0 || base_offset < 0 || page <= 4096U) return false;
  ElfW(Ehdr) eh{};
  if (pread64(fd, &eh, sizeof(eh), static_cast<off64_t>(base_offset)) !=
      static_cast<ssize_t>(sizeof(eh)))
    return false;
  if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
      eh.e_ident[EI_CLASS] != (sizeof(void*) == 8 ? ELFCLASS64 : ELFCLASS32) ||
      eh.e_ident[EI_DATA] != ELFDATA2LSB || eh.e_type != ET_DYN ||
      eh.e_phentsize != sizeof(ElfW(Phdr)) || eh.e_phnum == 0 || eh.e_phnum > 128)
    return false;
  ElfW(Phdr) phdrs[128];
  const size_t ph_bytes = static_cast<size_t>(eh.e_phnum) * sizeof(ElfW(Phdr));
  const uint64_t ubase = static_cast<uint64_t>(base_offset);
  const uint64_t uphoff = static_cast<uint64_t>(eh.e_phoff);
  constexpr uint64_t kMaxOff = static_cast<uint64_t>(std::numeric_limits<off64_t>::max());
  if (ubase > kMaxOff || uphoff > kMaxOff - ubase) return false;
  const off64_t ph_off = static_cast<off64_t>(ubase + uphoff);
  if (pread64(fd, phdrs, ph_bytes, ph_off) != static_cast<ssize_t>(ph_bytes)) return false;
  for (ElfW(Half) i = 0; i < eh.e_phnum; ++i) {
    if (phdrs[i].p_type == PT_LOAD && phdrs[i].p_align < page) return true;
  }
  return false;
}

bool source_has_subpage_load_align(const char* path, const android_dlextinfo* info,
                                   size_t page) noexcept {
  if (page <= 4096U) return false;
  if ((info->flags & ANDROID_DLEXT_USE_LIBRARY_FD) != 0) {
    int64_t off = 0;
    if ((info->flags & kDlextUseLibraryFdOffset) != 0)
      off = static_cast<int64_t>(info->library_fd_offset);
    return fd_has_subpage_load_align(info->library_fd, off, page);
  }
  if (path == nullptr || strchr(path, '/') == nullptr || strstr(path, "!/") != nullptr)
    return false;
  const int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  const bool match = fd_has_subpage_load_align(fd, 0, page);
  close(fd);
  return match;
}

struct AppCompatOpenArgs {
  const char* path = nullptr;
  int flags = 0;
  const android_dlextinfo* info = nullptr;
  yukilinker_c_bionic_load_result* result = nullptr;
  set_16kb_appcompat_fn set_appcompat = nullptr;
  const uint8_t* compat_flag = nullptr;
  bool prechecked = false;
  bool opened = false;
};

void open_with_16kb_appcompat_locked(void* opaque) noexcept {
  auto& a = *static_cast<AppCompatOpenArgs*>(opaque);
  const uint32_t pid = BionicPidSpinLock::current_pid();
  bool toggled = false;
  bool need_enable = false;
  {
    ScopedBionicSpinLock leaf(g_appcompat_toggle_lock);
    if (g_appcompat_pid != pid) {
      g_appcompat_pid = pid;
      g_appcompat_depth = 0;
    }
    if (g_appcompat_depth > 0) {
      ++g_appcompat_depth;
      toggled = true;
      need_enable = (a.compat_flag != nullptr && *a.compat_flag == 0);
    } else if (a.compat_flag == nullptr) {
      need_enable = true;
      toggled = false;
    } else if (*a.compat_flag == 0) {
      g_appcompat_depth = 1U;
      toggled = true;
      need_enable = true;
    }
  }

  if (!a.prechecked && !need_enable && !toggled) {
    a.opened = false;
    return;
  }
  if (need_enable) call_api_set_16kb_appcompat(a.set_appcompat, true);

  dlerror();
  errno = 0;
  a.result->handle = call_api_open(a.result->context.api.open, a.path, a.flags, a.info,
                                   reinterpret_cast<const void*>(a.result->context.anchor));
  const int call_errno = errno;
  if (a.result->handle != nullptr) {
    a.result->loader_error[0] = '\0';
    a.result->failure.error = YUKILINKER_C_BIONIC_NONE;
    a.result->failure.system_error = 0;
  } else {
    copy_error_text(dlerror(), a.result->loader_error);
    a.result->failure.error = YUKILINKER_C_BIONIC_LOADER_FAILURE;
    a.result->failure.system_error = call_errno;
  }

  bool need_disable = false;
  if (toggled) {
    ScopedBionicSpinLock leaf(g_appcompat_toggle_lock);
    if (g_appcompat_pid == pid && g_appcompat_depth > 0 && --g_appcompat_depth == 0)
      need_disable = true;
  }
  if (need_disable) call_api_set_16kb_appcompat(a.set_appcompat, false);
  a.opened = true;
}

bool open_with_16kb_appcompat(const char* path, int flags, const android_dlextinfo* info,
                              yukilinker_c_bionic_load_result& result, bool prechecked) noexcept {
  ProcMaps maps;
  if (!scan_proc_maps(maps) || maps.empty()) return false;

  LinkerSyms dynsym;
  yukilinker_c_bionic_failure sym_failure{};
  if (!dynsym.init_runtime(maps, sym_failure)) return false;
  yukilinker_c_bionic_object linker_obj{};
  if (!dynsym.runtime_object(linker_obj) ||
      !same_identity(linker_obj.identity, result.context.api.linker.identity))
    return false;
  uint64_t sym_offset = 0;
  const uintptr_t set_fn_addr =
      dynsym.find_exact("__loader_android_set_16kb_appcompat_mode", sym_offset);
  if (set_fn_addr == 0) return false;
  const auto set_appcompat = reinterpret_cast<set_16kb_appcompat_fn>(set_fn_addr);

  pthread_mutex_t* dl_mutex = nullptr;
  const uint8_t* compat_flag = nullptr;
  LinkerSyms symtab;
  if (symtab.init()) {
    uintptr_t mutex_addr = symtab.find("__dl__ZL10g_dl_mutex");
    if (mutex_addr == 0) mutex_addr = symtab.find("__dl_g_dl_mutex");
    dl_mutex = reinterpret_cast<pthread_mutex_t*>(mutex_addr);
    compat_flag =
        reinterpret_cast<const uint8_t*>(symtab.find("__dl__ZL24g_enable_16kb_app_compat"));
  }

  // Without compat_flag, defer prechecked opens to a plain dlopen attempt unless
  // fatal policy is active so ART's existing app-compat state is not disturbed.
  if (compat_flag == nullptr && prechecked && !is_16kb_appcompat_fatal_policy()) return false;

  AppCompatOpenArgs args{path, flags, info, &result, set_appcompat, compat_flag, prechecked, false};
  if (!run_under_bionic_dl_lock(dl_mutex, result.context.api.iterate,
                                open_with_16kb_appcompat_locked, &args))
    return false;
  return args.opened;
}

}  // namespace
}  // namespace yukilinker::bionic::detail

extern "C" bool yukilinker_c_bionic_prepare_caller(yukilinker_c_bionic_caller_context* context,
                                                   yukilinker_c_bionic_failure* failure) {
  yukilinker_c_bionic_failure local_failure{};
  if (context == nullptr) {
    if (failure != nullptr) {
      *failure = {YUKILINKER_C_BIONIC_STAGE_LINKER, YUKILINKER_C_BIONIC_INVALID_ELF, EINVAL};
    }
    return false;
  }
  yukilinker_c_bionic_failure& out_failure = failure != nullptr ? *failure : local_failure;
  *context = {};
  out_failure = {YUKILINKER_C_BIONIC_STAGE_LINKER, YUKILINKER_C_BIONIC_NONE, 0};

  yukilinker::bionic::detail::ProcMaps maps;
  int maps_errno = 0;
  if (!yukilinker::bionic::detail::scan_proc_maps(maps, &maps_errno) || maps.empty()) {
    out_failure.error = YUKILINKER_C_BIONIC_MAPS_UNAVAILABLE;
    out_failure.system_error = maps_errno;
    return false;
  }

  yukilinker_c_bionic_loader_api api{};
  if (!yukilinker::bionic::detail::resolve_loader(maps, api, out_failure)) return false;
  if (!yukilinker::bionic::detail::find_caller(api, maps, reinterpret_cast<const void*>(getpid),
                                               *context, out_failure)) {
    if (out_failure.error != YUKILINKER_C_BIONIC_IDENTITY_MISMATCH || api.lookup == nullptr)
      return false;
    const void* next_getpid = yukilinker::bionic::detail::call_api_lookup(
        api.lookup, RTLD_NEXT, "getpid", reinterpret_cast<const void*>(getpid));
    if (next_getpid == nullptr || next_getpid == reinterpret_cast<const void*>(getpid) ||
        !yukilinker::bionic::detail::find_caller(api, maps, next_getpid, *context, out_failure)) {
      return false;
    }
  }

  maps_errno = 0;
  if (!yukilinker::bionic::detail::scan_proc_maps(maps, &maps_errno)) {
    out_failure.stage = YUKILINKER_C_BIONIC_STAGE_REVALIDATE;
    out_failure.error = YUKILINKER_C_BIONIC_MAPS_UNAVAILABLE;
    out_failure.system_error = maps_errno;
    return false;
  }
  return yukilinker::bionic::detail::validate_context(*context, maps, out_failure);
}

extern "C" void yukilinker_c_bionic_load(const char* path, int flags, const android_dlextinfo* ext,
                                         yukilinker_c_bionic_load_result* result) {
  if (result == nullptr) return;
  *result = {};
  if (!yukilinker_c_bionic_prepare_caller(&result->context, &result->failure)) return;
  result->failure.stage = YUKILINKER_C_BIONIC_STAGE_LOAD;
  dlerror();
  errno = 0;
  android_dlextinfo empty_ext{};
  const android_dlextinfo* info = ext != nullptr ? ext : &empty_ext;
  const size_t pg = yukilinker::bionic::detail::page_size();
  if (pg > 4096U && yukilinker::bionic::detail::source_has_subpage_load_align(path, info, pg) &&
      yukilinker::bionic::detail::open_with_16kb_appcompat(path, flags, info, *result, true)) {
    return;
  }
  result->handle = yukilinker::bionic::detail::call_api_open(
      result->context.api.open, path, flags, info,
      reinterpret_cast<const void*>(result->context.anchor));
  if (result->handle == nullptr) {
    const int saved_errno = errno;
    yukilinker::bionic::detail::copy_error_text(dlerror(), result->loader_error);
    result->failure.error = YUKILINKER_C_BIONIC_LOADER_FAILURE;
    result->failure.system_error = saved_errno;
    if (pg > 4096U && strstr(result->loader_error, "program alignment") != nullptr)
      (void)yukilinker::bionic::detail::open_with_16kb_appcompat(path, flags, info, *result, false);
  }
}

extern "C" const char* yukilinker_c_bionic_stage_name(uint32_t stage) {
  switch (stage) {
    case YUKILINKER_C_BIONIC_STAGE_LINKER:
      return "linker";
    case YUKILINKER_C_BIONIC_STAGE_ANCHOR:
      return "anchor";
    case YUKILINKER_C_BIONIC_STAGE_REVALIDATE:
      return "revalidate";
    case YUKILINKER_C_BIONIC_STAGE_LOAD:
      return "load";
    default:
      return "unknown";
  }
}

extern "C" const char* yukilinker_c_bionic_error_name(uint32_t error) {
  switch (error) {
    case YUKILINKER_C_BIONIC_NONE:
      return "none";
    case YUKILINKER_C_BIONIC_MAPS_UNAVAILABLE:
      return "maps-unavailable";
    case YUKILINKER_C_BIONIC_INVALID_ELF:
      return "invalid-elf";
    case YUKILINKER_C_BIONIC_IDENTITY_MISMATCH:
      return "identity-mismatch";
    case YUKILINKER_C_BIONIC_SYMBOL_UNAVAILABLE:
      return "symbol-unavailable";
    case YUKILINKER_C_BIONIC_SYMBOL_AMBIGUOUS:
      return "symbol-ambiguous";
    case YUKILINKER_C_BIONIC_ANCHOR_UNAVAILABLE:
      return "anchor-unavailable";
    case YUKILINKER_C_BIONIC_ANCHOR_AMBIGUOUS:
      return "anchor-ambiguous";
    case YUKILINKER_C_BIONIC_LOADER_FAILURE:
      return "loader-failure";
    default:
      return "unknown";
  }
}
