// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <utility>

#include "../../include/yukilinker.h"
#include "../bionic/bionic_internal.hpp"
#include "../bionic/proc_maps.hpp"
#include "../internal/elf_arch.hpp"

namespace yukilinker::core::detail {
namespace {

using yukilinker::bionic::detail::add_address;
using yukilinker::bionic::detail::identity_matches;
using yukilinker::bionic::detail::ProcMapEntry;
using yukilinker::bionic::detail::ProcMaps;
using yukilinker::bionic::detail::same_identity;
using yukilinker::bionic::detail::scan_proc_maps;

bool readable(const ProcMaps& maps, uintptr_t begin, size_t size) noexcept {
  uintptr_t end = 0;
  if (size == 0 || !add_address(begin, size, end)) return false;
  for (const auto& map : maps) {
    if (map.end <= begin) continue;
    if (map.start > begin || (map.perms & PROT_READ) == 0) return false;
    if (map.end >= end) return true;
    begin = map.end;
  }
  return false;
}

struct Image {
  uintptr_t bias = 0;
  uintptr_t end = 0;
  ElfW(Phdr) * segments = nullptr;
  size_t segment_count = 0;

  Image() noexcept = default;
  ~Image() { std::free(segments); }
  Image(const Image&) = delete;
  Image& operator=(const Image&) = delete;
  Image(Image&& other) noexcept
      : bias(std::exchange(other.bias, 0)),
        end(std::exchange(other.end, 0)),
        segments(std::exchange(other.segments, nullptr)),
        segment_count(std::exchange(other.segment_count, 0)) {}
  Image& operator=(Image&& other) noexcept {
    if (this != &other) {
      std::free(segments);
      bias = std::exchange(other.bias, 0);
      end = std::exchange(other.end, 0);
      segments = std::exchange(other.segments, nullptr);
      segment_count = std::exchange(other.segment_count, 0);
    }
    return *this;
  }
};

bool image_at(const ProcMaps& maps, uintptr_t base, Image& image) noexcept {
  if (!readable(maps, base, sizeof(ElfW(Ehdr)))) return false;
  ElfW(Ehdr) header;
  memcpy(&header, reinterpret_cast<const void*>(base), sizeof(header));
  if (memcmp(header.e_ident, ELFMAG, SELFMAG) != 0 ||
      header.e_ident[EI_CLASS] != (sizeof(uintptr_t) == 8 ? ELFCLASS64 : ELFCLASS32) ||
      header.e_ident[EI_DATA] != ELFDATA2LSB || header.e_ident[EI_VERSION] != EV_CURRENT ||
      header.e_version != EV_CURRENT || header.e_type != ET_DYN ||
      header.e_machine != yukilinker::internal::arch::kMachine ||
      header.e_ehsize != sizeof(header) || header.e_phentsize != sizeof(ElfW(Phdr)) ||
      header.e_phnum == 0 || header.e_phnum == PN_XNUM)
    return false;
  uintptr_t table = 0;
  const size_t bytes = size_t{header.e_phnum} * sizeof(ElfW(Phdr));
  if (!add_address(base, header.e_phoff, table) || !readable(maps, table, bytes)) return false;

  std::free(image.segments);
  image.segments = static_cast<ElfW(Phdr)*>(std::malloc(bytes));
  if (image.segments == nullptr) {
    image.segment_count = 0;
    return false;
  }
  image.segment_count = header.e_phnum;
  memcpy(image.segments, reinterpret_cast<const void*>(table), bytes);

  bool found_header = false;
  for (size_t i = 0; i < image.segment_count; ++i) {
    const auto& segment = image.segments[i];
    if (segment.p_type == PT_LOAD && segment.p_offset == 0 && segment.p_filesz >= sizeof(header)) {
      if (found_header || segment.p_vaddr != 0) return false;
      found_header = true;
    }
  }
  if (!found_header) return false;
  image.bias = base;
  image.end = base;
  for (size_t i = 0; i < image.segment_count; ++i) {
    const auto& segment = image.segments[i];
    if (segment.p_type != PT_LOAD) continue;
    uintptr_t begin = 0;
    uintptr_t end = 0;
    if (segment.p_filesz > segment.p_memsz || !add_address(base, segment.p_vaddr, begin) ||
        !add_address(begin, segment.p_memsz, end))
      return false;
    image.end = std::max(image.end, end);
  }
  return image.end > image.bias && table >= base && table <= image.end &&
         bytes <= image.end - table;
}

bool contains(const Image& image, uintptr_t address, size_t bytes) noexcept {
  if (address < image.bias || address >= image.end || bytes > image.end - address) return false;
  for (size_t i = 0; i < image.segment_count; ++i) {
    const auto& segment = image.segments[i];
    if (segment.p_type != PT_LOAD) continue;
    const uintptr_t begin = image.bias + segment.p_vaddr;
    if (address >= begin && address - begin < segment.p_memsz &&
        bytes <= segment.p_memsz - (address - begin))
      return true;
  }
  return false;
}

bool loader_image(const ProcMaps& maps, uintptr_t reference, Image& image,
                  yukilinker_c_bionic_identity& identity) noexcept {
  bool found = false;
  for (const auto& map : maps) {
    if (reference >= map.start && reference < map.end && map.inode != 0) {
      identity = {map.dev, map.inode};
      found = true;
      break;
    }
  }
  if (!found) return false;
  unsigned candidates = 0;
  for (const auto& map : maps) {
    if (map.offset != 0 || !identity_matches(identity, map)) continue;
    Image candidate;
    if (image_at(maps, map.start, candidate) && contains(candidate, reference, 1)) {
      image = std::move(candidate);
      ++candidates;
    }
  }
  if (candidates != 1) return false;
  const long page = sysconf(_SC_PAGESIZE);
  uintptr_t rounded = 0;
  if (page <= 0 || (page & (page - 1)) != 0 ||
      !add_address(image.end, static_cast<uintptr_t>(page - 1), rounded))
    return false;
  image.end = rounded & ~static_cast<uintptr_t>(page - 1);
  return true;
}

yukilinker_c_handoff_result check_pointer(const ProcMaps& maps, const Image& loader,
                                          const yukilinker_c_bionic_identity& identity,
                                          uintptr_t slot, uintptr_t target) noexcept {
  if (target == 0) return {true, false, "null weak pointer", slot, target};
#if defined(__aarch64__)
  const uintptr_t address = target & UINT64_C(0x00ffffffffffffff);
#else
  const uintptr_t address = target;
#endif
  if (address >= loader.bias && address < loader.end)
    return {false, false, "reference into loader image", slot, target};
  for (const auto& map : maps) {
    if (address >= map.start && address < map.end) {
      const yukilinker_c_bionic_identity map_id{map.dev, map.inode};
      if (same_identity(map_id, identity))
        return {false, false, "reference into loader file", slot, target};
      return {true, false, "mapped pointer", slot, target};
    }
  }
  return {false, false, "unmapped relocation target", slot, target};
}

constexpr auto kStandardRelr = 36;
constexpr auto kStandardRelrSize = 35;
constexpr auto kStandardRelrEntry = 37;
constexpr auto kAndroidRelr = 0x6fffe000;
constexpr auto kAndroidRelrSize = 0x6fffe001;
constexpr auto kAndroidRelrEntry = 0x6fffe003;
constexpr auto kAndroidRel = 0x6000000f;
constexpr auto kAndroidRela = 0x60000011;

#if defined(__LP64__)
using Relocation = ElfW(Rela);
constexpr auto kRel = DT_RELA;
constexpr auto kRelSize = DT_RELASZ;
constexpr auto kRelEntry = DT_RELAENT;
inline uint32_t reloc_type(ElfW(Xword) info) noexcept {
  return static_cast<uint32_t>(ELF64_R_TYPE(info));
}
inline uint32_t reloc_sym(ElfW(Xword) info) noexcept {
  return static_cast<uint32_t>(ELF64_R_SYM(info));
}
#else
using Relocation = ElfW(Rel);
constexpr auto kRel = DT_REL;
constexpr auto kRelSize = DT_RELSZ;
constexpr auto kRelEntry = DT_RELENT;
inline uint32_t reloc_type(ElfW(Word) info) noexcept {
  return static_cast<uint32_t>(ELF32_R_TYPE(info));
}
inline uint32_t reloc_sym(ElfW(Word) info) noexcept {
  return static_cast<uint32_t>(ELF32_R_SYM(info));
}
#endif

bool pointer_relocation(uint32_t type) noexcept {
  using namespace yukilinker::internal::arch;
  return type == kAbsolute || type == kGlobDat || type == kJumpSlot || type == kRelative;
}

yukilinker_c_handoff_result verify_snapshot(const ProcMaps& maps, uintptr_t core, size_t size,
                                            uintptr_t loader_reference,
                                            const uintptr_t* capabilities, size_t count,
                                            bool system_tls = false) noexcept {
  Image self;
  Image loader;
  yukilinker_c_bionic_identity identity{};
  if (!image_at(maps, core, self) || size == 0 || size > UINTPTR_MAX - core ||
      self.end > core + size || !loader_image(maps, loader_reference, loader, identity))
    return {false, false, "image bounds or loader identity unavailable", 0, 0};
  for (size_t i = 0; i < count; ++i) {
    const auto result = check_pointer(maps, loader, identity, 0, capabilities[i]);
    if (!result.complete) return result;
  }
  uintptr_t dynamic = 0;
  size_t dynamic_size = 0;
  for (size_t i = 0; i < self.segment_count; ++i) {
    const auto& segment = self.segments[i];
    if (segment.p_type == PT_DYNAMIC) {
      if (dynamic != 0 || !add_address(core, segment.p_vaddr, dynamic))
        return {false, false, "invalid dynamic segment", 0, 0};
      dynamic_size = segment.p_memsz;
    }
    if (!system_tls && segment.p_type == PT_TLS && segment.p_memsz != 0)
      return {false, true, "anonymous TLS ownership is not transferable", 0, 0};
  }
  if (dynamic_size == 0 || dynamic_size % sizeof(ElfW(Dyn)) != 0 ||
      !contains(self, dynamic, dynamic_size) || !readable(maps, dynamic, dynamic_size))
    return {false, false, "invalid dynamic segment bounds", 0, 0};
  uintptr_t tables[3]{};
  size_t sizes[3]{};
  bool size_seen[3]{};
  bool terminated = false;
  for (size_t offset = 0; offset < dynamic_size; offset += sizeof(ElfW(Dyn))) {
    ElfW(Dyn) entry;
    memcpy(&entry, reinterpret_cast<const void*>(dynamic + offset), sizeof(entry));
    if (entry.d_tag == DT_NULL) {
      terminated = true;
      break;
    }
    const auto tag = entry.d_tag;
    if (tag == kRel || tag == DT_JMPREL || tag == kStandardRelr || tag == kAndroidRelr) {
      const size_t index = tag == kRel ? 0 : (tag == DT_JMPREL ? 1 : 2);
      if (tables[index] != 0 || !add_address(core, entry.d_un.d_ptr, tables[index]))
        return {false, false, "invalid relocation table", 0, 0};
    } else if (tag == kRelSize || tag == DT_PLTRELSZ || tag == kStandardRelrSize ||
               tag == kAndroidRelrSize) {
      const size_t index = tag == kRelSize ? 0 : (tag == DT_PLTRELSZ ? 1 : 2);
      if (size_seen[index]) return {false, false, "duplicate relocation size", 0, 0};
      size_seen[index] = true;
      sizes[index] = entry.d_un.d_val;
    } else if ((tag == kRelEntry && entry.d_un.d_val != sizeof(Relocation)) ||
               (tag == DT_PLTREL && entry.d_un.d_val != kRel) ||
               ((tag == kStandardRelrEntry || tag == kAndroidRelrEntry) &&
                entry.d_un.d_val != sizeof(uintptr_t))) {
      return {false, false, "unsupported relocation entry format", 0, 0};
    } else if (tag == DT_REL || tag == DT_RELA || tag == kAndroidRel || tag == kAndroidRela) {
      return {false, false, "unsupported relocation encoding", 0, 0};
    }
  }
  if (!terminated || (sizes[0] == 0 && sizes[1] == 0 && sizes[2] == 0))
    return {false, false, "missing relocation metadata", 0, 0};
  const auto check_slot = [&](uintptr_t offset) noexcept -> yukilinker_c_handoff_result {
    uintptr_t slot = 0;
    uintptr_t value = 0;
    if (!add_address(core, offset, slot) || slot % alignof(uintptr_t) != 0 ||
        !contains(self, slot, sizeof(value)) || !readable(maps, slot, sizeof(value)))
      return {false, false, "invalid relocation slot", slot, 0};
    memcpy(&value, reinterpret_cast<const void*>(slot), sizeof(value));
    return check_pointer(maps, loader, identity, slot, value);
  };
  for (size_t table = 0; table < 3; ++table) {
    if (tables[table] != 0 && !size_seen[table])
      return {false, false, "missing relocation table size", 0, 0};
    if (sizes[table] == 0) continue;
    const size_t entry_size = table == 2 ? sizeof(uintptr_t) : sizeof(Relocation);
    if (sizes[table] % entry_size != 0 || !contains(self, tables[table], sizes[table]) ||
        !readable(maps, tables[table], sizes[table]))
      return {false, false, "invalid relocation table bounds", 0, 0};
    uintptr_t next = 0;
    bool relr_base_seen = false;
#if defined(__aarch64__)
    bool seen_dtp = false;
    bool seen_nonzero_dtp = false;
#endif
    for (size_t offset = 0; offset < sizes[table]; offset += entry_size) {
      if (table == 2) {
        uintptr_t encoded = 0;
        memcpy(&encoded, reinterpret_cast<const void*>(tables[table] + offset), sizeof(encoded));
        if ((encoded & 1) == 0) {
          const auto result = check_slot(encoded);
          if (!result.complete) return result;
          if (!add_address(encoded, sizeof(uintptr_t), next))
            return {false, false, "RELR address overflow", 0, 0};
          relr_base_seen = true;
        } else {
          if (!relr_base_seen) return {false, false, "RELR bitmap without base", 0, 0};
          constexpr size_t bits = (sizeof(uintptr_t) * 8) - 1;
          for (size_t bit = 0; bit < bits; ++bit) {
            if (((encoded >> 1) & (uintptr_t{1} << bit)) == 0) continue;
            uintptr_t slot_offset = 0;
            if (!add_address(next, static_cast<uint64_t>(bit) * sizeof(uintptr_t), slot_offset))
              return {false, false, "RELR address overflow", 0, 0};
            const auto result = check_slot(slot_offset);
            if (!result.complete) return result;
          }
          if (!add_address(next, static_cast<uint64_t>(bits) * sizeof(uintptr_t), next))
            return {false, false, "RELR address overflow", 0, 0};
        }
        continue;
      }
      Relocation relocation;
      memcpy(&relocation, reinterpret_cast<const void*>(tables[table] + offset),
             sizeof(relocation));
      if (relocation.r_info == 0) continue;
      const uint32_t type = reloc_type(relocation.r_info);
      const uint32_t sym = reloc_sym(relocation.r_info);
#if defined(__aarch64__) || (defined(__riscv) && __riscv_xlen == 64)
      if (system_tls && sym == 0 && type == yukilinker::internal::arch::kTlsDesc) {
        uintptr_t descriptor = 0;
        uintptr_t fn = 0;
        if (!add_address(core, relocation.r_offset, descriptor) ||
            descriptor % alignof(uintptr_t) != 0 ||
            !contains(self, descriptor, 2 * sizeof(uintptr_t)) ||
            !readable(maps, descriptor, 2 * sizeof(uintptr_t)))
          return {false, false, "invalid Bionic TLS descriptor", descriptor, 0};
        memcpy(&fn, reinterpret_cast<const void*>(descriptor), sizeof(fn));
        if (fn == 0) return {false, false, "unbound Bionic TLS descriptor", descriptor, 0};
        const auto result = check_pointer(maps, loader, identity, descriptor, fn);
        if (!result.complete) return result;
        continue;
      }
#endif
      if (system_tls && sym == 0 &&
          (type == yukilinker::internal::arch::kDtpMod ||
           type == yukilinker::internal::arch::kDtpOff)) {
        uintptr_t slot = 0;
        uintptr_t value = 0;
        if (!add_address(core, relocation.r_offset, slot) || slot % alignof(uintptr_t) != 0 ||
            !contains(self, slot, sizeof(value)) || !readable(maps, slot, sizeof(value)))
          return {false, false, "invalid Bionic TLS slot", slot, 0};
        memcpy(&value, reinterpret_cast<const void*>(slot), sizeof(value));
#if defined(__aarch64__)
        // NDK <bits/elf_common.h> swaps 1028/1029 vs AAELF64/LLD; validate the
        // table has at least one non-zero DTP word without rejecting DTPREL==0.
        seen_dtp = true;
        if (value != 0) seen_nonzero_dtp = true;
#else
        if (type == yukilinker::internal::arch::kDtpMod && value == 0)
          return {false, false, "unbound Bionic TLS module", slot, 0};
#endif
        continue;
      }
      if (!pointer_relocation(type)) return {false, false, "unsupported relocation type", 0, 0};
      const auto result = check_slot(relocation.r_offset);
      if (!result.complete) return result;
    }
#if defined(__aarch64__)
    if (seen_dtp && !seen_nonzero_dtp) return {false, false, "unbound Bionic TLS module", 0, 0};
#endif
  }
  return {true, false, "relocations and capabilities handed off", 0, 0};
}

yukilinker::bionic::detail::BionicPidSpinLock g_handoff_lock{};
void** g_bootstrap_dependencies = nullptr;
size_t g_dependency_count = 0;
uintptr_t g_anonymous_base = 0;
size_t g_anonymous_span = 0;
bool g_dependencies_transferred = false;
uint32_t g_dependencies_releasing_pid = 0U;
pid_t g_dependencies_releasing_tid = 0;

pid_t handoff_current_tid() noexcept {
#if defined(__ANDROID__)
  return gettid();
#else
  return static_cast<pid_t>(syscall(SYS_gettid));
#endif
}
bool g_adopted = false;
bool g_retirement_ready = false;
void* g_system_core_handle = nullptr;
void* g_system_loader_handle = nullptr;
uintptr_t g_system_loader_anchor = 0;
void core_identity_anchor() {}

}  // namespace
}  // namespace yukilinker::core::detail

extern "C" void yukilinker_c_handoff_verify(uintptr_t core, size_t size, uintptr_t loader,
                                            const uintptr_t* capabilities, size_t count,
                                            yukilinker_c_handoff_result* result) {
  if (result == nullptr) return;
  if (count != 0 && capabilities == nullptr) {
    *result = {false, false, "missing capability list", 0, 0};
    return;
  }
  yukilinker::bionic::detail::ProcMaps maps;
  if (!yukilinker::bionic::detail::scan_proc_maps(maps)) {
    *result = {false, false, "maps unavailable", 0, 0};
    return;
  }
  *result =
      yukilinker::core::detail::verify_snapshot(maps, core, size, loader, capabilities, count);
}

extern "C" void yukilinker_c_handoff_verify_loaded(uintptr_t core_reference, uintptr_t loader,
                                                   const uintptr_t* capabilities, size_t count,
                                                   yukilinker_c_handoff_result* result) {
  if (result == nullptr) return;
  if (count != 0 && capabilities == nullptr) {
    *result = {false, false, "missing capability list", 0, 0};
    return;
  }
  Dl_info info{};
  if (dladdr(reinterpret_cast<void*>(core_reference), &info) == 0) {
    *result = {false, false, "Bionic core identity unavailable", 0, 0};
    return;
  }
  yukilinker::bionic::detail::ProcMaps maps;
  if (!yukilinker::bionic::detail::scan_proc_maps(maps)) {
    *result = {false, false, "maps unavailable", 0, 0};
    return;
  }
  yukilinker::core::detail::Image self;
  if (!yukilinker::core::detail::image_at(maps, reinterpret_cast<uintptr_t>(info.dli_fbase),
                                          self) ||
      !yukilinker::core::detail::contains(self, core_reference, 1)) {
    *result = {false, false, "Bionic core bounds unavailable", 0, 0};
    return;
  }
  *result = yukilinker::core::detail::verify_snapshot(maps, self.bias, self.end - self.bias, loader,
                                                      capabilities, count, true);
}

extern "C" bool yukilinker_c_handoff_retirement_ready(void) {
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(yukilinker::core::detail::g_handoff_lock);
  return yukilinker::core::detail::g_retirement_ready;
}

extern "C" void* yukilinker_c_handoff_bootstrap_reference(const void* local_anchor,
                                                          const char* entry, const char* soname) {
  if (local_anchor == nullptr || entry == nullptr) return nullptr;
  Dl_info self{};
  if (dladdr(local_anchor, &self) == 0 || self.dli_fname == nullptr) return nullptr;
  const char* candidates[2] = {self.dli_fname, soname};
  for (const char* name : candidates) {
    if (name == nullptr) continue;
    void* handle = dlopen(name, RTLD_NOW | RTLD_NOLOAD);
    if (handle == nullptr) continue;
    Dl_info found{};
    const void* symbol = dlsym(handle, entry);
    const bool matched =
        symbol != nullptr && dladdr(symbol, &found) != 0 && found.dli_fbase == self.dli_fbase;
    if (dlclose(handle) != 0) return nullptr;
    if (matched) return handle;
  }
  return nullptr;
}

extern "C" bool yukilinker_c_handoff_finish(bool dependencies_required) {
  using namespace yukilinker::core::detail;
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(g_handoff_lock);
  if (g_retirement_ready || (dependencies_required && !g_dependencies_transferred)) return false;
  g_retirement_ready = true;
  return true;
}

extern "C" bool yukilinker_c_handoff_take_dependencies(void* const* handles, size_t count) {
  using namespace yukilinker::core::detail;
  if ((count != 0 && handles == nullptr) || count > SIZE_MAX / sizeof(void*)) return false;
  for (size_t i = 0; i < count; ++i) {
    if (handles[i] == nullptr) return false;
  }
  void** owned = nullptr;
  if (count != 0) {
    owned = static_cast<void**>(malloc(count * sizeof(void*)));
    if (owned == nullptr) return false;
    std::copy_n(handles, count, owned);
  }
  bool transferred = false;
  {
    yukilinker::bionic::detail::ScopedBionicSpinLock guard(g_handoff_lock);
    if (!g_dependencies_transferred) {
      g_bootstrap_dependencies = owned;
      g_dependency_count = count;
      g_dependencies_transferred = true;
      transferred = true;
    }
  }
  if (!transferred) std::free(static_cast<void*>(owned));
  return transferred;
}

extern "C" bool yukilinker_c_handoff_adopt_bootstrap_handles(void* core, void* loader) {
  using namespace yukilinker::core::detail;
  if (core == nullptr) return false;
  {
    yukilinker::bionic::detail::ScopedBionicSpinLock guard(g_handoff_lock);
    if (g_adopted || g_system_core_handle != nullptr || g_system_loader_handle != nullptr ||
        g_anonymous_base != 0)
      return false;
  }
  Dl_info self{};
  Dl_info found{};
  const void* entry = dlsym(core, "zygisk_bootstrap_finish_handoff");
  if (entry == nullptr || dladdr(reinterpret_cast<void*>(core_identity_anchor), &self) == 0 ||
      dladdr(entry, &found) == 0 || self.dli_fbase != found.dli_fbase)
    return false;
  uintptr_t loader_anchor = 0;
  if (loader != nullptr) {
    const void* bootstrap = dlsym(loader, "yuki_bootstrap");
    if (bootstrap == nullptr || dladdr(bootstrap, &found) == 0 || found.dli_fbase == self.dli_fbase)
      return false;
    loader_anchor = reinterpret_cast<uintptr_t>(bootstrap);
  }
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(g_handoff_lock);
  if (g_adopted || g_system_core_handle != nullptr || g_system_loader_handle != nullptr ||
      g_anonymous_base != 0)
    return false;
  g_adopted = true;
  g_system_core_handle = core;
  g_system_loader_handle = loader;
  g_system_loader_anchor = loader_anchor;
  return true;
}

extern "C" bool yukilinker_c_handoff_adopt_anonymous_loader(uintptr_t base, size_t span,
                                                            void* loader) {
  using namespace yukilinker::core::detail;
  const uintptr_t anchor = reinterpret_cast<uintptr_t>(core_identity_anchor);
  if (base == 0 || span == 0 || span > UINTPTR_MAX - base || anchor < base ||
      anchor - base >= span || loader == nullptr)
    return false;
  {
    yukilinker::bionic::detail::ScopedBionicSpinLock guard(g_handoff_lock);
    if (g_adopted || g_system_loader_handle != nullptr || g_system_core_handle != nullptr ||
        g_anonymous_base != 0)
      return false;
  }
  const void* bootstrap = dlsym(loader, "yuki_bootstrap");
  Dl_info provider{};
  if (bootstrap == nullptr || dladdr(bootstrap, &provider) == 0 ||
      (reinterpret_cast<uintptr_t>(bootstrap) >= base &&
       reinterpret_cast<uintptr_t>(bootstrap) - base < span))
    return false;
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(g_handoff_lock);
  if (g_adopted || g_system_loader_handle != nullptr || g_system_core_handle != nullptr ||
      g_anonymous_base != 0)
    return false;
  g_adopted = true;
  g_anonymous_base = base;
  g_anonymous_span = span;
  g_system_loader_handle = loader;
  g_system_loader_anchor = reinterpret_cast<uintptr_t>(bootstrap);
  return true;
}

extern "C" bool yukilinker_c_handoff_anonymous_image_matches(uintptr_t base, size_t span) {
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(yukilinker::core::detail::g_handoff_lock);
  return base != 0 && base == yukilinker::core::detail::g_anonymous_base &&
         span == yukilinker::core::detail::g_anonymous_span;
}

extern "C" bool yukilinker_c_handoff_release_dependencies(void) {
  using namespace yukilinker::core::detail;
  void** deps = nullptr;
  size_t count = 0;
  const uint32_t self_pid = yukilinker::bionic::detail::BionicPidSpinLock::current_pid();
  const pid_t self_tid = handoff_current_tid();
  for (;;) {
    bool busy = false;
    {
      yukilinker::bionic::detail::ScopedBionicSpinLock guard(g_handoff_lock);
      if (g_dependencies_releasing_pid != 0U) {
        if (g_dependencies_releasing_pid != self_pid) {
          g_dependencies_releasing_pid = 0U;
          g_dependencies_releasing_tid = 0;
          return false;
        }
        if (g_dependencies_releasing_tid == self_tid) return false;
        busy = true;
      } else {
        if (!g_dependencies_transferred) return false;
        deps = g_bootstrap_dependencies;
        count = g_dependency_count;
        if (deps == nullptr) return count == 0;
        if (count == 0) return true;
        g_bootstrap_dependencies = nullptr;
        g_dependency_count = 0;
        g_dependencies_releasing_pid = self_pid;
        g_dependencies_releasing_tid = self_tid;
      }
    }
    if (!busy) break;
    (void)sched_yield();
  }
  for (size_t i = count; i != 0; --i) {
    void* handle = deps[i - 1];
    if (handle != nullptr) {
      if (dlclose(handle) != 0) {
        yukilinker::bionic::detail::ScopedBionicSpinLock guard(g_handoff_lock);
        g_bootstrap_dependencies = deps;
        g_dependency_count = i;
        g_dependencies_releasing_pid = 0U;
        g_dependencies_releasing_tid = 0;
        return false;
      }
      deps[i - 1] = nullptr;
    }
  }
  free(static_cast<void*>(deps));
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(g_handoff_lock);
  g_dependencies_releasing_pid = 0U;
  g_dependencies_releasing_tid = 0;
  return true;
}

extern "C" bool yukilinker_c_handoff_owns_core_reference(void) {
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(yukilinker::core::detail::g_handoff_lock);
  return yukilinker::core::detail::g_system_core_handle != nullptr;
}

extern "C" void* yukilinker_c_handoff_take_core_reference(void) {
  yukilinker::bionic::detail::ScopedBionicSpinLock guard(yukilinker::core::detail::g_handoff_lock);
  void* handle = yukilinker::core::detail::g_system_core_handle;
  yukilinker::core::detail::g_system_core_handle = nullptr;
  return handle;
}

extern "C" bool yukilinker_c_handoff_close_loader_reference(bool clean_bionic) {
  using namespace yukilinker::core::detail;
  void* handle = nullptr;
  uintptr_t anchor = 0;
  {
    yukilinker::bionic::detail::ScopedBionicSpinLock guard(g_handoff_lock);
    handle = g_system_loader_handle;
    anchor = g_system_loader_anchor;
    if (handle == nullptr) return false;
    g_system_loader_handle = nullptr;
    g_system_loader_anchor = 0;
  }
  const bool closed = clean_bionic ? yukilinker_c_bionic_close_and_clean(handle, anchor, false)
                                   : (dlclose(handle) == 0);
  if (!closed) {
    yukilinker::bionic::detail::ScopedBionicSpinLock guard(g_handoff_lock);
    if (g_system_loader_handle == nullptr) {
      g_system_loader_handle = handle;
      g_system_loader_anchor = anchor;
    }
    return false;
  }
  return true;
}
