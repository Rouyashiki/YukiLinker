// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#pragma once

#include <elf.h>
#include <link.h>
#include <sys/mman.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>

#include "../internal/elf_arch.hpp"
#include "proc_maps.hpp"

namespace yukilinker::bionic::detail {

struct LayoutImage {
  uintptr_t bias = 0;
  uintptr_t base = 0;
  size_t size = 0;
  uintptr_t dynamic = 0;
  uintptr_t phdr = 0;
  size_t phnum = 0;
};

[[nodiscard]] inline bool describe_layout_image(const LayoutMemory& memory, uintptr_t phdr,
                                                size_t count, uintptr_t bias, size_t page,
                                                LayoutImage& out) noexcept {
  if (count == 0 || count > 128 || page == 0 || (page & (page - 1)) != 0 ||
      phdr % alignof(ElfW(Phdr)) != 0 || !memory.covers(phdr, count * sizeof(ElfW(Phdr))))
    return false;
  uintptr_t low = UINTPTR_MAX;
  uintptr_t high = 0;
  uintptr_t dynamic = 0;
  uintptr_t dynamic_end = 0;
  bool headers = false;
  for (size_t i = 0; i < count; ++i) {
    ElfW(Phdr) ph{};
    if (!memory.field(phdr, i * sizeof(ph), ph)) return false;
    if (ph.p_type != PT_LOAD && ph.p_type != PT_DYNAMIC) continue;
    uintptr_t start = 0;
    uintptr_t end = 0;
    if (ph.p_filesz > ph.p_memsz || !add_address(bias, ph.p_vaddr, start) ||
        !add_address(start, ph.p_memsz, end))
      return false;
    if (ph.p_type == PT_DYNAMIC) {
      if (dynamic != 0 || ph.p_memsz < sizeof(ElfW(Dyn)) ||
          !memory.covers(start, sizeof(ElfW(Dyn))))
        return false;
      dynamic = start;
      dynamic_end = end;
      continue;
    }
    if (ph.p_align > 1 && ((ph.p_align & (ph.p_align - 1)) != 0 ||
                           ph.p_offset % ph.p_align != ph.p_vaddr % ph.p_align))
      return false;
    if (ph.p_memsz == 0) continue;
    if (!memory.covers(start, ph.p_memsz, false) || end > UINTPTR_MAX - (page - 1)) return false;
    if (start <= phdr && phdr < end && count * sizeof(ElfW(Phdr)) <= end - phdr) headers = true;
    low = std::min(low, start & ~(static_cast<uintptr_t>(page) - 1U));
    high = std::max(high, (end + page - 1U) & ~(static_cast<uintptr_t>(page) - 1U));
  }
  if (!headers || high <= low || dynamic < low || dynamic >= high) return false;
  bool dynamic_in_load = false;
  for (size_t i = 0; i < count; ++i) {
    ElfW(Phdr) ph{};
    uintptr_t start = 0;
    uintptr_t end = 0;
    if (!memory.field(phdr, i * sizeof(ph), ph)) return false;
    if (ph.p_type == PT_LOAD && add_address(bias, ph.p_vaddr, start) &&
        add_address(start, ph.p_memsz, end) && start <= dynamic && dynamic_end <= end)
      dynamic_in_load = true;
  }
  if (!dynamic_in_load) return false;
  out = {bias, low, high - low, dynamic, phdr, count};
  return true;
}

[[nodiscard]] inline bool main_layout_image(const LayoutMemory& memory, uintptr_t phdr,
                                            size_t count, size_t page, LayoutImage& out) noexcept {
  if (count == 0 || count > 128 || !memory.covers(phdr, count * sizeof(ElfW(Phdr)))) return false;
  uintptr_t bias = 0;
  size_t matches = 0;
  for (size_t i = 0; i < count; ++i) {
    ElfW(Phdr) ph{};
    if (!memory.field(phdr, i * sizeof(ph), ph)) return false;
    if (ph.p_type == PT_PHDR) {
      if (++matches != 1 || ph.p_vaddr > phdr || ph.p_filesz < count * sizeof(ph)) return false;
      bias = phdr - ph.p_vaddr;
    }
  }
  return matches == 1 && describe_layout_image(memory, phdr, count, bias, page, out);
}

[[nodiscard]] inline bool linker_layout_image(const LayoutMemory& memory, uintptr_t header,
                                              size_t page, LayoutImage& out) noexcept {
  ElfW(Ehdr) eh{};
  uintptr_t phdr = 0;
  if (!memory.read(header, eh) || memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 ||
      eh.e_ident[EI_CLASS] != (sizeof(void*) == 8 ? ELFCLASS64 : ELFCLASS32) ||
      eh.e_ident[EI_DATA] != ELFDATA2LSB || eh.e_ident[EI_VERSION] != EV_CURRENT ||
      eh.e_version != EV_CURRENT || eh.e_type != ET_DYN ||
      eh.e_machine != yukilinker::internal::arch::kMachine || eh.e_ehsize != sizeof(eh) ||
      eh.e_phentsize != sizeof(ElfW(Phdr)) || eh.e_phnum == 0 || eh.e_phnum > 128 ||
      !add_address(header, eh.e_phoff, phdr) ||
      !memory.covers(phdr, eh.e_phnum * sizeof(ElfW(Phdr))))
    return false;
  uintptr_t bias = 0;
  size_t matches = 0;
  for (size_t i = 0; i < eh.e_phnum; ++i) {
    ElfW(Phdr) ph{};
    if (!memory.field(phdr, i * sizeof(ph), ph)) return false;
    if (ph.p_type == PT_LOAD && ph.p_offset == 0 && ph.p_filesz >= sizeof(eh)) {
      if (++matches != 1 || ph.p_vaddr > header) return false;
      bias = header - ph.p_vaddr;
    }
  }
  return matches == 1 && describe_layout_image(memory, phdr, eh.e_phnum, bias, page, out);
}

struct SoinfoOffsets {
  size_t base = 0;
  size_t size = 0;
  size_t next = 0;
  size_t ctor = 0;
  size_t link_map = 0;
};

enum class LayoutProbeResult { Valid, ImageMismatch, LinkMapMismatch, ListMismatch };

[[nodiscard]] inline bool soinfo_image_fields(const LayoutMemory& memory, uintptr_t object,
                                              size_t offset, const LayoutImage& image,
                                              bool synthetic_linker = false) noexcept {
  uintptr_t base = 0;
  size_t size = 0;
  return memory.field(object, offset, base) && memory.field(object, offset + sizeof(void*), size) &&
         ((base == image.base && size == image.size) ||
          (synthetic_linker && base == 0 && size == 0));
}

[[nodiscard]] inline bool soinfo_header_fields(const LayoutMemory& memory, uintptr_t object,
                                               size_t offset, const LayoutImage& image) noexcept {
  uintptr_t phdr = 0;
  size_t count = 0;
  return memory.field(object, offset, phdr) &&
         memory.field(object, offset + sizeof(void*), count) && phdr == image.phdr &&
         count == image.phnum;
}

[[nodiscard]] inline bool soinfo_link_map_fields(const LayoutMemory& memory, uintptr_t object,
                                                 size_t offset, const LayoutImage& image,
                                                 struct link_map& lm) noexcept {
  unsigned char called = 0;
  return memory.field(object, offset, lm) && lm.l_addr == image.bias &&
         reinterpret_cast<uintptr_t>(lm.l_ld) == image.dynamic &&
         memory.field(object, offset + sizeof(lm), called) && called <= 1;
}

[[nodiscard]] inline size_t max_soinfo_scan_bytes(uintptr_t main, uintptr_t linker,
                                                  uintptr_t vdso) noexcept {
  constexpr size_t kScanBytes = 1024;
  auto clamp_pair = [](size_t limit, uintptr_t a, uintptr_t b) noexcept -> size_t {
    if (a == 0 || b == 0 || a == b) return limit;
    const uintptr_t dist = a > b ? (a - b) : (b - a);
    return dist < limit ? static_cast<size_t>(dist) : limit;
  };
  size_t limit = clamp_pair(kScanBytes, main, linker);
  limit = clamp_pair(limit, main, vdso);
  limit = clamp_pair(limit, linker, vdso);
  return limit;
}

[[nodiscard]] inline LayoutProbeResult probe_soinfo_offsets(
    const LayoutMemory& memory, uintptr_t main, uintptr_t linker, uintptr_t vdso,
    const LayoutImage& main_image, const LayoutImage& linker_image, const char* linker_path,
    SoinfoOffsets& out) noexcept {
  if (main == 0 || linker == 0 || main == linker) return LayoutProbeResult::ImageMismatch;
  if (vdso != 0 && (vdso == main || vdso == linker)) return LayoutProbeResult::ListMismatch;
  const size_t scan_bytes = max_soinfo_scan_bytes(main, linker, vdso);
  SoinfoOffsets candidate{};
  size_t matches = 0;
  for (size_t off = 0; off + 2 * sizeof(void*) <= scan_bytes; off += sizeof(void*)) {
    if (soinfo_header_fields(memory, main, off, main_image) &&
        soinfo_header_fields(memory, linker, off, linker_image))
      ++matches;
  }
  if (matches != 1) return LayoutProbeResult::ImageMismatch;

  matches = 0;
  for (size_t off = 0; off + 2 * sizeof(void*) <= scan_bytes; off += sizeof(void*)) {
    // Older Bionic leaves base/size unset in its synthetic linker soinfo.
    if (soinfo_image_fields(memory, main, off, main_image) &&
        soinfo_image_fields(memory, linker, off, linker_image, true)) {
      ++matches;
      candidate.base = off;
      candidate.size = off + sizeof(void*);
    }
  }
  if (matches != 1) return LayoutProbeResult::ImageMismatch;

  matches = 0;
  for (size_t off = 0; off + sizeof(struct link_map) + 1 <= scan_bytes; off += sizeof(void*)) {
    struct link_map lm{};
    struct link_map mm{};
    unsigned char called = 0;
    if (soinfo_link_map_fields(memory, linker, off, linker_image, lm) &&
        soinfo_link_map_fields(memory, main, off, main_image, mm) &&
        memory.text(reinterpret_cast<uintptr_t>(lm.l_name), linker_path) &&
        memory.field(linker, off + sizeof(lm), called) && called == 1) {
      ++matches;
      candidate.link_map = off;
      candidate.ctor = off + sizeof(lm);
    }
  }
  if (matches != 1) return LayoutProbeResult::LinkMapMismatch;

  auto scan_next_range = [&](size_t begin_off, size_t end_off) noexcept {
    matches = 0;
    for (size_t off = begin_off; off + sizeof(void*) <= end_off; off += sizeof(void*)) {
      uintptr_t next = 0;
      // solist and the debugger's link_map chain need not share the same order.
      if (memory.field(linker, off, next) && next != 0 &&
          (next == main || (vdso != 0 && next == vdso)) && next % alignof(void*) == 0 &&
          memory.covers(next, sizeof(void*))) {
        ++matches;
        candidate.next = off;
      }
    }
    if (matches == 0) {
      // Android 18+ places somain before solinker (somain -> solinker -> vdso); when vdso is
      // absent, solinker->next points to the first dependency while somain->next points to
      // solinker.
      for (size_t off = begin_off; off + sizeof(void*) <= end_off; off += sizeof(void*)) {
        uintptr_t main_next = 0;
        uintptr_t linker_next = 0;
        if (memory.field(main, off, main_next) && main_next == linker &&
            memory.field(linker, off, linker_next) &&
            (linker_next == 0 ||
             (linker_next % alignof(void*) == 0 && memory.covers(linker_next, sizeof(void*))))) {
          ++matches;
          candidate.next = off;
        }
      }
    }
  };
  const size_t primary_begin =
      candidate.size + sizeof(void*) <= scan_bytes ? candidate.size + sizeof(void*) : scan_bytes;
  const size_t primary_end = candidate.link_map <= scan_bytes ? candidate.link_map : scan_bytes;
  matches = 0;
  if (primary_begin < primary_end) scan_next_range(primary_begin, primary_end);
  if (matches == 0) {
    size_t fallback_matches = 0;
    size_t fallback_next = 0;
    scan_next_range(0, scan_bytes);
    if (matches == 1) {
      fallback_matches = 1;
      fallback_next = candidate.next;
    } else if (matches > 1 && primary_begin < primary_end) {
      // Retry outside the primary window only to report ambiguity accurately.
      fallback_matches = matches;
    }
    matches = fallback_matches;
    candidate.next = fallback_next;
  }
  if (matches != 1) return LayoutProbeResult::ListMismatch;
  out = candidate;
  return LayoutProbeResult::Valid;
}

}  // namespace yukilinker::bionic::detail
