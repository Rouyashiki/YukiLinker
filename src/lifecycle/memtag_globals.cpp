// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "../internal/runtime_model.hpp"
#if defined(__aarch64__)
#include <sys/syscall.h>
#endif

namespace yukilinker::internal {

#if defined(__aarch64__)
namespace {

constexpr int kProtMte = 0x20;
constexpr unsigned long kHwcap2Mte = 1UL << 18;
constexpr int kPrGetTaggedAddrCtrl = 56;
constexpr long kPrTaggedAddrEnable = 1L;

bool invalid_memtag(uintptr_t at) {
  return fail_no_errno(YUKILINKER_C_INVALID_ELF, YUKILINKER_C_METADATA, at);
}

bool overlaps(uintptr_t a, size_t an, uintptr_t b, size_t bn) {
  return an && bn && (a >= b ? a - b < bn : b - a < an);
}

bool metadata_target(ImageState* image, uintptr_t at, size_t bytes, uintptr_t descriptors,
                     size_t descriptor_bytes) {
  if (overlaps(at, bytes, descriptors, descriptor_bytes)) return true;
  const uintptr_t bias = reinterpret_cast<uintptr_t>(image->memory.bias);
  const auto touches = [&](const void* pointer, size_t size) {
    const auto address = reinterpret_cast<uintptr_t>(pointer);
    return pointer && address >= bias && overlaps(at, bytes, address - bias, size);
  };
  for (size_t i = 0; i < image->memory.program_header_count; ++i) {
    const auto& ph = image->memory.program_headers[i];
    if ((ph.p_type == PT_NOTE || ph.p_type == PT_DYNAMIC || ph.p_type == PT_TLS) &&
        overlaps(at, bytes, ph.p_vaddr, ph.p_memsz))
      return true;
  }
  const auto& symbols = image->symbols;
  if (touches(symbols.entries, symbols.count * sizeof(ElfW(Sym))) ||
      touches(symbols.strings, symbols.string_bytes) ||
      touches(symbols.versions, symbols.count * sizeof(ElfW(Half))) ||
      touches(image->lifecycle.init_array, image->lifecycle.init_count * sizeof(void*)) ||
      touches(image->lifecycle.fini_array, image->lifecycle.fini_count * sizeof(void*)) ||
      touches(image->relocations.packed, image->relocations.packed_bytes) ||
      touches(image->relocations.rel, image->relocations.rel_bytes) ||
      touches(image->relocations.plt, image->relocations.plt_bytes) ||
      touches(image->relocations.relr, image->relocations.relr_bytes))
    return true;
  if (symbols.sysv_hash) {
    const uint64_t size = (uint64_t{2} + symbols.sysv_hash[0] + symbols.sysv_hash[1]) * 4;
    if (size > SIZE_MAX || touches(symbols.sysv_hash, static_cast<size_t>(size))) return true;
  }
  if (symbols.gnu_hash) {
    if (symbols.gnu_hash[1] > symbols.count) return true;
    const uint64_t size = 16 + uint64_t(symbols.gnu_hash[2]) * sizeof(ElfW(Addr)) +
                          uint64_t(symbols.gnu_hash[0]) * 4 +
                          uint64_t(symbols.count - symbols.gnu_hash[1]) * 4;
    if (size > SIZE_MAX || touches(symbols.gnu_hash, static_cast<size_t>(size))) return true;
  }
  return false;
}

bool decode_uleb128(const uint8_t** cursor, const uint8_t* end, uint64_t* out) {
  uint64_t result = 0;
  unsigned shift = 0;
  const uint8_t* p = *cursor;
  while (p < end) {
    const uint8_t byte = *p++;
    if (shift == 63 && byte > 1) return false;
    result |= static_cast<uint64_t>(byte & 0x7fU) << shift;
    if ((byte & 0x80U) == 0) {
      *cursor = p;
      *out = result;
      return true;
    }
    shift += 7;
    if (shift > 63) return false;
  }
  return false;
}

bool host_has_mte_instructions() {
  if ((getauxval(AT_HWCAP2) & kHwcap2Mte) == 0) return false;
  const long ctrl = syscall(__NR_prctl, kPrGetTaggedAddrCtrl, 0, 0, 0, 0);
  return ctrl >= 0 && (ctrl & kPrTaggedAddrEnable) != 0;
}

bool host_has_mte_tagging() {
  if ((getauxval(AT_HWCAP2) & kHwcap2Mte) == 0) return false;
  const long ctrl = syscall(__NR_prctl, kPrGetTaggedAddrCtrl, 0, 0, 0, 0);
  return ctrl >= 0 && (ctrl & kPrTaggedAddrEnable) != 0 && (ctrl & 6L) != 0 &&
         ((ctrl >> 3) & 0xfffeL) != 0;
}

__attribute__((no_sanitize("memtag"))) bool host_has_mte_stack() {
  if (!host_has_mte_instructions()) return false;
  alignas(16) uint8_t granule[16]{};
  const uintptr_t base = untag_address(reinterpret_cast<uintptr_t>(granule));
  uintptr_t saved = base;
  asm volatile(
      ".arch_extension memtag\n"
      "ldg %0, [%1]\n"
      : "+r"(saved)
      : "r"(base)
      : "memory");
  const uintptr_t test_tagged = base | (uintptr_t{1} << 56);
  uintptr_t readback = base;
  asm volatile(
      ".arch_extension memtag\n"
      "stg %1, [%2]\n"
      "ldg %0, [%2]\n"
      "stg %3, [%2]\n"
      : "+r"(readback)
      : "r"(test_tagged), "r"(base), "r"(saved)
      : "memory");
  return ((readback >> 56) & 0xfU) == 1U;
}

bool enable_writable_segments_mte(ImageState* image) {
  auto& memory = image->memory;
  for (size_t i = 0; i < memory.program_header_count; ++i) {
    const ElfW(Phdr) & ph = memory.program_headers[i];
    if (ph.p_type != PT_LOAD || ph.p_memsz == 0 || (ph.p_flags & (PF_R | PF_W)) != (PF_R | PF_W))
      continue;
    const uintptr_t segment_page = page_floor(ph.p_vaddr);
    const size_t page_prefix = static_cast<size_t>(ph.p_vaddr - segment_page);
    uintptr_t memory_end = 0;
    if (!page_ceil(page_prefix + ph.p_memsz, &memory_end))
      return fail_no_errno(YUKILINKER_C_INVALID_ELF, YUKILINKER_C_PROTECTION,
                           program_header_file_offset(memory, i));
    const size_t mapped_len = static_cast<size_t>(memory_end);
    void* destination = memory.bias + segment_page;
    if (mprotect(destination, mapped_len, PROT_READ | PROT_WRITE | kProtMte) == 0) continue;
    if (!memory.file_backed) return fail_errno(YUKILINKER_C_PROTECTION, errno);

    // Regular filesystem mappings lack VM_MTE_ALLOWED; copy into a private anonymous mapping
    // at the same fixed address range so MTE allocation tags can be stored.
    void* staging =
        mmap(nullptr, mapped_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (staging == MAP_FAILED) return fail_errno(YUKILINKER_C_PROTECTION, errno);
    memcpy(staging, destination, mapped_len);
    void* remapped = mmap(destination, mapped_len, PROT_READ | PROT_WRITE | kProtMte,
                          MAP_FIXED | MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (remapped == MAP_FAILED) {
      const int saved_errno = errno;
      (void)munmap(staging, mapped_len);
      return fail_errno(YUKILINKER_C_PROTECTION, saved_errno);
    }
    memcpy(destination, staging, mapped_len);
    (void)munmap(staging, mapped_len);
  }
  return true;
}

}  // namespace
#endif  // defined(__aarch64__)

bool validate_memtag(ImageState* image) {
#if defined(__aarch64__)
  const auto& lifecycle = image->lifecycle;
  if (lifecycle.has_memtag_globals != lifecycle.has_memtag_globalssz) return invalid_memtag(0);
  if (lifecycle.memtag_globals_bytes != 0) {
    if (!lifecycle.memtag_globals) return invalid_memtag(0);
    const uintptr_t bias = reinterpret_cast<uintptr_t>(image->memory.bias);
    const uintptr_t stream_addr = reinterpret_cast<uintptr_t>(lifecycle.memtag_globals);
    if (stream_addr < bias) return invalid_memtag(0);
    const uintptr_t descriptors_vaddr = stream_addr - bias;
    const uint8_t* cursor = lifecycle.memtag_globals;
    const uint8_t* const end = cursor + lifecycle.memtag_globals_bytes;
    uintptr_t current_vaddr = 0;
    while (cursor < end) {
      const uintptr_t entry_vaddr =
          descriptors_vaddr + static_cast<size_t>(cursor - lifecycle.memtag_globals);
      uint64_t header = 0;
      if (!decode_uleb128(&cursor, end, &header) || (header >> 63) != 0)
        return invalid_memtag(entry_vaddr);
      const uint64_t step = (header << 1) & ~uint64_t{0xf};
      uint64_t granules = header & 7U;
      if (granules == 0) {
        uint64_t extra = 0;
        if (!decode_uleb128(&cursor, end, &extra) || extra == UINT64_MAX)
          return invalid_memtag(entry_vaddr);
        granules = extra + 1;
      }
      if (granules > (UINT64_MAX >> 4) || (granules << 4) > SIZE_MAX)
        return invalid_memtag(entry_vaddr);
      const size_t bytes = static_cast<size_t>(granules << 4);
      uint64_t target_vaddr = 0;
      uint64_t next_vaddr = 0;
      if (__builtin_add_overflow(static_cast<uint64_t>(current_vaddr), step, &target_vaddr) ||
          target_vaddr > UINTPTR_MAX || (target_vaddr & 0xfU) != 0 ||
          __builtin_add_overflow(target_vaddr, static_cast<uint64_t>(bytes), &next_vaddr) ||
          next_vaddr > UINTPTR_MAX)
        return invalid_memtag(entry_vaddr);
      const auto target = static_cast<uintptr_t>(target_vaddr);
      if (!elf::segment_contains(image->memory.program_headers, image->memory.program_header_count,
                                 target, bytes, PF_R | PF_W) ||
          runtime_pointer<uint8_t>(image, target, bytes) == nullptr ||
          metadata_target(image, target, bytes, descriptors_vaddr, lifecycle.memtag_globals_bytes))
        return invalid_memtag(entry_vaddr);
      current_vaddr = static_cast<uintptr_t>(next_vaddr);
    }
  }

  // Structural checks come first so corrupt descriptors always fail with INVALID_ELF.
  // Host capability checks follow without mutating process-wide prctl state.
  if (lifecycle.memtag_stack &&
      (!host_has_mte_instructions() || (host_has_mte_tagging() && !host_has_mte_stack())))
    return fail(YUKILINKER_C_UNSUPPORTED, YUKILINKER_C_PROTECTION, "DT_AARCH64_MEMTAG_STACK");
  if (lifecycle.memtag_globals_bytes != 0 && !host_has_mte_instructions())
    return fail(YUKILINKER_C_UNSUPPORTED, YUKILINKER_C_PROTECTION, "DT_AARCH64_MEMTAG_GLOBALS");
#else
  (void)image;
#endif
  return true;
}

__attribute__((no_sanitize("memtag"))) bool prepare_memtag_globals(ImageState* image) {
#if defined(__aarch64__)
  auto& lifecycle = image->lifecycle;
  if (lifecycle.memtag_globals_tagged || lifecycle.memtag_globals_bytes == 0) return true;
  if (!host_has_mte_instructions())
    return fail(YUKILINKER_C_UNSUPPORTED, YUKILINKER_C_PROTECTION, "DT_AARCH64_MEMTAG_GLOBALS");
  if (!host_has_mte_tagging()) return true;
  if (!enable_writable_segments_mte(image)) return false;

  const uintptr_t bias = reinterpret_cast<uintptr_t>(image->memory.bias);
  const uint8_t* cursor = lifecycle.memtag_globals;
  const uint8_t* const end = cursor + lifecycle.memtag_globals_bytes;
  uintptr_t current_vaddr = 0;
  uintptr_t exclude_mask = 1U;
  while (cursor < end) {
    uint64_t header = 0;
    if (!decode_uleb128(&cursor, end, &header))
      return fail_no_errno(YUKILINKER_C_INVALID_ELF, YUKILINKER_C_METADATA);
    const uint64_t step = (header << 1) & ~uint64_t{0xf};
    uint64_t granules = header & 7U;
    if (granules == 0) {
      uint64_t extra = 0;
      if (!decode_uleb128(&cursor, end, &extra) || extra == UINT64_MAX)
        return fail_no_errno(YUKILINKER_C_INVALID_ELF, YUKILINKER_C_METADATA);
      granules = extra + 1;
    }
    const uintptr_t target_vaddr = current_vaddr + static_cast<uintptr_t>(step);
    const uintptr_t base_addr = bias + target_vaddr;
    uintptr_t tagged_addr = base_addr;
    asm volatile(
        ".arch_extension memtag\n"
        "irg %0, %1, %2\n"
        : "=r"(tagged_addr)
        : "r"(base_addr), "r"(exclude_mask));
    const unsigned tag = static_cast<unsigned>((tagged_addr >> 56) & 0xfU);
    exclude_mask = (uintptr_t{1} << tag) | uintptr_t{1};
    uintptr_t cursor_tagged = tagged_addr;
    for (uint64_t g = 0; g < granules; ++g) {
      asm volatile(
          ".arch_extension memtag\n"
          "stg %0, [%0], #16\n"
          : "+r"(cursor_tagged)
          :
          : "memory");
    }
    current_vaddr = target_vaddr + static_cast<uintptr_t>(granules << 4);
  }
  lifecycle.memtag_globals_tagged = true;
#else
  (void)image;
#endif
  return true;
}

uintptr_t apply_memtag_global_tag(const ImageState* provider, uintptr_t probe_address,
                                  uintptr_t untagged_address) {
#if defined(__aarch64__)
  if (!provider || !provider->lifecycle.memtag_globals_tagged) return untagged_address;
  const uintptr_t clean_probe = untag_address(probe_address);
  const uintptr_t clean_target = untag_address(untagged_address);
  const uintptr_t bias = reinterpret_cast<uintptr_t>(provider->memory.bias);
  if (clean_probe < bias) return untagged_address;
  const uintptr_t offset = clean_probe - bias;
  const auto& set = provider->relocations;
  size_t low = 0;
  size_t high = set.writable_count;
  while (low < high) {
    const size_t mid = low + (high - low) / 2;
    if (set.writable[mid].begin <= offset)
      low = mid + 1;
    else
      high = mid;
  }
  if (low == 0 || offset >= set.writable[low - 1].end) return untagged_address;
  if (!address_space_contains(provider->memory, reinterpret_cast<const void*>(clean_probe), 1))
    return untagged_address;
  const uintptr_t ldg_input = clean_probe & ~uintptr_t{0xf};
  uintptr_t tagged = ldg_input;
  asm volatile(
      ".arch_extension memtag\n"
      "ldg %0, [%1]\n"
      : "+r"(tagged)
      : "r"(ldg_input)
      : "memory");
  return (tagged & ~UINT64_C(0x00ffffffffffffff)) | clean_target;
#else
  (void)provider;
  (void)probe_address;
  return untagged_address;
#endif
}

}  // namespace yukilinker::internal
