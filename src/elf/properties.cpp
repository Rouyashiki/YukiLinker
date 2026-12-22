// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "../internal/runtime_model.hpp"

namespace yukilinker::internal {
namespace {

constexpr uint32_t kGnuProperty = 0x6474e553;
#if defined(__arm__) || defined(__aarch64__)
constexpr uint32_t kFeatureAnd = GNU_PROPERTY_AARCH64_FEATURE_1_AND;
#if defined(__aarch64__)
constexpr uint32_t kBti = 1;
constexpr uint32_t kPac = 2;
#endif
#elif defined(__riscv) && __riscv_xlen == 64
// GNU_PROPERTY_RISCV_FEATURE_1_AND (RISC-V ELF psABI; omitted from NDK 30 elf.h).
constexpr uint32_t kFeatureAnd = 0xc0000000;
#else
constexpr uint32_t kFeatureAnd = GNU_PROPERTY_X86_FEATURE_1_AND;
#endif

uint32_t word(const uint8_t* source) {
  uint32_t value;
  memcpy(&value, source, sizeof(value));
  return value;
}

// Properties describe loaded bytes. Require their file and virtual ranges to name the same
// readable PT_LOAD contents; do not trust a second, conflicting copy of the note in the file.
bool loaded_note(const SourceLayout& layout, const ElfW(Phdr) & note) {
  for (size_t i = 0; i < layout.program_header_count; ++i) {
    const auto& load = layout.program_headers[i];
    if (load.p_type != PT_LOAD || !(load.p_flags & PF_R) || note.p_vaddr < load.p_vaddr) continue;
    const auto relative = note.p_vaddr - load.p_vaddr;
    if (elf::range(load.p_filesz, relative, note.p_filesz) &&
        note.p_offset == load.p_offset + relative)
      return true;
  }
  return false;
}

}  // namespace

int bti_protection() {
#if defined(__aarch64__)
  // HWCAP2_BTI: GNU FEATURE_1_BTI advertises compatibility, not a CPU requirement. Match
  // Bionic's capability gate; when enabled, a refused protection change never falls back.
  return (getauxval(AT_HWCAP2) & (1UL << 17)) ? 0x10 /* PROT_BTI */ : 0;
#else
  return 0;
#endif
}

bool inspect_properties(const void* source, size_t file_size, SourceLayout* layout) {
#if defined(__aarch64__)
  bool have_bti_feature = false;
  bool bti_ok = true;
#endif
  for (size_t i = 0; i < layout->program_header_count; ++i) {
    const auto& ph = layout->program_headers[i];
    if (ph.p_type == PT_GNU_STACK && (ph.p_flags & PF_X)) {
      const uint64_t header_offset = layout->header->e_phoff + i * sizeof(ph);
      return fail(YUKILINKER_C_UNSUPPORTED, YUKILINKER_C_PROTECTION, "PT_GNU_STACK(PF_X)", nullptr,
                  header_offset);
    }
    if (ph.p_type != kGnuProperty) continue;
    // Match Bionic's FindGnuPropertySection: missing, unmapped, truncated, or zeroed
    // PT_GNU_PROPERTY segments clear BTI eligibility without failing dlopen.
    if (ph.p_filesz < 16 || ph.p_filesz > ph.p_memsz || (ph.p_offset % 4) != 0 ||
        (ph.p_vaddr % 4) != 0 || !elf::range(file_size, ph.p_offset, ph.p_filesz) ||
        !loaded_note(*layout, ph)) {
#if defined(__aarch64__)
      bti_ok = false;
#endif
      continue;
    }
    constexpr size_t alignment = sizeof(ElfW(Addr));
    const auto* seg = static_cast<const uint8_t*>(source) + ph.p_offset;
    size_t note_at = 0;
    while (note_at < ph.p_filesz) {
      const size_t remaining = ph.p_filesz - note_at;
      if (remaining < 16) {
        bool all_zero = note_at != 0;
        for (size_t k = 0; all_zero && k < remaining; ++k) all_zero = seg[note_at + k] == 0;
        if (!all_zero) {
#if defined(__aarch64__)
          bti_ok = false;
#endif
        }
        break;
      }
      const uint32_t namesz = word(seg + note_at);
      const uint32_t descsz = word(seg + note_at + 4);
      const uint32_t ntype = word(seg + note_at + 8);
      if (namesz == 0 && descsz == 0 && ntype == 0) {
        if (note_at == 0) {
#if defined(__aarch64__)
          bti_ok = false;
#endif
        }
        break;
      }
      if (namesz != 4 || ntype != 5 || memcmp(seg + note_at + 12, "GNU", 4) != 0 ||
          descsz > remaining - 16) {
#if defined(__aarch64__)
        bti_ok = false;
#endif
        break;
      }
      const uint8_t* desc = seg + note_at + 16;
      size_t prop_at = 0;
      bool prop_bad = false;
      while (prop_at < descsz) {
        if (descsz - prop_at < 8) {
          prop_bad = true;
          break;
        }
        const uint32_t type = word(desc + prop_at);
        const uint32_t size = word(desc + prop_at + 4);
        // Use subtraction before rounding to keep a malicious pr_datasz from overflowing on LP32.
        if (size > descsz - prop_at - 8) {
          prop_bad = true;
          break;
        }
        const uint64_t step = (uint64_t{8} + size + alignment - 1) & ~(uint64_t{alignment} - 1);
        if (step > descsz - prop_at) {
          prop_bad = true;
          break;
        }
        if (type == kFeatureAnd) {
          if (size != 4) {
            prop_bad = true;
            break;
          }
          const uint32_t features = word(desc + prop_at + 8);
          const uint64_t offset = ph.p_offset + note_at + 16 + prop_at;
#if defined(__aarch64__)
          // PAC return-address hints need no loader fixups. GCS and future feature bits have no
          // private runtime contract yet, so explicitly refuse them instead of dropping them.
          if (features & ~(kBti | kPac))
            return fail(YUKILINKER_C_UNSUPPORTED, YUKILINKER_C_PROTECTION,
                        features & 4 ? "GNU_PROPERTY_AARCH64_FEATURE_1_GCS"
                                     : "GNU_PROPERTY_AARCH64_FEATURE_1_AND",
                        nullptr, offset);
          have_bti_feature = true;
          bti_ok = bti_ok && ((features & kBti) != 0);
#elif defined(__arm__)
          if (features)
            return fail_no_errno(YUKILINKER_C_UNSUPPORTED, YUKILINKER_C_PROTECTION, offset);
#elif defined(__riscv) && __riscv_xlen == 64
          // RISC-V Zicfilp/Zicfiss and future feature bits have no private runtime contract yet.
          if (features)
            return fail(YUKILINKER_C_UNSUPPORTED, YUKILINKER_C_PROTECTION,
                        "GNU_PROPERTY_RISCV_FEATURE_1_AND", nullptr, offset);
#else
          // IBT and shadow-stack bits describe compatible code. The host selects process CET
          // policy; loading an image must not enable either feature on the current thread.
          if (features & ~(GNU_PROPERTY_X86_FEATURE_1_IBT | GNU_PROPERTY_X86_FEATURE_1_SHSTK))
            return fail(YUKILINKER_C_UNSUPPORTED, YUKILINKER_C_PROTECTION,
                        "GNU_PROPERTY_X86_FEATURE_1_AND", nullptr, offset);
#endif
        }
        prop_at += static_cast<size_t>(step);
      }
      if (prop_bad) {
#if defined(__aarch64__)
        bti_ok = false;
#endif
        break;
      }
      const uint64_t desc_aligned = (uint64_t{descsz} + alignment - 1) & ~(uint64_t{alignment} - 1);
      if (desc_aligned > remaining - 16) break;
      note_at += static_cast<size_t>(16 + desc_aligned);
    }
  }
#if defined(__aarch64__)
  layout->bti_compatible = have_bti_feature && bti_ok;
#endif
  return true;
}

}  // namespace yukilinker::internal
