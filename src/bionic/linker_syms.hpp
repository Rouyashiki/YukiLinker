// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#pragma once

#include <elf.h>
#include <limits.h>
#include <link.h>
#include <sys/mman.h>

#include <cstddef>
#include <cstdint>

#include "../../include/yukilinker.h"
#include "proc_maps.hpp"

namespace yukilinker::bionic::detail {

class LinkerSyms {
 public:
  LinkerSyms() noexcept = default;
  LinkerSyms(const LinkerSyms&) = delete;
  LinkerSyms& operator=(const LinkerSyms&) = delete;
  LinkerSyms(LinkerSyms&&) = delete;
  LinkerSyms& operator=(LinkerSyms&&) = delete;

  ~LinkerSyms();

  [[nodiscard]] bool init() noexcept;
  [[nodiscard]] bool init_runtime(const ProcMaps& maps,
                                  yukilinker_c_bionic_failure& failure) noexcept;

  [[nodiscard]] uintptr_t find(const char* prefix) const noexcept;
  [[nodiscard]] uintptr_t find_exact(const char* name, uint64_t& file_offset) const noexcept;

  [[nodiscard]] bool runtime_object(yukilinker_c_bionic_object& out) const noexcept;
  [[nodiscard]] const char* path() const noexcept { return path_; }

 private:
  static bool file_range_valid(uint64_t offset, uint64_t size, size_t file_size) noexcept;
  static bool valid_ident(const unsigned char* ident) noexcept;
  static bool valid_machine(ElfW(Half) machine) noexcept;
  [[nodiscard]] bool runtime_contains(uintptr_t address) const noexcept;
  [[nodiscard]] bool runtime_phdr_matches(const ElfW(Ehdr) * eh,
                                          const ElfW(Phdr) * phdr) const noexcept;
  [[nodiscard]] bool find_linker_base() noexcept;
  [[nodiscard]] bool map_and_parse() noexcept;

  uintptr_t load_bias_ = 0;
  const ElfW(Phdr) * runtime_phdr_ = nullptr;
  size_t runtime_phnum_ = 0;
  char path_[PATH_MAX]{};
  void* map_ = MAP_FAILED;
  size_t map_sz_ = 0;
  const ElfW(Sym) * symtab_ = nullptr;
  const char* strtab_ = nullptr;
  size_t strtab_sz_ = 0;
  size_t sym_cnt_ = 0;
  const ProcMaps* maps_ = nullptr;
  yukilinker_c_bionic_failure* failure_ = nullptr;
  yukilinker_c_bionic_identity identity_{};
  uintptr_t runtime_base_ = 0;
};

}  // namespace yukilinker::bionic::detail
