// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#pragma once

#include <sys/mman.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "../../include/yukilinker.h"

namespace yukilinker::bionic::detail {

struct ProcMapEntry {
  uintptr_t start = 0;
  uintptr_t end = 0;
  uint64_t offset = 0;
  uint64_t dev = 0;
  uint64_t inode = 0;
  int perms = 0;
  bool is_private = false;
};

class ProcMaps {
 public:
  ProcMaps() noexcept = default;
  ~ProcMaps();
  ProcMaps(const ProcMaps&) = delete;
  ProcMaps& operator=(const ProcMaps&) = delete;
  ProcMaps(ProcMaps&& other) noexcept;
  ProcMaps& operator=(ProcMaps&& other) noexcept;

  [[nodiscard]] bool push_back(const ProcMapEntry& entry) noexcept;
  void clear() noexcept;

  [[nodiscard]] const ProcMapEntry* begin() const noexcept { return entries_; }
  [[nodiscard]] const ProcMapEntry* end() const noexcept { return entries_ + size_; }
  [[nodiscard]] ProcMapEntry* begin() noexcept { return entries_; }
  [[nodiscard]] ProcMapEntry* end() noexcept { return entries_ + size_; }
  [[nodiscard]] size_t size() const noexcept { return size_; }
  [[nodiscard]] bool empty() const noexcept { return size_ == 0; }
  [[nodiscard]] const ProcMapEntry& back() const noexcept { return entries_[size_ - 1]; }

  void sort_by_start() noexcept;

 private:
  ProcMapEntry* entries_ = nullptr;
  size_t size_ = 0;
  size_t capacity_ = 0;
};

[[nodiscard]] inline bool add_address(uintptr_t base, uint64_t offset, uintptr_t& result) noexcept {
  if (offset > UINTPTR_MAX - base) return false;
  result = base + static_cast<uintptr_t>(offset);
  return true;
}

[[nodiscard]] inline bool identity_matches(const yukilinker_c_bionic_identity& id,
                                           const ProcMapEntry& entry) noexcept {
  return id.inode != 0 && id.device == entry.dev && id.inode == entry.inode;
}

[[nodiscard]] inline bool same_identity(const yukilinker_c_bionic_identity& left,
                                        const yukilinker_c_bionic_identity& right) noexcept {
  return left.inode != 0 && left.device == right.device && left.inode == right.inode;
}

[[nodiscard]] bool scan_proc_maps(ProcMaps& out, int* out_errno = nullptr) noexcept;

[[nodiscard]] bool mapped_range(const ProcMaps& maps, uintptr_t address, size_t size,
                                int permissions,
                                const yukilinker_c_bionic_identity* identity = nullptr,
                                const uint64_t* file_offset = nullptr) noexcept;

struct LayoutMemory {
  const ProcMaps& maps;

  [[nodiscard]] bool covers(uintptr_t address, size_t size, bool readable = true) const noexcept {
    return mapped_range(maps, address, size, readable ? PROT_READ : 0);
  }

  template <typename T>
  [[nodiscard]] bool read(uintptr_t address, T& value) const noexcept {
    if (!covers(address, sizeof(T))) return false;
    memcpy(&value, reinterpret_cast<const void*>(address), sizeof(T));
    return true;
  }

  template <typename T>
  [[nodiscard]] bool field(uintptr_t object, size_t offset, T& value) const noexcept {
    return offset <= UINTPTR_MAX - object && read(object + offset, value);
  }

  [[nodiscard]] bool text(uintptr_t address, const char* expected) const noexcept {
    if (expected == nullptr) return false;
    const size_t len = strlen(expected);
    if (len == SIZE_MAX || !covers(address, len + 1)) return false;
    return memcmp(reinterpret_cast<const void*>(address), expected, len + 1) == 0;
  }
};

}  // namespace yukilinker::bionic::detail
