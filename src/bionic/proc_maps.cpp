// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "proc_maps.hpp"

#include <errno.h>
#include <sys/sysmacros.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <utility>

namespace yukilinker::bionic::detail {
namespace {

bool is_space(char value) noexcept {
  return value == ' ' || value == '\t' || value == '\n' || value == '\r' || value == '\f' ||
         value == '\v';
}

bool skip_sep(const char*& cursor, const char* end) noexcept {
  if (cursor == end || !is_space(*cursor)) return false;
  do {
    ++cursor;
  } while (cursor != end && is_space(*cursor));
  return true;
}

bool consume_char(const char*& cursor, const char* end, char expected) noexcept {
  if (cursor == end || *cursor != expected) return false;
  ++cursor;
  return true;
}

template <typename T>
bool parse_uint(const char*& cursor, const char* end, T& value, int base) noexcept {
  uint64_t acc = 0;
  const char* const start = cursor;
  const uint64_t limit = std::numeric_limits<T>::max();
  const uint64_t b = static_cast<uint64_t>(base);
  while (cursor < end) {
    const char ch = *cursor;
    uint64_t digit = b;
    if (ch >= '0' && ch <= '9') {
      digit = static_cast<uint64_t>(ch - '0');
    } else if (base == 16 && ch >= 'a' && ch <= 'f') {
      digit = static_cast<uint64_t>(ch - 'a') + 10U;
    } else if (base == 16 && ch >= 'A' && ch <= 'F') {
      digit = static_cast<uint64_t>(ch - 'A') + 10U;
    }
    if (digit >= b) break;
    if (acc > (limit - digit) / b) return false;
    acc = (acc * b) + digit;
    ++cursor;
  }
  if (cursor == start) return false;
  value = static_cast<T>(acc);
  return true;
}

bool parse_maps_line(const char* line, size_t length, ProcMapEntry& out) noexcept {
  const char* cursor = line;
  const char* end = line + length;
  uintptr_t begin = 0;
  uintptr_t limit = 0;
  uint64_t offset = 0;
  uint64_t inode = 0;
  unsigned major_id = 0;
  unsigned minor_id = 0;
  if (!parse_uint(cursor, end, begin, 16) || !consume_char(cursor, end, '-') ||
      !parse_uint(cursor, end, limit, 16) || begin >= limit || !skip_sep(cursor, end) ||
      end - cursor < 4)
    return false;
  const char r = cursor[0];
  const char w = cursor[1];
  const char x = cursor[2];
  const char p = cursor[3];
  if ((r != 'r' && r != '-') || (w != 'w' && w != '-') || (x != 'x' && x != '-') ||
      (p != 'p' && p != 's'))
    return false;
  cursor += 4;
  if (!skip_sep(cursor, end) || !parse_uint(cursor, end, offset, 16) || !skip_sep(cursor, end) ||
      !parse_uint(cursor, end, major_id, 16) || !consume_char(cursor, end, ':') ||
      !parse_uint(cursor, end, minor_id, 16) || !skip_sep(cursor, end) ||
      !parse_uint(cursor, end, inode, 10))
    return false;
  if (cursor != end && !skip_sep(cursor, end)) return false;
  if (end != cursor && end[-1] == '\n') --end;
  for (const char* it = cursor; it != end; ++it)
    if (*it == '\0') return false;
  out.start = begin;
  out.end = limit;
  out.perms = (r == 'r' ? PROT_READ : 0) | (w == 'w' ? PROT_WRITE : 0) | (x == 'x' ? PROT_EXEC : 0);
  out.is_private = (p == 'p');
  out.offset = offset;
  out.dev = static_cast<uint64_t>(makedev(major_id, minor_id));
  out.inode = inode;
  return true;
}

}  // namespace

ProcMaps::~ProcMaps() { std::free(entries_); }

ProcMaps::ProcMaps(ProcMaps&& other) noexcept
    : entries_(std::exchange(other.entries_, nullptr)),
      size_(std::exchange(other.size_, 0)),
      capacity_(std::exchange(other.capacity_, 0)) {}

ProcMaps& ProcMaps::operator=(ProcMaps&& other) noexcept {
  if (this != &other) {
    std::free(entries_);
    entries_ = std::exchange(other.entries_, nullptr);
    size_ = std::exchange(other.size_, 0);
    capacity_ = std::exchange(other.capacity_, 0);
  }
  return *this;
}

bool ProcMaps::push_back(const ProcMapEntry& entry) noexcept {
  if (size_ == capacity_) {
    constexpr size_t kMax = std::numeric_limits<ptrdiff_t>::max() / sizeof(ProcMapEntry);
    if (capacity_ >= kMax) return false;
    size_t next = capacity_ == 0 ? 64 : (capacity_ > kMax / 2 ? kMax : capacity_ * 2);
    auto* grown = static_cast<ProcMapEntry*>(std::realloc(entries_, next * sizeof(ProcMapEntry)));
    if (grown == nullptr) return false;
    entries_ = grown;
    capacity_ = next;
  }
  entries_[size_++] = entry;
  return true;
}

void ProcMaps::clear() noexcept { size_ = 0; }

void ProcMaps::sort_by_start() noexcept {
  if (size_ > 1) {
    std::sort(entries_, entries_ + size_,
              [](const ProcMapEntry& a, const ProcMapEntry& b) { return a.start < b.start; });
  }
}

bool scan_proc_maps(ProcMaps& out, int* out_errno) noexcept {
  constexpr int kMaxAttempts = 4;
  char* line = nullptr;
  size_t capacity = 0;
  int failure = 0;
  for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
    out.clear();
    errno = 0;
    FILE* stream = fopen("/proc/self/maps", "re");
    if (stream == nullptr) {
      failure = errno != 0 ? errno : EIO;
      break;
    }
    failure = 0;
    bool retry = false;
    for (;;) {
      errno = 0;
      const ssize_t length = getline(&line, &capacity, stream);
      const int read_error = errno;
      const bool failed = ferror(stream) != 0;
      if (failed || length < 0) {
        if (failed || !feof(stream)) failure = read_error != 0 ? read_error : EIO;
        break;
      }
      ProcMapEntry entry{};
      if (!parse_maps_line(line, static_cast<size_t>(length), entry)) {
        failure = EINVAL;
        break;
      }
      if (!out.empty() && entry.start < out.back().end) {
        // Concurrent VMA changes can make seq_file restart out of order.
        failure = EINVAL;
        retry = true;
        break;
      }
      if (!out.push_back(entry)) {
        failure = ENOMEM;
        break;
      }
    }
    if (fclose(stream) != 0 && failure == 0) failure = errno != 0 ? errno : EIO;
    if (!retry || attempt + 1 >= kMaxAttempts) break;
  }
  std::free(line);
  if (out_errno != nullptr) *out_errno = failure;
  if (failure != 0) {
    out.clear();
    return false;
  }
  return true;
}

bool mapped_range(const ProcMaps& maps, uintptr_t address, size_t size, int permissions,
                  const yukilinker_c_bionic_identity* identity,
                  const uint64_t* file_offset) noexcept {
  uintptr_t end = 0;
  if (address == 0 || size == 0 || !add_address(address, size, end)) return false;
  uintptr_t cursor = address;
  for (const auto& map : maps) {
    if (map.end <= cursor) continue;
    if (map.start > cursor || (map.perms & permissions) != permissions ||
        (identity != nullptr && !identity_matches(*identity, map)))
      return false;
    if (file_offset != nullptr) {
      const uint64_t relative = cursor - address;
      const uint64_t in_map = cursor - map.start;
      if (relative > UINT64_MAX - *file_offset || in_map > UINT64_MAX - map.offset ||
          *file_offset + relative != map.offset + in_map)
        return false;
    }
    if (map.end >= end) return true;
    cursor = map.end;
  }
  return false;
}

}  // namespace yukilinker::bionic::detail
