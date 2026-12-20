// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <limits>
#include <string_view>

#include "../../include/yukilinker.h"
#include "bionic_internal.hpp"
#include "proc_maps.hpp"

#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif
#ifndef PR_SET_VMA_ANON_NAME
#define PR_SET_VMA_ANON_NAME 0
#endif
#if defined(__aarch64__) && !defined(PROT_MTE)
#define PROT_MTE 0x20
#endif

namespace yukilinker::bionic::detail {
namespace {

struct MapRange {
  uintptr_t start = 0;
  uintptr_t end = 0;
  int prot = 0;
  size_t readable_bytes = std::numeric_limits<size_t>::max();
};

class MapRangeList {
 public:
  MapRangeList() noexcept = default;
  ~MapRangeList() { std::free(data_); }
  MapRangeList(const MapRangeList&) = delete;
  MapRangeList& operator=(const MapRangeList&) = delete;

  [[nodiscard]] bool push_back(const MapRange& range) noexcept {
    if (size_ == cap_) {
      constexpr size_t kMax = std::numeric_limits<ptrdiff_t>::max() / sizeof(MapRange);
      if (cap_ >= kMax) return false;
      const size_t next = cap_ == 0 ? 16 : (cap_ > kMax / 2 ? kMax : cap_ * 2);
      auto* grown = static_cast<MapRange*>(std::realloc(data_, next * sizeof(MapRange)));
      if (grown == nullptr) return false;
      data_ = grown;
      cap_ = next;
    }
    data_[size_++] = range;
    return true;
  }

  [[nodiscard]] const MapRange* data() const noexcept { return data_; }
  [[nodiscard]] size_t size() const noexcept { return size_; }

 private:
  MapRange* data_ = nullptr;
  size_t size_ = 0;
  size_t cap_ = 0;
};

#if defined(__aarch64__)
[[nodiscard]] bool parse_hex_field(const char*& p, uintptr_t& out) noexcept {
  uintptr_t val = 0;
  const char* begin = p;
  while (*p != '\0') {
    const char c = *p;
    uintptr_t digit = 0;
    if (c >= '0' && c <= '9')
      digit = static_cast<uintptr_t>(c - '0');
    else if (c >= 'a' && c <= 'f')
      digit = static_cast<uintptr_t>(c - 'a') + 10U;
    else if (c >= 'A' && c <= 'F')
      digit = static_cast<uintptr_t>(c - 'A') + 10U;
    else
      break;
    if (val > (UINTPTR_MAX - digit) >> 4) return false;
    val = (val << 4) | digit;
    ++p;
  }
  if (p == begin) return false;
  out = val;
  return true;
}

[[nodiscard]] bool vma_has_mte_flag(uintptr_t target_start, uintptr_t target_end) noexcept {
  FILE* fp = fopen("/proc/self/smaps", "re");
  if (fp == nullptr) return false;
  char* line = nullptr;
  size_t cap = 0;
  bool in_target = false;
  bool has_mte = false;
  while (getline(&line, &cap, fp) >= 0) {
    const char* p = line;
    uintptr_t start = 0;
    uintptr_t end = 0;
    bool header = parse_hex_field(p, start) && *p == '-';
    if (header) {
      ++p;
      header = parse_hex_field(p, end) && (*p == ' ' || *p == '\t');
    }
    if (header) {
      if (in_target) break;
      in_target = (start == target_start && end == target_end);
      continue;
    }
    if (!in_target) continue;
    if (strncmp(line, "VmFlags:", 8) == 0) {
      const char* tok = line + 8;
      while (*tok != '\0' && *tok != '\n' && *tok != '\r') {
        while (*tok == ' ' || *tok == '\t') ++tok;
        if (*tok == '\0' || *tok == '\n' || *tok == '\r') break;
        const char* tok_start = tok;
        while (*tok != '\0' && *tok != ' ' && *tok != '\t' && *tok != '\n' && *tok != '\r') ++tok;
        if (tok - tok_start == 2 && tok_start[0] == 'm' && tok_start[1] == 't') {
          has_mte = true;
          break;
        }
      }
      break;
    }
  }
  std::free(line);
  (void)fclose(fp);
  return has_mte;
}
#endif

[[nodiscard]] int enrich_prot(uintptr_t start, uintptr_t end, int prot) noexcept {
#if defined(__aarch64__)
  if (vma_has_mte_flag(start, end)) prot |= PROT_MTE;
#else
  (void)start;
  (void)end;
#endif
  return prot;
}

struct ParsedMapLine {
  uintptr_t start = 0;
  uintptr_t end = 0;
  uint64_t offset = 0;
  uint64_t dev = 0;
  uint64_t inode = 0;
  int prot = 0;
  bool is_private = false;
  std::string_view path;
};

[[nodiscard]] bool parse_maps_columns(const char* line, size_t len, ParsedMapLine& out) noexcept {
  unsigned long long raw_start = 0;
  unsigned long long raw_end = 0;
  unsigned long long raw_offset = 0;
  unsigned int major = 0;
  unsigned int minor = 0;
  unsigned long long raw_inode = 0;
  char perms[5] = {};
  int after_inode = 0;
  if (sscanf(line, "%llx-%llx %4s %llx %x:%x %llu%n", &raw_start, &raw_end, perms, &raw_offset,
             &major, &minor, &raw_inode, &after_inode) < 7)
    return false;
  const size_t bounded_len = strnlen(line, len);
  const size_t after_off = static_cast<size_t>(after_inode);
  if (raw_end <= raw_start || raw_end > UINTPTR_MAX || after_inode <= 0 || after_off > bounded_len)
    return false;
  size_t idx = after_off;
  while (idx < bounded_len && (line[idx] == ' ' || line[idx] == '\t')) ++idx;
  size_t end_idx = bounded_len;
  while (end_idx > idx && (line[end_idx - 1] == '\n' || line[end_idx - 1] == '\r')) --end_idx;
  out.start = static_cast<uintptr_t>(raw_start);
  out.end = static_cast<uintptr_t>(raw_end);
  out.offset = static_cast<uint64_t>(raw_offset);
  out.dev = static_cast<uint64_t>(makedev(major, minor));
  out.inode = static_cast<uint64_t>(raw_inode);
  out.prot = (perms[0] == 'r' ? PROT_READ : 0) | (perms[1] == 'w' ? PROT_WRITE : 0) |
             (perms[2] == 'x' ? PROT_EXEC : 0);
  out.is_private = (perms[3] == 'p');
  out.path = std::string_view(line + idx, end_idx - idx);
  return true;
}

[[nodiscard]] uint64_t compute_safe_file_end(const struct stat& st, size_t pg) noexcept {
  if (!S_ISREG(st.st_mode) || st.st_size < 0) return std::numeric_limits<uint64_t>::max();
  const uint64_t file_bytes = static_cast<uint64_t>(st.st_size);
  if (file_bytes == 0) return 0;
  const uint64_t step = pg != 0 ? static_cast<uint64_t>(pg) : 4096U;
  if (file_bytes > std::numeric_limits<uint64_t>::max() - (step - 1U))
    return std::numeric_limits<uint64_t>::max();
  return (file_bytes + (step - 1U)) & ~(step - 1U);
}

[[nodiscard]] size_t compute_readable_bytes(uint64_t entry_offset, size_t span,
                                            uint64_t safe_file_end) noexcept {
  if (entry_offset >= safe_file_end) return 0;
  if (safe_file_end - entry_offset < span) return static_cast<size_t>(safe_file_end - entry_offset);
  return span;
}

class FileEndCache {
 public:
  [[nodiscard]] uint64_t lookup(uint64_t dev, uint64_t inode, std::string_view path,
                                size_t pg) noexcept {
    if (inode == 0 || path.empty() || path.front() != '/')
      return std::numeric_limits<uint64_t>::max();
    for (size_t i = 0; i < count_; ++i) {
      if (entries_[i].dev == dev && entries_[i].inode == inode) return entries_[i].safe_file_end;
    }
    uint64_t safe_end = std::numeric_limits<uint64_t>::max();
    char path_buf[4096];
    if (path.size() < sizeof(path_buf)) {
      memcpy(path_buf, path.data(), path.size());
      path_buf[path.size()] = '\0';
      struct stat st{};
      if (stat(path_buf, &st) == 0 && static_cast<uint64_t>(st.st_dev) == dev &&
          static_cast<uint64_t>(st.st_ino) == inode) {
        safe_end = compute_safe_file_end(st, pg);
      }
    }
    if (count_ < std::size(entries_)) {
      entries_[count_++] = {dev, inode, safe_end};
    }
    return safe_end;
  }

 private:
  struct Entry {
    uint64_t dev = 0;
    uint64_t inode = 0;
    uint64_t safe_file_end = std::numeric_limits<uint64_t>::max();
  };
  Entry entries_[32]{};
  size_t count_ = 0;
};

[[nodiscard]] bool starts_with(std::string_view sv, std::string_view prefix) noexcept {
  return sv.size() >= prefix.size() && std::memcmp(sv.data(), prefix.data(), prefix.size()) == 0;
}

[[nodiscard]] bool ends_with(std::string_view sv, std::string_view suffix) noexcept {
  return sv.size() >= suffix.size() &&
         std::memcmp(sv.data() + (sv.size() - suffix.size()), suffix.data(), suffix.size()) == 0;
}

[[nodiscard]] std::string_view strip_deleted_suffix(std::string_view path) noexcept {
  constexpr std::string_view kDeleted = " (deleted)";
  if (path.size() > kDeleted.size() && ends_with(path, kDeleted)) {
    path.remove_suffix(kDeleted.size());
  }
  return path;
}

[[nodiscard]] std::string_view extract_compat_anon_target(std::string_view vma_path) noexcept {
  constexpr std::string_view kPrefix18 = "[anon:16k:";
  if (vma_path.size() > kPrefix18.size() + 1U && starts_with(vma_path, kPrefix18) &&
      vma_path.back() == ']') {
    const std::string_view inner(vma_path.data() + kPrefix18.size(),
                                 vma_path.size() - kPrefix18.size() - 1U);
    return strip_deleted_suffix(inner);
  }
  constexpr std::string_view kPrefixLegacy = "[anon:";
  constexpr std::string_view kSuffixLegacy = " (compat loaded)]";
  if (vma_path.size() > kPrefixLegacy.size() + kSuffixLegacy.size() &&
      starts_with(vma_path, kPrefixLegacy) && ends_with(vma_path, kSuffixLegacy)) {
    const std::string_view inner(vma_path.data() + kPrefixLegacy.size(),
                                 vma_path.size() - kPrefixLegacy.size() - kSuffixLegacy.size());
    return strip_deleted_suffix(inner);
  }
  return {};
}

[[nodiscard]] bool matches_compat_anon_target(std::string_view vma_path,
                                              std::string_view target_path) noexcept {
  const std::string_view inner = extract_compat_anon_target(vma_path);
  if (inner.empty()) return false;
  return target_path.empty() ? true : (inner == target_path);
}

#if defined(__aarch64__)
__attribute__((target("mte"))) void copy_mte_granules(uintptr_t dst_untagged,
                                                      uintptr_t src_untagged,
                                                      size_t size) noexcept {
  constexpr uintptr_t kTagMask = 0xFULL << 56;
  for (size_t off = 0; off < size; off += 16U) {
    uintptr_t tagged_src = src_untagged + off;
    asm volatile("ldg %0, [%0]" : "+r"(tagged_src) : : "memory");
    uint64_t lo = 0;
    uint64_t hi = 0;
    memcpy(&lo, reinterpret_cast<const void*>(tagged_src), sizeof(lo));
    memcpy(&hi, reinterpret_cast<const void*>(tagged_src + 8U), sizeof(hi));
    const uintptr_t tagged_dst = ((dst_untagged + off) & ~kTagMask) | (tagged_src & kTagMask);
    asm volatile("stg %0, [%0]" : : "r"(tagged_dst) : "memory");
    memcpy(reinterpret_cast<void*>(tagged_dst), &lo, sizeof(lo));
    memcpy(reinterpret_cast<void*>(tagged_dst + 8U), &hi, sizeof(hi));
  }
}
#endif

int anonymize_ranges(const MapRange* ranges, size_t nr) noexcept {
  int done = 0;
  for (size_t i = 0; i < nr; ++i) {
    if (ranges[i].end <= ranges[i].start) continue;
    const size_t size = ranges[i].end - ranges[i].start;
    void* addr = reinterpret_cast<void*>(ranges[i].start);
    if ((ranges[i].prot & (PROT_READ | PROT_WRITE | PROT_EXEC)) == 0) {
      void* copy = mmap(nullptr, size, ranges[i].prot, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
      if (copy == MAP_FAILED) continue;
      if (mremap(copy, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, addr) == MAP_FAILED) {
        munmap(copy, size);
        continue;
      }
      ++done;
      continue;
    }
#if defined(__aarch64__)
    const bool is_mte = (ranges[i].prot & PROT_MTE) != 0;
    if (is_mte && ((ranges[i].start | size) & 15U) != 0) continue;
    const int map_prot = PROT_READ | PROT_WRITE | (is_mte ? PROT_MTE : 0);
#else
    const int map_prot = PROT_READ | PROT_WRITE;
#endif
    void* copy = mmap(nullptr, size, map_prot, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (copy == MAP_FAILED) continue;
    const size_t copy_bytes = std::min(size, ranges[i].readable_bytes);
    const bool added_read = (ranges[i].prot & PROT_READ) == 0;
    if (copy_bytes > 0) {
      if (added_read && mprotect(addr, copy_bytes, ranges[i].prot | PROT_READ) != 0) {
        munmap(copy, size);
        continue;
      }
#if defined(__aarch64__)
      if (is_mte) {
        copy_mte_granules(reinterpret_cast<uintptr_t>(copy), ranges[i].start, copy_bytes);
      } else {
        memcpy(copy, addr, copy_bytes);
      }
#else
      memcpy(copy, addr, copy_bytes);
#endif
    }
    auto restore_source_prot = [&]() noexcept {
      if (added_read && copy_bytes > 0) {
        (void)mprotect(addr, copy_bytes, ranges[i].prot);
      }
    };
    if ((ranges[i].prot & PROT_EXEC) != 0) {
      __builtin___clear_cache(reinterpret_cast<char*>(copy), reinterpret_cast<char*>(copy) + size);
    }
    if (mprotect(copy, size, ranges[i].prot) != 0) {
      log_error("maps-spoof: failed to preflight anonymous protection");
      restore_source_prot();
      munmap(copy, size);
      continue;
    }
    const bool exec_without_read = added_read && (ranges[i].prot & PROT_EXEC) != 0;
    if (exec_without_read && mprotect(copy, size, ranges[i].prot | PROT_READ) != 0) {
      log_error("maps-spoof: failed to stage readable exec protection");
      restore_source_prot();
      munmap(copy, size);
      continue;
    }
    if (mremap(copy, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, addr) == MAP_FAILED) {
      restore_source_prot();
      munmap(copy, size);
      continue;
    }
    if ((ranges[i].prot & PROT_EXEC) != 0) {
      __builtin___clear_cache(reinterpret_cast<char*>(addr),
                              reinterpret_cast<char*>(ranges[i].start + size));
    }
    ++done;
    if (exec_without_read && mprotect(addr, size, ranges[i].prot) != 0) {
      log_error("maps-spoof: failed to restore execute-only protection");
      continue;
    }
  }
  return done;
}

struct LoadSpan {
  uintptr_t start = 0;
  uintptr_t end = 0;
};

struct LoadedObjectScan {
  uintptr_t address = 0;
  LoadSpan loads[64]{};
  size_t count = 0;
  bool found = false;
  char dlpi_name[4096]{};
  size_t dlpi_name_len = 0;
};

int collect_loaded_object(struct dl_phdr_info* info, size_t, void* data) noexcept {
  auto* scan = static_cast<LoadedObjectScan*>(data);
  if (info == nullptr || info->dlpi_phdr == nullptr) return 0;
  const size_t pg = page_size();
  if (pg == 0) return 0;

  bool contains = false;
  for (size_t i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) & ph = info->dlpi_phdr[i];
    if (ph.p_type != PT_LOAD || ph.p_memsz == 0) continue;
    const uintptr_t start = static_cast<uintptr_t>(info->dlpi_addr + ph.p_vaddr);
    if (ph.p_memsz > UINTPTR_MAX - start || start + ph.p_memsz > UINTPTR_MAX - (pg - 1U)) continue;
    const uintptr_t seg_start = page_down(start, pg);
    const uintptr_t seg_end = page_up(start + ph.p_memsz, pg);
    if (scan->address >= seg_start && scan->address < seg_end) {
      contains = true;
      break;
    }
  }
  if (!contains) return 0;

  scan->found = true;
  if (info->dlpi_name != nullptr && info->dlpi_name[0] != '\0') {
    const std::string_view cleaned = strip_deleted_suffix(info->dlpi_name);
    if (!cleaned.empty() && cleaned.size() < sizeof(scan->dlpi_name)) {
      memcpy(scan->dlpi_name, cleaned.data(), cleaned.size());
      scan->dlpi_name[cleaned.size()] = '\0';
      scan->dlpi_name_len = cleaned.size();
    }
  }
  for (size_t i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) & ph = info->dlpi_phdr[i];
    if (ph.p_type != PT_LOAD || ph.p_memsz == 0) continue;
    const uintptr_t seg_start = static_cast<uintptr_t>(info->dlpi_addr + ph.p_vaddr);
    if (ph.p_memsz > UINTPTR_MAX - seg_start || seg_start + ph.p_memsz > UINTPTR_MAX - (pg - 1U))
      continue;
    if (scan->count < std::size(scan->loads)) {
      scan->loads[scan->count++] = {page_down(seg_start, pg), page_up(seg_start + ph.p_memsz, pg)};
    }
  }
  return 1;
}

[[nodiscard]] bool overlaps_any_load(const LoadedObjectScan& scan, uintptr_t start,
                                     uintptr_t end) noexcept {
  for (size_t i = 0; i < scan.count; ++i) {
    if (end > scan.loads[i].start && start < scan.loads[i].end) return true;
  }
  return false;
}

}  // namespace
}  // namespace yukilinker::bionic::detail

extern "C" int yukilinker_c_bionic_spoof_loaded_object_maps(uintptr_t address, bool private_only) {
  using namespace yukilinker::bionic::detail;
  if (address == 0) return 0;
  address = code_address(address);
  LoadedObjectScan scan;
  scan.address = address;
  if (system_iterate_phdr(collect_loaded_object, &scan) == 0 || !scan.found || scan.count == 0)
    return 0;
  if (!private_only) log_info("maps-spoof: loaded objects are private mappings");

  FILE* fp = fopen("/proc/self/maps", "re");
  if (fp == nullptr) return 0;
  char* line = nullptr;
  size_t cap = 0;
  bool have_file_target = false;
  bool have_compat_target = false;
  uint64_t target_dev = 0;
  uint64_t target_inode = 0;
  char compat_target_buf[4096];
  size_t compat_target_len = 0;
  auto set_compat_target = [&](std::string_view candidate) noexcept {
    if (candidate.empty() || candidate.size() >= sizeof(compat_target_buf)) return;
    memcpy(compat_target_buf, candidate.data(), candidate.size());
    compat_target_buf[candidate.size()] = '\0';
    compat_target_len = candidate.size();
    have_compat_target = true;
  };

  while (getline(&line, &cap, fp) >= 0) {
    ParsedMapLine entry{};
    if (!parse_maps_columns(line, cap, entry)) continue;
    if (address >= entry.start && address < entry.end) {
      if (entry.inode != 0) {
        target_dev = entry.dev;
        target_inode = entry.inode;
        have_file_target = true;
        set_compat_target(strip_deleted_suffix(entry.path));
      } else {
        set_compat_target(extract_compat_anon_target(entry.path));
      }
      if (!have_compat_target && scan.dlpi_name_len > 0) {
        set_compat_target(std::string_view(scan.dlpi_name, scan.dlpi_name_len));
      }
      break;
    }
  }
  if (have_compat_target && !have_file_target && compat_target_buf[0] == '/') {
    struct stat st{};
    if (stat(compat_target_buf, &st) == 0 && st.st_ino != 0) {
      target_dev = static_cast<uint64_t>(st.st_dev);
      target_inode = static_cast<uint64_t>(st.st_ino);
      have_file_target = true;
    }
  }
  if (!have_file_target && !have_compat_target) {
    std::free(line);
    (void)fclose(fp);
    return 0;
  }

  rewind(fp);
  const size_t pg = page_size() != 0 ? page_size() : 4096U;
  const std::string_view compat_target(compat_target_buf, compat_target_len);
  FileEndCache end_cache;
  MapRangeList ranges;
  bool oom = false;
  while (getline(&line, &cap, fp) >= 0) {
    ParsedMapLine entry{};
    if (!parse_maps_columns(line, cap, entry)) continue;
    if (private_only && !entry.is_private) continue;
    if (!overlaps_any_load(scan, entry.start, entry.end)) continue;
    const bool file_match = (have_file_target && target_inode != 0 && entry.dev == target_dev &&
                             entry.inode == target_inode) ||
                            (!have_file_target && have_compat_target && entry.inode != 0 &&
                             strip_deleted_suffix(entry.path) == compat_target);
    const bool compat_match = !file_match && have_compat_target && entry.inode == 0 &&
                              matches_compat_anon_target(entry.path, compat_target);
    if (!file_match && !compat_match) continue;
    const size_t span = entry.end - entry.start;
    size_t readable_bytes = span;
    if (file_match) {
      const uint64_t safe_end = end_cache.lookup(entry.dev, entry.inode, entry.path, pg);
      readable_bytes = compute_readable_bytes(entry.offset, span, safe_end);
    }
    if (!ranges.push_back({entry.start, entry.end, enrich_prot(entry.start, entry.end, entry.prot),
                           readable_bytes})) {
      oom = true;
      break;
    }
  }
  std::free(line);
  (void)fclose(fp);
  if (oom) return 0;

  const int done = anonymize_ranges(ranges.data(), ranges.size());
  log_info("maps-spoof: anonymized %d/%zu loaded-object segment(s)", done, ranges.size());
  return done;
}

extern "C" int yukilinker_c_bionic_spoof_virtual_maps(const char* path_substr, bool private_only) {
  using namespace yukilinker::bionic::detail;
  if (path_substr == nullptr || path_substr[0] == '\0') return 0;
  MapRangeList ranges;
  FileEndCache end_cache;
  const size_t pg = page_size() != 0 ? page_size() : 4096U;

  FILE* fp = fopen("/proc/self/maps", "re");
  if (fp == nullptr) return 0;
  char* line = nullptr;
  size_t cap = 0;
  bool oom = false;
  for (;;) {
    const ssize_t len = getline(&line, &cap, fp);
    if (len < 0) break;
    ParsedMapLine entry{};
    if (!parse_maps_columns(line, static_cast<size_t>(len), entry)) continue;
    if (entry.path.empty()) continue;
    char path_buf[4096];
    const bool matches =
        entry.path.size() < sizeof(path_buf)
            ? (memcpy(path_buf, entry.path.data(), entry.path.size()),
               path_buf[entry.path.size()] = '\0', strstr(path_buf, path_substr) != nullptr)
            : (entry.path.find(path_substr) != std::string_view::npos);
    if (!matches) continue;
    if (private_only && !entry.is_private) continue;
    const size_t span = entry.end - entry.start;
    size_t readable_bytes = span;
    if (entry.inode != 0) {
      const uint64_t safe_end = end_cache.lookup(entry.dev, entry.inode, entry.path, pg);
      readable_bytes = compute_readable_bytes(entry.offset, span, safe_end);
    }
    if (!ranges.push_back({entry.start, entry.end, enrich_prot(entry.start, entry.end, entry.prot),
                           readable_bytes})) {
      oom = true;
      break;
    }
  }
  std::free(line);
  (void)fclose(fp);
  if (oom) return 0;

  const int done = anonymize_ranges(ranges.data(), ranges.size());
  log_info("maps-spoof: anonymized %d/%zu segment(s) matching '%s'", done, ranges.size(),
           path_substr);
  return done;
}

extern "C" int yukilinker_c_bionic_spoof_fd_maps(int fd, bool private_only) {
  using namespace yukilinker::bionic::detail;
  struct stat st{};
  if (fd < 0 || fstat(fd, &st) != 0) return 0;

  char fd_link[64];
  char fd_target_buf[4096];
  std::string_view fd_target;
  if (snprintf(fd_link, sizeof(fd_link), "/proc/self/fd/%d", fd) > 0) {
    const ssize_t n = readlink(fd_link, fd_target_buf, sizeof(fd_target_buf) - 1);
    if (n > 0 && static_cast<size_t>(n) < sizeof(fd_target_buf) - 1) {
      fd_target = strip_deleted_suffix(std::string_view(fd_target_buf, static_cast<size_t>(n)));
    }
  }

  FILE* fp = fopen("/proc/self/maps", "re");
  if (fp == nullptr) return 0;

  const uint64_t target_dev = static_cast<uint64_t>(st.st_dev);
  const uint64_t target_inode = static_cast<uint64_t>(st.st_ino);
  const size_t pg = page_size() != 0 ? page_size() : 4096U;
  const uint64_t safe_file_end = compute_safe_file_end(st, pg);
  MapRangeList ranges;
  char* line = nullptr;
  size_t cap = 0;
  bool oom = false;
  for (;;) {
    const ssize_t len = getline(&line, &cap, fp);
    if (len < 0) break;
    ParsedMapLine entry{};
    if (!parse_maps_columns(line, static_cast<size_t>(len), entry)) continue;
    if (private_only && !entry.is_private) continue;
    const bool file_match =
        target_inode != 0 && entry.dev == target_dev && entry.inode == target_inode;
    const bool compat_match = !file_match && entry.inode == 0 && !fd_target.empty() &&
                              matches_compat_anon_target(entry.path, fd_target);
    if (!file_match && !compat_match) continue;
    const size_t span = entry.end - entry.start;
    const size_t readable_bytes =
        file_match ? compute_readable_bytes(entry.offset, span, safe_file_end) : span;
    if (!ranges.push_back({entry.start, entry.end, enrich_prot(entry.start, entry.end, entry.prot),
                           readable_bytes})) {
      oom = true;
      break;
    }
  }
  std::free(line);
  (void)fclose(fp);
  if (oom) return 0;

  const int done = anonymize_ranges(ranges.data(), ranges.size());
  log_info("maps-spoof: anonymized %d/%zu segment(s) for fd=%d", done, ranges.size(), fd);
  return done;
}

extern "C" int yukilinker_c_bionic_name_anonymous_exec(const char* anon_name) {
  using namespace yukilinker::bionic::detail;
  if (anon_name == nullptr || anon_name[0] == '\0') return 0;
  MapRangeList ranges;
  FILE* fp = fopen("/proc/self/maps", "re");
  if (fp == nullptr) return 0;
  char* line = nullptr;
  size_t cap = 0;
  bool oom = false;
  for (;;) {
    const ssize_t len = getline(&line, &cap, fp);
    if (len < 0) break;
    ParsedMapLine entry{};
    if (!parse_maps_columns(line, static_cast<size_t>(len), entry)) continue;
    if ((entry.prot & PROT_EXEC) == 0) continue;
    if (!entry.path.empty()) continue;
    if (!ranges.push_back({entry.start, entry.end, entry.prot})) {
      oom = true;
      break;
    }
  }
  std::free(line);
  (void)fclose(fp);
  if (oom) return 0;
  int n = 0;
  for (size_t i = 0; i < ranges.size(); ++i) {
    const MapRange& range = ranges.data()[i];
    if (prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, reinterpret_cast<void*>(range.start),
              range.end - range.start, anon_name) == 0) {
      ++n;
    }
  }
  log_info("maps-spoof: named %d bare anon exec seg(s)", n);
  return n;
}
