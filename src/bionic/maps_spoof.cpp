// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <elf.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iterator>
#include <limits>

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

[[nodiscard]] bool parse_maps_columns(const char* line, size_t len, uintptr_t& start,
                                      uintptr_t& end, int& prot, bool& is_private,
                                      const char*& path_out) noexcept {
  unsigned long long raw_start = 0;
  unsigned long long raw_end = 0;
  char perms[5] = {};
  int after_inode = 0;
  if (sscanf(line, "%llx-%llx %4s %*s %*s %*s%n", &raw_start, &raw_end, perms, &after_inode) < 3)
    return false;
  const size_t bounded_len = strnlen(line, len);
  const size_t after_off = static_cast<size_t>(after_inode);
  if (raw_end <= raw_start || raw_end > UINTPTR_MAX || after_inode <= 0 || after_off > bounded_len)
    return false;
  start = static_cast<uintptr_t>(raw_start);
  end = static_cast<uintptr_t>(raw_end);
  prot = (perms[0] == 'r' ? PROT_READ : 0) | (perms[1] == 'w' ? PROT_WRITE : 0) |
         (perms[2] == 'x' ? PROT_EXEC : 0);
  is_private = (perms[3] == 'p');
  size_t idx = after_off;
  while (idx < bounded_len && (line[idx] == ' ' || line[idx] == '\t')) ++idx;
  path_out = line + idx;
  return true;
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
    const bool added_read = (ranges[i].prot & PROT_READ) == 0;
    if (added_read && mprotect(addr, size, ranges[i].prot | PROT_READ) != 0) {
      munmap(copy, size);
      continue;
    }
#if defined(__aarch64__)
    if (is_mte) {
      copy_mte_granules(reinterpret_cast<uintptr_t>(copy), ranges[i].start, size);
    } else {
      memcpy(copy, addr, size);
    }
#else
    memcpy(copy, addr, size);
#endif
    if (added_read && mprotect(addr, size, ranges[i].prot) != 0) {
      log_error("maps-spoof: failed to restore source protection");
      munmap(copy, size);
      continue;
    }
    if ((ranges[i].prot & PROT_EXEC) != 0) {
      __builtin___clear_cache(reinterpret_cast<char*>(copy), reinterpret_cast<char*>(copy) + size);
    }
    if (mprotect(copy, size, ranges[i].prot) != 0) {
      log_error("maps-spoof: failed to preflight anonymous protection");
      munmap(copy, size);
      continue;
    }
    const bool exec_without_read = added_read && (ranges[i].prot & PROT_EXEC) != 0;
    if (exec_without_read && mprotect(copy, size, ranges[i].prot | PROT_READ) != 0) {
      log_error("maps-spoof: failed to stage readable exec protection");
      munmap(copy, size);
      continue;
    }
    if (mremap(copy, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, addr) == MAP_FAILED) {
      munmap(copy, size);
      continue;
    }
    if ((ranges[i].prot & PROT_EXEC) != 0) {
      __builtin___clear_cache(reinterpret_cast<char*>(addr),
                              reinterpret_cast<char*>(ranges[i].start + size));
    }
    if (exec_without_read && mprotect(addr, size, ranges[i].prot) != 0) {
      log_error("maps-spoof: failed to restore execute-only protection");
      continue;
    }
    ++done;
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
};

int collect_loaded_object(struct dl_phdr_info* info, size_t, void* data) noexcept {
  auto* scan = static_cast<LoadedObjectScan*>(data);
  const size_t pg = page_size();
  if (pg == 0) return 0;

  bool contains = false;
  for (size_t i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) & ph = info->dlpi_phdr[i];
    if (ph.p_type != PT_LOAD) continue;
    const uintptr_t start = static_cast<uintptr_t>(info->dlpi_addr + ph.p_vaddr);
    if (ph.p_memsz > UINTPTR_MAX - start) continue;
    if (scan->address >= start && scan->address < start + ph.p_memsz) {
      contains = true;
      break;
    }
  }
  if (!contains) return 0;

  scan->found = true;
  for (size_t i = 0; i < info->dlpi_phnum; ++i) {
    const ElfW(Phdr) & ph = info->dlpi_phdr[i];
    if (ph.p_type != PT_LOAD || ph.p_filesz == 0) continue;
    const uintptr_t file_start = static_cast<uintptr_t>(info->dlpi_addr + ph.p_vaddr);
    if (ph.p_filesz > UINTPTR_MAX - file_start ||
        file_start + ph.p_filesz > UINTPTR_MAX - (pg - 1U))
      continue;
    if (scan->count < std::size(scan->loads)) {
      scan->loads[scan->count++] = {page_down(file_start, pg),
                                    page_up(file_start + ph.p_filesz, pg)};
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

  ProcMaps maps;
  if (!scan_proc_maps(maps)) return 0;

  bool have_target = false;
  uint64_t target_dev = 0;
  uint64_t target_inode = 0;
  for (const auto& entry : maps) {
    if (address >= entry.start && address < entry.end) {
      if (entry.inode == 0) return 0;
      target_dev = entry.dev;
      target_inode = entry.inode;
      have_target = true;
      break;
    }
  }
  if (!have_target) return 0;

  MapRangeList ranges;
  for (const auto& entry : maps) {
    if (entry.end <= entry.start || entry.dev != target_dev || entry.inode != target_inode)
      continue;
    if (private_only && !entry.is_private) continue;
    if (!overlaps_any_load(scan, entry.start, entry.end)) continue;
    if (!ranges.push_back(
            {entry.start, entry.end, enrich_prot(entry.start, entry.end, entry.perms)}))
      return 0;
  }

  const int done = anonymize_ranges(ranges.data(), ranges.size());
  log_info("maps-spoof: anonymized %d/%zu loaded-object segment(s)", done, ranges.size());
  return done;
}

extern "C" int yukilinker_c_bionic_spoof_virtual_maps(const char* path_substr, bool private_only) {
  using namespace yukilinker::bionic::detail;
  if (path_substr == nullptr || path_substr[0] == '\0') return 0;
  MapRangeList ranges;

  FILE* fp = fopen("/proc/self/maps", "re");
  if (fp == nullptr) return 0;
  char* line = nullptr;
  size_t cap = 0;
  bool oom = false;
  for (;;) {
    const ssize_t len = getline(&line, &cap, fp);
    if (len < 0) break;
    uintptr_t start = 0;
    uintptr_t end = 0;
    int prot = 0;
    bool is_private = false;
    const char* path = nullptr;
    if (!parse_maps_columns(line, static_cast<size_t>(len), start, end, prot, is_private, path))
      continue;
    if (path[0] == '\0' || path[0] == '\n' || strstr(path, path_substr) == nullptr) continue;
    if (private_only && !is_private) continue;
    if (!ranges.push_back({start, end, enrich_prot(start, end, prot)})) {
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

  ProcMaps maps;
  if (!scan_proc_maps(maps)) return 0;

  const uint64_t target_dev = static_cast<uint64_t>(st.st_dev);
  const uint64_t target_inode = static_cast<uint64_t>(st.st_ino);
  MapRangeList ranges;
  for (const auto& entry : maps) {
    if (entry.end <= entry.start || entry.dev != target_dev || entry.inode != target_inode)
      continue;
    if (private_only && !entry.is_private) continue;
    if (!ranges.push_back(
            {entry.start, entry.end, enrich_prot(entry.start, entry.end, entry.perms)}))
      return 0;
  }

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
    uintptr_t start = 0;
    uintptr_t end = 0;
    int prot = 0;
    bool is_private = false;
    const char* path = nullptr;
    if (!parse_maps_columns(line, static_cast<size_t>(len), start, end, prot, is_private, path))
      continue;
    if ((prot & PROT_EXEC) == 0) continue;
    if (path[0] != '\0' && path[0] != '\n' && path[0] != '\r') continue;
    if (!ranges.push_back({start, end, prot})) {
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
