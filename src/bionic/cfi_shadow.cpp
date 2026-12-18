// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>

#include "../../include/yukilinker.h"
#include "bionic_internal.hpp"

namespace yukilinker::bionic::detail {
namespace {

constexpr uintptr_t kCfiShadowGranularity = 18;
constexpr uintptr_t kCfiShadowEntrySize = sizeof(uint16_t);

struct CfiShadowSpan {
  uintptr_t start = 0;
  uintptr_t end = 0;
  int prot = 0;
};

struct CfiShadowMap {
  static constexpr size_t kMaxReadable = 128;
  uintptr_t base = 0;
  uintptr_t end = 0;
  CfiShadowSpan readable[kMaxReadable]{};
  size_t readable_count = 0;
  bool valid = false;
  bool readable_overflow = false;
};

bool parse_hex(const char*& p, const char* end, uintptr_t& out) noexcept {
  uintptr_t val = 0;
  const char* start = p;
  while (p < end) {
    const char c = *p;
    uintptr_t digit = 0;
    if (c >= '0' && c <= '9')
      digit = static_cast<uintptr_t>(c - '0');
    else if (c >= 'a' && c <= 'f')
      digit = static_cast<uintptr_t>(c - 'a') + 10;
    else if (c >= 'A' && c <= 'F')
      digit = static_cast<uintptr_t>(c - 'A') + 10;
    else
      break;
    if (val > (UINTPTR_MAX - digit) >> 4) return false;
    val = (val << 4) | digit;
    ++p;
  }
  if (p == start) return false;
  out = val;
  return true;
}

bool parse_cfi_shadow_line(const char* line, size_t len, CfiShadowSpan& span) noexcept {
  constexpr char kTag[] = "[anon:cfi shadow]";
  constexpr size_t kTagLen = sizeof(kTag) - 1;
  while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r' || line[len - 1] == ' ' ||
                     line[len - 1] == '\t'))
    --len;
  if (len < kTagLen || memcmp(line + len - kTagLen, kTag, kTagLen) != 0) return false;
  if (len > kTagLen && line[len - kTagLen - 1] != ' ' && line[len - kTagLen - 1] != '\t')
    return false;

  const char* p = line;
  const char* end = line + (len - kTagLen);
  uintptr_t range_start = 0;
  uintptr_t range_end = 0;
  if (!parse_hex(p, end, range_start) || p >= end || *p != '-') return false;
  ++p;
  if (!parse_hex(p, end, range_end) || range_start >= range_end) return false;
  if (p >= end || (*p != ' ' && *p != '\t')) return false;
  while (p < end && (*p == ' ' || *p == '\t')) ++p;
  if (end - p < 4) return false;
  if (end - p > 4 && p[4] != ' ' && p[4] != '\t') return false;
  const int prot = (p[0] == 'r' ? PROT_READ : 0) | (p[1] == 'w' ? PROT_WRITE : 0) |
                   (p[2] == 'x' ? PROT_EXEC : 0);
  const bool is_private = p[3] == 'p';
  span = {range_start, range_end, is_private ? prot : -1};
  return true;
}

bool scan_cfi_shadow(CfiShadowMap& out, uintptr_t filter_start = 0,
                     uintptr_t filter_end = 0) noexcept {
  out = {};
  const bool use_filter = filter_start < filter_end;
  const int fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;

  char chunk[2048];
  char line[512];
  size_t line_len = 0;
  bool line_overflow = false;
  bool read_error = false;

  auto process_line = [&]() noexcept {
    if (line_overflow || line_len == 0) return;
    CfiShadowSpan span{};
    if (!parse_cfi_shadow_line(line, line_len, span)) return;
    if (!out.valid) {
      out.base = span.start;
      out.end = span.end;
      out.valid = true;
    } else if (span.start == out.end) {
      out.end = span.end;
    } else {
      out.valid = false;
      return;
    }
    if (span.prot == PROT_READ &&
        (!use_filter || (span.end > filter_start && span.start < filter_end))) {
      if (out.readable_count > 0 && out.readable[out.readable_count - 1].end == span.start) {
        out.readable[out.readable_count - 1].end = span.end;
      } else if (out.readable_count < CfiShadowMap::kMaxReadable) {
        out.readable[out.readable_count++] = span;
      } else {
        out.readable_overflow = true;
      }
    }
  };

  for (;;) {
    const ssize_t n = read(fd, chunk, sizeof(chunk));
    if (n < 0) {
      if (errno == EINTR) continue;
      read_error = true;
      break;
    }
    if (n == 0) break;
    for (ssize_t i = 0; i < n; ++i) {
      const char ch = chunk[i];
      if (ch == '\n') {
        process_line();
        line_len = 0;
        line_overflow = false;
        if (!out.valid && out.base != 0) break;
      } else if (!line_overflow) {
        if (line_len < sizeof(line))
          line[line_len++] = ch;
        else
          line_overflow = true;
      }
    }
    if (!out.valid && out.base != 0) break;
  }
  if (!read_error && line_len > 0 && !line_overflow && (out.valid || out.base == 0)) process_line();
  (void)close(fd);
  return !read_error && out.valid && out.end > out.base;
}

bool span_covers(const CfiShadowMap& map, uintptr_t start, uintptr_t end) noexcept {
  for (size_t i = 0; i < map.readable_count; ++i) {
    if (map.readable[i].start <= start && map.readable[i].end >= end) return true;
  }
  return false;
}

bool is_zero_page(uintptr_t page_addr, size_t pg) noexcept {
  const auto* words = reinterpret_cast<const uint64_t*>(page_addr);
  const size_t count = pg / sizeof(uint64_t);
  for (size_t i = 0; i < count; ++i) {
    if (words[i] != 0) return false;
  }
  return true;
}

constexpr uintptr_t cfi_shadow_offset(uintptr_t addr) noexcept {
  return (addr >> kCfiShadowGranularity) << 1;
}

}  // namespace

void reclaim_cfi_shadow_impl(uintptr_t range_start, size_t range_size) noexcept {
  if (range_start == 0 || range_size == 0 || range_size - 1 > UINTPTR_MAX - range_start) return;

  CfiShadowMap map;
  if (!scan_cfi_shadow(map) || map.readable_count == 0) return;

  const uintptr_t range_end = range_start + range_size - 1;
  const uintptr_t off_start = cfi_shadow_offset(range_start);
  const uintptr_t off_end = cfi_shadow_offset(range_end) + kCfiShadowEntrySize;
  const size_t map_span = map.end - map.base;
  if (off_start >= map_span || off_end > map_span || off_end <= off_start) return;

  const size_t pg = page_size();
  if (pg < sizeof(uint64_t) || (pg & (pg - 1)) != 0 || pg % sizeof(uint64_t) != 0) return;

  const uintptr_t raw_start = map.base + off_start;
  const uintptr_t raw_end = map.base + off_end;
  const uintptr_t mask = static_cast<uintptr_t>(pg) - 1U;
  if (raw_end > UINTPTR_MAX - mask) return;
  const uintptr_t prot_start = raw_start & ~mask;
  const uintptr_t prot_end = (raw_end + mask) & ~mask;
  if (prot_start < map.base || prot_end > map.end || prot_end <= prot_start) return;
  if (map.readable_overflow) {
    if (!scan_cfi_shadow(map, prot_start, prot_end) || map.readable_overflow ||
        map.readable_count == 0)
      return;
  }

  const size_t page_count = (prot_end - prot_start) / pg;
  for (size_t i = 0; i < page_count; ++i) {
    const uintptr_t page_addr = prot_start + (i * pg);
    if (!span_covers(map, page_addr, page_addr + pg)) continue;
    if (!is_zero_page(page_addr, pg)) continue;
    (void)madvise(reinterpret_cast<void*>(page_addr), pg, MADV_DONTNEED);
    (void)mprotect(reinterpret_cast<void*>(page_addr), pg, PROT_NONE);
  }
}

void sync_cfi_shadow_impl(uintptr_t old_start, uintptr_t new_start, size_t size) noexcept {
  if (old_start == 0 || new_start == 0 || old_start == new_start || size == 0 ||
      size - 1 > UINTPTR_MAX - old_start || size - 1 > UINTPTR_MAX - new_start)
    return;

  CfiShadowMap shadow;
  if (!scan_cfi_shadow(shadow) || shadow.end <= shadow.base) return;

  const uintptr_t orig_base = shadow.base;
  const uintptr_t orig_end = shadow.end;
  const uintptr_t old_end = old_start + size - 1;
  const uintptr_t new_end = new_start + size - 1;
  const uintptr_t src_off_start = cfi_shadow_offset(old_start);
  const uintptr_t src_off_end = cfi_shadow_offset(old_end) + kCfiShadowEntrySize;
  const uintptr_t dst_off_start = cfi_shadow_offset(new_start);
  const uintptr_t dst_off_end = cfi_shadow_offset(new_end) + kCfiShadowEntrySize;
  const size_t map_span = orig_end - orig_base;
  if (src_off_start >= map_span || src_off_end > map_span || src_off_end <= src_off_start ||
      dst_off_start >= map_span || dst_off_end > map_span || dst_off_end <= dst_off_start) {
    log_error("cfi-shadow: range outside shadow map");
    return;
  }

  const uintptr_t src = orig_base + src_off_start;
  const uintptr_t src_end = orig_base + src_off_end;
  const uintptr_t dst = orig_base + dst_off_start;
  const uintptr_t dst_end = orig_base + dst_off_end;
  if (shadow.readable_overflow) {
    if (!scan_cfi_shadow(shadow, src, src_end) || shadow.readable_overflow ||
        shadow.base != orig_base || shadow.end != orig_end) {
      log_error("cfi-shadow: readable span overflow");
      return;
    }
  }
  if (!span_covers(shadow, src, src_end)) {
    log_error("cfi-shadow: source range outside readable shadow");
    return;
  }

  const uintptr_t align_mask = (uintptr_t{1} << kCfiShadowGranularity) - 1U;
  if (((new_start - old_start) & align_mask) != 0) {
    for (uintptr_t p = src; p < src_end; p += kCfiShadowEntrySize) {
      uint16_t entry = 0;
      memcpy(&entry, reinterpret_cast<const void*>(p), sizeof(entry));
      if (entry >= 2U) {
        log_error("cfi-shadow: refusing unaligned copy of relative CFI entry");
        return;
      }
    }
  }

  CfiShadowMap dst_shadow;
  if (!scan_cfi_shadow(dst_shadow, dst, dst_end) || dst_shadow.readable_overflow ||
      dst_shadow.base != orig_base || dst_shadow.end != orig_end) {
    log_error("cfi-shadow: destination shadow rescan failed");
    return;
  }
  for (uintptr_t p = dst; p < dst_end; p += kCfiShadowEntrySize) {
    if (p >= src && p < src_end) continue;
    if (!span_covers(dst_shadow, p, p + kCfiShadowEntrySize)) continue;
    uint16_t existing = 0;
    memcpy(&existing, reinterpret_cast<const void*>(p), sizeof(existing));
    if (existing != 0) {
      log_error("cfi-shadow: destination shadow slot already occupied");
      return;
    }
  }

  const size_t pg = page_size();
  if (pg == 0 || (pg & (pg - 1)) != 0 || dst_end > UINTPTR_MAX - (pg - 1U)) return;
  const uintptr_t prot_start = page_down(dst, pg);
  const uintptr_t prot_end = page_up(dst_end, pg);
  if (prot_start < orig_base || prot_end > orig_end || prot_end <= prot_start) {
    log_error("cfi-shadow: destination page range outside shadow map");
    return;
  }

  const size_t src_len = src_end - src;
  const size_t dst_len = dst_end - dst;
  const size_t copy_len = src_len < dst_len ? src_len : dst_len;
  uint16_t tail_entry = 0;
  if (dst_len > copy_len)
    memcpy(&tail_entry, reinterpret_cast<const void*>(src_end - kCfiShadowEntrySize),
           sizeof(tail_entry));

  if (mprotect(reinterpret_cast<void*>(prot_start), prot_end - prot_start,
               PROT_READ | PROT_WRITE) != 0) {
    log_error("cfi-shadow: make writable failed");
    return;
  }
  memmove(reinterpret_cast<void*>(dst), reinterpret_cast<const void*>(src), copy_len);
  if (dst_len > copy_len)
    memcpy(reinterpret_cast<void*>(dst + copy_len), &tail_entry, sizeof(tail_entry));
  if (mprotect(reinterpret_cast<void*>(prot_start), prot_end - prot_start, PROT_READ) != 0) {
    log_error("cfi-shadow: restore protection failed");
  }
}

}  // namespace yukilinker::bionic::detail

extern "C" void yukilinker_c_bionic_reclaim_cfi_shadow(uintptr_t start, size_t size) {
  yukilinker::bionic::detail::ScopedDlMutex dl_lock(true);
  if (!dl_lock.ok) return;
  yukilinker::bionic::detail::reclaim_cfi_shadow_impl(start, size);
}

extern "C" void yukilinker_c_bionic_sync_cfi_shadow(uintptr_t old_start, uintptr_t new_start,
                                                    size_t size) {
  yukilinker::bionic::detail::ScopedDlMutex dl_lock(true);
  if (!dl_lock.ok) return;
  yukilinker::bionic::detail::sync_cfi_shadow_impl(old_start, new_start, size);
}
