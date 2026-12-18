// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>

#include "../../include/yukilinker.h"
#include "bionic_internal.hpp"
#include "proc_maps.hpp"

namespace yukilinker::bionic::detail {
namespace {

class File {
 public:
  explicit File(const char* path) noexcept : fd_(open(path, O_RDONLY | O_CLOEXEC)) {}
  ~File() {
    if (fd_ >= 0) close(fd_);
  }
  File(const File&) = delete;
  File& operator=(const File&) = delete;
  File(File&&) = delete;
  File& operator=(File&&) = delete;
  [[nodiscard]] int get() const noexcept { return fd_; }

 private:
  int fd_;
};

class Batch {
 public:
  explicit Batch(const yukilinker_c_bionic_exit_services& services) noexcept
      : services_(services) {}
  YUKILINKER_NO_CFI_ICALL ~Batch() {
    if (registered_ != 0) services_.finalize(&cookie_);
  }
  Batch(const Batch&) = delete;
  Batch& operator=(const Batch&) = delete;
  Batch(Batch&&) = delete;
  Batch& operator=(Batch&&) = delete;
  YUKILINKER_NO_CFI_ICALL bool append() noexcept {
    if (services_.append(services_.release, nullptr, &cookie_) != 0) return false;
    ++registered_;
    return true;
  }
  [[nodiscard]] size_t registered() const noexcept { return registered_; }

 private:
  size_t registered_ = 0;
  const yukilinker_c_bionic_exit_services& services_;
  unsigned char cookie_ = 0;
};

constexpr size_t batch_size(size_t page, size_t pointer_size) noexcept {
  if ((pointer_size != 4 && pointer_size != 8) || page == 0 || (page & (page - 1)) != 0 ||
      page < 3 * pointer_size)
    return 0;
  const size_t entry = 3 * pointer_size;
  return (page / entry) + (page % entry != 0 ? 1U : 0U);
}

uint64_t monotonic_us() noexcept {
  struct timespec now{};
  if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return 0;
  return (static_cast<uint64_t>(now.tv_sec) * 1000000ULL) +
         static_cast<uint64_t>(now.tv_nsec / 1000L);
}

bool matches_file(const yukilinker_c_bionic_caller_context& context, const ProcMaps& maps, int fd,
                  const void* entry) noexcept {
  const uintptr_t code = code_address(reinterpret_cast<uintptr_t>(entry));
  constexpr size_t bytes = 16;
  if (!mapped_range(maps, code, bytes, PROT_READ | PROT_EXEC, &context.libc.identity)) return false;
  for (const auto& map : maps) {
    if (code < map.start || code >= map.end) continue;
    const uint64_t relative = code - map.start;
    if (map.offset > INT64_MAX || relative > INT64_MAX - map.offset) return false;
    uint8_t original[bytes];
    return pread64(fd, original, bytes, static_cast<off64_t>(map.offset + relative)) ==
               static_cast<ssize_t>(bytes) &&
           memcmp(original, reinterpret_cast<const void*>(code), bytes) == 0;
  }
  return false;
}

YUKILINKER_NO_CFI_ICALL void* call_exit_lookup(void* (*fn)(void*, const char*, const void*),
                                               void* handle, const char* name,
                                               const void* caller) noexcept {
  return fn(handle, name, caller);
}

bool resolve_services(yukilinker_c_bionic_exit_services& services, int& error) noexcept {
  yukilinker_c_bionic_caller_context context{};
  yukilinker_c_bionic_failure failure{};
  if (!yukilinker_c_bionic_prepare_caller(&context, &failure)) {
    error = failure.system_error != 0 ? failure.system_error : ENOTSUP;
    return false;
  }
  ProcMaps maps;
  int maps_errno = 0;
  if (!scan_proc_maps(maps, &maps_errno)) {
    error = maps_errno != 0 ? maps_errno : ENOMEM;
    return false;
  }
  const File file(context.libc.path);
  struct stat identity{};
  if (file.get() < 0 || fstat(file.get(), &identity) != 0) {
    error = errno;
    return false;
  }
  if (static_cast<uint64_t>(identity.st_dev) != context.libc.identity.device ||
      static_cast<uint64_t>(identity.st_ino) != context.libc.identity.inode) {
    error = ESTALE;
    return false;
  }
  void* entries[3]{};
  const char* names[3] = {"__cxa_atexit", "__cxa_finalize", "free"};
  for (size_t i = 0; i != 3; ++i) {
    entries[i] = call_exit_lookup(context.api.lookup, RTLD_DEFAULT, names[i],
                                  reinterpret_cast<void*>(context.anchor));
    if (!matches_file(context, maps, file.get(), entries[i])) {
      error = ENOTSUP;
      return false;
    }
  }
  services.append = reinterpret_cast<int (*)(void (*)(void*), void*, void*)>(entries[0]);
  services.finalize = reinterpret_cast<void (*)(void*)>(entries[1]);
  services.release = reinterpret_cast<void (*)(void*)>(entries[2]);
  return true;
}

void run_with_services(const yukilinker_c_bionic_exit_services& services, size_t page,
                       yukilinker_c_bionic_exit_result& result) noexcept {
  const int saved_errno = errno;
  result = {};
  result.status = YUKILINKER_C_BIONIC_EXIT_UNAVAILABLE;
  result.requested = batch_size(page, sizeof(void*));
  if (result.requested == 0 || services.append == nullptr || services.finalize == nullptr ||
      services.release == nullptr) {
    result.error = EINVAL;
    errno = saved_errno;
    return;
  }
  result.status = YUKILINKER_C_BIONIC_EXIT_COMPLETE;
  {
    Batch batch(services);
    for (size_t i = 0; i != result.requested; ++i) {
      errno = 0;
      if (!batch.append()) {
        result.status = YUKILINKER_C_BIONIC_EXIT_REGISTRATION_FAILED;
        result.error = errno != 0 ? errno : ENOMEM;
        break;
      }
    }
    result.registered = batch.registered();
  }
  errno = saved_errno;
}

}  // namespace
}  // namespace yukilinker::bionic::detail

extern "C" void yukilinker_c_bionic_compact_exit_handlers_with_services(
    const yukilinker_c_bionic_exit_services* services, size_t page_size,
    yukilinker_c_bionic_exit_result* result) {
  if (result == nullptr) return;
  if (services == nullptr) {
    *result = {};
    result->status = YUKILINKER_C_BIONIC_EXIT_UNAVAILABLE;
    result->error = EINVAL;
    return;
  }
  const uint64_t start = yukilinker::bionic::detail::monotonic_us();
  yukilinker::bionic::detail::run_with_services(*services, page_size, *result);
  const uint64_t finish = yukilinker::bionic::detail::monotonic_us();
  if (start != 0 && finish >= start) result->elapsed_us = finish - start;
}

extern "C" void yukilinker_c_bionic_compact_exit_handlers(yukilinker_c_bionic_exit_result* result) {
  if (result == nullptr) return;
  const int saved_errno = errno;
  const uint64_t start = yukilinker::bionic::detail::monotonic_us();
  *result = {};
  result->status = YUKILINKER_C_BIONIC_EXIT_UNAVAILABLE;
  yukilinker_c_bionic_exit_services services{};
  if (yukilinker::bionic::detail::resolve_services(services, result->error)) {
    const int page = getpagesize();
    yukilinker::bionic::detail::run_with_services(
        services, page > 0 ? static_cast<size_t>(page) : 0U, *result);
  }
  const uint64_t finish = yukilinker::bionic::detail::monotonic_us();
  if (start != 0 && finish >= start) result->elapsed_us = finish - start;
  errno = saved_errno;
}
