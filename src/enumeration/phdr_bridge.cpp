// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <link.h>
#include <stddef.h>
#include <string.h>

#include "../internal/enumeration.hpp"
#include "../internal/runtime_model.hpp"

namespace yukilinker::internal {

namespace {

struct SystemIterateState {
  PrivateDlIterateCallback callback;
  void* user;
  ImageState** images;
  // Per snapshot entry: the system reported the same image.
  bool* reported;
  size_t count;
  // The private loads and unloads when the iteration began, added to the host's counters.
  uint64_t private_adds = 0;
  uint64_t private_subs = 0;
  // The host's counters, from its first entry that carries them.
  uint64_t host_adds = 0;
  uint64_t host_subs = 0;
  bool host_counted = false;
  bool failed = false;
};

constexpr size_t kCountersEnd = offsetof(struct dl_phdr_info, dlpi_subs) + sizeof(uint64_t);

// A host that reports private images too (its own system_iterate_phdr) points dlpi_phdr at its
// own copy of the headers or into the mapped image, never at the runtime's metadata copy
// (create_address_space): an entry is the image when the bias, the count and the headers match.
bool reports_image(const ImageState* image, const struct dl_phdr_info* info, size_t size) {
  constexpr size_t kNeeded = offsetof(struct dl_phdr_info, dlpi_phnum) + sizeof(info->dlpi_phnum);
  const size_t count = image->memory.program_header_count;
  return size >= kNeeded && info->dlpi_phdr && count == info->dlpi_phnum &&
         reinterpret_cast<uintptr_t>(image->memory.bias) == info->dlpi_addr &&
         memcmp(image->memory.program_headers, info->dlpi_phdr, count * sizeof(ElfW(Phdr))) == 0;
}

int forward_system_image(struct dl_phdr_info* info, size_t size, void* opaque) {
  auto* state = static_cast<SystemIterateState*>(opaque);
  // The snapshot pins every entry, and these fields do not change once an image is loaded.
  for (size_t i = 0; i < state->count; ++i)
    if (!state->reported[i] && reports_image(state->images[i], info, size))
      state->reported[i] = true;
  const auto invoke = [&](struct dl_phdr_info* entry, size_t bytes) {
    int result = 0;
    if (!call_module(state->callback, entry, bytes, state->user, &result)) {
      state->failed = true;
      return -1;
    }
    return result;
  };
  if (state->failed) return -1;
  if (size < kCountersEnd) return invoke(info, size);
  // Every entry of one iteration carries the same counters, the host's plus the private ones, so a
  // private load or unload shows in the system entries as well.
  if (!state->host_counted) {
    state->host_adds = info->dlpi_adds;
    state->host_subs = info->dlpi_subs;
    state->host_counted = true;
  }
  struct dl_phdr_info entry{};
  memcpy(&entry, info, size < sizeof(entry) ? size : sizeof(entry));
  entry.dlpi_adds = state->host_adds + state->private_adds;
  entry.dlpi_subs = state->host_subs + state->private_subs;
  return invoke(&entry, size < sizeof(entry) ? size : sizeof(entry));
}

// The unwinder may enumerate Closing images on the thread running their finalizers. Between
// close attempts, a TLS destructor can enumerate its own image and the dependencies it pins.
// releasing marks the image whose unmap is in progress, including for a signal on this thread.
bool bridge_visible(const ImageState* image, const ImageState* caller) {
  if (caller && image->context != caller->context) return false;
  if (image->premapped) return false;
  if (accessible_image(image)) return true;
  if (image->phase != Phase::Closing || image->releasing) return false;
  return (g_collecting && pthread_equal(g_collecting_thread, pthread_self())) ||
         retiring_here(image);
}

}  // namespace

// Bionic's dl_iterate_phdr never fails, and an unwinder takes any nonzero result for a match, so an
// internal failure reports nothing (0). The iteration collects only when one of its callbacks
// closed an image it kept (collect_after_close); a close on another thread waits for it.
int module_dl_iterate_phdr(PrivateDlIterateCallback callback, void* user) {
  OperationGuard operation;
  auto* caller = caller_image(__builtin_return_address(0));
  return module_dl_iterate_phdr_for(caller, callback, user);
}

int module_dl_iterate_phdr_for(ImageState* caller, PrivateDlIterateCallback callback, void* user) {
  if (!callback) return 0;
  CallerCall call(caller);
  size_t count = 0;
  for (auto* image = g_first_image; image; image = image->next)
    if (bridge_visible(image, caller)) ++count;
  if (count > kMaxSnapshotBytes / sizeof(ImageState*)) {
    host_log_error("yukilinker: dl_iterate_phdr snapshot of %zu images is too large", count);
    return 0;
  }
  const size_t slots = count ? count : 1;
  // The snapshot, its array and the flags share one block: see SnapshotGuard.
  void* storage = calloc(1, sizeof(SnapshotGuard) + slots * (sizeof(ImageState*) + sizeof(bool)));
  if (!storage) {
    host_log_error("yukilinker: dl_iterate_phdr is out of memory");
    return 0;
  }
  auto** images =
      reinterpret_cast<ImageState**>(static_cast<char*>(storage) + sizeof(SnapshotGuard));
  auto* reported = reinterpret_cast<bool*>(images + slots);
  size_t filled = 0;
  for (auto* image = g_first_image; image && filled < count; image = image->next)
    if (bridge_visible(image, caller)) images[filled++] = image;
  SystemIterateState state{callback, user, images, reported, filled};
  state.private_adds = g_image_adds;
  state.private_subs = g_image_subs;
  int result = 0;
  auto* snapshot = new (storage) SnapshotGuard(images, filled, true);
  {
    CallbackGuard system_scope(nullptr);
    result = host_iterate_phdr(forward_system_image, &state);
  }
  for (size_t i = 0; i < filled && !result && !state.failed; ++i) {
    auto* image = images[i];
    if (reported[i]) continue;
    struct dl_phdr_info info{};
    info.dlpi_addr = reinterpret_cast<uintptr_t>(image->memory.bias);
    info.dlpi_name = image->origin;
    info.dlpi_phdr = image->memory.program_headers;
    info.dlpi_phnum = image->memory.program_header_count;
    info.dlpi_adds = state.host_adds + state.private_adds;
    info.dlpi_subs = state.host_subs + state.private_subs;
    // The runtime numbers its own TLS modules from 1, as the system linker numbers its own: a
    // private id is no index the host's __tls_get_addr knows, and would equal a system image's. 0
    // says there is none, and as in Bionic it goes with a null block;
    // yukilinker_c_image_record.tls_module_id and yukilinker_c_image_detail have both.
    info.dlpi_tls_modid = 0;
    info.dlpi_tls_data = nullptr;
    // The caller's callback runs, not image's code: image is only what it is told about.
    bool completed;
    {
      CallbackGuard callback_scope(image);
      completed = call_module(callback, &info, sizeof(info), user, &result);
    }
    if (!completed) {
      state.failed = true;
      result = -1;
    }
  }
  if (state.failed) {
    (void)module_exception(YUKILINKER_C_METADATA);
    result = -1;
  }
  const bool collect = snapshot->collect_after;
  snapshot->~SnapshotGuard();
  free(storage);
  // A callback closed an image this iteration kept. An unwinder's callback closes nothing, so
  // its frame lookups never collect.
  if (collect) (void)collect_images();
  return result;
}

#if defined(__arm__)
uintptr_t module_dl_unwind_find_exidx(uintptr_t pc, int* pcount) {
  OperationGuard operation;
  if (auto* image = caller_image(reinterpret_cast<void*>(pc))) {
    if (image->premapped) {
      if (pcount) *pcount = 0;
      return 0;
    }
    // Bionic's do_dl_unwind_find_exidx: the containing image's PT_ARM_EXIDX, or none.
    const auto* headers = image->memory.program_headers;
    for (size_t i = 0; i < image->memory.program_header_count; ++i) {
      const auto& header = headers[i];
      if (header.p_type != PT_ARM_EXIDX || header.p_memsz % 8 != 0 ||
          header.p_memsz / 8 > static_cast<size_t>(INT32_MAX) ||
          !elf::segment_contains(headers, image->memory.program_header_count, header.p_vaddr,
                                 header.p_memsz, PF_R)) {
        continue;
      }
      if (pcount) *pcount = static_cast<int>(header.p_memsz / 8);
      return reinterpret_cast<uintptr_t>(image->memory.bias) + header.p_vaddr;
    }
    if (pcount) *pcount = 0;
    return 0;
  }
  // A host Core may itself be anonymously mapped and absent from Bionic's
  // dl_unwind_find_exidx. Its host iterator supplies that image's program headers
  // so an exception from a private module can find the Core's catch landing pad.
  struct ExidxSearch {
    uintptr_t pc;
    uintptr_t address;
    int count;
    bool found;
  } search{pc, 0, 0, false};
  {
    CallbackGuard system_scope(nullptr);
    (void)host_iterate_phdr(
        [](struct dl_phdr_info* info, size_t size, void* opaque) {
          auto& state = *static_cast<ExidxSearch*>(opaque);
          constexpr size_t needed =
              offsetof(struct dl_phdr_info, dlpi_phnum) + sizeof(info->dlpi_phnum);
          if (size < needed || !info->dlpi_phdr || state.pc < info->dlpi_addr ||
              !elf::segment_contains(info->dlpi_phdr, info->dlpi_phnum, state.pc - info->dlpi_addr,
                                     1, PF_X))
            return 0;
          state.found = true;
          for (size_t i = 0; i < info->dlpi_phnum; ++i) {
            const auto& header = info->dlpi_phdr[i];
            if (header.p_type != PT_ARM_EXIDX || header.p_memsz % 8 != 0 ||
                header.p_memsz / 8 > static_cast<size_t>(INT32_MAX) ||
                !elf::segment_contains(info->dlpi_phdr, info->dlpi_phnum, header.p_vaddr,
                                       header.p_memsz, PF_R))
              continue;
            uintptr_t address;
            if (__builtin_add_overflow(static_cast<uintptr_t>(info->dlpi_addr),
                                       static_cast<uintptr_t>(header.p_vaddr), &address))
              continue;
            state.address = address;
            state.count = static_cast<int>(header.p_memsz / 8);
            break;
          }
          return 1;
        },
        &search);
  }
  if (search.found) {
    if (pcount) *pcount = search.count;
    return search.address;
  }
  // A host iterator can omit system entries; preserve Bionic's fallback.
  void* system = nullptr;
  if (!host_dlsym(RTLD_DEFAULT, "dl_unwind_find_exidx", nullptr, &system) || !system) {
    if (pcount) *pcount = 0;
    return 0;
  }
  CallbackGuard system_scope(nullptr);
  return reinterpret_cast<uintptr_t (*)(uintptr_t, int*)>(system)(pc, pcount);
}
#endif

}  // namespace yukilinker::internal
