// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include "../internal/image_observer.hpp"

#include "../internal/runtime_model.hpp"

namespace yukilinker::internal {
namespace {

struct ObserverCall {
  pthread_t thread{};
  uint64_t epoch = 0;
  ObserverCall* next = nullptr;
  bool linked = false;
};

yukilinker_c_image_observer_services g_services{};
ObserverCall* g_in_flight = nullptr;
uint64_t g_epoch = 1;

bool valid_owner(yukilinker_c_runtime* runtime) {
  return runtime && reinterpret_cast<void*>(runtime) == g_runtime_owner &&
         g_runtime_owner->active && !shutdown_begun();
}

uint32_t observer_mapping_flags(const ImageState* image) {
  return image->memory.relro_flags |
         (image->memory.file_backed ? YUKILINKER_C_MAPPING_FILE_BACKED : 0U) |
         (image->memory.caller_reserved ? YUKILINKER_C_MAPPING_CALLER_RESERVED : 0U);
}

void unlink_call(ObserverCall* target) {
  if (!target->linked) return;
  for (ObserverCall** link = &g_in_flight; *link; link = &(*link)->next) {
    if (*link == target) {
      *link = target->next;
      target->next = nullptr;
      target->linked = false;
      return;
    }
  }
  target->linked = false;
}

uint32_t dispatch_notice(ImageState* pinned, const yukilinker_c_image_observer_notice& notice) {
  if (!g_runtime_owner || !g_runtime_owner->active || shutdown_begun() || !g_services.notify)
    return YUKILINKER_C_OK;
  const yukilinker_c_image_observer_services services = g_services;
  ObserverCall active{pthread_self(), g_epoch, g_in_flight, true};
  g_in_flight = &active;
  uint32_t code = YUKILINKER_C_OK;
  {
    CallbackGuard callback_scope(pinned);
    code = services.notify(services.context, &notice);
  }
  unlink_call(&active);
  return active.epoch == g_epoch ? code : YUKILINKER_C_OK;
}

}  // namespace

void image_observer_pre_init(ImageState* image) {
  if (!image || image->host || !g_services.notify) return;
  yukilinker_c_image_observer_notice notice{};
  notice.size = sizeof(notice);
  notice.event = YUKILINKER_C_OBSERVER_PRE_INIT;
  notice.image = {image->generation, image->namespace_id};
  notice.load_bias = reinterpret_cast<uintptr_t>(image->memory.bias);
  notice.mapping_start = reinterpret_cast<uintptr_t>(image->memory.reservation);
  notice.mapping_size = image->memory.span;
  notice.program_headers = image->memory.program_headers;
  notice.program_header_count = image->memory.program_header_count;
  notice.mapping_flags = observer_mapping_flags(image);
  notice.origin = image->origin;
  (void)dispatch_notice(image, notice);
}

bool image_observer_pre_unmap(ImageState* image) {
  if (!image || image->host || !g_services.notify) return true;
  yukilinker_c_image_observer_notice notice{};
  notice.size = sizeof(notice);
  notice.event = YUKILINKER_C_OBSERVER_PRE_UNMAP;
  notice.image = {image->generation, image->namespace_id};
  notice.load_bias = reinterpret_cast<uintptr_t>(image->memory.bias);
  notice.mapping_start = reinterpret_cast<uintptr_t>(image->memory.reservation);
  notice.mapping_size = image->memory.span;
  notice.program_headers = image->memory.program_headers;
  notice.program_header_count = image->memory.program_header_count;
  notice.mapping_flags = observer_mapping_flags(image);
  notice.origin = image->origin;
  return dispatch_notice(image, notice) != YUKILINKER_C_BUSY;
}

void image_observer_retired(yukilinker_c_image_id id, const char* origin) {
  if (!id.generation || !g_services.notify) return;
  yukilinker_c_image_observer_notice notice{};
  notice.size = sizeof(notice);
  notice.event = YUKILINKER_C_OBSERVER_RETIRED;
  notice.image = id;
  notice.origin = origin ? origin : "";
  (void)dispatch_notice(nullptr, notice);
}

bool image_observer_active() { return g_services.notify != nullptr; }

bool image_observer_busy() { return g_in_flight != nullptr; }

void image_observer_abandon_thread(pthread_t thread) {
  for (ObserverCall** link = &g_in_flight; *link;) {
    ObserverCall* current = *link;
    if (pthread_equal(current->thread, thread)) {
      *link = current->next;
      current->next = nullptr;
      current->linked = false;
    } else {
      link = &current->next;
    }
  }
}

void image_observer_after_fork() {
  ++g_epoch;
  g_services = {};
  const pthread_t self = pthread_self();
  for (ObserverCall** link = &g_in_flight; *link;) {
    ObserverCall* current = *link;
    if (!pthread_equal(current->thread, self)) {
      *link = current->next;
      current->next = nullptr;
      current->linked = false;
    } else {
      link = &current->next;
    }
  }
}

void image_observer_retire() {
  ++g_epoch;
  g_services = {};
  g_in_flight = nullptr;
}

}  // namespace yukilinker::internal

using namespace yukilinker::internal;  // NOLINT(google-build-using-namespace)

extern "C" uint32_t yukilinker_c_image_observer_bind(
    yukilinker_c_runtime* runtime, const yukilinker_c_image_observer_services* services) {
  OperationGuard operation;
  if (!valid_owner(runtime)) return YUKILINKER_C_STALE_TOKEN;
  if (image_observer_busy()) return YUKILINKER_C_BUSY;
  if (!services) {
    ++g_epoch;
    g_services = {};
    return YUKILINKER_C_OK;
  }
  if (services->size != sizeof(*services) ||
      services->version != YUKILINKER_C_IMAGE_OBSERVER_VERSION || !services->notify)
    return YUKILINKER_C_INVALID_HANDLE;
  ++g_epoch;
  g_services = *services;
  return YUKILINKER_C_OK;
}
