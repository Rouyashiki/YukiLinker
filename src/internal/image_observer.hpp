// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#pragma once

#include <pthread.h>

#include <cstdint>

#include "../../include/yukilinker.h"

namespace yukilinker::internal {

struct ImageState;

void image_observer_pre_init(ImageState* image);
bool image_observer_pre_unmap(ImageState* image);
void image_observer_retired(yukilinker_c_image_id id, const char* origin);
bool image_observer_active();
bool image_observer_busy();
void image_observer_abandon_thread(pthread_t thread);
void image_observer_after_fork();
void image_observer_retire();

}  // namespace yukilinker::internal
