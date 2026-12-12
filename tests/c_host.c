// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

// clang-format off: exercise repeated standalone C inclusion.
#include <yukilinker.h>
#include <yukilinker.h>
// clang-format on
#include "host_services.h"

_Static_assert(sizeof(yukilinker_c_handle) == 16, "module handle layout");
_Static_assert(offsetof(yukilinker_c_handle, generation) == 8, "handle generation offset");
_Static_assert(_Alignof(yukilinker_c_handle) == 8, "module handle alignment");
_Static_assert(sizeof(yukilinker_c_error_detail) == 552, "error detail layout");
_Static_assert(offsetof(yukilinker_c_image_record, device) == (sizeof(void*) == 4 ? 40 : 48),
               "image counters offset");
_Static_assert(sizeof(yukilinker_c_close_result) == 1152, "by-value close result layout");
_Static_assert(sizeof(yukilinker_c_early_packet_header) == 24, "packet header layout");
_Static_assert(sizeof(yukilinker_c_early_packet_entry) == 844, "packet entry layout");
_Static_assert(YUKILINKER_C_EARLY_PACKET_VERSION == 3, "packet wire version");
_Static_assert(sizeof(yukilinker_c_image_observer_notice) == 32 + 6 * sizeof(void*),
               "image observer notice layout");
_Static_assert(sizeof(yukilinker_c_image_observer_services) == 8 + 2 * sizeof(void*),
               "image observer services layout");

#if !defined(YUKILINKER_TEST_CFI)
struct observer_state {
  yukilinker_c_runtime* runtime;
  yukilinker_c_image_id last_id;
  unsigned pre_init_count;
  unsigned pre_unmap_count;
  unsigned retired_count;
  int block_unmap;
};

static uint32_t test_image_observer_notify(void* context,
                                           const yukilinker_c_image_observer_notice* notice) {
  struct observer_state* state = (struct observer_state*)context;
  assert(state && notice && notice->size == sizeof(*notice));
  assert(yukilinker_c_image_observer_bind(state->runtime, NULL) == YUKILINKER_C_BUSY);
  if (notice->event == YUKILINKER_C_OBSERVER_PRE_INIT) {
    assert(notice->load_bias && notice->mapping_start && notice->mapping_size > 0);
    assert(notice->program_headers && notice->program_header_count > 0);
    yukilinker_c_image_record record = {0};
    assert(yukilinker_c_image_query(state->runtime, notice->image, &record) == YUKILINKER_C_OK);
    assert(record.phase == YUKILINKER_C_IMAGE_INITIALIZING);
    state->last_id = notice->image;
    ++state->pre_init_count;
    return YUKILINKER_C_OK;
  }
  if (notice->event == YUKILINKER_C_OBSERVER_PRE_UNMAP) {
    assert(notice->image.generation == state->last_id.generation);
    assert(notice->mapping_start && notice->mapping_size > 0);
    ++state->pre_unmap_count;
    return state->block_unmap ? YUKILINKER_C_BUSY : YUKILINKER_C_OK;
  }
  if (notice->event == YUKILINKER_C_OBSERVER_RETIRED) {
    assert(notice->image.generation == state->last_id.generation);
    assert(notice->mapping_start == 0 && notice->mapping_size == 0 && notice->origin != NULL);
    ++state->retired_count;
  }
  return YUKILINKER_C_OK;
}

static void check_image_observer(yukilinker_c_runtime* runtime, const char* path) {
  assert(yukilinker_c_has_feature(YUKILINKER_C_FEATURE_IMAGE_OBSERVER));
  yukilinker_c_image_observer_services bad = {.size = 4, .version = 1};
  assert(yukilinker_c_image_observer_bind(runtime, &bad) == YUKILINKER_C_INVALID_HANDLE);
  assert(yukilinker_c_image_observer_bind((yukilinker_c_runtime*)(uintptr_t)1, NULL) ==
         YUKILINKER_C_STALE_TOKEN);

  struct observer_state state = {.runtime = runtime, .block_unmap = 1};
  yukilinker_c_image_observer_services obs = {.size = sizeof(obs),
                                              .version = YUKILINKER_C_IMAGE_OBSERVER_VERSION,
                                              .context = &state,
                                              .notify = test_image_observer_notify};
  assert(yukilinker_c_image_observer_bind(runtime, &obs) == YUKILINKER_C_OK);

  yukilinker_c_open_options options = {
      .size = sizeof(options), .backend = YUKILINKER_C_BACKEND_PRIVATE, .flags = RTLD_NOW};
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  assert(fd >= 0);
  yukilinker_c_handle handle = yukilinker_c_open_fd(runtime, fd, &options, NULL);
  assert(close(fd) == 0 && handle.generation);
  assert(state.pre_init_count == 1 && state.pre_unmap_count == 0 && state.retired_count == 0);

  yukilinker_c_close_result held = yukilinker_c_close(runtime, handle);
  assert(held.handle_valid && !held.info.private_mapping_unmapped);
  assert(held.info.retention_reasons == YUKILINKER_C_RETENTION_PRIVATE_HOLD);
  assert(state.pre_unmap_count == 1 && state.retired_count == 0);

  state.block_unmap = 0;
  yukilinker_c_close_result done = yukilinker_c_close(runtime, handle);
  assert(!done.handle_valid && done.info.private_mapping_unmapped);
  assert(state.pre_unmap_count == 2 && state.retired_count == 1);
  assert(yukilinker_c_image_observer_bind(runtime, NULL) == YUKILINKER_C_OK);
  puts("PASS C image observer pre-init and pre-unmap retention");
}

static void check_private_key_scope(yukilinker_c_runtime* runtime, const char* directory) {
  yukilinker_c_context* context = yukilinker_c_context_create(runtime, directory, NULL, NULL);
  assert(context);
  char path[4096];
  int length = snprintf(path, sizeof(path), "%s/libkey_consumer.so", directory);
  assert(length > 0 && (size_t)length < sizeof(path));
  yukilinker_c_open_options options = {.size = sizeof(options),
                                       .flags = RTLD_NOW,
                                       .backend = YUKILINKER_C_BACKEND_PRIVATE,
                                       .context = context};
  yukilinker_c_handle handle = yukilinker_c_open_path(runtime, path, &options, NULL);
  assert(handle.generation);
  yukilinker_c_lookup_result symbol =
      yukilinker_c_lookup(runtime, handle, "fixture_key_bindings", NULL);
  assert(symbol.found && symbol.address);
  int (*bindings)(void);
  memcpy(&bindings, &symbol.address, sizeof(bindings));
  assert(bindings());
  assert(yukilinker_c_close(runtime, handle).info.private_mapping_unmapped);
  assert(yukilinker_c_context_destroy(runtime, context));
  puts("PASS private pthread key versions and weak imports");
}

static void check_deferred_init(yukilinker_c_runtime* runtime, const char* directory) {
  assert(yukilinker_c_has_feature(YUKILINKER_C_FEATURE_DEFERRED_INIT));
  int* counts = (int*)mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  assert(counts != MAP_FAILED);
  char addr_buf[32];
  snprintf(addr_buf, sizeof(addr_buf), "%llx", (unsigned long long)(uintptr_t)counts);
  assert(setenv("YUKILINKER_TEST_PREMAP_COUNTS", addr_buf, 1) == 0);

  char track_path[4096];
  char ifunc_path[4096];
  snprintf(track_path, sizeof(track_path), "%s/libpremap_track.so", directory);
  snprintf(ifunc_path, sizeof(ifunc_path), "%s/libpremap_ifunc.so", directory);

  int ifunc_fd = open(ifunc_path, O_RDONLY | O_CLOEXEC);
  assert(ifunc_fd >= 0);
  yukilinker_c_open_options sys_opts = {
      .size = sizeof(sys_opts), .backend = YUKILINKER_C_BACKEND_SYSTEM, .flags = RTLD_NOW};
  yukilinker_c_error error = {0};
  yukilinker_c_handle bad = yukilinker_c_premap_fd(runtime, ifunc_fd, &sys_opts, &error);
  assert(!bad.generation && error.detail.code == YUKILINKER_C_UNSUPPORTED);
  assert(error.execution == YUKILINKER_C_EXECUTION_NOT_STARTED);

  yukilinker_c_open_options priv_opts = {
      .size = sizeof(priv_opts), .backend = YUKILINKER_C_BACKEND_PRIVATE, .flags = RTLD_NOW};
  bad = yukilinker_c_premap_fd(runtime, ifunc_fd, &priv_opts, &error);
  assert(close(ifunc_fd) == 0);
  assert(!bad.generation && error.detail.code == YUKILINKER_C_UNSUPPORTED);
  assert(error.detail.stage == YUKILINKER_C_RELOCATIONS && !error.detail.cleanup_incomplete);
  assert(counts[2] == 0);
  yukilinker_c_runtime_stats stats = {0};
  assert(yukilinker_c_query_stats(runtime, &stats) == YUKILINKER_C_OK && stats.images == 0 &&
         stats.mapped_bytes == 0);

  struct observer_state obs_state = {.runtime = runtime};
  yukilinker_c_image_observer_services obs = {.size = sizeof(obs),
                                              .version = YUKILINKER_C_IMAGE_OBSERVER_VERSION,
                                              .context = &obs_state,
                                              .notify = test_image_observer_notify};
  assert(yukilinker_c_image_observer_bind(runtime, &obs) == YUKILINKER_C_OK);

  int track_fd = open(track_path, O_RDONLY | O_CLOEXEC);
  assert(track_fd >= 0);
  yukilinker_c_handle handle = yukilinker_c_premap_fd(runtime, track_fd, &priv_opts, &error);
  assert(close(track_fd) == 0 && handle.generation);
  assert(counts[0] == 0 && counts[1] == 0 && obs_state.pre_init_count == 0);

  yukilinker_c_handle_info hinfo = {0};
  assert(yukilinker_c_query(runtime, handle, &hinfo) == YUKILINKER_C_OK);
  assert(hinfo.state == YUKILINKER_C_HANDLE_OPENING &&
         hinfo.reference == YUKILINKER_C_REFERENCE_OWNED);
  yukilinker_c_image_record irec = {0};
  assert(yukilinker_c_handle_image(runtime, handle, &irec) == YUKILINKER_C_OK);
  assert(irec.phase == YUKILINKER_C_IMAGE_RELOCATED);
  yukilinker_c_lease exec_lease = {0};
  assert(yukilinker_c_image_acquire(runtime, irec.id, YUKILINKER_C_LEASE_EXECUTION, &exec_lease) ==
             YUKILINKER_C_BUSY &&
         exec_lease.value == 0);
  yukilinker_c_lease obs_lease = {0};
  assert(yukilinker_c_image_acquire(runtime, irec.id, YUKILINKER_C_LEASE_OBSERVER, &obs_lease) ==
             YUKILINKER_C_OK &&
         obs_lease.value != 0);
  assert(yukilinker_c_image_release(runtime, &obs_lease) == YUKILINKER_C_OK &&
         obs_lease.value == 0);
  yukilinker_c_lookup_result blocked =
      yukilinker_c_lookup(runtime, handle, "premap_track_answer", NULL);
  assert(!blocked.found && blocked.error.detail.code == YUKILINKER_C_BUSY &&
         blocked.error.detail.stage == YUKILINKER_C_INITIALIZATION);

  // Fork child 1: discard premapped handle without executing constructors or destructors.
  yukilinker_c_prepare_fork(runtime);
  pid_t discard_pid = fork();
  assert(discard_pid >= 0);
  yukilinker_c_after_fork(runtime, discard_pid == 0);
  if (discard_pid == 0) {
    yukilinker_c_close_result dropped = yukilinker_c_close(runtime, handle);
    if (dropped.handle_valid || !dropped.info.private_mapping_unmapped || counts[0] != 0 ||
        counts[1] != 0)
      _exit(2);
    if (!yukilinker_c_runtime_destroy(runtime)) _exit(3);
    _exit(0);
  }
  int status = 0;
  assert(waitpid(discard_pid, &status, 0) == discard_pid && WIFEXITED(status) &&
         WEXITSTATUS(status) == 0);

  // Fork child 2: activate premapped handle in child, run function, then close cleanly.
  yukilinker_c_prepare_fork(runtime);
  pid_t activate_pid = fork();
  assert(activate_pid >= 0);
  yukilinker_c_after_fork(runtime, activate_pid == 0);
  if (activate_pid == 0) {
    struct observer_state child_obs_state = {.runtime = runtime};
    yukilinker_c_image_observer_services child_obs = {
        .size = sizeof(child_obs),
        .version = YUKILINKER_C_IMAGE_OBSERVER_VERSION,
        .context = &child_obs_state,
        .notify = test_image_observer_notify};
    if (yukilinker_c_image_observer_bind(runtime, &child_obs) != YUKILINKER_C_OK) _exit(4);
    int dup_fd = open(track_path, O_RDONLY | O_CLOEXEC);
    if (dup_fd < 0) _exit(4);
    yukilinker_c_error act_err = {0};
    yukilinker_c_handle dup_handle = yukilinker_c_premap_fd(runtime, dup_fd, &priv_opts, &act_err);
    close(dup_fd);
    if (!dup_handle.generation) _exit(4);
    if (yukilinker_c_activate(runtime, dup_handle, &act_err) != YUKILINKER_C_OK) _exit(5);
    if (counts[0] != 1 || child_obs_state.pre_init_count != 1) _exit(6);
    yukilinker_c_handle_info synced_info = {0};
    if (yukilinker_c_query(runtime, handle, &synced_info) != YUKILINKER_C_OK ||
        synced_info.state != YUKILINKER_C_HANDLE_READY)
      _exit(7);
    if (yukilinker_c_close(runtime, dup_handle).error.detail.code != YUKILINKER_C_OK) _exit(7);
    if (yukilinker_c_forget(runtime, dup_handle) != YUKILINKER_C_OK) _exit(7);
    if (yukilinker_c_activate(runtime, handle, &act_err) != YUKILINKER_C_OK || counts[0] != 1)
      _exit(7);
    yukilinker_c_lease child_exec = {0};
    if (yukilinker_c_image_acquire(runtime, irec.id, YUKILINKER_C_LEASE_EXECUTION, &child_exec) !=
            YUKILINKER_C_OK ||
        !child_exec.value)
      _exit(8);
    if (yukilinker_c_image_release(runtime, &child_exec) != YUKILINKER_C_OK || child_exec.value)
      _exit(8);
    yukilinker_c_lookup_result sym =
        yukilinker_c_lookup(runtime, handle, "premap_track_answer", NULL);
    int (*fn)(void) = NULL;
    memcpy(&fn, &sym.address, sizeof(fn));
    if (!sym.found || !fn || fn() != 101) _exit(8);
    yukilinker_c_close_result done = yukilinker_c_close(runtime, handle);
    if (done.handle_valid || !done.info.private_mapping_unmapped || counts[1] != 1 ||
        child_obs_state.retired_count != 1)
      _exit(9);
    if (yukilinker_c_image_observer_bind(runtime, NULL) != YUKILINKER_C_OK) _exit(10);
    if (!yukilinker_c_runtime_destroy(runtime)) _exit(11);
    _exit(0);
  }
  assert(waitpid(activate_pid, &status, 0) == activate_pid && WIFEXITED(status) &&
         WEXITSTATUS(status) == 0);
  assert(counts[0] == 1 && counts[1] == 1);

  // Parent stayed unactivated throughout and unmaps with zero additional constructor/destructor
  // runs.
  assert(yukilinker_c_handle_image(runtime, handle, &irec) == YUKILINKER_C_OK &&
         irec.phase == YUKILINKER_C_IMAGE_RELOCATED);
  yukilinker_c_close_result parent_close = yukilinker_c_close(runtime, handle);
  assert(!parent_close.handle_valid && parent_close.info.private_mapping_unmapped);
  assert(counts[0] == 1 && counts[1] == 1 && obs_state.pre_init_count == 0);
  assert(yukilinker_c_image_observer_bind(runtime, NULL) == YUKILINKER_C_OK);
  assert(unsetenv("YUKILINKER_TEST_PREMAP_COUNTS") == 0);
  assert(munmap(counts, 4096) == 0);
  puts("PASS deferred-init premap, IFUNC refusal and fork role split");
}
#endif

#if defined(YUKILINKER_TEST_EXCEPTIONS)
static void* exception_symbol(yukilinker_c_runtime* runtime, yukilinker_c_handle handle,
                              const char* name) {
  yukilinker_c_lookup_result value = yukilinker_c_lookup(runtime, handle, name, NULL);
  assert(value.found && value.address);
  return value.address;
}

struct exception_thread {
  int (*tls)(int*);
  int (*key)(int*, pthread_key_t*);
  int* counts;
  pthread_key_t number;
};

static void* exception_worker(void* opaque) {
  struct exception_thread* data = (struct exception_thread*)opaque;
  if (data->tls) assert(data->tls(data->counts) == 0);
  if (data->key) assert(data->key(data->counts, &data->number) == 0);
  return NULL;
}

struct exception_round {
  yukilinker_c_runtime* runtime;
  const char* directory;
  yukilinker_c_handle handle;
  yukilinker_c_close_result closing;
  int counts[8];
};

static void* prepare_module_exceptions(void* opaque) {
  struct exception_round* round = (struct exception_round*)opaque;
  yukilinker_c_runtime* runtime = round->runtime;
  const char* directory = round->directory;
  char path[4096];
  snprintf(path, sizeof(path), "%s/liblinker_exceptions.so", directory);
  yukilinker_c_open_options options = {
      .size = sizeof(options), .flags = RTLD_NOW, .backend = YUKILINKER_C_BACKEND_PRIVATE};
  yukilinker_c_error error = {0};
  // The pure C host has no exception handlers or exception-enabled C++ frames.
  assert(setenv("YUKILINKER_TEST_EXCEPTION_INIT", "caught", 1) == 0);
  yukilinker_c_handle handle = yukilinker_c_open_path(runtime, path, &options, &error);
  assert(unsetenv("YUKILINKER_TEST_EXCEPTION_INIT") == 0);
  if (!handle.generation)
    fprintf(stderr, "exception fixture open: code=%u stage=%u symbol=%s\n", error.detail.code,
            error.detail.stage, error.detail.symbol);
  assert(handle.generation);
  int* counts = round->counts;
  void (*configure)(int*);
  int (*answer)(void), (*caught)(void), (*once_call)(void), (*exit_call)(int*), (*phdr)(int*);
  int (*tls)(int*), (*key)(int*, pthread_key_t*), (*delete_key)(pthread_key_t);
  yukilinker_c_image_visitor visit;
  yukilinker_c_dependency_provider provider;
#define EXCEPTION_SYMBOL(variable, name)                                 \
  do {                                                                   \
    void* address = exception_symbol(runtime, handle, name);             \
    memcpy((void*)&(variable), (const void*)&address, sizeof(variable)); \
  } while (0)
  EXCEPTION_SYMBOL(configure, "exception_configure");
  EXCEPTION_SYMBOL(answer, "exception_answer");
  EXCEPTION_SYMBOL(caught, "exception_caught");
  EXCEPTION_SYMBOL(visit, "exception_visit");
  EXCEPTION_SYMBOL(provider, "exception_provider");
  EXCEPTION_SYMBOL(phdr, "exception_phdr");
  EXCEPTION_SYMBOL(once_call, "exception_once");
  EXCEPTION_SYMBOL(exit_call, "exception_exit");
  EXCEPTION_SYMBOL(tls, "exception_tls");
  EXCEPTION_SYMBOL(key, "exception_key");
  EXCEPTION_SYMBOL(delete_key, "exception_key_delete");
#undef EXCEPTION_SYMBOL
  configure(counts);
  assert(answer() == 42 && caught() == 73 && counts[3] == 1);
  counts[0] = 6;
  assert(yukilinker_c_iterate_images(runtime, NULL, NULL, visit, counts) == -1);
  counts[0] = 0;
  assert(yukilinker_c_iterate_images(runtime, NULL, NULL, visit, counts) == 0 && answer() == 42);
  counts[0] = 5;
  assert(phdr(counts) == -1);
  counts[0] = 0;
  assert(phdr(counts) == 0 && counts[7] > 1);
  counts[0] = 8;
  yukilinker_c_lookup_result failed = yukilinker_c_lookup(runtime, handle, "exception_ifunc", NULL);
  assert(!failed.found && failed.error.detail.code == YUKILINKER_C_IO_ERROR);
  counts[0] = 0;
  assert(exception_symbol(runtime, handle, "exception_ifunc") != NULL);
  counts[0] = 4;
  assert(once_call() == EFAULT && counts[6] == 1);
  counts[0] = 0;
  assert(once_call() == 0 && once_call() == 0 && counts[6] == 2);

  yukilinker_c_context* context = yukilinker_c_context_create(runtime, directory, provider, counts);
  assert(context);
  yukilinker_c_open_options dependency_options = options;
  dependency_options.context = context;
  char dependency[4096];
  snprintf(dependency, sizeof(dependency), "%s/libkey_consumer.so", directory);
  counts[0] = 7;
  yukilinker_c_handle refused =
      yukilinker_c_open_path(runtime, dependency, &dependency_options, &error);
  assert(!refused.generation && error.detail.code == YUKILINKER_C_IO_ERROR &&
         error.detail.stage == YUKILINKER_C_DEPENDENCIES && error.detail.system_errno == 0);
  counts[0] = 0;
  refused = yukilinker_c_open_path(runtime, dependency, &dependency_options, &error);
  assert(refused.generation && yukilinker_c_close(runtime, refused).info.private_mapping_unmapped);
  assert(yukilinker_c_context_destroy(runtime, context));

  counts[0] = 3;
  struct exception_thread data = {.tls = tls, .key = key, .counts = counts};
  pthread_t thread;
  assert(pthread_create(&thread, NULL, exception_worker, &data) == 0);
  assert(pthread_join(thread, NULL) == 0 && counts[5] == 2);
  assert(delete_key(data.number) == 0);
  yukilinker_c_runtime_stats stats = {0};
  assert(yukilinker_c_query_stats(runtime, &stats) == YUKILINKER_C_OK &&
         stats.thread_destructors == 0);
  counts[0] = 0;
  data.key = NULL;
  assert(pthread_create(&thread, NULL, exception_worker, &data) == 0);
  assert(pthread_join(thread, NULL) == 0 && counts[5] == 3);

  assert(counts[3] == 8);
  assert(exit_call(counts) == 0);
  round->handle = handle;
  return NULL;
}

static void* close_exception_module(void* opaque) {
  struct exception_round* round = (struct exception_round*)opaque;
  round->closing = yukilinker_c_close(round->runtime, round->handle);
  return NULL;
}

static void check_module_exceptions(yukilinker_c_runtime* runtime, const char* directory) {
  // Static libc++abi owns emulated TLS. Let each throwing thread exit before
  // checking unload, so the test respects the same TLS lifetime as real modules.
  struct exception_round round = {.runtime = runtime, .directory = directory};
  pthread_t thread;
  assert(pthread_create(&thread, NULL, prepare_module_exceptions, &round) == 0);
  assert(pthread_join(thread, NULL) == 0);
  yukilinker_c_handle handle = round.handle;
  int* counts = round.counts;
  char path[4096];
  snprintf(path, sizeof(path), "%s/liblinker_exceptions.so", directory);
  yukilinker_c_open_options options = {
      .size = sizeof(options), .flags = RTLD_NOW, .backend = YUKILINKER_C_BACKEND_PRIVATE};
  yukilinker_c_error error = {0};
  void (*configure)(int*);
  counts[0] = 2;
  assert(pthread_create(&thread, NULL, close_exception_module, &round) == 0);
  assert(pthread_join(thread, NULL) == 0);
  yukilinker_c_close_result closing = round.closing;
  assert(closing.handle_valid && !closing.info.private_mapping_unmapped &&
         closing.error.detail.code == YUKILINKER_C_IO_ERROR &&
         closing.error.detail.cleanup_incomplete && counts[4] == 1 && counts[3] == 9);
  counts[0] = 0;
  closing = yukilinker_c_close(runtime, handle);
  assert(!closing.handle_valid && closing.info.private_mapping_unmapped && counts[4] == 1);

  handle = yukilinker_c_open_path(runtime, path, &options, &error);
  assert(handle.generation);
  void* address = exception_symbol(runtime, handle, "exception_configure");
  memcpy((void*)&configure, (const void*)&address, sizeof(configure));
  configure(counts);
  counts[0] = 1;
  round.handle = handle;
  assert(pthread_create(&thread, NULL, close_exception_module, &round) == 0);
  assert(pthread_join(thread, NULL) == 0);
  closing = round.closing;
  assert(closing.handle_valid && closing.error.detail.code == YUKILINKER_C_IO_ERROR &&
         closing.error.detail.cleanup_incomplete);
  assert(counts[3] == 10);
  const int finalizers = counts[2];
  counts[0] = 0;
  closing = yukilinker_c_close(runtime, handle);
  assert(!closing.handle_valid && closing.info.private_mapping_unmapped && counts[2] == finalizers);

  // A partially executed constructor remains FAILED/NODELETE by the existing
  // ownership contract. Verify continuation in one child without polluting the
  // parent's subsequent owner-shutdown assertions with that deliberate retention.
  pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    assert(setenv("YUKILINKER_TEST_EXCEPTION_INIT", "escape", 1) == 0);
    handle = yukilinker_c_open_path(runtime, path, &options, &error);
    assert(!handle.generation && error.detail.code == YUKILINKER_C_IO_ERROR &&
           error.detail.stage == YUKILINKER_C_INITIALIZATION && error.detail.execution_started);
    assert(unsetenv("YUKILINKER_TEST_EXCEPTION_INIT") == 0);
    snprintf(path, sizeof(path), "%s/liblinker_module.so", directory);
    handle = yukilinker_c_open_path(runtime, path, &options, &error);
    assert(handle.generation && yukilinker_c_close(runtime, handle).info.private_mapping_unmapped);
    _exit(0);
  }
  int status;
  assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
  puts("PASS C host external exceptions, callback cleanup and same-process retries");
}
#endif

__attribute__((visibility("default"))) int yukilinker_test_run(const char* directory) {
  assert(yukilinker_c_abi_version() == 1);
  assert(yukilinker_c_has_feature(YUKILINKER_C_FEATURE_RUNTIME_OWNER));
  assert(!yukilinker_c_has_feature(UINT32_MAX));
  yukilinker_c_host_services services = test_host_services();
  yukilinker_c_runtime* runtime = yukilinker_c_runtime_create(&services);
  assert(runtime && !yukilinker_c_runtime_create(&services));
  assert(yukilinker_c_host_services_bind(runtime, NULL) == YUKILINKER_C_OK);
  assert(yukilinker_c_host_services_bind(runtime, &services) == YUKILINKER_C_OK);
  char path[4096];
  snprintf(path, sizeof(path), "%s/liblinker_module.so", directory);
  yukilinker_c_open_options options = {0};
  options.size = sizeof(options);
  options.flags = RTLD_NOW;
  for (uint32_t backend = YUKILINKER_C_BACKEND_PRIVATE; backend <= YUKILINKER_C_BACKEND_SYSTEM;
       ++backend) {
    options.backend = backend;
    yukilinker_c_error error = {0};
    yukilinker_c_handle handle = yukilinker_c_open_path(runtime, path, &options, &error);
#if defined(YUKILINKER_TEST_CFI)
    if (backend == YUKILINKER_C_BACKEND_PRIVATE) {
      assert(!handle.generation && error.detail.code == YUKILINKER_C_UNSUPPORTED);
      continue;
    }
#endif
    if (!handle.generation)
      fprintf(stderr, "open: %u %s %s\n", error.detail.code, error.detail.object,
              error.detail.symbol);
    assert(handle.generation);
    yukilinker_c_lookup_result symbol = yukilinker_c_lookup(runtime, handle, "module_answer", NULL);
    int (*answer)(void) = NULL;
    _Static_assert(sizeof(answer) == sizeof(symbol.address), "Android function pointer layout");
    memcpy(&answer, &symbol.address, sizeof(answer));
    assert(symbol.found && answer() == 42);
    assert(yukilinker_c_lookup(runtime, handle, "module_answer", "MODULE_API").found);
    assert(!yukilinker_c_lookup(runtime, handle, "module_answer", "UNKNOWN").found);
    yukilinker_c_handle_info info = {0};
    yukilinker_c_handle stale = handle;
    ++stale.generation;
    assert(yukilinker_c_query(runtime, stale, &info) == YUKILINKER_C_INVALID_HANDLE);
    assert(yukilinker_c_query((yukilinker_c_runtime*)(uintptr_t)1, handle, &info) ==
           YUKILINKER_C_STALE_TOKEN);
    yukilinker_c_close_result result = yukilinker_c_close(runtime, handle);
    assert(!result.handle_valid && result.info.reference == YUKILINKER_C_REFERENCE_RELEASED);
    assert(result.info.private_mapping_unmapped == (backend == YUKILINKER_C_BACKEND_PRIVATE));
    assert(yukilinker_c_query(runtime, handle, &info) == YUKILINKER_C_INVALID_HANDLE);
  }
#if !defined(YUKILINKER_TEST_CFI)
  check_image_observer(runtime, path);
  check_private_key_scope(runtime, directory);
  check_deferred_init(runtime, directory);
#if defined(YUKILINKER_TEST_EXCEPTIONS)
  check_module_exceptions(runtime, directory);
#endif
  options.backend = YUKILINKER_C_BACKEND_PRIVATE;
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  assert(fd >= 0);
  yukilinker_c_handle handle = yukilinker_c_open_fd(runtime, fd, &options, NULL);
  assert(handle.generation && fcntl(fd, F_GETFD) >= 0);
  assert(close(fd) == 0);
  assert(!yukilinker_c_close(runtime, handle).handle_valid);
  fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
  assert(fd >= 0);
  yukilinker_c_error error = {0};
  handle = yukilinker_c_open_fd(runtime, fd, &options, &error);
  assert(!handle.generation && error.detail.code == YUKILINKER_C_INVALID_ELF);
  assert(!error.detail.execution_started && !error.detail.cleanup_incomplete);
  assert(fcntl(fd, F_GETFD) >= 0 && close(fd) == 0);
#endif
  assert(yukilinker_c_runtime_destroy(runtime));
  assert(!yukilinker_c_runtime_destroy(runtime));
  puts("PASS C API and module ownership");
  return 0;
}

#if !defined(YUKILINKER_TEST_SHARED)
int main(int argc, char** argv) {
  assert(argc == 2);
  return yukilinker_test_run(argv[1]);
}
#endif
