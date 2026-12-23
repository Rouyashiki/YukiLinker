// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <assert.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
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
_Static_assert(sizeof(yukilinker_c_bionic_identity) == 16 &&
                   _Alignof(yukilinker_c_bionic_identity) == 8,
               "bionic identity layout");
_Static_assert(sizeof(yukilinker_c_bionic_exit_result) >= 16 + 2 * sizeof(size_t),
               "bionic exit result layout");

#if defined(YUKILINKER_TEST_ANONYMOUS_CORE)
YUKILINKER_DEFINE_ANONYMOUS_CORE_EXPORTS()
#endif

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

struct unwind_worker_args {
  void* configure;
  void* caught;
  void* backtrace;
  void* four;
  void* caught_count;
  void* escape;
  int counts[8];
  int cleaned;
};

static void* run_exported_unwind_worker(void* opaque) {
  struct unwind_worker_args* args = (struct unwind_worker_args*)opaque;
  void (*configure)(int*);
  int (*caught)(void);
  int (*backtrace)(void);
  memcpy((void*)&configure, (const void*)&args->configure, sizeof(configure));
  memcpy((void*)&caught, (const void*)&args->caught, sizeof(caught));
  memcpy((void*)&backtrace, (const void*)&args->backtrace, sizeof(backtrace));
  configure(args->counts);
  assert(caught() == 73 && args->counts[3] == 1);
  assert(backtrace() > 0);
  uintptr_t out = 0;
  assert(!yukilinker_c_call_module(args->four, 2U, 0U, 0U, (uintptr_t)&args->counts[3], &out));
  assert(args->counts[3] == 2);
  return NULL;
}

static void* run_private_cxx_worker(void* opaque) {
  struct unwind_worker_args* args = (struct unwind_worker_args*)opaque;
  int (*caught_count)(int*);
  memcpy((void*)&caught_count, (const void*)&args->caught_count, sizeof(caught_count));
  assert(caught_count(&args->cleaned) == 73 && args->cleaned == 1);
  uintptr_t out = 0;
  assert(!yukilinker_c_call_module(args->escape, 0U, 0U, 0U, (uintptr_t)&args->cleaned, &out));
  assert(args->cleaned == 2);
  return NULL;
}

static void check_unwind_gate_policies(yukilinker_c_runtime* runtime, const char* directory) {
  char path[4096];
  yukilinker_c_error error = {0};
  yukilinker_c_open_options options = {
      .size = sizeof(options), .flags = RTLD_NOW, .backend = YUKILINKER_C_BACKEND_PRIVATE};

  /* 1. Unused exceptions with dead default-visibility libc++abi exports. */
  snprintf(path, sizeof(path), "%s/liblinker_exceptions_dead.so", directory);
  yukilinker_c_handle dead = yukilinker_c_open_path(runtime, path, &options, &error);
  if (!dead.generation)
    fprintf(stderr, "dead-export open failed: code=%u stage=%u symbol=%s\n", error.detail.code,
            error.detail.stage, error.detail.symbol);
  assert(dead.generation);
  assert(exception_symbol(runtime, dead, "__cxa_throw") != NULL);
  assert(exception_symbol(runtime, dead, "__gxx_personality_v0") != NULL);
  int (*answer)(void);
  void* answer_addr = exception_symbol(runtime, dead, "exception_answer");
  memcpy((void*)&answer, (const void*)&answer_addr, sizeof(answer));
  assert(answer() == 42);
  yukilinker_c_close_result closing = yukilinker_c_close(runtime, dead);
  assert(!closing.handle_valid && closing.info.private_mapping_unmapped);

  /* 2. Self-contained static C++ runtime without --exclude-libs,ALL via premap_fd + activate. */
  snprintf(path, sizeof(path), "%s/liblinker_exceptions_exported.so", directory);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  assert(fd >= 0);
  yukilinker_c_open_options exported_options = options;
  exported_options.origin = "liblinker_exceptions_exported.so";
  yukilinker_c_handle exported = yukilinker_c_premap_fd(runtime, fd, &exported_options, &error);
  assert(close(fd) == 0);
  if (!exported.generation)
    fprintf(stderr, "exported premap failed: code=%u stage=%u symbol=%s\n", error.detail.code,
            error.detail.stage, error.detail.symbol);
  assert(exported.generation);
  assert(yukilinker_c_activate(runtime, exported, &error) == YUKILINKER_C_OK);
  assert(exception_symbol(runtime, exported, "__cxa_throw") != NULL);
  assert(exception_symbol(runtime, exported, "__gxx_personality_v0") != NULL);
  struct unwind_worker_args worker_args = {
      .configure = exception_symbol(runtime, exported, "exception_configure"),
      .caught = exception_symbol(runtime, exported, "exception_caught"),
      .backtrace = exception_symbol(runtime, exported, "exception_backtrace"),
      .four = exception_symbol(runtime, exported, "exception_four"),
  };
  pthread_t worker;
  assert(pthread_create(&worker, NULL, run_exported_unwind_worker, &worker_args) == 0);
  assert(pthread_join(worker, NULL) == 0);
  closing = yukilinker_c_close(runtime, exported);
  assert(!closing.handle_valid && closing.info.private_mapping_unmapped);

  /* 3. Same-context private shared C++ ABI closure. */
  yukilinker_c_context* context = yukilinker_c_context_create(runtime, directory, NULL, NULL);
  assert(context);
  yukilinker_c_open_options ctx_options = options;
  ctx_options.context = context;
  snprintf(path, sizeof(path), "%s/liblinker_exceptions_private_cxx.so", directory);
  yukilinker_c_handle private_cxx = yukilinker_c_open_path(runtime, path, &ctx_options, &error);
  if (!private_cxx.generation)
    fprintf(stderr, "private_cxx open failed: code=%u stage=%u symbol=%s\n", error.detail.code,
            error.detail.stage, error.detail.symbol);
  assert(private_cxx.generation);
  struct unwind_worker_args priv_args = {
      .caught_count = exception_symbol(runtime, private_cxx, "exception_caught_count"),
      .escape = exception_symbol(runtime, private_cxx, "exception_throw_escape"),
  };
  assert(pthread_create(&worker, NULL, run_private_cxx_worker, &priv_args) == 0);
  assert(pthread_join(worker, NULL) == 0);
  closing = yukilinker_c_close(runtime, private_cxx);
  assert(!closing.handle_valid && closing.info.private_mapping_unmapped);
  assert(yukilinker_c_context_destroy(runtime, context));

  /* 4. Cross-context linked namespace unwind/exception provider must be refused pre-execution. */
  yukilinker_c_namespace* ns_provider = yukilinker_c_namespace_create(runtime, NULL);
  yukilinker_c_namespace* ns_consumer = yukilinker_c_namespace_create(runtime, NULL);
  assert(ns_provider && ns_consumer);
  assert(yukilinker_c_namespace_link(
             runtime, ns_provider, NULL,
             YUKILINKER_C_NAMESPACE_LINK_SYSTEM | YUKILINKER_C_NAMESPACE_LINK_ALL,
             NULL) == YUKILINKER_C_OK);
  assert(yukilinker_c_namespace_link(runtime, ns_consumer, ns_provider, 0,
                                     "liblinker_exceptions_exported.so") == YUKILINKER_C_OK);
  assert(yukilinker_c_namespace_link(runtime, ns_consumer, NULL, YUKILINKER_C_NAMESPACE_LINK_SYSTEM,
                                     "libc.so:libdl.so:libm.so") == YUKILINKER_C_OK);
  snprintf(path, sizeof(path), "%s/liblinker_exceptions_exported.so", directory);
  fd = open(path, O_RDONLY | O_CLOEXEC);
  assert(fd >= 0);
  yukilinker_c_open_options prov_options = options;
  prov_options.namespace_scope = ns_provider;
  prov_options.origin = "liblinker_exceptions_exported.so";
  yukilinker_c_handle ns_prov_handle = yukilinker_c_open_fd(runtime, fd, &prov_options, &error);
  if (!ns_prov_handle.generation)
    fprintf(stderr, "ns_provider open failed: code=%u stage=%u symbol=%s\n", error.detail.code,
            error.detail.stage, error.detail.symbol);
  assert(close(fd) == 0 && ns_prov_handle.generation);
  snprintf(path, sizeof(path), "%s/liblinker_exceptions_private_cxx.so", directory);
  fd = open(path, O_RDONLY | O_CLOEXEC);
  assert(fd >= 0);
  yukilinker_c_open_options cons_options = options;
  cons_options.namespace_scope = ns_consumer;
  cons_options.origin = "cross_ns_consumer.so";
  yukilinker_c_handle ns_cons_handle = yukilinker_c_open_fd(runtime, fd, &cons_options, &error);
  assert(close(fd) == 0);
  if (ns_cons_handle.generation || error.detail.code != YUKILINKER_C_UNSUPPORTED ||
      error.detail.stage != YUKILINKER_C_RELOCATIONS ||
      error.execution != YUKILINKER_C_EXECUTION_NOT_STARTED || error.detail.execution_started ||
      error.detail.cleanup_incomplete || error.detail.relocation_type == 0)
    fprintf(stderr,
            "ns_consumer: gen=%llu code=%u stage=%u exec=%u started=%u cleanup=%u reloc=%u "
            "sym=%s\n",
            (unsigned long long)ns_cons_handle.generation, error.detail.code, error.detail.stage,
            error.execution, error.detail.execution_started, error.detail.cleanup_incomplete,
            error.detail.relocation_type, error.detail.symbol);
  assert(!ns_cons_handle.generation && error.detail.code == YUKILINKER_C_UNSUPPORTED &&
         error.detail.stage == YUKILINKER_C_RELOCATIONS &&
         error.execution == YUKILINKER_C_EXECUTION_NOT_STARTED && !error.detail.execution_started &&
         !error.detail.cleanup_incomplete && error.detail.relocation_type != 0);
  closing = yukilinker_c_close(runtime, ns_prov_handle);
  assert(!closing.handle_valid && closing.info.private_mapping_unmapped);
  assert(yukilinker_c_namespace_destroy(runtime, ns_consumer) == YUKILINKER_C_OK);
  assert(yukilinker_c_namespace_destroy(runtime, ns_provider) == YUKILINKER_C_OK);

  /* 5. System C++ ABI provider refusal with clean SYSTEM fallback. */
  yukilinker_c_open_options sys_options = {
      .size = sizeof(sys_options), .flags = RTLD_NOW, .backend = YUKILINKER_C_BACKEND_SYSTEM};
  snprintf(path, sizeof(path), "%s/sdk/libexception_sysrt.so", directory);
  yukilinker_c_handle sys_rt = yukilinker_c_open_path(runtime, path, &sys_options, &error);
  assert(sys_rt.generation);
  context = yukilinker_c_context_create(runtime, directory, NULL, NULL);
  assert(context);
  ctx_options.context = context;
  snprintf(path, sizeof(path), "%s/liblinker_exceptions_system_cxx.so", directory);
  yukilinker_c_handle sys_refused = yukilinker_c_open_path(runtime, path, &ctx_options, &error);
  assert(!sys_refused.generation && error.detail.code == YUKILINKER_C_UNSUPPORTED &&
         error.detail.stage == YUKILINKER_C_RELOCATIONS &&
         error.execution == YUKILINKER_C_EXECUTION_NOT_STARTED && !error.detail.execution_started &&
         !error.detail.cleanup_incomplete && error.detail.relocation_type != 0);
  yukilinker_c_handle sys_mod = yukilinker_c_open_path(runtime, path, &sys_options, &error);
  assert(sys_mod.generation);
  int (*caught_count)(int*);
  void* cc_addr = exception_symbol(runtime, sys_mod, "exception_caught_count");
  memcpy((void*)&caught_count, (const void*)&cc_addr, sizeof(caught_count));
  int cleaned = 0;
  assert(caught_count(&cleaned) == 73 && cleaned == 1);
  closing = yukilinker_c_close(runtime, sys_mod);
  assert(!closing.handle_valid && closing.info.reference == YUKILINKER_C_REFERENCE_RELEASED);
  closing = yukilinker_c_close(runtime, sys_rt);
  assert(!closing.handle_valid && closing.info.reference == YUKILINKER_C_REFERENCE_RELEASED);
  assert(yukilinker_c_context_destroy(runtime, context));

#if defined(YUKILINKER_TEST_SYS_UNWIND)
  /* 6. System Bionic libc.so _Unwind_Backtrace@LIBC_R refusal with clean SYSTEM fallback. */
  snprintf(path, sizeof(path), "%s/liblinker_sys_unwind.so", directory);
  yukilinker_c_handle unwind_refused = yukilinker_c_open_path(runtime, path, &options, &error);
  if (unwind_refused.generation || error.detail.code != YUKILINKER_C_UNSUPPORTED ||
      error.detail.stage != YUKILINKER_C_RELOCATIONS ||
      strcmp(error.detail.symbol, "_Unwind_Backtrace") != 0 ||
      error.execution != YUKILINKER_C_EXECUTION_NOT_STARTED || error.detail.execution_started ||
      error.detail.cleanup_incomplete || error.detail.relocation_type == 0)
    fprintf(stderr,
            "unwind_refused: gen=%llu code=%u stage=%u exec=%u started=%u cleanup=%u reloc=%u "
            "sym=%s ver=%s\n",
            (unsigned long long)unwind_refused.generation, error.detail.code, error.detail.stage,
            error.execution, error.detail.execution_started, error.detail.cleanup_incomplete,
            error.detail.relocation_type, error.detail.symbol, error.detail.version);
  assert(!unwind_refused.generation && error.detail.code == YUKILINKER_C_UNSUPPORTED &&
         error.detail.stage == YUKILINKER_C_RELOCATIONS &&
         strcmp(error.detail.symbol, "_Unwind_Backtrace") == 0 &&
         error.execution == YUKILINKER_C_EXECUTION_NOT_STARTED && !error.detail.execution_started &&
         !error.detail.cleanup_incomplete && error.detail.relocation_type != 0);
  yukilinker_c_handle unwind_sys = yukilinker_c_open_path(runtime, path, &sys_options, &error);
  assert(unwind_sys.generation);
  int (*sys_backtrace)(void);
  void* bt_addr = exception_symbol(runtime, unwind_sys, "exception_sys_backtrace");
  memcpy((void*)&sys_backtrace, (const void*)&bt_addr, sizeof(sys_backtrace));
  assert(sys_backtrace() > 0);
  closing = yukilinker_c_close(runtime, unwind_sys);
  assert(!closing.handle_valid && closing.info.reference == YUKILINKER_C_REFERENCE_RELEASED);
#endif
  /* 7. namespace_host_import supplying an -fno-exceptions C++ ABI state API must be refused. */
  snprintf(path, sizeof(path), "%s/sdk/libexception_sysrt.so", directory);
  sys_rt = yukilinker_c_open_path(runtime, path, &sys_options, &error);
  assert(sys_rt.generation);
  yukilinker_c_namespace* ns_host = yukilinker_c_namespace_create(runtime, NULL);
  assert(ns_host);
  assert(yukilinker_c_namespace_link(runtime, ns_host, NULL, YUKILINKER_C_NAMESPACE_LINK_SYSTEM,
                                     "libc.so:libdl.so:libm.so") == YUKILINKER_C_OK);
  yukilinker_c_host_import host_import = {
      .size = sizeof(host_import),
      .library = "libexception_sysrt.so",
      .symbols = "__cxa_uncaught_exceptions",
  };
  assert(yukilinker_c_namespace_host_import(runtime, ns_host, &host_import) == YUKILINKER_C_OK);
  yukilinker_c_open_options host_options = options;
  host_options.namespace_scope = ns_host;
  snprintf(path, sizeof(path), "%s/liblinker_exceptions_host_import.so", directory);
  yukilinker_c_handle host_refused = yukilinker_c_open_path(runtime, path, &host_options, &error);
  if (host_refused.generation || error.detail.code != YUKILINKER_C_UNSUPPORTED ||
      error.detail.stage != YUKILINKER_C_RELOCATIONS ||
      strcmp(error.detail.symbol, "__cxa_uncaught_exceptions") != 0 ||
      error.execution != YUKILINKER_C_EXECUTION_NOT_STARTED || error.detail.execution_started ||
      error.detail.cleanup_incomplete || error.detail.relocation_type == 0)
    fprintf(stderr,
            "host_import: gen=%llu code=%u stage=%u exec=%u started=%u cleanup=%u reloc=%u "
            "sym=%s\n",
            (unsigned long long)host_refused.generation, error.detail.code, error.detail.stage,
            error.execution, error.detail.execution_started, error.detail.cleanup_incomplete,
            error.detail.relocation_type, error.detail.symbol);
  assert(!host_refused.generation && error.detail.code == YUKILINKER_C_UNSUPPORTED &&
         error.detail.stage == YUKILINKER_C_RELOCATIONS &&
         strcmp(error.detail.symbol, "__cxa_uncaught_exceptions") == 0 &&
         error.execution == YUKILINKER_C_EXECUTION_NOT_STARTED && !error.detail.execution_started &&
         !error.detail.cleanup_incomplete && error.detail.relocation_type != 0);
  assert(yukilinker_c_namespace_destroy(runtime, ns_host) == YUKILINKER_C_OK);
  closing = yukilinker_c_close(runtime, sys_rt);
  assert(!closing.handle_valid && closing.info.reference == YUKILINKER_C_REFERENCE_RELEASED);

  /* 8. Same-context trusted_runtime=1 unwind/exception provider (LOCAL and GLOBAL). */
  const uint32_t trusted_flags[2] = {0U, (uint32_t)RTLD_GLOBAL};
  for (size_t i = 0; i < 2; ++i) {
    context = yukilinker_c_context_create(runtime, directory, NULL, NULL);
    assert(context);
    yukilinker_c_open_options trusted_options = options;
    trusted_options.context = context;
    trusted_options.flags = RTLD_NOW | trusted_flags[i];
    trusted_options.trusted_runtime = 1;
    snprintf(path, sizeof(path), "%s/liblinker_exceptions_exported.so", directory);
    yukilinker_c_handle trusted_prov =
        yukilinker_c_open_path(runtime, path, &trusted_options, &error);
    if (!trusted_prov.generation)
      fprintf(stderr, "trusted_prov[%zu] open failed: code=%u stage=%u sym=%s\n", i,
              error.detail.code, error.detail.stage, error.detail.symbol);
    assert(trusted_prov.generation);
    yukilinker_c_open_options priv_options = options;
    priv_options.context = context;
    snprintf(path, sizeof(path), "%s/liblinker_exceptions_private_cxx.so", directory);
    yukilinker_c_handle trusted_refused =
        yukilinker_c_open_path(runtime, path, &priv_options, &error);
    if (trusted_refused.generation || error.detail.code != YUKILINKER_C_UNSUPPORTED ||
        error.detail.stage != YUKILINKER_C_RELOCATIONS ||
        error.execution != YUKILINKER_C_EXECUTION_NOT_STARTED || error.detail.execution_started ||
        error.detail.cleanup_incomplete || error.detail.relocation_type == 0)
      fprintf(stderr,
              "trusted_refused[%zu]: gen=%llu code=%u stage=%u exec=%u started=%u cleanup=%u "
              "reloc=%u sym=%s\n",
              i, (unsigned long long)trusted_refused.generation, error.detail.code,
              error.detail.stage, error.execution, error.detail.execution_started,
              error.detail.cleanup_incomplete, error.detail.relocation_type, error.detail.symbol);
    assert(!trusted_refused.generation && error.detail.code == YUKILINKER_C_UNSUPPORTED &&
           error.detail.stage == YUKILINKER_C_RELOCATIONS &&
           error.execution == YUKILINKER_C_EXECUTION_NOT_STARTED &&
           !error.detail.execution_started && !error.detail.cleanup_incomplete &&
           error.detail.relocation_type != 0);
    closing = yukilinker_c_close(runtime, trusted_prov);
    if (trusted_flags[i] & (uint32_t)RTLD_GLOBAL) {
      assert(closing.handle_valid && !closing.info.private_mapping_unmapped);
      assert(yukilinker_c_context_destroy(runtime, context));
      closing = yukilinker_c_close(runtime, trusted_prov);
      assert(!closing.handle_valid && closing.info.private_mapping_unmapped);
    } else {
      assert(!closing.handle_valid && closing.info.private_mapping_unmapped);
      assert(yukilinker_c_context_destroy(runtime, context));
    }
  }

  /* 9. Multi-hop private closure: root has no unwind symbols, child binds system C++ ABI. */
  snprintf(path, sizeof(path), "%s/sdk/libexception_sysrt.so", directory);
  sys_rt = yukilinker_c_open_path(runtime, path, &sys_options, &error);
  assert(sys_rt.generation);
  context = yukilinker_c_context_create(runtime, directory, NULL, NULL);
  assert(context);
  ctx_options.context = context;
  snprintf(path, sizeof(path), "%s/liblinker_exceptions_sys_wrapper.so", directory);
  yukilinker_c_handle wrapper_refused = yukilinker_c_open_path(runtime, path, &ctx_options, &error);
  if (wrapper_refused.generation || error.detail.code != YUKILINKER_C_UNSUPPORTED ||
      error.detail.stage != YUKILINKER_C_RELOCATIONS ||
      error.execution != YUKILINKER_C_EXECUTION_NOT_STARTED || error.detail.execution_started ||
      error.detail.cleanup_incomplete || error.detail.relocation_type == 0)
    fprintf(stderr,
            "wrapper_refused: gen=%llu code=%u stage=%u exec=%u started=%u cleanup=%u reloc=%u "
            "sym=%s\n",
            (unsigned long long)wrapper_refused.generation, error.detail.code, error.detail.stage,
            error.execution, error.detail.execution_started, error.detail.cleanup_incomplete,
            error.detail.relocation_type, error.detail.symbol);
  assert(!wrapper_refused.generation && error.detail.code == YUKILINKER_C_UNSUPPORTED &&
         error.detail.stage == YUKILINKER_C_RELOCATIONS &&
         error.execution == YUKILINKER_C_EXECUTION_NOT_STARTED && !error.detail.execution_started &&
         !error.detail.cleanup_incomplete && error.detail.relocation_type != 0);
  assert(yukilinker_c_context_destroy(runtime, context));
  closing = yukilinker_c_close(runtime, sys_rt);
  assert(!closing.handle_valid && closing.info.reference == YUKILINKER_C_REFERENCE_RELEASED);

  puts("PASS PRIVATE unwind/exception closure gate, cross-context and SYSTEM fallback checks");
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
  check_unwind_gate_policies(runtime, directory);
  puts("PASS C host external exceptions, callback cleanup and same-process retries");
}
#endif

static size_t mock_exit_appends = 0;
static size_t mock_exit_finalizes = 0;
static size_t mock_exit_fail_after = SIZE_MAX;

static int mock_exit_append(void (*cb)(void*), void* arg, void* dso) {
  (void)arg;
  (void)dso;
  assert(cb != NULL);
  if (mock_exit_appends >= mock_exit_fail_after) {
    errno = ENOMEM;
    return -1;
  }
  ++mock_exit_appends;
  return 0;
}

static void mock_exit_finalize(void* dso) {
  assert(dso != NULL);
  ++mock_exit_finalizes;
}

static void mock_exit_release(void* ptr) { (void)ptr; }

#if !defined(YUKILINKER_TEST_CFI)
static int nested_init_probe_runs = 0;

static void nested_bionic_init_probe(void) {
  /* Runs inside Bionic do_dlopen -> call_constructors while ProtectedDataGuard is active. */
  assert(yukilinker_c_bionic_prepare_linker());
  yukilinker_c_bionic_soinfo_layout layout = {0};
  assert(yukilinker_c_bionic_probe_soinfo_layout(&layout) && layout.valid);
  assert(yukilinker_c_bionic_drop_module_from_solist("liblinker_module.so", true, true) >= 1);
  ++nested_init_probe_runs;
}
#endif

static uintptr_t boundary_probe_callback(uintptr_t arg0, uintptr_t arg1, uintptr_t arg2,
                                         uintptr_t arg3) {
  (void)arg1;
  (void)arg2;
  (void)arg3;
  assert(yukilinker_c_exception_boundary_active());
  return arg0 + 7U;
}

static uintptr_t boundary_fork_callback(uintptr_t arg0, uintptr_t arg1, uintptr_t arg2,
                                        uintptr_t arg3) {
  (void)arg0;
  (void)arg1;
  (void)arg2;
  (void)arg3;
  assert(yukilinker_c_exception_boundary_active());
  const pid_t parent_tid = (pid_t)syscall(SYS_gettid);
  sigset_t before_mask;
  assert(pthread_sigmask(SIG_SETMASK, NULL, &before_mask) == 0);
  yukilinker_c_exception_prepare_fork();
  const pid_t child = fork();
  assert(child >= 0);
  if (child == 0) {
    yukilinker_c_exception_after_fork_child(parent_tid);
    yukilinker_c_exception_after_fork_child(0);
    sigset_t child_mask;
    if (pthread_sigmask(SIG_SETMASK, NULL, &child_mask) != 0) _exit(71);
    if (!sigismember(&before_mask, SIGSEGV) && sigismember(&child_mask, SIGSEGV)) _exit(72);
    if (!sigismember(&before_mask, SIGUSR1) && sigismember(&child_mask, SIGUSR1)) _exit(73);
    if (!yukilinker_c_exception_boundary_active()) _exit(74);
    _exit(0);
  }
  yukilinker_c_exception_after_fork_parent();
  sigset_t parent_mask;
  assert(pthread_sigmask(SIG_SETMASK, NULL, &parent_mask) == 0);
  assert(sigismember(&before_mask, SIGSEGV) || !sigismember(&parent_mask, SIGSEGV));
  assert(sigismember(&before_mask, SIGUSR1) || !sigismember(&parent_mask, SIGUSR1));
  int st = 0;
  assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);
  return 99U;
}

#if defined(YUKILINKER_TEST_ANONYMOUS_CORE)
static void* core_fork_peer_probe(void* opaque) {
  int* ok = (int*)opaque;
  *ok = (!yukilinker_c_core_runtime_profile_ready(0x1000U, 0x1000U) &&
         !yukilinker_c_core_runtime_closed() && yukilinker_c_core_retirement_unmap() == NULL)
            ? 1
            : 0;
  return NULL;
}
#endif

static void check_bionic_and_boundary(const char* directory) {
  assert(yukilinker_c_has_feature(YUKILINKER_C_FEATURE_BIONIC_UTILITIES) == 1);
  assert(yukilinker_c_has_feature(YUKILINKER_C_FEATURE_EXCEPTION_BOUNDARY) == 1);
  assert(yukilinker_c_has_feature(YUKILINKER_C_FEATURE_ANONYMOUS_CORE) == 1);

  assert(!yukilinker_c_bionic_configure(NULL));
  yukilinker_c_bionic_config cfg = {0};
  cfg.size = sizeof(cfg);
  cfg.version = YUKILINKER_C_BIONIC_CONFIG_VERSION;
  assert(yukilinker_c_bionic_configure(&cfg));
  assert(strcmp(yukilinker_c_bionic_stage_name(YUKILINKER_C_BIONIC_STAGE_LINKER), "linker") == 0);
  assert(strcmp(yukilinker_c_bionic_error_name(YUKILINKER_C_BIONIC_NONE), "none") == 0);
  assert(yukilinker_c_bionic_name_anonymous_exec(NULL) == 0);
  assert(yukilinker_c_bionic_hide_from_solist("") == 0);
  assert(yukilinker_c_bionic_drop_module_from_solist("", true, true) == 0);
  assert(yukilinker_c_bionic_prepare_linker());
  {
    yukilinker_c_bionic_soinfo_layout layout = {0};
    assert(yukilinker_c_bionic_probe_soinfo_layout(&layout) && layout.valid);
    assert(layout.size_offset > 0 && layout.next_offset > 0 && layout.ctor_offset > 0);
    const uintptr_t somain_addr = (uintptr_t)getauxval(AT_PHDR);
    const uintptr_t linker_addr = (uintptr_t)getauxval(AT_BASE);
    if (somain_addr != 0) {
      assert(yukilinker_c_bionic_drop_lib_containing(somain_addr, true) == 0);
      assert(yukilinker_c_bionic_release_lib_containing(somain_addr) == 0);
    }
    if (linker_addr != 0) {
      assert(yukilinker_c_bionic_drop_lib_containing(linker_addr, true) == 0);
      assert(yukilinker_c_bionic_release_lib_containing(linker_addr) == 0);
    }
  }
#if !defined(YUKILINKER_TEST_CFI)
  {
    char mod_path[4096];
    snprintf(mod_path, sizeof(mod_path), "%s/liblinker_module.so", directory);
    void (*cb_fn)(void) = nested_bionic_init_probe;
    uintptr_t cb_addr = 0;
    memcpy(&cb_addr, &cb_fn, sizeof(cb_addr));
    char cb_buf[32];
    snprintf(cb_buf, sizeof(cb_buf), "%llx", (unsigned long long)cb_addr);
    nested_init_probe_runs = 0;
    assert(setenv("YUKILINKER_TEST_INIT_CALLBACK", cb_buf, 1) == 0);
    void* mod = dlopen(mod_path, RTLD_NOW | RTLD_LOCAL);
    assert(unsetenv("YUKILINKER_TEST_INIT_CALLBACK") == 0);
    assert(mod != NULL && nested_init_probe_runs == 1);
    assert(yukilinker_c_bionic_drop_module_from_solist("liblinker_module.so", true, true) >= 1);
    void* sym = dlsym(mod, "module_answer");
    assert(sym != NULL);
    assert(yukilinker_c_bionic_close_and_clean(mod, (uintptr_t)sym, true));

    pid_t hide_child = fork();
    assert(hide_child >= 0);
    if (hide_child == 0) {
      void* child_mod = dlopen(mod_path, RTLD_NOW | RTLD_LOCAL);
      if (child_mod == NULL) _exit(81);
      if (yukilinker_c_bionic_hide_from_solist("liblinker_module.so") != 1) _exit(82);
      if (yukilinker_c_bionic_hide_from_solist("liblinker_module.so") != 0) _exit(83);
      char peer_path[4096];
      snprintf(peer_path, sizeof(peer_path), "%s/libpremap_track.so", directory);
      void* peer_mod = dlopen(peer_path, RTLD_NOW | RTLD_LOCAL);
      if (peer_mod == NULL) _exit(84);
      _exit(0);
    }
    int hide_st = 0;
    assert(waitpid(hide_child, &hide_st, 0) == hide_child && WIFEXITED(hide_st) &&
           WEXITSTATUS(hide_st) == 0);
  }
#endif
  yukilinker_c_bionic_reclaim_cfi_shadow(0, 4096U);
  yukilinker_c_bionic_sync_cfi_shadow(0x1000U, 0x1000U, 4096U);

  yukilinker_c_bionic_exit_services services = {mock_exit_append, mock_exit_finalize,
                                                mock_exit_release};
  yukilinker_c_bionic_exit_result exit_res = {0};
  mock_exit_appends = 0;
  mock_exit_finalizes = 0;
  mock_exit_fail_after = SIZE_MAX;
  yukilinker_c_bionic_compact_exit_handlers_with_services(&services, 4096U, &exit_res);
  assert(exit_res.status == YUKILINKER_C_BIONIC_EXIT_COMPLETE);
  assert(exit_res.requested > 0 && exit_res.registered == exit_res.requested);
  assert(mock_exit_finalizes == 1 && mock_exit_appends == exit_res.requested);

  mock_exit_appends = 0;
  mock_exit_finalizes = 0;
  mock_exit_fail_after = 2U;
  yukilinker_c_bionic_compact_exit_handlers_with_services(&services, 4096U, &exit_res);
  assert(exit_res.status == YUKILINKER_C_BIONIC_EXIT_REGISTRATION_FAILED);
  assert(exit_res.registered == 2U && mock_exit_finalizes == 1);

#if defined(YUKILINKER_TEST_ANONYMOUS_CORE)
  assert(yukilinker_c_core_finish_runtime_retirement() == EINVAL);
  {
    assert(yukilinker_c_core_prepare_fork());
    pthread_t peer;
    int peer_ok = 0;
    assert(pthread_create(&peer, NULL, core_fork_peer_probe, &peer_ok) == 0);
    assert(pthread_join(peer, NULL) == 0 && peer_ok == 1);
    yukilinker_c_core_after_fork_parent();
    pid_t core_child = fork();
    assert(core_child >= 0);
    if (core_child == 0) {
      yukilinker_c_core_after_fork_child();
      assert(yukilinker_c_core_finish_runtime_retirement() == EINVAL);
      _exit(0);
    }
    int core_st = 0;
    assert(waitpid(core_child, &core_st, 0) == core_child && WIFEXITED(core_st) &&
           WEXITSTATUS(core_st) == 0);
  }
#endif
  {
    /* Verify PROT_NONE empty-file anonymization does not SIGBUS and keeps PROT_NONE. */
    char tmp_path[] = "/data/local/tmp/yl_prot_none_XXXXXX";
    int tmp_fd = mkstemp(tmp_path);
    if (tmp_fd >= 0) {
      unlink(tmp_path);
      void* p = mmap(NULL, 4096U, PROT_NONE, MAP_PRIVATE, tmp_fd, 0);
      assert(p != MAP_FAILED);
      assert(yukilinker_c_bionic_spoof_fd_maps(tmp_fd, true) >= 1);
      FILE* maps = fopen("/proc/self/maps", "re");
      assert(maps != NULL);
      char* line = NULL;
      size_t cap = 0;
      char needle[32];
      snprintf(needle, sizeof(needle), "%llx-", (unsigned long long)(uintptr_t)p);
      int matched = 0;
      while (getline(&line, &cap, maps) >= 0) {
        if (strncmp(line, needle, strlen(needle)) == 0) {
          assert(strstr(line, "---p") != NULL);
          matched = 1;
          break;
        }
      }
      free(line);
      fclose(maps);
      assert(matched == 1);
      assert(munmap(p, 4096U) == 0);
      close(tmp_fd);
    }
    /* Verify execute-only empty-file anonymization does not crash when supported. */
    char xo_path[] = "/data/local/tmp/yl_prot_exec_XXXXXX";
    int xo_fd = mkstemp(xo_path);
    if (xo_fd >= 0) {
      unlink(xo_path);
      void* xp = mmap(NULL, 4096U, PROT_EXEC, MAP_PRIVATE, xo_fd, 0);
      if (xp != MAP_FAILED) {
        (void)yukilinker_c_bionic_spoof_fd_maps(xo_fd, true);
        assert(munmap(xp, 4096U) == 0);
      }
      close(xo_fd);
    }
    /* Verify multi-VMA anonymous exec naming completes after closing /proc/self/maps. */
    void* exec_pages = mmap(NULL, 8192U, PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (exec_pages != MAP_FAILED) {
      (void)yukilinker_c_bionic_name_anonymous_exec("yl_test_exec");
      assert(munmap(exec_pages, 8192U) == 0);
    }
    /* Verify Android 18 [anon:16k:<path> (deleted)] VMA anonymization via spoof_fd_maps. */
    char c16_path[] = "/data/local/tmp/yl16_XXXXXX";
    int c16_fd = mkstemp(c16_path);
    if (c16_fd >= 0) {
      unlink(c16_path);
      long pg_raw = sysconf(_SC_PAGESIZE);
      size_t pg = pg_raw > 0 ? (size_t)pg_raw : 4096U;
      void* cp = mmap(NULL, pg, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
      assert(cp != MAP_FAILED);
      memcpy(cp, "YZ16", 4);
      char anon_name[80];
      int nlen = snprintf(anon_name, sizeof(anon_name), "16k:%s (deleted)", c16_path);
      assert(nlen > 0 && (size_t)nlen < sizeof(anon_name));
#ifndef PR_SET_VMA
#define PR_SET_VMA 0x53564d41
#endif
#ifndef PR_SET_VMA_ANON_NAME
#define PR_SET_VMA_ANON_NAME 0
#endif
      if (prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME, cp, pg, anon_name) == 0) {
        assert(yukilinker_c_bionic_spoof_fd_maps(c16_fd, true) >= 1);
        FILE* maps = fopen("/proc/self/maps", "re");
        assert(maps != NULL);
        char* line = NULL;
        size_t cap = 0;
        char needle[32];
        snprintf(needle, sizeof(needle), "%llx-", (unsigned long long)(uintptr_t)cp);
        int matched = 0;
        while (getline(&line, &cap, maps) >= 0) {
          if (strncmp(line, needle, strlen(needle)) == 0) {
            assert(strstr(line, "[anon:16k:") == NULL);
            assert(strstr(line, "rw-p") != NULL);
            matched = 1;
            break;
          }
        }
        free(line);
        fclose(maps);
        assert(matched == 1);
        assert(memcmp(cp, "YZ16", 4) == 0);
      }
      assert(munmap(cp, pg) == 0);
      close(c16_fd);
    }
  }
  assert(!yukilinker_c_exception_boundary_active());
  uintptr_t (*probe_fn)(uintptr_t, uintptr_t, uintptr_t, uintptr_t) = boundary_probe_callback;
  void* probe_ptr = NULL;
  memcpy(&probe_ptr, &probe_fn, sizeof(probe_ptr));
  uintptr_t out = 0;
  assert(yukilinker_c_call_module(probe_ptr, 35U, 0, 0, 0, &out) && out == 42U);
  assert(!yukilinker_c_exception_boundary_active());
  uintptr_t (*fork_probe_fn)(uintptr_t, uintptr_t, uintptr_t, uintptr_t) = boundary_fork_callback;
  void* fork_probe_ptr = NULL;
  memcpy(&fork_probe_ptr, &fork_probe_fn, sizeof(fork_probe_ptr));
  out = 0;
  assert(yukilinker_c_call_module(fork_probe_ptr, 0, 0, 0, 0, &out) && out == 99U);
  assert(!yukilinker_c_exception_boundary_active());

#if defined(YUKILINKER_TEST_EXCEPTIONS) && !defined(YUKILINKER_TEST_CFI)
#if defined(__ANDROID__)
  {
    extern void* __cxa_get_globals_fast(void);
    assert(__cxa_get_globals_fast() == NULL);
  }
#endif
  char ex_path[4096];
  snprintf(ex_path, sizeof(ex_path), "%s/liblinker_exceptions.so", directory);
  void* ex_mod = dlopen(ex_path, RTLD_NOW | RTLD_LOCAL);
  assert(ex_mod != NULL);
  void* ex_four = dlsym(ex_mod, "exception_four");
  assert(ex_four != NULL);
  int cleaned = 0;
  uintptr_t val = 19U;
  assert(yukilinker_c_call_module(ex_four, 0, 20U, 22U, (uintptr_t)&cleaned, &val) && val == 42U);
  val = 19U;
  assert(yukilinker_c_call_module(ex_four, 1U, 0, 0, (uintptr_t)&cleaned, &val) && val == 73U);
  val = 19U;
  assert(!yukilinker_c_call_module(ex_four, 2U, 0, 0, (uintptr_t)&cleaned, &val) && val == 19U);
  assert(yukilinker_c_exception_caught());
  assert(cleaned == 3);
  assert(!yukilinker_c_exception_boundary_active());
  assert(dlclose(ex_mod) == 0);
#else
  (void)directory;
#endif
}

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
  check_bionic_and_boundary(directory);
  puts("PASS C API and module ownership");
  return 0;
}

#if !defined(YUKILINKER_TEST_SHARED)
int main(int argc, char** argv) {
  assert(argc == 2);
  return yukilinker_test_run(argv[1]);
}
#endif
