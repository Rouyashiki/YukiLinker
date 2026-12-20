// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Rouyashiki <https://rouyashiki.org>

#include <android/dlext.h>
#include <assert.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>

#if defined(TLSDESC_IMPORTER)
// All TLS comes from an optional global provider. This image has no PT_TLS or DT_NEEDED.
extern __thread int fixture_tls_value __attribute__((weak));
int* imported_tls_address(void) { return &fixture_tls_value; }
#elif defined(TLSDESC_PROVIDER)
__thread int fixture_tls_value = 42;
int* provided_tls_address(void) { return &fixture_tls_value; }
#elif defined(EMUTLS_RUNTIME)
__attribute__((visibility("default"))) __thread int emutls_runtime_anchor = 1;
__attribute__((visibility("default"))) int* emutls_runtime_slot(void) {
  return &emutls_runtime_anchor;
}
#elif defined(RETRY_CONSUMER)
extern int module_answer(void);
extern void* retry_dso __asm__("__dso_handle");
extern int on_close(void (*)(void*), void*, void*) __asm__("__cxa_atexit");
extern int on_thread_exit(void (*)(void*), void*, void*) __asm__("__cxa_thread_atexit_impl");
static void count_thread_exit(void* calls) { ++*(int*)calls; }
int register_thread_cleanup(int* calls) {
  return on_thread_exit(count_thread_exit, calls, (void*)&retry_dso);
}
static void read_dependency(void* output) { *(int*)output = module_answer(); }
int register_cleanup(int* output, void (*callback)(void*), void* arg) {
  return on_close(read_dependency, output, (void*)&retry_dso) ||
         on_close(callback, arg, (void*)&retry_dso);
}
#elif defined(KEY_PROVIDER)
static int delete_key(pthread_key_t key) { return (int)key; }
extern __typeof__(delete_key) pthread_key_delete __attribute__((alias("delete_key")));
int (*fixture_key_provider(void))(pthread_key_t) { return delete_key; }
#elif defined(KEY_CONSUMER)
#pragma weak pthread_key_create
#pragma weak pthread_setspecific
extern int (*fixture_key_provider(void))(pthread_key_t);
int fixture_key_bindings(void) {
  return pthread_key_delete == fixture_key_provider() && !pthread_key_create &&
         !pthread_setspecific;
}
#elif defined(DL_EXPORT_FIXTURE)
void* dlopen(const char* name, int flags) {
  (void)name;
  (void)flags;
  return NULL;
}

void* android_dlopen_ext(const char* name, int flags, const android_dlextinfo* info) {
  (void)info;
  return dlopen(name, flags);
}

static void* init_open;
static void* init_ext;

static void* lookup_from_worker(void* unused) {
  (void)unused;
  init_open = dlsym(RTLD_DEFAULT, "dlopen");
  init_ext = dlvsym(RTLD_DEFAULT, "android_dlopen_ext", "LIBC");
  assert(dlsym(RTLD_DEFAULT, "dlsym") == (void*)dlsym);
  return dlvsym(RTLD_DEFAULT, "dlopen", "LIBC");
}

__attribute__((constructor)) static void lookup_during_init(void) {
  pthread_t worker;
  void* standard = NULL;
  assert(pthread_create(&worker, NULL, lookup_from_worker, NULL) == 0);
  assert(pthread_join(worker, &standard) == 0);
  assert(standard && standard == dlvsym(RTLD_DEFAULT, "dlopen", "LIBC"));
}

void fixture_check_init_lookup(void* expected_open, void* expected_ext) {
  assert(init_open == expected_open);
  assert(init_ext == expected_ext);
}

__attribute__((destructor)) static void check_dlopen_during_fini(void) {
  assert(dlsym(RTLD_DEFAULT, "dlopen") == (void*)dlopen);
}

void fixture_check_dlopen(void* exported, void* native) {
  assert(exported == (void*)dlopen && native && native != exported);
  assert(dlsym(RTLD_DEFAULT, "dlopen") == exported);
  assert(dlvsym(RTLD_DEFAULT, "dlopen", "FIXTURE_DL") == exported);
  // This image exports dlopen only at FIXTURE_DL. LIBC still names its caller-bound stub.
  void* standard = dlvsym(RTLD_DEFAULT, "dlopen", "LIBC");
  assert(standard && standard != exported && standard != native);
  assert(dlsym(RTLD_NEXT, "dlopen") == native);
  assert(dlsym(RTLD_DEFAULT, "android_dlopen_ext") == (void*)android_dlopen_ext);
  assert(dlvsym(RTLD_DEFAULT, "android_dlopen_ext", "LIBC") == (void*)android_dlopen_ext);
}
#elif defined(MEMTAG_FIXTURE)
__attribute__((visibility("default"), aligned(16))) int memtag_exported_box[4] = {10, 20, 30, 40};
__attribute__((visibility("hidden"), aligned(16), used)) int memtag_local_box[4] = {1, 2, 3, 4};
static int* volatile memtag_rel_inbounds = &memtag_local_box[2];
static int* volatile memtag_rel_after_slot = &memtag_local_box[4];
__attribute__((visibility("default"))) int* volatile memtag_abs_ref = &memtag_exported_box[1];
__attribute__((visibility("default"), section("mtsec"), aligned(16),
               used)) int memtag_sec_item[4] = {77, 78, 79, 80};
__attribute__((visibility("default"), aligned(16))) int memtag_bss_box[4];
extern char __start_mtsec[] __attribute__((visibility("default")));
extern char __stop_mtsec[] __attribute__((visibility("default")));
extern int* memtag_rel_before_slot __attribute__((visibility("hidden")));
__asm__(
    ".globl memtag_zero_object\n"
    "memtag_zero_object = memtag_exported_box\n"
    ".type memtag_zero_object, %object\n"
    ".size memtag_zero_object, 0\n"
    ".data\n"
    ".p2align 3\n"
    "memtag_rel_before_slot:\n"
    ".reloc ., R_AARCH64_ABS64, memtag_local_box - 16\n"
    ".quad 0\n"
    ".previous\n");
__attribute__((visibility("default"))) int* memtag_glob_dat_addr(void) {
  return memtag_exported_box;
}
__attribute__((visibility("default"))) int memtag_check_relocations(Dl_info* out_info) {
  int* local_base = memtag_rel_inbounds - 2;
  int* volatile before_ptr = memtag_rel_before_slot;
  int* volatile after_ptr = memtag_rel_after_slot;
  if (local_base[0] != 1 || local_base[3] != 4) return 0;
  if ((uintptr_t)after_ptr - (uintptr_t)local_base != 4 * sizeof(int)) return 0;
  if ((uintptr_t)local_base - (uintptr_t)before_ptr != 4 * sizeof(int)) return 0;
  int* exp_got = memtag_glob_dat_addr();
  if (!exp_got || exp_got[0] != 10 || exp_got[3] != 40) return 0;
  if ((uintptr_t)memtag_abs_ref - (uintptr_t)exp_got != sizeof(int) || *memtag_abs_ref != 20)
    return 0;
  if ((size_t)(__stop_mtsec - __start_mtsec) != sizeof(memtag_sec_item)) return 0;
  if (memtag_sec_item[0] != 77 || memtag_sec_item[3] != 80) return 0;
  void* sym_exp = dlsym(RTLD_DEFAULT, "memtag_exported_box");
  void* sym_bss = dlsym(RTLD_DEFAULT, "memtag_bss_box");
  void* sym_zero_obj = dlsym(RTLD_DEFAULT, "memtag_zero_object");
  void* sym_stop = dlsym(RTLD_DEFAULT, "__stop_mtsec");
  if (sym_exp != (void*)exp_got || !sym_bss) return 0;
  ((int*)sym_bss)[0] = 91;
  if (memtag_bss_box[0] != 91) return 0;
  if (((uintptr_t)sym_zero_obj >> 56) != 0 || ((uintptr_t)sym_stop >> 56) != 0) return 0;
  if (((uintptr_t)sym_zero_obj & ((UINT64_C(1) << 56) - 1)) !=
      ((uintptr_t)exp_got & ((UINT64_C(1) << 56) - 1)))
    return 0;
  if (((uintptr_t)sym_stop & ((UINT64_C(1) << 56) - 1)) !=
      ((uintptr_t)sym_bss & ((UINT64_C(1) << 56) - 1)))
    return 0;
  if (!out_info || dladdr(&exp_got[2], out_info) == 0) return 0;
  if (!out_info->dli_sname || out_info->dli_saddr != (void*)exp_got) return 0;
  return 1;
}
#elif defined(EMUTLS_OBSERVER)
// This caller imports an ordinary function but has no emutls relocations of its own.
extern int* emutls_slot(void);
int emutls_observe(void) {
  void* scopes[] = {RTLD_DEFAULT, RTLD_NEXT};
  for (unsigned i = 0; i < sizeof(scopes) / sizeof(scopes[0]); ++i) {
    void* (*access)(void*) = (void* (*)(void*))dlsym(scopes[i], "__emutls_get_address");
    void* control = dlsym(scopes[i], "__emutls_v.fixture_shared");
    if (!access || !control || access(control) != emutls_slot()) return 0;
  }
  return 1;
}
#elif defined(EMUTLS_PASSIVE)
// Plain C emits only a control and its initial bytes for an unused definition.
__attribute__((visibility("default"), aligned(128))) __thread int fixture_shared = 42;
__attribute__((visibility("default"))) __thread int fixture_unread = 17;
__asm__(
    ".globl __emutls_v.fixture_alias\n.set __emutls_v.fixture_alias, __emutls_v.fixture_shared");
static pthread_once_t once = PTHREAD_ONCE_INIT;
static pthread_key_t key;
static int key_status = -1;

static void create_key(void) { key_status = pthread_key_create(&key, NULL); }
__attribute__((destructor)) static void delete_key(void) {
  if (key_status == 0 && pthread_key_delete(key) != 0) abort();
}

__attribute__((visibility("default"))) int emutls_passive_key(void) {
  int value;
  if (pthread_once(&once, create_key) || key_status || pthread_setspecific(key, &value)) return 0;
  const int matched = pthread_getspecific(key) == &value;
  return pthread_setspecific(key, NULL) == 0 && matched;
}
#elif defined(PREMAP_TRACK_FIXTURE)
static int local_ctors;
static volatile int* shared_counts(void) {
  const char* raw = getenv("YUKILINKER_TEST_PREMAP_COUNTS");
  return raw ? (volatile int*)(uintptr_t)strtoull(raw, NULL, 16) : NULL;
}
__attribute__((constructor)) static void premap_track_ctor(void) {
  ++local_ctors;
  volatile int* counts = shared_counts();
  if (counts) __atomic_add_fetch(&counts[0], 1, __ATOMIC_SEQ_CST);
}
__attribute__((destructor)) static void premap_track_dtor(void) {
  volatile int* counts = shared_counts();
  if (counts) __atomic_add_fetch(&counts[1], 1, __ATOMIC_SEQ_CST);
}
__attribute__((visibility("default"))) int premap_track_answer(void) { return 100 + local_ctors; }
#elif defined(PREMAP_IFUNC_FIXTURE)
typedef int (*premap_fn)(void);
static int premap_impl(void) { return 55; }
premap_fn premap_resolver(void) {
  const char* raw = getenv("YUKILINKER_TEST_PREMAP_COUNTS");
  if (raw) {
    volatile int* counts = (volatile int*)(uintptr_t)strtoull(raw, NULL, 16);
    if (counts) __atomic_add_fetch(&counts[2], 1, __ATOMIC_SEQ_CST);
  }
  return premap_impl;
}
__attribute__((visibility("default"))) int premap_ifunc_entry(void)
    __attribute__((ifunc("premap_resolver")));
__attribute__((visibility("default"))) premap_fn premap_ifunc_slot = premap_ifunc_entry;
#else
#include <string.h>
static int value;
__attribute__((constructor)) static void initialize(void) {
  const char* init_cb = getenv("YUKILINKER_TEST_INIT_CALLBACK");
  if (init_cb && init_cb[0] != '\0') {
    void (*cb)(void) = NULL;
    uintptr_t raw = (uintptr_t)strtoull(init_cb, NULL, 16);
    memcpy(&cb, &raw, sizeof(cb));
    if (cb) cb();
  }
  const char* address = getenv("YUKILINKER_TEST_WAIT_BARRIER");
  if (address) {
    pthread_barrier_t* barrier = (pthread_barrier_t*)(uintptr_t)strtoull(address, NULL, 16);
    for (unsigned i = 0; i < 2; ++i) {
      int status = pthread_barrier_wait(barrier);
      if (status != 0 && status != PTHREAD_BARRIER_SERIAL_THREAD) abort();
    }
  }
  value = 42;
}
__attribute__((destructor)) static void finalize(void) { value = 0; }
__attribute__((visibility("default"))) int module_answer(void) { return value; }
__attribute__((visibility("default"))) void module_count_key_exit(void* calls) { ++*(int*)calls; }
#endif
