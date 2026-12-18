# Build and integrate

Use CMake 3.22 or newer, Ninja and Android NDK `30.0.16248370`. Configure at
API 26 with `arm64-v8a`, `armeabi-v7a`, `x86` or `x86_64`, or at API 37 with
`riscv64`, using a separate build directory for each ABI.

```sh
cmake -S . -B out/arm64 -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE="$ANDROID_NDK/build/cmake/android.toolchain.cmake" \
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-26
cmake --build out/arm64
cmake --install out/arm64 --prefix "$PWD/out/install"
```

Each ABI installs three production libraries under `lib/<abi>/` (`libylrt*`,
`libylcore*`, and `libyloader*`). The public headers are directly under
`include/`. All five ABIs can share an installation prefix because exported
CMake targets use separate ABI directories. The library filename suffix gives
the pointer width. The ABI directory identifies the instruction set.

## Archive consumption

Point `YukiLinker_DIR` at `<prefix>/lib/cmake/YukiLinker` and configure with the
matching Android toolchain.

The consumer's API level must be at least the one used to build its ABI's
archive. When several installation prefixes are available, `find_package`
skips those missing the requested ABI or requiring a newer API. An API 31
Core can use the API 26 installation directly. Source integration uses the
Core's selected Android platform.

```cmake
cmake_minimum_required(VERSION 3.22)
project(MyCore LANGUAGES C)
find_package(YukiLinker 1 CONFIG REQUIRED)
add_library(core SHARED core.c)
target_link_libraries(core PRIVATE YukiLinker::runtime)
```

C++ consumers use `LANGUAGES CXX` and C++17. Runtime functions and state bind
locally in each Core. Expose application services through explicitly exported
Core functions.

## Source consumption

```cmake
cmake_minimum_required(VERSION 3.22)
project(MyCore LANGUAGES C)
add_subdirectory(path/to/YukiLinker sdk)
add_library(core SHARED core.c)
yukilinker_add_runtime_sources(core)
```

Call the helper at file scope in the Core target's directory. It enables C++
and ASM and adds the runtime sources and their compilation settings. The archive
and source forms share those settings. Core translation units select their own
exception and RTTI flags. Choose one integration form per Core. Duplicate source
attachment or mixed archive/source integration is rejected.

Runtime business code is compiled with `-fno-exceptions` and a forced header
that rejects accidental exception enablement. The sole exception is
`src/runtime/module_exception_bridge.cpp`: its isolated, non-LTO object uses
`-fexceptions` to catch exceptions escaping external module callbacks. It
contains no internal throws or allocating diagnostics. On Android, it also
supplies `pthread_key_t`-backed hidden `__cxa_get_globals` /
`__cxa_get_globals_fast` definitions so `libyloader` and anonymous Cores
stay free of both `PT_TLS` and compiler-rt `emutls`. Both integration forms link the C++ exception ABI support
privately; they do not change the host's exception flags. Sanitizers still
instrument the bridge, while CFI does not instrument its assembly call trampoline.

## Build options

| Option | Default | Effect |
| --- | --- | --- |
| `YUKILINKER_BUILD_BOOTSTRAP` | `ON` | Build the shared Core loader |
| `YUKILINKER_BOOTSTRAP_LEGACY_BRIDGE` | `OFF` | Export legacy `yuki_bootstrap_call_module_v1` in bootstrap loader |
| `YUKILINKER_CFI` | `OFF` | Instrument runtime for a system-loaded CFI Core (API 27+) |
| `YUKILINKER_SANITIZER` | empty | Select NDK address, hwaddress, undefined or thread instrumentation. YukiLinker does not support HWASan on `riscv64`. |

Apply compatible instrumentation to the containing Core and its system-loaded
modules. Use fresh output and install directories for different configurations.
Debug paths use `/yukilinker`, `/yukilinker/build` and `/ndk`. Configure GDB
substitutions from the build root before the source root.

## Native hosts

Configure `tests/` as an independent CMake project with the same toolchain.
Run `c_host <fixtures>`, `cpp_host <fixtures>` and `bootstrap_host <fixtures>`
under the matching Android linker. Include the fixture directory and its `sdk/`
subdirectory in `LD_LIBRARY_PATH`.

The `tests/consumer` project builds a shared Core from either language host.
Set `YUKILINKER_RUNTIME_FORM=archive|sources` and
`YUKILINKER_CONSUMER_LANGUAGE=C|CXX`. The archive form uses the installed package.
`YUKILINKER_CONSUMER_NOEXCEPT=ON` checks disabled exceptions and RTTI. Run a
consumer with `bootstrap_host --system <absolute-core.so> <fixtures>` to check
Core unloading followed by fork and process-exit cleanup.

CI builds `arm64-v8a`, `armeabi-v7a`, `x86` and `x86_64` at API 26 and 31, and
`riscv64` at API 37, installs the SDK and compiles the Native hosts and
consumers. The downloadable archives target API 26 (and API 37 for `riscv64`).
Local QEMU execution needs a provisioned Bionic runtime. The NDK supplies link
stubs for compilation, so provision executable Bionic libraries separately.
