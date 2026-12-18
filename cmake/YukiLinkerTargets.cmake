# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

# YUKILINKER_SUPPORTED_ABIS (YukiLinkerOptions.cmake) is the one allowlist; each entry needs its
# branch below.
if(NOT CMAKE_ANDROID_ARCH_ABI IN_LIST YUKILINKER_SUPPORTED_ABIS)
  string(REPLACE ";" " and " _yukilinker_abis "${YUKILINKER_SUPPORTED_ABIS}")
  message(FATAL_ERROR "YukiLinker supports ${_yukilinker_abis} only, not "
    "'${CMAKE_ANDROID_ARCH_ABI}'")
endif()
if(CMAKE_ANDROID_ARCH_ABI STREQUAL "arm64-v8a")
  set(YUKILINKER_ABI_SUFFIX 64)
  set(YUKILINKER_ARCH_SOURCES src/arch/arm64/tlsdesc.S src/arch/arm64/caller_stub.S)
  set(YUKILINKER_BARRIER_SOURCES src/arch/arm64/call_barrier.S)
  # Every object of the runtime and the archives, assembly included, carries BTI and PAC. The
  # linker ANDs the GNU property note over all its inputs, so this only makes the note possible:
  # a consuming Core keeps it only if all of its own
  # objects carry it too.
  set(YUKILINKER_BRANCH_PROTECTION -mbranch-protection=standard)
elseif(CMAKE_ANDROID_ARCH_ABI STREQUAL "armeabi-v7a")
  set(YUKILINKER_ABI_SUFFIX 32)
  set(YUKILINKER_ARCH_SOURCES src/arch/arm32/caller_stub.S)
  set(YUKILINKER_BARRIER_SOURCES src/arch/arm32/call_barrier.S)
  set(YUKILINKER_BRANCH_PROTECTION)
elseif(CMAKE_ANDROID_ARCH_ABI MATCHES "^(x86|x86_64)$")
  if(CMAKE_ANDROID_ARCH_ABI STREQUAL "x86_64")
    set(YUKILINKER_ABI_SUFFIX 64)
  else()
    set(YUKILINKER_ABI_SUFFIX 32)
  endif()
  set(YUKILINKER_ARCH_SOURCES src/arch/x86/caller_stub.S)
  set(YUKILINKER_BARRIER_SOURCES src/arch/x86/call_barrier.S)
  set(YUKILINKER_BRANCH_PROTECTION)
elseif(CMAKE_ANDROID_ARCH_ABI STREQUAL "riscv64")
  set(YUKILINKER_ABI_SUFFIX 64)
  set(YUKILINKER_ARCH_SOURCES src/arch/riscv64/tlsdesc.S src/arch/riscv64/caller_stub.S)
  set(YUKILINKER_BARRIER_SOURCES src/arch/riscv64/call_barrier.S)
  set(YUKILINKER_BRANCH_PROTECTION)
else()
  message(FATAL_ERROR "YUKILINKER_SUPPORTED_ABIS lists ${CMAKE_ANDROID_ARCH_ABI} without sources")
endif()

if(CMAKE_ANDROID_ARCH_ABI STREQUAL "arm64-v8a")
  set(YUKILINKER_ANONYMOUS_ARCH_SOURCES src/arch/arm64/self_unmap.S)
  set(YUKILINKER_ANONYMOUS_WRAP_EXIDX)
elseif(CMAKE_ANDROID_ARCH_ABI STREQUAL "armeabi-v7a")
  set(YUKILINKER_ANONYMOUS_ARCH_SOURCES src/arch/arm32/self_unmap.S)
  set(YUKILINKER_ANONYMOUS_WRAP_EXIDX -Wl,--wrap=dl_unwind_find_exidx -Wl,-u,__wrap_dl_unwind_find_exidx)
else()
  set(YUKILINKER_ANONYMOUS_ARCH_SOURCES)
  set(YUKILINKER_ANONYMOUS_WRAP_EXIDX)
endif()

add_library(yukilinker_headers INTERFACE)
add_library(YukiLinker::headers ALIAS yukilinker_headers)
target_include_directories(yukilinker_headers INTERFACE
  $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
  $<INSTALL_INTERFACE:include>)

# Shared by the runtime and the reduced bootstrap loader.
set(YUKILINKER_LOADER_SOURCES
  src/api/loader_api.cpp
  src/dependency/dependencies.cpp
  src/elf/metadata.cpp
  src/elf/properties.cpp
  src/enumeration/image_views.cpp
  src/host/default_host_services.cpp
  src/host/host_services.cpp
  src/lifecycle/lifecycle.cpp
  src/lifecycle/hwasan_globals.cpp
  src/lifecycle/memtag_globals.cpp
  src/memory/mapping.cpp
  src/relocation/relocation_engine.cpp
  src/runtime/runtime.cpp
  src/runtime/runtime_state.cpp
  src/tls/tls_manager.cpp
  ${YUKILINKER_BARRIER_SOURCES})

# Full runtime state is compiled into each consuming Core, never into the bootstrap.
set(YUKILINKER_RUNTIME_SOURCES
  ${YUKILINKER_LOADER_SOURCES}
  src/api/c_api.cpp
  src/api/caller_stubs.cpp
  src/api/image_observer.cpp
  src/api/owner_api.cpp
  src/api/module_api.cpp
  src/bionic/caller_anchor.cpp
  src/bionic/cfi_shadow.cpp
  src/bionic/exit_cleanup.cpp
  src/bionic/linker_syms.cpp
  src/bionic/maps_spoof.cpp
  src/bionic/proc_maps.cpp
  src/bionic/solist.cpp
  src/dependency/host_imports.cpp
  src/enumeration/phdr_bridge.cpp
  src/enumeration/program_headers.cpp
  src/registry/registry.cpp
  src/tls/private_pthread_keys.cpp
  ${YUKILINKER_ARCH_SOURCES})

# The two integration routes use exactly the same source list and build settings.
list(TRANSFORM YUKILINKER_RUNTIME_SOURCES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
set(YUKILINKER_RUNTIME_DEFINITIONS YUKILINKER_FULL=1 YUKILINKER_RUNTIME=1)
set(_yl_no_exceptions_options -fno-exceptions
  "$<$<COMPILE_LANGUAGE:CXX>:-include${CMAKE_CURRENT_LIST_DIR}/../src/no_exceptions.hpp>")
set(YUKILINKER_RUNTIME_OPTIONS
  -fPIC -Os -g ${_yl_no_exceptions_options} -fno-rtti -fno-stack-protector -fno-c++-static-destructors
  -ffunction-sections -fdata-sections -fvisibility=hidden
  "-ffile-prefix-map=${CMAKE_CURRENT_SOURCE_DIR}=/yukilinker"
  "-ffile-prefix-map=${CMAKE_CURRENT_BINARY_DIR}=/yukilinker/build"
  ${YUKILINKER_BRANCH_PROTECTION})
set(YUKILINKER_RUNTIME_LINK_OPTIONS -Wl,--gc-sections -Wl,--as-needed
  -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384)
if(YUKILINKER_SANITIZER)
  list(APPEND YUKILINKER_RUNTIME_OPTIONS -fsanitize=${YUKILINKER_SANITIZER} -fno-omit-frame-pointer)
  list(APPEND YUKILINKER_RUNTIME_LINK_OPTIONS -fsanitize=${YUKILINKER_SANITIZER})
endif()
if(YUKILINKER_CFI)
  list(APPEND YUKILINKER_RUNTIME_DEFINITIONS YUKILINKER_CFI=1)
  list(APPEND YUKILINKER_RUNTIME_OPTIONS -flto -fsanitize=cfi-icall -fsanitize-cfi-cross-dso -fsanitize-trap=cfi-icall)
  list(APPEND YUKILINKER_RUNTIME_LINK_OPTIONS -flto -fsanitize=cfi-icall -fsanitize-cfi-cross-dso -fsanitize-trap=cfi-icall)
endif()

# This is the only runtime C++ translation unit allowed to catch external exceptions.
# Keep it in a separate object target so archive/bootstrap flags cannot disable its
# landing pad, and no exception option reaches the consumer's own sources.
set(YUKILINKER_BRIDGE_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/runtime/module_exception_bridge.cpp")
set(YUKILINKER_BRIDGE_OPTIONS ${YUKILINKER_RUNTIME_OPTIONS})
list(REMOVE_ITEM YUKILINKER_BRIDGE_OPTIONS ${_yl_no_exceptions_options}
  -flto -fsanitize=cfi-icall -fsanitize-cfi-cross-dso -fsanitize-trap=cfi-icall)
# A non-LTO object keeps exception landing pads out of the no-exception callers.
# The final overrides also cover flags supplied by a source consumer's Core target.
list(APPEND YUKILINKER_BRIDGE_OPTIONS -fno-sanitize=cfi -fno-lto -fexceptions)
add_library(yukilinker_exception_bridge OBJECT ${YUKILINKER_BRIDGE_SOURCES})
set_target_properties(yukilinker_exception_bridge PROPERTIES INTERPROCEDURAL_OPTIMIZATION FALSE)
target_compile_options(yukilinker_exception_bridge PRIVATE ${YUKILINKER_BRIDGE_OPTIONS})

add_library(yukilinker_runtime STATIC ${YUKILINKER_RUNTIME_SOURCES}
  $<TARGET_OBJECTS:yukilinker_exception_bridge>)
add_library(YukiLinker::runtime ALIAS yukilinker_runtime)
set_target_properties(yukilinker_runtime PROPERTIES
  OUTPUT_NAME "ylrt${YUKILINKER_ABI_SUFFIX}" POSITION_INDEPENDENT_CODE ON
  CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON
  INTERFACE_YUKILINKER_RUNTIME_FORM archive)
set_property(TARGET yukilinker_runtime APPEND PROPERTY COMPATIBLE_INTERFACE_STRING YUKILINKER_RUNTIME_FORM)
target_link_libraries(yukilinker_runtime PUBLIC YukiLinker::headers PRIVATE dl c++abi)
target_compile_definitions(yukilinker_runtime PRIVATE ${YUKILINKER_RUNTIME_DEFINITIONS})
target_compile_options(yukilinker_runtime PRIVATE ${YUKILINKER_RUNTIME_OPTIONS})
target_link_options(yukilinker_runtime INTERFACE ${YUKILINKER_RUNTIME_LINK_OPTIONS})

set(YUKILINKER_ANONYMOUS_CORE_SOURCES
  src/core/core_bindings.cpp
  src/core/loader_handoff.cpp
  ${YUKILINKER_ANONYMOUS_ARCH_SOURCES})
list(TRANSFORM YUKILINKER_ANONYMOUS_CORE_SOURCES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
set(YUKILINKER_ANONYMOUS_CORE_DEFINITIONS ${YUKILINKER_RUNTIME_DEFINITIONS})
set(YUKILINKER_ANONYMOUS_CORE_OPTIONS ${YUKILINKER_RUNTIME_OPTIONS})
set(YUKILINKER_ANONYMOUS_CORE_LINK_OPTIONS
  -Wl,--wrap=dl_iterate_phdr -Wl,-u,__wrap_dl_iterate_phdr
  -Wl,--wrap=pthread_key_create -Wl,-u,__wrap_pthread_key_create
  -Wl,--wrap=pthread_key_delete -Wl,-u,__wrap_pthread_key_delete
  ${YUKILINKER_ANONYMOUS_WRAP_EXIDX})

add_library(yukilinker_anonymous_core STATIC ${YUKILINKER_ANONYMOUS_CORE_SOURCES})
add_library(YukiLinker::anonymous_core ALIAS yukilinker_anonymous_core)
set_target_properties(yukilinker_anonymous_core PROPERTIES
  OUTPUT_NAME "ylcore${YUKILINKER_ABI_SUFFIX}" POSITION_INDEPENDENT_CODE ON
  CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON
  INTERFACE_YUKILINKER_RUNTIME_FORM archive)
set_property(TARGET yukilinker_anonymous_core APPEND PROPERTY COMPATIBLE_INTERFACE_STRING YUKILINKER_RUNTIME_FORM)
target_link_libraries(yukilinker_anonymous_core PUBLIC YukiLinker::runtime)
target_compile_definitions(yukilinker_anonymous_core PRIVATE ${YUKILINKER_ANONYMOUS_CORE_DEFINITIONS})
target_compile_options(yukilinker_anonymous_core PRIVATE ${YUKILINKER_ANONYMOUS_CORE_OPTIONS})
target_link_options(yukilinker_anonymous_core INTERFACE ${YUKILINKER_ANONYMOUS_CORE_LINK_OPTIONS})

# Functions called from a consumer directory must not depend on that directory's variables.
foreach(setting SOURCES DEFINITIONS OPTIONS LINK_OPTIONS)
  set_property(GLOBAL PROPERTY YUKILINKER_RUNTIME_${setting} "${YUKILINKER_RUNTIME_${setting}}")
  set_property(GLOBAL PROPERTY YUKILINKER_ANONYMOUS_CORE_${setting} "${YUKILINKER_ANONYMOUS_CORE_${setting}}")
endforeach()
foreach(setting SOURCES OPTIONS)
  set_property(GLOBAL PROPERTY YUKILINKER_BRIDGE_${setting} "${YUKILINKER_BRIDGE_${setting}}")
endforeach()
include(${CMAKE_CURRENT_LIST_DIR}/YukiLinkerRuntimeSources.cmake)

if(YUKILINKER_BUILD_BOOTSTRAP)
  add_library(yukilinker_bootstrap_exception_bridge OBJECT ${YUKILINKER_BRIDGE_SOURCES})
  set_target_properties(yukilinker_bootstrap_exception_bridge PROPERTIES
    INTERPROCEDURAL_OPTIMIZATION FALSE)
  target_compile_options(yukilinker_bootstrap_exception_bridge PRIVATE ${YUKILINKER_BRIDGE_OPTIONS})
  target_compile_definitions(yukilinker_bootstrap_exception_bridge PRIVATE YUKILINKER_BOOTSTRAP=1)
  if(YUKILINKER_BOOTSTRAP_LEGACY_BRIDGE)
    target_compile_definitions(yukilinker_bootstrap_exception_bridge PRIVATE
      YUKILINKER_BOOTSTRAP_BRIDGE=1 YUKILINKER_BOOTSTRAP_LEGACY_BRIDGE=1)
  endif()
  add_library(yukilinker_bootstrap SHARED
    src/bootstrap/bootstrap_loader.cpp src/bootstrap/legacy_packet.cpp
    ${YUKILINKER_LOADER_SOURCES} $<TARGET_OBJECTS:yukilinker_bootstrap_exception_bridge>)
  add_library(YukiLinker::bootstrap ALIAS yukilinker_bootstrap)
  set_target_properties(yukilinker_bootstrap PROPERTIES
    OUTPUT_NAME "yloader${YUKILINKER_ABI_SUFFIX}"
    CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
  target_link_libraries(yukilinker_bootstrap PUBLIC YukiLinker::headers PRIVATE dl c++abi)
  target_compile_definitions(yukilinker_bootstrap PRIVATE YUKILINKER_FULL=0 YUKILINKER_BOOTSTRAP=1)
  if(YUKILINKER_BOOTSTRAP_LEGACY_BRIDGE)
    target_compile_definitions(yukilinker_bootstrap PRIVATE YUKILINKER_BOOTSTRAP_LEGACY_BRIDGE=1)
  endif()
  target_compile_options(yukilinker_bootstrap PRIVATE
    -fPIC -Os -g ${_yl_no_exceptions_options} -fno-rtti -fno-stack-protector -fno-c++-static-destructors
    -ffunction-sections -fdata-sections -fvisibility=hidden ${YUKILINKER_BRANCH_PROTECTION})
  target_link_options(yukilinker_bootstrap PRIVATE -nostdlib++ -Wl,--gc-sections -Wl,--as-needed
    -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384
    "-Wl,--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/bootstrap/exports.map")
  set_property(TARGET yukilinker_bootstrap APPEND PROPERTY LINK_DEPENDS
    ${CMAKE_CURRENT_SOURCE_DIR}/src/bootstrap/exports.map)
  if(YUKILINKER_SANITIZER)
    target_compile_options(yukilinker_bootstrap PRIVATE -fsanitize=${YUKILINKER_SANITIZER} -fno-omit-frame-pointer)
    target_link_options(yukilinker_bootstrap PRIVATE -fsanitize=${YUKILINKER_SANITIZER})
  endif()
endif()
