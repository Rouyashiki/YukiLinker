# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Rouyashiki <https://rouyashiki.org>

# enable_language must run in the calling directory, at file scope. A macro
# supplies that scope even when the SDK was added in a child directory.
macro(yukilinker_add_runtime_sources core_target)
  enable_language(CXX ASM)
  _yukilinker_add_runtime_sources("${core_target}")
endmacro()

# Keep implementation variables scoped while compiling directly in Core.
function(_yukilinker_add_runtime_sources core_target)
  if(NOT TARGET "${core_target}")
    message(FATAL_ERROR "YukiLinker: unknown Core target '${core_target}'")
  endif()
  get_target_property(form "${core_target}" YUKILINKER_RUNTIME_FORM)
  if(form)
    message(FATAL_ERROR "YukiLinker runtime was already added to ${core_target}")
  endif()
  set_property(TARGET "${core_target}" PROPERTY YUKILINKER_RUNTIME_FORM sources)
  foreach(setting SOURCES DEFINITIONS OPTIONS LINK_OPTIONS)
    get_property(runtime_${setting} GLOBAL PROPERTY YUKILINKER_RUNTIME_${setting})
  endforeach()
  foreach(setting SOURCES OPTIONS)
    get_property(bridge_${setting} GLOBAL PROPERTY YUKILINKER_BRIDGE_${setting})
  endforeach()
  if(TARGET yukilinker_exception_bridge)
    target_sources("${core_target}" PRIVATE ${runtime_SOURCES}
      $<TARGET_OBJECTS:yukilinker_exception_bridge>)
    target_link_libraries("${core_target}" PRIVATE YukiLinker::headers dl c++abi)
  else()
    target_sources("${core_target}" PRIVATE ${runtime_SOURCES} ${bridge_SOURCES})
    target_link_libraries("${core_target}" PRIVATE YukiLinker::headers dl c++abi)
    foreach(option IN LISTS bridge_OPTIONS)
      set_property(SOURCE ${bridge_SOURCES} TARGET_DIRECTORY "${core_target}" APPEND
        PROPERTY COMPILE_OPTIONS "$<$<STREQUAL:$<TARGET_PROPERTY:NAME>,${core_target}>:${option}>")
    endforeach()
    set_property(SOURCE ${bridge_SOURCES} TARGET_DIRECTORY "${core_target}" APPEND
      PROPERTY COMPILE_OPTIONS
      "$<$<STREQUAL:$<TARGET_PROPERTY:NAME>,${core_target}>:-ffile-prefix-map=${CMAKE_CURRENT_BINARY_DIR}=/yukilinker/build>")
  endif()
  target_link_options("${core_target}" PRIVATE ${runtime_LINK_OPTIONS})
  target_compile_features("${core_target}" PRIVATE cxx_std_17)
  # Source properties are directory-scoped. Guard them by the consuming target so a
  # bootstrap or archive in that same directory still gets its own build settings.
  foreach(option IN LISTS runtime_OPTIONS)
    set_property(SOURCE ${runtime_SOURCES} TARGET_DIRECTORY "${core_target}" APPEND
      PROPERTY COMPILE_OPTIONS "$<$<STREQUAL:$<TARGET_PROPERTY:NAME>,${core_target}>:${option}>")
  endforeach()
  set_property(SOURCE ${runtime_SOURCES} TARGET_DIRECTORY "${core_target}" APPEND
    PROPERTY COMPILE_OPTIONS
    "$<$<STREQUAL:$<TARGET_PROPERTY:NAME>,${core_target}>:-ffile-prefix-map=${CMAKE_CURRENT_BINARY_DIR}=/yukilinker/build>")
  foreach(definition IN LISTS runtime_DEFINITIONS)
    set_property(SOURCE ${runtime_SOURCES} TARGET_DIRECTORY "${core_target}" APPEND
      PROPERTY COMPILE_DEFINITIONS "$<$<STREQUAL:$<TARGET_PROPERTY:NAME>,${core_target}>:${definition}>")
  endforeach()
endfunction()

macro(yukilinker_add_anonymous_core_sources core_target)
  enable_language(CXX ASM)
  _yukilinker_add_anonymous_core_sources("${core_target}")
endmacro()

function(_yukilinker_add_anonymous_core_sources core_target)
  if(NOT TARGET "${core_target}")
    message(FATAL_ERROR "YukiLinker: unknown Core target '${core_target}'")
  endif()
  get_target_property(anon_added "${core_target}" YUKILINKER_ANONYMOUS_CORE_ADDED)
  if(anon_added)
    message(FATAL_ERROR "YukiLinker anonymous core was already added to ${core_target}")
  endif()
  get_target_property(form "${core_target}" YUKILINKER_RUNTIME_FORM)
  if(NOT form STREQUAL "sources")
    message(FATAL_ERROR
      "YukiLinker anonymous core sources require yukilinker_add_runtime_sources(${core_target}) first")
  endif()
  set_property(TARGET "${core_target}" PROPERTY YUKILINKER_ANONYMOUS_CORE_ADDED TRUE)
  foreach(setting SOURCES DEFINITIONS OPTIONS LINK_OPTIONS)
    get_property(anon_${setting} GLOBAL PROPERTY YUKILINKER_ANONYMOUS_CORE_${setting})
  endforeach()
  target_sources("${core_target}" PRIVATE ${anon_SOURCES})
  target_link_libraries("${core_target}" PRIVATE YukiLinker::headers)
  target_compile_features("${core_target}" PRIVATE cxx_std_17)
  target_link_options("${core_target}" PRIVATE ${anon_LINK_OPTIONS})
  foreach(option IN LISTS anon_OPTIONS)
    set_property(SOURCE ${anon_SOURCES} TARGET_DIRECTORY "${core_target}" APPEND
      PROPERTY COMPILE_OPTIONS "$<$<STREQUAL:$<TARGET_PROPERTY:NAME>,${core_target}>:${option}>")
  endforeach()
  set_property(SOURCE ${anon_SOURCES} TARGET_DIRECTORY "${core_target}" APPEND
    PROPERTY COMPILE_OPTIONS
    "$<$<STREQUAL:$<TARGET_PROPERTY:NAME>,${core_target}>:-ffile-prefix-map=${CMAKE_CURRENT_BINARY_DIR}=/yukilinker/build>")
  foreach(definition IN LISTS anon_DEFINITIONS)
    set_property(SOURCE ${anon_SOURCES} TARGET_DIRECTORY "${core_target}" APPEND
      PROPERTY COMPILE_DEFINITIONS "$<$<STREQUAL:$<TARGET_PROPERTY:NAME>,${core_target}>:${definition}>")
  endforeach()
endfunction()
