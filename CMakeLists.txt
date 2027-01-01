# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org

cmake_minimum_required(VERSION 3.16)

# Asked before project(): with the compiler of Microsoft, that command writes Debug where nothing was chosen.
string(COMPARE EQUAL "${CMAKE_BUILD_TYPE}$ENV{CMAKE_BUILD_TYPE}" "" BITCOIN2050_P521_SCHNORR_NO_TYPE_WAS_CHOSEN)

project(bitcoin2050_p521_schnorr
  VERSION 1.1.1
  DESCRIPTION "Schnorr signatures on the curve P-521, in C99"
  HOMEPAGE_URL "https://bitcoin2050.org"
  LANGUAGES C
)

# Built on its own, or added to another project? A project that adds this folder gets the library
# and nothing else: no test, no example, no installation, no compiler flag of ours.
string(COMPARE EQUAL "${CMAKE_SOURCE_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}" BITCOIN2050_P521_SCHNORR_IS_TOP_LEVEL)

option(BITCOIN2050_P521_SCHNORR_PORTABLE_INT128
  "Use two 64-bit words even where the compiler has unsigned __int128. Slower: for tests and proofs." OFF)
option(BITCOIN2050_P521_SCHNORR_INSTALL "Install the library, its header and its package files."
  ${BITCOIN2050_P521_SCHNORR_IS_TOP_LEVEL})
option(BITCOIN2050_P521_SCHNORR_BUILD_TESTS "Build the tests." ${BITCOIN2050_P521_SCHNORR_IS_TOP_LEVEL})
option(BITCOIN2050_P521_SCHNORR_BUILD_EXAMPLES "Build the examples." ${BITCOIN2050_P521_SCHNORR_IS_TOP_LEVEL})
option(BITCOIN2050_P521_SCHNORR_BUILD_BENCHMARKS "Build the speed and constant-time measurements." OFF)
option(BITCOIN2050_P521_SCHNORR_BUILD_FUZZERS "Build the fuzz targets (Clang with libFuzzer)." OFF)
option(BITCOIN2050_P521_SCHNORR_BUILD_DIFFERENTIAL
  "Build the program that compares this library with another implementation." OFF)
option(BITCOIN2050_P521_SCHNORR_WARNINGS_AS_ERRORS "Stop at the first compiler warning." OFF)

# The modules, each one off unless you ask for it. A module is one more header.
set(BITCOIN2050_P521_SCHNORR_MODULES tweak derivation musig2 adaptor frost bip)
option(BITCOIN2050_P521_SCHNORR_MODULE_TWEAK "Keys that commit to data, and sums of a key and a number." OFF)
option(BITCOIN2050_P521_SCHNORR_MODULE_DERIVATION "A tree of keys from one seed." OFF)
option(BITCOIN2050_P521_SCHNORR_MODULE_MUSIG2 "One signature made by several keys together." OFF)
option(BITCOIN2050_P521_SCHNORR_MODULE_ADAPTOR "Signatures locked to a secret, which they reveal." OFF)
option(BITCOIN2050_P521_SCHNORR_MODULE_FROST "A shared key, and signatures by some of its members." OFF)
option(BITCOIN2050_P521_SCHNORR_MODULE_BIP "The format of the draft BIP for secp521r1, beside that of libp521." OFF)

if(BITCOIN2050_P521_SCHNORR_IS_TOP_LEVEL AND NOT CMAKE_CONFIGURATION_TYPES
    AND (NOT CMAKE_BUILD_TYPE OR (MSVC AND BITCOIN2050_P521_SCHNORR_NO_TYPE_WAS_CHOSEN)))
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Release, RelWithDebInfo, Debug or MinSizeRel." FORCE)
endif()

# ---- The library: one source file, and beside it two functions that it does not need: its answers in words, and
# the check that two keys go together.

add_library(bitcoin2050_p521_schnorr
  src/p521_schnorr.c
  src/p521_schnorr_status_text.c
  src/p521_schnorr_key_pair.c
)
add_library(bitcoin2050::p521_schnorr ALIAS bitcoin2050_p521_schnorr)

set_target_properties(bitcoin2050_p521_schnorr PROPERTIES
  C_STANDARD 99
  C_STANDARD_REQUIRED ON
  C_EXTENSIONS OFF
  EXPORT_NAME p521_schnorr
  VERSION ${PROJECT_VERSION}
  SOVERSION ${PROJECT_VERSION_MAJOR}
)

# Everything but the public functions is `static`: a shared library exports them all. A static one
# hides them, so that a shared library that links it does not export them in its turn.
get_target_property(BITCOIN2050_P521_SCHNORR_LIBRARY_TYPE bitcoin2050_p521_schnorr TYPE)
if(BITCOIN2050_P521_SCHNORR_LIBRARY_TYPE STREQUAL "SHARED_LIBRARY")
  set_target_properties(bitcoin2050_p521_schnorr PROPERTIES
    C_VISIBILITY_PRESET default
    WINDOWS_EXPORT_ALL_SYMBOLS ON
  )
else()
  set_target_properties(bitcoin2050_p521_schnorr PROPERTIES C_VISIBILITY_PRESET hidden)
endif()

# Compiles a target without the 128-bit integers of the compiler. Clang 14, at -O3 on x86-64, then makes a program whose
# products are wrong; with this option they are right.
function(bitcoin2050_p521_schnorr_use_portable_int128 target)
  target_compile_definitions(${target} PRIVATE P521_SCHNORR_PORTABLE_INT128)
  if(CMAKE_C_COMPILER_ID STREQUAL "Clang" AND CMAKE_C_COMPILER_VERSION MATCHES "^14\\." AND NOT MSVC)
    target_compile_options(${target} PRIVATE -fno-strict-aliasing)
  endif()
endfunction()

if(BITCOIN2050_P521_SCHNORR_PORTABLE_INT128)
  bitcoin2050_p521_schnorr_use_portable_int128(bitcoin2050_p521_schnorr)
endif()

if(MSVC)
  target_compile_options(bitcoin2050_p521_schnorr PRIVATE /utf-8)
endif()

# In a project that chose no type of build, nothing is optimised, and signing is twenty-five times slower without a
# word. The library then optimises itself. A type that was chosen decides alone, Debug included, and so does a level
# that the project wrote in CMAKE_C_FLAGS or gave to add_compile_options.
get_property(BITCOIN2050_P521_SCHNORR_HAS_SEVERAL_CONFIGURATIONS GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
get_directory_property(BITCOIN2050_P521_SCHNORR_PROJECT_OPTIONS COMPILE_OPTIONS)
string(JOIN " " BITCOIN2050_P521_SCHNORR_PROJECT_OPTIONS
  ${CMAKE_C_FLAGS} ${BITCOIN2050_P521_SCHNORR_PROJECT_OPTIONS})
if(NOT CMAKE_BUILD_TYPE AND NOT BITCOIN2050_P521_SCHNORR_HAS_SEVERAL_CONFIGURATIONS
    AND NOT BITCOIN2050_P521_SCHNORR_PROJECT_OPTIONS MATCHES "(^| )[-/]O[0-9a-z]*( |$)")
  if(MSVC)
    target_compile_options(bitcoin2050_p521_schnorr PRIVATE /O2)
  elseif(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(bitcoin2050_p521_schnorr PRIVATE -O2)
  endif()
endif()

# The public headers of this build: the main ones, and those of its modules.
set(BITCOIN2050_P521_SCHNORR_HEADERS
  "${PROJECT_SOURCE_DIR}/include/p521_schnorr.h"
  "${PROJECT_SOURCE_DIR}/include/p521_schnorr_status_text.h"
  "${PROJECT_SOURCE_DIR}/include/p521_schnorr_key_pair.h"
)
foreach(module IN LISTS BITCOIN2050_P521_SCHNORR_MODULES)
  string(TOUPPER "${module}" module_upper_case)
  if(BITCOIN2050_P521_SCHNORR_MODULE_${module_upper_case})
    target_compile_definitions(bitcoin2050_p521_schnorr PRIVATE P521_SCHNORR_MODULE_${module_upper_case})
    list(APPEND BITCOIN2050_P521_SCHNORR_HEADERS "${PROJECT_SOURCE_DIR}/include/p521_schnorr_${module}.h")
  endif()
endforeach()

# Installed headers live in a folder of their own; the target and the pkg-config file give its path,
# so that a program always writes #include <p521_schnorr.h>.
include(GNUInstallDirs)
set(BITCOIN2050_P521_SCHNORR_INCLUDE_DIRECTORY "${CMAKE_INSTALL_INCLUDEDIR}/bitcoin2050")
target_include_directories(bitcoin2050_p521_schnorr PUBLIC
  "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
  "$<INSTALL_INTERFACE:${BITCOIN2050_P521_SCHNORR_INCLUDE_DIRECTORY}>"
)

# Added to another project and not installed with it: compiled only if something links it.
if(NOT BITCOIN2050_P521_SCHNORR_IS_TOP_LEVEL AND NOT BITCOIN2050_P521_SCHNORR_INSTALL)
  set_target_properties(bitcoin2050_p521_schnorr PROPERTIES EXCLUDE_FROM_ALL ON)
endif()

# ---- The warnings of our own builds.

set(BITCOIN2050_P521_SCHNORR_WARNINGS "")
if(BITCOIN2050_P521_SCHNORR_IS_TOP_LEVEL)
  # For clang-cl, -Wall means every warning that Clang has.
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU" AND NOT MSVC)
    list(APPEND BITCOIN2050_P521_SCHNORR_WARNINGS
      -Wall -Wextra -pedantic -Wvla -Wshadow -Wstrict-prototypes -Wmissing-prototypes -Wundef -Wcast-align)
    if(BITCOIN2050_P521_SCHNORR_WARNINGS_AS_ERRORS)
      list(APPEND BITCOIN2050_P521_SCHNORR_WARNINGS -Werror)
    endif()
  elseif(MSVC)
    list(APPEND BITCOIN2050_P521_SCHNORR_WARNINGS /W3)
    if(BITCOIN2050_P521_SCHNORR_WARNINGS_AS_ERRORS)
      list(APPEND BITCOIN2050_P521_SCHNORR_WARNINGS /WX)
    endif()
  endif()
endif()
target_compile_options(bitcoin2050_p521_schnorr PRIVATE ${BITCOIN2050_P521_SCHNORR_WARNINGS})

# A program of this repository: its warnings, C99, and where it looks for the library's source.
# The tests and the measurements include src/p521_schnorr.c to reach its internal functions, and do not
# use all of the shared helpers.
function(bitcoin2050_p521_schnorr_add_program name source)
  add_executable(${name} ${source})
  set_target_properties(${name} PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
  target_compile_options(${name} PRIVATE ${BITCOIN2050_P521_SCHNORR_WARNINGS})
endfunction()

# The same for a program whose name is not of this library alone, such as `speed`: a project that builds
# several libraries can have only one target of that name. It keeps its short name on the disk.
function(bitcoin2050_p521_schnorr_name_on_disk name short_name)
  set_target_properties(${name} PROPERTIES OUTPUT_NAME ${short_name})
endfunction()

function(bitcoin2050_p521_schnorr_add_internal_program name source)
  bitcoin2050_p521_schnorr_add_program(${name} ${source})
  target_include_directories(${name} PRIVATE "${PROJECT_SOURCE_DIR}/include")
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(${name} PRIVATE -Wno-unused-function)
  endif()
  if(BITCOIN2050_P521_SCHNORR_PORTABLE_INT128)
    bitcoin2050_p521_schnorr_use_portable_int128(${name})
  endif()
endfunction()

if(BITCOIN2050_P521_SCHNORR_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
if(BITCOIN2050_P521_SCHNORR_BUILD_EXAMPLES)
  add_subdirectory(examples)
endif()
if(BITCOIN2050_P521_SCHNORR_BUILD_BENCHMARKS)
  add_subdirectory(benchmarks)
endif()
if(BITCOIN2050_P521_SCHNORR_BUILD_FUZZERS)
  add_subdirectory(fuzz)
endif()
if(BITCOIN2050_P521_SCHNORR_BUILD_DIFFERENTIAL)
  add_subdirectory(tests/differential)
endif()

# ---- Installation: the library, the headers, find_package and pkg-config.

if(BITCOIN2050_P521_SCHNORR_INSTALL)
  include(cmake/install.cmake)
endif()
