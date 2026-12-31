# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# The libFuzzer targets, under AddressSanitizer and UndefinedBehaviorSanitizer. The Clang of Apple has no
# libFuzzer: use the one of LLVM.
#
#   cmake -B build-fuzz -DCMAKE_C_COMPILER=clang -DBITCOIN2050_P521_SCHNORR_BUILD_FUZZERS=ON
#   cmake --build build-fuzz --target p521_schnorr_fuzz_verify p521_schnorr_fuzz_modules
#   python3 fuzz/make_seeds.py fuzz/corpus
#   build-fuzz/fuzz/fuzz_verify fuzz/corpus/verify
#   build-fuzz/fuzz/fuzz_modules fuzz/corpus/modules

if(NOT CMAKE_C_COMPILER_ID STREQUAL "Clang")
  message(FATAL_ERROR "The fuzz targets need Clang with libFuzzer, not ${CMAKE_C_COMPILER_ID}.")
endif()

set(sanitizers -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all)

# The library is compiled into each target, so that the fuzzer sees its branches. The second one has every module.
foreach(short_name IN ITEMS fuzz_verify fuzz_modules)
  set(target p521_schnorr_${short_name})
  bitcoin2050_p521_schnorr_add_internal_program(${target} ${short_name}.c)
  bitcoin2050_p521_schnorr_name_on_disk(${target} ${short_name})
  target_sources(${target} PRIVATE "${PROJECT_SOURCE_DIR}/src/p521_schnorr.c")
  target_compile_options(${target} PRIVATE -g -O1 ${sanitizers})
  target_link_options(${target} PRIVATE ${sanitizers})
endforeach()
foreach(module IN LISTS BITCOIN2050_P521_SCHNORR_MODULES)
  string(TOUPPER "${module}" module_upper_case)
  target_compile_definitions(p521_schnorr_fuzz_modules PRIVATE P521_SCHNORR_MODULE_${module_upper_case})
endforeach()
