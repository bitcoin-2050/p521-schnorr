# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# speed: how long the public functions take. constant_time: whether the time of the signer depends
# on its secret.

bitcoin2050_p521_schnorr_add_program(p521_schnorr_speed speed.c)
target_link_libraries(p521_schnorr_speed PRIVATE bitcoin2050::p521_schnorr)

# With every module, whatever the library is built with.
bitcoin2050_p521_schnorr_add_internal_program(p521_schnorr_constant_time constant_time.c)
foreach(module IN LISTS BITCOIN2050_P521_SCHNORR_MODULES)
  string(TOUPPER "${module}" module_upper_case)
  target_compile_definitions(p521_schnorr_constant_time PRIVATE P521_SCHNORR_MODULE_${module_upper_case})
endforeach()
if(UNIX AND NOT APPLE)
  target_link_libraries(p521_schnorr_constant_time PRIVATE m)
endif()

foreach(short_name IN ITEMS speed constant_time)
  set(program p521_schnorr_${short_name})
  bitcoin2050_p521_schnorr_name_on_disk(${program} ${short_name})
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(${program} PRIVATE -Wno-unused-function)
  endif()
  if(UNIX AND NOT APPLE)
    # clock_gettime is hidden in strict C99. On Apple systems it is not, and this definition would
    # hide their raw clock, the finer one.
    target_compile_definitions(${program} PRIVATE _POSIX_C_SOURCE=200809L)
  endif()
endforeach()
