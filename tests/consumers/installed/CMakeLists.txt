# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# A C++ project that finds the installed library, with find_package or with pkg-config.

cmake_minimum_required(VERSION 3.16)
project(consumer LANGUAGES C CXX)

option(USE_PKG_CONFIG "Find the library with pkg-config." OFF)

if(USE_PKG_CONFIG)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(p521_schnorr REQUIRED IMPORTED_TARGET bitcoin2050_p521_schnorr>=1.0)
  set(p521_schnorr_target PkgConfig::p521_schnorr)
else()
  find_package(bitcoin2050_p521_schnorr 1.0 CONFIG REQUIRED)
  set(p521_schnorr_target bitcoin2050::p521_schnorr)
endif()

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
add_executable(consumer ../main.cc)
target_compile_features(consumer PRIVATE cxx_std_11)
target_link_libraries(consumer PRIVATE ${p521_schnorr_target})
