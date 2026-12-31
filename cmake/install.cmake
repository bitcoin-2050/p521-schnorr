# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# What `cmake --install` puts in place: the library, its headers in include/bitcoin2050, the package files
# of find_package(bitcoin2050_p521_schnorr), and bitcoin2050_p521_schnorr.pc for pkg-config.

include(CMakePackageConfigHelpers)

set(package_directory "${CMAKE_INSTALL_LIBDIR}/cmake/bitcoin2050_p521_schnorr")

install(TARGETS bitcoin2050_p521_schnorr EXPORT bitcoin2050_p521_schnorr_targets
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}"
  LIBRARY DESTINATION "${CMAKE_INSTALL_LIBDIR}"
  RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}"
)
install(FILES ${BITCOIN2050_P521_SCHNORR_HEADERS} DESTINATION "${BITCOIN2050_P521_SCHNORR_INCLUDE_DIRECTORY}")
install(EXPORT bitcoin2050_p521_schnorr_targets
  FILE bitcoin2050_p521_schnorr-targets.cmake
  NAMESPACE bitcoin2050::
  DESTINATION "${package_directory}"
)

configure_package_config_file(
  "${PROJECT_SOURCE_DIR}/cmake/package-config.cmake.in"
  "${PROJECT_BINARY_DIR}/bitcoin2050_p521_schnorr-config.cmake"
  INSTALL_DESTINATION "${package_directory}"
  NO_SET_AND_CHECK_MACRO
  NO_CHECK_REQUIRED_COMPONENTS_MACRO
)
write_basic_package_version_file(
  "${PROJECT_BINARY_DIR}/bitcoin2050_p521_schnorr-config-version.cmake"
  COMPATIBILITY SameMajorVersion
)
install(
  FILES
    "${PROJECT_BINARY_DIR}/bitcoin2050_p521_schnorr-config.cmake"
    "${PROJECT_BINARY_DIR}/bitcoin2050_p521_schnorr-config-version.cmake"
  DESTINATION "${package_directory}"
)

# The pkg-config file finds its prefix from its own place, so that an installed folder can be moved.
# That needs relative directories; absolute ones are written as they are.
if(IS_ABSOLUTE "${CMAKE_INSTALL_LIBDIR}")
  set(pkg_config_prefix "${CMAKE_INSTALL_PREFIX}")
  set(pkg_config_library_directory "${CMAKE_INSTALL_LIBDIR}")
else()
  file(RELATIVE_PATH path_to_prefix "/prefix/${CMAKE_INSTALL_LIBDIR}/pkgconfig" "/prefix")
  set(pkg_config_prefix "\${pcfiledir}/${path_to_prefix}")
  set(pkg_config_library_directory "\${prefix}/${CMAKE_INSTALL_LIBDIR}")
endif()
if(IS_ABSOLUTE "${CMAKE_INSTALL_INCLUDEDIR}")
  set(pkg_config_include_directory "${BITCOIN2050_P521_SCHNORR_INCLUDE_DIRECTORY}")
else()
  set(pkg_config_include_directory "\${prefix}/${BITCOIN2050_P521_SCHNORR_INCLUDE_DIRECTORY}")
endif()
configure_file(
  "${PROJECT_SOURCE_DIR}/cmake/bitcoin2050_p521_schnorr.pc.in"
  "${PROJECT_BINARY_DIR}/bitcoin2050_p521_schnorr.pc"
  @ONLY
)
install(FILES "${PROJECT_BINARY_DIR}/bitcoin2050_p521_schnorr.pc" DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig")
