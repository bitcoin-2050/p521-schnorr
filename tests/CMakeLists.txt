# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# The name of a test starts with what it proves: passing, breaking, neutral, inverse, derived.

# The compiler of Microsoft warns of functions of standard C, sscanf and strcpy among them, and proposes its own.
if(MSVC)
  add_compile_definitions(_CRT_SECURE_NO_WARNINGS)
endif()

# ---- The suites, which include the library's source to reach its internal functions.

find_package(Threads)

# Some tests start a tool of this machine: CMake, a compiler, Python. The others are one program each, and what they leave
# in the memory is searched at each level of optimisation: reproduce/checks.py tells them apart by this label.
function(add_test_of_this_machine)
  add_test(${ARGV})
  set_tests_properties(${ARGV1} PROPERTIES LABELS needs_this_machine)
endfunction()

function(add_program name source)
  bitcoin2050_p521_schnorr_add_internal_program(${name} ${source})
  target_compile_definitions(${name} PRIVATE
    P521_SCHNORR_TEST_DATA_DIRECTORY="${CMAKE_CURRENT_SOURCE_DIR}/data"
    P521_SCHNORR_TEST_BUILD_VERSION="${PROJECT_VERSION}"
  )
  if(Threads_FOUND)
    target_link_libraries(${name} PRIVATE Threads::Threads)
  endif()
endfunction()

function(add_suite name source)
  add_program(${name} ${source})
  foreach(family IN ITEMS passing breaking neutral inverse derived)
    add_test(NAME ${name}.${family} COMMAND ${name} test_${family}_)
  endforeach()
endfunction()

add_suite(test_p521_schnorr test_p521_schnorr.c)
add_suite(test_wiping test_wiping.c)
# What the functions of examples/ leave of a secret key: people copy them.
add_suite(test_examples test_examples.c)
target_compile_definitions(test_examples PRIVATE P521_SCHNORR_MODULE_MUSIG2)
if(CMAKE_C_FLAGS MATCHES "sanitize=[a-z,]*(address|thread)")
  # Its derived tests search the stack, which these two sanitizers use: see test_secrets.h.
  set_tests_properties(test_examples.derived PROPERTIES DISABLED TRUE)
endif()

# The answers in words, held to the statuses of the header, and the check that two keys go together.
foreach(subject IN ITEMS status_text key_pair)
  set(suite test_p521_schnorr_${subject})
  bitcoin2050_p521_schnorr_add_program(${suite} test_${subject}.c)
  target_link_libraries(${suite} PRIVATE bitcoin2050::p521_schnorr)
  target_compile_definitions(${suite} PRIVATE P521_SCHNORR_TEST_SOURCE_DIRECTORY="${PROJECT_SOURCE_DIR}")
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(${suite} PRIVATE -Wno-unused-function)
  endif()
  foreach(family IN ITEMS passing breaking neutral inverse derived)
    add_test(NAME ${suite}.${family} COMMAND ${suite} test_${family}_)
  endforeach()
endforeach()

# What the example that signs files leaves of the key, on the stack and on the disk.
if(UNIX)
  add_suite(test_file_signer test_file_signer.c)
  if(CMAKE_C_FLAGS MATCHES "sanitize=[a-z,]*(address|thread)")
    set_tests_properties(test_file_signer.derived PROPERTIES DISABLED TRUE)
  endif()
endif()

# The modules are tested whether or not the library has them: each suite asks for its own.
foreach(module IN LISTS BITCOIN2050_P521_SCHNORR_MODULES)
  string(TOUPPER "${module}" module_upper_case)
  add_suite(test_${module} test_${module}.c)
  target_compile_definitions(test_${module} PRIVATE P521_SCHNORR_MODULE_${module_upper_case})
  list(APPEND every_module P521_SCHNORR_MODULE_${module_upper_case})
  # The library with this module and no other compiles without a warning.
  add_library(library_with_only_${module} OBJECT "${PROJECT_SOURCE_DIR}/src/p521_schnorr.c")
  set_target_properties(library_with_only_${module} PROPERTIES
    C_STANDARD 99 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
  target_include_directories(library_with_only_${module} PRIVATE "${PROJECT_SOURCE_DIR}/include")
  target_compile_definitions(library_with_only_${module} PRIVATE P521_SCHNORR_MODULE_${module_upper_case})
  target_compile_options(library_with_only_${module} PRIVATE ${BITCOIN2050_P521_SCHNORR_WARNINGS})
endforeach()
# The same tests of the stack on a library that cleans nothing: no work may go deeper than what it writes over.
foreach(suite IN ITEMS p521_schnorr ${BITCOIN2050_P521_SCHNORR_MODULES})
  add_program(test_${suite}_without_cleaning test_${suite}.c)
  target_compile_definitions(test_${suite}_without_cleaning PRIVATE TEST_WITHOUT_CLEANING)
  if(NOT suite STREQUAL "p521_schnorr")
    string(TOUPPER "${suite}" module_upper_case)
    target_compile_definitions(test_${suite}_without_cleaning PRIVATE P521_SCHNORR_MODULE_${module_upper_case})
  endif()
  add_test(NAME test_${suite}_without_cleaning.derived COMMAND test_${suite}_without_cleaning test_derived_)
endforeach()

# Without its vectors, a suite says so and stops, rather than test nothing.
bitcoin2050_p521_schnorr_add_internal_program(test_without_vectors test_tweak.c)
target_compile_definitions(test_without_vectors PRIVATE
  P521_SCHNORR_MODULE_TWEAK
  P521_SCHNORR_TEST_DATA_DIRECTORY="${CMAKE_CURRENT_BINARY_DIR}/a_folder_without_vectors"
  P521_SCHNORR_TEST_BUILD_VERSION="${PROJECT_VERSION}"
)
if(Threads_FOUND)
  target_link_libraries(test_without_vectors PRIVATE Threads::Threads)
endif()
add_test(NAME p521_schnorr.breaking_a_suite_without_its_vectors_stops
  COMMAND test_without_vectors test_passing_every_commitment_of_the_reference_is_reproduced)
set_tests_properties(p521_schnorr.breaking_a_suite_without_its_vectors_stops PROPERTIES
  PASS_REGULAR_EXPRESSION "no vector read from")

add_suite(test_module_wiping test_module_wiping.c)
target_compile_definitions(test_module_wiping PRIVATE ${every_module})
add_suite(test_failing_product test_failing_product.c)
target_compile_definitions(test_failing_product PRIVATE ${every_module})

# The same suites without unsigned __int128, as other compilers build the library.
if(NOT BITCOIN2050_P521_SCHNORR_PORTABLE_INT128)
  foreach(suite IN ITEMS test_p521_schnorr test_wiping)
    add_suite(${suite}_portable ${suite}.c)
    target_compile_definitions(${suite}_portable PRIVATE P521_SCHNORR_PORTABLE_INT128)
  endforeach()
endif()

# ---- The two versions of the 128-bit functions, in one program, where the compiler has both.

include(CheckTypeSize)
check_type_size("unsigned __int128" P521_SCHNORR_NATIVE_INT128 LANGUAGE C)
if(P521_SCHNORR_NATIVE_INT128)
  foreach(version IN ITEMS native portable)
    add_library(int128_${version} OBJECT int128/int128_version.c)
    set_target_properties(int128_${version} PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
    target_compile_options(int128_${version} PRIVATE ${BITCOIN2050_P521_SCHNORR_WARNINGS})
  endforeach()
  target_compile_definitions(int128_portable PRIVATE P521_SCHNORR_PORTABLE_INT128)

  bitcoin2050_p521_schnorr_add_internal_program(test_int128 int128/test_int128.c)
  target_sources(test_int128 PRIVATE $<TARGET_OBJECTS:int128_native> $<TARGET_OBJECTS:int128_portable>)
  foreach(family IN ITEMS passing breaking neutral inverse derived)
    add_test(NAME test_int128.${family} COMMAND test_int128 test_${family}_)
  endforeach()
endif()

# ---- The tables of the library are those its own arithmetic gives.

bitcoin2050_p521_schnorr_add_internal_program(generate_tables ${PROJECT_SOURCE_DIR}/tools/generate_tables.c)
add_test_of_this_machine(NAME p521_schnorr.derived_the_tables_are_the_generated_ones
  COMMAND ${CMAKE_COMMAND}
    -DGENERATOR=$<TARGET_FILE:generate_tables>
    -DTABLES=${PROJECT_SOURCE_DIR}/src/precomputed_tables.h
    -DOUTPUT=${CMAKE_CURRENT_BINARY_DIR}/precomputed_tables.h
    -P "${CMAKE_CURRENT_SOURCE_DIR}/check_tables.cmake"
)

# ---- What the compiler of this machine made of the functions that every secret goes through.

find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND AND CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  set(compiler_of_this_machine "${CMAKE_C_COMPILER}")
  foreach(architecture IN LISTS CMAKE_OSX_ARCHITECTURES)
    list(APPEND compiler_of_this_machine -arch ${architecture})
  endforeach()
  foreach(level IN ITEMS O2 O3)
    set(name p521_schnorr.derived_no_secret_decides_a_jump_or_an_address_at_${level})
    add_test_of_this_machine(NAME ${name} COMMAND ${Python3_EXECUTABLE} -I
      "${CMAKE_CURRENT_SOURCE_DIR}/machine_code/read_library.py" ${compiler_of_this_machine} -${level})
    # A processor or a compiler that the reader does not know.
    set_tests_properties(${name} PROPERTIES SKIP_RETURN_CODE 3)
  endforeach()
  list(JOIN compiler_of_this_machine " " compiler_command)
  foreach(family IN ITEMS passing breaking neutral inverse derived)
    set(name p521_schnorr_machine_code.${family})
    add_test_of_this_machine(NAME ${name} COMMAND ${Python3_EXECUTABLE} -I
      "${CMAKE_CURRENT_SOURCE_DIR}/machine_code/test_machine_code.py" -k test_${family}_)
    set_tests_properties(${name} PROPERTIES ENVIRONMENT "CC=${compiler_command}")
  endforeach()
endif()

# ---- What the linker sees: the functions of the headers, all of them, and nothing else. A build
# with sanitizers adds names of its own.

string(REPLACE ";" "|" headers_of_the_library "${BITCOIN2050_P521_SCHNORR_HEADERS}")
if(CMAKE_NM AND NOT CMAKE_C_FLAGS MATCHES "sanitize")
  foreach(check IN ITEMS breaking_no_symbol_without_the_prefix derived_no_allocation_and_no_file_imported)
    add_test_of_this_machine(NAME p521_schnorr.${check}
      COMMAND ${CMAKE_COMMAND}
        -DCHECK=${check}
        -DNM=${CMAKE_NM}
        -DLIBRARY=$<TARGET_FILE:bitcoin2050_p521_schnorr>
        -DLIBRARY_TYPE=$<TARGET_PROPERTY:bitcoin2050_p521_schnorr,TYPE>
        "-DHEADERS=${headers_of_the_library}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_symbols.cmake"
    )
  endforeach()
endif()

# ---- The examples of the README.

if(BITCOIN2050_P521_SCHNORR_BUILD_EXAMPLES)
  add_test(NAME p521_schnorr.passing_the_example_signs_and_verifies COMMAND p521_schnorr_sign_and_verify)
  add_test(NAME p521_schnorr.passing_the_example_verifies_many_signatures COMMAND p521_schnorr_verify_many)
  if(BITCOIN2050_P521_SCHNORR_MODULE_MUSIG2)
    add_test(NAME p521_schnorr.passing_the_example_signs_together COMMAND p521_schnorr_sign_together)
    set_tests_properties(p521_schnorr.passing_the_example_signs_together PROPERTIES
      PASS_REGULAR_EXPRESSION "signed by both: one signature of 131 bytes\nthe share of member 1 is refused")
  endif()
  bitcoin2050_p521_schnorr_add_program(test_durable_files test_durable_files.c)
  if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
    target_compile_options(test_durable_files PRIVATE -Wno-unused-function)
  endif()
  if(WIN32)
    target_link_libraries(test_durable_files PRIVATE advapi32)
  endif()
  add_test(NAME p521_schnorr.durable_files_folder_is_away
    COMMAND ${CMAKE_COMMAND} -E remove_directory "${CMAKE_CURRENT_BINARY_DIR}/durable_files")
  add_test(NAME p521_schnorr.passing_the_files_of_the_examples_are_whole_or_not_there
    COMMAND test_durable_files "${CMAKE_CURRENT_BINARY_DIR}/durable_files")
  set_tests_properties(p521_schnorr.durable_files_folder_is_away PROPERTIES FIXTURES_SETUP durable_files_folder)
  set_tests_properties(p521_schnorr.passing_the_files_of_the_examples_are_whole_or_not_there
    PROPERTIES FIXTURES_REQUIRED durable_files_folder)

  # The examples that work on files: one signs them, the other one verifies them.
  set(checks_of_files passing_a_file_signed_with_a_new_key_is_verified
                      breaking_another_file_signature_or_key_is_refused
                      inverse_once_its_signature_is_moved_away_a_file_is_signed_again
                      neutral_signing_changes_neither_the_file_nor_the_keys
                      breaking_a_key_is_never_replaced_and_a_wrong_one_never_signs
                      breaking_a_signature_that_is_there_is_never_replaced
                      inverse_a_public_key_in_the_place_of_the_secret_one_never_signs
                      derived_the_folder_holds_whole_files_that_only_their_owner_reads)
  foreach(check IN LISTS checks_of_files)
    add_test_of_this_machine(NAME p521_schnorr.${check}
      COMMAND ${CMAKE_COMMAND}
        -DCHECK=${check}
        -DSIGNER=$<TARGET_FILE:p521_schnorr_sign_file>
        -DVERIFIER=$<TARGET_FILE:p521_schnorr_verify_file>
        -DFOLDER=${CMAKE_CURRENT_BINARY_DIR}/${check}
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_file_examples.cmake"
    )
  endforeach()
  if(UNIX)
    # The same signer of files killed at each of its steps, and one that writes its files in place.
    foreach(check IN ITEMS passing_a_file_signer_killed_at_any_step_leaves_no_half_of_a_file
                           breaking_a_file_signer_that_writes_in_place_leaves_a_half)
      set(program p521_schnorr_${check})
      bitcoin2050_p521_schnorr_add_program(${program} test_file_signer_killed.c)
      target_link_libraries(${program} PRIVATE bitcoin2050::p521_schnorr)
      if(CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
        target_compile_options(${program} PRIVATE -Wno-unused-function)
      endif()
      add_test(NAME p521_schnorr.${check} COMMAND ${program})
    endforeach()
    target_compile_definitions(p521_schnorr_breaking_a_file_signer_that_writes_in_place_leaves_a_half
      PRIVATE P521_SCHNORR_TEST_WRITES_IN_PLACE=1)
  endif()
endif()

# ---- This folder built alone, and no word of the type of the build: the library is optimised, on every system.

get_property(has_several_configurations GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(NOT has_several_configurations)
  foreach(check IN ITEMS passing_this_folder_alone_is_a_release neutral_a_type_chosen_for_this_folder_is_kept)
    add_test_of_this_machine(NAME p521_schnorr.${check}
      COMMAND ${CMAKE_COMMAND}
        -DCHECK=${check}
        -DLIBRARY_FOLDER=${PROJECT_SOURCE_DIR}
        -DWORK_FOLDER=${CMAKE_CURRENT_BINARY_DIR}/${check}
        -DGENERATOR=${CMAKE_GENERATOR}
        -DMAKE_PROGRAM=${CMAKE_MAKE_PROGRAM}
        -DC_COMPILER=${CMAKE_C_COMPILER}
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_build_type.cmake"
    )
  endforeach()
endif()

# ---- The project of a newcomer: this folder added to it, and no word of the type of the build.

if(UNIX AND NOT has_several_configurations AND CMAKE_C_COMPILER_ID MATCHES "Clang|GNU")
  foreach(check IN ITEMS passing_a_library_added_without_a_build_type_is_optimised
                         breaking_a_project_that_refuses_optimisation_gets_none
                         neutral_a_build_type_decides_alone
                         inverse_a_generator_with_several_configurations_decides_alone
                         derived_the_programs_of_the_project_keep_their_options)
    add_test_of_this_machine(NAME p521_schnorr.${check}
      COMMAND ${CMAKE_COMMAND}
        -DCHECK=${check}
        -DLIBRARY_FOLDER=${PROJECT_SOURCE_DIR}
        -DWORK_FOLDER=${CMAKE_CURRENT_BINARY_DIR}/${check}
        -DGENERATOR=${CMAKE_GENERATOR}
        -DC_COMPILER=${CMAKE_C_COMPILER}
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_optimisation.cmake"
    )
  endforeach()
endif()

# ---- Other projects that use the library, in C++ too.

include(CheckLanguage)
check_language(CXX)
if(CMAKE_CXX_COMPILER)
  # A program linked with a library built for a sanitizer needs the same flags.
  set(consumer_options
    "-DCMAKE_C_COMPILER=${CMAKE_C_COMPILER}"
    "-DCMAKE_CXX_COMPILER=${CMAKE_CXX_COMPILER}"
    "-DCMAKE_C_FLAGS=${CMAKE_C_FLAGS}"
    "-DCMAKE_CXX_FLAGS=${CMAKE_C_FLAGS}"
    "-DCMAKE_BUILD_TYPE=Release"
  )

  add_test_of_this_machine(NAME p521_schnorr.neutral_a_project_that_adds_the_folder_builds_the_library_only
    COMMAND ${CMAKE_CTEST_COMMAND}
      --build-and-test "${CMAKE_CURRENT_SOURCE_DIR}/consumers/subdirectory" "${CMAKE_CURRENT_BINARY_DIR}/subdirectory"
      --build-generator "${CMAKE_GENERATOR}"
      --build-options ${consumer_options} "-DP521_SCHNORR_FOLDER=${PROJECT_SOURCE_DIR}"
      --test-command consumer
  )

  if(BITCOIN2050_P521_SCHNORR_INSTALL)
    set(staging "${CMAKE_CURRENT_BINARY_DIR}/staging")
    add_test_of_this_machine(NAME p521_schnorr.install
      COMMAND ${CMAKE_COMMAND} --install "${PROJECT_BINARY_DIR}" --prefix "${staging}" --config $<CONFIG>)
    set_tests_properties(p521_schnorr.install PROPERTIES FIXTURES_SETUP p521_schnorr_staging)

    add_test_of_this_machine(NAME p521_schnorr.passing_an_installed_library_is_found_by_cmake
      COMMAND ${CMAKE_CTEST_COMMAND}
        --build-and-test "${CMAKE_CURRENT_SOURCE_DIR}/consumers/installed" "${CMAKE_CURRENT_BINARY_DIR}/found_by_cmake"
        --build-generator "${CMAKE_GENERATOR}"
        --build-options ${consumer_options} "-DCMAKE_PREFIX_PATH=${staging}"
        --test-command consumer
    )
    set_tests_properties(p521_schnorr.passing_an_installed_library_is_found_by_cmake PROPERTIES
      FIXTURES_REQUIRED p521_schnorr_staging)

    find_package(PkgConfig QUIET)
    if(PKG_CONFIG_FOUND)
      add_test_of_this_machine(NAME p521_schnorr.passing_an_installed_library_is_found_by_pkg_config
        COMMAND ${CMAKE_CTEST_COMMAND}
          --build-and-test "${CMAKE_CURRENT_SOURCE_DIR}/consumers/installed"
                           "${CMAKE_CURRENT_BINARY_DIR}/found_by_pkg_config"
          --build-generator "${CMAKE_GENERATOR}"
          --build-options ${consumer_options} "-DUSE_PKG_CONFIG=ON"
          --test-command consumer
      )
      set_tests_properties(p521_schnorr.passing_an_installed_library_is_found_by_pkg_config PROPERTIES
        FIXTURES_REQUIRED p521_schnorr_staging
        ENVIRONMENT "PKG_CONFIG_PATH=${staging}/${CMAKE_INSTALL_LIBDIR}/pkgconfig")
    endif()
  endif()
endif()

# ---- The signatures published with the draft, downloaded on request (draft_vectors/README.md).

set(BITCOIN2050_P521_SCHNORR_DRAFT_VECTORS "" CACHE PATH "The folder draft_vectors/fetch.sh filled, or nothing.")
if(BITCOIN2050_P521_SCHNORR_DRAFT_VECTORS)
  add_subdirectory(draft_vectors)
endif()

# ---- What the constant-time trial stands on, its clock first, compiled as the trial is.

bitcoin2050_p521_schnorr_add_internal_program(test_p521_trial_clock test_trial_clock.c)
if(UNIX AND NOT APPLE)
  target_compile_definitions(test_p521_trial_clock PRIVATE _POSIX_C_SOURCE=200809L)
  target_link_libraries(test_p521_trial_clock PRIVATE m)
endif()
add_test(NAME p521_schnorr.derived_the_clock_is_as_fine_as_the_trial_wants
  COMMAND test_p521_trial_clock test_derived_the_clock)
foreach(family IN ITEMS passing breaking neutral inverse derived)
  add_test(NAME p521_schnorr_trial.${family} COMMAND test_p521_trial_clock test_${family}_)
endforeach()
