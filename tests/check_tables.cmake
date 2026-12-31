# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
#
# Runs GENERATOR and compares what it writes into OUTPUT with TABLES, the file of the library.

execute_process(COMMAND "${GENERATOR}" OUTPUT_FILE "${OUTPUT}" RESULT_VARIABLE generator_result)
if(NOT generator_result EQUAL 0)
  message(FATAL_ERROR "${GENERATOR} failed: ${generator_result}")
endif()
execute_process(COMMAND "${CMAKE_COMMAND}" -E compare_files --ignore-eol "${OUTPUT}" "${TABLES}"
  RESULT_VARIABLE comparison_result)
if(NOT comparison_result EQUAL 0)
  message(FATAL_ERROR "${TABLES} is not what the generator writes: see ${OUTPUT}")
endif()
