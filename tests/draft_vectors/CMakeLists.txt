# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org

bitcoin2050_p521_schnorr_add_internal_program(test_draft_vectors test_draft_vectors.c)
target_compile_definitions(test_draft_vectors PRIVATE
  P521_SCHNORR_MODULE_DERIVATION
  P521_SCHNORR_MODULE_MUSIG2
  P521_SCHNORR_MODULE_ADAPTOR
  P521_SCHNORR_TEST_DATA_DIRECTORY="${CMAKE_CURRENT_SOURCE_DIR}/../data"
  P521_SCHNORR_TEST_DRAFT_DIRECTORY="${BITCOIN2050_P521_SCHNORR_DRAFT_VECTORS}"
)
foreach(family IN ITEMS passing inverse)
  add_test(NAME draft_vectors.${family} COMMAND test_draft_vectors test_${family}_)
  set_tests_properties(draft_vectors.${family} PROPERTIES LABELS draft_vectors)
endforeach()
