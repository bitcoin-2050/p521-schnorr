# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org

set(examples sign_and_verify verify_many sign_file verify_file)
if(BITCOIN2050_P521_SCHNORR_MODULE_MUSIG2)
  list(APPEND examples sign_together)
endif()

foreach(short_name IN LISTS examples)
  set(example p521_schnorr_${short_name})
  bitcoin2050_p521_schnorr_add_program(${example} ${short_name}.c)
  bitcoin2050_p521_schnorr_name_on_disk(${example} ${short_name})
  target_link_libraries(${example} PRIVATE bitcoin2050::p521_schnorr)
endforeach()

# The rights that Windows gives to the folder of a key are written and read by this library.
if(WIN32)
  target_link_libraries(p521_schnorr_sign_file PRIVATE advapi32)
endif()
