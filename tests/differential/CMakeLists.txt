# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org

bitcoin2050_p521_schnorr_add_internal_program(p521_schnorr_oracle oracle.c)
foreach(module IN LISTS BITCOIN2050_P521_SCHNORR_MODULES)
  string(TOUPPER "${module}" module_upper_case)
  target_compile_definitions(p521_schnorr_oracle PRIVATE P521_SCHNORR_MODULE_${module_upper_case})
endforeach()
