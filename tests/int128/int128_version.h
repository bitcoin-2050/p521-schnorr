/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The six functions of src/int128.h, in one of their two versions, behind plain words: a program can
 * hold both versions at once and compare them.
 */
#ifndef INT128_VERSION_H
#define INT128_VERSION_H

#include <stdint.h>

/* high * 2^64 + low. */
typedef struct test_uint128 {
    uint64_t high;
    uint64_t low;
} test_uint128;

typedef struct test_int128_version {
    test_uint128 (*set)(uint64_t word);
    test_uint128 (*add)(test_uint128 sum, test_uint128 addend);
    test_uint128 (*add_word)(test_uint128 sum, uint64_t word);
    test_uint128 (*add_product)(test_uint128 sum, uint64_t left, uint64_t right);
    test_uint128 (*shift_right)(test_uint128 value, unsigned shift_bits);
    uint64_t (*low_word)(test_uint128 value);
} test_int128_version;

extern const test_int128_version TEST_INT128_NATIVE;
extern const test_int128_version TEST_INT128_PORTABLE;

#endif
