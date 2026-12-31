/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * One version of src/int128.h. Compiled twice: with P521_SCHNORR_PORTABLE_INT128 for the portable
 * version, without it for the native one.
 */
#include "../../src/int128.h"

#include "int128_version.h"

#if defined(P521_SCHNORR_PORTABLE_INT128)

#define TEST_THIS_VERSION TEST_INT128_PORTABLE

static p521_uint128 test_from_words(test_uint128 words) {
    p521_uint128 value;
    value.low_word = words.low;
    value.high_word = words.high;
    return value;
}

static test_uint128 test_to_words(const p521_uint128 *value) {
    test_uint128 words = {value->high_word, value->low_word};
    return words;
}

#elif defined(__SIZEOF_INT128__)

#define TEST_THIS_VERSION TEST_INT128_NATIVE

static p521_uint128 test_from_words(test_uint128 words) {
    return ((p521_uint128)words.high << 64) | words.low;
}

static test_uint128 test_to_words(const p521_uint128 *value) {
    test_uint128 words = {(uint64_t)(*value >> 64), (uint64_t)*value};
    return words;
}

#else
#error "this compiler has no unsigned __int128: there is one version, and nothing to compare"
#endif

static test_uint128 test_set(uint64_t word) {
    p521_uint128 value;
    p521_uint128_set(&value, word);
    return test_to_words(&value);
}

static test_uint128 test_add(test_uint128 sum, test_uint128 addend) {
    p521_uint128 value = test_from_words(sum);
    const p521_uint128 added = test_from_words(addend);
    p521_uint128_add(&value, &added);
    return test_to_words(&value);
}

static test_uint128 test_add_word(test_uint128 sum, uint64_t word) {
    p521_uint128 value = test_from_words(sum);
    p521_uint128_add_word(&value, word);
    return test_to_words(&value);
}

static test_uint128 test_add_product(test_uint128 sum, uint64_t left, uint64_t right) {
    p521_uint128 value = test_from_words(sum);
    p521_uint128_add_product(&value, left, right);
    return test_to_words(&value);
}

static test_uint128 test_shift_right(test_uint128 value_words, unsigned shift_bits) {
    p521_uint128 value = test_from_words(value_words);
    p521_uint128_shift_right(&value, shift_bits);
    return test_to_words(&value);
}

static uint64_t test_low_word(test_uint128 value_words) {
    const p521_uint128 value = test_from_words(value_words);
    return p521_uint128_low_word(&value);
}

const test_int128_version TEST_THIS_VERSION = {test_set,         test_add,         test_add_word,
                                               test_add_product, test_shift_right, test_low_word};
