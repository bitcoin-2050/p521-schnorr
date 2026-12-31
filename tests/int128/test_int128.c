/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The native and the portable versions of the 128-bit functions (src/int128.h) give the same answers:
 * on every combination of edge words, and on drawn values. The proofs of the C read the portable
 * version, and this program is what supports their use for the native one.
 */
#include "int128_version.h"

#include "../support/test_framework.h"

/* Rounds of drawn values, and the seed that makes every run the same. */
#define TEST_DRAWN_ROUNDS 2000000u
#define TEST_INT128_SEED UINT64_C(0x2026122300290521)

/* The shifts that the library may ask for. */
#define TEST_FIRST_SHIFT_BITS 1u
#define TEST_LAST_SHIFT_BITS 63u

/* Around 0, the half words, the limbs, the sign bit and the top of a word. */
static const uint64_t TEST_EDGE_WORDS[] = {
    0,
    1,
    2,
    UINT64_C(0x7fffffff),
    UINT64_C(0xfffffffe),
    UINT64_C(0xffffffff),
    UINT64_C(0x100000000),
    UINT64_C(0x100000001),
    UINT64_C(0x01ffffffffffffff),
    UINT64_C(0x03ffffffffffffff),
    UINT64_C(0x0400000000000000),
    UINT64_C(0x7fffffffffffffff),
    UINT64_C(0x8000000000000000),
    UINT64_C(0xffffffff00000000),
    UINT64_C(0xfffffffffffffffe),
    UINT64_MAX,
};
#define TEST_EDGE_COUNT (sizeof(TEST_EDGE_WORDS) / sizeof(TEST_EDGE_WORDS[0]))

/* SplitMix64 (Steele, Lea and Flood, OOPSLA 2014). */
static uint64_t test_next_word(uint64_t *state) {
    *state += UINT64_C(0x9e3779b97f4a7c15);
    uint64_t mixed = *state;
    mixed = (mixed ^ (mixed >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    mixed = (mixed ^ (mixed >> 27)) * UINT64_C(0x94d049bb133111eb);
    return mixed ^ (mixed >> 31);
}

static int test_same(test_uint128 left, test_uint128 right) {
    return left.high == right.high && left.low == right.low;
}

/* The answers that differ between two versions, for one value, two words and one shift. */
static size_t test_count_differences(const test_int128_version *first, const test_int128_version *second,
                                     test_uint128 value, uint64_t left, uint64_t right, unsigned shift_bits) {
    const test_uint128 addend = {left, right};
    size_t differences = 0;
    differences += !test_same(first->set(left), second->set(left));
    differences += !test_same(first->add(value, addend), second->add(value, addend));
    differences += !test_same(first->add_word(value, left), second->add_word(value, left));
    differences += !test_same(first->add_product(value, left, right), second->add_product(value, left, right));
    differences += !test_same(first->shift_right(value, shift_bits), second->shift_right(value, shift_bits));
    differences += first->low_word(value) != second->low_word(value);
    return differences;
}

/* Every combination of four edge words, each with a shift; the shifts go round. */
static size_t test_count_differences_on_edges(const test_int128_version *first, const test_int128_version *second) {
    size_t differences = 0;
    unsigned shift_bits = TEST_FIRST_SHIFT_BITS;
    for (size_t high = 0; high < TEST_EDGE_COUNT; high++) {
        for (size_t low = 0; low < TEST_EDGE_COUNT; low++) {
            const test_uint128 value = {TEST_EDGE_WORDS[high], TEST_EDGE_WORDS[low]};
            for (size_t left = 0; left < TEST_EDGE_COUNT; left++) {
                for (size_t right = 0; right < TEST_EDGE_COUNT; right++) {
                    differences += test_count_differences(first, second, value, TEST_EDGE_WORDS[left],
                                                          TEST_EDGE_WORDS[right], shift_bits);
                    shift_bits = shift_bits == TEST_LAST_SHIFT_BITS ? TEST_FIRST_SHIFT_BITS : shift_bits + 1u;
                }
            }
        }
    }
    return differences;
}

static void test_passing_both_versions_agree_on_every_edge(test_context *context) {
    CHECK_INTEGER(context, test_count_differences_on_edges(&TEST_INT128_NATIVE, &TEST_INT128_PORTABLE), 0);
}

static void test_passing_both_versions_agree_on_every_shift_of_every_edge(test_context *context) {
    size_t differences = 0;
    for (unsigned shift_bits = TEST_FIRST_SHIFT_BITS; shift_bits <= TEST_LAST_SHIFT_BITS; shift_bits++) {
        for (size_t high = 0; high < TEST_EDGE_COUNT; high++) {
            for (size_t low = 0; low < TEST_EDGE_COUNT; low++) {
                const test_uint128 value = {TEST_EDGE_WORDS[high], TEST_EDGE_WORDS[low]};
                differences += !test_same(TEST_INT128_NATIVE.shift_right(value, shift_bits),
                                          TEST_INT128_PORTABLE.shift_right(value, shift_bits));
            }
        }
    }
    CHECK_INTEGER(context, differences, 0);
}

static void test_derived_both_versions_agree_on_drawn_values(test_context *context) {
    uint64_t state = TEST_INT128_SEED;
    size_t differences = 0;
    for (size_t round = 0; round < TEST_DRAWN_ROUNDS; round++) {
        test_uint128 value;
        value.high = test_next_word(&state);
        value.low = test_next_word(&state);
        uint64_t left = test_next_word(&state);
        uint64_t right = test_next_word(&state);
        unsigned shift_bits = TEST_FIRST_SHIFT_BITS + (unsigned)(test_next_word(&state) % TEST_LAST_SHIFT_BITS);
        differences +=
            test_count_differences(&TEST_INT128_NATIVE, &TEST_INT128_PORTABLE, value, left, right, shift_bits);
    }
    CHECK_INTEGER(context, differences, 0);
}

/* A sum that loses the carry between the two words: the mistake that the comparison is there to see. */
static test_uint128 test_add_word_without_carry(test_uint128 sum, uint64_t word) {
    sum.low += word;
    return sum;
}

static void test_breaking_a_version_that_loses_a_carry_is_found(test_context *context) {
    test_int128_version faulty_version = TEST_INT128_PORTABLE;
    faulty_version.add_word = test_add_word_without_carry;
    CHECK(context, test_count_differences_on_edges(&TEST_INT128_NATIVE, &faulty_version) > 0);
}

static void test_neutral_adding_nothing_changes_nothing(test_context *context) {
    const test_int128_version *versions[] = {&TEST_INT128_NATIVE, &TEST_INT128_PORTABLE};
    const test_uint128 nothing = {0, 0};
    for (size_t version = 0; version < 2u; version++) {
        for (size_t high = 0; high < TEST_EDGE_COUNT; high++) {
            const test_uint128 value = {TEST_EDGE_WORDS[high], TEST_EDGE_WORDS[TEST_EDGE_COUNT - 1u - high]};
            CHECK(context, test_same(versions[version]->add(value, nothing), value));
            CHECK(context, test_same(versions[version]->add_word(value, 0), value));
            CHECK(context, test_same(versions[version]->add_product(value, 0, UINT64_MAX), value));
        }
    }
}

static void test_inverse_a_word_that_is_set_is_read_back(test_context *context) {
    for (size_t i = 0; i < TEST_EDGE_COUNT; i++) {
        uint64_t word = TEST_EDGE_WORDS[i];
        CHECK(context, TEST_INT128_NATIVE.low_word(TEST_INT128_NATIVE.set(word)) == word);
        CHECK(context, TEST_INT128_PORTABLE.low_word(TEST_INT128_PORTABLE.set(word)) == word);
    }
}

static const test_case TEST_CASES[] = {
    TEST_CASE(test_passing_both_versions_agree_on_every_edge),
    TEST_CASE(test_passing_both_versions_agree_on_every_shift_of_every_edge),
    TEST_CASE(test_breaking_a_version_that_loses_a_carry_is_found),
    TEST_CASE(test_neutral_adding_nothing_changes_nothing),
    TEST_CASE(test_inverse_a_word_that_is_set_is_read_back),
    TEST_CASE(test_derived_both_versions_agree_on_drawn_values),
};

/* Usage: test_int128 [filter]: runs the tests whose name contains the filter. */
int main(int argument_count, char **arguments) {
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("test_int128", TEST_CASES, TEST_CASE_COUNT(TEST_CASES), filter);
}
