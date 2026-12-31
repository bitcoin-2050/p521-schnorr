/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The values that must not outlive a call: the secrets, and what the library computes from them on
 * its way. Each one is computed again here, and becomes 64-bit words to look for ("needles").
 */
#ifndef TEST_SECRET_VALUES_H
#define TEST_SECRET_VALUES_H

#include "test_support.h"

#define TEST_MAX_NEEDLES 512u

typedef struct test_needles {
    uint64_t words[TEST_MAX_NEEDLES];
    /* What each word is. */
    const char *names[TEST_MAX_NEEDLES];
    size_t count;
} test_needles;

/* Adds a word, unless it is one of those that any memory holds, such as 0 or a full limb. */
static void test_add_needle(test_needles *needles, uint64_t word, const char *name) {
    int is_common = word <= UINT64_C(0xffffffff) || word == P521_LIMB_MASK || word == P521_TOP_LIMB_MASK;
    if (!is_common && needles->count < TEST_MAX_NEEDLES) {
        needles->words[needles->count] = word;
        needles->names[needles->count] = name;
        needles->count++;
    }
}

static void test_add_words(test_needles *needles, const uint64_t *words, size_t word_count, const char *name) {
    for (size_t i = 0; i < word_count; i++) {
        test_add_needle(needles, words[i], name);
    }
}

/* Adds a byte string by groups of 8 bytes, as they lie in memory. */
static void test_add_bytes(test_needles *needles, const unsigned char *bytes, size_t length, const char *name) {
    for (size_t start = 0; start + 8u <= length; start += 8u) {
        uint64_t word = 0;
        memcpy(&word, &bytes[start], sizeof(word));
        test_add_needle(needles, word, name);
    }
}

/* Adds a scalar in its three forms: limbs, bytes, and the 64-bit words its digits are read from. */
static void test_add_scalar(test_needles *needles, const p521_scalar *scalar, const char *name) {
    test_add_words(needles, scalar->limbs, P521_LIMB_COUNT, name);
    unsigned char bytes[P521_SCALAR_BYTES];
    p521_scalar_to_bytes(bytes, scalar);
    test_add_bytes(needles, bytes, sizeof(bytes), name);
    p521_public_number number;
    p521_public_number_from_bytes(&number, bytes, sizeof(bytes));
    test_add_words(needles, number.words, P521_PUBLIC_NUMBER_WORDS, name);
}

/* What the reduction of a scalar computes before it keeps the scalar: the scalar minus n. */
static void test_add_scalar_minus_order(test_needles *needles, const p521_scalar *scalar) {
    uint64_t difference[P521_LIMB_COUNT];
    (void)p521_subtract_limbs(difference, scalar->limbs, P521_ORDER_LIMBS);
    test_add_words(needles, difference, P521_LIMB_COUNT, "a scalar minus n");
}

/* The bits from 521 up of a wide number, which its first fold multiplies. */
static void test_add_high_part(test_needles *needles, const uint64_t wide[P521_WIDE_LIMB_COUNT]) {
    uint64_t high[P521_HIGH_PART_LIMB_COUNT];
    p521_bits_from_521(high, wide);
    test_add_words(needles, high, P521_HIGH_PART_LIMB_COUNT, "the high part of a wide number");
}

/* What a product computes: the carries of its columns, and the high part of the wide product. */
static void test_add_product(test_needles *needles, const p521_scalar *left, const p521_scalar *right) {
    uint64_t wide[P521_WIDE_LIMB_COUNT];
    p521_uint128 carry;
    p521_uint128_set(&carry, 0);
    for (size_t column = 0; column < P521_WIDE_LIMB_COUNT; column++) {
        for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
            if (column >= i && column - i < P521_LIMB_COUNT) {
                p521_uint128_add_product(&carry, left->limbs[i], right->limbs[column - i]);
            }
        }
        wide[column] = p521_uint128_low_word(&carry) & P521_LIMB_MASK;
        p521_uint128_shift_right(&carry, P521_LIMB_BITS);
        test_add_needle(needles, p521_uint128_low_word(&carry), "the columns of a product");
    }
    test_add_high_part(needles, wide);
}

static void test_add_element(test_needles *needles, const p521_field_element *element, const char *name) {
    test_add_words(needles, element->limbs, P521_LIMB_COUNT, name);
}

/* The first powers of an inversion. */
static void test_add_inversion(test_needles *needles, const p521_field_element *element) {
    p521_field_element power;
    p521_field_square(&power, element);
    p521_field_mul(&power, &power, element);
    test_add_element(needles, &power, "a power of the inversion");
    p521_field_square(&power, &power);
    p521_field_mul(&power, &power, element);
    test_add_element(needles, &power, "a power of the inversion");
}

/* The output of a hash of one field, and the last round of its last permutation, which says as
 * much. */
static void test_add_hash(test_needles *needles, const p521_byte_span *tag, const p521_byte_span *inputs,
                          size_t input_count, size_t output_length) {
    p521_shake256 sponge;
    p521_shake256_init(&sponge);
    p521_absorb_field(&sponge, &P521_PROFILE_ID);
    p521_absorb_field(&sponge, &P521_HASH_ID);
    p521_absorb_field(&sponge, tag);
    p521_absorb_length(&sponge, output_length);
    for (size_t i = 0; i < input_count; i++) {
        p521_absorb_field(&sponge, &inputs[i]);
    }
    p521_keccak_xor_byte(sponge.state, sponge.block_position, P521_SHAKE_PADDING_FIRST_BYTE);
    p521_keccak_xor_byte(sponge.state, P521_SHAKE256_RATE_BYTES - 1u, P521_SHAKE_PADDING_LAST_BYTE);
    p521_keccak_workspace workspace;
    for (unsigned round = 0; round < P521_KECCAK_ROUND_COUNT; round++) {
        p521_keccak_theta(sponge.state, workspace.column_parities);
        p521_keccak_rho_pi(workspace.moved_lanes, sponge.state);
        p521_keccak_chi(sponge.state, workspace.moved_lanes);
        sponge.state[0] ^= P521_KECCAK_ROUND_CONSTANTS[round];
    }
    test_add_words(needles, workspace.moved_lanes, P521_KECCAK_LANE_COUNT, "the last round of a hash");
    test_add_words(needles, workspace.column_parities, P521_KECCAK_SIDE, "the last round of a hash");
    test_add_words(needles, sponge.state, P521_KECCAK_LANE_COUNT, "the state of a hash");
}

#endif
