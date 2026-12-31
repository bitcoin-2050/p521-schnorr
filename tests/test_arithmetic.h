/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Tests of the numbers, the field, the scalars, SHAKE256, the points and the tables: identities on
 * drawn values, edges, and constants computed again from their published form. The comparison with
 * another implementation is in tests/differential.
 */
#ifndef TEST_ARITHMETIC_H
#define TEST_ARITHMETIC_H

#include "../src/modules/affine_form.h"
#include "published_parameters.h"
#include "test_support.h"

/* Repetitions of the identities, and of those that take an inversion or a square root. */
#define TEST_IDENTITY_ROUNDS 2000u
#define TEST_EXPENSIVE_ROUNDS 200u

/* ---- 128-bit sums. */

/* Checks sum + left * right against a value written by hand. */
static void test_check_product(test_context *context, uint64_t sum, uint64_t left, uint64_t right,
                               uint64_t expected_high, uint64_t expected_low) {
    p521_uint128 value;
    p521_uint128_set(&value, sum);
    p521_uint128_add_product(&value, left, right);
    CHECK(context, p521_uint128_low_word(&value) == expected_low);
    p521_uint128_shift_right(&value, 32u);
    p521_uint128_shift_right(&value, 32u);
    CHECK(context, p521_uint128_low_word(&value) == expected_high);
}

static void test_passing_wide_products_equal_values_computed_by_hand(test_context *context) {
    const uint64_t top_word = UINT64_MAX;
    test_check_product(context, 0, 0, top_word, 0, 0);
    /* (2^64 - 1)^2 = 2^128 - 2^65 + 1. */
    test_check_product(context, 0, top_word, top_word, top_word - 1u, 1u);
    /* The same plus 2^64 - 1: the low word overflows into the high one or not, as it must. */
    test_check_product(context, top_word, top_word, top_word, top_word, 0);
    /* 2^32 * 2^32 = 2^64. */
    test_check_product(context, 0, UINT64_C(0x100000000), UINT64_C(0x100000000), 1u, 0);
    /* (2^32 - 1)(2^32 + 1) = 2^64 - 1. */
    test_check_product(context, 0, UINT64_C(0xffffffff), UINT64_C(0x100000001), 0, top_word);
    test_check_product(context, 1u, UINT64_C(0xffffffff), UINT64_C(0x100000001), 1u, 0);
}

static void test_derived_wide_sums_carry_between_their_words(test_context *context) {
    p521_uint128 left;
    p521_uint128_set(&left, UINT64_MAX);
    p521_uint128 right;
    p521_uint128_set(&right, 1u);
    p521_uint128_add(&left, &right);
    CHECK(context, p521_uint128_low_word(&left) == 0);
    p521_uint128_add(&left, &left);
    p521_uint128_add_word(&left, UINT64_MAX);
    /* 2 * 2^64 + 2^64 - 1, shifted by 57 bits: 2^8 + 2^7 - 1. */
    p521_uint128_shift_right(&left, 57u);
    CHECK_INTEGER(context, p521_uint128_low_word(&left), 383);
}

/* ---- Constants. */

static void test_check_limbs(test_context *context, const uint64_t *limbs, size_t limb_count,
                             const unsigned char published[PUBLISHED_NUMBER_BYTES]) {
    uint64_t converted[P521_LIMB_COUNT];
    p521_limbs_from_bytes(converted, P521_LIMB_COUNT, published, PUBLISHED_NUMBER_BYTES);
    CHECK(context, memcmp(converted, limbs, limb_count * sizeof(converted[0])) == 0);
}

static void test_derived_curve_limbs_equal_the_published_bytes(test_context *context) {
    test_check_limbs(context, P521_CURVE_B.limbs, P521_LIMB_COUNT, PUBLISHED_CURVE_B_BYTES);
    test_check_limbs(context, P521_GENERATOR_X.limbs, P521_LIMB_COUNT, PUBLISHED_GENERATOR_X_BYTES);
    test_check_limbs(context, P521_GENERATOR_Y.limbs, P521_LIMB_COUNT, PUBLISHED_GENERATOR_Y_BYTES);
    test_check_limbs(context, P521_ORDER_LIMBS, P521_LIMB_COUNT, PUBLISHED_ORDER_BYTES);
}

/* n + (2^521 - n) = 2^521: every limb of the sum is zero, but the top one, which is 2^57. */
static void test_derived_order_and_complement_add_up_to_two_to_the_521(test_context *context) {
    uint64_t carry = 0;
    for (size_t i = 0; i < P521_TOP_LIMB; i++) {
        uint64_t complement_limb = i < P521_COMPLEMENT_LIMB_COUNT ? P521_ORDER_COMPLEMENT_LIMBS[i] : 0u;
        uint64_t limb_sum = P521_ORDER_LIMBS[i] + complement_limb + carry;
        CHECK_INTEGER(context, limb_sum & P521_LIMB_MASK, 0);
        carry = limb_sum >> P521_LIMB_BITS;
    }
    CHECK_INTEGER(context, P521_ORDER_LIMBS[P521_TOP_LIMB] + carry, ((uint64_t)1) << P521_TOP_LIMB_BITS);
}

/* ---- SHAKE256. */

/* rc(t) of FIPS 202, Algorithm 5, from the register R = 10000000. */
static unsigned test_keccak_round_bit(unsigned step_count) {
    unsigned register_bits = 1u;
    for (unsigned step = 0; step < step_count % 255u; step++) {
        register_bits <<= 1;
        unsigned feedback = (register_bits >> 8) & 1u;
        register_bits ^= feedback | (feedback << 4) | (feedback << 5) | (feedback << 6);
        register_bits &= 0xffu;
    }
    return register_bits & 1u;
}

static void test_derived_keccak_constants_follow_the_fips_202_algorithms(test_context *context) {
    for (unsigned round = 0; round < P521_KECCAK_ROUND_COUNT; round++) {
        uint64_t constant = 0;
        for (unsigned bit_index = 0; bit_index <= 6u; bit_index++) {
            constant |= (uint64_t)test_keccak_round_bit(bit_index + 7u * round) << ((1u << bit_index) - 1u);
        }
        CHECK(context, constant == P521_KECCAK_ROUND_CONSTANTS[round]);
    }
    /* Algorithm 2. */
    CHECK_INTEGER(context, P521_KECCAK_RHO_OFFSETS[0], 0);
    unsigned column = 1u;
    unsigned row = 0;
    for (unsigned step = 0; step < 24u; step++) {
        unsigned offset = ((step + 1u) * (step + 2u) / 2u) % 64u;
        CHECK_INTEGER(context, P521_KECCAK_RHO_OFFSETS[column + 5u * row], offset);
        unsigned next_row = (2u * column + 3u * row) % 5u;
        column = row;
        row = next_row;
    }
}

/* The example of NIST: SHAKE256 of no byte at all. */
static void test_passing_shake256_of_the_empty_string_is_the_published_value(test_context *context) {
    static const char *expected_hex = "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f";
    unsigned char expected[32];
    size_t expected_length = 0;
    CHECK(context, hex_decode_string(expected, sizeof(expected), &expected_length, expected_hex));
    p521_shake256 sponge;
    p521_shake256_init(&sponge);
    unsigned char output[32];
    p521_shake256_squeeze(&sponge, output, sizeof(output));
    CHECK_BYTES(context, output, expected, sizeof(output));
}

static void test_neutral_absorbing_in_pieces_equals_absorbing_at_once(test_context *context) {
    unsigned char message[400];
    test_generator generator = {TEST_SEED};
    test_fill(&generator, message, sizeof(message));
    for (size_t cut = 0; cut <= sizeof(message); cut += 17u) {
        p521_shake256 whole;
        p521_shake256_init(&whole);
        p521_shake256_absorb(&whole, message, sizeof(message));
        p521_shake256 pieces;
        p521_shake256_init(&pieces);
        p521_shake256_absorb(&pieces, message, cut);
        p521_shake256_absorb(&pieces, message + cut, sizeof(message) - cut);
        unsigned char whole_output[300];
        unsigned char pieces_output[300];
        p521_shake256_squeeze(&whole, whole_output, sizeof(whole_output));
        p521_shake256_squeeze(&pieces, pieces_output, sizeof(pieces_output));
        CHECK_BYTES(context, pieces_output, whole_output, sizeof(whole_output));
    }
}

static void test_check_hash_vector(test_context *context, const test_vector *vector) {
    const p521_byte_span tag = {(const unsigned char *)vector->name, strlen(vector->name)};
    const test_value *expected = &vector->values[0];
    const p521_byte_span fields[2] = {{vector->values[1].bytes, vector->values[1].length},
                                      {vector->values[2].bytes, vector->values[2].length}};
    unsigned char output[TEST_VALUE_CAPACITY];
    p521_hash_fields(&tag, fields, 2u, output, expected->length);
    CHECK_BYTES(context, output, expected->bytes, expected->length);
}

static void test_passing_hashes_frame_their_fields_like_the_reference(test_context *context) {
    test_for_each_vector(context, TEST_HASHES_FILE, 9u, 3u, test_check_hash_vector);
}

/* ---- The field. */

static void test_passing_field_identities_hold_on_random_elements(test_context *context) {
    test_generator generator = {TEST_SEED + 1u};
    for (unsigned round = 0; round < TEST_IDENTITY_ROUNDS; round++) {
        p521_field_element first;
        p521_field_element second;
        p521_field_element third;
        test_random_element(&generator, &first);
        test_random_element(&generator, &second);
        test_random_element(&generator, &third);
        p521_field_element sum;
        p521_field_element left_side;
        p521_field_add(&sum, &second, &third);
        p521_field_mul(&left_side, &first, &sum);
        p521_field_element first_product;
        p521_field_element second_product;
        p521_field_element right_side;
        p521_field_mul(&first_product, &first, &second);
        p521_field_mul(&second_product, &first, &third);
        p521_field_add(&right_side, &first_product, &second_product);
        CHECK(context, p521_field_equals(&left_side, &right_side));
        p521_field_element square;
        p521_field_element product_with_itself;
        p521_field_square(&square, &first);
        p521_field_mul(&product_with_itself, &first, &first);
        CHECK(context, p521_field_equals(&square, &product_with_itself));
        p521_field_element commuted;
        p521_field_mul(&commuted, &second, &first);
        CHECK(context, p521_field_equals(&commuted, &first_product));
    }
}

/* ---- The inversion of the signer, by division steps. */

/* Its inverse is the one by Fermat, on drawn elements and on 1 and -1. */
static void test_passing_the_inversion_of_the_signer_equals_the_one_by_fermat(test_context *context) {
    test_generator generator = {TEST_SEED + 89u};
    for (unsigned round = 0; round < TEST_EXPENSIVE_ROUNDS + 2u; round++) {
        p521_field_element element;
        test_random_element(&generator, &element);
        if (round == 0) {
            p521_field_copy(&element, &P521_FIELD_ONE);
        } else if (round == 1u) {
            p521_field_negate(&element, &P521_FIELD_ONE);
        }
        p521_field_element by_division_steps;
        p521_field_element by_fermat;
        p521_invert_secret(&by_division_steps, &element);
        p521_field_invert(&by_fermat, &element);
        CHECK(context, p521_field_equals(&by_division_steps, &by_fermat));
    }
}

/* Zero has no inverse, and gives zero, written as 0 or as p. */
static void test_breaking_zero_has_no_inverse_and_the_inversion_of_the_signer_gives_zero(test_context *context) {
    p521_field_element inverse;
    p521_invert_secret(&inverse, &P521_FIELD_ZERO);
    CHECK(context, p521_field_is_zero(&inverse));
    p521_field_element prime_in_limbs;
    p521_field_negate(&prime_in_limbs, &P521_FIELD_ONE);
    p521_field_add(&prime_in_limbs, &prime_in_limbs, &P521_FIELD_ONE);
    p521_invert_secret(&inverse, &prime_in_limbs);
    CHECK(context, p521_field_is_zero(&inverse));
}

/* Limbs at the edge of the tight bound give the inverse of their value. */
static void test_neutral_the_inversion_of_the_signer_reads_the_value_and_not_the_limbs(test_context *context) {
    p521_field_element largest_limbs;
    for (size_t i = 0; i < P521_TOP_LIMB; i++) {
        largest_limbs.limbs[i] = P521_TIGHT_LIMB_BOUND - 1u;
    }
    largest_limbs.limbs[P521_TOP_LIMB] = P521_TIGHT_TOP_LIMB_BOUND - 1u;
    unsigned char bytes[P521_FIELD_BYTES];
    p521_field_to_bytes(bytes, &largest_limbs);
    p521_field_element canonical;
    CHECK(context, p521_field_from_bytes(&canonical, bytes));
    p521_field_element from_largest;
    p521_field_element from_canonical;
    p521_invert_secret(&from_largest, &largest_limbs);
    p521_invert_secret(&from_canonical, &canonical);
    CHECK(context, p521_field_equals(&from_largest, &from_canonical));
}

static void test_inverse_inverting_twice_by_the_signer_gives_the_element_back(test_context *context) {
    test_generator generator = {TEST_SEED + 90u};
    for (unsigned round = 0; round < TEST_EXPENSIVE_ROUNDS; round++) {
        p521_field_element element;
        test_random_element(&generator, &element);
        p521_field_element inverse;
        p521_field_element back;
        p521_invert_secret(&inverse, &element);
        p521_invert_secret(&back, &inverse);
        CHECK(context, p521_field_equals(&back, &element));
    }
}

/* The powers of two, 2^520 the last, and their opposites, whose division steps run long. Then the
 * steps against the bound of Bernstein and Yang, Theorem 11.2: floor((49 d + 57) / 17) for d = 521. */
static void test_derived_an_element_times_the_inverse_of_the_signer_is_one(test_context *context) {
    p521_field_element power_of_two;
    p521_field_copy(&power_of_two, &P521_FIELD_ONE);
    for (unsigned exponent = 0; exponent < 521u; exponent++) {
        p521_field_element opposite;
        p521_field_negate(&opposite, &power_of_two);
        const p521_field_element *elements[] = {&power_of_two, &opposite};
        for (size_t i = 0; i < 2u; i++) {
            p521_field_element inverse;
            p521_field_element product;
            p521_invert_secret(&inverse, elements[i]);
            p521_field_mul(&product, &inverse, elements[i]);
            CHECK(context, p521_field_equals(&product, &P521_FIELD_ONE));
        }
        p521_field_double(&power_of_two, &power_of_two);
    }
#if defined(P521_INVERSION_ROUNDS)
    const long field_bits = 521;
    const long steps_of_the_bound = (49 * field_bits + 57) / 17;
    CHECK_INTEGER(context, steps_of_the_bound, 1505);
    CHECK(context, (long)P521_INVERSION_ROUNDS * P521_ROUND_STEPS >= steps_of_the_bound);
#endif
}

static void test_inverse_inversion_and_square_root_undo_their_operation(test_context *context) {
    test_generator generator = {TEST_SEED + 2u};
    for (unsigned round = 0; round < TEST_EXPENSIVE_ROUNDS; round++) {
        p521_field_element element;
        test_random_element(&generator, &element);
        p521_field_element inverse;
        p521_field_element product;
        p521_field_invert(&inverse, &element);
        p521_field_mul(&product, &inverse, &element);
        CHECK(context, p521_field_equals(&product, &P521_FIELD_ONE));
        p521_field_element square;
        p521_field_element root = P521_FIELD_ZERO;
        p521_field_square(&square, &element);
        CHECK(context, p521_field_sqrt(&root, &square));
        p521_field_element negated_root;
        p521_field_negate(&negated_root, &root);
        CHECK(context, p521_field_equals(&root, &element) || p521_field_equals(&negated_root, &element));
        unsigned char bytes[P521_FIELD_BYTES];
        p521_field_element decoded;
        p521_field_to_bytes(bytes, &element);
        CHECK(context, p521_field_from_bytes(&decoded, bytes));
        CHECK(context, p521_field_equals(&decoded, &element));
    }
}

/* -1 is not a square, since p = 3 modulo 4. */
static void test_breaking_minus_one_has_no_square_root(test_context *context) {
    p521_field_element minus_one;
    p521_field_negate(&minus_one, &P521_FIELD_ONE);
    p521_field_element root = P521_FIELD_ZERO;
    CHECK(context, !p521_field_sqrt(&root, &minus_one));
    CHECK(context, p521_field_is_zero(&root));
}

static void test_breaking_field_bytes_at_or_above_p_are_refused(test_context *context) {
    unsigned char bytes[P521_FIELD_BYTES];
    p521_field_element element;
    memset(bytes, 0xff, sizeof(bytes));
    bytes[0] = P521_PRIME_FIRST_BYTE;
    CHECK(context, !p521_field_from_bytes(&element, bytes));
    bytes[0] = 0x02u;
    CHECK(context, !p521_field_from_bytes(&element, bytes));
    memset(bytes, 0, sizeof(bytes));
    bytes[0] = 0x80u;
    CHECK(context, !p521_field_from_bytes(&element, bytes));
    /* p - 1 is the largest number accepted. */
    memset(bytes, 0xff, sizeof(bytes));
    bytes[0] = P521_PRIME_FIRST_BYTE;
    bytes[P521_FIELD_BYTES - 1u] = 0xfeu;
    CHECK(context, p521_field_from_bytes(&element, bytes));
}

/* Every limb at the top of its bound. */
static void test_edge_element(p521_field_element *edge) {
    for (size_t i = 0; i < P521_TOP_LIMB; i++) {
        edge->limbs[i] = P521_TIGHT_LIMB_BOUND - 1u;
    }
    edge->limbs[P521_TOP_LIMB] = P521_TIGHT_TOP_LIMB_BOUND - 1u;
}

static int test_is_tight(const p521_field_element *element) {
    int is_tight = element->limbs[P521_TOP_LIMB] < P521_TIGHT_TOP_LIMB_BOUND;
    for (size_t i = 0; i < P521_TOP_LIMB; i++) {
        is_tight = is_tight && element->limbs[i] < P521_TIGHT_LIMB_BOUND;
    }
    return is_tight;
}

static void test_neutral_limbs_at_the_edge_of_their_bound_stay_tight(test_context *context) {
    p521_field_element edge;
    test_edge_element(&edge);
    CHECK(context, test_is_tight(&edge));
    p521_field_element results[7];
    p521_field_mul(&results[0], &edge, &edge);
    p521_field_square(&results[1], &edge);
    p521_field_add(&results[2], &edge, &edge);
    p521_field_sub(&results[3], &P521_FIELD_ZERO, &edge);
    p521_field_mul_small(&results[4], &edge, 16u);
    p521_field_negate_if(&results[5], &edge, p521_mask_from_bit(1u));
    p521_field_negate_if(&results[6], &edge, p521_mask_from_bit(0));
    for (size_t i = 0; i < 7u; i++) {
        CHECK(context, test_is_tight(&results[i]));
    }
    CHECK(context, p521_field_equals(&results[0], &results[1]));
    CHECK(context, p521_field_equals(&results[5], &results[3]));
    CHECK(context, p521_field_equals(&results[6], &edge));
    p521_field_element zero_plus_edge;
    p521_field_add(&zero_plus_edge, &P521_FIELD_ZERO, &edge);
    CHECK(context, p521_field_equals(&zero_plus_edge, &edge));
}

/* A number can be written as limbs in several ways; p itself, 2p and 4p are zero. */
static void test_neutral_multiples_of_p_are_zero_and_even(test_context *context) {
    for (uint64_t factor = 1u; factor <= 2u; factor++) {
        p521_field_element multiple;
        for (size_t i = 0; i < P521_TOP_LIMB; i++) {
            multiple.limbs[i] = factor * P521_LIMB_MASK;
        }
        multiple.limbs[P521_TOP_LIMB] = factor * P521_TOP_LIMB_MASK;
        CHECK(context, test_is_tight(&multiple));
        CHECK(context, p521_field_is_zero(&multiple));
        CHECK(context, !p521_field_is_odd(&multiple));
        unsigned char bytes[P521_FIELD_BYTES];
        p521_field_to_bytes(bytes, &multiple);
        CHECK_INTEGER(context, test_nonzero_length(bytes, sizeof(bytes)), 0);
    }
}

/* ---- Scalars. */

static int test_scalar_equals(const p521_scalar *left, const p521_scalar *right) {
    return memcmp(left->limbs, right->limbs, sizeof(left->limbs)) == 0;
}

/* The bytes of p with any one of them lower: a number below p. */
static void test_neutral_a_number_written_as_p_but_for_one_byte_is_below_p(test_context *context) {
    for (size_t position = 0; position < P521_FIELD_BYTES; position++) {
        unsigned char bytes[P521_FIELD_BYTES];
        unsigned char written[P521_FIELD_BYTES];
        p521_field_element element;
        memset(bytes, 0xff, sizeof(bytes));
        bytes[0] = 0x01u;
        bytes[position] = (unsigned char)(bytes[position] - 1u);
        CHECK(context, p521_field_from_bytes(&element, bytes));
        p521_field_to_bytes(written, &element);
        CHECK_BYTES(context, written, bytes, sizeof(bytes));
    }
}

/* Limb 0 is full, and the top limb has one bit too many: what comes back to limb 0 passes 2^58, and only a second carry
 * takes it away. The number is 2 * 2^58 modulo p. */
static void test_neutral_the_excess_of_the_top_limb_onto_a_full_limb_is_carried(test_context *context) {
    p521_field_element element = P521_FIELD_ZERO;
    element.limbs[0] = P521_LIMB_MASK;
    element.limbs[1] = 1u;
    element.limbs[P521_TOP_LIMB] = P521_TOP_LIMB_MASK + 1u;
    p521_field_element expected = P521_FIELD_ZERO;
    expected.limbs[1] = 2u;
    unsigned char bytes[P521_FIELD_BYTES];
    unsigned char expected_bytes[P521_FIELD_BYTES];
    p521_field_to_bytes(bytes, &element);
    p521_field_to_bytes(expected_bytes, &expected);
    CHECK_BYTES(context, bytes, expected_bytes, sizeof(bytes));
}

/* A processor that failed during k G gives a point off the curve, or infinity: neither is given. */
static void test_breaking_a_product_that_is_off_the_curve_is_not_given(test_context *context) {
    p521_secret_multiplication work;
    p521_affine_point product;
    memset(&work, 0, sizeof(work));
    p521_field_copy(&work.sum.x_numerator, &P521_GENERATOR_X);
    p521_field_copy(&work.sum.y_numerator, &P521_GENERATOR_Y);
    p521_field_copy(&work.sum.z_denominator, &P521_FIELD_ONE);
    CHECK_INTEGER(context, p521_finish_multiplication(&product, &work), 1);
    work.sum.y_numerator.limbs[2] ^= 1u;
    CHECK_INTEGER(context, p521_finish_multiplication(&product, &work), 0);
    p521_field_copy(&work.sum.z_denominator, &P521_FIELD_ZERO);
    CHECK_INTEGER(context, p521_finish_multiplication(&product, &work), 0);
}

/* A sum that the fast additions spoiled may hold only zeroes: it equals no point. */
static void test_breaking_a_spoiled_sum_equals_no_point(test_context *context) {
    p521_jacobian_point spoiled = {P521_FIELD_ZERO, P521_FIELD_ZERO, P521_FIELD_ZERO};
    p521_affine_point generator;
    p521_affine_generator(&generator);
    CHECK_INTEGER(context, p521_jacobian_equals_affine(&spoiled, &generator), 0);
}

static void test_check_last_digit(test_context *context, const p521_scalar *scalar) {
    p521_secret_multiplication work;
    (void)p521_choose_odd_scalar(&work, scalar);
    p521_start_recoding(&work);
    for (size_t window_index = 0; window_index < P521_LAST_SIGNING_WINDOW; window_index++) {
        (void)p521_next_digit(work.remaining);
    }
    CHECK_INTEGER(context, p521_last_digit(work.remaining), 1);
}

/* Whatever the number, 1 and n - 2 included, the largest odd one that is signed as it is. */
static void test_derived_the_last_digit_of_the_signer_is_always_one(test_context *context) {
    p521_scalar scalar;
    test_check_last_digit(context, &P521_SCALAR_ONE);
    p521_scalar_add(&scalar, &P521_SCALAR_ONE, &P521_SCALAR_ONE);
    p521_scalar_negate(&scalar, &scalar);
    test_check_last_digit(context, &scalar);
    test_generator generator = {TEST_SEED + 107u};
    for (unsigned round = 0; round < 2000u; round++) {
        unsigned char bytes[P521_SCALAR_BYTES];
        test_random_scalar(&generator, &scalar, bytes);
        test_check_last_digit(context, &scalar);
    }
}

static void test_breaking_scalar_bytes_at_or_above_n_are_refused(test_context *context) {
    p521_scalar scalar = P521_SCALAR_ONE;
    CHECK(context, !p521_scalar_from_bytes(&scalar, PUBLISHED_ORDER_BYTES));
    CHECK(context, p521_scalar_is_zero(&scalar));
    unsigned char bytes[P521_SCALAR_BYTES];
    memcpy(bytes, PUBLISHED_ORDER_BYTES, sizeof(bytes));
    bytes[P521_SCALAR_BYTES - 1u] = (unsigned char)(bytes[P521_SCALAR_BYTES - 1u] - 1u);
    CHECK(context, p521_scalar_from_bytes(&scalar, bytes));
    bytes[0] = 0x03u;
    CHECK(context, !p521_scalar_from_bytes(&scalar, bytes));
    memset(bytes, 0, sizeof(bytes));
    bytes[0] = 0x80u;
    CHECK(context, !p521_scalar_from_bytes(&scalar, bytes));
}

/* n reduces to 0, and 2n + 5 to 5. */
static void test_passing_scalar_reduction_maps_multiples_of_n_to_their_rest(test_context *context) {
    p521_scalar reduced;
    p521_scalar_from_bytes_reduced(&reduced, PUBLISHED_ORDER_BYTES, P521_SCALAR_BYTES);
    CHECK(context, p521_scalar_is_zero(&reduced));
    unsigned char twice_order_plus_five[P521_SCALAR_BYTES + 1u];
    unsigned carry = 5u;
    for (size_t i = P521_SCALAR_BYTES; i-- > 0;) {
        unsigned value = 2u * PUBLISHED_ORDER_BYTES[i] + carry;
        twice_order_plus_five[i + 1u] = (unsigned char)(value & 0xffu);
        carry = value >> 8;
    }
    twice_order_plus_five[0] = (unsigned char)carry;
    p521_scalar_from_bytes_reduced(&reduced, twice_order_plus_five, sizeof(twice_order_plus_five));
    unsigned char five[P521_SCALAR_BYTES];
    unsigned char reduced_bytes[P521_SCALAR_BYTES];
    test_small_number(five, 5u);
    p521_scalar_to_bytes(reduced_bytes, &reduced);
    CHECK_BYTES(context, reduced_bytes, five, P521_SCALAR_BYTES);
}

/* 2^521 - 1 - n: what is left of the largest draw. */
#define TEST_LARGEST_DRAW_REST                                                                                         \
    "000000000000000000000000000000000000000000000000000000000000000000"                                               \
    "05ae79787c40d069948033feb708f65a2fc44a36477663b851449048e16ec79bf6"

/* The low 521 bits of a draw are read as a number, and n is taken away once if it fits. */
static void test_passing_a_draw_keeps_its_low_521_bits(test_context *context) {
    p521_scalar scalar;
    unsigned char scalar_bytes[P521_SCALAR_BYTES];
    unsigned char draw[P521_SCALAR_DRAW_BYTES];
    memset(draw, 0xff, sizeof(draw));
    p521_scalar_from_draw(&scalar, draw);
    p521_scalar_to_bytes(scalar_bytes, &scalar);
    unsigned char expected[P521_SCALAR_BYTES];
    size_t expected_length = 0;
    CHECK(context, hex_decode_string(expected, sizeof(expected), &expected_length, TEST_LARGEST_DRAW_REST));
    CHECK_INTEGER(context, expected_length, sizeof(expected));
    CHECK_BYTES(context, scalar_bytes, expected, sizeof(scalar_bytes));
    /* n itself gives zero, with any bits above. */
    memcpy(draw, PUBLISHED_ORDER_BYTES, sizeof(draw));
    draw[0] |= 0xfeu;
    p521_scalar_from_draw(&scalar, draw);
    CHECK(context, p521_scalar_is_zero(&scalar));
}

static void test_neutral_the_seven_high_bits_of_a_draw_change_nothing(test_context *context) {
    test_generator generator = {TEST_SEED + 31u};
    for (unsigned round = 0; round < TEST_IDENTITY_ROUNDS; round++) {
        unsigned char draw[P521_SCALAR_DRAW_BYTES];
        test_fill(&generator, draw, sizeof(draw));
        unsigned char other_draw[P521_SCALAR_DRAW_BYTES];
        memcpy(other_draw, draw, sizeof(draw));
        other_draw[0] = (unsigned char)(other_draw[0] ^ (2u << (round % 7u)));
        p521_scalar scalar;
        p521_scalar other_scalar;
        p521_scalar_from_draw(&scalar, draw);
        p521_scalar_from_draw(&other_scalar, other_draw);
        CHECK(context, test_scalar_equals(&scalar, &other_scalar));
    }
}

/* The longest number, 130 bytes of 0xff, is 2^1040 - 1: the same as 2^520 * 2^520 - 1. */
static void test_derived_the_longest_reduction_equals_a_product(test_context *context) {
    unsigned char longest[P521_WIDE_INPUT_MAX_BYTES];
    memset(longest, 0xff, sizeof(longest));
    p521_scalar reduced;
    p521_scalar_from_bytes_reduced(&reduced, longest, sizeof(longest));
    unsigned char high_bit[P521_SCALAR_BYTES] = {0x01u};
    p521_scalar power;
    CHECK(context, p521_scalar_from_bytes(&power, high_bit));
    p521_scalar product;
    p521_scalar_mul(&product, &power, &power);
    p521_scalar_add(&reduced, &reduced, &P521_SCALAR_ONE);
    CHECK(context, test_scalar_equals(&product, &reduced));
}

static void test_inverse_scalar_negation_and_addition_cancel(test_context *context) {
    test_generator generator = {TEST_SEED + 3u};
    for (unsigned round = 0; round < TEST_IDENTITY_ROUNDS; round++) {
        p521_scalar scalar;
        unsigned char bytes[P521_SCALAR_BYTES];
        test_random_scalar(&generator, &scalar, bytes);
        p521_scalar negated;
        p521_scalar sum;
        p521_scalar_negate(&negated, &scalar);
        p521_scalar_add(&sum, &scalar, &negated);
        CHECK(context, p521_scalar_is_zero(&sum));
        p521_scalar product_with_one;
        p521_scalar_mul(&product_with_one, &scalar, &P521_SCALAR_ONE);
        CHECK(context, test_scalar_equals(&product_with_one, &scalar));
    }
    p521_scalar negated_zero;
    p521_scalar_negate(&negated_zero, &P521_SCALAR_ZERO);
    CHECK(context, p521_scalar_is_zero(&negated_zero));
}

/* The library reuses its inputs as results in many places. */
static void test_neutral_a_result_may_replace_an_input(test_context *context) {
    test_generator generator = {TEST_SEED + 30u};
    p521_field_element left;
    p521_field_element right;
    test_random_element(&generator, &left);
    test_random_element(&generator, &right);
    p521_field_element expected;
    p521_field_element replaced;
    p521_field_mul(&expected, &left, &right);
    p521_field_copy(&replaced, &left);
    p521_field_mul(&replaced, &replaced, &right);
    CHECK(context, p521_field_equals(&replaced, &expected));
    p521_field_sub(&expected, &left, &right);
    p521_field_copy(&replaced, &right);
    p521_field_sub(&replaced, &left, &replaced);
    CHECK(context, p521_field_equals(&replaced, &expected));

    p521_scalar scalar;
    unsigned char bytes[P521_SCALAR_BYTES];
    test_random_scalar(&generator, &scalar, bytes);
    p521_scalar expected_scalar;
    p521_scalar replaced_scalar;
    p521_scalar_mul(&expected_scalar, &scalar, &scalar);
    p521_scalar_copy(&replaced_scalar, &scalar);
    p521_scalar_mul(&replaced_scalar, &replaced_scalar, &replaced_scalar);
    CHECK(context, test_scalar_equals(&replaced_scalar, &expected_scalar));
    p521_scalar_negate(&expected_scalar, &scalar);
    p521_scalar_copy(&replaced_scalar, &scalar);
    p521_scalar_negate(&replaced_scalar, &replaced_scalar);
    CHECK(context, test_scalar_equals(&replaced_scalar, &expected_scalar));
}

/* ---- Points and tables. */

static void test_passing_generator_and_its_multiples_are_on_the_curve(test_context *context) {
    p521_affine_point generator;
    p521_affine_generator(&generator);
    CHECK(context, p521_affine_is_on_curve(&generator));
    for (size_t i = 0; i < P521_FULL_CHUNK_ENTRIES; i++) {
        CHECK(context, p521_affine_is_on_curve(&p521_lowest_chunk_table[i]));
        CHECK(context, p521_affine_is_on_curve(&p521_middle_chunk_table[i]));
    }
    for (size_t i = 0; i < P521_TOP_CHUNK_ENTRIES; i++) {
        CHECK(context, p521_affine_is_on_curve(&p521_top_chunk_table[i]));
    }
    for (size_t window = 0; window < P521_SIGNING_WINDOW_COUNT; window++) {
        for (size_t i = 0; i < P521_SIGNING_ENTRIES; i++) {
            CHECK(context, p521_affine_is_on_curve(&p521_signing_table[window][i]));
        }
    }
}

/* Entry i of the lowest table is (2i + 1) G: computed again by adding 2G. */
static void test_derived_tables_hold_the_odd_multiples_they_claim(test_context *context) {
    p521_affine_point generator;
    p521_affine_generator(&generator);
    p521_jacobian_point running;
    p521_affine_to_jacobian(&running, &generator);
    p521_jacobian_point twice;
    p521_jacobian_double(&twice, &running);
    for (size_t i = 0; i < P521_FULL_CHUNK_ENTRIES; i++) {
        p521_affine_point expected;
        CHECK(context, p521_jacobian_to_affine(&expected, &running));
        CHECK(context, p521_field_equals(&expected.x_coordinate, &p521_lowest_chunk_table[i].x_coordinate));
        CHECK(context, p521_field_equals(&expected.y_coordinate, &p521_lowest_chunk_table[i].y_coordinate));
        int is_in_signing_window =
            p521_field_equals(&expected.x_coordinate, &p521_signing_table[0][i % P521_SIGNING_ENTRIES].x_coordinate);
        CHECK(context, is_in_signing_window == (i < P521_SIGNING_ENTRIES));
        p521_jacobian_add_checked(&running, &running, &twice);
    }
}

static void test_breaking_fast_addition_of_a_point_to_itself_leaves_z_zero(test_context *context) {
    p521_affine_point generator;
    p521_affine_generator(&generator);
    p521_jacobian_point point;
    p521_affine_to_jacobian(&point, &generator);
    p521_jacobian_point fast_sum;
    p521_jacobian_add_affine_unchecked(&fast_sum, &point, &generator);
    CHECK(context, p521_jacobian_is_infinity(&fast_sum));
    p521_jacobian_add_unchecked(&fast_sum, &point, &point);
    CHECK(context, p521_jacobian_is_infinity(&fast_sum));
    /* What follows keeps Z = 0. */
    p521_jacobian_add_affine_unchecked(&fast_sum, &fast_sum, &generator);
    CHECK(context, p521_jacobian_is_infinity(&fast_sum));
    p521_jacobian_double(&fast_sum, &fast_sum);
    CHECK(context, p521_jacobian_is_infinity(&fast_sum));

    p521_jacobian_point checked_sum;
    p521_jacobian_point doubled;
    p521_jacobian_add_affine_checked(&checked_sum, &point, &generator);
    p521_jacobian_double(&doubled, &point);
    CHECK(context, p521_jacobian_equals(&checked_sum, &doubled));
    p521_affine_point negated;
    p521_affine_negate(&negated, &generator);
    p521_jacobian_add_affine_checked(&checked_sum, &point, &negated);
    CHECK(context, p521_jacobian_is_infinity(&checked_sum));
}

static void test_neutral_adding_infinity_changes_nothing(test_context *context) {
    p521_affine_point generator;
    p521_affine_generator(&generator);
    p521_jacobian_point point;
    p521_affine_to_jacobian(&point, &generator);
    p521_jacobian_point infinity;
    p521_jacobian_infinity(&infinity);
    p521_jacobian_point sum;
    p521_jacobian_add_checked(&sum, &point, &infinity);
    CHECK(context, p521_jacobian_equals(&sum, &point));
    p521_jacobian_add_checked(&sum, &infinity, &point);
    CHECK(context, p521_jacobian_equals(&sum, &point));
    p521_jacobian_double(&sum, &infinity);
    CHECK(context, p521_jacobian_is_infinity(&sum));
    CHECK(context, !p521_jacobian_equals(&infinity, &infinity));
}

/* With P = G and s = e, s G - e P is infinity: the fast additions fail, the checked ones answer. */
static void test_derived_degenerate_inputs_fall_back_to_the_checked_path(test_context *context) {
    p521_affine_point generator;
    p521_affine_generator(&generator);
    unsigned char challenge_bytes[P521_CHALLENGE_BYTES];
    test_generator random = {TEST_SEED + 4u};
    test_fill(&random, challenge_bytes, sizeof(challenge_bytes));
    p521_public_number generator_scalar;
    p521_public_number point_scalar;
    p521_public_number_from_bytes(&generator_scalar, challenge_bytes, sizeof(challenge_bytes));
    p521_public_number_from_bytes(&point_scalar, challenge_bytes, sizeof(challenge_bytes));
    p521_jacobian_point combination;
    p521_generator_minus_point(&combination, &generator_scalar, &point_scalar, &generator);
    CHECK(context, p521_jacobian_is_infinity(&combination));
    /* One more than e: the answer is G, whatever happens on the way. */
    generator_scalar.words[0] = (generator_scalar.words[0] & ~UINT64_C(1)) | 1u;
    point_scalar.words[0] = generator_scalar.words[0] - 1u;
    p521_generator_minus_point(&combination, &generator_scalar, &point_scalar, &generator);
    CHECK(context, p521_jacobian_equals_affine(&combination, &generator));
}

/* k G by the signer equals s G - 0 P by the verifier, for the smallest and largest k too. */
static void test_inverse_secret_multiplication_equals_the_public_one(test_context *context) {
    test_generator generator = {TEST_SEED + 5u};
    for (unsigned round = 0; round < 68u; round++) {
        p521_scalar scalar;
        unsigned char bytes[P521_SCALAR_BYTES];
        test_random_scalar(&generator, &scalar, bytes);
        if (round < 2u) {
            test_small_number(bytes, round + 1u);
            CHECK(context, p521_scalar_from_bytes(&scalar, bytes));
        } else if (round < 4u) {
            test_small_number(bytes, round - 1u);
            CHECK(context, p521_scalar_from_bytes(&scalar, bytes));
            p521_scalar_negate(&scalar, &scalar);
        }
        p521_affine_point secret_product;
        CHECK(context, p521_multiply_generator_secret(&secret_product, &scalar));
        p521_jacobian_point public_product;
        p521_multiply_generator_public(&public_product, &scalar);
        CHECK(context, p521_jacobian_equals_affine(&public_product, &secret_product));
    }
}

/* 2^521 - n, and 2n - 2^521, which is even and is signed with n minus it: the sum of every digit but
 * the last is then the very point that the last digit adds, so the last addition is a doubling. */
static void test_derived_the_secrets_whose_last_addition_is_a_doubling_give_their_points(test_context *context) {
    p521_scalar odd_secret;
    for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
        odd_secret.limbs[i] = i < P521_COMPLEMENT_LIMB_COUNT ? P521_ORDER_COMPLEMENT_LIMBS[i] : 0u;
    }
    p521_scalar even_secret;
    p521_scalar_negate(&even_secret, &odd_secret);
    const p521_scalar *secrets[] = {&odd_secret, &even_secret};
    for (size_t i = 0; i < sizeof(secrets) / sizeof(secrets[0]); i++) {
        p521_affine_point secret_product;
        CHECK(context, p521_multiply_generator_secret(&secret_product, secrets[i]));
        p521_jacobian_point public_product;
        p521_multiply_generator_public(&public_product, secrets[i]);
        CHECK(context, p521_jacobian_equals_affine(&public_product, &secret_product));
    }
}

/* The digits of a number give it back, and each one is zero or odd. */
static void test_inverse_wnaf_digits_sum_back_to_the_number(test_context *context) {
    test_generator generator = {TEST_SEED + 6u};
    for (unsigned window = P521_SMALLEST_WINDOW; window <= P521_LARGEST_WINDOW; window++) {
        unsigned char bytes[8];
        test_fill(&generator, bytes, sizeof(bytes));
        bytes[0] &= 0x3fu;
        p521_public_number number;
        p521_public_number_from_bytes(&number, bytes, sizeof(bytes));
        int16_t digits[63];
        size_t digit_count = p521_wnaf_digits(digits, &number, 62u, window);
        long long sum = 0;
        for (size_t i = digit_count; i-- > 0;) {
            sum = 2 * sum + digits[i];
            CHECK(context, digits[i] == 0 || digits[i] % 2 != 0);
        }
        CHECK_INTEGER(context, sum, (long long)number.words[0]);
    }
}

#endif
