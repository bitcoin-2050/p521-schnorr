/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Arithmetic modulo p = 2^521 - 1, the field of secp521r1 (SEC 2 v2.0, section 2.6.1).
 *
 * An element is nine limbs of 58 bits (limbs.h), and stands for its value modulo p. Since
 * 2^521 = 1 and 2^522 = 2 modulo p, a product of limbs i and j with i + j >= 9 folds back onto
 * column i + j - 9 with a factor 2, taken from a doubled copy of the right operand: the
 * reduction costs no multiplication. The six spare bits of a word let sums wait for one carry.
 *
 * The "tight" rule: limbs 0 to 7 are below 2^59 and limb 8 below 2^58. Every function takes tight
 * elements and gives a tight one. Only the canonical form (encoding, comparison, parity) is fully
 * reduced.
 *
 * Every function reads its inputs whole, works on local words and writes its result last: a result
 * may be one of the inputs. Every function runs the same instructions on the same memory whatever
 * the values are, except those whose name or comment says "public".
 */
#ifndef P521_FIELD_H
#define P521_FIELD_H

#include <stddef.h>
#include <stdint.h>

#include "constant_time.h"
#include "int128.h"
#include "limbs.h"
#include "wipe.h"

#if defined(__GNUC__) || defined(__clang__)
#define P521_ALWAYS_INLINE inline __attribute__((always_inline))
#else
#define P521_ALWAYS_INLINE inline
#endif

/* The product and the square, in the formulas of the points. The 31 registers of 64-bit ARM hold both:
 * inlined, their limbs stay there. The 16 of x86-64 do not: inlined, a product pushes out of them the limbs
 * of the formula, and a call takes less time. */
#if defined(__x86_64__) || defined(_M_X64)
#define P521_INLINE_IN_FORMULAS P521_NEVER_INLINE
#else
#define P521_INLINE_IN_FORMULAS P521_ALWAYS_INLINE
#endif

#define P521_FIELD_BYTES P521_NUMBER_BYTES

/* An element of the field. */
typedef struct p521_field_element {
    uint64_t limbs[P521_LIMB_COUNT];
} p521_field_element;

/* The bounds of a tight element. */
#define P521_TIGHT_LIMB_BOUND (((uint64_t)1) << 59)
#define P521_TIGHT_TOP_LIMB_BOUND (((uint64_t)1) << 58)

/* The limbs of 4p, added before a subtraction so that no limb goes below zero: 2^60 - 4, and
 * 2^59 - 4 for the top one, are above the bounds of a tight element. */
#define P521_FOUR_P_LIMB (4u * P521_LIMB_MASK)
#define P521_FOUR_P_TOP_LIMB (4u * P521_TOP_LIMB_MASK)

/* The square root is a power of 2^519 = (p + 1) / 4, since p = 3 modulo 4: 519 squarings. */
#define P521_SQUARE_ROOT_SQUARINGS 519u
/* p is one byte 0x01 followed by 65 bytes 0xff. */
#define P521_PRIME_FIRST_BYTE 0x01u
#define P521_PRIME_OTHER_BYTE 0xffu

static const p521_field_element P521_FIELD_ZERO = {{0, 0, 0, 0, 0, 0, 0, 0, 0}};
static const p521_field_element P521_FIELD_ONE = {{1, 0, 0, 0, 0, 0, 0, 0, 0}};

static P521_ALWAYS_INLINE void p521_field_copy(p521_field_element *copy, const p521_field_element *element) {
    p521_copy_words(copy->limbs, element->limbs, P521_LIMB_COUNT);
}

/* The element of a small number. */
static inline void p521_field_from_small(p521_field_element *element, uint32_t value) {
    p521_zero_words(element->limbs, P521_LIMB_COUNT);
    element->limbs[0] = value;
}

/*
 * Stores nine sums below 2^63 as a tight element. Each limb keeps its low 58 bits (57 for the top
 * one) and takes what the limb below had too much, less than 2^5; what the top one had too much,
 * less than 2^6, goes to limb 0, since 2^521 = 1. No carry waits for another.
 */
static P521_ALWAYS_INLINE void p521_field_store_sums(p521_field_element *element,
                                                     const uint64_t sums[P521_LIMB_COUNT]) {
    element->limbs[0] = (sums[0] & P521_LIMB_MASK) + (sums[P521_TOP_LIMB] >> P521_TOP_LIMB_BITS);
    for (size_t i = 1; i < P521_TOP_LIMB; i++) {
        element->limbs[i] = (sums[i] & P521_LIMB_MASK) + (sums[i - 1u] >> P521_LIMB_BITS);
    }
    element->limbs[P521_TOP_LIMB] =
        (sums[P521_TOP_LIMB] & P521_TOP_LIMB_MASK) + (sums[P521_TOP_LIMB - 1u] >> P521_LIMB_BITS);
}

/* left + right. Two tight limbs sum below 2^60. */
static P521_ALWAYS_INLINE void p521_field_add(p521_field_element *sum, const p521_field_element *left,
                                              const p521_field_element *right) {
    uint64_t sums[P521_LIMB_COUNT];
    for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
        sums[i] = left->limbs[i] + right->limbs[i];
    }
    p521_field_store_sums(sum, sums);
}

/* left - right, as left + 4p - right: no limb goes below zero, and none reaches 2^61. */
static P521_ALWAYS_INLINE void p521_field_sub(p521_field_element *difference, const p521_field_element *left,
                                              const p521_field_element *right) {
    uint64_t sums[P521_LIMB_COUNT];
    for (size_t i = 0; i < P521_TOP_LIMB; i++) {
        sums[i] = left->limbs[i] + P521_FOUR_P_LIMB - right->limbs[i];
    }
    sums[P521_TOP_LIMB] = left->limbs[P521_TOP_LIMB] + P521_FOUR_P_TOP_LIMB - right->limbs[P521_TOP_LIMB];
    p521_field_store_sums(difference, sums);
}

static P521_ALWAYS_INLINE void p521_field_negate(p521_field_element *negated, const p521_field_element *element) {
    p521_field_sub(negated, &P521_FIELD_ZERO, element);
}

static P521_ALWAYS_INLINE void p521_field_double(p521_field_element *doubled, const p521_field_element *element) {
    p521_field_add(doubled, element, element);
}

/* factor * element, for a public factor of at most 16: a limb below 2^59 stays below 2^63. */
static P521_ALWAYS_INLINE void p521_field_mul_small(p521_field_element *product, const p521_field_element *element,
                                                    uint64_t factor) {
    uint64_t sums[P521_LIMB_COUNT];
    for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
        sums[i] = element->limbs[i] * factor;
    }
    p521_field_store_sums(product, sums);
}

/* The low bits of the carry, which leaves them: the limb of a column once the column has been added. */
static P521_ALWAYS_INLINE uint64_t p521_take_limb(p521_uint128 *carry, unsigned limb_bits, uint64_t limb_mask) {
    uint64_t limb = p521_uint128_low_word(carry) & limb_mask;
    p521_uint128_shift_right(carry, limb_bits);
    return limb;
}

/*
 * left * right: column k takes the products of limbs i and j with i + j = k, and those with i + j = k + 9
 * twice, from a doubled copy of the right operand. Written line by line, 81 products; each column goes
 * into the carry as soon as it is summed, and every limb stays in a variable of its own. A limb is below
 * 2^59 and a doubled one below 2^60, so a column of nine products is below 2^123. What column 8 has above
 * bit 57, less than 2^67, goes back to limbs 0 and 1; limb 1 ends below 2^58 + 2^10.
 */
static P521_INLINE_IN_FORMULAS void p521_field_mul(p521_field_element *product, const p521_field_element *left_element,
                                                   const p521_field_element *right_element) {
    const uint64_t left_0 = left_element->limbs[0], left_1 = left_element->limbs[1], left_2 = left_element->limbs[2],
                   left_3 = left_element->limbs[3], left_4 = left_element->limbs[4], left_5 = left_element->limbs[5],
                   left_6 = left_element->limbs[6], left_7 = left_element->limbs[7], left_8 = left_element->limbs[8];
    const uint64_t right_0 = right_element->limbs[0], right_1 = right_element->limbs[1],
                   right_2 = right_element->limbs[2], right_3 = right_element->limbs[3],
                   right_4 = right_element->limbs[4], right_5 = right_element->limbs[5],
                   right_6 = right_element->limbs[6], right_7 = right_element->limbs[7],
                   right_8 = right_element->limbs[8];
    const uint64_t twice_right_1 = right_1 << 1, twice_right_2 = right_2 << 1, twice_right_3 = right_3 << 1,
                   twice_right_4 = right_4 << 1, twice_right_5 = right_5 << 1, twice_right_6 = right_6 << 1,
                   twice_right_7 = right_7 << 1, twice_right_8 = right_8 << 1;
    p521_uint128 carry;
    p521_uint128 column;
    p521_uint128_set(&carry, 0);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, left_0, right_0);
    p521_uint128_add_product(&column, left_1, twice_right_8);
    p521_uint128_add_product(&column, left_2, twice_right_7);
    p521_uint128_add_product(&column, left_3, twice_right_6);
    p521_uint128_add_product(&column, left_4, twice_right_5);
    p521_uint128_add_product(&column, left_5, twice_right_4);
    p521_uint128_add_product(&column, left_6, twice_right_3);
    p521_uint128_add_product(&column, left_7, twice_right_2);
    p521_uint128_add_product(&column, left_8, twice_right_1);
    p521_uint128_add(&carry, &column);
    uint64_t result_0 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, left_0, right_1);
    p521_uint128_add_product(&column, left_1, right_0);
    p521_uint128_add_product(&column, left_2, twice_right_8);
    p521_uint128_add_product(&column, left_3, twice_right_7);
    p521_uint128_add_product(&column, left_4, twice_right_6);
    p521_uint128_add_product(&column, left_5, twice_right_5);
    p521_uint128_add_product(&column, left_6, twice_right_4);
    p521_uint128_add_product(&column, left_7, twice_right_3);
    p521_uint128_add_product(&column, left_8, twice_right_2);
    p521_uint128_add(&carry, &column);
    uint64_t result_1 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, left_0, right_2);
    p521_uint128_add_product(&column, left_1, right_1);
    p521_uint128_add_product(&column, left_2, right_0);
    p521_uint128_add_product(&column, left_3, twice_right_8);
    p521_uint128_add_product(&column, left_4, twice_right_7);
    p521_uint128_add_product(&column, left_5, twice_right_6);
    p521_uint128_add_product(&column, left_6, twice_right_5);
    p521_uint128_add_product(&column, left_7, twice_right_4);
    p521_uint128_add_product(&column, left_8, twice_right_3);
    p521_uint128_add(&carry, &column);
    uint64_t result_2 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, left_0, right_3);
    p521_uint128_add_product(&column, left_1, right_2);
    p521_uint128_add_product(&column, left_2, right_1);
    p521_uint128_add_product(&column, left_3, right_0);
    p521_uint128_add_product(&column, left_4, twice_right_8);
    p521_uint128_add_product(&column, left_5, twice_right_7);
    p521_uint128_add_product(&column, left_6, twice_right_6);
    p521_uint128_add_product(&column, left_7, twice_right_5);
    p521_uint128_add_product(&column, left_8, twice_right_4);
    p521_uint128_add(&carry, &column);
    uint64_t result_3 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, left_0, right_4);
    p521_uint128_add_product(&column, left_1, right_3);
    p521_uint128_add_product(&column, left_2, right_2);
    p521_uint128_add_product(&column, left_3, right_1);
    p521_uint128_add_product(&column, left_4, right_0);
    p521_uint128_add_product(&column, left_5, twice_right_8);
    p521_uint128_add_product(&column, left_6, twice_right_7);
    p521_uint128_add_product(&column, left_7, twice_right_6);
    p521_uint128_add_product(&column, left_8, twice_right_5);
    p521_uint128_add(&carry, &column);
    uint64_t result_4 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, left_0, right_5);
    p521_uint128_add_product(&column, left_1, right_4);
    p521_uint128_add_product(&column, left_2, right_3);
    p521_uint128_add_product(&column, left_3, right_2);
    p521_uint128_add_product(&column, left_4, right_1);
    p521_uint128_add_product(&column, left_5, right_0);
    p521_uint128_add_product(&column, left_6, twice_right_8);
    p521_uint128_add_product(&column, left_7, twice_right_7);
    p521_uint128_add_product(&column, left_8, twice_right_6);
    p521_uint128_add(&carry, &column);
    uint64_t result_5 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, left_0, right_6);
    p521_uint128_add_product(&column, left_1, right_5);
    p521_uint128_add_product(&column, left_2, right_4);
    p521_uint128_add_product(&column, left_3, right_3);
    p521_uint128_add_product(&column, left_4, right_2);
    p521_uint128_add_product(&column, left_5, right_1);
    p521_uint128_add_product(&column, left_6, right_0);
    p521_uint128_add_product(&column, left_7, twice_right_8);
    p521_uint128_add_product(&column, left_8, twice_right_7);
    p521_uint128_add(&carry, &column);
    uint64_t result_6 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, left_0, right_7);
    p521_uint128_add_product(&column, left_1, right_6);
    p521_uint128_add_product(&column, left_2, right_5);
    p521_uint128_add_product(&column, left_3, right_4);
    p521_uint128_add_product(&column, left_4, right_3);
    p521_uint128_add_product(&column, left_5, right_2);
    p521_uint128_add_product(&column, left_6, right_1);
    p521_uint128_add_product(&column, left_7, right_0);
    p521_uint128_add_product(&column, left_8, twice_right_8);
    p521_uint128_add(&carry, &column);
    uint64_t result_7 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, left_0, right_8);
    p521_uint128_add_product(&column, left_1, right_7);
    p521_uint128_add_product(&column, left_2, right_6);
    p521_uint128_add_product(&column, left_3, right_5);
    p521_uint128_add_product(&column, left_4, right_4);
    p521_uint128_add_product(&column, left_5, right_3);
    p521_uint128_add_product(&column, left_6, right_2);
    p521_uint128_add_product(&column, left_7, right_1);
    p521_uint128_add_product(&column, left_8, right_0);
    p521_uint128_add(&carry, &column);
    uint64_t result_8 = p521_take_limb(&carry, P521_TOP_LIMB_BITS, P521_TOP_LIMB_MASK);
    p521_uint128_add_word(&carry, result_0);
    result_0 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    result_1 += p521_uint128_low_word(&carry);
    product->limbs[0] = result_0;
    product->limbs[1] = result_1;
    product->limbs[2] = result_2;
    product->limbs[3] = result_3;
    product->limbs[4] = result_4;
    product->limbs[5] = result_5;
    product->limbs[6] = result_6;
    product->limbs[7] = result_7;
    product->limbs[8] = result_8;
}

/*
 * element^2. A product of two different limbs comes twice, so it is taken once with a doubled limb, and a
 * folded one twice more: 4 a_i a_j, from a limb as it is and one multiplied by four. 45 products. A column
 * holds at most four products below 2^120 and one below 2^119: it is below 2^123. Each column goes into
 * the carry as soon as it is summed, and every limb stays in a variable of its own, so that the compiler
 * may keep them all in registers. What column 8 has above bit 57, less than 2^67, goes back to limbs 0
 * and 1; limb 1 ends below 2^58 + 2^10. Always inlined, for the runs of squarings: called, each result
 * goes through memory before the next one.
 */
static P521_ALWAYS_INLINE void p521_field_square_inlined(p521_field_element *square,
                                                         const p521_field_element *element) {
    const uint64_t limb_0 = element->limbs[0], limb_1 = element->limbs[1], limb_2 = element->limbs[2];
    const uint64_t limb_3 = element->limbs[3], limb_4 = element->limbs[4], limb_5 = element->limbs[5];
    const uint64_t limb_6 = element->limbs[6], limb_7 = element->limbs[7], limb_8 = element->limbs[8];
    const uint64_t twice_limb_0 = limb_0 << 1, twice_limb_1 = limb_1 << 1, twice_limb_2 = limb_2 << 1;
    const uint64_t twice_limb_3 = limb_3 << 1, twice_limb_5 = limb_5 << 1, twice_limb_6 = limb_6 << 1;
    const uint64_t twice_limb_7 = limb_7 << 1, twice_limb_8 = limb_8 << 1;
    const uint64_t four_limb_1 = limb_1 << 2, four_limb_2 = limb_2 << 2, four_limb_3 = limb_3 << 2;
    const uint64_t four_limb_4 = limb_4 << 2, four_limb_5 = limb_5 << 2, four_limb_6 = limb_6 << 2;
    const uint64_t four_limb_7 = limb_7 << 2;
    p521_uint128 carry;
    p521_uint128 column;
    p521_uint128_set(&carry, 0);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, limb_0, limb_0);
    p521_uint128_add_product(&column, four_limb_1, limb_8);
    p521_uint128_add_product(&column, four_limb_2, limb_7);
    p521_uint128_add_product(&column, four_limb_3, limb_6);
    p521_uint128_add_product(&column, four_limb_4, limb_5);
    p521_uint128_add(&carry, &column);
    uint64_t result_0 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, twice_limb_0, limb_1);
    p521_uint128_add_product(&column, four_limb_2, limb_8);
    p521_uint128_add_product(&column, four_limb_3, limb_7);
    p521_uint128_add_product(&column, four_limb_4, limb_6);
    p521_uint128_add_product(&column, twice_limb_5, limb_5);
    p521_uint128_add(&carry, &column);
    uint64_t result_1 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, twice_limb_0, limb_2);
    p521_uint128_add_product(&column, limb_1, limb_1);
    p521_uint128_add_product(&column, four_limb_3, limb_8);
    p521_uint128_add_product(&column, four_limb_4, limb_7);
    p521_uint128_add_product(&column, four_limb_5, limb_6);
    p521_uint128_add(&carry, &column);
    uint64_t result_2 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, twice_limb_0, limb_3);
    p521_uint128_add_product(&column, twice_limb_1, limb_2);
    p521_uint128_add_product(&column, four_limb_4, limb_8);
    p521_uint128_add_product(&column, four_limb_5, limb_7);
    p521_uint128_add_product(&column, twice_limb_6, limb_6);
    p521_uint128_add(&carry, &column);
    uint64_t result_3 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, twice_limb_0, limb_4);
    p521_uint128_add_product(&column, twice_limb_1, limb_3);
    p521_uint128_add_product(&column, limb_2, limb_2);
    p521_uint128_add_product(&column, four_limb_5, limb_8);
    p521_uint128_add_product(&column, four_limb_6, limb_7);
    p521_uint128_add(&carry, &column);
    uint64_t result_4 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, twice_limb_0, limb_5);
    p521_uint128_add_product(&column, twice_limb_1, limb_4);
    p521_uint128_add_product(&column, twice_limb_2, limb_3);
    p521_uint128_add_product(&column, four_limb_6, limb_8);
    p521_uint128_add_product(&column, twice_limb_7, limb_7);
    p521_uint128_add(&carry, &column);
    uint64_t result_5 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, twice_limb_0, limb_6);
    p521_uint128_add_product(&column, twice_limb_1, limb_5);
    p521_uint128_add_product(&column, twice_limb_2, limb_4);
    p521_uint128_add_product(&column, limb_3, limb_3);
    p521_uint128_add_product(&column, four_limb_7, limb_8);
    p521_uint128_add(&carry, &column);
    uint64_t result_6 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, twice_limb_0, limb_7);
    p521_uint128_add_product(&column, twice_limb_1, limb_6);
    p521_uint128_add_product(&column, twice_limb_2, limb_5);
    p521_uint128_add_product(&column, twice_limb_3, limb_4);
    p521_uint128_add_product(&column, twice_limb_8, limb_8);
    p521_uint128_add(&carry, &column);
    uint64_t result_7 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    p521_uint128_set(&column, 0);
    p521_uint128_add_product(&column, twice_limb_0, limb_8);
    p521_uint128_add_product(&column, twice_limb_1, limb_7);
    p521_uint128_add_product(&column, twice_limb_2, limb_6);
    p521_uint128_add_product(&column, twice_limb_3, limb_5);
    p521_uint128_add_product(&column, limb_4, limb_4);
    p521_uint128_add(&carry, &column);
    uint64_t result_8 = p521_take_limb(&carry, P521_TOP_LIMB_BITS, P521_TOP_LIMB_MASK);
    p521_uint128_add_word(&carry, result_0);
    result_0 = p521_take_limb(&carry, P521_LIMB_BITS, P521_LIMB_MASK);
    result_1 += p521_uint128_low_word(&carry);
    square->limbs[0] = result_0;
    square->limbs[1] = result_1;
    square->limbs[2] = result_2;
    square->limbs[3] = result_3;
    square->limbs[4] = result_4;
    square->limbs[5] = result_5;
    square->limbs[6] = result_6;
    square->limbs[7] = result_7;
    square->limbs[8] = result_8;
}

/* element^2. */
static P521_INLINE_IN_FORMULAS void p521_field_square(p521_field_element *square, const p521_field_element *element) {
    p521_field_square_inlined(square, element);
}

/* element^(2^count): `count` squarings in a row. */
static void p521_field_square_repeatedly(p521_field_element *result, const p521_field_element *element,
                                         unsigned count) {
    p521_field_element running;
    p521_field_copy(&running, element);
    for (unsigned i = 0; i < count; i++) {
        p521_field_square_inlined(&running, &running);
    }
    p521_field_copy(result, &running);
    p521_wipe(&running, sizeof(running));
}

/* The powers the inversion goes through. The exponent of each is a run of ones in binary: three
 * ones is element^7. */
typedef struct p521_inversion_powers {
    p521_field_element two_ones;
    p521_field_element three_ones;
    p521_field_element four_ones;
    p521_field_element seven_ones;
    p521_field_element long_run;
    p521_field_element shifted_run;
} p521_inversion_powers;

/* run = element^(2^(2 length) - 1), from run = element^(2^length - 1). */
static void p521_double_run(p521_inversion_powers *powers, unsigned length) {
    p521_field_square_repeatedly(&powers->shifted_run, &powers->long_run, length);
    p521_field_mul(&powers->long_run, &powers->shifted_run, &powers->long_run);
}

/*
 * The inverse of a nonzero element, element^(p - 2) by Fermat's little theorem; zero gives zero.
 * p - 2 is 519 ones, a zero and a one in binary. The run of ones grows by doubling, 4, 8, up to
 * 512, then 7 more: 524 squarings and 13 products, the same for every element.
 *
 * The powers are wiped: the signer inverts a coordinate that says something about its nonce.
 */
static void p521_field_invert(p521_field_element *inverse, const p521_field_element *element) {
    p521_inversion_powers powers;
    p521_field_square(&powers.two_ones, element);
    p521_field_mul(&powers.two_ones, &powers.two_ones, element);
    p521_field_square(&powers.three_ones, &powers.two_ones);
    p521_field_mul(&powers.three_ones, &powers.three_ones, element);
    p521_field_square_repeatedly(&powers.four_ones, &powers.two_ones, 2u);
    p521_field_mul(&powers.four_ones, &powers.four_ones, &powers.two_ones);
    p521_field_square_repeatedly(&powers.seven_ones, &powers.four_ones, 3u);
    p521_field_mul(&powers.seven_ones, &powers.seven_ones, &powers.three_ones);
    p521_field_copy(&powers.long_run, &powers.four_ones);
    for (unsigned length = 4u; length < 512u; length *= 2u) {
        p521_double_run(&powers, length);
    }
    p521_field_square_repeatedly(&powers.shifted_run, &powers.long_run, 7u);
    p521_field_mul(&powers.long_run, &powers.shifted_run, &powers.seven_ones);
    p521_field_square_repeatedly(&powers.shifted_run, &powers.long_run, 2u);
    p521_field_mul(inverse, &powers.shifted_run, element);
    p521_wipe(&powers, sizeof(powers));
}

/* One carry from limb 0 up to the top one, whose excess goes back to limb 0. */
static void p521_field_ripple_carry(uint64_t limbs[P521_LIMB_COUNT]) {
    uint64_t carry = 0;
    for (size_t i = 0; i < P521_TOP_LIMB; i++) {
        uint64_t limb_with_carry = limbs[i] + carry;
        limbs[i] = limb_with_carry & P521_LIMB_MASK;
        carry = limb_with_carry >> P521_LIMB_BITS;
    }
    uint64_t top_with_carry = limbs[P521_TOP_LIMB] + carry;
    limbs[P521_TOP_LIMB] = top_with_carry & P521_TOP_LIMB_MASK;
    limbs[0] += top_with_carry >> P521_TOP_LIMB_BITS;
}

/* Turns p itself into 0, and leaves every other number below 2^521 as it is: adding 1 goes past
 * bit 520 for p only, and what is left is then 0. */
static void p521_field_turn_prime_into_zero(uint64_t limbs[P521_LIMB_COUNT]) {
    uint64_t plus_one[P521_LIMB_COUNT];
    uint64_t carry = 1;
    for (size_t i = 0; i < P521_TOP_LIMB; i++) {
        uint64_t limb_with_carry = limbs[i] + carry;
        plus_one[i] = limb_with_carry & P521_LIMB_MASK;
        carry = limb_with_carry >> P521_LIMB_BITS;
    }
    uint64_t top_with_carry = limbs[P521_TOP_LIMB] + carry;
    plus_one[P521_TOP_LIMB] = top_with_carry & P521_TOP_LIMB_MASK;
    p521_mask is_prime = p521_mask_from_bit(top_with_carry >> P521_TOP_LIMB_BITS);
    p521_select_words(limbs, is_prime, plus_one, limbs, P521_LIMB_COUNT);
}

/* The limbs of the value below p: each below 2^58, the top one below 2^57. The first carry leaves
 * at most 2 too much on limb 0; the second can bring back only one unit, onto a limb 0 that is
 * then below 3. */
static void p521_field_canonical_limbs(uint64_t canonical[P521_LIMB_COUNT], const p521_field_element *element) {
    p521_copy_words(canonical, element->limbs, P521_LIMB_COUNT);
    p521_field_ripple_carry(canonical);
    p521_field_ripple_carry(canonical);
    p521_field_turn_prime_into_zero(canonical);
}

/* The only encoding of an element: 66 big-endian bytes, below p. */
static void p521_field_to_bytes(unsigned char bytes[P521_FIELD_BYTES], const p521_field_element *element) {
    uint64_t canonical[P521_LIMB_COUNT];
    p521_field_canonical_limbs(canonical, element);
    p521_bytes_from_limbs(bytes, canonical);
}

/* Whether an element is zero. Reveals the answer. */
static int p521_field_is_zero(const p521_field_element *element) {
    uint64_t canonical[P521_LIMB_COUNT];
    p521_field_canonical_limbs(canonical, element);
    uint64_t any_bit = 0;
    for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
        any_bit |= canonical[i];
    }
    return p521_mask_is_yes(p521_mask_if_zero(any_bit));
}

/* Whether the value below p is odd: 1 or 0. Reveals the answer. */
static int p521_field_is_odd(const p521_field_element *element) {
    uint64_t canonical[P521_LIMB_COUNT];
    p521_field_canonical_limbs(canonical, element);
    return (int)(canonical[0] & 1u);
}

/* Whether two elements are equal modulo p. Reveals the answer. */
static int p521_field_equals(const p521_field_element *left, const p521_field_element *right) {
    p521_field_element difference;
    p521_field_sub(&difference, left, right);
    return p521_field_is_zero(&difference);
}

/* `if_yes` or `if_no`, without a branch. */
static inline void p521_field_select(p521_field_element *selected, p521_mask mask, const p521_field_element *if_yes,
                                     const p521_field_element *if_no) {
    p521_select_words(selected->limbs, mask, if_yes->limbs, if_no->limbs, P521_LIMB_COUNT);
}

/* -element when the mask is yes, element otherwise, without a branch: each limb is chosen between
 * itself and 4p minus itself before the carry. */
static inline void p521_field_negate_if(p521_field_element *result, const p521_field_element *element, p521_mask mask) {
    uint64_t sums[P521_LIMB_COUNT];
    for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
        uint64_t four_p_limb = i == P521_TOP_LIMB ? P521_FOUR_P_TOP_LIMB : P521_FOUR_P_LIMB;
        sums[i] = p521_select_word(mask, four_p_limb - element->limbs[i], element->limbs[i]);
    }
    p521_field_store_sums(result, sums);
}

/* A square root of a public element: returns 1, or 0 and leaves `root` alone when there is none.
 * The candidate is squared back to find out. The other root is its opposite. */
static int p521_field_sqrt(p521_field_element *root, const p521_field_element *element) {
    p521_field_element candidate;
    p521_field_square_repeatedly(&candidate, element, P521_SQUARE_ROOT_SQUARINGS);
    p521_field_element candidate_squared;
    p521_field_square(&candidate_squared, &candidate);
    if (!p521_field_equals(&candidate_squared, element)) {
        return 0;
    }
    p521_field_copy(root, &candidate);
    return 1;
}

/* Whether 66 public bytes are a number below p. */
static int p521_is_below_prime(const unsigned char bytes[P521_FIELD_BYTES]) {
    if (bytes[0] != P521_PRIME_FIRST_BYTE) {
        return bytes[0] < P521_PRIME_FIRST_BYTE;
    }
    for (size_t i = 1; i < P521_FIELD_BYTES; i++) {
        if (bytes[i] != P521_PRIME_OTHER_BYTE) {
            return 1;
        }
    }
    return 0;
}

/* Reads 66 public bytes; returns 0 and leaves `element` alone when they are p or more: a number is
 * never reduced, so that an element has one encoding. */
static int p521_field_from_bytes(p521_field_element *element, const unsigned char bytes[P521_FIELD_BYTES]) {
    if (!p521_is_below_prime(bytes)) {
        return 0;
    }
    p521_limbs_from_bytes(element->limbs, P521_LIMB_COUNT, bytes, P521_FIELD_BYTES);
    return 1;
}

#endif
