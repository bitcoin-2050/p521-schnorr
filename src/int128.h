/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * 128-bit sums of products of 64-bit words, for the field and the scalars.
 *
 * Two implementations behind the same six functions:
 * - native: `unsigned __int128`, which GCC and Clang have, marked `__extension__` so that
 *   -pedantic accepts it;
 * - portable: two 64-bit words, and a product by 32-bit halves, for the compilers without it.
 *   P521_SCHNORR_PORTABLE_INT128 chooses it everywhere; the tests run with both.
 *
 * Every value goes through a pointer: the code above these functions is the same text with both
 * implementations. Sums are modulo 2^128, and the callers show that they never reach it.
 */
#ifndef P521_INT128_H
#define P521_INT128_H

#include <stdint.h>

#if defined(__SIZEOF_INT128__) && !defined(P521_SCHNORR_PORTABLE_INT128)

__extension__ typedef unsigned __int128 p521_uint128;

static inline void p521_uint128_set(p521_uint128 *value, uint64_t word) {
    *value = word;
}

static inline void p521_uint128_add(p521_uint128 *sum, const p521_uint128 *addend) {
    *sum += *addend;
}

static inline void p521_uint128_add_word(p521_uint128 *sum, uint64_t word) {
    *sum += word;
}

/* sum + left * right. */
static inline void p521_uint128_add_product(p521_uint128 *sum, uint64_t left, uint64_t right) {
    *sum += (p521_uint128)left * right;
}

/* A right shift by 1 to 63 bits: the library asks for no other. */
static inline void p521_uint128_shift_right(p521_uint128 *value, unsigned shift_bits) {
    *value >>= shift_bits;
}

static inline uint64_t p521_uint128_low_word(const p521_uint128 *value) {
    return (uint64_t)*value;
}

#else

typedef struct p521_uint128 {
    uint64_t low_word;
    uint64_t high_word;
} p521_uint128;

/* Bits of a half word, the unit of the portable product. */
#define P521_HALF_WORD_BITS 32u
#define P521_HALF_WORD_MASK UINT64_C(0xffffffff)
#define P521_FULL_WORD_BITS 64u

static inline void p521_uint128_set(p521_uint128 *value, uint64_t word) {
    value->low_word = word;
    value->high_word = 0;
}

static inline void p521_uint128_add_word(p521_uint128 *sum, uint64_t word) {
    uint64_t low_sum = sum->low_word + word;
    uint64_t carry = low_sum < word ? 1u : 0u;
    sum->low_word = low_sum;
    sum->high_word += carry;
}

static inline void p521_uint128_add(p521_uint128 *sum, const p521_uint128 *addend) {
    uint64_t addend_high = addend->high_word;
    p521_uint128_add_word(sum, addend->low_word);
    sum->high_word += addend_high;
}

/* sum + left * right, by the four products of the 32-bit halves: the two middle ones are added
 * with their carry. */
static inline void p521_uint128_add_product(p521_uint128 *sum, uint64_t left, uint64_t right) {
    uint64_t left_low = left & P521_HALF_WORD_MASK;
    uint64_t left_high = left >> P521_HALF_WORD_BITS;
    uint64_t right_low = right & P521_HALF_WORD_MASK;
    uint64_t right_high = right >> P521_HALF_WORD_BITS;
    uint64_t low_product = left_low * right_low;
    uint64_t first_middle = left_high * right_low;
    uint64_t second_middle = left_low * right_high;
    uint64_t high_product = left_high * right_high;
    uint64_t middle_sum = (low_product >> P521_HALF_WORD_BITS) + (first_middle & P521_HALF_WORD_MASK) +
                          (second_middle & P521_HALF_WORD_MASK);
    uint64_t product_low = (middle_sum << P521_HALF_WORD_BITS) | (low_product & P521_HALF_WORD_MASK);
    uint64_t product_high = high_product + (first_middle >> P521_HALF_WORD_BITS) +
                            (second_middle >> P521_HALF_WORD_BITS) + (middle_sum >> P521_HALF_WORD_BITS);
    p521_uint128_add_word(sum, product_low);
    sum->high_word += product_high;
}

/* A right shift by 1 to 63 bits: the library asks for no other. */
static inline void p521_uint128_shift_right(p521_uint128 *value, unsigned shift_bits) {
    value->low_word = (value->low_word >> shift_bits) | (value->high_word << (P521_FULL_WORD_BITS - shift_bits));
    value->high_word >>= shift_bits;
}

static inline uint64_t p521_uint128_low_word(const p521_uint128 *value) {
    return value->low_word;
}

#endif

#endif
