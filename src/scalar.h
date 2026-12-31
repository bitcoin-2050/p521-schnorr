/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Arithmetic modulo n, the order of the base point (SEC 2 v2.0, section 2.6.1).
 *
 * A scalar is always reduced: nine limbs of 58 bits (limbs.h) that hold a number below n. Since
 * n = 2^521 - d with d of 259 bits, 2^521 = d modulo n: a wide number low + 2^521 * high becomes
 * low + high * d, 262 bits shorter. Three such folds bring any product of two scalars below 2^521,
 * and one subtraction of n, kept or dropped by a mask, finishes.
 *
 * No sequence of operations depends on a value: these functions serve the secrets of the signer.
 * Each one wipes the words it worked on. A result may be one of the inputs.
 */
#ifndef P521_SCALAR_H
#define P521_SCALAR_H

#include <stddef.h>
#include <stdint.h>

#include "constant_time.h"
#include "curve.h"
#include "int128.h"
#include "limbs.h"
#include "wipe.h"

#define P521_SCALAR_BYTES P521_NUMBER_BYTES
/* Limbs of a wide number: a product of two scalars has at most 1042 bits, and 18 * 58 = 1044. */
#define P521_WIDE_LIMB_COUNT (2u * P521_LIMB_COUNT)
/* The longest number the reduction reads: 1040 bits. */
#define P521_WIDE_INPUT_MAX_BYTES 130u
/* Limbs of the part of a wide number from bit 521 up: 1044 - 521 = 523 bits. */
#define P521_HIGH_PART_LIMB_COUNT 10u
/* The folds that bring a product below 2^521: 1042, 781, 522, then 521 bits. */
#define P521_FOLD_COUNT 3u
/* The first byte of a number below 2^521 is 0 or 1: shifted by one bit, it is zero. */
#define P521_FIRST_BYTE_EXTRA_BITS_SHIFT 1u

/* A number modulo n, below n. */
typedef struct p521_scalar {
    uint64_t limbs[P521_LIMB_COUNT];
} p521_scalar;

static const p521_scalar P521_SCALAR_ZERO = {{0, 0, 0, 0, 0, 0, 0, 0, 0}};
static const p521_scalar P521_SCALAR_ONE = {{1, 0, 0, 0, 0, 0, 0, 0, 0}};

static void p521_scalar_copy(p521_scalar *copy, const p521_scalar *scalar) {
    p521_copy_words(copy->limbs, scalar->limbs, P521_LIMB_COUNT);
}

/* minuend - subtrahend, and the final borrow: 1 when the subtrahend is the larger. A difference
 * of limbs below zero wraps in 64 bits: its top bit is the borrow, its low 58 bits the limb. */
static uint64_t p521_subtract_limbs(uint64_t difference[P521_LIMB_COUNT], const uint64_t minuend[P521_LIMB_COUNT],
                                    const uint64_t subtrahend[P521_LIMB_COUNT]) {
    uint64_t borrow = 0;
    for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
        uint64_t wrapped = minuend[i] - subtrahend[i] - borrow;
        borrow = wrapped >> P521_WORD_TOP_BIT;
        difference[i] = wrapped & P521_LIMB_MASK;
    }
    return borrow;
}

/* Whether limbs below 2^58 hold a number below n. */
static p521_mask p521_is_below_order(const uint64_t limbs[P521_LIMB_COUNT]) {
    uint64_t difference[P521_LIMB_COUNT];
    uint64_t borrow = p521_subtract_limbs(difference, limbs, P521_ORDER_LIMBS);
    p521_wipe(difference, sizeof(difference));
    return p521_mask_from_bit(borrow);
}

/* Subtracts n from a number below 2n, unless it is already below n. */
static void p521_subtract_order_once(uint64_t limbs[P521_LIMB_COUNT]) {
    uint64_t difference[P521_LIMB_COUNT];
    uint64_t borrow = p521_subtract_limbs(difference, limbs, P521_ORDER_LIMBS);
    p521_select_words(limbs, p521_mask_from_bit(borrow), limbs, difference, P521_LIMB_COUNT);
    p521_wipe(difference, sizeof(difference));
}

/* Carries 128-bit columns into limbs of exactly 58 bits, and wipes the columns. They hold a
 * number below 2^1044: nothing is left over. */
static void p521_carry_wide_columns(uint64_t limbs[P521_WIDE_LIMB_COUNT], p521_uint128 columns[P521_WIDE_LIMB_COUNT]) {
    for (size_t i = 0; i < P521_WIDE_LIMB_COUNT; i++) {
        limbs[i] = p521_uint128_low_word(&columns[i]) & P521_LIMB_MASK;
        p521_uint128_shift_right(&columns[i], P521_LIMB_BITS);
        if (i + 1u < P521_WIDE_LIMB_COUNT) {
            p521_uint128_add(&columns[i + 1u], &columns[i]);
        }
    }
    p521_wipe(columns, P521_WIDE_LIMB_COUNT * sizeof(columns[0]));
}

/* The bits of a wide number from bit 521 up. Bit 521 is bit 57 of limb 8, so each limb of the
 * high part takes the top bit of one limb and the 57 low bits of the next. */
static void p521_bits_from_521(uint64_t high[P521_HIGH_PART_LIMB_COUNT], const uint64_t wide[P521_WIDE_LIMB_COUNT]) {
    for (size_t i = 0; i < P521_HIGH_PART_LIMB_COUNT; i++) {
        size_t lower_index = P521_TOP_LIMB + i;
        size_t upper_index = lower_index + 1u;
        uint64_t upper_limb = upper_index < P521_WIDE_LIMB_COUNT ? wide[upper_index] : 0u;
        high[i] = (wide[lower_index] >> P521_TOP_LIMB_BITS) | ((upper_limb & P521_TOP_LIMB_MASK) << 1);
    }
}

/* One fold: the bits 0 to 520, plus the bits from 521 up times d. The same number modulo n. */
static void p521_fold_at_bit_521(uint64_t wide[P521_WIDE_LIMB_COUNT]) {
    uint64_t high[P521_HIGH_PART_LIMB_COUNT];
    p521_bits_from_521(high, wide);
    p521_uint128 columns[P521_WIDE_LIMB_COUNT];
    for (size_t i = 0; i < P521_WIDE_LIMB_COUNT; i++) {
        p521_uint128_set(&columns[i], i < P521_TOP_LIMB ? wide[i] : 0u);
    }
    p521_uint128_set(&columns[P521_TOP_LIMB], wide[P521_TOP_LIMB] & P521_TOP_LIMB_MASK);
    for (size_t i = 0; i < P521_HIGH_PART_LIMB_COUNT; i++) {
        for (size_t j = 0; j < P521_COMPLEMENT_LIMB_COUNT; j++) {
            p521_uint128_add_product(&columns[i + j], high[i], P521_ORDER_COMPLEMENT_LIMBS[j]);
        }
    }
    p521_carry_wide_columns(wide, columns);
    p521_wipe(high, sizeof(high));
}

/* Reduces a wide number, in limbs of exactly 58 bits, modulo n, and wipes it. */
static void p521_scalar_reduce_wide(p521_scalar *scalar, uint64_t wide[P521_WIDE_LIMB_COUNT]) {
    for (unsigned fold = 0; fold < P521_FOLD_COUNT; fold++) {
        p521_fold_at_bit_521(wide);
    }
    p521_copy_words(scalar->limbs, wide, P521_LIMB_COUNT);
    p521_subtract_order_once(scalar->limbs);
    p521_wipe(wide, P521_WIDE_LIMB_COUNT * sizeof(wide[0]));
}

/* Reads 66 bytes; returns 0 and writes zero when they are n or more. A number received is never
 * reduced. Only the answer is revealed, so a secret key can be read with it. */
static int p521_scalar_from_bytes(p521_scalar *scalar, const unsigned char bytes[P521_SCALAR_BYTES]) {
    p521_mask has_no_extra_bit = p521_mask_if_zero((uint64_t)bytes[0] >> P521_FIRST_BYTE_EXTRA_BITS_SHIFT);
    p521_limbs_from_bytes(scalar->limbs, P521_LIMB_COUNT, bytes, P521_SCALAR_BYTES);
    if (!p521_mask_is_yes(has_no_extra_bit & p521_is_below_order(scalar->limbs))) {
        p521_wipe(scalar, sizeof(*scalar));
        return 0;
    }
    return 1;
}

/* Reads a number of at most P521_WIDE_INPUT_MAX_BYTES bytes and reduces it modulo n. */
static void p521_scalar_from_bytes_reduced(p521_scalar *scalar, const unsigned char *bytes, size_t byte_count) {
    uint64_t wide[P521_WIDE_LIMB_COUNT];
    p521_limbs_from_bytes(wide, P521_WIDE_LIMB_COUNT, bytes, byte_count);
    p521_scalar_reduce_wide(scalar, wide);
}

/* The 66 bytes of a scalar. */
static void p521_scalar_to_bytes(unsigned char bytes[P521_SCALAR_BYTES], const p521_scalar *scalar) {
    p521_bytes_from_limbs(bytes, scalar->limbs);
}

static p521_mask p521_scalar_zero_mask(const p521_scalar *scalar) {
    uint64_t any_bit = 0;
    for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
        any_bit |= scalar->limbs[i];
    }
    return p521_mask_if_zero(any_bit);
}

/* Whether a scalar is zero. Reveals the answer. */
static int p521_scalar_is_zero(const p521_scalar *scalar) {
    return p521_mask_is_yes(p521_scalar_zero_mask(scalar));
}

static p521_mask p521_scalar_odd_mask(const p521_scalar *scalar) {
    return p521_mask_from_bit(scalar->limbs[0] & 1u);
}

/* left + right modulo n. The sum is below 2n, below 2^522: it fits, and one subtraction of n is
 * enough. */
static void p521_scalar_add(p521_scalar *sum, const p521_scalar *left, const p521_scalar *right) {
    uint64_t carry = 0;
    for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
        uint64_t limb_sum = left->limbs[i] + right->limbs[i] + carry;
        sum->limbs[i] = limb_sum & P521_LIMB_MASK;
        carry = limb_sum >> P521_LIMB_BITS;
    }
    p521_subtract_order_once(sum->limbs);
}

/* -scalar modulo n. n - 0 = n is not reduced, so zero is put back by a mask. */
static void p521_scalar_negate(p521_scalar *negated, const p521_scalar *scalar) {
    p521_mask is_zero = p521_scalar_zero_mask(scalar);
    (void)p521_subtract_limbs(negated->limbs, P521_ORDER_LIMBS, scalar->limbs);
    p521_select_words(negated->limbs, is_zero, P521_SCALAR_ZERO.limbs, negated->limbs, P521_LIMB_COUNT);
}

/* left * right modulo n: 81 products into 18 columns, then the reduction. */
static void p521_scalar_mul(p521_scalar *product, const p521_scalar *left, const p521_scalar *right) {
    p521_uint128 columns[P521_WIDE_LIMB_COUNT];
    for (size_t i = 0; i < P521_WIDE_LIMB_COUNT; i++) {
        p521_uint128_set(&columns[i], 0);
    }
    for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
        for (size_t j = 0; j < P521_LIMB_COUNT; j++) {
            p521_uint128_add_product(&columns[i + j], left->limbs[i], right->limbs[j]);
        }
    }
    uint64_t wide[P521_WIDE_LIMB_COUNT];
    p521_carry_wide_columns(wide, columns);
    p521_scalar_reduce_wide(product, wide);
}

/* `if_yes` or `if_no`, without a branch. */
static void p521_scalar_select(p521_scalar *selected, p521_mask mask, const p521_scalar *if_yes,
                               const p521_scalar *if_no) {
    p521_select_words(selected->limbs, mask, if_yes->limbs, if_no->limbs, P521_LIMB_COUNT);
}

#endif
