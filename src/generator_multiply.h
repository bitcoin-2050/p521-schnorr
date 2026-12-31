/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * k G for a secret k, in a time that does not depend on it.
 *
 * Digits: Joye and Tunstall, "Exponent recoding and regular exponentiation algorithms" (AFRICACRYPT
 * 2009). An odd k is a sum of d_i 16^i where every d_i is odd, from -15 to 15: each step takes
 * d_i = (k mod 32) - 16 and turns k into (k >> 4) | 1. No digit is ever zero, so there are always
 * 131 points to sum. An even k is replaced by n - k, which is odd, and the result by its opposite.
 *
 * Additions: the point of the first digit starts the sum, and the next 129 are added with the mixed
 * formula of point.h (madd-2007-bl), which has no branch. It is wrong only for a point added to
 * itself, to its opposite or to infinity, and none of these can come before the last digit: after i
 * digits the sum is S = d_0 + d_1 16 + ... + d_(i-1) 16^(i-1), odd and below 16^i in absolute value,
 * and the next term is d_i 16^i, at least 16^i. So S + d_i 16^i and S - d_i 16^i are neither zero nor
 * as large as 16^130 = 2^520, which is below n: no multiple of n. The last digit can meet such a
 * case: for k = 2^521 - n, the sum before it is the very point it adds. It is added with a formula
 * that is right for every pair of points: Renes, Costello and Batina, "Complete addition formulas for
 * prime order elliptic curves" (EUROCRYPT 2016, IACR ePrint 2015/1060), Algorithm 5, for a = -3 and a
 * second point in affine form, where (X : Y : Z) stands for (X/Z, Y/Z).
 *
 * Tables: each step reads the 8 points of its window and keeps one with masks, so the addresses do
 * not depend on the digit.
 */
#ifndef P521_GENERATOR_MULTIPLY_H
#define P521_GENERATOR_MULTIPLY_H

#include <stddef.h>
#include <stdint.h>

#include "constant_time.h"
#include "curve.h"
#include "field.h"
#include "point.h"
#include "precomputed_tables.h"
#include "scalar.h"
#include "secret_inversion.h"
#include "table_layout.h"
#include "wipe.h"

/* 64-bit words for the 66 bytes of a scalar. */
#define P521_RECODING_WORDS 9u
#define P521_RECODING_WORD_BITS 64u
#define P521_RECODING_WORD_BYTES 8u
/* The five low bits a digit comes from, and the 16 that centers it. */
#define P521_DIGIT_SOURCE_MASK ((((uint64_t)1) << (P521_SIGNING_WINDOW_BITS + 1u)) - 1u)
#define P521_DIGIT_OFFSET (((uint64_t)1) << P521_SIGNING_WINDOW_BITS)
/* The window of the last digit, the only one added with the complete formula. */
#define P521_LAST_SIGNING_WINDOW (P521_SIGNING_WINDOW_COUNT - 1u)

/* A point (X : Y : Z). */
typedef struct p521_projective_point {
    p521_field_element x_numerator;
    p521_field_element y_numerator;
    p521_field_element z_denominator;
} p521_projective_point;

/* What an addition computes on its way. Each one says something about the secret, so the caller
 * gives the place and wipes it once at the end. */
typedef struct p521_complete_addition_terms {
    p521_field_element x_product; /* X1 X2 */
    p521_field_element y_product; /* Y1 Y2 */
    p521_field_element xy_cross;  /* X1 Y2 + X2 Y1 */
    p521_field_element y_cross;   /* Y2 Z1 + Y1 */
    p521_field_element x_cross;   /* X2 Z1 + X1 */
    p521_field_element three_z;   /* 3 Z1 */
    p521_field_element x_term;    /* 3 (X2 Z1 + X1 - b Z1) */
    p521_field_element y_term;    /* 3 (b (X2 Z1 + X1) - 3 Z1 - X1 X2) */
    p521_field_element z_partial; /* Y1 Y2 - x_term */
    p521_field_element x_partial; /* Y1 Y2 + x_term */
    p521_field_element x_factor;  /* 3 X1 X2 - 3 Z1 */
    p521_field_element first;
    p521_field_element second;
} p521_complete_addition_terms;

/* Everything the multiplication works on. */
typedef struct p521_secret_multiplication {
    p521_scalar odd_scalar;
    p521_scalar negated_scalar;
    unsigned char scalar_bytes[P521_SCALAR_BYTES];
    uint64_t remaining[P521_RECODING_WORDS];
    p521_affine_point entry;
    p521_jacobian_point running_sum;
    p521_field_element z_squared;
    p521_projective_point sum;
    p521_field_element z_inverse;
    p521_complete_addition_terms terms;
} p521_secret_multiplication;

/* sum += other. The numbers are the steps of Algorithm 5. */
static void p521_projective_add_affine(p521_projective_point *sum, const p521_affine_point *other,
                                       p521_complete_addition_terms *terms) {
    p521_field_mul(&terms->x_product, &sum->x_numerator, &other->x_coordinate); /* 1 */
    p521_field_mul(&terms->y_product, &sum->y_numerator, &other->y_coordinate); /* 2 */

    p521_field_add(&terms->first, &other->x_coordinate, &other->y_coordinate); /* 3 to 7 */
    p521_field_add(&terms->second, &sum->x_numerator, &sum->y_numerator);
    p521_field_mul(&terms->xy_cross, &terms->first, &terms->second);
    p521_field_add(&terms->first, &terms->x_product, &terms->y_product);
    p521_field_sub(&terms->xy_cross, &terms->xy_cross, &terms->first);

    p521_field_mul(&terms->y_cross, &other->y_coordinate, &sum->z_denominator); /* 8, 9 */
    p521_field_add(&terms->y_cross, &terms->y_cross, &sum->y_numerator);
    p521_field_mul(&terms->x_cross, &other->x_coordinate, &sum->z_denominator); /* 10, 11 */
    p521_field_add(&terms->x_cross, &terms->x_cross, &sum->x_numerator);

    p521_field_mul(&terms->first, &P521_CURVE_B, &sum->z_denominator); /* 12 to 15 */
    p521_field_sub(&terms->x_term, &terms->x_cross, &terms->first);
    p521_field_mul_small(&terms->x_term, &terms->x_term, 3u);
    p521_field_sub(&terms->z_partial, &terms->y_product, &terms->x_term); /* 16 */
    p521_field_add(&terms->x_partial, &terms->y_product, &terms->x_term); /* 17 */

    p521_field_mul_small(&terms->three_z, &sum->z_denominator, 3u); /* 19, 20 */
    p521_field_mul(&terms->y_term, &P521_CURVE_B, &terms->x_cross); /* 18, 21 to 24 */
    p521_field_sub(&terms->y_term, &terms->y_term, &terms->three_z);
    p521_field_sub(&terms->y_term, &terms->y_term, &terms->x_product);
    p521_field_mul_small(&terms->y_term, &terms->y_term, 3u);
    p521_field_mul_small(&terms->x_factor, &terms->x_product, 3u); /* 25 to 27 */
    p521_field_sub(&terms->x_factor, &terms->x_factor, &terms->three_z);

    p521_field_mul(&terms->first, &terms->xy_cross, &terms->x_partial); /* 28, 32, 33 */
    p521_field_mul(&terms->second, &terms->y_cross, &terms->y_term);
    p521_field_sub(&sum->x_numerator, &terms->first, &terms->second);
    p521_field_mul(&terms->first, &terms->x_partial, &terms->z_partial); /* 29 to 31 */
    p521_field_mul(&terms->second, &terms->x_factor, &terms->y_term);
    p521_field_add(&sum->y_numerator, &terms->first, &terms->second);
    p521_field_mul(&terms->first, &terms->y_cross, &terms->z_partial); /* 34 to 36 */
    p521_field_mul(&terms->second, &terms->xy_cross, &terms->x_factor);
    p521_field_add(&sum->z_denominator, &terms->first, &terms->second);
}

/* The scalar whose digits are read: the secret when it is odd, n minus the secret when it is even.
 * Returns the mask that says which. */
static p521_mask p521_choose_odd_scalar(p521_secret_multiplication *work, const p521_scalar *scalar) {
    p521_mask is_even = ~p521_scalar_odd_mask(scalar);
    p521_scalar_negate(&work->negated_scalar, scalar);
    p521_scalar_select(&work->odd_scalar, is_even, &work->negated_scalar, scalar);
    return is_even;
}

/* Puts the odd scalar in 64-bit words, the lowest first. */
static void p521_start_recoding(p521_secret_multiplication *work) {
    p521_scalar_to_bytes(work->scalar_bytes, &work->odd_scalar);
    p521_zero_words(work->remaining, P521_RECODING_WORDS);
    for (size_t position = 0; position < P521_SCALAR_BYTES; position++) {
        uint64_t byte = work->scalar_bytes[P521_SCALAR_BYTES - 1u - position];
        unsigned shift_bits = (unsigned)(8u * (position % P521_RECODING_WORD_BYTES));
        work->remaining[position / P521_RECODING_WORD_BYTES] |= byte << shift_bits;
    }
}

/* The next digit, as a 64-bit word where a negative number wraps, and the step to the one after. */
static uint64_t p521_next_digit(uint64_t remaining[P521_RECODING_WORDS]) {
    uint64_t low_bits = remaining[0] & P521_DIGIT_SOURCE_MASK;
    for (size_t i = 0; i < P521_RECODING_WORDS; i++) {
        uint64_t next_word = i + 1u < P521_RECODING_WORDS ? remaining[i + 1u] : 0u;
        remaining[i] = (remaining[i] >> P521_SIGNING_WINDOW_BITS) |
                       (next_word << (P521_RECODING_WORD_BITS - P521_SIGNING_WINDOW_BITS));
    }
    remaining[0] |= 1u;
    return low_bits - P521_DIGIT_OFFSET;
}

/* The last digit: what remains, always 1. The number is below 2^521, so that after 130 windows of 4 bits only its bit
 * 520 is left, and the recoding sets it. */
static uint64_t p521_last_digit(const uint64_t remaining[P521_RECODING_WORDS]) {
    return remaining[0] & P521_DIGIT_SOURCE_MASK;
}

/* The point of a digit: every point of the window is read, the one of |digit| is kept, and its y
 * is negated when the digit is negative. */
static void p521_select_entry(p521_affine_point *entry, const p521_affine_point window[P521_SIGNING_ENTRIES],
                              uint64_t digit) {
    p521_mask is_negative = p521_mask_from_bit(digit >> P521_WORD_TOP_BIT);
    uint64_t absolute = (digit ^ is_negative) - is_negative;
    uint64_t wanted_index = (absolute - 1u) >> 1;
    p521_field_copy(&entry->x_coordinate, &P521_FIELD_ZERO);
    p521_field_copy(&entry->y_coordinate, &P521_FIELD_ZERO);
    for (uint64_t i = 0; i < P521_SIGNING_ENTRIES; i++) {
        p521_mask is_wanted = p521_mask_if_zero(i ^ wanted_index);
        p521_field_select(&entry->x_coordinate, is_wanted, &window[i].x_coordinate, &entry->x_coordinate);
        p521_field_select(&entry->y_coordinate, is_wanted, &window[i].y_coordinate, &entry->y_coordinate);
    }
    p521_field_negate_if(&entry->y_coordinate, &entry->y_coordinate, is_negative);
}

/* The point of the Jacobian (X : Y : Z), which stands for (X/Z^2, Y/Z^3): (X Z : Y : Z^3). */
static void p521_projective_from_jacobian(p521_secret_multiplication *work) {
    p521_field_square(&work->z_squared, &work->running_sum.z_denominator);
    p521_field_mul(&work->sum.x_numerator, &work->running_sum.x_numerator, &work->running_sum.z_denominator);
    p521_field_copy(&work->sum.y_numerator, &work->running_sum.y_numerator);
    p521_field_mul(&work->sum.z_denominator, &work->z_squared, &work->running_sum.z_denominator);
}

/* The affine form of the sum, which is public; returns 0 for infinity, whose inverse of Z is zero
 * and gives (0, 0), a point that is not on the curve. The test also catches a faulty processor. Z
 * still says something of the nonce: it is inverted by division steps, in a time that does not depend
 * on it (secret_inversion.h), which takes half the time of the 524 squarings of Fermat. */
static int p521_finish_multiplication(p521_affine_point *product, p521_secret_multiplication *work) {
    p521_invert_secret(&work->z_inverse, &work->sum.z_denominator);
    p521_field_mul(&product->x_coordinate, &work->sum.x_numerator, &work->z_inverse);
    p521_field_mul(&product->y_coordinate, &work->sum.y_numerator, &work->z_inverse);
    return p521_affine_is_on_curve(product);
}

/* k G, for a secret k from 1 to n - 1. Returns 1. No such k gives infinity: 0 says that the processor
 * or the memory failed. */
static int p521_multiply_generator_secret(p521_affine_point *product, const p521_scalar *scalar) {
    p521_secret_multiplication work;
    p521_mask is_even = p521_choose_odd_scalar(&work, scalar);
    p521_start_recoding(&work);
    p521_select_entry(&work.entry, p521_signing_table[0], p521_next_digit(work.remaining));
    p521_affine_to_jacobian(&work.running_sum, &work.entry);
    for (size_t window_index = 1; window_index < P521_LAST_SIGNING_WINDOW; window_index++) {
        uint64_t digit = p521_next_digit(work.remaining);
        p521_select_entry(&work.entry, p521_signing_table[window_index], digit);
        p521_jacobian_add_affine_unchecked(&work.running_sum, &work.running_sum, &work.entry);
    }
    p521_select_entry(&work.entry, p521_signing_table[P521_LAST_SIGNING_WINDOW], p521_last_digit(work.remaining));
    p521_projective_from_jacobian(&work);
    p521_projective_add_affine(&work.sum, &work.entry, &work.terms);
    p521_field_negate_if(&work.sum.y_numerator, &work.sum.y_numerator, is_even);
    int is_finite = p521_finish_multiplication(product, &work);
    p521_wipe(&work, sizeof(work));
    return is_finite;
}

#endif
