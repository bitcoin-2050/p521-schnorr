/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The multiplication of verification: s G - e P, for public values only.
 *
 * Strauss's method (Hankerson, Menezes and Vanstone, Guide to Elliptic Curve Cryptography, 2004,
 * Algorithm 3.48, with the digits of wnaf.h): one run of doublings for all the scalars, and at
 * each place the additions their digits ask for. The challenge e has 256 bits, so 256 doublings
 * are enough: s is cut into chunks that each have a table (table_layout.h).
 *
 * The additions are the unchecked ones of point.h. A result with Z = 0 means either infinity or an
 * addition they cannot do: it is computed again with the checked ones, so the answer is always
 * exact.
 */
#ifndef P521_VERIFY_MULTIPLY_H
#define P521_VERIFY_MULTIPLY_H

#include <stddef.h>
#include <stdint.h>

#include "point.h"
#include "precomputed_tables.h"
#include "table_layout.h"
#include "wnaf.h"

#define P521_CHUNK_WORDS (P521_CHUNK_BITS / P521_PUBLIC_NUMBER_WORD_BITS)
/* Bits of the scalar of P, the challenge. */
#define P521_POINT_SCALAR_BITS 256u
/* The window of the digits of e, and the 2^(5 - 2) odd multiples of P. */
#define P521_POINT_WINDOW 5u
#define P521_POINT_TABLE_ENTRIES (1u << (P521_POINT_WINDOW - 2u))
/* Digits of a scalar of 256 bits: one more than its bits. */
#define P521_DIGITS_PER_SCALAR 257u

/* What an addition does with the cases its formula leaves out. */
typedef enum p521_addition_mode {
    /* The fast formulas: such a case leaves Z = 0. */
    P521_ADDITION_UNCHECKED,
    /* Every case is right. */
    P521_ADDITION_CHECKED
} p521_addition_mode;

/* The digits of the scalars and the multiples of -P. */
typedef struct p521_multiplication_plan {
    p521_jacobian_point point_table[P521_POINT_TABLE_ENTRIES];
    int16_t point_digits[P521_DIGITS_PER_SCALAR];
    int16_t chunk_digits[P521_CHUNK_COUNT][P521_DIGITS_PER_SCALAR];
    size_t digit_count;
} p521_multiplication_plan;

/* A sum in progress. Its first term is stored rather than added, so that the unchecked formulas
 * never see infinity. */
typedef struct p521_running_sum {
    p521_jacobian_point point;
    int is_started;
} p521_running_sum;

static void p521_running_double(p521_running_sum *sum) {
    if (sum->is_started) {
        p521_jacobian_double(&sum->point, &sum->point);
    }
}

static void p521_running_add(p521_running_sum *sum, const p521_jacobian_point *term, p521_addition_mode mode) {
    if (!sum->is_started) {
        p521_jacobian_copy(&sum->point, term);
        sum->is_started = 1;
        return;
    }
    if (mode == P521_ADDITION_CHECKED) {
        p521_jacobian_add_checked(&sum->point, &sum->point, term);
        return;
    }
    p521_jacobian_add_unchecked(&sum->point, &sum->point, term);
}

static void p521_running_add_affine(p521_running_sum *sum, const p521_affine_point *term, p521_addition_mode mode) {
    if (!sum->is_started) {
        p521_affine_to_jacobian(&sum->point, term);
        sum->is_started = 1;
        return;
    }
    if (mode == P521_ADDITION_CHECKED) {
        p521_jacobian_add_affine_checked(&sum->point, &sum->point, term);
        return;
    }
    p521_jacobian_add_affine_unchecked(&sum->point, &sum->point, term);
}

/* The place of the multiple |digit| in a table of odd multiples. */
static size_t p521_odd_multiple_index(int16_t digit) {
    int32_t absolute = digit < 0 ? -(int32_t)digit : (int32_t)digit;
    return (size_t)(absolute / 2);
}

/* P, 3P, 5P, ..., 15P. The additions of 2P cannot meet a case they leave out: that would need a
 * small multiple of P to be infinity, and the order of P is n. */
static void p521_odd_multiples(p521_jacobian_point table[P521_POINT_TABLE_ENTRIES], const p521_affine_point *point) {
    p521_affine_to_jacobian(&table[0], point);
    p521_jacobian_point twice;
    p521_jacobian_double(&twice, &table[0]);
    for (size_t i = 1; i < P521_POINT_TABLE_ENTRIES; i++) {
        p521_jacobian_add_unchecked(&table[i], &table[i - 1u], &twice);
    }
}

/* The digits of one chunk of s, by the window of its table; returns their count. */
static size_t p521_plan_chunk(p521_multiplication_plan *plan, const p521_public_number *generator_scalar,
                              size_t chunk_index) {
    int is_top_chunk = chunk_index + 1u == P521_CHUNK_COUNT;
    unsigned window = is_top_chunk ? P521_TOP_CHUNK_WINDOW : P521_FULL_CHUNK_WINDOW;
    p521_public_number chunk;
    p521_public_number_slice(&chunk, generator_scalar, chunk_index * P521_CHUNK_WORDS, P521_CHUNK_WORDS);
    return p521_wnaf_digits(plan->chunk_digits[chunk_index], &chunk, P521_CHUNK_BITS, window);
}

static void p521_plan_init(p521_multiplication_plan *plan, const p521_public_number *generator_scalar,
                           const p521_public_number *point_scalar, const p521_affine_point *point) {
    plan->digit_count = p521_wnaf_digits(plan->point_digits, point_scalar, P521_POINT_SCALAR_BITS, P521_POINT_WINDOW);
    for (size_t chunk_index = 0; chunk_index < P521_CHUNK_COUNT; chunk_index++) {
        size_t chunk_digit_count = p521_plan_chunk(plan, generator_scalar, chunk_index);
        if (chunk_digit_count > plan->digit_count) {
            plan->digit_count = chunk_digit_count;
        }
    }
    p521_affine_point negated_point;
    p521_affine_negate(&negated_point, point);
    p521_odd_multiples(plan->point_table, &negated_point);
}

/* The table of a chunk. */
static const p521_affine_point *p521_chunk_table(size_t chunk_index) {
    if (chunk_index == 0) {
        return p521_lowest_chunk_table;
    }
    if (chunk_index == 1u) {
        return p521_middle_chunk_table;
    }
    return p521_top_chunk_table;
}

/* The addition a chunk of s asks for at one place. */
static void p521_plan_add_chunk_term(const p521_multiplication_plan *plan, p521_running_sum *sum, size_t chunk_index,
                                     size_t position, p521_addition_mode mode) {
    int16_t digit = plan->chunk_digits[chunk_index][position];
    if (digit == 0) {
        return;
    }
    const p521_affine_point *entry = &p521_chunk_table(chunk_index)[p521_odd_multiple_index(digit)];
    if (digit > 0) {
        p521_running_add_affine(sum, entry, mode);
        return;
    }
    p521_affine_point negated_entry;
    p521_affine_negate(&negated_entry, entry);
    p521_running_add_affine(sum, &negated_entry, mode);
}

/* The addition a digit asks for, from the odd multiples of its point. */
static void p521_running_add_multiple(p521_running_sum *sum, const p521_jacobian_point table[P521_POINT_TABLE_ENTRIES],
                                      int16_t digit, p521_addition_mode mode) {
    if (digit == 0) {
        return;
    }
    const p521_jacobian_point *entry = &table[p521_odd_multiple_index(digit)];
    if (digit > 0) {
        p521_running_add(sum, entry, mode);
        return;
    }
    p521_jacobian_point negated_entry;
    p521_jacobian_negate(&negated_entry, entry);
    p521_running_add(sum, &negated_entry, mode);
}

/* The run of doublings, from the highest digit down. */
static void p521_plan_run(p521_jacobian_point *result, const p521_multiplication_plan *plan, p521_addition_mode mode) {
    p521_running_sum sum;
    p521_jacobian_infinity(&sum.point);
    sum.is_started = 0;
    for (size_t position = plan->digit_count; position-- > 0;) {
        p521_running_double(&sum);
        p521_running_add_multiple(&sum, plan->point_table, plan->point_digits[position], mode);
        for (size_t chunk_index = 0; chunk_index < P521_CHUNK_COUNT; chunk_index++) {
            p521_plan_add_chunk_term(plan, &sum, chunk_index, position, mode);
        }
    }
    p521_jacobian_copy(result, &sum.point);
}

/* s G - e P, for s below 2^521 and e below 2^256. */
static void p521_generator_minus_point(p521_jacobian_point *result, const p521_public_number *generator_scalar,
                                       const p521_public_number *point_scalar, const p521_affine_point *point) {
    p521_multiplication_plan plan;
    p521_plan_init(&plan, generator_scalar, point_scalar, point);
    p521_plan_run(result, &plan, P521_ADDITION_UNCHECKED);
    if (p521_jacobian_is_infinity(result)) {
        p521_plan_run(result, &plan, P521_ADDITION_CHECKED);
    }
}

#endif
