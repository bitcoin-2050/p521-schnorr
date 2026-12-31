/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * A sum of public points, each one multiplied by a public number:
 *
 *   a_1 P_1 + a_2 P_2 + ...
 *
 * The terms come one at a time, and the sum takes the same memory however many there are. They are
 * multiplied four at a time, so that four products share their doublings (Straus; Hankerson, Menezes and
 * Vanstone, Guide to Elliptic Curve Cryptography, Springer, 2004, Algorithm 3.51).
 *
 * The time depends on the points and on the numbers: no secret comes here.
 */
#ifndef P521_MODULE_PUBLIC_SUM_H
#define P521_MODULE_PUBLIC_SUM_H

#include <stddef.h>
#include <stdint.h>

#include "../point.h"
#include "../scalar.h"
#include "../verify_multiply.h"
#include "../wnaf.h"

/* The products that share their doublings. */
#define P521_PRODUCTS_PER_RUN 4u
/* Bits of a number, and its digits: one more than its bits. */
#define P521_TERM_SCALAR_BITS 521u
#define P521_DIGITS_PER_TERM (P521_TERM_SCALAR_BITS + 1u)

/* A product to come: the digits of its number, and the odd multiples of its point. */
typedef struct p521_waiting_product {
    p521_jacobian_point point_table[P521_POINT_TABLE_ENTRIES];
    int16_t digits[P521_DIGITS_PER_TERM];
    size_t digit_count;
} p521_waiting_product;

typedef struct p521_public_sum {
    p521_jacobian_point total;
    p521_waiting_product waiting[P521_PRODUCTS_PER_RUN];
    size_t waiting_count;
} p521_public_sum;

static void p521_public_sum_start(p521_public_sum *sum) {
    p521_jacobian_infinity(&sum->total);
    sum->waiting_count = 0;
}

/* The place after the highest digit of the products that wait. */
static size_t p521_highest_digit_count(const p521_public_sum *sum) {
    size_t highest = 0;
    for (size_t i = 0; i < sum->waiting_count; i++) {
        if (sum->waiting[i].digit_count > highest) {
            highest = sum->waiting[i].digit_count;
        }
    }
    return highest;
}

/* Computes the products that wait, and adds them to the total. */
static void p521_public_sum_run(p521_public_sum *sum) {
    p521_running_sum run;
    p521_jacobian_infinity(&run.point);
    run.is_started = 0;
    for (size_t position = p521_highest_digit_count(sum); position-- > 0;) {
        p521_running_double(&run);
        for (size_t i = 0; i < sum->waiting_count; i++) {
            const p521_waiting_product *product = &sum->waiting[i];
            p521_running_add_multiple(&run, product->point_table, product->digits[position], P521_ADDITION_CHECKED);
        }
    }
    p521_jacobian_add_checked(&sum->total, &sum->total, &run.point);
    sum->waiting_count = 0;
}

/* Adds P. */
static void p521_public_sum_add_point(p521_public_sum *sum, const p521_affine_point *point) {
    p521_jacobian_add_affine_checked(&sum->total, &sum->total, point);
}

/* Adds a P. */
static void p521_public_sum_add_product(p521_public_sum *sum, const p521_scalar *scalar,
                                        const p521_affine_point *point) {
    unsigned char scalar_bytes[P521_SCALAR_BYTES];
    p521_scalar_to_bytes(scalar_bytes, scalar);
    p521_public_number number;
    p521_public_number_from_bytes(&number, scalar_bytes, P521_SCALAR_BYTES);
    p521_waiting_product *product = &sum->waiting[sum->waiting_count];
    product->digit_count = p521_wnaf_digits(product->digits, &number, P521_TERM_SCALAR_BITS, P521_POINT_WINDOW);
    p521_odd_multiples(product->point_table, point);
    sum->waiting_count++;
    if (sum->waiting_count == P521_PRODUCTS_PER_RUN) {
        p521_public_sum_run(sum);
    }
}

/* The sum of all the terms. */
static void p521_public_sum_finish(p521_jacobian_point *result, p521_public_sum *sum) {
    p521_public_sum_run(sum);
    p521_jacobian_copy(result, &sum->total);
}

#endif
