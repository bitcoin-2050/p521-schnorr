/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The sum of k_i Q_i for a batch: Pippenger's bucket method with signed digits. Public values only.
 *
 * Source: N. Pippenger, "On the evaluation of powers and monomials", SIAM Journal on Computing
 * 9(2), 1980, as used for batches by Bernstein, Doumen, Lange and Oosterwijk, "Faster batch forgery
 * identification", INDOCRYPT 2012, section 4. Each scalar is cut into windows of c bits written as
 * digits from -2^(c-1) to 2^(c-1). For each window, from the top: the sum is doubled c times, each
 * point goes into the bucket of its digit, and the buckets are added with the weights 1 to 2^(c-1)
 * by two running sums.
 *
 * The additions are the unchecked ones of point.h: one that meets a case they leave out gives Z = 0
 * to the end of its window. That window is then added again with the checked ones: points that follow
 * each other, as the keys P, P + G, P + 2 G do, meet such cases. Equal points are joined first. Every
 * array is in the caller's scratch space.
 */
#ifndef P521_MULTISCALAR_H
#define P521_MULTISCALAR_H

#include <stddef.h>
#include <stdint.h>

#include "bytes.h"
#include "encoding.h"
#include "point.h"
#include "scalar.h"
#include "verify_multiply.h"
#include "wnaf.h"

/* Bits of a scalar. */
#define P521_SUM_SCALAR_BITS 521u
/* The windows the choice below goes through. */
#define P521_SMALLEST_BUCKET_WINDOW 2u
#define P521_LARGEST_BUCKET_WINDOW 15u
/* What an addition into a bucket, an addition of buckets and a doubling cost beside one another:
 * measured times, in tenths of a nanosecond. Only their ratios count. */
#define P521_BUCKET_ADDITION_COST 22u
#define P521_FULL_ADDITION_COST 29u
#define P521_DOUBLING_COST 13u
/* The most digits of a scalar, with the smallest window. */
#define P521_MAX_BUCKET_DIGITS (P521_SUM_SCALAR_BITS / P521_SMALLEST_BUCKET_WINDOW + 1u)

/* A scalar, its point, and the encoding of the point, by which terms are sorted and joined. */
typedef struct p521_term {
    p521_scalar scalar;
    p521_affine_point point;
    unsigned char encoding[P521_POINT_BYTES];
} p521_term;

/* The arrays of a sum of at most N terms. */
typedef struct p521_multiscalar_workspace {
    /* N places of terms. */
    size_t *order;
    /* N terms. */
    p521_term *joined;
    /* N rows of P521_MAX_BUCKET_DIGITS digits. */
    int16_t *digits;
    p521_running_sum *buckets;
    size_t bucket_capacity;
} p521_multiscalar_workspace;

static void p521_term_copy(p521_term *copy, const p521_term *term) {
    p521_scalar_copy(&copy->scalar, &term->scalar);
    p521_affine_copy(&copy->point, &term->point);
    p521_copy_bytes(copy->encoding, term->encoding, P521_POINT_BYTES);
}

/* The window that costs the least for a number of points. */
static unsigned p521_best_bucket_window(size_t point_count) {
    uint64_t best_cost = UINT64_MAX;
    unsigned best_window = P521_SMALLEST_BUCKET_WINDOW;
    for (unsigned window = P521_SMALLEST_BUCKET_WINDOW; window <= P521_LARGEST_BUCKET_WINDOW; window++) {
        uint64_t window_count = P521_SUM_SCALAR_BITS / window + 1u;
        uint64_t cost_per_window = (uint64_t)point_count * P521_BUCKET_ADDITION_COST +
                                   (((uint64_t)1) << window) * P521_FULL_ADDITION_COST +
                                   (uint64_t)window * P521_DOUBLING_COST;
        uint64_t cost = window_count * cost_per_window;
        if (cost < best_cost) {
            best_cost = cost;
            best_window = window;
        }
    }
    return best_window;
}

/* The buckets of a window: one for each absolute value of a digit but zero. */
static size_t p521_bucket_count(unsigned window) {
    return ((size_t)1) << (window - 1u);
}

/* Whether the term at `left` comes after the one at `right`, by encoding. */
static int p521_term_is_after(const p521_term *terms, size_t left, size_t right) {
    return p521_compare_public_bytes(terms[left].encoding, terms[right].encoding, P521_POINT_BYTES) > 0;
}

/* One step of the heap sort: the entry at `root` goes down to its place. */
static void p521_sift_down(size_t *order, const p521_term *terms, size_t root, size_t heap_size) {
    size_t parent = root;
    for (;;) {
        size_t largest = parent;
        size_t left_child = 2u * parent + 1u;
        size_t right_child = left_child + 1u;
        if (left_child < heap_size && p521_term_is_after(terms, order[left_child], order[largest])) {
            largest = left_child;
        }
        if (right_child < heap_size && p521_term_is_after(terms, order[right_child], order[largest])) {
            largest = right_child;
        }
        if (largest == parent) {
            return;
        }
        size_t moved = order[parent];
        order[parent] = order[largest];
        order[largest] = moved;
        parent = largest;
    }
}

/* Sorts the places of the terms by encoding: a heap sort, whose time cannot be driven up by a
 * chosen order and which needs no other memory. */
static void p521_sort_by_encoding(size_t *order, const p521_term *terms, size_t term_count) {
    for (size_t i = 0; i < term_count; i++) {
        order[i] = i;
    }
    for (size_t root = term_count / 2u; root-- > 0;) {
        p521_sift_down(order, terms, root, term_count);
    }
    for (size_t heap_size = term_count; heap_size > 1u; heap_size--) {
        size_t largest = order[0];
        order[0] = order[heap_size - 1u];
        order[heap_size - 1u] = largest;
        p521_sift_down(order, terms, 0, heap_size - 1u);
    }
}

/* Joins the terms of the same point, adding their scalars: a key that signed many messages is one
 * term. Returns their number. */
static size_t p521_join_equal_points(p521_multiscalar_workspace *workspace, const p521_term *terms, size_t term_count) {
    p521_sort_by_encoding(workspace->order, terms, term_count);
    size_t joined_count = 0;
    for (size_t i = 0; i < term_count; i++) {
        const p521_term *term = &terms[workspace->order[i]];
        if (joined_count > 0) {
            p521_term *last = &workspace->joined[joined_count - 1u];
            if (p521_compare_public_bytes(last->encoding, term->encoding, P521_POINT_BYTES) == 0) {
                p521_scalar_add(&last->scalar, &last->scalar, &term->scalar);
                continue;
            }
        }
        p521_term_copy(&workspace->joined[joined_count], term);
        joined_count++;
    }
    return joined_count;
}

/* The digits of a scalar, the lowest first: the value of each window plus the carry, brought
 * between -2^(c-1) and 2^(c-1). */
static void p521_bucket_digits(int16_t *digits, const p521_scalar *scalar, unsigned window, size_t window_count) {
    unsigned char scalar_bytes[P521_SCALAR_BYTES];
    p521_scalar_to_bytes(scalar_bytes, scalar);
    p521_public_number number;
    p521_public_number_from_bytes(&number, scalar_bytes, P521_SCALAR_BYTES);
    const int32_t half_range = (int32_t)1 << (window - 1u);
    const int32_t full_range = (int32_t)1 << window;
    int32_t carry = 0;
    for (size_t window_index = 0; window_index < window_count; window_index++) {
        int32_t digit = (int32_t)p521_public_number_bits(&number, window_index * window, window) + carry;
        carry = 0;
        if (digit > half_range) {
            digit -= full_range;
            carry = 1;
        }
        digits[window_index] = (int16_t)digit;
    }
}

/* Adds a point into the bucket of its digit: bucket j holds the digits j + 1 and -(j + 1). */
static void p521_bucket_add(p521_running_sum *buckets, int16_t digit, const p521_affine_point *point,
                            p521_addition_mode mode) {
    if (digit == 0) {
        return;
    }
    if (digit > 0) {
        p521_running_add_affine(&buckets[(size_t)digit - 1u], point, mode);
        return;
    }
    p521_affine_point negated;
    p521_affine_negate(&negated, point);
    p521_running_add_affine(&buckets[(size_t)(-(int32_t)digit) - 1u], &negated, mode);
}

/*
 * The sum of (j + 1) * bucket j. Going down from the last bucket, `running` is the sum of the
 * buckets met so far, and it is added into `total` at each step. Just after the first bucket that
 * is not empty the two are the same point: if the next bucket is empty the total must double, which
 * the unchecked addition cannot do.
 */
static void p521_sum_buckets(p521_running_sum *total, const p521_running_sum *buckets, size_t bucket_count,
                             p521_addition_mode mode) {
    p521_running_sum running;
    running.is_started = 0;
    total->is_started = 0;
    int total_equals_running = 0;
    for (size_t bucket_index = bucket_count; bucket_index-- > 0;) {
        int is_empty = !buckets[bucket_index].is_started;
        if (!is_empty) {
            p521_running_add(&running, &buckets[bucket_index].point, mode);
        }
        if (!running.is_started) {
            continue;
        }
        if (!total->is_started) {
            p521_running_add(total, &running.point, mode);
            total_equals_running = 1;
            continue;
        }
        if (total_equals_running && is_empty) {
            p521_running_double(total);
        } else {
            p521_running_add(total, &running.point, mode);
        }
        total_equals_running = 0;
    }
}

/* The sum over one window: every point in the bucket of its digit there, then the buckets. */
static void p521_sum_window(p521_running_sum *window_sum, p521_multiscalar_workspace *workspace, size_t term_count,
                            unsigned window, size_t window_index, p521_addition_mode mode) {
    size_t bucket_count = p521_bucket_count(window);
    for (size_t bucket_index = 0; bucket_index < bucket_count; bucket_index++) {
        workspace->buckets[bucket_index].is_started = 0;
    }
    for (size_t term_index = 0; term_index < term_count; term_index++) {
        int16_t digit = workspace->digits[term_index * P521_MAX_BUCKET_DIGITS + window_index];
        p521_bucket_add(workspace->buckets, digit, &workspace->joined[term_index].point, mode);
    }
    p521_sum_buckets(window_sum, workspace->buckets, bucket_count, mode);
}

/* Whether a sum has Z = 0: an unchecked addition met a case that it leaves out, unless the sum is infinity. */
static int p521_may_be_spoiled(const p521_running_sum *sum) {
    return sum->is_started && p521_jacobian_is_infinity(&sum->point);
}

/* Adds one window of every term into the sum: c doublings, then the sum over the window. What the unchecked
 * additions could not do is done again with the checked ones. */
static void p521_add_window(p521_running_sum *sum, p521_multiscalar_workspace *workspace, size_t term_count,
                            unsigned window, size_t window_index) {
    for (unsigned i = 0; i < window; i++) {
        p521_running_double(sum);
    }
    p521_running_sum window_sum;
    p521_sum_window(&window_sum, workspace, term_count, window, window_index, P521_ADDITION_UNCHECKED);
    if (p521_may_be_spoiled(&window_sum)) {
        p521_sum_window(&window_sum, workspace, term_count, window, window_index, P521_ADDITION_CHECKED);
    }
    if (!window_sum.is_started) {
        return;
    }
    p521_running_sum sum_before = *sum;
    p521_running_add(sum, &window_sum.point, P521_ADDITION_UNCHECKED);
    if (p521_may_be_spoiled(sum)) {
        *sum = sum_before;
        p521_running_add(sum, &window_sum.point, P521_ADDITION_CHECKED);
    }
}

/* The sum of the joined terms, with a given window. */
static void p521_sum_joined_terms(p521_jacobian_point *result, p521_multiscalar_workspace *workspace, size_t term_count,
                                  unsigned window) {
    size_t window_count = P521_SUM_SCALAR_BITS / window + 1u;
    for (size_t term_index = 0; term_index < term_count; term_index++) {
        p521_bucket_digits(&workspace->digits[term_index * P521_MAX_BUCKET_DIGITS],
                           &workspace->joined[term_index].scalar, window, window_count);
    }
    p521_running_sum sum;
    p521_jacobian_infinity(&sum.point);
    sum.is_started = 0;
    for (size_t window_index = window_count; window_index-- > 0;) {
        p521_add_window(&sum, workspace, term_count, window, window_index);
    }
    p521_jacobian_copy(result, &sum.point);
}

/* The sum of k_i Q_i. The window is the best one that the buckets have room for: joining terms can
 * only make the best window smaller, or leave it. */
static void p521_multi_scalar_sum(p521_jacobian_point *result, p521_multiscalar_workspace *workspace,
                                  const p521_term *terms, size_t term_count) {
    size_t joined_count = p521_join_equal_points(workspace, terms, term_count);
    unsigned window = p521_best_bucket_window(joined_count);
    while (p521_bucket_count(window) > workspace->bucket_capacity) {
        window--;
    }
    p521_sum_joined_terms(result, workspace, joined_count, window);
}

#endif
