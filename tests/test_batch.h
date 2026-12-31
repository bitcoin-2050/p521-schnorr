/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* Tests of the batch verification: its verdicts, its random source and its scratch space. */
#ifndef TEST_BATCH_H
#define TEST_BATCH_H

#include "test_support.h"

/* A batch large enough for the equation. */
#define TEST_BATCH_SIZE 70u
/* Scratch space for it, in 64-bit words, and one more to test the alignment. */
#define TEST_SCRATCH_WORDS (256u * 1024u / 8u)

/* The signatures of a batch, and the items that point to them. */
typedef struct test_batch {
    test_signed_case cases[TEST_BATCH_SIZE];
    p521_schnorr_batch_item items[TEST_BATCH_SIZE];
} test_batch;

static void test_build_batch(test_context *context, test_batch *batch) {
    for (size_t i = 0; i < TEST_BATCH_SIZE; i++) {
        test_make_signed_case(context, &batch->cases[i], TEST_SEED + 1000u + i);
        batch->items[i].public_key = p521_schnorr_secret_key_public_key(&batch->cases[i].secret_key);
        batch->items[i].message = batch->cases[i].message;
        batch->items[i].message_length_bytes = sizeof(batch->cases[i].message);
        batch->items[i].signature = batch->cases[i].signature;
        batch->items[i].signature_length_bytes = P521_SCHNORR_SIGNATURE_BYTES;
    }
}

/* A source of weights: drawn from a seed, counted, able to fail or to give a chosen byte. */
typedef struct test_weights {
    test_generator generator;
    size_t draws;
    size_t remaining_draws;
    int gives_one_byte;
    unsigned char byte;
} test_weights;

static int test_draw_weight(void *source_context, unsigned char weight[P521_SCHNORR_WEIGHT_BYTES]) {
    test_weights *weights = (test_weights *)source_context;
    if (weights->remaining_draws == 0) {
        return 0;
    }
    weights->remaining_draws--;
    weights->draws++;
    test_fill(&weights->generator, weight, P521_SCHNORR_WEIGHT_BYTES);
    if (weights->gives_one_byte) {
        memset(weight, weights->byte, P521_SCHNORR_WEIGHT_BYTES);
    }
    return 1;
}

static void test_weights_start(test_weights *weights, uint64_t seed) {
    weights->generator.state = seed;
    weights->draws = 0;
    weights->remaining_draws = SIZE_MAX;
    weights->gives_one_byte = 0;
    weights->byte = 0;
}

/* The scratch space of the tests. */
static void *test_scratch(void) {
    static uint64_t scratch[TEST_SCRATCH_WORDS + 1u];
    return scratch;
}

static p521_schnorr_status test_verify_batch(const test_batch *batch, size_t item_count, test_weights *weights,
                                             p521_schnorr_error_detail *detail) {
    return p521_schnorr_verify_batch(batch->items, item_count, test_draw_weight, weights, test_scratch(),
                                     TEST_SCRATCH_WORDS * 8u, detail);
}

static void test_passing_a_valid_batch_is_accepted(test_context *context) {
    static test_batch batch;
    test_build_batch(context, &batch);
    CHECK(context, p521_schnorr_batch_scratch_bytes(TEST_BATCH_SIZE) <= TEST_SCRATCH_WORDS * 8u);
    for (uint64_t seed = 0; seed < 3u; seed++) {
        test_weights weights;
        test_weights_start(&weights, TEST_SEED + seed);
        CHECK_INTEGER(context, test_verify_batch(&batch, TEST_BATCH_SIZE, &weights, NULL), P521_SCHNORR_OK);
        CHECK_INTEGER(context, weights.draws, TEST_BATCH_SIZE - 1u);
    }
}

/* A valid batch passes by its equation. Verified one by one after a failure, it would pass as well:
 * a fault of the sum would only show as slowness, so it is looked for here. */
static void test_derived_valid_batches_pass_on_the_fast_path(test_context *context) {
    static test_batch batch;
    test_build_batch(context, &batch);
    for (size_t item_count = 1u; item_count <= TEST_BATCH_SIZE; item_count += 3u) {
        p521_batch_layout layout;
        p521_batch_layout_of(&layout, item_count);
        CHECK(context, layout.total_bytes <= TEST_SCRATCH_WORDS * 8u);
        p521_batch_workspace workspace;
        p521_batch_carve(&workspace, test_scratch(), &layout);
        p521_schnorr_error_detail detail;
        CHECK_INTEGER(context, p521_prepare_batch(workspace.prepared, batch.items, item_count, &detail),
                      P521_SCHNORR_OK);
        test_weights weights;
        test_weights_start(&weights, TEST_SEED + 10u + item_count);
        CHECK_INTEGER(context, p521_draw_weights(workspace.prepared, item_count, test_draw_weight, &weights, &detail),
                      P521_SCHNORR_OK);
        CHECK(context, p521_batch_equation_holds(&workspace, item_count));
    }
}

/* The points of a sum. */
typedef enum test_points {
    TEST_RANDOM_POINTS,
    /* P, P + G, P + 2 G: the sums of such points meet the additions that the fast formulas leave out. */
    TEST_POINTS_IN_A_ROW
} test_points;

/* The sum of a batch, computed term by term and by the buckets, for every window. */
static void test_sum_at_every_window(test_context *context, test_points points) {
    static uint64_t
        buckets_storage[(((size_t)1) << (P521_LARGEST_BUCKET_WINDOW - 1u)) * ((sizeof(p521_running_sum) + 7u) / 8u)];
    static p521_term terms[24];
    static p521_term joined[24];
    static int16_t digits[24u * P521_MAX_BUCKET_DIGITS];
    size_t order[24];
    test_generator generator = {TEST_SEED + 40u};
    p521_jacobian_point expected;
    p521_jacobian_infinity(&expected);
    p521_scalar scalar;
    for (size_t i = 0; i < 24u; i++) {
        unsigned char bytes[P521_SCALAR_BYTES];
        if (points == TEST_POINTS_IN_A_ROW && i > 0) {
            p521_scalar_add(&scalar, &scalar, &P521_SCALAR_ONE);
        } else {
            test_random_scalar(&generator, &scalar, bytes);
        }
        CHECK(context, p521_multiply_generator_secret(&terms[i].point, &scalar));
        p521_encode_point(terms[i].encoding, &terms[i].point);
        test_random_scalar(&generator, &terms[i].scalar, bytes);
        p521_scalar product;
        p521_scalar_mul(&product, &scalar, &terms[i].scalar);
        p521_jacobian_point term;
        p521_multiply_generator_public(&term, &product);
        p521_jacobian_add_checked(&expected, &expected, &term);
    }
    p521_multiscalar_workspace workspace;
    workspace.order = order;
    workspace.joined = joined;
    workspace.digits = digits;
    workspace.buckets = (p521_running_sum *)(void *)buckets_storage;
    workspace.bucket_capacity = ((size_t)1) << (P521_LARGEST_BUCKET_WINDOW - 1u);
    CHECK_INTEGER(context, p521_join_equal_points(&workspace, terms, 24u), 24u);
    for (unsigned window = P521_SMALLEST_BUCKET_WINDOW; window <= P521_LARGEST_BUCKET_WINDOW; window++) {
        p521_jacobian_point sum;
        p521_sum_joined_terms(&sum, &workspace, 24u, window);
        CHECK(context, p521_jacobian_equals(&sum, &expected));
    }
}

/* 2^exponent. */
static void test_power_of_two(p521_scalar *scalar, unsigned exponent) {
    p521_scalar_copy(scalar, &P521_SCALAR_ONE);
    for (unsigned i = 0; i < exponent; i++) {
        p521_scalar_add(scalar, scalar, scalar);
    }
}

/* The first window gives G, which the doublings bring to Q = 2^c G; the second window gives Q. The two are then the
 * same point, which the fast addition cannot add. */
static void test_derived_a_sum_that_meets_the_next_window_is_right(test_context *context) {
    static p521_term terms[2];
    static int16_t digits[2u * P521_MAX_BUCKET_DIGITS];
    static p521_running_sum buckets[((size_t)1) << (P521_LARGEST_BUCKET_WINDOW - 1u)];
    size_t order[2] = {0, 1u};
    p521_multiscalar_workspace workspace;
    workspace.order = order;
    workspace.joined = terms;
    workspace.digits = digits;
    workspace.buckets = buckets;
    workspace.bucket_capacity = ((size_t)1) << (P521_LARGEST_BUCKET_WINDOW - 1u);
    CHECK(context, p521_multiply_generator_secret(&terms[0].point, &P521_SCALAR_ONE));
    p521_scalar_copy(&terms[1].scalar, &P521_SCALAR_ONE);
    for (unsigned window = P521_SMALLEST_BUCKET_WINDOW; window <= P521_LARGEST_BUCKET_WINDOW; window++) {
        test_power_of_two(&terms[0].scalar, window);
        CHECK(context, p521_multiply_generator_secret(&terms[1].point, &terms[0].scalar));
        p521_scalar twice;
        test_power_of_two(&twice, window + 1u);
        p521_jacobian_point expected;
        p521_multiply_generator_public(&expected, &twice);
        p521_jacobian_point sum;
        p521_sum_joined_terms(&sum, &workspace, 2u, window);
        CHECK(context, p521_jacobian_equals(&sum, &expected));
    }
}

static void test_derived_every_bucket_window_gives_the_same_sum(test_context *context) {
    test_sum_at_every_window(context, TEST_RANDOM_POINTS);
}

/* Without the additions done again, the batch goes through its signatures one by one, and takes two and a half times
 * as long, without a word. */
static void test_derived_keys_that_follow_each_other_have_the_same_sum(test_context *context) {
    test_sum_at_every_window(context, TEST_POINTS_IN_A_ROW);
}

static void test_breaking_the_first_invalid_signature_is_named_with_its_error(test_context *context) {
    static test_batch batch;
    test_build_batch(context, &batch);
    batch.cases[41].message[0] ^= 1u;
    batch.cases[57].signature[0] = (unsigned char)(batch.cases[57].signature[0] | 0x10u);
    test_weights weights;
    test_weights_start(&weights, TEST_SEED);
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context, test_verify_batch(&batch, TEST_BATCH_SIZE, &weights, &detail),
                  P521_SCHNORR_BATCH_INVALID_SIGNATURE);
    CHECK_INTEGER(context, detail.index, 57u);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_SIGNATURE_RESERVED_BITS_SET);
    CHECK_INTEGER(context, detail.first_byte, batch.cases[57].signature[0]);
    CHECK_INTEGER(context, weights.draws, 0);
    batch.cases[57].signature[0] = (unsigned char)(batch.cases[57].signature[0] & ~0x10u);
    CHECK_INTEGER(context, test_verify_batch(&batch, TEST_BATCH_SIZE, &weights, &detail),
                  P521_SCHNORR_BATCH_INVALID_SIGNATURE);
    CHECK_INTEGER(context, detail.index, 41u);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_EQUATION_FAILS);
    CHECK_INTEGER(context, detail.first_byte, 0);
}

/* Two signatures whose errors cancel: s of one is larger by one, s of the other smaller by one.
 * Without weights that nobody can guess, the batch would pass. */
static void test_breaking_two_errors_that_cancel_are_caught(test_context *context) {
    static test_batch batch;
    test_build_batch(context, &batch);
    p521_scalar minus_one;
    p521_scalar_negate(&minus_one, &P521_SCALAR_ONE);
    for (size_t i = 0; i < 2u; i++) {
        p521_signature_parts parts;
        p521_split_signature(&parts, batch.cases[i].signature);
        p521_scalar response;
        CHECK(context, p521_scalar_from_bytes(&response, parts.response));
        p521_scalar_add(&response, &response, i == 0 ? &P521_SCALAR_ONE : &minus_one);
        p521_scalar_to_bytes(parts.response, &response);
        p521_join_signature(batch.cases[i].signature, &parts);
    }
    test_weights weights;
    test_weights_start(&weights, TEST_SEED);
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context, test_verify_batch(&batch, TEST_BATCH_SIZE, &weights, &detail),
                  P521_SCHNORR_BATCH_INVALID_SIGNATURE);
    CHECK_INTEGER(context, detail.index, 0);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_EQUATION_FAILS);
}

static void test_breaking_empty_batches_and_failing_weight_sources_are_refused(test_context *context) {
    static test_batch batch;
    test_build_batch(context, &batch);
    test_weights weights;
    test_weights_start(&weights, TEST_SEED);
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context, test_verify_batch(&batch, 0, &weights, &detail), P521_SCHNORR_BATCH_EMPTY);
    weights.remaining_draws = 5u;
    CHECK_INTEGER(context, test_verify_batch(&batch, TEST_BATCH_SIZE, &weights, &detail),
                  P521_SCHNORR_BATCH_WEIGHT_SOURCE_FAILED);
    CHECK_INTEGER(context, detail.index, 6u);
    /* Zero, then 2^521 - 1, which is above n: neither is a weight. */
    test_weights_start(&weights, TEST_SEED);
    weights.gives_one_byte = 1;
    CHECK_INTEGER(context, test_verify_batch(&batch, TEST_BATCH_SIZE, &weights, &detail),
                  P521_SCHNORR_BATCH_WEIGHT_OUT_OF_RANGE);
    CHECK_INTEGER(context, detail.index, 1u);
    weights.byte = 0xffu;
    CHECK_INTEGER(context, test_verify_batch(&batch, TEST_BATCH_SIZE, &weights, &detail),
                  P521_SCHNORR_BATCH_WEIGHT_OUT_OF_RANGE);
    CHECK_INTEGER(context, detail.index, 1u);
}

static void test_breaking_a_small_or_misaligned_scratch_space_is_refused(test_context *context) {
    static test_batch batch;
    test_build_batch(context, &batch);
    test_weights weights;
    test_weights_start(&weights, TEST_SEED);
    unsigned char *scratch = (unsigned char *)test_scratch();
    size_t needed_bytes = p521_schnorr_batch_scratch_bytes(TEST_BATCH_SIZE);
    CHECK_INTEGER(context,
                  p521_schnorr_verify_batch(batch.items, TEST_BATCH_SIZE, test_draw_weight, &weights, scratch,
                                            needed_bytes - 1u, NULL),
                  P521_SCHNORR_BATCH_SCRATCH_TOO_SMALL);
    CHECK_INTEGER(
        context,
        p521_schnorr_verify_batch(batch.items, TEST_BATCH_SIZE, test_draw_weight, &weights, NULL, needed_bytes, NULL),
        P521_SCHNORR_BATCH_SCRATCH_TOO_SMALL);
    for (size_t offset = 1u; offset < 8u; offset++) {
        CHECK_INTEGER(context,
                      p521_schnorr_verify_batch(batch.items, TEST_BATCH_SIZE, test_draw_weight, &weights,
                                                &scratch[offset], needed_bytes, NULL),
                      P521_SCHNORR_BATCH_SCRATCH_MISALIGNED);
    }
    CHECK_INTEGER(context, weights.draws, 0);
    /* Exactly the space asked for, 8 bytes further: accepted. */
    CHECK_INTEGER(context,
                  p521_schnorr_verify_batch(batch.items, TEST_BATCH_SIZE, test_draw_weight, &weights, &scratch[8],
                                            needed_bytes, NULL),
                  P521_SCHNORR_OK);
}

static void test_breaking_a_key_never_read_is_named_in_a_batch(test_context *context) {
    static test_batch batch;
    test_build_batch(context, &batch);
    static const p521_schnorr_public_key never_read = {{0}, {0}, {0}};
    batch.items[12].public_key = &never_read;
    static const size_t item_counts[2] = {20u, TEST_BATCH_SIZE};
    for (size_t i = 0; i < 2u; i++) {
        test_weights weights;
        test_weights_start(&weights, TEST_SEED);
        p521_schnorr_error_detail detail;
        CHECK_INTEGER(context, test_verify_batch(&batch, item_counts[i], &weights, &detail),
                      P521_SCHNORR_BATCH_INVALID_SIGNATURE);
        CHECK_INTEGER(context, detail.index, 12u);
        CHECK_INTEGER(context, detail.cause, P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);
    }
}

/* What cannot be read is refused before the first draw: a caller's random bytes are not spent on it. */
static void test_breaking_what_cannot_be_read_costs_no_weight(test_context *context) {
    static test_batch batch;
    test_build_batch(context, &batch);
    const p521_schnorr_batch_item good_item = batch.items[TEST_BATCH_SIZE - 1u];
    static const p521_schnorr_public_key never_read = {{0}, {0}, {0}};
    test_weights weights;
    test_weights_start(&weights, TEST_SEED);
    batch.items[TEST_BATCH_SIZE - 1u].public_key = &never_read;
    CHECK_INTEGER(context, test_verify_batch(&batch, TEST_BATCH_SIZE, &weights, NULL),
                  P521_SCHNORR_BATCH_INVALID_SIGNATURE);
    batch.items[TEST_BATCH_SIZE - 1u] = good_item;
    batch.items[TEST_BATCH_SIZE - 1u].signature_length_bytes--;
    CHECK_INTEGER(context, test_verify_batch(&batch, TEST_BATCH_SIZE, &weights, NULL),
                  P521_SCHNORR_BATCH_INVALID_SIGNATURE);
    CHECK_INTEGER(context, weights.draws, 0);
}

/* Below the size from which the equation pays, nothing is drawn and no space is needed. */
static void test_neutral_small_batches_are_verified_one_by_one_without_weights(test_context *context) {
    static test_batch batch;
    test_build_batch(context, &batch);
    test_weights weights;
    test_weights_start(&weights, TEST_SEED);
    CHECK_INTEGER(context,
                  p521_schnorr_verify_batch(batch.items, P521_SMALLEST_BATCH_FOR_THE_EQUATION - 1u, test_draw_weight,
                                            &weights, NULL, 0, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, weights.draws, 0);
}

/* The header: "faster than one by one from 64 signatures on". The equation draws a number for each but the first. */
static void test_derived_a_batch_of_exactly_64_goes_through_the_equation(test_context *context) {
    static test_batch batch;
    test_build_batch(context, &batch);
    test_weights weights;
    test_weights_start(&weights, TEST_SEED + 21u);
    CHECK_INTEGER(context, test_verify_batch(&batch, 64u, &weights, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, weights.draws, 63u);
}

/* One key that signed every message: its terms become one, and the batch still holds. */
static void test_inverse_repeated_keys_merge_and_the_batch_still_holds(test_context *context) {
    static test_batch batch;
    test_build_batch(context, &batch);
    for (size_t i = 1; i < TEST_BATCH_SIZE; i++) {
        unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES];
        memset(auxiliary, (int)i, sizeof(auxiliary));
        CHECK_INTEGER(context,
                      p521_schnorr_sign(&batch.cases[0].secret_key, batch.cases[i].message,
                                        sizeof(batch.cases[i].message), auxiliary, batch.cases[i].signature, NULL),
                      P521_SCHNORR_OK);
        batch.items[i].public_key = p521_schnorr_secret_key_public_key(&batch.cases[0].secret_key);
    }
    p521_batch_layout layout;
    p521_batch_layout_of(&layout, TEST_BATCH_SIZE);
    p521_batch_workspace workspace;
    p521_batch_carve(&workspace, test_scratch(), &layout);
    p521_schnorr_error_detail detail;
    test_weights weights;
    test_weights_start(&weights, TEST_SEED + 20u);
    CHECK_INTEGER(context, p521_prepare_batch(workspace.prepared, batch.items, TEST_BATCH_SIZE, &detail),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_draw_weights(workspace.prepared, TEST_BATCH_SIZE, test_draw_weight, &weights, &detail),
                  P521_SCHNORR_OK);
    CHECK(context, p521_batch_equation_holds(&workspace, TEST_BATCH_SIZE));
    CHECK_INTEGER(context, p521_join_equal_points(&workspace.multiscalar, workspace.terms, 2u * TEST_BATCH_SIZE),
                  TEST_BATCH_SIZE + 1u);
    CHECK_INTEGER(context, test_verify_batch(&batch, TEST_BATCH_SIZE, &weights, NULL), P521_SCHNORR_OK);
}

/* The space grows with the batch, and a batch that cannot be counted asks for SIZE_MAX. */
static void test_derived_the_scratch_space_never_wraps(test_context *context) {
    size_t previous_bytes = p521_schnorr_batch_scratch_bytes(0);
    for (size_t item_count = 1u; item_count < SIZE_MAX / 2u; item_count *= 2u) {
        size_t needed_bytes = p521_schnorr_batch_scratch_bytes(item_count);
        CHECK(context, needed_bytes > previous_bytes || needed_bytes == SIZE_MAX);
        CHECK(context, needed_bytes == SIZE_MAX || needed_bytes / 1000u >= item_count);
        previous_bytes = needed_bytes;
    }
    CHECK(context, p521_schnorr_batch_scratch_bytes(SIZE_MAX) == SIZE_MAX);
    CHECK(context, p521_schnorr_batch_scratch_bytes(SIZE_MAX / 2u + 1u) == SIZE_MAX);
    CHECK(context, p521_schnorr_batch_scratch_bytes(SIZE_MAX / 1000u) == SIZE_MAX);
}

#endif
