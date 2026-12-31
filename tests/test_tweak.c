/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The tests of the tweaks (p521_schnorr_tweak.h). The build defines P521_SCHNORR_MODULE_TWEAK for this
 * program, whether or not the library has the module. Usage: test_tweak [part of the names of the tests]
 */

/* The search of the stack (test_secrets.h) chooses the stack of a thread. */
#if defined(__unix__) || defined(__APPLE__)
#define _XOPEN_SOURCE 700
#endif

#include "support/library_source.h"

#include "published_parameters.h"
#include "support/test_framework.h"
#include "test_secrets.h"
#include "test_support.h"

#define TWEAKS_FILE P521_SCHNORR_TEST_DATA_DIRECTORY "/tweaks.txt"
#define TWEAK_VECTOR_COUNT 32u
#define TWEAK_ROUNDS 16u

/* The values of a line of tweaks.txt, after its name. */
enum {
    TWEAK_INTERNAL_SECRET,
    TWEAK_DATA,
    TWEAK_INTERNAL_KEY,
    TWEAK_COMMITTED_KEY,
    TWEAK_COMMITTED_SECRET,
    TWEAK_VALUE_COUNT
};

/* A key and some data, drawn from a seed, and the committed keys of both sides. */
typedef struct tweak_case {
    p521_schnorr_secret_key internal_secret;
    p521_schnorr_public_key internal_key;
    unsigned char data[40];
    p521_schnorr_secret_key committed_secret;
    p521_schnorr_public_key committed_key;
} tweak_case;

static void tweak_make_case(test_context *context, tweak_case *made, uint64_t seed) {
    test_generator generator = {seed};
    test_random_key(context, &generator, &made->internal_secret);
    made->internal_key = *p521_schnorr_secret_key_public_key(&made->internal_secret);
    test_fill(&generator, made->data, sizeof(made->data));
    CHECK_INTEGER(context,
                  p521_schnorr_secret_key_commit(&made->committed_secret, &made->internal_secret, made->data,
                                                 sizeof(made->data), NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(
        context,
        p521_schnorr_public_key_commit(&made->committed_key, &made->internal_key, made->data, sizeof(made->data), NULL),
        P521_SCHNORR_OK);
}

static void tweak_check_key_bytes(test_context *context, const p521_schnorr_public_key *public_key,
                                  const unsigned char expected[P521_SCHNORR_PUBLIC_KEY_BYTES]) {
    unsigned char bytes[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(public_key, bytes);
    CHECK_BYTES(context, bytes, expected, sizeof(bytes));
}

static void tweak_check_secret_bytes(test_context *context, const p521_schnorr_secret_key *secret_key,
                                     const unsigned char expected[P521_SCHNORR_SECRET_KEY_BYTES]) {
    p521_scalar secret;
    p521_copy_words(secret.limbs, secret_key->internal_secret_words, P521_LIMB_COUNT);
    unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES];
    p521_scalar_to_bytes(bytes, &secret);
    CHECK_BYTES(context, bytes, expected, sizeof(bytes));
}

static int tweak_same_public_key(const p521_schnorr_public_key *left, const p521_schnorr_public_key *right) {
    unsigned char left_bytes[P521_SCHNORR_PUBLIC_KEY_BYTES];
    unsigned char right_bytes[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(left, left_bytes);
    p521_schnorr_public_key_serialize(right, right_bytes);
    return memcmp(left_bytes, right_bytes, sizeof(left_bytes)) == 0;
}

static int tweak_same_secret_key(const p521_schnorr_secret_key *left, const p521_schnorr_secret_key *right) {
    return memcmp(left->internal_secret_words, right->internal_secret_words, sizeof(left->internal_secret_words)) ==
               0 &&
           tweak_same_public_key(p521_schnorr_secret_key_public_key(left), p521_schnorr_secret_key_public_key(right));
}

/* Every field; the bytes that the compiler leaves after the last one hold nothing. */
static void tweak_check_public_zeroed(test_context *context, const p521_schnorr_public_key *public_key) {
    CHECK_INTEGER(context, test_nonzero_length(public_key->internal_x_words, sizeof(public_key->internal_x_words)), 0);
    CHECK_INTEGER(context, test_nonzero_length(public_key->internal_y_words, sizeof(public_key->internal_y_words)), 0);
    CHECK_INTEGER(context, test_nonzero_length(public_key->internal_encoding, sizeof(public_key->internal_encoding)),
                  0);
}

static void tweak_check_secret_zeroed(test_context *context, const p521_schnorr_secret_key *secret_key) {
    CHECK_INTEGER(context, test_nonzero_length(secret_key, sizeof(*secret_key)), 0);
}

/* ---- Passing. */

static void tweak_check_vector(test_context *context, const test_vector *vector) {
    const test_value *values = vector->values;
    p521_schnorr_secret_key internal_secret;
    CHECK_INTEGER(context,
                  p521_schnorr_secret_key_parse(&internal_secret, values[TWEAK_INTERNAL_SECRET].bytes,
                                                values[TWEAK_INTERNAL_SECRET].length, NULL),
                  P521_SCHNORR_OK);
    const p521_schnorr_public_key *internal_key = p521_schnorr_secret_key_public_key(&internal_secret);
    tweak_check_key_bytes(context, internal_key, values[TWEAK_INTERNAL_KEY].bytes);

    const test_value *data = &values[TWEAK_DATA];
    p521_schnorr_public_key committed_key;
    CHECK_INTEGER(context,
                  p521_schnorr_public_key_commit(&committed_key, internal_key, data->bytes, data->length, NULL),
                  P521_SCHNORR_OK);
    tweak_check_key_bytes(context, &committed_key, values[TWEAK_COMMITTED_KEY].bytes);
    CHECK_INTEGER(context,
                  p521_schnorr_commitment_verify(&committed_key, internal_key, data->bytes, data->length, NULL),
                  P521_SCHNORR_OK);

    p521_schnorr_secret_key committed_secret;
    CHECK_INTEGER(context,
                  p521_schnorr_secret_key_commit(&committed_secret, &internal_secret, data->bytes, data->length, NULL),
                  P521_SCHNORR_OK);
    tweak_check_secret_bytes(context, &committed_secret, values[TWEAK_COMMITTED_SECRET].bytes);
}

static void test_passing_every_commitment_of_the_reference_is_reproduced(test_context *context) {
    test_for_each_vector(context, TWEAKS_FILE, TWEAK_VECTOR_COUNT, TWEAK_VALUE_COUNT, tweak_check_vector);
}

static void test_passing_a_committed_key_signs_like_any_other(test_context *context) {
    tweak_case made;
    tweak_make_case(context, &made, TEST_SEED + 200u);
    const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {7u};
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    CHECK_INTEGER(context,
                  p521_schnorr_sign(&made.committed_secret, made.data, sizeof(made.data), auxiliary, signature, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(
        context,
        p521_schnorr_verify(&made.committed_key, made.data, sizeof(made.data), signature, sizeof(signature), NULL),
        P521_SCHNORR_OK);
    CHECK_INTEGER(
        context,
        p521_schnorr_verify(&made.internal_key, made.data, sizeof(made.data), signature, sizeof(signature), NULL),
        P521_SCHNORR_EQUATION_FAILS);
}

/* d = 5 and t = 7 give 12, on both sides. */
static void test_passing_a_raw_tweak_adds_a_number(test_context *context) {
    unsigned char five[P521_NUMBER_BYTES];
    unsigned char seven[P521_NUMBER_BYTES];
    unsigned char twelve[P521_NUMBER_BYTES];
    test_small_number(five, 5u);
    test_small_number(seven, 7u);
    test_small_number(twelve, 12u);
    p521_schnorr_secret_key secret_key;
    p521_schnorr_secret_key expected_key;
    CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&secret_key, five, sizeof(five), NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&expected_key, twelve, sizeof(twelve), NULL), P521_SCHNORR_OK);
    p521_schnorr_public_key public_key;
    CHECK_INTEGER(context,
                  p521_schnorr_public_key_add_raw_tweak(&public_key, p521_schnorr_secret_key_public_key(&secret_key),
                                                        seven, NULL),
                  P521_SCHNORR_OK);
    tweak_check_key_bytes(context, &public_key, expected_key.internal_public_key.internal_encoding);
    CHECK_INTEGER(context, p521_schnorr_secret_key_add_raw_tweak(&secret_key, &secret_key, seven, NULL),
                  P521_SCHNORR_OK);
    tweak_check_secret_bytes(context, &secret_key, twelve);
}

/* ---- Breaking. */

static void test_breaking_other_data_or_another_key_does_not_match(test_context *context) {
    tweak_case made;
    tweak_case other;
    tweak_make_case(context, &made, TEST_SEED + 201u);
    tweak_make_case(context, &other, TEST_SEED + 202u);
    for (size_t bit = 0; bit < 8u * sizeof(made.data); bit++) {
        made.data[bit / 8u] ^= (unsigned char)(1u << (bit % 8u));
        CHECK_INTEGER(
            context,
            p521_schnorr_commitment_verify(&made.committed_key, &made.internal_key, made.data, sizeof(made.data), NULL),
            P521_SCHNORR_COMMITMENT_DOES_NOT_MATCH);
        made.data[bit / 8u] ^= (unsigned char)(1u << (bit % 8u));
    }
    CHECK_INTEGER(context,
                  p521_schnorr_commitment_verify(&made.committed_key, &made.internal_key, made.data,
                                                 sizeof(made.data) - 1u, NULL),
                  P521_SCHNORR_COMMITMENT_DOES_NOT_MATCH);
    CHECK_INTEGER(
        context,
        p521_schnorr_commitment_verify(&made.committed_key, &other.internal_key, made.data, sizeof(made.data), NULL),
        P521_SCHNORR_COMMITMENT_DOES_NOT_MATCH);
    CHECK_INTEGER(
        context,
        p521_schnorr_commitment_verify(&other.committed_key, &made.internal_key, made.data, sizeof(made.data), NULL),
        P521_SCHNORR_COMMITMENT_DOES_NOT_MATCH);
}

/* The refusals of a raw tweak, on both sides, each with zeroes in place of the key. */
static void tweak_check_raw_refusal(test_context *context, const tweak_case *made,
                                    const unsigned char tweak[P521_SCHNORR_TWEAK_BYTES],
                                    p521_schnorr_status expected_status) {
    p521_schnorr_public_key public_key = made->internal_key;
    CHECK_INTEGER(context, p521_schnorr_public_key_add_raw_tweak(&public_key, &made->internal_key, tweak, NULL),
                  expected_status);
    tweak_check_public_zeroed(context, &public_key);
    p521_schnorr_secret_key secret_key = made->internal_secret;
    CHECK_INTEGER(context, p521_schnorr_secret_key_add_raw_tweak(&secret_key, &made->internal_secret, tweak, NULL),
                  expected_status);
    tweak_check_secret_zeroed(context, &secret_key);
}

static void test_breaking_each_raw_tweak_refusal_has_its_status(test_context *context) {
    tweak_case made;
    tweak_make_case(context, &made, TEST_SEED + 203u);
    unsigned char tweak[P521_SCHNORR_TWEAK_BYTES];
    memset(tweak, 0, sizeof(tweak));
    tweak_check_raw_refusal(context, &made, tweak, P521_SCHNORR_TWEAK_ZERO);
    p521_copy_bytes(tweak, PUBLISHED_ORDER_BYTES, sizeof(tweak));
    tweak_check_raw_refusal(context, &made, tweak, P521_SCHNORR_TWEAK_NOT_BELOW_ORDER);
    memset(tweak, 0xff, sizeof(tweak));
    tweak_check_raw_refusal(context, &made, tweak, P521_SCHNORR_TWEAK_NOT_BELOW_ORDER);
    /* n - d. */
    p521_scalar opposite;
    p521_copy_words(opposite.limbs, made.internal_secret.internal_secret_words, P521_LIMB_COUNT);
    p521_scalar_negate(&opposite, &opposite);
    p521_scalar_to_bytes(tweak, &opposite);
    tweak_check_raw_refusal(context, &made, tweak, P521_SCHNORR_TWEAK_CANCELS_THE_KEY);
}

static void test_breaking_a_key_never_read_takes_no_tweak(test_context *context) {
    tweak_case made;
    tweak_make_case(context, &made, TEST_SEED + 204u);
    unsigned char one[P521_NUMBER_BYTES];
    test_small_number(one, 1u);
    p521_schnorr_secret_key cleared_secret;
    p521_schnorr_secret_key_clear(&cleared_secret);
    p521_schnorr_public_key cleared_key;
    memset(&cleared_key, 0, sizeof(cleared_key));
    p521_schnorr_secret_key secret_key = made.internal_secret;
    CHECK_INTEGER(context, p521_schnorr_secret_key_add_raw_tweak(&secret_key, &cleared_secret, one, NULL),
                  P521_SCHNORR_SECRET_KEY_ZERO);
    tweak_check_secret_zeroed(context, &secret_key);
    secret_key = made.internal_secret;
    CHECK_INTEGER(context, p521_schnorr_secret_key_commit(&secret_key, &cleared_secret, NULL, 0, NULL),
                  P521_SCHNORR_SECRET_KEY_ZERO);
    tweak_check_secret_zeroed(context, &secret_key);
    p521_schnorr_public_key public_key = made.internal_key;
    CHECK_INTEGER(context, p521_schnorr_public_key_add_raw_tweak(&public_key, &cleared_key, one, NULL),
                  P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);
    tweak_check_public_zeroed(context, &public_key);
    public_key = made.internal_key;
    CHECK_INTEGER(context, p521_schnorr_public_key_commit(&public_key, &cleared_key, NULL, 0, NULL),
                  P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);
    tweak_check_public_zeroed(context, &public_key);
    CHECK_INTEGER(context, p521_schnorr_commitment_verify(&cleared_key, &made.internal_key, NULL, 0, NULL),
                  P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);
    CHECK_INTEGER(context, p521_schnorr_commitment_verify(&made.committed_key, &cleared_key, NULL, 0, NULL),
                  P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);
}

/* The bytes that a key keeps beside its point are hashed with the data. With a bit lost, they are the key of nobody, and
 * so would be the key that comes out. */
static void test_breaking_a_bit_lost_in_the_bytes_of_a_key_gives_no_tweaked_key(test_context *context) {
    tweak_case made;
    tweak_make_case(context, &made, TEST_SEED + 205u);
    unsigned char one[P521_NUMBER_BYTES];
    test_small_number(one, 1u);
    test_lose_a_bit(&made.internal_secret.internal_public_key);
    test_lose_a_bit(&made.internal_key);
    CHECK_INTEGER(context,
                  p521_schnorr_secret_key_commit(&made.committed_secret, &made.internal_secret, made.data,
                                                 sizeof(made.data), NULL),
                  P521_SCHNORR_COMPUTATION_FAULT);
    tweak_check_secret_zeroed(context, &made.committed_secret);
    CHECK_INTEGER(context,
                  p521_schnorr_secret_key_add_raw_tweak(&made.committed_secret, &made.internal_secret, one, NULL),
                  P521_SCHNORR_COMPUTATION_FAULT);
    CHECK_INTEGER(
        context,
        p521_schnorr_commitment_verify(&made.committed_key, &made.internal_key, made.data, sizeof(made.data), NULL),
        P521_SCHNORR_COMPUTATION_FAULT);
    CHECK_INTEGER(
        context,
        p521_schnorr_public_key_commit(&made.committed_key, &made.internal_key, made.data, sizeof(made.data), NULL),
        P521_SCHNORR_COMPUTATION_FAULT);
    tweak_check_public_zeroed(context, &made.committed_key);
    CHECK_INTEGER(context, p521_schnorr_public_key_add_raw_tweak(&made.committed_key, &made.internal_key, one, NULL),
                  P521_SCHNORR_COMPUTATION_FAULT);

    /* A bit of the point itself: the secret is there, so the key was not cleared. */
    test_lose_a_bit(&made.internal_secret.internal_public_key);
    made.internal_secret.internal_public_key.internal_x_words[2] ^= 1u;
    CHECK_INTEGER(context,
                  p521_schnorr_secret_key_add_raw_tweak(&made.committed_secret, &made.internal_secret, one, NULL),
                  P521_SCHNORR_COMPUTATION_FAULT);
}

/* The sum of a secret that lost a bit and of a tweak is a good key, but not the one of Q: nothing in it would say so. */
static void test_breaking_any_bit_lost_in_the_secret_gives_no_tweaked_key(test_context *context) {
    tweak_case made;
    tweak_make_case(context, &made, TEST_SEED + 207u);
    unsigned char one[P521_NUMBER_BYTES];
    test_small_number(one, 1u);
    for (size_t bit = 0; bit < TEST_SECRET_BITS; bit++) {
        p521_schnorr_secret_key damaged = made.internal_secret;
        test_lose_a_bit_of_the_secret(&damaged, bit);
        p521_schnorr_secret_key tweaked;
        CHECK_INTEGER(context, p521_schnorr_secret_key_commit(&tweaked, &damaged, made.data, sizeof(made.data), NULL),
                      P521_SCHNORR_COMPUTATION_FAULT);
        tweak_check_secret_zeroed(context, &tweaked);
        CHECK_INTEGER(context, p521_schnorr_secret_key_add_raw_tweak(&tweaked, &damaged, one, NULL),
                      P521_SCHNORR_COMPUTATION_FAULT);
        tweak_check_secret_zeroed(context, &tweaked);
    }
}

/* The secret 1 without its bit is zero, and its public key is still there: the key was not cleared. */
static void test_breaking_a_secret_that_became_zero_is_not_a_cleared_key(test_context *context) {
    unsigned char one[P521_NUMBER_BYTES];
    test_small_number(one, 1u);
    p521_schnorr_secret_key secret_key;
    CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&secret_key, one, sizeof(one), NULL), P521_SCHNORR_OK);
    test_lose_a_bit_of_the_secret(&secret_key, 0);
    p521_schnorr_secret_key tweaked;
    CHECK_INTEGER(context, p521_schnorr_secret_key_add_raw_tweak(&tweaked, &secret_key, one, NULL),
                  P521_SCHNORR_COMPUTATION_FAULT);
    tweak_check_secret_zeroed(context, &tweaked);
}

/* ---- Neutral. */

static void test_neutral_the_input_stays_and_the_result_may_replace_it(test_context *context) {
    tweak_case made;
    tweak_make_case(context, &made, TEST_SEED + 205u);
    p521_schnorr_public_key public_key = made.internal_key;
    CHECK_INTEGER(context, p521_schnorr_public_key_commit(&public_key, &public_key, made.data, sizeof(made.data), NULL),
                  P521_SCHNORR_OK);
    CHECK(context, tweak_same_public_key(&public_key, &made.committed_key));
    p521_schnorr_secret_key secret_key = made.internal_secret;
    CHECK_INTEGER(context, p521_schnorr_secret_key_commit(&secret_key, &secret_key, made.data, sizeof(made.data), NULL),
                  P521_SCHNORR_OK);
    CHECK(context, tweak_same_secret_key(&secret_key, &made.committed_secret));
    /* The keys the case was made from are still a pair. */
    CHECK(context,
          tweak_same_public_key(&made.internal_key, p521_schnorr_secret_key_public_key(&made.internal_secret)));
}

static void test_neutral_the_detail_of_a_tweak_is_empty(test_context *context) {
    tweak_case made;
    tweak_make_case(context, &made, TEST_SEED + 206u);
    p521_schnorr_error_detail detail;
    memset(&detail, 0xff, sizeof(detail));
    const unsigned char zero[P521_SCHNORR_TWEAK_BYTES] = {0};
    p521_schnorr_public_key public_key;
    CHECK_INTEGER(context, p521_schnorr_public_key_add_raw_tweak(&public_key, &made.internal_key, zero, &detail),
                  P521_SCHNORR_TWEAK_ZERO);
    CHECK_INTEGER(context, detail.length_bytes, 0);
    CHECK_INTEGER(context, detail.index, 0);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_OK);
    CHECK_INTEGER(context, detail.first_byte, 0);
}

/* ---- Inverse. */

static void test_inverse_a_tweak_and_its_opposite_give_the_key_back(test_context *context) {
    test_generator generator = {TEST_SEED + 207u};
    for (unsigned round = 0; round < TWEAK_ROUNDS; round++) {
        tweak_case made;
        tweak_make_case(context, &made, TEST_SEED + 300u + round);
        p521_scalar tweak;
        unsigned char tweak_bytes[P521_SCHNORR_TWEAK_BYTES];
        test_random_scalar(&generator, &tweak, tweak_bytes);
        p521_scalar opposite;
        p521_scalar_negate(&opposite, &tweak);
        unsigned char opposite_bytes[P521_SCHNORR_TWEAK_BYTES];
        p521_scalar_to_bytes(opposite_bytes, &opposite);

        p521_schnorr_public_key public_key;
        CHECK_INTEGER(context,
                      p521_schnorr_public_key_add_raw_tweak(&public_key, &made.internal_key, tweak_bytes, NULL),
                      P521_SCHNORR_OK);
        CHECK(context, !tweak_same_public_key(&public_key, &made.internal_key));
        CHECK_INTEGER(context, p521_schnorr_public_key_add_raw_tweak(&public_key, &public_key, opposite_bytes, NULL),
                      P521_SCHNORR_OK);
        CHECK(context, tweak_same_public_key(&public_key, &made.internal_key));

        p521_schnorr_secret_key secret_key;
        CHECK_INTEGER(context,
                      p521_schnorr_secret_key_add_raw_tweak(&secret_key, &made.internal_secret, tweak_bytes, NULL),
                      P521_SCHNORR_OK);
        CHECK_INTEGER(context, p521_schnorr_secret_key_add_raw_tweak(&secret_key, &secret_key, opposite_bytes, NULL),
                      P521_SCHNORR_OK);
        CHECK(context, tweak_same_secret_key(&secret_key, &made.internal_secret));
    }
}

/* ---- Derived. */

static void test_derived_both_sides_reach_the_same_key(test_context *context) {
    for (unsigned round = 0; round < TWEAK_ROUNDS; round++) {
        tweak_case made;
        tweak_make_case(context, &made, TEST_SEED + 400u + round);
        CHECK(context,
              tweak_same_public_key(&made.committed_key, p521_schnorr_secret_key_public_key(&made.committed_secret)));
    }
}

/* P + P is a doubling, which the plain addition leaves out: t = d. */
static void test_derived_a_tweak_equal_to_the_secret_doubles_the_key(test_context *context) {
    tweak_case made;
    tweak_make_case(context, &made, TEST_SEED + 208u);
    p521_scalar secret;
    p521_copy_words(secret.limbs, made.internal_secret.internal_secret_words, P521_LIMB_COUNT);
    unsigned char tweak[P521_SCHNORR_TWEAK_BYTES];
    p521_scalar_to_bytes(tweak, &secret);
    p521_schnorr_public_key public_key;
    p521_schnorr_secret_key secret_key;
    CHECK_INTEGER(context, p521_schnorr_public_key_add_raw_tweak(&public_key, &made.internal_key, tweak, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_secret_key_add_raw_tweak(&secret_key, &made.internal_secret, tweak, NULL),
                  P521_SCHNORR_OK);
    CHECK(context, tweak_same_public_key(&public_key, p521_schnorr_secret_key_public_key(&secret_key)));
}

/* Our profile shares no hash with the draft: the same fields under the other name give another number. */
static void test_derived_the_commitment_is_not_a_hash_of_the_draft(test_context *context) {
    tweak_case made;
    tweak_make_case(context, &made, TEST_SEED + 209u);
    const p521_byte_span data = {made.data, sizeof(made.data)};
    p521_scalar tweak;
    p521_commitment_tweak(&tweak, made.internal_key.internal_encoding, &data);
    const p521_byte_span inputs[2] = {{made.internal_key.internal_encoding, P521_POINT_BYTES},
                                      {made.data, sizeof(made.data)}};
    unsigned char draw[P521_SCALAR_DRAW_BYTES];
    p521_hash_fields(&P521_COMMITMENT_TAG, inputs, 2u, draw, sizeof(draw));
    p521_scalar draft_scalar;
    p521_scalar_from_draw(&draft_scalar, draw);
    CHECK(context, memcmp(&tweak, &draft_scalar, sizeof(tweak)) != 0);
}

#ifdef TEST_CAN_SEARCH_THE_STACK

/* What the thread that tweaks a secret key reads and writes. */
typedef struct tweak_call {
    tweak_case made;
    unsigned char tweak[P521_SCHNORR_TWEAK_BYTES];
    p521_schnorr_secret_key result;
    p521_schnorr_public_key public_result;
    p521_schnorr_status status;
} tweak_call;

static void tweak_call_commit(void *argument) {
    tweak_call *call = (tweak_call *)argument;
    call->status = p521_schnorr_secret_key_commit(&call->result, &call->made.internal_secret, call->made.data,
                                                  sizeof(call->made.data), NULL);
}

static void tweak_call_raw(void *argument) {
    tweak_call *call = (tweak_call *)argument;
    call->status = p521_schnorr_secret_key_add_raw_tweak(&call->result, &call->made.internal_secret, call->tweak, NULL);
}

/* Both secrets, and the tweak: with the tweaked secret, it gives the first one. */
static void tweak_check_no_trace(test_context *context, tweak_call *call, void (*function)(void *argument),
                                 const p521_scalar *tweak) {
    static test_needles needles;
    p521_scalar secret;
    p521_scalar tweaked_secret;
    p521_copy_words(secret.limbs, call->made.internal_secret.internal_secret_words, P521_LIMB_COUNT);
    p521_scalar_add(&tweaked_secret, &secret, tweak);
    needles.count = 0;
    test_add_scalar(&needles, &secret, "the internal secret");
    test_add_scalar(&needles, tweak, "the tweak");
    test_add_scalar(&needles, &tweaked_secret, "the tweaked secret");
    test_add_scalar_minus_order(&needles, tweak);
    CHECK(context, test_run_on_the_stack(function, call));
    CHECK_INTEGER(context, call->status, P521_SCHNORR_OK);
    CHECK(context, test_stack_is_written_over());
    CHECK_INTEGER(context, test_search_what_is_left(&needles, 1), 0);
}

static void tweak_call_commit_public(void *argument) {
    tweak_call *call = (tweak_call *)argument;
    call->status = p521_schnorr_public_key_commit(&call->public_result, &call->made.internal_key, call->made.data,
                                                  sizeof(call->made.data), NULL);
}

static void test_derived_tweaking_a_secret_key_leaves_nothing_on_its_stack(test_context *context) {
    static tweak_call call;
    tweak_make_case(context, &call.made, TEST_SEED + 210u);
    const p521_byte_span data = {call.made.data, sizeof(call.made.data)};
    p521_scalar tweak;
    p521_commitment_tweak(&tweak, call.made.internal_key.internal_encoding, &data);
    tweak_check_no_trace(context, &call, tweak_call_commit, &tweak);
    /* The data may still be private: the public side leaves no trace of the tweak either. */
    tweak_check_no_trace(context, &call, tweak_call_commit_public, &tweak);
    test_generator generator = {TEST_SEED + 211u};
    test_random_scalar(&generator, &tweak, call.tweak);
    tweak_check_no_trace(context, &call, tweak_call_raw, &tweak);
}

#endif

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_every_commitment_of_the_reference_is_reproduced),
        TEST_CASE(test_passing_a_committed_key_signs_like_any_other),
        TEST_CASE(test_passing_a_raw_tweak_adds_a_number),
        TEST_CASE(test_breaking_other_data_or_another_key_does_not_match),
        TEST_CASE(test_breaking_each_raw_tweak_refusal_has_its_status),
        TEST_CASE(test_breaking_a_key_never_read_takes_no_tweak),
        TEST_CASE(test_breaking_a_bit_lost_in_the_bytes_of_a_key_gives_no_tweaked_key),
        TEST_CASE(test_breaking_any_bit_lost_in_the_secret_gives_no_tweaked_key),
        TEST_CASE(test_breaking_a_secret_that_became_zero_is_not_a_cleared_key),
        TEST_CASE(test_neutral_the_input_stays_and_the_result_may_replace_it),
        TEST_CASE(test_neutral_the_detail_of_a_tweak_is_empty),
        TEST_CASE(test_inverse_a_tweak_and_its_opposite_give_the_key_back),
        TEST_CASE(test_derived_both_sides_reach_the_same_key),
        TEST_CASE(test_derived_a_tweak_equal_to_the_secret_doubles_the_key),
        TEST_CASE(test_derived_the_commitment_is_not_a_hash_of_the_draft),
#ifdef TEST_CAN_SEARCH_THE_STACK
        TEST_CASE(test_derived_tweaking_a_secret_key_leaves_nothing_on_its_stack),
#endif
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("test_tweak", cases, TEST_CASE_COUNT(cases), filter);
}
