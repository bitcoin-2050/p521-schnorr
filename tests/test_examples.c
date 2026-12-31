/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * What the examples leave behind. People copy them, so they are held to the rule of the library: the function
 * that makes a secret key, and those that sign with it, run on a stack of ours, which is then searched for the
 * key. The random bytes come from here, so that the search knows them.
 */

/* The search of the stack (test_secrets.h) chooses the stack of a thread. */
#if defined(__unix__) || defined(__APPLE__)
#define _XOPEN_SOURCE 700
#endif

#include "../src/p521_schnorr.c"
#include "../src/p521_schnorr_status_text.c"

#include <stddef.h>

#include "published_parameters.h"
#include "support/test_framework.h"
#include "test_secrets.h"
#include "test_support.h"

/* The most that one program asks for: a key and a nonce for each of two members. */
#define TEST_DRAW_COUNT 4u

/* The bytes the examples receive, one draw after the other; a draw that is not there is a failure. */
typedef struct test_random_source {
    unsigned char draws[TEST_DRAW_COUNT][P521_SCHNORR_SECRET_KEY_BYTES];
    size_t draw_count;
    size_t next_draw;
    /* What the system gave before it failed. */
    int is_failure_partial;
} test_random_source;

static test_random_source test_source;

/* Takes the place of examples/random_bytes.h, whose guard is defined here. */
#define EXAMPLES_RANDOM_BYTES_H
/* Never inlined, as a call to the system is not: the compiler must believe that the bytes are written. */
static P521_NEVER_INLINE int random_bytes(unsigned char *bytes, size_t length) {
    size_t draw = test_source.next_draw;
    if (draw >= test_source.draw_count) {
        if (test_source.is_failure_partial) {
            memcpy(bytes, test_source.draws[0], length / 2u);
        }
        return 0;
    }
    test_source.next_draw++;
    memcpy(bytes, test_source.draws[draw], length);
    return 1;
}

#include "../examples/random_secret_key.h"

/* The same function, with its wipe taken out. */
#undef EXAMPLES_RANDOM_SECRET_KEY_H
#define make_secret_key test_make_secret_key_without_wiping
#define p521_schnorr_wipe(secret, length_bytes) ((void)(secret), (void)(length_bytes))
#include "../examples/random_secret_key.h"
#undef make_secret_key
#undef p521_schnorr_wipe

/* The two programs, whose main functions become functions of this one. */
static int test_sign_and_verify_main(void);
static int test_verify_many_main(void);
#define main test_sign_and_verify_main
#include "../examples/sign_and_verify.c"
#undef main
#define main test_verify_many_main
#include "../examples/verify_many.c"
#undef main

/* The members of the program that signs together are its own: their keys show where they are. */
#define TEST_MEMBER_COUNT 2u
static p521_schnorr_secret_key *test_member_keys[TEST_MEMBER_COUNT];
static size_t test_member_key_count;

static int test_make_the_key_of_a_member(p521_schnorr_secret_key *secret_key) {
    if (test_member_key_count == TEST_MEMBER_COUNT) {
        return 0;
    }
    test_member_keys[test_member_key_count] = secret_key;
    test_member_key_count++;
    return make_secret_key(secret_key);
}

static int test_sign_together_main(void);
#define make_secret_key test_make_the_key_of_a_member
#define main test_sign_together_main
#include "../examples/sign_together.c"
#undef main
#undef make_secret_key

/* What the thread reads and writes. */
typedef struct test_example_call {
    int (*make)(p521_schnorr_secret_key *secret_key);
    p521_schnorr_secret_key secret_key;
    signed_message made;
    int is_made;
} test_example_call;

/* A source with one good key, then zeroes, and the values that must not stay. */
static void test_give_one_key(test_needles *needles, uint64_t seed) {
    test_generator generator = {seed};
    p521_scalar scalar;
    memset(&test_source, 0, sizeof(test_source));
    test_random_scalar(&generator, &scalar, test_source.draws[0]);
    test_source.draw_count = 1u;
    needles->count = 0;
    test_add_scalar(needles, &scalar, "the secret key");
}

static void test_passing_the_key_of_the_examples_is_the_one_drawn(test_context *context) {
    static test_needles needles;
    test_give_one_key(&needles, TEST_SEED + 200u);
    p521_schnorr_secret_key made;
    p521_schnorr_secret_key expected;
    CHECK(context, make_secret_key(&made));
    CHECK_INTEGER(context,
                  p521_schnorr_secret_key_parse(&expected, test_source.draws[0], P521_SCHNORR_SECRET_KEY_BYTES, NULL),
                  P521_SCHNORR_OK);
    CHECK(context,
          memcmp(made.internal_secret_words, expected.internal_secret_words, sizeof(made.internal_secret_words)) == 0);
    CHECK(context, memcmp(made.internal_public_key.internal_encoding, expected.internal_public_key.internal_encoding,
                          P521_SCHNORR_PUBLIC_KEY_BYTES) == 0);
}

/* 2^521 - 1 is not below n: the function draws again. */
static void test_passing_a_refused_draw_is_drawn_again(test_context *context) {
    static test_needles needles;
    test_give_one_key(&needles, TEST_SEED + 201u);
    memcpy(test_source.draws[1], test_source.draws[0], sizeof(test_source.draws[1]));
    memset(test_source.draws[0], 0xff, sizeof(test_source.draws[0]));
    test_source.draw_count = 2u;
    p521_schnorr_secret_key made;
    CHECK(context, make_secret_key(&made));
    CHECK_INTEGER(context, test_source.next_draw, 2u);
}

/* The two programs work with these random bytes as with those of the system. */
static void test_passing_the_programs_succeed(test_context *context) {
    static test_needles needles;
    test_give_one_key(&needles, TEST_SEED + 202u);
    test_source.draw_count = 2u;
    CHECK_INTEGER(context, test_sign_and_verify_main(), EXIT_SUCCESS);
}

/* Without random bytes, a program says so and stops: it never signs with others. */
static void test_breaking_a_program_without_random_bytes_fails(test_context *context) {
    memset(&test_source, 0, sizeof(test_source));
    CHECK_INTEGER(context, test_sign_and_verify_main(), EXIT_FAILURE);
    CHECK_INTEGER(context, test_verify_many_main(), EXIT_FAILURE);
}

/* The exchange stops at each of its draws, then goes to its end: a key once, or a nonce that signed nothing, would
 * stay in the memory of the program. */
static void test_breaking_an_exchange_that_stops_leaves_no_key_and_no_nonce(test_context *context) {
    for (size_t draw_count = 0; draw_count <= TEST_DRAW_COUNT; draw_count++) {
        test_generator generator = {TEST_SEED + 250u + draw_count};
        memset(&test_source, 0, sizeof(test_source));
        for (size_t draw = 0; draw < TEST_DRAW_COUNT; draw++) {
            test_fill(&generator, test_source.draws[draw], sizeof(test_source.draws[draw]));
        }
        test_source.draw_count = draw_count;
        test_member_key_count = 0;
        CHECK_INTEGER(context, test_sign_together_main(), draw_count == TEST_DRAW_COUNT ? EXIT_SUCCESS : EXIT_FAILURE);
        CHECK_INTEGER(context, test_source.next_draw, draw_count);
        CHECK(context, test_member_key_count > 0);
        for (size_t place = 0; place < test_member_key_count; place++) {
            const void *start = (const unsigned char *)test_member_keys[place] - offsetof(member, secret_key);
            const member *signer = (const member *)start;
            CHECK_INTEGER(context, test_nonzero_length(&signer->secret_key, sizeof(signer->secret_key)), 0);
            CHECK_INTEGER(context, test_nonzero_length(&signer->secret_nonce, sizeof(signer->secret_nonce)), 0);
        }
    }
}

static void test_neutral_wiping_your_bytes_changes_no_other(test_context *context) {
    unsigned char bytes[48];
    memset(bytes, 0xa5, sizeof(bytes));
    p521_schnorr_wipe(&bytes[8], 32u);
    p521_schnorr_wipe(&bytes[4], 0);
    p521_schnorr_wipe(NULL, 0);
    for (size_t i = 0; i < sizeof(bytes); i++) {
        CHECK_INTEGER(context, bytes[i], i >= 8u && i < 40u ? 0 : 0xa5);
    }
}

#ifdef TEST_CAN_SEARCH_THE_STACK

static void test_call_example(void *argument) {
    test_example_call *call = (test_example_call *)argument;
    call->is_made = call->make(&call->secret_key);
}

static void test_call_sign_and_verify(void *argument) {
    test_example_call *call = (test_example_call *)argument;
    call->is_made = test_sign_and_verify_main() == EXIT_SUCCESS;
}

static void test_call_make_signed_message(void *argument) {
    test_example_call *call = (test_example_call *)argument;
    call->is_made = make_signed_message(&call->made);
}

static size_t test_count_what_is_left(test_context *context, void (*function)(void *argument), test_example_call *call,
                                      const test_needles *needles, int is_reported) {
    CHECK(context, needles->count > 8u);
    CHECK(context, test_run_on_the_stack(function, call));
    return test_search_what_is_left(needles, is_reported);
}

static void test_derived_making_a_key_leaves_none_of_it_on_the_stack(test_context *context) {
    static test_example_call call;
    static test_needles needles;
    call.make = make_secret_key;
    for (uint64_t seed = 0; seed < 4u; seed++) {
        test_give_one_key(&needles, TEST_SEED + 210u + seed);
        CHECK_INTEGER(context, test_count_what_is_left(context, test_call_example, &call, &needles, 1), 0);
        CHECK(context, call.is_made);
    }
}

/* The key is cleared once it has signed, also when it could not sign. */
static void test_derived_the_programs_leave_no_key_on_their_stack(test_context *context) {
    static test_example_call call;
    static test_needles needles;
    test_give_one_key(&needles, TEST_SEED + 215u);
    test_source.draw_count = 3u;
    CHECK_INTEGER(context, test_count_what_is_left(context, test_call_sign_and_verify, &call, &needles, 1), 0);
    CHECK(context, call.is_made);
    for (size_t draw_count = 1u; draw_count <= 3u; draw_count++) {
        test_give_one_key(&needles, TEST_SEED + 215u + draw_count);
        test_source.draw_count = draw_count;
        CHECK_INTEGER(context, test_count_what_is_left(context, test_call_make_signed_message, &call, &needles, 1), 0);
        CHECK_INTEGER(context, call.is_made, draw_count == 3u);
    }
}

/* A generator that fails half-way has given half a key, which another program may complete and use. */
static void test_breaking_a_generator_that_fails_leaves_nothing(test_context *context) {
    static test_example_call call;
    static test_needles needles;
    test_give_one_key(&needles, TEST_SEED + 220u);
    test_source.draw_count = 0;
    test_source.is_failure_partial = 1;
    call.make = make_secret_key;
    CHECK_INTEGER(context, test_count_what_is_left(context, test_call_example, &call, &needles, 1), 0);
    CHECK(context, !call.is_made);
}

/* Without the wipe, the same search finds the key: the two tests above do prove something. */
static void test_inverse_without_its_wipe_the_key_is_found(test_context *context) {
    static test_example_call call;
    static test_needles needles;
    test_give_one_key(&needles, TEST_SEED + 230u);
    call.make = test_make_secret_key_without_wiping;
    CHECK(context, test_count_what_is_left(context, test_call_example, &call, &needles, 0) >= 8u);
    CHECK(context, call.is_made);
}

#else

static void test_inverse_a_wiped_key_is_refused(test_context *context) {
    static test_needles needles;
    test_give_one_key(&needles, TEST_SEED + 240u);
    p521_schnorr_wipe(test_source.draws[0], sizeof(test_source.draws[0]));
    p521_schnorr_secret_key made;
    CHECK_INTEGER(context,
                  p521_schnorr_secret_key_parse(&made, test_source.draws[0], P521_SCHNORR_SECRET_KEY_BYTES, NULL),
                  P521_SCHNORR_SECRET_KEY_ZERO);
}

#endif

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_the_key_of_the_examples_is_the_one_drawn),
        TEST_CASE(test_passing_a_refused_draw_is_drawn_again),
        TEST_CASE(test_passing_the_programs_succeed),
        TEST_CASE(test_breaking_a_program_without_random_bytes_fails),
        TEST_CASE(test_breaking_an_exchange_that_stops_leaves_no_key_and_no_nonce),
        TEST_CASE(test_neutral_wiping_your_bytes_changes_no_other),
#ifdef TEST_CAN_SEARCH_THE_STACK
        TEST_CASE(test_derived_making_a_key_leaves_none_of_it_on_the_stack),
        TEST_CASE(test_derived_the_programs_leave_no_key_on_their_stack),
        TEST_CASE(test_breaking_a_generator_that_fails_leaves_nothing),
        TEST_CASE(test_inverse_without_its_wipe_the_key_is_found),
#else
        TEST_CASE(test_inverse_a_wiped_key_is_refused),
#endif
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("p521_schnorr_examples", cases, TEST_CASE_COUNT(cases), filter);
}
