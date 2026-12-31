/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The check that a secret key and a public key go together, and why it is there: how many public keys the library
 * takes for secret ones. Usage: test_key_pair [part of the names of the tests to run]
 */
#include <stdio.h>
#include <string.h>

#include "../include/p521_schnorr_key_pair.h"
#include "support/test_framework.h"

#define KEY_COUNT 64u
/* The bit of the first byte that says whether y is odd (src/encoding.h). */
#define ODD_Y_BIT 0x80u

/* A secret key and its public key, both as bytes and ready for use. */
typedef struct test_key {
    p521_schnorr_secret_key secret_key;
    unsigned char public_bytes[P521_SCHNORR_PUBLIC_KEY_BYTES];
} test_key;

/* The key of a number: always the same one, and far from the others. */
static void make_test_key(test_context *context, test_key *key, unsigned int number) {
    unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES];
    /* A generator of small numbers (Park and Miller), so that the bytes are not in a row. */
    unsigned long state = 1000u + number;
    for (size_t i = 0; i < sizeof(bytes); i++) {
        state = (state * 48271u) % 2147483647u;
        bytes[i] = (unsigned char)(state >> 8);
    }
    bytes[0] = 0;
    CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&key->secret_key, bytes, sizeof(bytes), NULL),
                  P521_SCHNORR_OK);
    p521_schnorr_public_key_serialize(p521_schnorr_secret_key_public_key(&key->secret_key), key->public_bytes);
}

static int is_pair(const p521_schnorr_secret_key *secret_key, const unsigned char *public_bytes) {
    return p521_schnorr_is_key_pair(secret_key, public_bytes, P521_SCHNORR_PUBLIC_KEY_BYTES);
}

static void test_passing_a_secret_key_goes_with_its_own_public_key(test_context *context) {
    for (unsigned int number = 0; number < KEY_COUNT; number++) {
        test_key key;
        make_test_key(context, &key, number);
        CHECK_INTEGER(context, is_pair(&key.secret_key, key.public_bytes), 1);
    }
}

static void test_breaking_any_other_public_key_is_refused(test_context *context) {
    test_key key;
    test_key other_key;
    make_test_key(context, &key, 0);
    make_test_key(context, &other_key, 1u);
    CHECK_INTEGER(context, is_pair(&key.secret_key, other_key.public_bytes), 0);
    CHECK_INTEGER(context, p521_schnorr_is_key_pair(&key.secret_key, key.public_bytes, 65u), 0);
    /* The other point with the same x: a good public key, of the opposite secret key. */
    key.public_bytes[0] ^= ODD_Y_BIT;
    CHECK_INTEGER(context, is_pair(&key.secret_key, key.public_bytes), 0);
}

static void test_breaking_a_cleared_secret_key_goes_with_nothing(test_context *context) {
    test_key key;
    make_test_key(context, &key, 2u);
    p521_schnorr_secret_key_clear(&key.secret_key);
    CHECK_INTEGER(context, is_pair(&key.secret_key, key.public_bytes), 0);
    /* What the public key of a cleared key is written as, and a good public key too: the point whose x is 0. */
    const unsigned char zeroes[P521_SCHNORR_PUBLIC_KEY_BYTES] = {0};
    p521_schnorr_public_key point_of_zero;
    CHECK_INTEGER(context, p521_schnorr_public_key_parse(&point_of_zero, zeroes, sizeof(zeroes), NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, is_pair(&key.secret_key, zeroes), 0);
}

static void test_neutral_asking_changes_neither_key(test_context *context) {
    test_key key;
    make_test_key(context, &key, 3u);
    test_key kept = key;
    CHECK_INTEGER(context, is_pair(&key.secret_key, key.public_bytes), 1);
    CHECK_BYTES(context, key.public_bytes, kept.public_bytes, sizeof(key.public_bytes));
    CHECK(context, memcmp(key.secret_key.internal_secret_words, kept.secret_key.internal_secret_words,
                          sizeof(key.secret_key.internal_secret_words)) == 0);
    CHECK_BYTES(context, key.secret_key.internal_public_key.internal_encoding,
                kept.secret_key.internal_public_key.internal_encoding, P521_SCHNORR_PUBLIC_KEY_BYTES);
}

/* The mistake this is for: the file of the public key, given where the secret one is asked. */
static void test_inverse_a_public_key_read_as_a_secret_one_is_not_the_key_of_itself(test_context *context) {
    size_t taken_count = 0;
    for (unsigned int number = 0; number < KEY_COUNT; number++) {
        test_key key;
        make_test_key(context, &key, number);
        p521_schnorr_secret_key mistaken_key;
        if (p521_schnorr_secret_key_parse(&mistaken_key, key.public_bytes, sizeof(key.public_bytes), NULL) ==
            P521_SCHNORR_OK) {
            taken_count++;
            CHECK_INTEGER(context, is_pair(&mistaken_key, key.public_bytes), 0);
        }
    }
    CHECK(context, taken_count > 0);
}

/* The bit of an odd y makes a number above the order, and x alone is below it: the library takes for a secret key
 * the public keys whose y is even, one in two. */
static void test_derived_the_public_keys_taken_for_secret_ones_are_those_of_an_even_y(test_context *context) {
    size_t even_count = 0;
    for (unsigned int number = 0; number < KEY_COUNT; number++) {
        test_key key;
        make_test_key(context, &key, number);
        int has_even_y = (key.public_bytes[0] & ODD_Y_BIT) == 0;
        p521_schnorr_secret_key mistaken_key;
        CHECK_INTEGER(context,
                      p521_schnorr_secret_key_parse(&mistaken_key, key.public_bytes, sizeof(key.public_bytes), NULL),
                      has_even_y ? P521_SCHNORR_OK : P521_SCHNORR_SECRET_KEY_NOT_BELOW_ORDER);
        even_count += has_even_y ? 1u : 0u;
    }
    printf("  %zu public keys of %u are read as secret keys\n", even_count, KEY_COUNT);
    CHECK(context, even_count > KEY_COUNT / 4u && even_count < KEY_COUNT - KEY_COUNT / 4u);
}

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_a_secret_key_goes_with_its_own_public_key),
        TEST_CASE(test_breaking_any_other_public_key_is_refused),
        TEST_CASE(test_breaking_a_cleared_secret_key_goes_with_nothing),
        TEST_CASE(test_neutral_asking_changes_neither_key),
        TEST_CASE(test_inverse_a_public_key_read_as_a_secret_one_is_not_the_key_of_itself),
        TEST_CASE(test_derived_the_public_keys_taken_for_secret_ones_are_those_of_an_even_y),
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("key pair", cases, TEST_CASE_COUNT(cases), filter);
}
