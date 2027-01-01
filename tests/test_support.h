/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Helpers of the tests: the vector files (tests/data/README.md), a seeded generator, and builders
 * of keys and signatures.
 */
#ifndef TEST_SUPPORT_H
#define TEST_SUPPORT_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "support/hex.h"
#include "support/test_framework.h"

/* The vector files. The build defines P521_SCHNORR_TEST_DATA_DIRECTORY. */
#define TEST_SIGNATURES_FILE P521_SCHNORR_TEST_DATA_DIRECTORY "/signatures.txt"
/* The same keys and messages, signed as draft 5 did. */
#define TEST_OLDER_SIGNATURES_FILE P521_SCHNORR_TEST_DATA_DIRECTORY "/signatures_of_draft_5.txt"
#define TEST_HASHES_FILE P521_SCHNORR_TEST_DATA_DIRECTORY "/hashes.txt"
/* Room for one of them (47 KB at most), for its lines and for a value. */
#define TEST_FILE_CAPACITY (128u * 1024u)
#define TEST_VALUE_CAPACITY 1024u
#define TEST_MAX_FIELDS 10u
/* The seed of the generated cases, so that every run is the same. */
#define TEST_SEED UINT64_C(0x2026121800290521)

/* SplitMix64 (Steele, Lea and Flood, OOPSLA 2014): test bytes that can be drawn again. */
typedef struct test_generator {
    uint64_t state;
} test_generator;

static uint64_t test_next_word(test_generator *generator) {
    generator->state += UINT64_C(0x9e3779b97f4a7c15);
    uint64_t mixed = generator->state;
    mixed = (mixed ^ (mixed >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    mixed = (mixed ^ (mixed >> 27)) * UINT64_C(0x94d049bb133111eb);
    return mixed ^ (mixed >> 31);
}

static void test_fill(test_generator *generator, unsigned char *bytes, size_t length) {
    for (size_t start = 0; start < length; start += 8u) {
        uint64_t word = test_next_word(generator);
        for (size_t offset = 0; offset < 8u && start + offset < length; offset++) {
            bytes[start + offset] = (unsigned char)(word >> (8u * offset));
        }
    }
}

/* A random element of the field, by its bytes. */
static void test_random_element(test_generator *generator, p521_field_element *element) {
    unsigned char bytes[P521_FIELD_BYTES];
    do {
        test_fill(generator, bytes, P521_FIELD_BYTES);
        bytes[0] &= 0x01u;
    } while (!p521_field_from_bytes(element, bytes));
}

/* A random scalar from 1 to n - 1, and its bytes. */
static void test_random_scalar(test_generator *generator, p521_scalar *scalar, unsigned char bytes[P521_SCALAR_BYTES]) {
    do {
        test_fill(generator, bytes, P521_SCALAR_BYTES);
        bytes[0] &= 0x01u;
    } while (!p521_scalar_from_bytes(scalar, bytes) || p521_scalar_is_zero(scalar));
}

/* A secret key and its public key, from a random scalar. */
static void test_random_key(test_context *context, test_generator *generator, p521_schnorr_secret_key *secret_key) {
    p521_scalar scalar;
    unsigned char bytes[P521_SCALAR_BYTES];
    test_random_scalar(generator, &scalar, bytes);
    CHECK_INTEGER(context, p521_schnorr_secret_key_parse(secret_key, bytes, P521_SCALAR_BYTES, NULL), P521_SCHNORR_OK);
}

/* The 66 bytes of a small number. */
static void test_small_number(unsigned char bytes[P521_NUMBER_BYTES], unsigned value) {
    memset(bytes, 0, P521_NUMBER_BYTES);
    bytes[P521_NUMBER_BYTES - 1u] = (unsigned char)(value & 0xffu);
    bytes[P521_NUMBER_BYTES - 2u] = (unsigned char)((value >> 8) & 0xffu);
}

/* The place after the last byte of `bytes` that is not zero. */
static size_t test_nonzero_length(const void *bytes, size_t length) {
    const unsigned char *first = (const unsigned char *)bytes;
    while (length > 0 && first[length - 1u] == 0) {
        length--;
    }
    return length;
}

/* A field of a vector file. */
typedef struct test_value {
    unsigned char bytes[TEST_VALUE_CAPACITY];
    size_t length;
} test_value;

/* A line of a vector file: its name, then values in hexadecimal. */
typedef struct test_vector {
    char name[64];
    test_value values[TEST_MAX_FIELDS - 1u];
    size_t value_count;
} test_vector;

/* Reads one line that starts at `line` and ends at `line_end`. */
static int test_read_line(test_vector *vector, const char *line, const char *line_end) {
    const char *cursor = line;
    size_t field_index = 0;
    while (cursor < line_end) {
        const char *field_end = cursor;
        while (field_end < line_end && *field_end != ' ') {
            field_end++;
        }
        size_t field_length = (size_t)(field_end - cursor);
        if (field_index == 0) {
            if (field_length >= sizeof(vector->name)) {
                return 0;
            }
            memcpy(vector->name, cursor, field_length);
            vector->name[field_length] = '\0';
        } else {
            if (field_index >= TEST_MAX_FIELDS) {
                return 0;
            }
            test_value *value = &vector->values[field_index - 1u];
            if (!hex_decode(value->bytes, TEST_VALUE_CAPACITY, &value->length, cursor, field_length)) {
                return 0;
            }
        }
        field_index++;
        cursor = field_end < line_end ? field_end + 1 : line_end;
    }
    vector->value_count = field_index - 1u;
    return 1;
}

typedef void (*test_vector_check)(test_context *context, const test_vector *vector);

/* Calls `check` on every line of a vector file; another number of lines fails the test. Without a line, or when
 * one cannot be read, it says so and stops the program: a test has nothing to say without its vectors. */
static void test_for_each_vector(test_context *context, const char *path, size_t expected_count, size_t expected_values,
                                 test_vector_check check) {
    static char contents[TEST_FILE_CAPACITY];
    static test_vector vector;
    if (!read_text_file(contents, sizeof(contents), path)) {
        contents[0] = '\0';
    }
    size_t count = 0;
    const char *line = contents;
    while (*line != '\0') {
        const char *line_end = strchr(line, '\n');
        CHECK(context, line_end != NULL);
        if (line_end == NULL) {
            return;
        }
        if (*line != '#') {
            if (!test_read_line(&vector, line, line_end) || vector.value_count != expected_values) {
                count = 0;
                break;
            }
            check(context, &vector);
            count++;
        }
        line = line_end + 1;
    }
    if (count == 0) {
        fprintf(stderr, "no vector read from %s\n", path);
        exit(EXIT_FAILURE);
    }
    CHECK_INTEGER(context, count, expected_count);
}

/* A key, a message and its signature, all drawn from a seed. */
typedef struct test_signed_case {
    p521_schnorr_secret_key secret_key;
    unsigned char message[48];
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
} test_signed_case;

static void test_make_signed_case(test_context *context, test_signed_case *signed_case, uint64_t seed) {
    test_generator generator = {seed};
    test_random_key(context, &generator, &signed_case->secret_key);
    test_fill(&generator, signed_case->message, sizeof(signed_case->message));
    unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES];
    test_fill(&generator, auxiliary, sizeof(auxiliary));
    p521_schnorr_status status =
        p521_schnorr_sign(&signed_case->secret_key, signed_case->message, sizeof(signed_case->message), auxiliary,
                          signed_case->signature, NULL);
    CHECK_INTEGER(context, status, P521_SCHNORR_OK);
}

/* What a failing memory does to a key: one bit of the 66 bytes that it keeps beside its point. */
static inline void test_lose_a_bit(p521_schnorr_public_key *public_key) {
    public_key->internal_encoding[40] ^= 1u;
}

/* The same for the secret: one bit of the words that hold it, those that a word does not use included. */
#define TEST_WORD_BITS 64u
#define TEST_SECRET_BITS (TEST_WORD_BITS * P521_LIMB_COUNT)
static inline void test_lose_a_bit_of_the_secret(p521_schnorr_secret_key *secret_key, size_t bit) {
    secret_key->internal_secret_words[bit / TEST_WORD_BITS] ^= (uint64_t)1 << (bit % TEST_WORD_BITS);
}

/* Verifies a case with its own key and message, and any signature. */
static p521_schnorr_status test_verify_case(const test_signed_case *signed_case, const unsigned char *signature,
                                            size_t signature_length, p521_schnorr_error_detail *detail) {
    return p521_schnorr_verify(p521_schnorr_secret_key_public_key(&signed_case->secret_key), signed_case->message,
                               sizeof(signed_case->message), signature, signature_length, detail);
}

#endif
