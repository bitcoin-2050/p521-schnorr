/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The answers of the library in words. The statuses are read from the header, as a reader sees them: one added
 * there without a text fails here.
 * Usage: test_status_text [part of the names of the tests to run]
 */
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../include/p521_schnorr_status_text.h"
#include "../include/p521_schnorr_adaptor.h"
#include "../include/p521_schnorr_derivation.h"
#include "../include/p521_schnorr_frost.h"
#include "support/test_framework.h"

/* The build defines P521_SCHNORR_TEST_SOURCE_DIRECTORY, the folder of the library. */
#define HEADER_FILE P521_SCHNORR_TEST_SOURCE_DIRECTORY "/include/p521_schnorr.h"
#define LIBRARY_FILE P521_SCHNORR_TEST_SOURCE_DIRECTORY "/src/p521_schnorr.c"
#define ENUMERATION_START "typedef enum p521_schnorr_status {"
#define ENUMERATION_END "} p521_schnorr_status;"
#define UNKNOWN_TEXT "unknown status"

#define MOST_STATUSES 256u
#define LINE_CAPACITY 512u
#define TEXT_CAPACITY 128u
/* A line of a terminal, after the name of a program. */
#define LONGEST_TEXT 110u

/* The numbers of the enumeration of the header. */
typedef struct header_statuses {
    int numbers[MOST_STATUSES];
    size_t count;
} header_statuses;

static int starts_with(const char *line, const char *start) {
    return strncmp(line, start, strlen(start)) == 0;
}

static void read_statuses(test_context *context, header_statuses *statuses) {
    statuses->count = 0;
    FILE *header = fopen(HEADER_FILE, "r");
    CHECK(context, header != NULL);
    if (header == NULL) {
        return;
    }
    char line[LINE_CAPACITY];
    int is_inside = 0;
    while (fgets(line, sizeof(line), header) != NULL && !starts_with(line, ENUMERATION_END)) {
        is_inside = is_inside || starts_with(line, ENUMERATION_START);
        int number = 0;
        if (is_inside && sscanf(line, " P521_SCHNORR_%*[A-Z0-9_] = %d", &number) == 1 &&
            statuses->count < MOST_STATUSES) {
            statuses->numbers[statuses->count] = number;
            statuses->count++;
        }
    }
    fclose(header);
    CHECK(context, statuses->count > 1u && statuses->count < MOST_STATUSES);
}

static int is_in_the_header(const header_statuses *statuses, int number) {
    for (size_t i = 0; i < statuses->count; i++) {
        if (statuses->numbers[i] == number) {
            return 1;
        }
    }
    return 0;
}

static const char *text_of(int number) {
    return p521_schnorr_status_text((p521_schnorr_status)number);
}

static void check_text(test_context *context, int number, const char *expected) {
    const char *text = text_of(number);
    CHECK(context, strcmp(text, expected) == 0);
    if (strcmp(text, expected) != 0) {
        fprintf(stderr, "    status %d says \"%s\", not \"%s\"\n", number, text, expected);
    }
}

static void test_passing_every_status_of_the_header_has_a_text_of_its_own(test_context *context) {
    header_statuses statuses;
    read_statuses(context, &statuses);
    for (size_t i = 0; i < statuses.count; i++) {
        const char *text = text_of(statuses.numbers[i]);
        CHECK(context, strcmp(text, UNKNOWN_TEXT) != 0);
        for (size_t earlier = 0; earlier < i; earlier++) {
            CHECK(context, strcmp(text, text_of(statuses.numbers[earlier])) != 0);
        }
    }
}

static void test_breaking_a_number_that_is_no_status_is_said_to_be_unknown(test_context *context) {
    header_statuses statuses;
    read_statuses(context, &statuses);
    for (int number = 0; number < (int)MOST_STATUSES; number++) {
        if (!is_in_the_header(&statuses, number)) {
            check_text(context, number, UNKNOWN_TEXT);
        }
    }
    check_text(context, -1, UNKNOWN_TEXT);
    check_text(context, INT_MAX, UNKNOWN_TEXT);
}

/* The two files that the proofs read, and that one can take alone. */
static void test_neutral_the_library_does_not_need_the_texts(test_context *context) {
    static const char *const files[] = {HEADER_FILE, LIBRARY_FILE};
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        FILE *file = fopen(files[i], "r");
        CHECK(context, file != NULL);
        if (file == NULL) {
            continue;
        }
        char line[LINE_CAPACITY];
        while (fgets(line, sizeof(line), file) != NULL) {
            CHECK(context, strstr(line, "status_text") == NULL);
        }
        fclose(file);
    }
}

static void test_inverse_a_refusal_of_the_library_says_what_was_wrong(test_context *context) {
    unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES];
    memset(bytes, 0xff, sizeof(bytes));
    p521_schnorr_secret_key secret_key;
    p521_schnorr_public_key public_key;
    check_text(context, p521_schnorr_secret_key_parse(&secret_key, bytes, 65u, NULL), "a secret key has 66 bytes");
    check_text(context, p521_schnorr_secret_key_parse(&secret_key, bytes, sizeof(bytes), NULL),
               "the secret key is not below the order of the curve: is it a public key?");
    check_text(context, p521_schnorr_public_key_parse(&public_key, bytes, 67u, NULL), "a public key has 66 bytes");
    check_text(context, p521_schnorr_public_key_parse(&public_key, bytes, sizeof(bytes), NULL),
               "a reserved bit is set in the first byte of the public key");
}

/* A size of a header, in the text that tells its refusal. */
static void check_size(test_context *context, p521_schnorr_status status, const char *what, unsigned int size) {
    char expected[TEXT_CAPACITY];
    snprintf(expected, sizeof(expected), "%s has %u bytes", what, size);
    check_text(context, status, expected);
}

static void test_derived_the_sizes_in_the_texts_are_those_of_the_headers(test_context *context) {
    check_size(context, P521_SCHNORR_SIGNATURE_WRONG_LENGTH, "a signature", P521_SCHNORR_SIGNATURE_BYTES);
    check_size(context, P521_SCHNORR_PRESIGNATURE_WRONG_LENGTH, "a pre-signature", P521_SCHNORR_PRESIGNATURE_BYTES);
    check_size(context, P521_SCHNORR_EXTENDED_KEY_WRONG_LENGTH, "an extended key", P521_SCHNORR_EXTENDED_KEY_BYTES);
    char expected[TEXT_CAPACITY];
    snprintf(expected, sizeof(expected), "a seed has from %d to %d bytes", P521_SCHNORR_SEED_MIN_BYTES,
             P521_SCHNORR_SEED_MAX_BYTES);
    check_text(context, P521_SCHNORR_SEED_WRONG_LENGTH, expected);
    snprintf(expected, sizeof(expected), "a threshold is from %d to %d", P521_SCHNORR_FROST_SMALLEST_THRESHOLD,
             P521_SCHNORR_FROST_LARGEST_THRESHOLD);
    check_text(context, P521_SCHNORR_FROST_BAD_THRESHOLD, expected);
}

/* A program writes "<file>: <text>", in a log or on a line of its own. */
static void test_derived_a_text_can_follow_a_colon_on_one_line(test_context *context) {
    header_statuses statuses;
    read_statuses(context, &statuses);
    for (size_t i = 0; i < statuses.count; i++) {
        const char *text = text_of(statuses.numbers[i]);
        size_t length = strlen(text);
        CHECK(context, length > 0 && length <= LONGEST_TEXT);
        CHECK(context, text[0] >= 'a' && text[0] <= 'z');
        CHECK(context, length > 0 && text[length - 1u] != '.');
        for (size_t place = 0; place < length; place++) {
            CHECK(context, text[place] >= ' ' && text[place] <= '~' && text[place] != '%');
        }
    }
}

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_every_status_of_the_header_has_a_text_of_its_own),
        TEST_CASE(test_breaking_a_number_that_is_no_status_is_said_to_be_unknown),
        TEST_CASE(test_neutral_the_library_does_not_need_the_texts),
        TEST_CASE(test_inverse_a_refusal_of_the_library_says_what_was_wrong),
        TEST_CASE(test_derived_the_sizes_in_the_texts_are_those_of_the_headers),
        TEST_CASE(test_derived_a_text_can_follow_a_colon_on_one_line),
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("status text", cases, TEST_CASE_COUNT(cases), filter);
}
