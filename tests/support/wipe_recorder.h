/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The recorder of the wipes. A program that includes it puts itself between the library and p521_wipe, and
 * keeps a copy of everything that is wiped, call by call: a secret that is computed and is not in that copy
 * was forgotten. The answer does not depend on the compiler.
 *
 * It also keeps the name of each function that cleans the stack with p521_clean_up. That call cleans below the frame
 * of the function that makes it: one made somewhere else may leave the top of what the work on a secret used.
 *
 * It includes the source of the library, with the modules that the program asks for.
 */
#ifndef TEST_WIPE_RECORDER_H
#define TEST_WIPE_RECORDER_H

#include "../../src/wipe.h"

static void test_recording_wipe(void *secret, size_t length_bytes);
/* From here on, every call of the library goes through the recorder. */
#define p521_wipe(secret, length_bytes) test_recording_wipe((secret), (length_bytes))

static void test_recording_clean_up(const char *function_name);
#define p521_clean_up() test_recording_clean_up(__func__)

#include "../../src/p521_schnorr.c"

#include "../published_parameters.h"
#include "../test_secret_values.h"
#include "../test_support.h"
#include "test_framework.h"

/* The library wipes a whole place, the bytes of it that nothing wrote included, and the record takes them as they
 * are. The memory sanitizer stops a program that reads such bytes: it is told that those of the record are read on
 * purpose. The place itself stays under its watch. */
#if defined(__has_feature)
#if __has_feature(memory_sanitizer)
#include <sanitizer/msan_interface.h>
#define TEST_READ_ON_PURPOSE(bytes, length) __msan_unpoison((bytes), (length))
#endif
#endif
#ifndef TEST_READ_ON_PURPOSE
#define TEST_READ_ON_PURPOSE(bytes, length) ((void)0)
#endif

/* Room for everything one call of the library wipes, and for its calls of p521_wipe. */
#define TEST_RECORD_BYTES (8u * 1024u * 1024u)
#define TEST_RECORD_CALLS 65536u

/* What was wiped since the record was last started. */
typedef struct test_wipe_record {
    unsigned char bytes[TEST_RECORD_BYTES];
    size_t length;
    /* Where each call ends in `bytes`. */
    size_t call_ends[TEST_RECORD_CALLS];
    size_t call_count;
    /* Whether something did not fit. */
    int is_full;
} test_wipe_record;

static test_wipe_record test_record_of_wipes;

static void test_recording_wipe(void *secret, size_t length_bytes) {
    test_wipe_record *record = &test_record_of_wipes;
    if (length_bytes <= TEST_RECORD_BYTES - record->length && record->call_count < TEST_RECORD_CALLS) {
        memcpy(&record->bytes[record->length], secret, length_bytes);
        TEST_READ_ON_PURPOSE(&record->bytes[record->length], length_bytes);
        record->length += length_bytes;
        record->call_ends[record->call_count] = record->length;
        record->call_count++;
    } else {
        record->is_full = 1;
    }
    /* The parentheses call the function, not the macro. */
    (p521_wipe)(secret, length_bytes);
}

/* More than one call of the library cleans the stack. */
#define TEST_RECORD_CLEAN_UPS 16u

/* The functions that cleaned the stack since the record was last started, in their order. */
typedef struct test_clean_up_record {
    const char *function_names[TEST_RECORD_CLEAN_UPS];
    /* More than there is room for when some did not fit. */
    size_t count;
} test_clean_up_record;

static test_clean_up_record test_record_of_clean_ups;

static void test_recording_clean_up(const char *function_name) {
    test_clean_up_record *record = &test_record_of_clean_ups;
    if (record->count < TEST_RECORD_CLEAN_UPS) {
        record->function_names[record->count] = function_name;
    }
    record->count++;
    (p521_clean_up)();
}

/* Whether the stack was cleaned by these functions, in this order, and by no other. */
static int test_was_cleaned_by(const char *const *function_names, size_t count) {
    const test_clean_up_record *record = &test_record_of_clean_ups;
    int is_the_same = record->count == count && count <= TEST_RECORD_CLEAN_UPS;
    for (size_t i = 0; is_the_same && i < count; i++) {
        is_the_same = strcmp(record->function_names[i], function_names[i]) == 0;
    }
    return is_the_same;
}

static void test_start_record(void) {
    test_record_of_clean_ups.count = 0;
    test_record_of_wipes.length = 0;
    test_record_of_wipes.call_count = 0;
    test_record_of_wipes.is_full = 0;
}

/* The calls of p521_wipe that wiped this word. No count is right when the record is full: the answer is then one
 * that no test expects. */
static size_t test_count_wipes_of(uint64_t word) {
    const test_wipe_record *record = &test_record_of_wipes;
    if (record->is_full) {
        return SIZE_MAX;
    }
    size_t count = 0;
    size_t start = 0;
    for (size_t call = 0; call < record->call_count; call++) {
        size_t end = record->call_ends[call];
        for (size_t offset = start; offset + 8u <= end; offset++) {
            if (memcmp(&record->bytes[offset], &word, sizeof(word)) == 0) {
                count++;
                break;
            }
        }
        start = end;
    }
    return count;
}

static int test_was_wiped(uint64_t word) {
    return !test_record_of_wipes.is_full && test_count_wipes_of(word) > 0;
}

/* Every needle must be in the record. */
static void test_check_all_wiped(test_context *context, const test_needles *needles) {
    CHECK(context, needles->count > 0 && needles->count < TEST_MAX_NEEDLES);
    CHECK(context, !test_record_of_wipes.is_full);
    for (size_t i = 0; i < needles->count; i++) {
        int is_wiped = test_was_wiped(needles->words[i]);
        CHECK(context, is_wiped);
        if (!is_wiped) {
            fprintf(stderr, "    never wiped: %s\n", needles->names[i]);
        }
    }
}

#endif
