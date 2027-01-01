/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * What examples/sign_file.c leaves of the secret key. People copy it, so it is held to the rule of the library: its
 * functions run on a stack of ours, which is then searched for the key. The random bytes come from here, so that
 * the search knows them.
 */
/* The BSDs hide flock from a program that asks for POSIX by name. */
#if !defined(__FreeBSD__) && !defined(__NetBSD__) && !defined(__OpenBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
/* flock and F_FULLFSYNC on macOS, and flock with glibc. */
#define _DARWIN_C_SOURCE
#define _DEFAULT_SOURCE

#include "../src/p521_schnorr.c"
#include "../src/p521_schnorr_key_pair.c"
#include "../src/p521_schnorr_status_text.c"

#include "published_parameters.h"
#include "support/test_framework.h"
#include "test_secrets.h"
#include "test_support.h"

/* The key that is drawn, and how many draws are left. A draw that is not there gives a half of it and fails. */
typedef struct test_random_source {
    unsigned char key_bytes[P521_SCHNORR_SECRET_KEY_BYTES];
    size_t draws_left;
} test_random_source;

static test_random_source test_source;

/* Takes the place of examples/random_bytes.h, whose guard is defined here. Never inlined, as a call to the system is
 * not: the compiler must believe that the bytes are written. */
#define EXAMPLES_RANDOM_BYTES_H
static P521_NEVER_INLINE int random_bytes(unsigned char *bytes, size_t length) {
    if (test_source.draws_left == 0) {
        memcpy(bytes, test_source.key_bytes, length / 2u);
        return 0;
    }
    test_source.draws_left--;
    if (length == P521_SCHNORR_SECRET_KEY_BYTES) {
        memcpy(bytes, test_source.key_bytes, length);
    } else {
        /* The random bytes of a signature: the search must not take them for the key. */
        memset(bytes, 0xa5, length);
    }
    return 1;
}

int sign_file_main(int argument_count, char **arguments);
#define main sign_file_main
#include "../examples/sign_file.c"
#undef main

#define TEST_MESSAGE "the bytes of the file\n"

/* A folder of its own for each test, with a file to sign in it. */
typedef struct test_places {
    char root[PATH_CAPACITY];
    char key[PATH_CAPACITY];
    char file[PATH_CAPACITY];
    char signature[PATH_CAPACITY];
    key_files files;
} test_places;

static void make_places(test_context *context, test_places *places) {
    const char *temporary_folder = getenv("TMPDIR");
    snprintf(places->root, PATH_CAPACITY, "%s/p521-signer-XXXXXX",
             temporary_folder != NULL ? temporary_folder : "/tmp");
    CHECK(context, mkdtemp(places->root) != NULL);
    CHECK(context, join_path(places->key, places->root, "key"));
    CHECK(context, join_path(places->file, places->root, "file"));
    CHECK(context, join_path(places->signature, places->root, "file.signature"));
    CHECK(context, fill_key_files(&places->files, places->key));
    CHECK(context, store_file(places->file, (const unsigned char *)TEST_MESSAGE, sizeof(TEST_MESSAGE), PUBLIC_MODE));
}

static void remove_places(const test_places *places) {
    unlink(places->files.secret_key);
    unlink(places->files.public_key);
    unlink(places->files.lock);
    unlink(places->signature);
    unlink(places->file);
    rmdir(places->key);
    rmdir(places->root);
}

/* The key of the next draw, and the values that must not stay. */
static void give_one_key(test_needles *needles, uint64_t seed) {
    test_generator generator = {seed};
    p521_scalar scalar;
    test_random_scalar(&generator, &scalar, test_source.key_bytes);
    test_source.draws_left = 1u;
    needles->count = 0;
    test_add_scalar(needles, &scalar, "the secret key");
}

/* The program without its command line, so that it can run on a stack of ours. */
typedef struct test_program_call {
    const test_places *places;
    int is_done;
} test_program_call;

static void call_make_key(void *argument) {
    test_program_call *call = (test_program_call *)argument;
    call->is_done = make_key(&call->places->files);
}

static void call_sign_file(void *argument) {
    test_program_call *call = (test_program_call *)argument;
    call->is_done = sign_file(&call->places->files, call->places->file);
}

static void test_passing_the_key_on_the_disk_is_the_one_drawn_and_it_signs(test_context *context) {
    static test_needles needles;
    test_places places;
    make_places(context, &places);
    give_one_key(&needles, TEST_SEED + 300u);
    CHECK(context, make_key(&places.files));
    unsigned char stored_bytes[P521_SCHNORR_SECRET_KEY_BYTES] = {0};
    CHECK(context, read_exactly(places.files.secret_key, stored_bytes, sizeof(stored_bytes)));
    CHECK_BYTES(context, stored_bytes, test_source.key_bytes, sizeof(stored_bytes));
    test_source.draws_left = 1u;
    CHECK(context, sign_file(&places.files, places.file));
    remove_places(&places);
}

static void test_breaking_without_random_bytes_nothing_is_made_nor_signed(test_context *context) {
    static test_needles needles;
    test_places places;
    make_places(context, &places);
    give_one_key(&needles, TEST_SEED + 301u);
    test_source.draws_left = 0;
    CHECK(context, !make_key(&places.files));
    CHECK(context, access(places.files.secret_key, F_OK) != 0);
    rmdir(places.key);
    test_source.draws_left = 1u;
    CHECK(context, make_key(&places.files));
    CHECK(context, !sign_file(&places.files, places.file));
    CHECK(context, access(places.signature, F_OK) != 0);
    remove_places(&places);
}

/* A key takes one draw and a signature one: an example that drew more would hide a refusal. */
/* Another key signs the same file between the look at the place of the signature and the signature: each key has its own
 * lock. The one that comes last stops, and what is there stays. */
static void test_breaking_a_signature_that_came_meanwhile_is_kept(test_context *context) {
    static test_needles needles;
    static const unsigned char other_signature[P521_SCHNORR_SIGNATURE_BYTES] = {7u};
    test_places places;
    make_places(context, &places);
    give_one_key(&needles, TEST_SEED + 306u);
    CHECK(context, make_key(&places.files));
    CHECK(context, has_no_signature_yet(places.signature));
    CHECK(context, store_file(places.signature, other_signature, sizeof(other_signature), PUBLIC_MODE));
    test_source.draws_left = 1u;
    CHECK(context, !sign_and_store(&places.files, places.file, places.signature));
    unsigned char found[P521_SCHNORR_SIGNATURE_BYTES] = {0};
    CHECK(context, read_exactly(places.signature, found, sizeof(found)));
    CHECK_BYTES(context, found, other_signature, sizeof(found));
    remove_places(&places);
}

static void test_neutral_a_key_and_a_signature_take_one_draw_each(test_context *context) {
    static test_needles needles;
    test_places places;
    make_places(context, &places);
    give_one_key(&needles, TEST_SEED + 302u);
    test_source.draws_left = 5u;
    CHECK(context, make_key(&places.files));
    CHECK_INTEGER(context, test_source.draws_left, 4);
    CHECK(context, sign_file(&places.files, places.file));
    CHECK_INTEGER(context, test_source.draws_left, 3);
    remove_places(&places);
}

#ifdef TEST_CAN_SEARCH_THE_STACK

/* What the examples must not do: it draws a key and wipes nothing. */
static void call_draw_and_keep(void *argument) {
    test_program_call *call = (test_program_call *)argument;
    unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES];
    p521_schnorr_secret_key secret_key;
    call->is_done = draw_secret_key(&secret_key, bytes);
}

static size_t count_what_is_left(test_context *context, void (*function)(void *argument), test_program_call *call,
                                 const test_needles *needles, int is_reported) {
    CHECK(context, needles->count > 8u);
    CHECK(context, test_run_on_the_stack(function, call));
    return test_search_what_is_left(needles, is_reported);
}

static void test_inverse_a_key_that_is_kept_is_found(test_context *context) {
    static test_needles needles;
    test_program_call call = {NULL, 0};
    give_one_key(&needles, TEST_SEED + 303u);
    CHECK(context, count_what_is_left(context, call_draw_and_keep, &call, &needles, 0) >= 8u);
    CHECK(context, call.is_done);
}

static void test_derived_making_a_key_and_signing_leave_none_of_it(test_context *context) {
    static test_needles needles;
    test_places places;
    make_places(context, &places);
    test_program_call call = {&places, 0};
    give_one_key(&needles, TEST_SEED + 304u);
    CHECK_INTEGER(context, count_what_is_left(context, call_make_key, &call, &needles, 1), 0);
    CHECK(context, call.is_done);
    test_source.draws_left = 1u;
    CHECK_INTEGER(context, count_what_is_left(context, call_sign_file, &call, &needles, 1), 0);
    CHECK(context, call.is_done);
    remove_places(&places);
}

/* The key is read alone: a signature made after it, or the end of the program, would write over what the reading
 * left. */
typedef struct test_reading_call {
    const test_places *places;
    p521_schnorr_secret_key secret_key;
    int is_read;
} test_reading_call;

static void call_read_secret_key(void *argument) {
    test_reading_call *call = (test_reading_call *)argument;
    call->is_read = read_secret_key(&call->places->files, &call->secret_key);
}

static void test_derived_a_key_that_is_read_is_nowhere_but_in_its_place(test_context *context) {
    static test_needles needles;
    static test_reading_call call;
    test_places places;
    make_places(context, &places);
    call.places = &places;
    give_one_key(&needles, TEST_SEED + 306u);
    CHECK(context, make_key(&places.files));
    CHECK(context, test_run_on_the_stack(call_read_secret_key, &call));
    CHECK_INTEGER(context, test_search_what_is_left(&needles, 1), 0);
    CHECK(context, call.is_read);
    p521_schnorr_secret_key_clear(&call.secret_key);
    remove_places(&places);
}

/* A file with a byte too many is read as far as the key goes, then refused. */
static void test_derived_a_key_that_is_refused_leaves_nothing_either(test_context *context) {
    static test_needles needles;
    static test_reading_call call;
    test_places places;
    make_places(context, &places);
    call.places = &places;
    give_one_key(&needles, TEST_SEED + 305u);
    CHECK(context, make_key(&places.files));
    unsigned char longer_bytes[P521_SCHNORR_SECRET_KEY_BYTES + 1u] = {0};
    memcpy(longer_bytes, test_source.key_bytes, P521_SCHNORR_SECRET_KEY_BYTES);
    CHECK(context, store_file(places.files.secret_key, longer_bytes, sizeof(longer_bytes), PRIVATE_MODE));
    CHECK(context, test_run_on_the_stack(call_read_secret_key, &call));
    CHECK_INTEGER(context, test_search_what_is_left(&needles, 1), 0);
    CHECK(context, !call.is_read);
    remove_places(&places);
}

#else

static void test_inverse_a_key_that_was_wiped_is_refused(test_context *context) {
    unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES];
    memset(bytes, 0x01, sizeof(bytes));
    p521_schnorr_wipe(bytes, sizeof(bytes));
    p521_schnorr_secret_key secret_key;
    CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&secret_key, bytes, sizeof(bytes), NULL),
                  P521_SCHNORR_SECRET_KEY_ZERO);
}

#endif

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_the_key_on_the_disk_is_the_one_drawn_and_it_signs),
        TEST_CASE(test_breaking_without_random_bytes_nothing_is_made_nor_signed),
        TEST_CASE(test_breaking_a_signature_that_came_meanwhile_is_kept),
        TEST_CASE(test_neutral_a_key_and_a_signature_take_one_draw_each),
#ifdef TEST_CAN_SEARCH_THE_STACK
        TEST_CASE(test_inverse_a_key_that_is_kept_is_found),
        TEST_CASE(test_derived_making_a_key_and_signing_leave_none_of_it),
        TEST_CASE(test_derived_a_key_that_is_read_is_nowhere_but_in_its_place),
        TEST_CASE(test_derived_a_key_that_is_refused_leaves_nothing_either),
#else
        TEST_CASE(test_inverse_a_key_that_was_wiped_is_refused),
#endif
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("file signer", cases, TEST_CASE_COUNT(cases), filter);
}
