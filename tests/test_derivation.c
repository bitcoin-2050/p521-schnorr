/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The tests of the key derivation (p521_schnorr_derivation.h). The build defines
 * P521_SCHNORR_MODULE_DERIVATION for this program, whether or not the library has the module.
 * Usage: test_derivation [part of the names of the tests]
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

#define DERIVATIONS_FILE P521_SCHNORR_TEST_DATA_DIRECTORY "/derivations.txt"
#define DERIVATION_VECTOR_COUNT 36u
#define DERIVATION_ROUNDS 16u
#define DERIVATION_MAX_PATH 16u

/* The values of a line of derivations.txt, after its name. */
enum {
    DERIVATION_SEED,
    DERIVATION_PATH,
    DERIVATION_SECRET_KEY,
    DERIVATION_PUBLIC_KEY,
    DERIVATION_VALUE_COUNT
};

/* A root drawn from a number. */
static void derivation_make_root(test_context *context, p521_schnorr_extended_secret_key *root, uint64_t number) {
    test_generator generator = {number};
    unsigned char seed[P521_SCHNORR_SEED_MAX_BYTES];
    test_fill(&generator, seed, sizeof(seed));
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_from_seed(root, seed, sizeof(seed), NULL), P521_SCHNORR_OK);
}

static void derivation_check_secret_bytes(test_context *context, const p521_schnorr_extended_secret_key *key,
                                          const unsigned char expected[P521_SCHNORR_EXTENDED_KEY_BYTES]) {
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_serialize(key, bytes, NULL), P521_SCHNORR_OK);
    CHECK_BYTES(context, bytes, expected, sizeof(bytes));
}

static void derivation_check_public_bytes(test_context *context, const p521_schnorr_extended_public_key *key,
                                          const unsigned char expected[P521_SCHNORR_EXTENDED_KEY_BYTES]) {
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_serialize(key, bytes, NULL), P521_SCHNORR_OK);
    CHECK_BYTES(context, bytes, expected, sizeof(bytes));
}

static void derivation_public_bytes_of(test_context *context, const p521_schnorr_extended_secret_key *key,
                                       unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES]) {
    p521_schnorr_extended_public_key public_side;
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&public_side, key, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_serialize(&public_side, bytes, NULL), P521_SCHNORR_OK);
}

static void derivation_check_secret_zeroed(test_context *context, const p521_schnorr_extended_secret_key *key) {
    CHECK_INTEGER(context, test_nonzero_length(key, sizeof(*key)), 0);
}

/* The key and every field of its place. */
static void derivation_check_public_zeroed(test_context *context, const p521_schnorr_extended_public_key *key) {
    const p521_schnorr_public_key *public_key = &key->internal_public_key;
    const p521_schnorr_tree_place *place = &key->internal_place;
    CHECK_INTEGER(context, test_nonzero_length(public_key->internal_x_words, sizeof(public_key->internal_x_words)), 0);
    CHECK_INTEGER(context, test_nonzero_length(public_key->internal_y_words, sizeof(public_key->internal_y_words)), 0);
    CHECK_INTEGER(context, test_nonzero_length(public_key->internal_encoding, P521_POINT_BYTES), 0);
    CHECK_INTEGER(context, test_nonzero_length(place->internal_chain_code, P521_SCHNORR_CHAIN_CODE_BYTES), 0);
    CHECK_INTEGER(context, test_nonzero_length(place->internal_parent_fingerprint, P521_SCHNORR_FINGERPRINT_BYTES), 0);
    CHECK_INTEGER(context, place->internal_child_index, 0);
    CHECK_INTEGER(context, place->internal_depth, 0);
}

/* ---- Passing. */

static void derivation_check_vector(test_context *context, const test_vector *vector) {
    const test_value *values = vector->values;
    p521_schnorr_extended_secret_key root;
    CHECK_INTEGER(context,
                  p521_schnorr_extended_secret_key_from_seed(&root, values[DERIVATION_SEED].bytes,
                                                             values[DERIVATION_SEED].length, NULL),
                  P521_SCHNORR_OK);
    uint32_t path[DERIVATION_MAX_PATH] = {0};
    size_t path_length = values[DERIVATION_PATH].length / P521_INDEX_BYTES;
    CHECK(context, path_length <= DERIVATION_MAX_PATH);
    int is_normal = 1;
    for (size_t i = 0; i < path_length; i++) {
        path[i] = p521_index_from_bytes(&values[DERIVATION_PATH].bytes[P521_INDEX_BYTES * i]);
        is_normal = is_normal && path[i] < P521_SCHNORR_HARDENED;
    }
    p521_schnorr_extended_secret_key secret_side;
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&secret_side, &root, path, path_length, NULL),
                  P521_SCHNORR_OK);
    derivation_check_secret_bytes(context, &secret_side, values[DERIVATION_SECRET_KEY].bytes);
    unsigned char public_bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    derivation_public_bytes_of(context, &secret_side, public_bytes);
    CHECK_BYTES(context, public_bytes, values[DERIVATION_PUBLIC_KEY].bytes, sizeof(public_bytes));
    if (is_normal) {
        p521_schnorr_extended_public_key public_side;
        CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&public_side, &root, NULL), P521_SCHNORR_OK);
        CHECK_INTEGER(context,
                      p521_schnorr_extended_public_key_derive(&public_side, &public_side, path, path_length, NULL),
                      P521_SCHNORR_OK);
        derivation_check_public_bytes(context, &public_side, values[DERIVATION_PUBLIC_KEY].bytes);
    }
}

static void test_passing_every_path_of_the_reference_is_reproduced(test_context *context) {
    test_for_each_vector(context, DERIVATIONS_FILE, DERIVATION_VECTOR_COUNT, DERIVATION_VALUE_COUNT,
                         derivation_check_vector);
}

static void test_passing_a_derived_key_signs_like_any_other(test_context *context) {
    p521_schnorr_extended_secret_key secret_side;
    derivation_make_root(context, &secret_side, TEST_SEED + 500u);
    p521_schnorr_extended_public_key public_side;
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&public_side, &secret_side, NULL), P521_SCHNORR_OK);
    const uint32_t path[2] = {3u, 5u};
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&secret_side, &secret_side, path, 2u, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_derive(&public_side, &public_side, path, 2u, NULL),
                  P521_SCHNORR_OK);
    static const unsigned char message[] = "message";
    const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {9u};
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    CHECK_INTEGER(context,
                  p521_schnorr_sign(p521_schnorr_extended_secret_key_secret_key(&secret_side), message, sizeof(message),
                                    auxiliary, signature, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_verify(p521_schnorr_extended_public_key_public_key(&public_side), message,
                                      sizeof(message), signature, sizeof(signature), NULL),
                  P521_SCHNORR_OK);
}

/* ---- Breaking. */

static void test_breaking_a_seed_of_another_length_is_refused(test_context *context) {
    static const size_t lengths[4] = {0, 31u, 65u, 1000u};
    static const unsigned char seed[1000];
    for (size_t i = 0; i < 4u; i++) {
        p521_schnorr_extended_secret_key root;
        memset(&root, 0xff, sizeof(root));
        p521_schnorr_error_detail detail;
        CHECK_INTEGER(context, p521_schnorr_extended_secret_key_from_seed(&root, seed, lengths[i], &detail),
                      P521_SCHNORR_SEED_WRONG_LENGTH);
        CHECK_INTEGER(context, detail.length_bytes, lengths[i]);
        derivation_check_secret_zeroed(context, &root);
    }
}

static void test_breaking_a_public_key_has_no_hardened_child(test_context *context) {
    p521_schnorr_extended_secret_key root;
    derivation_make_root(context, &root, TEST_SEED + 501u);
    p521_schnorr_extended_public_key public_root;
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&public_root, &root, NULL), P521_SCHNORR_OK);
    static const uint32_t refused_indexes[3] = {P521_SCHNORR_HARDENED, P521_SCHNORR_HARDENED + 1u, UINT32_MAX};
    for (size_t i = 0; i < 3u; i++) {
        const uint32_t path[4] = {0, P521_SCHNORR_HARDENED - 1u, refused_indexes[i], 0};
        p521_schnorr_extended_public_key child = public_root;
        p521_schnorr_error_detail detail;
        CHECK_INTEGER(context, p521_schnorr_extended_public_key_derive(&child, &public_root, path, 4u, &detail),
                      P521_SCHNORR_HARDENED_FROM_A_PUBLIC_KEY);
        CHECK_INTEGER(context, detail.index, 2u);
        derivation_check_public_zeroed(context, &child);
    }
}

static void test_breaking_a_tree_has_255_levels(test_context *context) {
    p521_schnorr_extended_secret_key deepest;
    derivation_make_root(context, &deepest, TEST_SEED + 502u);
    static const uint32_t path[P521_DEPTH_MAX] = {0};
    p521_schnorr_extended_public_key public_deepest;
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&public_deepest, &deepest, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&deepest, &deepest, path, P521_DEPTH_MAX, NULL),
                  P521_SCHNORR_OK);
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_serialize(&deepest, bytes, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, bytes[P521_ENVELOPE_DEPTH_AT], P521_DEPTH_MAX);
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&deepest, &deepest, path, 1u, &detail),
                  P521_SCHNORR_DERIVATION_TOO_DEEP);
    CHECK_INTEGER(context, detail.index, 0);
    derivation_check_secret_zeroed(context, &deepest);
    /* One index too many, on the public side: the place of the last one. */
    static const uint32_t longer_path[P521_DEPTH_MAX + 1u] = {0};
    CHECK_INTEGER(context,
                  p521_schnorr_extended_public_key_derive(&public_deepest, &public_deepest, longer_path,
                                                          P521_DEPTH_MAX + 1u, &detail),
                  P521_SCHNORR_DERIVATION_TOO_DEEP);
    CHECK_INTEGER(context, detail.index, P521_DEPTH_MAX);
    derivation_check_public_zeroed(context, &public_deepest);
}

/* A byte of an extended key, changed, and the refusal it must give. */
typedef struct derivation_change {
    size_t offset;
    unsigned char value;
    p521_schnorr_status status;
} derivation_change;

static void test_breaking_each_refusal_of_an_extended_key_has_its_status(test_context *context) {
    p521_schnorr_extended_secret_key root;
    derivation_make_root(context, &root, TEST_SEED + 503u);
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES + 1u] = {0};
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_serialize(&root, bytes, NULL), P521_SCHNORR_OK);
    p521_schnorr_extended_secret_key read_key;
    p521_schnorr_error_detail detail;
    static const size_t wrong_lengths[3] = {0, P521_SCHNORR_EXTENDED_KEY_BYTES - 1u,
                                            P521_SCHNORR_EXTENDED_KEY_BYTES + 1u};
    for (size_t i = 0; i < 3u; i++) {
        CHECK_INTEGER(context, p521_schnorr_extended_secret_key_parse(&read_key, bytes, wrong_lengths[i], &detail),
                      P521_SCHNORR_EXTENDED_KEY_WRONG_LENGTH);
        CHECK_INTEGER(context, detail.length_bytes, wrong_lengths[i]);
        derivation_check_secret_zeroed(context, &read_key);
    }
    static const derivation_change changes[] = {
        {0, 'Q', P521_SCHNORR_EXTENDED_KEY_UNKNOWN_FORMAT},
        {4u, 5u, P521_SCHNORR_EXTENDED_KEY_UNKNOWN_FORMAT},
        {5u, 2u, P521_SCHNORR_EXTENDED_KEY_UNKNOWN_FORMAT},
        {P521_ENVELOPE_KIND_AT, 1u, P521_SCHNORR_EXTENDED_KEY_WRONG_KIND},
        {P521_ENVELOPE_KIND_AT, 2u, P521_SCHNORR_EXTENDED_KEY_WRONG_KIND},
        {P521_ENVELOPE_FINGERPRINT_AT + 3u, 1u, P521_SCHNORR_EXTENDED_KEY_ROOT_WITH_A_PARENT},
        {P521_ENVELOPE_INDEX_AT + 3u, 1u, P521_SCHNORR_EXTENDED_KEY_ROOT_WITH_A_PARENT},
        {P521_ENVELOPE_KEY_AT, 2u, P521_SCHNORR_SECRET_KEY_NOT_BELOW_ORDER},
    };
    for (size_t i = 0; i < sizeof(changes) / sizeof(changes[0]); i++) {
        unsigned char saved = bytes[changes[i].offset];
        bytes[changes[i].offset] = changes[i].value;
        CHECK_INTEGER(
            context, p521_schnorr_extended_secret_key_parse(&read_key, bytes, P521_SCHNORR_EXTENDED_KEY_BYTES, &detail),
            changes[i].status);
        CHECK_INTEGER(context, detail.first_byte,
                      changes[i].status == P521_SCHNORR_EXTENDED_KEY_WRONG_KIND ? changes[i].value : 0);
        derivation_check_secret_zeroed(context, &read_key);
        bytes[changes[i].offset] = saved;
    }
    memset(&bytes[P521_ENVELOPE_KEY_AT], 0, P521_NUMBER_BYTES);
    CHECK_INTEGER(context,
                  p521_schnorr_extended_secret_key_parse(&read_key, bytes, P521_SCHNORR_EXTENDED_KEY_BYTES, NULL),
                  P521_SCHNORR_SECRET_KEY_ZERO);

    unsigned char public_bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    derivation_public_bytes_of(context, &root, public_bytes);
    p521_schnorr_extended_public_key read_public;
    CHECK_INTEGER(context,
                  p521_schnorr_extended_secret_key_parse(&read_key, public_bytes, sizeof(public_bytes), &detail),
                  P521_SCHNORR_EXTENDED_KEY_WRONG_KIND);
    CHECK_INTEGER(context, detail.first_byte, P521_ENVELOPE_PUBLIC_KIND);
    public_bytes[P521_ENVELOPE_KEY_AT] |= 0x02u;
    CHECK_INTEGER(context,
                  p521_schnorr_extended_public_key_parse(&read_public, public_bytes, sizeof(public_bytes), &detail),
                  P521_SCHNORR_PUBLIC_KEY_RESERVED_BITS_SET);
    derivation_check_public_zeroed(context, &read_public);
}

static void test_breaking_a_key_never_read_gives_nothing(test_context *context) {
    p521_schnorr_extended_secret_key cleared_secret;
    p521_schnorr_extended_secret_key_clear(&cleared_secret);
    p521_schnorr_extended_public_key cleared_public;
    memset(&cleared_public, 0, sizeof(cleared_public));
    const uint32_t path[1] = {0};
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    p521_schnorr_extended_secret_key secret_result;
    p521_schnorr_extended_public_key public_result;
    for (size_t path_length = 0; path_length < 2u; path_length++) {
        CHECK_INTEGER(context,
                      p521_schnorr_extended_secret_key_derive(&secret_result, &cleared_secret, path, path_length, NULL),
                      P521_SCHNORR_SECRET_KEY_ZERO);
        derivation_check_secret_zeroed(context, &secret_result);
        CHECK_INTEGER(context,
                      p521_schnorr_extended_public_key_derive(&public_result, &cleared_public, path, path_length, NULL),
                      P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);
        derivation_check_public_zeroed(context, &public_result);
    }
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&public_result, &cleared_secret, NULL),
                  P521_SCHNORR_SECRET_KEY_ZERO);
    memset(bytes, 0xff, sizeof(bytes));
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_serialize(&cleared_secret, bytes, NULL),
                  P521_SCHNORR_SECRET_KEY_ZERO);
    CHECK_INTEGER(context, test_nonzero_length(bytes, sizeof(bytes)), 0);
    memset(bytes, 0xff, sizeof(bytes));
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_serialize(&cleared_public, bytes, NULL),
                  P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);
    CHECK_INTEGER(context, test_nonzero_length(bytes, sizeof(bytes)), 0);
}

/* The bytes that a key keeps beside its point are hashed for a normal child, and written in the 146 bytes. With a bit
 * lost, neither side gives anything. */
static void test_breaking_a_bit_lost_in_the_bytes_of_a_key_gives_no_child(test_context *context) {
    p521_schnorr_extended_secret_key root;
    derivation_make_root(context, &root, TEST_SEED + 305u);
    p521_schnorr_extended_public_key watcher;
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&watcher, &root, NULL), P521_SCHNORR_OK);
    test_lose_a_bit(&root.internal_secret_key.internal_public_key);
    test_lose_a_bit(&watcher.internal_public_key);
    const uint32_t path[1] = {3u};
    p521_schnorr_extended_secret_key secret_result;
    p521_schnorr_extended_public_key public_result;
    for (size_t path_length = 0; path_length < 2u; path_length++) {
        CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&secret_result, &root, path, path_length, NULL),
                      P521_SCHNORR_COMPUTATION_FAULT);
        derivation_check_secret_zeroed(context, &secret_result);
        CHECK_INTEGER(context,
                      p521_schnorr_extended_public_key_derive(&public_result, &watcher, path, path_length, NULL),
                      P521_SCHNORR_COMPUTATION_FAULT);
        derivation_check_public_zeroed(context, &public_result);
    }
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&public_result, &root, NULL),
                  P521_SCHNORR_COMPUTATION_FAULT);
    derivation_check_public_zeroed(context, &public_result);
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    memset(bytes, 0xff, sizeof(bytes));
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_serialize(&watcher, bytes, NULL),
                  P521_SCHNORR_COMPUTATION_FAULT);
    CHECK_INTEGER(context, test_nonzero_length(bytes, sizeof(bytes)), 0);
}

/* A key that changed is not written: the bytes would be kept, and make another key on the day they are read. */
static void derivation_check_not_written(test_context *context, const p521_schnorr_extended_secret_key *secret_side,
                                         const p521_schnorr_extended_public_key *public_side) {
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    memset(bytes, 0xff, sizeof(bytes));
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_serialize(secret_side, bytes, NULL),
                  P521_SCHNORR_COMPUTATION_FAULT);
    CHECK_INTEGER(context, test_nonzero_length(bytes, sizeof(bytes)), 0);
    if (public_side != NULL) {
        memset(bytes, 0xff, sizeof(bytes));
        CHECK_INTEGER(context, p521_schnorr_extended_public_key_serialize(public_side, bytes, NULL),
                      P521_SCHNORR_COMPUTATION_FAULT);
        CHECK_INTEGER(context, test_nonzero_length(bytes, sizeof(bytes)), 0);
    }
}

/* One bit of a place, or of its second copy: those of the second one come after those of the first. */
static void derivation_lose_a_bit(p521_schnorr_tree_place *place, p521_schnorr_tree_place *again, size_t bit) {
    size_t bits_of_a_place = 8u * sizeof(*place);
    unsigned char *bytes = (unsigned char *)(bit < bits_of_a_place ? place : again);
    size_t bit_there = bit % bits_of_a_place;
    bytes[bit_there / 8u] ^= (unsigned char)(1u << (bit_there % 8u));
}

/* The child of a secret that lost a bit is a good key, but the child of nobody: nothing in it would say so. */
static void test_breaking_any_bit_lost_in_the_secret_gives_no_child(test_context *context) {
    p521_schnorr_extended_secret_key root;
    derivation_make_root(context, &root, TEST_SEED + 306u);
    static const uint32_t paths[2][1] = {{3u}, {P521_SCHNORR_HARDENED + 3u}};
    for (size_t bit = 0; bit < TEST_SECRET_BITS; bit++) {
        p521_schnorr_extended_secret_key damaged = root;
        test_lose_a_bit_of_the_secret(&damaged.internal_secret_key, bit);
        p521_schnorr_extended_secret_key child;
        for (size_t i = 0; i < 2u; i++) {
            CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&child, &damaged, paths[i], 1u, NULL),
                          P521_SCHNORR_COMPUTATION_FAULT);
            derivation_check_secret_zeroed(context, &child);
        }
        CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&child, &damaged, NULL, 0, NULL),
                      P521_SCHNORR_COMPUTATION_FAULT);
        derivation_check_secret_zeroed(context, &child);
        derivation_check_not_written(context, &damaged, NULL);
    }
}

/* A chain code goes with every good key: a bit lost in it gives children of another tree, on both sides. */
static void test_breaking_any_bit_lost_in_the_place_gives_nothing(test_context *context) {
    p521_schnorr_extended_secret_key root;
    derivation_make_root(context, &root, TEST_SEED + 307u);
    p521_schnorr_extended_public_key watcher;
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&watcher, &root, NULL), P521_SCHNORR_OK);
    static const uint32_t path[1] = {3u};
    for (size_t bit = 0; bit < 2u * 8u * sizeof(p521_schnorr_tree_place); bit++) {
        p521_schnorr_extended_secret_key damaged_root = root;
        p521_schnorr_extended_public_key damaged_watcher = watcher;
        derivation_lose_a_bit(&damaged_root.internal_place, &damaged_root.internal_place_again, bit);
        derivation_lose_a_bit(&damaged_watcher.internal_place, &damaged_watcher.internal_place_again, bit);
        for (size_t path_length = 0; path_length < 2u; path_length++) {
            p521_schnorr_extended_secret_key secret_child;
            CHECK_INTEGER(
                context, p521_schnorr_extended_secret_key_derive(&secret_child, &damaged_root, path, path_length, NULL),
                P521_SCHNORR_COMPUTATION_FAULT);
            derivation_check_secret_zeroed(context, &secret_child);
            p521_schnorr_extended_public_key public_child;
            CHECK_INTEGER(
                context,
                p521_schnorr_extended_public_key_derive(&public_child, &damaged_watcher, path, path_length, NULL),
                P521_SCHNORR_COMPUTATION_FAULT);
            derivation_check_public_zeroed(context, &public_child);
        }
        p521_schnorr_extended_public_key public_side;
        CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&public_side, &damaged_root, NULL),
                      P521_SCHNORR_COMPUTATION_FAULT);
        derivation_check_public_zeroed(context, &public_side);
        derivation_check_not_written(context, &damaged_root, &damaged_watcher);
    }
}

/* ---- Neutral. */

static void test_neutral_no_index_gives_the_key_itself_and_the_start_stays(test_context *context) {
    p521_schnorr_extended_secret_key root;
    derivation_make_root(context, &root, TEST_SEED + 504u);
    unsigned char before[P521_SCHNORR_EXTENDED_KEY_BYTES];
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_serialize(&root, before, NULL), P521_SCHNORR_OK);
    p521_schnorr_extended_secret_key same;
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&same, &root, NULL, 0, NULL), P521_SCHNORR_OK);
    derivation_check_secret_bytes(context, &same, before);
    const uint32_t path[1] = {P521_SCHNORR_HARDENED};
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&same, &root, path, 1u, NULL), P521_SCHNORR_OK);
    derivation_check_secret_bytes(context, &root, before);
}

static void test_neutral_a_path_at_once_equals_its_steps(test_context *context) {
    p521_schnorr_extended_secret_key at_once;
    derivation_make_root(context, &at_once, TEST_SEED + 505u);
    p521_schnorr_extended_secret_key by_steps = at_once;
    const uint32_t path[5] = {P521_SCHNORR_HARDENED + 44u, 1u, P521_SCHNORR_HARDENED - 1u, UINT32_MAX, 0};
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&at_once, &at_once, path, 5u, NULL),
                  P521_SCHNORR_OK);
    for (size_t i = 0; i < 5u; i++) {
        CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&by_steps, &by_steps, &path[i], 1u, NULL),
                      P521_SCHNORR_OK);
    }
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_serialize(&at_once, bytes, NULL), P521_SCHNORR_OK);
    derivation_check_secret_bytes(context, &by_steps, bytes);
}

/* ---- Inverse. */

static void test_inverse_an_extended_key_is_read_back(test_context *context) {
    test_generator generator = {TEST_SEED + 506u};
    p521_schnorr_extended_secret_key key;
    derivation_make_root(context, &key, TEST_SEED + 507u);
    for (unsigned round = 0; round < DERIVATION_ROUNDS; round++) {
        unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
        CHECK_INTEGER(context, p521_schnorr_extended_secret_key_serialize(&key, bytes, NULL), P521_SCHNORR_OK);
        p521_schnorr_extended_secret_key read_key;
        CHECK_INTEGER(context, p521_schnorr_extended_secret_key_parse(&read_key, bytes, sizeof(bytes), NULL),
                      P521_SCHNORR_OK);
        derivation_check_secret_bytes(context, &read_key, bytes);

        unsigned char public_bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
        derivation_public_bytes_of(context, &read_key, public_bytes);
        p521_schnorr_extended_public_key read_public;
        CHECK_INTEGER(context,
                      p521_schnorr_extended_public_key_parse(&read_public, public_bytes, sizeof(public_bytes), NULL),
                      P521_SCHNORR_OK);
        derivation_check_public_bytes(context, &read_public, public_bytes);
        const uint32_t path[1] = {(uint32_t)test_next_word(&generator)};
        CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&key, &read_key, path, 1u, NULL),
                      P521_SCHNORR_OK);
    }
}

/* The danger the header warns of: an extended public key and the secret of a normal child give the parent. */
/* The bit is put back: the key was refused, and nothing in it was spoiled. */
static void test_inverse_a_key_whose_bit_is_put_back_derives_again(test_context *context) {
    p521_schnorr_extended_secret_key root;
    derivation_make_root(context, &root, TEST_SEED + 308u);
    static const uint32_t path[2] = {P521_SCHNORR_HARDENED + 3u, 4u};
    p521_schnorr_extended_secret_key expected;
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&expected, &root, path, 2u, NULL), P521_SCHNORR_OK);
    p521_schnorr_extended_secret_key child;
    test_lose_a_bit_of_the_secret(&root.internal_secret_key, 77u);
    derivation_lose_a_bit(&root.internal_place, &root.internal_place_again, 78u);
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&child, &root, path, 2u, NULL),
                  P521_SCHNORR_COMPUTATION_FAULT);
    test_lose_a_bit_of_the_secret(&root.internal_secret_key, 77u);
    derivation_lose_a_bit(&root.internal_place, &root.internal_place_again, 78u);
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&child, &root, path, 2u, NULL), P521_SCHNORR_OK);
    unsigned char child_bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    unsigned char expected_bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_serialize(&child, child_bytes, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_serialize(&expected, expected_bytes, NULL),
                  P521_SCHNORR_OK);
    CHECK_BYTES(context, child_bytes, expected_bytes, sizeof(child_bytes));
}

static void test_inverse_a_normal_child_gives_its_parent_away(test_context *context) {
    p521_schnorr_extended_secret_key parent;
    derivation_make_root(context, &parent, TEST_SEED + 508u);
    p521_schnorr_extended_public_key public_parent;
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&public_parent, &parent, NULL), P521_SCHNORR_OK);
    const uint32_t path[1] = {12u};
    p521_schnorr_extended_secret_key child;
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&child, &parent, path, 1u, NULL), P521_SCHNORR_OK);

    p521_derived_node node;
    p521_derive_child_node(&node, &public_parent.internal_place, public_parent.internal_public_key.internal_encoding,
                           path[0]);
    p521_scalar tweak;
    p521_scalar_from_draw(&tweak, node.draw);
    p521_scalar_negate(&tweak, &tweak);
    p521_scalar found_secret;
    CHECK(context, p521_secret_of_key(&found_secret, &child.internal_secret_key));
    p521_scalar_add(&found_secret, &found_secret, &tweak);
    CHECK(context, memcmp(found_secret.limbs, parent.internal_secret_key.internal_secret_words,
                          sizeof(found_secret.limbs)) == 0);
}

/* ---- Derived. */

static void test_derived_both_sides_reach_the_same_child(test_context *context) {
    test_generator generator = {TEST_SEED + 509u};
    for (unsigned round = 0; round < DERIVATION_ROUNDS; round++) {
        p521_schnorr_extended_secret_key secret_side;
        derivation_make_root(context, &secret_side, TEST_SEED + 600u + round);
        p521_schnorr_extended_public_key public_side;
        CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&public_side, &secret_side, NULL), P521_SCHNORR_OK);
        uint32_t path[3];
        for (size_t i = 0; i < 3u; i++) {
            path[i] = (uint32_t)test_next_word(&generator) & (P521_SCHNORR_HARDENED - 1u);
        }
        CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&secret_side, &secret_side, path, 3u, NULL),
                      P521_SCHNORR_OK);
        CHECK_INTEGER(context, p521_schnorr_extended_public_key_derive(&public_side, &public_side, path, 3u, NULL),
                      P521_SCHNORR_OK);
        unsigned char expected[P521_SCHNORR_EXTENDED_KEY_BYTES];
        derivation_public_bytes_of(context, &secret_side, expected);
        derivation_check_public_bytes(context, &public_side, expected);
    }
}

static void test_derived_the_children_of_a_key_carry_its_fingerprint(test_context *context) {
    p521_schnorr_extended_secret_key parent;
    derivation_make_root(context, &parent, TEST_SEED + 510u);
    unsigned char identifier[P521_SCHNORR_KEY_IDENTIFIER_BYTES];
    p521_schnorr_public_key_identifier(&parent.internal_secret_key.internal_public_key, identifier);
    static const uint32_t indexes[2] = {0x01020304u, 0x81020304u};
    for (size_t i = 0; i < 2u; i++) {
        p521_schnorr_extended_secret_key child;
        CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&child, &parent, &indexes[i], 1u, NULL),
                      P521_SCHNORR_OK);
        unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
        CHECK_INTEGER(context, p521_schnorr_extended_secret_key_serialize(&child, bytes, NULL), P521_SCHNORR_OK);
        CHECK_BYTES(context, &bytes[P521_ENVELOPE_FINGERPRINT_AT], identifier, P521_SCHNORR_FINGERPRINT_BYTES);
        const unsigned char expected_index[P521_INDEX_BYTES] = {(unsigned char)(i == 0 ? 0x01u : 0x81u), 2u, 3u, 4u};
        CHECK_BYTES(context, &bytes[P521_ENVELOPE_INDEX_AT], expected_index, P521_INDEX_BYTES);
        CHECK_INTEGER(context, bytes[P521_ENVELOPE_DEPTH_AT], 1u);
    }
}

#ifdef TEST_CAN_SEARCH_THE_STACK

/* What the thread that derives reads and writes. */
typedef struct derivation_call {
    unsigned char seed[P521_SCHNORR_SEED_MAX_BYTES];
    p521_schnorr_extended_secret_key start;
    uint32_t path[2];
    p521_schnorr_extended_secret_key result;
    p521_schnorr_extended_public_key public_side;
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    p521_schnorr_status status;
} derivation_call;

static void derivation_call_from_seed(void *argument) {
    derivation_call *call = (derivation_call *)argument;
    call->status = p521_schnorr_extended_secret_key_from_seed(&call->result, call->seed, sizeof(call->seed), NULL);
}

static void derivation_call_derive(void *argument) {
    derivation_call *call = (derivation_call *)argument;
    call->status = p521_schnorr_extended_secret_key_derive(&call->result, &call->start, call->path, 2u, NULL);
}

static void derivation_call_serialize(void *argument) {
    derivation_call *call = (derivation_call *)argument;
    call->status = p521_schnorr_extended_secret_key_serialize(&call->start, call->bytes, NULL);
}

static void derivation_call_parse(void *argument) {
    derivation_call *call = (derivation_call *)argument;
    call->status = p521_schnorr_extended_secret_key_parse(&call->result, call->bytes, sizeof(call->bytes), NULL);
}

static void derivation_call_public_side(void *argument) {
    derivation_call *call = (derivation_call *)argument;
    call->status = p521_schnorr_extended_public_key_of(&call->public_side, &call->start, NULL);
}

static void derivation_check_no_trace(test_context *context, derivation_call *call, void (*function)(void *argument),
                                      const test_needles *needles) {
    CHECK(context, test_run_on_the_stack(function, call));
    CHECK_INTEGER(context, call->status, P521_SCHNORR_OK);
    CHECK(context, test_stack_is_written_over());
    CHECK_INTEGER(context, test_search_what_is_left(needles, 1), 0);
}

static void derivation_add_key(test_needles *needles, const p521_schnorr_extended_secret_key *key, const char *name) {
    p521_scalar secret;
    p521_copy_words(secret.limbs, key->internal_secret_key.internal_secret_words, P521_LIMB_COUNT);
    test_add_scalar(needles, &secret, name);
    test_add_bytes(needles, key->internal_place.internal_chain_code, P521_SCHNORR_CHAIN_CODE_BYTES, "a chain code");
}

static void test_derived_deriving_leaves_no_secret_on_its_stack(test_context *context) {
    static derivation_call call;
    static test_needles needles;
    test_generator generator = {TEST_SEED + 511u};
    test_fill(&generator, call.seed, sizeof(call.seed));
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_from_seed(&call.start, call.seed, sizeof(call.seed), NULL),
                  P521_SCHNORR_OK);
    needles.count = 0;
    test_add_bytes(&needles, call.seed, sizeof(call.seed), "the seed");
    derivation_add_key(&needles, &call.start, "the root");
    derivation_check_no_trace(context, &call, derivation_call_from_seed, &needles);

    call.path[0] = P521_SCHNORR_HARDENED + 1u;
    call.path[1] = 2u;
    p521_schnorr_extended_secret_key child;
    p521_schnorr_extended_secret_key grandchild;
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&child, &call.start, call.path, 1u, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&grandchild, &call.start, call.path, 2u, NULL),
                  P521_SCHNORR_OK);
    needles.count = 0;
    derivation_add_key(&needles, &call.start, "the root");
    derivation_add_key(&needles, &child, "the child");
    derivation_add_key(&needles, &grandchild, "the grandchild");
    CHECK(context, needles.count > 80u && needles.count < TEST_MAX_NEEDLES);
    derivation_check_no_trace(context, &call, derivation_call_derive, &needles);
    CHECK(context, memcmp(call.result.internal_secret_key.internal_secret_words,
                          grandchild.internal_secret_key.internal_secret_words,
                          sizeof(grandchild.internal_secret_key.internal_secret_words)) == 0);

    needles.count = 0;
    derivation_add_key(&needles, &call.start, "the root");
    derivation_check_no_trace(context, &call, derivation_call_serialize, &needles);
    derivation_check_no_trace(context, &call, derivation_call_parse, &needles);
    CHECK(context, memcmp(call.result.internal_secret_key.internal_secret_words,
                          call.start.internal_secret_key.internal_secret_words,
                          sizeof(call.start.internal_secret_key.internal_secret_words)) == 0);

    /* The public side has the chain code of the key, not its secret. This function only copies: it cleans nothing. */
    p521_scalar secret;
    p521_copy_words(secret.limbs, call.start.internal_secret_key.internal_secret_words, P521_LIMB_COUNT);
    needles.count = 0;
    test_add_scalar(&needles, &secret, "the root");
    CHECK(context, test_run_on_the_stack(derivation_call_public_side, &call));
    CHECK_INTEGER(context, call.status, P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_search_what_is_left(&needles, 1), 0);
}

static void clear_an_extended_key(void) {
    p521_schnorr_extended_secret_key unused;
    p521_schnorr_extended_secret_key_clear(&unused);
}

static void test_derived_clearing_an_extended_key_zeroes_the_registers(test_context *context) {
    CHECK_INTEGER(context, test_words_left_in_the_registers(context, clear_an_extended_key), 0);
}

#endif

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_every_path_of_the_reference_is_reproduced),
        TEST_CASE(test_passing_a_derived_key_signs_like_any_other),
        TEST_CASE(test_breaking_a_seed_of_another_length_is_refused),
        TEST_CASE(test_breaking_a_public_key_has_no_hardened_child),
        TEST_CASE(test_breaking_a_tree_has_255_levels),
        TEST_CASE(test_breaking_each_refusal_of_an_extended_key_has_its_status),
        TEST_CASE(test_breaking_a_key_never_read_gives_nothing),
        TEST_CASE(test_breaking_a_bit_lost_in_the_bytes_of_a_key_gives_no_child),
        TEST_CASE(test_breaking_any_bit_lost_in_the_secret_gives_no_child),
        TEST_CASE(test_breaking_any_bit_lost_in_the_place_gives_nothing),
        TEST_CASE(test_neutral_no_index_gives_the_key_itself_and_the_start_stays),
        TEST_CASE(test_neutral_a_path_at_once_equals_its_steps),
        TEST_CASE(test_inverse_an_extended_key_is_read_back),
        TEST_CASE(test_inverse_a_key_whose_bit_is_put_back_derives_again),
        TEST_CASE(test_inverse_a_normal_child_gives_its_parent_away),
        TEST_CASE(test_derived_both_sides_reach_the_same_child),
        TEST_CASE(test_derived_the_children_of_a_key_carry_its_fingerprint),
#ifdef TEST_CAN_SEARCH_THE_STACK
        TEST_CASE(test_derived_deriving_leaves_no_secret_on_its_stack),
        TEST_CASE(test_derived_clearing_an_extended_key_zeroes_the_registers),
#endif
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("test_derivation", cases, TEST_CASE_COUNT(cases), filter);
}
