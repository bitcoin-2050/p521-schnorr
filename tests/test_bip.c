/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The tests of the format of the draft BIP (p521_schnorr_bip.h). The build defines P521_SCHNORR_MODULE_BIP for this
 * program, whether or not the library has the module. Usage: test_bip [part of the names of the tests]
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

/* The vectors of the BIP: tests/data/README.md. */
#define BIP_SIGNATURES_FILE P521_SCHNORR_TEST_DATA_DIRECTORY "/bip_signatures.txt"
#define BIP_VERIFICATIONS_FILE P521_SCHNORR_TEST_DATA_DIRECTORY "/bip_verifications.txt"
#define BIP_REFUSED_SECRETS_FILE P521_SCHNORR_TEST_DATA_DIRECTORY "/bip_refused_secret_keys.txt"
#define BIP_POINTS_FILE P521_SCHNORR_TEST_DATA_DIRECTORY "/bip_points.txt"
#define BIP_SIGNATURE_COUNT 22u
#define BIP_VERIFICATION_COUNT 91u
#define BIP_REFUSED_SECRET_COUNT 12u
#define BIP_POINT_COUNT 13u
#define BIP_ROUNDS 16u

/* The values of a line of each file, after its name. */
enum {
    SIGNED_SECRET,
    SIGNED_AUXILIARY,
    SIGNED_MESSAGE,
    SIGNED_PUBLIC_KEY,
    SIGNED_SIGNATURE,
    SIGNED_VALUE_COUNT
};
enum {
    VERIFIED_IS_VALID,
    VERIFIED_MESSAGE,
    VERIFIED_PUBLIC_KEY,
    VERIFIED_SIGNATURE,
    VERIFIED_VALUE_COUNT
};
enum {
    POINT_ENCODING,
    POINT_X,
    POINT_Y,
    POINT_VALUE_COUNT
};

/* A key, a message and its signature in this format, drawn from a seed. */
typedef struct bip_case {
    p521_schnorr_secret_key secret_key;
    unsigned char message[48];
    unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES];
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
} bip_case;

static void bip_make_case(test_context *context, bip_case *made, uint64_t seed) {
    test_generator generator = {seed};
    test_random_key(context, &generator, &made->secret_key);
    test_fill(&generator, made->message, sizeof(made->message));
    test_fill(&generator, made->auxiliary, sizeof(made->auxiliary));
    CHECK_INTEGER(context,
                  p521_schnorr_bip_sign(&made->secret_key, made->message, sizeof(made->message), made->auxiliary,
                                        made->signature, NULL),
                  P521_SCHNORR_OK);
}

static p521_schnorr_status bip_verify_case(const bip_case *made, const unsigned char *signature,
                                           size_t signature_length, p521_schnorr_error_detail *detail) {
    return p521_schnorr_bip_verify(p521_schnorr_secret_key_public_key(&made->secret_key), made->message,
                                   sizeof(made->message), signature, signature_length, detail);
}

/* ---- Passing. */

static void bip_check_signature(test_context *context, const test_vector *vector) {
    const test_value *values = vector->values;
    p521_schnorr_secret_key secret_key;
    CHECK_INTEGER(
        context,
        p521_schnorr_bip_secret_key_parse(&secret_key, values[SIGNED_SECRET].bytes, values[SIGNED_SECRET].length, NULL),
        P521_SCHNORR_OK);
    unsigned char public_key[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_bip_public_key_serialize(p521_schnorr_secret_key_public_key(&secret_key), public_key);
    CHECK_BYTES(context, public_key, values[SIGNED_PUBLIC_KEY].bytes, sizeof(public_key));
    CHECK_INTEGER(context, values[SIGNED_AUXILIARY].length, P521_SCHNORR_AUXILIARY_BYTES);
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    CHECK_INTEGER(context,
                  p521_schnorr_bip_sign(&secret_key, values[SIGNED_MESSAGE].bytes, values[SIGNED_MESSAGE].length,
                                        values[SIGNED_AUXILIARY].bytes, signature, NULL),
                  P521_SCHNORR_OK);
    CHECK_BYTES(context, signature, values[SIGNED_SIGNATURE].bytes, sizeof(signature));
}

static void test_passing_every_signature_of_the_bip_is_reproduced(test_context *context) {
    test_for_each_vector(context, BIP_SIGNATURES_FILE, BIP_SIGNATURE_COUNT, SIGNED_VALUE_COUNT, bip_check_signature);
}

static void bip_check_verification(test_context *context, const test_vector *vector) {
    const test_value *values = vector->values;
    p521_schnorr_public_key public_key;
    p521_schnorr_status status = p521_schnorr_bip_public_key_parse(&public_key, values[VERIFIED_PUBLIC_KEY].bytes,
                                                                   values[VERIFIED_PUBLIC_KEY].length, NULL);
    if (status == P521_SCHNORR_OK) {
        status = p521_schnorr_bip_verify(&public_key, values[VERIFIED_MESSAGE].bytes, values[VERIFIED_MESSAGE].length,
                                         values[VERIFIED_SIGNATURE].bytes, values[VERIFIED_SIGNATURE].length, NULL);
    }
    CHECK_INTEGER(context, status == P521_SCHNORR_OK, values[VERIFIED_IS_VALID].bytes[0]);
}

static void test_passing_every_verdict_of_the_bip_is_the_same(test_context *context) {
    test_for_each_vector(context, BIP_VERIFICATIONS_FILE, BIP_VERIFICATION_COUNT, VERIFIED_VALUE_COUNT,
                         bip_check_verification);
}

static void bip_check_point(test_context *context, const test_vector *vector) {
    const test_value *values = vector->values;
    p521_schnorr_public_key public_key;
    p521_schnorr_status status = p521_schnorr_bip_public_key_parse(&public_key, values[POINT_ENCODING].bytes,
                                                                   values[POINT_ENCODING].length, NULL);
    CHECK_INTEGER(context, status == P521_SCHNORR_OK, values[POINT_X].length != 0);
    if (status != P521_SCHNORR_OK) {
        return;
    }
    p521_affine_point point;
    CHECK(context, p521_public_key_point(&point, &public_key));
    unsigned char coordinate[P521_FIELD_BYTES];
    p521_field_to_bytes(coordinate, &point.x_coordinate);
    CHECK_BYTES(context, coordinate, values[POINT_X].bytes, sizeof(coordinate));
    p521_field_to_bytes(coordinate, &point.y_coordinate);
    CHECK_BYTES(context, coordinate, values[POINT_Y].bytes, sizeof(coordinate));
}

static void test_passing_every_point_of_the_bip_is_read_or_refused_alike(test_context *context) {
    test_for_each_vector(context, BIP_POINTS_FILE, BIP_POINT_COUNT, POINT_VALUE_COUNT, bip_check_point);
}

/* The example of FIPS 180-4, then the letter `a` repeated, for the lengths where the end of a message meets the end of a
 * block. The hashes of these come from the hashlib of Python. */
static void test_passing_sha256_gives_the_known_hashes(test_context *context) {
    static const struct {
        size_t length;
        const char *hash;
    } REPEATED[] = {{0u, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
                    {55u, "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"},
                    {56u, "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"},
                    {63u, "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34"},
                    {64u, "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"},
                    {119u, "31eba51c313a5c08226adf18d4a359cfdfd8d2e816b13f4af952f7ea6584dcfb"},
                    {120u, "2f3d335432c70b580af0e8e1b3674a7c020d683aa5f73aaaedfdc55af904c21c"}};
    p521_sha256 state;
    unsigned char hash[P521_SHA256_BYTES];
    unsigned char expected[P521_SHA256_BYTES];
    size_t expected_length = 0;
    p521_sha256_init(&state);
    p521_sha256_absorb(&state, (const unsigned char *)"abc", 3u);
    p521_sha256_finish(&state, hash);
    CHECK(context, hex_decode_string(expected, sizeof(expected), &expected_length,
                                     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
    CHECK_BYTES(context, hash, expected, sizeof(hash));

    unsigned char message[2u * P521_SHA256_BLOCK_SIZE_BYTES];
    memset(message, 'a', sizeof(message));
    for (size_t i = 0; i < sizeof(REPEATED) / sizeof(REPEATED[0]); i++) {
        p521_sha256_init(&state);
        p521_sha256_absorb(&state, message, REPEATED[i].length);
        p521_sha256_finish(&state, hash);
        CHECK(context, hex_decode_string(expected, sizeof(expected), &expected_length, REPEATED[i].hash));
        CHECK_BYTES(context, hash, expected, sizeof(hash));
    }
}

/* ---- Breaking. */

static void bip_check_refused_secret(test_context *context, const test_vector *vector) {
    p521_schnorr_secret_key secret_key;
    memset(&secret_key, 0xa5, sizeof(secret_key));
    p521_schnorr_status status =
        p521_schnorr_bip_secret_key_parse(&secret_key, vector->values[0].bytes, vector->values[0].length, NULL);
    const unsigned char first_byte = vector->values[0].bytes[0];
    if (first_byte != 0x10u && first_byte != 0x14u) {
        CHECK_INTEGER(context, status, P521_SCHNORR_SECRET_KEY_WRONG_FIRST_BYTE);
    } else {
        CHECK(context, status == P521_SCHNORR_SECRET_KEY_NOT_BELOW_ORDER || status == P521_SCHNORR_SECRET_KEY_ZERO);
    }
    CHECK_INTEGER(context, test_nonzero_length(&secret_key, sizeof(secret_key)), 0);
}

static void test_breaking_every_secret_key_that_the_bip_refuses_is_refused(test_context *context) {
    test_for_each_vector(context, BIP_REFUSED_SECRETS_FILE, BIP_REFUSED_SECRET_COUNT, 1u, bip_check_refused_secret);
}

/* The 256 first bytes of a key and of a signature: those of the format are read, the others are named. */
static void test_breaking_every_other_first_byte_is_refused_by_name(test_context *context) {
    bip_case made;
    bip_make_case(context, &made, TEST_SEED + 900u);
    unsigned char key_bytes[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_bip_public_key_serialize(p521_schnorr_secret_key_public_key(&made.secret_key), key_bytes);
    for (unsigned first_byte = 0; first_byte <= 0xffu; first_byte++) {
        p521_schnorr_error_detail detail;
        p521_schnorr_public_key public_key;
        memset(&public_key, 0xa5, sizeof(public_key));
        key_bytes[0] = (unsigned char)first_byte;
        p521_schnorr_status status =
            p521_schnorr_bip_public_key_parse(&public_key, key_bytes, sizeof(key_bytes), &detail);
        int is_a_key = first_byte >= 0x08u && first_byte <= 0x0bu;
        CHECK_INTEGER(context, status != P521_SCHNORR_PUBLIC_KEY_RESERVED_BITS_SET, is_a_key);
        CHECK_INTEGER(context, detail.first_byte, is_a_key ? 0u : first_byte);
        /* Field by field: nobody writes the bytes that the compiler leaves after the last one. */
        size_t kept_bytes = test_nonzero_length(public_key.internal_x_words, sizeof(public_key.internal_x_words)) +
                            test_nonzero_length(public_key.internal_y_words, sizeof(public_key.internal_y_words)) +
                            test_nonzero_length(public_key.internal_encoding, sizeof(public_key.internal_encoding));
        CHECK_INTEGER(context, status == P521_SCHNORR_OK, kept_bytes != 0);

        made.signature[0] = (unsigned char)first_byte;
        status = bip_verify_case(&made, made.signature, sizeof(made.signature), &detail);
        int is_a_signature = first_byte >= 0x18u && first_byte <= 0x1fu;
        CHECK_INTEGER(context, status != P521_SCHNORR_SIGNATURE_RESERVED_BITS_SET, is_a_signature);
        CHECK_INTEGER(context, detail.first_byte, is_a_signature ? 0u : first_byte);
    }
}

static void test_breaking_any_bit_changed_in_a_signature_is_refused(test_context *context) {
    bip_case made;
    bip_make_case(context, &made, TEST_SEED + 901u);
    CHECK_INTEGER(context, bip_verify_case(&made, made.signature, sizeof(made.signature), NULL), P521_SCHNORR_OK);
    for (size_t bit = 0; bit < 8u * sizeof(made.signature); bit++) {
        made.signature[bit / 8u] ^= (unsigned char)(1u << (bit % 8u));
        CHECK(context, bip_verify_case(&made, made.signature, sizeof(made.signature), NULL) != P521_SCHNORR_OK);
        made.signature[bit / 8u] ^= (unsigned char)(1u << (bit % 8u));
    }
}

static void test_breaking_a_wrong_length_is_refused_with_its_value(test_context *context) {
    bip_case made;
    bip_make_case(context, &made, TEST_SEED + 902u);
    unsigned char bytes[P521_SCHNORR_SIGNATURE_BYTES + 1u] = {0};
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context, bip_verify_case(&made, bytes, sizeof(bytes), &detail), P521_SCHNORR_SIGNATURE_WRONG_LENGTH);
    CHECK_INTEGER(context, detail.length_bytes, sizeof(bytes));
    p521_schnorr_public_key public_key;
    CHECK_INTEGER(context, p521_schnorr_bip_public_key_parse(&public_key, bytes, 67u, &detail),
                  P521_SCHNORR_PUBLIC_KEY_WRONG_LENGTH);
    CHECK_INTEGER(context, detail.length_bytes, 67);
    p521_schnorr_secret_key secret_key;
    CHECK_INTEGER(context, p521_schnorr_bip_secret_key_parse(&secret_key, bytes, 65u, &detail),
                  P521_SCHNORR_SECRET_KEY_WRONG_LENGTH);
    CHECK_INTEGER(context, detail.length_bytes, 65);
}

static void test_breaking_a_key_never_read_signs_and_verifies_nothing(test_context *context) {
    bip_case made;
    bip_make_case(context, &made, TEST_SEED + 903u);
    p521_schnorr_public_key cleared_key;
    memset(&cleared_key, 0, sizeof(cleared_key));
    CHECK_INTEGER(context,
                  p521_schnorr_bip_verify(&cleared_key, made.message, sizeof(made.message), made.signature,
                                          sizeof(made.signature), NULL),
                  P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);
    p521_schnorr_secret_key_clear(&made.secret_key);
    CHECK_INTEGER(context,
                  p521_schnorr_bip_sign(&made.secret_key, made.message, sizeof(made.message), made.auxiliary,
                                        made.signature, NULL),
                  P521_SCHNORR_SECRET_KEY_ZERO);
    CHECK_INTEGER(context, test_nonzero_length(made.signature, sizeof(made.signature)), 0);
}

/* A signature made with a bit lost, in the secret or in the bytes kept beside the point, is not given out. */
static void test_breaking_a_bit_lost_in_the_key_gives_no_signature(test_context *context) {
    bip_case made;
    bip_make_case(context, &made, TEST_SEED + 904u);
    p521_schnorr_secret_key damaged = made.secret_key;
    test_lose_a_bit(&damaged.internal_public_key);
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(
        context,
        p521_schnorr_bip_sign(&damaged, made.message, sizeof(made.message), made.auxiliary, made.signature, &detail),
        P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_EQUATION_FAILS);
    CHECK_INTEGER(context, test_nonzero_length(made.signature, sizeof(made.signature)), 0);
    damaged = made.secret_key;
    test_lose_a_bit_of_the_secret(&damaged, 100u);
    CHECK_INTEGER(
        context,
        p521_schnorr_bip_sign(&damaged, made.message, sizeof(made.message), made.auxiliary, made.signature, NULL),
        P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
}

#if SIZE_MAX > UINT32_MAX
/* The length is refused before a byte of the message is read. */
static void test_breaking_a_message_of_four_gigabytes_is_not_signed(test_context *context) {
    bip_case made;
    bip_make_case(context, &made, TEST_SEED + 905u);
    const size_t too_long = (size_t)P521_SCHNORR_BIP_SIGNED_MESSAGE_MAX_BYTES + 1u;
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(
        context,
        p521_schnorr_bip_sign(&made.secret_key, made.message, too_long, made.auxiliary, made.signature, &detail),
        P521_SCHNORR_SIGN_MESSAGE_TOO_LONG);
    CHECK_INTEGER(context, detail.length_bytes, too_long);
    CHECK_INTEGER(context, test_nonzero_length(made.signature, sizeof(made.signature)), 0);
}
#endif

/* ---- Neutral. */

/* The same key, message and random bytes: each format refuses the signature of the other one. */
static void test_neutral_the_two_formats_never_accept_each_other(test_context *context) {
    for (unsigned round = 0; round < BIP_ROUNDS; round++) {
        bip_case made;
        bip_make_case(context, &made, TEST_SEED + 910u + round);
        const p521_schnorr_public_key *public_key = p521_schnorr_secret_key_public_key(&made.secret_key);
        unsigned char other[P521_SCHNORR_SIGNATURE_BYTES];
        CHECK_INTEGER(
            context,
            p521_schnorr_sign(&made.secret_key, made.message, sizeof(made.message), made.auxiliary, other, NULL),
            P521_SCHNORR_OK);
        CHECK_INTEGER(context, bip_verify_case(&made, other, sizeof(other), NULL),
                      P521_SCHNORR_SIGNATURE_RESERVED_BITS_SET);
        CHECK_INTEGER(context,
                      p521_schnorr_verify(public_key, made.message, sizeof(made.message), made.signature,
                                          sizeof(made.signature), NULL),
                      P521_SCHNORR_SIGNATURE_RESERVED_BITS_SET);
        /* With the first byte of the other format, it is well formed and still not a signature. */
        p521_signature_parts parts;
        p521_split_signature(&parts, other);
        p521_bip_join_signature(other, &parts);
        CHECK_INTEGER(context, bip_verify_case(&made, other, sizeof(other), NULL), P521_SCHNORR_EQUATION_FAILS);
    }
}

static void test_neutral_an_empty_message_may_be_null(test_context *context) {
    bip_case made;
    bip_make_case(context, &made, TEST_SEED + 930u);
    CHECK_INTEGER(context, p521_schnorr_bip_sign(&made.secret_key, NULL, 0, made.auxiliary, made.signature, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_bip_verify(p521_schnorr_secret_key_public_key(&made.secret_key), NULL, 0, made.signature,
                                          sizeof(made.signature), NULL),
                  P521_SCHNORR_OK);
}

/* ---- Inverse. */

static void test_inverse_a_key_written_is_read_again(test_context *context) {
    for (unsigned round = 0; round < BIP_ROUNDS; round++) {
        bip_case made;
        bip_make_case(context, &made, TEST_SEED + 940u + round);
        const p521_schnorr_public_key *public_key = p521_schnorr_secret_key_public_key(&made.secret_key);
        unsigned char bytes[P521_SCHNORR_PUBLIC_KEY_BYTES];
        p521_schnorr_bip_public_key_serialize(public_key, bytes);
        p521_schnorr_public_key read_key;
        CHECK_INTEGER(context, p521_schnorr_bip_public_key_parse(&read_key, bytes, sizeof(bytes), NULL),
                      P521_SCHNORR_OK);
        CHECK_BYTES(context, read_key.internal_encoding, public_key->internal_encoding, P521_POINT_BYTES);
    }
}

static void test_inverse_a_signature_split_is_joined_again(test_context *context) {
    for (unsigned round = 0; round < BIP_ROUNDS; round++) {
        bip_case made;
        bip_make_case(context, &made, TEST_SEED + 960u + round);
        p521_signature_parts parts;
        unsigned char joined[P521_SCHNORR_SIGNATURE_BYTES];
        p521_bip_split_signature(&parts, made.signature);
        p521_bip_join_signature(joined, &parts);
        CHECK_BYTES(context, joined, made.signature, sizeof(joined));
    }
}

/* ---- Derived. */

/* A hash does not depend on how its bytes come, for every length around the ends of two blocks. */
static void test_derived_a_hash_does_not_depend_on_the_pieces(test_context *context) {
    unsigned char message[3u * P521_SHA256_BLOCK_SIZE_BYTES];
    test_generator generator = {TEST_SEED + 980u};
    test_fill(&generator, message, sizeof(message));
    for (size_t length = 0; length <= sizeof(message); length++) {
        p521_sha256 state;
        unsigned char whole[P521_SHA256_BYTES];
        p521_sha256_init(&state);
        p521_sha256_absorb(&state, message, length);
        p521_sha256_finish(&state, whole);
        unsigned char in_pieces[P521_SHA256_BYTES];
        size_t first_piece = length / 3u;
        p521_sha256_init(&state);
        p521_sha256_absorb(&state, message, first_piece);
        p521_sha256_absorb(&state, &message[first_piece], length - first_piece);
        p521_sha256_finish(&state, in_pieces);
        CHECK_BYTES(context, in_pieces, whole, sizeof(whole));
    }
}

/* The nonce depends on the random bytes, on the message and on the key: a nonce used twice gives the key away. */
static void test_derived_each_signature_has_a_nonce_of_its_own(test_context *context) {
    bip_case made;
    bip_make_case(context, &made, TEST_SEED + 981u);
    unsigned char other[P521_SCHNORR_SIGNATURE_BYTES];
    made.auxiliary[0] ^= 1u;
    CHECK_INTEGER(
        context,
        p521_schnorr_bip_sign(&made.secret_key, made.message, sizeof(made.message), made.auxiliary, other, NULL),
        P521_SCHNORR_OK);
    CHECK(context, memcmp(&other[1], &made.signature[1], P521_POINT_BYTES - 1u) != 0);
    made.auxiliary[0] ^= 1u;
    made.message[0] ^= 1u;
    CHECK_INTEGER(
        context,
        p521_schnorr_bip_sign(&made.secret_key, made.message, sizeof(made.message), made.auxiliary, other, NULL),
        P521_SCHNORR_OK);
    CHECK(context, memcmp(&other[1], &made.signature[1], P521_POINT_BYTES - 1u) != 0);
}

#ifdef TEST_CAN_SEARCH_THE_STACK

typedef struct bip_call {
    bip_case made;
    unsigned char secret_bytes[P521_SCHNORR_SECRET_KEY_BYTES];
    p521_schnorr_secret_key read_key;
    p521_schnorr_status status;
} bip_call;

static void bip_call_sign(void *argument) {
    bip_call *call = (bip_call *)argument;
    call->status = p521_schnorr_bip_sign(&call->made.secret_key, call->made.message, sizeof(call->made.message),
                                         call->made.auxiliary, call->made.signature, NULL);
}

static void bip_call_parse(void *argument) {
    bip_call *call = (bip_call *)argument;
    call->status =
        p521_schnorr_bip_secret_key_parse(&call->read_key, call->secret_bytes, sizeof(call->secret_bytes), NULL);
}

/* The secret and the nonce: with the signature, the nonce gives the secret. */
static void test_derived_signing_and_reading_a_key_leave_nothing_on_the_stack(test_context *context) {
    static bip_call call;
    static test_needles needles;
    bip_make_case(context, &call.made, TEST_SEED + 982u);
    const p521_byte_span message = {call.made.message, sizeof(call.made.message)};
    p521_signing_workspace work;
    p521_copy_words(work.secret.limbs, call.made.secret_key.internal_secret_words, P521_LIMB_COUNT);
    CHECK(context, p521_bip_derive_nonce(&work, call.made.secret_key.internal_public_key.internal_encoding, &message,
                                         call.made.auxiliary));
    needles.count = 0;
    test_add_scalar(&needles, &work.secret, "the secret");
    test_add_scalar(&needles, &work.nonce, "the nonce");
    CHECK(context, test_run_on_the_stack(bip_call_sign, &call));
    CHECK_INTEGER(context, call.status, P521_SCHNORR_OK);
    CHECK(context, test_stack_is_written_over());
    CHECK_INTEGER(context, test_search_what_is_left(&needles, 1), 0);

    p521_scalar_to_bytes(call.secret_bytes, &work.secret);
    call.secret_bytes[0] = (unsigned char)(0x10u | (call.secret_bytes[0] << 2));
    needles.count = 0;
    test_add_scalar(&needles, &work.secret, "the secret");
    CHECK(context, test_run_on_the_stack(bip_call_parse, &call));
    CHECK_INTEGER(context, call.status, P521_SCHNORR_OK);
    CHECK(context, test_stack_is_written_over());
    CHECK_INTEGER(context, test_search_what_is_left(&needles, 1), 0);
}

#endif

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_every_signature_of_the_bip_is_reproduced),
        TEST_CASE(test_passing_every_verdict_of_the_bip_is_the_same),
        TEST_CASE(test_passing_every_point_of_the_bip_is_read_or_refused_alike),
        TEST_CASE(test_passing_sha256_gives_the_known_hashes),
        TEST_CASE(test_breaking_every_secret_key_that_the_bip_refuses_is_refused),
        TEST_CASE(test_breaking_every_other_first_byte_is_refused_by_name),
        TEST_CASE(test_breaking_any_bit_changed_in_a_signature_is_refused),
        TEST_CASE(test_breaking_a_wrong_length_is_refused_with_its_value),
        TEST_CASE(test_breaking_a_key_never_read_signs_and_verifies_nothing),
        TEST_CASE(test_breaking_a_bit_lost_in_the_key_gives_no_signature),
#if SIZE_MAX > UINT32_MAX
        TEST_CASE(test_breaking_a_message_of_four_gigabytes_is_not_signed),
#endif
        TEST_CASE(test_neutral_the_two_formats_never_accept_each_other),
        TEST_CASE(test_neutral_an_empty_message_may_be_null),
        TEST_CASE(test_inverse_a_key_written_is_read_again),
        TEST_CASE(test_inverse_a_signature_split_is_joined_again),
        TEST_CASE(test_derived_a_hash_does_not_depend_on_the_pieces),
        TEST_CASE(test_derived_each_signature_has_a_nonce_of_its_own),
#ifdef TEST_CAN_SEARCH_THE_STACK
        TEST_CASE(test_derived_signing_and_reading_a_key_leave_nothing_on_the_stack),
#endif
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("test_bip", cases, TEST_CASE_COUNT(cases), filter);
}
