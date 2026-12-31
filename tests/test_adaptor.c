/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The tests of the adaptor signatures (p521_schnorr_adaptor.h). The build defines
 * P521_SCHNORR_MODULE_ADAPTOR for this program, whether or not the library has the module.
 * Usage: test_adaptor [part of the names of the tests]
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

#define ADAPTOR_SIGNATURES_FILE P521_SCHNORR_TEST_DATA_DIRECTORY "/adaptor_signatures.txt"
#define ADAPTOR_SIGNATURE_COUNT 24u
#define ADAPTOR_ROUNDS 16u
#define ADAPTOR_MESSAGE_BYTES 40u

/* The values of a line of adaptor_signatures.txt, after its name. */
enum {
    ADAPTOR_SECRET_KEY,
    ADAPTOR_AUXILIARY,
    ADAPTOR_MESSAGE,
    ADAPTOR_SECRET,
    ADAPTOR_PUBLIC_KEY,
    ADAPTOR_POINT,
    ADAPTOR_PRESIGNATURE,
    ADAPTOR_SIGNATURE,
    ADAPTOR_VALUE_COUNT
};

/* A signer, a secret t, and what they make together. */
typedef struct adaptor_exchange {
    p521_schnorr_secret_key signer;
    p521_schnorr_secret_key lock;
    unsigned char message[ADAPTOR_MESSAGE_BYTES];
    unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES];
    unsigned char presignature[P521_SCHNORR_PRESIGNATURE_BYTES];
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
} adaptor_exchange;

/* ---- The steps of an exchange. */

static p521_schnorr_status adaptor_presign(adaptor_exchange *exchange, p521_schnorr_error_detail *detail) {
    return p521_schnorr_adaptor_presign(&exchange->signer, exchange->message, sizeof(exchange->message),
                                        &exchange->lock.internal_public_key, exchange->auxiliary,
                                        exchange->presignature, detail);
}

static p521_schnorr_status adaptor_verify_bytes(const adaptor_exchange *exchange, const unsigned char *presignature,
                                                size_t length, p521_schnorr_error_detail *detail) {
    return p521_schnorr_adaptor_verify(&exchange->signer.internal_public_key, exchange->message,
                                       sizeof(exchange->message), &exchange->lock.internal_public_key, presignature,
                                       length, detail);
}

static p521_schnorr_status adaptor_complete_bytes(adaptor_exchange *exchange, const unsigned char *presignature,
                                                  size_t length, p521_schnorr_error_detail *detail) {
    return p521_schnorr_adaptor_complete(&exchange->signer.internal_public_key, exchange->message,
                                         sizeof(exchange->message), &exchange->lock, presignature, length,
                                         exchange->signature, detail);
}

static p521_schnorr_status adaptor_extract(const adaptor_exchange *exchange, p521_schnorr_secret_key *found) {
    return p521_schnorr_adaptor_extract(found, &exchange->lock.internal_public_key, exchange->presignature,
                                        sizeof(exchange->presignature), exchange->signature,
                                        sizeof(exchange->signature), NULL);
}

static p521_schnorr_status adaptor_verify_signature(const adaptor_exchange *exchange) {
    return p521_schnorr_verify(&exchange->signer.internal_public_key, exchange->message, sizeof(exchange->message),
                               exchange->signature, sizeof(exchange->signature), NULL);
}

static void adaptor_draw(test_context *context, adaptor_exchange *exchange, uint64_t seed) {
    test_generator generator = {seed};
    test_random_key(context, &generator, &exchange->signer);
    test_random_key(context, &generator, &exchange->lock);
    test_fill(&generator, exchange->message, sizeof(exchange->message));
    test_fill(&generator, exchange->auxiliary, sizeof(exchange->auxiliary));
}

/* An exchange up to its signature. */
static void adaptor_run(test_context *context, adaptor_exchange *exchange, uint64_t seed) {
    adaptor_draw(context, exchange, seed);
    CHECK_INTEGER(context, adaptor_presign(exchange, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  adaptor_complete_bytes(exchange, exchange->presignature, sizeof(exchange->presignature), NULL),
                  P521_SCHNORR_OK);
}

static void adaptor_check_same_secret(test_context *context, const p521_schnorr_secret_key *left,
                                      const p521_schnorr_secret_key *right) {
    CHECK_BYTES(context, (const unsigned char *)left->internal_secret_words,
                (const unsigned char *)right->internal_secret_words, sizeof(left->internal_secret_words));
}

/* ---- Passing. */

static void adaptor_check_vector(test_context *context, const test_vector *vector) {
    const test_value *values = vector->values;
    const test_value *message = &values[ADAPTOR_MESSAGE];
    p521_schnorr_secret_key signer;
    p521_schnorr_secret_key lock;
    CHECK_INTEGER(context,
                  p521_schnorr_secret_key_parse(&signer, values[ADAPTOR_SECRET_KEY].bytes, P521_SCALAR_BYTES, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&lock, values[ADAPTOR_SECRET].bytes, P521_SCALAR_BYTES, NULL),
                  P521_SCHNORR_OK);
    CHECK_BYTES(context, signer.internal_public_key.internal_encoding, values[ADAPTOR_PUBLIC_KEY].bytes,
                P521_POINT_BYTES);
    CHECK_BYTES(context, lock.internal_public_key.internal_encoding, values[ADAPTOR_POINT].bytes, P521_POINT_BYTES);

    unsigned char presignature[P521_SCHNORR_PRESIGNATURE_BYTES];
    CHECK_INTEGER(context,
                  p521_schnorr_adaptor_presign(&signer, message->bytes, message->length, &lock.internal_public_key,
                                               values[ADAPTOR_AUXILIARY].bytes, presignature, NULL),
                  P521_SCHNORR_OK);
    CHECK_BYTES(context, presignature, values[ADAPTOR_PRESIGNATURE].bytes, sizeof(presignature));
    CHECK_INTEGER(context,
                  p521_schnorr_adaptor_verify(&signer.internal_public_key, message->bytes, message->length,
                                              &lock.internal_public_key, presignature, sizeof(presignature), NULL),
                  P521_SCHNORR_OK);
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    CHECK_INTEGER(context,
                  p521_schnorr_adaptor_complete(&signer.internal_public_key, message->bytes, message->length, &lock,
                                                presignature, sizeof(presignature), signature, NULL),
                  P521_SCHNORR_OK);
    CHECK_BYTES(context, signature, values[ADAPTOR_SIGNATURE].bytes, sizeof(signature));
    p521_schnorr_secret_key found;
    CHECK_INTEGER(context,
                  p521_schnorr_adaptor_extract(&found, &lock.internal_public_key, presignature, sizeof(presignature),
                                               signature, sizeof(signature), NULL),
                  P521_SCHNORR_OK);
    adaptor_check_same_secret(context, &found, &lock);
}

static void test_passing_every_exchange_of_the_reference_is_reproduced(test_context *context) {
    test_for_each_vector(context, ADAPTOR_SIGNATURES_FILE, ADAPTOR_SIGNATURE_COUNT, ADAPTOR_VALUE_COUNT,
                         adaptor_check_vector);
}

static void test_passing_a_completed_presignature_is_an_ordinary_signature(test_context *context) {
    for (uint64_t round = 0; round < ADAPTOR_ROUNDS; round++) {
        adaptor_exchange exchange;
        adaptor_run(context, &exchange, TEST_SEED + 900u + round);
        CHECK_INTEGER(context, adaptor_verify_signature(&exchange), P521_SCHNORR_OK);
    }
}

/* ---- Breaking. */

/* A pre-signature that the verification and the completion refuse for the same reason. */
static void adaptor_check_refusal(test_context *context, adaptor_exchange *exchange, const unsigned char *presignature,
                                  size_t length, p521_schnorr_status expected) {
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context, adaptor_verify_bytes(exchange, presignature, length, &detail), expected);
    memset(exchange->signature, 0xa5, sizeof(exchange->signature));
    CHECK_INTEGER(context, adaptor_complete_bytes(exchange, presignature, length, &detail), expected);
    CHECK_INTEGER(context, test_nonzero_length(exchange->signature, sizeof(exchange->signature)), 0);
    CHECK_INTEGER(context, detail.length_bytes, expected == P521_SCHNORR_PRESIGNATURE_WRONG_LENGTH ? length : 0);
    CHECK_INTEGER(context, detail.first_byte,
                  expected == P521_SCHNORR_PRESIGNATURE_RESERVED_BITS_SET ? presignature[0] : 0);
}

static void test_breaking_each_refusal_of_a_presignature_has_its_status(test_context *context) {
    adaptor_exchange exchange;
    adaptor_draw(context, &exchange, TEST_SEED + 920u);
    CHECK_INTEGER(context, adaptor_presign(&exchange, NULL), P521_SCHNORR_OK);
    unsigned char changed[P521_SCHNORR_PRESIGNATURE_BYTES + 1u] = {0};
    unsigned char *response = &changed[P521_POINT_BYTES];
    p521_copy_bytes(changed, exchange.presignature, sizeof(exchange.presignature));

    adaptor_check_refusal(context, &exchange, changed, 0, P521_SCHNORR_PRESIGNATURE_WRONG_LENGTH);
    adaptor_check_refusal(context, &exchange, changed, 131u, P521_SCHNORR_PRESIGNATURE_WRONG_LENGTH);
    adaptor_check_refusal(context, &exchange, changed, 133u, P521_SCHNORR_PRESIGNATURE_WRONG_LENGTH);
    changed[0] = (unsigned char)(exchange.presignature[0] | 0x02u);
    adaptor_check_refusal(context, &exchange, changed, 132u, P521_SCHNORR_PRESIGNATURE_RESERVED_BITS_SET);
    /* The prime itself, 2^521 - 1. */
    memset(changed, 0xff, P521_POINT_BYTES);
    changed[0] = 0x01u;
    adaptor_check_refusal(context, &exchange, changed, 132u, P521_SCHNORR_PRESIGNATURE_COORDINATE_NOT_BELOW_PRIME);
    unsigned number = 0;
    p521_affine_point point;
    do {
        number++;
        test_small_number(changed, number);
    } while (p521_decode_point(&point, changed) != P521_POINT_NOT_ON_CURVE);
    adaptor_check_refusal(context, &exchange, changed, 132u, P521_SCHNORR_PRESIGNATURE_NOT_ON_CURVE);
    p521_copy_bytes(changed, exchange.presignature, sizeof(exchange.presignature));
    p521_copy_bytes(response, PUBLISHED_ORDER_BYTES, P521_SCALAR_BYTES);
    adaptor_check_refusal(context, &exchange, changed, 132u, P521_SCHNORR_PRESIGNATURE_RESPONSE_NOT_BELOW_ORDER);
    p521_copy_bytes(response, &exchange.presignature[P521_POINT_BYTES], P521_SCALAR_BYTES);
    response[50] ^= 1u;
    adaptor_check_refusal(context, &exchange, changed, 132u, P521_SCHNORR_PRESIGNATURE_EQUATION_FAILS);
}

/* The holder of the key could sign without a nonce: s' = e d gives d to everybody. */
static void test_breaking_a_presignature_without_a_nonce_is_refused(test_context *context) {
    adaptor_exchange exchange;
    adaptor_draw(context, &exchange, TEST_SEED + 921u);
    const unsigned char *adaptor_point = exchange.lock.internal_public_key.internal_encoding;
    const p521_byte_span message = {exchange.message, sizeof(exchange.message)};
    unsigned char challenge_bytes[P521_CHALLENGE_BYTES];
    p521_challenge(challenge_bytes, adaptor_point, exchange.signer.internal_public_key.internal_encoding, &message);
    p521_scalar challenge;
    p521_scalar secret;
    p521_scalar_from_bytes_reduced(&challenge, challenge_bytes, sizeof(challenge_bytes));
    CHECK(context, p521_secret_of_key(&secret, &exchange.signer));
    p521_scalar_mul(&secret, &secret, &challenge);
    p521_copy_bytes(exchange.presignature, adaptor_point, P521_POINT_BYTES);
    p521_scalar_to_bytes(&exchange.presignature[P521_POINT_BYTES], &secret);
    adaptor_check_refusal(context, &exchange, exchange.presignature, sizeof(exchange.presignature),
                          P521_SCHNORR_PRESIGNATURE_WITHOUT_A_NONCE);
}

static void test_breaking_another_message_key_or_point_fails_the_equation(test_context *context) {
    adaptor_exchange exchange;
    adaptor_exchange other;
    adaptor_draw(context, &exchange, TEST_SEED + 922u);
    adaptor_draw(context, &other, TEST_SEED + 923u);
    CHECK_INTEGER(context, adaptor_presign(&exchange, NULL), P521_SCHNORR_OK);
    size_t length = sizeof(exchange.presignature);
    exchange.message[0] ^= 1u;
    adaptor_check_refusal(context, &exchange, exchange.presignature, length, P521_SCHNORR_PRESIGNATURE_EQUATION_FAILS);
    exchange.message[0] ^= 1u;

    p521_schnorr_secret_key kept_key;
    p521_secret_key_copy(&kept_key, &exchange.lock);
    p521_secret_key_copy(&exchange.lock, &other.lock);
    adaptor_check_refusal(context, &exchange, exchange.presignature, length, P521_SCHNORR_PRESIGNATURE_EQUATION_FAILS);
    p521_secret_key_copy(&exchange.lock, &kept_key);
    p521_secret_key_copy(&exchange.signer, &other.signer);
    adaptor_check_refusal(context, &exchange, exchange.presignature, length, P521_SCHNORR_PRESIGNATURE_EQUATION_FAILS);
}

/* Neither the pre-signature nor its number is a signature before t is added. */
static void test_breaking_a_presignature_is_not_a_signature(test_context *context) {
    adaptor_exchange exchange;
    adaptor_draw(context, &exchange, TEST_SEED + 924u);
    CHECK_INTEGER(context, adaptor_presign(&exchange, NULL), P521_SCHNORR_OK);
    p521_signature_parts parts;
    p521_copy_bytes(parts.nonce_point, exchange.presignature, P521_POINT_BYTES);
    p521_copy_bytes(parts.response, &exchange.presignature[P521_POINT_BYTES], P521_SCALAR_BYTES);
    p521_join_signature(exchange.signature, &parts);
    CHECK_INTEGER(context, adaptor_verify_signature(&exchange), P521_SCHNORR_EQUATION_FAILS);
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context,
                  p521_schnorr_verify(&exchange.signer.internal_public_key, exchange.message, sizeof(exchange.message),
                                      exchange.presignature, sizeof(exchange.presignature), &detail),
                  P521_SCHNORR_SIGNATURE_WRONG_LENGTH);
}

static void adaptor_check_no_secret(test_context *context, const adaptor_exchange *exchange,
                                    p521_schnorr_status expected) {
    p521_schnorr_secret_key found;
    memset(&found, 0xa5, sizeof(found));
    CHECK_INTEGER(context, adaptor_extract(exchange, &found), expected);
    CHECK_INTEGER(context, test_nonzero_length(&found, sizeof(found)), 0);
}

static void test_breaking_a_signature_that_reveals_nothing_is_refused(test_context *context) {
    adaptor_exchange exchange;
    adaptor_exchange other;
    adaptor_run(context, &exchange, TEST_SEED + 925u);
    adaptor_run(context, &other, TEST_SEED + 926u);
    unsigned char kept_signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_copy_bytes(kept_signature, exchange.signature, sizeof(kept_signature));

    p521_copy_bytes(exchange.signature, other.signature, sizeof(kept_signature));
    adaptor_check_no_secret(context, &exchange, P521_SCHNORR_PRESIGNATURE_OF_ANOTHER_SIGNATURE);
    p521_copy_bytes(exchange.signature, kept_signature, sizeof(kept_signature));
    exchange.signature[100] ^= 1u;
    adaptor_check_no_secret(context, &exchange, P521_SCHNORR_ADAPTOR_SECRET_NOT_FOUND);
    exchange.signature[0] |= 0x04u;
    adaptor_check_no_secret(context, &exchange, P521_SCHNORR_SIGNATURE_RESERVED_BITS_SET);
    p521_copy_bytes(exchange.signature, kept_signature, sizeof(kept_signature));

    /* The number of the pre-signature itself: nothing was added to it. */
    p521_signature_parts parts;
    p521_copy_bytes(parts.nonce_point, exchange.presignature, P521_POINT_BYTES);
    p521_copy_bytes(parts.response, &exchange.presignature[P521_POINT_BYTES], P521_SCALAR_BYTES);
    p521_join_signature(exchange.signature, &parts);
    adaptor_check_no_secret(context, &exchange, P521_SCHNORR_ADAPTOR_SECRET_NOT_FOUND);
    p521_copy_bytes(exchange.signature, kept_signature, sizeof(kept_signature));

    p521_schnorr_secret_key found;
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context,
                  p521_schnorr_adaptor_extract(&found, &exchange.lock.internal_public_key, exchange.presignature, 131u,
                                               exchange.signature, sizeof(exchange.signature), &detail),
                  P521_SCHNORR_PRESIGNATURE_WRONG_LENGTH);
    CHECK_INTEGER(context, detail.length_bytes, 131u);
    /* Another point than the one it was made for. */
    p521_public_key_copy(&exchange.lock.internal_public_key, &other.lock.internal_public_key);
    adaptor_check_no_secret(context, &exchange, P521_SCHNORR_ADAPTOR_SECRET_NOT_FOUND);
}

static void test_breaking_a_key_never_read_or_a_failing_memory_gives_nothing(test_context *context) {
    adaptor_exchange exchange;
    p521_schnorr_error_detail detail;
    adaptor_draw(context, &exchange, TEST_SEED + 927u);
    p521_schnorr_secret_key kept_key;
    p521_secret_key_copy(&kept_key, &exchange.signer);

    exchange.signer.internal_secret_words[3] ^= 1u;
    memset(exchange.presignature, 0xa5, sizeof(exchange.presignature));
    CHECK_INTEGER(context, adaptor_presign(&exchange, &detail), P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_PRESIGNATURE_EQUATION_FAILS);
    CHECK_INTEGER(context, test_nonzero_length(exchange.presignature, sizeof(exchange.presignature)), 0);

    p521_schnorr_secret_key_clear(&exchange.signer);
    CHECK_INTEGER(context, adaptor_presign(&exchange, NULL), P521_SCHNORR_SECRET_KEY_ZERO);
    p521_secret_key_copy(&exchange.signer, &kept_key);
    CHECK_INTEGER(context, adaptor_presign(&exchange, NULL), P521_SCHNORR_OK);

    p521_secret_key_copy(&kept_key, &exchange.lock);
    exchange.lock.internal_secret_words[3] ^= 1u;
    CHECK_INTEGER(context,
                  adaptor_complete_bytes(&exchange, exchange.presignature, sizeof(exchange.presignature), &detail),
                  P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_EQUATION_FAILS);
    CHECK_INTEGER(context, test_nonzero_length(exchange.signature, sizeof(exchange.signature)), 0);
    p521_schnorr_secret_key_clear(&exchange.lock);
    CHECK_INTEGER(context,
                  adaptor_complete_bytes(&exchange, exchange.presignature, sizeof(exchange.presignature), NULL),
                  P521_SCHNORR_SECRET_KEY_ZERO);
    CHECK_INTEGER(context, adaptor_presign(&exchange, NULL), P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);
    p521_schnorr_secret_key found;
    exchange.presignature[0] = 0;
    CHECK_INTEGER(context,
                  adaptor_verify_bytes(&exchange, exchange.presignature, sizeof(exchange.presignature), NULL) !=
                      P521_SCHNORR_OK,
                  1);
    CHECK(context, adaptor_extract(&exchange, &found) != P521_SCHNORR_OK);
    p521_secret_key_copy(&exchange.lock, &kept_key);
}

/* The bytes that the signer keeps of its public key go into the challenge of a pre-signature, as into that of a
 * signature. */
static void test_breaking_a_bit_lost_in_the_bytes_of_the_public_key_gives_no_presignature(test_context *context) {
    adaptor_exchange exchange;
    p521_schnorr_error_detail detail;
    adaptor_draw(context, &exchange, TEST_SEED + 928u);
    test_lose_a_bit(&exchange.signer.internal_public_key);
    memset(exchange.presignature, 0xa5, sizeof(exchange.presignature));
    CHECK_INTEGER(context, adaptor_presign(&exchange, &detail), P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_PRESIGNATURE_EQUATION_FAILS);
    CHECK_INTEGER(context, test_nonzero_length(exchange.presignature, sizeof(exchange.presignature)), 0);
}

/* The bytes of a secret that lost a bit are those of another one: they open nothing. */
static void test_breaking_any_bit_lost_in_a_secret_is_not_written(test_context *context) {
    adaptor_exchange exchange;
    adaptor_draw(context, &exchange, TEST_SEED + 931u);
    for (size_t bit = 0; bit < TEST_SECRET_BITS; bit++) {
        p521_schnorr_secret_key damaged = exchange.lock;
        test_lose_a_bit_of_the_secret(&damaged, bit);
        unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES];
        memset(bytes, 0xa5, sizeof(bytes));
        CHECK_INTEGER(context, p521_schnorr_adaptor_secret_serialize(&damaged, bytes), P521_SCHNORR_COMPUTATION_FAULT);
        CHECK_INTEGER(context, test_nonzero_length(bytes, sizeof(bytes)), 0);
    }
}

/* The check that a module makes of the signature it joined: signed over the changed bytes of a key, and checked with the
 * same key, it is refused all the same. */
static void test_breaking_the_check_of_a_module_refuses_a_signature_over_changed_bytes(test_context *context) {
    adaptor_exchange exchange;
    adaptor_draw(context, &exchange, TEST_SEED + 929u);
    const p521_byte_span message = {exchange.message, sizeof(exchange.message)};
    p521_decoded_signature made;
    CHECK_INTEGER(context,
                  p521_sign_parts(&made.parts, &made.nonce_point, &exchange.signer, &message, exchange.auxiliary),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_verify_own_signature(&made, &exchange.signer.internal_public_key, &message),
                  P521_SCHNORR_OK);
    test_lose_a_bit(&exchange.signer.internal_public_key);
    CHECK_INTEGER(context,
                  p521_sign_parts(&made.parts, &made.nonce_point, &exchange.signer, &message, exchange.auxiliary),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_verify_own_signature(&made, &exchange.signer.internal_public_key, &message),
                  P521_SCHNORR_EQUATION_FAILS);
}

/* ---- Neutral. */

static void test_neutral_the_inputs_stay_and_the_signer_signs_as_before(test_context *context) {
    adaptor_exchange exchange;
    adaptor_draw(context, &exchange, TEST_SEED + 930u);
    unsigned char before[P521_SCHNORR_SIGNATURE_BYTES];
    unsigned char after[P521_SCHNORR_SIGNATURE_BYTES];
    CHECK_INTEGER(context,
                  p521_schnorr_sign(&exchange.signer, exchange.message, sizeof(exchange.message), exchange.auxiliary,
                                    before, NULL),
                  P521_SCHNORR_OK);
    p521_schnorr_secret_key lock;
    p521_secret_key_copy(&lock, &exchange.lock);
    CHECK_INTEGER(context, adaptor_presign(&exchange, NULL), P521_SCHNORR_OK);
    unsigned char presignature[P521_SCHNORR_PRESIGNATURE_BYTES];
    p521_copy_bytes(presignature, exchange.presignature, sizeof(presignature));
    CHECK_INTEGER(context, adaptor_complete_bytes(&exchange, exchange.presignature, sizeof(presignature), NULL),
                  P521_SCHNORR_OK);
    CHECK_BYTES(context, exchange.presignature, presignature, sizeof(presignature));
    adaptor_check_same_secret(context, &exchange.lock, &lock);
    CHECK_INTEGER(context,
                  p521_schnorr_sign(&exchange.signer, exchange.message, sizeof(exchange.message), exchange.auxiliary,
                                    after, NULL),
                  P521_SCHNORR_OK);
    CHECK_BYTES(context, after, before, sizeof(after));
}

static void test_neutral_an_empty_message_is_a_message(test_context *context) {
    adaptor_exchange exchange;
    adaptor_draw(context, &exchange, TEST_SEED + 931u);
    const p521_schnorr_public_key *adaptor_point = &exchange.lock.internal_public_key;
    CHECK_INTEGER(context,
                  p521_schnorr_adaptor_presign(&exchange.signer, NULL, 0, adaptor_point, exchange.auxiliary,
                                               exchange.presignature, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_adaptor_complete(&exchange.signer.internal_public_key, NULL, 0, &exchange.lock,
                                                exchange.presignature, sizeof(exchange.presignature),
                                                exchange.signature, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_verify(&exchange.signer.internal_public_key, NULL, 0, exchange.signature,
                                      sizeof(exchange.signature), NULL),
                  P521_SCHNORR_OK);
}

/* ---- Inverse. */

static void test_inverse_the_signature_gives_the_secret_back(test_context *context) {
    for (uint64_t round = 0; round < ADAPTOR_ROUNDS; round++) {
        adaptor_exchange exchange;
        adaptor_run(context, &exchange, TEST_SEED + 940u + round);
        p521_schnorr_secret_key found;
        CHECK_INTEGER(context, adaptor_extract(&exchange, &found), P521_SCHNORR_OK);
        adaptor_check_same_secret(context, &found, &exchange.lock);
        CHECK_BYTES(context, found.internal_public_key.internal_encoding,
                    exchange.lock.internal_public_key.internal_encoding, P521_POINT_BYTES);
    }
}

/* The bytes that come out are a secret key again, the one of the lock. */
static void test_inverse_the_bytes_of_the_secret_found_open_the_lock(test_context *context) {
    for (uint64_t round = 0; round < ADAPTOR_ROUNDS; round++) {
        adaptor_exchange exchange;
        adaptor_run(context, &exchange, TEST_SEED + 970u + round);
        p521_schnorr_secret_key found;
        CHECK_INTEGER(context, adaptor_extract(&exchange, &found), P521_SCHNORR_OK);
        unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES];
        CHECK_INTEGER(context, p521_schnorr_adaptor_secret_serialize(&found, bytes), P521_SCHNORR_OK);
        p521_schnorr_secret_key read_back;
        CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&read_back, bytes, sizeof(bytes), NULL), P521_SCHNORR_OK);
        adaptor_check_same_secret(context, &read_back, &exchange.lock);
    }
}

static void test_breaking_a_secret_that_was_cleared_has_no_bytes(test_context *context) {
    const unsigned char zeroes[P521_SCHNORR_SECRET_KEY_BYTES] = {0};
    p521_schnorr_secret_key cleared;
    p521_schnorr_secret_key_clear(&cleared);
    unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES];
    memset(bytes, 0xa5, sizeof(bytes));
    CHECK_INTEGER(context, p521_schnorr_adaptor_secret_serialize(&cleared, bytes), P521_SCHNORR_SECRET_KEY_ZERO);
    CHECK_BYTES(context, bytes, zeroes, sizeof(bytes));
}

/* ---- Derived. */

/* Two answers with one nonce give the key away: a signature and two pre-signatures of the same message, with the
 * same random bytes, have three different points once T is taken off. */
static void test_derived_no_two_statements_share_a_nonce(test_context *context) {
    adaptor_exchange exchange;
    adaptor_exchange other;
    adaptor_draw(context, &exchange, TEST_SEED + 960u);
    adaptor_draw(context, &other, TEST_SEED + 961u);
    const p521_byte_span message = {exchange.message, sizeof(exchange.message)};
    const p521_schnorr_public_key *signer = &exchange.signer.internal_public_key;
    const p521_schnorr_public_key *adaptor_points[2] = {&exchange.lock.internal_public_key,
                                                        &other.lock.internal_public_key};
    p521_signing_workspace works[3];
    for (size_t i = 0; i < 3u; i++) {
        CHECK(context, p521_secret_of_key(&works[i].secret, &exchange.signer));
    }
    p521_derive_nonce(&works[0], signer->internal_encoding, &message, exchange.auxiliary);
    for (size_t i = 0; i < 2u; i++) {
        const p521_adaptor_statement statement = {signer, &message, adaptor_points[i]};
        p521_derive_adaptor_nonce(&works[i + 1u], &statement, exchange.auxiliary);
    }
    for (size_t i = 0; i < 3u; i++) {
        for (size_t earlier = 0; earlier < i; earlier++) {
            CHECK(context, memcmp(works[i].nonce.limbs, works[earlier].nonce.limbs, sizeof(works[i].nonce.limbs)) != 0);
        }
    }
}

#ifdef TEST_CAN_SEARCH_THE_STACK

static void adaptor_call_presign(void *argument) {
    (void)adaptor_presign((adaptor_exchange *)argument, NULL);
}

static void adaptor_call_complete(void *argument) {
    adaptor_exchange *exchange = (adaptor_exchange *)argument;
    (void)adaptor_complete_bytes(exchange, exchange->presignature, sizeof(exchange->presignature), NULL);
}

/* The secret that is found goes into a place outside of the stack. */
static p521_schnorr_secret_key adaptor_found_secret;

static void adaptor_call_extract(void *argument) {
    (void)adaptor_extract((const adaptor_exchange *)argument, &adaptor_found_secret);
}

static unsigned char adaptor_secret_bytes[P521_SCHNORR_SECRET_KEY_BYTES];

static void adaptor_call_serialize(void *argument) {
    (void)p521_schnorr_adaptor_secret_serialize(&((const adaptor_exchange *)argument)->lock, adaptor_secret_bytes);
}

static void adaptor_check_no_trace(test_context *context, adaptor_exchange *exchange, void (*function)(void *argument),
                                   const test_needles *needles) {
    CHECK(context, needles->count > 0 && needles->count < TEST_MAX_NEEDLES);
    CHECK(context, test_run_on_the_stack(function, exchange));
    CHECK(context, test_stack_is_written_over());
    CHECK_INTEGER(context, test_search_what_is_left(needles, 1), 0);
}

static void test_derived_no_step_leaves_a_secret_on_its_stack(test_context *context) {
    static adaptor_exchange exchange;
    static test_needles needles;
    adaptor_draw(context, &exchange, TEST_SEED + 962u);
    const p521_byte_span message = {exchange.message, sizeof(exchange.message)};
    const p521_adaptor_statement statement = {&exchange.signer.internal_public_key, &message,
                                              &exchange.lock.internal_public_key};
    p521_signing_workspace work;
    CHECK(context, p521_secret_of_key(&work.secret, &exchange.signer));
    p521_derive_adaptor_nonce(&work, &statement, exchange.auxiliary);
    p521_affine_point nonce_point;
    CHECK(context, p521_multiply_generator_secret(&nonce_point, &work.nonce));
    needles.count = 0;
    test_add_scalar(&needles, &work.secret, "the secret");
    test_add_scalar(&needles, &work.nonce, "the nonce");
    test_add_bytes(&needles, work.masked_secret, sizeof(work.masked_secret), "the masked secret");
    adaptor_check_no_trace(context, &exchange, adaptor_call_presign, &needles);

    p521_scalar lock;
    CHECK(context, p521_secret_of_key(&lock, &exchange.lock));
    needles.count = 0;
    test_add_scalar(&needles, &lock, "the adaptor secret");
    adaptor_check_no_trace(context, &exchange, adaptor_call_complete, &needles);
    CHECK_INTEGER(context, adaptor_verify_signature(&exchange), P521_SCHNORR_OK);
    adaptor_check_no_trace(context, &exchange, adaptor_call_extract, &needles);
    adaptor_check_same_secret(context, &adaptor_found_secret, &exchange.lock);
    unsigned char lock_bytes[P521_SCALAR_BYTES];
    p521_scalar_to_bytes(lock_bytes, &lock);
    test_add_bytes(&needles, lock_bytes, sizeof(lock_bytes), "the bytes of the adaptor secret");
    adaptor_check_no_trace(context, &exchange, adaptor_call_serialize, &needles);
}

#endif

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_every_exchange_of_the_reference_is_reproduced),
        TEST_CASE(test_passing_a_completed_presignature_is_an_ordinary_signature),
        TEST_CASE(test_breaking_each_refusal_of_a_presignature_has_its_status),
        TEST_CASE(test_breaking_a_presignature_without_a_nonce_is_refused),
        TEST_CASE(test_breaking_another_message_key_or_point_fails_the_equation),
        TEST_CASE(test_breaking_a_presignature_is_not_a_signature),
        TEST_CASE(test_breaking_a_signature_that_reveals_nothing_is_refused),
        TEST_CASE(test_breaking_a_key_never_read_or_a_failing_memory_gives_nothing),
        TEST_CASE(test_breaking_a_bit_lost_in_the_bytes_of_the_public_key_gives_no_presignature),
        TEST_CASE(test_breaking_any_bit_lost_in_a_secret_is_not_written),
        TEST_CASE(test_breaking_the_check_of_a_module_refuses_a_signature_over_changed_bytes),
        TEST_CASE(test_neutral_the_inputs_stay_and_the_signer_signs_as_before),
        TEST_CASE(test_neutral_an_empty_message_is_a_message),
        TEST_CASE(test_inverse_the_signature_gives_the_secret_back),
        TEST_CASE(test_inverse_the_bytes_of_the_secret_found_open_the_lock),
        TEST_CASE(test_breaking_a_secret_that_was_cleared_has_no_bytes),
        TEST_CASE(test_derived_no_two_statements_share_a_nonce),
#ifdef TEST_CAN_SEARCH_THE_STACK
        TEST_CASE(test_derived_no_step_leaves_a_secret_on_its_stack),
#endif
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("test_adaptor", cases, TEST_CASE_COUNT(cases), filter);
}
