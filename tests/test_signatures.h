/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* Tests of keys and signatures, through the functions of the header. */
#ifndef TEST_SIGNATURES_H
#define TEST_SIGNATURES_H

#include "published_parameters.h"
#include "test_support.h"

/* The values of a line of signatures.txt, in their order. */
enum {
    VECTOR_SECRET,
    VECTOR_AUXILIARY,
    VECTOR_MESSAGE,
    VECTOR_PUBLIC_KEY,
    VECTOR_SIGNATURE,
    VECTOR_VALUE_COUNT
};
#define TEST_SIGNATURE_VECTOR_COUNT 64u

/* The smallest x below 64 that no point of the curve has. About half of all x are so. */
static unsigned test_x_off_the_curve(test_context *context) {
    for (unsigned x_value = 0; x_value < 64u; x_value++) {
        p521_field_element x_coordinate;
        p521_field_from_small(&x_coordinate, x_value);
        p521_affine_point point;
        if (!p521_affine_from_x_and_parity(&point, &x_coordinate, 0)) {
            return x_value;
        }
    }
    CHECK(context, 0);
    return 0;
}

static void test_check_accepted_vector(test_context *context, const test_vector *vector) {
    const test_value *key = &vector->values[VECTOR_PUBLIC_KEY];
    const test_value *message = &vector->values[VECTOR_MESSAGE];
    const test_value *signature = &vector->values[VECTOR_SIGNATURE];
    p521_schnorr_public_key public_key;
    CHECK_INTEGER(context, p521_schnorr_public_key_parse(&public_key, key->bytes, key->length, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(
        context,
        p521_schnorr_verify(&public_key, message->bytes, message->length, signature->bytes, signature->length, NULL),
        P521_SCHNORR_OK);
}

static void test_passing_every_signature_of_the_reference_is_accepted(test_context *context) {
    test_for_each_vector(context, TEST_SIGNATURES_FILE, TEST_SIGNATURE_VECTOR_COUNT, VECTOR_VALUE_COUNT,
                         test_check_accepted_vector);
}

/* Two drafts share no hash: a signature of the other one is a false signature, under the same key. */
static void test_check_older_vector(test_context *context, const test_vector *vector) {
    const test_value *message = &vector->values[VECTOR_MESSAGE];
    const test_value *signature = &vector->values[VECTOR_SIGNATURE];
    p521_schnorr_public_key public_key;
    CHECK_INTEGER(context,
                  p521_schnorr_public_key_parse(&public_key, vector->values[VECTOR_PUBLIC_KEY].bytes,
                                                vector->values[VECTOR_PUBLIC_KEY].length, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(
        context,
        p521_schnorr_verify(&public_key, message->bytes, message->length, signature->bytes, signature->length, NULL),
        P521_SCHNORR_EQUATION_FAILS);
}

static void test_breaking_every_signature_of_the_draft_before_is_refused(test_context *context) {
    test_for_each_vector(context, TEST_OLDER_SIGNATURES_FILE, TEST_SIGNATURE_VECTOR_COUNT, VECTOR_VALUE_COUNT,
                         test_check_older_vector);
}

static void test_check_reproduced_vector(test_context *context, const test_vector *vector) {
    const test_value *secret = &vector->values[VECTOR_SECRET];
    const test_value *message = &vector->values[VECTOR_MESSAGE];
    p521_schnorr_secret_key secret_key;
    CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&secret_key, secret->bytes, secret->length, NULL),
                  P521_SCHNORR_OK);
    unsigned char public_key[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(p521_schnorr_secret_key_public_key(&secret_key), public_key);
    CHECK_BYTES(context, public_key, vector->values[VECTOR_PUBLIC_KEY].bytes, sizeof(public_key));
    CHECK_INTEGER(context, vector->values[VECTOR_AUXILIARY].length, P521_SCHNORR_AUXILIARY_BYTES);
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    CHECK_INTEGER(context,
                  p521_schnorr_sign(&secret_key, message->bytes, message->length,
                                    vector->values[VECTOR_AUXILIARY].bytes, signature, NULL),
                  P521_SCHNORR_OK);
    CHECK_BYTES(context, signature, vector->values[VECTOR_SIGNATURE].bytes, sizeof(signature));
}

static void test_passing_keys_and_signatures_of_the_reference_are_reproduced(test_context *context) {
    test_for_each_vector(context, TEST_SIGNATURES_FILE, TEST_SIGNATURE_VECTOR_COUNT, VECTOR_VALUE_COUNT,
                         test_check_reproduced_vector);
}

static void test_passing_generated_signatures_verify(test_context *context) {
    for (uint64_t seed = 0; seed < 64u; seed++) {
        test_signed_case signed_case;
        test_make_signed_case(context, &signed_case, TEST_SEED + 100u + seed);
        CHECK_INTEGER(context,
                      test_verify_case(&signed_case, signed_case.signature, P521_SCHNORR_SIGNATURE_BYTES, NULL),
                      P521_SCHNORR_OK);
    }
}

/* Every refusal of a signature, each with its status and its values. */
static void test_breaking_each_signature_refusal_has_its_status(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 7u);
    unsigned char altered[P521_SCHNORR_SIGNATURE_BYTES];
    p521_schnorr_error_detail detail;
    memcpy(altered, signed_case.signature, sizeof(altered));
    CHECK_INTEGER(context, test_verify_case(&signed_case, altered, 130u, &detail), P521_SCHNORR_SIGNATURE_WRONG_LENGTH);
    CHECK_INTEGER(context, detail.length_bytes, 130u);
    CHECK_INTEGER(context, test_verify_case(&signed_case, altered, 0, &detail), P521_SCHNORR_SIGNATURE_WRONG_LENGTH);
    CHECK_INTEGER(context, detail.length_bytes, 0);
    altered[0] = (unsigned char)(altered[0] | 0x04u);
    CHECK_INTEGER(context, test_verify_case(&signed_case, altered, sizeof(altered), &detail),
                  P521_SCHNORR_SIGNATURE_RESERVED_BITS_SET);
    CHECK_INTEGER(context, detail.first_byte, altered[0]);
    CHECK_INTEGER(context, detail.length_bytes, 0);
    /* x of R = 2^521 - 1 = p. */
    memcpy(altered, signed_case.signature, sizeof(altered));
    altered[0] = (unsigned char)((altered[0] & 0x82u) | 0x01u);
    memset(&altered[1], 0xff, P521_POINT_BYTES - 1u);
    CHECK_INTEGER(context, test_verify_case(&signed_case, altered, sizeof(altered), &detail),
                  P521_SCHNORR_NONCE_COORDINATE_NOT_BELOW_PRIME);
    /* s = 2^521 - 1, above n. */
    memcpy(altered, signed_case.signature, sizeof(altered));
    altered[0] = (unsigned char)(altered[0] | P521_SIGNATURE_RESPONSE_HIGH_BIT);
    memset(&altered[P521_POINT_BYTES], 0xff, P521_SCALAR_BYTES - 1u);
    CHECK_INTEGER(context, test_verify_case(&signed_case, altered, sizeof(altered), &detail),
                  P521_SCHNORR_RESPONSE_NOT_BELOW_ORDER);
    /* An x that no point has. */
    memcpy(altered, signed_case.signature, sizeof(altered));
    altered[0] = (unsigned char)(altered[0] & 0x82u);
    memset(&altered[1], 0, P521_POINT_BYTES - 1u);
    altered[P521_POINT_BYTES - 1u] = (unsigned char)test_x_off_the_curve(context);
    CHECK_INTEGER(context, test_verify_case(&signed_case, altered, sizeof(altered), &detail),
                  P521_SCHNORR_NONCE_NOT_ON_CURVE);
    /* Another message. */
    signed_case.message[0] ^= 1u;
    CHECK_INTEGER(context, test_verify_case(&signed_case, signed_case.signature, P521_SCHNORR_SIGNATURE_BYTES, &detail),
                  P521_SCHNORR_EQUATION_FAILS);
}

/* A good signature or a good key followed by one more byte, which would be a second form of it. */
static void test_breaking_one_byte_too_many_is_refused(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 33u);
    unsigned char longer_signature[P521_SCHNORR_SIGNATURE_BYTES + 1u] = {0};
    memcpy(longer_signature, signed_case.signature, P521_SCHNORR_SIGNATURE_BYTES);
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context, test_verify_case(&signed_case, longer_signature, sizeof(longer_signature), &detail),
                  P521_SCHNORR_SIGNATURE_WRONG_LENGTH);
    CHECK_INTEGER(context, detail.length_bytes, sizeof(longer_signature));
    unsigned char longer_key[P521_SCHNORR_PUBLIC_KEY_BYTES + 1u] = {0};
    p521_schnorr_public_key_serialize(p521_schnorr_secret_key_public_key(&signed_case.secret_key), longer_key);
    p521_schnorr_public_key public_key;
    CHECK_INTEGER(context, p521_schnorr_public_key_parse(&public_key, longer_key, sizeof(longer_key), &detail),
                  P521_SCHNORR_PUBLIC_KEY_WRONG_LENGTH);
    CHECK_INTEGER(context, detail.length_bytes, sizeof(longer_key));
}

/* A signer writes -R in the place of R, and answers for it: the equation gives a point that has the x of the
 * signature and not its y. */
static void test_breaking_the_opposite_of_the_nonce_point_fails_the_equation(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 34u);
    test_generator generator = {TEST_SEED + 35u};
    p521_scalar nonce;
    unsigned char nonce_bytes[P521_SCALAR_BYTES];
    test_random_scalar(&generator, &nonce, nonce_bytes);
    p521_affine_point nonce_point;
    CHECK(context, p521_multiply_generator_secret(&nonce_point, &nonce));

    p521_signature_parts parts;
    p521_encode_point(parts.nonce_point, &nonce_point);
    parts.nonce_point[0] = (unsigned char)(parts.nonce_point[0] ^ P521_POINT_PARITY_BIT);
    p521_signing_workspace work;
    p521_copy_words(work.secret.limbs, signed_case.secret_key.internal_secret_words, P521_LIMB_COUNT);
    p521_scalar_copy(&work.nonce, &nonce);
    const p521_byte_span message = {signed_case.message, sizeof(signed_case.message)};
    const unsigned char *key = p521_schnorr_secret_key_public_key(&signed_case.secret_key)->internal_encoding;
    p521_respond(&parts, &work, key, &message);
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_join_signature(signature, &parts);
    CHECK_INTEGER(context, test_verify_case(&signed_case, signature, sizeof(signature), NULL),
                  P521_SCHNORR_EQUATION_FAILS);
}

/* s + n encodes the same number modulo n: it must not be a second signature. With s = 0 or 1 it
 * would fit in 521 bits; here n itself stands for s = 0. */
static void test_breaking_a_response_of_exactly_n_is_refused(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 31u);
    p521_signature_parts parts;
    p521_split_signature(&parts, signed_case.signature);
    memcpy(parts.response, PUBLISHED_ORDER_BYTES, P521_SCALAR_BYTES);
    unsigned char altered[P521_SCHNORR_SIGNATURE_BYTES];
    p521_join_signature(altered, &parts);
    CHECK_INTEGER(context, test_verify_case(&signed_case, altered, sizeof(altered), NULL),
                  P521_SCHNORR_RESPONSE_NOT_BELOW_ORDER);
}

/* On Windows, Git may end the lines of a vector file with CR LF. */
static void test_neutral_the_line_ends_of_windows_change_nothing(test_context *context) {
    char text[] = "# a comment\r\nname 0011\r\n\r\nlast";
    keep_line_feeds_only(text);
    CHECK(context, strcmp(text, "# a comment\nname 0011\n\nlast") == 0);
}

/* The draft asks only s < n: s = 0 is not refused for its value, the equation decides. */
static void test_neutral_a_response_of_zero_goes_to_the_equation(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 37u);
    p521_signature_parts parts;
    p521_split_signature(&parts, signed_case.signature);
    memset(parts.response, 0, P521_SCALAR_BYTES);
    unsigned char altered[P521_SCHNORR_SIGNATURE_BYTES];
    p521_join_signature(altered, &parts);
    CHECK_INTEGER(context, test_verify_case(&signed_case, altered, sizeof(altered), NULL), P521_SCHNORR_EQUATION_FAILS);
}

/* Every refusal of a public key and of a secret key, each with its status and its values. */
static void test_breaking_each_key_refusal_has_its_status(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 8u);
    unsigned char encoding[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(p521_schnorr_secret_key_public_key(&signed_case.secret_key), encoding);
    p521_schnorr_public_key public_key;
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context, p521_schnorr_public_key_parse(&public_key, encoding, 65u, &detail),
                  P521_SCHNORR_PUBLIC_KEY_WRONG_LENGTH);
    CHECK_INTEGER(context, detail.length_bytes, 65u);
    encoding[0] = (unsigned char)(encoding[0] | 0x02u);
    CHECK_INTEGER(context, p521_schnorr_public_key_parse(&public_key, encoding, sizeof(encoding), &detail),
                  P521_SCHNORR_PUBLIC_KEY_RESERVED_BITS_SET);
    CHECK_INTEGER(context, detail.first_byte, encoding[0]);
    memset(encoding, 0xff, sizeof(encoding));
    encoding[0] = 0x01u;
    CHECK_INTEGER(context, p521_schnorr_public_key_parse(&public_key, encoding, sizeof(encoding), &detail),
                  P521_SCHNORR_PUBLIC_KEY_COORDINATE_NOT_BELOW_PRIME);

    unsigned char secret[P521_SCHNORR_SECRET_KEY_BYTES];
    p521_schnorr_secret_key secret_key;
    memset(secret, 0, sizeof(secret));
    CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&secret_key, secret, sizeof(secret), &detail),
                  P521_SCHNORR_SECRET_KEY_ZERO);
    CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&secret_key, secret, 67u, &detail),
                  P521_SCHNORR_SECRET_KEY_WRONG_LENGTH);
    CHECK_INTEGER(context, detail.length_bytes, 67u);
    CHECK_INTEGER(context,
                  p521_schnorr_secret_key_parse(&secret_key, PUBLISHED_ORDER_BYTES, PUBLISHED_NUMBER_BYTES, &detail),
                  P521_SCHNORR_SECRET_KEY_NOT_BELOW_ORDER);
}

/* The key that was there before does not survive a refusal, whatever the reason. */
static void test_breaking_a_refusal_zeroes_the_key_that_was_there(test_context *context) {
    static const unsigned char zeroes[P521_SCHNORR_SECRET_KEY_BYTES] = {0};
    const struct {
        const unsigned char *bytes;
        size_t length_bytes;
        p521_schnorr_status secret_key_status;
        p521_schnorr_status public_key_status;
    } refusals[] = {
        {zeroes, 65u, P521_SCHNORR_SECRET_KEY_WRONG_LENGTH, P521_SCHNORR_PUBLIC_KEY_WRONG_LENGTH},
        {zeroes, 0, P521_SCHNORR_SECRET_KEY_WRONG_LENGTH, P521_SCHNORR_PUBLIC_KEY_WRONG_LENGTH},
        {zeroes, sizeof(zeroes), P521_SCHNORR_SECRET_KEY_ZERO, P521_SCHNORR_OK},
        {PUBLISHED_ORDER_BYTES, PUBLISHED_NUMBER_BYTES, P521_SCHNORR_SECRET_KEY_NOT_BELOW_ORDER, P521_SCHNORR_OK},
    };
    for (size_t i = 0; i < sizeof(refusals) / sizeof(refusals[0]); i++) {
        test_signed_case signed_case;
        test_make_signed_case(context, &signed_case, TEST_SEED + 300u + i);
        p521_schnorr_public_key public_key = *p521_schnorr_secret_key_public_key(&signed_case.secret_key);
        CHECK_INTEGER(
            context,
            p521_schnorr_secret_key_parse(&signed_case.secret_key, refusals[i].bytes, refusals[i].length_bytes, NULL),
            refusals[i].secret_key_status);
        CHECK_INTEGER(context, test_nonzero_length(&signed_case.secret_key, sizeof(signed_case.secret_key)), 0);
        /* The other two are not refusals of a public key. */
        if (refusals[i].public_key_status != P521_SCHNORR_OK) {
            CHECK_INTEGER(context,
                          p521_schnorr_public_key_parse(&public_key, refusals[i].bytes, refusals[i].length_bytes, NULL),
                          refusals[i].public_key_status);
            /* Field by field: the padding at the end of the structure means nothing. */
            CHECK_INTEGER(context,
                          test_nonzero_length(public_key.internal_x_words, sizeof(public_key.internal_x_words)), 0);
            CHECK_INTEGER(context,
                          test_nonzero_length(public_key.internal_y_words, sizeof(public_key.internal_y_words)), 0);
            CHECK_INTEGER(context, test_nonzero_length(public_key.internal_encoding, P521_SCHNORR_PUBLIC_KEY_BYTES), 0);
        }
    }
}

/* The refusals that come after the length: a caller who forgets one must not hold the key of before. */
static void test_breaking_no_refusal_leaves_the_public_key_that_was_there(test_context *context) {
    unsigned char encodings[3][P521_SCHNORR_PUBLIC_KEY_BYTES];
    test_small_number(encodings[0], 0);
    encodings[0][0] = P521_POINT_RESERVED_BITS;
    memset(encodings[1], 0xff, sizeof(encodings[1]));
    encodings[1][0] = 0x01u;
    test_small_number(encodings[2], test_x_off_the_curve(context));
    static const p521_schnorr_status statuses[3] = {P521_SCHNORR_PUBLIC_KEY_RESERVED_BITS_SET,
                                                    P521_SCHNORR_PUBLIC_KEY_COORDINATE_NOT_BELOW_PRIME,
                                                    P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE};
    for (size_t i = 0; i < 3u; i++) {
        p521_schnorr_public_key public_key;
        memset(&public_key, 0xa5, sizeof(public_key));
        CHECK_INTEGER(context, p521_schnorr_public_key_parse(&public_key, encodings[i], sizeof(encodings[i]), NULL),
                      statuses[i]);
        CHECK_INTEGER(context, test_nonzero_length(public_key.internal_x_words, sizeof(public_key.internal_x_words)),
                      0);
        CHECK_INTEGER(context, test_nonzero_length(public_key.internal_y_words, sizeof(public_key.internal_y_words)),
                      0);
        CHECK_INTEGER(context, test_nonzero_length(public_key.internal_encoding, sizeof(public_key.internal_encoding)),
                      0);
    }
}

static void test_breaking_a_key_off_the_curve_is_refused(test_context *context) {
    unsigned char encoding[P521_SCHNORR_PUBLIC_KEY_BYTES];
    test_small_number(encoding, test_x_off_the_curve(context));
    p521_schnorr_public_key public_key;
    CHECK_INTEGER(context, p521_schnorr_public_key_parse(&public_key, encoding, sizeof(encoding), NULL),
                  P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);
}

/* A caller who forgets the answer of a parse holds zeroes, and zeroes are refused everywhere. */
static void test_breaking_a_refused_or_cleared_key_neither_verifies_nor_signs(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 32u);
    p521_schnorr_public_key public_key;
    memset(&public_key, 0xa5, sizeof(public_key));
    CHECK_INTEGER(context, p521_schnorr_public_key_parse(&public_key, signed_case.signature, 65u, NULL),
                  P521_SCHNORR_PUBLIC_KEY_WRONG_LENGTH);
    CHECK_INTEGER(context, test_nonzero_length(public_key.internal_x_words, sizeof(public_key.internal_x_words)), 0);
    CHECK_INTEGER(context, test_nonzero_length(public_key.internal_y_words, sizeof(public_key.internal_y_words)), 0);
    CHECK_INTEGER(context, test_nonzero_length(public_key.internal_encoding, sizeof(public_key.internal_encoding)), 0);
    CHECK_INTEGER(context,
                  p521_schnorr_verify(&public_key, signed_case.message, sizeof(signed_case.message),
                                      signed_case.signature, P521_SCHNORR_SIGNATURE_BYTES, NULL),
                  P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);

    p521_schnorr_secret_key_clear(&signed_case.secret_key);
    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {0};
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    memset(signature, 0xa5, sizeof(signature));
    CHECK_INTEGER(context,
                  p521_schnorr_sign(&signed_case.secret_key, signed_case.message, sizeof(signed_case.message),
                                    auxiliary, signature, NULL),
                  P521_SCHNORR_SECRET_KEY_ZERO);
    CHECK_INTEGER(context, test_nonzero_length(signature, sizeof(signature)), 0);

    p521_schnorr_secret_key secret_key;
    memset(&secret_key, 0xa5, sizeof(secret_key));
    CHECK_INTEGER(context,
                  p521_schnorr_secret_key_parse(&secret_key, PUBLISHED_ORDER_BYTES, PUBLISHED_NUMBER_BYTES, NULL),
                  P521_SCHNORR_SECRET_KEY_NOT_BELOW_ORDER);
    CHECK_INTEGER(context, test_nonzero_length(&secret_key, sizeof(secret_key)), 0);
}

/* A memory that lost a bit of the secret must not make a signature come out: beside a good one of the same nonce, it
 * would give the key away. */
static void test_breaking_a_damaged_key_gives_no_signature(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 33u);
    signed_case.secret_key.internal_secret_words[3] ^= 4u;
    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {0};
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    memset(signature, 0xa5, sizeof(signature));
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context,
                  p521_schnorr_sign(&signed_case.secret_key, signed_case.message, sizeof(signed_case.message),
                                    auxiliary, signature, &detail),
                  P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_EQUATION_FAILS);
    CHECK_INTEGER(context, test_nonzero_length(signature, sizeof(signature)), 0);
}

/* A file of zeroes in the place of a public key is read: x = 0 is on the curve. A signature of zeroes, which holds the
 * same point, is still not good for it. */
static void test_neutral_a_key_of_zeroes_is_a_point_and_signs_nothing(test_context *context) {
    static const unsigned char zeroes[P521_SCHNORR_SIGNATURE_BYTES] = {0};
    p521_schnorr_public_key public_key;
    CHECK_INTEGER(context, p521_schnorr_public_key_parse(&public_key, zeroes, P521_SCHNORR_PUBLIC_KEY_BYTES, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_verify(&public_key, NULL, 0, zeroes, sizeof(zeroes), NULL),
                  P521_SCHNORR_EQUATION_FAILS);
}

/* The 66 bytes that a secret key keeps of its public one go into the challenge. Whichever of their bits is lost, the
 * signature is one that the true key refuses: it does not come out. */
static void test_breaking_a_bit_lost_in_the_bytes_of_the_public_key_gives_no_signature(test_context *context) {
    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {3u};
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 105u);
    for (size_t bit = 0; bit < 8u * P521_POINT_BYTES; bit++) {
        p521_schnorr_secret_key damaged = signed_case.secret_key;
        damaged.internal_public_key.internal_encoding[bit / 8u] ^= (unsigned char)(1u << (bit % 8u));
        unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
        memset(signature, 0xa5, sizeof(signature));
        p521_schnorr_error_detail detail;
        CHECK_INTEGER(context,
                      p521_schnorr_sign(&damaged, signed_case.message, sizeof(signed_case.message), auxiliary,
                                        signature, &detail),
                      P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
        CHECK_INTEGER(context, detail.cause, P521_SCHNORR_EQUATION_FAILS);
        CHECK_INTEGER(context, test_nonzero_length(signature, sizeof(signature)), 0);
    }
}

/* The header gives the order of the refusals: the two numbers, then the point. An s of n beside an x that no point has
 * is refused for its s. */
static void test_breaking_the_number_of_a_signature_is_refused_before_its_point(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 106u);
    p521_signature_parts parts;
    memset(&parts, 0, sizeof(parts));
    p521_affine_point unused_point;
    do {
        parts.nonce_point[P521_POINT_BYTES - 1u]++;
    } while (p521_decode_point(&unused_point, parts.nonce_point) != P521_POINT_NOT_ON_CURVE);
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_join_signature(signature, &parts);
    CHECK_INTEGER(context, test_verify_case(&signed_case, signature, sizeof(signature), NULL),
                  P521_SCHNORR_NONCE_NOT_ON_CURVE);
    memcpy(parts.response, PUBLISHED_ORDER_BYTES, sizeof(parts.response));
    p521_join_signature(signature, &parts);
    CHECK_INTEGER(context, test_verify_case(&signed_case, signature, sizeof(signature), NULL),
                  P521_SCHNORR_RESPONSE_NOT_BELOW_ORDER);
}

/* A signature just made, with the point R that the signer computed, ready for its own check. */
static void test_make_own_signature(test_context *context, p521_decoded_signature *made, test_signed_case *signed_case,
                                    uint64_t seed) {
    test_make_signed_case(context, signed_case, seed);
    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {5u};
    const p521_byte_span message = {signed_case->message, sizeof(signed_case->message)};
    p521_schnorr_status status =
        p521_sign_parts(&made->parts, &made->nonce_point, &signed_case->secret_key, &message, auxiliary);
    CHECK_INTEGER(context, status, P521_SCHNORR_OK);
}

/* The check of the signer refuses bytes of R that are not those of its point, and an s that is not
 * below n, each with its own cause, as a faulty processor could give them. */
static void test_breaking_the_check_of_the_signer_refuses_what_its_point_does_not_give(test_context *context) {
    test_signed_case signed_case;
    p521_decoded_signature made;
    test_make_own_signature(context, &made, &signed_case, TEST_SEED + 87u);
    const p521_byte_span message = {signed_case.message, sizeof(signed_case.message)};
    const p521_schnorr_public_key *public_key = &signed_case.secret_key.internal_public_key;
    CHECK_INTEGER(context, p521_check_own_signature(&made, public_key, &message), P521_SCHNORR_OK);

    p521_decoded_signature changed = made;
    p521_affine_negate(&changed.nonce_point, &made.nonce_point);
    CHECK_INTEGER(context, p521_check_own_signature(&changed, public_key, &message), P521_SCHNORR_EQUATION_FAILS);
    changed = made;
    changed.parts.nonce_point[P521_POINT_BYTES - 1u] ^= 1u;
    CHECK_INTEGER(context, p521_check_own_signature(&changed, public_key, &message), P521_SCHNORR_EQUATION_FAILS);
    changed = made;
    memcpy(changed.parts.response, PUBLISHED_ORDER_BYTES, P521_SCALAR_BYTES);
    CHECK_INTEGER(context, p521_check_own_signature(&changed, public_key, &message),
                  P521_SCHNORR_RESPONSE_NOT_BELOW_ORDER);
}

/* The check of the signer on the signature that it makes when the bytes of R that it hashes and gives
 * out are `nonce_bytes`: the s of `work` follows from them, so the equation holds on the point R. */
static void test_check_signed_over_nonce_bytes(test_context *context, const test_signed_case *signed_case,
                                               p521_signing_workspace *work, const p521_affine_point *nonce_point,
                                               const unsigned char nonce_bytes[P521_POINT_BYTES],
                                               p521_schnorr_status expected) {
    const p521_byte_span message = {signed_case->message, sizeof(signed_case->message)};
    const p521_schnorr_public_key *public_key = &signed_case->secret_key.internal_public_key;
    p521_decoded_signature made;
    made.nonce_point = *nonce_point;
    memcpy(made.parts.nonce_point, nonce_bytes, P521_POINT_BYTES);
    p521_respond(&made.parts, work, public_key->internal_encoding, &message);

    unsigned char challenge[P521_CHALLENGE_BYTES];
    p521_challenge(challenge, nonce_bytes, public_key->internal_encoding, &message);
    p521_affine_point key_point;
    CHECK(context, p521_public_key_point(&key_point, public_key));
    CHECK(context, p521_equation_holds(&made, challenge, &key_point));
    CHECK_INTEGER(context, p521_check_own_signature(&made, public_key, &message), expected);
}

/* A fault between the computation of R and the writing of its bytes: e and s follow from the wrong
 * bytes, so the equation still holds on the point, and only the comparison of the bytes refuses the
 * signature. Beside a good signature of the same nonce, it would give the secret key away. */
static void test_breaking_a_fault_in_the_bytes_of_r_before_they_are_hashed_gives_no_signature(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 104u);
    p521_signing_workspace work;
    memcpy(work.secret.limbs, signed_case.secret_key.internal_secret_words, sizeof(work.secret.limbs));
    static const unsigned char nonce_number = 11u;
    p521_scalar_from_bytes_reduced(&work.nonce, &nonce_number, sizeof(nonce_number));
    p521_affine_point nonce_point;
    CHECK(context, p521_multiply_generator_secret(&nonce_point, &work.nonce));
    unsigned char nonce_bytes[P521_POINT_BYTES];
    p521_encode_point(nonce_bytes, &nonce_point);
    test_check_signed_over_nonce_bytes(context, &signed_case, &work, &nonce_point, nonce_bytes, P521_SCHNORR_OK);

    for (size_t position = 0; position < P521_POINT_BYTES; position++) {
        nonce_bytes[position] ^= 1u;
        test_check_signed_over_nonce_bytes(context, &signed_case, &work, &nonce_point, nonce_bytes,
                                           P521_SCHNORR_EQUATION_FAILS);
        nonce_bytes[position] ^= 1u;
    }
    p521_affine_point opposite_point;
    p521_affine_negate(&opposite_point, &nonce_point);
    p521_encode_point(nonce_bytes, &opposite_point);
    test_check_signed_over_nonce_bytes(context, &signed_case, &work, &nonce_point, nonce_bytes,
                                       P521_SCHNORR_EQUATION_FAILS);
}

/* What the check of the signer accepts, the verifier accepts, and the other way round: on good
 * signatures, and on each of them with one bit of s changed. */
static void test_derived_the_check_of_the_signer_agrees_with_the_verifier(test_context *context) {
    for (uint64_t round = 0; round < 16u; round++) {
        test_signed_case signed_case;
        p521_decoded_signature made;
        test_make_own_signature(context, &made, &signed_case, TEST_SEED + 88u + round);
        const p521_byte_span message = {signed_case.message, sizeof(signed_case.message)};
        const p521_schnorr_public_key *public_key = &signed_case.secret_key.internal_public_key;
        for (int is_changed = 0; is_changed < 2; is_changed++) {
            p521_decoded_signature checked = made;
            checked.parts.response[P521_SCALAR_BYTES - 1u - round] ^= (unsigned char)is_changed;
            p521_decoded_signature verified;
            verified.parts = checked.parts;
            p521_affine_point key_point;
            CHECK(context, p521_public_key_point(&key_point, public_key));
            p521_schnorr_status by_the_verifier =
                p521_verify_parts(&verified, &key_point, public_key->internal_encoding, &message);
            CHECK_INTEGER(context, p521_check_own_signature(&checked, public_key, &message), by_the_verifier);
            CHECK_INTEGER(context, by_the_verifier, is_changed ? P521_SCHNORR_EQUATION_FAILS : P521_SCHNORR_OK);
        }
    }
}

/* Each of the 1,048 signatures one bit away from a good one is refused. */
static void test_breaking_every_bit_flip_of_a_signature_is_refused(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 9u);
    for (size_t bit = 0; bit < 8u * P521_SCHNORR_SIGNATURE_BYTES; bit++) {
        unsigned char flipped[P521_SCHNORR_SIGNATURE_BYTES];
        memcpy(flipped, signed_case.signature, sizeof(flipped));
        flipped[bit / 8u] = (unsigned char)(flipped[bit / 8u] ^ (1u << (bit % 8u)));
        CHECK(context, test_verify_case(&signed_case, flipped, sizeof(flipped), NULL) != P521_SCHNORR_OK);
    }
}

/* The same key, message and auxiliary bytes give the same signature; other auxiliary bytes give
 * another one, good as well. */
static void test_neutral_signing_is_deterministic_for_given_auxiliary_bytes(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 10u);
    test_signed_case again;
    test_make_signed_case(context, &again, TEST_SEED + 10u);
    CHECK_BYTES(context, again.signature, signed_case.signature, P521_SCHNORR_SIGNATURE_BYTES);
    unsigned char other_auxiliary[P521_SCHNORR_AUXILIARY_BYTES];
    memset(other_auxiliary, 0x5a, sizeof(other_auxiliary));
    unsigned char other_signature[P521_SCHNORR_SIGNATURE_BYTES];
    CHECK_INTEGER(context,
                  p521_schnorr_sign(&signed_case.secret_key, signed_case.message, sizeof(signed_case.message),
                                    other_auxiliary, other_signature, NULL),
                  P521_SCHNORR_OK);
    CHECK(context, memcmp(other_signature, signed_case.signature, P521_SCHNORR_SIGNATURE_BYTES) != 0);
    CHECK_INTEGER(context, test_verify_case(&signed_case, other_signature, sizeof(other_signature), NULL),
                  P521_SCHNORR_OK);
}

static void test_neutral_an_empty_message_may_be_null(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 34u);
    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {0};
    static const unsigned char any_byte[1] = {7u};
    unsigned char with_null[P521_SCHNORR_SIGNATURE_BYTES];
    unsigned char with_pointer[P521_SCHNORR_SIGNATURE_BYTES];
    CHECK_INTEGER(context, p521_schnorr_sign(&signed_case.secret_key, NULL, 0, auxiliary, with_null, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_sign(&signed_case.secret_key, any_byte, 0, auxiliary, with_pointer, NULL),
                  P521_SCHNORR_OK);
    CHECK_BYTES(context, with_null, with_pointer, sizeof(with_null));
    CHECK_INTEGER(context,
                  p521_schnorr_verify(p521_schnorr_secret_key_public_key(&signed_case.secret_key), NULL, 0, with_null,
                                      sizeof(with_null), NULL),
                  P521_SCHNORR_OK);
}

static void test_neutral_a_success_clears_the_detail(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 35u);
    p521_schnorr_error_detail detail;
    memset(&detail, 0xa5, sizeof(detail));
    CHECK_INTEGER(context, test_verify_case(&signed_case, signed_case.signature, P521_SCHNORR_SIGNATURE_BYTES, &detail),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, detail.length_bytes, 0);
    CHECK_INTEGER(context, detail.index, 0);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_OK);
    CHECK_INTEGER(context, detail.first_byte, 0);
}

static void test_inverse_public_key_parse_then_serialize_keeps_the_bytes(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 11u);
    unsigned char encoding[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(p521_schnorr_secret_key_public_key(&signed_case.secret_key), encoding);
    p521_schnorr_public_key parsed;
    CHECK_INTEGER(context, p521_schnorr_public_key_parse(&parsed, encoding, sizeof(encoding), NULL), P521_SCHNORR_OK);
    unsigned char serialized[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(&parsed, serialized);
    CHECK_BYTES(context, serialized, encoding, sizeof(encoding));
}

/* Splitting a signature and joining it again gives its bytes, for each value of its high bits. */
static void test_inverse_a_split_signature_joins_back(test_context *context) {
    unsigned char wire[P521_WIRE_SIGNATURE_BYTES];
    test_generator generator = {TEST_SEED + 36u};
    test_fill(&generator, wire, sizeof(wire));
    static const unsigned char first_bytes[8] = {0x00u, 0x01u, 0x02u, 0x03u, 0x80u, 0x81u, 0x82u, 0x83u};
    for (size_t i = 0; i < sizeof(first_bytes); i++) {
        wire[0] = first_bytes[i];
        p521_signature_parts parts;
        p521_split_signature(&parts, wire);
        CHECK_INTEGER(context, parts.nonce_point[0], first_bytes[i] & 0x81u);
        CHECK_INTEGER(context, parts.response[0], (first_bytes[i] >> 1) & 1u);
        CHECK_BYTES(context, &parts.nonce_point[1], &wire[1], P521_POINT_BYTES - 1u);
        CHECK_BYTES(context, &parts.response[1], &wire[P521_POINT_BYTES], P521_SCALAR_BYTES - 1u);
        unsigned char joined[P521_WIRE_SIGNATURE_BYTES];
        p521_join_signature(joined, &parts);
        CHECK_BYTES(context, joined, wire, sizeof(wire));
    }
}

static void test_derived_the_header_and_the_build_give_the_same_version(test_context *context) {
    char version[32];
    snprintf(version, sizeof(version), "%d.%d.%d", P521_SCHNORR_VERSION_MAJOR, P521_SCHNORR_VERSION_MINOR,
             P521_SCHNORR_VERSION_PATCH);
    CHECK(context, strcmp(version, P521_SCHNORR_TEST_BUILD_VERSION) == 0);
    /* The profile that every hash starts with carries the number of the draft. */
    char profile[32];
    snprintf(profile, sizeof(profile), "libp521/v%d", P521_SCHNORR_DRAFT);
    CHECK_INTEGER(context, P521_PROFILE_ID.length_bytes, strlen(profile));
    CHECK_BYTES(context, P521_PROFILE_ID.bytes, (const unsigned char *)profile, strlen(profile));
}

#endif
