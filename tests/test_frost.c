/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The tests of the threshold signatures (p521_schnorr_frost.h). The build defines P521_SCHNORR_MODULE_FROST
 * for this program, whether or not the library has the module.
 * Usage: test_frost [part of the names of the tests]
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

#define THRESHOLD_SIGNATURES_FILE P521_SCHNORR_TEST_DATA_DIRECTORY "/threshold_signatures.txt"
#define THRESHOLD_SIGNATURE_COUNT 12u
/* The largest shared key of these tests, and its largest threshold. */
#define SHARED_MAX_MEMBERS 8u
#define SHARED_MESSAGE_BYTES 40u
#define SHARED_IDENTIFIER_BYTES 2u

/* The values of a line of threshold_signatures.txt, after its name. */
enum {
    THRESHOLD_DEALER_KEYS,
    THRESHOLD_IDENTIFIERS,
    THRESHOLD_FRESH,
    THRESHOLD_MESSAGE,
    THRESHOLD_GROUP_HASH,
    THRESHOLD_SECRET_SHARES,
    THRESHOLD_PUBLIC_NONCES,
    THRESHOLD_SHARES,
    THRESHOLD_SIGNATURE,
    THRESHOLD_VALUE_COUNT
};

/* A shared key and a signature by some of its members, from the dealer to the end. */
typedef struct shared_key {
    size_t threshold;
    p521_schnorr_secret_key dealer_keys[SHARED_MAX_MEMBERS];
    p521_schnorr_public_key commitment[SHARED_MAX_MEMBERS];
    p521_schnorr_frost_group group;
    size_t signer_count;
    p521_schnorr_frost_signer signers[SHARED_MAX_MEMBERS];
    p521_schnorr_frost_key_share key_shares[SHARED_MAX_MEMBERS];
    unsigned char fresh[SHARED_MAX_MEMBERS][P521_SCHNORR_FROST_FRESH_BYTES];
    p521_schnorr_frost_secret_nonce secret_nonces[SHARED_MAX_MEMBERS];
    unsigned char shares[SHARED_MAX_MEMBERS * P521_SCHNORR_FROST_SHARE_BYTES];
    unsigned char message[SHARED_MESSAGE_BYTES];
    p521_schnorr_frost_session session;
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
} shared_key;

/* ---- The steps. */

static p521_schnorr_status shared_make_group(shared_key *shared) {
    for (size_t i = 0; i < shared->threshold; i++) {
        p521_public_key_copy(&shared->commitment[i], &shared->dealer_keys[i].internal_public_key);
    }
    return p521_schnorr_frost_group_from_commitment(&shared->group, shared->commitment, shared->threshold, NULL);
}

/* Deals the share of the signer at a place of the list, who accepts it. */
static void shared_deal(test_context *context, shared_key *shared, size_t place) {
    unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    uint16_t identifier = shared->signers[place].identifier;
    CHECK_INTEGER(context,
                  p521_schnorr_frost_deal_share(secret_share, shared->dealer_keys, shared->threshold, identifier, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(
        context,
        p521_schnorr_frost_key_share_accept(&shared->key_shares[place], &shared->group, identifier, secret_share, NULL),
        P521_SCHNORR_OK);
}

static p521_schnorr_status shared_draw_nonce(shared_key *shared, size_t place) {
    p521_schnorr_status status = p521_schnorr_frost_nonce_generate(
        &shared->secret_nonces[place], &shared->key_shares[place], shared->fresh[place], NULL);
    p521_schnorr_frost_public_nonce(&shared->secret_nonces[place], shared->signers[place].public_nonce);
    return status;
}

static p521_schnorr_status shared_start(shared_key *shared, p521_schnorr_error_detail *detail) {
    return p521_schnorr_frost_session_start(&shared->session, &shared->group, shared->signers, shared->signer_count,
                                            shared->message, sizeof(shared->message), detail);
}

static unsigned char *shared_share(shared_key *shared, size_t place) {
    return &shared->shares[place * P521_SCHNORR_FROST_SHARE_BYTES];
}

static p521_schnorr_status shared_sign(shared_key *shared, size_t place, p521_schnorr_error_detail *detail) {
    return p521_schnorr_frost_sign_share(&shared->session, &shared->secret_nonces[place], &shared->key_shares[place],
                                         shared_share(shared, place), detail);
}

static p521_schnorr_status shared_combine(shared_key *shared, p521_schnorr_error_detail *detail) {
    return p521_schnorr_frost_combine(&shared->session, shared->shares, shared->signer_count, shared->signature,
                                      detail);
}

/* A key shared with a threshold, and its members 1, 4, 7 and so on, who hold their shares. */
static void shared_draw(test_context *context, shared_key *shared, size_t threshold, size_t signer_count,
                        uint64_t seed) {
    test_generator generator = {seed};
    shared->threshold = threshold;
    shared->signer_count = signer_count;
    for (size_t i = 0; i < threshold; i++) {
        test_random_key(context, &generator, &shared->dealer_keys[i]);
    }
    CHECK_INTEGER(context, shared_make_group(shared), P521_SCHNORR_OK);
    for (size_t i = 0; i < signer_count; i++) {
        shared->signers[i].identifier = (uint16_t)(1u + 3u * i);
        shared_deal(context, shared, i);
        test_fill(&generator, shared->fresh[i], P521_SCHNORR_FROST_FRESH_BYTES);
    }
    test_fill(&generator, shared->message, sizeof(shared->message));
}

/* The same up to the session: nobody has signed. */
static void shared_open(test_context *context, shared_key *shared, size_t threshold, size_t signer_count,
                        uint64_t seed) {
    shared_draw(context, shared, threshold, signer_count, seed);
    for (size_t i = 0; i < signer_count; i++) {
        CHECK_INTEGER(context, shared_draw_nonce(shared, i), P521_SCHNORR_OK);
    }
    CHECK_INTEGER(context, shared_start(shared, NULL), P521_SCHNORR_OK);
}

/* The same up to the shares. */
static void shared_open_and_sign(test_context *context, shared_key *shared, size_t threshold, size_t signer_count,
                                 uint64_t seed) {
    shared_open(context, shared, threshold, signer_count, seed);
    for (size_t i = 0; i < signer_count; i++) {
        CHECK_INTEGER(context, shared_sign(shared, i, NULL), P521_SCHNORR_OK);
    }
}

static p521_schnorr_status shared_verify(const shared_key *shared) {
    return p521_schnorr_verify(p521_schnorr_frost_group_public_key(&shared->group), shared->message,
                               sizeof(shared->message), shared->signature, sizeof(shared->signature), NULL);
}

static void shared_check_nonce_wiped(test_context *context, const p521_schnorr_frost_secret_nonce *secret_nonce) {
    CHECK_INTEGER(context, test_nonzero_length(secret_nonce, sizeof(*secret_nonce)), 0);
}

/* ---- Passing. */

/* Reads the keys, the identifiers, the random bytes and the shares of a line. */
static void shared_read_vector(test_context *context, shared_key *shared, const test_value *values) {
    shared->threshold = values[THRESHOLD_DEALER_KEYS].length / P521_SCALAR_BYTES;
    shared->signer_count = values[THRESHOLD_IDENTIFIERS].length / SHARED_IDENTIFIER_BYTES;
    CHECK(context, shared->threshold <= SHARED_MAX_MEMBERS && shared->signer_count <= SHARED_MAX_MEMBERS);
    for (size_t i = 0; i < shared->threshold; i++) {
        CHECK_INTEGER(context,
                      p521_schnorr_secret_key_parse(&shared->dealer_keys[i],
                                                    &values[THRESHOLD_DEALER_KEYS].bytes[i * P521_SCALAR_BYTES],
                                                    P521_SCALAR_BYTES, NULL),
                      P521_SCHNORR_OK);
    }
    CHECK_INTEGER(context, shared_make_group(shared), P521_SCHNORR_OK);
    for (size_t i = 0; i < shared->signer_count; i++) {
        const unsigned char *identifier = &values[THRESHOLD_IDENTIFIERS].bytes[i * SHARED_IDENTIFIER_BYTES];
        shared->signers[i].identifier = (uint16_t)((unsigned)identifier[0] << 8 | identifier[1]);
        p521_copy_bytes(shared->fresh[i], &values[THRESHOLD_FRESH].bytes[i * P521_SCHNORR_FROST_FRESH_BYTES],
                        P521_SCHNORR_FROST_FRESH_BYTES);
    }
}

static void shared_check_vector(test_context *context, const test_vector *vector) {
    static shared_key shared;
    const test_value *values = vector->values;
    const test_value *message = &values[THRESHOLD_MESSAGE];
    shared_read_vector(context, &shared, values);
    unsigned char group_hash[P521_SCHNORR_FROST_GROUP_HASH_BYTES];
    p521_schnorr_frost_group_hash(&shared.group, group_hash);
    CHECK_BYTES(context, group_hash, values[THRESHOLD_GROUP_HASH].bytes, sizeof(group_hash));
    for (size_t i = 0; i < shared.signer_count; i++) {
        unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
        CHECK_INTEGER(context,
                      p521_schnorr_frost_deal_share(secret_share, shared.dealer_keys, shared.threshold,
                                                    shared.signers[i].identifier, NULL),
                      P521_SCHNORR_OK);
        CHECK_BYTES(context, secret_share, &values[THRESHOLD_SECRET_SHARES].bytes[i * P521_SCALAR_BYTES],
                    sizeof(secret_share));
        shared_deal(context, &shared, i);
        CHECK_INTEGER(context, shared_draw_nonce(&shared, i), P521_SCHNORR_OK);
        CHECK_BYTES(context, shared.signers[i].public_nonce,
                    &values[THRESHOLD_PUBLIC_NONCES].bytes[i * P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES],
                    P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES);
    }
    CHECK_INTEGER(context,
                  p521_schnorr_frost_session_start(&shared.session, &shared.group, shared.signers, shared.signer_count,
                                                   message->bytes, message->length, NULL),
                  P521_SCHNORR_OK);
    for (size_t i = 0; i < shared.signer_count; i++) {
        CHECK_INTEGER(context, shared_sign(&shared, i, NULL), P521_SCHNORR_OK);
        CHECK_INTEGER(context, p521_schnorr_frost_verify_share(&shared.session, i, shared_share(&shared, i), NULL),
                      P521_SCHNORR_OK);
    }
    CHECK_BYTES(context, shared.shares, values[THRESHOLD_SHARES].bytes, values[THRESHOLD_SHARES].length);
    CHECK_INTEGER(context, shared_combine(&shared, NULL), P521_SCHNORR_OK);
    CHECK_BYTES(context, shared.signature, values[THRESHOLD_SIGNATURE].bytes, sizeof(shared.signature));
}

static void test_passing_every_session_of_the_reference_is_reproduced(test_context *context) {
    test_for_each_vector(context, THRESHOLD_SIGNATURES_FILE, THRESHOLD_SIGNATURE_COUNT, THRESHOLD_VALUE_COUNT,
                         shared_check_vector);
}

static void test_passing_every_threshold_makes_an_ordinary_signature(test_context *context) {
    static shared_key shared;
    for (size_t threshold = 2; threshold <= 6u; threshold++) {
        for (size_t signer_count = threshold; signer_count <= SHARED_MAX_MEMBERS; signer_count += 2u) {
            shared_open_and_sign(context, &shared, threshold, signer_count,
                                 TEST_SEED + 1000u + 10u * threshold + signer_count);
            CHECK_INTEGER(context, shared_combine(&shared, NULL), P521_SCHNORR_OK);
            CHECK_INTEGER(context, shared_verify(&shared), P521_SCHNORR_OK);
        }
    }
}

/* ---- Breaking: the shared key. */

static void shared_check_group_zeroed(test_context *context, const p521_schnorr_frost_group *group) {
    CHECK(context, group->internal_commitment == NULL);
    CHECK_INTEGER(context, group->internal_threshold, 0);
    CHECK_INTEGER(context, test_nonzero_length(group->internal_hash, sizeof(group->internal_hash)), 0);
}

static void test_breaking_each_refusal_of_a_group_has_its_status(test_context *context) {
    static shared_key shared;
    static const size_t bad_thresholds[4] = {0, 1u, 65536u, SIZE_MAX};
    p521_schnorr_error_detail detail;
    shared_draw(context, &shared, 3u, 1u, TEST_SEED + 1100u);
    for (size_t i = 0; i < 4u; i++) {
        CHECK_INTEGER(context, shared_make_group(&shared), P521_SCHNORR_OK);
        CHECK_INTEGER(
            context,
            p521_schnorr_frost_group_from_commitment(&shared.group, shared.commitment, bad_thresholds[i], &detail),
            P521_SCHNORR_FROST_BAD_THRESHOLD);
        CHECK(context, detail.index == bad_thresholds[i]);
        shared_check_group_zeroed(context, &shared.group);
    }
    CHECK_INTEGER(context, shared_make_group(&shared), P521_SCHNORR_OK);
    p521_public_key_zero(&shared.commitment[1]);
    CHECK_INTEGER(context, p521_schnorr_frost_group_from_commitment(&shared.group, shared.commitment, 3u, &detail),
                  P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);
    CHECK_INTEGER(context, detail.index, 1u);
    shared_check_group_zeroed(context, &shared.group);

    p521_schnorr_public_key public_share;
    CHECK_INTEGER(context, p521_schnorr_frost_public_share(&public_share, &shared.group, 1u, NULL),
                  P521_SCHNORR_FROST_NOT_READY);
    CHECK_INTEGER(context, shared_make_group(&shared), P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_frost_public_share(&public_share, &shared.group, 0, NULL),
                  P521_SCHNORR_FROST_IDENTIFIER_ZERO);
    CHECK_INTEGER(context, test_nonzero_length(public_share.internal_encoding, P521_POINT_BYTES), 0);
}

static void shared_check_no_share_dealt(test_context *context, const shared_key *shared, size_t threshold,
                                        uint16_t identifier, p521_schnorr_status expected, size_t expected_index) {
    unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    p521_schnorr_error_detail detail;
    memset(secret_share, 0xa5, sizeof(secret_share));
    CHECK_INTEGER(context,
                  p521_schnorr_frost_deal_share(secret_share, shared->dealer_keys, threshold, identifier, &detail),
                  expected);
    CHECK_INTEGER(context, detail.index, expected_index);
    CHECK_INTEGER(context, test_nonzero_length(secret_share, sizeof(secret_share)), 0);
}

static void test_breaking_each_refusal_of_the_dealer_has_its_status(test_context *context) {
    static shared_key shared;
    shared_draw(context, &shared, 3u, 1u, TEST_SEED + 1101u);
    shared_check_no_share_dealt(context, &shared, 1u, 1u, P521_SCHNORR_FROST_BAD_THRESHOLD, 1u);
    shared_check_no_share_dealt(context, &shared, 65536u, 1u, P521_SCHNORR_FROST_BAD_THRESHOLD, 65536u);
    shared_check_no_share_dealt(context, &shared, 3u, 0, P521_SCHNORR_FROST_IDENTIFIER_ZERO, 0);
    p521_schnorr_secret_key kept_key;
    p521_secret_key_copy(&kept_key, &shared.dealer_keys[1]);
    p521_schnorr_secret_key_clear(&shared.dealer_keys[1]);
    shared_check_no_share_dealt(context, &shared, 3u, 1u, P521_SCHNORR_SECRET_KEY_ZERO, 1u);

    /* a_0 - (a_0 / 5) x is zero for the member 5. Its public key is infinity: nobody can hold this share. */
    p521_scalar five;
    p521_scalar coefficient;
    p521_scalar_from_identifier(&five, 5u);
    p521_public_scalar_invert(&five, &five);
    CHECK(context, p521_secret_of_key(&coefficient, &shared.dealer_keys[0]));
    p521_scalar_mul(&coefficient, &coefficient, &five);
    p521_scalar_negate(&coefficient, &coefficient);
    CHECK_INTEGER(context, p521_make_secret_key(&shared.dealer_keys[1], &coefficient, P521_SCHNORR_SECRET_KEY_ZERO),
                  P521_SCHNORR_OK);
    shared_check_no_share_dealt(context, &shared, 2u, 5u, P521_SCHNORR_FROST_SECRET_SHARE_IS_ZERO, 0);
    shared.threshold = 2u;
    CHECK_INTEGER(context, shared_make_group(&shared), P521_SCHNORR_OK);
    p521_schnorr_public_key public_share;
    CHECK_INTEGER(context, p521_schnorr_frost_public_share(&public_share, &shared.group, 5u, NULL),
                  P521_SCHNORR_FROST_SECRET_SHARE_IS_ZERO);
    p521_secret_key_copy(&shared.dealer_keys[1], &kept_key);
}

/* A share made from a key that lost a bit is refused by its member, who then blames the dealer. The dealer knows first, and
 * which key it is. */
static void test_breaking_any_bit_lost_in_a_key_of_the_dealer_deals_no_share(test_context *context) {
    static shared_key shared;
    shared_draw(context, &shared, 2u, 1u, TEST_SEED + 1103u);
    for (size_t place = 0; place < 2u; place++) {
        for (size_t bit = 0; bit < TEST_SECRET_BITS; bit++) {
            test_lose_a_bit_of_the_secret(&shared.dealer_keys[place], bit);
            shared_check_no_share_dealt(context, &shared, 2u, 1u, P521_SCHNORR_COMPUTATION_FAULT, place);
            test_lose_a_bit_of_the_secret(&shared.dealer_keys[place], bit);
        }
    }
    unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    CHECK_INTEGER(context, p521_schnorr_frost_deal_share(secret_share, shared.dealer_keys, 2u, 1u, NULL),
                  P521_SCHNORR_OK);
}

static void test_breaking_a_share_that_does_not_match_is_not_accepted(test_context *context) {
    static shared_key shared;
    shared_draw(context, &shared, 3u, 2u, TEST_SEED + 1102u);
    unsigned char good_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    CHECK_INTEGER(context, p521_schnorr_frost_deal_share(good_share, shared.dealer_keys, 3u, 7u, NULL),
                  P521_SCHNORR_OK);
    unsigned char changed_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    p521_copy_bytes(changed_share, good_share, sizeof(good_share));
    changed_share[60] ^= 1u;
    static const unsigned char zero_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES] = {0};
    const struct {
        const unsigned char *bytes;
        uint16_t identifier;
        p521_schnorr_status expected;
    } cases[5] = {
        {changed_share, 7u, P521_SCHNORR_FROST_SECRET_SHARE_DOES_NOT_MATCH},
        {good_share, 8u, P521_SCHNORR_FROST_SECRET_SHARE_DOES_NOT_MATCH},
        {zero_share, 7u, P521_SCHNORR_FROST_SECRET_SHARE_DOES_NOT_MATCH},
        {PUBLISHED_ORDER_BYTES, 7u, P521_SCHNORR_FROST_SECRET_SHARE_NOT_BELOW_ORDER},
        {good_share, 0, P521_SCHNORR_FROST_IDENTIFIER_ZERO},
    };
    p521_schnorr_frost_key_share *key_share = &shared.key_shares[0];
    for (size_t i = 0; i < 5u; i++) {
        memset(key_share, 0xa5, sizeof(*key_share));
        CHECK_INTEGER(
            context,
            p521_schnorr_frost_key_share_accept(key_share, &shared.group, cases[i].identifier, cases[i].bytes, NULL),
            cases[i].expected);
        CHECK_INTEGER(context, test_nonzero_length(key_share, sizeof(*key_share)), 0);
    }
    CHECK_INTEGER(context, p521_schnorr_frost_key_share_accept(key_share, &shared.group, 7u, good_share, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_frost_key_share_identifier(key_share), 7u);
    p521_schnorr_frost_key_share_clear(key_share);
    CHECK_INTEGER(context, test_nonzero_length(key_share, sizeof(*key_share)), 0);
    /* A share that was cleared draws no nonce. */
    CHECK_INTEGER(context, shared_draw_nonce(&shared, 0), P521_SCHNORR_FROST_NOT_READY);
    shared_check_nonce_wiped(context, &shared.secret_nonces[0]);
}

/* ---- Breaking: the nonces and the session. */

static void test_breaking_random_bytes_make_one_nonce(test_context *context) {
    static shared_key shared;
    shared_draw(context, &shared, 2u, 2u, TEST_SEED + 1110u);
    unsigned char *fresh = shared.fresh[0];
    CHECK_INTEGER(context, shared_draw_nonce(&shared, 0), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_nonzero_length(fresh, P521_SCHNORR_FROST_FRESH_BYTES), 0);
    /* The same buffer again, then one half of zeroes, then the other, then the same half twice. */
    for (unsigned i = 0; i < 4u; i++) {
        memset(fresh, i == 1u || i == 3u ? 7 : 0, P521_FROST_HALF_FRESH_BYTES);
        memset(&fresh[P521_FROST_HALF_FRESH_BYTES], i == 2u || i == 3u ? 7 : 0, P521_FROST_HALF_FRESH_BYTES);
        CHECK_INTEGER(context, shared_draw_nonce(&shared, 0), P521_SCHNORR_FROST_FRESH_BYTES_ARE_BAD);
        shared_check_nonce_wiped(context, &shared.secret_nonces[0]);
        CHECK_INTEGER(context, test_nonzero_length(fresh, P521_SCHNORR_FROST_FRESH_BYTES), 0);
    }
}

/* Starts a session that must be refused. */
static void shared_check_session_refusal(test_context *context, shared_key *shared, p521_schnorr_status expected,
                                         size_t expected_index, unsigned expected_first_byte) {
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context, shared_start(shared, &detail), expected);
    CHECK_INTEGER(context, detail.index, expected_index);
    CHECK_INTEGER(context, detail.first_byte, expected_first_byte);
    CHECK(context, shared->session.internal_group == NULL);
    CHECK(context, shared->session.internal_signers == NULL);
    CHECK_INTEGER(context, test_nonzero_length(shared->session.internal_nonce_point, P521_POINT_BYTES), 0);
}

static void test_breaking_each_refusal_of_a_session_names_the_signer(test_context *context) {
    static shared_key shared;
    shared_open(context, &shared, 3u, 4u, TEST_SEED + 1111u);
    shared.signer_count = 2u;
    shared_check_session_refusal(context, &shared, P521_SCHNORR_FROST_NOT_ENOUGH_SIGNERS, 2u, 0);
    shared.signer_count = 4u;
    uint16_t kept_identifier = shared.signers[2].identifier;
    shared.signers[2].identifier = shared.signers[1].identifier;
    shared_check_session_refusal(context, &shared, P521_SCHNORR_FROST_SIGNERS_OUT_OF_ORDER, 2u, 0);
    shared.signers[2].identifier = 1u;
    shared_check_session_refusal(context, &shared, P521_SCHNORR_FROST_SIGNERS_OUT_OF_ORDER, 2u, 0);
    shared.signers[2].identifier = 0;
    shared_check_session_refusal(context, &shared, P521_SCHNORR_FROST_IDENTIFIER_ZERO, 2u, 0);
    shared.signers[2].identifier = kept_identifier;

    unsigned char kept_nonce[P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES];
    unsigned char *nonce = shared.signers[2].public_nonce;
    p521_copy_bytes(kept_nonce, nonce, sizeof(kept_nonce));
    /* Each half of the nonce is read. */
    for (size_t half = 0; half < 2u; half++) {
        unsigned char *point = &nonce[half * P521_POINT_BYTES];
        p521_copy_bytes(nonce, kept_nonce, sizeof(kept_nonce));
        point[0] = (unsigned char)(point[0] | 0x40u);
        shared_check_session_refusal(context, &shared, P521_SCHNORR_FROST_PUBLIC_NONCE_RESERVED_BITS_SET, 2u, point[0]);
        /* The prime itself, 2^521 - 1. */
        memset(point, 0xff, P521_POINT_BYTES);
        point[0] = 0x01u;
        shared_check_session_refusal(context, &shared, P521_SCHNORR_FROST_PUBLIC_NONCE_COORDINATE_NOT_BELOW_PRIME, 2u,
                                     0);
        unsigned number = 0;
        p521_affine_point unused_point;
        do {
            number++;
            test_small_number(point, number);
        } while (p521_decode_point(&unused_point, point) != P521_POINT_NOT_ON_CURVE);
        shared_check_session_refusal(context, &shared, P521_SCHNORR_FROST_PUBLIC_NONCE_NOT_ON_CURVE, 2u, 0);
    }
    p521_copy_bytes(nonce, kept_nonce, sizeof(kept_nonce));
    CHECK_INTEGER(context, shared_start(&shared, NULL), P521_SCHNORR_OK);
    p521_frost_group_zero(&shared.group);
    shared_check_session_refusal(context, &shared, P521_SCHNORR_FROST_NOT_READY, 0, 0);
}

/* ---- Breaking: the shares. */

/* The refusal of a share: the nonce is gone, and the share is zeroes. */
static void shared_check_share_refusal(test_context *context, shared_key *shared, size_t place,
                                       p521_schnorr_status expected) {
    memset(shared_share(shared, place), 0xa5, P521_SCHNORR_FROST_SHARE_BYTES);
    CHECK_INTEGER(context, shared_sign(shared, place, NULL), expected);
    shared_check_nonce_wiped(context, &shared->secret_nonces[place]);
    CHECK_INTEGER(context, test_nonzero_length(shared_share(shared, place), P521_SCHNORR_FROST_SHARE_BYTES), 0);
}

static void test_breaking_a_nonce_signs_once(test_context *context) {
    static shared_key shared;
    shared_open(context, &shared, 2u, 2u, TEST_SEED + 1120u);
    CHECK_INTEGER(context, shared_sign(&shared, 0, NULL), P521_SCHNORR_OK);
    shared_check_nonce_wiped(context, &shared.secret_nonces[0]);
    shared_check_share_refusal(context, &shared, 0, P521_SCHNORR_FROST_NONCE_ALREADY_USED);
}

static void test_breaking_a_refused_share_costs_its_nonce(test_context *context) {
    static shared_key shared;
    static shared_key other;
    shared_open(context, &shared, 2u, 4u, TEST_SEED + 1121u);
    p521_frost_session_zero(&shared.session);
    shared_check_share_refusal(context, &shared, 0, P521_SCHNORR_FROST_NOT_READY);
    CHECK_INTEGER(context, shared_start(&shared, NULL), P521_SCHNORR_OK);
    shared_check_share_refusal(context, &shared, 0, P521_SCHNORR_FROST_NONCE_ALREADY_USED);

    /* The nonce of one member with the share of another. */
    p521_schnorr_frost_secret_nonce_clear(&shared.secret_nonces[0]);
    unsigned char share[P521_SCHNORR_FROST_SHARE_BYTES];
    CHECK_INTEGER(
        context,
        p521_schnorr_frost_sign_share(&shared.session, &shared.secret_nonces[1], &shared.key_shares[2], share, NULL),
        P521_SCHNORR_FROST_NONCE_OF_ANOTHER_SHARE);
    shared_check_nonce_wiped(context, &shared.secret_nonces[1]);

    /* Another public nonce at the place of the signer. */
    p521_copy_bytes(shared.signers[2].public_nonce, shared.signers[3].public_nonce, P521_POINT_BYTES);
    CHECK_INTEGER(context, shared_start(&shared, NULL), P521_SCHNORR_OK);
    shared_check_share_refusal(context, &shared, 2u, P521_SCHNORR_FROST_NONCE_NOT_IN_THE_SESSION);

    /* A member who is not in the list. */
    shared.signer_count = 3u;
    CHECK_INTEGER(context, shared_start(&shared, NULL), P521_SCHNORR_OK);
    shared_check_share_refusal(context, &shared, 3u, P521_SCHNORR_FROST_NOT_A_SIGNER);

    /* The key of the group shared again with other keys: these shares do not go with the first ones. */
    shared_open(context, &shared, 2u, 2u, TEST_SEED + 1122u);
    shared_draw(context, &other, 2u, 2u, TEST_SEED + 1123u);
    p521_secret_key_copy(&other.dealer_keys[0], &shared.dealer_keys[0]);
    CHECK_INTEGER(context, shared_make_group(&other), P521_SCHNORR_OK);
    shared_deal(context, &other, 0);
    CHECK_INTEGER(context, shared_draw_nonce(&other, 0), P521_SCHNORR_OK);
    CHECK_INTEGER(
        context,
        p521_schnorr_frost_sign_share(&shared.session, &other.secret_nonces[0], &other.key_shares[0], share, NULL),
        P521_SCHNORR_FROST_SHARE_OF_ANOTHER_GROUP);
    shared_check_nonce_wiped(context, &other.secret_nonces[0]);
}

static void test_breaking_a_failing_memory_gives_no_share(test_context *context) {
    static shared_key shared;
    p521_schnorr_error_detail detail;
    shared_open(context, &shared, 2u, 2u, TEST_SEED + 1124u);
    shared.key_shares[0].internal_secret_share.internal_secret_words[3] ^= 1u;
    memset(shared_share(&shared, 0), 0xa5, P521_SCHNORR_FROST_SHARE_BYTES);
    CHECK_INTEGER(context, shared_sign(&shared, 0, &detail), P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_FROST_SHARE_INVALID);
    shared_check_nonce_wiped(context, &shared.secret_nonces[0]);
    CHECK_INTEGER(context, test_nonzero_length(shared_share(&shared, 0), P521_SCHNORR_FROST_SHARE_BYTES), 0);
}

/* Loses one bit in each of the bytes that a session or its group keeps, one at a time: the member who signs with them
 * gives no share. The nonce comes back each time, which only a test may do. */
static void shared_check_lost_bits(test_context *context, shared_key *shared, void *kept, size_t length) {
    unsigned char *kept_bytes = (unsigned char *)kept;
    const p521_schnorr_frost_secret_nonce secret_nonce = shared->secret_nonces[0];
    for (size_t position = 0; position < length; position++) {
        p521_schnorr_error_detail detail;
        kept_bytes[position] ^= 1u;
        memset(shared_share(shared, 0), 0xa5, P521_SCHNORR_FROST_SHARE_BYTES);
        CHECK_INTEGER(context, shared_sign(shared, 0, &detail), P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
        CHECK_INTEGER(context, detail.cause, P521_SCHNORR_COMPUTATION_FAULT);
        CHECK_INTEGER(context, test_nonzero_length(shared_share(shared, 0), P521_SCHNORR_FROST_SHARE_BYTES), 0);
        kept_bytes[position] ^= 1u;
        shared->secret_nonces[0] = secret_nonce;
    }
}

/* A share is made of what the session keeps and checked with it: a bit lost there gives a wrong share that this check
 * alone would accept. */
static void test_breaking_a_bit_lost_in_a_session_gives_no_share(test_context *context) {
    static shared_key shared;
    shared_open(context, &shared, 2u, 2u, TEST_SEED + 1127u);
    p521_schnorr_frost_session *session = &shared.session;
    shared_check_lost_bits(context, &shared, session->internal_message_hash, sizeof(session->internal_message_hash));
    shared_check_lost_bits(context, &shared, session->internal_signers_hash, sizeof(session->internal_signers_hash));
    shared_check_lost_bits(context, &shared, session->internal_challenge_words,
                           sizeof(session->internal_challenge_words));
    shared_check_lost_bits(context, &shared, session->internal_nonce_point, sizeof(session->internal_nonce_point));
    shared_check_lost_bits(context, &shared, shared.commitment[0].internal_encoding, P521_POINT_BYTES);
    CHECK_INTEGER(context, shared_sign(&shared, 0, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, shared_sign(&shared, 1u, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, shared_combine(&shared, NULL), P521_SCHNORR_OK);
}

/* The bytes of the commitment are hashed: a group and a session read them first. */
static void test_breaking_a_bit_lost_in_the_bytes_of_a_commitment_gives_no_group_and_no_session(test_context *context) {
    static shared_key shared;
    p521_schnorr_error_detail detail;
    shared_open(context, &shared, 2u, 2u, TEST_SEED + 1128u);
    test_lose_a_bit(&shared.commitment[0]);
    CHECK_INTEGER(context, shared_start(&shared, NULL), P521_SCHNORR_COMPUTATION_FAULT);
    CHECK(context, shared.session.internal_group == NULL);
    test_lose_a_bit(&shared.commitment[0]);
    test_lose_a_bit(&shared.commitment[1]);
    CHECK_INTEGER(context, p521_schnorr_frost_group_from_commitment(&shared.group, shared.commitment, 2u, &detail),
                  P521_SCHNORR_COMPUTATION_FAULT);
    CHECK_INTEGER(context, detail.index, 1u);
    CHECK(context, shared.group.internal_commitment == NULL);
}

/* The second point of a public nonce changed in the list alone: the session does not have the nonce of the signer. */
static void test_breaking_a_nonce_whose_second_point_differs_is_not_in_the_session(test_context *context) {
    static shared_key shared;
    shared_open(context, &shared, 2u, 2u, TEST_SEED + 1129u);
    shared.signers[0].public_nonce[P521_POINT_BYTES] ^= P521_POINT_PARITY_BIT;
    CHECK_INTEGER(context, shared_start(&shared, NULL), P521_SCHNORR_OK);
    shared_check_share_refusal(context, &shared, 0, P521_SCHNORR_FROST_NONCE_NOT_IN_THE_SESSION);
}

/* A share that both functions refuse, for the same reason and the same signer. */
static void shared_check_bad_share(test_context *context, shared_key *shared, size_t place,
                                   p521_schnorr_status expected) {
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context,
                  p521_schnorr_frost_verify_share(&shared->session, place, shared_share(shared, place), &detail),
                  expected);
    CHECK_INTEGER(context, detail.index, place);
    memset(shared->signature, 0xa5, sizeof(shared->signature));
    CHECK_INTEGER(context, shared_combine(shared, &detail), expected);
    CHECK_INTEGER(context, detail.index, place);
    CHECK_INTEGER(context, test_nonzero_length(shared->signature, sizeof(shared->signature)), 0);
}

static void test_breaking_a_bad_share_names_its_signer(test_context *context) {
    static shared_key shared;
    shared_open_and_sign(context, &shared, 3u, 4u, TEST_SEED + 1125u);
    unsigned char kept_share[P521_SCHNORR_FROST_SHARE_BYTES];
    p521_copy_bytes(kept_share, shared_share(&shared, 1u), sizeof(kept_share));
    shared_share(&shared, 1u)[40] ^= 1u;
    shared_check_bad_share(context, &shared, 1u, P521_SCHNORR_FROST_SHARE_INVALID);
    p521_zero_bytes(shared_share(&shared, 1u), sizeof(kept_share));
    shared_check_bad_share(context, &shared, 1u, P521_SCHNORR_FROST_SHARE_INVALID);
    p521_copy_bytes(shared_share(&shared, 1u), shared_share(&shared, 2u), sizeof(kept_share));
    shared_check_bad_share(context, &shared, 1u, P521_SCHNORR_FROST_SHARE_INVALID);
    p521_copy_bytes(shared_share(&shared, 1u), PUBLISHED_ORDER_BYTES, sizeof(kept_share));
    shared_check_bad_share(context, &shared, 1u, P521_SCHNORR_FROST_SHARE_NOT_BELOW_ORDER);
    p521_copy_bytes(shared_share(&shared, 1u), kept_share, sizeof(kept_share));
    CHECK_INTEGER(context, shared_combine(&shared, NULL), P521_SCHNORR_OK);
}

static void test_breaking_the_places_and_the_counts_are_checked(test_context *context) {
    static shared_key shared;
    p521_schnorr_error_detail detail;
    shared_open_and_sign(context, &shared, 2u, 3u, TEST_SEED + 1126u);
    CHECK_INTEGER(context, p521_schnorr_frost_verify_share(&shared.session, 3u, shared_share(&shared, 0), &detail),
                  P521_SCHNORR_FROST_NO_SUCH_SIGNER);
    CHECK_INTEGER(context, detail.index, 3u);
    CHECK_INTEGER(context, p521_schnorr_frost_combine(&shared.session, shared.shares, 2u, shared.signature, &detail),
                  P521_SCHNORR_FROST_WRONG_COUNT);
    CHECK_INTEGER(context, detail.index, 2u);

    /* The point of the signature changed after the shares were made: they are all good, the signature is not. */
    unsigned char kept_byte = shared.session.internal_nonce_point[0];
    shared.session.internal_nonce_point[0] ^= P521_POINT_PARITY_BIT;
    memset(shared.signature, 0xa5, sizeof(shared.signature));
    CHECK_INTEGER(context, shared_combine(&shared, &detail), P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_EQUATION_FAILS);
    CHECK_INTEGER(context, test_nonzero_length(shared.signature, sizeof(shared.signature)), 0);
    shared.session.internal_nonce_point[0] = kept_byte;

    /* The commitment and the nonces are read again for each share: one that changed makes no share good. */
    static const unsigned char zero_share[P521_SCHNORR_FROST_SHARE_BYTES] = {0};
    p521_public_key_zero(&shared.commitment[1]);
    CHECK_INTEGER(context, p521_schnorr_frost_verify_share(&shared.session, 0, zero_share, NULL),
                  P521_SCHNORR_FROST_SHARE_INVALID);
    CHECK_INTEGER(context, shared_make_group(&shared), P521_SCHNORR_OK);
    shared.signers[0].public_nonce[0] |= 0x40u;
    CHECK_INTEGER(context, p521_schnorr_frost_verify_share(&shared.session, 0, zero_share, NULL),
                  P521_SCHNORR_FROST_SHARE_INVALID);

    p521_frost_session_zero(&shared.session);
    CHECK_INTEGER(context, p521_schnorr_frost_verify_share(&shared.session, 0, shared_share(&shared, 0), NULL),
                  P521_SCHNORR_FROST_NOT_READY);
    CHECK_INTEGER(context, shared_combine(&shared, NULL), P521_SCHNORR_FROST_NOT_READY);
}

/* Shares of fewer members than the threshold, joined as if they were enough. */
static void test_breaking_one_signer_too_few_makes_no_signature(test_context *context) {
    static shared_key shared;
    shared_open(context, &shared, 3u, 3u, TEST_SEED + 1127u);
    /* The same shares for a group that says 2: the commitment is not the same any more. */
    p521_schnorr_frost_group smaller_group;
    CHECK_INTEGER(context, p521_schnorr_frost_group_from_commitment(&smaller_group, shared.commitment, 2u, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_frost_session_start(&shared.session, &smaller_group, shared.signers, 2u, shared.message,
                                                   sizeof(shared.message), NULL),
                  P521_SCHNORR_OK);
    /* Two cheaters who write what is needed to go on still have no signature. */
    for (size_t i = 0; i < 2u; i++) {
        p521_scalar share;
        p521_frost_respond(&share, &shared.session, i, &shared.secret_nonces[i], &shared.key_shares[i]);
        p521_scalar_to_bytes(shared_share(&shared, i), &share);
    }
    shared.signer_count = 2u;
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context, shared_combine(&shared, &detail), P521_SCHNORR_FROST_SHARE_INVALID);
    shared_check_share_refusal(context, &shared, 0, P521_SCHNORR_FROST_SHARE_OF_ANOTHER_GROUP);
}

/* ---- Neutral. */

static void test_neutral_who_signs_changes_neither_the_key_nor_the_verification(test_context *context) {
    static shared_key shared;
    unsigned char group_key[P521_POINT_BYTES];
    shared_draw(context, &shared, 2u, 4u, TEST_SEED + 1130u);
    p521_copy_bytes(group_key, shared.commitment[0].internal_encoding, sizeof(group_key));
    static const size_t pairs[3][2] = {{0, 1u}, {1u, 3u}, {0, 2u}};
    static shared_key pair_of_signers;
    for (size_t i = 0; i < 3u; i++) {
        shared_draw(context, &pair_of_signers, 2u, 4u, TEST_SEED + 1130u);
        for (size_t place = 0; place < 2u; place++) {
            pair_of_signers.signers[place].identifier = shared.signers[pairs[i][place]].identifier;
            shared_deal(context, &pair_of_signers, place);
            CHECK_INTEGER(context, shared_draw_nonce(&pair_of_signers, place), P521_SCHNORR_OK);
        }
        pair_of_signers.signer_count = 2u;
        CHECK_INTEGER(context, shared_start(&pair_of_signers, NULL), P521_SCHNORR_OK);
        CHECK_INTEGER(context, shared_sign(&pair_of_signers, 1u, NULL), P521_SCHNORR_OK);
        CHECK_INTEGER(context, shared_sign(&pair_of_signers, 0, NULL), P521_SCHNORR_OK);
        CHECK_INTEGER(context, shared_combine(&pair_of_signers, NULL), P521_SCHNORR_OK);
        CHECK_INTEGER(context, shared_verify(&pair_of_signers), P521_SCHNORR_OK);
        CHECK_BYTES(context, pair_of_signers.commitment[0].internal_encoding, group_key, sizeof(group_key));
    }
}

static void test_neutral_the_inputs_stay_and_an_empty_message_is_signed(test_context *context) {
    static shared_key shared;
    shared_open(context, &shared, 2u, 2u, TEST_SEED + 1131u);
    unsigned char key_share[sizeof(shared.key_shares[0].internal_secret_share.internal_secret_words)];
    memcpy(key_share, shared.key_shares[0].internal_secret_share.internal_secret_words, sizeof(key_share));
    CHECK_INTEGER(context,
                  p521_schnorr_frost_session_start(&shared.session, &shared.group, shared.signers, 2u, NULL, 0, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, shared_sign(&shared, 0, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, shared_sign(&shared, 1u, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, shared_combine(&shared, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_verify(&shared.commitment[0], NULL, 0, shared.signature, sizeof(shared.signature), NULL),
                  P521_SCHNORR_OK);
    CHECK_BYTES(context, (const unsigned char *)shared.key_shares[0].internal_secret_share.internal_secret_words,
                key_share, sizeof(key_share));
}

/* ---- Inverse. */

/* The sum of l_i f(i) over any `threshold` members is the key that was shared. */
static void test_inverse_enough_shares_give_the_key_back(test_context *context) {
    static shared_key shared;
    for (size_t signer_count = 2; signer_count <= 5u; signer_count++) {
        shared_draw(context, &shared, 3u, signer_count, TEST_SEED + 1140u);
        p521_scalar total;
        p521_scalar_copy(&total, &P521_SCALAR_ZERO);
        for (size_t i = 0; i < signer_count; i++) {
            p521_scalar factor;
            p521_scalar secret_share;
            p521_interpolation_factor(&factor, shared.signers, signer_count, i);
            CHECK(context, p521_secret_of_key(&secret_share, &shared.key_shares[i].internal_secret_share));
            p521_scalar_mul(&factor, &factor, &secret_share);
            p521_scalar_add(&total, &total, &factor);
        }
        int is_the_key = memcmp(total.limbs, shared.dealer_keys[0].internal_secret_words, sizeof(total.limbs)) == 0;
        CHECK_INTEGER(context, is_the_key, signer_count >= 3u);
    }
}

static void test_inverse_a_number_times_its_inverse_is_one(test_context *context) {
    test_generator generator = {TEST_SEED + 1141u};
    for (size_t i = 0; i < 16u; i++) {
        p521_scalar scalar;
        p521_scalar inverse;
        unsigned char unused_bytes[P521_SCALAR_BYTES];
        test_random_scalar(&generator, &scalar, unused_bytes);
        if (i < 2u) {
            p521_scalar_copy(&scalar, &P521_SCALAR_ONE);
        }
        if (i == 1u) {
            p521_scalar_negate(&scalar, &scalar);
        }
        p521_public_scalar_invert(&inverse, &scalar);
        p521_scalar_mul(&inverse, &inverse, &scalar);
        CHECK(context, memcmp(inverse.limbs, P521_SCALAR_ONE.limbs, sizeof(inverse.limbs)) == 0);
    }
}

/* ---- Derived. */

static void test_derived_the_commitment_gives_the_public_key_of_every_share(test_context *context) {
    static shared_key shared;
    shared_draw(context, &shared, 5u, 7u, TEST_SEED + 1150u);
    for (size_t i = 0; i < 7u; i++) {
        p521_schnorr_public_key public_share;
        CHECK_INTEGER(context,
                      p521_schnorr_frost_public_share(&public_share, &shared.group, shared.signers[i].identifier, NULL),
                      P521_SCHNORR_OK);
        CHECK_BYTES(context, public_share.internal_encoding,
                    shared.key_shares[i].internal_secret_share.internal_public_key.internal_encoding, P521_POINT_BYTES);
    }
}

/* Everything that everybody must agree on enters the factor of each signer. */
static void test_derived_the_binding_factor_depends_on_the_whole_session(test_context *context) {
    static shared_key shared;
    p521_scalar factors[5];
    shared_open(context, &shared, 2u, 3u, TEST_SEED + 1151u);
    p521_frost_binding_factor(&factors[0], &shared.session, 0);
    p521_frost_binding_factor(&factors[1], &shared.session, 1u);
    shared.message[0] ^= 1u;
    CHECK_INTEGER(context, shared_start(&shared, NULL), P521_SCHNORR_OK);
    p521_frost_binding_factor(&factors[2], &shared.session, 0);
    shared.message[0] ^= 1u;
    shared.signer_count = 2u;
    CHECK_INTEGER(context, shared_start(&shared, NULL), P521_SCHNORR_OK);
    p521_frost_binding_factor(&factors[3], &shared.session, 0);
    /* The same list for another key. */
    p521_public_key_copy(&shared.commitment[0], &shared.commitment[1]);
    CHECK_INTEGER(context, shared_start(&shared, NULL), P521_SCHNORR_OK);
    p521_frost_binding_factor(&factors[4], &shared.session, 0);
    for (size_t i = 0; i < 5u; i++) {
        for (size_t earlier = 0; earlier < i; earlier++) {
            CHECK(context, memcmp(factors[i].limbs, factors[earlier].limbs, sizeof(factors[i].limbs)) != 0);
        }
    }
}

#ifdef TEST_CAN_SEARCH_THE_STACK

/* What the thread that shares and signs reads and writes. */
typedef struct shared_call {
    shared_key shared;
    unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
} shared_call;

static void shared_call_deal(void *argument) {
    shared_call *call = (shared_call *)argument;
    (void)p521_schnorr_frost_deal_share(call->secret_share, call->shared.dealer_keys, call->shared.threshold,
                                        call->shared.signers[0].identifier, NULL);
}

static void shared_call_accept(void *argument) {
    shared_call *call = (shared_call *)argument;
    (void)p521_schnorr_frost_key_share_accept(&call->shared.key_shares[0], &call->shared.group,
                                              call->shared.signers[0].identifier, call->secret_share, NULL);
}

static void shared_call_draw(void *argument) {
    (void)shared_draw_nonce(&((shared_call *)argument)->shared, 0);
}

static void shared_call_sign(void *argument) {
    (void)shared_sign(&((shared_call *)argument)->shared, 0, NULL);
}

static void shared_check_no_trace(test_context *context, shared_call *call, void (*function)(void *argument),
                                  const test_needles *needles) {
    CHECK(context, needles->count > 0 && needles->count < TEST_MAX_NEEDLES);
    CHECK(context, test_run_on_the_stack(function, call));
    CHECK(context, test_stack_is_written_over());
    CHECK_INTEGER(context, test_search_what_is_left(needles, 1), 0);
}

static void shared_add_words(test_needles *needles, const uint64_t words[P521_LIMB_COUNT], const char *name) {
    p521_scalar scalar;
    p521_copy_words(scalar.limbs, words, P521_LIMB_COUNT);
    test_add_scalar(needles, &scalar, name);
}

static void test_derived_no_step_leaves_a_secret_on_its_stack(test_context *context) {
    static shared_call call;
    static test_needles needles;
    shared_key *shared = &call.shared;
    shared_draw(context, shared, 2u, 2u, TEST_SEED + 1152u);
    needles.count = 0;
    shared_add_words(&needles, shared->dealer_keys[0].internal_secret_words, "the key of the group");
    shared_add_words(&needles, shared->dealer_keys[1].internal_secret_words, "the second key of the dealer");
    shared_add_words(&needles, shared->key_shares[0].internal_secret_share.internal_secret_words, "the secret share");
    shared_check_no_trace(context, &call, shared_call_deal, &needles);
    shared_check_no_trace(context, &call, shared_call_accept, &needles);

    unsigned char fresh[P521_SCHNORR_FROST_FRESH_BYTES];
    p521_copy_bytes(fresh, shared->fresh[0], sizeof(fresh));
    CHECK_INTEGER(context, shared_draw_nonce(shared, 0), P521_SCHNORR_OK);
    CHECK_INTEGER(context, shared_draw_nonce(shared, 1u), P521_SCHNORR_OK);
    needles.count = 0;
    shared_add_words(&needles, shared->key_shares[0].internal_secret_share.internal_secret_words, "the secret share");
    shared_add_words(&needles, shared->secret_nonces[0].internal_hiding_words, "the hiding nonce");
    shared_add_words(&needles, shared->secret_nonces[0].internal_binding_words, "the binding nonce");
    test_add_bytes(&needles, fresh, sizeof(fresh), "the random bytes");
    p521_copy_bytes(shared->fresh[0], fresh, sizeof(fresh));
    shared_check_no_trace(context, &call, shared_call_draw, &needles);

    CHECK_INTEGER(context, shared_start(shared, NULL), P521_SCHNORR_OK);
    p521_scalar factor;
    p521_scalar part;
    p521_frost_binding_factor(&factor, &shared->session, 0);
    p521_copy_words(part.limbs, shared->secret_nonces[0].internal_binding_words, P521_LIMB_COUNT);
    p521_scalar_mul(&part, &part, &factor);
    test_add_scalar(&needles, &part, "the binding nonce by its factor");
    p521_frost_key_factor(&factor, &shared->session, 0);
    CHECK(context, p521_secret_of_key(&part, &shared->key_shares[0].internal_secret_share));
    p521_scalar_mul(&part, &part, &factor);
    test_add_scalar(&needles, &part, "the secret share by its factor");
    shared_check_no_trace(context, &call, shared_call_sign, &needles);
    CHECK_INTEGER(context, p521_schnorr_frost_verify_share(&shared->session, 0, shared_share(shared, 0), NULL),
                  P521_SCHNORR_OK);
}

static void clear_a_share(void) {
    p521_schnorr_frost_key_share unused;
    p521_schnorr_frost_key_share_clear(&unused);
}

static void clear_a_nonce(void) {
    p521_schnorr_frost_secret_nonce unused;
    p521_schnorr_frost_secret_nonce_clear(&unused);
}

static void test_derived_clearing_a_share_or_a_nonce_zeroes_the_registers(test_context *context) {
    CHECK_INTEGER(context, test_words_left_in_the_registers(context, clear_a_share), 0);
    CHECK_INTEGER(context, test_words_left_in_the_registers(context, clear_a_nonce), 0);
}

#endif

/* The key that the members create together. */
#include "test_frost_creation.h"
/* A share that is written, then read again. */
#include "test_frost_kept_share.h"

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_every_session_of_the_reference_is_reproduced),
        TEST_CASE(test_passing_every_threshold_makes_an_ordinary_signature),
        TEST_CASE(test_passing_every_key_creation_of_the_reference_is_reproduced),
        TEST_CASE(test_passing_a_key_created_together_signs),
        TEST_CASE(test_passing_a_share_created_together_signs_after_it_was_kept),
        TEST_CASE(test_breaking_a_kept_share_is_refused_for_another_group_or_member),
        TEST_CASE(test_breaking_a_share_that_is_not_there_is_not_written),
        TEST_CASE(test_breaking_any_bit_lost_in_a_share_is_not_written),
        TEST_CASE(test_breaking_each_refusal_of_a_group_has_its_status),
        TEST_CASE(test_breaking_each_refusal_of_the_dealer_has_its_status),
        TEST_CASE(test_breaking_any_bit_lost_in_a_key_of_the_dealer_deals_no_share),
        TEST_CASE(test_breaking_a_share_that_does_not_match_is_not_accepted),
        TEST_CASE(test_breaking_random_bytes_make_one_nonce),
        TEST_CASE(test_breaking_each_refusal_of_a_session_names_the_signer),
        TEST_CASE(test_breaking_a_nonce_signs_once),
        TEST_CASE(test_breaking_a_refused_share_costs_its_nonce),
        TEST_CASE(test_breaking_a_failing_memory_gives_no_share),
        TEST_CASE(test_breaking_a_bit_lost_in_a_session_gives_no_share),
        TEST_CASE(test_breaking_a_bit_lost_in_the_bytes_of_a_commitment_gives_no_group_and_no_session),
        TEST_CASE(test_breaking_a_nonce_whose_second_point_differs_is_not_in_the_session),
        TEST_CASE(test_breaking_a_bad_share_names_its_signer),
        TEST_CASE(test_breaking_the_places_and_the_counts_are_checked),
        TEST_CASE(test_breaking_one_signer_too_few_makes_no_signature),
        TEST_CASE(test_breaking_the_terms_of_a_creation_are_checked),
        TEST_CASE(test_breaking_a_proof_of_possession_serves_once),
        TEST_CASE(test_breaking_the_last_member_cannot_take_the_key),
        TEST_CASE(test_breaking_contributions_that_cancel_are_refused),
        TEST_CASE(test_breaking_a_member_who_cheats_at_the_end_is_named),
        TEST_CASE(test_breaking_the_transcript_of_every_member_is_compared),
        TEST_CASE(test_breaking_a_bit_lost_in_the_bytes_of_a_key_gives_no_proof_of_possession),
        TEST_CASE(test_neutral_who_signs_changes_neither_the_key_nor_the_verification),
        TEST_CASE(test_neutral_the_inputs_stay_and_an_empty_message_is_signed),
        TEST_CASE(test_neutral_a_dealer_with_the_sum_makes_the_same_shares),
        TEST_CASE(test_neutral_writing_a_share_changes_nothing_of_it),
        TEST_CASE(test_inverse_a_share_written_then_read_is_the_same),
        TEST_CASE(test_inverse_enough_shares_give_the_key_back),
        TEST_CASE(test_inverse_a_number_times_its_inverse_is_one),
        TEST_CASE(test_derived_the_commitment_gives_the_public_key_of_every_share),
        TEST_CASE(test_derived_the_binding_factor_depends_on_the_whole_session),
        TEST_CASE(test_derived_the_transcript_depends_on_everything_published),
        TEST_CASE(test_derived_the_bytes_are_those_that_the_dealer_gave),
#ifdef TEST_CAN_SEARCH_THE_STACK
        TEST_CASE(test_derived_no_step_leaves_a_secret_on_its_stack),
        TEST_CASE(test_derived_clearing_a_share_or_a_nonce_zeroes_the_registers),
        TEST_CASE(test_derived_a_contribution_leaves_no_key_on_its_stack),
        TEST_CASE(test_derived_the_end_of_a_creation_leaves_no_secret_on_its_stack),
        TEST_CASE(test_derived_writing_a_share_leaves_none_of_it_on_its_stack),
#endif
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("test_frost", cases, TEST_CASE_COUNT(cases), filter);
}
