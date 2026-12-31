/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The tests of the joint signatures (p521_schnorr_musig2.h). The build defines P521_SCHNORR_MODULE_MUSIG2
 * for this program, whether or not the library has the module.
 * Usage: test_musig2 [part of the names of the tests]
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

#define JOINT_SIGNATURES_FILE P521_SCHNORR_TEST_DATA_DIRECTORY "/joint_signatures.txt"
#define JOINT_SIGNATURE_COUNT 16u
/* The largest group of these tests. */
#define JOINT_MAX_MEMBERS 12u
#define JOINT_MESSAGE_BYTES 40u

/* The values of a line of joint_signatures.txt, after its name. */
enum {
    JOINT_MODES,
    JOINT_SECRETS,
    JOINT_FRESH,
    JOINT_TWEAKS,
    JOINT_MESSAGE,
    JOINT_KEY,
    JOINT_PUBLIC_NONCES,
    JOINT_SHARES,
    JOINT_SIGNATURE,
    JOINT_VALUE_COUNT
};

/* What a member knows when it draws its nonce. */
typedef enum joint_mode {
    JOINT_KNOWS_THE_MESSAGE = 'm',
    JOINT_KNOWS_THE_GROUP = 'g',
    JOINT_KNOWS_ITS_KEY = 'k'
} joint_mode;

/* A signature by several keys, from its start to its end. */
typedef struct joint_ceremony {
    size_t member_count;
    p521_schnorr_secret_key secret_keys[JOINT_MAX_MEMBERS];
    p521_schnorr_public_key public_keys[JOINT_MAX_MEMBERS];
    unsigned char fresh[JOINT_MAX_MEMBERS][P521_SCHNORR_MUSIG_FRESH_BYTES];
    p521_schnorr_musig_secret_nonce secret_nonces[JOINT_MAX_MEMBERS];
    unsigned char public_nonces[JOINT_MAX_MEMBERS * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
    unsigned char shares[JOINT_MAX_MEMBERS * P521_SCHNORR_MUSIG_SHARE_BYTES];
    unsigned char message[JOINT_MESSAGE_BYTES];
    p521_schnorr_musig_group group;
    p521_schnorr_musig_session session;
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
} joint_ceremony;

/* ---- The steps of a ceremony. */

static p521_schnorr_status joint_draw_nonce(joint_ceremony *ceremony, size_t member, joint_mode mode,
                                            const unsigned char *message, size_t message_length) {
    p521_schnorr_musig_secret_nonce *secret_nonce = &ceremony->secret_nonces[member];
    const p521_schnorr_secret_key *secret_key = &ceremony->secret_keys[member];
    p521_schnorr_status status = P521_SCHNORR_OK;
    switch (mode) {
    case JOINT_KNOWS_THE_MESSAGE:
        status = p521_schnorr_musig_nonce_generate(secret_nonce, secret_key, &ceremony->group, message, message_length,
                                                   ceremony->fresh[member], NULL);
        break;
    case JOINT_KNOWS_THE_GROUP:
        status = p521_schnorr_musig_nonce_generate_before_message(secret_nonce, secret_key, &ceremony->group,
                                                                  ceremony->fresh[member], NULL);
        break;
    case JOINT_KNOWS_ITS_KEY:
        status =
            p521_schnorr_musig_nonce_generate_before_group(secret_nonce, secret_key, ceremony->fresh[member], NULL);
        break;
    }
    p521_schnorr_musig_public_nonce(secret_nonce,
                                    &ceremony->public_nonces[member * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES]);
    return status;
}

/* Draws the keys, the random bytes and the message. */
static void joint_draw_inputs(test_context *context, joint_ceremony *ceremony, size_t member_count, uint64_t seed) {
    test_generator generator = {seed};
    ceremony->member_count = member_count;
    for (size_t i = 0; i < member_count; i++) {
        test_random_key(context, &generator, &ceremony->secret_keys[i]);
        p521_public_key_copy(&ceremony->public_keys[i], &ceremony->secret_keys[i].internal_public_key);
        test_fill(&generator, ceremony->fresh[i], P521_SCHNORR_MUSIG_FRESH_BYTES);
    }
    test_fill(&generator, ceremony->message, sizeof(ceremony->message));
}

static void joint_make_group(test_context *context, joint_ceremony *ceremony) {
    CHECK_INTEGER(
        context,
        p521_schnorr_musig_group_from_keys(&ceremony->group, ceremony->public_keys, ceremony->member_count, NULL),
        P521_SCHNORR_OK);
}

/* Draws the nonces of the members, all of them knowing the message. */
static void joint_draw_nonces(test_context *context, joint_ceremony *ceremony) {
    for (size_t i = 0; i < ceremony->member_count; i++) {
        CHECK_INTEGER(
            context,
            joint_draw_nonce(ceremony, i, JOINT_KNOWS_THE_MESSAGE, ceremony->message, sizeof(ceremony->message)),
            P521_SCHNORR_OK);
    }
}

static p521_schnorr_status joint_start(joint_ceremony *ceremony, p521_schnorr_error_detail *detail) {
    return p521_schnorr_musig_session_start(&ceremony->session, &ceremony->group, ceremony->public_nonces,
                                            ceremony->member_count, ceremony->message, sizeof(ceremony->message),
                                            detail);
}

static p521_schnorr_status joint_sign(joint_ceremony *ceremony, size_t member, p521_schnorr_error_detail *detail) {
    return p521_schnorr_musig_sign_share(&ceremony->session, &ceremony->secret_nonces[member],
                                         &ceremony->secret_keys[member],
                                         &ceremony->shares[member * P521_SCHNORR_MUSIG_SHARE_BYTES], detail);
}

static p521_schnorr_status joint_combine(joint_ceremony *ceremony, p521_schnorr_error_detail *detail) {
    return p521_schnorr_musig_combine(&ceremony->session, ceremony->shares, ceremony->member_count, ceremony->signature,
                                      detail);
}

/* A ceremony up to its session: nobody has signed. */
static void joint_open(test_context *context, joint_ceremony *ceremony, size_t member_count, uint64_t seed) {
    joint_draw_inputs(context, ceremony, member_count, seed);
    joint_make_group(context, ceremony);
    joint_draw_nonces(context, ceremony);
    CHECK_INTEGER(context, joint_start(ceremony, NULL), P521_SCHNORR_OK);
}

/* A ceremony up to its shares. */
static void joint_open_and_sign(test_context *context, joint_ceremony *ceremony, size_t member_count, uint64_t seed) {
    joint_open(context, ceremony, member_count, seed);
    for (size_t i = 0; i < member_count; i++) {
        CHECK_INTEGER(context, joint_sign(ceremony, i, NULL), P521_SCHNORR_OK);
    }
}

static p521_schnorr_status joint_verify(const joint_ceremony *ceremony) {
    return p521_schnorr_verify(p521_schnorr_musig_group_public_key(&ceremony->group), ceremony->message,
                               sizeof(ceremony->message), ceremony->signature, sizeof(ceremony->signature), NULL);
}

static void joint_check_nonce_wiped(test_context *context, const p521_schnorr_musig_secret_nonce *secret_nonce) {
    CHECK_INTEGER(context, test_nonzero_length(secret_nonce, sizeof(*secret_nonce)), 0);
}

static void joint_check_group_zeroed(test_context *context, const p521_schnorr_musig_group *group) {
    CHECK(context, group->internal_members == NULL);
    CHECK_INTEGER(context, group->internal_member_count, 0);
    CHECK_INTEGER(context, test_nonzero_length(group->internal_list_hash, sizeof(group->internal_list_hash)), 0);
    CHECK_INTEGER(context, test_nonzero_length(group->internal_tweak_words, sizeof(group->internal_tweak_words)), 0);
    CHECK_INTEGER(context, test_nonzero_length(group->internal_public_key.internal_encoding, P521_POINT_BYTES), 0);
}

/* The bytes of the public nonce of a member. */
static unsigned char *joint_public_nonce(joint_ceremony *ceremony, size_t member) {
    return &ceremony->public_nonces[member * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
}

static unsigned char *joint_share(joint_ceremony *ceremony, size_t member) {
    return &ceremony->shares[member * P521_SCHNORR_MUSIG_SHARE_BYTES];
}

/* ---- Passing. */

static void joint_add_tweaks(test_context *context, p521_schnorr_musig_group *group, const test_value *tweaks) {
    for (size_t start = 0; start < tweaks->length; start += P521_SCHNORR_MUSIG_TWEAK_BYTES) {
        CHECK_INTEGER(context, p521_schnorr_musig_group_add_raw_tweak(group, &tweaks->bytes[start], NULL),
                      P521_SCHNORR_OK);
    }
}

static void joint_check_vector(test_context *context, const test_vector *vector) {
    static joint_ceremony ceremony;
    const test_value *values = vector->values;
    const test_value *message = &values[JOINT_MESSAGE];
    ceremony.member_count = values[JOINT_MODES].length;
    CHECK(context, ceremony.member_count >= 2u && ceremony.member_count <= JOINT_MAX_MEMBERS);
    for (size_t i = 0; i < ceremony.member_count; i++) {
        CHECK_INTEGER(context,
                      p521_schnorr_secret_key_parse(&ceremony.secret_keys[i],
                                                    &values[JOINT_SECRETS].bytes[i * P521_SCALAR_BYTES],
                                                    P521_SCALAR_BYTES, NULL),
                      P521_SCHNORR_OK);
        p521_public_key_copy(&ceremony.public_keys[i], &ceremony.secret_keys[i].internal_public_key);
        p521_copy_bytes(ceremony.fresh[i], &values[JOINT_FRESH].bytes[i * P521_SCHNORR_MUSIG_FRESH_BYTES],
                        P521_SCHNORR_MUSIG_FRESH_BYTES);
    }
    joint_make_group(context, &ceremony);
    joint_add_tweaks(context, &ceremony.group, &values[JOINT_TWEAKS]);
    CHECK_BYTES(context, ceremony.group.internal_public_key.internal_encoding, values[JOINT_KEY].bytes,
                P521_POINT_BYTES);
    for (size_t i = 0; i < ceremony.member_count; i++) {
        joint_mode mode = (joint_mode)values[JOINT_MODES].bytes[i];
        CHECK_INTEGER(context, joint_draw_nonce(&ceremony, i, mode, message->bytes, message->length), P521_SCHNORR_OK);
    }
    CHECK_BYTES(context, ceremony.public_nonces, values[JOINT_PUBLIC_NONCES].bytes, values[JOINT_PUBLIC_NONCES].length);
    CHECK_INTEGER(context,
                  p521_schnorr_musig_session_start(&ceremony.session, &ceremony.group, ceremony.public_nonces,
                                                   ceremony.member_count, message->bytes, message->length, NULL),
                  P521_SCHNORR_OK);
    for (size_t i = 0; i < ceremony.member_count; i++) {
        CHECK_INTEGER(context, joint_sign(&ceremony, i, NULL), P521_SCHNORR_OK);
        CHECK_INTEGER(context, p521_schnorr_musig_verify_share(&ceremony.session, i, joint_share(&ceremony, i), NULL),
                      P521_SCHNORR_OK);
    }
    CHECK_BYTES(context, ceremony.shares, values[JOINT_SHARES].bytes, values[JOINT_SHARES].length);
    CHECK_INTEGER(context, joint_combine(&ceremony, NULL), P521_SCHNORR_OK);
    CHECK_BYTES(context, ceremony.signature, values[JOINT_SIGNATURE].bytes, sizeof(ceremony.signature));
}

static void test_passing_every_session_of_the_reference_is_reproduced(test_context *context) {
    test_for_each_vector(context, JOINT_SIGNATURES_FILE, JOINT_SIGNATURE_COUNT, JOINT_VALUE_COUNT, joint_check_vector);
}

static void test_passing_every_size_of_group_makes_an_ordinary_signature(test_context *context) {
    static joint_ceremony ceremony;
    for (size_t member_count = 2; member_count <= JOINT_MAX_MEMBERS; member_count++) {
        joint_open_and_sign(context, &ceremony, member_count, TEST_SEED + 800u + member_count);
        CHECK_INTEGER(context, joint_combine(&ceremony, NULL), P521_SCHNORR_OK);
        CHECK_INTEGER(context, joint_verify(&ceremony), P521_SCHNORR_OK);
    }
}

/* ---- Breaking: the group. */

static void joint_check_group_refusal(test_context *context, joint_ceremony *ceremony, size_t member_count,
                                      p521_schnorr_status expected, size_t expected_index) {
    p521_schnorr_error_detail detail;
    joint_make_group(context, ceremony);
    CHECK_INTEGER(context,
                  p521_schnorr_musig_group_from_keys(&ceremony->group, ceremony->public_keys, member_count, &detail),
                  expected);
    CHECK_INTEGER(context, detail.index, expected_index);
    joint_check_group_zeroed(context, &ceremony->group);
}

static void test_breaking_each_refusal_of_a_group_has_its_status(test_context *context) {
    static joint_ceremony ceremony;
    joint_draw_inputs(context, &ceremony, 4u, TEST_SEED + 820u);
    joint_check_group_refusal(context, &ceremony, 0, P521_SCHNORR_MUSIG_TOO_FEW_MEMBERS, 0);
    joint_check_group_refusal(context, &ceremony, 1u, P521_SCHNORR_MUSIG_TOO_FEW_MEMBERS, 0);

    p521_schnorr_public_key kept_key;
    p521_schnorr_error_detail detail;
    p521_public_key_copy(&kept_key, &ceremony.public_keys[2]);
    p521_public_key_copy(&ceremony.public_keys[2], &ceremony.public_keys[0]);
    CHECK_INTEGER(context, p521_schnorr_musig_group_from_keys(&ceremony.group, ceremony.public_keys, 4u, &detail),
                  P521_SCHNORR_MUSIG_DUPLICATE_KEY);
    CHECK_INTEGER(context, detail.index, 2u);
    joint_check_group_zeroed(context, &ceremony.group);

    p521_public_key_zero(&ceremony.public_keys[2]);
    CHECK_INTEGER(context, p521_schnorr_musig_group_from_keys(&ceremony.group, ceremony.public_keys, 4u, &detail),
                  P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);
    CHECK_INTEGER(context, detail.index, 2u);
    joint_check_group_zeroed(context, &ceremony.group);
    p521_public_key_copy(&ceremony.public_keys[2], &kept_key);
    joint_make_group(context, &ceremony);
}

/* a_1 d_1 + d_2 + a_3 d_3 + ...: only the tests know it. */
static void joint_secret_of_group(const joint_ceremony *ceremony, p521_scalar *joint_secret) {
    p521_scalar_copy(joint_secret, &P521_SCALAR_ZERO);
    for (size_t i = 0; i < ceremony->member_count; i++) {
        p521_scalar weight;
        p521_scalar secret;
        p521_musig_weight(&weight, &ceremony->group, i);
        p521_copy_words(secret.limbs, ceremony->secret_keys[i].internal_secret_words, P521_LIMB_COUNT);
        p521_scalar_mul(&secret, &secret, &weight);
        p521_scalar_add(joint_secret, joint_secret, &secret);
    }
}

static void test_breaking_each_refusal_of_a_tweak_zeroes_the_group(test_context *context) {
    static joint_ceremony ceremony;
    joint_draw_inputs(context, &ceremony, 3u, TEST_SEED + 821u);
    unsigned char tweak[P521_SCHNORR_MUSIG_TWEAK_BYTES];

    joint_make_group(context, &ceremony);
    CHECK_INTEGER(context, p521_schnorr_musig_group_add_raw_tweak(&ceremony.group, PUBLISHED_ORDER_BYTES, NULL),
                  P521_SCHNORR_TWEAK_NOT_BELOW_ORDER);
    joint_check_group_zeroed(context, &ceremony.group);

    joint_make_group(context, &ceremony);
    p521_scalar opposite;
    joint_secret_of_group(&ceremony, &opposite);
    p521_scalar_negate(&opposite, &opposite);
    p521_scalar_to_bytes(tweak, &opposite);
    CHECK_INTEGER(context, p521_schnorr_musig_group_add_raw_tweak(&ceremony.group, tweak, NULL),
                  P521_SCHNORR_TWEAK_CANCELS_THE_KEY);
    joint_check_group_zeroed(context, &ceremony.group);

    /* A group that was refused takes nothing more. */
    test_small_number(tweak, 1u);
    CHECK_INTEGER(context, p521_schnorr_musig_group_add_raw_tweak(&ceremony.group, tweak, NULL),
                  P521_SCHNORR_MUSIG_NOT_READY);
    joint_check_group_zeroed(context, &ceremony.group);
}

/* ---- Breaking: the nonces. */

static void test_breaking_random_bytes_make_one_nonce(test_context *context) {
    static joint_ceremony ceremony;
    joint_draw_inputs(context, &ceremony, 2u, TEST_SEED + 830u);
    joint_make_group(context, &ceremony);
    static const joint_mode modes[3] = {JOINT_KNOWS_THE_MESSAGE, JOINT_KNOWS_THE_GROUP, JOINT_KNOWS_ITS_KEY};
    for (size_t i = 0; i < 3u; i++) {
        memset(ceremony.fresh[0], 7, P521_SCHNORR_MUSIG_FRESH_BYTES);
        CHECK_INTEGER(context, joint_draw_nonce(&ceremony, 0, modes[i], ceremony.message, 1u), P521_SCHNORR_OK);
        CHECK_INTEGER(context, test_nonzero_length(ceremony.fresh[0], P521_SCHNORR_MUSIG_FRESH_BYTES), 0);
        CHECK_INTEGER(context, joint_draw_nonce(&ceremony, 0, modes[i], ceremony.message, 1u),
                      P521_SCHNORR_MUSIG_FRESH_BYTES_ARE_ZERO);
        joint_check_nonce_wiped(context, &ceremony.secret_nonces[0]);
    }
}

static void test_breaking_each_refusal_of_a_nonce_has_its_status(test_context *context) {
    static joint_ceremony ceremony;
    joint_draw_inputs(context, &ceremony, 3u, TEST_SEED + 831u);
    /* The third key is not in the group. */
    ceremony.member_count = 2u;
    joint_make_group(context, &ceremony);
    static const joint_mode modes[2] = {JOINT_KNOWS_THE_MESSAGE, JOINT_KNOWS_THE_GROUP};
    for (size_t i = 0; i < 2u; i++) {
        memset(ceremony.fresh[2], 9, P521_SCHNORR_MUSIG_FRESH_BYTES);
        CHECK_INTEGER(context, joint_draw_nonce(&ceremony, 2u, modes[i], ceremony.message, 1u),
                      P521_SCHNORR_MUSIG_NOT_A_MEMBER);
        joint_check_nonce_wiped(context, &ceremony.secret_nonces[2]);
        /* The bytes were read: they are not given back. */
        CHECK_INTEGER(context, test_nonzero_length(ceremony.fresh[2], P521_SCHNORR_MUSIG_FRESH_BYTES), 0);
    }
    p521_schnorr_secret_key_clear(&ceremony.secret_keys[0]);
    CHECK_INTEGER(context, joint_draw_nonce(&ceremony, 0, JOINT_KNOWS_ITS_KEY, NULL, 0), P521_SCHNORR_SECRET_KEY_ZERO);
    joint_check_nonce_wiped(context, &ceremony.secret_nonces[0]);
    p521_musig_group_zero(&ceremony.group);
    CHECK_INTEGER(context, joint_draw_nonce(&ceremony, 1u, JOINT_KNOWS_THE_GROUP, NULL, 0),
                  P521_SCHNORR_MUSIG_NOT_READY);
    joint_check_nonce_wiped(context, &ceremony.secret_nonces[1]);
}

/* ---- Breaking: the session. */

/* Starts a session that must be refused for the nonce of a member. */
static void joint_check_session_refusal(test_context *context, joint_ceremony *ceremony, p521_schnorr_status expected,
                                        size_t expected_index, unsigned expected_first_byte) {
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context, joint_start(ceremony, &detail), expected);
    CHECK_INTEGER(context, detail.index, expected_index);
    CHECK_INTEGER(context, detail.first_byte, expected_first_byte);
    CHECK(context, ceremony->session.internal_group == NULL);
    CHECK(context, ceremony->session.internal_public_nonces == NULL);
    CHECK_INTEGER(context, test_nonzero_length(ceremony->session.internal_nonce_point, P521_POINT_BYTES), 0);
}

/* The bytes of an x coordinate that no point has, found by trying the first numbers. */
static void joint_find_no_point(unsigned char encoding[P521_POINT_BYTES]) {
    p521_affine_point point;
    unsigned number = 0;
    do {
        number++;
        test_small_number(encoding, number);
    } while (p521_decode_point(&point, encoding) != P521_POINT_NOT_ON_CURVE);
}

static void test_breaking_each_refusal_of_a_session_names_the_member(test_context *context) {
    static joint_ceremony ceremony;
    joint_open(context, &ceremony, 4u, TEST_SEED + 840u);
    unsigned char kept_nonce[P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
    p521_copy_bytes(kept_nonce, joint_public_nonce(&ceremony, 2u), sizeof(kept_nonce));

    p521_copy_bytes(joint_public_nonce(&ceremony, 2u), joint_public_nonce(&ceremony, 1u), sizeof(kept_nonce));
    joint_check_session_refusal(context, &ceremony, P521_SCHNORR_MUSIG_DUPLICATE_PUBLIC_NONCE, 2u, 0);
    /* Each half of the nonce is read. */
    for (size_t half = 0; half < 2u; half++) {
        unsigned char *nonce = joint_public_nonce(&ceremony, 2u);
        unsigned char *point = &nonce[half * P521_POINT_BYTES];
        p521_copy_bytes(nonce, kept_nonce, sizeof(kept_nonce));
        point[0] = (unsigned char)(point[0] | 0x40u);
        joint_check_session_refusal(context, &ceremony, P521_SCHNORR_MUSIG_PUBLIC_NONCE_RESERVED_BITS_SET, 2u,
                                    point[0]);
        /* The prime itself, 2^521 - 1. */
        memset(point, 0xff, P521_POINT_BYTES);
        point[0] = 0x01u;
        joint_check_session_refusal(context, &ceremony, P521_SCHNORR_MUSIG_PUBLIC_NONCE_COORDINATE_NOT_BELOW_PRIME, 2u,
                                    0);
        joint_find_no_point(point);
        joint_check_session_refusal(context, &ceremony, P521_SCHNORR_MUSIG_PUBLIC_NONCE_NOT_ON_CURVE, 2u, 0);
    }
    p521_copy_bytes(joint_public_nonce(&ceremony, 2u), kept_nonce, sizeof(kept_nonce));
    ceremony.member_count = 3u;
    joint_check_session_refusal(context, &ceremony, P521_SCHNORR_MUSIG_WRONG_COUNT, 3u, 0);
    ceremony.member_count = 5u;
    joint_check_session_refusal(context, &ceremony, P521_SCHNORR_MUSIG_WRONG_COUNT, 5u, 0);
    ceremony.member_count = 4u;
    CHECK_INTEGER(context, joint_start(&ceremony, NULL), P521_SCHNORR_OK);
    p521_musig_group_zero(&ceremony.group);
    joint_check_session_refusal(context, &ceremony, P521_SCHNORR_MUSIG_NOT_READY, 0, 0);
}

/* The last to speak may choose a nonce that cancels the others. */
static void test_breaking_nonces_that_cancel_are_refused(test_context *context) {
    static joint_ceremony ceremony;
    for (size_t half = 0; half < 2u; half++) {
        joint_open(context, &ceremony, 2u, TEST_SEED + 841u);
        p521_copy_bytes(&joint_public_nonce(&ceremony, 1u)[half * P521_POINT_BYTES],
                        &joint_public_nonce(&ceremony, 0)[half * P521_POINT_BYTES], P521_POINT_BYTES);
        joint_public_nonce(&ceremony, 1u)[half * P521_POINT_BYTES] ^= P521_POINT_PARITY_BIT;
        joint_check_session_refusal(context, &ceremony, P521_SCHNORR_MUSIG_NONCES_CANCEL, 0, 0);
    }
}

/* ---- Breaking: the shares. */

/* The refusal of a share: the nonce is gone, and the share is zeroes. */
static void joint_check_share_refusal(test_context *context, joint_ceremony *ceremony, size_t member,
                                      p521_schnorr_status expected) {
    memset(joint_share(ceremony, member), 0xa5, P521_SCHNORR_MUSIG_SHARE_BYTES);
    CHECK_INTEGER(context, joint_sign(ceremony, member, NULL), expected);
    joint_check_nonce_wiped(context, &ceremony->secret_nonces[member]);
    CHECK_INTEGER(context, test_nonzero_length(joint_share(ceremony, member), P521_SCHNORR_MUSIG_SHARE_BYTES), 0);
}

static void test_breaking_a_nonce_signs_once(test_context *context) {
    static joint_ceremony ceremony;
    joint_open(context, &ceremony, 2u, TEST_SEED + 850u);
    CHECK_INTEGER(context, joint_sign(&ceremony, 0, NULL), P521_SCHNORR_OK);
    joint_check_nonce_wiped(context, &ceremony.secret_nonces[0]);
    joint_check_share_refusal(context, &ceremony, 0, P521_SCHNORR_MUSIG_NONCE_ALREADY_USED);
    p521_schnorr_musig_secret_nonce_clear(&ceremony.secret_nonces[1]);
    joint_check_share_refusal(context, &ceremony, 1u, P521_SCHNORR_MUSIG_NONCE_ALREADY_USED);
}

static void test_breaking_a_refused_share_costs_its_nonce(test_context *context) {
    static joint_ceremony ceremony;
    /* A session that was never started. */
    joint_open(context, &ceremony, 3u, TEST_SEED + 851u);
    p521_musig_session_zero(&ceremony.session);
    joint_check_share_refusal(context, &ceremony, 0, P521_SCHNORR_MUSIG_NOT_READY);
    CHECK_INTEGER(context, joint_start(&ceremony, NULL), P521_SCHNORR_OK);
    /* The nonce is gone, though the session is good now. */
    joint_check_share_refusal(context, &ceremony, 0, P521_SCHNORR_MUSIG_NONCE_ALREADY_USED);

    /* The key of another member. */
    p521_schnorr_secret_key kept_key;
    p521_secret_key_copy(&kept_key, &ceremony.secret_keys[1]);
    p521_secret_key_copy(&ceremony.secret_keys[1], &ceremony.secret_keys[2]);
    joint_check_share_refusal(context, &ceremony, 1u, P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_KEY);

    /* A public nonce that is not the one of the signer. */
    unsigned char *registered = joint_public_nonce(&ceremony, 2u);
    p521_copy_bytes(registered, joint_public_nonce(&ceremony, 0), P521_POINT_BYTES);
    CHECK_INTEGER(context, joint_start(&ceremony, NULL), P521_SCHNORR_OK);
    joint_check_share_refusal(context, &ceremony, 2u, P521_SCHNORR_MUSIG_NONCE_NOT_IN_THE_SESSION);
}

static void test_breaking_a_nonce_keeps_to_its_group_and_message(test_context *context) {
    static joint_ceremony ceremony;
    static const joint_mode modes[2] = {JOINT_KNOWS_THE_MESSAGE, JOINT_KNOWS_THE_GROUP};
    unsigned char tweak[P521_SCHNORR_MUSIG_TWEAK_BYTES];
    test_small_number(tweak, 1u);
    for (size_t i = 0; i < 2u; i++) {
        /* A number added after the nonce was drawn. */
        joint_open(context, &ceremony, 2u, TEST_SEED + 852u);
        memset(ceremony.fresh[0], 5, P521_SCHNORR_MUSIG_FRESH_BYTES);
        CHECK_INTEGER(context, joint_draw_nonce(&ceremony, 0, modes[i], ceremony.message, sizeof(ceremony.message)),
                      P521_SCHNORR_OK);
        CHECK_INTEGER(context, p521_schnorr_musig_group_add_raw_tweak(&ceremony.group, tweak, NULL), P521_SCHNORR_OK);
        CHECK_INTEGER(context, joint_start(&ceremony, NULL), P521_SCHNORR_OK);
        joint_check_share_refusal(context, &ceremony, 0, P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_GROUP);

        /* One member more. */
        joint_draw_inputs(context, &ceremony, 3u, TEST_SEED + 853u);
        joint_make_group(context, &ceremony);
        joint_draw_nonces(context, &ceremony);
        ceremony.member_count = 2u;
        joint_make_group(context, &ceremony);
        CHECK_INTEGER(context, joint_start(&ceremony, NULL), P521_SCHNORR_OK);
        joint_check_share_refusal(context, &ceremony, 0, P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_GROUP);
    }
    joint_open(context, &ceremony, 2u, TEST_SEED + 854u);
    ceremony.message[0] ^= 1u;
    CHECK_INTEGER(context, joint_start(&ceremony, NULL), P521_SCHNORR_OK);
    joint_check_share_refusal(context, &ceremony, 0, P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_MESSAGE);
}

static void test_breaking_a_stranger_signs_nothing(test_context *context) {
    static joint_ceremony ceremony;
    joint_open(context, &ceremony, 3u, TEST_SEED + 855u);
    memset(ceremony.fresh[2], 3, P521_SCHNORR_MUSIG_FRESH_BYTES);
    CHECK_INTEGER(context, joint_draw_nonce(&ceremony, 2u, JOINT_KNOWS_ITS_KEY, NULL, 0), P521_SCHNORR_OK);
    ceremony.member_count = 2u;
    joint_make_group(context, &ceremony);
    CHECK_INTEGER(context, joint_start(&ceremony, NULL), P521_SCHNORR_OK);
    joint_check_share_refusal(context, &ceremony, 2u, P521_SCHNORR_MUSIG_NOT_A_MEMBER);
}

static void test_breaking_a_failing_memory_gives_no_share(test_context *context) {
    static joint_ceremony ceremony;
    joint_open(context, &ceremony, 2u, TEST_SEED + 856u);
    ceremony.secret_keys[0].internal_secret_words[3] ^= 1u;
    p521_schnorr_error_detail detail;
    memset(joint_share(&ceremony, 0), 0xa5, P521_SCHNORR_MUSIG_SHARE_BYTES);
    CHECK_INTEGER(context, joint_sign(&ceremony, 0, &detail), P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_MUSIG_SHARE_INVALID);
    joint_check_nonce_wiped(context, &ceremony.secret_nonces[0]);
    CHECK_INTEGER(context, test_nonzero_length(joint_share(&ceremony, 0), P521_SCHNORR_MUSIG_SHARE_BYTES), 0);
}

/* Loses one bit in each of the bytes that a session or its group keeps, one at a time: the member who signs with them
 * gives no share. The nonce comes back each time, which only a test may do. */
static void joint_check_lost_bits(test_context *context, joint_ceremony *ceremony, void *kept, size_t length) {
    unsigned char *kept_bytes = (unsigned char *)kept;
    const p521_schnorr_musig_secret_nonce secret_nonce = ceremony->secret_nonces[0];
    for (size_t position = 0; position < length; position++) {
        p521_schnorr_error_detail detail;
        kept_bytes[position] ^= 1u;
        memset(joint_share(ceremony, 0), 0xa5, P521_SCHNORR_MUSIG_SHARE_BYTES);
        CHECK_INTEGER(context, joint_sign(ceremony, 0, &detail), P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
        CHECK_INTEGER(context, detail.cause, P521_SCHNORR_COMPUTATION_FAULT);
        CHECK_INTEGER(context, test_nonzero_length(joint_share(ceremony, 0), P521_SCHNORR_MUSIG_SHARE_BYTES), 0);
        kept_bytes[position] ^= 1u;
        ceremony->secret_nonces[0] = secret_nonce;
    }
}

/* A share is made of what the session keeps and checked with it: a bit lost there gives a wrong share that this check
 * alone would accept. */
static void test_breaking_a_bit_lost_in_a_session_gives_no_share(test_context *context) {
    static joint_ceremony ceremony;
    joint_open(context, &ceremony, 2u, TEST_SEED + 857u);
    /* A nonce drawn before the group is not compared with it. */
    memset(ceremony.fresh[0], 3, P521_SCHNORR_MUSIG_FRESH_BYTES);
    CHECK_INTEGER(context, joint_draw_nonce(&ceremony, 0, JOINT_KNOWS_ITS_KEY, NULL, 0), P521_SCHNORR_OK);
    CHECK_INTEGER(context, joint_start(&ceremony, NULL), P521_SCHNORR_OK);
    p521_schnorr_musig_session *session = &ceremony.session;
    joint_check_lost_bits(context, &ceremony, session->internal_nonce_sums, sizeof(session->internal_nonce_sums));
    joint_check_lost_bits(context, &ceremony, session->internal_binding_words, sizeof(session->internal_binding_words));
    joint_check_lost_bits(context, &ceremony, session->internal_challenge_words,
                          sizeof(session->internal_challenge_words));
    joint_check_lost_bits(context, &ceremony, session->internal_nonce_point, sizeof(session->internal_nonce_point));
    p521_schnorr_musig_group *group = &ceremony.group;
    joint_check_lost_bits(context, &ceremony, group->internal_list_hash, sizeof(group->internal_list_hash));
    joint_check_lost_bits(context, &ceremony, group->internal_public_key.internal_encoding, P521_POINT_BYTES);
    CHECK_INTEGER(context, joint_sign(&ceremony, 0, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, joint_sign(&ceremony, 1u, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, joint_combine(&ceremony, NULL), P521_SCHNORR_OK);
}

/* The bytes of the members and of the joint key are hashed: a group, a sum and a session read them first. */
static void test_breaking_a_bit_lost_in_the_bytes_of_a_key_gives_no_group_and_no_session(test_context *context) {
    static joint_ceremony ceremony;
    p521_schnorr_error_detail detail;
    joint_open(context, &ceremony, 3u, TEST_SEED + 858u);
    test_lose_a_bit(&ceremony.group.internal_public_key);
    CHECK_INTEGER(context, joint_start(&ceremony, NULL), P521_SCHNORR_COMPUTATION_FAULT);
    CHECK(context, ceremony.session.internal_group == NULL);
    unsigned char tweak[P521_SCHNORR_MUSIG_TWEAK_BYTES];
    test_small_number(tweak, 5u);
    CHECK_INTEGER(context, p521_schnorr_musig_group_add_raw_tweak(&ceremony.group, tweak, NULL),
                  P521_SCHNORR_COMPUTATION_FAULT);
    joint_check_group_zeroed(context, &ceremony.group);
    test_lose_a_bit(&ceremony.public_keys[1]);
    CHECK_INTEGER(context, p521_schnorr_musig_group_from_keys(&ceremony.group, ceremony.public_keys, 3u, &detail),
                  P521_SCHNORR_COMPUTATION_FAULT);
    CHECK_INTEGER(context, detail.index, 1u);
    joint_check_group_zeroed(context, &ceremony.group);
}

/* The second point of a public nonce changed in the list alone: the session does not have the nonce of the signer. */
static void test_breaking_a_nonce_whose_second_point_differs_is_not_in_the_session(test_context *context) {
    static joint_ceremony ceremony;
    joint_open(context, &ceremony, 2u, TEST_SEED + 859u);
    ceremony.public_nonces[P521_POINT_BYTES] ^= P521_POINT_PARITY_BIT;
    CHECK_INTEGER(context, joint_start(&ceremony, NULL), P521_SCHNORR_OK);
    joint_check_share_refusal(context, &ceremony, 0, P521_SCHNORR_MUSIG_NONCE_NOT_IN_THE_SESSION);
}

/* A share that both functions refuse, for the same reason and the same member. */
static void joint_check_bad_share(test_context *context, joint_ceremony *ceremony, size_t member,
                                  p521_schnorr_status expected) {
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context,
                  p521_schnorr_musig_verify_share(&ceremony->session, member, joint_share(ceremony, member), &detail),
                  expected);
    CHECK_INTEGER(context, detail.index, member);
    memset(ceremony->signature, 0xa5, sizeof(ceremony->signature));
    CHECK_INTEGER(context, joint_combine(ceremony, &detail), expected);
    CHECK_INTEGER(context, detail.index, member);
    CHECK_INTEGER(context, test_nonzero_length(ceremony->signature, sizeof(ceremony->signature)), 0);
}

static void test_breaking_a_bad_share_names_its_member(test_context *context) {
    static joint_ceremony ceremony;
    joint_open_and_sign(context, &ceremony, 3u, TEST_SEED + 860u);
    unsigned char kept_share[P521_SCHNORR_MUSIG_SHARE_BYTES];
    p521_copy_bytes(kept_share, joint_share(&ceremony, 1u), sizeof(kept_share));

    joint_share(&ceremony, 1u)[40] ^= 1u;
    joint_check_bad_share(context, &ceremony, 1u, P521_SCHNORR_MUSIG_SHARE_INVALID);
    p521_zero_bytes(joint_share(&ceremony, 1u), sizeof(kept_share));
    joint_check_bad_share(context, &ceremony, 1u, P521_SCHNORR_MUSIG_SHARE_INVALID);
    /* The share of another member. */
    p521_copy_bytes(joint_share(&ceremony, 1u), joint_share(&ceremony, 2u), sizeof(kept_share));
    joint_check_bad_share(context, &ceremony, 1u, P521_SCHNORR_MUSIG_SHARE_INVALID);
    p521_copy_bytes(joint_share(&ceremony, 1u), PUBLISHED_ORDER_BYTES, sizeof(kept_share));
    joint_check_bad_share(context, &ceremony, 1u, P521_SCHNORR_MUSIG_SHARE_NOT_BELOW_ORDER);

    p521_copy_bytes(joint_share(&ceremony, 1u), kept_share, sizeof(kept_share));
    CHECK_INTEGER(context, joint_combine(&ceremony, NULL), P521_SCHNORR_OK);
}

/* One more in a share and one less in another: the signature would be good, the shares are not. */
static void test_breaking_two_errors_that_cancel_are_seen(test_context *context) {
    static joint_ceremony ceremony;
    joint_open_and_sign(context, &ceremony, 2u, TEST_SEED + 861u);
    p521_scalar minus_one;
    p521_scalar_negate(&minus_one, &P521_SCALAR_ONE);
    p521_scalar share;
    CHECK(context, p521_scalar_from_bytes(&share, joint_share(&ceremony, 0)));
    p521_scalar_add(&share, &share, &P521_SCALAR_ONE);
    p521_scalar_to_bytes(joint_share(&ceremony, 0), &share);
    CHECK(context, p521_scalar_from_bytes(&share, joint_share(&ceremony, 1u)));
    p521_scalar_add(&share, &share, &minus_one);
    p521_scalar_to_bytes(joint_share(&ceremony, 1u), &share);
    joint_check_bad_share(context, &ceremony, 0, P521_SCHNORR_MUSIG_SHARE_INVALID);
}

static void test_breaking_the_places_and_the_counts_are_checked(test_context *context) {
    static joint_ceremony ceremony;
    joint_open_and_sign(context, &ceremony, 3u, TEST_SEED + 862u);
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context, p521_schnorr_musig_verify_share(&ceremony.session, 3u, joint_share(&ceremony, 0), &detail),
                  P521_SCHNORR_MUSIG_NO_SUCH_MEMBER);
    CHECK_INTEGER(context, detail.index, 3u);
    CHECK_INTEGER(context,
                  p521_schnorr_musig_combine(&ceremony.session, ceremony.shares, 2u, ceremony.signature, &detail),
                  P521_SCHNORR_MUSIG_WRONG_COUNT);
    CHECK_INTEGER(context, detail.index, 2u);
    /* The tweak of the group changed after the session started: the signature is wrong, and does not come out. */
    ceremony.group.internal_tweak_words[0] ^= 1u;
    memset(ceremony.signature, 0xa5, sizeof(ceremony.signature));
    CHECK_INTEGER(context, joint_combine(&ceremony, &detail), P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_EQUATION_FAILS);
    CHECK_INTEGER(context, test_nonzero_length(ceremony.signature, sizeof(ceremony.signature)), 0);

    /* The keys and the nonces are read again for each share: one that changed makes no share good. */
    p521_schnorr_public_key kept_key;
    p521_public_key_copy(&kept_key, &ceremony.public_keys[0]);
    p521_public_key_zero(&ceremony.public_keys[0]);
    unsigned char zero_share[P521_SCHNORR_MUSIG_SHARE_BYTES] = {0};
    CHECK_INTEGER(context, p521_schnorr_musig_verify_share(&ceremony.session, 0, zero_share, NULL),
                  P521_SCHNORR_MUSIG_SHARE_INVALID);
    p521_public_key_copy(&ceremony.public_keys[0], &kept_key);
    joint_public_nonce(&ceremony, 0)[0] |= 0x40u;
    CHECK_INTEGER(context, p521_schnorr_musig_verify_share(&ceremony.session, 0, zero_share, NULL),
                  P521_SCHNORR_MUSIG_SHARE_INVALID);

    p521_musig_session_zero(&ceremony.session);
    CHECK_INTEGER(context, p521_schnorr_musig_verify_share(&ceremony.session, 0, joint_share(&ceremony, 0), NULL),
                  P521_SCHNORR_MUSIG_NOT_READY);
    CHECK_INTEGER(context, joint_combine(&ceremony, NULL), P521_SCHNORR_MUSIG_NOT_READY);
}

/* ---- Neutral. */

static void test_neutral_a_member_signs_whatever_the_others_knew(test_context *context) {
    static joint_ceremony ceremony;
    static const joint_mode modes[3] = {JOINT_KNOWS_THE_MESSAGE, JOINT_KNOWS_THE_GROUP, JOINT_KNOWS_ITS_KEY};
    joint_draw_inputs(context, &ceremony, 3u, TEST_SEED + 870u);
    joint_make_group(context, &ceremony);
    for (size_t i = 0; i < 3u; i++) {
        CHECK_INTEGER(context, joint_draw_nonce(&ceremony, i, modes[i], ceremony.message, sizeof(ceremony.message)),
                      P521_SCHNORR_OK);
    }
    CHECK_INTEGER(context, joint_start(&ceremony, NULL), P521_SCHNORR_OK);
    for (size_t i = 3u; i-- > 0;) {
        CHECK_INTEGER(context, joint_sign(&ceremony, i, NULL), P521_SCHNORR_OK);
    }
    CHECK_INTEGER(context, joint_combine(&ceremony, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, joint_verify(&ceremony), P521_SCHNORR_OK);
}

static void test_neutral_the_inputs_stay_and_a_tweak_of_zero_changes_nothing(test_context *context) {
    static joint_ceremony ceremony;
    joint_open(context, &ceremony, 2u, TEST_SEED + 871u);
    unsigned char joint_key[P521_POINT_BYTES];
    p521_copy_bytes(joint_key, ceremony.group.internal_public_key.internal_encoding, sizeof(joint_key));
    unsigned char zero_tweak[P521_SCHNORR_MUSIG_TWEAK_BYTES] = {0};
    CHECK_INTEGER(context, p521_schnorr_musig_group_add_raw_tweak(&ceremony.group, zero_tweak, NULL), P521_SCHNORR_OK);
    CHECK_BYTES(context, ceremony.group.internal_public_key.internal_encoding, joint_key, sizeof(joint_key));

    uint64_t secret_words[P521_LIMB_COUNT];
    unsigned char public_nonces[2u * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
    p521_copy_words(secret_words, ceremony.secret_keys[0].internal_secret_words, P521_LIMB_COUNT);
    p521_copy_bytes(public_nonces, ceremony.public_nonces, sizeof(public_nonces));
    CHECK_INTEGER(context, joint_sign(&ceremony, 0, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, joint_sign(&ceremony, 1u, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, joint_combine(&ceremony, NULL), P521_SCHNORR_OK);
    CHECK_BYTES(context, (const unsigned char *)ceremony.secret_keys[0].internal_secret_words,
                (const unsigned char *)secret_words, sizeof(secret_words));
    CHECK_BYTES(context, ceremony.public_nonces, public_nonces, sizeof(public_nonces));
    CHECK_BYTES(context, ceremony.group.internal_public_key.internal_encoding, joint_key, sizeof(joint_key));
}

static void test_neutral_an_empty_message_is_a_message(test_context *context) {
    static joint_ceremony ceremony;
    joint_draw_inputs(context, &ceremony, 2u, TEST_SEED + 872u);
    joint_make_group(context, &ceremony);
    for (size_t i = 0; i < 2u; i++) {
        CHECK_INTEGER(context, joint_draw_nonce(&ceremony, i, JOINT_KNOWS_THE_MESSAGE, NULL, 0), P521_SCHNORR_OK);
    }
    CHECK_INTEGER(
        context,
        p521_schnorr_musig_session_start(&ceremony.session, &ceremony.group, ceremony.public_nonces, 2u, NULL, 0, NULL),
        P521_SCHNORR_OK);
    CHECK_INTEGER(context, joint_sign(&ceremony, 0, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, joint_sign(&ceremony, 1u, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, joint_combine(&ceremony, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_verify(p521_schnorr_musig_group_public_key(&ceremony.group), NULL, 0, ceremony.signature,
                                      sizeof(ceremony.signature), NULL),
                  P521_SCHNORR_OK);
}

/* ---- Inverse. */

static void test_inverse_sorting_undoes_any_order(test_context *context) {
    static joint_ceremony ceremony;
    joint_draw_inputs(context, &ceremony, 5u, TEST_SEED + 880u);
    joint_make_group(context, &ceremony);
    unsigned char first_key[P521_POINT_BYTES];
    p521_copy_bytes(first_key, ceremony.group.internal_public_key.internal_encoding, sizeof(first_key));

    p521_schnorr_musig_sort_keys(ceremony.public_keys, 5u);
    for (size_t i = 1; i < 5u; i++) {
        CHECK(context, memcmp(ceremony.public_keys[i - 1u].internal_encoding, ceremony.public_keys[i].internal_encoding,
                              P521_POINT_BYTES) < 0);
    }
    joint_make_group(context, &ceremony);
    unsigned char sorted_key[P521_POINT_BYTES];
    p521_copy_bytes(sorted_key, ceremony.group.internal_public_key.internal_encoding, sizeof(sorted_key));
    /* The keys were drawn out of order, and the order changes the joint key. */
    CHECK(context, memcmp(first_key, sorted_key, sizeof(first_key)) != 0);

    for (size_t shift = 1; shift < 5u; shift++) {
        for (size_t i = 0; i < 5u; i++) {
            p521_public_key_copy(&ceremony.public_keys[i], &ceremony.secret_keys[(i + shift) % 5u].internal_public_key);
        }
        p521_schnorr_musig_sort_keys(ceremony.public_keys, 5u);
        joint_make_group(context, &ceremony);
        CHECK_BYTES(context, ceremony.group.internal_public_key.internal_encoding, sorted_key, sizeof(sorted_key));
    }
    p521_schnorr_musig_sort_keys(ceremony.public_keys, 0);
    p521_schnorr_musig_sort_keys(ceremony.public_keys, 1u);
}

static void test_inverse_a_tweak_and_its_opposite_give_the_group_back(test_context *context) {
    static joint_ceremony ceremony;
    joint_draw_inputs(context, &ceremony, 2u, TEST_SEED + 881u);
    joint_make_group(context, &ceremony);
    unsigned char joint_key[P521_POINT_BYTES];
    p521_copy_bytes(joint_key, ceremony.group.internal_public_key.internal_encoding, sizeof(joint_key));
    test_generator generator = {TEST_SEED + 882u};
    p521_scalar tweak;
    unsigned char tweak_bytes[P521_SCALAR_BYTES];
    test_random_scalar(&generator, &tweak, tweak_bytes);
    CHECK_INTEGER(context, p521_schnorr_musig_group_add_raw_tweak(&ceremony.group, tweak_bytes, NULL), P521_SCHNORR_OK);
    CHECK(context, memcmp(ceremony.group.internal_public_key.internal_encoding, joint_key, sizeof(joint_key)) != 0);
    p521_scalar_negate(&tweak, &tweak);
    p521_scalar_to_bytes(tweak_bytes, &tweak);
    CHECK_INTEGER(context, p521_schnorr_musig_group_add_raw_tweak(&ceremony.group, tweak_bytes, NULL), P521_SCHNORR_OK);
    CHECK_BYTES(context, ceremony.group.internal_public_key.internal_encoding, joint_key, sizeof(joint_key));
    CHECK_INTEGER(context,
                  test_nonzero_length(ceremony.group.internal_tweak_words, sizeof(ceremony.group.internal_tweak_words)),
                  0);
}

/* The number of the signature, less the share of a member and e T, is the share of the other. */
static void test_inverse_a_signature_of_two_gives_a_share_back(test_context *context) {
    static joint_ceremony ceremony;
    joint_open_and_sign(context, &ceremony, 2u, TEST_SEED + 883u);
    CHECK_INTEGER(context, joint_combine(&ceremony, NULL), P521_SCHNORR_OK);
    p521_signature_parts parts;
    p521_split_signature(&parts, ceremony.signature);
    p521_scalar response;
    p521_scalar first_share;
    CHECK(context, p521_scalar_from_bytes(&response, parts.response));
    CHECK(context, p521_scalar_from_bytes(&first_share, joint_share(&ceremony, 0)));
    p521_scalar_negate(&first_share, &first_share);
    p521_scalar_add(&response, &response, &first_share);
    unsigned char second_share[P521_SCALAR_BYTES];
    p521_scalar_to_bytes(second_share, &response);
    CHECK_BYTES(context, second_share, joint_share(&ceremony, 1u), sizeof(second_share));
}

/* ---- Derived. */

static void test_derived_the_joint_key_is_the_one_of_the_joint_secret(test_context *context) {
    static joint_ceremony ceremony;
    joint_draw_inputs(context, &ceremony, 6u, TEST_SEED + 890u);
    joint_make_group(context, &ceremony);
    unsigned char tweak_bytes[P521_SCHNORR_MUSIG_TWEAK_BYTES];
    test_small_number(tweak_bytes, 1234u);
    CHECK_INTEGER(context, p521_schnorr_musig_group_add_raw_tweak(&ceremony.group, tweak_bytes, NULL), P521_SCHNORR_OK);
    p521_scalar joint_secret;
    p521_scalar tweak;
    joint_secret_of_group(&ceremony, &joint_secret);
    CHECK(context, p521_scalar_from_bytes(&tweak, tweak_bytes));
    p521_scalar_add(&joint_secret, &joint_secret, &tweak);
    p521_schnorr_secret_key joint_key;
    CHECK_INTEGER(context, p521_make_secret_key(&joint_key, &joint_secret, P521_SCHNORR_SECRET_KEY_ZERO),
                  P521_SCHNORR_OK);
    CHECK_BYTES(context, joint_key.internal_public_key.internal_encoding,
                p521_schnorr_musig_group_public_key(&ceremony.group)->internal_encoding, P521_POINT_BYTES);
}

/* A nonce depends on everything it is drawn from, and the three kinds never meet. */
static void test_derived_every_input_changes_the_nonce(test_context *context) {
    static joint_ceremony ceremony;
    static unsigned char nonces[8][P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
    joint_draw_inputs(context, &ceremony, 3u, TEST_SEED + 891u);
    joint_make_group(context, &ceremony);
    size_t count = 0;
    for (size_t i = 0; i < 8u; i++) {
        size_t member = i == 1u ? 1u : 0;
        joint_mode mode = i == 2u ? JOINT_KNOWS_THE_GROUP : JOINT_KNOWS_THE_MESSAGE;
        mode = i == 3u ? JOINT_KNOWS_ITS_KEY : mode;
        memset(ceremony.fresh[member], i == 4u ? 2 : 1, P521_SCHNORR_MUSIG_FRESH_BYTES);
        if (i == 6u) {
            ceremony.member_count = 2u;
            joint_make_group(context, &ceremony);
        }
        if (i == 7u) {
            unsigned char tweak[P521_SCHNORR_MUSIG_TWEAK_BYTES];
            test_small_number(tweak, 1u);
            CHECK_INTEGER(context, p521_schnorr_musig_group_add_raw_tweak(&ceremony.group, tweak, NULL),
                          P521_SCHNORR_OK);
        }
        CHECK_INTEGER(context, joint_draw_nonce(&ceremony, member, mode, ceremony.message, i == 5u ? 1u : 2u),
                      P521_SCHNORR_OK);
        p521_copy_bytes(nonces[count], joint_public_nonce(&ceremony, member), P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES);
        count++;
    }
    for (size_t i = 0; i < count; i++) {
        /* Two halves drawn apart. */
        CHECK(context, memcmp(nonces[i], &nonces[i][P521_POINT_BYTES], P521_POINT_BYTES) != 0);
        for (size_t earlier = 0; earlier < i; earlier++) {
            CHECK(context, memcmp(nonces[i], nonces[earlier], P521_POINT_BYTES) != 0);
            CHECK(context,
                  memcmp(&nonces[i][P521_POINT_BYTES], &nonces[earlier][P521_POINT_BYTES], P521_POINT_BYTES) != 0);
        }
    }
}

/* The sum of the module against one multiplication, with terms that meet and cancel. */
static void test_derived_a_public_sum_is_the_multiple_of_its_total(test_context *context) {
    test_generator generator = {TEST_SEED + 892u};
    for (size_t term_count = 0; term_count <= 9u; term_count++) {
        p521_public_sum sum;
        p521_public_sum_start(&sum);
        p521_scalar total;
        p521_scalar_copy(&total, &P521_SCALAR_ZERO);
        for (size_t i = 0; i < term_count; i++) {
            p521_scalar scalar;
            p521_scalar logarithm;
            p521_affine_point point;
            unsigned char unused_bytes[P521_SCALAR_BYTES];
            test_random_scalar(&generator, &scalar, unused_bytes);
            test_random_scalar(&generator, &logarithm, unused_bytes);
            if (i % 3u == 1u) {
                /* The point of the generator, by small numbers: the terms meet on the way. */
                p521_scalar_copy(&logarithm, &P521_SCALAR_ONE);
                p521_scalar_copy(&scalar, i == 1u ? &P521_SCALAR_ONE : &P521_SCALAR_ZERO);
            }
            CHECK(context, p521_multiply_generator_secret(&point, &logarithm));
            p521_public_sum_add_product(&sum, &scalar, &point);
            p521_scalar_mul(&scalar, &scalar, &logarithm);
            p521_scalar_add(&total, &total, &scalar);
        }
        p521_jacobian_point result;
        p521_public_sum_finish(&result, &sum);
        if (p521_scalar_is_zero(&total)) {
            CHECK(context, p521_jacobian_is_infinity(&result));
            continue;
        }
        p521_affine_point expected;
        CHECK(context, p521_multiply_generator_secret(&expected, &total));
        CHECK(context, p521_jacobian_equals_affine(&result, &expected));
    }
    /* P - P, in one run, then in two. */
    p521_affine_point generator_point;
    p521_affine_point opposite;
    p521_affine_generator(&generator_point);
    p521_affine_negate(&opposite, &generator_point);
    p521_public_sum sum;
    p521_jacobian_point result;
    p521_public_sum_start(&sum);
    p521_public_sum_add_product(&sum, &P521_SCALAR_ONE, &generator_point);
    p521_public_sum_add_product(&sum, &P521_SCALAR_ONE, &opposite);
    p521_public_sum_finish(&result, &sum);
    CHECK(context, p521_jacobian_is_infinity(&result));
    p521_public_sum_start(&sum);
    p521_public_sum_add_point(&sum, &generator_point);
    p521_public_sum_add_product(&sum, &P521_SCALAR_ONE, &opposite);
    p521_public_sum_finish(&result, &sum);
    CHECK(context, p521_jacobian_is_infinity(&result));
}

#ifdef TEST_CAN_SEARCH_THE_STACK

static void joint_call_draw(void *argument) {
    joint_ceremony *ceremony = (joint_ceremony *)argument;
    (void)joint_draw_nonce(ceremony, 0, JOINT_KNOWS_THE_MESSAGE, ceremony->message, sizeof(ceremony->message));
}

static void joint_call_draw_before_the_message(void *argument) {
    (void)joint_draw_nonce((joint_ceremony *)argument, 0, JOINT_KNOWS_THE_GROUP, NULL, 0);
}

static void joint_call_draw_before_the_group(void *argument) {
    (void)joint_draw_nonce((joint_ceremony *)argument, 0, JOINT_KNOWS_ITS_KEY, NULL, 0);
}

static void joint_call_sign(void *argument) {
    (void)joint_sign((joint_ceremony *)argument, 0, NULL);
}

static void joint_check_no_trace(test_context *context, joint_ceremony *ceremony, void (*function)(void *argument),
                                 const test_needles *needles) {
    CHECK(context, needles->count > 0 && needles->count < TEST_MAX_NEEDLES);
    CHECK(context, test_run_on_the_stack(function, ceremony));
    CHECK(context, test_stack_is_written_over());
    CHECK_INTEGER(context, test_search_what_is_left(needles, 1), 0);
}

static void joint_add_nonce(test_needles *needles, const p521_schnorr_musig_secret_nonce *secret_nonce) {
    p521_scalar nonce;
    p521_copy_words(nonce.limbs, secret_nonce->internal_first_words, P521_LIMB_COUNT);
    test_add_scalar(needles, &nonce, "the first nonce");
    p521_copy_words(nonce.limbs, secret_nonce->internal_second_words, P521_LIMB_COUNT);
    test_add_scalar(needles, &nonce, "the second nonce");
}

/* Draws twice with the same random bytes: once to know what to look for, once on the stack that is searched. */
static void joint_check_draw(test_context *context, joint_ceremony *ceremony, void (*draw)(void *argument),
                             const unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES], test_needles *needles) {
    p521_copy_bytes(ceremony->fresh[0], fresh, P521_SCHNORR_MUSIG_FRESH_BYTES);
    draw(ceremony);
    p521_scalar secret;
    p521_copy_words(secret.limbs, ceremony->secret_keys[0].internal_secret_words, P521_LIMB_COUNT);
    needles->count = 0;
    test_add_scalar(needles, &secret, "the secret");
    test_add_bytes(needles, fresh, P521_SCHNORR_MUSIG_FRESH_BYTES, "the random bytes");
    joint_add_nonce(needles, &ceremony->secret_nonces[0]);
    unsigned char public_nonce[P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
    p521_copy_bytes(public_nonce, ceremony->public_nonces, sizeof(public_nonce));
    p521_copy_bytes(ceremony->fresh[0], fresh, P521_SCHNORR_MUSIG_FRESH_BYTES);
    joint_check_no_trace(context, ceremony, draw, needles);
    CHECK_BYTES(context, ceremony->public_nonces, public_nonce, sizeof(public_nonce));
}

static void test_derived_drawing_and_signing_leave_no_secret_on_their_stack(test_context *context) {
    static joint_ceremony ceremony;
    static test_needles needles;
    joint_open(context, &ceremony, 2u, TEST_SEED + 893u);
    p521_scalar secret;
    p521_copy_words(secret.limbs, ceremony.secret_keys[0].internal_secret_words, P521_LIMB_COUNT);
    memset(ceremony.fresh[0], 0, P521_SCHNORR_MUSIG_FRESH_BYTES);
    test_generator generator = {TEST_SEED + 894u};
    unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES];
    test_fill(&generator, fresh, sizeof(fresh));

    joint_check_draw(context, &ceremony, joint_call_draw_before_the_group, fresh, &needles);
    joint_check_draw(context, &ceremony, joint_call_draw_before_the_message, fresh, &needles);
    joint_check_draw(context, &ceremony, joint_call_draw, fresh, &needles);

    CHECK_INTEGER(context, joint_start(&ceremony, NULL), P521_SCHNORR_OK);
    p521_scalar binding;
    p521_scalar key_factor;
    p521_scalar second_nonce;
    p521_copy_words(binding.limbs, ceremony.session.internal_binding_words, P521_LIMB_COUNT);
    p521_copy_words(second_nonce.limbs, ceremony.secret_nonces[0].internal_second_words, P521_LIMB_COUNT);
    p521_scalar_mul(&second_nonce, &second_nonce, &binding);
    test_add_scalar(&needles, &second_nonce, "the second nonce by its factor");
    p521_musig_key_factor(&key_factor, &ceremony.session, 0);
    p521_scalar_mul(&key_factor, &key_factor, &secret);
    test_add_scalar(&needles, &key_factor, "the secret by its factor");
    joint_check_no_trace(context, &ceremony, joint_call_sign, &needles);
    CHECK_INTEGER(context, p521_schnorr_musig_verify_share(&ceremony.session, 0, joint_share(&ceremony, 0), NULL),
                  P521_SCHNORR_OK);
}

static void clear_a_nonce(void) {
    p521_schnorr_musig_secret_nonce unused;
    p521_schnorr_musig_secret_nonce_clear(&unused);
}

static void test_derived_clearing_a_nonce_zeroes_the_registers(test_context *context) {
    CHECK_INTEGER(context, test_words_left_in_the_registers(context, clear_a_nonce), 0);
}

#endif

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_every_session_of_the_reference_is_reproduced),
        TEST_CASE(test_passing_every_size_of_group_makes_an_ordinary_signature),
        TEST_CASE(test_breaking_each_refusal_of_a_group_has_its_status),
        TEST_CASE(test_breaking_each_refusal_of_a_tweak_zeroes_the_group),
        TEST_CASE(test_breaking_random_bytes_make_one_nonce),
        TEST_CASE(test_breaking_each_refusal_of_a_nonce_has_its_status),
        TEST_CASE(test_breaking_each_refusal_of_a_session_names_the_member),
        TEST_CASE(test_breaking_nonces_that_cancel_are_refused),
        TEST_CASE(test_breaking_a_nonce_signs_once),
        TEST_CASE(test_breaking_a_refused_share_costs_its_nonce),
        TEST_CASE(test_breaking_a_nonce_keeps_to_its_group_and_message),
        TEST_CASE(test_breaking_a_stranger_signs_nothing),
        TEST_CASE(test_breaking_a_failing_memory_gives_no_share),
        TEST_CASE(test_breaking_a_bit_lost_in_a_session_gives_no_share),
        TEST_CASE(test_breaking_a_bit_lost_in_the_bytes_of_a_key_gives_no_group_and_no_session),
        TEST_CASE(test_breaking_a_nonce_whose_second_point_differs_is_not_in_the_session),
        TEST_CASE(test_breaking_a_bad_share_names_its_member),
        TEST_CASE(test_breaking_two_errors_that_cancel_are_seen),
        TEST_CASE(test_breaking_the_places_and_the_counts_are_checked),
        TEST_CASE(test_neutral_a_member_signs_whatever_the_others_knew),
        TEST_CASE(test_neutral_the_inputs_stay_and_a_tweak_of_zero_changes_nothing),
        TEST_CASE(test_neutral_an_empty_message_is_a_message),
        TEST_CASE(test_inverse_sorting_undoes_any_order),
        TEST_CASE(test_inverse_a_tweak_and_its_opposite_give_the_group_back),
        TEST_CASE(test_inverse_a_signature_of_two_gives_a_share_back),
        TEST_CASE(test_derived_the_joint_key_is_the_one_of_the_joint_secret),
        TEST_CASE(test_derived_every_input_changes_the_nonce),
        TEST_CASE(test_derived_a_public_sum_is_the_multiple_of_its_total),
#ifdef TEST_CAN_SEARCH_THE_STACK
        TEST_CASE(test_derived_drawing_and_signing_leave_no_secret_on_their_stack),
        TEST_CASE(test_derived_clearing_a_nonce_zeroes_the_registers),
#endif
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("test_musig2", cases, TEST_CASE_COUNT(cases), filter);
}
