/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The tests of a share that is written, kept and read again days later, a part of test_frost.c.
 */
#ifndef TEST_FROST_KEPT_SHARE_H
#define TEST_FROST_KEPT_SHARE_H

#define KEPT_THRESHOLD 3u

static p521_schnorr_status kept_write(unsigned char bytes[P521_SCHNORR_FROST_SECRET_SHARE_BYTES],
                                      const p521_schnorr_frost_key_share *key_share) {
    return p521_schnorr_frost_key_share_secret(bytes, key_share, NULL);
}

static void kept_check_same_share(test_context *context, const p521_schnorr_frost_key_share *actual,
                                  const p521_schnorr_frost_key_share *expected) {
    const p521_schnorr_secret_key *actual_key = &actual->internal_secret_share;
    const p521_schnorr_secret_key *expected_key = &expected->internal_secret_share;
    CHECK(context, memcmp(actual_key->internal_secret_words, expected_key->internal_secret_words,
                          sizeof(actual_key->internal_secret_words)) == 0);
    CHECK_BYTES(context, actual_key->internal_public_key.internal_encoding,
                expected_key->internal_public_key.internal_encoding, P521_POINT_BYTES);
    CHECK_BYTES(context, actual->internal_group_hash, expected->internal_group_hash,
                P521_SCHNORR_FROST_GROUP_HASH_BYTES);
    CHECK_INTEGER(context, actual->internal_identifier, expected->internal_identifier);
}

/* The members 1, 3 and 5 create a key with two others, keep the bytes of their shares and nothing else that is
 * secret, and sign with what they read. */
static void test_passing_a_share_created_together_signs_after_it_was_kept(test_context *context) {
    static key_creation created;
    static shared_key shared;
    creation_run(context, &created, KEPT_THRESHOLD, 5u, TEST_SEED + 1300u);
    test_generator generator = {TEST_SEED + 1301u};
    test_fill(&generator, shared.message, sizeof(shared.message));
    shared.signer_count = KEPT_THRESHOLD;
    CHECK_INTEGER(
        context,
        p521_schnorr_frost_group_from_commitment(&shared.group, created.group_commitment, KEPT_THRESHOLD, NULL),
        P521_SCHNORR_OK);
    for (size_t i = 0; i < KEPT_THRESHOLD; i++) {
        size_t member = 2u * i;
        uint16_t identifier = (uint16_t)(member + 1u);
        unsigned char kept_bytes[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
        CHECK_INTEGER(context, kept_write(kept_bytes, &created.key_shares[member]), P521_SCHNORR_OK);
        p521_schnorr_frost_key_share_clear(&created.key_shares[member]);
        CHECK_INTEGER(
            context,
            p521_schnorr_frost_key_share_accept(&shared.key_shares[i], &shared.group, identifier, kept_bytes, NULL),
            P521_SCHNORR_OK);
        shared.signers[i].identifier = identifier;
        test_fill(&generator, shared.fresh[i], P521_SCHNORR_FROST_FRESH_BYTES);
        CHECK_INTEGER(context, shared_draw_nonce(&shared, i), P521_SCHNORR_OK);
    }
    CHECK_INTEGER(context, shared_start(&shared, NULL), P521_SCHNORR_OK);
    for (size_t i = 0; i < KEPT_THRESHOLD; i++) {
        CHECK_INTEGER(context, shared_sign(&shared, i, NULL), P521_SCHNORR_OK);
    }
    CHECK_INTEGER(context, shared_combine(&shared, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, shared_verify(&shared), P521_SCHNORR_OK);
}

static void test_breaking_a_kept_share_is_refused_for_another_group_or_member(test_context *context) {
    static shared_key shared;
    static shared_key other;
    shared_draw(context, &shared, 2u, 2u, TEST_SEED + 1310u);
    shared_draw(context, &other, 2u, 2u, TEST_SEED + 1311u);
    unsigned char kept_bytes[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    CHECK_INTEGER(context, kept_write(kept_bytes, &shared.key_shares[0]), P521_SCHNORR_OK);
    uint16_t own_identifier = shared.signers[0].identifier;
    uint16_t other_identifier = shared.signers[1].identifier;
    p521_schnorr_frost_key_share read_share;
    CHECK_INTEGER(context,
                  p521_schnorr_frost_key_share_accept(&read_share, &other.group, own_identifier, kept_bytes, NULL),
                  P521_SCHNORR_FROST_SECRET_SHARE_DOES_NOT_MATCH);
    CHECK_INTEGER(context,
                  p521_schnorr_frost_key_share_accept(&read_share, &shared.group, other_identifier, kept_bytes, NULL),
                  P521_SCHNORR_FROST_SECRET_SHARE_DOES_NOT_MATCH);
    CHECK_INTEGER(context, test_nonzero_length(&read_share, sizeof(read_share)), 0);
}

/* Zeroes kept in the place of a share would be found out days later, when the share itself is gone. */
static void test_breaking_a_share_that_is_not_there_is_not_written(test_context *context) {
    static shared_key shared;
    shared_draw(context, &shared, 2u, 2u, TEST_SEED + 1312u);
    p521_schnorr_frost_key_share_clear(&shared.key_shares[0]);
    unsigned char kept_bytes[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    memset(kept_bytes, 0xa5, sizeof(kept_bytes));
    p521_schnorr_error_detail detail;
    memset(&detail, 0xa5, sizeof(detail));
    CHECK_INTEGER(context, p521_schnorr_frost_key_share_secret(kept_bytes, &shared.key_shares[0], &detail),
                  P521_SCHNORR_FROST_NOT_READY);
    CHECK_INTEGER(context, test_nonzero_length(kept_bytes, sizeof(kept_bytes)), 0);
    CHECK_INTEGER(context, detail.index, 0);
    CHECK_INTEGER(context, detail.cause, P521_SCHNORR_OK);
}

/* Nor would the bytes of a share that lost a bit: the group refuses them, days later. */
static void test_breaking_any_bit_lost_in_a_share_is_not_written(test_context *context) {
    static shared_key shared;
    shared_draw(context, &shared, 2u, 2u, TEST_SEED + 1313u);
    for (size_t bit = 0; bit < TEST_SECRET_BITS; bit++) {
        p521_schnorr_frost_key_share damaged = shared.key_shares[0];
        test_lose_a_bit_of_the_secret(&damaged.internal_secret_share, bit);
        unsigned char kept_bytes[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
        memset(kept_bytes, 0xa5, sizeof(kept_bytes));
        CHECK_INTEGER(context, kept_write(kept_bytes, &damaged), P521_SCHNORR_COMPUTATION_FAULT);
        CHECK_INTEGER(context, test_nonzero_length(kept_bytes, sizeof(kept_bytes)), 0);
    }
}

static void test_neutral_writing_a_share_changes_nothing_of_it(test_context *context) {
    static shared_key shared;
    static p521_schnorr_frost_key_share share_before;
    shared_draw(context, &shared, 2u, 2u, TEST_SEED + 1320u);
    memcpy(&share_before, &shared.key_shares[1], sizeof(share_before));
    unsigned char first_bytes[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    unsigned char second_bytes[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    CHECK_INTEGER(context, kept_write(first_bytes, &shared.key_shares[1]), P521_SCHNORR_OK);
    kept_check_same_share(context, &shared.key_shares[1], &share_before);
    CHECK_INTEGER(context, kept_write(second_bytes, &shared.key_shares[1]), P521_SCHNORR_OK);
    CHECK_BYTES(context, second_bytes, first_bytes, sizeof(first_bytes));
}

static void test_inverse_a_share_written_then_read_is_the_same(test_context *context) {
    static key_creation created;
    creation_run(context, &created, 2u, 4u, TEST_SEED + 1330u);
    p521_schnorr_frost_group group;
    CHECK_INTEGER(context, p521_schnorr_frost_group_from_commitment(&group, created.group_commitment, 2u, NULL),
                  P521_SCHNORR_OK);
    for (size_t member = 0; member < 4u; member++) {
        const p521_schnorr_frost_key_share *key_share = &created.key_shares[member];
        unsigned char kept_bytes[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
        CHECK_INTEGER(context, kept_write(kept_bytes, key_share), P521_SCHNORR_OK);
        p521_schnorr_frost_key_share read_share;
        CHECK_INTEGER(context,
                      p521_schnorr_frost_key_share_accept(
                          &read_share, &group, p521_schnorr_frost_key_share_identifier(key_share), kept_bytes, NULL),
                      P521_SCHNORR_OK);
        kept_check_same_share(context, &read_share, key_share);
    }
}

/* The shares of threshold_signatures.txt come from the version in Python: other programs read the same file. */
static void kept_check_vector(test_context *context, const test_vector *vector) {
    static shared_key shared;
    const test_value *values = vector->values;
    shared_read_vector(context, &shared, values);
    for (size_t i = 0; i < shared.signer_count; i++) {
        shared_deal(context, &shared, i);
        unsigned char kept_bytes[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
        CHECK_INTEGER(context, kept_write(kept_bytes, &shared.key_shares[i]), P521_SCHNORR_OK);
        CHECK_BYTES(context, kept_bytes, &values[THRESHOLD_SECRET_SHARES].bytes[i * P521_SCALAR_BYTES],
                    sizeof(kept_bytes));
    }
}

static void test_derived_the_bytes_are_those_that_the_dealer_gave(test_context *context) {
    test_for_each_vector(context, THRESHOLD_SIGNATURES_FILE, THRESHOLD_SIGNATURE_COUNT, THRESHOLD_VALUE_COUNT,
                         kept_check_vector);
}

#ifdef TEST_CAN_SEARCH_THE_STACK

static void kept_call_write(void *argument) {
    shared_call *call = (shared_call *)argument;
    (void)kept_write(call->secret_share, &call->shared.key_shares[0]);
}

static void test_derived_writing_a_share_leaves_none_of_it_on_its_stack(test_context *context) {
    static shared_call call;
    static test_needles needles;
    shared_draw(context, &call.shared, 2u, 2u, TEST_SEED + 1340u);
    needles.count = 0;
    shared_add_words(&needles, call.shared.key_shares[0].internal_secret_share.internal_secret_words,
                     "the secret share");
    shared_check_no_trace(context, &call, kept_call_write, &needles);
    CHECK(context, test_nonzero_length(call.secret_share, sizeof(call.secret_share)) != 0);
}

#endif

#endif
