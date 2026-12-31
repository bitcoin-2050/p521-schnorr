/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The tests of the key that the members create together, a part of test_frost.c.
 */
#ifndef TEST_FROST_CREATION_H
#define TEST_FROST_CREATION_H

#define KEY_CREATIONS_FILE P521_SCHNORR_TEST_DATA_DIRECTORY "/key_creations.txt"
#define KEY_CREATION_COUNT 6u
#define CREATION_MAX_THRESHOLD 3u
#define CREATION_MAX_MEMBERS 5u

/* The values of a line of key_creations.txt, after its name. */
enum {
    CREATION_CONTEXT,
    CREATION_THRESHOLD,
    CREATION_MEMBER_KEYS,
    CREATION_AUXILIARIES,
    CREATION_PROOFS,
    CREATION_GROUP_COMMITMENT,
    CREATION_TRANSCRIPT,
    CREATION_SECRET_SHARES,
    CREATION_VALUE_COUNT
};

/* A key in creation, as all its members see it, and what each of them holds. */
typedef struct key_creation {
    p521_schnorr_frost_creation_terms terms;
    p521_schnorr_secret_key keys[CREATION_MAX_MEMBERS][CREATION_MAX_THRESHOLD];
    p521_schnorr_public_key commitments[CREATION_MAX_MEMBERS][CREATION_MAX_THRESHOLD];
    unsigned char auxiliaries[CREATION_MAX_MEMBERS][P521_SCHNORR_AUXILIARY_BYTES];
    p521_schnorr_frost_contribution contributions[CREATION_MAX_MEMBERS];
    p521_schnorr_public_key group_commitment[CREATION_MAX_THRESHOLD];
    p521_schnorr_frost_creation creation;
    /* What the members dealt to the one who finishes, and the transcripts of all. */
    unsigned char dealt_shares[CREATION_MAX_MEMBERS * P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    unsigned char transcripts[CREATION_MAX_MEMBERS * P521_SCHNORR_FROST_TRANSCRIPT_BYTES];
    p521_schnorr_frost_key_share key_shares[CREATION_MAX_MEMBERS];
} key_creation;

/* ---- The steps. */

/* Publishes the contribution of the member at a place. */
static p521_schnorr_status creation_contribute(key_creation *created, size_t member) {
    p521_schnorr_frost_contribution *contribution = &created->contributions[member];
    for (size_t i = 0; i < created->terms.threshold; i++) {
        p521_public_key_copy(&created->commitments[member][i], &created->keys[member][i].internal_public_key);
    }
    contribution->commitment = created->commitments[member];
    return p521_schnorr_frost_prove_possession(contribution->possession_proof, &created->terms, (uint16_t)(member + 1u),
                                               created->keys[member], created->auxiliaries[member], NULL);
}

static p521_schnorr_status creation_start(key_creation *created, p521_schnorr_error_detail *detail) {
    return p521_schnorr_frost_creation_start(&created->creation, &created->terms, created->contributions,
                                             created->group_commitment, detail);
}

/* Gathers what the member at a place receives: a share from each, and the transcript of each. */
static void creation_deliver(test_context *context, key_creation *created, size_t receiver) {
    for (size_t member = 0; member < created->terms.member_count; member++) {
        CHECK_INTEGER(context,
                      p521_schnorr_frost_deal_share(
                          &created->dealt_shares[member * P521_SCHNORR_FROST_SECRET_SHARE_BYTES], created->keys[member],
                          created->terms.threshold, (uint16_t)(receiver + 1u), NULL),
                      P521_SCHNORR_OK);
        p521_schnorr_frost_creation_transcript(&created->creation,
                                               &created->transcripts[member * P521_SCHNORR_FROST_TRANSCRIPT_BYTES]);
    }
}

static p521_schnorr_status creation_finish(key_creation *created, size_t receiver, p521_schnorr_error_detail *detail) {
    return p521_schnorr_frost_creation_finish(&created->key_shares[receiver], &created->creation,
                                              (uint16_t)(receiver + 1u), created->dealt_shares, created->transcripts,
                                              detail);
}

static void creation_draw_terms(key_creation *created, size_t threshold, size_t member_count, uint64_t seed) {
    test_generator generator = {seed};
    test_fill(&generator, created->terms.context, sizeof(created->terms.context));
    created->terms.threshold = threshold;
    created->terms.member_count = member_count;
}

/* A creation up to its contributions, checked by all. */
static void creation_open(test_context *context, key_creation *created, size_t threshold, size_t member_count,
                          uint64_t seed) {
    test_generator generator = {seed + 1u};
    creation_draw_terms(created, threshold, member_count, seed);
    for (size_t member = 0; member < member_count; member++) {
        for (size_t i = 0; i < threshold; i++) {
            test_random_key(context, &generator, &created->keys[member][i]);
        }
        test_fill(&generator, created->auxiliaries[member], P521_SCHNORR_AUXILIARY_BYTES);
        CHECK_INTEGER(context, creation_contribute(created, member), P521_SCHNORR_OK);
    }
    CHECK_INTEGER(context, creation_start(created, NULL), P521_SCHNORR_OK);
}

/* The same up to the shares of all the members. */
static void creation_run(test_context *context, key_creation *created, size_t threshold, size_t member_count,
                         uint64_t seed) {
    creation_open(context, created, threshold, member_count, seed);
    for (size_t member = 0; member < member_count; member++) {
        creation_deliver(context, created, member);
        CHECK_INTEGER(context, creation_finish(created, member, NULL), P521_SCHNORR_OK);
    }
}

/* ---- Passing. */

static void creation_check_vector(test_context *context, const test_vector *vector) {
    static key_creation created;
    const test_value *values = vector->values;
    size_t threshold = values[CREATION_THRESHOLD].bytes[0];
    size_t member_count = values[CREATION_AUXILIARIES].length / P521_SCHNORR_AUXILIARY_BYTES;
    CHECK(context, threshold <= CREATION_MAX_THRESHOLD && member_count <= CREATION_MAX_MEMBERS);
    p521_copy_bytes(created.terms.context, values[CREATION_CONTEXT].bytes, P521_SCHNORR_FROST_CONTEXT_BYTES);
    created.terms.threshold = threshold;
    created.terms.member_count = member_count;
    for (size_t member = 0; member < member_count; member++) {
        for (size_t i = 0; i < threshold; i++) {
            const unsigned char *key =
                &values[CREATION_MEMBER_KEYS].bytes[(member * threshold + i) * P521_SCALAR_BYTES];
            CHECK_INTEGER(context,
                          p521_schnorr_secret_key_parse(&created.keys[member][i], key, P521_SCALAR_BYTES, NULL),
                          P521_SCHNORR_OK);
        }
        p521_copy_bytes(created.auxiliaries[member],
                        &values[CREATION_AUXILIARIES].bytes[member * P521_SCHNORR_AUXILIARY_BYTES],
                        P521_SCHNORR_AUXILIARY_BYTES);
        CHECK_INTEGER(context, creation_contribute(&created, member), P521_SCHNORR_OK);
        CHECK_BYTES(context, created.contributions[member].possession_proof,
                    &values[CREATION_PROOFS].bytes[member * P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES],
                    P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES);
    }
    CHECK_INTEGER(context, creation_start(&created, NULL), P521_SCHNORR_OK);
    for (size_t i = 0; i < threshold; i++) {
        CHECK_BYTES(context, created.group_commitment[i].internal_encoding,
                    &values[CREATION_GROUP_COMMITMENT].bytes[i * P521_POINT_BYTES], P521_POINT_BYTES);
    }
    for (size_t member = 0; member < member_count; member++) {
        creation_deliver(context, &created, member);
        CHECK_BYTES(context, created.transcripts, values[CREATION_TRANSCRIPT].bytes,
                    P521_SCHNORR_FROST_TRANSCRIPT_BYTES);
        CHECK_INTEGER(context, creation_finish(&created, member, NULL), P521_SCHNORR_OK);
        p521_scalar secret_share;
        CHECK(context, p521_secret_of_key(&secret_share, &created.key_shares[member].internal_secret_share));
        unsigned char share_bytes[P521_SCALAR_BYTES];
        p521_scalar_to_bytes(share_bytes, &secret_share);
        CHECK_BYTES(context, share_bytes, &values[CREATION_SECRET_SHARES].bytes[member * P521_SCALAR_BYTES],
                    sizeof(share_bytes));
        /* The bytes that the member keeps. */
        unsigned char kept_bytes[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
        CHECK_INTEGER(context, p521_schnorr_frost_key_share_secret(kept_bytes, &created.key_shares[member], NULL),
                      P521_SCHNORR_OK);
        CHECK_BYTES(context, kept_bytes, &values[CREATION_SECRET_SHARES].bytes[member * P521_SCALAR_BYTES],
                    sizeof(kept_bytes));
    }
}

static void test_passing_every_key_creation_of_the_reference_is_reproduced(test_context *context) {
    test_for_each_vector(context, KEY_CREATIONS_FILE, KEY_CREATION_COUNT, CREATION_VALUE_COUNT, creation_check_vector);
}

static void test_passing_a_key_created_together_signs(test_context *context) {
    static key_creation created;
    static shared_key shared;
    creation_run(context, &created, 3u, 5u, TEST_SEED + 1200u);
    static const size_t members[3] = {0, 2u, 4u};
    shared.signer_count = 3u;
    test_generator generator = {TEST_SEED + 1201u};
    test_fill(&generator, shared.message, sizeof(shared.message));
    CHECK_INTEGER(context, p521_schnorr_frost_group_from_commitment(&shared.group, created.group_commitment, 3u, NULL),
                  P521_SCHNORR_OK);
    for (size_t i = 0; i < 3u; i++) {
        memcpy(&shared.key_shares[i], &created.key_shares[members[i]], sizeof(shared.key_shares[i]));
        shared.signers[i].identifier = p521_schnorr_frost_key_share_identifier(&shared.key_shares[i]);
        test_fill(&generator, shared.fresh[i], P521_SCHNORR_FROST_FRESH_BYTES);
        CHECK_INTEGER(context, shared_draw_nonce(&shared, i), P521_SCHNORR_OK);
    }
    CHECK_INTEGER(context, shared_start(&shared, NULL), P521_SCHNORR_OK);
    for (size_t i = 0; i < 3u; i++) {
        CHECK_INTEGER(context, shared_sign(&shared, i, NULL), P521_SCHNORR_OK);
    }
    CHECK_INTEGER(context, shared_combine(&shared, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, shared_verify(&shared), P521_SCHNORR_OK);
}

/* ---- Breaking. */

static void creation_check_zeroed(test_context *context, const p521_schnorr_frost_creation *creation) {
    CHECK(context, creation->internal_terms == NULL);
    CHECK(context, creation->internal_contributions == NULL);
    CHECK_INTEGER(context, creation->internal_group.internal_threshold, 0);
    CHECK_INTEGER(context, test_nonzero_length(creation->internal_transcript, sizeof(creation->internal_transcript)),
                  0);
}

/* Starts a creation that must be refused. */
static void creation_check_refusal(test_context *context, key_creation *created, p521_schnorr_status expected,
                                   size_t expected_index, p521_schnorr_status expected_cause) {
    p521_schnorr_error_detail detail;
    CHECK_INTEGER(context, creation_start(created, &detail), expected);
    CHECK_INTEGER(context, detail.index, expected_index);
    CHECK_INTEGER(context, detail.cause, expected_cause);
    creation_check_zeroed(context, &created->creation);
}

static void test_breaking_the_terms_of_a_creation_are_checked(test_context *context) {
    static key_creation created;
    creation_open(context, &created, 3u, 4u, TEST_SEED + 1210u);
    static const size_t bad_terms[4][2] = {{1u, 4u}, {3u, 2u}, {3u, 65536u}, {65536u, 65536u}};
    for (size_t i = 0; i < 4u; i++) {
        created.terms.threshold = bad_terms[i][0];
        created.terms.member_count = bad_terms[i][1];
        int is_the_threshold = i == 0 || i == 3u;
        p521_schnorr_status expected =
            is_the_threshold ? P521_SCHNORR_FROST_BAD_THRESHOLD : P521_SCHNORR_FROST_BAD_MEMBER_COUNT;
        size_t expected_index = is_the_threshold ? bad_terms[i][0] : bad_terms[i][1];
        creation_check_refusal(context, &created, expected, expected_index, P521_SCHNORR_OK);
        unsigned char proof[P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES];
        memset(proof, 0xa5, sizeof(proof));
        p521_schnorr_error_detail detail;
        CHECK_INTEGER(context,
                      p521_schnorr_frost_prove_possession(proof, &created.terms, 1u, created.keys[0],
                                                          created.auxiliaries[0], &detail),
                      expected);
        CHECK_INTEGER(context, detail.index, expected_index);
        CHECK_INTEGER(context, test_nonzero_length(proof, sizeof(proof)), 0);
    }
    created.terms.threshold = 3u;
    created.terms.member_count = 4u;
    unsigned char proof[P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES];
    CHECK_INTEGER(
        context,
        p521_schnorr_frost_prove_possession(proof, &created.terms, 0, created.keys[0], created.auxiliaries[0], NULL),
        P521_SCHNORR_FROST_IDENTIFIER_ZERO);
    CHECK_INTEGER(
        context,
        p521_schnorr_frost_prove_possession(proof, &created.terms, 5u, created.keys[0], created.auxiliaries[0], NULL),
        P521_SCHNORR_FROST_NO_SUCH_MEMBER);
}

/* A proof is good for one member, one creation and one commitment. */
static void test_breaking_a_proof_of_possession_serves_once(test_context *context) {
    static key_creation created;
    creation_open(context, &created, 2u, 3u, TEST_SEED + 1211u);
    p521_schnorr_status not_proved = P521_SCHNORR_FROST_POSSESSION_NOT_PROVED;

    created.contributions[1].possession_proof[80] ^= 1u;
    creation_check_refusal(context, &created, not_proved, 1u, P521_SCHNORR_EQUATION_FAILS);
    created.contributions[1].possession_proof[0] |= 0x04u;
    creation_check_refusal(context, &created, not_proved, 1u, P521_SCHNORR_SIGNATURE_RESERVED_BITS_SET);
    /* The whole contribution of the first member, given again by the second one. */
    p521_schnorr_frost_contribution *copied = &created.contributions[1];
    copied->commitment = created.contributions[0].commitment;
    p521_copy_bytes(copied->possession_proof, created.contributions[0].possession_proof,
                    P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES);
    creation_check_refusal(context, &created, not_proved, 1u, P521_SCHNORR_EQUATION_FAILS);
    CHECK_INTEGER(context, creation_contribute(&created, 1u), P521_SCHNORR_OK);
    CHECK_INTEGER(context, creation_start(&created, NULL), P521_SCHNORR_OK);

    /* Another creation, another threshold, one member more: the first proof does not hold. */
    created.terms.context[0] ^= 1u;
    creation_check_refusal(context, &created, not_proved, 0, P521_SCHNORR_EQUATION_FAILS);
    created.terms.context[0] ^= 1u;
    created.terms.member_count = 2u;
    creation_check_refusal(context, &created, not_proved, 0, P521_SCHNORR_EQUATION_FAILS);
    created.terms.member_count = 3u;
    /* Another second point: the proof is of the whole commitment. */
    p521_public_key_copy(&created.commitments[2][1], &created.commitments[0][1]);
    creation_check_refusal(context, &created, not_proved, 2u, P521_SCHNORR_EQUATION_FAILS);
    p521_public_key_zero(&created.commitments[2][0]);
    creation_check_refusal(context, &created, not_proved, 2u, P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);
}

/* The last to speak chooses a key that takes the others away and leaves one it has: it cannot prove it. */
static void test_breaking_the_last_member_cannot_take_the_key(test_context *context) {
    static key_creation created;
    creation_open(context, &created, 2u, 2u, TEST_SEED + 1212u);
    p521_affine_point honest_point;
    p521_affine_point wanted_point;
    p521_jacobian_point difference;
    CHECK(context, p521_public_key_point(&honest_point, &created.commitments[0][0]));
    CHECK(context, p521_public_key_point(&wanted_point, &created.commitments[1][0]));
    p521_affine_negate(&honest_point, &honest_point);
    p521_affine_to_jacobian(&difference, &wanted_point);
    p521_jacobian_add_affine_checked(&difference, &difference, &honest_point);
    p521_affine_point chosen_point;
    CHECK(context, p521_jacobian_to_affine(&chosen_point, &difference));
    p521_public_key_set(&created.commitments[1][0], &chosen_point);
    /* It would work: the sum is the key of the cheater. */
    p521_schnorr_public_key sum;
    p521_schnorr_error_detail detail;
    created.creation.internal_terms = &created.terms;
    created.creation.internal_contributions = created.contributions;
    CHECK_INTEGER(context, p521_frost_sum_commitments(&sum, &created.creation, 0, &detail), P521_SCHNORR_OK);
    CHECK_BYTES(context, sum.internal_encoding, created.keys[1][0].internal_public_key.internal_encoding,
                P521_POINT_BYTES);
    /* The best it can do is to sign with the key it has. */
    creation_check_refusal(context, &created, P521_SCHNORR_FROST_POSSESSION_NOT_PROVED, 1u,
                           P521_SCHNORR_EQUATION_FAILS);
}

static void test_breaking_contributions_that_cancel_are_refused(test_context *context) {
    static key_creation created;
    creation_open(context, &created, 2u, 2u, TEST_SEED + 1213u);
    for (size_t i = 0; i < 2u; i++) {
        p521_scalar opposite;
        p521_schnorr_secret_key kept_key;
        p521_secret_key_copy(&kept_key, &created.keys[1][i]);
        CHECK(context, p521_secret_of_key(&opposite, &created.keys[0][i]));
        p521_scalar_negate(&opposite, &opposite);
        CHECK_INTEGER(context, p521_make_secret_key(&created.keys[1][i], &opposite, P521_SCHNORR_SECRET_KEY_ZERO),
                      P521_SCHNORR_OK);
        CHECK_INTEGER(context, creation_contribute(&created, 1u), P521_SCHNORR_OK);
        creation_check_refusal(context, &created, P521_SCHNORR_FROST_CONTRIBUTIONS_CANCEL, i, P521_SCHNORR_OK);
        p521_secret_key_copy(&created.keys[1][i], &kept_key);
    }
}

static void creation_check_no_share(test_context *context, key_creation *created, size_t receiver,
                                    p521_schnorr_status expected, size_t expected_index) {
    p521_schnorr_frost_key_share *key_share = &created->key_shares[receiver];
    p521_schnorr_error_detail detail;
    memset(key_share, 0xa5, sizeof(*key_share));
    CHECK_INTEGER(context, creation_finish(created, receiver, &detail), expected);
    CHECK_INTEGER(context, detail.index, expected_index);
    CHECK_INTEGER(context, test_nonzero_length(key_share, sizeof(*key_share)), 0);
}

static void test_breaking_a_member_who_cheats_at_the_end_is_named(test_context *context) {
    static key_creation created;
    creation_open(context, &created, 2u, 3u, TEST_SEED + 1214u);
    creation_deliver(context, &created, 0);
    unsigned char *dealt_share = &created.dealt_shares[2u * P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    dealt_share[50] ^= 1u;
    creation_check_no_share(context, &created, 0, P521_SCHNORR_FROST_DEALT_SHARE_DOES_NOT_MATCH, 2u);
    p521_copy_bytes(dealt_share, PUBLISHED_ORDER_BYTES, P521_SCHNORR_FROST_SECRET_SHARE_BYTES);
    creation_check_no_share(context, &created, 0, P521_SCHNORR_FROST_DEALT_SHARE_DOES_NOT_MATCH, 2u);
    creation_deliver(context, &created, 0);
    created.transcripts[P521_SCHNORR_FROST_TRANSCRIPT_BYTES + 5u] ^= 1u;
    creation_check_no_share(context, &created, 0, P521_SCHNORR_FROST_TRANSCRIPTS_DIFFER, 1u);
    /* The shares dealt to another member. */
    creation_deliver(context, &created, 1u);
    creation_check_no_share(context, &created, 0, P521_SCHNORR_FROST_DEALT_SHARE_DOES_NOT_MATCH, 0);

    p521_schnorr_frost_key_share key_share;
    CHECK_INTEGER(context,
                  p521_schnorr_frost_creation_finish(&key_share, &created.creation, 4u, created.dealt_shares,
                                                     created.transcripts, NULL),
                  P521_SCHNORR_FROST_NO_SUCH_MEMBER);
    CHECK_INTEGER(context,
                  p521_schnorr_frost_creation_finish(&key_share, &created.creation, 0, created.dealt_shares,
                                                     created.transcripts, NULL),
                  P521_SCHNORR_FROST_IDENTIFIER_ZERO);
    p521_frost_creation_zero(&created.creation);
    creation_check_no_share(context, &created, 0, P521_SCHNORR_FROST_NOT_READY, 0);
}

/* A member who shows other contributions to one of the others is found by the transcripts of all, the first member's
 * included: without it, they would hold shares of different keys. */
static void test_breaking_the_transcript_of_every_member_is_compared(test_context *context) {
    static key_creation created;
    creation_open(context, &created, 2u, 3u, TEST_SEED + 1215u);
    creation_deliver(context, &created, 1u);
    for (size_t liar = 0; liar < 3u; liar++) {
        unsigned char *changed = &created.transcripts[liar * P521_SCHNORR_FROST_TRANSCRIPT_BYTES + 5u];
        *changed ^= 1u;
        creation_check_no_share(context, &created, 1u, P521_SCHNORR_FROST_TRANSCRIPTS_DIFFER, liar);
        *changed ^= 1u;
    }
    CHECK_INTEGER(context, creation_finish(&created, 1u, NULL), P521_SCHNORR_OK);
}

/* A proof signs the bytes of every key of its member: with a bit lost in any of them, there is no proof. */
static void test_breaking_a_bit_lost_in_the_bytes_of_a_key_gives_no_proof_of_possession(test_context *context) {
    static key_creation created;
    creation_open(context, &created, 2u, 3u, TEST_SEED + 1216u);
    unsigned char *proof = created.contributions[0].possession_proof;
    for (size_t i = 0; i < 2u; i++) {
        test_lose_a_bit(&created.keys[0][i].internal_public_key);
        memset(proof, 0xa5, P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES);
        CHECK_INTEGER(context, creation_contribute(&created, 0), P521_SCHNORR_COMPUTATION_FAULT);
        CHECK_INTEGER(context, test_nonzero_length(proof, P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES), 0);
        test_lose_a_bit(&created.keys[0][i].internal_public_key);
    }
}

/* ---- Neutral. */

/* A dealer who has the sum of the keys of all makes the same group, and the same shares. */
static void test_neutral_a_dealer_with_the_sum_makes_the_same_shares(test_context *context) {
    static key_creation created;
    creation_run(context, &created, 3u, 4u, TEST_SEED + 1220u);
    p521_schnorr_secret_key dealer_keys[3];
    for (size_t i = 0; i < 3u; i++) {
        p521_scalar total;
        p521_scalar_copy(&total, &P521_SCALAR_ZERO);
        for (size_t member = 0; member < 4u; member++) {
            p521_scalar secret;
            CHECK(context, p521_secret_of_key(&secret, &created.keys[member][i]));
            p521_scalar_add(&total, &total, &secret);
        }
        CHECK_INTEGER(context, p521_make_secret_key(&dealer_keys[i], &total, P521_SCHNORR_SECRET_KEY_ZERO),
                      P521_SCHNORR_OK);
        CHECK_BYTES(context, dealer_keys[i].internal_public_key.internal_encoding,
                    created.group_commitment[i].internal_encoding, P521_POINT_BYTES);
    }
    for (size_t member = 0; member < 4u; member++) {
        unsigned char dealt_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
        CHECK_INTEGER(context,
                      p521_schnorr_frost_deal_share(dealt_share, dealer_keys, 3u, (uint16_t)(member + 1u), NULL),
                      P521_SCHNORR_OK);
        p521_scalar secret_share;
        CHECK(context, p521_scalar_from_bytes(&secret_share, dealt_share));
        CHECK_BYTES(context, (const unsigned char *)secret_share.limbs,
                    (const unsigned char *)created.key_shares[member].internal_secret_share.internal_secret_words,
                    sizeof(secret_share.limbs));
    }
}

/* ---- Derived. */

static void test_derived_the_transcript_depends_on_everything_published(test_context *context) {
    static key_creation created;
    static unsigned char transcripts[5][P521_SCHNORR_FROST_TRANSCRIPT_BYTES];
    creation_open(context, &created, 2u, 3u, TEST_SEED + 1230u);
    for (size_t i = 0; i < 5u; i++) {
        if (i == 1u) {
            created.terms.context[31] ^= 1u;
        } else if (i == 2u) {
            created.terms.threshold = 1u;
        } else if (i == 3u) {
            p521_public_key_copy(&created.commitments[2][1], &created.commitments[1][1]);
        } else if (i == 4u) {
            created.contributions[1].possession_proof[130] ^= 1u;
        }
        p521_frost_hash_transcript(&created.creation);
        p521_schnorr_frost_creation_transcript(&created.creation, transcripts[i]);
        if (i == 2u) {
            created.terms.threshold = 2u;
        }
        for (size_t earlier = 0; earlier < i; earlier++) {
            CHECK(context, memcmp(transcripts[i], transcripts[earlier], sizeof(transcripts[i])) != 0);
        }
    }
}

#ifdef TEST_CAN_SEARCH_THE_STACK

static void creation_call_finish(void *argument) {
    (void)creation_finish((key_creation *)argument, 0, NULL);
}

static void creation_call_contribute(void *argument) {
    (void)creation_contribute((key_creation *)argument, 0);
}

static void test_derived_a_contribution_leaves_no_key_on_its_stack(test_context *context) {
    static key_creation created;
    static test_needles needles;
    creation_run(context, &created, 2u, 3u, TEST_SEED + 1232u);
    unsigned char proof[P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES];
    p521_copy_bytes(proof, created.contributions[0].possession_proof, sizeof(proof));
    needles.count = 0;
    shared_add_words(&needles, created.keys[0][0].internal_secret_words, "the first key of the member");
    shared_add_words(&needles, created.keys[0][1].internal_secret_words, "its second key");
    test_add_bytes(&needles, created.auxiliaries[0], P521_SCHNORR_AUXILIARY_BYTES, "the random bytes");
    CHECK(context, test_run_on_the_stack(creation_call_contribute, &created));
    CHECK_BYTES(context, created.contributions[0].possession_proof, proof, sizeof(proof));
    CHECK(context, test_stack_is_written_over());
    CHECK_INTEGER(context, test_search_what_is_left(&needles, 1), 0);
}

static void test_derived_the_end_of_a_creation_leaves_no_secret_on_its_stack(test_context *context) {
    static key_creation created;
    static test_needles needles;
    creation_run(context, &created, 2u, 3u, TEST_SEED + 1231u);
    creation_deliver(context, &created, 0);
    needles.count = 0;
    shared_add_words(&needles, created.key_shares[0].internal_secret_share.internal_secret_words, "the secret share");
    for (size_t member = 0; member < 3u; member++) {
        p521_scalar dealt_share;
        CHECK(context, p521_scalar_from_bytes(&dealt_share, &created.dealt_shares[member * P521_SCALAR_BYTES]));
        test_add_scalar(&needles, &dealt_share, "a dealt share");
    }
    CHECK(context, needles.count < TEST_MAX_NEEDLES);
    CHECK(context, test_run_on_the_stack(creation_call_finish, &created));
    CHECK(context, p521_schnorr_frost_key_share_identifier(&created.key_shares[0]) == 1u);
    CHECK_INTEGER(context, test_search_what_is_left(&needles, 1), 0);
    /* The last member cheats: the shares of the others were read and added before. */
    created.dealt_shares[2u * P521_SCALAR_BYTES + 60u] ^= 1u;
    CHECK(context, test_run_on_the_stack(creation_call_finish, &created));
    CHECK(context, p521_schnorr_frost_key_share_identifier(&created.key_shares[0]) == 0);
    CHECK_INTEGER(context, test_search_what_is_left(&needles, 1), 0);
    /* The refusal wrote over the stack as well. */
    CHECK(context, test_stack_is_written_over());
}

#endif

#endif
