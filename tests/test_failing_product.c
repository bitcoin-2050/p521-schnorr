/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * A processor that fails on k G. p521_multiply_generator_secret sees it and says so: the functions that need the product
 * must give nothing, and tell what happened, not that a key is zero or that somebody cheats.
 *
 * The multiplication of the library is replaced here by one that fails when it is told to.
 */
#include "../src/generator_multiply.h"

/* How many multiplications still succeed before one fails. */
#define NO_FAULT (-1)
static int products_before_the_fault = NO_FAULT;

static int multiply_or_fail(p521_affine_point *product, const p521_scalar *scalar) {
    if (products_before_the_fault == 0) {
        return 0;
    }
    if (products_before_the_fault > 0) {
        products_before_the_fault--;
    }
    return p521_multiply_generator_secret(product, scalar);
}
#define p521_multiply_generator_secret(product, scalar) multiply_or_fail((product), (scalar))

#include "../src/p521_schnorr.c"

#include "support/test_framework.h"
#include "test_support.h"

#define SIGNER_COUNT 2u

/* What the calls below work on, all of it made without a fault. */
typedef struct ready_inputs {
    p521_schnorr_secret_key secret_keys[SIGNER_COUNT];
    p521_schnorr_public_key public_keys[SIGNER_COUNT];
    unsigned char number[P521_NUMBER_BYTES];
    unsigned char message[3];
    unsigned char random_bytes[P521_SCHNORR_FROST_FRESH_BYTES];
    p521_schnorr_extended_secret_key root;
    p521_schnorr_extended_public_key watcher;
    unsigned char presignature[P521_SCHNORR_PRESIGNATURE_BYTES];
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_schnorr_musig_group joint_group;
    p521_schnorr_musig_session joint_session;
    unsigned char joint_nonces[SIGNER_COUNT * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
    unsigned char joint_share[P521_SCHNORR_MUSIG_SHARE_BYTES];
    p521_schnorr_frost_group shared_group;
    p521_schnorr_frost_session shared_session;
    p521_schnorr_frost_signer signers[SIGNER_COUNT];
    unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    p521_schnorr_frost_key_share key_shares[SIGNER_COUNT];
    unsigned char shared_share[P521_SCHNORR_FROST_SHARE_BYTES];
} ready_inputs;

/* ---- The inputs. */

static void copy_random_bytes(unsigned char *copy, const ready_inputs *inputs, size_t length) {
    memcpy(copy, inputs->random_bytes, length);
}

static void make_joint_session(test_context *context, ready_inputs *inputs) {
    p521_schnorr_musig_secret_nonce nonces[SIGNER_COUNT];
    CHECK_INTEGER(context,
                  p521_schnorr_musig_group_from_keys(&inputs->joint_group, inputs->public_keys, SIGNER_COUNT, NULL),
                  P521_SCHNORR_OK);
    for (size_t i = 0; i < SIGNER_COUNT; i++) {
        unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES];
        copy_random_bytes(fresh, inputs, sizeof(fresh));
        CHECK_INTEGER(context,
                      p521_schnorr_musig_nonce_generate_before_group(&nonces[i], &inputs->secret_keys[i], fresh, NULL),
                      P521_SCHNORR_OK);
        p521_schnorr_musig_public_nonce(&nonces[i], &inputs->joint_nonces[i * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES]);
    }
    CHECK_INTEGER(context,
                  p521_schnorr_musig_session_start(&inputs->joint_session, &inputs->joint_group, inputs->joint_nonces,
                                                   SIGNER_COUNT, inputs->message, sizeof(inputs->message), NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_musig_sign_share(&inputs->joint_session, &nonces[0], &inputs->secret_keys[0],
                                                inputs->joint_share, NULL),
                  P521_SCHNORR_OK);
}

static void make_shared_session(test_context *context, ready_inputs *inputs) {
    p521_schnorr_frost_secret_nonce nonces[SIGNER_COUNT];
    CHECK_INTEGER(
        context,
        p521_schnorr_frost_group_from_commitment(&inputs->shared_group, inputs->public_keys, SIGNER_COUNT, NULL),
        P521_SCHNORR_OK);
    for (size_t i = SIGNER_COUNT; i-- > 0;) {
        unsigned char fresh[P521_SCHNORR_FROST_FRESH_BYTES];
        uint16_t identifier = (uint16_t)(i + 1u);
        inputs->signers[i].identifier = identifier;
        CHECK_INTEGER(
            context,
            p521_schnorr_frost_deal_share(inputs->secret_share, inputs->secret_keys, SIGNER_COUNT, identifier, NULL),
            P521_SCHNORR_OK);
        CHECK_INTEGER(context,
                      p521_schnorr_frost_key_share_accept(&inputs->key_shares[i], &inputs->shared_group, identifier,
                                                          inputs->secret_share, NULL),
                      P521_SCHNORR_OK);
        copy_random_bytes(fresh, inputs, sizeof(fresh));
        CHECK_INTEGER(context, p521_schnorr_frost_nonce_generate(&nonces[i], &inputs->key_shares[i], fresh, NULL),
                      P521_SCHNORR_OK);
        p521_schnorr_frost_public_nonce(&nonces[i], inputs->signers[i].public_nonce);
    }
    CHECK_INTEGER(context,
                  p521_schnorr_frost_session_start(&inputs->shared_session, &inputs->shared_group, inputs->signers,
                                                   SIGNER_COUNT, inputs->message, sizeof(inputs->message), NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_frost_sign_share(&inputs->shared_session, &nonces[0], &inputs->key_shares[0],
                                                inputs->shared_share, NULL),
                  P521_SCHNORR_OK);
}

static void make_ready_inputs(test_context *context, ready_inputs *inputs) {
    test_generator generator = {TEST_SEED + 1300u};
    products_before_the_fault = NO_FAULT;
    for (size_t i = 0; i < SIGNER_COUNT; i++) {
        test_random_key(context, &generator, &inputs->secret_keys[i]);
        inputs->public_keys[i] = *p521_schnorr_secret_key_public_key(&inputs->secret_keys[i]);
    }
    test_small_number(inputs->number, 5u);
    test_fill(&generator, inputs->message, sizeof(inputs->message));
    test_fill(&generator, inputs->random_bytes, sizeof(inputs->random_bytes));
    CHECK_INTEGER(context,
                  p521_schnorr_extended_secret_key_from_seed(&inputs->root, inputs->random_bytes,
                                                             P521_SCHNORR_SEED_MIN_BYTES, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&inputs->watcher, &inputs->root, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_adaptor_presign(&inputs->secret_keys[0], inputs->message, sizeof(inputs->message),
                                               &inputs->public_keys[1], inputs->random_bytes, inputs->presignature,
                                               NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_adaptor_complete(&inputs->public_keys[0], inputs->message, sizeof(inputs->message),
                                                &inputs->secret_keys[1], inputs->presignature,
                                                sizeof(inputs->presignature), inputs->signature, NULL),
                  P521_SCHNORR_OK);
    make_joint_session(context, inputs);
    make_shared_session(context, inputs);
}

/* ---- The calls. Each one needs a product, and writes its result in `result`. */

typedef union call_result {
    p521_schnorr_secret_key secret_key;
    p521_schnorr_public_key public_key;
    p521_schnorr_extended_secret_key extended_secret_key;
    p521_schnorr_extended_public_key extended_public_key;
    p521_schnorr_musig_secret_nonce joint_nonce;
    p521_schnorr_frost_secret_nonce shared_nonce;
    p521_schnorr_frost_key_share key_share;
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
} call_result;

typedef p521_schnorr_status (*product_call)(ready_inputs *inputs, call_result *result);

static p521_schnorr_status call_read_a_key(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_secret_key_parse(&result->secret_key, inputs->number, sizeof(inputs->number), NULL);
}

static p521_schnorr_status call_sign(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_sign(&inputs->secret_keys[0], inputs->message, sizeof(inputs->message), inputs->random_bytes,
                             result->bytes, NULL);
}

static p521_schnorr_status call_commit_a_public_key(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_public_key_commit(&result->public_key, &inputs->public_keys[0], inputs->message,
                                          sizeof(inputs->message), NULL);
}

static p521_schnorr_status call_commit_a_secret_key(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_secret_key_commit(&result->secret_key, &inputs->secret_keys[0], inputs->message,
                                          sizeof(inputs->message), NULL);
}

static p521_schnorr_status call_tweak_a_public_key(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_public_key_add_raw_tweak(&result->public_key, &inputs->public_keys[0], inputs->number, NULL);
}

static p521_schnorr_status call_tweak_a_secret_key(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_secret_key_add_raw_tweak(&result->secret_key, &inputs->secret_keys[0], inputs->number, NULL);
}

static p521_schnorr_status call_make_a_root(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_extended_secret_key_from_seed(&result->extended_secret_key, inputs->random_bytes,
                                                      P521_SCHNORR_SEED_MIN_BYTES, NULL);
}

static const uint32_t child_path[1] = {3u};

static p521_schnorr_status call_derive_a_secret_key(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_extended_secret_key_derive(&result->extended_secret_key, &inputs->root, child_path, 1u, NULL);
}

static p521_schnorr_status call_derive_a_public_key(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_extended_public_key_derive(&result->extended_public_key, &inputs->watcher, child_path, 1u,
                                                   NULL);
}

static p521_schnorr_status call_presign(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_adaptor_presign(&inputs->secret_keys[0], inputs->message, sizeof(inputs->message),
                                        &inputs->public_keys[1], inputs->random_bytes, result->bytes, NULL);
}

static p521_schnorr_status call_extract(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_adaptor_extract(&result->secret_key, &inputs->public_keys[1], inputs->presignature,
                                        sizeof(inputs->presignature), inputs->signature, sizeof(inputs->signature),
                                        NULL);
}

/* A group that was refused is zeroed: the call works on a copy, and gives its key. */
static p521_schnorr_status call_tweak_a_joint_key(ready_inputs *inputs, call_result *result) {
    p521_schnorr_musig_group group = inputs->joint_group;
    p521_schnorr_status status = p521_schnorr_musig_group_add_raw_tweak(&group, inputs->number, NULL);
    result->public_key = *p521_schnorr_musig_group_public_key(&group);
    return status;
}

static p521_schnorr_status call_draw_a_joint_nonce(ready_inputs *inputs, call_result *result) {
    unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES];
    copy_random_bytes(fresh, inputs, sizeof(fresh));
    return p521_schnorr_musig_nonce_generate_before_group(&result->joint_nonce, &inputs->secret_keys[0], fresh, NULL);
}

static p521_schnorr_status call_verify_a_joint_share(ready_inputs *inputs, call_result *result) {
    memset(result, 0, sizeof(*result));
    return p521_schnorr_musig_verify_share(&inputs->joint_session, 0, inputs->joint_share, NULL);
}

static p521_schnorr_status call_draw_a_shared_nonce(ready_inputs *inputs, call_result *result) {
    unsigned char fresh[P521_SCHNORR_FROST_FRESH_BYTES];
    copy_random_bytes(fresh, inputs, sizeof(fresh));
    return p521_schnorr_frost_nonce_generate(&result->shared_nonce, &inputs->key_shares[0], fresh, NULL);
}

static p521_schnorr_status call_deal_a_share(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_frost_deal_share(result->bytes, inputs->secret_keys, SIGNER_COUNT, 1u, NULL);
}

static p521_schnorr_status call_accept_a_share(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_frost_key_share_accept(&result->key_share, &inputs->shared_group, 1u, inputs->secret_share,
                                               NULL);
}

static p521_schnorr_status call_write_an_extended_key(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_extended_secret_key_serialize(&inputs->root, result->bytes, NULL);
}

static p521_schnorr_status call_write_an_adaptor_secret(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_adaptor_secret_serialize(&inputs->secret_keys[1], result->bytes);
}

static p521_schnorr_status call_write_a_share(ready_inputs *inputs, call_result *result) {
    return p521_schnorr_frost_key_share_secret(result->bytes, &inputs->key_shares[0], NULL);
}

static p521_schnorr_status call_verify_a_shared_share(ready_inputs *inputs, call_result *result) {
    memset(result, 0, sizeof(*result));
    return p521_schnorr_frost_verify_share(&inputs->shared_session, 0, inputs->shared_share, NULL);
}

static const product_call product_calls[] = {
    call_read_a_key,
    call_sign,
    call_commit_a_public_key,
    call_commit_a_secret_key,
    call_tweak_a_public_key,
    call_tweak_a_secret_key,
    call_make_a_root,
    call_derive_a_secret_key,
    call_derive_a_public_key,
    call_presign,
    call_extract,
    call_tweak_a_joint_key,
    call_draw_a_joint_nonce,
    call_verify_a_joint_share,
    call_draw_a_shared_nonce,
    call_deal_a_share,
    call_accept_a_share,
    call_write_an_extended_key,
    call_write_an_adaptor_secret,
    call_write_a_share,
    call_verify_a_shared_share,
};
#define PRODUCT_CALL_COUNT (sizeof(product_calls) / sizeof(product_calls[0]))

/* ---- The tests. */

static void check_the_fault_is_said(test_context *context, ready_inputs *inputs, product_call call,
                                    int products_before) {
    call_result result;
    memset(&result, 0, sizeof(result));
    products_before_the_fault = products_before;
    p521_schnorr_status status = call(inputs, &result);
    products_before_the_fault = NO_FAULT;
    CHECK_INTEGER(context, status, P521_SCHNORR_COMPUTATION_FAULT);
    CHECK_INTEGER(context, test_nonzero_length(&result, sizeof(result)), 0);
}

static void test_breaking_a_product_that_failed_gives_nothing_and_is_said(test_context *context) {
    static ready_inputs inputs;
    make_ready_inputs(context, &inputs);
    for (size_t i = 0; i < PRODUCT_CALL_COUNT; i++) {
        check_the_fault_is_said(context, &inputs, product_calls[i], 0);
    }
    /* A key made of another takes two products, and a nonce for several signers too: the second one fails. */
    check_the_fault_is_said(context, &inputs, call_commit_a_secret_key, 1);
    check_the_fault_is_said(context, &inputs, call_tweak_a_secret_key, 1);
    check_the_fault_is_said(context, &inputs, call_derive_a_secret_key, 1);
    check_the_fault_is_said(context, &inputs, call_deal_a_share, 1);
    check_the_fault_is_said(context, &inputs, call_draw_a_joint_nonce, 1);
    check_the_fault_is_said(context, &inputs, call_draw_a_shared_nonce, 1);
}

/* A share dealt by a member is good, and the processor fails while it is checked: the member is not accused. */
static void test_breaking_a_product_that_failed_accuses_no_member(test_context *context) {
    static ready_inputs inputs;
    make_ready_inputs(context, &inputs);
    p521_schnorr_frost_contribution contribution = {inputs.public_keys, {0}};
    const p521_schnorr_frost_creation_terms terms = {{0}, SIGNER_COUNT, 1u};
    p521_schnorr_frost_creation creation;
    creation.internal_terms = &terms;
    creation.internal_contributions = &contribution;
    p521_scalar total;
    p521_scalar_copy(&total, &P521_SCALAR_ZERO);
    CHECK_INTEGER(context, p521_frost_add_dealt_share(&total, &creation, 0, 1u, inputs.secret_share), P521_SCHNORR_OK);
    products_before_the_fault = 0;
    p521_schnorr_status status = p521_frost_add_dealt_share(&total, &creation, 0, 1u, inputs.secret_share);
    products_before_the_fault = NO_FAULT;
    CHECK_INTEGER(context, status, P521_SCHNORR_COMPUTATION_FAULT);
}

static void test_passing_the_same_calls_without_a_fault_answer_ok(test_context *context) {
    static ready_inputs inputs;
    make_ready_inputs(context, &inputs);
    for (size_t i = 0; i < PRODUCT_CALL_COUNT; i++) {
        call_result result;
        CHECK_INTEGER(context, product_calls[i](&inputs, &result), P521_SCHNORR_OK);
    }
}

static void test_neutral_a_product_that_failed_leaves_the_inputs_as_they_were(test_context *context) {
    static ready_inputs inputs;
    static ready_inputs inputs_before;
    make_ready_inputs(context, &inputs);
    memcpy(&inputs_before, &inputs, sizeof(inputs));
    for (size_t i = 0; i < PRODUCT_CALL_COUNT; i++) {
        check_the_fault_is_said(context, &inputs, product_calls[i], 0);
    }
    CHECK(context, memcmp(&inputs, &inputs_before, sizeof(inputs)) == 0);
}

/* The fault is over: the same call gives what it gives on a sound machine. */
static void test_inverse_the_call_made_again_gives_its_result(test_context *context) {
    static ready_inputs inputs;
    make_ready_inputs(context, &inputs);
    call_result expected;
    CHECK_INTEGER(context, call_sign(&inputs, &expected), P521_SCHNORR_OK);
    check_the_fault_is_said(context, &inputs, call_sign, 0);
    call_result result;
    CHECK_INTEGER(context, call_sign(&inputs, &result), P521_SCHNORR_OK);
    CHECK_BYTES(context, result.bytes, expected.bytes, P521_SCHNORR_SIGNATURE_BYTES);
}

/* This product is the one of the secrets: whoever verifies a signature does without it. */
static void test_derived_a_signature_is_verified_without_this_product(test_context *context) {
    static ready_inputs inputs;
    make_ready_inputs(context, &inputs);
    products_before_the_fault = 0;
    p521_schnorr_status status = p521_schnorr_verify(&inputs.public_keys[0], inputs.message, sizeof(inputs.message),
                                                     inputs.signature, sizeof(inputs.signature), NULL);
    products_before_the_fault = NO_FAULT;
    CHECK_INTEGER(context, status, P521_SCHNORR_OK);
}

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_the_same_calls_without_a_fault_answer_ok),
        TEST_CASE(test_breaking_a_product_that_failed_gives_nothing_and_is_said),
        TEST_CASE(test_breaking_a_product_that_failed_accuses_no_member),
        TEST_CASE(test_neutral_a_product_that_failed_leaves_the_inputs_as_they_were),
        TEST_CASE(test_inverse_the_call_made_again_gives_its_result),
        TEST_CASE(test_derived_a_signature_is_verified_without_this_product),
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("failing_product", cases, TEST_CASE_COUNT(cases), filter);
}
