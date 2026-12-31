/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Which buffers the library wipes, seen by the recorder of support/wipe_recorder.h. The modules have a
 * program of their own, test_module_wiping.c. What the compiler itself leaves on the stack is looked for in
 * test_secrets.h.
 */
#include "support/wipe_recorder.h"

/* Drawn inputs of the steps. */
typedef struct test_step_inputs {
    p521_scalar left;
    p521_scalar right;
    unsigned char right_bytes[P521_SCALAR_BYTES];
    p521_field_element element;
} test_step_inputs;

static void test_draw_inputs(test_step_inputs *inputs, uint64_t seed) {
    test_generator generator = {seed};
    test_random_scalar(&generator, &inputs->left, inputs->right_bytes);
    test_random_scalar(&generator, &inputs->right, inputs->right_bytes);
    test_random_element(&generator, &inputs->element);
}

static void test_derived_scalar_functions_wipe_what_they_compute(test_context *context) {
    test_step_inputs inputs;
    test_draw_inputs(&inputs, TEST_SEED + 80u);
    test_needles needles;
    p521_scalar result;

    test_start_record();
    CHECK(context, p521_scalar_from_bytes(&result, inputs.right_bytes));
    needles.count = 0;
    test_add_scalar_minus_order(&needles, &inputs.right);
    test_check_all_wiped(context, &needles);

    /* The sum before its reduction, minus n, is the reduced sum: at least one of the two. */
    p521_scalar half;
    p521_scalar_copy(&half, &inputs.left);
    half.limbs[P521_TOP_LIMB] = 1u;
    test_start_record();
    p521_scalar_add(&result, &half, &half);
    needles.count = 0;
    test_add_scalar_minus_order(&needles, &result);
    test_check_all_wiped(context, &needles);

    test_start_record();
    p521_scalar_mul(&result, &inputs.left, &inputs.right);
    needles.count = 0;
    test_add_product(&needles, &inputs.left, &inputs.right);
    test_add_words(&needles, result.limbs, P521_LIMB_COUNT, "the product before its last subtraction");
    test_check_all_wiped(context, &needles);
}

/* A number refused as a secret key may be a good key with a mistake: it is not kept. */
static void test_breaking_a_refused_scalar_is_wiped(test_context *context) {
    test_step_inputs inputs;
    test_draw_inputs(&inputs, TEST_SEED + 81u);
    test_needles needles;
    needles.count = 0;
    test_add_words(&needles, inputs.right.limbs, P521_TOP_LIMB, "the refused scalar");
    inputs.right_bytes[0] |= 0x04u;
    p521_scalar result;
    test_start_record();
    CHECK(context, !p521_scalar_from_bytes(&result, inputs.right_bytes));
    test_check_all_wiped(context, &needles);
    CHECK(context, p521_scalar_is_zero(&result));
}

static void test_derived_field_functions_wipe_what_they_compute(test_context *context) {
    test_step_inputs inputs;
    test_draw_inputs(&inputs, TEST_SEED + 82u);
    test_needles needles;
    p521_field_element result;

    test_start_record();
    p521_field_invert(&result, &inputs.element);
    needles.count = 0;
    test_add_inversion(&needles, &inputs.element);
    test_check_all_wiped(context, &needles);

    test_start_record();
    p521_field_square_repeatedly(&result, &inputs.element, 5u);
    needles.count = 0;
    test_add_element(&needles, &result, "the result of the squarings");
    test_check_all_wiped(context, &needles);
}

static void test_derived_a_hash_wipes_its_state_and_its_last_round(test_context *context) {
    test_step_inputs inputs;
    test_draw_inputs(&inputs, TEST_SEED + 83u);
    const p521_byte_span input = {inputs.right_bytes, sizeof(inputs.right_bytes)};
    unsigned char output[P521_SCALAR_DRAW_BYTES];
    test_start_record();
    p521_hash_fields(&P521_NONCE_TAG, &input, 1u, output, sizeof(output));
    test_needles needles;
    needles.count = 0;
    test_add_hash(&needles, &P521_NONCE_TAG, &input, 1u, sizeof(output));
    test_add_bytes(&needles, output, sizeof(output), "the output of the hash");
    test_check_all_wiped(context, &needles);
}

/* An even scalar and an odd one: the digits come from the scalar, or from n minus the scalar. */
static void test_derived_a_secret_multiplication_wipes_its_digits_and_points(test_context *context) {
    for (uint64_t parity = 0; parity < 2u; parity++) {
        test_step_inputs inputs;
        test_draw_inputs(&inputs, TEST_SEED + 84u);
        inputs.left.limbs[0] = (inputs.left.limbs[0] & ~UINT64_C(1)) | parity;
        p521_scalar negated;
        p521_scalar_negate(&negated, &inputs.left);
        p521_affine_point product;
        test_start_record();
        CHECK(context, p521_multiply_generator_secret(&product, &inputs.left));
        const p521_scalar *odd_scalar = parity == 1u ? &inputs.left : &negated;
        unsigned char odd_bytes[P521_SCALAR_BYTES];
        p521_scalar_to_bytes(odd_bytes, odd_scalar);
        test_needles needles;
        needles.count = 0;
        test_add_words(&needles, odd_scalar->limbs, P521_LIMB_COUNT, "the scalar of the digits");
        test_add_words(&needles, negated.limbs, P521_LIMB_COUNT, "n minus the scalar");
        test_add_bytes(&needles, odd_bytes, sizeof(odd_bytes), "the bytes of the digits");
        test_check_all_wiped(context, &needles);
    }
}

/* The inversion of the signer leaves nothing of its work: the denominator of the nonce point says something of
 * the nonce. By division steps, its last bytes are those of the inverse; by Fermat, without 128-bit integers, it
 * goes through the cube of the element. */
static void test_derived_the_inversion_of_the_signer_wipes_its_work(test_context *context) {
    test_step_inputs inputs;
    test_draw_inputs(&inputs, TEST_SEED + 91u);
    p521_field_element inverse;
    test_start_record();
    p521_invert_secret(&inverse, &inputs.element);
    test_needles needles;
    needles.count = 0;
#if defined(P521_INVERSION_ROUNDS)
    unsigned char inverse_bytes[P521_FIELD_BYTES];
    p521_field_to_bytes(inverse_bytes, &inverse);
    test_add_bytes(&needles, inverse_bytes, sizeof(inverse_bytes), "the bytes of the inverse");
#else
    p521_field_element cube;
    p521_field_square(&cube, &inputs.element);
    p521_field_mul(&cube, &cube, &inputs.element);
    test_add_words(&needles, cube.limbs, P521_LIMB_COUNT, "the cube of the element");
#endif
    test_check_all_wiped(context, &needles);
}

static void test_derived_reading_a_key_and_signing_wipe_the_secrets(test_context *context) {
    test_step_inputs inputs;
    test_draw_inputs(&inputs, TEST_SEED + 85u);
    p521_schnorr_secret_key secret_key;
    test_start_record();
    CHECK_INTEGER(context,
                  p521_schnorr_secret_key_parse(&secret_key, inputs.right_bytes, sizeof(inputs.right_bytes), NULL),
                  P521_SCHNORR_OK);
    /* The first thing wiped that holds the secret must be the scalar itself, not the digits: the
     * count of the copies is what tells. */
    size_t copies = 0;
    for (size_t offset = 0; offset + 8u <= test_record_of_wipes.length; offset++) {
        copies += memcmp(&test_record_of_wipes.bytes[offset], &inputs.right.limbs[0], 8u) == 0;
    }
    int is_odd = (inputs.right.limbs[0] & 1u) != 0;
    CHECK_INTEGER(context, copies, is_odd ? 2 : 1);

    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {1u};
    static const unsigned char message[] = "message";
    const p521_byte_span message_span = {message, sizeof(message)};
    p521_signing_workspace work;
    p521_scalar_copy(&work.secret, &inputs.right);
    const unsigned char *public_key = secret_key.internal_public_key.internal_encoding;
    p521_derive_nonce(&work, public_key, &message_span, auxiliary);
    test_needles needles;
    needles.count = 0;
    test_add_words(&needles, work.secret.limbs, P521_LIMB_COUNT, "the secret key");
    test_add_words(&needles, work.nonce.limbs, P521_LIMB_COUNT, "the nonce");
    test_add_bytes(&needles, work.mask, sizeof(work.mask), "the mask");
    test_add_bytes(&needles, work.masked_secret, sizeof(work.masked_secret), "the masked secret");
    test_add_bytes(&needles, work.nonce_draw, sizeof(work.nonce_draw), "the draw of the nonce");
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    test_start_record();
    CHECK_INTEGER(context, p521_schnorr_sign(&secret_key, message, sizeof(message), auxiliary, signature, NULL),
                  P521_SCHNORR_OK);
    test_check_all_wiped(context, &needles);

    test_start_record();
    p521_schnorr_secret_key_clear(&secret_key);
    needles.count = 0;
    test_add_words(&needles, inputs.right.limbs, P521_LIMB_COUNT, "the secret key");
    test_check_all_wiped(context, &needles);
}

/* With a good signature of the same nonce, a bad one gives the key. */
static void test_breaking_a_signature_that_fails_its_verification_is_wiped(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 86u);
    signed_case.secret_key.internal_secret_words[3] ^= 4u;
    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {2u};
    const p521_byte_span message = {signed_case.message, sizeof(signed_case.message)};
    p521_signature_parts parts;
    p521_affine_point nonce_point;
    CHECK_INTEGER(context, p521_sign_parts(&parts, &nonce_point, &signed_case.secret_key, &message, auxiliary),
                  P521_SCHNORR_OK);
    test_needles needles;
    needles.count = 0;
    test_add_bytes(&needles, parts.nonce_point, sizeof(parts.nonce_point), "the point of a failed signature");
    test_add_bytes(&needles, parts.response, sizeof(parts.response), "the response of a failed signature");
    test_start_record();
    CHECK_INTEGER(context,
                  p521_schnorr_sign(&signed_case.secret_key, signed_case.message, sizeof(signed_case.message),
                                    auxiliary, signed_case.signature, NULL),
                  P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
    test_check_all_wiped(context, &needles);
}

/* The recorder changes nothing: the same call gives the signature of the vectors' reference. */
static void test_neutral_recording_the_wipes_changes_no_signature(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 87u);
    CHECK_INTEGER(context, test_verify_case(&signed_case, signed_case.signature, P521_SCHNORR_SIGNATURE_BYTES, NULL),
                  P521_SCHNORR_OK);
}

/* The recorder sees a wiped value, and does not see one that was never wiped. */
static void test_passing_the_recorder_keeps_what_is_wiped(test_context *context) {
    uint64_t values[2] = {UINT64_C(0x1122334455667788), UINT64_C(0x99aabbccddeeff00)};
    test_start_record();
    p521_wipe(&values[0], sizeof(values[0]));
    CHECK(context, values[0] == 0);
    CHECK(context, test_was_wiped(UINT64_C(0x1122334455667788)));
    CHECK(context, !test_was_wiped(values[1]));
}

/* The other way round: after a wipe, the memory holds zeroes and its neighbours their values. */
static void test_inverse_a_wiped_buffer_reads_as_zeroes(test_context *context) {
    unsigned char bytes[48];
    memset(bytes, 0xa5, sizeof(bytes));
    test_start_record();
    p521_wipe(&bytes[8], 32u);
    CHECK_INTEGER(context, test_record_of_wipes.length, 32u);
    for (size_t i = 0; i < sizeof(bytes); i++) {
        CHECK_INTEGER(context, bytes[i], i >= 8u && i < 40u ? 0 : 0xa5);
    }
}

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_the_recorder_keeps_what_is_wiped),
        TEST_CASE(test_breaking_a_refused_scalar_is_wiped),
        TEST_CASE(test_breaking_a_signature_that_fails_its_verification_is_wiped),
        TEST_CASE(test_neutral_recording_the_wipes_changes_no_signature),
        TEST_CASE(test_inverse_a_wiped_buffer_reads_as_zeroes),
        TEST_CASE(test_derived_scalar_functions_wipe_what_they_compute),
        TEST_CASE(test_derived_field_functions_wipe_what_they_compute),
        TEST_CASE(test_derived_a_hash_wipes_its_state_and_its_last_round),
        TEST_CASE(test_derived_a_secret_multiplication_wipes_its_digits_and_points),
        TEST_CASE(test_derived_the_inversion_of_the_signer_wipes_its_work),
        TEST_CASE(test_derived_reading_a_key_and_signing_wipe_the_secrets),
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("p521_schnorr_wiping", cases, TEST_CASE_COUNT(cases), filter);
}
