/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Whether the time of the signer depends on its secret (method and limits: dudect.h): k G, the
 * reading of a key from its bytes, the response k + e d, and the whole part of signing that handles
 * secrets, without the verification of the result, which reads public values; then the steps of the
 * modules (constant_time_modules.h). The control is the multiplication of verification, whose time
 * depends on its scalar on purpose: the test must catch it.
 *
 * Usage: constant_time [measurements per operation] [seed]
 */
#include "../src/p521_schnorr.c"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "constant_time_inputs.h"
#include "constant_time_modules.h"
#include "dudect.h"

#define DUDECT_DEFAULT_MEASUREMENTS 100000u
/* The seed of the inputs when none is given, so that a run can be made again. */
#define DUDECT_SEED UINT64_C(0x2026121800290027)

static void timing_scalar(p521_scalar *scalar, const p521_timing_inputs *inputs, size_t place) {
    p521_copy_words(scalar->limbs, timing_key(inputs, place)->internal_secret_words, P521_LIMB_COUNT);
}

static void timing_multiply_generator(void *operation_context, size_t place) {
    p521_scalar scalar;
    timing_scalar(&scalar, (const p521_timing_inputs *)operation_context, place);
    p521_affine_point product;
    int is_finite = p521_multiply_generator_secret(&product, &scalar);
    timing_sink ^= product.x_coordinate.limbs[0] ^ (uint64_t)is_finite;
}

static void timing_make_key(void *operation_context, size_t place) {
    const p521_timing_inputs *inputs = (const p521_timing_inputs *)operation_context;
    p521_schnorr_secret_key secret_key;
    p521_schnorr_status status = p521_read_secret_key(&secret_key, inputs->secrets[place].bytes);
    timing_sink ^= secret_key.internal_secret_words[0] ^ (uint64_t)status;
}

static void timing_response(void *operation_context, size_t place) {
    const p521_timing_inputs *inputs = (const p521_timing_inputs *)operation_context;
    p521_scalar secret;
    timing_scalar(&secret, inputs, place);
    p521_scalar response;
    p521_scalar_mul(&response, &inputs->challenge, &secret);
    p521_scalar_add(&response, &inputs->nonce, &response);
    timing_sink ^= response.limbs[0];
}

static void timing_sign_parts(void *operation_context, size_t place) {
    const p521_timing_inputs *inputs = (const p521_timing_inputs *)operation_context;
    static const unsigned char message[] = "a fixed message of the timing test";
    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {7u};
    const p521_byte_span message_span = {message, sizeof(message) - 1u};
    p521_signature_parts parts;
    p521_affine_point nonce_point;
    p521_schnorr_status status =
        p521_sign_parts(&parts, &nonce_point, timing_key(inputs, place), &message_span, auxiliary);
    timing_sink ^= (uint64_t)parts.response[1] ^ (uint64_t)status;
}

/* The fixed number of the control has its upper half at zero. Drawn like the others, it could take as long as they do on
 * average, by chance, and nothing would be there to catch. */
static void timing_put_number_of_the_control(void *operation_context, size_t place, const dudect_content *content) {
    p521_timing_inputs *inputs = (p521_timing_inputs *)operation_context;
    timing_put_secret(inputs, place, content);
    if (content->secret_class == DUDECT_FIXED_CLASS) {
        uint64_t *words = inputs->secrets[place].keys[0].internal_secret_words;
        for (size_t limb = P521_LIMB_COUNT / 2u; limb < P521_LIMB_COUNT; limb++) {
            words[limb] = 0;
        }
    }
}

static void timing_verifier_control(void *operation_context, size_t place) {
    p521_scalar scalar;
    timing_scalar(&scalar, (const p521_timing_inputs *)operation_context, place);
    p521_jacobian_point product;
    p521_multiply_generator_public(&product, &scalar);
    timing_sink ^= product.x_numerator.limbs[0];
}

int main(int argument_count, char **arguments) {
    static timing_modules modules;
    p521_timing_inputs *inputs = &modules.inputs;
    size_t measurement_count = DUDECT_DEFAULT_MEASUREMENTS;
    uint64_t seed = DUDECT_SEED;
    if (!dudect_parse_arguments(argument_count, arguments, "constant_time", &measurement_count, &seed)) {
        return EXIT_FAILURE;
    }
    uint64_t random_state = seed;
    if (!timing_prepare_modules(&modules, &random_state)) {
        fprintf(stderr, "constant_time: the library refused the inputs of the trial\n");
        return EXIT_FAILURE;
    }
    const dudect_case cases[] = {
        {"k G for a secret k", 0, timing_put_secret, timing_multiply_generator, inputs},
        {"making a key from its bytes", 0, timing_put_secret, timing_make_key, inputs},
        {"k + e d modulo n", 0, timing_put_secret, timing_response, inputs},
        {"signing, without its verification", 0, timing_put_secret, timing_sign_parts, inputs},
        {"tweak: a secret key plus a number", 0, timing_put_secret_of_modules, timing_tweak, &modules},
        {"derivation: a hardened child", 0, timing_put_secret_of_modules, timing_derive, &modules},
        {"adaptor: a pre-signature, without its verification", 0, timing_put_secret_of_modules, timing_presign,
         &modules},
        {"musig2: the nonce of a member", 0, timing_put_secret_of_modules, timing_joint_nonce, &modules},
        {"musig2: the share of a member, without its verification", 0, timing_put_secret_of_modules, timing_joint_share,
         &modules},
        {"frost: the share a dealer gives", 0, timing_put_secret_of_modules, timing_deal, &modules},
        {"frost: the share a member keeps", 0, timing_put_secret_of_modules, timing_kept_share, &modules},
        {"frost: the nonce of a member", 0, timing_put_secret_of_modules, timing_shared_nonce, &modules},
        {"frost: the share of a member, without its verification", 0, timing_put_secret_of_modules, timing_shared_share,
         &modules},
        {"bip: signing, without its verification", 0, timing_put_secret_of_modules, timing_bip_sign_parts, &modules},
        {"control: the multiplication of verification", 1, timing_put_number_of_the_control, timing_verifier_control,
         inputs},
    };
    /* The shortest operation: what disturbs a time by little shows most there. */
    const dudect_case same_values = {"", 0, timing_put_same_values, timing_response, inputs};
    int is_sound = dudect_trial_is_sound(&same_values, measurement_count, seed);
    int has_failed = dudect_run_cases(cases, sizeof(cases) / sizeof(cases[0]), measurement_count, seed);
    return is_sound && !has_failed ? EXIT_SUCCESS : EXIT_FAILURE;
}
