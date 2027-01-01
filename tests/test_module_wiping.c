/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Which buffers the modules wipe, seen by the recorder of support/wipe_recorder.h. The build defines every
 * module for this program.
 *
 * A module hands its secrets to functions of the library that wipe their own copies, so "it was wiped" is
 * not enough: the tests count the calls that wiped a value, and taking one out changes the count.
 */
#include "support/wipe_recorder.h"

/* A key, and a number to add to it. */
typedef struct module_inputs {
    p521_scalar secret;
    p521_scalar tweak;
    unsigned char tweak_bytes[P521_SCALAR_BYTES];
    p521_schnorr_secret_key secret_key;
} module_inputs;

static void module_draw_inputs(test_context *context, module_inputs *inputs, uint64_t seed) {
    test_generator generator = {seed};
    unsigned char secret_bytes[P521_SCALAR_BYTES];
    test_random_scalar(&generator, &inputs->secret, secret_bytes);
    test_random_scalar(&generator, &inputs->tweak, inputs->tweak_bytes);
    CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&inputs->secret_key, secret_bytes, sizeof(secret_bytes), NULL),
                  P521_SCHNORR_OK);
}

/* The second group of 8 bytes: the first one of a draw loses its high bits on the way. */
static uint64_t module_second_word(const unsigned char *bytes) {
    uint64_t word = 0;
    memcpy(&word, &bytes[8], sizeof(word));
    return word;
}

/* The function that was called cleaned the stack itself, once, and no other did it in its place. Then starts a new
 * record. */
static void module_check_cleaned_by(test_context *context, const char *function_name) {
    int is_cleaned = test_was_cleaned_by(&function_name, 1u);
    CHECK(context, is_cleaned);
    if (!is_cleaned) {
        fprintf(stderr, "    does not clean the stack itself: %s\n", function_name);
    }
    test_start_record();
}

/* ---- The tweaks. */

static void test_derived_the_hash_of_a_commitment_is_wiped(test_context *context) {
    module_inputs inputs;
    module_draw_inputs(context, &inputs, TEST_SEED + 700u);
    const unsigned char *key = inputs.secret_key.internal_public_key.internal_encoding;
    const p521_byte_span data = {inputs.tweak_bytes, sizeof(inputs.tweak_bytes)};
    const p521_byte_span fields[2] = {{key, P521_POINT_BYTES}, {data.bytes, data.length_bytes}};
    unsigned char draw[P521_SCALAR_DRAW_BYTES];
    test_start_record();
    p521_hash_fields_of_profile(&P521_TWEAK_PROFILE_ID, &P521_COMMITMENT_TAG, fields, 2u, draw, sizeof(draw));
    size_t wipes_of_the_hash = test_count_wipes_of(module_second_word(draw));
    p521_scalar tweak;
    test_start_record();
    p521_commitment_tweak(&tweak, key, &data);
    CHECK_INTEGER(context, test_count_wipes_of(module_second_word(draw)), wipes_of_the_hash + 1u);
}

/* The wipes of the sum by the functions of the library, in the same order. */
static size_t module_wipes_of_a_new_key(test_context *context, const p521_scalar *left, const p521_scalar *right) {
    p521_scalar sum;
    p521_affine_point point;
    test_start_record();
    p521_scalar_add(&sum, left, right);
    CHECK(context, p521_multiply_generator_secret(&point, &sum));
    return test_count_wipes_of(sum.limbs[0]);
}

static void test_derived_a_tweaked_secret_is_wiped(test_context *context) {
    module_inputs inputs;
    module_draw_inputs(context, &inputs, TEST_SEED + 701u);
    size_t wipes_of_the_library = module_wipes_of_a_new_key(context, &inputs.secret, &inputs.tweak);
    p521_scalar sum;
    p521_scalar_add(&sum, &inputs.secret, &inputs.tweak);
    p521_schnorr_secret_key result;
    test_start_record();
    CHECK_INTEGER(context, p521_add_tweak_to_secret_key(&result, &inputs.secret_key, &inputs.tweak), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(sum.limbs[0]), wipes_of_the_library + 1u);
}

/* A tweak, wiped once more than the steps of the function wipe it themselves. */
static void test_derived_a_raw_tweak_is_wiped(test_context *context) {
    module_inputs inputs;
    module_draw_inputs(context, &inputs, TEST_SEED + 702u);
    const p521_schnorr_public_key *public_key = &inputs.secret_key.internal_public_key;
    p521_scalar tweak;
    p521_affine_point point;
    p521_schnorr_secret_key result;

    test_start_record();
    CHECK_INTEGER(context, p521_read_raw_tweak(&tweak, inputs.tweak_bytes), P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_add_tweak_to_public_key(&point, public_key, &tweak), P521_SCHNORR_OK);
    size_t wipes_of_the_steps = test_count_wipes_of(inputs.tweak.limbs[0]);
    test_start_record();
    CHECK_INTEGER(context, p521_tweak_public_key(&point, public_key, inputs.tweak_bytes), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(inputs.tweak.limbs[0]), wipes_of_the_steps + 1u);

    test_start_record();
    CHECK_INTEGER(context, p521_read_raw_tweak(&tweak, inputs.tweak_bytes), P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_add_tweak_to_secret_key(&result, &inputs.secret_key, &tweak), P521_SCHNORR_OK);
    wipes_of_the_steps = test_count_wipes_of(inputs.tweak.limbs[0]);
    test_start_record();
    CHECK_INTEGER(context, p521_tweak_secret_key(&result, &inputs.secret_key, inputs.tweak_bytes), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(inputs.tweak.limbs[0]), wipes_of_the_steps + 1u);
}

static void test_derived_the_tweak_of_a_commitment_is_wiped(test_context *context) {
    module_inputs inputs;
    module_draw_inputs(context, &inputs, TEST_SEED + 703u);
    const p521_schnorr_public_key *public_key = &inputs.secret_key.internal_public_key;
    const p521_byte_span data = {inputs.tweak_bytes, sizeof(inputs.tweak_bytes)};
    p521_scalar tweak;
    p521_affine_point point;
    p521_schnorr_secret_key result;

    test_start_record();
    p521_commitment_tweak(&tweak, public_key->internal_encoding, &data);
    CHECK_INTEGER(context, p521_add_tweak_to_public_key(&point, public_key, &tweak), P521_SCHNORR_OK);
    size_t wipes_of_the_steps = test_count_wipes_of(tweak.limbs[0]);
    test_start_record();
    CHECK_INTEGER(context, p521_commit_public_key(&point, public_key, &data), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(tweak.limbs[0]), wipes_of_the_steps + 1u);

    test_start_record();
    p521_commitment_tweak(&tweak, public_key->internal_encoding, &data);
    CHECK_INTEGER(context, p521_add_tweak_to_secret_key(&result, &inputs.secret_key, &tweak), P521_SCHNORR_OK);
    wipes_of_the_steps = test_count_wipes_of(tweak.limbs[0]);
    test_start_record();
    CHECK_INTEGER(context, p521_commit_secret_key(&result, &inputs.secret_key, &data), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(tweak.limbs[0]), wipes_of_the_steps + 1u);
}

static void test_derived_each_tweak_cleans_the_stack_itself(test_context *context) {
    module_inputs inputs;
    module_draw_inputs(context, &inputs, TEST_SEED + 724u);
    const p521_schnorr_public_key *public_key = &inputs.secret_key.internal_public_key;
    p521_schnorr_public_key public_result;
    p521_schnorr_secret_key secret_result;
    test_start_record();
    CHECK_INTEGER(
        context,
        p521_schnorr_public_key_commit(&public_result, public_key, inputs.tweak_bytes, P521_SCALAR_BYTES, NULL),
        P521_SCHNORR_OK);
    module_check_cleaned_by(context, "p521_schnorr_public_key_commit");
    CHECK_INTEGER(
        context,
        p521_schnorr_secret_key_commit(&secret_result, &inputs.secret_key, inputs.tweak_bytes, P521_SCALAR_BYTES, NULL),
        P521_SCHNORR_OK);
    module_check_cleaned_by(context, "p521_schnorr_secret_key_commit");
    CHECK_INTEGER(context, p521_schnorr_public_key_add_raw_tweak(&public_result, public_key, inputs.tweak_bytes, NULL),
                  P521_SCHNORR_OK);
    module_check_cleaned_by(context, "p521_schnorr_public_key_add_raw_tweak");
    CHECK_INTEGER(context,
                  p521_schnorr_secret_key_add_raw_tweak(&secret_result, &inputs.secret_key, inputs.tweak_bytes, NULL),
                  P521_SCHNORR_OK);
    module_check_cleaned_by(context, "p521_schnorr_secret_key_add_raw_tweak");
}

/* A number that is refused may be a good one with a mistake: it is not kept either. */
static void test_breaking_a_refused_tweak_is_wiped(test_context *context) {
    module_inputs inputs;
    module_draw_inputs(context, &inputs, TEST_SEED + 704u);
    inputs.tweak_bytes[0] |= 0x04u;
    p521_scalar tweak;
    p521_schnorr_secret_key result;
    test_start_record();
    CHECK_INTEGER(context, p521_read_raw_tweak(&tweak, inputs.tweak_bytes), P521_SCHNORR_TWEAK_NOT_BELOW_ORDER);
    CHECK(context, p521_scalar_is_zero(&tweak));
    CHECK(context, test_was_wiped(inputs.tweak.limbs[0]));
    CHECK_INTEGER(context, p521_tweak_secret_key(&result, &inputs.secret_key, inputs.tweak_bytes),
                  P521_SCHNORR_TWEAK_NOT_BELOW_ORDER);
}

/* ---- The key derivation. */

static void module_make_root(test_context *context, p521_schnorr_extended_secret_key *root, uint64_t number) {
    test_generator generator = {number};
    unsigned char seed[P521_SCHNORR_SEED_MAX_BYTES];
    test_fill(&generator, seed, sizeof(seed));
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_from_seed(root, seed, sizeof(seed), NULL), P521_SCHNORR_OK);
}

static void test_derived_the_hash_of_a_node_is_wiped(test_context *context) {
    static const unsigned char seed[P521_SCHNORR_SEED_MIN_BYTES] = {3u};
    const p521_byte_span input = {seed, sizeof(seed)};
    unsigned char stream[P521_SCALAR_DRAW_BYTES + P521_SCHNORR_CHAIN_CODE_BYTES];
    test_start_record();
    p521_hash_fields(&P521_MASTER_TAG, &input, 1u, stream, sizeof(stream));
    uint64_t word = module_second_word(stream);
    size_t wipes_of_the_hash = test_count_wipes_of(word);
    p521_derived_node node;
    test_start_record();
    p521_derive_node(&node, &P521_MASTER_TAG, &input, 1u);
    CHECK_INTEGER(context, test_count_wipes_of(word), wipes_of_the_hash + 1u);

    /* The root keeps the node in its workspace, and wipes it with the secret. */
    p521_schnorr_extended_secret_key root;
    test_start_record();
    CHECK_INTEGER(context, p521_root_of_seed(&root, &input), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(word), wipes_of_the_hash + 2u);
}

static void test_derived_the_numbers_of_a_child_are_wiped(test_context *context) {
    static const uint32_t indexes[2] = {5u, P521_SCHNORR_HARDENED + 5u};
    for (size_t i = 0; i < 2u; i++) {
        p521_schnorr_extended_secret_key parent;
        module_make_root(context, &parent, TEST_SEED + 705u);
        p521_scalar secret;
        CHECK(context, p521_secret_of_key(&secret, &parent.internal_secret_key));
        unsigned char secret_bytes[P521_SCALAR_BYTES];
        p521_scalar_to_bytes(secret_bytes, &secret);
        const unsigned char *hashed_key =
            i == 0 ? parent.internal_secret_key.internal_public_key.internal_encoding : secret_bytes;

        p521_derived_node node;
        p521_scalar tweak;
        test_start_record();
        p521_derive_child_node(&node, &parent.internal_place, hashed_key, indexes[i]);
        uint64_t word = module_second_word(node.draw);
        p521_scalar_from_draw(&tweak, node.draw);
        size_t wipes_of_the_steps = test_count_wipes_of(word);
        test_start_record();
        CHECK_INTEGER(context, p521_descend_secret(&parent, indexes[i]), P521_SCHNORR_OK);
        CHECK_INTEGER(context, test_count_wipes_of(word), wipes_of_the_steps + 1u);
        /* The same call wipes the number added and the bytes of the parent. */
        CHECK(context, test_was_wiped(tweak.limbs[0]));
        CHECK(context, test_was_wiped(module_second_word(secret_bytes)));
    }
}

static void test_derived_walking_writing_and_clearing_wipe_the_secret(test_context *context) {
    p521_schnorr_extended_secret_key key;
    module_make_root(context, &key, TEST_SEED + 706u);
    p521_scalar secret;
    CHECK(context, p521_secret_of_key(&secret, &key.internal_secret_key));
    unsigned char secret_bytes[P521_SCALAR_BYTES];
    p521_scalar_to_bytes(secret_bytes, &secret);
    size_t position = 0;
    test_start_record();
    CHECK_INTEGER(context, p521_walk_secret(&key, NULL, 0, &position), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(secret.limbs[0]), 1u);

    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    test_start_record();
    CHECK_INTEGER(context, p521_write_secret_envelope(bytes, &key), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(secret.limbs[0]), 1u);
    CHECK_INTEGER(context, test_count_wipes_of(module_second_word(secret_bytes)), 1u);

    uint64_t chain_code_word = module_second_word(key.internal_place.internal_chain_code);
    test_start_record();
    p521_schnorr_extended_secret_key_clear(&key);
    CHECK_INTEGER(context, test_count_wipes_of(secret.limbs[0]), 1u);
    CHECK_INTEGER(context, test_count_wipes_of(chain_code_word), 1u);
    CHECK_INTEGER(context, test_nonzero_length(&key, sizeof(key)), 0);
}

static void test_derived_each_step_of_a_tree_cleans_the_stack_itself(test_context *context) {
    static const unsigned char seed[P521_SCHNORR_SEED_MIN_BYTES] = {7u};
    static const uint32_t path[1] = {P521_SCHNORR_HARDENED};
    p521_schnorr_extended_secret_key root;
    p521_schnorr_extended_secret_key result;
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    test_start_record();
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_from_seed(&root, seed, sizeof(seed), NULL),
                  P521_SCHNORR_OK);
    module_check_cleaned_by(context, "p521_schnorr_extended_secret_key_from_seed");
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&result, &root, path, 1u, NULL), P521_SCHNORR_OK);
    module_check_cleaned_by(context, "p521_schnorr_extended_secret_key_derive");
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_serialize(&root, bytes, NULL), P521_SCHNORR_OK);
    module_check_cleaned_by(context, "p521_schnorr_extended_secret_key_serialize");
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_parse(&result, bytes, sizeof(bytes), NULL),
                  P521_SCHNORR_OK);
    module_check_cleaned_by(context, "p521_schnorr_extended_secret_key_parse");
}

/* The chain code is read before a root that has a parent is refused. */
static void test_breaking_a_refused_extended_key_is_cleaned_from_the_stack(test_context *context) {
    p521_schnorr_extended_secret_key key;
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    module_make_root(context, &key, TEST_SEED + 725u);
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_serialize(&key, bytes, NULL), P521_SCHNORR_OK);
    bytes[P521_ENVELOPE_INDEX_AT] = 1u;
    test_start_record();
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_parse(&key, bytes, sizeof(bytes), NULL),
                  P521_SCHNORR_EXTENDED_KEY_ROOT_WITH_A_PARENT);
    module_check_cleaned_by(context, "p521_schnorr_extended_secret_key_parse");
    CHECK_INTEGER(context, test_nonzero_length(&key, sizeof(key)), 0);
}

/* ---- The joint signatures. */

/* Two members ready to sign. The session points to the other fields. */
typedef struct module_ceremony {
    p521_schnorr_secret_key secret_keys[2];
    p521_schnorr_public_key public_keys[2];
    p521_schnorr_musig_secret_nonce secret_nonces[2];
    unsigned char public_nonces[2u * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
    p521_schnorr_musig_group group;
    p521_schnorr_musig_session session;
} module_ceremony;

static void module_open_ceremony(test_context *context, module_ceremony *ceremony, uint64_t seed) {
    test_generator generator = {seed};
    for (size_t i = 0; i < 2u; i++) {
        test_random_key(context, &generator, &ceremony->secret_keys[i]);
        p521_public_key_copy(&ceremony->public_keys[i], &ceremony->secret_keys[i].internal_public_key);
        unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES];
        test_fill(&generator, fresh, sizeof(fresh));
        CHECK_INTEGER(context,
                      p521_schnorr_musig_nonce_generate_before_group(&ceremony->secret_nonces[i],
                                                                     &ceremony->secret_keys[i], fresh, NULL),
                      P521_SCHNORR_OK);
        p521_schnorr_musig_public_nonce(&ceremony->secret_nonces[i],
                                        &ceremony->public_nonces[i * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES]);
    }
    CHECK_INTEGER(context, p521_schnorr_musig_group_from_keys(&ceremony->group, ceremony->public_keys, 2u, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_musig_session_start(&ceremony->session, &ceremony->group, ceremony->public_nonces, 2u,
                                                   NULL, 0, NULL),
                  P521_SCHNORR_OK);
}

static void test_derived_the_values_a_nonce_is_drawn_from_are_wiped(test_context *context) {
    module_inputs inputs;
    module_draw_inputs(context, &inputs, TEST_SEED + 708u);
    static const unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES] = {5u};
    const p521_musig_nonce_request request = {&inputs.secret_key, NULL, NULL, fresh};
    unsigned char secret_bytes[P521_SCALAR_BYTES];
    p521_scalar_to_bytes(secret_bytes, &inputs.secret);
    p521_schnorr_musig_secret_nonce secret_nonce;
    test_start_record();
    CHECK_INTEGER(context, p521_musig_draw_nonce(&secret_nonce, &request), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(inputs.secret.limbs[0]), 1u);
    CHECK(context, test_was_wiped(module_second_word(secret_bytes)));

    /* The second scalar is the one that the workspace still holds at the end. */
    p521_scalar second_nonce;
    p521_affine_point point;
    p521_copy_words(second_nonce.limbs, secret_nonce.internal_second_words, P521_LIMB_COUNT);
    size_t wipes_of_the_draw = test_count_wipes_of(second_nonce.limbs[0]);
    test_start_record();
    CHECK(context, p521_multiply_generator_secret(&point, &second_nonce));
    CHECK(context, wipes_of_the_draw > test_count_wipes_of(second_nonce.limbs[0]));
}

static void test_derived_the_parts_of_a_share_are_wiped(test_context *context) {
    module_ceremony ceremony;
    module_open_ceremony(context, &ceremony, TEST_SEED + 709u);
    p521_scalar first_nonce;
    p521_copy_words(first_nonce.limbs, ceremony.secret_nonces[0].internal_first_words, P521_LIMB_COUNT);
    p521_scalar share;
    test_start_record();
    CHECK_INTEGER(
        context, p521_musig_respond(&share, &ceremony.session, 0, &ceremony.secret_nonces[0], &ceremony.secret_keys[0]),
        P521_SCHNORR_OK);
    /* Nothing else than its workspace holds the first nonce. */
    CHECK_INTEGER(context, test_count_wipes_of(first_nonce.limbs[0]), 1u);

    p521_schnorr_status cause = P521_SCHNORR_OK;
    test_start_record();
    CHECK_INTEGER(
        context,
        p521_musig_make_share(&share, &ceremony.session, &ceremony.secret_nonces[0], &ceremony.secret_keys[0], &cause),
        P521_SCHNORR_OK);
    size_t wipes_of_the_steps = test_count_wipes_of(share.limbs[0]);
    unsigned char share_bytes[P521_SCHNORR_MUSIG_SHARE_BYTES];
    test_start_record();
    CHECK_INTEGER(context,
                  p521_schnorr_musig_sign_share(&ceremony.session, &ceremony.secret_nonces[0], &ceremony.secret_keys[0],
                                                share_bytes, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(share.limbs[0]), wipes_of_the_steps + 1u);
}

/* ---- The adaptor signatures. */

/* A pre-signature locked to the number of the inputs, and the signature it becomes. */
typedef struct module_exchange {
    p521_schnorr_secret_key lock;
    unsigned char presignature[P521_SCHNORR_PRESIGNATURE_BYTES];
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
} module_exchange;

static const unsigned char MODULE_AUXILIARY[P521_SCHNORR_AUXILIARY_BYTES] = {6u};

static void module_make_exchange(test_context *context, module_exchange *exchange, const module_inputs *inputs) {
    const p521_schnorr_public_key *signer = &inputs->secret_key.internal_public_key;
    CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&exchange->lock, inputs->tweak_bytes, P521_SCALAR_BYTES, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_adaptor_presign(&inputs->secret_key, NULL, 0, &exchange->lock.internal_public_key,
                                               MODULE_AUXILIARY, exchange->presignature, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_adaptor_complete(signer, NULL, 0, &exchange->lock, exchange->presignature,
                                                sizeof(exchange->presignature), exchange->signature, NULL),
                  P521_SCHNORR_OK);
}

/* The second group of 8 bytes of the number of a pre-signature. */
static uint64_t module_word_of_presignature(const module_exchange *exchange) {
    return module_second_word(&exchange->presignature[P521_POINT_BYTES]);
}

static void test_derived_making_a_presignature_wipes_its_secrets(test_context *context) {
    module_inputs inputs;
    module_exchange exchange;
    module_draw_inputs(context, &inputs, TEST_SEED + 710u);
    module_make_exchange(context, &exchange, &inputs);
    const p521_byte_span message = {NULL, 0};
    const p521_adaptor_statement statement = {&inputs.secret_key.internal_public_key, &message,
                                              &exchange.lock.internal_public_key};
    p521_decoded_signature made;
    p521_schnorr_status cause = P521_SCHNORR_OK;
    test_start_record();
    CHECK_INTEGER(context, p521_presign_and_verify(&made, &inputs.secret_key, &statement, MODULE_AUXILIARY, &cause),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(inputs.secret.limbs[0]), 1u);
    uint64_t word = module_word_of_presignature(&exchange);
    size_t wipes_of_the_steps = test_count_wipes_of(word);
    test_start_record();
    module_make_exchange(context, &exchange, &inputs);
    size_t wipes_of_everything = test_count_wipes_of(word);
    test_start_record();
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    CHECK_INTEGER(context,
                  p521_schnorr_adaptor_complete(&inputs.secret_key.internal_public_key, NULL, 0, &exchange.lock,
                                                exchange.presignature, sizeof(exchange.presignature), signature, NULL),
                  P521_SCHNORR_OK);
    size_t wipes_of_the_completion = test_count_wipes_of(word);
    /* The public function wipes the pre-signature it made once more than its steps. */
    CHECK_INTEGER(context, wipes_of_everything - wipes_of_the_completion, wipes_of_the_steps + 1u);
}

static void test_derived_completing_and_extracting_wipe_the_adaptor_secret(test_context *context) {
    module_inputs inputs;
    module_exchange exchange;
    module_draw_inputs(context, &inputs, TEST_SEED + 711u);
    module_make_exchange(context, &exchange, &inputs);
    const p521_schnorr_public_key *signer = &inputs.secret_key.internal_public_key;
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    test_start_record();
    CHECK_INTEGER(context,
                  p521_schnorr_adaptor_complete(signer, NULL, 0, &exchange.lock, exchange.presignature,
                                                sizeof(exchange.presignature), signature, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(inputs.tweak.limbs[0]), 1u);
    /* The completed number, which gives the secret to whoever has the pre-signature. */
    p521_signature_parts parts;
    p521_split_signature(&parts, signature);
    CHECK(context, test_was_wiped(module_second_word(parts.response)));

    /* What the making of a key wipes, and the difference once more. */
    p521_schnorr_secret_key found;
    test_start_record();
    CHECK_INTEGER(context, p521_make_secret_key(&found, &inputs.tweak, P521_SCHNORR_SECRET_KEY_ZERO), P521_SCHNORR_OK);
    size_t wipes_of_the_key = test_count_wipes_of(inputs.tweak.limbs[0]);
    test_start_record();
    CHECK_INTEGER(context,
                  p521_schnorr_adaptor_extract(&found, &exchange.lock.internal_public_key, exchange.presignature,
                                               sizeof(exchange.presignature), signature, sizeof(signature), NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(inputs.tweak.limbs[0]), wipes_of_the_key + 1u);
}

static void test_derived_writing_an_adaptor_secret_wipes_it(test_context *context) {
    module_inputs inputs;
    module_exchange exchange;
    module_draw_inputs(context, &inputs, TEST_SEED + 720u);
    module_make_exchange(context, &exchange, &inputs);
    unsigned char written_secret[P521_SCHNORR_SECRET_KEY_BYTES];
    test_start_record();
    CHECK_INTEGER(context, p521_write_adaptor_secret(written_secret, &exchange.lock), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(inputs.tweak.limbs[0]), 1u);
    CHECK_BYTES(context, written_secret, inputs.tweak_bytes, sizeof(written_secret));
}

/* ---- The threshold signatures. */

/* A key shared by two of three members, whose first two sign. The session points to the other fields. */
typedef struct module_sharing {
    p521_schnorr_secret_key dealer_keys[2];
    p521_schnorr_public_key commitment[2];
    p521_schnorr_frost_group group;
    unsigned char secret_shares[2][P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    p521_schnorr_frost_key_share key_shares[2];
    p521_schnorr_frost_secret_nonce secret_nonces[2];
    p521_schnorr_frost_signer signers[2];
    p521_schnorr_frost_session session;
} module_sharing;

static void module_share_a_key(test_context *context, module_sharing *sharing, uint64_t seed) {
    test_generator generator = {seed};
    for (size_t i = 0; i < 2u; i++) {
        test_random_key(context, &generator, &sharing->dealer_keys[i]);
        p521_public_key_copy(&sharing->commitment[i], &sharing->dealer_keys[i].internal_public_key);
    }
    CHECK_INTEGER(context, p521_schnorr_frost_group_from_commitment(&sharing->group, sharing->commitment, 2u, NULL),
                  P521_SCHNORR_OK);
    for (size_t i = 0; i < 2u; i++) {
        uint16_t identifier = (uint16_t)(i + 1u);
        unsigned char fresh[P521_SCHNORR_FROST_FRESH_BYTES];
        test_fill(&generator, fresh, sizeof(fresh));
        sharing->signers[i].identifier = identifier;
        CHECK_INTEGER(
            context,
            p521_schnorr_frost_deal_share(sharing->secret_shares[i], sharing->dealer_keys, 2u, identifier, NULL),
            P521_SCHNORR_OK);
        CHECK_INTEGER(context,
                      p521_schnorr_frost_key_share_accept(&sharing->key_shares[i], &sharing->group, identifier,
                                                          sharing->secret_shares[i], NULL),
                      P521_SCHNORR_OK);
        CHECK_INTEGER(
            context,
            p521_schnorr_frost_nonce_generate(&sharing->secret_nonces[i], &sharing->key_shares[i], fresh, NULL),
            P521_SCHNORR_OK);
        p521_schnorr_frost_public_nonce(&sharing->secret_nonces[i], sharing->signers[i].public_nonce);
    }
    CHECK_INTEGER(
        context,
        p521_schnorr_frost_session_start(&sharing->session, &sharing->group, sharing->signers, 2u, NULL, 0, NULL),
        P521_SCHNORR_OK);
}

static void test_derived_dealing_and_accepting_a_share_wipe_it(test_context *context) {
    static module_sharing sharing;
    module_share_a_key(context, &sharing, TEST_SEED + 712u);
    p521_scalar group_secret;
    p521_scalar secret_share;
    CHECK(context, p521_secret_of_key(&group_secret, &sharing.dealer_keys[0]));
    CHECK(context, p521_scalar_from_bytes(&secret_share, sharing.secret_shares[0]));

    /* The last coefficient that was read, and the value of the polynomial. */
    unsigned char dealt_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    p521_schnorr_error_detail detail;
    p521_scalar opened_key;
    test_start_record();
    CHECK_INTEGER(context, p521_open_secret_key(&opened_key, &sharing.dealer_keys[0]), P521_SCHNORR_OK);
    size_t wipes_of_the_check = test_count_wipes_of(group_secret.limbs[0]);
    test_start_record();
    CHECK_INTEGER(context, p521_frost_evaluate(dealt_share, sharing.dealer_keys, 2u, 1u, &detail), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(group_secret.limbs[0]), wipes_of_the_check + 1u);
    CHECK_INTEGER(context, test_count_wipes_of(secret_share.limbs[0]), 1u);

    p521_schnorr_secret_key made_key;
    test_start_record();
    CHECK_INTEGER(context, p521_make_secret_key(&made_key, &secret_share, P521_SCHNORR_SECRET_KEY_ZERO),
                  P521_SCHNORR_OK);
    size_t wipes_of_the_key = test_count_wipes_of(secret_share.limbs[0]);
    test_start_record();
    CHECK_INTEGER(context, p521_frost_read_secret_share(&made_key, &sharing.group, 1u, sharing.secret_shares[0]),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(secret_share.limbs[0]), wipes_of_the_key + 1u);
}

static void test_derived_writing_a_share_wipes_it(test_context *context) {
    static module_sharing sharing;
    module_share_a_key(context, &sharing, TEST_SEED + 719u);
    p521_scalar secret_share;
    CHECK(context, p521_scalar_from_bytes(&secret_share, sharing.secret_shares[0]));
    unsigned char written_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    p521_scalar opened_share;
    test_start_record();
    CHECK_INTEGER(context, p521_open_secret_key(&opened_share, &sharing.key_shares[0].internal_secret_share),
                  P521_SCHNORR_OK);
    size_t wipes_of_the_check = test_count_wipes_of(secret_share.limbs[0]);
    test_start_record();
    CHECK_INTEGER(context, p521_frost_write_secret_share(written_share, &sharing.key_shares[0]), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(secret_share.limbs[0]), wipes_of_the_check + 1u);
    CHECK_BYTES(context, written_share, sharing.secret_shares[0], sizeof(written_share));
}

static void test_derived_the_values_of_a_threshold_nonce_are_wiped(test_context *context) {
    static module_sharing sharing;
    module_share_a_key(context, &sharing, TEST_SEED + 713u);
    test_generator generator = {TEST_SEED + 714u};
    unsigned char fresh[P521_SCHNORR_FROST_FRESH_BYTES];
    test_fill(&generator, fresh, sizeof(fresh));
    p521_scalar secret_share;
    CHECK(context, p521_scalar_from_bytes(&secret_share, sharing.secret_shares[0]));
    p521_schnorr_frost_secret_nonce secret_nonce;
    test_start_record();
    CHECK_INTEGER(context, p521_frost_draw_nonce(&secret_nonce, &sharing.key_shares[0], fresh), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(secret_share.limbs[0]), 1u);
    /* The second half of the random bytes, in the string that was hashed. */
    CHECK(context, test_was_wiped(module_second_word(&fresh[P521_FROST_HALF_FRESH_BYTES])));
    /* The two halves together: with one of them, it gives the other. */
    uint64_t difference = module_second_word(fresh) ^ module_second_word(&fresh[P521_FROST_HALF_FRESH_BYTES]);
    CHECK_INTEGER(context, test_count_wipes_of(difference), 1u);
}

static void test_derived_the_parts_of_a_threshold_share_are_wiped(test_context *context) {
    static module_sharing sharing;
    module_share_a_key(context, &sharing, TEST_SEED + 715u);
    p521_scalar hiding_nonce;
    p521_copy_words(hiding_nonce.limbs, sharing.secret_nonces[0].internal_hiding_words, P521_LIMB_COUNT);
    p521_scalar share;
    test_start_record();
    p521_frost_respond(&share, &sharing.session, 0, &sharing.secret_nonces[0], &sharing.key_shares[0]);
    CHECK_INTEGER(context, test_count_wipes_of(hiding_nonce.limbs[0]), 1u);

    p521_schnorr_status cause = P521_SCHNORR_OK;
    test_start_record();
    CHECK_INTEGER(
        context,
        p521_frost_make_share(&share, &sharing.session, &sharing.secret_nonces[0], &sharing.key_shares[0], &cause),
        P521_SCHNORR_OK);
    size_t wipes_of_the_steps = test_count_wipes_of(share.limbs[0]);
    unsigned char share_bytes[P521_SCHNORR_FROST_SHARE_BYTES];
    test_start_record();
    CHECK_INTEGER(context,
                  p521_schnorr_frost_sign_share(&sharing.session, &sharing.secret_nonces[0], &sharing.key_shares[0],
                                                share_bytes, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(share.limbs[0]), wipes_of_the_steps + 1u);
}

static void test_derived_the_shares_of_a_creation_are_wiped(test_context *context) {
    static p521_schnorr_secret_key keys[2][2];
    static p521_schnorr_public_key commitments[2][2];
    static p521_schnorr_public_key group_commitment[2];
    p521_schnorr_frost_creation_terms terms = {{8u}, 2u, 2u};
    p521_schnorr_frost_contribution contributions[2];
    unsigned char dealt_shares[2u * P521_SCALAR_BYTES];
    test_generator generator = {TEST_SEED + 716u};
    for (size_t member = 0; member < 2u; member++) {
        for (size_t i = 0; i < 2u; i++) {
            test_random_key(context, &generator, &keys[member][i]);
            p521_public_key_copy(&commitments[member][i], &keys[member][i].internal_public_key);
        }
        contributions[member].commitment = commitments[member];
        CHECK_INTEGER(context,
                      p521_schnorr_frost_prove_possession(contributions[member].possession_proof, &terms,
                                                          (uint16_t)(member + 1u), keys[member], MODULE_AUXILIARY,
                                                          NULL),
                      P521_SCHNORR_OK);
        CHECK_INTEGER(
            context,
            p521_schnorr_frost_deal_share(&dealt_shares[member * P521_SCALAR_BYTES], keys[member], 2u, 1u, NULL),
            P521_SCHNORR_OK);
    }
    p521_schnorr_frost_creation creation;
    CHECK_INTEGER(context, p521_schnorr_frost_creation_start(&creation, &terms, contributions, group_commitment, NULL),
                  P521_SCHNORR_OK);
    p521_scalar first_share;
    p521_scalar total;
    CHECK(context, p521_scalar_from_bytes(&first_share, dealt_shares));
    CHECK(context, p521_scalar_from_bytes(&total, &dealt_shares[P521_SCALAR_BYTES]));
    test_start_record();
    p521_scalar_add(&total, &first_share, &total);
    size_t wipes_of_the_addition = test_count_wipes_of(total.limbs[0]);

    /* The share of one member: once more than reading it, for its copy, and once more for the key it made. */
    p521_schnorr_frost_group dealer_group;
    p521_schnorr_secret_key made_key;
    CHECK_INTEGER(context, p521_schnorr_frost_group_from_commitment(&dealer_group, commitments[0], 2u, NULL),
                  P521_SCHNORR_OK);
    test_start_record();
    CHECK_INTEGER(context, p521_frost_read_secret_share(&made_key, &dealer_group, 1u, dealt_shares), P521_SCHNORR_OK);
    size_t wipes_of_the_reading = test_count_wipes_of(first_share.limbs[0]);
    p521_scalar sum;
    p521_scalar_copy(&sum, &P521_SCALAR_ONE);
    test_start_record();
    CHECK_INTEGER(context, p521_frost_add_dealt_share(&sum, &creation, 0, 1u, dealt_shares), P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(first_share.limbs[0]), wipes_of_the_reading + 2u);

    p521_schnorr_error_detail detail;
    unsigned char secret_share[P521_SCALAR_BYTES];
    test_start_record();
    CHECK_INTEGER(context, p521_frost_sum_dealt_shares(secret_share, &creation, 1u, dealt_shares, &detail),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(total.limbs[0]), wipes_of_the_addition + 1u);

    /* The bytes of the sum, on their way to the share that is accepted. */
    unsigned char transcripts[2u * P521_SCHNORR_FROST_TRANSCRIPT_BYTES];
    p521_schnorr_frost_creation_transcript(&creation, transcripts);
    p521_schnorr_frost_creation_transcript(&creation, &transcripts[P521_SCHNORR_FROST_TRANSCRIPT_BYTES]);
    p521_schnorr_frost_key_share key_share;
    test_start_record();
    CHECK_INTEGER(context,
                  p521_schnorr_frost_creation_finish(&key_share, &creation, 1u, dealt_shares, transcripts, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(module_second_word(secret_share)), 1u);
    /* The stack is cleaned after the sum, and not by the acceptance alone, whose frame lies over the top of it. */
    static const char *const cleaning_functions[2] = {"p521_schnorr_frost_creation_finish",
                                                      "p521_schnorr_frost_key_share_accept"};
    CHECK(context, test_was_cleaned_by(cleaning_functions, 2u));
    /* The last member cheats: the share of the first one was added before. */
    dealt_shares[2u * P521_SCALAR_BYTES - 1u] ^= 1u;
    test_start_record();
    CHECK_INTEGER(context,
                  p521_schnorr_frost_creation_finish(&key_share, &creation, 1u, dealt_shares, transcripts, NULL),
                  P521_SCHNORR_FROST_DEALT_SHARE_DOES_NOT_MATCH);
    CHECK(context, test_was_cleaned_by(cleaning_functions, 1u));
}

/* ---- The format of the draft BIP. */

static uint64_t module_first_word(const void *bytes) {
    uint64_t word = 0;
    memcpy(&word, bytes, sizeof(word));
    return word;
}

/* The words of the schedule and the working variables, as they are after the last round. */
static void test_derived_sha256_wipes_what_it_computes(test_context *context) {
    test_generator generator = {TEST_SEED + 720u};
    p521_sha256_block block;
    test_fill(&generator, block.bytes, sizeof(block.bytes));
    uint32_t ring[P521_SHA256_BLOCK_WORDS];
    p521_sha256_block_words(ring, &block);
    for (size_t i = 0; i < 3u; i++) {
        p521_sha256_next_sixteen_words(ring);
    }
    p521_sha256_state state;
    p521_sha256_copy_state(&state, &P521_SHA256_INITIAL_STATE);
    test_start_record();
    p521_sha256_compress_block(&state, &block);
    uint32_t working[P521_SHA256_STATE_WORDS];
    for (size_t i = 0; i < P521_SHA256_STATE_WORDS; i++) {
        working[i] = state.words[i] - P521_SHA256_INITIAL_STATE.words[i];
    }
    CHECK_INTEGER(context, test_count_wipes_of(module_first_word(ring)), 1u);
    CHECK_INTEGER(context, test_count_wipes_of(module_first_word(working)), 1u);
}

/* The hash of the beginning, the one of the last ending and its answer: each of them gives bytes of the nonce. */
static void test_derived_an_expansion_wipes_its_hashes(test_context *context) {
    test_generator generator = {TEST_SEED + 721u};
    unsigned char input[P521_SCALAR_BYTES];
    test_fill(&generator, input, sizeof(input));
    const p521_byte_span inputs[1] = {{input, sizeof(input)}};
    p521_sha256 common;
    unsigned char number[P521_BIP_COUNTER_BYTES];
    p521_bip_start_hash(&common, &P521_BIP_NONCE_TAG);
    p521_bip_write_number(number, sizeof(input));
    p521_sha256_absorb(&common, number, sizeof(number));
    p521_sha256_absorb(&common, input, sizeof(input));
    p521_sha256 last = common;
    p521_bip_write_number(number, 2u);
    p521_sha256_absorb(&last, number, sizeof(number));
    unsigned char hash[P521_SHA256_BYTES];
    p521_sha256_finish(&last, hash);

    unsigned char output[P521_SCALAR_BYTES];
    test_start_record();
    p521_bip_expand(output, &P521_BIP_NONCE_TAG, inputs, 1u);
    CHECK_INTEGER(context, test_count_wipes_of(module_first_word(common.state.words)), 1u);
    CHECK_INTEGER(context, test_count_wipes_of(module_first_word(last.state.words)), 1u);
    CHECK_INTEGER(context, test_count_wipes_of(module_first_word(hash)), 1u);
}

/* The mask is wiped with the secret, the nonce and the response, that lie in the same place. */
static void test_derived_signing_for_the_bip_wipes_its_secrets(test_context *context) {
    module_inputs inputs;
    module_draw_inputs(context, &inputs, TEST_SEED + 722u);
    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {3u};
    const p521_byte_span message = {inputs.tweak_bytes, sizeof(inputs.tweak_bytes)};
    unsigned char public_key[P521_POINT_BYTES];
    p521_schnorr_bip_public_key_serialize(&inputs.secret_key.internal_public_key, public_key);
    const p521_byte_span mask_inputs[2] = {{auxiliary, sizeof(auxiliary)}, {public_key, sizeof(public_key)}};
    unsigned char mask[P521_SCALAR_BYTES];
    p521_bip_expand(mask, &P521_BIP_AUXILIARY_TAG, mask_inputs, 2u);

    p521_signature_parts parts;
    p521_affine_point nonce_point;
    test_start_record();
    CHECK_INTEGER(context, p521_bip_sign_parts(&parts, &nonce_point, &inputs.secret_key, &message, auxiliary),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, test_count_wipes_of(module_second_word(mask)), 1u);
}

/* With a good signature of the same nonce, a bad one gives the key. */
static void test_breaking_a_bad_signature_for_the_bip_is_wiped(test_context *context) {
    module_inputs inputs;
    module_draw_inputs(context, &inputs, TEST_SEED + 723u);
    inputs.secret_key.internal_secret_words[3] ^= 4u;
    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {4u};
    const p521_byte_span message = {inputs.tweak_bytes, sizeof(inputs.tweak_bytes)};
    p521_signature_parts parts;
    p521_affine_point nonce_point;
    CHECK_INTEGER(context, p521_bip_sign_parts(&parts, &nonce_point, &inputs.secret_key, &message, auxiliary),
                  P521_SCHNORR_OK);
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    test_start_record();
    CHECK_INTEGER(
        context,
        p521_schnorr_bip_sign(&inputs.secret_key, message.bytes, message.length_bytes, auxiliary, signature, NULL),
        P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
    CHECK_INTEGER(context, test_count_wipes_of(module_second_word(parts.response)), 1u);
}

static void test_derived_the_format_of_the_bip_wipes_its_key_and_cleans_the_stack_itself(test_context *context) {
    module_inputs inputs;
    module_draw_inputs(context, &inputs, TEST_SEED + 726u);
    unsigned char bytes[P521_SCALAR_BYTES];
    p521_copy_bytes(bytes, inputs.tweak_bytes, sizeof(bytes));
    bytes[0] = (unsigned char)(P521_BIP_CONTAINS_A_NUMBER | (bytes[0] << P521_BIP_NUMBER_HIGH_BIT_SHIFT));
    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {5u};
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_schnorr_secret_key secret_key;
    test_start_record();
    CHECK_INTEGER(context, p521_read_secret_key(&secret_key, inputs.tweak_bytes), P521_SCHNORR_OK);
    uint64_t word = module_second_word(inputs.tweak_bytes);
    size_t wipes_of_the_reading = test_count_wipes_of(word);
    test_start_record();
    CHECK_INTEGER(context, p521_schnorr_bip_secret_key_parse(&secret_key, bytes, sizeof(bytes), NULL), P521_SCHNORR_OK);
    /* Once more, for the same number in the encoding of the main header. */
    CHECK_INTEGER(context, test_count_wipes_of(word), wipes_of_the_reading + 1u);
    CHECK_BYTES(context, (const unsigned char *)secret_key.internal_secret_words,
                (const unsigned char *)inputs.tweak.limbs, sizeof(inputs.tweak.limbs));
    module_check_cleaned_by(context, "p521_schnorr_bip_secret_key_parse");
    CHECK_INTEGER(context, p521_schnorr_bip_sign(&secret_key, NULL, 0, auxiliary, signature, NULL), P521_SCHNORR_OK);
    module_check_cleaned_by(context, "p521_schnorr_bip_sign");
}

/* ---- The count itself. */

static void test_passing_the_count_is_of_calls_and_not_of_copies(test_context *context) {
    uint64_t words[3] = {UINT64_C(0x1122334455667788), UINT64_C(0x1122334455667788), UINT64_C(0x99aabbccddeeff00)};
    uint64_t again = words[0];
    test_start_record();
    p521_wipe(words, sizeof(words));
    CHECK_INTEGER(context, test_count_wipes_of(UINT64_C(0x1122334455667788)), 1u);
    p521_wipe(&again, sizeof(again));
    CHECK_INTEGER(context, test_count_wipes_of(UINT64_C(0x1122334455667788)), 2u);
    CHECK_INTEGER(context, test_count_wipes_of(UINT64_C(0x99aabbccddeeff00)), 1u);
}

/* Two halves of a word, wiped by two calls, are not that word. */
static void test_neutral_two_calls_do_not_make_a_word(test_context *context) {
    unsigned char bytes[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    uint64_t word = 0;
    memcpy(&word, bytes, sizeof(word));
    test_start_record();
    p521_wipe(bytes, 4u);
    p521_wipe(&bytes[4], 4u);
    CHECK_INTEGER(context, test_count_wipes_of(word), 0);
}

/* The other way round: a value that no call wiped is not found, whatever was wiped beside it. */
static void test_inverse_a_public_value_is_not_in_the_record(test_context *context) {
    module_inputs inputs;
    module_draw_inputs(context, &inputs, TEST_SEED + 707u);
    p521_schnorr_secret_key result;
    test_start_record();
    CHECK_INTEGER(context, p521_tweak_secret_key(&result, &inputs.secret_key, inputs.tweak_bytes), P521_SCHNORR_OK);
    CHECK(context, test_record_of_wipes.call_count > 0);
    const unsigned char *parent_key = inputs.secret_key.internal_public_key.internal_encoding;
    CHECK_INTEGER(context, test_count_wipes_of(module_second_word(parent_key)), 0);
}

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_the_count_is_of_calls_and_not_of_copies),
        TEST_CASE(test_breaking_a_refused_tweak_is_wiped),
        TEST_CASE(test_breaking_a_bad_signature_for_the_bip_is_wiped),
        TEST_CASE(test_breaking_a_refused_extended_key_is_cleaned_from_the_stack),
        TEST_CASE(test_neutral_two_calls_do_not_make_a_word),
        TEST_CASE(test_inverse_a_public_value_is_not_in_the_record),
        TEST_CASE(test_derived_the_hash_of_a_commitment_is_wiped),
        TEST_CASE(test_derived_a_tweaked_secret_is_wiped),
        TEST_CASE(test_derived_a_raw_tweak_is_wiped),
        TEST_CASE(test_derived_the_tweak_of_a_commitment_is_wiped),
        TEST_CASE(test_derived_each_tweak_cleans_the_stack_itself),
        TEST_CASE(test_derived_the_hash_of_a_node_is_wiped),
        TEST_CASE(test_derived_the_numbers_of_a_child_are_wiped),
        TEST_CASE(test_derived_walking_writing_and_clearing_wipe_the_secret),
        TEST_CASE(test_derived_each_step_of_a_tree_cleans_the_stack_itself),
        TEST_CASE(test_derived_the_values_a_nonce_is_drawn_from_are_wiped),
        TEST_CASE(test_derived_the_parts_of_a_share_are_wiped),
        TEST_CASE(test_derived_making_a_presignature_wipes_its_secrets),
        TEST_CASE(test_derived_completing_and_extracting_wipe_the_adaptor_secret),
        TEST_CASE(test_derived_writing_an_adaptor_secret_wipes_it),
        TEST_CASE(test_derived_dealing_and_accepting_a_share_wipe_it),
        TEST_CASE(test_derived_writing_a_share_wipes_it),
        TEST_CASE(test_derived_the_values_of_a_threshold_nonce_are_wiped),
        TEST_CASE(test_derived_the_parts_of_a_threshold_share_are_wiped),
        TEST_CASE(test_derived_the_shares_of_a_creation_are_wiped),
        TEST_CASE(test_derived_sha256_wipes_what_it_computes),
        TEST_CASE(test_derived_an_expansion_wipes_its_hashes),
        TEST_CASE(test_derived_signing_for_the_bip_wipes_its_secrets),
        TEST_CASE(test_derived_the_format_of_the_bip_wipes_its_key_and_cleans_the_stack_itself),
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("test_module_wiping", cases, TEST_CASE_COUNT(cases), filter);
}
