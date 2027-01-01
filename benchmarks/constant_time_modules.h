/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The steps of the modules that touch a secret, for constant_time.c, which includes this file after the
 * library: a tweaked key, a derived one, an adaptor signature, and what a member of a joint or of a
 * threshold signature does. The verification of a result is left out: it reads public values only.
 *
 * The group, the session and the nonce of a member are made once, from a key drawn first: a step reads its
 * secret from the trial and everything else from here.
 */
#ifndef BENCHMARKS_CONSTANT_TIME_MODULES_H
#define BENCHMARKS_CONSTANT_TIME_MODULES_H

#include <stdio.h>
#include <string.h>

#include "constant_time_inputs.h"

#define TIMING_MEMBERS TIMING_DEALER_KEYS
#define TIMING_FIRST_MEMBER 1u
#define TIMING_HARDENED_INDEX P521_SCHNORR_HARDENED

static const unsigned char timing_message[] = "a fixed message of the timing test";
#define TIMING_MESSAGE_BYTES (sizeof(timing_message) - 1u)

/* What the steps read besides the secret. */
typedef struct timing_modules {
    p521_timing_inputs inputs;
    unsigned char tweak[P521_SCHNORR_TWEAK_BYTES];
    p521_schnorr_tree_place tree_place;
    p521_schnorr_secret_key member_keys[TIMING_MEMBERS];
    p521_schnorr_public_key members[TIMING_MEMBERS];
    unsigned char fresh[P521_SCHNORR_FROST_FRESH_BYTES];

    p521_schnorr_musig_group joint_group;
    p521_schnorr_musig_secret_nonce joint_nonce;
    unsigned char joint_public_nonces[TIMING_MEMBERS * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
    p521_schnorr_musig_session joint_session;

    p521_schnorr_frost_group shared_group;
    p521_schnorr_frost_key_share shares[TIMING_MEMBERS];
    p521_schnorr_frost_secret_nonce shared_nonce;
    p521_schnorr_frost_signer signers[TIMING_MEMBERS];
    p521_schnorr_frost_session shared_session;
} timing_modules;

static void timing_put_secret_of_modules(void *operation_context, size_t place, const dudect_content *content) {
    timing_modules *modules = (timing_modules *)operation_context;
    timing_put_secret(&modules->inputs, place, content);
}

static void timing_tweak(void *operation_context, size_t place) {
    const timing_modules *modules = (const timing_modules *)operation_context;
    p521_schnorr_secret_key tweaked;
    p521_schnorr_status status = p521_tweak_secret_key(&tweaked, timing_key(&modules->inputs, place), modules->tweak);
    timing_sink ^= tweaked.internal_secret_words[0] ^ (uint64_t)status;
}

static void timing_derive(void *operation_context, size_t place) {
    const timing_modules *modules = (const timing_modules *)operation_context;
    p521_schnorr_extended_secret_key key;
    p521_secret_key_copy(&key.internal_secret_key, timing_key(&modules->inputs, place));
    p521_place_copy(&key.internal_place, &modules->tree_place);
    p521_place_copy(&key.internal_place_again, &modules->tree_place);
    static const uint32_t path[1] = {TIMING_HARDENED_INDEX};
    size_t position = 0;
    p521_schnorr_status status = p521_walk_secret(&key, path, 1u, &position);
    timing_sink ^= key.internal_secret_key.internal_secret_words[0] ^ (uint64_t)status;
}

static void timing_presign(void *operation_context, size_t place) {
    const timing_modules *modules = (const timing_modules *)operation_context;
    const p521_byte_span message = {timing_message, TIMING_MESSAGE_BYTES};
    /* The public key is the one of the first member whatever the secret: it is only hashed here. */
    const p521_adaptor_statement statement = {&modules->members[0], &message, &modules->members[1]};
    p521_signature_parts parts;
    p521_schnorr_status status =
        p521_presign_parts(&parts, timing_key(&modules->inputs, place), &statement, modules->fresh);
    timing_sink ^= (uint64_t)parts.response[1] ^ (uint64_t)status;
}

static void timing_joint_nonce(void *operation_context, size_t place) {
    const timing_modules *modules = (const timing_modules *)operation_context;
    const p521_byte_span message = {timing_message, TIMING_MESSAGE_BYTES};
    const p521_musig_nonce_request request = {timing_key(&modules->inputs, place), &modules->joint_group, &message,
                                              modules->fresh};
    p521_schnorr_musig_secret_nonce nonce;
    p521_schnorr_status status = p521_musig_draw_nonce(&nonce, &request);
    timing_sink ^= nonce.internal_first_words[0] ^ (uint64_t)status;
}

static void timing_joint_share(void *operation_context, size_t place) {
    const timing_modules *modules = (const timing_modules *)operation_context;
    p521_scalar share;
    p521_schnorr_status status = p521_musig_respond(&share, &modules->joint_session, 0, &modules->joint_nonce,
                                                    timing_key(&modules->inputs, place));
    timing_sink ^= share.limbs[0] ^ (uint64_t)status;
}

/* The share of the first member, from the two keys that the dealer drew. */
static void timing_deal(void *operation_context, size_t place) {
    const timing_modules *modules = (const timing_modules *)operation_context;
    unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_frost_evaluate(secret_share, modules->inputs.secrets[place].keys, TIMING_MEMBERS,
                                                     TIMING_FIRST_MEMBER, &detail);
    timing_sink ^= (uint64_t)secret_share[1] ^ (uint64_t)status;
}

/* The share of the first member, with the secret of the measurement in it. */
static void timing_share_of(p521_schnorr_frost_key_share *share, const timing_modules *modules, size_t place) {
    memcpy(share, &modules->shares[0], sizeof(*share));
    p521_secret_key_copy(&share->internal_secret_share, timing_key(&modules->inputs, place));
}

static void timing_shared_nonce(void *operation_context, size_t place) {
    const timing_modules *modules = (const timing_modules *)operation_context;
    p521_schnorr_frost_key_share share;
    timing_share_of(&share, modules, place);
    p521_schnorr_frost_secret_nonce nonce;
    p521_schnorr_status status = p521_frost_draw_nonce(&nonce, &share, modules->fresh);
    timing_sink ^= nonce.internal_hiding_words[0] ^ (uint64_t)status;
}

static void timing_shared_share(void *operation_context, size_t place) {
    const timing_modules *modules = (const timing_modules *)operation_context;
    p521_schnorr_frost_key_share share;
    timing_share_of(&share, modules, place);
    p521_scalar made;
    p521_frost_respond(&made, &modules->shared_session, 0, &modules->shared_nonce, &share);
    timing_sink ^= made.limbs[0];
}

static void timing_kept_share(void *operation_context, size_t place) {
    const timing_modules *modules = (const timing_modules *)operation_context;
    p521_schnorr_frost_key_share share;
    timing_share_of(&share, modules, place);
    unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    p521_schnorr_status status = p521_frost_write_secret_share(secret_share, &share);
    timing_sink ^= (uint64_t)secret_share[1] ^ (uint64_t)status;
}

/* ---- What the steps read. */

/* The random bytes of a member: wiped by the function that receives them, so written again each time. */
static void timing_fill_fresh(unsigned char *fresh, size_t length, unsigned char first) {
    for (size_t i = 0; i < length; i++) {
        fresh[i] = (unsigned char)(first + i);
    }
}

/* A joint signature of two members, up to the share of the first one. */
static int timing_prepare_joint(timing_modules *modules) {
    if (p521_schnorr_musig_group_from_keys(&modules->joint_group, modules->members, TIMING_MEMBERS, NULL) !=
        P521_SCHNORR_OK) {
        return 0;
    }
    for (size_t member = 0; member < TIMING_MEMBERS; member++) {
        unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES];
        timing_fill_fresh(fresh, sizeof(fresh), (unsigned char)(1u + member));
        p521_schnorr_musig_secret_nonce nonce;
        if (p521_schnorr_musig_nonce_generate(&nonce, &modules->member_keys[member], &modules->joint_group,
                                              timing_message, TIMING_MESSAGE_BYTES, fresh, NULL) != P521_SCHNORR_OK) {
            return 0;
        }
        p521_schnorr_musig_public_nonce(&nonce,
                                        &modules->joint_public_nonces[member * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES]);
        if (member == 0) {
            memcpy(&modules->joint_nonce, &nonce, sizeof(nonce));
        }
    }
    return p521_schnorr_musig_session_start(&modules->joint_session, &modules->joint_group,
                                            modules->joint_public_nonces, TIMING_MEMBERS, timing_message,
                                            TIMING_MESSAGE_BYTES, NULL) == P521_SCHNORR_OK;
}

/* A key shared by two members, which their dealer draws, and a signature up to the share of the first one. */
static int timing_prepare_shared(timing_modules *modules) {
    if (p521_schnorr_frost_group_from_commitment(&modules->shared_group, modules->members, TIMING_MEMBERS, NULL) !=
        P521_SCHNORR_OK) {
        return 0;
    }
    for (size_t member = 0; member < TIMING_MEMBERS; member++) {
        uint16_t identifier = (uint16_t)(TIMING_FIRST_MEMBER + member);
        unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
        unsigned char fresh[P521_SCHNORR_FROST_FRESH_BYTES];
        timing_fill_fresh(fresh, sizeof(fresh), (unsigned char)(1u + member));
        p521_schnorr_frost_secret_nonce nonce;
        if (p521_schnorr_frost_deal_share(secret_share, modules->member_keys, TIMING_MEMBERS, identifier, NULL) !=
                P521_SCHNORR_OK ||
            p521_schnorr_frost_key_share_accept(&modules->shares[member], &modules->shared_group, identifier,
                                                secret_share, NULL) != P521_SCHNORR_OK ||
            p521_schnorr_frost_nonce_generate(&nonce, &modules->shares[member], fresh, NULL) != P521_SCHNORR_OK) {
            return 0;
        }
        modules->signers[member].identifier = identifier;
        p521_schnorr_frost_public_nonce(&nonce, modules->signers[member].public_nonce);
        if (member == 0) {
            memcpy(&modules->shared_nonce, &nonce, sizeof(nonce));
        }
    }
    return p521_schnorr_frost_session_start(&modules->shared_session, &modules->shared_group, modules->signers,
                                            TIMING_MEMBERS, timing_message, TIMING_MESSAGE_BYTES,
                                            NULL) == P521_SCHNORR_OK;
}

/* Signing in the format of the draft BIP, without its verification. */
static void timing_bip_sign_parts(void *operation_context, size_t place) {
    const timing_modules *modules = (const timing_modules *)operation_context;
    static const unsigned char message[] = "a fixed message of the timing test";
    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {7u};
    const p521_byte_span message_span = {message, sizeof(message) - 1u};
    p521_signature_parts parts;
    p521_affine_point nonce_point;
    p521_schnorr_status status =
        p521_bip_sign_parts(&parts, &nonce_point, timing_key(&modules->inputs, place), &message_span, auxiliary);
    timing_sink ^= (uint64_t)parts.response[1] ^ (uint64_t)status;
}

/* Returns 0 when a step of the preparation is refused: the trial would then time a refusal. */
static int timing_prepare_modules(timing_modules *modules, uint64_t *random_state) {
    timing_prepare(&modules->inputs, random_state);
    for (size_t member = 0; member < TIMING_MEMBERS; member++) {
        unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES];
        timing_draw_key(&modules->member_keys[member], bytes, random_state);
        p521_public_key_copy(&modules->members[member], &modules->member_keys[member].internal_public_key);
    }
    timing_fill_fresh(modules->fresh, sizeof(modules->fresh), 1u);
    memset(modules->tweak, 0, sizeof(modules->tweak));
    timing_fill_fresh(&modules->tweak[1], sizeof(modules->tweak) - 1u, 3u);
    p521_place_zero(&modules->tree_place);
    return timing_prepare_joint(modules) && timing_prepare_shared(modules);
}

#endif
