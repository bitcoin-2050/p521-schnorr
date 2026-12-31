/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * A key and a number, added: what the tweaks, the derivation and the joint keys all do. The number may be
 * a secret; the points are public. No module uses all of these functions: `inline` tells the compiler so.
 */
#ifndef P521_MODULE_KEY_ADDITION_H
#define P521_MODULE_KEY_ADDITION_H

#include "../generator_multiply.h"
#include "../verify.h"
#include "../wipe.h"
#include "affine_form.h"

static inline void p521_public_key_copy(p521_schnorr_public_key *copy, const p521_schnorr_public_key *public_key) {
    p521_copy_words(copy->internal_x_words, public_key->internal_x_words, P521_LIMB_COUNT);
    p521_copy_words(copy->internal_y_words, public_key->internal_y_words, P521_LIMB_COUNT);
    p521_copy_bytes(copy->internal_encoding, public_key->internal_encoding, P521_POINT_BYTES);
}

static inline void p521_secret_key_copy(p521_schnorr_secret_key *copy, const p521_schnorr_secret_key *secret_key) {
    p521_copy_words(copy->internal_secret_words, secret_key->internal_secret_words, P521_LIMB_COUNT);
    p521_public_key_copy(&copy->internal_public_key, &secret_key->internal_public_key);
}

/* The point of a public key whose bytes are hashed. A key keeps both: this refuses one whose bytes are no longer those
 * of its point, which would be the key of nobody. */
static inline p521_schnorr_status p521_open_public_key(p521_affine_point *point,
                                                       const p521_schnorr_public_key *public_key) {
    if (!p521_public_key_point(point, public_key)) {
        return P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE;
    }
    unsigned char encoding[P521_POINT_BYTES];
    p521_encode_point(encoding, point);
    int is_whole = p521_compare_public_bytes(encoding, public_key->internal_encoding, P521_POINT_BYTES) == 0;
    return is_whole ? P521_SCHNORR_OK : P521_SCHNORR_COMPUTATION_FAULT;
}

/* The same check for the public part of a secret key. One that was cleared holds zeroes. */
static inline p521_schnorr_status p521_check_public_part(const p521_schnorr_secret_key *secret_key) {
    p521_affine_point point;
    if (p521_open_public_key(&point, &secret_key->internal_public_key) == P521_SCHNORR_OK) {
        return P521_SCHNORR_OK;
    }
    int is_empty = p521_field_is_zero(&point.x_coordinate) && p521_field_is_zero(&point.y_coordinate);
    return is_empty ? P521_SCHNORR_SECRET_KEY_ZERO : P521_SCHNORR_COMPUTATION_FAULT;
}

/* P + t G. Returns `nothing_left` for infinity, which has no key. */
static inline p521_schnorr_status p521_point_plus_multiple(p521_affine_point *sum, const p521_affine_point *point,
                                                           const p521_scalar *scalar,
                                                           p521_schnorr_status nothing_left) {
    if (p521_scalar_is_zero(scalar)) {
        p521_affine_copy(sum, point);
        return P521_SCHNORR_OK;
    }
    p521_affine_point multiple;
    if (!p521_multiply_generator_secret(&multiple, scalar)) {
        return P521_SCHNORR_COMPUTATION_FAULT;
    }
    p521_jacobian_point running;
    p521_affine_to_jacobian(&running, point);
    p521_jacobian_add_affine_checked(&running, &running, &multiple);
    return p521_jacobian_to_affine(sum, &running) ? P521_SCHNORR_OK : nothing_left;
}

/* The secret of a key, or 0 for a key that was cleared or never read. */
static inline int p521_secret_of_key(p521_scalar *secret, const p521_schnorr_secret_key *secret_key) {
    p521_copy_words(secret->limbs, secret_key->internal_secret_words, P521_LIMB_COUNT);
    return !p521_scalar_is_zero(secret);
}

/* Whether each word of a secret holds a number of the size it has, and nothing above it. */
static inline int p521_secret_words_fit(const p521_scalar *secret) {
    uint64_t extra_bits = secret->limbs[P521_TOP_LIMB] >> P521_TOP_LIMB_BITS;
    for (size_t i = 0; i < P521_TOP_LIMB; i++) {
        extra_bits |= secret->limbs[i] >> P521_LIMB_BITS;
    }
    return p521_mask_is_yes(p521_mask_if_zero(extra_bits));
}

/* The secret of a key that is about to be written, or that another key is made of. With a bit lost, what comes out would
 * be a good key, but another one, and nothing in it would say so: the public key is computed again from the secret, and
 * compared with the one that is kept. The caller wipes `secret`, after a refusal too. */
static inline p521_schnorr_status p521_open_secret_key(p521_scalar *secret, const p521_schnorr_secret_key *secret_key) {
    p521_schnorr_status status = p521_check_public_part(secret_key);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    p521_affine_point point;
    if (!p521_secret_of_key(secret, secret_key) || !p521_secret_words_fit(secret) ||
        !p521_multiply_generator_secret(&point, secret)) {
        return P521_SCHNORR_COMPUTATION_FAULT;
    }
    unsigned char encoding[P521_POINT_BYTES];
    p521_encode_point(encoding, &point);
    int is_its_secret =
        p521_compare_public_bytes(encoding, secret_key->internal_public_key.internal_encoding, P521_POINT_BYTES) == 0;
    return is_its_secret ? P521_SCHNORR_OK : P521_SCHNORR_COMPUTATION_FAULT;
}

/* The key of a secret number. Returns `nothing_left` for zero. A refusal leaves the key as it is. */
static inline p521_schnorr_status p521_make_secret_key(p521_schnorr_secret_key *secret_key, const p521_scalar *secret,
                                                       p521_schnorr_status nothing_left) {
    if (p521_scalar_is_zero(secret)) {
        return nothing_left;
    }
    p521_affine_point point;
    if (!p521_multiply_generator_secret(&point, secret)) {
        return P521_SCHNORR_COMPUTATION_FAULT;
    }
    p521_copy_words(secret_key->internal_secret_words, secret->limbs, P521_LIMB_COUNT);
    p521_public_key_set(&secret_key->internal_public_key, &point);
    return P521_SCHNORR_OK;
}

#endif
