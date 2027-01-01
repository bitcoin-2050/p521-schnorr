/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The functions of p521_schnorr_tweak.h. The format is ours (docs/tweak.md):
 *
 *   t = the low 521 bits of D(66, "tweak/commitment", C(P), data), modulo n
 *   Q = P + t G        d' = d + t mod n
 *
 * D is the hash of transcript.h under the profile below. A tweak can come from data that is still
 * private, so it is handled as a secret everywhere.
 */
#ifndef P521_MODULE_TWEAK_H
#define P521_MODULE_TWEAK_H

#include "p521_schnorr_tweak.h"

#include "../transcript.h"
#include "key_addition.h"

static const p521_byte_span P521_TWEAK_PROFILE_ID = P521_SPAN_OF_LITERAL("bitcoin2050/p521-tweak/v1");
static const p521_byte_span P521_COMMITMENT_TAG = P521_SPAN_OF_LITERAL("tweak/commitment");

/* t, for the bytes of an internal key and some data. */
static void p521_commitment_tweak(p521_scalar *tweak, const unsigned char internal_key[P521_POINT_BYTES],
                                  const p521_byte_span *data) {
    const p521_byte_span inputs[2] = {{internal_key, P521_POINT_BYTES}, {data->bytes, data->length_bytes}};
    unsigned char draw[P521_SCALAR_DRAW_BYTES];
    p521_hash_fields_of_profile(&P521_TWEAK_PROFILE_ID, &P521_COMMITMENT_TAG, inputs, 2u, draw, sizeof(draw));
    p521_scalar_from_draw(tweak, draw);
    p521_wipe(draw, sizeof(draw));
}

/* Reads a tweak of the caller. */
static p521_schnorr_status p521_read_raw_tweak(p521_scalar *tweak, const unsigned char bytes[P521_SCALAR_BYTES]) {
    if (!p521_scalar_from_bytes(tweak, bytes)) {
        return P521_SCHNORR_TWEAK_NOT_BELOW_ORDER;
    }
    return P521_SCHNORR_OK;
}

/* Q = P + t G. */
static p521_schnorr_status p521_add_tweak_to_public_key(p521_affine_point *tweaked_point,
                                                        const p521_schnorr_public_key *public_key,
                                                        const p521_scalar *tweak) {
    p521_affine_point key_point;
    p521_schnorr_status status = p521_open_public_key(&key_point, public_key);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    if (p521_scalar_is_zero(tweak)) {
        return P521_SCHNORR_TWEAK_ZERO;
    }
    return p521_point_plus_multiple(tweaked_point, &key_point, tweak, P521_SCHNORR_TWEAK_CANCELS_THE_KEY);
}

/* d' = d + t, and its public key. */
static p521_schnorr_status p521_add_tweak_to_secret_key(p521_schnorr_secret_key *tweaked_key,
                                                        const p521_schnorr_secret_key *secret_key,
                                                        const p521_scalar *tweak) {
    p521_scalar secret;
    p521_schnorr_status status = p521_open_secret_key(&secret, secret_key);
    if (status == P521_SCHNORR_OK && p521_scalar_is_zero(tweak)) {
        status = P521_SCHNORR_TWEAK_ZERO;
    }
    if (status == P521_SCHNORR_OK) {
        p521_scalar_add(&secret, &secret, tweak);
        status = p521_make_secret_key(tweaked_key, &secret, P521_SCHNORR_TWEAK_CANCELS_THE_KEY);
    }
    p521_wipe(&secret, sizeof(secret));
    return status;
}

/* ---- Commitments. */

static P521_NEVER_INLINE p521_schnorr_status p521_commit_public_key(p521_affine_point *committed_point,
                                                                    const p521_schnorr_public_key *internal_key,
                                                                    const p521_byte_span *data) {
    p521_scalar tweak;
    p521_commitment_tweak(&tweak, internal_key->internal_encoding, data);
    p521_schnorr_status status = p521_add_tweak_to_public_key(committed_point, internal_key, &tweak);
    p521_wipe(&tweak, sizeof(tweak));
    return status;
}

static P521_NEVER_INLINE p521_schnorr_status p521_commit_secret_key(p521_schnorr_secret_key *committed_key,
                                                                    const p521_schnorr_secret_key *internal_key,
                                                                    const p521_byte_span *data) {
    p521_scalar tweak;
    p521_commitment_tweak(&tweak, internal_key->internal_public_key.internal_encoding, data);
    p521_schnorr_status status = p521_add_tweak_to_secret_key(committed_key, internal_key, &tweak);
    p521_wipe(&tweak, sizeof(tweak));
    return status;
}

/* ---- Raw tweaks. */

static P521_NEVER_INLINE p521_schnorr_status p521_tweak_public_key(p521_affine_point *tweaked_point,
                                                                   const p521_schnorr_public_key *public_key,
                                                                   const unsigned char bytes[P521_SCALAR_BYTES]) {
    p521_scalar tweak;
    p521_schnorr_status status = p521_read_raw_tweak(&tweak, bytes);
    if (status == P521_SCHNORR_OK) {
        status = p521_add_tweak_to_public_key(tweaked_point, public_key, &tweak);
    }
    p521_wipe(&tweak, sizeof(tweak));
    return status;
}

static P521_NEVER_INLINE p521_schnorr_status p521_tweak_secret_key(p521_schnorr_secret_key *tweaked_key,
                                                                   const p521_schnorr_secret_key *secret_key,
                                                                   const unsigned char bytes[P521_SCALAR_BYTES]) {
    p521_scalar tweak;
    p521_schnorr_status status = p521_read_raw_tweak(&tweak, bytes);
    if (status == P521_SCHNORR_OK) {
        status = p521_add_tweak_to_secret_key(tweaked_key, secret_key, &tweak);
    }
    p521_wipe(&tweak, sizeof(tweak));
    return status;
}

/* ---- The public functions. A refused key is written as zeroes. Each of them cleans the stack itself, right after its
 * work: the two functions below would clean it under their own frame only, which lies over the top of what the work
 * used. */

/* Writes the key of a point, or zeroes. */
static p521_schnorr_status p521_finish_public_key(p521_schnorr_public_key *public_key, const p521_affine_point *point,
                                                  p521_schnorr_status status) {
    if (status == P521_SCHNORR_OK) {
        p521_public_key_set(public_key, point);
    } else {
        p521_public_key_zero(public_key);
    }
    return status;
}

/* Zeroes a key that was refused. */
static p521_schnorr_status p521_finish_secret_key(p521_schnorr_secret_key *secret_key, p521_schnorr_status status) {
    if (status != P521_SCHNORR_OK) {
        p521_schnorr_secret_key_clear(secret_key);
    }
    return status;
}

p521_schnorr_status p521_schnorr_public_key_commit(p521_schnorr_public_key *committed_key,
                                                   const p521_schnorr_public_key *internal_key,
                                                   const unsigned char *data, size_t data_length_bytes,
                                                   p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    const p521_byte_span data_span = {data, data_length_bytes};
    p521_affine_point committed_point;
    p521_schnorr_status status = p521_commit_public_key(&committed_point, internal_key, &data_span);
    p521_clean_up();
    return p521_finish_public_key(committed_key, &committed_point, status);
}

p521_schnorr_status p521_schnorr_secret_key_commit(p521_schnorr_secret_key *committed_key,
                                                   const p521_schnorr_secret_key *internal_key,
                                                   const unsigned char *data, size_t data_length_bytes,
                                                   p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    const p521_byte_span data_span = {data, data_length_bytes};
    p521_schnorr_status status = p521_commit_secret_key(committed_key, internal_key, &data_span);
    p521_clean_up();
    return p521_finish_secret_key(committed_key, status);
}

p521_schnorr_status p521_schnorr_commitment_verify(const p521_schnorr_public_key *committed_key,
                                                   const p521_schnorr_public_key *internal_key,
                                                   const unsigned char *data, size_t data_length_bytes,
                                                   p521_schnorr_error_detail *detail) {
    p521_affine_point claimed_point;
    if (!p521_public_key_point(&claimed_point, committed_key)) {
        p521_schnorr_error_detail own_detail;
        (void)p521_start_detail(detail, &own_detail);
        return P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE;
    }
    p521_schnorr_public_key expected_key;
    p521_schnorr_status status =
        p521_schnorr_public_key_commit(&expected_key, internal_key, data, data_length_bytes, detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    int is_same = p521_compare_public_bytes(committed_key->internal_encoding, expected_key.internal_encoding,
                                            P521_POINT_BYTES) == 0;
    return is_same ? P521_SCHNORR_OK : P521_SCHNORR_COMMITMENT_DOES_NOT_MATCH;
}

p521_schnorr_status p521_schnorr_public_key_add_raw_tweak(p521_schnorr_public_key *tweaked_key,
                                                          const p521_schnorr_public_key *public_key,
                                                          const unsigned char tweak[P521_SCHNORR_TWEAK_BYTES],
                                                          p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    p521_affine_point tweaked_point;
    p521_schnorr_status status = p521_tweak_public_key(&tweaked_point, public_key, tweak);
    p521_clean_up();
    return p521_finish_public_key(tweaked_key, &tweaked_point, status);
}

p521_schnorr_status p521_schnorr_secret_key_add_raw_tweak(p521_schnorr_secret_key *tweaked_key,
                                                          const p521_schnorr_secret_key *secret_key,
                                                          const unsigned char tweak[P521_SCHNORR_TWEAK_BYTES],
                                                          p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    p521_schnorr_status status = p521_tweak_secret_key(tweaked_key, secret_key, tweak);
    p521_clean_up();
    return p521_finish_secret_key(tweaked_key, status);
}

#endif
