/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* The nonces of p521_schnorr_frost.h (RFC 9591, sections 4.1 and 5.1). See frost.h. */
#ifndef P521_MODULE_FROST_NONCE_H
#define P521_MODULE_FROST_NONCE_H

#include "frost_group.h"
#include "nonce_pair.h"

static const p521_byte_span P521_FROST_NONCE_TAG = P521_SPAN_OF_LITERAL("nonce");

/* The random bytes of one of the two numbers. */
#define P521_FROST_HALF_FRESH_BYTES (P521_SCHNORR_FROST_FRESH_BYTES / 2u)

/* What drawing a nonce works on. */
typedef struct p521_frost_nonce_workspace {
    p521_scalar secret;
    /* The 32 random bytes, then S(f(i)): one string, as the RFC writes it. */
    unsigned char hashed[P521_FROST_HALF_FRESH_BYTES + P521_SCALAR_BYTES];
    unsigned char draw[P521_SCALAR_DRAW_BYTES];
    p521_scalar nonce;
} p521_frost_nonce_workspace;

/* Whether random bytes cannot be random: a half of zeroes, or the same half twice. Reveals the answer only. */
static int p521_frost_fresh_bytes_are_bad(const unsigned char fresh[P521_SCHNORR_FROST_FRESH_BYTES]) {
    unsigned char difference[P521_FROST_HALF_FRESH_BYTES];
    const unsigned char *second_half = &fresh[P521_FROST_HALF_FRESH_BYTES];
    for (size_t i = 0; i < P521_FROST_HALF_FRESH_BYTES; i++) {
        difference[i] = (unsigned char)(fresh[i] ^ second_half[i]);
    }
    int is_bad = p521_secret_bytes_are_zero(fresh, P521_FROST_HALF_FRESH_BYTES) ||
                 p521_secret_bytes_are_zero(second_half, P521_FROST_HALF_FRESH_BYTES) ||
                 p521_secret_bytes_are_zero(difference, P521_FROST_HALF_FRESH_BYTES);
    p521_wipe(difference, sizeof(difference));
    return is_bad;
}

/* Draws one of the two numbers from its random bytes, and writes its point. */
static p521_schnorr_status p521_frost_draw_scalar(uint64_t nonce_words[P521_LIMB_COUNT],
                                                  unsigned char nonce_point[P521_POINT_BYTES],
                                                  const unsigned char fresh[P521_FROST_HALF_FRESH_BYTES],
                                                  p521_frost_nonce_workspace *work) {
    p521_copy_bytes(work->hashed, fresh, P521_FROST_HALF_FRESH_BYTES);
    p521_scalar_to_bytes(&work->hashed[P521_FROST_HALF_FRESH_BYTES], &work->secret);
    const p521_byte_span input = {work->hashed, sizeof(work->hashed)};
    p521_hash_fields_of_profile(&P521_FROST_PROFILE_ID, &P521_FROST_NONCE_TAG, &input, 1u, work->draw,
                                sizeof(work->draw));
    p521_scalar_from_draw(&work->nonce, work->draw);
    if (p521_scalar_is_zero(&work->nonce)) {
        return P521_SCHNORR_SIGN_NONCE_IS_ZERO;
    }
    p521_affine_point point;
    if (!p521_multiply_generator_secret(&point, &work->nonce)) {
        return P521_SCHNORR_COMPUTATION_FAULT;
    }
    p521_copy_words(nonce_words, work->nonce.limbs, P521_LIMB_COUNT);
    p521_encode_point(nonce_point, &point);
    return P521_SCHNORR_OK;
}

static P521_NEVER_INLINE p521_schnorr_status
p521_frost_draw_nonce(p521_schnorr_frost_secret_nonce *secret_nonce, const p521_schnorr_frost_key_share *key_share,
                      const unsigned char fresh[P521_SCHNORR_FROST_FRESH_BYTES]) {
    if (p521_frost_fresh_bytes_are_bad(fresh)) {
        return P521_SCHNORR_FROST_FRESH_BYTES_ARE_BAD;
    }
    p521_frost_nonce_workspace work;
    if (!p521_secret_of_key(&work.secret, &key_share->internal_secret_share)) {
        return P521_SCHNORR_FROST_NOT_READY;
    }
    p521_schnorr_status status =
        p521_frost_draw_scalar(secret_nonce->internal_hiding_words, secret_nonce->internal_public_nonce, fresh, &work);
    if (status == P521_SCHNORR_OK) {
        status = p521_frost_draw_scalar(secret_nonce->internal_binding_words,
                                        &secret_nonce->internal_public_nonce[P521_POINT_BYTES],
                                        &fresh[P521_FROST_HALF_FRESH_BYTES], &work);
    }
    p521_wipe(&work, sizeof(work));
    return status;
}

p521_schnorr_status p521_schnorr_frost_nonce_generate(p521_schnorr_frost_secret_nonce *secret_nonce,
                                                      const p521_schnorr_frost_key_share *key_share,
                                                      unsigned char fresh[P521_SCHNORR_FROST_FRESH_BYTES],
                                                      p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    p521_schnorr_status status = p521_frost_draw_nonce(secret_nonce, key_share, fresh);
    p521_clean_up();
    p521_wipe(fresh, P521_SCHNORR_FROST_FRESH_BYTES);
    if (status != P521_SCHNORR_OK) {
        p521_schnorr_frost_secret_nonce_clear(secret_nonce);
        return status;
    }
    p521_copy_bytes(secret_nonce->internal_public_share,
                    key_share->internal_secret_share.internal_public_key.internal_encoding, P521_POINT_BYTES);
    return P521_SCHNORR_OK;
}

void p521_schnorr_frost_public_nonce(const p521_schnorr_frost_secret_nonce *secret_nonce,
                                     unsigned char public_nonce[P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES]) {
    p521_copy_bytes(public_nonce, secret_nonce->internal_public_nonce, P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES);
}

void p521_schnorr_frost_secret_nonce_clear(p521_schnorr_frost_secret_nonce *secret_nonce) {
    p521_wipe(secret_nonce, sizeof(*secret_nonce));
    p521_clear_registers();
}

#endif
