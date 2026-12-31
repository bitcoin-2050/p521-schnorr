/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Signing. Source: libp521, docs/wiki/specs/packed.md, "Schnorr and batch verification":
 *
 *   w = S(d) xor D(66, "schnorr/aux", auxiliary)
 *   k = the scalar of D(66, "schnorr/nonce", w, C(P), message),  R = k G
 *   e = D(32, "schnorr/challenge", C(R), C(P), message),         s = k + e d modulo n
 *
 * The secrets are d, w and k. Every step that touches them runs the same instructions on the same
 * memory whatever they are; the only branch is on k = 0, which is an error. Every buffer that held
 * one is wiped.
 */
#ifndef P521_SIGN_H
#define P521_SIGN_H

#include <stddef.h>

#include "p521_schnorr.h"
#include "bytes.h"
#include "draft.h"
#include "encoding.h"
#include "generator_multiply.h"
#include "scalar.h"
#include "transcript.h"
#include "verify.h"
#include "wipe.h"

/* What signing works on. */
typedef struct p521_signing_workspace {
    p521_scalar secret;
    unsigned char masked_secret[P521_SCALAR_BYTES];
    unsigned char mask[P521_SCALAR_BYTES];
    unsigned char nonce_draw[P521_SCALAR_DRAW_BYTES];
    p521_scalar nonce;
    p521_scalar challenge_times_secret;
    p521_scalar response;
} p521_signing_workspace;

/* w. */
static void p521_mask_secret(p521_signing_workspace *work,
                             const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES]) {
    const p521_byte_span auxiliary_input = {auxiliary, P521_SCHNORR_AUXILIARY_BYTES};
    p521_hash_fields(&P521_AUXILIARY_TAG, &auxiliary_input, 1u, work->mask, P521_SCALAR_BYTES);
    p521_scalar_to_bytes(work->masked_secret, &work->secret);
    for (size_t i = 0; i < P521_SCALAR_BYTES; i++) {
        work->masked_secret[i] = (unsigned char)(work->masked_secret[i] ^ work->mask[i]);
    }
}

/* k, from the secret, the auxiliary bytes, the public key and the message. */
static void p521_derive_nonce(p521_signing_workspace *work, const unsigned char public_key[P521_POINT_BYTES],
                              const p521_byte_span *message,
                              const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES]) {
    p521_mask_secret(work, auxiliary);
    const p521_byte_span nonce_inputs[3] = {{work->masked_secret, P521_SCALAR_BYTES},
                                            {public_key, P521_POINT_BYTES},
                                            {message->bytes, message->length_bytes}};
    p521_hash_fields(&P521_NONCE_TAG, nonce_inputs, 3u, work->nonce_draw, P521_SCALAR_DRAW_BYTES);
    p521_scalar_from_draw(&work->nonce, work->nonce_draw);
}

/* s = k + e d. */
static void p521_respond(p521_signature_parts *parts, p521_signing_workspace *work,
                         const unsigned char public_key[P521_POINT_BYTES], const p521_byte_span *message) {
    unsigned char challenge_bytes[P521_CHALLENGE_BYTES];
    p521_challenge(challenge_bytes, parts->nonce_point, public_key, message);
    p521_scalar challenge;
    p521_scalar_from_bytes_reduced(&challenge, challenge_bytes, P521_CHALLENGE_BYTES);
    p521_scalar_mul(&work->challenge_times_secret, &challenge, &work->secret);
    p521_scalar_add(&work->response, &work->nonce, &work->challenge_times_secret);
    p521_scalar_to_bytes(parts->response, &work->response);
}

/*
 * The part of signing that handles secrets: C(R) and S(s), not verified yet, and the point R itself,
 * which the check of the signer reads rather than decoding it again. It is apart so that the
 * constant-time measurement times exactly this. Returns P521_SCHNORR_OK, P521_SCHNORR_SECRET_KEY_ZERO
 * for a key that was cleared, P521_SCHNORR_SIGN_NONCE_IS_ZERO, or P521_SCHNORR_COMPUTATION_FAULT.
 */
static p521_schnorr_status p521_sign_parts(p521_signature_parts *parts, p521_affine_point *nonce_point,
                                           const p521_schnorr_secret_key *secret_key, const p521_byte_span *message,
                                           const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES]) {
    p521_signing_workspace work;
    p521_copy_words(work.secret.limbs, secret_key->internal_secret_words, P521_LIMB_COUNT);
    if (p521_scalar_is_zero(&work.secret)) {
        return P521_SCHNORR_SECRET_KEY_ZERO;
    }
    const unsigned char *public_key = secret_key->internal_public_key.internal_encoding;
    p521_derive_nonce(&work, public_key, message, auxiliary);
    p521_schnorr_status status = P521_SCHNORR_OK;
    if (p521_scalar_is_zero(&work.nonce)) {
        status = P521_SCHNORR_SIGN_NONCE_IS_ZERO;
    } else if (!p521_multiply_generator_secret(nonce_point, &work.nonce)) {
        status = P521_SCHNORR_COMPUTATION_FAULT;
    } else {
        p521_encode_point(parts->nonce_point, nonce_point);
        p521_respond(parts, &work, public_key, message);
    }
    p521_wipe(&work, sizeof(work));
    return status;
}

#endif
