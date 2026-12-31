/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Verification: s G = R + e P, with e = D(32, "schnorr/challenge", C(R), C(P), message).
 * Source: libp521, docs/wiki/specs/packed.md, "Schnorr and batch verification".
 *
 * The checks that cost little come first, so that a malformed signature costs no square root. In
 * all of this file and of batch.h, `detail` is never NULL and was cleared.
 */
#ifndef P521_VERIFY_H
#define P521_VERIFY_H

#include <stddef.h>

#include "p521_schnorr.h"
#include "draft.h"
#include "encoding.h"
#include "point.h"
#include "scalar.h"
#include "transcript.h"
#include "verify_multiply.h"
#include "wnaf.h"

/* The point of a public key; returns 0 when it is not on the curve, as in a key of zeroes. */
static int p521_public_key_point(p521_affine_point *point, const p521_schnorr_public_key *public_key) {
    p521_copy_words(point->x_coordinate.limbs, public_key->internal_x_words, P521_LIMB_COUNT);
    p521_copy_words(point->y_coordinate.limbs, public_key->internal_y_words, P521_LIMB_COUNT);
    return p521_affine_is_on_curve(point);
}

static void p521_public_key_set(p521_schnorr_public_key *public_key, const p521_affine_point *point) {
    p521_copy_words(public_key->internal_x_words, point->x_coordinate.limbs, P521_LIMB_COUNT);
    p521_copy_words(public_key->internal_y_words, point->y_coordinate.limbs, P521_LIMB_COUNT);
    p521_encode_point(public_key->internal_encoding, point);
}

/* The bytes of e. */
static void p521_challenge(unsigned char challenge[P521_CHALLENGE_BYTES],
                           const unsigned char nonce_point[P521_POINT_BYTES],
                           const unsigned char public_key[P521_POINT_BYTES], const p521_byte_span *message) {
    const p521_byte_span inputs[3] = {
        {nonce_point, P521_POINT_BYTES}, {public_key, P521_POINT_BYTES}, {message->bytes, message->length_bytes}};
    p521_hash_fields(&P521_CHALLENGE_TAG, inputs, 3u, challenge, P521_CHALLENGE_BYTES);
}

/* A signature split and read. */
typedef struct p521_decoded_signature {
    p521_signature_parts parts;
    p521_affine_point nonce_point;
    p521_scalar response;
} p521_decoded_signature;

/* Checks the length and the reserved bits of a signature, and splits it. */
static p521_schnorr_status p521_read_wire(p521_signature_parts *parts, const p521_byte_span *signature,
                                          p521_schnorr_error_detail *detail) {
    if (signature->length_bytes != P521_WIRE_SIGNATURE_BYTES) {
        detail->length_bytes = signature->length_bytes;
        return P521_SCHNORR_SIGNATURE_WRONG_LENGTH;
    }
    if ((signature->bytes[0] & P521_SIGNATURE_RESERVED_BITS) != 0) {
        detail->first_byte = signature->bytes[0];
        return P521_SCHNORR_SIGNATURE_RESERVED_BITS_SET;
    }
    p521_split_signature(parts, signature->bytes);
    return P521_SCHNORR_OK;
}

/* Reads R and s from their parts: both numbers first, then the square root of R. */
static p521_schnorr_status p521_decode_parts(p521_decoded_signature *decoded) {
    p521_field_element x_coordinate;
    int y_is_odd = 0;
    if (p521_decode_coordinate(&x_coordinate, &y_is_odd, decoded->parts.nonce_point) != P521_POINT_OK) {
        /* The split leaves no reserved bit, so the coordinate is what was refused. */
        return P521_SCHNORR_NONCE_COORDINATE_NOT_BELOW_PRIME;
    }
    if (!p521_scalar_from_bytes(&decoded->response, decoded->parts.response)) {
        return P521_SCHNORR_RESPONSE_NOT_BELOW_ORDER;
    }
    if (!p521_affine_from_x_and_parity(&decoded->nonce_point, &x_coordinate, y_is_odd)) {
        return P521_SCHNORR_NONCE_NOT_ON_CURVE;
    }
    return P521_SCHNORR_OK;
}

static p521_schnorr_status p521_decode_signature(p521_decoded_signature *decoded, const p521_byte_span *signature,
                                                 p521_schnorr_error_detail *detail) {
    p521_schnorr_status status = p521_read_wire(&decoded->parts, signature, detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    return p521_decode_parts(decoded);
}

/* Whether s G - e P = R. */
static int p521_equation_holds(const p521_decoded_signature *decoded,
                               const unsigned char challenge[P521_CHALLENGE_BYTES],
                               const p521_affine_point *key_point) {
    p521_public_number response;
    p521_public_number_from_bytes(&response, decoded->parts.response, P521_SCALAR_BYTES);
    p521_public_number challenge_number;
    p521_public_number_from_bytes(&challenge_number, challenge, P521_CHALLENGE_BYTES);
    p521_jacobian_point combination;
    p521_generator_minus_point(&combination, &response, &challenge_number, key_point);
    return p521_jacobian_equals_affine(&combination, &decoded->nonce_point);
}

/* Verifies a signature whose parts are already split, under the point and the bytes of a key. */
static p521_schnorr_status p521_verify_parts(p521_decoded_signature *decoded, const p521_affine_point *key_point,
                                             const unsigned char key_encoding[P521_POINT_BYTES],
                                             const p521_byte_span *message) {
    p521_schnorr_status status = p521_decode_parts(decoded);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    unsigned char challenge[P521_CHALLENGE_BYTES];
    p521_challenge(challenge, decoded->parts.nonce_point, key_encoding, message);
    return p521_equation_holds(decoded, challenge, key_point) ? P521_SCHNORR_OK : P521_SCHNORR_EQUATION_FAILS;
}

/* Verifies the 131 bytes of a signature. The key comes first: with one that was never read, no
 * other answer would mean anything. */
static p521_schnorr_status p521_verify_wire(const p521_schnorr_public_key *public_key, const p521_byte_span *message,
                                            const p521_byte_span *signature, p521_schnorr_error_detail *detail) {
    p521_affine_point key_point;
    if (!p521_public_key_point(&key_point, public_key)) {
        return P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE;
    }
    p521_decoded_signature decoded;
    p521_schnorr_status status = p521_read_wire(&decoded.parts, signature, detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    return p521_verify_parts(&decoded, &key_point, public_key->internal_encoding, message);
}

#endif
