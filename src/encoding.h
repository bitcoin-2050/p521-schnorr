/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The bytes of a point and of a signature. Source: libp521, docs/wiki/specs/packed.md, "Point
 * encoding" and "Final signature encoding".
 *
 *   point:      C(P) = 66 bytes of x + 2^527 (y mod 2)         first byte [y000000x]
 *   signature:  [y00000sx] || 65 bytes of x || 65 bytes of s   131 bytes
 *
 * In a first byte, y is the parity of y, x the bit 520 of x and s the bit 520 of s.
 */
#ifndef P521_ENCODING_H
#define P521_ENCODING_H

#include <stddef.h>

#include "bytes.h"
#include "field.h"
#include "point.h"
#include "scalar.h"

#define P521_POINT_BYTES P521_FIELD_BYTES
#define P521_WIRE_SIGNATURE_BYTES 131u
/* A signature before its two first bytes are joined: C(R) || S(s). */
#define P521_EXPANDED_SIGNATURE_BYTES (P521_POINT_BYTES + P521_SCALAR_BYTES)
/* The bits of the first byte of a point. */
#define P521_POINT_PARITY_BIT 0x80u
#define P521_POINT_RESERVED_BITS 0x7eu
/* The bits of the first byte of a signature: those of its point, the high bit of s, the others. */
#define P521_SIGNATURE_POINT_BITS 0x81u
#define P521_SIGNATURE_RESPONSE_HIGH_BIT 0x02u
#define P521_SIGNATURE_RESERVED_BITS 0x7cu

/* Why the bytes of a point are refused. */
typedef enum p521_point_error {
    P521_POINT_OK = 0,
    P521_POINT_RESERVED_BITS_SET,
    P521_POINT_COORDINATE_NOT_BELOW_PRIME,
    P521_POINT_NOT_ON_CURVE
} p521_point_error;

/* The two halves of a signature, as they are hashed and verified. */
typedef struct p521_signature_parts {
    /* C(R), the point of the nonce. */
    unsigned char nonce_point[P521_POINT_BYTES];
    /* S(s), the response. */
    unsigned char response[P521_SCALAR_BYTES];
} p521_signature_parts;

/* C(P). The parity is public, as the point is; it is written without a branch all the same, so that the time of
 * signing, which encodes R, does not depend on it and a measurement of that time shows secrets alone. */
static void p521_encode_point(unsigned char encoding[P521_POINT_BYTES], const p521_affine_point *point) {
    p521_field_to_bytes(encoding, &point->x_coordinate);
    const unsigned y_is_odd = (unsigned)p521_field_is_odd(&point->y_coordinate);
    encoding[0] = (unsigned char)(encoding[0] | (y_is_odd * P521_POINT_PARITY_BIT));
}

/* Reads x and the parity of y, with the checks that need no square root. */
static p521_point_error p521_decode_coordinate(p521_field_element *x_coordinate, int *y_is_odd,
                                               const unsigned char encoding[P521_POINT_BYTES]) {
    if ((encoding[0] & P521_POINT_RESERVED_BITS) != 0) {
        return P521_POINT_RESERVED_BITS_SET;
    }
    unsigned char x_bytes[P521_POINT_BYTES];
    p521_copy_bytes(x_bytes, encoding, P521_POINT_BYTES);
    x_bytes[0] = (unsigned char)(x_bytes[0] & ~P521_POINT_PARITY_BIT);
    if (!p521_field_from_bytes(x_coordinate, x_bytes)) {
        return P521_POINT_COORDINATE_NOT_BELOW_PRIME;
    }
    *y_is_odd = (encoding[0] & P521_POINT_PARITY_BIT) != 0;
    return P521_POINT_OK;
}

/* Reads a point. */
static p521_point_error p521_decode_point(p521_affine_point *point, const unsigned char encoding[P521_POINT_BYTES]) {
    p521_field_element x_coordinate;
    int y_is_odd = 0;
    p521_point_error coordinate_error = p521_decode_coordinate(&x_coordinate, &y_is_odd, encoding);
    if (coordinate_error != P521_POINT_OK) {
        return coordinate_error;
    }
    if (!p521_affine_from_x_and_parity(point, &x_coordinate, y_is_odd)) {
        return P521_POINT_NOT_ON_CURVE;
    }
    return P521_POINT_OK;
}

/* Splits the 131 bytes of a signature whose reserved bits are zero into C(R) and S(s). */
static void p521_split_signature(p521_signature_parts *parts, const unsigned char wire[P521_WIRE_SIGNATURE_BYTES]) {
    p521_copy_bytes(parts->nonce_point, wire, P521_POINT_BYTES);
    parts->nonce_point[0] = (unsigned char)(wire[0] & P521_SIGNATURE_POINT_BITS);
    p521_copy_bytes(&parts->response[1], &wire[P521_POINT_BYTES], P521_SCALAR_BYTES - 1u);
    parts->response[0] = (unsigned char)((wire[0] & P521_SIGNATURE_RESPONSE_HIGH_BIT) >> 1);
}

/* Joins C(R) and S(s) into 131 bytes. The first byte of S(s) is 0 or 1. */
static void p521_join_signature(unsigned char wire[P521_WIRE_SIGNATURE_BYTES], const p521_signature_parts *parts) {
    p521_copy_bytes(wire, parts->nonce_point, P521_POINT_BYTES);
    p521_copy_bytes(&wire[P521_POINT_BYTES], &parts->response[1], P521_SCALAR_BYTES - 1u);
    wire[0] = (unsigned char)(wire[0] | (parts->response[0] << 1));
}

#endif
