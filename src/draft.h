/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Everything that changes from one draft of libp521 to the next: the name of the profile, the tags
 * of the hashes, and the way 66 bytes of a hash become a scalar.
 *
 * This is draft 6: Roasbeef/libp521@88cba2909059b9b554085a8a4d6020663c1f728e,
 * docs/wiki/specs/packed.md. To follow another draft, change this file and P521_SCHNORR_DRAFT.
 */
#ifndef P521_DRAFT_H
#define P521_DRAFT_H

#include "bytes.h"
#include "scalar.h"

/* A constant string as a byte string, without its terminating zero. */
#define P521_SPAN_OF_LITERAL(literal) {(const unsigned char *)(literal), sizeof(literal) - 1u}

/* Every hash starts with the profile, so two drafts share no hash. */
static const p521_byte_span P521_PROFILE_ID = P521_SPAN_OF_LITERAL("libp521/v6");
static const p521_byte_span P521_HASH_ID = P521_SPAN_OF_LITERAL("SHAKE256");

/* The challenge of a signature. */
static const p521_byte_span P521_CHALLENGE_TAG = P521_SPAN_OF_LITERAL("schnorr/challenge");
/* The mask put on the secret key before it is hashed. */
static const p521_byte_span P521_AUXILIARY_TAG = P521_SPAN_OF_LITERAL("schnorr/aux");
/* The nonce. */
static const p521_byte_span P521_NONCE_TAG = P521_SPAN_OF_LITERAL("schnorr/nonce");

/* Bytes of a challenge, read whole as a number: it is always below n. */
#define P521_CHALLENGE_BYTES 32u
/* Bytes of the hash a scalar is made from. */
#define P521_SCALAR_DRAW_BYTES 66u

/* The bits of the first byte of a draw that a scalar keeps: bit 520, and not the seven above. */
#define P521_SCALAR_DRAW_FIRST_BYTE_MASK 0x01u

/* The scalar of a 66-byte draw: the number of its low 521 bits, modulo n. The other bits are cleared in
 * the draw itself: a draw can be a secret, and is not copied. */
static void p521_scalar_from_draw(p521_scalar *scalar, unsigned char draw[P521_SCALAR_DRAW_BYTES]) {
    draw[0] = (unsigned char)(draw[0] & P521_SCALAR_DRAW_FIRST_BYTE_MASK);
    p521_scalar_from_bytes_reduced(scalar, draw, P521_SCALAR_DRAW_BYTES);
}

#endif
