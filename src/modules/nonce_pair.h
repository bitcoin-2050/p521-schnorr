/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * What the signatures made by several people share: a public nonce of two points, and the random bytes a
 * secret one is drawn from. No module uses all of these functions: `inline` tells the compiler so.
 */
#ifndef P521_MODULE_NONCE_PAIR_H
#define P521_MODULE_NONCE_PAIR_H

#include <stddef.h>
#include <stdint.h>

#include "../constant_time.h"
#include "../encoding.h"
#include "../limbs.h"
#include "../point.h"

#define P521_NONCE_PAIR_BYTES (2u * P521_POINT_BYTES)

/* The two points of a public nonce. */
typedef struct p521_nonce_pair {
    p521_affine_point first;
    p521_affine_point second;
} p521_nonce_pair;

/* Reads both points. `first_byte` is the byte of a reserved bit, and stays as it is for another refusal. */
static inline p521_point_error p521_decode_nonce_pair(p521_nonce_pair *pair,
                                                      const unsigned char bytes[P521_NONCE_PAIR_BYTES],
                                                      unsigned char *first_byte) {
    p521_affine_point *points[2] = {&pair->first, &pair->second};
    for (size_t i = 0; i < 2u; i++) {
        const unsigned char *encoding = &bytes[i * P521_POINT_BYTES];
        p521_point_error error = p521_decode_point(points[i], encoding);
        if (error == P521_POINT_RESERVED_BITS_SET) {
            *first_byte = encoding[0];
        }
        if (error != P521_POINT_OK) {
            return error;
        }
    }
    return P521_POINT_OK;
}

/* Whether the words that a session keeps are still those of a public number computed again. */
static inline int p521_words_hold(const uint64_t words[P521_LIMB_COUNT], const p521_scalar *number) {
    for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
        if (words[i] != number->limbs[i]) {
            return 0;
        }
    }
    return 1;
}

/* Whether secret bytes are all zero: a buffer nobody filled, or one that made a nonce already. Reveals the
 * answer only. */
static inline int p521_secret_bytes_are_zero(const unsigned char *bytes, size_t length_bytes) {
    uint64_t any_bit = 0;
    for (size_t i = 0; i < length_bytes; i++) {
        any_bit |= bytes[i];
    }
    return p521_mask_is_yes(p521_mask_if_zero(any_bit));
}

/* The same for the words of a number. */
static inline int p521_secret_words_are_zero(const uint64_t words[P521_LIMB_COUNT]) {
    uint64_t any_bit = 0;
    for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
        any_bit |= words[i];
    }
    return p521_mask_is_yes(p521_mask_if_zero(any_bit));
}

#endif
