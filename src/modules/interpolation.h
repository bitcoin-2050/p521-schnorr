/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The arithmetic of a shared key: identifiers as numbers, and the factor that turns the share of each signer
 * into a part of the key (Shamir, 1979; RFC 9591, section 4.2). Everything here is public: the time depends on
 * the values.
 */
#ifndef P521_MODULE_INTERPOLATION_H
#define P521_MODULE_INTERPOLATION_H

#include <stddef.h>
#include <stdint.h>

#include "p521_schnorr_frost.h"

#include "../curve.h"
#include "../scalar.h"

/* The number of an identifier. */
static void p521_scalar_from_identifier(p521_scalar *scalar, uint16_t identifier) {
    p521_scalar_copy(scalar, &P521_SCALAR_ZERO);
    scalar->limbs[0] = identifier;
}

/* 1 / scalar modulo n, as scalar^(n - 2), from the highest bit of the exponent down. */
static void p521_public_scalar_invert(p521_scalar *inverse, const p521_scalar *scalar) {
    uint64_t exponent[P521_LIMB_COUNT];
    p521_copy_words(exponent, P521_ORDER_LIMBS, P521_LIMB_COUNT);
    /* The lowest limb of n is far above 2. */
    exponent[0] -= 2u;
    p521_scalar power;
    p521_scalar_copy(&power, &P521_SCALAR_ONE);
    for (size_t bit = P521_LIMB_COUNT * P521_LIMB_BITS; bit-- > 0;) {
        p521_scalar_mul(&power, &power, &power);
        if (((exponent[bit / P521_LIMB_BITS] >> (bit % P521_LIMB_BITS)) & 1u) != 0) {
            p521_scalar_mul(&power, &power, scalar);
        }
    }
    p521_scalar_copy(inverse, &power);
}

/* The product of x_j / (x_j - x_i) over the other signers: what the share of the signer at a place is multiplied
 * by. The identifiers are all different. */
static void p521_interpolation_factor(p521_scalar *factor, const p521_schnorr_frost_signer *signers,
                                      size_t signer_count, size_t signer_index) {
    p521_scalar minus_own;
    p521_scalar_from_identifier(&minus_own, signers[signer_index].identifier);
    p521_scalar_negate(&minus_own, &minus_own);
    p521_scalar numerator;
    p521_scalar denominator;
    p521_scalar_copy(&numerator, &P521_SCALAR_ONE);
    p521_scalar_copy(&denominator, &P521_SCALAR_ONE);
    for (size_t i = 0; i < signer_count; i++) {
        if (i == signer_index) {
            continue;
        }
        p521_scalar other;
        p521_scalar_from_identifier(&other, signers[i].identifier);
        p521_scalar_mul(&numerator, &numerator, &other);
        p521_scalar_add(&other, &other, &minus_own);
        p521_scalar_mul(&denominator, &denominator, &other);
    }
    p521_public_scalar_invert(&denominator, &denominator);
    p521_scalar_mul(factor, &numerator, &denominator);
}

#endif
