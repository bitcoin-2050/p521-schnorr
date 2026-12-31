/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The parameters of secp521r1: SEC 2 v2.0 (Certicom Research, 2010), section 2.6.1. The curve is
 * y^2 = x^3 - 3x + b over the field of p = 2^521 - 1, G is its base point, n the prime order of G,
 * and the cofactor is 1: every point but infinity generates the whole group.
 *
 * The constants are written in limbs (limbs.h). A test converts the published bytes again and
 * compares, so that a typing mistake fails the suite.
 */
#ifndef P521_CURVE_H
#define P521_CURVE_H

#include "field.h"

/* Limbs of 2^521 - n: 259 bits. */
#define P521_COMPLEMENT_LIMB_COUNT 5u

/* The coefficient b. */
static const p521_field_element P521_CURVE_B = {
    {UINT64_C(0x3451fd46b503f00), UINT64_C(0x0f7e20f4b0d3c7b), UINT64_C(0x00bd3bb1bf07357), UINT64_C(0x147b1fa4dec594b),
     UINT64_C(0x18ef109e1561939), UINT64_C(0x26cc57cee2d2264), UINT64_C(0x0540eea2da725b9), UINT64_C(0x2687e4a688682da),
     UINT64_C(0x051953eb9618e1c)}};

/* The base point G. */
static const p521_field_element P521_GENERATOR_X = {
    {UINT64_C(0x17e7e31c2e5bd66), UINT64_C(0x22cf0615a90a6fe), UINT64_C(0x0127a2ffa8de334), UINT64_C(0x1dfbf9d64a3f877),
     UINT64_C(0x06b4d3dbaa14b5e), UINT64_C(0x14fed487e0a2bd8), UINT64_C(0x15b4429c6481390), UINT64_C(0x3a73678fb2d988e),
     UINT64_C(0x0c6858e06b70404)}};
static const p521_field_element P521_GENERATOR_Y = {
    {UINT64_C(0x0be94769fd16650), UINT64_C(0x31c21a89cb09022), UINT64_C(0x39013fad0761353), UINT64_C(0x2657bd099031542),
     UINT64_C(0x3273e662c97ee72), UINT64_C(0x1e6d11a05ebef45), UINT64_C(0x3d1bd998f544495), UINT64_C(0x3001172297ed0b1),
     UINT64_C(0x11839296a789a3b)}};

/* The order n. */
static const uint64_t P521_ORDER_LIMBS[P521_LIMB_COUNT] = {
    UINT64_C(0x36fb71e91386409), UINT64_C(0x1726e226711ebae), UINT64_C(0x0148f709a5d03bb),
    UINT64_C(0x20efcbe59adff30), UINT64_C(0x3fffffffa518687), UINT64_C(0x3ffffffffffffff),
    UINT64_C(0x3ffffffffffffff), UINT64_C(0x3ffffffffffffff), UINT64_C(0x1ffffffffffffff)};

/* 2^521 - n: modulo n, the bits of a number above bit 520 fold with this small factor. */
static const uint64_t P521_ORDER_COMPLEMENT_LIMBS[P521_COMPLEMENT_LIMB_COUNT] = {
    UINT64_C(0x09048e16ec79bf7), UINT64_C(0x28d91dd98ee1451), UINT64_C(0x3eb708f65a2fc44), UINT64_C(0x1f10341a65200cf),
    UINT64_C(0x000000005ae7978)};

/* x^3 - 3x + b: the square of y for a point with this x. */
static void p521_curve_right_side(p521_field_element *right_side, const p521_field_element *x_coordinate) {
    p521_field_element x_cubed;
    p521_field_square(&x_cubed, x_coordinate);
    p521_field_mul(&x_cubed, &x_cubed, x_coordinate);
    p521_field_element three_x;
    p521_field_mul_small(&three_x, x_coordinate, 3u);
    p521_field_sub(&x_cubed, &x_cubed, &three_x);
    p521_field_add(right_side, &x_cubed, &P521_CURVE_B);
}

#endif
