/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The affine form of a public point, for the modules, the table generator and the tests. Signing and
 * verifying never need it: they compare points without an inversion.
 */
#ifndef P521_MODULE_AFFINE_FORM_H
#define P521_MODULE_AFFINE_FORM_H

#include "../field.h"
#include "../point.h"

/* The affine coordinates, by one inversion; returns 0 for infinity. */
static int p521_jacobian_to_affine(p521_affine_point *affine, const p521_jacobian_point *point) {
    if (p521_jacobian_is_infinity(point)) {
        return 0;
    }
    p521_field_element z_inverse;
    p521_field_invert(&z_inverse, &point->z_denominator);
    p521_field_element z_inverse_squared;
    p521_field_square(&z_inverse_squared, &z_inverse);
    p521_field_element z_inverse_cubed;
    p521_field_mul(&z_inverse_cubed, &z_inverse_squared, &z_inverse);
    p521_field_mul(&affine->x_coordinate, &point->x_numerator, &z_inverse_squared);
    p521_field_mul(&affine->y_coordinate, &point->y_numerator, &z_inverse_cubed);
    return 1;
}

#endif
