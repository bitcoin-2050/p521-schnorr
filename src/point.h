/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Points of secp521r1 and their addition.
 *
 * Jacobian coordinates (X, Y, Z) stand for the point (X/Z^2, Y/Z^3), and Z = 0 for infinity. The
 * formulas are those of the Explicit-Formulas Database (Bernstein and Lange,
 * hyperelliptic.org/EFD/g1p/auto-shortw-jacobian-3.html, for a = -3): dbl-2001-b, add-2007-bl and
 * madd-2007-bl. The names of the database are in the comments.
 *
 * The functions that compare, test for infinity or choose a formula branch on the points: they are
 * for public values only. The doubling and the additions called "unchecked" have no branch. These
 * additions are wrong for a point added to itself, to its opposite or to infinity, but in a way that
 * shows: the result has Z = 0, and everything computed from it keeps Z = 0. A caller that ends with
 * Z = 0 starts again with the checked addition. Signing adds with the mixed one where these cases
 * cannot come (generator_multiply.h says why), and makes its last addition with a complete formula.
 *
 * Every function writes its result last: a result may be one of the inputs.
 */
#ifndef P521_POINT_H
#define P521_POINT_H

#include "curve.h"
#include "field.h"

/* A point of the curve other than infinity. */
typedef struct p521_affine_point {
    p521_field_element x_coordinate;
    p521_field_element y_coordinate;
} p521_affine_point;

/* A point, possibly infinity. */
typedef struct p521_jacobian_point {
    p521_field_element x_numerator;
    p521_field_element y_numerator;
    p521_field_element z_denominator;
} p521_jacobian_point;

static void p521_affine_copy(p521_affine_point *copy, const p521_affine_point *point) {
    p521_field_copy(&copy->x_coordinate, &point->x_coordinate);
    p521_field_copy(&copy->y_coordinate, &point->y_coordinate);
}

static void p521_jacobian_copy(p521_jacobian_point *copy, const p521_jacobian_point *point) {
    p521_field_copy(&copy->x_numerator, &point->x_numerator);
    p521_field_copy(&copy->y_numerator, &point->y_numerator);
    p521_field_copy(&copy->z_denominator, &point->z_denominator);
}

static void p521_affine_generator(p521_affine_point *generator) {
    p521_field_copy(&generator->x_coordinate, &P521_GENERATOR_X);
    p521_field_copy(&generator->y_coordinate, &P521_GENERATOR_Y);
}

static void p521_jacobian_infinity(p521_jacobian_point *infinity) {
    p521_field_copy(&infinity->x_numerator, &P521_FIELD_ONE);
    p521_field_copy(&infinity->y_numerator, &P521_FIELD_ONE);
    p521_field_copy(&infinity->z_denominator, &P521_FIELD_ZERO);
}

/* Whether y^2 = x^3 - 3x + b. */
static int p521_affine_is_on_curve(const p521_affine_point *point) {
    p521_field_element y_squared;
    p521_field_square(&y_squared, &point->y_coordinate);
    p521_field_element right_side;
    p521_curve_right_side(&right_side, &point->x_coordinate);
    return p521_field_equals(&y_squared, &right_side);
}

/* The point with this x and a y of this parity (1 for odd); returns 0 when no point has this x.
 * No point has y = 0, whose order would be 2 when the order of the curve is an odd prime: both
 * parities always exist. The last test holds for every point, and costs nothing beside the root. */
static int p521_affine_from_x_and_parity(p521_affine_point *point, const p521_field_element *x_coordinate,
                                         int y_is_odd) {
    p521_field_element y_squared;
    p521_curve_right_side(&y_squared, x_coordinate);
    p521_field_element y_coordinate;
    if (!p521_field_sqrt(&y_coordinate, &y_squared)) {
        return 0;
    }
    if (p521_field_is_odd(&y_coordinate) != y_is_odd) {
        p521_field_negate(&y_coordinate, &y_coordinate);
    }
    if (p521_field_is_odd(&y_coordinate) != y_is_odd) {
        return 0;
    }
    p521_field_copy(&point->x_coordinate, x_coordinate);
    p521_field_copy(&point->y_coordinate, &y_coordinate);
    return 1;
}

static void p521_affine_negate(p521_affine_point *negated, const p521_affine_point *point) {
    p521_field_copy(&negated->x_coordinate, &point->x_coordinate);
    p521_field_negate(&negated->y_coordinate, &point->y_coordinate);
}

static void p521_affine_to_jacobian(p521_jacobian_point *jacobian, const p521_affine_point *affine) {
    p521_field_copy(&jacobian->x_numerator, &affine->x_coordinate);
    p521_field_copy(&jacobian->y_numerator, &affine->y_coordinate);
    p521_field_copy(&jacobian->z_denominator, &P521_FIELD_ONE);
}

static int p521_jacobian_is_infinity(const p521_jacobian_point *point) {
    return p521_field_is_zero(&point->z_denominator);
}

/* Whether a point is this affine point, without an inversion: X = x Z^2 and Y = y Z^3. */
static int p521_jacobian_equals_affine(const p521_jacobian_point *point, const p521_affine_point *affine) {
    if (p521_jacobian_is_infinity(point)) {
        return 0;
    }
    p521_field_element z_squared;
    p521_field_square(&z_squared, &point->z_denominator);
    p521_field_element scaled_x;
    p521_field_mul(&scaled_x, &affine->x_coordinate, &z_squared);
    if (!p521_field_equals(&point->x_numerator, &scaled_x)) {
        return 0;
    }
    p521_field_element z_cubed;
    p521_field_mul(&z_cubed, &z_squared, &point->z_denominator);
    p521_field_element scaled_y;
    p521_field_mul(&scaled_y, &affine->y_coordinate, &z_cubed);
    return p521_field_equals(&point->y_numerator, &scaled_y);
}

/* The coordinates of two points brought to the same denominator, and their z powers. */
typedef struct p521_common_denominator {
    p521_field_element first_z_squared;  /* Z1Z1 */
    p521_field_element second_z_squared; /* Z2Z2 */
    p521_field_element first_x;          /* U1 */
    p521_field_element second_x;         /* U2 */
    p521_field_element first_y;          /* S1 */
    p521_field_element second_y;         /* S2 */
} p521_common_denominator;

static void p521_bring_to_common_denominator(p521_common_denominator *common, const p521_jacobian_point *first,
                                             const p521_jacobian_point *second) {
    p521_field_square(&common->first_z_squared, &first->z_denominator);
    p521_field_square(&common->second_z_squared, &second->z_denominator);
    p521_field_mul(&common->first_x, &first->x_numerator, &common->second_z_squared);
    p521_field_mul(&common->second_x, &second->x_numerator, &common->first_z_squared);
    p521_field_element z_cubed;
    p521_field_mul(&z_cubed, &second->z_denominator, &common->second_z_squared);
    p521_field_mul(&common->first_y, &first->y_numerator, &z_cubed);
    p521_field_mul(&z_cubed, &first->z_denominator, &common->first_z_squared);
    p521_field_mul(&common->second_y, &second->y_numerator, &z_cubed);
}

/* Whether two points are equal and not infinity. */
static int p521_jacobian_equals(const p521_jacobian_point *left, const p521_jacobian_point *right) {
    if (p521_jacobian_is_infinity(left) || p521_jacobian_is_infinity(right)) {
        return 0;
    }
    p521_common_denominator common;
    p521_bring_to_common_denominator(&common, left, right);
    return p521_field_equals(&common.first_x, &common.second_x) && p521_field_equals(&common.first_y, &common.second_y);
}

static void p521_jacobian_negate(p521_jacobian_point *negated, const p521_jacobian_point *point) {
    p521_jacobian_copy(negated, point);
    p521_field_negate(&negated->y_numerator, &negated->y_numerator);
}

/* 2P, formula dbl-2001-b. Right for every point, infinity included: Z3 = 2 Y Z = 0. */
static void p521_jacobian_double(p521_jacobian_point *doubled, const p521_jacobian_point *point) {
    p521_field_element z_squared; /* delta */
    p521_field_square(&z_squared, &point->z_denominator);
    p521_field_element y_squared; /* gamma */
    p521_field_square(&y_squared, &point->y_numerator);
    p521_field_element x_y_squared; /* beta */
    p521_field_mul(&x_y_squared, &point->x_numerator, &y_squared);
    p521_field_element x_minus_z_squared;
    p521_field_sub(&x_minus_z_squared, &point->x_numerator, &z_squared);
    p521_field_element x_plus_z_squared;
    p521_field_add(&x_plus_z_squared, &point->x_numerator, &z_squared);
    p521_field_element slope; /* alpha = 3 (X - Z^2) (X + Z^2) */
    p521_field_mul(&slope, &x_minus_z_squared, &x_plus_z_squared);
    p521_field_mul_small(&slope, &slope, 3u);

    p521_field_element doubled_z; /* (Y + Z)^2 - gamma - delta */
    p521_field_add(&doubled_z, &point->y_numerator, &point->z_denominator);
    p521_field_square(&doubled_z, &doubled_z);
    p521_field_sub(&doubled_z, &doubled_z, &y_squared);
    p521_field_sub(&doubled_z, &doubled_z, &z_squared);

    p521_field_element eight_beta;
    p521_field_mul_small(&eight_beta, &x_y_squared, 8u);
    p521_field_element doubled_x; /* alpha^2 - 8 beta */
    p521_field_square(&doubled_x, &slope);
    p521_field_sub(&doubled_x, &doubled_x, &eight_beta);

    p521_field_element four_beta_minus_x;
    p521_field_mul_small(&four_beta_minus_x, &x_y_squared, 4u);
    p521_field_sub(&four_beta_minus_x, &four_beta_minus_x, &doubled_x);
    p521_field_element eight_y_fourth;
    p521_field_square(&eight_y_fourth, &y_squared);
    p521_field_mul_small(&eight_y_fourth, &eight_y_fourth, 8u);
    p521_field_element doubled_y; /* alpha (4 beta - X3) - 8 gamma^2 */
    p521_field_mul(&doubled_y, &slope, &four_beta_minus_x);
    p521_field_sub(&doubled_y, &doubled_y, &eight_y_fourth);

    p521_field_copy(&doubled->x_numerator, &doubled_x);
    p521_field_copy(&doubled->y_numerator, &doubled_y);
    p521_field_copy(&doubled->z_denominator, &doubled_z);
}

/* What the two unchecked additions have computed when their last steps begin. */
typedef struct p521_addition_terms {
    p521_field_element first_x;          /* U1, or X1 */
    p521_field_element first_y;          /* S1, or Y1 */
    p521_field_element x_gap;            /* H */
    p521_field_element twice_y_gap;      /* r */
    p521_field_element four_gap_squared; /* I */
} p521_addition_terms;

/* The last steps of both additions: X3 = r^2 - J - 2V and Y3 = r (V - X3) - 2 S1 J, with J = H I
 * and V = U1 I. Z3 is the caller's. */
static P521_ALWAYS_INLINE void p521_finish_addition(p521_jacobian_point *sum, const p521_addition_terms *terms) {
    p521_field_element gap_cubed; /* J */
    p521_field_mul(&gap_cubed, &terms->x_gap, &terms->four_gap_squared);
    p521_field_element scaled_x; /* V */
    p521_field_mul(&scaled_x, &terms->first_x, &terms->four_gap_squared);
    p521_field_element twice_scaled_x;
    p521_field_double(&twice_scaled_x, &scaled_x);
    p521_field_element sum_x;
    p521_field_square(&sum_x, &terms->twice_y_gap);
    p521_field_sub(&sum_x, &sum_x, &gap_cubed);
    p521_field_sub(&sum_x, &sum_x, &twice_scaled_x);

    p521_field_element twice_y_cube;
    p521_field_mul(&twice_y_cube, &terms->first_y, &gap_cubed);
    p521_field_double(&twice_y_cube, &twice_y_cube);
    p521_field_element scaled_x_minus_sum_x;
    p521_field_sub(&scaled_x_minus_sum_x, &scaled_x, &sum_x);
    p521_field_element sum_y;
    p521_field_mul(&sum_y, &terms->twice_y_gap, &scaled_x_minus_sum_x);
    p521_field_sub(&sum_y, &sum_y, &twice_y_cube);

    p521_field_copy(&sum->x_numerator, &sum_x);
    p521_field_copy(&sum->y_numerator, &sum_y);
}

/* P + Q for an affine Q, formula madd-2007-bl, unchecked. */
static void p521_jacobian_add_affine_unchecked(p521_jacobian_point *sum, const p521_jacobian_point *point,
                                               const p521_affine_point *other) {
    p521_addition_terms terms;
    p521_field_copy(&terms.first_x, &point->x_numerator);
    p521_field_copy(&terms.first_y, &point->y_numerator);
    p521_field_element z_squared; /* Z1Z1 */
    p521_field_square(&z_squared, &point->z_denominator);
    p521_field_element other_x; /* U2 */
    p521_field_mul(&other_x, &other->x_coordinate, &z_squared);
    p521_field_sub(&terms.x_gap, &other_x, &point->x_numerator);
    p521_field_element z_cubed;
    p521_field_mul(&z_cubed, &point->z_denominator, &z_squared);
    p521_field_element other_y; /* S2 */
    p521_field_mul(&other_y, &other->y_coordinate, &z_cubed);
    p521_field_sub(&terms.twice_y_gap, &other_y, &point->y_numerator);
    p521_field_double(&terms.twice_y_gap, &terms.twice_y_gap);
    p521_field_element gap_squared; /* HH */
    p521_field_square(&gap_squared, &terms.x_gap);
    p521_field_mul_small(&terms.four_gap_squared, &gap_squared, 4u);

    p521_field_element sum_z; /* (Z1 + H)^2 - Z1Z1 - HH */
    p521_field_add(&sum_z, &point->z_denominator, &terms.x_gap);
    p521_field_square(&sum_z, &sum_z);
    p521_field_sub(&sum_z, &sum_z, &z_squared);
    p521_field_sub(&sum_z, &sum_z, &gap_squared);
    p521_finish_addition(sum, &terms);
    p521_field_copy(&sum->z_denominator, &sum_z);
}

/* P + Q, formula add-2007-bl, unchecked. */
static void p521_jacobian_add_unchecked(p521_jacobian_point *sum, const p521_jacobian_point *point,
                                        const p521_jacobian_point *other) {
    p521_common_denominator common;
    p521_bring_to_common_denominator(&common, point, other);
    p521_addition_terms terms;
    p521_field_copy(&terms.first_x, &common.first_x);
    p521_field_copy(&terms.first_y, &common.first_y);
    p521_field_sub(&terms.x_gap, &common.second_x, &common.first_x);
    p521_field_sub(&terms.twice_y_gap, &common.second_y, &common.first_y);
    p521_field_double(&terms.twice_y_gap, &terms.twice_y_gap);
    p521_field_double(&terms.four_gap_squared, &terms.x_gap);
    p521_field_square(&terms.four_gap_squared, &terms.four_gap_squared);

    p521_field_element sum_z; /* ((Z1 + Z2)^2 - Z1Z1 - Z2Z2) H */
    p521_field_add(&sum_z, &point->z_denominator, &other->z_denominator);
    p521_field_square(&sum_z, &sum_z);
    p521_field_sub(&sum_z, &sum_z, &common.first_z_squared);
    p521_field_sub(&sum_z, &sum_z, &common.second_z_squared);
    p521_field_mul(&sum_z, &sum_z, &terms.x_gap);
    p521_finish_addition(sum, &terms);
    p521_field_copy(&sum->z_denominator, &sum_z);
}

/* P + Q for any two points. */
static void p521_jacobian_add_checked(p521_jacobian_point *sum, const p521_jacobian_point *point,
                                      const p521_jacobian_point *other) {
    if (p521_jacobian_is_infinity(point)) {
        p521_jacobian_copy(sum, other);
        return;
    }
    if (p521_jacobian_is_infinity(other)) {
        p521_jacobian_copy(sum, point);
        return;
    }
    p521_common_denominator common;
    p521_bring_to_common_denominator(&common, point, other);
    if (!p521_field_equals(&common.first_x, &common.second_x)) {
        p521_jacobian_add_unchecked(sum, point, other);
        return;
    }
    if (p521_field_equals(&common.first_y, &common.second_y)) {
        p521_jacobian_double(sum, point);
        return;
    }
    p521_jacobian_infinity(sum);
}

/* P + Q for any point P and an affine Q. */
static void p521_jacobian_add_affine_checked(p521_jacobian_point *sum, const p521_jacobian_point *point,
                                             const p521_affine_point *other) {
    p521_jacobian_point other_jacobian;
    p521_affine_to_jacobian(&other_jacobian, other);
    p521_jacobian_add_checked(sum, point, &other_jacobian);
}

#endif
