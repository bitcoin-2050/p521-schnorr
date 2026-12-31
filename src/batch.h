/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Verification of many signatures at once. Source: libp521, docs/wiki/specs/packed.md, "Schnorr and
 * batch verification":
 *
 *   (sum of a_i s_i) G = sum of a_i R_i + sum of (a_i e_i) P_i
 *
 * with a_1 = 1, and every other weight a_i drawn from 66 fresh bytes, the seven high bits cleared,
 * and refused when it is zero or not below n. Every challenge is computed before the first draw.
 *
 * When the equation does not hold, each signature is verified alone. So a batch passes only if its
 * equation holds, and is refused only for a signature that is bad on its own.
 */
#ifndef P521_BATCH_H
#define P521_BATCH_H

#include <stddef.h>
#include <stdint.h>

#include "p521_schnorr.h"
#include "multiscalar.h"
#include "verify.h"

/* The smallest batch whose equation costs less than its signatures one by one, by measurement. */
#define P521_SMALLEST_BATCH_FOR_THE_EQUATION 64u
/* The bits of the first byte of a draw that a weight keeps. */
#define P521_WEIGHT_FIRST_BYTE_MASK 0x01u
/* What each region of the scratch space starts on a multiple of: the widest type inside. */
#define P521_SCRATCH_ALIGNMENT_BYTES 8u
/* A signature gives two terms: a_i R_i and (a_i e_i) P_i. */
#define P521_TERMS_PER_SIGNATURE 2u

/* A signature ready for the equation. */
typedef struct p521_prepared_signature {
    p521_affine_point nonce_point;
    p521_affine_point key_point;
    p521_scalar response;
    p521_scalar challenge;
    p521_scalar weight;
} p521_prepared_signature;

/* The scratch space, cut into its regions. */
typedef struct p521_batch_workspace {
    p521_prepared_signature *prepared;
    p521_term *terms;
    p521_multiscalar_workspace multiscalar;
} p521_batch_workspace;

/* The places of the regions in the scratch space, in bytes from its start. */
typedef struct p521_batch_layout {
    size_t terms_offset;
    size_t joined_offset;
    size_t order_offset;
    size_t digits_offset;
    size_t buckets_offset;
    size_t bucket_capacity;
    size_t total_bytes;
} p521_batch_layout;

/* The place after a region of `count` elements that starts at `offset`, rounded up to the
 * alignment; SIZE_MAX when it cannot be counted. */
static size_t p521_region_end(size_t offset, size_t count, size_t element_bytes) {
    size_t room = SIZE_MAX - P521_SCRATCH_ALIGNMENT_BYTES;
    if (offset > room || count > (room - offset) / element_bytes) {
        return SIZE_MAX;
    }
    size_t end = offset + count * element_bytes;
    return (end + P521_SCRATCH_ALIGNMENT_BYTES - 1u) / P521_SCRATCH_ALIGNMENT_BYTES * P521_SCRATCH_ALIGNMENT_BYTES;
}

/* Cuts the space of a batch. `total_bytes` is SIZE_MAX for a batch too large to count. */
static void p521_batch_layout_of(p521_batch_layout *layout, size_t item_count) {
    size_t term_count =
        item_count > SIZE_MAX / P521_TERMS_PER_SIGNATURE ? SIZE_MAX : item_count * P521_TERMS_PER_SIGNATURE;
    layout->bucket_capacity = p521_bucket_count(p521_best_bucket_window(term_count));
    layout->terms_offset = p521_region_end(0, item_count, sizeof(p521_prepared_signature));
    layout->joined_offset = p521_region_end(layout->terms_offset, term_count, sizeof(p521_term));
    layout->order_offset = p521_region_end(layout->joined_offset, term_count, sizeof(p521_term));
    layout->digits_offset = p521_region_end(layout->order_offset, term_count, sizeof(size_t));
    layout->buckets_offset =
        p521_region_end(layout->digits_offset, term_count, P521_MAX_BUCKET_DIGITS * sizeof(int16_t));
    layout->total_bytes = p521_region_end(layout->buckets_offset, layout->bucket_capacity, sizeof(p521_running_sum));
}

/* Whether an address is a multiple of the alignment. */
static int p521_is_aligned(const void *address) {
    return (uintptr_t)address % P521_SCRATCH_ALIGNMENT_BYTES == 0;
}

/* Points the workspace into a scratch space whose size and alignment were checked. */
static void p521_batch_carve(p521_batch_workspace *workspace, void *scratch, const p521_batch_layout *layout) {
    unsigned char *start = (unsigned char *)scratch;
    workspace->prepared = (p521_prepared_signature *)scratch;
    workspace->terms = (p521_term *)(void *)&start[layout->terms_offset];
    workspace->multiscalar.joined = (p521_term *)(void *)&start[layout->joined_offset];
    workspace->multiscalar.order = (size_t *)(void *)&start[layout->order_offset];
    workspace->multiscalar.digits = (int16_t *)(void *)&start[layout->digits_offset];
    workspace->multiscalar.buckets = (p521_running_sum *)(void *)&start[layout->buckets_offset];
    workspace->multiscalar.bucket_capacity = layout->bucket_capacity;
}

/* Names a refused signature. The values of its refusal are already in `detail`. */
static p521_schnorr_status p521_refuse_item(p521_schnorr_error_detail *detail, size_t index,
                                            p521_schnorr_status cause) {
    detail->index = index;
    detail->cause = cause;
    return P521_SCHNORR_BATCH_INVALID_SIGNATURE;
}

/* Verifies each signature alone, up to the first bad one. */
static p521_schnorr_status p521_verify_one_by_one(const p521_schnorr_batch_item *items, size_t item_count,
                                                  p521_schnorr_error_detail *detail) {
    for (size_t index = 0; index < item_count; index++) {
        const p521_byte_span message = {items[index].message, items[index].message_length_bytes};
        const p521_byte_span signature = {items[index].signature, items[index].signature_length_bytes};
        p521_schnorr_status status = p521_verify_wire(items[index].public_key, &message, &signature, detail);
        if (status != P521_SCHNORR_OK) {
            return p521_refuse_item(detail, index, status);
        }
    }
    return P521_SCHNORR_OK;
}

/* Reads one signature and its key, and computes its challenge. */
static p521_schnorr_status p521_prepare_signature(p521_prepared_signature *prepared,
                                                  const p521_schnorr_batch_item *item,
                                                  p521_schnorr_error_detail *detail) {
    if (!p521_public_key_point(&prepared->key_point, item->public_key)) {
        return P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE;
    }
    const p521_byte_span signature = {item->signature, item->signature_length_bytes};
    p521_decoded_signature decoded;
    p521_schnorr_status status = p521_decode_signature(&decoded, &signature, detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    p521_affine_copy(&prepared->nonce_point, &decoded.nonce_point);
    p521_scalar_copy(&prepared->response, &decoded.response);
    const p521_byte_span message = {item->message, item->message_length_bytes};
    unsigned char challenge[P521_CHALLENGE_BYTES];
    p521_challenge(challenge, decoded.parts.nonce_point, item->public_key->internal_encoding, &message);
    p521_scalar_from_bytes_reduced(&prepared->challenge, challenge, P521_CHALLENGE_BYTES);
    return P521_SCHNORR_OK;
}

/* Prepares every signature, before any weight is drawn. */
static p521_schnorr_status p521_prepare_batch(p521_prepared_signature *prepared, const p521_schnorr_batch_item *items,
                                              size_t item_count, p521_schnorr_error_detail *detail) {
    for (size_t index = 0; index < item_count; index++) {
        p521_schnorr_status status = p521_prepare_signature(&prepared[index], &items[index], detail);
        if (status != P521_SCHNORR_OK) {
            return p521_refuse_item(detail, index, status);
        }
    }
    return P521_SCHNORR_OK;
}

/* a_1 = 1, then one draw for each other signature. */
static p521_schnorr_status p521_draw_weights(p521_prepared_signature *prepared, size_t item_count,
                                             p521_schnorr_weight_source weight_source, void *source_context,
                                             p521_schnorr_error_detail *detail) {
    p521_scalar_copy(&prepared[0].weight, &P521_SCALAR_ONE);
    for (size_t index = 1; index < item_count; index++) {
        unsigned char draw[P521_SCHNORR_WEIGHT_BYTES];
        if (!weight_source(source_context, draw)) {
            detail->index = index;
            return P521_SCHNORR_BATCH_WEIGHT_SOURCE_FAILED;
        }
        draw[0] = (unsigned char)(draw[0] & P521_WEIGHT_FIRST_BYTE_MASK);
        p521_scalar *weight = &prepared[index].weight;
        if (!p521_scalar_from_bytes(weight, draw) || p521_scalar_is_zero(weight)) {
            detail->index = index;
            return P521_SCHNORR_BATCH_WEIGHT_OUT_OF_RANGE;
        }
    }
    return P521_SCHNORR_OK;
}

/* Fills one term of the sum. */
static void p521_term_set(p521_term *term, const p521_affine_point *point) {
    p521_affine_copy(&term->point, point);
    p521_encode_point(term->encoding, point);
}

/* The terms of the right side; the scalar of G on the left side is their sum of a_i s_i. */
static void p521_batch_terms(p521_scalar *generator_scalar, p521_term *terms, const p521_prepared_signature *prepared,
                             size_t item_count) {
    p521_scalar_copy(generator_scalar, &P521_SCALAR_ZERO);
    for (size_t index = 0; index < item_count; index++) {
        const p521_prepared_signature *signature = &prepared[index];
        p521_scalar weighted_response;
        p521_scalar_mul(&weighted_response, &signature->weight, &signature->response);
        p521_scalar_add(generator_scalar, generator_scalar, &weighted_response);
        p521_term *nonce_term = &terms[P521_TERMS_PER_SIGNATURE * index];
        p521_scalar_copy(&nonce_term->scalar, &signature->weight);
        p521_term_set(nonce_term, &signature->nonce_point);
        p521_term *key_term = &terms[P521_TERMS_PER_SIGNATURE * index + 1u];
        p521_scalar_mul(&key_term->scalar, &signature->weight, &signature->challenge);
        p521_term_set(key_term, &signature->key_point);
    }
}

/* scalar * G for a public scalar. */
static void p521_multiply_generator_public(p521_jacobian_point *product, const p521_scalar *scalar) {
    unsigned char scalar_bytes[P521_SCALAR_BYTES];
    p521_scalar_to_bytes(scalar_bytes, scalar);
    p521_public_number generator_scalar;
    p521_public_number_from_bytes(&generator_scalar, scalar_bytes, P521_SCALAR_BYTES);
    p521_public_number zero;
    p521_public_number_from_bytes(&zero, scalar_bytes, 0);
    p521_affine_point generator;
    p521_affine_generator(&generator);
    p521_generator_minus_point(product, &generator_scalar, &zero, &generator);
}

/* Whether the equation of the batch holds. Two sides at infinity count as a failure: the caller
 * then looks at each signature. */
static int p521_batch_equation_holds(p521_batch_workspace *workspace, size_t item_count) {
    p521_scalar generator_scalar;
    p521_batch_terms(&generator_scalar, workspace->terms, workspace->prepared, item_count);
    p521_jacobian_point left_side;
    p521_multiply_generator_public(&left_side, &generator_scalar);
    p521_jacobian_point right_side;
    p521_multi_scalar_sum(&right_side, &workspace->multiscalar, workspace->terms,
                          P521_TERMS_PER_SIGNATURE * item_count);
    return p521_jacobian_equals(&left_side, &right_side);
}

#endif
