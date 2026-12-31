/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* The shared key of p521_schnorr_frost.h: its commitment and its shares. See frost.h. */
#ifndef P521_MODULE_FROST_GROUP_H
#define P521_MODULE_FROST_GROUP_H

#include "p521_schnorr_frost.h"

#include "../transcript.h"
#include "interpolation.h"
#include "key_addition.h"
#include "public_sum.h"

/* The name of our suite, in every hash it makes. */
static const p521_byte_span P521_FROST_PROFILE_ID = P521_SPAN_OF_LITERAL("bitcoin2050/p521-frost/v1");
static const p521_byte_span P521_FROST_COMMITMENT_TAG = P521_SPAN_OF_LITERAL("commitment");

/* ---- The commitment. */

/* The hash of the commitment: one field, as long as all its points together. */
static void p521_frost_hash_commitment(p521_schnorr_frost_group *group) {
    p521_shake256 sponge;
    p521_start_hash(&sponge, &P521_FROST_PROFILE_ID, &P521_FROST_COMMITMENT_TAG, P521_SCHNORR_FROST_GROUP_HASH_BYTES);
    p521_absorb_length(&sponge, (uint64_t)group->internal_threshold * P521_POINT_BYTES);
    for (size_t i = 0; i < group->internal_threshold; i++) {
        p521_shake256_absorb(&sponge, group->internal_commitment[i].internal_encoding, P521_POINT_BYTES);
    }
    p521_shake256_squeeze(&sponge, group->internal_hash, P521_SCHNORR_FROST_GROUP_HASH_BYTES);
}

static int p521_frost_threshold_is_good(size_t threshold) {
    return threshold >= P521_SCHNORR_FROST_SMALLEST_THRESHOLD && threshold <= P521_SCHNORR_FROST_LARGEST_THRESHOLD;
}

static void p521_frost_group_zero(p521_schnorr_frost_group *group) {
    group->internal_commitment = NULL;
    group->internal_threshold = 0;
    p521_zero_bytes(group->internal_hash, P521_SCHNORR_FROST_GROUP_HASH_BYTES);
}

p521_schnorr_status p521_schnorr_frost_group_from_commitment(p521_schnorr_frost_group *group,
                                                             const p521_schnorr_public_key *commitment,
                                                             size_t threshold, p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_frost_group_zero(group);
    if (!p521_frost_threshold_is_good(threshold)) {
        used_detail->index = threshold;
        return P521_SCHNORR_FROST_BAD_THRESHOLD;
    }
    for (size_t i = 0; i < threshold; i++) {
        p521_affine_point point;
        p521_schnorr_status status = p521_open_public_key(&point, &commitment[i]);
        if (status != P521_SCHNORR_OK) {
            used_detail->index = i;
            return status;
        }
    }
    group->internal_commitment = commitment;
    group->internal_threshold = threshold;
    p521_frost_hash_commitment(group);
    return P521_SCHNORR_OK;
}

const p521_schnorr_public_key *p521_schnorr_frost_group_public_key(const p521_schnorr_frost_group *group) {
    return &group->internal_commitment[0];
}

void p521_schnorr_frost_group_hash(const p521_schnorr_frost_group *group,
                                   unsigned char hash[P521_SCHNORR_FROST_GROUP_HASH_BYTES]) {
    p521_copy_bytes(hash, group->internal_hash, P521_SCHNORR_FROST_GROUP_HASH_BYTES);
}

/* Adds factor Y_i to a sum: the sum of factor i^j C_j. Returns 0 for a commitment that changed. */
static int p521_frost_add_public_share(p521_public_sum *sum, const p521_schnorr_frost_group *group, uint16_t identifier,
                                       const p521_scalar *factor) {
    p521_scalar member;
    p521_scalar_from_identifier(&member, identifier);
    p521_scalar power;
    p521_scalar_copy(&power, factor);
    for (size_t i = 0; i < group->internal_threshold; i++) {
        p521_affine_point point;
        if (!p521_public_key_point(&point, &group->internal_commitment[i])) {
            return 0;
        }
        p521_public_sum_add_product(sum, &power, &point);
        p521_scalar_mul(&power, &power, &member);
    }
    return 1;
}

/* Y_i. */
static p521_schnorr_status p521_frost_public_share_of(p521_affine_point *public_share,
                                                      const p521_schnorr_frost_group *group, uint16_t identifier) {
    if (group->internal_threshold == 0) {
        return P521_SCHNORR_FROST_NOT_READY;
    }
    if (identifier == 0) {
        return P521_SCHNORR_FROST_IDENTIFIER_ZERO;
    }
    p521_public_sum sum;
    p521_public_sum_start(&sum);
    if (!p521_frost_add_public_share(&sum, group, identifier, &P521_SCALAR_ONE)) {
        return P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE;
    }
    p521_jacobian_point total;
    p521_public_sum_finish(&total, &sum);
    return p521_jacobian_to_affine(public_share, &total) ? P521_SCHNORR_OK : P521_SCHNORR_FROST_SECRET_SHARE_IS_ZERO;
}

p521_schnorr_status p521_schnorr_frost_public_share(p521_schnorr_public_key *public_share,
                                                    const p521_schnorr_frost_group *group, uint16_t identifier,
                                                    p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    p521_affine_point point;
    p521_schnorr_status status = p521_frost_public_share_of(&point, group, identifier);
    if (status == P521_SCHNORR_OK) {
        p521_public_key_set(public_share, &point);
    } else {
        p521_public_key_zero(public_share);
    }
    return status;
}

/* ---- The dealer. */

/* f(i), from the highest coefficient down (Horner), in constant time. A key that changed gives none: its member would
 * refuse the share, and blame the dealer. */
static P521_NEVER_INLINE p521_schnorr_status p521_frost_evaluate(unsigned char secret_share[P521_SCALAR_BYTES],
                                                                 const p521_schnorr_secret_key *dealer_keys,
                                                                 size_t threshold, uint16_t identifier,
                                                                 p521_schnorr_error_detail *detail) {
    p521_scalar member;
    p521_scalar_from_identifier(&member, identifier);
    p521_scalar value;
    p521_scalar_copy(&value, &P521_SCALAR_ZERO);
    p521_scalar coefficient;
    p521_schnorr_status status = P521_SCHNORR_OK;
    for (size_t i = threshold; i-- > 0;) {
        status = p521_open_secret_key(&coefficient, &dealer_keys[i]);
        if (status != P521_SCHNORR_OK) {
            detail->index = i;
            break;
        }
        p521_scalar_mul(&value, &value, &member);
        p521_scalar_add(&value, &value, &coefficient);
    }
    if (status == P521_SCHNORR_OK && p521_scalar_is_zero(&value)) {
        status = P521_SCHNORR_FROST_SECRET_SHARE_IS_ZERO;
    }
    p521_scalar_to_bytes(secret_share, &value);
    p521_wipe(&value, sizeof(value));
    p521_wipe(&coefficient, sizeof(coefficient));
    return status;
}

p521_schnorr_status p521_schnorr_frost_deal_share(unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES],
                                                  const p521_schnorr_secret_key *dealer_keys, size_t threshold,
                                                  uint16_t identifier, p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_schnorr_status status = P521_SCHNORR_OK;
    if (!p521_frost_threshold_is_good(threshold)) {
        used_detail->index = threshold;
        status = P521_SCHNORR_FROST_BAD_THRESHOLD;
    } else if (identifier == 0) {
        status = P521_SCHNORR_FROST_IDENTIFIER_ZERO;
    } else {
        status = p521_frost_evaluate(secret_share, dealer_keys, threshold, identifier, used_detail);
        p521_clean_up();
    }
    if (status != P521_SCHNORR_OK) {
        p521_wipe(secret_share, P521_SCHNORR_FROST_SECRET_SHARE_BYTES);
    }
    return status;
}

/* ---- The members. */

/* Reads a share, and compares f(i) G with Y_i. */
static P521_NEVER_INLINE p521_schnorr_status
p521_frost_read_secret_share(p521_schnorr_secret_key *secret_share, const p521_schnorr_frost_group *group,
                             uint16_t identifier, const unsigned char bytes[P521_SCALAR_BYTES]) {
    p521_affine_point expected_point;
    p521_schnorr_status status = p521_frost_public_share_of(&expected_point, group, identifier);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    unsigned char expected_encoding[P521_POINT_BYTES];
    p521_encode_point(expected_encoding, &expected_point);
    p521_scalar scalar;
    if (!p521_scalar_from_bytes(&scalar, bytes)) {
        return P521_SCHNORR_FROST_SECRET_SHARE_NOT_BELOW_ORDER;
    }
    status = p521_make_secret_key(secret_share, &scalar, P521_SCHNORR_FROST_SECRET_SHARE_DOES_NOT_MATCH);
    p521_wipe(&scalar, sizeof(scalar));
    if (status == P521_SCHNORR_OK && p521_compare_public_bytes(secret_share->internal_public_key.internal_encoding,
                                                               expected_encoding, P521_POINT_BYTES) != 0) {
        return P521_SCHNORR_FROST_SECRET_SHARE_DOES_NOT_MATCH;
    }
    return status;
}

p521_schnorr_status p521_schnorr_frost_key_share_accept(
    p521_schnorr_frost_key_share *key_share, const p521_schnorr_frost_group *group, uint16_t identifier,
    const unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES], p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    p521_schnorr_status status =
        p521_frost_read_secret_share(&key_share->internal_secret_share, group, identifier, secret_share);
    p521_clean_up();
    if (status != P521_SCHNORR_OK) {
        p521_schnorr_frost_key_share_clear(key_share);
        return status;
    }
    p521_copy_bytes(key_share->internal_group_hash, group->internal_hash, P521_SCHNORR_FROST_GROUP_HASH_BYTES);
    key_share->internal_identifier = identifier;
    return P521_SCHNORR_OK;
}

/* S(f(i)): the bytes that p521_frost_read_secret_share reads. */
static P521_NEVER_INLINE p521_schnorr_status p521_frost_write_secret_share(
    unsigned char secret_share[P521_SCALAR_BYTES], const p521_schnorr_frost_key_share *key_share) {
    p521_scalar scalar;
    p521_schnorr_status status = p521_open_secret_key(&scalar, &key_share->internal_secret_share);
    if (status == P521_SCHNORR_OK) {
        p521_scalar_to_bytes(secret_share, &scalar);
    }
    p521_wipe(&scalar, sizeof(scalar));
    return status == P521_SCHNORR_SECRET_KEY_ZERO ? P521_SCHNORR_FROST_NOT_READY : status;
}

p521_schnorr_status
p521_schnorr_frost_key_share_secret(unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES],
                                    const p521_schnorr_frost_key_share *key_share, p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    p521_schnorr_status status = p521_frost_write_secret_share(secret_share, key_share);
    p521_clean_up();
    if (status != P521_SCHNORR_OK) {
        p521_wipe(secret_share, P521_SCHNORR_FROST_SECRET_SHARE_BYTES);
    }
    return status;
}

uint16_t p521_schnorr_frost_key_share_identifier(const p521_schnorr_frost_key_share *key_share) {
    return key_share->internal_identifier;
}

void p521_schnorr_frost_key_share_clear(p521_schnorr_frost_key_share *key_share) {
    p521_wipe(key_share, sizeof(*key_share));
    p521_clear_registers();
}

#endif
