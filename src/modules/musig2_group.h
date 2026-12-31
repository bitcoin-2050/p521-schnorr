/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* The group of p521_schnorr_musig2.h: the keys joined, and the numbers added to them. See musig2.h. */
#ifndef P521_MODULE_MUSIG2_GROUP_H
#define P521_MODULE_MUSIG2_GROUP_H

#include "p521_schnorr_musig2.h"

#include "../transcript.h"
#include "key_addition.h"
#include "public_sum.h"

static const p521_byte_span P521_MUSIG_LIST_TAG = P521_SPAN_OF_LITERAL("musig/list");
static const p521_byte_span P521_MUSIG_WEIGHT_TAG = P521_SPAN_OF_LITERAL("musig/weight");

/* The place of the member whose key is not multiplied: a_2 = 1. */
#define P521_MUSIG_PLAIN_MEMBER_INDEX 1u
#define P521_MUSIG_SMALLEST_GROUP 2u

static int p521_public_keys_are_equal(const unsigned char left[P521_POINT_BYTES],
                                      const unsigned char right[P521_POINT_BYTES]) {
    return p521_compare_public_bytes(left, right, P521_POINT_BYTES) == 0;
}

/* L. The list is one field of the hash, as long as all its keys together. */
static void p521_musig_hash_list(unsigned char list_hash[P521_SCHNORR_MUSIG_LIST_HASH_BYTES],
                                 const p521_schnorr_musig_group *group) {
    p521_shake256 sponge;
    p521_start_hash(&sponge, &P521_PROFILE_ID, &P521_MUSIG_LIST_TAG, P521_SCHNORR_MUSIG_LIST_HASH_BYTES);
    p521_absorb_length(&sponge, (uint64_t)group->internal_member_count * P521_POINT_BYTES);
    for (size_t i = 0; i < group->internal_member_count; i++) {
        p521_shake256_absorb(&sponge, group->internal_members[i].internal_encoding, P521_POINT_BYTES);
    }
    p521_shake256_squeeze(&sponge, list_hash, P521_SCHNORR_MUSIG_LIST_HASH_BYTES);
}

/* a_i. */
static void p521_musig_weight(p521_scalar *weight, const p521_schnorr_musig_group *group, size_t member_index) {
    if (member_index == P521_MUSIG_PLAIN_MEMBER_INDEX) {
        p521_scalar_copy(weight, &P521_SCALAR_ONE);
        return;
    }
    const p521_byte_span inputs[2] = {
        {group->internal_list_hash, P521_SCHNORR_MUSIG_LIST_HASH_BYTES},
        {group->internal_members[member_index].internal_encoding, P521_POINT_BYTES},
    };
    unsigned char draw[P521_SCALAR_DRAW_BYTES];
    p521_hash_fields(&P521_MUSIG_WEIGHT_TAG, inputs, 2u, draw, sizeof(draw));
    p521_scalar_from_draw(weight, draw);
}

/* Looks for a key that comes twice; `detail->index` is the place of the second one. */
static p521_schnorr_status p521_musig_check_members_differ(const p521_schnorr_public_key *members, size_t member_count,
                                                           p521_schnorr_error_detail *detail) {
    for (size_t i = 1; i < member_count; i++) {
        for (size_t earlier = 0; earlier < i; earlier++) {
            if (p521_public_keys_are_equal(members[i].internal_encoding, members[earlier].internal_encoding)) {
                detail->index = i;
                return P521_SCHNORR_MUSIG_DUPLICATE_KEY;
            }
        }
    }
    return P521_SCHNORR_OK;
}

/* Q_0. */
static p521_schnorr_status p521_musig_join_keys(p521_schnorr_musig_group *group, p521_schnorr_error_detail *detail) {
    p521_public_sum sum;
    p521_public_sum_start(&sum);
    for (size_t i = 0; i < group->internal_member_count; i++) {
        p521_affine_point member_point;
        p521_schnorr_status status = p521_open_public_key(&member_point, &group->internal_members[i]);
        if (status != P521_SCHNORR_OK) {
            detail->index = i;
            return status;
        }
        p521_scalar weight;
        p521_musig_weight(&weight, group, i);
        if (p521_scalar_is_zero(&weight)) {
            return P521_SCHNORR_MUSIG_KEYS_CANCEL;
        }
        p521_public_sum_add_product(&sum, &weight, &member_point);
    }
    p521_jacobian_point total;
    p521_public_sum_finish(&total, &sum);
    p521_affine_point joint_point;
    if (!p521_jacobian_to_affine(&joint_point, &total)) {
        return P521_SCHNORR_MUSIG_KEYS_CANCEL;
    }
    p521_public_key_set(&group->internal_public_key, &joint_point);
    return P521_SCHNORR_OK;
}

static void p521_musig_group_zero(p521_schnorr_musig_group *group) {
    group->internal_members = NULL;
    group->internal_member_count = 0;
    p521_zero_bytes(group->internal_list_hash, P521_SCHNORR_MUSIG_LIST_HASH_BYTES);
    p521_zero_words(group->internal_tweak_words, P521_LIMB_COUNT);
    p521_public_key_zero(&group->internal_public_key);
}

/* Q = Q + t G and T = T + t. */
static p521_schnorr_status p521_musig_add_tweak(p521_schnorr_musig_group *group,
                                                const unsigned char tweak_bytes[P521_SCALAR_BYTES]) {
    if (group->internal_member_count == 0) {
        return P521_SCHNORR_MUSIG_NOT_READY;
    }
    p521_scalar tweak;
    if (!p521_scalar_from_bytes(&tweak, tweak_bytes)) {
        return P521_SCHNORR_TWEAK_NOT_BELOW_ORDER;
    }
    p521_affine_point joint_point;
    p521_schnorr_status status = p521_open_public_key(&joint_point, &group->internal_public_key);
    if (status == P521_SCHNORR_OK) {
        status = p521_point_plus_multiple(&joint_point, &joint_point, &tweak, P521_SCHNORR_TWEAK_CANCELS_THE_KEY);
    }
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    p521_scalar total_tweak;
    p521_copy_words(total_tweak.limbs, group->internal_tweak_words, P521_LIMB_COUNT);
    p521_scalar_add(&total_tweak, &total_tweak, &tweak);
    p521_copy_words(group->internal_tweak_words, total_tweak.limbs, P521_LIMB_COUNT);
    p521_public_key_set(&group->internal_public_key, &joint_point);
    return P521_SCHNORR_OK;
}

/* The place of a key in a group, or the number of members when it is not there. */
static size_t p521_musig_place_of(const p521_schnorr_musig_group *group, const unsigned char key[P521_POINT_BYTES]) {
    size_t place = 0;
    while (place < group->internal_member_count &&
           !p521_public_keys_are_equal(group->internal_members[place].internal_encoding, key)) {
        place++;
    }
    return place;
}

void p521_schnorr_musig_sort_keys(p521_schnorr_public_key *keys, size_t key_count) {
    for (size_t sorted_count = 1; sorted_count < key_count; sorted_count++) {
        p521_schnorr_public_key moved;
        p521_public_key_copy(&moved, &keys[sorted_count]);
        size_t place = sorted_count;
        while (place > 0 && p521_compare_public_bytes(keys[place - 1u].internal_encoding, moved.internal_encoding,
                                                      P521_POINT_BYTES) > 0) {
            p521_public_key_copy(&keys[place], &keys[place - 1u]);
            place--;
        }
        p521_public_key_copy(&keys[place], &moved);
    }
}

p521_schnorr_status p521_schnorr_musig_group_from_keys(p521_schnorr_musig_group *group,
                                                       const p521_schnorr_public_key *members, size_t member_count,
                                                       p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_musig_group_zero(group);
    if (member_count < P521_MUSIG_SMALLEST_GROUP) {
        return P521_SCHNORR_MUSIG_TOO_FEW_MEMBERS;
    }
    p521_schnorr_status status = p521_musig_check_members_differ(members, member_count, used_detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    group->internal_members = members;
    group->internal_member_count = member_count;
    p521_musig_hash_list(group->internal_list_hash, group);
    status = p521_musig_join_keys(group, used_detail);
    if (status != P521_SCHNORR_OK) {
        p521_musig_group_zero(group);
    }
    return status;
}

p521_schnorr_status p521_schnorr_musig_group_add_raw_tweak(p521_schnorr_musig_group *group,
                                                           const unsigned char tweak[P521_SCHNORR_MUSIG_TWEAK_BYTES],
                                                           p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    p521_schnorr_status status = p521_musig_add_tweak(group, tweak);
    if (status != P521_SCHNORR_OK) {
        p521_musig_group_zero(group);
    }
    return status;
}

const p521_schnorr_public_key *p521_schnorr_musig_group_public_key(const p521_schnorr_musig_group *group) {
    return &group->internal_public_key;
}

#endif
