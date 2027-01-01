/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* The session of p521_schnorr_musig2.h: the shares, and the signature they make. See musig2.h. */
#ifndef P521_MODULE_MUSIG2_SESSION_H
#define P521_MODULE_MUSIG2_SESSION_H

#include "musig2_group.h"
#include "musig2_nonce.h"
#include "nonce_pair.h"
#include "own_signature.h"

static const p521_byte_span P521_MUSIG_BINDING_TAG = P521_SPAN_OF_LITERAL("musig/binding");

static const unsigned char *p521_musig_public_nonce_at(const unsigned char *public_nonces, size_t member_index) {
    return &public_nonces[member_index * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
}

/* The status of a public nonce one of whose points was refused. */
static p521_schnorr_status p521_musig_public_nonce_status(p521_point_error error) {
    switch (error) {
    case P521_POINT_RESERVED_BITS_SET:
        return P521_SCHNORR_MUSIG_PUBLIC_NONCE_RESERVED_BITS_SET;
    case P521_POINT_COORDINATE_NOT_BELOW_PRIME:
        return P521_SCHNORR_MUSIG_PUBLIC_NONCE_COORDINATE_NOT_BELOW_PRIME;
    case P521_POINT_NOT_ON_CURVE:
        return P521_SCHNORR_MUSIG_PUBLIC_NONCE_NOT_ON_CURVE;
    case P521_POINT_OK:
        break;
    }
    return P521_SCHNORR_OK;
}

/* Reads U_i and V_i. */
static p521_schnorr_status
p521_musig_decode_public_nonce(p521_nonce_pair *points,
                               const unsigned char public_nonce[P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES],
                               p521_schnorr_error_detail *detail) {
    return p521_musig_public_nonce_status(p521_decode_nonce_pair(points, public_nonce, &detail->first_byte));
}

/* Looks for a public nonce that comes twice; `detail->index` is the place of the second one. */
static p521_schnorr_status p521_musig_check_nonces_differ(const unsigned char *public_nonces, size_t count,
                                                          p521_schnorr_error_detail *detail) {
    for (size_t i = 1; i < count; i++) {
        for (size_t earlier = 0; earlier < i; earlier++) {
            if (p521_compare_public_bytes(p521_musig_public_nonce_at(public_nonces, i),
                                          p521_musig_public_nonce_at(public_nonces, earlier),
                                          P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES) == 0) {
                detail->index = i;
                return P521_SCHNORR_MUSIG_DUPLICATE_PUBLIC_NONCE;
            }
        }
    }
    return P521_SCHNORR_OK;
}

/* U and V. */
static p521_schnorr_status p521_musig_sum_nonces(p521_nonce_pair *sums, const unsigned char *public_nonces,
                                                 size_t count, p521_schnorr_error_detail *detail) {
    p521_jacobian_point first_sum;
    p521_jacobian_point second_sum;
    p521_jacobian_infinity(&first_sum);
    p521_jacobian_infinity(&second_sum);
    for (size_t i = 0; i < count; i++) {
        p521_nonce_pair points;
        p521_schnorr_status status =
            p521_musig_decode_public_nonce(&points, p521_musig_public_nonce_at(public_nonces, i), detail);
        if (status != P521_SCHNORR_OK) {
            detail->index = i;
            return status;
        }
        p521_jacobian_add_affine_checked(&first_sum, &first_sum, &points.first);
        p521_jacobian_add_affine_checked(&second_sum, &second_sum, &points.second);
    }
    int are_finite =
        p521_jacobian_to_affine(&sums->first, &first_sum) && p521_jacobian_to_affine(&sums->second, &second_sum);
    return are_finite ? P521_SCHNORR_OK : P521_SCHNORR_MUSIG_NONCES_CANCEL;
}

/* b, from the sums of the nonces that the session keeps, the joint key and the message. */
static void p521_musig_binding(p521_scalar *binding, const p521_schnorr_musig_session *session,
                               const p521_byte_span *message) {
    const p521_byte_span inputs[4] = {
        {session->internal_nonce_sums, P521_POINT_BYTES},
        {&session->internal_nonce_sums[P521_POINT_BYTES], P521_POINT_BYTES},
        {session->internal_group->internal_public_key.internal_encoding, P521_POINT_BYTES},
        {message->bytes, message->length_bytes}};
    unsigned char draw[P521_SCALAR_DRAW_BYTES];
    p521_hash_fields(&P521_MUSIG_BINDING_TAG, inputs, 4u, draw, sizeof(draw));
    p521_scalar_from_draw(binding, draw);
}

/* e, from the point R that the session keeps, the joint key and the message. */
static void p521_musig_challenge(p521_scalar *challenge, const p521_schnorr_musig_session *session,
                                 const p521_byte_span *message) {
    unsigned char challenge_bytes[P521_CHALLENGE_BYTES];
    p521_challenge(challenge_bytes, session->internal_nonce_point,
                   session->internal_group->internal_public_key.internal_encoding, message);
    p521_scalar_from_bytes_reduced(challenge, challenge_bytes, P521_CHALLENGE_BYTES);
}

/* b, R and e, once the nonces are added up. */
static p521_schnorr_status p521_musig_set_session_values(p521_schnorr_musig_session *session,
                                                         const p521_nonce_pair *sums, const p521_byte_span *message) {
    p521_encode_point(session->internal_nonce_sums, &sums->first);
    p521_encode_point(&session->internal_nonce_sums[P521_POINT_BYTES], &sums->second);
    p521_scalar binding;
    p521_musig_binding(&binding, session, message);
    p521_public_sum sum;
    p521_public_sum_start(&sum);
    p521_public_sum_add_point(&sum, &sums->first);
    p521_public_sum_add_product(&sum, &binding, &sums->second);
    p521_jacobian_point total;
    p521_public_sum_finish(&total, &sum);
    p521_affine_point nonce_point;
    if (!p521_jacobian_to_affine(&nonce_point, &total)) {
        return P521_SCHNORR_MUSIG_NONCES_CANCEL;
    }
    p521_encode_point(session->internal_nonce_point, &nonce_point);
    p521_scalar challenge;
    p521_musig_challenge(&challenge, session, message);
    p521_copy_words(session->internal_binding_words, binding.limbs, P521_LIMB_COUNT);
    p521_copy_words(session->internal_challenge_words, challenge.limbs, P521_LIMB_COUNT);
    return P521_SCHNORR_OK;
}

static void p521_musig_session_zero(p521_schnorr_musig_session *session) {
    session->internal_group = NULL;
    session->internal_public_nonces = NULL;
    session->internal_message = NULL;
    session->internal_message_length_bytes = 0;
    p521_zero_bytes(session->internal_nonce_sums, P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES);
    p521_zero_words(session->internal_binding_words, P521_LIMB_COUNT);
    p521_zero_words(session->internal_challenge_words, P521_LIMB_COUNT);
    p521_zero_bytes(session->internal_nonce_point, P521_POINT_BYTES);
}

/* Checks the nonces and fills the session, whose group is set already. */
static p521_schnorr_status p521_musig_open_session(p521_schnorr_musig_session *session,
                                                   const unsigned char *public_nonces, size_t public_nonce_count,
                                                   const p521_byte_span *message, p521_schnorr_error_detail *detail) {
    size_t member_count = session->internal_group->internal_member_count;
    if (member_count == 0) {
        return P521_SCHNORR_MUSIG_NOT_READY;
    }
    if (public_nonce_count != member_count) {
        detail->index = public_nonce_count;
        return P521_SCHNORR_MUSIG_WRONG_COUNT;
    }
    p521_affine_point joint_point;
    p521_schnorr_status status = p521_open_public_key(&joint_point, &session->internal_group->internal_public_key);
    if (status == P521_SCHNORR_OK) {
        status = p521_musig_check_nonces_differ(public_nonces, member_count, detail);
    }
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    p521_nonce_pair sums;
    status = p521_musig_sum_nonces(&sums, public_nonces, member_count, detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    return p521_musig_set_session_values(session, &sums, message);
}

p521_schnorr_status p521_schnorr_musig_session_start(p521_schnorr_musig_session *session,
                                                     const p521_schnorr_musig_group *group,
                                                     const unsigned char *public_nonces, size_t public_nonce_count,
                                                     const unsigned char *message, size_t message_length_bytes,
                                                     p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    const p521_byte_span message_span = {message, message_length_bytes};
    p521_musig_session_zero(session);
    session->internal_group = group;
    p521_schnorr_status status =
        p521_musig_open_session(session, public_nonces, public_nonce_count, &message_span, used_detail);
    if (status != P521_SCHNORR_OK) {
        p521_musig_session_zero(session);
        return status;
    }
    session->internal_public_nonces = public_nonces;
    session->internal_message = message;
    session->internal_message_length_bytes = message_length_bytes;
    return P521_SCHNORR_OK;
}

/* ---- The shares. */

/* e a_i: what the key of a member is multiplied by in its share. */
static void p521_musig_key_factor(p521_scalar *key_factor, const p521_schnorr_musig_session *session,
                                  size_t member_index) {
    p521_scalar challenge;
    p521_copy_words(challenge.limbs, session->internal_challenge_words, P521_LIMB_COUNT);
    p521_scalar weight;
    p521_musig_weight(&weight, session->internal_group, member_index);
    p521_scalar_mul(key_factor, &challenge, &weight);
}

/* U_i + b V_i + e a_i P_i: what a good share multiplies the generator to. Returns 0 when the nonce or the key
 * cannot be read any more: one of them changed since the session started. */
static int p521_musig_expected_share_point(p521_jacobian_point *expected, const p521_schnorr_musig_session *session,
                                           size_t member_index) {
    p521_schnorr_error_detail unused_detail;
    p521_nonce_pair points;
    const unsigned char *public_nonce = p521_musig_public_nonce_at(session->internal_public_nonces, member_index);
    if (p521_musig_decode_public_nonce(&points, public_nonce, &unused_detail) != P521_SCHNORR_OK) {
        return 0;
    }
    p521_affine_point member_point;
    if (p521_open_public_key(&member_point, &session->internal_group->internal_members[member_index]) !=
        P521_SCHNORR_OK) {
        return 0;
    }
    p521_scalar binding;
    p521_copy_words(binding.limbs, session->internal_binding_words, P521_LIMB_COUNT);
    p521_scalar key_factor;
    p521_musig_key_factor(&key_factor, session, member_index);
    p521_public_sum sum;
    p521_public_sum_start(&sum);
    p521_public_sum_add_point(&sum, &points.first);
    p521_public_sum_add_product(&sum, &binding, &points.second);
    p521_public_sum_add_product(&sum, &key_factor, &member_point);
    p521_public_sum_finish(expected, &sum);
    return 1;
}

/* Checks that s_i G = U_i + b V_i + e a_i P_i. The share is multiplied as a secret is: one just made is not public
 * before this says that it is good. */
static P521_NEVER_INLINE p521_schnorr_status p521_musig_check_share(const p521_schnorr_musig_session *session,
                                                                    size_t member_index, const p521_scalar *share) {
    p521_jacobian_point expected;
    if (!p521_musig_expected_share_point(&expected, session, member_index)) {
        return P521_SCHNORR_MUSIG_SHARE_INVALID;
    }
    if (p521_scalar_is_zero(share)) {
        return p521_jacobian_is_infinity(&expected) ? P521_SCHNORR_OK : P521_SCHNORR_MUSIG_SHARE_INVALID;
    }
    p521_affine_point share_point;
    if (!p521_multiply_generator_secret(&share_point, share)) {
        return P521_SCHNORR_COMPUTATION_FAULT;
    }
    return p521_jacobian_equals_affine(&expected, &share_point) ? P521_SCHNORR_OK : P521_SCHNORR_MUSIG_SHARE_INVALID;
}

/* Whether L, b and e are still those of the group, of the nonces and of the message. A share is made of them and checked
 * with them: that check alone accepts a share that a bit lost in one of them made wrong. */
static int p521_musig_session_is_whole(const p521_schnorr_musig_session *session) {
    const p521_schnorr_musig_group *group = session->internal_group;
    p521_affine_point joint_point;
    if (p521_open_public_key(&joint_point, &group->internal_public_key) != P521_SCHNORR_OK) {
        return 0;
    }
    unsigned char list_hash[P521_SCHNORR_MUSIG_LIST_HASH_BYTES];
    p521_musig_hash_list(list_hash, group);
    const p521_byte_span message = {session->internal_message, session->internal_message_length_bytes};
    p521_scalar binding;
    p521_musig_binding(&binding, session, &message);
    p521_scalar challenge;
    p521_musig_challenge(&challenge, session, &message);
    return p521_compare_public_bytes(list_hash, group->internal_list_hash, sizeof(list_hash)) == 0 &&
           p521_words_hold(session->internal_binding_words, &binding) &&
           p521_words_hold(session->internal_challenge_words, &challenge);
}

/* Checks a share that this member just made. */
static p521_schnorr_status p521_musig_check_own_share(const p521_schnorr_musig_session *session, size_t signer_index,
                                                      const p521_scalar *share) {
    p521_schnorr_status status = p521_musig_check_share(session, signer_index, share);
    if (status == P521_SCHNORR_OK && !p521_musig_session_is_whole(session)) {
        return P521_SCHNORR_COMPUTATION_FAULT;
    }
    return status;
}

/* Whether a nonce was made for this session; `signer_index` is the place of its owner. */
static p521_schnorr_status p521_musig_check_nonce_fits(const p521_schnorr_musig_session *session,
                                                       const p521_schnorr_musig_secret_nonce *secret_nonce,
                                                       size_t signer_index) {
    const p521_schnorr_musig_group *group = session->internal_group;
    if (secret_nonce->internal_is_for_a_group != 0 &&
        (p521_compare_public_bytes(secret_nonce->internal_list_hash, group->internal_list_hash,
                                   P521_SCHNORR_MUSIG_LIST_HASH_BYTES) != 0 ||
         !p521_public_keys_are_equal(secret_nonce->internal_group_key, group->internal_public_key.internal_encoding))) {
        return P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_GROUP;
    }
    if (secret_nonce->internal_is_for_a_message != 0) {
        const p521_byte_span message = {session->internal_message, session->internal_message_length_bytes};
        unsigned char message_hash[P521_SCHNORR_MUSIG_MESSAGE_HASH_BYTES];
        p521_musig_hash_message(message_hash, &message);
        if (p521_compare_public_bytes(secret_nonce->internal_message_hash, message_hash, sizeof(message_hash)) != 0) {
            return P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_MESSAGE;
        }
    }
    const unsigned char *registered = p521_musig_public_nonce_at(session->internal_public_nonces, signer_index);
    int is_registered = p521_compare_public_bytes(secret_nonce->internal_public_nonce, registered,
                                                  P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES) == 0;
    return is_registered ? P521_SCHNORR_OK : P521_SCHNORR_MUSIG_NONCE_NOT_IN_THE_SESSION;
}

/* Checks everything a share needs before a secret is touched, and finds the place of the signer. */
static p521_schnorr_status p521_musig_check_signer(size_t *signer_index, const p521_schnorr_musig_session *session,
                                                   const p521_schnorr_musig_secret_nonce *secret_nonce,
                                                   const p521_schnorr_secret_key *secret_key) {
    if (session->internal_group == NULL) {
        return P521_SCHNORR_MUSIG_NOT_READY;
    }
    const unsigned char *signer_key = secret_key->internal_public_key.internal_encoding;
    if (!p521_public_keys_are_equal(secret_nonce->internal_signer_key, signer_key)) {
        return P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_KEY;
    }
    *signer_index = p521_musig_place_of(session->internal_group, signer_key);
    if (*signer_index == session->internal_group->internal_member_count) {
        return P521_SCHNORR_MUSIG_NOT_A_MEMBER;
    }
    return p521_musig_check_nonce_fits(session, secret_nonce, *signer_index);
}

/* What a share is made from. */
typedef struct p521_musig_share_workspace {
    p521_scalar secret;
    p521_scalar first_nonce;
    p521_scalar second_nonce;
} p521_musig_share_workspace;

/* s_i = u_i + b v_i + e a_i d_i, in constant time. The nonce and the key are not zero. */
static P521_NEVER_INLINE p521_schnorr_status p521_musig_respond(p521_scalar *share,
                                                                const p521_schnorr_musig_session *session,
                                                                size_t signer_index,
                                                                const p521_schnorr_musig_secret_nonce *secret_nonce,
                                                                const p521_schnorr_secret_key *secret_key) {
    p521_musig_share_workspace work;
    if (!p521_secret_of_key(&work.secret, secret_key)) {
        return P521_SCHNORR_SECRET_KEY_ZERO;
    }
    p521_copy_words(work.first_nonce.limbs, secret_nonce->internal_first_words, P521_LIMB_COUNT);
    p521_copy_words(work.second_nonce.limbs, secret_nonce->internal_second_words, P521_LIMB_COUNT);
    p521_scalar binding;
    p521_copy_words(binding.limbs, session->internal_binding_words, P521_LIMB_COUNT);
    p521_scalar key_factor;
    p521_musig_key_factor(&key_factor, session, signer_index);
    p521_scalar_mul(&work.secret, &work.secret, &key_factor);
    p521_scalar_mul(&work.second_nonce, &work.second_nonce, &binding);
    p521_scalar_add(share, &work.first_nonce, &work.second_nonce);
    p521_scalar_add(share, share, &work.secret);
    p521_wipe(&work, sizeof(work));
    return P521_SCHNORR_OK;
}

/* Makes a share and checks it. `cause` says why a share just made is not good. */
static P521_NEVER_INLINE p521_schnorr_status p521_musig_make_share(p521_scalar *share,
                                                                   const p521_schnorr_musig_session *session,
                                                                   const p521_schnorr_musig_secret_nonce *secret_nonce,
                                                                   const p521_schnorr_secret_key *secret_key,
                                                                   p521_schnorr_status *cause) {
    /* Zero is a nonce that was wiped, or never made. */
    if (p521_secret_words_are_zero(secret_nonce->internal_first_words)) {
        return P521_SCHNORR_MUSIG_NONCE_ALREADY_USED;
    }
    size_t signer_index = 0;
    p521_schnorr_status status = p521_musig_check_signer(&signer_index, session, secret_nonce, secret_key);
    if (status == P521_SCHNORR_OK) {
        status = p521_musig_respond(share, session, signer_index, secret_nonce, secret_key);
    }
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    *cause = p521_musig_check_own_share(session, signer_index, share);
    return *cause == P521_SCHNORR_OK ? P521_SCHNORR_OK : P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED;
}

p521_schnorr_status p521_schnorr_musig_sign_share(const p521_schnorr_musig_session *session,
                                                  p521_schnorr_musig_secret_nonce *secret_nonce,
                                                  const p521_schnorr_secret_key *secret_key,
                                                  unsigned char share[P521_SCHNORR_MUSIG_SHARE_BYTES],
                                                  p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_scalar made_share;
    p521_schnorr_status status =
        p521_musig_make_share(&made_share, session, secret_nonce, secret_key, &used_detail->cause);
    p521_schnorr_musig_secret_nonce_clear(secret_nonce);
    p521_clean_up();
    if (status == P521_SCHNORR_OK) {
        p521_scalar_to_bytes(share, &made_share);
    } else {
        p521_zero_bytes(share, P521_SCHNORR_MUSIG_SHARE_BYTES);
    }
    p521_wipe(&made_share, sizeof(made_share));
    return status;
}

/* Reads and checks the share of a member of a session that started. */
static p521_schnorr_status p521_musig_read_share(p521_scalar *share, const p521_schnorr_musig_session *session,
                                                 size_t member_index, const unsigned char bytes[P521_SCALAR_BYTES],
                                                 p521_schnorr_error_detail *detail) {
    if (!p521_scalar_from_bytes(share, bytes)) {
        detail->index = member_index;
        return P521_SCHNORR_MUSIG_SHARE_NOT_BELOW_ORDER;
    }
    p521_schnorr_status status = p521_musig_check_share(session, member_index, share);
    if (status == P521_SCHNORR_MUSIG_SHARE_INVALID) {
        detail->index = member_index;
    }
    return status;
}

p521_schnorr_status p521_schnorr_musig_verify_share(const p521_schnorr_musig_session *session, size_t member_index,
                                                    const unsigned char share[P521_SCHNORR_MUSIG_SHARE_BYTES],
                                                    p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    if (session->internal_group == NULL) {
        return P521_SCHNORR_MUSIG_NOT_READY;
    }
    if (member_index >= session->internal_group->internal_member_count) {
        used_detail->index = member_index;
        return P521_SCHNORR_MUSIG_NO_SUCH_MEMBER;
    }
    p521_scalar read_share;
    return p521_musig_read_share(&read_share, session, member_index, share, used_detail);
}

/* ---- The signature. */

/* s: the sum of the shares, each one checked, and e T. */
static p521_schnorr_status p521_musig_sum_shares(p521_scalar *response, const p521_schnorr_musig_session *session,
                                                 const unsigned char *shares, p521_schnorr_error_detail *detail) {
    p521_scalar challenge;
    p521_copy_words(challenge.limbs, session->internal_challenge_words, P521_LIMB_COUNT);
    p521_scalar total_tweak;
    p521_copy_words(total_tweak.limbs, session->internal_group->internal_tweak_words, P521_LIMB_COUNT);
    p521_scalar_mul(response, &challenge, &total_tweak);
    for (size_t i = 0; i < session->internal_group->internal_member_count; i++) {
        p521_scalar share;
        p521_schnorr_status status = p521_musig_read_share(&share, session, i, &shares[i * P521_SCALAR_BYTES], detail);
        if (status != P521_SCHNORR_OK) {
            return status;
        }
        p521_scalar_add(response, response, &share);
    }
    return P521_SCHNORR_OK;
}

/* Joins the shares and verifies the signature. */
static p521_schnorr_status p521_musig_join_shares(p521_decoded_signature *joined,
                                                  const p521_schnorr_musig_session *session,
                                                  const unsigned char *shares, size_t share_count,
                                                  p521_schnorr_error_detail *detail) {
    if (session->internal_group == NULL) {
        return P521_SCHNORR_MUSIG_NOT_READY;
    }
    if (share_count != session->internal_group->internal_member_count) {
        detail->index = share_count;
        return P521_SCHNORR_MUSIG_WRONG_COUNT;
    }
    p521_scalar response;
    p521_schnorr_status status = p521_musig_sum_shares(&response, session, shares, detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    p521_copy_bytes(joined->parts.nonce_point, session->internal_nonce_point, P521_POINT_BYTES);
    p521_scalar_to_bytes(joined->parts.response, &response);
    const p521_byte_span message = {session->internal_message, session->internal_message_length_bytes};
    detail->cause = p521_verify_own_signature(joined, &session->internal_group->internal_public_key, &message);
    return detail->cause == P521_SCHNORR_OK ? P521_SCHNORR_OK : P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED;
}

p521_schnorr_status p521_schnorr_musig_combine(const p521_schnorr_musig_session *session, const unsigned char *shares,
                                               size_t share_count,
                                               unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES],
                                               p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_decoded_signature joined;
    p521_schnorr_status status = p521_musig_join_shares(&joined, session, shares, share_count, used_detail);
    if (status == P521_SCHNORR_OK) {
        p521_join_signature(signature, &joined.parts);
    } else {
        p521_zero_bytes(signature, P521_WIRE_SIGNATURE_BYTES);
    }
    return status;
}

#endif
