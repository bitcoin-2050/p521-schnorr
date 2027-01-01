/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* The session of p521_schnorr_frost.h: the shares, and the signature they make (RFC 9591, sections 4.4 to 5.3).
 * See frost.h. */
#ifndef P521_MODULE_FROST_SESSION_H
#define P521_MODULE_FROST_SESSION_H

#include "frost_group.h"
#include "frost_nonce.h"
#include "interpolation.h"
#include "nonce_pair.h"
#include "own_signature.h"

static const p521_byte_span P521_FROST_BINDING_TAG = P521_SPAN_OF_LITERAL("rho");
static const p521_byte_span P521_FROST_MESSAGE_TAG = P521_SPAN_OF_LITERAL("msg");
static const p521_byte_span P521_FROST_LIST_TAG = P521_SPAN_OF_LITERAL("com");

/* What the list of the signers holds for each one: S(i), C(D_i) and C(E_i). */
#define P521_FROST_LIST_ENTRY_BYTES (P521_SCALAR_BYTES + P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES)
/* The input of H1: C(Q), the hash of the message, the hash of the list and S(i). */
#define P521_FROST_BINDING_INPUT_BYTES                                                                                 \
    (P521_POINT_BYTES + 2u * P521_SCHNORR_FROST_SESSION_HASH_BYTES + P521_SCALAR_BYTES)

/* ---- The list of the signers. */

/* S(i). */
static void p521_frost_identifier_bytes(unsigned char bytes[P521_SCALAR_BYTES], uint16_t identifier) {
    p521_scalar scalar;
    p521_scalar_from_identifier(&scalar, identifier);
    p521_scalar_to_bytes(bytes, &scalar);
}

/* The identifiers go up: none comes twice, and everybody hashes the same list. */
static p521_schnorr_status p521_frost_check_order(const p521_schnorr_frost_signer *signers, size_t signer_count,
                                                  p521_schnorr_error_detail *detail) {
    uint16_t earlier_identifier = 0;
    for (size_t i = 0; i < signer_count; i++) {
        if (signers[i].identifier <= earlier_identifier) {
            detail->index = i;
            return signers[i].identifier == 0 ? P521_SCHNORR_FROST_IDENTIFIER_ZERO
                                              : P521_SCHNORR_FROST_SIGNERS_OUT_OF_ORDER;
        }
        earlier_identifier = signers[i].identifier;
    }
    return P521_SCHNORR_OK;
}

/* H4 of the message. */
static void p521_frost_hash_message(unsigned char hash[P521_SCHNORR_FROST_SESSION_HASH_BYTES],
                                    const p521_byte_span *message) {
    p521_hash_fields_of_profile(&P521_FROST_PROFILE_ID, &P521_FROST_MESSAGE_TAG, message, 1u, hash,
                                P521_SCHNORR_FROST_SESSION_HASH_BYTES);
}

/* H5 of the list. */
static void p521_frost_hash_signers(unsigned char hash[P521_SCHNORR_FROST_SESSION_HASH_BYTES],
                                    const p521_schnorr_frost_session *session) {
    p521_shake256 sponge;
    p521_start_hash(&sponge, &P521_FROST_PROFILE_ID, &P521_FROST_LIST_TAG, P521_SCHNORR_FROST_SESSION_HASH_BYTES);
    p521_absorb_length(&sponge, (uint64_t)session->internal_signer_count * P521_FROST_LIST_ENTRY_BYTES);
    for (size_t i = 0; i < session->internal_signer_count; i++) {
        unsigned char identifier_bytes[P521_SCALAR_BYTES];
        p521_frost_identifier_bytes(identifier_bytes, session->internal_signers[i].identifier);
        p521_shake256_absorb(&sponge, identifier_bytes, sizeof(identifier_bytes));
        p521_shake256_absorb(&sponge, session->internal_signers[i].public_nonce, P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES);
    }
    p521_shake256_squeeze(&sponge, hash, P521_SCHNORR_FROST_SESSION_HASH_BYTES);
}

/* rho_i. */
static void p521_frost_binding_factor(p521_scalar *factor, const p521_schnorr_frost_session *session,
                                      size_t signer_index) {
    unsigned char hashed[P521_FROST_BINDING_INPUT_BYTES];
    unsigned char *next = hashed;
    p521_copy_bytes(next, session->internal_group->internal_commitment[0].internal_encoding, P521_POINT_BYTES);
    next += P521_POINT_BYTES;
    p521_copy_bytes(next, session->internal_message_hash, P521_SCHNORR_FROST_SESSION_HASH_BYTES);
    next += P521_SCHNORR_FROST_SESSION_HASH_BYTES;
    p521_copy_bytes(next, session->internal_signers_hash, P521_SCHNORR_FROST_SESSION_HASH_BYTES);
    next += P521_SCHNORR_FROST_SESSION_HASH_BYTES;
    p521_frost_identifier_bytes(next, session->internal_signers[signer_index].identifier);
    const p521_byte_span input = {hashed, sizeof(hashed)};
    unsigned char draw[P521_SCALAR_DRAW_BYTES];
    p521_hash_fields_of_profile(&P521_FROST_PROFILE_ID, &P521_FROST_BINDING_TAG, &input, 1u, draw, sizeof(draw));
    p521_scalar_from_draw(factor, draw);
}

/* ---- The start. */

/* The status of a public nonce one of whose points was refused. */
static p521_schnorr_status p521_frost_public_nonce_status(p521_point_error error) {
    switch (error) {
    case P521_POINT_RESERVED_BITS_SET:
        return P521_SCHNORR_FROST_PUBLIC_NONCE_RESERVED_BITS_SET;
    case P521_POINT_COORDINATE_NOT_BELOW_PRIME:
        return P521_SCHNORR_FROST_PUBLIC_NONCE_COORDINATE_NOT_BELOW_PRIME;
    case P521_POINT_NOT_ON_CURVE:
        return P521_SCHNORR_FROST_PUBLIC_NONCE_NOT_ON_CURVE;
    case P521_POINT_OK:
        break;
    }
    return P521_SCHNORR_OK;
}

/* Adds D_i + rho_i E_i to a sum. */
static p521_schnorr_status p521_frost_add_nonce(p521_public_sum *sum, const p521_schnorr_frost_session *session,
                                                size_t signer_index, p521_schnorr_error_detail *detail) {
    p521_nonce_pair pair;
    p521_point_error error =
        p521_decode_nonce_pair(&pair, session->internal_signers[signer_index].public_nonce, &detail->first_byte);
    if (error != P521_POINT_OK) {
        detail->index = signer_index;
        return p521_frost_public_nonce_status(error);
    }
    p521_scalar factor;
    p521_frost_binding_factor(&factor, session, signer_index);
    p521_public_sum_add_point(sum, &pair.first);
    p521_public_sum_add_product(sum, &factor, &pair.second);
    return P521_SCHNORR_OK;
}

/* c, from the point R that the session keeps, the key of the group and the message. */
static void p521_frost_challenge(p521_scalar *challenge, const p521_schnorr_frost_session *session,
                                 const p521_byte_span *message) {
    unsigned char challenge_bytes[P521_CHALLENGE_BYTES];
    p521_challenge(challenge_bytes, session->internal_nonce_point,
                   session->internal_group->internal_commitment[0].internal_encoding, message);
    p521_scalar_from_bytes_reduced(challenge, challenge_bytes, P521_CHALLENGE_BYTES);
}

/* R, then c. */
static p521_schnorr_status p521_frost_set_challenge(p521_schnorr_frost_session *session, const p521_byte_span *message,
                                                    p521_schnorr_error_detail *detail) {
    p521_public_sum sum;
    p521_public_sum_start(&sum);
    for (size_t i = 0; i < session->internal_signer_count; i++) {
        p521_schnorr_status status = p521_frost_add_nonce(&sum, session, i, detail);
        if (status != P521_SCHNORR_OK) {
            return status;
        }
    }
    p521_jacobian_point total;
    p521_public_sum_finish(&total, &sum);
    p521_affine_point nonce_point;
    if (!p521_jacobian_to_affine(&nonce_point, &total)) {
        return P521_SCHNORR_FROST_NONCES_CANCEL;
    }
    p521_encode_point(session->internal_nonce_point, &nonce_point);
    p521_scalar challenge;
    p521_frost_challenge(&challenge, session, message);
    p521_copy_words(session->internal_challenge_words, challenge.limbs, P521_LIMB_COUNT);
    return P521_SCHNORR_OK;
}

static void p521_frost_session_zero(p521_schnorr_frost_session *session) {
    session->internal_group = NULL;
    session->internal_signers = NULL;
    session->internal_signer_count = 0;
    session->internal_message = NULL;
    session->internal_message_length_bytes = 0;
    p521_zero_bytes(session->internal_message_hash, P521_SCHNORR_FROST_SESSION_HASH_BYTES);
    p521_zero_bytes(session->internal_signers_hash, P521_SCHNORR_FROST_SESSION_HASH_BYTES);
    p521_zero_words(session->internal_challenge_words, P521_LIMB_COUNT);
    p521_zero_bytes(session->internal_nonce_point, P521_POINT_BYTES);
}

/* Checks the signers and fills the session, whose pointers are set already. */
static p521_schnorr_status p521_frost_open_session(p521_schnorr_frost_session *session,
                                                   p521_schnorr_error_detail *detail) {
    if (session->internal_group->internal_threshold == 0) {
        return P521_SCHNORR_FROST_NOT_READY;
    }
    if (session->internal_signer_count < session->internal_group->internal_threshold) {
        detail->index = session->internal_signer_count;
        return P521_SCHNORR_FROST_NOT_ENOUGH_SIGNERS;
    }
    p521_affine_point group_point;
    p521_schnorr_status status = p521_open_public_key(&group_point, &session->internal_group->internal_commitment[0]);
    if (status == P521_SCHNORR_OK) {
        status = p521_frost_check_order(session->internal_signers, session->internal_signer_count, detail);
    }
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    const p521_byte_span message = {session->internal_message, session->internal_message_length_bytes};
    p521_frost_hash_message(session->internal_message_hash, &message);
    p521_frost_hash_signers(session->internal_signers_hash, session);
    return p521_frost_set_challenge(session, &message, detail);
}

p521_schnorr_status p521_schnorr_frost_session_start(p521_schnorr_frost_session *session,
                                                     const p521_schnorr_frost_group *group,
                                                     const p521_schnorr_frost_signer *signers, size_t signer_count,
                                                     const unsigned char *message, size_t message_length_bytes,
                                                     p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    session->internal_group = group;
    session->internal_signers = signers;
    session->internal_signer_count = signer_count;
    session->internal_message = message;
    session->internal_message_length_bytes = message_length_bytes;
    p521_schnorr_status status = p521_frost_open_session(session, used_detail);
    if (status != P521_SCHNORR_OK) {
        p521_frost_session_zero(session);
    }
    return status;
}

/* ---- The shares. */

/* c l_i: what the share of a member is multiplied by. */
static void p521_frost_key_factor(p521_scalar *key_factor, const p521_schnorr_frost_session *session,
                                  size_t signer_index) {
    p521_scalar challenge;
    p521_copy_words(challenge.limbs, session->internal_challenge_words, P521_LIMB_COUNT);
    p521_scalar interpolation;
    p521_interpolation_factor(&interpolation, session->internal_signers, session->internal_signer_count, signer_index);
    p521_scalar_mul(key_factor, &challenge, &interpolation);
}

/* Checks that z_i G = D_i + rho_i E_i + c l_i Y_i. The share is multiplied as a secret is: one just made is not
 * public before this says that it is good. */
static P521_NEVER_INLINE p521_schnorr_status p521_frost_check_share(const p521_schnorr_frost_session *session,
                                                                    size_t signer_index, const p521_scalar *share) {
    p521_schnorr_error_detail unused_detail;
    p521_scalar key_factor;
    p521_frost_key_factor(&key_factor, session, signer_index);
    p521_public_sum sum;
    p521_public_sum_start(&sum);
    if (p521_frost_add_nonce(&sum, session, signer_index, &unused_detail) != P521_SCHNORR_OK ||
        !p521_frost_add_public_share(&sum, session->internal_group, session->internal_signers[signer_index].identifier,
                                     &key_factor)) {
        return P521_SCHNORR_FROST_SHARE_INVALID;
    }
    p521_jacobian_point expected;
    p521_public_sum_finish(&expected, &sum);
    if (p521_scalar_is_zero(share)) {
        return p521_jacobian_is_infinity(&expected) ? P521_SCHNORR_OK : P521_SCHNORR_FROST_SHARE_INVALID;
    }
    p521_affine_point share_point;
    if (!p521_multiply_generator_secret(&share_point, share)) {
        return P521_SCHNORR_COMPUTATION_FAULT;
    }
    return p521_jacobian_equals_affine(&expected, &share_point) ? P521_SCHNORR_OK : P521_SCHNORR_FROST_SHARE_INVALID;
}

/* Whether the hashes and c are still those of the key, of the list and of the message. A share is made of them and
 * checked with them: that check alone accepts a share that a bit lost in one of them made wrong. */
static int p521_frost_session_is_whole(const p521_schnorr_frost_session *session) {
    p521_affine_point group_point;
    if (p521_open_public_key(&group_point, &session->internal_group->internal_commitment[0]) != P521_SCHNORR_OK) {
        return 0;
    }
    const p521_byte_span message = {session->internal_message, session->internal_message_length_bytes};
    unsigned char message_hash[P521_SCHNORR_FROST_SESSION_HASH_BYTES];
    p521_frost_hash_message(message_hash, &message);
    unsigned char signers_hash[P521_SCHNORR_FROST_SESSION_HASH_BYTES];
    p521_frost_hash_signers(signers_hash, session);
    p521_scalar challenge;
    p521_frost_challenge(&challenge, session, &message);
    return p521_compare_public_bytes(message_hash, session->internal_message_hash, sizeof(message_hash)) == 0 &&
           p521_compare_public_bytes(signers_hash, session->internal_signers_hash, sizeof(signers_hash)) == 0 &&
           p521_words_hold(session->internal_challenge_words, &challenge);
}

/* Checks a share that this member just made. */
static p521_schnorr_status p521_frost_check_own_share(const p521_schnorr_frost_session *session, size_t signer_index,
                                                      const p521_scalar *share) {
    p521_schnorr_status status = p521_frost_check_share(session, signer_index, share);
    if (status == P521_SCHNORR_OK && !p521_frost_session_is_whole(session)) {
        return P521_SCHNORR_COMPUTATION_FAULT;
    }
    return status;
}

/* The place of an identifier in the list, or the number of signers when it is not there. */
static size_t p521_frost_place_of(const p521_schnorr_frost_session *session, uint16_t identifier) {
    size_t place = 0;
    while (place < session->internal_signer_count && session->internal_signers[place].identifier != identifier) {
        place++;
    }
    return place;
}

/* Checks everything a share needs before a secret is touched, and finds the place of the signer. */
static p521_schnorr_status p521_frost_check_signer(size_t *signer_index, const p521_schnorr_frost_session *session,
                                                   const p521_schnorr_frost_secret_nonce *secret_nonce,
                                                   const p521_schnorr_frost_key_share *key_share) {
    if (session->internal_group == NULL || key_share->internal_identifier == 0) {
        return P521_SCHNORR_FROST_NOT_READY;
    }
    if (p521_compare_public_bytes(secret_nonce->internal_public_share,
                                  key_share->internal_secret_share.internal_public_key.internal_encoding,
                                  P521_POINT_BYTES) != 0) {
        return P521_SCHNORR_FROST_NONCE_OF_ANOTHER_SHARE;
    }
    if (p521_compare_public_bytes(key_share->internal_group_hash, session->internal_group->internal_hash,
                                  P521_SCHNORR_FROST_GROUP_HASH_BYTES) != 0) {
        return P521_SCHNORR_FROST_SHARE_OF_ANOTHER_GROUP;
    }
    *signer_index = p521_frost_place_of(session, key_share->internal_identifier);
    if (*signer_index == session->internal_signer_count) {
        return P521_SCHNORR_FROST_NOT_A_SIGNER;
    }
    int is_registered = p521_compare_public_bytes(secret_nonce->internal_public_nonce,
                                                  session->internal_signers[*signer_index].public_nonce,
                                                  P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES) == 0;
    return is_registered ? P521_SCHNORR_OK : P521_SCHNORR_FROST_NONCE_NOT_IN_THE_SESSION;
}

/* What a share is made from. */
typedef struct p521_frost_share_workspace {
    p521_scalar secret;
    p521_scalar hiding_nonce;
    p521_scalar binding_nonce;
} p521_frost_share_workspace;

/* z_i = d_i + rho_i e_i + c l_i f(i), in constant time. The nonce and the share are not zero. */
static P521_NEVER_INLINE void p521_frost_respond(p521_scalar *share, const p521_schnorr_frost_session *session,
                                                 size_t signer_index,
                                                 const p521_schnorr_frost_secret_nonce *secret_nonce,
                                                 const p521_schnorr_frost_key_share *key_share) {
    p521_frost_share_workspace work;
    p521_copy_words(work.secret.limbs, key_share->internal_secret_share.internal_secret_words, P521_LIMB_COUNT);
    p521_copy_words(work.hiding_nonce.limbs, secret_nonce->internal_hiding_words, P521_LIMB_COUNT);
    p521_copy_words(work.binding_nonce.limbs, secret_nonce->internal_binding_words, P521_LIMB_COUNT);
    p521_scalar binding_factor;
    p521_frost_binding_factor(&binding_factor, session, signer_index);
    p521_scalar key_factor;
    p521_frost_key_factor(&key_factor, session, signer_index);
    p521_scalar_mul(&work.secret, &work.secret, &key_factor);
    p521_scalar_mul(&work.binding_nonce, &work.binding_nonce, &binding_factor);
    p521_scalar_add(share, &work.hiding_nonce, &work.binding_nonce);
    p521_scalar_add(share, share, &work.secret);
    p521_wipe(&work, sizeof(work));
}

/* Makes a share and checks it. `cause` says why a share just made is not good. */
static P521_NEVER_INLINE p521_schnorr_status p521_frost_make_share(p521_scalar *share,
                                                                   const p521_schnorr_frost_session *session,
                                                                   const p521_schnorr_frost_secret_nonce *secret_nonce,
                                                                   const p521_schnorr_frost_key_share *key_share,
                                                                   p521_schnorr_status *cause) {
    /* Zero is a nonce that was wiped, or never made. */
    if (p521_secret_words_are_zero(secret_nonce->internal_hiding_words)) {
        return P521_SCHNORR_FROST_NONCE_ALREADY_USED;
    }
    size_t signer_index = 0;
    p521_schnorr_status status = p521_frost_check_signer(&signer_index, session, secret_nonce, key_share);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    p521_frost_respond(share, session, signer_index, secret_nonce, key_share);
    *cause = p521_frost_check_own_share(session, signer_index, share);
    return *cause == P521_SCHNORR_OK ? P521_SCHNORR_OK : P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED;
}

p521_schnorr_status p521_schnorr_frost_sign_share(const p521_schnorr_frost_session *session,
                                                  p521_schnorr_frost_secret_nonce *secret_nonce,
                                                  const p521_schnorr_frost_key_share *key_share,
                                                  unsigned char share[P521_SCHNORR_FROST_SHARE_BYTES],
                                                  p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_scalar made_share;
    p521_schnorr_status status =
        p521_frost_make_share(&made_share, session, secret_nonce, key_share, &used_detail->cause);
    p521_schnorr_frost_secret_nonce_clear(secret_nonce);
    p521_clean_up();
    if (status == P521_SCHNORR_OK) {
        p521_scalar_to_bytes(share, &made_share);
    } else {
        p521_zero_bytes(share, P521_SCHNORR_FROST_SHARE_BYTES);
    }
    p521_wipe(&made_share, sizeof(made_share));
    return status;
}

p521_schnorr_status p521_schnorr_frost_verify_share(const p521_schnorr_frost_session *session, size_t signer_index,
                                                    const unsigned char share[P521_SCHNORR_FROST_SHARE_BYTES],
                                                    p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    if (session->internal_group == NULL) {
        return P521_SCHNORR_FROST_NOT_READY;
    }
    used_detail->index = signer_index;
    if (signer_index >= session->internal_signer_count) {
        return P521_SCHNORR_FROST_NO_SUCH_SIGNER;
    }
    p521_scalar scalar;
    if (!p521_scalar_from_bytes(&scalar, share)) {
        return P521_SCHNORR_FROST_SHARE_NOT_BELOW_ORDER;
    }
    p521_schnorr_status status = p521_frost_check_share(session, signer_index, &scalar);
    if (status != P521_SCHNORR_FROST_SHARE_INVALID) {
        used_detail->index = 0;
    }
    return status;
}

/* ---- The signature. */

/* z: the sum of the shares. */
static p521_schnorr_status p521_frost_sum_shares(p521_scalar *response, const p521_schnorr_frost_session *session,
                                                 const unsigned char *shares, p521_schnorr_error_detail *detail) {
    p521_scalar_copy(response, &P521_SCALAR_ZERO);
    for (size_t i = 0; i < session->internal_signer_count; i++) {
        p521_scalar share;
        if (!p521_scalar_from_bytes(&share, &shares[i * P521_SCALAR_BYTES])) {
            detail->index = i;
            return P521_SCHNORR_FROST_SHARE_NOT_BELOW_ORDER;
        }
        p521_scalar_add(response, response, &share);
    }
    return P521_SCHNORR_OK;
}

/* Finds the signer whose share made the signature wrong. When every share is good, the machine failed. */
static p521_schnorr_status p521_frost_find_bad_share(const p521_schnorr_frost_session *session,
                                                     const unsigned char *shares, p521_schnorr_status cause,
                                                     p521_schnorr_error_detail *detail) {
    for (size_t i = 0; i < session->internal_signer_count; i++) {
        p521_schnorr_status status =
            p521_schnorr_frost_verify_share(session, i, &shares[i * P521_SCALAR_BYTES], detail);
        if (status != P521_SCHNORR_OK) {
            return status;
        }
    }
    detail->cause = cause;
    return P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED;
}

/* Joins the shares and verifies the signature. */
static p521_schnorr_status p521_frost_join_shares(p521_decoded_signature *joined,
                                                  const p521_schnorr_frost_session *session,
                                                  const unsigned char *shares, size_t share_count,
                                                  p521_schnorr_error_detail *detail) {
    if (session->internal_group == NULL) {
        return P521_SCHNORR_FROST_NOT_READY;
    }
    if (share_count != session->internal_signer_count) {
        detail->index = share_count;
        return P521_SCHNORR_FROST_WRONG_COUNT;
    }
    p521_scalar response;
    p521_schnorr_status status = p521_frost_sum_shares(&response, session, shares, detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    p521_copy_bytes(joined->parts.nonce_point, session->internal_nonce_point, P521_POINT_BYTES);
    p521_scalar_to_bytes(joined->parts.response, &response);
    const p521_byte_span message = {session->internal_message, session->internal_message_length_bytes};
    p521_schnorr_status cause =
        p521_verify_own_signature(joined, &session->internal_group->internal_commitment[0], &message);
    return cause == P521_SCHNORR_OK ? P521_SCHNORR_OK : p521_frost_find_bad_share(session, shares, cause, detail);
}

p521_schnorr_status p521_schnorr_frost_combine(const p521_schnorr_frost_session *session, const unsigned char *shares,
                                               size_t share_count,
                                               unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES],
                                               p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_decoded_signature joined;
    p521_schnorr_status status = p521_frost_join_shares(&joined, session, shares, share_count, used_detail);
    if (status == P521_SCHNORR_OK) {
        p521_join_signature(signature, &joined.parts);
    } else {
        p521_zero_bytes(signature, P521_WIRE_SIGNATURE_BYTES);
    }
    return status;
}

#endif
