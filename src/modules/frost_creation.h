/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The key that the members of p521_schnorr_frost.h create together. See frost.h.
 *
 * Every member proves that it has the key it brings: without that, the last one to speak could choose a key that
 * takes the others away. And nobody uses the key before all have seen the same contributions: without that, a
 * member could give different ones to different members, who would hold shares of different keys.
 */
#ifndef P521_MODULE_FROST_CREATION_H
#define P521_MODULE_FROST_CREATION_H

#include "frost_group.h"

static const p521_byte_span P521_FROST_POSSESSION_TAG = P521_SPAN_OF_LITERAL("possession");
static const p521_byte_span P521_FROST_TRANSCRIPT_TAG = P521_SPAN_OF_LITERAL("transcript");

#define P521_FROST_NUMBER_BYTES 2u
/* The context, the threshold and the number of members. */
#define P521_FROST_TERMS_BYTES (P521_SCHNORR_FROST_CONTEXT_BYTES + 2u * P521_FROST_NUMBER_BYTES)
/* The message that a proof of possession signs. */
#define P521_FROST_POSSESSION_MESSAGE_BYTES 64u

/* ---- The terms. */

static p521_schnorr_status p521_frost_check_terms(const p521_schnorr_frost_creation_terms *terms,
                                                  p521_schnorr_error_detail *detail) {
    if (!p521_frost_threshold_is_good(terms->threshold)) {
        detail->index = terms->threshold;
        return P521_SCHNORR_FROST_BAD_THRESHOLD;
    }
    if (terms->member_count < terms->threshold || terms->member_count > UINT16_MAX) {
        detail->index = terms->member_count;
        return P521_SCHNORR_FROST_BAD_MEMBER_COUNT;
    }
    return P521_SCHNORR_OK;
}

static p521_schnorr_status p521_frost_check_member(const p521_schnorr_frost_creation_terms *terms,
                                                   uint16_t identifier) {
    if (identifier == 0) {
        return P521_SCHNORR_FROST_IDENTIFIER_ZERO;
    }
    return identifier <= terms->member_count ? P521_SCHNORR_OK : P521_SCHNORR_FROST_NO_SUCH_MEMBER;
}

/* Absorbs a number of at most 65535 in 2 bytes. */
static void p521_frost_absorb_number(p521_shake256 *sponge, size_t number) {
    const unsigned char bytes[P521_FROST_NUMBER_BYTES] = {(unsigned char)(number >> 8),
                                                          (unsigned char)(number & 0xffu)};
    p521_shake256_absorb(sponge, bytes, sizeof(bytes));
}

static void p521_frost_absorb_terms(p521_shake256 *sponge, const p521_schnorr_frost_creation_terms *terms) {
    p521_shake256_absorb(sponge, terms->context, P521_SCHNORR_FROST_CONTEXT_BYTES);
    p521_frost_absorb_number(sponge, terms->threshold);
    p521_frost_absorb_number(sponge, terms->member_count);
}

/* ---- The proofs of possession. */

/* Starts the hash of the message that the proof of a member signs; the points of its commitment come after. */
static void p521_frost_start_possession_hash(p521_shake256 *sponge, const p521_schnorr_frost_creation_terms *terms,
                                             uint16_t identifier) {
    p521_start_hash(sponge, &P521_FROST_PROFILE_ID, &P521_FROST_POSSESSION_TAG, P521_FROST_POSSESSION_MESSAGE_BYTES);
    p521_absorb_length(sponge, (uint64_t)(P521_FROST_TERMS_BYTES + P521_FROST_NUMBER_BYTES) +
                                   (uint64_t)terms->threshold * P521_POINT_BYTES);
    p521_frost_absorb_terms(sponge, terms);
    p521_frost_absorb_number(sponge, identifier);
}

p521_schnorr_status p521_schnorr_frost_prove_possession(
    unsigned char possession_proof[P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES],
    const p521_schnorr_frost_creation_terms *terms, uint16_t identifier, const p521_schnorr_secret_key *own_keys,
    const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES], p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_zero_bytes(possession_proof, P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES);
    p521_schnorr_status status = p521_frost_check_terms(terms, used_detail);
    if (status == P521_SCHNORR_OK) {
        status = p521_frost_check_member(terms, identifier);
    }
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    p521_shake256 sponge;
    p521_frost_start_possession_hash(&sponge, terms, identifier);
    for (size_t i = 0; i < terms->threshold; i++) {
        status = p521_check_public_part(&own_keys[i]);
        if (status != P521_SCHNORR_OK) {
            return status;
        }
        p521_shake256_absorb(&sponge, own_keys[i].internal_public_key.internal_encoding, P521_POINT_BYTES);
    }
    unsigned char message[P521_FROST_POSSESSION_MESSAGE_BYTES];
    p521_shake256_squeeze(&sponge, message, sizeof(message));
    return p521_schnorr_sign(&own_keys[0], message, sizeof(message), auxiliary, possession_proof, detail);
}

/* Checks the proof of the member at a place. */
static p521_schnorr_status p521_frost_check_possession(const p521_schnorr_frost_creation *creation, size_t member_index,
                                                       p521_schnorr_error_detail *detail) {
    const p521_schnorr_frost_contribution *contribution = &creation->internal_contributions[member_index];
    p521_shake256 sponge;
    p521_frost_start_possession_hash(&sponge, creation->internal_terms, (uint16_t)(member_index + 1u));
    for (size_t i = 0; i < creation->internal_terms->threshold; i++) {
        p521_shake256_absorb(&sponge, contribution->commitment[i].internal_encoding, P521_POINT_BYTES);
    }
    unsigned char message[P521_FROST_POSSESSION_MESSAGE_BYTES];
    p521_shake256_squeeze(&sponge, message, sizeof(message));
    const p521_byte_span message_span = {message, sizeof(message)};
    const p521_byte_span proof_span = {contribution->possession_proof, P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES};
    p521_schnorr_status cause = p521_verify_wire(&contribution->commitment[0], &message_span, &proof_span, detail);
    if (cause != P521_SCHNORR_OK) {
        detail->index = member_index;
        detail->cause = cause;
        return P521_SCHNORR_FROST_POSSESSION_NOT_PROVED;
    }
    return P521_SCHNORR_OK;
}

/* ---- The contributions. */

/* C_k, the sum of the points of all the members at a place of their commitments. */
static p521_schnorr_status p521_frost_sum_commitments(p521_schnorr_public_key *sum,
                                                      const p521_schnorr_frost_creation *creation,
                                                      size_t coefficient_index, p521_schnorr_error_detail *detail) {
    p521_jacobian_point total;
    p521_jacobian_infinity(&total);
    for (size_t member = 0; member < creation->internal_terms->member_count; member++) {
        const p521_schnorr_public_key *commitment = creation->internal_contributions[member].commitment;
        p521_affine_point point;
        if (!p521_public_key_point(&point, &commitment[coefficient_index])) {
            detail->index = member;
            return P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE;
        }
        p521_jacobian_add_affine_checked(&total, &total, &point);
    }
    p521_affine_point sum_point;
    if (!p521_jacobian_to_affine(&sum_point, &total)) {
        detail->index = coefficient_index;
        return P521_SCHNORR_FROST_CONTRIBUTIONS_CANCEL;
    }
    p521_public_key_set(sum, &sum_point);
    return P521_SCHNORR_OK;
}

/* The hash of the terms and of every contribution, as one field. */
static void p521_frost_hash_transcript(p521_schnorr_frost_creation *creation) {
    const p521_schnorr_frost_creation_terms *terms = creation->internal_terms;
    uint64_t contribution_bytes =
        (uint64_t)terms->threshold * P521_POINT_BYTES + P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES;
    p521_shake256 sponge;
    p521_start_hash(&sponge, &P521_FROST_PROFILE_ID, &P521_FROST_TRANSCRIPT_TAG, P521_SCHNORR_FROST_TRANSCRIPT_BYTES);
    p521_absorb_length(&sponge, P521_FROST_TERMS_BYTES + (uint64_t)terms->member_count * contribution_bytes);
    p521_frost_absorb_terms(&sponge, terms);
    for (size_t member = 0; member < terms->member_count; member++) {
        const p521_schnorr_frost_contribution *contribution = &creation->internal_contributions[member];
        for (size_t i = 0; i < terms->threshold; i++) {
            p521_shake256_absorb(&sponge, contribution->commitment[i].internal_encoding, P521_POINT_BYTES);
        }
        p521_shake256_absorb(&sponge, contribution->possession_proof, P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES);
    }
    p521_shake256_squeeze(&sponge, creation->internal_transcript, P521_SCHNORR_FROST_TRANSCRIPT_BYTES);
}

/* Checks the proofs, then adds the commitments. */
static p521_schnorr_status p521_frost_open_creation(p521_schnorr_frost_creation *creation,
                                                    p521_schnorr_public_key *group_commitment,
                                                    p521_schnorr_error_detail *detail) {
    const p521_schnorr_frost_creation_terms *terms = creation->internal_terms;
    p521_schnorr_status status = p521_frost_check_terms(terms, detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    for (size_t member = 0; member < terms->member_count; member++) {
        status = p521_frost_check_possession(creation, member, detail);
        if (status != P521_SCHNORR_OK) {
            return status;
        }
    }
    for (size_t i = 0; i < terms->threshold; i++) {
        status = p521_frost_sum_commitments(&group_commitment[i], creation, i, detail);
        if (status != P521_SCHNORR_OK) {
            return status;
        }
    }
    p521_frost_hash_transcript(creation);
    return p521_schnorr_frost_group_from_commitment(&creation->internal_group, group_commitment, terms->threshold,
                                                    detail);
}

static void p521_frost_creation_zero(p521_schnorr_frost_creation *creation) {
    creation->internal_terms = NULL;
    creation->internal_contributions = NULL;
    p521_frost_group_zero(&creation->internal_group);
    p521_zero_bytes(creation->internal_transcript, P521_SCHNORR_FROST_TRANSCRIPT_BYTES);
}

p521_schnorr_status p521_schnorr_frost_creation_start(p521_schnorr_frost_creation *creation,
                                                      const p521_schnorr_frost_creation_terms *terms,
                                                      const p521_schnorr_frost_contribution *contributions,
                                                      p521_schnorr_public_key *group_commitment,
                                                      p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_frost_creation_zero(creation);
    creation->internal_terms = terms;
    creation->internal_contributions = contributions;
    p521_schnorr_status status = p521_frost_open_creation(creation, group_commitment, used_detail);
    if (status != P521_SCHNORR_OK) {
        p521_frost_creation_zero(creation);
    }
    return status;
}

void p521_schnorr_frost_creation_transcript(const p521_schnorr_frost_creation *creation,
                                            unsigned char transcript[P521_SCHNORR_FROST_TRANSCRIPT_BYTES]) {
    p521_copy_bytes(transcript, creation->internal_transcript, P521_SCHNORR_FROST_TRANSCRIPT_BYTES);
}

/* ---- The end. */

/* Whether all the members saw the same contributions. */
static p521_schnorr_status p521_frost_compare_transcripts(const p521_schnorr_frost_creation *creation,
                                                          const unsigned char *transcripts,
                                                          p521_schnorr_error_detail *detail) {
    for (size_t member = 0; member < creation->internal_terms->member_count; member++) {
        const unsigned char *received = &transcripts[member * P521_SCHNORR_FROST_TRANSCRIPT_BYTES];
        if (p521_compare_public_bytes(received, creation->internal_transcript, P521_SCHNORR_FROST_TRANSCRIPT_BYTES) !=
            0) {
            detail->index = member;
            return P521_SCHNORR_FROST_TRANSCRIPTS_DIFFER;
        }
    }
    return P521_SCHNORR_OK;
}

/* Adds the share that the member at a place dealt, once it matches its contribution: f_j(i) G is the sum of
 * i^k C_jk. */
static p521_schnorr_status p521_frost_add_dealt_share(p521_scalar *total, const p521_schnorr_frost_creation *creation,
                                                      size_t member_index, uint16_t identifier,
                                                      const unsigned char dealt_share[P521_SCALAR_BYTES]) {
    p521_schnorr_frost_group dealer_group;
    dealer_group.internal_commitment = creation->internal_contributions[member_index].commitment;
    dealer_group.internal_threshold = creation->internal_terms->threshold;
    p521_schnorr_secret_key checked_share;
    p521_schnorr_status status = p521_frost_read_secret_share(&checked_share, &dealer_group, identifier, dealt_share);
    if (status == P521_SCHNORR_OK) {
        p521_scalar share;
        p521_copy_words(share.limbs, checked_share.internal_secret_words, P521_LIMB_COUNT);
        p521_scalar_add(total, total, &share);
        p521_wipe(&share, sizeof(share));
    }
    p521_schnorr_secret_key_clear(&checked_share);
    if (status == P521_SCHNORR_OK || status == P521_SCHNORR_COMPUTATION_FAULT) {
        return status;
    }
    return P521_SCHNORR_FROST_DEALT_SHARE_DOES_NOT_MATCH;
}

/* f(i), the sum of what all the members dealt to this one. */
static P521_NEVER_INLINE p521_schnorr_status p521_frost_sum_dealt_shares(unsigned char secret_share[P521_SCALAR_BYTES],
                                                                         const p521_schnorr_frost_creation *creation,
                                                                         uint16_t identifier,
                                                                         const unsigned char *dealt_shares,
                                                                         p521_schnorr_error_detail *detail) {
    p521_scalar total;
    p521_scalar_copy(&total, &P521_SCALAR_ZERO);
    p521_schnorr_status status = P521_SCHNORR_OK;
    for (size_t member = 0; status == P521_SCHNORR_OK && member < creation->internal_terms->member_count; member++) {
        status =
            p521_frost_add_dealt_share(&total, creation, member, identifier, &dealt_shares[member * P521_SCALAR_BYTES]);
        detail->index = status == P521_SCHNORR_OK ? 0 : member;
    }
    p521_scalar_to_bytes(secret_share, &total);
    p521_wipe(&total, sizeof(total));
    return status;
}

p521_schnorr_status p521_schnorr_frost_creation_finish(p521_schnorr_frost_key_share *key_share,
                                                       const p521_schnorr_frost_creation *creation, uint16_t identifier,
                                                       const unsigned char *secret_shares,
                                                       const unsigned char *transcripts,
                                                       p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_schnorr_status status = P521_SCHNORR_FROST_NOT_READY;
    if (creation->internal_terms != NULL) {
        status = p521_frost_check_member(creation->internal_terms, identifier);
    }
    if (status == P521_SCHNORR_OK) {
        status = p521_frost_compare_transcripts(creation, transcripts, used_detail);
    }
    unsigned char secret_share[P521_SCALAR_BYTES];
    if (status == P521_SCHNORR_OK) {
        status = p521_frost_sum_dealt_shares(secret_share, creation, identifier, secret_shares, used_detail);
        /* Whatever the answer: the shares that were added before a bad one are there too. The acceptance cleans the
         * stack below its own frame only, and that frame lies over the top of what the sum used. */
        p521_clean_up();
    }
    if (status == P521_SCHNORR_OK) {
        status =
            p521_schnorr_frost_key_share_accept(key_share, &creation->internal_group, identifier, secret_share, detail);
    } else {
        p521_schnorr_frost_key_share_clear(key_share);
    }
    p521_wipe(secret_share, sizeof(secret_share));
    return status;
}

#endif
