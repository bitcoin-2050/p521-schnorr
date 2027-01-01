/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* The nonces of p521_schnorr_musig2.h. See musig2.h. */
#ifndef P521_MODULE_MUSIG2_NONCE_H
#define P521_MODULE_MUSIG2_NONCE_H

#include "musig2_group.h"
#include "nonce_pair.h"

/* A secret nonce keeps a hash of its message, to refuse another one. It never leaves the nonce, so the
 * profile is ours. */
static const p521_byte_span P521_MUSIG_PROFILE_ID = P521_SPAN_OF_LITERAL("bitcoin2050/p521-musig2/v1");
static const p521_byte_span P521_MUSIG_MESSAGE_TAG = P521_SPAN_OF_LITERAL("message");

/* The two tags of a nonce, by what was known when it was drawn. */
typedef struct p521_musig_nonce_tags {
    p521_byte_span first;
    p521_byte_span second;
} p521_musig_nonce_tags;

static const p521_musig_nonce_tags P521_MUSIG_NONCE_TAGS = {P521_SPAN_OF_LITERAL("musig/nonce1"),
                                                            P521_SPAN_OF_LITERAL("musig/nonce2")};
static const p521_musig_nonce_tags P521_MUSIG_TAGS_BEFORE_MESSAGE = {P521_SPAN_OF_LITERAL("musig/pre/nonce1"),
                                                                     P521_SPAN_OF_LITERAL("musig/pre/nonce2")};
static const p521_musig_nonce_tags P521_MUSIG_TAGS_BEFORE_GROUP = {P521_SPAN_OF_LITERAL("musig/early/nonce1"),
                                                                   P521_SPAN_OF_LITERAL("musig/early/nonce2")};

/* The most fields a nonce is drawn from: the random bytes, the secret, its key, L, C(Q) and the message. */
#define P521_MUSIG_NONCE_INPUTS_MAX 6u
#define P521_MUSIG_NONCE_INPUTS_BEFORE_GROUP 3u

/* What a nonce is drawn from. The group and the message are NULL when they are not known yet. */
typedef struct p521_musig_nonce_request {
    const p521_schnorr_secret_key *secret_key;
    const p521_schnorr_musig_group *group;
    const p521_byte_span *message;
    const unsigned char *fresh;
} p521_musig_nonce_request;

/* What drawing a nonce works on. */
typedef struct p521_musig_nonce_workspace {
    p521_scalar secret;
    unsigned char secret_bytes[P521_SCALAR_BYTES];
    unsigned char draw[P521_SCALAR_DRAW_BYTES];
    p521_scalar nonce;
} p521_musig_nonce_workspace;

static const p521_musig_nonce_tags *p521_musig_tags_of(const p521_musig_nonce_request *request) {
    if (request->group == NULL) {
        return &P521_MUSIG_TAGS_BEFORE_GROUP;
    }
    return request->message == NULL ? &P521_MUSIG_TAGS_BEFORE_MESSAGE : &P521_MUSIG_NONCE_TAGS;
}

/* Lists the fields a nonce is drawn from, and returns their number. */
static size_t p521_musig_list_nonce_inputs(p521_byte_span inputs[P521_MUSIG_NONCE_INPUTS_MAX],
                                           const p521_musig_nonce_request *request,
                                           const p521_musig_nonce_workspace *work) {
    p521_span_set(&inputs[0], request->fresh, P521_SCHNORR_MUSIG_FRESH_BYTES);
    p521_span_set(&inputs[1], work->secret_bytes, P521_SCALAR_BYTES);
    p521_span_set(&inputs[2], request->secret_key->internal_public_key.internal_encoding, P521_POINT_BYTES);
    if (request->group == NULL) {
        return P521_MUSIG_NONCE_INPUTS_BEFORE_GROUP;
    }
    p521_span_set(&inputs[3], request->group->internal_list_hash, P521_SCHNORR_MUSIG_LIST_HASH_BYTES);
    p521_span_set(&inputs[4], request->group->internal_public_key.internal_encoding, P521_POINT_BYTES);
    if (request->message == NULL) {
        return P521_MUSIG_NONCE_INPUTS_MAX - 1u;
    }
    p521_span_set(&inputs[5], request->message->bytes, request->message->length_bytes);
    return P521_MUSIG_NONCE_INPUTS_MAX;
}

/* Draws one of the two scalars of a nonce, and writes its point. */
static p521_schnorr_status p521_musig_draw_scalar(uint64_t nonce_words[P521_LIMB_COUNT],
                                                  unsigned char nonce_point[P521_POINT_BYTES],
                                                  const p521_byte_span *tag, const p521_byte_span *inputs,
                                                  size_t input_count, p521_musig_nonce_workspace *work) {
    p521_hash_fields(tag, inputs, input_count, work->draw, sizeof(work->draw));
    p521_scalar_from_draw(&work->nonce, work->draw);
    if (p521_scalar_is_zero(&work->nonce)) {
        return P521_SCHNORR_SIGN_NONCE_IS_ZERO;
    }
    p521_affine_point point;
    if (!p521_multiply_generator_secret(&point, &work->nonce)) {
        return P521_SCHNORR_COMPUTATION_FAULT;
    }
    p521_copy_words(nonce_words, work->nonce.limbs, P521_LIMB_COUNT);
    p521_encode_point(nonce_point, &point);
    return P521_SCHNORR_OK;
}

static void p521_musig_hash_message(unsigned char hash[P521_SCHNORR_MUSIG_MESSAGE_HASH_BYTES],
                                    const p521_byte_span *message) {
    p521_hash_fields_of_profile(&P521_MUSIG_PROFILE_ID, &P521_MUSIG_MESSAGE_TAG, message, 1u, hash,
                                P521_SCHNORR_MUSIG_MESSAGE_HASH_BYTES);
}

/* Writes in a nonce what it is for. What is not known yet stays zero. */
static void p521_musig_bind_nonce(p521_schnorr_musig_secret_nonce *secret_nonce,
                                  const p521_musig_nonce_request *request) {
    p521_copy_bytes(secret_nonce->internal_signer_key, request->secret_key->internal_public_key.internal_encoding,
                    P521_POINT_BYTES);
    secret_nonce->internal_is_for_a_group = request->group != NULL;
    p521_zero_bytes(secret_nonce->internal_list_hash, P521_SCHNORR_MUSIG_LIST_HASH_BYTES);
    p521_zero_bytes(secret_nonce->internal_group_key, P521_POINT_BYTES);
    if (request->group != NULL) {
        p521_copy_bytes(secret_nonce->internal_list_hash, request->group->internal_list_hash,
                        P521_SCHNORR_MUSIG_LIST_HASH_BYTES);
        p521_copy_bytes(secret_nonce->internal_group_key, request->group->internal_public_key.internal_encoding,
                        P521_POINT_BYTES);
    }
    secret_nonce->internal_is_for_a_message = request->message != NULL;
    p521_zero_bytes(secret_nonce->internal_message_hash, P521_SCHNORR_MUSIG_MESSAGE_HASH_BYTES);
    if (request->message != NULL) {
        p521_musig_hash_message(secret_nonce->internal_message_hash, request->message);
    }
}

static p521_schnorr_status p521_musig_check_nonce_request(const p521_musig_nonce_request *request) {
    if (p521_secret_bytes_are_zero(request->fresh, P521_SCHNORR_MUSIG_FRESH_BYTES)) {
        return P521_SCHNORR_MUSIG_FRESH_BYTES_ARE_ZERO;
    }
    if (request->group == NULL) {
        return P521_SCHNORR_OK;
    }
    if (request->group->internal_member_count == 0) {
        return P521_SCHNORR_MUSIG_NOT_READY;
    }
    size_t place = p521_musig_place_of(request->group, request->secret_key->internal_public_key.internal_encoding);
    return place < request->group->internal_member_count ? P521_SCHNORR_OK : P521_SCHNORR_MUSIG_NOT_A_MEMBER;
}

/* Draws both scalars of a nonce, in place. */
static P521_NEVER_INLINE p521_schnorr_status p521_musig_draw_nonce(p521_schnorr_musig_secret_nonce *secret_nonce,
                                                                   const p521_musig_nonce_request *request) {
    p521_musig_nonce_workspace work;
    if (!p521_secret_of_key(&work.secret, request->secret_key)) {
        return P521_SCHNORR_SECRET_KEY_ZERO;
    }
    p521_scalar_to_bytes(work.secret_bytes, &work.secret);
    p521_byte_span inputs[P521_MUSIG_NONCE_INPUTS_MAX];
    size_t input_count = p521_musig_list_nonce_inputs(inputs, request, &work);
    const p521_musig_nonce_tags *tags = p521_musig_tags_of(request);
    p521_schnorr_status status =
        p521_musig_draw_scalar(secret_nonce->internal_first_words, secret_nonce->internal_public_nonce, &tags->first,
                               inputs, input_count, &work);
    if (status == P521_SCHNORR_OK) {
        status = p521_musig_draw_scalar(secret_nonce->internal_second_words,
                                        &secret_nonce->internal_public_nonce[P521_POINT_BYTES], &tags->second, inputs,
                                        input_count, &work);
    }
    p521_wipe(&work, sizeof(work));
    return status;
}

/* Checks a request, then draws its nonce. Both read the random bytes, and the caller cleans the stack after both. */
static P521_NEVER_INLINE p521_schnorr_status p521_musig_check_and_draw(p521_schnorr_musig_secret_nonce *secret_nonce,
                                                                       const p521_musig_nonce_request *request) {
    p521_schnorr_status status = p521_musig_check_nonce_request(request);
    return status == P521_SCHNORR_OK ? p521_musig_draw_nonce(secret_nonce, request) : status;
}

/* Makes a nonce, and wipes the random bytes whatever the answer. */
static p521_schnorr_status p521_musig_make_nonce(p521_schnorr_musig_secret_nonce *secret_nonce,
                                                 const p521_musig_nonce_request *request,
                                                 unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES]) {
    p521_schnorr_status status = p521_musig_check_and_draw(secret_nonce, request);
    p521_clean_up();
    p521_wipe(fresh, P521_SCHNORR_MUSIG_FRESH_BYTES);
    if (status != P521_SCHNORR_OK) {
        p521_schnorr_musig_secret_nonce_clear(secret_nonce);
        return status;
    }
    p521_musig_bind_nonce(secret_nonce, request);
    return P521_SCHNORR_OK;
}

p521_schnorr_status p521_schnorr_musig_nonce_generate(p521_schnorr_musig_secret_nonce *secret_nonce,
                                                      const p521_schnorr_secret_key *secret_key,
                                                      const p521_schnorr_musig_group *group,
                                                      const unsigned char *message, size_t message_length_bytes,
                                                      unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES],
                                                      p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    const p521_byte_span message_span = {message, message_length_bytes};
    const p521_musig_nonce_request request = {secret_key, group, &message_span, fresh};
    return p521_musig_make_nonce(secret_nonce, &request, fresh);
}

p521_schnorr_status p521_schnorr_musig_nonce_generate_before_message(
    p521_schnorr_musig_secret_nonce *secret_nonce, const p521_schnorr_secret_key *secret_key,
    const p521_schnorr_musig_group *group, unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES],
    p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    const p521_musig_nonce_request request = {secret_key, group, NULL, fresh};
    return p521_musig_make_nonce(secret_nonce, &request, fresh);
}

p521_schnorr_status p521_schnorr_musig_nonce_generate_before_group(p521_schnorr_musig_secret_nonce *secret_nonce,
                                                                   const p521_schnorr_secret_key *secret_key,
                                                                   unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES],
                                                                   p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    const p521_musig_nonce_request request = {secret_key, NULL, NULL, fresh};
    return p521_musig_make_nonce(secret_nonce, &request, fresh);
}

void p521_schnorr_musig_public_nonce(const p521_schnorr_musig_secret_nonce *secret_nonce,
                                     unsigned char public_nonce[P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES]) {
    p521_copy_bytes(public_nonce, secret_nonce->internal_public_nonce, P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES);
}

void p521_schnorr_musig_secret_nonce_clear(p521_schnorr_musig_secret_nonce *secret_nonce) {
    p521_wipe(secret_nonce, sizeof(*secret_nonce));
    p521_clear_registers();
}

#endif
