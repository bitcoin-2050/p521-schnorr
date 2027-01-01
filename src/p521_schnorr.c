/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The functions of p521_schnorr.h. This is the only file to compile: the others hold `static`
 * functions and are included here, so that the compiler sees the whole library at once and the
 * library exports nothing but what its header declares.
 */
#include "p521_schnorr.h"

#include <stddef.h>
#include <string.h>

#include "batch.h"
#include "bytes.h"
#include "encoding.h"
#include "generator_multiply.h"
#include "limbs.h"
#include "scalar.h"
#include "sign.h"
#include "verify.h"
#include "wipe.h"

#define P521_COMPILE_TIME_CHECK(name, condition) typedef char p521_check_##name[(condition) ? 1 : -1]

/* The sizes of the header are those of the code. */
P521_COMPILE_TIME_CHECK(public_key_bytes, P521_SCHNORR_PUBLIC_KEY_BYTES == P521_POINT_BYTES);
P521_COMPILE_TIME_CHECK(secret_key_bytes, P521_SCHNORR_SECRET_KEY_BYTES == P521_SCALAR_BYTES);
P521_COMPILE_TIME_CHECK(signature_bytes, P521_SCHNORR_SIGNATURE_BYTES == P521_WIRE_SIGNATURE_BYTES);
P521_COMPILE_TIME_CHECK(weight_bytes, P521_SCHNORR_WEIGHT_BYTES == P521_SCALAR_BYTES);
P521_COMPILE_TIME_CHECK(internal_words, P521_SCHNORR_INTERNAL_WORDS == P521_LIMB_COUNT);

/* Clears the caller's detail, or the one used in its place when the caller gave none. */
static p521_schnorr_error_detail *p521_start_detail(p521_schnorr_error_detail *detail,
                                                    p521_schnorr_error_detail *own_detail) {
    p521_schnorr_error_detail *used_detail = detail != NULL ? detail : own_detail;
    used_detail->length_bytes = 0;
    used_detail->index = 0;
    used_detail->cause = P521_SCHNORR_OK;
    used_detail->first_byte = 0;
    return used_detail;
}

static void p521_public_key_zero(p521_schnorr_public_key *public_key) {
    p521_zero_words(public_key->internal_x_words, P521_LIMB_COUNT);
    p521_zero_words(public_key->internal_y_words, P521_LIMB_COUNT);
    p521_zero_bytes(public_key->internal_encoding, P521_POINT_BYTES);
}

/* The status of a public key whose point was refused. */
static p521_schnorr_status p521_public_key_status(p521_point_error error) {
    switch (error) {
    case P521_POINT_RESERVED_BITS_SET:
        return P521_SCHNORR_PUBLIC_KEY_RESERVED_BITS_SET;
    case P521_POINT_COORDINATE_NOT_BELOW_PRIME:
        return P521_SCHNORR_PUBLIC_KEY_COORDINATE_NOT_BELOW_PRIME;
    case P521_POINT_NOT_ON_CURVE:
        return P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE;
    case P521_POINT_OK:
        break;
    }
    return P521_SCHNORR_OK;
}

p521_schnorr_status p521_schnorr_public_key_parse(p521_schnorr_public_key *public_key, const unsigned char *bytes,
                                                  size_t length_bytes, p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    if (length_bytes != P521_POINT_BYTES) {
        used_detail->length_bytes = length_bytes;
        p521_public_key_zero(public_key);
        return P521_SCHNORR_PUBLIC_KEY_WRONG_LENGTH;
    }
    p521_affine_point point;
    p521_point_error error = p521_decode_point(&point, bytes);
    if (error != P521_POINT_OK) {
        used_detail->first_byte = error == P521_POINT_RESERVED_BITS_SET ? bytes[0] : 0u;
        p521_public_key_zero(public_key);
        return p521_public_key_status(error);
    }
    p521_public_key_set(public_key, &point);
    return P521_SCHNORR_OK;
}

void p521_schnorr_public_key_serialize(const p521_schnorr_public_key *public_key,
                                       unsigned char bytes[P521_SCHNORR_PUBLIC_KEY_BYTES]) {
    p521_copy_bytes(bytes, public_key->internal_encoding, P521_POINT_BYTES);
}

/* Reads 66 bytes into a secret key and its public key. */
static P521_NEVER_INLINE p521_schnorr_status p521_read_secret_key(p521_schnorr_secret_key *secret_key,
                                                                  const unsigned char bytes[P521_SCALAR_BYTES]) {
    p521_scalar scalar;
    p521_affine_point point;
    p521_schnorr_status status = P521_SCHNORR_OK;
    if (!p521_scalar_from_bytes(&scalar, bytes)) {
        status = P521_SCHNORR_SECRET_KEY_NOT_BELOW_ORDER;
    } else if (p521_scalar_is_zero(&scalar)) {
        status = P521_SCHNORR_SECRET_KEY_ZERO;
    } else if (!p521_multiply_generator_secret(&point, &scalar)) {
        status = P521_SCHNORR_COMPUTATION_FAULT;
    } else {
        p521_copy_words(secret_key->internal_secret_words, scalar.limbs, P521_LIMB_COUNT);
        p521_public_key_set(&secret_key->internal_public_key, &point);
    }
    p521_wipe(&scalar, sizeof(scalar));
    return status;
}

p521_schnorr_status p521_schnorr_secret_key_parse(p521_schnorr_secret_key *secret_key, const unsigned char *bytes,
                                                  size_t length_bytes, p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    if (length_bytes != P521_SCALAR_BYTES) {
        used_detail->length_bytes = length_bytes;
        p521_schnorr_secret_key_clear(secret_key);
        return P521_SCHNORR_SECRET_KEY_WRONG_LENGTH;
    }
    p521_schnorr_status status = p521_read_secret_key(secret_key, bytes);
    p521_clean_up();
    if (status != P521_SCHNORR_OK) {
        p521_schnorr_secret_key_clear(secret_key);
    }
    return status;
}

const p521_schnorr_public_key *p521_schnorr_secret_key_public_key(const p521_schnorr_secret_key *secret_key) {
    return &secret_key->internal_public_key;
}

void p521_schnorr_secret_key_clear(p521_schnorr_secret_key *secret_key) {
    p521_wipe(secret_key, sizeof(*secret_key));
    p521_clear_registers();
}

void p521_schnorr_wipe(void *secret, size_t length_bytes) {
    /* Without a byte to wipe, `secret` may be NULL, which memset refuses. */
    if (length_bytes != 0) {
        p521_wipe(secret, length_bytes);
    }
    p521_clear_registers();
}

/*
 * Verifies a signature just made, under the public key of its signer, on the point R that the signer
 * computed rather than on the one its bytes decode to: those bytes must be the encoding of that point,
 * s must be below n, and s G - e P must be that point. A verifier that decodes the bytes finds the same
 * point, so it accepts the signature; the square root that it takes is spared here. A fault of the
 * processor that changed R or its bytes is caught as before.
 *
 * The bytes of the key are written again from its point. The signer hashed those that the key keeps: hashing
 * them here too would accept a signature that a bit lost in them made wrong.
 */
static p521_schnorr_status p521_check_own_signature(p521_decoded_signature *made,
                                                    const p521_schnorr_public_key *public_key,
                                                    const p521_byte_span *message) {
    p521_affine_point key_point;
    if (!p521_public_key_point(&key_point, public_key)) {
        return P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE;
    }
    unsigned char nonce_encoding[P521_POINT_BYTES];
    p521_encode_point(nonce_encoding, &made->nonce_point);
    if (memcmp(nonce_encoding, made->parts.nonce_point, P521_POINT_BYTES) != 0) {
        return P521_SCHNORR_EQUATION_FAILS;
    }
    if (!p521_scalar_from_bytes(&made->response, made->parts.response)) {
        return P521_SCHNORR_RESPONSE_NOT_BELOW_ORDER;
    }
    unsigned char key_encoding[P521_POINT_BYTES];
    p521_encode_point(key_encoding, &key_point);
    unsigned char challenge[P521_CHALLENGE_BYTES];
    p521_challenge(challenge, made->parts.nonce_point, key_encoding, message);
    return p521_equation_holds(made, challenge, &key_point) ? P521_SCHNORR_OK : P521_SCHNORR_EQUATION_FAILS;
}

/* Signs, verifies, and writes the signature only if it is good. `cause` says why it is not. */
static P521_NEVER_INLINE p521_schnorr_status
p521_sign_and_verify(unsigned char signature[P521_WIRE_SIGNATURE_BYTES], const p521_schnorr_secret_key *secret_key,
                     const p521_byte_span *message, const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES],
                     p521_schnorr_status *cause) {
    p521_decoded_signature made;
    p521_schnorr_status status = p521_sign_parts(&made.parts, &made.nonce_point, secret_key, message, auxiliary);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    *cause = p521_check_own_signature(&made, &secret_key->internal_public_key, message);
    if (*cause != P521_SCHNORR_OK) {
        /* With a good signature of the same nonce, a bad one gives the key: it goes nowhere. */
        p521_wipe(&made, sizeof(made));
        return P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED;
    }
    p521_join_signature(signature, &made.parts);
    return P521_SCHNORR_OK;
}

p521_schnorr_status p521_schnorr_sign(const p521_schnorr_secret_key *secret_key, const unsigned char *message,
                                      size_t message_length_bytes,
                                      const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES],
                                      unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES],
                                      p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    const p521_byte_span message_span = {message, message_length_bytes};
    p521_schnorr_status status =
        p521_sign_and_verify(signature, secret_key, &message_span, auxiliary, &used_detail->cause);
    p521_clean_up();
    if (status != P521_SCHNORR_OK) {
        p521_zero_bytes(signature, P521_WIRE_SIGNATURE_BYTES);
    }
    return status;
}

p521_schnorr_status p521_schnorr_verify(const p521_schnorr_public_key *public_key, const unsigned char *message,
                                        size_t message_length_bytes, const unsigned char *signature,
                                        size_t signature_length_bytes, p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    const p521_byte_span message_span = {message, message_length_bytes};
    const p521_byte_span signature_span = {signature, signature_length_bytes};
    return p521_verify_wire(public_key, &message_span, &signature_span, used_detail);
}

size_t p521_schnorr_batch_scratch_bytes(size_t item_count) {
    p521_batch_layout layout;
    p521_batch_layout_of(&layout, item_count);
    return layout.total_bytes;
}

p521_schnorr_status p521_schnorr_verify_batch(const p521_schnorr_batch_item *items, size_t item_count,
                                              p521_schnorr_weight_source weight_source, void *source_context,
                                              void *scratch, size_t scratch_length_bytes,
                                              p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    if (item_count == 0) {
        return P521_SCHNORR_BATCH_EMPTY;
    }
    if (item_count < P521_SMALLEST_BATCH_FOR_THE_EQUATION) {
        return p521_verify_one_by_one(items, item_count, used_detail);
    }
    p521_batch_layout layout;
    p521_batch_layout_of(&layout, item_count);
    if (scratch == NULL || layout.total_bytes == SIZE_MAX || scratch_length_bytes < layout.total_bytes) {
        return P521_SCHNORR_BATCH_SCRATCH_TOO_SMALL;
    }
    if (!p521_is_aligned(scratch)) {
        return P521_SCHNORR_BATCH_SCRATCH_MISALIGNED;
    }
    p521_batch_workspace workspace;
    p521_batch_carve(&workspace, scratch, &layout);
    p521_schnorr_status status = p521_prepare_batch(workspace.prepared, items, item_count, used_detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    status = p521_draw_weights(workspace.prepared, item_count, weight_source, source_context, used_detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    if (p521_batch_equation_holds(&workspace, item_count)) {
        return P521_SCHNORR_OK;
    }
    return p521_verify_one_by_one(items, item_count, used_detail);
}

/* The modules, each one off unless it is asked for. */
#if defined(P521_SCHNORR_MODULE_TWEAK)
#include "modules/tweak.h"
#endif
#if defined(P521_SCHNORR_MODULE_DERIVATION)
#include "modules/derivation.h"
#endif
#if defined(P521_SCHNORR_MODULE_MUSIG2)
#include "modules/musig2.h"
#endif
#if defined(P521_SCHNORR_MODULE_ADAPTOR)
#include "modules/adaptor.h"
#endif
#if defined(P521_SCHNORR_MODULE_FROST)
#include "modules/frost.h"
#endif
#if defined(P521_SCHNORR_MODULE_BIP)
#include "modules/bip.h"
#endif
