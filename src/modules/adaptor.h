/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The functions of p521_schnorr_adaptor.h. Source: libp521, docs/wiki/specs/packed.md, "Adaptor signatures",
 * draft 6:
 *
 *   k  = the scalar of D(66, "schnorr/adaptor/nonce", w, C(P), C(T), message), w as in sign.h
 *   R  = k G + T;  e = the challenge of an ordinary signature
 *   s' = k + e d;  the pre-signature is C(R) || S(s')
 *   it is good when s' G - e P = R - T, and R is not T
 *   s  = s' + t;   t = s - s'
 *
 * The secrets are d, w, k, and t as long as the signature is not public.
 */
#ifndef P521_MODULE_ADAPTOR_H
#define P521_MODULE_ADAPTOR_H

#include "p521_schnorr_adaptor.h"

#include "../sign.h"
#include "../verify.h"
#include "key_addition.h"
#include "own_signature.h"

/* The nonce of a pre-signature has a tag of its own, and depends on T: a signature and a pre-signature of one
 * message, or two pre-signatures of it, never share a nonce. */
static const p521_byte_span P521_ADAPTOR_NONCE_TAG = P521_SPAN_OF_LITERAL("schnorr/adaptor/nonce");

/* Who signs what, for which point. */
typedef struct p521_adaptor_statement {
    const p521_schnorr_public_key *public_key;
    const p521_byte_span *message;
    const p521_schnorr_public_key *adaptor_point;
} p521_adaptor_statement;

/* ---- Reading a pre-signature. */

/* Checks the length and the reserved bits of a pre-signature, and splits it. */
static p521_schnorr_status p521_read_presignature_wire(p521_signature_parts *parts, const p521_byte_span *presignature,
                                                       p521_schnorr_error_detail *detail) {
    if (presignature->length_bytes != P521_SCHNORR_PRESIGNATURE_BYTES) {
        detail->length_bytes = presignature->length_bytes;
        return P521_SCHNORR_PRESIGNATURE_WRONG_LENGTH;
    }
    if ((presignature->bytes[0] & P521_POINT_RESERVED_BITS) != 0) {
        detail->first_byte = presignature->bytes[0];
        return P521_SCHNORR_PRESIGNATURE_RESERVED_BITS_SET;
    }
    p521_copy_bytes(parts->nonce_point, presignature->bytes, P521_POINT_BYTES);
    p521_copy_bytes(parts->response, &presignature->bytes[P521_POINT_BYTES], P521_SCALAR_BYTES);
    return P521_SCHNORR_OK;
}

/* The status of a pre-signature whose numbers were refused as those of a signature. */
static p521_schnorr_status p521_presignature_status(p521_schnorr_status status) {
    if (status == P521_SCHNORR_NONCE_COORDINATE_NOT_BELOW_PRIME) {
        return P521_SCHNORR_PRESIGNATURE_COORDINATE_NOT_BELOW_PRIME;
    }
    if (status == P521_SCHNORR_RESPONSE_NOT_BELOW_ORDER) {
        return P521_SCHNORR_PRESIGNATURE_RESPONSE_NOT_BELOW_ORDER;
    }
    if (status == P521_SCHNORR_NONCE_NOT_ON_CURVE) {
        return P521_SCHNORR_PRESIGNATURE_NOT_ON_CURVE;
    }
    return status;
}

/* Reads a pre-signature: R and s'. */
static p521_schnorr_status p521_read_presignature(p521_decoded_signature *decoded, const p521_byte_span *presignature,
                                                  p521_schnorr_error_detail *detail) {
    p521_schnorr_status status = p521_read_presignature_wire(&decoded->parts, presignature, detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    return p521_presignature_status(p521_decode_parts(decoded));
}

/* ---- Verifying one. */

/* Whether s' G - e P + T = R. The bytes of P are written again from the point: a pre-signature just made is checked
 * here too, and its signer hashed those that the key keeps. */
static int p521_presignature_equation_holds(const p521_decoded_signature *decoded, const p521_byte_span *message,
                                            const p521_affine_point *key_point,
                                            const p521_affine_point *adaptor_point) {
    unsigned char key_encoding[P521_POINT_BYTES];
    p521_encode_point(key_encoding, key_point);
    unsigned char challenge[P521_CHALLENGE_BYTES];
    p521_challenge(challenge, decoded->parts.nonce_point, key_encoding, message);
    p521_public_number challenge_number;
    p521_public_number_from_bytes(&challenge_number, challenge, P521_CHALLENGE_BYTES);
    p521_public_number response;
    p521_public_number_from_bytes(&response, decoded->parts.response, P521_SCALAR_BYTES);
    p521_jacobian_point sum;
    p521_generator_minus_point(&sum, &response, &challenge_number, key_point);
    p521_jacobian_add_affine_checked(&sum, &sum, adaptor_point);
    return p521_jacobian_equals_affine(&sum, &decoded->nonce_point);
}

/* Checks a pre-signature that was read. */
static p521_schnorr_status p521_check_presignature(const p521_decoded_signature *decoded,
                                                   const p521_adaptor_statement *statement) {
    p521_affine_point key_point;
    p521_affine_point adaptor_point;
    if (!p521_public_key_point(&key_point, statement->public_key) ||
        !p521_public_key_point(&adaptor_point, statement->adaptor_point)) {
        return P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE;
    }
    /* A nonce of zero: s' = e d would give the key. */
    unsigned char adaptor_encoding[P521_POINT_BYTES];
    p521_encode_point(adaptor_encoding, &adaptor_point);
    if (p521_compare_public_bytes(decoded->parts.nonce_point, adaptor_encoding, P521_POINT_BYTES) == 0) {
        return P521_SCHNORR_PRESIGNATURE_WITHOUT_A_NONCE;
    }
    int is_good = p521_presignature_equation_holds(decoded, statement->message, &key_point, &adaptor_point);
    return is_good ? P521_SCHNORR_OK : P521_SCHNORR_PRESIGNATURE_EQUATION_FAILS;
}

static p521_schnorr_status p521_verify_presignature(p521_decoded_signature *decoded,
                                                    const p521_adaptor_statement *statement,
                                                    const p521_byte_span *presignature,
                                                    p521_schnorr_error_detail *detail) {
    p521_schnorr_status status = p521_read_presignature(decoded, presignature, detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    return p521_check_presignature(decoded, statement);
}

p521_schnorr_status p521_schnorr_adaptor_verify(const p521_schnorr_public_key *public_key, const unsigned char *message,
                                                size_t message_length_bytes,
                                                const p521_schnorr_public_key *adaptor_point,
                                                const unsigned char *presignature, size_t presignature_length_bytes,
                                                p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    const p521_byte_span message_span = {message, message_length_bytes};
    const p521_byte_span presignature_span = {presignature, presignature_length_bytes};
    const p521_adaptor_statement statement = {public_key, &message_span, adaptor_point};
    p521_decoded_signature decoded;
    return p521_verify_presignature(&decoded, &statement, &presignature_span, used_detail);
}

/* ---- Making one. */

/* k. */
static void p521_derive_adaptor_nonce(p521_signing_workspace *work, const p521_adaptor_statement *statement,
                                      const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES]) {
    p521_mask_secret(work, auxiliary);
    const p521_byte_span inputs[4] = {{work->masked_secret, P521_SCALAR_BYTES},
                                      {statement->public_key->internal_encoding, P521_POINT_BYTES},
                                      {statement->adaptor_point->internal_encoding, P521_POINT_BYTES},
                                      {statement->message->bytes, statement->message->length_bytes}};
    p521_hash_fields(&P521_ADAPTOR_NONCE_TAG, inputs, 4u, work->nonce_draw, P521_SCALAR_DRAW_BYTES);
    p521_scalar_from_draw(&work->nonce, work->nonce_draw);
}

/* C(R) and S(s'), not verified yet. R is infinity only for whoever chose T from k, which nobody knows. */
static p521_schnorr_status p521_presign_parts(p521_signature_parts *parts, const p521_schnorr_secret_key *secret_key,
                                              const p521_adaptor_statement *statement,
                                              const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES]) {
    p521_affine_point adaptor_point;
    if (!p521_public_key_point(&adaptor_point, statement->adaptor_point)) {
        return P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE;
    }
    p521_signing_workspace work;
    if (!p521_secret_of_key(&work.secret, secret_key)) {
        return P521_SCHNORR_SECRET_KEY_ZERO;
    }
    p521_derive_adaptor_nonce(&work, statement, auxiliary);
    p521_schnorr_status status = P521_SCHNORR_SIGN_NONCE_IS_ZERO;
    p521_affine_point nonce_point;
    if (!p521_scalar_is_zero(&work.nonce)) {
        status = p521_point_plus_multiple(&nonce_point, &adaptor_point, &work.nonce, P521_SCHNORR_SIGN_NONCE_IS_ZERO);
    }
    if (status == P521_SCHNORR_OK) {
        p521_encode_point(parts->nonce_point, &nonce_point);
        p521_respond(parts, &work, statement->public_key->internal_encoding, statement->message);
    }
    p521_wipe(&work, sizeof(work));
    return status;
}

/* Makes a pre-signature and checks it. `cause` says why one just made is not good. */
static P521_NEVER_INLINE p521_schnorr_status p521_presign_and_verify(
    p521_decoded_signature *made, const p521_schnorr_secret_key *secret_key, const p521_adaptor_statement *statement,
    const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES], p521_schnorr_status *cause) {
    p521_schnorr_status status = p521_presign_parts(&made->parts, secret_key, statement, auxiliary);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    *cause = p521_presignature_status(p521_decode_parts(made));
    if (*cause == P521_SCHNORR_OK) {
        *cause = p521_check_presignature(made, statement);
    }
    return *cause == P521_SCHNORR_OK ? P521_SCHNORR_OK : P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED;
}

p521_schnorr_status p521_schnorr_adaptor_presign(const p521_schnorr_secret_key *secret_key,
                                                 const unsigned char *message, size_t message_length_bytes,
                                                 const p521_schnorr_public_key *adaptor_point,
                                                 const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES],
                                                 unsigned char presignature[P521_SCHNORR_PRESIGNATURE_BYTES],
                                                 p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    const p521_byte_span message_span = {message, message_length_bytes};
    const p521_adaptor_statement statement = {&secret_key->internal_public_key, &message_span, adaptor_point};
    p521_decoded_signature made;
    p521_schnorr_status status = p521_presign_and_verify(&made, secret_key, &statement, auxiliary, &used_detail->cause);
    p521_clean_up();
    if (status == P521_SCHNORR_OK) {
        p521_copy_bytes(presignature, made.parts.nonce_point, P521_POINT_BYTES);
        p521_copy_bytes(&presignature[P521_POINT_BYTES], made.parts.response, P521_SCALAR_BYTES);
    } else {
        p521_zero_bytes(presignature, P521_SCHNORR_PRESIGNATURE_BYTES);
    }
    /* One that is not good may give the key: it goes nowhere. */
    p521_wipe(&made, sizeof(made));
    return status;
}

/* ---- Completing one. */

/* Checks the pre-signature, adds t to its number, and checks the signature. `cause` says why a signature just
 * made is not good. */
static P521_NEVER_INLINE p521_schnorr_status p521_complete_presignature(p521_decoded_signature *decoded,
                                                                        const p521_adaptor_statement *statement,
                                                                        const p521_schnorr_secret_key *adaptor_secret,
                                                                        const p521_byte_span *presignature,
                                                                        p521_schnorr_error_detail *detail) {
    p521_scalar secret;
    if (!p521_secret_of_key(&secret, adaptor_secret)) {
        return P521_SCHNORR_SECRET_KEY_ZERO;
    }
    p521_schnorr_status status = p521_verify_presignature(decoded, statement, presignature, detail);
    if (status == P521_SCHNORR_OK) {
        p521_scalar_add(&decoded->response, &decoded->response, &secret);
        p521_scalar_to_bytes(decoded->parts.response, &decoded->response);
        detail->cause = p521_verify_own_signature(decoded, statement->public_key, statement->message);
        status = detail->cause == P521_SCHNORR_OK ? P521_SCHNORR_OK : P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED;
    }
    p521_wipe(&secret, sizeof(secret));
    return status;
}

p521_schnorr_status p521_schnorr_adaptor_complete(const p521_schnorr_public_key *public_key,
                                                  const unsigned char *message, size_t message_length_bytes,
                                                  const p521_schnorr_secret_key *adaptor_secret,
                                                  const unsigned char *presignature, size_t presignature_length_bytes,
                                                  unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES],
                                                  p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    const p521_byte_span message_span = {message, message_length_bytes};
    const p521_byte_span presignature_span = {presignature, presignature_length_bytes};
    const p521_adaptor_statement statement = {public_key, &message_span, &adaptor_secret->internal_public_key};
    p521_decoded_signature completed;
    p521_schnorr_status status =
        p521_complete_presignature(&completed, &statement, adaptor_secret, &presignature_span, used_detail);
    p521_clean_up();
    if (status == P521_SCHNORR_OK) {
        p521_join_signature(signature, &completed.parts);
    } else {
        p521_zero_bytes(signature, P521_WIRE_SIGNATURE_BYTES);
    }
    /* With the pre-signature, a number that does not come out would give t. */
    p521_wipe(&completed, sizeof(completed));
    return status;
}

/* ---- Finding t. */

/* t = s - s', checked against T. */
static P521_NEVER_INLINE p521_schnorr_status p521_extract_secret(p521_schnorr_secret_key *adaptor_secret,
                                                                 const p521_schnorr_public_key *adaptor_point,
                                                                 const p521_decoded_signature *decoded_presignature,
                                                                 const p521_decoded_signature *decoded_signature) {
    p521_scalar difference;
    p521_scalar_negate(&difference, &decoded_presignature->response);
    p521_scalar_add(&difference, &difference, &decoded_signature->response);
    p521_schnorr_status status =
        p521_make_secret_key(adaptor_secret, &difference, P521_SCHNORR_ADAPTOR_SECRET_NOT_FOUND);
    p521_wipe(&difference, sizeof(difference));
    if (status == P521_SCHNORR_OK &&
        p521_compare_public_bytes(adaptor_secret->internal_public_key.internal_encoding,
                                  adaptor_point->internal_encoding, P521_POINT_BYTES) != 0) {
        return P521_SCHNORR_ADAPTOR_SECRET_NOT_FOUND;
    }
    return status;
}

/* Reads both, and finds t when they hold the same point. */
static P521_NEVER_INLINE p521_schnorr_status p521_read_and_extract(p521_schnorr_secret_key *adaptor_secret,
                                                                   const p521_schnorr_public_key *adaptor_point,
                                                                   const p521_byte_span *presignature,
                                                                   const p521_byte_span *signature,
                                                                   p521_schnorr_error_detail *detail) {
    p521_decoded_signature decoded_presignature;
    p521_schnorr_status status = p521_read_presignature(&decoded_presignature, presignature, detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    p521_decoded_signature decoded_signature;
    status = p521_decode_signature(&decoded_signature, signature, detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    if (p521_compare_public_bytes(decoded_presignature.parts.nonce_point, decoded_signature.parts.nonce_point,
                                  P521_POINT_BYTES) != 0) {
        return P521_SCHNORR_PRESIGNATURE_OF_ANOTHER_SIGNATURE;
    }
    return p521_extract_secret(adaptor_secret, adaptor_point, &decoded_presignature, &decoded_signature);
}

p521_schnorr_status p521_schnorr_adaptor_extract(p521_schnorr_secret_key *adaptor_secret,
                                                 const p521_schnorr_public_key *adaptor_point,
                                                 const unsigned char *presignature, size_t presignature_length_bytes,
                                                 const unsigned char *signature, size_t signature_length_bytes,
                                                 p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    const p521_byte_span presignature_span = {presignature, presignature_length_bytes};
    const p521_byte_span signature_span = {signature, signature_length_bytes};
    p521_schnorr_status status =
        p521_read_and_extract(adaptor_secret, adaptor_point, &presignature_span, &signature_span, used_detail);
    p521_clean_up();
    if (status != P521_SCHNORR_OK) {
        p521_schnorr_secret_key_clear(adaptor_secret);
    }
    return status;
}

static P521_NEVER_INLINE p521_schnorr_status p521_write_adaptor_secret(unsigned char bytes[P521_SCALAR_BYTES],
                                                                       const p521_schnorr_secret_key *adaptor_secret) {
    p521_scalar secret;
    p521_schnorr_status status = p521_open_secret_key(&secret, adaptor_secret);
    if (status == P521_SCHNORR_OK) {
        p521_scalar_to_bytes(bytes, &secret);
    }
    p521_wipe(&secret, sizeof(secret));
    return status;
}

p521_schnorr_status p521_schnorr_adaptor_secret_serialize(const p521_schnorr_secret_key *adaptor_secret,
                                                          unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES]) {
    p521_schnorr_status status = p521_write_adaptor_secret(bytes, adaptor_secret);
    p521_clean_up();
    if (status != P521_SCHNORR_OK) {
        p521_wipe(bytes, P521_SCHNORR_SECRET_KEY_BYTES);
    }
    return status;
}

#endif
