/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The functions of p521_schnorr_bip.h. Source: bip-schnorr-secp521r1.md of BitcoinWaystone/bips, at commit
 * 32ad551193791e36c4aad572d3f42951129798d9. In a first byte, y is the parity of y, x the bit 520 of x and s the bit
 * 520 of s:
 *
 *   public key  [000010yx] || 65 bytes of x
 *   secret key  [00010s00] || 65 bytes of d
 *   signature   [00011syx] || 65 bytes of x(R) || 65 bytes of s
 *
 *   H(name, x) = SHA256(SHA256(name) || SHA256(name) || x)
 *   X(name, x, L) = the first L bytes of H(name, U32(length of x) || x || U32(0)) || H(name, ... || U32(1)) || ...
 *
 *   t = d xor X("secp521r1-schnorr/aux", auxiliary || pk, 66)
 *   k = the low 521 bits of X("secp521r1-schnorr/nonce", t || pk || message, 66),   R = k G
 *   e = H("secp521r1-schnorr/challenge", rk || pk || message),                      s = k + e d modulo n
 *
 * pk and rk are P and R written as public keys. Only these bytes and these hashes differ from the format of the main
 * header: a point, a number and the equation are read, computed and checked by the same functions.
 */
#ifndef P521_MODULE_BIP_H
#define P521_MODULE_BIP_H

#include "p521_schnorr_bip.h"

#include "../sign.h"
#include "sha256.h"

/* What the first bytes hold beside the bits x, y and s. */
#define P521_BIP_CONTAINS_A_POINT 0x08u
#define P521_BIP_CONTAINS_A_NUMBER 0x10u
/* The bits x, y and s in a first byte. */
#define P521_BIP_X_HIGH_BIT 0x01u
#define P521_BIP_PARITY_BIT 0x02u
#define P521_BIP_NUMBER_HIGH_BIT 0x04u
/* The parity is bit 7 in the encoding of the main header, and bit 1 here. */
#define P521_BIP_PARITY_SHIFT 6u
#define P521_BIP_NUMBER_HIGH_BIT_SHIFT 2u

/* The bytes that the nonce hashes before the message: t and the public key. */
#define P521_BIP_NONCE_PREFIX_BYTES (P521_SCALAR_BYTES + P521_POINT_BYTES)
#define P521_BIP_COUNTER_BYTES 4u

P521_COMPILE_TIME_CHECK(bip_longest_message,
                        P521_SCHNORR_BIP_SIGNED_MESSAGE_MAX_BYTES == UINT32_MAX - P521_BIP_NONCE_PREFIX_BYTES);

static const p521_byte_span P521_BIP_AUXILIARY_TAG = P521_SPAN_OF_LITERAL("secp521r1-schnorr/aux");
static const p521_byte_span P521_BIP_NONCE_TAG = P521_SPAN_OF_LITERAL("secp521r1-schnorr/nonce");
static const p521_byte_span P521_BIP_CHALLENGE_TAG = P521_SPAN_OF_LITERAL("secp521r1-schnorr/challenge");

/* ---- The bytes. */

/* The first byte of a point, from the one of the main header to the one of this format. */
static unsigned char p521_bip_first_byte_of_point(unsigned char first_byte) {
    unsigned parity_and_x = ((unsigned)first_byte & P521_POINT_PARITY_BIT) >> P521_BIP_PARITY_SHIFT;
    parity_and_x |= (unsigned)first_byte & P521_BIP_X_HIGH_BIT;
    return (unsigned char)(P521_BIP_CONTAINS_A_POINT | parity_and_x);
}

/* The other way, for the bits x and y of any first byte. */
static unsigned char p521_bip_plain_first_byte(unsigned char first_byte) {
    unsigned parity = ((unsigned)first_byte & P521_BIP_PARITY_BIT) << P521_BIP_PARITY_SHIFT;
    return (unsigned char)(parity | ((unsigned)first_byte & P521_BIP_X_HIGH_BIT));
}

/* Writes a point in this format, from its encoding in the format of the main header. */
static void p521_bip_write_point(unsigned char bytes[P521_POINT_BYTES], const unsigned char plain[P521_POINT_BYTES]) {
    p521_copy_bytes(bytes, plain, P521_POINT_BYTES);
    bytes[0] = p521_bip_first_byte_of_point(plain[0]);
}

/* Splits a signature whose first byte is good into the encodings of the main header. */
static void p521_bip_split_signature(p521_signature_parts *parts, const unsigned char wire[P521_WIRE_SIGNATURE_BYTES]) {
    p521_copy_bytes(parts->nonce_point, wire, P521_POINT_BYTES);
    parts->nonce_point[0] = p521_bip_plain_first_byte(wire[0]);
    p521_copy_bytes(&parts->response[1], &wire[P521_POINT_BYTES], P521_SCALAR_BYTES - 1u);
    parts->response[0] = (unsigned char)((wire[0] & P521_BIP_NUMBER_HIGH_BIT) >> P521_BIP_NUMBER_HIGH_BIT_SHIFT);
}

static void p521_bip_join_signature(unsigned char wire[P521_WIRE_SIGNATURE_BYTES], const p521_signature_parts *parts) {
    p521_bip_write_point(wire, parts->nonce_point);
    p521_copy_bytes(&wire[P521_POINT_BYTES], &parts->response[1], P521_SCALAR_BYTES - 1u);
    unsigned number_high_bit = (unsigned)parts->response[0] << P521_BIP_NUMBER_HIGH_BIT_SHIFT;
    wire[0] = (unsigned char)(wire[0] | P521_BIP_CONTAINS_A_NUMBER | number_high_bit);
}

/* ---- The hashes. */

/* U32(number). */
static void p521_bip_write_number(unsigned char bytes[P521_BIP_COUNTER_BYTES], uint32_t number) {
    bytes[0] = (unsigned char)(number >> 24);
    bytes[1] = (unsigned char)((number >> 16) & 0xffu);
    bytes[2] = (unsigned char)((number >> 8) & 0xffu);
    bytes[3] = (unsigned char)(number & 0xffu);
}

/* Absorbs what comes before the input of a hash of this name. */
static void p521_bip_start_hash(p521_sha256 *state, const p521_byte_span *tag) {
    unsigned char hash_of_tag[P521_SHA256_BYTES];
    p521_sha256_init(state);
    p521_sha256_absorb(state, tag->bytes, tag->length_bytes);
    p521_sha256_finish(state, hash_of_tag);
    p521_sha256_init(state);
    p521_sha256_absorb(state, hash_of_tag, sizeof(hash_of_tag));
    p521_sha256_absorb(state, hash_of_tag, sizeof(hash_of_tag));
}

/* X(tag, inputs, 66). The inputs together are shorter than 2^32 bytes: the callers see to it. */
static void p521_bip_expand(unsigned char output[P521_SCALAR_BYTES], const p521_byte_span *tag,
                            const p521_byte_span *inputs, size_t input_count) {
    uint32_t input_length_bytes = 0;
    for (size_t i = 0; i < input_count; i++) {
        input_length_bytes += (uint32_t)inputs[i].length_bytes;
    }
    unsigned char encoded_number[P521_BIP_COUNTER_BYTES];
    p521_sha256 common;
    p521_bip_start_hash(&common, tag);
    p521_bip_write_number(encoded_number, input_length_bytes);
    p521_sha256_absorb(&common, encoded_number, sizeof(encoded_number));
    for (size_t i = 0; i < input_count; i++) {
        p521_sha256_absorb(&common, inputs[i].bytes, inputs[i].length_bytes);
    }

    p521_sha256 state;
    unsigned char hash[P521_SHA256_BYTES];
    uint32_t counter = 0;
    for (size_t written_bytes = 0; written_bytes < P521_SCALAR_BYTES; written_bytes += P521_SHA256_BYTES) {
        size_t left_bytes = P521_SCALAR_BYTES - written_bytes;
        state = common;
        p521_bip_write_number(encoded_number, counter);
        p521_sha256_absorb(&state, encoded_number, sizeof(encoded_number));
        p521_sha256_finish(&state, hash);
        p521_copy_bytes(&output[written_bytes], hash, left_bytes < P521_SHA256_BYTES ? left_bytes : P521_SHA256_BYTES);
        counter++;
    }
    p521_wipe(&common, sizeof(common));
    p521_wipe(&state, sizeof(state));
    p521_wipe(hash, sizeof(hash));
}

/* The bytes of e. Both points are given in the encoding of the main header. */
static void p521_bip_challenge(unsigned char challenge[P521_CHALLENGE_BYTES],
                               const unsigned char nonce_point[P521_POINT_BYTES],
                               const unsigned char public_key[P521_POINT_BYTES], const p521_byte_span *message) {
    unsigned char written_point[P521_POINT_BYTES];
    p521_sha256 state;
    p521_bip_start_hash(&state, &P521_BIP_CHALLENGE_TAG);
    p521_bip_write_point(written_point, nonce_point);
    p521_sha256_absorb(&state, written_point, sizeof(written_point));
    p521_bip_write_point(written_point, public_key);
    p521_sha256_absorb(&state, written_point, sizeof(written_point));
    p521_sha256_absorb(&state, message->bytes, message->length_bytes);
    p521_sha256_finish(&state, challenge);
}

/* ---- Signing. The secrets are those of sign.h, and are handled as there. */

/* k, or 0 when the draw is not from 1 to n - 1. */
static int p521_bip_derive_nonce(p521_signing_workspace *work, const unsigned char public_key[P521_POINT_BYTES],
                                 const p521_byte_span *message,
                                 const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES]) {
    unsigned char written_key[P521_POINT_BYTES];
    p521_bip_write_point(written_key, public_key);

    const p521_byte_span mask_inputs[2] = {{auxiliary, P521_SCHNORR_AUXILIARY_BYTES}, {written_key, P521_POINT_BYTES}};
    p521_bip_expand(work->mask, &P521_BIP_AUXILIARY_TAG, mask_inputs, 2u);
    p521_scalar_to_bytes(work->masked_secret, &work->secret);
    for (size_t i = 0; i < P521_SCALAR_BYTES; i++) {
        work->masked_secret[i] = (unsigned char)(work->masked_secret[i] ^ work->mask[i]);
    }

    const p521_byte_span nonce_inputs[3] = {
        {work->masked_secret, P521_SCALAR_BYTES}, {written_key, P521_POINT_BYTES}, *message};
    p521_bip_expand(work->nonce_draw, &P521_BIP_NONCE_TAG, nonce_inputs, 3u);
    work->nonce_draw[0] = (unsigned char)(work->nonce_draw[0] & P521_SCALAR_DRAW_FIRST_BYTE_MASK);
    return p521_scalar_from_bytes(&work->nonce, work->nonce_draw) && !p521_scalar_is_zero(&work->nonce);
}

/* s = k + e d. */
static void p521_bip_respond(p521_signature_parts *parts, p521_signing_workspace *work,
                             const unsigned char public_key[P521_POINT_BYTES], const p521_byte_span *message) {
    unsigned char challenge_bytes[P521_CHALLENGE_BYTES];
    p521_bip_challenge(challenge_bytes, parts->nonce_point, public_key, message);
    p521_scalar challenge;
    p521_scalar_from_bytes_reduced(&challenge, challenge_bytes, P521_CHALLENGE_BYTES);
    p521_scalar_mul(&work->challenge_times_secret, &challenge, &work->secret);
    p521_scalar_add(&work->response, &work->nonce, &work->challenge_times_secret);
    p521_scalar_to_bytes(parts->response, &work->response);
}

/* R and s, not verified yet. */
static p521_schnorr_status p521_bip_sign_parts(p521_signature_parts *parts, p521_affine_point *nonce_point,
                                               const p521_schnorr_secret_key *secret_key, const p521_byte_span *message,
                                               const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES]) {
    p521_signing_workspace work;
    p521_copy_words(work.secret.limbs, secret_key->internal_secret_words, P521_LIMB_COUNT);
    if (p521_scalar_is_zero(&work.secret)) {
        return P521_SCHNORR_SECRET_KEY_ZERO;
    }
    const unsigned char *public_key = secret_key->internal_public_key.internal_encoding;
    p521_schnorr_status status = P521_SCHNORR_OK;
    if (!p521_bip_derive_nonce(&work, public_key, message, auxiliary)) {
        status = P521_SCHNORR_SIGN_NONCE_IS_ZERO;
    } else if (!p521_multiply_generator_secret(nonce_point, &work.nonce)) {
        status = P521_SCHNORR_COMPUTATION_FAULT;
    } else {
        p521_encode_point(parts->nonce_point, nonce_point);
        p521_bip_respond(parts, &work, public_key, message);
    }
    p521_wipe(&work, sizeof(work));
    return status;
}

/* ---- Verification. */

/* Whether the parts of a signature, already split, sign the message for a key given by its point. */
static p521_schnorr_status p521_bip_verify_parts(p521_decoded_signature *decoded, const p521_affine_point *key_point,
                                                 const p521_byte_span *message) {
    p521_schnorr_status status = p521_decode_parts(decoded);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    unsigned char key_encoding[P521_POINT_BYTES];
    p521_encode_point(key_encoding, key_point);
    unsigned char challenge[P521_CHALLENGE_BYTES];
    p521_bip_challenge(challenge, decoded->parts.nonce_point, key_encoding, message);
    return p521_equation_holds(decoded, challenge, key_point) ? P521_SCHNORR_OK : P521_SCHNORR_EQUATION_FAILS;
}

/* Signs, verifies the bytes that come out, and writes them only if they are good. `cause` says why they are not. */
static P521_NEVER_INLINE p521_schnorr_status
p521_bip_sign_and_verify(unsigned char signature[P521_WIRE_SIGNATURE_BYTES], const p521_schnorr_secret_key *secret_key,
                         const p521_byte_span *message, const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES],
                         p521_schnorr_status *cause) {
    p521_decoded_signature made;
    p521_schnorr_status status = p521_bip_sign_parts(&made.parts, &made.nonce_point, secret_key, message, auxiliary);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    p521_affine_point key_point;
    if (p521_public_key_point(&key_point, &secret_key->internal_public_key)) {
        *cause = p521_bip_verify_parts(&made, &key_point, message);
    } else {
        *cause = P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE;
    }
    if (*cause != P521_SCHNORR_OK) {
        /* With a good signature of the same nonce, a bad one gives the key: it goes nowhere. */
        p521_wipe(&made, sizeof(made));
        return P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED;
    }
    p521_bip_join_signature(signature, &made.parts);
    return P521_SCHNORR_OK;
}

/* ---- The public functions. */

p521_schnorr_status p521_schnorr_bip_public_key_parse(p521_schnorr_public_key *public_key, const unsigned char *bytes,
                                                      size_t length_bytes, p521_schnorr_error_detail *detail) {
    if (length_bytes != P521_POINT_BYTES) {
        return p521_schnorr_public_key_parse(public_key, bytes, length_bytes, detail);
    }
    if ((bytes[0] & ~(P521_BIP_PARITY_BIT | P521_BIP_X_HIGH_BIT)) != P521_BIP_CONTAINS_A_POINT) {
        p521_schnorr_error_detail own_detail;
        p521_start_detail(detail, &own_detail)->first_byte = bytes[0];
        p521_public_key_zero(public_key);
        return P521_SCHNORR_PUBLIC_KEY_RESERVED_BITS_SET;
    }
    unsigned char plain[P521_POINT_BYTES];
    p521_copy_bytes(plain, bytes, P521_POINT_BYTES);
    plain[0] = p521_bip_plain_first_byte(bytes[0]);
    return p521_schnorr_public_key_parse(public_key, plain, sizeof(plain), detail);
}

void p521_schnorr_bip_public_key_serialize(const p521_schnorr_public_key *public_key,
                                           unsigned char bytes[P521_SCHNORR_PUBLIC_KEY_BYTES]) {
    p521_bip_write_point(bytes, public_key->internal_encoding);
}

/* Reads 66 bytes into a secret key and its public key. */
static P521_NEVER_INLINE p521_schnorr_status p521_bip_read_secret_key(p521_schnorr_secret_key *secret_key,
                                                                      const unsigned char bytes[P521_SCALAR_BYTES],
                                                                      p521_schnorr_error_detail *detail) {
    if ((bytes[0] & ~P521_BIP_NUMBER_HIGH_BIT) != P521_BIP_CONTAINS_A_NUMBER) {
        detail->first_byte = bytes[0];
        return P521_SCHNORR_SECRET_KEY_WRONG_FIRST_BYTE;
    }
    unsigned char plain[P521_SCALAR_BYTES];
    p521_copy_bytes(plain, bytes, P521_SCALAR_BYTES);
    plain[0] = (unsigned char)((bytes[0] & P521_BIP_NUMBER_HIGH_BIT) >> P521_BIP_NUMBER_HIGH_BIT_SHIFT);
    p521_schnorr_status status = p521_read_secret_key(secret_key, plain);
    p521_wipe(plain, sizeof(plain));
    return status;
}

p521_schnorr_status p521_schnorr_bip_secret_key_parse(p521_schnorr_secret_key *secret_key, const unsigned char *bytes,
                                                      size_t length_bytes, p521_schnorr_error_detail *detail) {
    if (length_bytes != P521_SCALAR_BYTES) {
        return p521_schnorr_secret_key_parse(secret_key, bytes, length_bytes, detail);
    }
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_schnorr_status status = p521_bip_read_secret_key(secret_key, bytes, used_detail);
    p521_clean_up();
    if (status != P521_SCHNORR_OK) {
        p521_schnorr_secret_key_clear(secret_key);
    }
    return status;
}

p521_schnorr_status p521_schnorr_bip_sign(const p521_schnorr_secret_key *secret_key, const unsigned char *message,
                                          size_t message_length_bytes,
                                          const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES],
                                          unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES],
                                          p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_schnorr_status status = P521_SCHNORR_SIGN_MESSAGE_TOO_LONG;
    if (message_length_bytes > P521_SCHNORR_BIP_SIGNED_MESSAGE_MAX_BYTES) {
        used_detail->length_bytes = message_length_bytes;
    } else {
        const p521_byte_span message_span = {message, message_length_bytes};
        status = p521_bip_sign_and_verify(signature, secret_key, &message_span, auxiliary, &used_detail->cause);
        p521_clean_up();
    }
    if (status != P521_SCHNORR_OK) {
        p521_zero_bytes(signature, P521_WIRE_SIGNATURE_BYTES);
    }
    return status;
}

p521_schnorr_status p521_schnorr_bip_verify(const p521_schnorr_public_key *public_key, const unsigned char *message,
                                            size_t message_length_bytes, const unsigned char *signature,
                                            size_t signature_length_bytes, p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_affine_point key_point;
    if (!p521_public_key_point(&key_point, public_key)) {
        return P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE;
    }
    if (signature_length_bytes != P521_WIRE_SIGNATURE_BYTES) {
        used_detail->length_bytes = signature_length_bytes;
        return P521_SCHNORR_SIGNATURE_WRONG_LENGTH;
    }
    const unsigned free_bits = P521_BIP_NUMBER_HIGH_BIT | P521_BIP_PARITY_BIT | P521_BIP_X_HIGH_BIT;
    if ((signature[0] & ~free_bits) != (P521_BIP_CONTAINS_A_POINT | P521_BIP_CONTAINS_A_NUMBER)) {
        used_detail->first_byte = signature[0];
        return P521_SCHNORR_SIGNATURE_RESERVED_BITS_SET;
    }
    const p521_byte_span message_span = {message, message_length_bytes};
    p521_decoded_signature decoded;
    p521_bip_split_signature(&decoded.parts, signature);
    return p521_bip_verify_parts(&decoded, &key_point, &message_span);
}

#endif
