/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The other format: "Schnorr Signatures for secp521r1", the draft BIP of BitcoinWaystone/bips
 * (commit 32ad551193791e36c4aad572d3f42951129798d9, bip-schnorr-secp521r1.md).
 *
 * A module of p521_schnorr.h, off by default: compile with P521_SCHNORR_MODULE_BIP. What the main header says of
 * every function holds here too.
 *
 * The curve, the equation and the sizes are those of libp521: 66 bytes for a key, 131 for a signature. The first
 * byte of each one and the hashes differ, so neither format accepts what the other one makes. Use one key with one
 * format only.
 *
 * The types are those of the main header. A key read here can be given to the functions here, and to
 * p521_schnorr_secret_key_public_key, p521_schnorr_secret_key_clear and p521_schnorr_is_key_pair.
 */
#ifndef BITCOIN2050_P521_SCHNORR_BIP_H
#define BITCOIN2050_P521_SCHNORR_BIP_H

#include "p521_schnorr.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The longest message that can be signed: the draft writes the length of what it hashes, 132 bytes more than the
 * message, in four bytes. Verification has no limit. */
#define P521_SCHNORR_BIP_SIGNED_MESSAGE_MAX_BYTES (UINT32_C(0xffffffff) - 132u)

/* Reads a public key, whose first byte is from 0x08 to 0x0b. Another first byte is refused with
 * P521_SCHNORR_PUBLIC_KEY_RESERVED_BITS_SET. */
p521_schnorr_status p521_schnorr_bip_public_key_parse(p521_schnorr_public_key *public_key, const unsigned char *bytes,
                                                      size_t length_bytes, p521_schnorr_error_detail *detail);

/* Writes the 66 bytes of a public key. */
void p521_schnorr_bip_public_key_serialize(const p521_schnorr_public_key *public_key,
                                           unsigned char bytes[P521_SCHNORR_PUBLIC_KEY_BYTES]);

/* Reads a secret key and computes its public key. Its first byte is 0x10, or 0x14 when bit 520 of the number is set;
 * another one is refused with P521_SCHNORR_SECRET_KEY_WRONG_FIRST_BYTE. To make a key, draw 66 random bytes, replace the
 * first one by 0x10 or 0x14 at random, and draw again if it is refused. */
p521_schnorr_status p521_schnorr_bip_secret_key_parse(p521_schnorr_secret_key *secret_key, const unsigned char *bytes,
                                                      size_t length_bytes, p521_schnorr_error_detail *detail);

/* Signs a message, the default signing of the draft. `auxiliary` is 32 fresh random bytes. The signature is verified
 * before it is given out. A message longer than P521_SCHNORR_BIP_SIGNED_MESSAGE_MAX_BYTES is refused with
 * P521_SCHNORR_SIGN_MESSAGE_TOO_LONG. On a refusal, `signature` is zeroed. */
p521_schnorr_status p521_schnorr_bip_sign(const p521_schnorr_secret_key *secret_key, const unsigned char *message,
                                          size_t message_length_bytes,
                                          const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES],
                                          unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES],
                                          p521_schnorr_error_detail *detail);

/* Verifies a signature. A first byte that is not from 0x18 to 0x1f is refused with
 * P521_SCHNORR_SIGNATURE_RESERVED_BITS_SET. */
p521_schnorr_status p521_schnorr_bip_verify(const p521_schnorr_public_key *public_key, const unsigned char *message,
                                            size_t message_length_bytes, const unsigned char *signature,
                                            size_t signature_length_bytes, p521_schnorr_error_detail *detail);

#ifdef __cplusplus
}
#endif

#endif
