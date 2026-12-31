/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Adaptor signatures: a signature locked to a secret t. The signer gives a pre-signature, made for the point
 * T = t G. Whoever knows t completes it into an ordinary signature; whoever sees both learns t. That is what
 * they are for: two payments that happen together or not at all.
 *
 * This is a module: these functions exist when the library is compiled with P521_SCHNORR_MODULE_ADAPTOR. The
 * format is draft 6 of libp521 (docs/wiki/specs/packed.md, "Adaptor signatures"). docs/adaptor.md shows a
 * whole exchange.
 *
 * t and T are written as a secret key and its public key are, and have their types. Draw a new t for each
 * exchange: it becomes public. Never use a key that holds something.
 */
#ifndef BITCOIN2050_P521_SCHNORR_ADAPTOR_H
#define BITCOIN2050_P521_SCHNORR_ADAPTOR_H

#include "p521_schnorr.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A pre-signature is one byte longer than a signature: neither is ever read as the other. */
#define P521_SCHNORR_PRESIGNATURE_BYTES 132

/* Makes the pre-signature of a message for the point T. `auxiliary` is 32 fresh random bytes, as in
 * p521_schnorr_sign. It is verified before it is given out. On a refusal, `presignature` is zeroed. */
p521_schnorr_status p521_schnorr_adaptor_presign(const p521_schnorr_secret_key *secret_key,
                                                 const unsigned char *message, size_t message_length_bytes,
                                                 const p521_schnorr_public_key *adaptor_point,
                                                 const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES],
                                                 unsigned char presignature[P521_SCHNORR_PRESIGNATURE_BYTES],
                                                 p521_schnorr_error_detail *detail);

/* Checks that the secret of T will complete a pre-signature into a signature of this message by this key.
 * Check it before you do anything in return for it. */
p521_schnorr_status p521_schnorr_adaptor_verify(const p521_schnorr_public_key *public_key, const unsigned char *message,
                                                size_t message_length_bytes,
                                                const p521_schnorr_public_key *adaptor_point,
                                                const unsigned char *presignature, size_t presignature_length_bytes,
                                                p521_schnorr_error_detail *detail);

/* Completes a pre-signature with t. The signature is verified before it is given out. Once it is public, t is
 * public for whoever has the pre-signature. On a refusal, `signature` is zeroed. */
p521_schnorr_status p521_schnorr_adaptor_complete(const p521_schnorr_public_key *public_key,
                                                  const unsigned char *message, size_t message_length_bytes,
                                                  const p521_schnorr_secret_key *adaptor_secret,
                                                  const unsigned char *presignature, size_t presignature_length_bytes,
                                                  unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES],
                                                  p521_schnorr_error_detail *detail);

/* Finds t from a pre-signature and the signature it became. What is found is checked against T. On a refusal,
 * `adaptor_secret` is zeroed. */
p521_schnorr_status p521_schnorr_adaptor_extract(p521_schnorr_secret_key *adaptor_secret,
                                                 const p521_schnorr_public_key *adaptor_point,
                                                 const unsigned char *presignature, size_t presignature_length_bytes,
                                                 const unsigned char *signature, size_t signature_length_bytes,
                                                 p521_schnorr_error_detail *detail);

/* The 66 bytes of t, for a program that needs the secret itself: a payment that gives the key of a file, for
 * example. They are those that p521_schnorr_secret_key_parse reads. Wipe them once they have served. On a refusal,
 * for a secret that was refused, cleared, or that lost a bit in memory, `bytes` is zeroed. */
p521_schnorr_status p521_schnorr_adaptor_secret_serialize(const p521_schnorr_secret_key *adaptor_secret,
                                                          unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES]);

#ifdef __cplusplus
}
#endif

#endif
