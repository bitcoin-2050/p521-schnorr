/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Tweaks: a key that is also a commitment, and the sum of a key and a number.
 *
 * A module of p521_schnorr.h, off by default: compile with P521_SCHNORR_MODULE_TWEAK. What the main
 * header says of every function holds here too.
 *
 * THIS IS OUR OWN FORMAT. No public text defines a commitment inside a P-521 key: another library will
 * not know this one. It is described in docs/tweak.md, under its own name in every hash,
 * "bitcoin2050/p521-tweak/v1".
 */
#ifndef BITCOIN2050_P521_SCHNORR_TWEAK_H
#define BITCOIN2050_P521_SCHNORR_TWEAK_H

#include "p521_schnorr.h"

#ifdef __cplusplus
extern "C" {
#endif

#define P521_SCHNORR_TWEAK_BYTES 66

/*
 * The normal way. The committed key is Q = P + t G, where P is the internal key and t a hash of P and of
 * your data. Whoever knows the secret of P can sign for Q; whoever knows P and the data can check that Q
 * was made from them; for anyone else Q is a key like any other. Nobody can find other data for the same
 * Q, not even the owner of the key.
 *
 * `data` may be NULL when its length is 0. The result may be the same object as the input.
 */
p521_schnorr_status p521_schnorr_public_key_commit(p521_schnorr_public_key *committed_key,
                                                   const p521_schnorr_public_key *internal_key,
                                                   const unsigned char *data, size_t data_length_bytes,
                                                   p521_schnorr_error_detail *detail);

/* The secret key of the same Q. The internal key is checked first: with a bit of its secret lost in memory, the result
 * would be a good key, but not the one of Q. The answer is then P521_SCHNORR_COMPUTATION_FAULT. */
p521_schnorr_status p521_schnorr_secret_key_commit(p521_schnorr_secret_key *committed_key,
                                                   const p521_schnorr_secret_key *internal_key,
                                                   const unsigned char *data, size_t data_length_bytes,
                                                   p521_schnorr_error_detail *detail);

/* Whether a key is the one that commits to this data under this internal key. */
p521_schnorr_status p521_schnorr_commitment_verify(const p521_schnorr_public_key *committed_key,
                                                   const p521_schnorr_public_key *internal_key,
                                                   const unsigned char *data, size_t data_length_bytes,
                                                   p521_schnorr_error_detail *detail);

/*
 * The raw way: Q = P + t G for a number t of yours, 66 bytes, the first one weighing the most, from 1 to
 * n - 1. This commits to nothing: Q is also P' + t' G for any t' you like, with P' = Q - t' G, so showing t
 * proves nothing. Whoever knows t and the secret of Q knows the secret of P.
 */
p521_schnorr_status p521_schnorr_public_key_add_raw_tweak(p521_schnorr_public_key *tweaked_key,
                                                          const p521_schnorr_public_key *public_key,
                                                          const unsigned char tweak[P521_SCHNORR_TWEAK_BYTES],
                                                          p521_schnorr_error_detail *detail);

p521_schnorr_status p521_schnorr_secret_key_add_raw_tweak(p521_schnorr_secret_key *tweaked_key,
                                                          const p521_schnorr_secret_key *secret_key,
                                                          const unsigned char tweak[P521_SCHNORR_TWEAK_BYTES],
                                                          p521_schnorr_error_detail *detail);

#ifdef __cplusplus
}
#endif

#endif
