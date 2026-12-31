/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Do a secret key and a public key go together? Add src/p521_schnorr_key_pair.c to your program; nothing else
 * needs it.
 *
 * Both have 66 bytes, and nothing in them says which one they are: half of all public keys are also numbers that
 * a secret key can be. A program given the wrong file would then sign with a key that everyone knows. Keep the
 * public key beside the secret one, and ask before you sign.
 */
#ifndef BITCOIN2050_P521_SCHNORR_KEY_PAIR_H
#define BITCOIN2050_P521_SCHNORR_KEY_PAIR_H

#include "p521_schnorr.h"

#ifdef __cplusplus
extern "C" {
#endif

/* 1 when these bytes are the public key of this secret key, 0 in every other case: another key, bytes that are no
 * public key, a secret key that was refused or cleared. It computes nothing again: the secret key was given its
 * public key when it was read. */
int p521_schnorr_is_key_pair(const p521_schnorr_secret_key *secret_key, const unsigned char *public_key_bytes,
                             size_t public_key_length_bytes);

#ifdef __cplusplus
}
#endif

#endif
