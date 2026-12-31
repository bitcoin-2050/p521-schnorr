/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * A secret key drawn at random, for the examples. The library wipes what it computes; the bytes that the
 * key is read from are yours, and they are the key too: this function wipes them.
 */
#ifndef EXAMPLES_RANDOM_SECRET_KEY_H
#define EXAMPLES_RANDOM_SECRET_KEY_H

#include <stdio.h>

#include "p521_schnorr.h"
#include "random_bytes.h"

/* A random number from 1 to n - 1. One draw in 2^262 is refused: the loop runs once. Returns 1, or 0 when
 * the system gave no randomness. Clear the key with p521_schnorr_secret_key_clear. */
static int make_secret_key(p521_schnorr_secret_key *secret_key) {
    unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES];
    int is_made = 0;
    while (!is_made && random_bytes(bytes, sizeof(bytes))) {
        /* 521 bits: only the lowest bit of the first byte counts. */
        bytes[0] &= 1u;
        is_made = p521_schnorr_secret_key_parse(secret_key, bytes, sizeof(bytes), NULL) == P521_SCHNORR_OK;
    }
    p521_schnorr_wipe(bytes, sizeof(bytes));
    if (!is_made) {
        fprintf(stderr, "the system gave no random bytes\n");
    }
    return is_made;
}

#endif
