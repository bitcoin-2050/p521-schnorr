/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The secrets of the timing trial, for constant_time.c, which includes this file after the library.
 */
#ifndef BENCHMARKS_CONSTANT_TIME_INPUTS_H
#define BENCHMARKS_CONSTANT_TIME_INPUTS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "dudect.h"

/* The keys that a dealer draws for a group of two: the one to share, and the one that hides it. */
#define TIMING_DEALER_KEYS 2u

/* One secret, in each form that an operation reads: its bytes, and the keys of a dealer, its own key first. */
typedef struct p521_timing_secret {
    unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES];
    p521_schnorr_secret_key keys[TIMING_DEALER_KEYS];
} p521_timing_secret;

/* An operation reads its secret in `secrets`, at the place it is given. */
typedef struct p521_timing_inputs {
    p521_timing_secret secrets[DUDECT_PLACE_COUNT];
    p521_timing_secret fixed_secret;
    p521_timing_secret random_secrets[DUDECT_RANDOM_SECRET_COUNT];
    p521_scalar challenge;
    p521_scalar nonce;
} p521_timing_inputs;

/* Keeps a result, so that the compiler cannot drop the measured call. */
static volatile uint64_t timing_sink;

static const p521_schnorr_secret_key *timing_key(const p521_timing_inputs *inputs, size_t place) {
    return &inputs->secrets[place].keys[0];
}

/* A secret key, and the bytes it was read from, from the seeded generator. */
static void timing_draw_key(p521_schnorr_secret_key *secret_key, unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES],
                            uint64_t *random_state) {
    do {
        for (size_t i = 0; i < P521_SCHNORR_SECRET_KEY_BYTES; i++) {
            bytes[i] = (unsigned char)dudect_next_random(random_state);
        }
        bytes[0] &= 1u;
    } while (p521_schnorr_secret_key_parse(secret_key, bytes, P521_SCHNORR_SECRET_KEY_BYTES, NULL) != P521_SCHNORR_OK);
}

static void timing_draw_secret(p521_timing_secret *secret, uint64_t *random_state) {
    unsigned char bytes_of_the_second[P521_SCHNORR_SECRET_KEY_BYTES];
    timing_draw_key(&secret->keys[0], secret->bytes, random_state);
    timing_draw_key(&secret->keys[1], bytes_of_the_second, random_state);
}

static void timing_draw_scalar(p521_scalar *scalar, uint64_t *random_state) {
    p521_schnorr_secret_key drawn;
    unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES];
    timing_draw_key(&drawn, bytes, random_state);
    p521_copy_words(scalar->limbs, drawn.internal_secret_words, P521_LIMB_COUNT);
}

/* One fixed secret, random ones, then the public values. */
static void timing_prepare(p521_timing_inputs *inputs, uint64_t *random_state) {
    timing_draw_secret(&inputs->fixed_secret, random_state);
    for (size_t secret = 0; secret < DUDECT_RANDOM_SECRET_COUNT; secret++) {
        timing_draw_secret(&inputs->random_secrets[secret], random_state);
    }
    timing_draw_scalar(&inputs->challenge, random_state);
    timing_draw_scalar(&inputs->nonce, random_state);
}

static void timing_put_secret(void *operation_context, size_t place, const dudect_content *content) {
    p521_timing_inputs *inputs = (p521_timing_inputs *)operation_context;
    const p521_timing_secret *secret = content->secret_class == DUDECT_FIXED_CLASS
                                           ? &inputs->fixed_secret
                                           : &inputs->random_secrets[content->random_secret];
    memcpy(&inputs->secrets[place], secret, sizeof(*secret));
}

/* Puts a random secret whatever the class: nothing but the trial can tell the classes apart. */
static void timing_put_same_values(void *operation_context, size_t place, const dudect_content *content) {
    p521_timing_inputs *inputs = (p521_timing_inputs *)operation_context;
    memcpy(&inputs->secrets[place], &inputs->random_secrets[content->random_secret], sizeof(p521_timing_secret));
}

#endif
