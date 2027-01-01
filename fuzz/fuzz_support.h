/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * What the fuzz targets share: a rule that must hold, and an input read piece by piece.
 */
#ifndef FUZZ_SUPPORT_H
#define FUZZ_SUPPORT_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "p521_schnorr.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* Stops the run on a rule that does not hold. */
static void fuzz_require(int holds) {
    if (!holds) {
        abort();
    }
}

static int fuzz_is_zero(const void *bytes, size_t length) {
    const unsigned char *first = (const unsigned char *)bytes;
    unsigned char any_bit = 0;
    for (size_t i = 0; i < length; i++) {
        any_bit = (unsigned char)(any_bit | first[i]);
    }
    return any_bit == 0;
}

/* A public key that was refused. Field by field: nobody writes the bytes that the compiler leaves after the last one. */
static int fuzz_is_refused_key(const p521_schnorr_public_key *public_key) {
    return fuzz_is_zero(public_key->internal_x_words, sizeof(public_key->internal_x_words)) &&
           fuzz_is_zero(public_key->internal_y_words, sizeof(public_key->internal_y_words)) &&
           fuzz_is_zero(public_key->internal_encoding, sizeof(public_key->internal_encoding));
}

#endif
