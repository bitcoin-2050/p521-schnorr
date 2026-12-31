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

#endif
