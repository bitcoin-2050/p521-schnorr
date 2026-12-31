/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Copies and comparisons of byte strings, and the borrowed byte string of the hashes.
 *
 * They are written here rather than taken from string.h so that the proofs of this library read
 * the whole of its code and suppose nothing about another one. Unlike memcpy, they accept a null
 * pointer with a length of zero.
 */
#ifndef P521_BYTES_H
#define P521_BYTES_H

#include <stddef.h>

/* A byte string that belongs to someone else. */
typedef struct p521_byte_span {
    const unsigned char *bytes;
    size_t length_bytes;
} p521_byte_span;

static inline void p521_span_set(p521_byte_span *span, const unsigned char *bytes, size_t length_bytes) {
    span->bytes = bytes;
    span->length_bytes = length_bytes;
}

/* Copies `length_bytes` bytes between two places that do not overlap. */
static inline void p521_copy_bytes(unsigned char *destination, const unsigned char *source, size_t length_bytes) {
    for (size_t i = 0; i < length_bytes; i++) {
        destination[i] = source[i];
    }
}

static inline void p521_zero_bytes(unsigned char *bytes, size_t length_bytes) {
    for (size_t i = 0; i < length_bytes; i++) {
        bytes[i] = 0;
    }
}

/* The order of two public byte strings of the same length, the first byte weighing the most:
 * negative, zero or positive. Its time depends on them. */
static inline int p521_compare_public_bytes(const unsigned char *left, const unsigned char *right,
                                            size_t length_bytes) {
    for (size_t i = 0; i < length_bytes; i++) {
        if (left[i] != right[i]) {
            return (int)left[i] - (int)right[i];
        }
    }
    return 0;
}

#endif
