/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Numbers of 521 bits in nine words of 58 bits ("limbs"), shared by the field and the scalars.
 *
 * Limb i holds the bits 58 i to 58 i + 57, so a number is the sum of limbs[i] * 2^(58 i). The top
 * limb of a reduced number holds 57 bits. The conversions compute, for each byte, the limb and the
 * place where it lands: only the position of a byte decides the work, never its value, so they
 * serve secrets too.
 */
#ifndef P521_LIMBS_H
#define P521_LIMBS_H

#include <stddef.h>
#include <stdint.h>

/* Bytes of a 521-bit number, the first one weighing the most (SEC 1 v2.0, section 2.3.5). */
#define P521_NUMBER_BYTES 66u
#define P521_LIMB_COUNT 9u
#define P521_LIMB_BITS 58u
#define P521_LIMB_MASK ((((uint64_t)1) << P521_LIMB_BITS) - 1u)
/* The top limb of a reduced number: 521 - 8 * 58 bits. */
#define P521_TOP_LIMB (P521_LIMB_COUNT - 1u)
#define P521_TOP_LIMB_BITS 57u
#define P521_TOP_LIMB_MASK ((((uint64_t)1) << P521_TOP_LIMB_BITS) - 1u)
#define P521_BITS_PER_BYTE 8u
#define P521_BYTE_MASK 0xffu

static inline void p521_copy_words(uint64_t *destination, const uint64_t *source, size_t word_count) {
    for (size_t i = 0; i < word_count; i++) {
        destination[i] = source[i];
    }
}

static inline void p521_zero_words(uint64_t *words, size_t word_count) {
    for (size_t i = 0; i < word_count; i++) {
        words[i] = 0;
    }
}

/* Splits a big-endian number into limbs, the lowest first. Bits beyond the last limb are dropped:
 * the callers check, or know, that the number fits. */
static void p521_limbs_from_bytes(uint64_t *limbs, size_t limb_count, const unsigned char *bytes, size_t byte_count) {
    p521_zero_words(limbs, limb_count);
    for (size_t position = 0; position < byte_count; position++) {
        uint64_t byte = bytes[byte_count - 1u - position];
        size_t bit_position = P521_BITS_PER_BYTE * position;
        size_t limb_index = bit_position / P521_LIMB_BITS;
        unsigned offset_bits = (unsigned)(bit_position % P521_LIMB_BITS);
        if (limb_index < limb_count) {
            limbs[limb_index] |= (byte << offset_bits) & P521_LIMB_MASK;
        }
        int spans_next_limb = offset_bits + P521_BITS_PER_BYTE > P521_LIMB_BITS;
        if (spans_next_limb && limb_index + 1u < limb_count) {
            limbs[limb_index + 1u] |= byte >> (P521_LIMB_BITS - offset_bits);
        }
    }
}

/* Joins nine limbs, each below 2^58, into 66 bytes. */
static void p521_bytes_from_limbs(unsigned char bytes[P521_NUMBER_BYTES], const uint64_t limbs[P521_LIMB_COUNT]) {
    for (size_t position = 0; position < P521_NUMBER_BYTES; position++) {
        size_t bit_position = P521_BITS_PER_BYTE * position;
        size_t limb_index = bit_position / P521_LIMB_BITS;
        unsigned offset_bits = (unsigned)(bit_position % P521_LIMB_BITS);
        uint64_t byte_bits = limbs[limb_index] >> offset_bits;
        int spans_next_limb = offset_bits + P521_BITS_PER_BYTE > P521_LIMB_BITS;
        if (spans_next_limb && limb_index + 1u < P521_LIMB_COUNT) {
            byte_bits |= limbs[limb_index + 1u] << (P521_LIMB_BITS - offset_bits);
        }
        bytes[P521_NUMBER_BYTES - 1u - position] = (unsigned char)(byte_bits & P521_BYTE_MASK);
    }
}

#endif
