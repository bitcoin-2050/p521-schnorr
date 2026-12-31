/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Public numbers as bits, and their signed digits ("width-w non-adjacent form").
 *
 * Source: Hankerson, Menezes and Vanstone, Guide to Elliptic Curve Cryptography (Springer, 2004),
 * Algorithm 3.35. A digit is zero, or odd and below 2^(w-1) in absolute value, and w digits in a
 * row hold at most one that is not zero. The algorithm walks the bits with a carry: what is left
 * at place `bit` is (number >> bit) + carry.
 *
 * The time of these functions depends on the number: public values only.
 */
#ifndef P521_WNAF_H
#define P521_WNAF_H

#include <stddef.h>
#include <stdint.h>

/* 64-bit words for the 528 bits of 66 bytes. */
#define P521_PUBLIC_NUMBER_WORDS 9u
#define P521_PUBLIC_NUMBER_WORD_BITS 64u
#define P521_PUBLIC_NUMBER_WORD_BYTES 8u
/* The windows that digits of 16 bits allow. */
#define P521_SMALLEST_WINDOW 2u
#define P521_LARGEST_WINDOW 15u

/* A public number, the lowest word first. */
typedef struct p521_public_number {
    uint64_t words[P521_PUBLIC_NUMBER_WORDS];
} p521_public_number;

/* Reads a big-endian number of at most 72 bytes. */
static void p521_public_number_from_bytes(p521_public_number *number, const unsigned char *bytes, size_t byte_count) {
    for (size_t i = 0; i < P521_PUBLIC_NUMBER_WORDS; i++) {
        number->words[i] = 0;
    }
    for (size_t position = 0; position < byte_count; position++) {
        size_t word_index = position / P521_PUBLIC_NUMBER_WORD_BYTES;
        if (word_index >= P521_PUBLIC_NUMBER_WORDS) {
            return;
        }
        unsigned shift_bits = (unsigned)(8u * (position % P521_PUBLIC_NUMBER_WORD_BYTES));
        number->words[word_index] |= (uint64_t)bytes[byte_count - 1u - position] << shift_bits;
    }
}

/* The word at a place, zero past the end. */
static uint64_t p521_public_number_word(const p521_public_number *number, size_t word_index) {
    return word_index < P521_PUBLIC_NUMBER_WORDS ? number->words[word_index] : 0u;
}

/* `count` bits, 1 to 32, from bit `start` up; the bits past the end are zero. */
static uint32_t p521_public_number_bits(const p521_public_number *number, size_t start, unsigned count) {
    size_t word_index = start / P521_PUBLIC_NUMBER_WORD_BITS;
    unsigned shift_bits = (unsigned)(start % P521_PUBLIC_NUMBER_WORD_BITS);
    uint64_t bits = p521_public_number_word(number, word_index) >> shift_bits;
    if (shift_bits != 0) {
        bits |= p521_public_number_word(number, word_index + 1u) << (P521_PUBLIC_NUMBER_WORD_BITS - shift_bits);
    }
    uint64_t kept_bits = (((uint64_t)1) << count) - 1u;
    return (uint32_t)(bits & kept_bits);
}

/* The part of a number made of `word_count` words from `first_word` up. */
static void p521_public_number_slice(p521_public_number *slice, const p521_public_number *number, size_t first_word,
                                     size_t word_count) {
    for (size_t i = 0; i < P521_PUBLIC_NUMBER_WORDS; i++) {
        slice->words[i] = i < word_count ? p521_public_number_word(number, first_word + i) : 0u;
    }
}

/*
 * Writes the digits of a number below 2^bit_length, the lowest first, and returns the place after
 * the highest one that is not zero: at most bit_length + 1, the entries `digits` must have.
 */
static size_t p521_wnaf_digits(int16_t *digits, const p521_public_number *number, size_t bit_length, unsigned window) {
    for (size_t i = 0; i <= bit_length; i++) {
        digits[i] = 0;
    }
    const int32_t half_range = (int32_t)1 << (window - 1u);
    const int32_t full_range = (int32_t)1 << window;
    int32_t carry = 0;
    size_t digit_count = 0;
    size_t bit = 0;
    while (bit <= bit_length) {
        int32_t lowest_bit = (int32_t)p521_public_number_bits(number, bit, 1u);
        if (lowest_bit == carry) {
            bit++;
            continue;
        }
        int32_t digit = (int32_t)p521_public_number_bits(number, bit, window) + carry;
        carry = 0;
        if (digit >= half_range) {
            digit -= full_range;
            carry = 1;
        }
        digits[bit] = (int16_t)digit;
        digit_count = bit + 1u;
        bit += window;
    }
    return digit_count;
}

#endif
