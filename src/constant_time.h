/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Choosing between two values without a branch, for the code that handles secrets.
 *
 * A mask is a 64-bit word: all ones for "yes", all zeroes for "no". Selecting with it is an AND
 * and two XORs on every word: the same instructions and the same memory accesses whatever the
 * secret is. A mask is always built by arithmetic (a negation, a shift of a carry), never by a
 * comparison, and it is hidden from the optimiser, which could otherwise see that it takes only
 * two values and put a branch back.
 */
#ifndef P521_CONSTANT_TIME_H
#define P521_CONSTANT_TIME_H

#include <stddef.h>
#include <stdint.h>

/* UINT64_MAX for yes, 0 for no. */
typedef uint64_t p521_mask;

/* The position of the highest bit of a word. */
#define P521_WORD_TOP_BIT 63u

/* Returns `value`, about which the compiler can no longer assume anything. */
static inline uint64_t p521_hide_from_optimiser(uint64_t value) {
#if defined(__GNUC__) || defined(__clang__)
    __asm__("" : "+r"(value));
    return value;
#else
    volatile uint64_t hidden_value = value;
    return hidden_value;
#endif
}

/* The mask of a bit that is 0 or 1. */
static inline p521_mask p521_mask_from_bit(uint64_t bit) {
    return (uint64_t)0 - p521_hide_from_optimiser(bit);
}

/* "Yes" when `value` is zero: the top bit of (value | -value) is set exactly when it is not. */
static inline p521_mask p521_mask_if_zero(uint64_t value) {
    uint64_t is_nonzero = (value | ((uint64_t)0 - value)) >> P521_WORD_TOP_BIT;
    return p521_mask_from_bit(is_nonzero ^ 1u);
}

/* Reveals a mask: only for public values, or for the outcome of a secret computation that the
 * caller is meant to know. */
static inline int p521_mask_is_yes(p521_mask mask) {
    return mask != 0;
}

/* `if_yes` when the mask is yes, `if_no` otherwise. */
static inline uint64_t p521_select_word(p521_mask mask, uint64_t if_yes, uint64_t if_no) {
    return if_no ^ (mask & (if_yes ^ if_no));
}

/* The same choice on `word_count` words. `selected` may be `if_yes` or `if_no`. */
static inline void p521_select_words(uint64_t *selected, p521_mask mask, const uint64_t *if_yes, const uint64_t *if_no,
                                     size_t word_count) {
    for (size_t i = 0; i < word_count; i++) {
        selected[i] = p521_select_word(mask, if_yes[i], if_no[i]);
    }
}

#endif
