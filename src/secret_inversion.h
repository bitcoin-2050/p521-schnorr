/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The inverse of a secret element by division steps, in a time that does not depend on it: Bernstein
 * and Yang, "Fast constant-time gcd computation and modular inversion" (TCHES 2019, IACR ePrint
 * 2019/266).
 *
 * The names of the paper: f, odd at every step, is `odd`; g, which reaches zero, is `shrinking`. A step
 * takes (delta, odd, shrinking). When delta is positive and `shrinking` is odd, it becomes
 * (1 - delta, shrinking, (shrinking - odd) / 2); otherwise (1 + delta, odd, (shrinking + s0 odd) / 2),
 * s0 being the low bit of `shrinking`. Theorem 11.2 of the paper: when f^2 + 4 g^2 <= 5 * 2^(2d) and
 * d >= 46, g is zero after floor((49 d + 57) / 17) steps. Here f = p and 0 <= g < p, so d = 521 and
 * 1505 steps are enough: 25 rounds of 62 make 1550.
 *
 * A round runs its 62 steps on the low words alone, and keeps the matrix T with
 * 2^62 (odd', shrinking') = T (odd, shrinking); then applies T to the whole numbers, and to their
 * factors, which hold odd_factor x = odd and shrinking_factor x = shrinking modulo p. At the end `odd`
 * is 1 or -1, and the inverse is odd_factor or its opposite. Zero gives zero, as it does by Fermat.
 *
 * The products need signed integers of 128 bits, which GCC and Clang have: there, the right shift of a
 * negative number keeps its sign and a conversion to a signed type keeps the bits, as both compilers
 * document. Elsewhere, and with P521_SCHNORR_PORTABLE_INT128, the inverse is p521_field_invert, by
 * Fermat: the same inverse, in three times as long.
 */
#ifndef P521_SECRET_INVERSION_H
#define P521_SECRET_INVERSION_H

#include <stdint.h>

#include "constant_time.h"
#include "field.h"
#include "wipe.h"

#if defined(__SIZEOF_INT128__) && !defined(P521_SCHNORR_PORTABLE_INT128)

__extension__ typedef __int128 p521_signed_wide;

/* Steps of a round: the matrix of 62 steps has entries of at most 2^62, which fit in 64 signed bits. */
#define P521_ROUND_STEPS 62
/* Rounds: 25 * 62 = 1550 steps, at least the 1505 of the bound for d = 521. */
#define P521_INVERSION_ROUNDS 25
/* Nine limbs of 62 bits make 558: room for 521 bits, their sign, and what a sum adds. */
#define P521_SIGNED_LIMBS 9
#define P521_SIGNED_TOP_LIMB (P521_SIGNED_LIMBS - 1)
#define P521_SIGNED_LIMB_BITS 62
#define P521_SIGNED_LIMB_MASK ((((uint64_t)1) << P521_SIGNED_LIMB_BITS) - 1u)
/* p = 2^521 - 1: eight limbs of 62 ones, then 521 - 8 * 62 = 25 ones. */
#define P521_PRIME_TOP_SIGNED_LIMB ((((int64_t)1) << 25) - 1)

/* A number of limbs of 62 bits, the lowest first: the low ones from 0 to 2^62 - 1, the top one signed. */
typedef struct p521_signed_number {
    int64_t limbs[P521_SIGNED_LIMBS];
} p521_signed_number;

static const p521_signed_number P521_SIGNED_PRIME = {
    {(int64_t)P521_SIGNED_LIMB_MASK, (int64_t)P521_SIGNED_LIMB_MASK, (int64_t)P521_SIGNED_LIMB_MASK,
     (int64_t)P521_SIGNED_LIMB_MASK, (int64_t)P521_SIGNED_LIMB_MASK, (int64_t)P521_SIGNED_LIMB_MASK,
     (int64_t)P521_SIGNED_LIMB_MASK, (int64_t)P521_SIGNED_LIMB_MASK, P521_PRIME_TOP_SIGNED_LIMB}};

/* The matrix of a round: 2^62 odd' = odd_from_odd odd + odd_from_shrinking shrinking, and the same for
 * shrinking'. */
typedef struct p521_transition {
    int64_t odd_from_odd;
    int64_t odd_from_shrinking;
    int64_t shrinking_from_odd;
    int64_t shrinking_from_shrinking;
} p521_transition;

/* What the steps of a round carry from one to the next: delta, the low words, and the matrix so far. The
 * words wrap: they hold signed numbers modulo 2^64. */
typedef struct p521_step_state {
    uint64_t delta;
    uint64_t odd;
    uint64_t shrinking;
    uint64_t odd_from_odd;
    uint64_t odd_from_shrinking;
    uint64_t shrinking_from_odd;
    uint64_t shrinking_from_shrinking;
} p521_step_state;

/* Everything the inversion works on, wiped at the end: it says something of the nonce. */
typedef struct p521_inversion_work {
    p521_signed_number odd;
    p521_signed_number shrinking;
    p521_signed_number odd_factor;
    p521_signed_number shrinking_factor;
    p521_signed_number less;
    p521_signed_number opposite;
    p521_transition matrix;
    p521_step_state state;
    unsigned char bytes[P521_FIELD_BYTES];
} p521_inversion_work;

/* One step on the low words. After i steps the low 64 - i bits of both are right, and a step reads bit 0
 * only. */
static void p521_division_step(p521_step_state *state) {
    p521_mask is_odd = p521_mask_from_bit(state->shrinking & 1u);
    p521_mask is_delta_positive = p521_mask_from_bit((0u - state->delta) >> P521_WORD_TOP_BIT);
    p521_mask swaps = is_odd & is_delta_positive;
    uint64_t odd = p521_select_word(swaps, state->shrinking, state->odd);
    uint64_t shrinking = p521_select_word(swaps, 0u - state->odd, state->shrinking);
    uint64_t odd_from_odd = p521_select_word(swaps, state->shrinking_from_odd, state->odd_from_odd);
    uint64_t odd_from_shrinking = p521_select_word(swaps, state->shrinking_from_shrinking, state->odd_from_shrinking);
    uint64_t shrinking_from_odd = p521_select_word(swaps, 0u - state->odd_from_odd, state->shrinking_from_odd);
    uint64_t shrinking_from_shrinking =
        p521_select_word(swaps, 0u - state->odd_from_shrinking, state->shrinking_from_shrinking);
    state->delta = (state->delta ^ swaps) - swaps + 1u;
    state->odd = odd;
    state->shrinking = (shrinking + (odd & is_odd)) >> 1;
    state->odd_from_odd = odd_from_odd << 1;
    state->odd_from_shrinking = odd_from_shrinking << 1;
    state->shrinking_from_odd = shrinking_from_odd + (odd_from_odd & is_odd);
    state->shrinking_from_shrinking = shrinking_from_shrinking + (odd_from_shrinking & is_odd);
}

/* The 62 steps of a round on the low words of both numbers; keeps delta and the matrix. */
static void p521_run_round(p521_inversion_work *work) {
    work->state.odd = (uint64_t)work->odd.limbs[0];
    work->state.shrinking = (uint64_t)work->shrinking.limbs[0];
    work->state.odd_from_odd = 1;
    work->state.odd_from_shrinking = 0;
    work->state.shrinking_from_odd = 0;
    work->state.shrinking_from_shrinking = 1;
    for (int step = 0; step < P521_ROUND_STEPS; step++) {
        p521_division_step(&work->state);
    }
    work->matrix.odd_from_odd = (int64_t)work->state.odd_from_odd;
    work->matrix.odd_from_shrinking = (int64_t)work->state.odd_from_shrinking;
    work->matrix.shrinking_from_odd = (int64_t)work->state.shrinking_from_odd;
    work->matrix.shrinking_from_shrinking = (int64_t)work->state.shrinking_from_shrinking;
}

/* The low 62 bits of a sum, as a limb. */
static int64_t p521_low_signed_limb(p521_signed_wide sum) {
    return (int64_t)((uint64_t)sum & P521_SIGNED_LIMB_MASK);
}

/* (first, second) = T (first, second) / 2^62, exactly: the matrix makes the low 62 bits of both sums zero.
 * A product of a limb and an entry is below 2^124, and two of them with the carry stay below 2^126. */
static void p521_apply_to_pair(p521_signed_number *first, p521_signed_number *second, const p521_transition *matrix) {
    p521_signed_wide first_sum = 0;
    p521_signed_wide second_sum = 0;
    for (int i = 0; i < P521_SIGNED_LIMBS; i++) {
        p521_signed_wide first_limb = first->limbs[i];
        p521_signed_wide second_limb = second->limbs[i];
        first_sum += matrix->odd_from_odd * first_limb + matrix->odd_from_shrinking * second_limb;
        second_sum += matrix->shrinking_from_odd * first_limb + matrix->shrinking_from_shrinking * second_limb;
        if (i > 0) {
            first->limbs[i - 1] = p521_low_signed_limb(first_sum);
            second->limbs[i - 1] = p521_low_signed_limb(second_sum);
        }
        first_sum >>= P521_SIGNED_LIMB_BITS;
        second_sum >>= P521_SIGNED_LIMB_BITS;
    }
    first->limbs[P521_SIGNED_TOP_LIMB] = (int64_t)first_sum;
    second->limbs[P521_SIGNED_TOP_LIMB] = (int64_t)second_sum;
}

static p521_mask p521_signed_negative_mask(const p521_signed_number *number) {
    return p521_mask_from_bit((uint64_t)number->limbs[P521_SIGNED_TOP_LIMB] >> P521_WORD_TOP_BIT);
}

/* number + sign p under a mask of ones, number under a mask of zeros, sign being 1 or -1; the low limbs are
 * brought back to 62 bits. */
static void p521_add_prime_if(p521_signed_number *number, p521_mask mask, int64_t sign) {
    int64_t carry = 0;
    for (int i = 0; i < P521_SIGNED_LIMBS; i++) {
        int64_t masked_prime = (int64_t)((uint64_t)P521_SIGNED_PRIME.limbs[i] & mask);
        int64_t limb = number->limbs[i] + sign * masked_prime + carry;
        if (i < P521_SIGNED_TOP_LIMB) {
            number->limbs[i] = (int64_t)((uint64_t)limb & P521_SIGNED_LIMB_MASK);
            carry = limb >> P521_SIGNED_LIMB_BITS;
        } else {
            number->limbs[i] = limb;
        }
    }
}

/* `if_yes` under a mask of ones, `if_no` under a mask of zeros, without a branch. */
static void p521_select_signed(p521_signed_number *selected, p521_mask mask, const p521_signed_number *if_yes,
                               const p521_signed_number *if_no) {
    for (int i = 0; i < P521_SIGNED_LIMBS; i++) {
        selected->limbs[i] = (int64_t)p521_select_word(mask, (uint64_t)if_yes->limbs[i], (uint64_t)if_no->limbs[i]);
    }
}

/* From (-p, 2p) to [0, p). */
static void p521_bring_below_prime(p521_signed_number *number, p521_signed_number *less) {
    p521_add_prime_if(number, p521_signed_negative_mask(number), 1);
    *less = *number;
    p521_add_prime_if(less, p521_mask_from_bit(1u), -1);
    p521_select_signed(number, p521_signed_negative_mask(less), number, less);
}

/* The multiple of p that makes the low 62 bits of first_weight first + second_weight second + multiple p
 * zero: since p = -1 modulo 2^62, it is the low 62 bits of the sum without it. */
static uint64_t p521_multiple_of_prime(int64_t first_weight, uint64_t first_low, int64_t second_weight,
                                       uint64_t second_low) {
    return ((uint64_t)first_weight * first_low + (uint64_t)second_weight * second_low) & P521_SIGNED_LIMB_MASK;
}

/* (odd_factor, shrinking_factor) = T (odd_factor, shrinking_factor) / 2^62 modulo p, for factors from 0 to
 * p - 1: the multiple of p that p521_multiple_of_prime gives is added to each sum, which divides it
 * exactly. A sum of three products below 2^124 stays below 2^126. The results lie in (-p, 2p), and are
 * brought back below p. */
static void p521_apply_modulo_prime(p521_inversion_work *work) {
    const p521_transition *matrix = &work->matrix;
    uint64_t odd_low = (uint64_t)work->odd_factor.limbs[0];
    uint64_t shrinking_low = (uint64_t)work->shrinking_factor.limbs[0];
    p521_signed_wide odd_multiple =
        p521_multiple_of_prime(matrix->odd_from_odd, odd_low, matrix->odd_from_shrinking, shrinking_low);
    p521_signed_wide shrinking_multiple =
        p521_multiple_of_prime(matrix->shrinking_from_odd, odd_low, matrix->shrinking_from_shrinking, shrinking_low);
    p521_signed_wide odd_sum = 0;
    p521_signed_wide shrinking_sum = 0;
    for (int i = 0; i < P521_SIGNED_LIMBS; i++) {
        p521_signed_wide odd_limb = work->odd_factor.limbs[i];
        p521_signed_wide shrinking_limb = work->shrinking_factor.limbs[i];
        p521_signed_wide prime_limb = P521_SIGNED_PRIME.limbs[i];
        odd_sum +=
            matrix->odd_from_odd * odd_limb + matrix->odd_from_shrinking * shrinking_limb + odd_multiple * prime_limb;
        shrinking_sum += matrix->shrinking_from_odd * odd_limb + matrix->shrinking_from_shrinking * shrinking_limb +
                         shrinking_multiple * prime_limb;
        if (i > 0) {
            work->odd_factor.limbs[i - 1] = p521_low_signed_limb(odd_sum);
            work->shrinking_factor.limbs[i - 1] = p521_low_signed_limb(shrinking_sum);
        }
        odd_sum >>= P521_SIGNED_LIMB_BITS;
        shrinking_sum >>= P521_SIGNED_LIMB_BITS;
    }
    work->odd_factor.limbs[P521_SIGNED_TOP_LIMB] = (int64_t)odd_sum;
    work->shrinking_factor.limbs[P521_SIGNED_TOP_LIMB] = (int64_t)shrinking_sum;
    p521_bring_below_prime(&work->odd_factor, &work->less);
    p521_bring_below_prime(&work->shrinking_factor, &work->less);
}

/* The number of 66 big-endian bytes, in limbs of 62 bits. */
static void p521_signed_from_bytes(p521_signed_number *number, const unsigned char bytes[P521_FIELD_BYTES]) {
    for (int i = 0; i < P521_SIGNED_LIMBS; i++) {
        number->limbs[i] = 0;
    }
    for (int position = 0; position < (int)P521_FIELD_BYTES; position++) {
        uint64_t byte = bytes[P521_FIELD_BYTES - 1u - (unsigned)position];
        int bit_position = (int)P521_BITS_PER_BYTE * position;
        int limb_index = bit_position / P521_SIGNED_LIMB_BITS;
        int offset_bits = bit_position % P521_SIGNED_LIMB_BITS;
        number->limbs[limb_index] |= (int64_t)((byte << offset_bits) & P521_SIGNED_LIMB_MASK);
        int spans_next_limb = offset_bits + (int)P521_BITS_PER_BYTE > P521_SIGNED_LIMB_BITS;
        if (spans_next_limb && limb_index < P521_SIGNED_TOP_LIMB) {
            number->limbs[limb_index + 1] |= (int64_t)(byte >> (P521_SIGNED_LIMB_BITS - offset_bits));
        }
    }
}

/* The 66 big-endian bytes of a number from 0 to p - 1. */
static void p521_bytes_from_signed(unsigned char bytes[P521_FIELD_BYTES], const p521_signed_number *number) {
    for (int position = 0; position < (int)P521_FIELD_BYTES; position++) {
        int bit_position = (int)P521_BITS_PER_BYTE * position;
        int limb_index = bit_position / P521_SIGNED_LIMB_BITS;
        int offset_bits = bit_position % P521_SIGNED_LIMB_BITS;
        uint64_t byte_bits = (uint64_t)number->limbs[limb_index] >> offset_bits;
        int spans_next_limb = offset_bits + (int)P521_BITS_PER_BYTE > P521_SIGNED_LIMB_BITS;
        if (spans_next_limb && limb_index < P521_SIGNED_TOP_LIMB) {
            byte_bits |= (uint64_t)number->limbs[limb_index + 1] << (P521_SIGNED_LIMB_BITS - offset_bits);
        }
        bytes[P521_FIELD_BYTES - 1u - (unsigned)position] = (unsigned char)(byte_bits & P521_BYTE_MASK);
    }
}

/* p - number, for a number from 0 to p - 1. */
static void p521_opposite_modulo_prime(p521_signed_number *opposite, const p521_signed_number *number) {
    for (int i = 0; i < P521_SIGNED_LIMBS; i++) {
        opposite->limbs[i] = -number->limbs[i];
    }
    p521_add_prime_if(opposite, p521_mask_from_bit(1u), 1);
}

/* The inverse of a nonzero element; zero gives zero. The same instructions for every element. */
static void p521_invert_secret(p521_field_element *inverse, const p521_field_element *element) {
    /* Fermat's inversion of field.h is the one of the builds without signed 128-bit integers, and the one
     * that the proofs read; named here, a build with them does not call it unused. */
    (void)p521_field_invert;
    p521_inversion_work work;
    work.odd = P521_SIGNED_PRIME;
    p521_field_to_bytes(work.bytes, element);
    p521_signed_from_bytes(&work.shrinking, work.bytes);
    for (int i = 0; i < P521_SIGNED_LIMBS; i++) {
        work.odd_factor.limbs[i] = 0;
        work.shrinking_factor.limbs[i] = 0;
    }
    work.shrinking_factor.limbs[0] = 1;
    work.state.delta = 1;
    for (int round = 0; round < P521_INVERSION_ROUNDS; round++) {
        p521_run_round(&work);
        p521_apply_to_pair(&work.odd, &work.shrinking, &work.matrix);
        p521_apply_modulo_prime(&work);
    }
    /* `odd` is 1 or -1 now, or p for zero, whose factor is zero. */
    p521_opposite_modulo_prime(&work.opposite, &work.odd_factor);
    p521_select_signed(&work.odd_factor, p521_signed_negative_mask(&work.odd), &work.opposite, &work.odd_factor);
    p521_bytes_from_signed(work.bytes, &work.odd_factor);
    p521_limbs_from_bytes(inverse->limbs, P521_LIMB_COUNT, work.bytes, P521_FIELD_BYTES);
    p521_wipe(&work, sizeof(work));
}

#else

/* Without signed integers of 128 bits: the same inverse, by Fermat. */
static void p521_invert_secret(p521_field_element *inverse, const p521_field_element *element) {
    p521_field_invert(inverse, element);
}

#endif

#endif
