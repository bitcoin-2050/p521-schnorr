/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * SHAKE256, from NIST FIPS 202 (August 2015): section 3 (Keccak-f[1600] and its five steps),
 * section 4 (the sponge), section 6.2 (SHAKE256) and appendix B.2 (the padding in bytes).
 *
 * The state is 25 lanes of 64 bits, lane (x, y) at place x + 5y, each lane read little-endian.
 * The permutation is the same sequence of operations for every state. A test computes the two
 * tables of constants again with the algorithms of FIPS 202.
 */
#ifndef P521_KECCAK_H
#define P521_KECCAK_H

#include <stddef.h>
#include <stdint.h>

#include "wipe.h"

#define P521_KECCAK_LANE_COUNT 25u
/* The lanes form a square of 5 by 5. */
#define P521_KECCAK_SIDE 5u
/* 12 + 2 * log2(64) (FIPS 202, section 3.4). */
#define P521_KECCAK_ROUND_COUNT 24u
#define P521_KECCAK_LANE_BITS 64u
#define P521_KECCAK_LANE_BYTES 8u
/* The bytes absorbed or given between two permutations: (1600 - 2 * 256) / 8. */
#define P521_SHAKE256_RATE_BYTES 136u
/* The suffix 1111 of SHAKE and the first 1 of the padding. */
#define P521_SHAKE_PADDING_FIRST_BYTE 0x1fu
/* The last 1 of the padding, in the last byte of the block. */
#define P521_SHAKE_PADDING_LAST_BYTE 0x80u

/* The round constants of the step iota (FIPS 202, Algorithm 6). */
static const uint64_t P521_KECCAK_ROUND_CONSTANTS[P521_KECCAK_ROUND_COUNT] = {
    UINT64_C(0x0000000000000001), UINT64_C(0x0000000000008082), UINT64_C(0x800000000000808a),
    UINT64_C(0x8000000080008000), UINT64_C(0x000000000000808b), UINT64_C(0x0000000080000001),
    UINT64_C(0x8000000080008081), UINT64_C(0x8000000000008009), UINT64_C(0x000000000000008a),
    UINT64_C(0x0000000000000088), UINT64_C(0x0000000080008009), UINT64_C(0x000000008000000a),
    UINT64_C(0x000000008000808b), UINT64_C(0x800000000000008b), UINT64_C(0x8000000000008089),
    UINT64_C(0x8000000000008003), UINT64_C(0x8000000000008002), UINT64_C(0x8000000000000080),
    UINT64_C(0x000000000000800a), UINT64_C(0x800000008000000a), UINT64_C(0x8000000080008081),
    UINT64_C(0x8000000000008080), UINT64_C(0x0000000080000001), UINT64_C(0x8000000080008008)};

/* The rotation of each lane in the step rho (FIPS 202, Algorithm 2). */
static const unsigned P521_KECCAK_RHO_OFFSETS[P521_KECCAK_LANE_COUNT] = {
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14};

/* What a permutation works on besides the state. The last round says a good part of the final
 * state, so it is wiped with the secrets. */
typedef struct p521_keccak_workspace {
    uint64_t column_parities[P521_KECCAK_SIDE];
    uint64_t moved_lanes[P521_KECCAK_LANE_COUNT];
} p521_keccak_workspace;

/* A left rotation by 0 to 63 bits, without the shift by 64 that C leaves undefined. */
static inline uint64_t p521_rotate_left(uint64_t lane, unsigned rotation_bits) {
    unsigned complement_bits = (P521_KECCAK_LANE_BITS - rotation_bits) % P521_KECCAK_LANE_BITS;
    return (lane << rotation_bits) | (lane >> complement_bits);
}

/* Theta: each lane takes the parities of the two columns beside its own. */
static inline void p521_keccak_theta(uint64_t state[P521_KECCAK_LANE_COUNT],
                                     uint64_t column_parities[P521_KECCAK_SIDE]) {
    for (unsigned column = 0; column < P521_KECCAK_SIDE; column++) {
        column_parities[column] = state[column] ^ state[column + P521_KECCAK_SIDE] ^
                                  state[column + 2u * P521_KECCAK_SIDE] ^ state[column + 3u * P521_KECCAK_SIDE] ^
                                  state[column + 4u * P521_KECCAK_SIDE];
    }
    for (unsigned column = 0; column < P521_KECCAK_SIDE; column++) {
        uint64_t left = column_parities[(column + P521_KECCAK_SIDE - 1u) % P521_KECCAK_SIDE];
        uint64_t right = column_parities[(column + 1u) % P521_KECCAK_SIDE];
        uint64_t correction = left ^ p521_rotate_left(right, 1u);
        for (unsigned row = 0; row < P521_KECCAK_SIDE; row++) {
            state[column + P521_KECCAK_SIDE * row] ^= correction;
        }
    }
}

/* Rho and pi: each lane is rotated, then lane (x, y) moves to (y, 2x + 3y). */
static inline void p521_keccak_rho_pi(uint64_t moved_lanes[P521_KECCAK_LANE_COUNT],
                                      const uint64_t state[P521_KECCAK_LANE_COUNT]) {
    for (unsigned column = 0; column < P521_KECCAK_SIDE; column++) {
        for (unsigned row = 0; row < P521_KECCAK_SIDE; row++) {
            unsigned lane_index = column + P521_KECCAK_SIDE * row;
            unsigned destination = row + P521_KECCAK_SIDE * ((2u * column + 3u * row) % P521_KECCAK_SIDE);
            moved_lanes[destination] = p521_rotate_left(state[lane_index], P521_KECCAK_RHO_OFFSETS[lane_index]);
        }
    }
}

/* Chi: each lane is mixed with the next two of its row. */
static inline void p521_keccak_chi(uint64_t state[P521_KECCAK_LANE_COUNT],
                                   const uint64_t moved_lanes[P521_KECCAK_LANE_COUNT]) {
    for (unsigned row = 0; row < P521_KECCAK_SIDE; row++) {
        const uint64_t *row_lanes = &moved_lanes[P521_KECCAK_SIDE * row];
        for (unsigned column = 0; column < P521_KECCAK_SIDE; column++) {
            uint64_t next = row_lanes[(column + 1u) % P521_KECCAK_SIDE];
            uint64_t after_next = row_lanes[(column + 2u) % P521_KECCAK_SIDE];
            state[column + P521_KECCAK_SIDE * row] = row_lanes[column] ^ (~next & after_next);
        }
    }
}

/* Keccak-f[1600]: 24 rounds of the five steps (FIPS 202, Algorithm 7). */
static void p521_keccak_permute(uint64_t state[P521_KECCAK_LANE_COUNT]) {
    p521_keccak_workspace workspace;
    for (unsigned round = 0; round < P521_KECCAK_ROUND_COUNT; round++) {
        p521_keccak_theta(state, workspace.column_parities);
        p521_keccak_rho_pi(workspace.moved_lanes, state);
        p521_keccak_chi(state, workspace.moved_lanes);
        state[0] ^= P521_KECCAK_ROUND_CONSTANTS[round];
    }
    p521_wipe(&workspace, sizeof(workspace));
}

/* SHAKE256: absorb any number of byte strings, then squeeze once. */
typedef struct p521_shake256 {
    uint64_t state[P521_KECCAK_LANE_COUNT];
    /* The bytes absorbed into the current block. */
    size_t block_position;
} p521_shake256;

/* XORs a byte into the state. */
static inline void p521_keccak_xor_byte(uint64_t state[P521_KECCAK_LANE_COUNT], size_t position, unsigned char byte) {
    unsigned shift_bits = (unsigned)(8u * (position % P521_KECCAK_LANE_BYTES));
    state[position / P521_KECCAK_LANE_BYTES] ^= (uint64_t)byte << shift_bits;
}

/* The byte of the state at a place. */
static inline unsigned char p521_keccak_byte(const uint64_t state[P521_KECCAK_LANE_COUNT], size_t position) {
    unsigned shift_bits = (unsigned)(8u * (position % P521_KECCAK_LANE_BYTES));
    return (unsigned char)((state[position / P521_KECCAK_LANE_BYTES] >> shift_bits) & 0xffu);
}

static void p521_shake256_init(p521_shake256 *sponge) {
    for (size_t i = 0; i < P521_KECCAK_LANE_COUNT; i++) {
        sponge->state[i] = 0;
    }
    sponge->block_position = 0;
}

static void p521_shake256_absorb(p521_shake256 *sponge, const unsigned char *bytes, size_t length_bytes) {
    for (size_t i = 0; i < length_bytes; i++) {
        p521_keccak_xor_byte(sponge->state, sponge->block_position, bytes[i]);
        sponge->block_position++;
        if (sponge->block_position == P521_SHAKE256_RATE_BYTES) {
            p521_keccak_permute(sponge->state);
            sponge->block_position = 0;
        }
    }
}

/* Pads the message, writes the first bytes of the output, and wipes the sponge: it is spent. */
static void p521_shake256_squeeze(p521_shake256 *sponge, unsigned char *output, size_t output_length_bytes) {
    p521_keccak_xor_byte(sponge->state, sponge->block_position, P521_SHAKE_PADDING_FIRST_BYTE);
    p521_keccak_xor_byte(sponge->state, P521_SHAKE256_RATE_BYTES - 1u, P521_SHAKE_PADDING_LAST_BYTE);
    p521_keccak_permute(sponge->state);
    size_t position = 0;
    for (size_t i = 0; i < output_length_bytes; i++) {
        if (position == P521_SHAKE256_RATE_BYTES) {
            p521_keccak_permute(sponge->state);
            position = 0;
        }
        output[i] = p521_keccak_byte(sponge->state, position);
        position++;
    }
    p521_wipe(sponge, sizeof(*sponge));
}

#endif
