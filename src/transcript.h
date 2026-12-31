/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The hash of the scheme: SHAKE256 of a list of byte strings, each one preceded by its length.
 *
 *   D(L, tag, x1, ..., xN) = SHAKE256(F(profile) || F("SHAKE256") || F(tag) || U64(L) ||
 *                                     F(x1) || ... || F(xN), L bytes)
 *   F(x) = U64(length of x) || x,   U64 = 8 bytes, the first one weighing the most
 *
 * Source: libp521, docs/wiki/specs/packed.md, "Domain separation", and docs/wiki/specs/expansion.md.
 * The profile and the tags are in draft.h.
 */
#ifndef P521_TRANSCRIPT_H
#define P521_TRANSCRIPT_H

#include <stddef.h>
#include <stdint.h>

#include "bytes.h"
#include "draft.h"
#include "keccak.h"

#define P521_LENGTH_PREFIX_BYTES 8u

/* Absorbs U64(value). */
static void p521_absorb_length(p521_shake256 *sponge, uint64_t value) {
    unsigned char prefix[P521_LENGTH_PREFIX_BYTES];
    for (unsigned i = 0; i < P521_LENGTH_PREFIX_BYTES; i++) {
        unsigned shift_bits = 8u * (P521_LENGTH_PREFIX_BYTES - 1u - i);
        prefix[i] = (unsigned char)((value >> shift_bits) & 0xffu);
    }
    p521_shake256_absorb(sponge, prefix, P521_LENGTH_PREFIX_BYTES);
}

/* Absorbs F(field). */
static void p521_absorb_field(p521_shake256 *sponge, const p521_byte_span *field) {
    p521_absorb_length(sponge, (uint64_t)field->length_bytes);
    p521_shake256_absorb(sponge, field->bytes, field->length_bytes);
}

/* Absorbs everything that comes before the inputs. */
static void p521_start_hash(p521_shake256 *sponge, const p521_byte_span *profile, const p521_byte_span *tag,
                            size_t output_length_bytes) {
    p521_shake256_init(sponge);
    p521_absorb_field(sponge, profile);
    p521_absorb_field(sponge, &P521_HASH_ID);
    p521_absorb_field(sponge, tag);
    p521_absorb_length(sponge, (uint64_t)output_length_bytes);
}

/* D(output_length_bytes, tag, inputs) under a given profile. */
static void p521_hash_fields_of_profile(const p521_byte_span *profile, const p521_byte_span *tag,
                                        const p521_byte_span *inputs, size_t input_count, unsigned char *output,
                                        size_t output_length_bytes) {
    p521_shake256 sponge;
    p521_start_hash(&sponge, profile, tag, output_length_bytes);
    for (size_t i = 0; i < input_count; i++) {
        p521_absorb_field(&sponge, &inputs[i]);
    }
    p521_shake256_squeeze(&sponge, output, output_length_bytes);
}

/* The same under the profile of the draft. */
static void p521_hash_fields(const p521_byte_span *tag, const p521_byte_span *inputs, size_t input_count,
                             unsigned char *output, size_t output_length_bytes) {
    p521_hash_fields_of_profile(&P521_PROFILE_ID, tag, inputs, input_count, output, output_length_bytes);
}

#endif
