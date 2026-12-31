/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The sizes of the precomputed multiples of G (precomputed_tables.h).
 *
 * Verification: the response s, of 521 bits, is cut into chunks of 256, 256 and 9 bits, and the
 * table of each chunk holds the odd multiples (2i + 1) B of its base: G, 2^256 G and 2^512 G.
 * Signing: for each window i of 4 bits, the odd multiples j * 16^i * G, j = 1, 3, ..., 15.
 */
#ifndef P521_TABLE_LAYOUT_H
#define P521_TABLE_LAYOUT_H

/* The chunks of s. */
#define P521_CHUNK_COUNT 3u
#define P521_CHUNK_BITS 256u
/* The window of the digits of a chunk; its table has 2^(window - 2) points. The width 10 was the
 * best measured for its size: 74 KB for all three tables. */
#define P521_FULL_CHUNK_WINDOW 10u
#define P521_TOP_CHUNK_WINDOW 5u
#define P521_FULL_CHUNK_ENTRIES (1u << (P521_FULL_CHUNK_WINDOW - 2u))
#define P521_TOP_CHUNK_ENTRIES (1u << (P521_TOP_CHUNK_WINDOW - 2u))

/* The signer: 130 windows of 4 bits, then a last digit. */
#define P521_SIGNING_WINDOW_BITS 4u
#define P521_SIGNING_WINDOW_COUNT 131u
#define P521_SIGNING_ENTRIES (1u << (P521_SIGNING_WINDOW_BITS - 1u))

#endif
