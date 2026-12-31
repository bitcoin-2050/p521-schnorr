/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Key derivation: a whole tree of keys from one seed, as BIP 32 does for secp256k1.
 *
 * A module of p521_schnorr.h, off by default: compile with P521_SCHNORR_MODULE_DERIVATION. What the main
 * header says of every function holds here too.
 *
 * The format is draft 6 of libp521, docs/wiki/specs/hd.md, the 146 bytes of an extended key included:
 * these are "provisional" in the draft, and can change with it.
 *
 * An extended key is a key and a chain code of 64 bytes. An index from 0 to 2^31 - 1 is normal: the
 * public child can be computed from the public parent. From 2^31 on it is hardened: only the secret
 * parent gives the child.
 *
 * WHOEVER HAS AN EXTENDED PUBLIC KEY AND THE SECRET KEY OF ONE OF ITS NORMAL CHILDREN COMPUTES THE SECRET
 * KEY OF THE PARENT, and then every other child. Give an extended public key only to those who may see all
 * its addresses, never give the secret key of a normal child, and harden the levels between.
 */
#ifndef BITCOIN2050_P521_SCHNORR_DERIVATION_H
#define BITCOIN2050_P521_SCHNORR_DERIVATION_H

#include "p521_schnorr.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The seed of a tree: random bytes, from 32 to 64. */
#define P521_SCHNORR_SEED_MIN_BYTES 32
#define P521_SCHNORR_SEED_MAX_BYTES 64
#define P521_SCHNORR_CHAIN_CODE_BYTES 64
#define P521_SCHNORR_FINGERPRINT_BYTES 4
/* An extended key, secret or public, once written. */
#define P521_SCHNORR_EXTENDED_KEY_BYTES 146
#define P521_SCHNORR_KEY_IDENTIFIER_BYTES 32
/* The first hardened index. */
#define P521_SCHNORR_HARDENED UINT32_C(0x80000000)

/* Where a key is in its tree. The fields are internal and may change. */
typedef struct p521_schnorr_tree_place {
    unsigned char internal_chain_code[P521_SCHNORR_CHAIN_CODE_BYTES];
    unsigned char internal_parent_fingerprint[P521_SCHNORR_FINGERPRINT_BYTES];
    uint32_t internal_child_index;
    uint32_t internal_depth;
} p521_schnorr_tree_place;

/* Clear it with p521_schnorr_extended_secret_key_clear when you no longer need it. The place is kept twice: with a bit
 * lost in one of them, the key is refused, and makes no child of another tree. */
typedef struct p521_schnorr_extended_secret_key {
    p521_schnorr_secret_key internal_secret_key;
    p521_schnorr_tree_place internal_place;
    p521_schnorr_tree_place internal_place_again;
} p521_schnorr_extended_secret_key;

typedef struct p521_schnorr_extended_public_key {
    p521_schnorr_public_key internal_public_key;
    p521_schnorr_tree_place internal_place;
    p521_schnorr_tree_place internal_place_again;
} p521_schnorr_extended_public_key;

/* The root of the tree of a seed. */
p521_schnorr_status p521_schnorr_extended_secret_key_from_seed(p521_schnorr_extended_secret_key *root,
                                                               const unsigned char *seed, size_t seed_length_bytes,
                                                               p521_schnorr_error_detail *detail);

/*
 * The descendant at the end of a path of indexes, from the first to the last. A path of no index gives the
 * key itself, and the result may be the same object as the start. A refusal gives in `index` the place in
 * the path that was refused: no index is ever skipped.
 *
 * The start is checked first, whole: its public key is computed again from its secret. If the memory lost a bit of
 * it, the child would be a good key that the seed never gives again: the answer is P521_SCHNORR_COMPUTATION_FAULT.
 */
p521_schnorr_status p521_schnorr_extended_secret_key_derive(p521_schnorr_extended_secret_key *descendant,
                                                            const p521_schnorr_extended_secret_key *start,
                                                            const uint32_t *path, size_t path_length,
                                                            p521_schnorr_error_detail *detail);

/* The same for a public key: normal indexes only. */
p521_schnorr_status p521_schnorr_extended_public_key_derive(p521_schnorr_extended_public_key *descendant,
                                                            const p521_schnorr_extended_public_key *start,
                                                            const uint32_t *path, size_t path_length,
                                                            p521_schnorr_error_detail *detail);

/* The public side of an extended secret key. */
p521_schnorr_status p521_schnorr_extended_public_key_of(p521_schnorr_extended_public_key *extended_public_key,
                                                        const p521_schnorr_extended_secret_key *extended_secret_key,
                                                        p521_schnorr_error_detail *detail);

/* The key inside, to sign or to verify. The pointer is good as long as the extended key is. */
const p521_schnorr_secret_key *
p521_schnorr_extended_secret_key_secret_key(const p521_schnorr_extended_secret_key *extended_secret_key);
const p521_schnorr_public_key *
p521_schnorr_extended_public_key_public_key(const p521_schnorr_extended_public_key *extended_public_key);

/* Overwrites an extended secret key with zeroes, in a way the compiler keeps. */
void p521_schnorr_extended_secret_key_clear(p521_schnorr_extended_secret_key *extended_secret_key);

/* Writes the 146 bytes of an extended key. Those of a secret one are a secret. The key is checked first, as before a
 * derivation. On a refusal, `bytes` is zeroed. */
p521_schnorr_status
p521_schnorr_extended_secret_key_serialize(const p521_schnorr_extended_secret_key *extended_secret_key,
                                           unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES],
                                           p521_schnorr_error_detail *detail);
p521_schnorr_status
p521_schnorr_extended_public_key_serialize(const p521_schnorr_extended_public_key *extended_public_key,
                                           unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES],
                                           p521_schnorr_error_detail *detail);

/* Reads them. Nothing in them says that the parent is the one it claims: a fingerprint is only a hint. */
p521_schnorr_status p521_schnorr_extended_secret_key_parse(p521_schnorr_extended_secret_key *extended_secret_key,
                                                           const unsigned char *bytes, size_t length_bytes,
                                                           p521_schnorr_error_detail *detail);
p521_schnorr_status p521_schnorr_extended_public_key_parse(p521_schnorr_extended_public_key *extended_public_key,
                                                           const unsigned char *bytes, size_t length_bytes,
                                                           p521_schnorr_error_detail *detail);

/* The identifier of a key, a hash of it. Its first four bytes are the fingerprint its children carry. */
void p521_schnorr_public_key_identifier(const p521_schnorr_public_key *public_key,
                                        unsigned char identifier[P521_SCHNORR_KEY_IDENTIFIER_BYTES]);

#ifdef __cplusplus
}
#endif

#endif
