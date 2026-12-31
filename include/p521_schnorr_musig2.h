/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * MuSig2: several keys make one signature together, in two rounds. It is an ordinary signature of 131
 * bytes under one joint key, and p521_schnorr_verify checks it: nobody can tell how many signed. All the
 * members must sign.
 *
 * This is a module: these functions exist when the library is compiled with
 * P521_SCHNORR_MODULE_MUSIG2. The format is draft 6 of libp521 (docs/wiki/specs/musig2.md), which follows
 * BIP 327. docs/musig2.md shows a whole session.
 *
 *   1. everybody joins the same keys in the same order:         p521_schnorr_musig_group_from_keys
 *   2. everybody draws a nonce and sends its public part:       p521_schnorr_musig_nonce_generate
 *   3. with all the public nonces, everybody starts a session:  p521_schnorr_musig_session_start
 *   4. everybody signs a share and sends it:                    p521_schnorr_musig_sign_share
 *   5. anyone joins the shares into the signature:              p521_schnorr_musig_combine
 *
 * A nonce signs once. Two shares made with one nonce give the secret key away, so p521_schnorr_musig_sign_share
 * wipes the nonce whatever it answers, and no function writes a secret nonce as bytes. Never copy one, and
 * never restore one with the snapshot of a machine.
 */
#ifndef BITCOIN2050_P521_SCHNORR_MUSIG2_H
#define BITCOIN2050_P521_SCHNORR_MUSIG2_H

#include "p521_schnorr.h"

#ifdef __cplusplus
extern "C" {
#endif

/* A number added to the joint key. */
#define P521_SCHNORR_MUSIG_TWEAK_BYTES 66
/* The random bytes of a nonce. */
#define P521_SCHNORR_MUSIG_FRESH_BYTES 32
/* The public part of a nonce: two points. */
#define P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES 132
#define P521_SCHNORR_MUSIG_SHARE_BYTES 66
/* The hash of the list of the keys. */
#define P521_SCHNORR_MUSIG_LIST_HASH_BYTES 64
/* The hash of a message, inside a secret nonce. */
#define P521_SCHNORR_MUSIG_MESSAGE_HASH_BYTES 64

/* A group and its joint key. The fields are internal. It points to the keys you gave: leave them where they
 * are, unchanged, as long as the group is in use. */
typedef struct p521_schnorr_musig_group {
    const p521_schnorr_public_key *internal_members;
    size_t internal_member_count;
    unsigned char internal_list_hash[P521_SCHNORR_MUSIG_LIST_HASH_BYTES];
    uint64_t internal_tweak_words[P521_SCHNORR_INTERNAL_WORDS];
    p521_schnorr_public_key internal_public_key;
} p521_schnorr_musig_group;

/* A nonce, both parts, and what it was made for. The fields are internal. It is a secret as the key is. */
typedef struct p521_schnorr_musig_secret_nonce {
    uint64_t internal_first_words[P521_SCHNORR_INTERNAL_WORDS];
    uint64_t internal_second_words[P521_SCHNORR_INTERNAL_WORDS];
    unsigned char internal_public_nonce[P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
    unsigned char internal_signer_key[P521_SCHNORR_PUBLIC_KEY_BYTES];
    unsigned char internal_is_for_a_group;
    unsigned char internal_list_hash[P521_SCHNORR_MUSIG_LIST_HASH_BYTES];
    unsigned char internal_group_key[P521_SCHNORR_PUBLIC_KEY_BYTES];
    unsigned char internal_is_for_a_message;
    unsigned char internal_message_hash[P521_SCHNORR_MUSIG_MESSAGE_HASH_BYTES];
} p521_schnorr_musig_secret_nonce;

/* A signature in progress. The fields are internal. It points to the group, to the public nonces and to the
 * message you gave: leave them where they are, unchanged, as long as the session is in use. */
typedef struct p521_schnorr_musig_session {
    const p521_schnorr_musig_group *internal_group;
    const unsigned char *internal_public_nonces;
    const unsigned char *internal_message;
    size_t internal_message_length_bytes;
    unsigned char internal_nonce_sums[P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
    uint64_t internal_binding_words[P521_SCHNORR_INTERNAL_WORDS];
    uint64_t internal_challenge_words[P521_SCHNORR_INTERNAL_WORDS];
    unsigned char internal_nonce_point[P521_SCHNORR_PUBLIC_KEY_BYTES];
} p521_schnorr_musig_session;

/* ---- The group. */

/* Sorts keys by their 66 bytes, in place. The order of the keys changes the joint key: agree on one, or have
 * everybody sort. */
void p521_schnorr_musig_sort_keys(p521_schnorr_public_key *keys, size_t key_count);

/* Joins at least two keys, all different. On a refusal, `group` is zeroed. A signature needs every member:
 * this is not a threshold. */
p521_schnorr_status p521_schnorr_musig_group_from_keys(p521_schnorr_musig_group *group,
                                                       const p521_schnorr_public_key *members, size_t member_count,
                                                       p521_schnorr_error_detail *detail);

/* Adds a number to the joint key, as p521_schnorr_public_key_add_raw_tweak does to a key; zero changes nothing.
 * All the members must add the same numbers in the same order, before they draw a nonce for this group. On a
 * refusal, `group` is zeroed. */
p521_schnorr_status p521_schnorr_musig_group_add_raw_tweak(p521_schnorr_musig_group *group,
                                                           const unsigned char tweak[P521_SCHNORR_MUSIG_TWEAK_BYTES],
                                                           p521_schnorr_error_detail *detail);

/* The joint key, with the numbers added to it. The pointer is good as long as the group is. */
const p521_schnorr_public_key *p521_schnorr_musig_group_public_key(const p521_schnorr_musig_group *group);

/* ---- The nonces. `fresh` is 32 new random bytes of your system, for this nonce only. It is wiped, and 32 zero
 * bytes are refused: the same bytes cannot make two nonces by mistake. On a refusal, `secret_nonce` is zeroed. */

/* A nonce for one message of one group: the best choice when both are known. */
p521_schnorr_status p521_schnorr_musig_nonce_generate(p521_schnorr_musig_secret_nonce *secret_nonce,
                                                      const p521_schnorr_secret_key *secret_key,
                                                      const p521_schnorr_musig_group *group,
                                                      const unsigned char *message, size_t message_length_bytes,
                                                      unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES],
                                                      p521_schnorr_error_detail *detail);

/* A nonce for one group, before its message is known. */
p521_schnorr_status p521_schnorr_musig_nonce_generate_before_message(
    p521_schnorr_musig_secret_nonce *secret_nonce, const p521_schnorr_secret_key *secret_key,
    const p521_schnorr_musig_group *group, unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES],
    p521_schnorr_error_detail *detail);

/* A nonce for one key, before its group is known. */
p521_schnorr_status p521_schnorr_musig_nonce_generate_before_group(p521_schnorr_musig_secret_nonce *secret_nonce,
                                                                   const p521_schnorr_secret_key *secret_key,
                                                                   unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES],
                                                                   p521_schnorr_error_detail *detail);

/* Writes the public part of a nonce, for the other members. */
void p521_schnorr_musig_public_nonce(const p521_schnorr_musig_secret_nonce *secret_nonce,
                                     unsigned char public_nonce[P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES]);

/* Overwrites a nonce that will not be used, in a way the compiler keeps. */
void p521_schnorr_musig_secret_nonce_clear(p521_schnorr_musig_secret_nonce *secret_nonce);

/* ---- The signature. */

/* Starts the signature of a message. `public_nonces` holds one public nonce of 132 bytes for each member, one
 * after the other, in the order of the keys. A refusal names the member whose nonce is bad, and `session` is
 * zeroed. */
p521_schnorr_status p521_schnorr_musig_session_start(p521_schnorr_musig_session *session,
                                                     const p521_schnorr_musig_group *group,
                                                     const unsigned char *public_nonces, size_t public_nonce_count,
                                                     const unsigned char *message, size_t message_length_bytes,
                                                     p521_schnorr_error_detail *detail);

/* Signs a share with a secret key and its nonce. The share is verified before it is given out. The nonce is
 * wiped whatever the answer: after a refusal, start again with a new one. On a refusal, `share` is zeroed. */
p521_schnorr_status p521_schnorr_musig_sign_share(const p521_schnorr_musig_session *session,
                                                  p521_schnorr_musig_secret_nonce *secret_nonce,
                                                  const p521_schnorr_secret_key *secret_key,
                                                  unsigned char share[P521_SCHNORR_MUSIG_SHARE_BYTES],
                                                  p521_schnorr_error_detail *detail);

/* Checks the share of the member at a place, from 0. It says who made the signature fail; a share is not a
 * signature, and proves nothing to someone outside the session. */
p521_schnorr_status p521_schnorr_musig_verify_share(const p521_schnorr_musig_session *session, size_t member_index,
                                                    const unsigned char share[P521_SCHNORR_MUSIG_SHARE_BYTES],
                                                    p521_schnorr_error_detail *detail);

/* Joins the shares, one of 66 bytes for each member, one after the other, in the order of the keys. Each share
 * is checked, a refusal names the member whose share is bad, and the signature is verified before it is given
 * out. On a refusal, `signature` is zeroed. */
p521_schnorr_status p521_schnorr_musig_combine(const p521_schnorr_musig_session *session, const unsigned char *shares,
                                               size_t share_count,
                                               unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES],
                                               p521_schnorr_error_detail *detail);

#ifdef __cplusplus
}
#endif

#endif
