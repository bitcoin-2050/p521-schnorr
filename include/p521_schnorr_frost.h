/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * FROST: a key shared between several members, any `threshold` of which sign together, in two rounds. Fewer
 * learn nothing of the key and sign nothing. The signature is an ordinary one of 131 bytes under one group key,
 * and p521_schnorr_verify checks it.
 *
 * This is a module: these functions exist when the library is compiled with P521_SCHNORR_MODULE_FROST. The
 * protocol is the one of RFC 9591. The RFC has no suite for P-521: THE SUITE IS OURS, no other text defines it,
 * and no other program speaks it. docs/frost.md writes it down, byte for byte, and shows a whole signature.
 *
 * Sharing a key, by a dealer who knows it for a moment:
 *   1. the dealer draws `threshold` secret keys; the first one is the key of the group, and their public keys
 *      are the commitment, which every member receives;
 *   2. the dealer deals a share to each member, in secret:       p521_schnorr_frost_deal_share
 *   3. each member checks its share against the commitment:      p521_schnorr_frost_key_share_accept
 *
 * Or a key that the members create together, that nobody ever has: see "Creating a key together" below.
 *
 * Signing:
 *   4. each signer draws a nonce and sends its public part:      p521_schnorr_frost_nonce_generate
 *   5. with those of all the signers, each one starts a session: p521_schnorr_frost_session_start
 *   6. each signer signs a share and sends it:                   p521_schnorr_frost_sign_share
 *   7. anyone joins the shares into the signature:               p521_schnorr_frost_combine
 *
 * A nonce signs once. Two shares made with one nonce give the share of the key away, so
 * p521_schnorr_frost_sign_share wipes the nonce whatever it answers, and no function writes a secret nonce as
 * bytes. Never copy one, and never restore one with the snapshot of a machine.
 */
#ifndef BITCOIN2050_P521_SCHNORR_FROST_H
#define BITCOIN2050_P521_SCHNORR_FROST_H

#include "p521_schnorr.h"

#ifdef __cplusplus
extern "C" {
#endif

/* The least and the greatest number of members that can be asked for a signature. */
#define P521_SCHNORR_FROST_SMALLEST_THRESHOLD 2
#define P521_SCHNORR_FROST_LARGEST_THRESHOLD 65535
/* The secret share of a member, before it is accepted. */
#define P521_SCHNORR_FROST_SECRET_SHARE_BYTES 66
/* The random bytes of a nonce: 32 for each of its two numbers. */
#define P521_SCHNORR_FROST_FRESH_BYTES 64
/* The public part of a nonce: two points. */
#define P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES 132
#define P521_SCHNORR_FROST_SHARE_BYTES 66
/* The hash of a commitment. */
#define P521_SCHNORR_FROST_GROUP_HASH_BYTES 64
/* The bytes that make a creation different from all others. */
#define P521_SCHNORR_FROST_CONTEXT_BYTES 32
/* The proof that a member has its key: a signature. */
#define P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES P521_SCHNORR_SIGNATURE_BYTES
/* The hash of all the contributions. */
#define P521_SCHNORR_FROST_TRANSCRIPT_BYTES 64
/* The hash of a message, and the hash of a list of signers, inside a session. */
#define P521_SCHNORR_FROST_SESSION_HASH_BYTES 64

/* What everybody knows of a shared key. The fields are internal. It points to the commitment you gave: leave it
 * where it is, unchanged, as long as the group is in use. */
typedef struct p521_schnorr_frost_group {
    const p521_schnorr_public_key *internal_commitment;
    size_t internal_threshold;
    unsigned char internal_hash[P521_SCHNORR_FROST_GROUP_HASH_BYTES];
} p521_schnorr_frost_group;

/* The share of one member, ready to sign. The fields are internal. It is a secret as a key is: clear it with
 * p521_schnorr_frost_key_share_clear when you no longer need it. */
typedef struct p521_schnorr_frost_key_share {
    p521_schnorr_secret_key internal_secret_share;
    unsigned char internal_group_hash[P521_SCHNORR_FROST_GROUP_HASH_BYTES];
    uint16_t internal_identifier;
} p521_schnorr_frost_key_share;

/* A nonce, both parts, and whose it is. The fields are internal. It is a secret as the key is. */
typedef struct p521_schnorr_frost_secret_nonce {
    uint64_t internal_hiding_words[P521_SCHNORR_INTERNAL_WORDS];
    uint64_t internal_binding_words[P521_SCHNORR_INTERNAL_WORDS];
    unsigned char internal_public_nonce[P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES];
    unsigned char internal_public_share[P521_SCHNORR_PUBLIC_KEY_BYTES];
} p521_schnorr_frost_secret_nonce;

/* One of those who sign: its identifier, and its public nonce as it was received. */
typedef struct p521_schnorr_frost_signer {
    uint16_t identifier;
    unsigned char public_nonce[P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES];
} p521_schnorr_frost_signer;

/* A signature in progress. The fields are internal. It points to the group, to the signers and to the message
 * you gave: leave them where they are, unchanged, as long as the session is in use. */
typedef struct p521_schnorr_frost_session {
    const p521_schnorr_frost_group *internal_group;
    const p521_schnorr_frost_signer *internal_signers;
    size_t internal_signer_count;
    const unsigned char *internal_message;
    size_t internal_message_length_bytes;
    unsigned char internal_message_hash[P521_SCHNORR_FROST_SESSION_HASH_BYTES];
    unsigned char internal_signers_hash[P521_SCHNORR_FROST_SESSION_HASH_BYTES];
    uint64_t internal_challenge_words[P521_SCHNORR_INTERNAL_WORDS];
    unsigned char internal_nonce_point[P521_SCHNORR_PUBLIC_KEY_BYTES];
} p521_schnorr_frost_session;

/* ---- Sharing a key. */

/* What everybody knows of a shared key: `commitment` holds one public key for each of the `threshold` secret
 * keys of the dealer, in their order, the key of the group first. On a refusal, `group` is zeroed. */
p521_schnorr_status p521_schnorr_frost_group_from_commitment(p521_schnorr_frost_group *group,
                                                             const p521_schnorr_public_key *commitment,
                                                             size_t threshold, p521_schnorr_error_detail *detail);

/* The key of the group: the signatures are checked with it. The pointer is good as long as the commitment is. */
const p521_schnorr_public_key *p521_schnorr_frost_group_public_key(const p521_schnorr_frost_group *group);

/* Writes 64 bytes that stand for the whole commitment. The members must compare them before they use their
 * shares: with different ones, a dealer who cheats gives them keys that do not belong together. */
void p521_schnorr_frost_group_hash(const p521_schnorr_frost_group *group,
                                   unsigned char hash[P521_SCHNORR_FROST_GROUP_HASH_BYTES]);

/* The public key of the share of a member, computed from the commitment. */
p521_schnorr_status p521_schnorr_frost_public_share(p521_schnorr_public_key *public_share,
                                                    const p521_schnorr_frost_group *group, uint16_t identifier,
                                                    p521_schnorr_error_detail *detail);

/* For the dealer: the share of the member `identifier`, from 1 to 65535. `dealer_keys` holds `threshold` secret
 * keys, all drawn at random, the key of the group first. Send each share in secret, to its member only, then
 * clear the keys: whoever has them has the key of the group. Each key is checked first, in the time of making one: if the
 * memory lost a bit of it, the answer is P521_SCHNORR_COMPUTATION_FAULT, and `index` its place. On a refusal,
 * `secret_share` is zeroed. */
p521_schnorr_status p521_schnorr_frost_deal_share(unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES],
                                                  const p521_schnorr_secret_key *dealer_keys, size_t threshold,
                                                  uint16_t identifier, p521_schnorr_error_detail *detail);

/* For a member: checks its share against the commitment, and keeps it ready to sign. A share that is refused
 * must not be used: the dealer made a mistake, or cheats. On a refusal, `key_share` is zeroed. */
p521_schnorr_status p521_schnorr_frost_key_share_accept(
    p521_schnorr_frost_key_share *key_share, const p521_schnorr_frost_group *group, uint16_t identifier,
    const unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES], p521_schnorr_error_detail *detail);

/* Writes the 66 bytes of a share, to keep it until the day it signs: with the same group and the same identifier,
 * p521_schnorr_frost_key_share_accept reads them again. It is the only way to keep a share that came from
 * p521_schnorr_frost_creation_finish. Whoever has these bytes signs as this member: store them as you store a key,
 * then erase yours with p521_schnorr_wipe. Keep the commitment of the group and the identifier beside them, which
 * are not secret. A share that was refused, cleared, or that lost a bit in memory is refused, and `secret_share` is
 * zeroed. */
p521_schnorr_status
p521_schnorr_frost_key_share_secret(unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES],
                                    const p521_schnorr_frost_key_share *key_share, p521_schnorr_error_detail *detail);

/* The identifier of a share. */
uint16_t p521_schnorr_frost_key_share_identifier(const p521_schnorr_frost_key_share *key_share);

/* Overwrites a share with zeroes, in a way the compiler keeps. */
void p521_schnorr_frost_key_share_clear(p521_schnorr_frost_key_share *key_share);

/* ---- Creating a key together, without a dealer (Pedersen, 1991; Komlo and Goldberg, 2020). Each member deals a
 * key of its own to all, and the key of the group is the sum. THIS PART IS OURS TOO: RFC 9591 leaves it out.
 *
 *   1. all agree on the members, whose identifiers are 1, 2, 3 and so on, on the threshold, and on 32 bytes that
 *      no other creation has;
 *   2. each member draws `threshold` secret keys and publishes a contribution: their public keys, and a proof that
 *      it has the first one:                                     p521_schnorr_frost_prove_possession
 *   3. with all the contributions, each member checks them:      p521_schnorr_frost_creation_start
 *   4. each member sends to each other one, in secret, its share of its own keys: p521_schnorr_frost_deal_share
 *   5. each member sends to all the hash of what it received:    p521_schnorr_frost_creation_transcript
 *   6. with the shares and the hashes of all, each member has its share of the key:
 *                                                                p521_schnorr_frost_creation_finish
 *   7. each member keeps its share:                             p521_schnorr_frost_key_share_secret
 *
 * Do not use the key before every member has said that it went through the step 6. */

/* What a creation is about, the same for all the members. */
typedef struct p521_schnorr_frost_creation_terms {
    /* 32 bytes that no other creation has: random ones that all the members agreed on. */
    unsigned char context[P521_SCHNORR_FROST_CONTEXT_BYTES];
    /* How many members must sign, at least. */
    size_t threshold;
    /* How many members there are. Their identifiers are 1, 2, 3 and so on. */
    size_t member_count;
} p521_schnorr_frost_creation_terms;

/* What a member publishes. */
typedef struct p521_schnorr_frost_contribution {
    /* The public keys of its `threshold` secret keys, in their order. */
    const p521_schnorr_public_key *commitment;
    /* The proof that it has the first one. */
    unsigned char possession_proof[P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES];
} p521_schnorr_frost_contribution;

/* A key in creation. The fields are internal. It points to the terms, to the contributions and to the commitment of
 * the group: leave them where they are, unchanged, as long as the creation is in use. */
typedef struct p521_schnorr_frost_creation {
    const p521_schnorr_frost_creation_terms *internal_terms;
    const p521_schnorr_frost_contribution *internal_contributions;
    p521_schnorr_frost_group internal_group;
    unsigned char internal_transcript[P521_SCHNORR_FROST_TRANSCRIPT_BYTES];
} p521_schnorr_frost_creation;

/* Proves that a member has the first of its keys, for these terms and this member only. `own_keys` holds
 * `terms->threshold` secret keys, all drawn at random for this creation. `auxiliary` is 32 fresh random bytes, as
 * in p521_schnorr_sign. On a refusal, `possession_proof` is zeroed. */
p521_schnorr_status p521_schnorr_frost_prove_possession(
    unsigned char possession_proof[P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES],
    const p521_schnorr_frost_creation_terms *terms, uint16_t identifier, const p521_schnorr_secret_key *own_keys,
    const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES], p521_schnorr_error_detail *detail);

/* Checks the contributions, one for each member in the order of the identifiers, its own included. It writes the
 * commitment of the group, `terms->threshold` public keys, in `group_commitment`: with it,
 * p521_schnorr_frost_group_from_commitment gives the group once the creation is finished. A refusal names the
 * place of the member whose contribution is bad, from 0, and `creation` is zeroed. */
p521_schnorr_status p521_schnorr_frost_creation_start(p521_schnorr_frost_creation *creation,
                                                      const p521_schnorr_frost_creation_terms *terms,
                                                      const p521_schnorr_frost_contribution *contributions,
                                                      p521_schnorr_public_key *group_commitment,
                                                      p521_schnorr_error_detail *detail);

/* Writes the hash of everything that was published. Send it to all the members, by a way that shows who speaks. */
void p521_schnorr_frost_creation_transcript(const p521_schnorr_frost_creation *creation,
                                            unsigned char transcript[P521_SCHNORR_FROST_TRANSCRIPT_BYTES]);

/* Ends the creation for a member. `secret_shares` holds the 66 bytes that each member dealt to this one, and
 * `transcripts` the 64 bytes that each member sent, in the order of the identifiers, its own included. A refusal
 * names the place of the member whose share does not match its contribution, or who did not see the same
 * contributions: there is no key then, and all start again. On a refusal, `key_share` is zeroed. */
p521_schnorr_status p521_schnorr_frost_creation_finish(p521_schnorr_frost_key_share *key_share,
                                                       const p521_schnorr_frost_creation *creation, uint16_t identifier,
                                                       const unsigned char *secret_shares,
                                                       const unsigned char *transcripts,
                                                       p521_schnorr_error_detail *detail);

/* ---- Signing. */

/* Draws a nonce. `fresh` is 64 new random bytes of your system, for this nonce only. It is wiped, and bytes that
 * are not random are refused, a half of zeroes or two equal halves: the same bytes cannot make two nonces by
 * mistake. On a refusal, `secret_nonce` is zeroed. */
p521_schnorr_status p521_schnorr_frost_nonce_generate(p521_schnorr_frost_secret_nonce *secret_nonce,
                                                      const p521_schnorr_frost_key_share *key_share,
                                                      unsigned char fresh[P521_SCHNORR_FROST_FRESH_BYTES],
                                                      p521_schnorr_error_detail *detail);

/* Writes the public part of a nonce, for the other signers. */
void p521_schnorr_frost_public_nonce(const p521_schnorr_frost_secret_nonce *secret_nonce,
                                     unsigned char public_nonce[P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES]);

/* Overwrites a nonce that will not be used, in a way the compiler keeps. */
void p521_schnorr_frost_secret_nonce_clear(p521_schnorr_frost_secret_nonce *secret_nonce);

/* Starts the signature of a message by some of the members, at least `threshold`, in the order of their
 * identifiers. A refusal names the place of the signer whose nonce or identifier is bad, and `session` is
 * zeroed. */
p521_schnorr_status p521_schnorr_frost_session_start(p521_schnorr_frost_session *session,
                                                     const p521_schnorr_frost_group *group,
                                                     const p521_schnorr_frost_signer *signers, size_t signer_count,
                                                     const unsigned char *message, size_t message_length_bytes,
                                                     p521_schnorr_error_detail *detail);

/* Signs a share. Read the message before: a member signs for all. The share is verified before it is given out.
 * The nonce is wiped whatever the answer: after a refusal, start again with a new one. On a refusal, `share` is
 * zeroed. */
p521_schnorr_status p521_schnorr_frost_sign_share(const p521_schnorr_frost_session *session,
                                                  p521_schnorr_frost_secret_nonce *secret_nonce,
                                                  const p521_schnorr_frost_key_share *key_share,
                                                  unsigned char share[P521_SCHNORR_FROST_SHARE_BYTES],
                                                  p521_schnorr_error_detail *detail);

/* Checks the share of the signer at a place in the list, from 0. */
p521_schnorr_status p521_schnorr_frost_verify_share(const p521_schnorr_frost_session *session, size_t signer_index,
                                                    const unsigned char share[P521_SCHNORR_FROST_SHARE_BYTES],
                                                    p521_schnorr_error_detail *detail);

/* Joins the shares, one of 66 bytes for each signer, one after the other, in the order of the list. The
 * signature is verified before it is given out; when it is not good, each share is checked, and the refusal
 * names the place of the first bad one: the member is signers[index].identifier. On a refusal, `signature` is
 * zeroed. */
p521_schnorr_status p521_schnorr_frost_combine(const p521_schnorr_frost_session *session, const unsigned char *shares,
                                               size_t share_count,
                                               unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES],
                                               p521_schnorr_error_detail *detail);

#ifdef __cplusplus
}
#endif

#endif
