/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Schnorr signatures on the curve P-521: public keys of 66 bytes, signatures of 131 bytes.
 *
 * The format is draft 6 of libp521, profile "libp521/v6"
 * (Roasbeef/libp521@88cba2909059b9b554085a8a4d6020663c1f728e, docs/wiki/specs/packed.md).
 *
 * P-521 is an elliptic curve. A large quantum computer breaks it: this is NOT post-quantum.
 *
 * What holds for every function:
 * - nothing is allocated, no file is read or written, no global variable is kept: every buffer
 *   is yours, and calls on different buffers can run in different threads;
 * - the answer is P521_SCHNORR_OK or the reason of the refusal, whose values go into `detail`
 *   (which may be NULL);
 * - a key that was refused is written as zeroes, and a zeroed key is refused by every function:
 *   forgetting to look at an answer does not make a bad signature pass;
 * - a message may be NULL when its length is 0. No other pointer may be NULL unless a comment
 *   says so;
 * - making a key and signing are written so that their time does not depend on the secret.
 *   Verification reads public values only, and its time depends on them.
 */
#ifndef BITCOIN2050_P521_SCHNORR_H
#define BITCOIN2050_P521_SCHNORR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The version of this library. */
#define P521_SCHNORR_VERSION_MAJOR 1
#define P521_SCHNORR_VERSION_MINOR 1
#define P521_SCHNORR_VERSION_PATCH 1

/* The draft of libp521 this version follows. Two drafts never accept each other's signatures. */
#define P521_SCHNORR_DRAFT 6

/* Sizes in bytes. */
#define P521_SCHNORR_PUBLIC_KEY_BYTES 66
/* A secret key: a big-endian number from 1 to n - 1, n being the order of the curve. */
#define P521_SCHNORR_SECRET_KEY_BYTES 66
#define P521_SCHNORR_SIGNATURE_BYTES 131
/* Fresh random bytes mixed into each signature. */
#define P521_SCHNORR_AUXILIARY_BYTES 32
/* One random draw of the batch verification. */
#define P521_SCHNORR_WEIGHT_BYTES 66
/* The 64-bit words of a coordinate or of a secret number, inside the types below. */
#define P521_SCHNORR_INTERNAL_WORDS 9

/* The answer of a function, and the fields of the detail it fills. */
typedef enum p521_schnorr_status {
    P521_SCHNORR_OK = 0,

    /* A public key that is not 66 bytes long: length_bytes. */
    P521_SCHNORR_PUBLIC_KEY_WRONG_LENGTH = 1,
    /* A bit that must be zero is set in the first byte of a public key: first_byte. */
    P521_SCHNORR_PUBLIC_KEY_RESERVED_BITS_SET = 2,
    /* The x coordinate of a public key is not below the prime of the field. */
    P521_SCHNORR_PUBLIC_KEY_COORDINATE_NOT_BELOW_PRIME = 3,
    /* No point of the curve has this x coordinate, or the key was never read (zeroes). */
    P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE = 4,

    /* A signature that is not 131 bytes long: length_bytes. */
    P521_SCHNORR_SIGNATURE_WRONG_LENGTH = 10,
    /* A bit that must be zero is set in the first byte of a signature: first_byte. */
    P521_SCHNORR_SIGNATURE_RESERVED_BITS_SET = 11,
    /* The x coordinate of the point of a signature is not below the prime of the field. */
    P521_SCHNORR_NONCE_COORDINATE_NOT_BELOW_PRIME = 12,
    /* The number of a signature is not below the order of the curve. */
    P521_SCHNORR_RESPONSE_NOT_BELOW_ORDER = 13,
    /* No point of the curve has the x coordinate of the signature. */
    P521_SCHNORR_NONCE_NOT_ON_CURVE = 14,
    /* Well formed, but not a signature of this message by this key. */
    P521_SCHNORR_EQUATION_FAILS = 15,

    /* A secret key that is not 66 bytes long: length_bytes. */
    P521_SCHNORR_SECRET_KEY_WRONG_LENGTH = 20,
    /* A secret key that is not below the order of the curve. It is never reduced. */
    P521_SCHNORR_SECRET_KEY_NOT_BELOW_ORDER = 21,
    /* A secret key of zero, or one that was cleared or never read. */
    P521_SCHNORR_SECRET_KEY_ZERO = 22,
    /* The first byte of a secret key is not one of the format of the draft BIP (p521_schnorr_bip.h): first_byte. */
    P521_SCHNORR_SECRET_KEY_WRONG_FIRST_BYTE = 23,

    /* The nonce came out as zero. The probability is about 2^-521: it does not happen. */
    P521_SCHNORR_SIGN_NONCE_IS_ZERO = 30,
    /* The signature just made does not verify, so it was not given out: the processor or the
     * memory failed. cause says how it was refused. */
    P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED = 31,
    /* A multiplication gave a point that is not on the curve, or a key is no longer the one that was read: the
     * processor or the memory failed. Nothing was given out. */
    P521_SCHNORR_COMPUTATION_FAULT = 32,
    /* A message that is too long for the draft BIP to sign (p521_schnorr_bip.h): length_bytes. */
    P521_SCHNORR_SIGN_MESSAGE_TOO_LONG = 33,

    /* A batch of no signature. */
    P521_SCHNORR_BATCH_EMPTY = 40,
    /* index is the place of a refused signature, cause its reason, with its own values. */
    P521_SCHNORR_BATCH_INVALID_SIGNATURE = 41,
    /* Your source gave no random bytes: index. */
    P521_SCHNORR_BATCH_WEIGHT_SOURCE_FAILED = 42,
    /* Your source gave zero, or a number not below the order of the curve: index. With a good
     * source this does not happen. */
    P521_SCHNORR_BATCH_WEIGHT_OUT_OF_RANGE = 43,
    /* The scratch space is smaller than p521_schnorr_batch_scratch_bytes(count), or NULL. */
    P521_SCHNORR_BATCH_SCRATCH_TOO_SMALL = 44,
    /* The scratch space does not start on a multiple of 8 bytes. */
    P521_SCHNORR_BATCH_SCRATCH_MISALIGNED = 45,

    /* The module of the tweaks (p521_schnorr_tweak.h), off unless you ask for it. */

    /* A tweak that is not below the order of the curve. It is never reduced. */
    P521_SCHNORR_TWEAK_NOT_BELOW_ORDER = 50,
    /* A tweak of zero: the key would not change. */
    P521_SCHNORR_TWEAK_ZERO = 51,
    /* The tweak cancels the key: there is no key left. */
    P521_SCHNORR_TWEAK_CANCELS_THE_KEY = 52,
    /* The key is not the one that commits to this data. */
    P521_SCHNORR_COMMITMENT_DOES_NOT_MATCH = 53,

    /* The module of the key derivation (p521_schnorr_derivation.h), off unless you ask for it. */

    /* A seed of less than 32 bytes, or of more than 64: length_bytes. */
    P521_SCHNORR_SEED_WRONG_LENGTH = 60,
    /* A public key has no hardened child: index is the place in the path. */
    P521_SCHNORR_HARDENED_FROM_A_PUBLIC_KEY = 61,
    /* A tree has 255 levels under its root: index is the place in the path. */
    P521_SCHNORR_DERIVATION_TOO_DEEP = 62,
    /* The key came out as zero: index is the place in the path. The probability is about 2^-521. */
    P521_SCHNORR_DERIVED_KEY_IS_ZERO = 63,
    /* An extended key that is not 146 bytes long: length_bytes. */
    P521_SCHNORR_EXTENDED_KEY_WRONG_LENGTH = 64,
    /* An extended key of another curve, version or profile. */
    P521_SCHNORR_EXTENDED_KEY_UNKNOWN_FORMAT = 65,
    /* A public extended key where a secret one is read, the other way round, or neither: first_byte is the
     * byte that says which. */
    P521_SCHNORR_EXTENDED_KEY_WRONG_KIND = 66,
    /* An extended key at the root of its tree that names a parent or an index. */
    P521_SCHNORR_EXTENDED_KEY_ROOT_WITH_A_PARENT = 67,

    /* The module of the joint signatures (p521_schnorr_musig2.h), off unless you ask for it. */

    /* A group of less than two keys. */
    P521_SCHNORR_MUSIG_TOO_FEW_MEMBERS = 70,
    /* A key that comes twice in a group: index is the place of the second one. */
    P521_SCHNORR_MUSIG_DUPLICATE_KEY = 71,
    /* The keys cancel each other, or a weight came out as zero: there is no joint key. The probability is
     * about 2^-521. */
    P521_SCHNORR_MUSIG_KEYS_CANCEL = 72,
    /* The key of the signer is not in the group. */
    P521_SCHNORR_MUSIG_NOT_A_MEMBER = 73,
    /* The nonce signed already, was cleared, or was never made. */
    P521_SCHNORR_MUSIG_NONCE_ALREADY_USED = 74,
    /* The nonce was made with another secret key. */
    P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_KEY = 75,
    /* The nonce was made for another group, or before a number was added to its key. */
    P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_GROUP = 76,
    /* The nonce was made for another message. */
    P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_MESSAGE = 77,
    /* The session has another public nonce at the place of the signer. */
    P521_SCHNORR_MUSIG_NONCE_NOT_IN_THE_SESSION = 78,
    /* Not one public nonce, or not one share, for each member: index is how many there are. */
    P521_SCHNORR_MUSIG_WRONG_COUNT = 79,
    /* A bit that must be zero is set in a public nonce: index is the place of its member, first_byte the
     * byte. */
    P521_SCHNORR_MUSIG_PUBLIC_NONCE_RESERVED_BITS_SET = 80,
    /* A coordinate of a public nonce is not below the prime of the field: index. */
    P521_SCHNORR_MUSIG_PUBLIC_NONCE_COORDINATE_NOT_BELOW_PRIME = 81,
    /* A public nonce holds a coordinate that no point of the curve has: index. */
    P521_SCHNORR_MUSIG_PUBLIC_NONCE_NOT_ON_CURVE = 82,
    /* A public nonce that comes twice: index is the place of the second one. */
    P521_SCHNORR_MUSIG_DUPLICATE_PUBLIC_NONCE = 83,
    /* The public nonces cancel each other: one of the members chose theirs after seeing the others. */
    P521_SCHNORR_MUSIG_NONCES_CANCEL = 84,
    /* A share that is not below the order of the curve: index. */
    P521_SCHNORR_MUSIG_SHARE_NOT_BELOW_ORDER = 85,
    /* The share of this member is not the one of this session: index. */
    P521_SCHNORR_MUSIG_SHARE_INVALID = 86,
    /* The group has no member at this place: index. */
    P521_SCHNORR_MUSIG_NO_SUCH_MEMBER = 87,
    /* The random bytes are all zero: nobody filled them, or they made a nonce already. */
    P521_SCHNORR_MUSIG_FRESH_BYTES_ARE_ZERO = 88,
    /* A group or a session that was refused, or never made. */
    P521_SCHNORR_MUSIG_NOT_READY = 89,

    /* The module of the adaptor signatures (p521_schnorr_adaptor.h), off unless you ask for it. */

    /* A pre-signature that is not 132 bytes long: length_bytes. */
    P521_SCHNORR_PRESIGNATURE_WRONG_LENGTH = 90,
    /* A bit that must be zero is set in the first byte of a pre-signature: first_byte. */
    P521_SCHNORR_PRESIGNATURE_RESERVED_BITS_SET = 91,
    /* The x coordinate of the point of a pre-signature is not below the prime of the field. */
    P521_SCHNORR_PRESIGNATURE_COORDINATE_NOT_BELOW_PRIME = 92,
    /* The number of a pre-signature is not below the order of the curve. */
    P521_SCHNORR_PRESIGNATURE_RESPONSE_NOT_BELOW_ORDER = 93,
    /* No point of the curve has the x coordinate of the pre-signature. */
    P521_SCHNORR_PRESIGNATURE_NOT_ON_CURVE = 94,
    /* The point of the pre-signature is T itself: only the holder of the key makes one, and it gives the key
     * away. */
    P521_SCHNORR_PRESIGNATURE_WITHOUT_A_NONCE = 95,
    /* Well formed, but not a pre-signature of this message, by this key, for this point. */
    P521_SCHNORR_PRESIGNATURE_EQUATION_FAILS = 96,
    /* The signature does not come from this pre-signature: they hold different points. */
    P521_SCHNORR_PRESIGNATURE_OF_ANOTHER_SIGNATURE = 97,
    /* What the signature adds to the pre-signature is not the secret of T. */
    P521_SCHNORR_ADAPTOR_SECRET_NOT_FOUND = 98,

    /* The module of the threshold signatures (p521_schnorr_frost.h), off unless you ask for it. */

    /* A threshold that is not from 2 to 65535: index is what was asked. */
    P521_SCHNORR_FROST_BAD_THRESHOLD = 100,
    /* An identifier of zero: in a list, index is its place. */
    P521_SCHNORR_FROST_IDENTIFIER_ZERO = 101,
    /* The secret share of a member is not below the order of the curve. */
    P521_SCHNORR_FROST_SECRET_SHARE_NOT_BELOW_ORDER = 102,
    /* The secret share of this member is zero. With random keys, the probability is about 2^-521. */
    P521_SCHNORR_FROST_SECRET_SHARE_IS_ZERO = 103,
    /* The secret share is not the one the commitment gives to this member: the dealer made a mistake, or
     * cheats. */
    P521_SCHNORR_FROST_SECRET_SHARE_DOES_NOT_MATCH = 104,
    /* A group, a share or a session that was refused, or never made. */
    P521_SCHNORR_FROST_NOT_READY = 105,
    /* The bytes given as random cannot be: a half of them is zero, or both halves are the same. */
    P521_SCHNORR_FROST_FRESH_BYTES_ARE_BAD = 106,
    /* Fewer signers than the threshold: index is how many there are. */
    P521_SCHNORR_FROST_NOT_ENOUGH_SIGNERS = 107,
    /* An identifier that is not above the one before it: index is its place. */
    P521_SCHNORR_FROST_SIGNERS_OUT_OF_ORDER = 108,
    /* A bit that must be zero is set in a public nonce: index is the place of its signer, first_byte the
     * byte. */
    P521_SCHNORR_FROST_PUBLIC_NONCE_RESERVED_BITS_SET = 109,
    /* A coordinate of a public nonce is not below the prime of the field: index. */
    P521_SCHNORR_FROST_PUBLIC_NONCE_COORDINATE_NOT_BELOW_PRIME = 110,
    /* A public nonce holds a coordinate that no point of the curve has: index. */
    P521_SCHNORR_FROST_PUBLIC_NONCE_NOT_ON_CURVE = 111,
    /* The public nonces cancel each other. The probability is about 2^-521. */
    P521_SCHNORR_FROST_NONCES_CANCEL = 112,
    /* The nonce signed already, was cleared, or was never made. */
    P521_SCHNORR_FROST_NONCE_ALREADY_USED = 113,
    /* The nonce was made with another share. */
    P521_SCHNORR_FROST_NONCE_OF_ANOTHER_SHARE = 114,
    /* The share belongs to another group than the session. */
    P521_SCHNORR_FROST_SHARE_OF_ANOTHER_GROUP = 115,
    /* The member is not in the list of the signers. */
    P521_SCHNORR_FROST_NOT_A_SIGNER = 116,
    /* The session has another public nonce for this signer. */
    P521_SCHNORR_FROST_NONCE_NOT_IN_THE_SESSION = 117,
    /* Not one share for each signer: index is how many there are. */
    P521_SCHNORR_FROST_WRONG_COUNT = 118,
    /* A share that is not below the order of the curve: index is the place of its signer. */
    P521_SCHNORR_FROST_SHARE_NOT_BELOW_ORDER = 119,
    /* The share of this signer is not the one of this session: index. */
    P521_SCHNORR_FROST_SHARE_INVALID = 120,
    /* The list has no signer at this place: index. */
    P521_SCHNORR_FROST_NO_SUCH_SIGNER = 121,
    /* Fewer members than the threshold, or more than 65535: index is how many. */
    P521_SCHNORR_FROST_BAD_MEMBER_COUNT = 122,
    /* An identifier above the number of members. */
    P521_SCHNORR_FROST_NO_SUCH_MEMBER = 123,
    /* The member at this place does not show that it has its key: index. cause says how its proof is refused. */
    P521_SCHNORR_FROST_POSSESSION_NOT_PROVED = 124,
    /* The contributions cancel each other: index is the place in the commitment of the group. */
    P521_SCHNORR_FROST_CONTRIBUTIONS_CANCEL = 125,
    /* The share that the member at this place dealt is not the one its contribution gives: index. */
    P521_SCHNORR_FROST_DEALT_SHARE_DOES_NOT_MATCH = 126,
    /* The member at this place did not see the same contributions: index. */
    P521_SCHNORR_FROST_TRANSCRIPTS_DIFFER = 127
} p521_schnorr_status;

/* The values of a refusal. The fields a status does not name are zero. */
typedef struct p521_schnorr_error_detail {
    /* The length received. */
    size_t length_bytes;
    /* The place of a signature in a batch, from 0. */
    size_t index;
    /* The refusal behind the one returned; P521_SCHNORR_OK when there is none. */
    p521_schnorr_status cause;
    /* The first byte received. */
    unsigned char first_byte;
} p521_schnorr_error_detail;

/* A public key ready for use. Made by p521_schnorr_public_key_parse or by
 * p521_schnorr_secret_key_parse, never by hand: the fields are internal and may change. */
typedef struct p521_schnorr_public_key {
    uint64_t internal_x_words[P521_SCHNORR_INTERNAL_WORDS];
    uint64_t internal_y_words[P521_SCHNORR_INTERNAL_WORDS];
    unsigned char internal_encoding[P521_SCHNORR_PUBLIC_KEY_BYTES];
} p521_schnorr_public_key;

/* A secret key ready for use, with its public key. Clear it with p521_schnorr_secret_key_clear
 * when you no longer need it. */
typedef struct p521_schnorr_secret_key {
    uint64_t internal_secret_words[P521_SCHNORR_INTERNAL_WORDS];
    p521_schnorr_public_key internal_public_key;
} p521_schnorr_secret_key;

/* Reads a public key. On a refusal, `public_key` is zeroed. */
p521_schnorr_status p521_schnorr_public_key_parse(p521_schnorr_public_key *public_key, const unsigned char *bytes,
                                                  size_t length_bytes, p521_schnorr_error_detail *detail);

/* Writes the 66 bytes of a public key. */
void p521_schnorr_public_key_serialize(const p521_schnorr_public_key *public_key,
                                       unsigned char bytes[P521_SCHNORR_PUBLIC_KEY_BYTES]);

/* Reads a secret key and computes its public key. The 66 bytes come from a cryptographic random
 * generator, the 7 high bits of the first one cleared; draw again if they are refused. On a
 * refusal, `secret_key` is zeroed. */
p521_schnorr_status p521_schnorr_secret_key_parse(p521_schnorr_secret_key *secret_key, const unsigned char *bytes,
                                                  size_t length_bytes, p521_schnorr_error_detail *detail);

/* The public key of a secret key. The pointer is good as long as the secret key is. */
const p521_schnorr_public_key *p521_schnorr_secret_key_public_key(const p521_schnorr_secret_key *secret_key);

/* Overwrites a secret key with zeroes, in a way the compiler keeps. */
void p521_schnorr_secret_key_clear(p521_schnorr_secret_key *secret_key);

/* Zeroes secret bytes of yours, in a way the compiler keeps: the 66 bytes that a key was read from, a seed,
 * a share. The library wipes its own, and cannot know when you no longer need yours. */
void p521_schnorr_wipe(void *secret, size_t length_bytes);

/*
 * Signs a message. `auxiliary` is 32 fresh random bytes. The nonce comes from the secret key, the
 * message and these bytes together, so a weak generator, or even zeroes, does not reveal the key;
 * fresh bytes also protect against someone who can disturb or measure the processor.
 *
 * The signature is verified before it is given out, under the public key that is computed again from its point: a
 * bit lost in the bytes kept beside it is seen too. On a refusal, `signature` is zeroed.
 */
p521_schnorr_status p521_schnorr_sign(const p521_schnorr_secret_key *secret_key, const unsigned char *message,
                                      size_t message_length_bytes,
                                      const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES],
                                      unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES],
                                      p521_schnorr_error_detail *detail);

/* Checks a signature. The refusals come in this order: the key, the length, the reserved bits, the
 * two numbers, the point, then the equation. */
p521_schnorr_status p521_schnorr_verify(const p521_schnorr_public_key *public_key, const unsigned char *message,
                                        size_t message_length_bytes, const unsigned char *signature,
                                        size_t signature_length_bytes, p521_schnorr_error_detail *detail);

/* One signature of a batch: what p521_schnorr_verify takes. */
typedef struct p521_schnorr_batch_item {
    const p521_schnorr_public_key *public_key;
    const unsigned char *message;
    size_t message_length_bytes;
    const unsigned char *signature;
    size_t signature_length_bytes;
} p521_schnorr_batch_item;

/* Your source of random bytes for a batch: fills `weight` and returns 1, or returns 0 when it
 * cannot. The bytes must be impossible to guess for whoever made the signatures: with bytes known
 * in advance, false signatures can be built that pass together. */
typedef int (*p521_schnorr_weight_source)(void *source_context, unsigned char weight[P521_SCHNORR_WEIGHT_BYTES]);

/* The scratch space a batch needs, in bytes. SIZE_MAX for a batch too large to exist. */
size_t p521_schnorr_batch_scratch_bytes(size_t item_count);

/*
 * Checks many signatures at once, faster than one by one from 64 signatures on. Below that they are
 * checked one by one: no random byte is drawn, and `scratch` may be NULL.
 *
 * P521_SCHNORR_OK means that every signature is good. A batch that does not pass is checked again
 * one by one, so a refusal always names a signature that is bad on its own. Signatures that are not
 * even well formed are looked for first: the one named is not always the first bad one.
 *
 * `scratch` is at least p521_schnorr_batch_scratch_bytes(item_count) bytes that start on a multiple
 * of 8, as those of malloc do.
 */
p521_schnorr_status p521_schnorr_verify_batch(const p521_schnorr_batch_item *items, size_t item_count,
                                              p521_schnorr_weight_source weight_source, void *source_context,
                                              void *scratch, size_t scratch_length_bytes,
                                              p521_schnorr_error_detail *detail);

#ifdef __cplusplus
}
#endif

#endif
