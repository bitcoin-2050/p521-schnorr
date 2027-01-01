/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* Each status of include/p521_schnorr.h in words. src/p521_schnorr.c does not need this file. */
#include "../include/p521_schnorr_status_text.h"

#include <stddef.h>

/* A size of the header, as a piece of text. */
#define DIGITS_OF(number) #number
#define TEXT_OF_SIZE(size) DIGITS_OF(size)

/* The place of a text is the number of its status. The numbers that no status has hold NULL. */
static const char *const status_texts[] = {
    [P521_SCHNORR_OK] = "no error",

    [P521_SCHNORR_PUBLIC_KEY_WRONG_LENGTH] = "a public key has " TEXT_OF_SIZE(P521_SCHNORR_PUBLIC_KEY_BYTES) " bytes",
    [P521_SCHNORR_PUBLIC_KEY_RESERVED_BITS_SET] = "a reserved bit is set in the first byte of the public key",
    [P521_SCHNORR_PUBLIC_KEY_COORDINATE_NOT_BELOW_PRIME] = "the public key is not below the prime of the field",
    [P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE] = "the public key is not a point of the curve",

    [P521_SCHNORR_SIGNATURE_WRONG_LENGTH] = "a signature has " TEXT_OF_SIZE(P521_SCHNORR_SIGNATURE_BYTES) " bytes",
    [P521_SCHNORR_SIGNATURE_RESERVED_BITS_SET] = "a reserved bit is set in the first byte of the signature",
    [P521_SCHNORR_NONCE_COORDINATE_NOT_BELOW_PRIME] = "the point of the signature is not below the prime of the field",
    [P521_SCHNORR_RESPONSE_NOT_BELOW_ORDER] = "the number of the signature is not below the order of the curve",
    [P521_SCHNORR_NONCE_NOT_ON_CURVE] = "the point of the signature is not on the curve",
    [P521_SCHNORR_EQUATION_FAILS] = "this is not a signature of this message by this key",

    [P521_SCHNORR_SECRET_KEY_WRONG_LENGTH] = "a secret key has " TEXT_OF_SIZE(P521_SCHNORR_SECRET_KEY_BYTES) " bytes",
    [P521_SCHNORR_SECRET_KEY_NOT_BELOW_ORDER] =
        "the secret key is not below the order of the curve: is it a public key?",
    [P521_SCHNORR_SECRET_KEY_ZERO] = "the secret key is zero, or was cleared",
    [P521_SCHNORR_SECRET_KEY_WRONG_FIRST_BYTE] = "the first byte is not that of a secret key: is it a public key?",

    [P521_SCHNORR_SIGN_NONCE_IS_ZERO] = "the nonce is zero",
    [P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED] =
        "the signature just made does not verify: the processor or the memory failed",
    [P521_SCHNORR_COMPUTATION_FAULT] = "a point came out wrong or a key changed: the processor or the memory failed",
    [P521_SCHNORR_SIGN_MESSAGE_TOO_LONG] = "the message is too long to be signed",

    [P521_SCHNORR_BATCH_EMPTY] = "the batch has no signature",
    [P521_SCHNORR_BATCH_INVALID_SIGNATURE] = "a signature of the batch is bad",
    [P521_SCHNORR_BATCH_WEIGHT_SOURCE_FAILED] = "the source of random bytes gave none for the batch",
    [P521_SCHNORR_BATCH_WEIGHT_OUT_OF_RANGE] = "the random bytes for the batch are zero or too large",
    [P521_SCHNORR_BATCH_SCRATCH_TOO_SMALL] = "the scratch space of the batch is too small",
    [P521_SCHNORR_BATCH_SCRATCH_MISALIGNED] = "the scratch space of the batch does not start on a multiple of 8 bytes",

    [P521_SCHNORR_TWEAK_NOT_BELOW_ORDER] = "the tweak is not below the order of the curve",
    [P521_SCHNORR_TWEAK_ZERO] = "the tweak is zero",
    [P521_SCHNORR_TWEAK_CANCELS_THE_KEY] = "the tweak cancels the key",
    [P521_SCHNORR_COMMITMENT_DOES_NOT_MATCH] = "the key does not commit to this data",

    [P521_SCHNORR_SEED_WRONG_LENGTH] = "a seed has from 32 to 64 bytes",
    [P521_SCHNORR_HARDENED_FROM_A_PUBLIC_KEY] = "a public key has no hardened child",
    [P521_SCHNORR_DERIVATION_TOO_DEEP] = "the path goes below the 255 levels of a tree",
    [P521_SCHNORR_DERIVED_KEY_IS_ZERO] = "the derived key came out as zero",
    [P521_SCHNORR_EXTENDED_KEY_WRONG_LENGTH] = "an extended key has 146 bytes",
    [P521_SCHNORR_EXTENDED_KEY_UNKNOWN_FORMAT] = "the extended key is of another curve, version or profile",
    [P521_SCHNORR_EXTENDED_KEY_WRONG_KIND] =
        "the extended key is public where a secret one is read, or the other way round",
    [P521_SCHNORR_EXTENDED_KEY_ROOT_WITH_A_PARENT] = "the extended key is a root, and names a parent or an index",

    [P521_SCHNORR_MUSIG_TOO_FEW_MEMBERS] = "a group has at least two keys",
    [P521_SCHNORR_MUSIG_DUPLICATE_KEY] = "a key is in the group twice",
    [P521_SCHNORR_MUSIG_KEYS_CANCEL] = "the keys of the group cancel each other",
    [P521_SCHNORR_MUSIG_NOT_A_MEMBER] = "the key of the signer is not in the group",
    [P521_SCHNORR_MUSIG_NONCE_ALREADY_USED] = "the nonce was used already, or was never made",
    [P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_KEY] = "the nonce was made with another key",
    [P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_GROUP] = "the nonce was made for another group",
    [P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_MESSAGE] = "the nonce was made for another message",
    [P521_SCHNORR_MUSIG_NONCE_NOT_IN_THE_SESSION] = "the session has another public nonce for this member",
    [P521_SCHNORR_MUSIG_WRONG_COUNT] = "there is not one public nonce, or not one share, for each member",
    [P521_SCHNORR_MUSIG_PUBLIC_NONCE_RESERVED_BITS_SET] = "a reserved bit is set in the public nonce of a member",
    [P521_SCHNORR_MUSIG_PUBLIC_NONCE_COORDINATE_NOT_BELOW_PRIME] =
        "a point in the public nonce of a member is not below the prime of the field",
    [P521_SCHNORR_MUSIG_PUBLIC_NONCE_NOT_ON_CURVE] = "a point in the public nonce of a member is not on the curve",
    [P521_SCHNORR_MUSIG_DUPLICATE_PUBLIC_NONCE] = "the public nonce of a member comes twice",
    [P521_SCHNORR_MUSIG_NONCES_CANCEL] = "the public nonces of the members cancel each other",
    [P521_SCHNORR_MUSIG_SHARE_NOT_BELOW_ORDER] = "the share of a member is not below the order of the curve",
    [P521_SCHNORR_MUSIG_SHARE_INVALID] = "the share of a member is not good: its owner may have signed another message",
    [P521_SCHNORR_MUSIG_NO_SUCH_MEMBER] = "the group has no such member",
    [P521_SCHNORR_MUSIG_FRESH_BYTES_ARE_ZERO] = "the random bytes of the nonce are all zero",
    [P521_SCHNORR_MUSIG_NOT_READY] = "the group or the session was refused, or never made",

    [P521_SCHNORR_PRESIGNATURE_WRONG_LENGTH] = "a pre-signature has 132 bytes",
    [P521_SCHNORR_PRESIGNATURE_RESERVED_BITS_SET] = "a reserved bit is set in the first byte of the pre-signature",
    [P521_SCHNORR_PRESIGNATURE_COORDINATE_NOT_BELOW_PRIME] =
        "the point of the pre-signature is not below the prime of the field",
    [P521_SCHNORR_PRESIGNATURE_RESPONSE_NOT_BELOW_ORDER] =
        "the number of the pre-signature is not below the order of the curve",
    [P521_SCHNORR_PRESIGNATURE_NOT_ON_CURVE] = "the point of the pre-signature is not on the curve",
    [P521_SCHNORR_PRESIGNATURE_WITHOUT_A_NONCE] = "the point of the pre-signature is the adaptor point itself",
    [P521_SCHNORR_PRESIGNATURE_EQUATION_FAILS] =
        "this is not a pre-signature of this message, by this key, for this point",
    [P521_SCHNORR_PRESIGNATURE_OF_ANOTHER_SIGNATURE] = "the signature does not come from this pre-signature",
    [P521_SCHNORR_ADAPTOR_SECRET_NOT_FOUND] = "the signature does not hold the secret of the adaptor point",

    [P521_SCHNORR_FROST_BAD_THRESHOLD] = "a threshold is from 2 to 65535",
    [P521_SCHNORR_FROST_IDENTIFIER_ZERO] = "the identifier of a member is zero",
    [P521_SCHNORR_FROST_SECRET_SHARE_NOT_BELOW_ORDER] = "the secret share is not below the order of the curve",
    [P521_SCHNORR_FROST_SECRET_SHARE_IS_ZERO] = "the secret share of this member is zero",
    [P521_SCHNORR_FROST_SECRET_SHARE_DOES_NOT_MATCH] = "the secret share does not match the commitment",
    [P521_SCHNORR_FROST_NOT_READY] = "the group, the share or the session was refused, or never made",
    [P521_SCHNORR_FROST_FRESH_BYTES_ARE_BAD] = "the bytes given as random are not",
    [P521_SCHNORR_FROST_NOT_ENOUGH_SIGNERS] = "there are fewer signers than the threshold",
    [P521_SCHNORR_FROST_SIGNERS_OUT_OF_ORDER] = "the identifier of a signer is not above the one before",
    [P521_SCHNORR_FROST_PUBLIC_NONCE_RESERVED_BITS_SET] = "a reserved bit is set in the public nonce of a signer",
    [P521_SCHNORR_FROST_PUBLIC_NONCE_COORDINATE_NOT_BELOW_PRIME] =
        "a point in the public nonce of a signer is not below the prime of the field",
    [P521_SCHNORR_FROST_PUBLIC_NONCE_NOT_ON_CURVE] = "a point in the public nonce of a signer is not on the curve",
    [P521_SCHNORR_FROST_NONCES_CANCEL] = "the public nonces of the signers cancel each other",
    [P521_SCHNORR_FROST_NONCE_ALREADY_USED] = "the nonce of this share was used already, or was never made",
    [P521_SCHNORR_FROST_NONCE_OF_ANOTHER_SHARE] = "the nonce was made with another share",
    [P521_SCHNORR_FROST_SHARE_OF_ANOTHER_GROUP] = "the share belongs to another group",
    [P521_SCHNORR_FROST_NOT_A_SIGNER] = "the member is not in the list of the signers",
    [P521_SCHNORR_FROST_NONCE_NOT_IN_THE_SESSION] = "the session has another public nonce for this signer",
    [P521_SCHNORR_FROST_WRONG_COUNT] = "there is not one share for each signer",
    [P521_SCHNORR_FROST_SHARE_NOT_BELOW_ORDER] = "the share of a signer is not below the order of the curve",
    [P521_SCHNORR_FROST_SHARE_INVALID] = "the share of a signer is not good: its owner may have signed another message",
    [P521_SCHNORR_FROST_NO_SUCH_SIGNER] = "the list has no such signer",
    [P521_SCHNORR_FROST_BAD_MEMBER_COUNT] = "there are fewer members than the threshold, or more than 65535",
    [P521_SCHNORR_FROST_NO_SUCH_MEMBER] = "the identifier is above the number of members",
    [P521_SCHNORR_FROST_POSSESSION_NOT_PROVED] = "a member does not show that it has its key",
    [P521_SCHNORR_FROST_CONTRIBUTIONS_CANCEL] = "the contributions of the members cancel each other",
    [P521_SCHNORR_FROST_DEALT_SHARE_DOES_NOT_MATCH] = "the share that a member dealt does not match its contribution",
    [P521_SCHNORR_FROST_TRANSCRIPTS_DIFFER] = "a member did not see the same contributions",
};

const char *p521_schnorr_status_text(p521_schnorr_status status) {
    /* A negative number becomes a large one, past the end of the table too. */
    size_t place = (size_t)status;
    if (place >= sizeof(status_texts) / sizeof(status_texts[0]) || status_texts[place] == NULL) {
        return "unknown status";
    }
    return status_texts[place];
}
