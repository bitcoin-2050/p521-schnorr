/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The text of a refusal: the name of its status in lower case, with the values it carries.
 */
#ifndef DIFFERENTIAL_STATUS_NAMES_H
#define DIFFERENTIAL_STATUS_NAMES_H

#include <stdio.h>

#include "p521_schnorr.h"
#include "protocol.h"

/* The kebab-case name of a status. */
static const char *p521_status_name(p521_schnorr_status status) {
    switch (status) {
    case P521_SCHNORR_OK:
        return "ok";
    case P521_SCHNORR_PUBLIC_KEY_WRONG_LENGTH:
        return "public-key-wrong-length";
    case P521_SCHNORR_PUBLIC_KEY_RESERVED_BITS_SET:
        return "public-key-reserved-bits-set";
    case P521_SCHNORR_PUBLIC_KEY_COORDINATE_NOT_BELOW_PRIME:
        return "public-key-coordinate-not-below-prime";
    case P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE:
        return "public-key-not-on-curve";
    case P521_SCHNORR_SIGNATURE_WRONG_LENGTH:
        return "signature-wrong-length";
    case P521_SCHNORR_SIGNATURE_RESERVED_BITS_SET:
        return "signature-reserved-bits-set";
    case P521_SCHNORR_NONCE_COORDINATE_NOT_BELOW_PRIME:
        return "nonce-coordinate-not-below-prime";
    case P521_SCHNORR_RESPONSE_NOT_BELOW_ORDER:
        return "response-not-below-order";
    case P521_SCHNORR_NONCE_NOT_ON_CURVE:
        return "nonce-not-on-curve";
    case P521_SCHNORR_EQUATION_FAILS:
        return "equation-fails";
    case P521_SCHNORR_SECRET_KEY_WRONG_LENGTH:
        return "secret-key-wrong-length";
    case P521_SCHNORR_SECRET_KEY_NOT_BELOW_ORDER:
        return "secret-key-not-below-order";
    case P521_SCHNORR_SECRET_KEY_WRONG_FIRST_BYTE:
        return "secret-key-wrong-first-byte";
    case P521_SCHNORR_SIGN_MESSAGE_TOO_LONG:
        return "sign-message-too-long";
    case P521_SCHNORR_SECRET_KEY_ZERO:
        return "secret-key-zero";
    case P521_SCHNORR_SIGN_NONCE_IS_ZERO:
        return "sign-nonce-is-zero";
    case P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED:
        return "sign-self-verification-failed";
    case P521_SCHNORR_COMPUTATION_FAULT:
        return "computation-fault";
    case P521_SCHNORR_BATCH_EMPTY:
        return "batch-empty";
    case P521_SCHNORR_BATCH_INVALID_SIGNATURE:
        return "batch-invalid-signature";
    case P521_SCHNORR_BATCH_WEIGHT_SOURCE_FAILED:
        return "batch-weight-source-failed";
    case P521_SCHNORR_BATCH_WEIGHT_OUT_OF_RANGE:
        return "batch-weight-out-of-range";
    case P521_SCHNORR_BATCH_SCRATCH_TOO_SMALL:
        return "batch-scratch-too-small";
    case P521_SCHNORR_BATCH_SCRATCH_MISALIGNED:
        return "batch-scratch-misaligned";
    case P521_SCHNORR_TWEAK_NOT_BELOW_ORDER:
        return "tweak-not-below-order";
    case P521_SCHNORR_TWEAK_ZERO:
        return "tweak-zero";
    case P521_SCHNORR_TWEAK_CANCELS_THE_KEY:
        return "tweak-cancels-the-key";
    case P521_SCHNORR_COMMITMENT_DOES_NOT_MATCH:
        return "commitment-does-not-match";
    case P521_SCHNORR_SEED_WRONG_LENGTH:
        return "seed-wrong-length";
    case P521_SCHNORR_HARDENED_FROM_A_PUBLIC_KEY:
        return "hardened-from-a-public-key";
    case P521_SCHNORR_DERIVATION_TOO_DEEP:
        return "derivation-too-deep";
    case P521_SCHNORR_DERIVED_KEY_IS_ZERO:
        return "derived-key-is-zero";
    case P521_SCHNORR_EXTENDED_KEY_WRONG_LENGTH:
        return "extended-key-wrong-length";
    case P521_SCHNORR_EXTENDED_KEY_UNKNOWN_FORMAT:
        return "extended-key-unknown-format";
    case P521_SCHNORR_EXTENDED_KEY_WRONG_KIND:
        return "extended-key-wrong-kind";
    case P521_SCHNORR_EXTENDED_KEY_ROOT_WITH_A_PARENT:
        return "extended-key-root-with-a-parent";
    case P521_SCHNORR_MUSIG_TOO_FEW_MEMBERS:
        return "musig-too-few-members";
    case P521_SCHNORR_MUSIG_DUPLICATE_KEY:
        return "musig-duplicate-key";
    case P521_SCHNORR_MUSIG_KEYS_CANCEL:
        return "musig-keys-cancel";
    case P521_SCHNORR_MUSIG_NOT_A_MEMBER:
        return "musig-not-a-member";
    case P521_SCHNORR_MUSIG_NONCE_ALREADY_USED:
        return "musig-nonce-already-used";
    case P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_KEY:
        return "musig-nonce-of-another-key";
    case P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_GROUP:
        return "musig-nonce-of-another-group";
    case P521_SCHNORR_MUSIG_NONCE_OF_ANOTHER_MESSAGE:
        return "musig-nonce-of-another-message";
    case P521_SCHNORR_MUSIG_NONCE_NOT_IN_THE_SESSION:
        return "musig-nonce-not-in-the-session";
    case P521_SCHNORR_MUSIG_WRONG_COUNT:
        return "musig-wrong-count";
    case P521_SCHNORR_MUSIG_PUBLIC_NONCE_RESERVED_BITS_SET:
        return "musig-public-nonce-reserved-bits-set";
    case P521_SCHNORR_MUSIG_PUBLIC_NONCE_COORDINATE_NOT_BELOW_PRIME:
        return "musig-public-nonce-coordinate-not-below-prime";
    case P521_SCHNORR_MUSIG_PUBLIC_NONCE_NOT_ON_CURVE:
        return "musig-public-nonce-not-on-curve";
    case P521_SCHNORR_MUSIG_DUPLICATE_PUBLIC_NONCE:
        return "musig-duplicate-public-nonce";
    case P521_SCHNORR_MUSIG_NONCES_CANCEL:
        return "musig-nonces-cancel";
    case P521_SCHNORR_MUSIG_SHARE_NOT_BELOW_ORDER:
        return "musig-share-not-below-order";
    case P521_SCHNORR_MUSIG_SHARE_INVALID:
        return "musig-share-invalid";
    case P521_SCHNORR_MUSIG_NO_SUCH_MEMBER:
        return "musig-no-such-member";
    case P521_SCHNORR_MUSIG_FRESH_BYTES_ARE_ZERO:
        return "musig-fresh-bytes-are-zero";
    case P521_SCHNORR_MUSIG_NOT_READY:
        return "musig-not-ready";
    case P521_SCHNORR_PRESIGNATURE_WRONG_LENGTH:
        return "presignature-wrong-length";
    case P521_SCHNORR_PRESIGNATURE_RESERVED_BITS_SET:
        return "presignature-reserved-bits-set";
    case P521_SCHNORR_PRESIGNATURE_COORDINATE_NOT_BELOW_PRIME:
        return "presignature-coordinate-not-below-prime";
    case P521_SCHNORR_PRESIGNATURE_RESPONSE_NOT_BELOW_ORDER:
        return "presignature-response-not-below-order";
    case P521_SCHNORR_PRESIGNATURE_NOT_ON_CURVE:
        return "presignature-not-on-curve";
    case P521_SCHNORR_PRESIGNATURE_WITHOUT_A_NONCE:
        return "presignature-without-a-nonce";
    case P521_SCHNORR_PRESIGNATURE_EQUATION_FAILS:
        return "presignature-equation-fails";
    case P521_SCHNORR_PRESIGNATURE_OF_ANOTHER_SIGNATURE:
        return "presignature-of-another-signature";
    case P521_SCHNORR_ADAPTOR_SECRET_NOT_FOUND:
        return "adaptor-secret-not-found";
    case P521_SCHNORR_FROST_BAD_THRESHOLD:
        return "frost-bad-threshold";
    case P521_SCHNORR_FROST_IDENTIFIER_ZERO:
        return "frost-identifier-zero";
    case P521_SCHNORR_FROST_SECRET_SHARE_NOT_BELOW_ORDER:
        return "frost-secret-share-not-below-order";
    case P521_SCHNORR_FROST_SECRET_SHARE_IS_ZERO:
        return "frost-secret-share-is-zero";
    case P521_SCHNORR_FROST_SECRET_SHARE_DOES_NOT_MATCH:
        return "frost-secret-share-does-not-match";
    case P521_SCHNORR_FROST_NOT_READY:
        return "frost-not-ready";
    case P521_SCHNORR_FROST_FRESH_BYTES_ARE_BAD:
        return "frost-fresh-bytes-are-bad";
    case P521_SCHNORR_FROST_NOT_ENOUGH_SIGNERS:
        return "frost-not-enough-signers";
    case P521_SCHNORR_FROST_SIGNERS_OUT_OF_ORDER:
        return "frost-signers-out-of-order";
    case P521_SCHNORR_FROST_PUBLIC_NONCE_RESERVED_BITS_SET:
        return "frost-public-nonce-reserved-bits-set";
    case P521_SCHNORR_FROST_PUBLIC_NONCE_COORDINATE_NOT_BELOW_PRIME:
        return "frost-public-nonce-coordinate-not-below-prime";
    case P521_SCHNORR_FROST_PUBLIC_NONCE_NOT_ON_CURVE:
        return "frost-public-nonce-not-on-curve";
    case P521_SCHNORR_FROST_NONCES_CANCEL:
        return "frost-nonces-cancel";
    case P521_SCHNORR_FROST_NONCE_ALREADY_USED:
        return "frost-nonce-already-used";
    case P521_SCHNORR_FROST_NONCE_OF_ANOTHER_SHARE:
        return "frost-nonce-of-another-share";
    case P521_SCHNORR_FROST_SHARE_OF_ANOTHER_GROUP:
        return "frost-share-of-another-group";
    case P521_SCHNORR_FROST_NOT_A_SIGNER:
        return "frost-not-a-signer";
    case P521_SCHNORR_FROST_NONCE_NOT_IN_THE_SESSION:
        return "frost-nonce-not-in-the-session";
    case P521_SCHNORR_FROST_WRONG_COUNT:
        return "frost-wrong-count";
    case P521_SCHNORR_FROST_SHARE_NOT_BELOW_ORDER:
        return "frost-share-not-below-order";
    case P521_SCHNORR_FROST_SHARE_INVALID:
        return "frost-share-invalid";
    case P521_SCHNORR_FROST_NO_SUCH_SIGNER:
        return "frost-no-such-signer";
    case P521_SCHNORR_FROST_BAD_MEMBER_COUNT:
        return "frost-bad-member-count";
    case P521_SCHNORR_FROST_NO_SUCH_MEMBER:
        return "frost-no-such-member";
    case P521_SCHNORR_FROST_POSSESSION_NOT_PROVED:
        return "frost-possession-not-proved";
    case P521_SCHNORR_FROST_CONTRIBUTIONS_CANCEL:
        return "frost-contributions-cancel";
    case P521_SCHNORR_FROST_DEALT_SHARE_DOES_NOT_MATCH:
        return "frost-dealt-share-does-not-match";
    case P521_SCHNORR_FROST_TRANSCRIPTS_DIFFER:
        return "frost-transcripts-differ";
    }
    return "unknown-status";
}

/* Whether a status carries a length. */
static int p521_status_has_length(p521_schnorr_status status) {
    return status == P521_SCHNORR_PUBLIC_KEY_WRONG_LENGTH || status == P521_SCHNORR_SIGNATURE_WRONG_LENGTH ||
           status == P521_SCHNORR_SECRET_KEY_WRONG_LENGTH || status == P521_SCHNORR_SEED_WRONG_LENGTH ||
           status == P521_SCHNORR_EXTENDED_KEY_WRONG_LENGTH || status == P521_SCHNORR_PRESIGNATURE_WRONG_LENGTH ||
           status == P521_SCHNORR_SIGN_MESSAGE_TOO_LONG;
}

/* Whether a status carries a first byte. */
static int p521_status_has_first_byte(p521_schnorr_status status) {
    return status == P521_SCHNORR_PUBLIC_KEY_RESERVED_BITS_SET || status == P521_SCHNORR_SIGNATURE_RESERVED_BITS_SET ||
           status == P521_SCHNORR_EXTENDED_KEY_WRONG_KIND || status == P521_SCHNORR_SECRET_KEY_WRONG_FIRST_BYTE ||
           status == P521_SCHNORR_MUSIG_PUBLIC_NONCE_RESERVED_BITS_SET ||
           status == P521_SCHNORR_PRESIGNATURE_RESERVED_BITS_SET ||
           status == P521_SCHNORR_FROST_PUBLIC_NONCE_RESERVED_BITS_SET;
}

/* Whether a status of the joint signatures names a member, or a count. */
static int p521_musig_status_has_index(p521_schnorr_status status) {
    switch (status) {
    case P521_SCHNORR_MUSIG_DUPLICATE_KEY:
    case P521_SCHNORR_MUSIG_WRONG_COUNT:
    case P521_SCHNORR_MUSIG_PUBLIC_NONCE_RESERVED_BITS_SET:
    case P521_SCHNORR_MUSIG_PUBLIC_NONCE_COORDINATE_NOT_BELOW_PRIME:
    case P521_SCHNORR_MUSIG_PUBLIC_NONCE_NOT_ON_CURVE:
    case P521_SCHNORR_MUSIG_DUPLICATE_PUBLIC_NONCE:
    case P521_SCHNORR_MUSIG_SHARE_NOT_BELOW_ORDER:
    case P521_SCHNORR_MUSIG_SHARE_INVALID:
    case P521_SCHNORR_MUSIG_NO_SUCH_MEMBER:
        return 1;
    default:
        return 0;
    }
}

/* Whether a status of the threshold signatures names a signer, or a count. A zero identifier has a place only in a
 * list: the oracle leaves it out. */
static int p521_frost_status_has_index(p521_schnorr_status status) {
    switch (status) {
    case P521_SCHNORR_FROST_BAD_THRESHOLD:
    case P521_SCHNORR_FROST_NOT_ENOUGH_SIGNERS:
    case P521_SCHNORR_FROST_SIGNERS_OUT_OF_ORDER:
    case P521_SCHNORR_FROST_PUBLIC_NONCE_RESERVED_BITS_SET:
    case P521_SCHNORR_FROST_PUBLIC_NONCE_COORDINATE_NOT_BELOW_PRIME:
    case P521_SCHNORR_FROST_PUBLIC_NONCE_NOT_ON_CURVE:
    case P521_SCHNORR_FROST_WRONG_COUNT:
    case P521_SCHNORR_FROST_SHARE_NOT_BELOW_ORDER:
    case P521_SCHNORR_FROST_SHARE_INVALID:
    case P521_SCHNORR_FROST_NO_SUCH_SIGNER:
    case P521_SCHNORR_FROST_BAD_MEMBER_COUNT:
    case P521_SCHNORR_FROST_POSSESSION_NOT_PROVED:
    case P521_SCHNORR_FROST_CONTRIBUTIONS_CANCEL:
    case P521_SCHNORR_FROST_DEALT_SHARE_DOES_NOT_MATCH:
    case P521_SCHNORR_FROST_TRANSCRIPTS_DIFFER:
        return 1;
    default:
        return 0;
    }
}

/* Whether a status names a place: of a signature in a batch, of an index in a path, or of a member. */
static int p521_status_has_index(p521_schnorr_status status) {
    return status == P521_SCHNORR_BATCH_INVALID_SIGNATURE || status == P521_SCHNORR_BATCH_WEIGHT_SOURCE_FAILED ||
           status == P521_SCHNORR_BATCH_WEIGHT_OUT_OF_RANGE || status == P521_SCHNORR_HARDENED_FROM_A_PUBLIC_KEY ||
           status == P521_SCHNORR_DERIVATION_TOO_DEEP || status == P521_SCHNORR_DERIVED_KEY_IS_ZERO ||
           p521_musig_status_has_index(status) || p521_frost_status_has_index(status);
}

/* Answers what a function of the library returned. */
static void p521_answer_status(p521_schnorr_status status, const p521_schnorr_error_detail *detail) {
    if (status == P521_SCHNORR_OK) {
        printf("ok\n");
        return;
    }
    printf("error %s", p521_status_name(status));
    if (p521_status_has_index(status)) {
        printf(" index=%zu", detail->index);
    }
    const char *prefix = "";
    p521_schnorr_status described = status;
    if (detail->cause != P521_SCHNORR_OK) {
        printf(" cause=%s", p521_status_name(detail->cause));
        prefix = "cause_";
        described = detail->cause;
    }
    if (p521_status_has_length(described)) {
        printf(" %slength=%zu", prefix, detail->length_bytes);
    }
    if (p521_status_has_first_byte(described)) {
        printf(" %sfirst_byte=%u", prefix, (unsigned)detail->first_byte);
    }
    printf("\n");
}

/* Answers bytes that were made, or why they were not. */
static void p521_answer_made_bytes(p521_schnorr_status status, const unsigned char *bytes, size_t length,
                                   const p521_schnorr_error_detail *detail) {
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, detail);
        return;
    }
    oracle_answer_bytes(bytes, length);
}

#endif
