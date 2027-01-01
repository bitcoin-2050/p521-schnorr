/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Any bytes where the modules read what comes from someone else. The sanitizers stop the run on a memory error or
 * an undefined behaviour; the target itself stops it when a rule does not hold: what is refused is left as zeroes,
 * what is read is written back as the same bytes, a secret that is found is the one of its point, and a signature
 * that comes out is accepted.
 *
 * An input: one byte that chooses the reader, then the fields of the structure of this reader, then a message.
 * An input too short for its reader is left out.
 */
#include "p521_schnorr_adaptor.h"
#include "p521_schnorr_bip.h"
#include "p521_schnorr_derivation.h"
#include "p521_schnorr_frost.h"
#include "p521_schnorr_musig2.h"

#include "fuzz_support.h"

#define FUZZ_KEY_BYTES P521_SCHNORR_PUBLIC_KEY_BYTES
#define FUZZ_READER_COUNT 6u

/* What comes after the first byte. */
typedef struct fuzz_input {
    const uint8_t *bytes;
    size_t length;
} fuzz_input;

/* The next bytes of an input, or NULL when there are not enough. */
static const uint8_t *fuzz_take(fuzz_input *input, size_t length) {
    if (input->length < length) {
        return NULL;
    }
    const uint8_t *taken = input->bytes;
    input->bytes += length;
    input->length -= length;
    return taken;
}

static void fuzz_require_signature(const p521_schnorr_public_key *public_key, const fuzz_input *message,
                                   const unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES]) {
    fuzz_require(p521_schnorr_verify(public_key, message->bytes, message->length, signature,
                                     P521_SCHNORR_SIGNATURE_BYTES, NULL) == P521_SCHNORR_OK);
}

static int fuzz_same_key(const p521_schnorr_public_key *left, const p521_schnorr_public_key *right) {
    unsigned char left_bytes[FUZZ_KEY_BYTES];
    unsigned char right_bytes[FUZZ_KEY_BYTES];
    p521_schnorr_public_key_serialize(left, left_bytes);
    p521_schnorr_public_key_serialize(right, right_bytes);
    return memcmp(left_bytes, right_bytes, sizeof(left_bytes)) == 0;
}

/* Reads `count` public keys; returns 0 when one is refused. */
static int fuzz_read_keys(p521_schnorr_public_key *keys, const uint8_t *bytes, size_t count) {
    for (size_t i = 0; i < count; i++) {
        if (p521_schnorr_public_key_parse(&keys[i], &bytes[i * FUZZ_KEY_BYTES], FUZZ_KEY_BYTES, NULL) !=
            P521_SCHNORR_OK) {
            return 0;
        }
    }
    return 1;
}

/* ---- An extended key. */

static void fuzz_extended_keys(const fuzz_input *input) {
    static const uint32_t child_index = 5u;
    unsigned char written[P521_SCHNORR_EXTENDED_KEY_BYTES];
    p521_schnorr_extended_secret_key secret_side;
    if (p521_schnorr_extended_secret_key_parse(&secret_side, input->bytes, input->length, NULL) == P521_SCHNORR_OK) {
        fuzz_require(p521_schnorr_extended_secret_key_serialize(&secret_side, written, NULL) == P521_SCHNORR_OK);
        fuzz_require(memcmp(written, input->bytes, sizeof(written)) == 0);
        (void)p521_schnorr_extended_secret_key_derive(&secret_side, &secret_side, &child_index, 1u, NULL);
    } else {
        fuzz_require(fuzz_is_zero(&secret_side, sizeof(secret_side)));
    }
    p521_schnorr_extended_public_key public_side;
    if (p521_schnorr_extended_public_key_parse(&public_side, input->bytes, input->length, NULL) == P521_SCHNORR_OK) {
        fuzz_require(p521_schnorr_extended_public_key_serialize(&public_side, written, NULL) == P521_SCHNORR_OK);
        fuzz_require(memcmp(written, input->bytes, sizeof(written)) == 0);
        (void)p521_schnorr_extended_public_key_derive(&public_side, &public_side, &child_index, 1u, NULL);
    }
}

/* ---- An adaptor signature: a key, a point, a pre-signature, a signature. */

static void fuzz_adaptor_signatures(fuzz_input *input) {
    const uint8_t *key_bytes = fuzz_take(input, 2u * FUZZ_KEY_BYTES);
    const uint8_t *presignature = fuzz_take(input, P521_SCHNORR_PRESIGNATURE_BYTES);
    const uint8_t *signature = fuzz_take(input, P521_SCHNORR_SIGNATURE_BYTES);
    p521_schnorr_public_key keys[2];
    if (key_bytes == NULL || presignature == NULL || signature == NULL || !fuzz_read_keys(keys, key_bytes, 2u)) {
        return;
    }
    p521_schnorr_status verdict = p521_schnorr_adaptor_verify(&keys[0], input->bytes, input->length, &keys[1],
                                                              presignature, P521_SCHNORR_PRESIGNATURE_BYTES, NULL);
    p521_schnorr_secret_key found;
    p521_schnorr_status extraction = p521_schnorr_adaptor_extract(
        &found, &keys[1], presignature, P521_SCHNORR_PRESIGNATURE_BYTES, signature, P521_SCHNORR_SIGNATURE_BYTES, NULL);
    if (extraction != P521_SCHNORR_OK) {
        fuzz_require(fuzz_is_zero(&found, sizeof(found)));
        return;
    }
    fuzz_require(fuzz_same_key(p521_schnorr_secret_key_public_key(&found), &keys[1]));
    unsigned char completed[P521_SCHNORR_SIGNATURE_BYTES];
    p521_schnorr_status completion = p521_schnorr_adaptor_complete(
        &keys[0], input->bytes, input->length, &found, presignature, P521_SCHNORR_PRESIGNATURE_BYTES, completed, NULL);
    /* The secret that was found completes a good pre-signature, and no other. */
    fuzz_require(completion == verdict);
    if (completion == P521_SCHNORR_OK) {
        fuzz_require(memcmp(completed, signature, sizeof(completed)) == 0);
        fuzz_require_signature(&keys[0], input, completed);
    }
}

/* ---- A joint signature by two members: their keys, their nonces, their shares. */

static void fuzz_joint_signatures(fuzz_input *input) {
    const uint8_t *key_bytes = fuzz_take(input, 2u * FUZZ_KEY_BYTES);
    const uint8_t *public_nonces = fuzz_take(input, 2u * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES);
    const uint8_t *shares = fuzz_take(input, 2u * P521_SCHNORR_MUSIG_SHARE_BYTES);
    p521_schnorr_public_key keys[2];
    p521_schnorr_musig_group group;
    if (key_bytes == NULL || public_nonces == NULL || shares == NULL || !fuzz_read_keys(keys, key_bytes, 2u) ||
        p521_schnorr_musig_group_from_keys(&group, keys, 2u, NULL) != P521_SCHNORR_OK) {
        return;
    }
    p521_schnorr_musig_session session;
    p521_schnorr_status start =
        p521_schnorr_musig_session_start(&session, &group, public_nonces, 2u, input->bytes, input->length, NULL);
    p521_schnorr_status first_share = p521_schnorr_musig_verify_share(&session, 0, shares, NULL);
    p521_schnorr_status second_share =
        p521_schnorr_musig_verify_share(&session, 1u, &shares[P521_SCHNORR_MUSIG_SHARE_BYTES], NULL);
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_schnorr_status combination = p521_schnorr_musig_combine(&session, shares, 2u, signature, NULL);
    if (start != P521_SCHNORR_OK) {
        fuzz_require(first_share == P521_SCHNORR_MUSIG_NOT_READY && combination == P521_SCHNORR_MUSIG_NOT_READY);
    }
    int are_good = first_share == P521_SCHNORR_OK && second_share == P521_SCHNORR_OK;
    fuzz_require((combination == P521_SCHNORR_OK) == are_good);
    if (are_good) {
        fuzz_require_signature(p521_schnorr_musig_group_public_key(&group), input, signature);
    } else {
        fuzz_require(fuzz_is_zero(signature, sizeof(signature)));
    }
}

/* ---- A threshold signature by two members: the commitment, a secret share, then for each signer its identifier,
 * its nonce and its share. */

static void fuzz_secret_share(const p521_schnorr_frost_group *group, uint16_t identifier,
                              const uint8_t secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES]) {
    p521_schnorr_frost_key_share key_share;
    p521_schnorr_secret_key secret_key;
    p521_schnorr_public_key public_share;
    p521_schnorr_status acceptance =
        p521_schnorr_frost_key_share_accept(&key_share, group, identifier, secret_share, NULL);
    p521_schnorr_status reading =
        p521_schnorr_secret_key_parse(&secret_key, secret_share, P521_SCHNORR_FROST_SECRET_SHARE_BYTES, NULL);
    p521_schnorr_status public_side = p521_schnorr_frost_public_share(&public_share, group, identifier, NULL);
    int is_the_share = reading == P521_SCHNORR_OK && public_side == P521_SCHNORR_OK &&
                       fuzz_same_key(p521_schnorr_secret_key_public_key(&secret_key), &public_share);
    fuzz_require((acceptance == P521_SCHNORR_OK) == is_the_share);
    if (acceptance != P521_SCHNORR_OK) {
        fuzz_require(fuzz_is_zero(&key_share, sizeof(key_share)));
    }
}

static void fuzz_threshold_signatures(fuzz_input *input) {
    const uint8_t *points = fuzz_take(input, 2u * FUZZ_KEY_BYTES);
    const uint8_t *secret_share = fuzz_take(input, P521_SCHNORR_FROST_SECRET_SHARE_BYTES);
    const uint8_t *identifiers = fuzz_take(input, 2u);
    const uint8_t *public_nonces = fuzz_take(input, 2u * P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES);
    const uint8_t *shares = fuzz_take(input, 2u * P521_SCHNORR_FROST_SHARE_BYTES);
    p521_schnorr_public_key commitment[2];
    if (points == NULL || secret_share == NULL || identifiers == NULL || public_nonces == NULL || shares == NULL ||
        !fuzz_read_keys(commitment, points, 2u)) {
        return;
    }
    p521_schnorr_frost_group group;
    fuzz_require(p521_schnorr_frost_group_from_commitment(&group, commitment, 2u, NULL) == P521_SCHNORR_OK);
    fuzz_secret_share(&group, identifiers[0], secret_share);
    p521_schnorr_frost_signer signers[2];
    for (size_t i = 0; i < 2u; i++) {
        signers[i].identifier = identifiers[i];
        memcpy(signers[i].public_nonce, &public_nonces[i * P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES],
               P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES);
    }
    p521_schnorr_frost_session session;
    (void)p521_schnorr_frost_session_start(&session, &group, signers, 2u, input->bytes, input->length, NULL);
    int are_good =
        p521_schnorr_frost_verify_share(&session, 0, shares, NULL) == P521_SCHNORR_OK &&
        p521_schnorr_frost_verify_share(&session, 1u, &shares[P521_SCHNORR_FROST_SHARE_BYTES], NULL) == P521_SCHNORR_OK;
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_schnorr_status combination = p521_schnorr_frost_combine(&session, shares, 2u, signature, NULL);
    if (combination == P521_SCHNORR_OK) {
        fuzz_require_signature(&commitment[0], input, signature);
    } else {
        fuzz_require(!are_good && fuzz_is_zero(signature, sizeof(signature)));
    }
}

/* ---- A key created together by two members: the terms, their commitments and proofs, then what the first one
 * receives. */

static void fuzz_key_creations(fuzz_input *input) {
    const uint8_t *context = fuzz_take(input, P521_SCHNORR_FROST_CONTEXT_BYTES);
    const uint8_t *points = fuzz_take(input, 4u * FUZZ_KEY_BYTES);
    const uint8_t *proofs = fuzz_take(input, 2u * P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES);
    const uint8_t *dealt_shares = fuzz_take(input, 2u * P521_SCHNORR_FROST_SECRET_SHARE_BYTES);
    p521_schnorr_public_key commitments[4];
    if (context == NULL || points == NULL || proofs == NULL || dealt_shares == NULL ||
        !fuzz_read_keys(commitments, points, 4u)) {
        return;
    }
    p521_schnorr_frost_creation_terms terms = {{0}, 2u, 2u};
    memcpy(terms.context, context, sizeof(terms.context));
    p521_schnorr_frost_contribution contributions[2] = {{&commitments[0], {0}}, {&commitments[2], {0}}};
    for (size_t i = 0; i < 2u; i++) {
        memcpy(contributions[i].possession_proof, &proofs[i * P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES],
               P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES);
    }
    p521_schnorr_public_key group_commitment[2];
    p521_schnorr_frost_creation creation;
    p521_schnorr_status start =
        p521_schnorr_frost_creation_start(&creation, &terms, contributions, group_commitment, NULL);
    unsigned char transcripts[2u * P521_SCHNORR_FROST_TRANSCRIPT_BYTES];
    p521_schnorr_frost_creation_transcript(&creation, transcripts);
    p521_schnorr_frost_creation_transcript(&creation, &transcripts[P521_SCHNORR_FROST_TRANSCRIPT_BYTES]);
    p521_schnorr_frost_key_share key_share;
    p521_schnorr_status end =
        p521_schnorr_frost_creation_finish(&key_share, &creation, 1u, dealt_shares, transcripts, NULL);
    if (end != P521_SCHNORR_OK) {
        fuzz_require(fuzz_is_zero(&key_share, sizeof(key_share)));
    } else {
        fuzz_require(start == P521_SCHNORR_OK && p521_schnorr_frost_key_share_identifier(&key_share) == 1u);
    }
}

/* ---- The format of the draft BIP: a public key, a signature, a secret key, then the message. */

static void fuzz_bip(fuzz_input *input) {
    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {0};
    const uint8_t *key_bytes = fuzz_take(input, FUZZ_KEY_BYTES);
    const uint8_t *signature = fuzz_take(input, P521_SCHNORR_SIGNATURE_BYTES);
    const uint8_t *secret_bytes = fuzz_take(input, P521_SCHNORR_SECRET_KEY_BYTES);
    if (key_bytes == NULL || signature == NULL || secret_bytes == NULL) {
        return;
    }
    p521_schnorr_public_key public_key;
    if (p521_schnorr_bip_public_key_parse(&public_key, key_bytes, FUZZ_KEY_BYTES, NULL) == P521_SCHNORR_OK) {
        unsigned char written[FUZZ_KEY_BYTES];
        p521_schnorr_bip_public_key_serialize(&public_key, written);
        fuzz_require(memcmp(written, key_bytes, sizeof(written)) == 0);
        (void)p521_schnorr_bip_verify(&public_key, input->bytes, input->length, signature, P521_SCHNORR_SIGNATURE_BYTES,
                                      NULL);
    } else {
        fuzz_require(fuzz_is_refused_key(&public_key));
    }
    p521_schnorr_secret_key secret_key;
    if (p521_schnorr_bip_secret_key_parse(&secret_key, secret_bytes, P521_SCHNORR_SECRET_KEY_BYTES, NULL) !=
        P521_SCHNORR_OK) {
        fuzz_require(fuzz_is_zero(&secret_key, sizeof(secret_key)));
        return;
    }
    unsigned char made[P521_SCHNORR_SIGNATURE_BYTES];
    fuzz_require(p521_schnorr_bip_sign(&secret_key, input->bytes, input->length, auxiliary, made, NULL) ==
                 P521_SCHNORR_OK);
    fuzz_require(p521_schnorr_bip_verify(p521_schnorr_secret_key_public_key(&secret_key), input->bytes, input->length,
                                         made, sizeof(made), NULL) == P521_SCHNORR_OK);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size == 0) {
        return 0;
    }
    fuzz_input input = {&data[1], size - 1u};
    switch (data[0] % FUZZ_READER_COUNT) {
    case 0:
        fuzz_extended_keys(&input);
        break;
    case 1:
        fuzz_adaptor_signatures(&input);
        break;
    case 2:
        fuzz_joint_signatures(&input);
        break;
    case 3:
        fuzz_threshold_signatures(&input);
        break;
    case 4:
        fuzz_key_creations(&input);
        break;
    default:
        fuzz_bip(&input);
        break;
    }
    return 0;
}
