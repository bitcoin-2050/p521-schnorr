/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Any bytes as a key, a message and a signature. The sanitizers stop the run on a memory error or an
 * undefined behaviour; the target itself stops it when one of these does not hold:
 * - a key that is read is written back as the same bytes; one that is refused is left as zeroes;
 * - a signature that is accepted is refused for another message, and a batch of 64 copies of it gives
 *   the same verdict as the signature alone;
 * - a secret key that is read signs, and its signature is accepted.
 *
 * An input: one byte (its low bit chooses between verifying and signing), 66 bytes of a key, one
 * byte of message length, the message, then the signature.
 */
#include "p521_schnorr.h"

#include "fuzz_support.h"

#define FUZZ_KEY_BYTES 66u
#define FUZZ_HEADER_BYTES (1u + FUZZ_KEY_BYTES + 1u)
#define FUZZ_BATCH_SIZE 64u

/* The parts of an input. */
typedef struct fuzz_input {
    const uint8_t *key;
    const uint8_t *message;
    size_t message_length;
    const uint8_t *signature;
    size_t signature_length;
} fuzz_input;

/* Weights that change with each draw. A real verifier takes them from the system. */
static int fuzz_draw_weight(void *context, unsigned char weight[P521_SCHNORR_WEIGHT_BYTES]) {
    uint64_t *state = (uint64_t *)context;
    for (size_t i = 0; i < P521_SCHNORR_WEIGHT_BYTES; i++) {
        *state = *state * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
        weight[i] = (unsigned char)(*state >> 56);
    }
    return 1;
}

/* The same signature many times, as a batch large enough for the equation. */
static p521_schnorr_status fuzz_verify_batch(const p521_schnorr_public_key *public_key, const fuzz_input *input,
                                             p521_schnorr_error_detail *detail) {
    static uint64_t scratch[64u * 1024u];
    p521_schnorr_batch_item items[FUZZ_BATCH_SIZE];
    for (size_t i = 0; i < FUZZ_BATCH_SIZE; i++) {
        items[i].public_key = public_key;
        items[i].message = input->message;
        items[i].message_length_bytes = input->message_length;
        items[i].signature = input->signature;
        items[i].signature_length_bytes = input->signature_length;
    }
    uint64_t state = input->message_length;
    return p521_schnorr_verify_batch(items, FUZZ_BATCH_SIZE, fuzz_draw_weight, &state, scratch, sizeof(scratch),
                                     detail);
}

static void fuzz_verifying(const fuzz_input *input) {
    p521_schnorr_public_key public_key;
    if (p521_schnorr_public_key_parse(&public_key, input->key, FUZZ_KEY_BYTES, NULL) != P521_SCHNORR_OK) {
        fuzz_require(fuzz_is_zero(public_key.internal_encoding, sizeof(public_key.internal_encoding)));
        fuzz_require(p521_schnorr_verify(&public_key, input->message, input->message_length, input->signature,
                                         input->signature_length, NULL) == P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE);
        return;
    }
    unsigned char written_key[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(&public_key, written_key);
    fuzz_require(memcmp(written_key, input->key, FUZZ_KEY_BYTES) == 0);

    p521_schnorr_error_detail detail;
    p521_schnorr_status verdict = p521_schnorr_verify(&public_key, input->message, input->message_length,
                                                      input->signature, input->signature_length, &detail);
    p521_schnorr_error_detail batch_detail;
    p521_schnorr_status batch_verdict = fuzz_verify_batch(&public_key, input, &batch_detail);
    if (verdict == P521_SCHNORR_OK) {
        fuzz_require(batch_verdict == P521_SCHNORR_OK);
        static const unsigned char other_message[] = "a message no input holds, longer than its 255 bytes would "
                                                     "allow it to be by chance";
        fuzz_require(p521_schnorr_verify(&public_key, other_message, sizeof(other_message), input->signature,
                                         input->signature_length, NULL) == P521_SCHNORR_EQUATION_FAILS);
        return;
    }
    fuzz_require(batch_verdict == P521_SCHNORR_BATCH_INVALID_SIGNATURE);
    fuzz_require(batch_detail.index == 0 && batch_detail.cause == verdict);
    fuzz_require(batch_detail.length_bytes == detail.length_bytes && batch_detail.first_byte == detail.first_byte);
}

static void fuzz_signing(const fuzz_input *input) {
    p521_schnorr_secret_key secret_key;
    if (p521_schnorr_secret_key_parse(&secret_key, input->key, FUZZ_KEY_BYTES, NULL) != P521_SCHNORR_OK) {
        fuzz_require(fuzz_is_zero(&secret_key, sizeof(secret_key)));
        return;
    }
    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {0};
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    fuzz_require(p521_schnorr_sign(&secret_key, input->message, input->message_length, auxiliary, signature, NULL) ==
                 P521_SCHNORR_OK);
    fuzz_require(p521_schnorr_verify(p521_schnorr_secret_key_public_key(&secret_key), input->message,
                                     input->message_length, signature, sizeof(signature), NULL) == P521_SCHNORR_OK);
    p521_schnorr_secret_key_clear(&secret_key);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < FUZZ_HEADER_BYTES || size - FUZZ_HEADER_BYTES < data[FUZZ_HEADER_BYTES - 1u]) {
        return 0;
    }
    fuzz_input input;
    input.key = &data[1];
    input.message_length = data[FUZZ_HEADER_BYTES - 1u];
    input.message = &data[FUZZ_HEADER_BYTES];
    input.signature = &data[FUZZ_HEADER_BYTES + input.message_length];
    input.signature_length = size - FUZZ_HEADER_BYTES - input.message_length;
    if ((data[0] & 1u) == 0) {
        fuzz_verifying(&input);
    } else {
        fuzz_signing(&input);
    }
    return 0;
}
