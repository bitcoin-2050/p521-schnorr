/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Make a key, sign a message, check the signature, then change one bit of it.
 *
 *   cc -std=c99 -O2 -Iinclude examples/sign_and_verify.c src/p521_schnorr.c -o sign_and_verify
 */
/* rand_s on Windows, for random_bytes.h. */
#define _CRT_RAND_S

#include <stdio.h>
#include <stdlib.h>

#include "p521_schnorr.h"
#include "random_secret_key.h"

static const unsigned char message[] = "a message to sign";
#define MESSAGE_LENGTH (sizeof(message) - 1u)

/* Signs with 32 bytes drawn for this signature alone. Returns 1, or 0 when there is no signature. */
static int sign_message(const p521_schnorr_secret_key *secret_key,
                        unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES]) {
    unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES];
    if (!random_bytes(auxiliary, sizeof(auxiliary))) {
        fprintf(stderr, "the system gave no random bytes\n");
        return 0;
    }
    p521_schnorr_status status = p521_schnorr_sign(secret_key, message, MESSAGE_LENGTH, auxiliary, signature, NULL);
    if (status != P521_SCHNORR_OK) {
        fprintf(stderr, "the message could not be signed: status %d\n", (int)status);
        return 0;
    }
    return 1;
}

int main(void) {
    p521_schnorr_secret_key secret_key;
    if (!make_secret_key(&secret_key)) {
        return EXIT_FAILURE;
    }
    unsigned char public_key_bytes[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(p521_schnorr_secret_key_public_key(&secret_key), public_key_bytes);

    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    int is_signed = sign_message(&secret_key, signature);
    /* Whatever the answer: the key has no more use. */
    p521_schnorr_secret_key_clear(&secret_key);
    if (!is_signed) {
        return EXIT_FAILURE;
    }
    printf("signed: %d bytes\n", P521_SCHNORR_SIGNATURE_BYTES);

    /* What the other side does, with the 66 bytes of the key and the 131 of the signature. */
    p521_schnorr_public_key public_key;
    p521_schnorr_status status =
        p521_schnorr_public_key_parse(&public_key, public_key_bytes, sizeof(public_key_bytes), NULL);
    if (status == P521_SCHNORR_OK) {
        status = p521_schnorr_verify(&public_key, message, MESSAGE_LENGTH, signature, sizeof(signature), NULL);
    }
    if (status != P521_SCHNORR_OK) {
        fprintf(stderr, "a good signature was refused: status %d\n", (int)status);
        return EXIT_FAILURE;
    }
    printf("checked: the signature is valid\n");

    signature[sizeof(signature) - 1u] ^= 1u;
    status = p521_schnorr_verify(&public_key, message, MESSAGE_LENGTH, signature, sizeof(signature), NULL);
    if (status != P521_SCHNORR_EQUATION_FAILS) {
        fprintf(stderr, "a changed signature was not refused as it should be: status %d\n", (int)status);
        return EXIT_FAILURE;
    }
    printf("one bit changed: the signature is refused\n");
    return EXIT_SUCCESS;
}
