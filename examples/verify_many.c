/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Check 200 signatures at once, then find the one that was changed.
 *
 *   cc -std=c99 -O2 -Iinclude examples/verify_many.c src/p521_schnorr.c -o verify_many
 */
/* rand_s on Windows, for random_bytes.h. */
#define _CRT_RAND_S

#include <stdio.h>
#include <stdlib.h>

#include "p521_schnorr.h"
#include "random_secret_key.h"

#define SIGNATURE_COUNT 200u
#define MESSAGE_BYTES 32u

/* One message and its signature: what a verifier has. */
typedef struct signed_message {
    p521_schnorr_public_key public_key;
    unsigned char message[MESSAGE_BYTES];
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
} signed_message;

/* The weights of the batch: fresh bytes from the system each time. */
static int draw_weight(void *context, unsigned char weight[P521_SCHNORR_WEIGHT_BYTES]) {
    (void)context;
    return random_bytes(weight, P521_SCHNORR_WEIGHT_BYTES);
}

/* A message drawn at random, signed by a key that signs nothing else. Returns 1, or 0 on a failure. */
static int make_signed_message(signed_message *made) {
    p521_schnorr_secret_key secret_key;
    if (!make_secret_key(&secret_key)) {
        return 0;
    }
    made->public_key = *p521_schnorr_secret_key_public_key(&secret_key);
    unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES];
    int is_signed = random_bytes(made->message, sizeof(made->message)) && random_bytes(auxiliary, sizeof(auxiliary)) &&
                    p521_schnorr_sign(&secret_key, made->message, sizeof(made->message), auxiliary, made->signature,
                                      NULL) == P521_SCHNORR_OK;
    p521_schnorr_secret_key_clear(&secret_key);
    return is_signed;
}

int main(void) {
    static signed_message signed_messages[SIGNATURE_COUNT];
    static p521_schnorr_batch_item items[SIGNATURE_COUNT];
    for (unsigned i = 0; i < SIGNATURE_COUNT; i++) {
        if (!make_signed_message(&signed_messages[i])) {
            fprintf(stderr, "signature %u could not be made\n", i);
            return EXIT_FAILURE;
        }
        items[i].public_key = &signed_messages[i].public_key;
        items[i].message = signed_messages[i].message;
        items[i].message_length_bytes = sizeof(signed_messages[i].message);
        items[i].signature = signed_messages[i].signature;
        items[i].signature_length_bytes = sizeof(signed_messages[i].signature);
    }

    size_t scratch_bytes = p521_schnorr_batch_scratch_bytes(SIGNATURE_COUNT);
    void *scratch = malloc(scratch_bytes);
    if (scratch == NULL) {
        fprintf(stderr, "no memory for %zu bytes\n", scratch_bytes);
        return EXIT_FAILURE;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status =
        p521_schnorr_verify_batch(items, SIGNATURE_COUNT, draw_weight, NULL, scratch, scratch_bytes, &detail);
    printf("%u signatures: %s\n", SIGNATURE_COUNT, status == P521_SCHNORR_OK ? "all valid" : "refused");
    int is_right = status == P521_SCHNORR_OK;

    signed_messages[123].message[0] ^= 1u;
    status = p521_schnorr_verify_batch(items, SIGNATURE_COUNT, draw_weight, NULL, scratch, scratch_bytes, &detail);
    printf("one message changed: signature %zu is refused\n", detail.index);
    is_right = is_right && status == P521_SCHNORR_BATCH_INVALID_SIGNATURE && detail.index == 123u;
    free(scratch);
    return is_right ? EXIT_SUCCESS : EXIT_FAILURE;
}
