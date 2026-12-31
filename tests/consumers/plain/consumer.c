/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* Reads a public key that is not one, and prints why it is refused. */
#include <p521_schnorr.h>
#include <p521_schnorr_status_text.h>
#include <stdio.h>

int main(void) {
    const unsigned char bytes[P521_SCHNORR_PUBLIC_KEY_BYTES] = {0};
    p521_schnorr_public_key public_key;
    p521_schnorr_status status = p521_schnorr_public_key_parse(&public_key, bytes, 0, NULL);
    printf("%s\n", p521_schnorr_status_text(status));
    return status == P521_SCHNORR_PUBLIC_KEY_WRONG_LENGTH ? 0 : 1;
}
