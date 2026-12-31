/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* The check of include/p521_schnorr_key_pair.h, by the public functions alone. src/p521_schnorr.c does not need it. */
#include "../include/p521_schnorr_key_pair.h"

#include <string.h>

int p521_schnorr_is_key_pair(const p521_schnorr_secret_key *secret_key, const unsigned char *public_key_bytes,
                             size_t public_key_length_bytes) {
    static const unsigned char zeroes[P521_SCHNORR_PUBLIC_KEY_BYTES] = {0};
    if (public_key_length_bytes != P521_SCHNORR_PUBLIC_KEY_BYTES) {
        return 0;
    }
    unsigned char own_bytes[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(p521_schnorr_secret_key_public_key(secret_key), own_bytes);
    /* A secret key that was refused or cleared has zeroes for its public key. They are also the bytes of a point of
     * the curve, the one whose x is 0: a comparison alone would say that both go together. */
    if (memcmp(own_bytes, zeroes, sizeof(own_bytes)) == 0) {
        return 0;
    }
    return memcmp(own_bytes, public_key_bytes, sizeof(own_bytes)) == 0;
}
