/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The verification of a signature that a module has just made or joined, from its bytes: the modules
 * that join the nonces of several signers hold R as bytes only. A signature made by one signer is
 * checked on its own point instead (p521_check_own_signature).
 */
#ifndef P521_MODULE_OWN_SIGNATURE_H
#define P521_MODULE_OWN_SIGNATURE_H

#include "../verify.h"

/* Verifies a signature just made, under the public key of its signer, whose bytes are written again from its point as
 * p521_check_own_signature does. */
static p521_schnorr_status p521_verify_own_signature(p521_decoded_signature *made,
                                                     const p521_schnorr_public_key *public_key,
                                                     const p521_byte_span *message) {
    p521_affine_point key_point;
    if (!p521_public_key_point(&key_point, public_key)) {
        return P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE;
    }
    unsigned char key_encoding[P521_POINT_BYTES];
    p521_encode_point(key_encoding, &key_point);
    return p521_verify_parts(made, &key_point, key_encoding, message);
}

#endif
