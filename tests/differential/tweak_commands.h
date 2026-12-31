/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The commands of the tweaks. A secret key is answered by its public key and by a signature of no byte
 * made with it: the signature is the same only if the secret is.
 *
 *   p521-tweak-commit-public <internal key> <data>               ok <committed key>
 *   p521-tweak-commit-secret <internal secret> <data>            ok <committed key> <signature>
 *   p521-tweak-verify <committed key> <internal key> <data>      ok
 *   p521-tweak-raw-public <public key> <tweak>                   ok <tweaked key>
 *   p521-tweak-raw-secret <secret> <tweak>                       ok <tweaked key> <signature>
 *
 * Included by commands.h, after the functions that read the keys.
 */
#ifndef DIFFERENTIAL_TWEAK_COMMANDS_H
#define DIFFERENTIAL_TWEAK_COMMANDS_H

static void p521_answer_public_key(const p521_schnorr_public_key *public_key) {
    unsigned char encoding[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(public_key, encoding);
    printf("ok");
    oracle_write_hex_field(encoding, sizeof(encoding));
    printf("\n");
}

static void p521_answer_secret_key(const p521_schnorr_secret_key *secret_key) {
    static const unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {0};
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_sign(secret_key, NULL, 0, auxiliary, signature, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return;
    }
    unsigned char encoding[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(p521_schnorr_secret_key_public_key(secret_key), encoding);
    printf("ok");
    oracle_write_hex_field(encoding, sizeof(encoding));
    oracle_write_hex_field(signature, sizeof(signature));
    printf("\n");
}

/* The data of a commitment. */
typedef struct p521_oracle_data {
    unsigned char bytes[P521_ORACLE_MAX_MESSAGE_BYTES];
    size_t length;
} p521_oracle_data;

static int p521_oracle_read_data(p521_oracle_data *data, const oracle_request *request, size_t index) {
    return oracle_field_bytes(data->bytes, sizeof(data->bytes), &data->length, request, index);
}

static void p521_command_tweak_commit_public(const oracle_request *request) {
    static p521_oracle_data data;
    p521_schnorr_public_key key;
    if (!oracle_expect_arguments(request, 2u) || !p521_oracle_public_key(&key, request, 1u) ||
        !p521_oracle_read_data(&data, request, 2u)) {
        return;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_public_key_commit(&key, &key, data.bytes, data.length, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return;
    }
    p521_answer_public_key(&key);
}

static void p521_command_tweak_commit_secret(const oracle_request *request) {
    static p521_oracle_data data;
    p521_schnorr_secret_key key;
    if (!oracle_expect_arguments(request, 2u) || !p521_oracle_secret_key(&key, request, 1u) ||
        !p521_oracle_read_data(&data, request, 2u)) {
        return;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_secret_key_commit(&key, &key, data.bytes, data.length, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return;
    }
    p521_answer_secret_key(&key);
}

static void p521_command_tweak_verify(const oracle_request *request) {
    static p521_oracle_data data;
    p521_schnorr_public_key committed_key;
    p521_schnorr_public_key internal_key;
    if (!oracle_expect_arguments(request, 3u) || !p521_oracle_public_key(&committed_key, request, 1u) ||
        !p521_oracle_public_key(&internal_key, request, 2u) || !p521_oracle_read_data(&data, request, 3u)) {
        return;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status =
        p521_schnorr_commitment_verify(&committed_key, &internal_key, data.bytes, data.length, &detail);
    p521_answer_status(status, &detail);
}

static void p521_command_tweak_raw_public(const oracle_request *request) {
    unsigned char tweak[P521_SCHNORR_TWEAK_BYTES];
    p521_schnorr_public_key key;
    if (!oracle_expect_arguments(request, 2u) || !p521_oracle_public_key(&key, request, 1u) ||
        !oracle_field_exact_bytes(tweak, sizeof(tweak), request, 2u)) {
        return;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_public_key_add_raw_tweak(&key, &key, tweak, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return;
    }
    p521_answer_public_key(&key);
}

static void p521_command_tweak_raw_secret(const oracle_request *request) {
    unsigned char tweak[P521_SCHNORR_TWEAK_BYTES];
    p521_schnorr_secret_key key;
    if (!oracle_expect_arguments(request, 2u) || !p521_oracle_secret_key(&key, request, 1u) ||
        !oracle_field_exact_bytes(tweak, sizeof(tweak), request, 2u)) {
        return;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_secret_key_add_raw_tweak(&key, &key, tweak, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return;
    }
    p521_answer_secret_key(&key);
}

#endif
