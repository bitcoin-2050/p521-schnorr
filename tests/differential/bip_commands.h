/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The commands of the format of the draft BIP. Keys and signatures are those of this format.
 *
 *   p521-bip-public-key <secret>                          ok <public key>
 *   p521-bip-sign <secret> <auxiliary> <message>          ok <signature>
 *   p521-bip-verify <public key> <message> <signature>    ok
 *
 * Included by commands.h, after the functions that read the fields.
 */
#ifndef DIFFERENTIAL_BIP_COMMANDS_H
#define DIFFERENTIAL_BIP_COMMANDS_H

/* Room for a key or a signature, and for some bytes too many. */
#define P521_BIP_FIELD_CAPACITY 512u

typedef struct p521_bip_field {
    unsigned char bytes[P521_BIP_FIELD_CAPACITY];
    size_t length;
} p521_bip_field;

static int p521_bip_read_field(p521_bip_field *field, const oracle_request *request, size_t index) {
    return oracle_field_bytes(field->bytes, sizeof(field->bytes), &field->length, request, index);
}

static void p521_bip_answer_bytes(const unsigned char *bytes, size_t length) {
    printf("ok");
    oracle_write_hex_field(bytes, length);
    printf("\n");
}

/* Reads the secret key of a request, or answers why it is refused. */
static int p521_bip_oracle_secret_key(p521_schnorr_secret_key *secret_key, const oracle_request *request) {
    p521_bip_field secret;
    if (!p521_bip_read_field(&secret, request, 1u)) {
        return 0;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_bip_secret_key_parse(secret_key, secret.bytes, secret.length, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return 0;
    }
    return 1;
}

static void p521_command_bip_public_key(const oracle_request *request) {
    p521_schnorr_secret_key secret_key;
    if (!oracle_expect_arguments(request, 1u) || !p521_bip_oracle_secret_key(&secret_key, request)) {
        return;
    }
    unsigned char encoding[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_bip_public_key_serialize(p521_schnorr_secret_key_public_key(&secret_key), encoding);
    p521_bip_answer_bytes(encoding, sizeof(encoding));
}

static void p521_command_bip_sign(const oracle_request *request) {
    static p521_oracle_data message;
    p521_bip_field auxiliary;
    p521_schnorr_secret_key secret_key;
    if (!oracle_expect_arguments(request, 3u) || !p521_bip_read_field(&auxiliary, request, 2u) ||
        !p521_oracle_read_data(&message, request, 3u) || !p521_bip_oracle_secret_key(&secret_key, request)) {
        return;
    }
    if (auxiliary.length != P521_SCHNORR_AUXILIARY_BYTES) {
        oracle_bad_request("auxiliary-length");
        return;
    }
    p521_schnorr_error_detail detail;
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_schnorr_status status =
        p521_schnorr_bip_sign(&secret_key, message.bytes, message.length, auxiliary.bytes, signature, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return;
    }
    p521_bip_answer_bytes(signature, sizeof(signature));
}

static void p521_command_bip_verify(const oracle_request *request) {
    static p521_oracle_data message;
    p521_bip_field key_bytes;
    p521_bip_field signature;
    if (!oracle_expect_arguments(request, 3u) || !p521_bip_read_field(&key_bytes, request, 1u) ||
        !p521_oracle_read_data(&message, request, 2u) || !p521_bip_read_field(&signature, request, 3u)) {
        return;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_public_key public_key;
    p521_schnorr_status status =
        p521_schnorr_bip_public_key_parse(&public_key, key_bytes.bytes, key_bytes.length, &detail);
    if (status == P521_SCHNORR_OK) {
        status = p521_schnorr_bip_verify(&public_key, message.bytes, message.length, signature.bytes, signature.length,
                                         &detail);
    }
    p521_answer_status(status, &detail);
}

#endif
