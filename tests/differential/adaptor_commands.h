/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The commands of the adaptor signatures. The secret that is found is answered as its 66 bytes.
 *
 *   p521-adaptor-presign <secret> <auxiliary> <message> <adaptor point>                 ok <pre-signature>
 *   p521-adaptor-verify <public key> <message> <adaptor point> <pre-signature>          ok
 *   p521-adaptor-complete <public key> <message> <adaptor secret> <pre-signature>       ok <signature>
 *   p521-adaptor-extract <adaptor point> <pre-signature> <signature>                    ok <adaptor secret>
 *
 * Included by commands.h, after the functions that read the keys.
 */
#ifndef DIFFERENTIAL_ADAPTOR_COMMANDS_H
#define DIFFERENTIAL_ADAPTOR_COMMANDS_H

/* A message, a pre-signature or a signature of a request. */
typedef struct p521_oracle_adaptor_field {
    unsigned char bytes[P521_ORACLE_MAX_MESSAGE_BYTES];
    size_t length;
} p521_oracle_adaptor_field;

static int p521_oracle_read_adaptor_field(p521_oracle_adaptor_field *field, const oracle_request *request,
                                          size_t index) {
    return oracle_field_bytes(field->bytes, sizeof(field->bytes), &field->length, request, index);
}

static void p521_command_adaptor_presign(const oracle_request *request) {
    static p521_oracle_adaptor_field message;
    p521_schnorr_secret_key secret_key;
    p521_schnorr_public_key adaptor_point;
    unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES];
    if (!oracle_expect_arguments(request, 4u) || !p521_oracle_secret_key(&secret_key, request, 1u) ||
        !oracle_field_exact_bytes(auxiliary, sizeof(auxiliary), request, 2u) ||
        !p521_oracle_read_adaptor_field(&message, request, 3u) ||
        !p521_oracle_public_key(&adaptor_point, request, 4u)) {
        return;
    }
    unsigned char presignature[P521_SCHNORR_PRESIGNATURE_BYTES];
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_adaptor_presign(&secret_key, message.bytes, message.length,
                                                              &adaptor_point, auxiliary, presignature, &detail);
    p521_answer_made_bytes(status, presignature, sizeof(presignature), &detail);
}

static void p521_command_adaptor_verify(const oracle_request *request) {
    static p521_oracle_adaptor_field message;
    static p521_oracle_adaptor_field presignature;
    p521_schnorr_public_key public_key;
    p521_schnorr_public_key adaptor_point;
    if (!oracle_expect_arguments(request, 4u) || !p521_oracle_public_key(&public_key, request, 1u) ||
        !p521_oracle_read_adaptor_field(&message, request, 2u) ||
        !p521_oracle_public_key(&adaptor_point, request, 3u) ||
        !p521_oracle_read_adaptor_field(&presignature, request, 4u)) {
        return;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_adaptor_verify(&public_key, message.bytes, message.length, &adaptor_point,
                                                             presignature.bytes, presignature.length, &detail);
    p521_answer_status(status, &detail);
}

static void p521_command_adaptor_complete(const oracle_request *request) {
    static p521_oracle_adaptor_field message;
    static p521_oracle_adaptor_field presignature;
    p521_schnorr_public_key public_key;
    p521_schnorr_secret_key adaptor_secret;
    if (!oracle_expect_arguments(request, 4u) || !p521_oracle_public_key(&public_key, request, 1u) ||
        !p521_oracle_read_adaptor_field(&message, request, 2u) ||
        !p521_oracle_secret_key(&adaptor_secret, request, 3u) ||
        !p521_oracle_read_adaptor_field(&presignature, request, 4u)) {
        return;
    }
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_schnorr_error_detail detail;
    p521_schnorr_status status =
        p521_schnorr_adaptor_complete(&public_key, message.bytes, message.length, &adaptor_secret, presignature.bytes,
                                      presignature.length, signature, &detail);
    p521_answer_made_bytes(status, signature, sizeof(signature), &detail);
}

static void p521_command_adaptor_extract(const oracle_request *request) {
    static p521_oracle_adaptor_field presignature;
    static p521_oracle_adaptor_field signature;
    p521_schnorr_public_key adaptor_point;
    if (!oracle_expect_arguments(request, 3u) || !p521_oracle_public_key(&adaptor_point, request, 1u) ||
        !p521_oracle_read_adaptor_field(&presignature, request, 2u) ||
        !p521_oracle_read_adaptor_field(&signature, request, 3u)) {
        return;
    }
    p521_schnorr_secret_key found;
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_adaptor_extract(
        &found, &adaptor_point, presignature.bytes, presignature.length, signature.bytes, signature.length, &detail);
    p521_scalar secret;
    unsigned char secret_bytes[P521_SCHNORR_SECRET_KEY_BYTES];
    p521_copy_words(secret.limbs, found.internal_secret_words, P521_LIMB_COUNT);
    p521_scalar_to_bytes(secret_bytes, &secret);
    p521_answer_made_bytes(status, secret_bytes, sizeof(secret_bytes), &detail);
}

#endif
