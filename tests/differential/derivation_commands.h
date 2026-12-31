/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The commands of the key derivation. A path is written "-" when it is empty, or its indexes in decimal,
 * separated by commas; an extended key is its 146 bytes.
 *
 *   p521-derivation-root <seed>                                  ok <extended secret key>
 *   p521-derivation-secret <extended secret key> <path>          ok <extended secret key>
 *   p521-derivation-public <extended public key> <path>          ok <extended public key>
 *   p521-derivation-neuter <extended secret key>                 ok <extended public key>
 *   p521-derivation-identifier <public key>                      ok <identifier>
 *
 * Included by commands.h, after the functions that read the keys.
 */
#ifndef DIFFERENTIAL_DERIVATION_COMMANDS_H
#define DIFFERENTIAL_DERIVATION_COMMANDS_H

/* The longest path of a request. */
#define P521_ORACLE_MAX_PATH 300u

typedef struct p521_oracle_path {
    uint32_t indexes[P521_ORACLE_MAX_PATH];
    size_t length;
} p521_oracle_path;

static int p521_oracle_read_path(p521_oracle_path *path, const oracle_request *request, size_t index) {
    const char *cursor = request->fields[index];
    path->length = 0;
    if (strcmp(cursor, HEX_EMPTY_FIELD) == 0) {
        return 1;
    }
    for (;;) {
        char *end = NULL;
        unsigned long long value = strtoull(cursor, &end, 10);
        int is_last = *end == '\0';
        if (end == cursor || value > UINT32_MAX || path->length == P521_ORACLE_MAX_PATH || (!is_last && *end != ',')) {
            oracle_bad_request("path-field");
            return 0;
        }
        path->indexes[path->length] = (uint32_t)value;
        path->length++;
        if (is_last) {
            return 1;
        }
        cursor = end + 1;
    }
}

static int p521_oracle_extended_secret_key(p521_schnorr_extended_secret_key *key, const oracle_request *request,
                                           size_t index) {
    static unsigned char bytes[P521_ORACLE_MAX_MESSAGE_BYTES];
    size_t length = 0;
    if (!oracle_field_bytes(bytes, sizeof(bytes), &length, request, index)) {
        return 0;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_extended_secret_key_parse(key, bytes, length, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return 0;
    }
    return 1;
}

static int p521_oracle_extended_public_key(p521_schnorr_extended_public_key *key, const oracle_request *request,
                                           size_t index) {
    static unsigned char bytes[P521_ORACLE_MAX_MESSAGE_BYTES];
    size_t length = 0;
    if (!oracle_field_bytes(bytes, sizeof(bytes), &length, request, index)) {
        return 0;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_extended_public_key_parse(key, bytes, length, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return 0;
    }
    return 1;
}

/* Answers a secret key that was made, or why it was not. */
static void p521_answer_extended_secret_key(p521_schnorr_status status, const p521_schnorr_extended_secret_key *key,
                                            p521_schnorr_error_detail *detail) {
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    if (status == P521_SCHNORR_OK) {
        status = p521_schnorr_extended_secret_key_serialize(key, bytes, detail);
    }
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, detail);
        return;
    }
    oracle_answer_bytes(bytes, sizeof(bytes));
}

static void p521_answer_extended_public_key(p521_schnorr_status status, const p521_schnorr_extended_public_key *key,
                                            p521_schnorr_error_detail *detail) {
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    if (status == P521_SCHNORR_OK) {
        status = p521_schnorr_extended_public_key_serialize(key, bytes, detail);
    }
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, detail);
        return;
    }
    oracle_answer_bytes(bytes, sizeof(bytes));
}

static void p521_command_derivation_root(const oracle_request *request) {
    static unsigned char seed[P521_ORACLE_MAX_MESSAGE_BYTES];
    size_t length = 0;
    if (!oracle_expect_arguments(request, 1u) || !oracle_field_bytes(seed, sizeof(seed), &length, request, 1u)) {
        return;
    }
    p521_schnorr_extended_secret_key root;
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_extended_secret_key_from_seed(&root, seed, length, &detail);
    p521_answer_extended_secret_key(status, &root, &detail);
}

static void p521_command_derivation_secret(const oracle_request *request) {
    p521_schnorr_extended_secret_key key;
    p521_oracle_path path;
    if (!oracle_expect_arguments(request, 2u) || !p521_oracle_extended_secret_key(&key, request, 1u) ||
        !p521_oracle_read_path(&path, request, 2u)) {
        return;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status =
        p521_schnorr_extended_secret_key_derive(&key, &key, path.indexes, path.length, &detail);
    p521_answer_extended_secret_key(status, &key, &detail);
}

static void p521_command_derivation_public(const oracle_request *request) {
    p521_schnorr_extended_public_key key;
    p521_oracle_path path;
    if (!oracle_expect_arguments(request, 2u) || !p521_oracle_extended_public_key(&key, request, 1u) ||
        !p521_oracle_read_path(&path, request, 2u)) {
        return;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status =
        p521_schnorr_extended_public_key_derive(&key, &key, path.indexes, path.length, &detail);
    p521_answer_extended_public_key(status, &key, &detail);
}

static void p521_command_derivation_neuter(const oracle_request *request) {
    p521_schnorr_extended_secret_key secret_side;
    if (!oracle_expect_arguments(request, 1u) || !p521_oracle_extended_secret_key(&secret_side, request, 1u)) {
        return;
    }
    p521_schnorr_extended_public_key public_side;
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_extended_public_key_of(&public_side, &secret_side, &detail);
    p521_answer_extended_public_key(status, &public_side, &detail);
}

static void p521_command_derivation_identifier(const oracle_request *request) {
    p521_schnorr_public_key public_key;
    if (!oracle_expect_arguments(request, 1u) || !p521_oracle_public_key(&public_key, request, 1u)) {
        return;
    }
    unsigned char identifier[P521_SCHNORR_KEY_IDENTIFIER_BYTES];
    p521_schnorr_public_key_identifier(&public_key, identifier);
    oracle_answer_bytes(identifier, sizeof(identifier));
}

#endif
