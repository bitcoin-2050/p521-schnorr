/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The commands of the oracle. Each one answers with the bytes the library computes, or with the
 * text of its refusal: the name of the status in lower case, with its values, such as
 * `signature-wrong-length length=130`, and the refusal behind it as `cause=<name>`.
 *
 *   p521-public-key <secret>                        ok <public key>
 *   p521-sign <secret> <auxiliary> <message>        ok <signature>
 *   p521-verify <public key> <message> <signature>  ok
 *   p521-challenge <C(R)> <C(P)> <message>          ok <e>
 *   p521-expand <tag> <length> <input>...           ok <output>
 *   p521-field <operation> <limbs> [<limbs>]        ok <canonical bytes> | ok none | ok 0|1
 *   p521-field-from-bytes <bytes>                   ok <canonical bytes> | ok none
 *   p521-scalar <operation> <scalar> [<scalar>]     ok <scalar>
 *   p521-scalar-from-bytes <bytes>                  ok <scalar> | ok none
 *   p521-scalar-reduce <bytes>                      ok <scalar>
 *   p521-decode-point <bytes>                       ok <x> <y>
 *   p521-generator-minus-point <s> <e> <C(P)>       ok <x> <y> | ok infinity
 *   p521-multiply-generator <scalar>                ok <x> <y> | ok none
 *   p521-table-entry <verification|signing> <i>     ok <x> <y>
 *   p521-split-signature <wire>                     ok <C(R)> <S(s)>
 *   p521-join-signature <C(R)> <S(s)>               ok <wire>
 *   p521-batch draft <count> <weights> (<key> <message> <signature>)...   ok
 *
 * Those of each module are in a file of its own, such as tweak_commands.h.
 *
 * Limbs are nine hexadecimal words separated by commas, the lowest first, within the bounds of a
 * tight element (src/field.h).
 */
#ifndef DIFFERENTIAL_COMMANDS_H
#define DIFFERENTIAL_COMMANDS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../../src/modules/affine_form.h"
#include "protocol.h"
#include "status_names.h"

/* The longest message the oracle accepts in one field. */
#define P521_ORACLE_MAX_MESSAGE_BYTES (1024u * 1024u)
/* The largest batch the oracle accepts. */
#define P521_ORACLE_MAX_BATCH_ITEMS 1100u
/* The longest message, and the longest signature, inside a batch. */
#define P521_ORACLE_MAX_BATCH_FIELD_BYTES 1024u
/* The longest output of p521-expand. */
#define P521_ORACLE_MAX_EXPAND_BYTES 4096u
/* The most inputs of p521-expand. */
#define P521_ORACLE_MAX_EXPAND_INPUTS 8u

/* Reads a secret key field into a parsed key; answers on failure. */
static int p521_oracle_secret_key(p521_schnorr_secret_key *secret_key, const oracle_request *request, size_t index) {
    static unsigned char bytes[P521_ORACLE_MAX_MESSAGE_BYTES];
    size_t length = 0;
    if (!oracle_field_bytes(bytes, sizeof(bytes), &length, request, index)) {
        return 0;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_secret_key_parse(secret_key, bytes, length, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return 0;
    }
    return 1;
}

/* Reads a public key field into a parsed key; answers on failure. */
static int p521_oracle_public_key(p521_schnorr_public_key *public_key, const oracle_request *request, size_t index) {
    static unsigned char bytes[P521_ORACLE_MAX_MESSAGE_BYTES];
    size_t length = 0;
    if (!oracle_field_bytes(bytes, sizeof(bytes), &length, request, index)) {
        return 0;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_public_key_parse(public_key, bytes, length, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return 0;
    }
    return 1;
}

static void p521_command_public_key(const oracle_request *request) {
    if (!oracle_expect_arguments(request, 1u)) {
        return;
    }
    p521_schnorr_secret_key secret_key;
    if (!p521_oracle_secret_key(&secret_key, request, 1u)) {
        return;
    }
    unsigned char encoding[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(p521_schnorr_secret_key_public_key(&secret_key), encoding);
    printf("ok");
    oracle_write_hex_field(encoding, P521_SCHNORR_PUBLIC_KEY_BYTES);
    printf("\n");
    p521_schnorr_secret_key_clear(&secret_key);
}

static void p521_command_sign(const oracle_request *request) {
    static unsigned char message[P521_ORACLE_MAX_MESSAGE_BYTES];
    if (!oracle_expect_arguments(request, 3u)) {
        return;
    }
    p521_schnorr_secret_key secret_key;
    if (!p521_oracle_secret_key(&secret_key, request, 1u)) {
        return;
    }
    unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES];
    size_t message_length = 0;
    if (!oracle_field_exact_bytes(auxiliary, P521_SCHNORR_AUXILIARY_BYTES, request, 2u) ||
        !oracle_field_bytes(message, sizeof(message), &message_length, request, 3u)) {
        return;
    }
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_sign(&secret_key, message, message_length, auxiliary, signature, &detail);
    p521_schnorr_secret_key_clear(&secret_key);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return;
    }
    printf("ok");
    oracle_write_hex_field(signature, P521_SCHNORR_SIGNATURE_BYTES);
    printf("\n");
}

static void p521_command_verify(const oracle_request *request) {
    static unsigned char message[P521_ORACLE_MAX_MESSAGE_BYTES];
    static unsigned char signature[P521_ORACLE_MAX_MESSAGE_BYTES];
    if (!oracle_expect_arguments(request, 3u)) {
        return;
    }
    p521_schnorr_public_key public_key;
    if (!p521_oracle_public_key(&public_key, request, 1u)) {
        return;
    }
    size_t message_length = 0;
    size_t signature_length = 0;
    if (!oracle_field_bytes(message, sizeof(message), &message_length, request, 2u) ||
        !oracle_field_bytes(signature, sizeof(signature), &signature_length, request, 3u)) {
        return;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status =
        p521_schnorr_verify(&public_key, message, message_length, signature, signature_length, &detail);
    p521_answer_status(status, &detail);
}

static void p521_command_challenge(const oracle_request *request) {
    static unsigned char message[P521_ORACLE_MAX_MESSAGE_BYTES];
    if (!oracle_expect_arguments(request, 3u)) {
        return;
    }
    unsigned char nonce_point[P521_POINT_BYTES];
    unsigned char public_key[P521_POINT_BYTES];
    size_t message_length = 0;
    if (!oracle_field_exact_bytes(nonce_point, P521_POINT_BYTES, request, 1u) ||
        !oracle_field_exact_bytes(public_key, P521_POINT_BYTES, request, 2u) ||
        !oracle_field_bytes(message, sizeof(message), &message_length, request, 3u)) {
        return;
    }
    unsigned char challenge[P521_CHALLENGE_BYTES];
    const p521_byte_span message_span = {message, message_length};
    p521_challenge(challenge, nonce_point, public_key, &message_span);
    printf("ok");
    oracle_write_hex_field(challenge, P521_CHALLENGE_BYTES);
    printf("\n");
}

static void p521_command_expand(const oracle_request *request) {
    static unsigned char tag[P521_ORACLE_MAX_EXPAND_BYTES];
    static unsigned char inputs_storage[P521_ORACLE_MAX_EXPAND_INPUTS][P521_ORACLE_MAX_EXPAND_BYTES];
    static unsigned char output[P521_ORACLE_MAX_EXPAND_BYTES];
    if (request->field_count < 3u || request->field_count - 3u > P521_ORACLE_MAX_EXPAND_INPUTS) {
        oracle_bad_request("argument-count");
        return;
    }
    size_t tag_length = 0;
    unsigned long long output_length = 0;
    if (!oracle_field_bytes(tag, sizeof(tag), &tag_length, request, 1u) ||
        !oracle_field_number(&output_length, request, 2u)) {
        return;
    }
    if (output_length > P521_ORACLE_MAX_EXPAND_BYTES) {
        oracle_bad_request("output-length");
        return;
    }
    p521_byte_span inputs[P521_ORACLE_MAX_EXPAND_INPUTS];
    size_t input_count = request->field_count - 3u;
    for (size_t i = 0; i < input_count; i++) {
        size_t input_length = 0;
        if (!oracle_field_bytes(inputs_storage[i], P521_ORACLE_MAX_EXPAND_BYTES, &input_length, request, 3u + i)) {
            return;
        }
        inputs[i].bytes = inputs_storage[i];
        inputs[i].length_bytes = input_length;
    }
    const p521_byte_span tag_span = {tag, tag_length};
    p521_hash_fields(&tag_span, inputs, input_count, output, (size_t)output_length);
    printf("ok");
    oracle_write_hex_field(output, (size_t)output_length);
    printf("\n");
}

/* Whether the limbs are within the bounds every function of the field takes. */
static int p521_oracle_is_tight(const p521_field_element *element) {
    for (size_t i = 0; i < P521_TOP_LIMB; i++) {
        if (element->limbs[i] >= P521_TIGHT_LIMB_BOUND) {
            return 0;
        }
    }
    return element->limbs[P521_TOP_LIMB] < P521_TIGHT_TOP_LIMB_BOUND;
}

/* Reads nine comma-separated hexadecimal limbs into a tight element; answers on failure. */
static int p521_oracle_limbs(p521_field_element *element, const oracle_request *request, size_t index) {
    const char *cursor = request->fields[index];
    for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
        char *end = NULL;
        element->limbs[i] = strtoull(cursor, &end, 16);
        int is_last = i + 1u == P521_LIMB_COUNT;
        char expected_end = is_last ? '\0' : ',';
        if (end == cursor || *end != expected_end) {
            oracle_bad_request("limbs-field");
            return 0;
        }
        cursor = end + 1;
    }
    if (!p521_oracle_is_tight(element)) {
        oracle_bad_request("limbs-not-tight");
        return 0;
    }
    return 1;
}

static void p521_answer_field_element(const p521_field_element *element) {
    unsigned char bytes[P521_FIELD_BYTES];
    p521_field_to_bytes(bytes, element);
    printf("ok");
    oracle_write_hex_field(bytes, P521_FIELD_BYTES);
    printf("\n");
}

/* The field operations with one operand. Returns 0 when the operation is not one of them. */
static int p521_field_unary(const char *operation, const p521_field_element *operand) {
    p521_field_element result;
    if (strcmp(operation, "square") == 0) {
        p521_field_square(&result, operand);
    } else if (strcmp(operation, "negate") == 0) {
        p521_field_negate(&result, operand);
    } else if (strcmp(operation, "double") == 0) {
        p521_field_double(&result, operand);
    } else if (strcmp(operation, "invert") == 0) {
        p521_field_invert(&result, operand);
    } else if (strcmp(operation, "identity") == 0) {
        p521_field_copy(&result, operand);
    } else if (strcmp(operation, "sqrt") == 0) {
        if (!p521_field_sqrt(&result, operand)) {
            printf("ok none\n");
            return 1;
        }
    } else if (strcmp(operation, "is-odd") == 0 || strcmp(operation, "is-zero") == 0) {
        int answer = operation[3] == 'o' ? p521_field_is_odd(operand) : p521_field_is_zero(operand);
        printf("ok %d\n", answer);
        return 1;
    } else {
        return 0;
    }
    p521_answer_field_element(&result);
    return 1;
}

/* The field operations with two operands. Returns 0 when the operation is not one of them. */
static int p521_field_binary(const char *operation, const p521_field_element *left, const p521_field_element *right) {
    p521_field_element result;
    if (strcmp(operation, "add") == 0) {
        p521_field_add(&result, left, right);
    } else if (strcmp(operation, "sub") == 0) {
        p521_field_sub(&result, left, right);
    } else if (strcmp(operation, "mul") == 0) {
        p521_field_mul(&result, left, right);
    } else {
        return 0;
    }
    p521_answer_field_element(&result);
    return 1;
}

static void p521_command_field(const oracle_request *request) {
    if (request->field_count != 3u && request->field_count != 4u) {
        oracle_bad_request("argument-count");
        return;
    }
    p521_field_element left;
    if (!p521_oracle_limbs(&left, request, 2u)) {
        return;
    }
    const char *operation = request->fields[1];
    if (request->field_count == 3u) {
        if (!p521_field_unary(operation, &left)) {
            oracle_bad_request("field-operation");
        }
        return;
    }
    p521_field_element right;
    if (!p521_oracle_limbs(&right, request, 3u)) {
        return;
    }
    if (!p521_field_binary(operation, &left, &right)) {
        oracle_bad_request("field-operation");
    }
}

static void p521_command_field_from_bytes(const oracle_request *request) {
    unsigned char bytes[P521_FIELD_BYTES];
    if (!oracle_expect_arguments(request, 1u) || !oracle_field_exact_bytes(bytes, P521_FIELD_BYTES, request, 1u)) {
        return;
    }
    p521_field_element element;
    if (!p521_field_from_bytes(&element, bytes)) {
        printf("ok none\n");
        return;
    }
    p521_answer_field_element(&element);
}

static void p521_answer_scalar(const p521_scalar *scalar) {
    unsigned char bytes[P521_SCALAR_BYTES];
    p521_scalar_to_bytes(bytes, scalar);
    printf("ok");
    oracle_write_hex_field(bytes, P521_SCALAR_BYTES);
    printf("\n");
}

/* Reads a 66-byte scalar below n; answers on failure. */
static int p521_oracle_scalar(p521_scalar *scalar, const oracle_request *request, size_t index) {
    unsigned char bytes[P521_SCALAR_BYTES];
    if (!oracle_field_exact_bytes(bytes, P521_SCALAR_BYTES, request, index)) {
        return 0;
    }
    if (!p521_scalar_from_bytes(scalar, bytes)) {
        oracle_bad_request("scalar-not-below-order");
        return 0;
    }
    return 1;
}

static void p521_command_scalar(const oracle_request *request) {
    if (request->field_count != 3u && request->field_count != 4u) {
        oracle_bad_request("argument-count");
        return;
    }
    p521_scalar left;
    p521_scalar right;
    p521_scalar_copy(&right, &P521_SCALAR_ZERO);
    if (!p521_oracle_scalar(&left, request, 2u)) {
        return;
    }
    if (request->field_count == 4u && !p521_oracle_scalar(&right, request, 3u)) {
        return;
    }
    const char *operation = request->fields[1];
    p521_scalar result;
    if (strcmp(operation, "add") == 0) {
        p521_scalar_add(&result, &left, &right);
    } else if (strcmp(operation, "mul") == 0) {
        p521_scalar_mul(&result, &left, &right);
    } else if (strcmp(operation, "negate") == 0) {
        p521_scalar_negate(&result, &left);
    } else {
        oracle_bad_request("scalar-operation");
        return;
    }
    p521_answer_scalar(&result);
}

static void p521_command_scalar_from_bytes(const oracle_request *request) {
    unsigned char bytes[P521_SCALAR_BYTES];
    if (!oracle_expect_arguments(request, 1u) || !oracle_field_exact_bytes(bytes, P521_SCALAR_BYTES, request, 1u)) {
        return;
    }
    p521_scalar scalar;
    if (!p521_scalar_from_bytes(&scalar, bytes)) {
        printf("ok none\n");
        return;
    }
    p521_answer_scalar(&scalar);
}

static void p521_command_scalar_reduce(const oracle_request *request) {
    unsigned char bytes[P521_WIDE_INPUT_MAX_BYTES];
    size_t length = 0;
    if (!oracle_expect_arguments(request, 1u) || !oracle_field_bytes(bytes, sizeof(bytes), &length, request, 1u)) {
        return;
    }
    p521_scalar scalar;
    p521_scalar_from_bytes_reduced(&scalar, bytes, length);
    p521_answer_scalar(&scalar);
}

static void p521_answer_affine(const p521_affine_point *point) {
    unsigned char x_bytes[P521_FIELD_BYTES];
    unsigned char y_bytes[P521_FIELD_BYTES];
    p521_field_to_bytes(x_bytes, &point->x_coordinate);
    p521_field_to_bytes(y_bytes, &point->y_coordinate);
    printf("ok");
    oracle_write_hex_field(x_bytes, P521_FIELD_BYTES);
    oracle_write_hex_field(y_bytes, P521_FIELD_BYTES);
    printf("\n");
}

static void p521_command_decode_point(const oracle_request *request) {
    unsigned char encoding[P521_POINT_BYTES];
    if (!oracle_expect_arguments(request, 1u) || !oracle_field_exact_bytes(encoding, P521_POINT_BYTES, request, 1u)) {
        return;
    }
    p521_affine_point point;
    switch (p521_decode_point(&point, encoding)) {
    case P521_POINT_OK:
        p521_answer_affine(&point);
        return;
    case P521_POINT_RESERVED_BITS_SET:
        printf("error point-reserved-bits-set first_byte=%u\n", (unsigned)encoding[0]);
        return;
    case P521_POINT_COORDINATE_NOT_BELOW_PRIME:
        printf("error point-coordinate-not-below-prime\n");
        return;
    case P521_POINT_NOT_ON_CURVE:
        printf("error point-not-on-curve\n");
        return;
    }
}

static void p521_command_generator_minus_point(const oracle_request *request) {
    unsigned char generator_scalar[P521_SCALAR_BYTES];
    unsigned char point_scalar[P521_CHALLENGE_BYTES];
    unsigned char encoding[P521_POINT_BYTES];
    if (!oracle_expect_arguments(request, 3u) ||
        !oracle_field_exact_bytes(generator_scalar, P521_SCALAR_BYTES, request, 1u) ||
        !oracle_field_exact_bytes(point_scalar, P521_CHALLENGE_BYTES, request, 2u) ||
        !oracle_field_exact_bytes(encoding, P521_POINT_BYTES, request, 3u)) {
        return;
    }
    p521_affine_point point;
    if (p521_decode_point(&point, encoding) != P521_POINT_OK) {
        oracle_bad_request("point");
        return;
    }
    p521_public_number generator_number;
    p521_public_number_from_bytes(&generator_number, generator_scalar, P521_SCALAR_BYTES);
    p521_public_number point_number;
    p521_public_number_from_bytes(&point_number, point_scalar, P521_CHALLENGE_BYTES);
    p521_jacobian_point combination;
    p521_generator_minus_point(&combination, &generator_number, &point_number, &point);
    p521_affine_point affine;
    if (!p521_jacobian_to_affine(&affine, &combination)) {
        printf("ok infinity\n");
        return;
    }
    p521_answer_affine(&affine);
}

static void p521_command_multiply_generator(const oracle_request *request) {
    p521_scalar scalar;
    if (!oracle_expect_arguments(request, 1u) || !p521_oracle_scalar(&scalar, request, 1u)) {
        return;
    }
    p521_affine_point product;
    if (p521_scalar_is_zero(&scalar) || !p521_multiply_generator_secret(&product, &scalar)) {
        printf("ok none\n");
        return;
    }
    p521_answer_affine(&product);
}

static void p521_command_table_entry(const oracle_request *request) {
    unsigned long long index = 0;
    if (!oracle_expect_arguments(request, 2u) || !oracle_field_number(&index, request, 2u)) {
        return;
    }
    const char *table = request->fields[1];
    size_t verification_entries = 2u * P521_FULL_CHUNK_ENTRIES + P521_TOP_CHUNK_ENTRIES;
    size_t signing_entries = P521_SIGNING_WINDOW_COUNT * P521_SIGNING_ENTRIES;
    if (strcmp(table, "verification") == 0 && index < verification_entries) {
        size_t chunk = (size_t)index / P521_FULL_CHUNK_ENTRIES;
        size_t entry = (size_t)index % P521_FULL_CHUNK_ENTRIES;
        p521_answer_affine(&p521_chunk_table(chunk)[entry]);
        return;
    }
    if (strcmp(table, "signing") == 0 && index < signing_entries) {
        size_t window = (size_t)index / P521_SIGNING_ENTRIES;
        size_t entry = (size_t)index % P521_SIGNING_ENTRIES;
        p521_answer_affine(&p521_signing_table[window][entry]);
        return;
    }
    oracle_bad_request("table-entry");
}

static void p521_command_split_signature(const oracle_request *request) {
    static unsigned char wire[P521_ORACLE_MAX_MESSAGE_BYTES];
    size_t length = 0;
    if (!oracle_expect_arguments(request, 1u) || !oracle_field_bytes(wire, sizeof(wire), &length, request, 1u)) {
        return;
    }
    const p521_byte_span signature = {wire, length};
    p521_signature_parts parts;
    p521_schnorr_error_detail detail = {0, 0, P521_SCHNORR_OK, 0};
    p521_schnorr_status status = p521_read_wire(&parts, &signature, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return;
    }
    printf("ok");
    oracle_write_hex_field(parts.nonce_point, P521_POINT_BYTES);
    oracle_write_hex_field(parts.response, P521_SCALAR_BYTES);
    printf("\n");
}

static void p521_command_join_signature(const oracle_request *request) {
    p521_signature_parts parts;
    if (!oracle_expect_arguments(request, 2u) ||
        !oracle_field_exact_bytes(parts.nonce_point, P521_POINT_BYTES, request, 1u) ||
        !oracle_field_exact_bytes(parts.response, P521_SCALAR_BYTES, request, 2u)) {
        return;
    }
    unsigned char wire[P521_WIRE_SIGNATURE_BYTES];
    p521_join_signature(wire, &parts);
    printf("ok");
    oracle_write_hex_field(wire, P521_WIRE_SIGNATURE_BYTES);
    printf("\n");
}

/* The weights of a batch request: a stream of 66-byte draws, handed out in order. */
typedef struct p521_oracle_weight_stream {
    const unsigned char *bytes;
    size_t length;
    size_t position;
} p521_oracle_weight_stream;

static int p521_oracle_next_weight(void *source_context, unsigned char weight[P521_SCHNORR_WEIGHT_BYTES]) {
    p521_oracle_weight_stream *stream = (p521_oracle_weight_stream *)source_context;
    if (stream->length - stream->position < P521_SCHNORR_WEIGHT_BYTES) {
        return 0;
    }
    memcpy(weight, &stream->bytes[stream->position], P521_SCHNORR_WEIGHT_BYTES);
    stream->position += P521_SCHNORR_WEIGHT_BYTES;
    return 1;
}

/* The decoded items of a batch request, kept in static storage (the oracle is single-threaded). */
typedef struct p521_oracle_batch {
    p521_schnorr_public_key keys[P521_ORACLE_MAX_BATCH_ITEMS];
    unsigned char messages[P521_ORACLE_MAX_BATCH_ITEMS][P521_ORACLE_MAX_BATCH_FIELD_BYTES];
    unsigned char signatures[P521_ORACLE_MAX_BATCH_ITEMS][P521_ORACLE_MAX_BATCH_FIELD_BYTES];
    p521_schnorr_batch_item items[P521_ORACLE_MAX_BATCH_ITEMS];
} p521_oracle_batch;

/* Reads the items of a batch request (keys must parse: the batch takes decoded keys). */
static int p521_oracle_batch_items(p521_oracle_batch *batch, const oracle_request *request, size_t item_count) {
    for (size_t i = 0; i < item_count; i++) {
        size_t first_field = 4u + 3u * i;
        size_t message_length = 0;
        size_t signature_length = 0;
        if (!p521_oracle_public_key(&batch->keys[i], request, first_field) ||
            !oracle_field_bytes(batch->messages[i], sizeof(batch->messages[i]), &message_length, request,
                                first_field + 1u) ||
            !oracle_field_bytes(batch->signatures[i], sizeof(batch->signatures[i]), &signature_length, request,
                                first_field + 2u)) {
            return 0;
        }
        batch->items[i].public_key = &batch->keys[i];
        batch->items[i].message = batch->messages[i];
        batch->items[i].message_length_bytes = message_length;
        batch->items[i].signature = batch->signatures[i];
        batch->items[i].signature_length_bytes = signature_length;
    }
    return 1;
}

static void p521_command_batch(const oracle_request *request) {
    static p521_oracle_batch batch;
    static unsigned char weights[P521_ORACLE_MAX_BATCH_ITEMS * P521_SCHNORR_WEIGHT_BYTES];
    static uint64_t scratch[(32u * 1024u * 1024u) / sizeof(uint64_t)];
    unsigned long long item_count = 0;
    if (request->field_count < 4u) {
        oracle_bad_request("argument-count");
        return;
    }
    if (strncmp(request->fields[1], "draft", 5u) != 0) {
        oracle_bad_request("weights-outside-the-draft");
        return;
    }
    if (!oracle_field_number(&item_count, request, 2u)) {
        return;
    }
    if (item_count > P521_ORACLE_MAX_BATCH_ITEMS || request->field_count != 4u + 3u * (size_t)item_count) {
        oracle_bad_request("batch-shape");
        return;
    }
    size_t weights_length = 0;
    if (!oracle_field_bytes(weights, sizeof(weights), &weights_length, request, 3u) ||
        !p521_oracle_batch_items(&batch, request, (size_t)item_count)) {
        return;
    }
    p521_oracle_weight_stream stream = {weights, weights_length, 0};
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_verify_batch(batch.items, (size_t)item_count, p521_oracle_next_weight,
                                                           &stream, scratch, sizeof(scratch), &detail);
    p521_answer_status(status, &detail);
}

#include "adaptor_commands.h"
#include "derivation_commands.h"
#include "frost_commands.h"
#include "musig2_commands.h"
#include "tweak_commands.h"
#include "bip_commands.h"

/* One command name and its handler. */
typedef struct p521_oracle_command {
    const char *name;
    void (*handle)(const oracle_request *request);
} p521_oracle_command;

/* Answers a request; returns 0 when the command is unknown. */
static int p521_oracle_handle(const oracle_request *request) {
    static const p521_oracle_command commands[] = {
        {"p521-public-key", p521_command_public_key},
        {"p521-sign", p521_command_sign},
        {"p521-verify", p521_command_verify},
        {"p521-challenge", p521_command_challenge},
        {"p521-expand", p521_command_expand},
        {"p521-field", p521_command_field},
        {"p521-field-from-bytes", p521_command_field_from_bytes},
        {"p521-scalar", p521_command_scalar},
        {"p521-scalar-from-bytes", p521_command_scalar_from_bytes},
        {"p521-scalar-reduce", p521_command_scalar_reduce},
        {"p521-decode-point", p521_command_decode_point},
        {"p521-generator-minus-point", p521_command_generator_minus_point},
        {"p521-multiply-generator", p521_command_multiply_generator},
        {"p521-table-entry", p521_command_table_entry},
        {"p521-split-signature", p521_command_split_signature},
        {"p521-join-signature", p521_command_join_signature},
        {"p521-batch", p521_command_batch},
        {"p521-bip-public-key", p521_command_bip_public_key},
        {"p521-bip-sign", p521_command_bip_sign},
        {"p521-bip-verify", p521_command_bip_verify},
        {"p521-tweak-commit-public", p521_command_tweak_commit_public},
        {"p521-tweak-commit-secret", p521_command_tweak_commit_secret},
        {"p521-tweak-verify", p521_command_tweak_verify},
        {"p521-tweak-raw-public", p521_command_tweak_raw_public},
        {"p521-tweak-raw-secret", p521_command_tweak_raw_secret},
        {"p521-derivation-root", p521_command_derivation_root},
        {"p521-derivation-secret", p521_command_derivation_secret},
        {"p521-derivation-public", p521_command_derivation_public},
        {"p521-derivation-neuter", p521_command_derivation_neuter},
        {"p521-derivation-identifier", p521_command_derivation_identifier},
        {"p521-adaptor-presign", p521_command_adaptor_presign},
        {"p521-adaptor-verify", p521_command_adaptor_verify},
        {"p521-adaptor-complete", p521_command_adaptor_complete},
        {"p521-adaptor-extract", p521_command_adaptor_extract},
        {"p521-frost-group", p521_command_frost_group},
        {"p521-frost-deal", p521_command_frost_deal},
        {"p521-frost-accept", p521_command_frost_accept},
        {"p521-frost-nonce", p521_command_frost_nonce},
        {"p521-frost-share", p521_command_frost_share},
        {"p521-frost-verify-share", p521_command_frost_verify_share},
        {"p521-frost-combine", p521_command_frost_combine},
        {"p521-frost-prove", p521_command_frost_prove},
        {"p521-frost-create", p521_command_frost_create},
        {"p521-frost-finish", p521_command_frost_finish},
        {"p521-musig-sort", p521_command_musig_sort},
        {"p521-musig-group", p521_command_musig_group},
        {"p521-musig-nonce", p521_command_musig_nonce},
        {"p521-musig-share", p521_command_musig_share},
        {"p521-musig-verify-share", p521_command_musig_verify_share},
        {"p521-musig-combine", p521_command_musig_combine},
    };
    for (size_t i = 0; i < sizeof(commands) / sizeof(commands[0]); i++) {
        if (strcmp(request->fields[0], commands[i].name) == 0) {
            commands[i].handle(request);
            return 1;
        }
    }
    return 0;
}

#endif
