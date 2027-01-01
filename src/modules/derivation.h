/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The functions of p521_schnorr_derivation.h. Source: libp521, docs/wiki/specs/hd.md, draft 6.
 *
 *   root:            I = D(130, "hd/master", seed)
 *   normal child:    I = D(130, "hd/normal", c, C(P), U32(i))
 *   hardened child:  I = D(130, "hd/hardened", c, S(d), U32(i))
 *
 * The low 521 bits of the first 66 bytes of I, modulo n, are the number t added to the parent; the 64
 * others are the chain code of the child.
 */
#ifndef P521_MODULE_DERIVATION_H
#define P521_MODULE_DERIVATION_H

#include "p521_schnorr_derivation.h"

#include "../transcript.h"
#include "key_addition.h"

static const p521_byte_span P521_MASTER_TAG = P521_SPAN_OF_LITERAL("hd/master");
static const p521_byte_span P521_NORMAL_TAG = P521_SPAN_OF_LITERAL("hd/normal");
static const p521_byte_span P521_HARDENED_TAG = P521_SPAN_OF_LITERAL("hd/hardened");
static const p521_byte_span P521_IDENTIFIER_TAG = P521_SPAN_OF_LITERAL("hd/id");

#define P521_INDEX_BYTES 4u
#define P521_DEPTH_MAX 255u

/* The bytes of an extended key: "P521", version 6, profile 1 (SHAKE256), kind, depth, fingerprint of the
 * parent, index, chain code, key. */
#define P521_ENVELOPE_FORMAT_BYTES 6u
static const unsigned char P521_ENVELOPE_FORMAT[P521_ENVELOPE_FORMAT_BYTES] = {'P', '5', '2', '1', 6u, 1u};
#define P521_ENVELOPE_KIND_AT 6u
#define P521_ENVELOPE_DEPTH_AT 7u
#define P521_ENVELOPE_FINGERPRINT_AT 8u
#define P521_ENVELOPE_INDEX_AT 12u
#define P521_ENVELOPE_CHAIN_CODE_AT 16u
#define P521_ENVELOPE_KEY_AT 80u
#define P521_ENVELOPE_SECRET_KIND 0u
#define P521_ENVELOPE_PUBLIC_KIND 1u

/* What a hash gives to a child. It is a secret for a hardened child, and for the root. */
typedef struct p521_derived_node {
    unsigned char draw[P521_SCALAR_DRAW_BYTES];
    unsigned char chain_code[P521_SCHNORR_CHAIN_CODE_BYTES];
} p521_derived_node;

/* ---- Bytes. */

static void p521_index_to_bytes(unsigned char bytes[P521_INDEX_BYTES], uint32_t index) {
    for (unsigned i = 0; i < P521_INDEX_BYTES; i++) {
        bytes[i] = (unsigned char)((index >> (8u * (P521_INDEX_BYTES - 1u - i))) & 0xffu);
    }
}

static uint32_t p521_index_from_bytes(const unsigned char bytes[P521_INDEX_BYTES]) {
    uint32_t index = 0;
    for (unsigned i = 0; i < P521_INDEX_BYTES; i++) {
        index = (index << 8) | bytes[i];
    }
    return index;
}

static void p521_place_zero(p521_schnorr_tree_place *place) {
    p521_zero_bytes(place->internal_chain_code, P521_SCHNORR_CHAIN_CODE_BYTES);
    p521_zero_bytes(place->internal_parent_fingerprint, P521_SCHNORR_FINGERPRINT_BYTES);
    place->internal_child_index = 0;
    place->internal_depth = 0;
}

static void p521_place_copy(p521_schnorr_tree_place *copy, const p521_schnorr_tree_place *place) {
    p521_copy_bytes(copy->internal_chain_code, place->internal_chain_code, P521_SCHNORR_CHAIN_CODE_BYTES);
    p521_copy_bytes(copy->internal_parent_fingerprint, place->internal_parent_fingerprint,
                    P521_SCHNORR_FINGERPRINT_BYTES);
    copy->internal_child_index = place->internal_child_index;
    copy->internal_depth = place->internal_depth;
}

/* Whether both copies of a place are still the same. Nothing else would tell a chain code that lost a bit: its children are
 * good keys, of another tree. A chain code is a secret, so all of it is read whatever differs. */
static p521_schnorr_status p521_compare_places(const p521_schnorr_tree_place *place,
                                               const p521_schnorr_tree_place *again) {
    uint32_t difference =
        (place->internal_child_index ^ again->internal_child_index) | (place->internal_depth ^ again->internal_depth);
    for (size_t i = 0; i < P521_SCHNORR_CHAIN_CODE_BYTES; i++) {
        difference |= (uint32_t)(place->internal_chain_code[i] ^ again->internal_chain_code[i]);
    }
    for (size_t i = 0; i < P521_SCHNORR_FINGERPRINT_BYTES; i++) {
        difference |= (uint32_t)(place->internal_parent_fingerprint[i] ^ again->internal_parent_fingerprint[i]);
    }
    return difference == 0 ? P521_SCHNORR_OK : P521_SCHNORR_COMPUTATION_FAULT;
}

static void p521_extended_public_key_zero(p521_schnorr_extended_public_key *extended_public_key) {
    p521_public_key_zero(&extended_public_key->internal_public_key);
    p521_place_zero(&extended_public_key->internal_place);
    p521_place_zero(&extended_public_key->internal_place_again);
}

/* ---- One step of a path. */

static void p521_derive_node(p521_derived_node *node, const p521_byte_span *tag, const p521_byte_span *inputs,
                             size_t input_count) {
    unsigned char stream[P521_SCALAR_DRAW_BYTES + P521_SCHNORR_CHAIN_CODE_BYTES];
    p521_hash_fields(tag, inputs, input_count, stream, sizeof(stream));
    p521_copy_bytes(node->draw, stream, P521_SCALAR_DRAW_BYTES);
    p521_copy_bytes(node->chain_code, &stream[P521_SCALAR_DRAW_BYTES], P521_SCHNORR_CHAIN_CODE_BYTES);
    p521_wipe(stream, sizeof(stream));
}

/* The hash of a child. `key` is C(P) for a normal index, S(d) for a hardened one. */
static void p521_derive_child_node(p521_derived_node *node, const p521_schnorr_tree_place *parent,
                                   const unsigned char key[P521_NUMBER_BYTES], uint32_t index) {
    unsigned char index_bytes[P521_INDEX_BYTES];
    p521_index_to_bytes(index_bytes, index);
    const p521_byte_span inputs[3] = {{parent->internal_chain_code, P521_SCHNORR_CHAIN_CODE_BYTES},
                                      {key, P521_NUMBER_BYTES},
                                      {index_bytes, P521_INDEX_BYTES}};
    p521_derive_node(node, index < P521_SCHNORR_HARDENED ? &P521_NORMAL_TAG : &P521_HARDENED_TAG, inputs, 3u);
}

/* Moves a place one level down. The parent gives its fingerprint. */
static void p521_place_descend(p521_schnorr_tree_place *place, const p521_derived_node *node,
                               const p521_schnorr_public_key *parent_key, uint32_t index) {
    unsigned char identifier[P521_SCHNORR_KEY_IDENTIFIER_BYTES];
    p521_schnorr_public_key_identifier(parent_key, identifier);
    p521_copy_bytes(place->internal_parent_fingerprint, identifier, P521_SCHNORR_FINGERPRINT_BYTES);
    p521_copy_bytes(place->internal_chain_code, node->chain_code, P521_SCHNORR_CHAIN_CODE_BYTES);
    place->internal_child_index = index;
    place->internal_depth += 1u;
}

/* Everything the descent of a secret key computes. */
typedef struct p521_secret_descent {
    p521_scalar secret;
    p521_scalar tweak;
    unsigned char secret_bytes[P521_SCALAR_BYTES];
    p521_derived_node node;
} p521_secret_descent;

/* Replaces a secret key by its child. */
static p521_schnorr_status p521_descend_secret(p521_schnorr_extended_secret_key *key, uint32_t index) {
    if (key->internal_place.internal_depth >= P521_DEPTH_MAX) {
        return P521_SCHNORR_DERIVATION_TOO_DEEP;
    }
    p521_secret_descent work;
    if (!p521_secret_of_key(&work.secret, &key->internal_secret_key)) {
        return P521_SCHNORR_SECRET_KEY_ZERO;
    }
    p521_schnorr_public_key parent_key;
    p521_public_key_copy(&parent_key, &key->internal_secret_key.internal_public_key);
    p521_scalar_to_bytes(work.secret_bytes, &work.secret);
    const unsigned char *hashed_key = index < P521_SCHNORR_HARDENED ? parent_key.internal_encoding : work.secret_bytes;
    p521_derive_child_node(&work.node, &key->internal_place, hashed_key, index);
    p521_scalar_from_draw(&work.tweak, work.node.draw);
    p521_scalar_add(&work.secret, &work.secret, &work.tweak);
    p521_schnorr_status status =
        p521_make_secret_key(&key->internal_secret_key, &work.secret, P521_SCHNORR_DERIVED_KEY_IS_ZERO);
    if (status == P521_SCHNORR_OK) {
        p521_place_descend(&key->internal_place, &work.node, &parent_key, index);
    }
    p521_wipe(&work, sizeof(work));
    return status;
}

/* Replaces a public key by its child. */
static p521_schnorr_status p521_descend_public(p521_schnorr_extended_public_key *key, uint32_t index) {
    if (index >= P521_SCHNORR_HARDENED) {
        return P521_SCHNORR_HARDENED_FROM_A_PUBLIC_KEY;
    }
    if (key->internal_place.internal_depth >= P521_DEPTH_MAX) {
        return P521_SCHNORR_DERIVATION_TOO_DEEP;
    }
    p521_affine_point point;
    if (!p521_public_key_point(&point, &key->internal_public_key)) {
        return P521_SCHNORR_PUBLIC_KEY_NOT_ON_CURVE;
    }
    p521_schnorr_public_key parent_key;
    p521_public_key_copy(&parent_key, &key->internal_public_key);
    p521_derived_node node;
    p521_derive_child_node(&node, &key->internal_place, parent_key.internal_encoding, index);
    p521_scalar tweak;
    p521_scalar_from_draw(&tweak, node.draw);
    p521_schnorr_status status = p521_point_plus_multiple(&point, &point, &tweak, P521_SCHNORR_DERIVED_KEY_IS_ZERO);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    p521_public_key_set(&key->internal_public_key, &point);
    p521_place_descend(&key->internal_place, &node, &parent_key, index);
    return P521_SCHNORR_OK;
}

/* ---- Making and deriving. */

static P521_NEVER_INLINE p521_schnorr_status p521_root_of_seed(p521_schnorr_extended_secret_key *root,
                                                               const p521_byte_span *seed) {
    p521_secret_descent work;
    p521_derive_node(&work.node, &P521_MASTER_TAG, seed, 1u);
    p521_scalar_from_draw(&work.secret, work.node.draw);
    p521_schnorr_status status =
        p521_make_secret_key(&root->internal_secret_key, &work.secret, P521_SCHNORR_DERIVED_KEY_IS_ZERO);
    p521_place_zero(&root->internal_place);
    p521_copy_bytes(root->internal_place.internal_chain_code, work.node.chain_code, P521_SCHNORR_CHAIN_CODE_BYTES);
    p521_place_copy(&root->internal_place_again, &root->internal_place);
    p521_wipe(&work, sizeof(work));
    return status;
}

p521_schnorr_status p521_schnorr_extended_secret_key_from_seed(p521_schnorr_extended_secret_key *root,
                                                               const unsigned char *seed, size_t seed_length_bytes,
                                                               p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_schnorr_status status = P521_SCHNORR_SEED_WRONG_LENGTH;
    if (seed_length_bytes < P521_SCHNORR_SEED_MIN_BYTES || seed_length_bytes > P521_SCHNORR_SEED_MAX_BYTES) {
        used_detail->length_bytes = seed_length_bytes;
    } else {
        const p521_byte_span seed_span = {seed, seed_length_bytes};
        status = p521_root_of_seed(root, &seed_span);
        p521_clean_up();
    }
    /* One clear for every refusal: a seed whose hash is zero cannot be found to test its own. */
    if (status != P521_SCHNORR_OK) {
        p521_schnorr_extended_secret_key_clear(root);
    }
    return status;
}

/* Follows a path from `key`, in place. `position` ends at the index that was refused. */
static P521_NEVER_INLINE p521_schnorr_status p521_walk_secret(p521_schnorr_extended_secret_key *key,
                                                              const uint32_t *path, size_t path_length,
                                                              size_t *position) {
    p521_scalar secret;
    p521_schnorr_status status = p521_open_secret_key(&secret, &key->internal_secret_key);
    p521_wipe(&secret, sizeof(secret));
    if (status == P521_SCHNORR_OK) {
        status = p521_compare_places(&key->internal_place, &key->internal_place_again);
    }
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    for (*position = 0; *position < path_length; (*position)++) {
        status = p521_descend_secret(key, path[*position]);
        if (status != P521_SCHNORR_OK) {
            return status;
        }
    }
    p521_place_copy(&key->internal_place_again, &key->internal_place);
    *position = 0;
    return P521_SCHNORR_OK;
}

/* Copies a key and follows a path from it. The public function does not make the copy itself: what a compiler writes to
 * the stack to copy a secret must lie below the frame of the function that cleans it. */
static P521_NEVER_INLINE p521_schnorr_status p521_walk_secret_from(p521_schnorr_extended_secret_key *descendant,
                                                                   const p521_schnorr_extended_secret_key *start,
                                                                   const uint32_t *path, size_t path_length,
                                                                   size_t *position) {
    p521_secret_key_copy(&descendant->internal_secret_key, &start->internal_secret_key);
    p521_place_copy(&descendant->internal_place, &start->internal_place);
    p521_place_copy(&descendant->internal_place_again, &start->internal_place_again);
    return p521_walk_secret(descendant, path, path_length, position);
}

p521_schnorr_status p521_schnorr_extended_secret_key_derive(p521_schnorr_extended_secret_key *descendant,
                                                            const p521_schnorr_extended_secret_key *start,
                                                            const uint32_t *path, size_t path_length,
                                                            p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_schnorr_status status = p521_walk_secret_from(descendant, start, path, path_length, &used_detail->index);
    p521_clean_up();
    if (status != P521_SCHNORR_OK) {
        p521_schnorr_extended_secret_key_clear(descendant);
    }
    return status;
}

static p521_schnorr_status p521_walk_public(p521_schnorr_extended_public_key *key, const uint32_t *path,
                                            size_t path_length, size_t *position) {
    p521_affine_point point;
    p521_schnorr_status status = p521_open_public_key(&point, &key->internal_public_key);
    if (status == P521_SCHNORR_OK) {
        status = p521_compare_places(&key->internal_place, &key->internal_place_again);
    }
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    for (*position = 0; *position < path_length; (*position)++) {
        status = p521_descend_public(key, path[*position]);
        if (status != P521_SCHNORR_OK) {
            return status;
        }
    }
    p521_place_copy(&key->internal_place_again, &key->internal_place);
    *position = 0;
    return P521_SCHNORR_OK;
}

p521_schnorr_status p521_schnorr_extended_public_key_derive(p521_schnorr_extended_public_key *descendant,
                                                            const p521_schnorr_extended_public_key *start,
                                                            const uint32_t *path, size_t path_length,
                                                            p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_public_key_copy(&descendant->internal_public_key, &start->internal_public_key);
    p521_place_copy(&descendant->internal_place, &start->internal_place);
    p521_place_copy(&descendant->internal_place_again, &start->internal_place_again);
    p521_schnorr_status status = p521_walk_public(descendant, path, path_length, &used_detail->index);
    if (status != P521_SCHNORR_OK) {
        p521_extended_public_key_zero(descendant);
    }
    return status;
}

p521_schnorr_status p521_schnorr_extended_public_key_of(p521_schnorr_extended_public_key *extended_public_key,
                                                        const p521_schnorr_extended_secret_key *extended_secret_key,
                                                        p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    p521_schnorr_status status = p521_check_public_part(&extended_secret_key->internal_secret_key);
    if (status == P521_SCHNORR_OK) {
        status = p521_compare_places(&extended_secret_key->internal_place, &extended_secret_key->internal_place_again);
    }
    if (status != P521_SCHNORR_OK) {
        p521_extended_public_key_zero(extended_public_key);
        return status;
    }
    p521_public_key_copy(&extended_public_key->internal_public_key,
                         &extended_secret_key->internal_secret_key.internal_public_key);
    p521_place_copy(&extended_public_key->internal_place, &extended_secret_key->internal_place);
    p521_place_copy(&extended_public_key->internal_place_again, &extended_secret_key->internal_place_again);
    return P521_SCHNORR_OK;
}

const p521_schnorr_secret_key *
p521_schnorr_extended_secret_key_secret_key(const p521_schnorr_extended_secret_key *extended_secret_key) {
    return &extended_secret_key->internal_secret_key;
}

const p521_schnorr_public_key *
p521_schnorr_extended_public_key_public_key(const p521_schnorr_extended_public_key *extended_public_key) {
    return &extended_public_key->internal_public_key;
}

void p521_schnorr_extended_secret_key_clear(p521_schnorr_extended_secret_key *extended_secret_key) {
    p521_wipe(extended_secret_key, sizeof(*extended_secret_key));
    p521_clear_registers();
}

void p521_schnorr_public_key_identifier(const p521_schnorr_public_key *public_key,
                                        unsigned char identifier[P521_SCHNORR_KEY_IDENTIFIER_BYTES]) {
    const p521_byte_span input = {public_key->internal_encoding, P521_POINT_BYTES};
    p521_hash_fields(&P521_IDENTIFIER_TAG, &input, 1u, identifier, P521_SCHNORR_KEY_IDENTIFIER_BYTES);
}

/* ---- The 146 bytes. */

static void p521_write_envelope(unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES], unsigned char kind,
                                const p521_schnorr_tree_place *place, const unsigned char key[P521_NUMBER_BYTES]) {
    p521_copy_bytes(bytes, P521_ENVELOPE_FORMAT, P521_ENVELOPE_FORMAT_BYTES);
    bytes[P521_ENVELOPE_KIND_AT] = kind;
    bytes[P521_ENVELOPE_DEPTH_AT] = (unsigned char)place->internal_depth;
    p521_copy_bytes(&bytes[P521_ENVELOPE_FINGERPRINT_AT], place->internal_parent_fingerprint,
                    P521_SCHNORR_FINGERPRINT_BYTES);
    p521_index_to_bytes(&bytes[P521_ENVELOPE_INDEX_AT], place->internal_child_index);
    p521_copy_bytes(&bytes[P521_ENVELOPE_CHAIN_CODE_AT], place->internal_chain_code, P521_SCHNORR_CHAIN_CODE_BYTES);
    p521_copy_bytes(&bytes[P521_ENVELOPE_KEY_AT], key, P521_NUMBER_BYTES);
}

/* Reads all but the key. */
static p521_schnorr_status p521_read_envelope(p521_schnorr_tree_place *place, unsigned char expected_kind,
                                              const unsigned char *bytes, size_t length_bytes,
                                              p521_schnorr_error_detail *detail) {
    if (length_bytes != P521_SCHNORR_EXTENDED_KEY_BYTES) {
        detail->length_bytes = length_bytes;
        return P521_SCHNORR_EXTENDED_KEY_WRONG_LENGTH;
    }
    if (p521_compare_public_bytes(bytes, P521_ENVELOPE_FORMAT, P521_ENVELOPE_FORMAT_BYTES) != 0) {
        return P521_SCHNORR_EXTENDED_KEY_UNKNOWN_FORMAT;
    }
    if (bytes[P521_ENVELOPE_KIND_AT] != expected_kind) {
        detail->first_byte = bytes[P521_ENVELOPE_KIND_AT];
        return P521_SCHNORR_EXTENDED_KEY_WRONG_KIND;
    }
    place->internal_depth = bytes[P521_ENVELOPE_DEPTH_AT];
    p521_copy_bytes(place->internal_parent_fingerprint, &bytes[P521_ENVELOPE_FINGERPRINT_AT],
                    P521_SCHNORR_FINGERPRINT_BYTES);
    place->internal_child_index = p521_index_from_bytes(&bytes[P521_ENVELOPE_INDEX_AT]);
    p521_copy_bytes(place->internal_chain_code, &bytes[P521_ENVELOPE_CHAIN_CODE_AT], P521_SCHNORR_CHAIN_CODE_BYTES);
    int has_a_parent =
        place->internal_child_index != 0 || p521_index_from_bytes(place->internal_parent_fingerprint) != 0;
    if (place->internal_depth == 0 && has_a_parent) {
        return P521_SCHNORR_EXTENDED_KEY_ROOT_WITH_A_PARENT;
    }
    return P521_SCHNORR_OK;
}

static P521_NEVER_INLINE p521_schnorr_status p521_write_secret_envelope(
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES], const p521_schnorr_extended_secret_key *extended_secret_key) {
    p521_scalar secret;
    p521_schnorr_status status = p521_open_secret_key(&secret, &extended_secret_key->internal_secret_key);
    if (status == P521_SCHNORR_OK) {
        status = p521_compare_places(&extended_secret_key->internal_place, &extended_secret_key->internal_place_again);
    }
    if (status == P521_SCHNORR_OK) {
        unsigned char secret_bytes[P521_SCALAR_BYTES];
        p521_scalar_to_bytes(secret_bytes, &secret);
        p521_write_envelope(bytes, P521_ENVELOPE_SECRET_KIND, &extended_secret_key->internal_place, secret_bytes);
        p521_wipe(secret_bytes, sizeof(secret_bytes));
    }
    p521_wipe(&secret, sizeof(secret));
    return status;
}

p521_schnorr_status
p521_schnorr_extended_secret_key_serialize(const p521_schnorr_extended_secret_key *extended_secret_key,
                                           unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES],
                                           p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    p521_schnorr_status status = p521_write_secret_envelope(bytes, extended_secret_key);
    p521_clean_up();
    if (status != P521_SCHNORR_OK) {
        p521_zero_bytes(bytes, P521_SCHNORR_EXTENDED_KEY_BYTES);
    }
    return status;
}

p521_schnorr_status
p521_schnorr_extended_public_key_serialize(const p521_schnorr_extended_public_key *extended_public_key,
                                           unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES],
                                           p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    (void)p521_start_detail(detail, &own_detail);
    p521_affine_point point;
    p521_schnorr_status status = p521_open_public_key(&point, &extended_public_key->internal_public_key);
    if (status == P521_SCHNORR_OK) {
        status = p521_compare_places(&extended_public_key->internal_place, &extended_public_key->internal_place_again);
    }
    if (status != P521_SCHNORR_OK) {
        p521_zero_bytes(bytes, P521_SCHNORR_EXTENDED_KEY_BYTES);
        return status;
    }
    p521_write_envelope(bytes, P521_ENVELOPE_PUBLIC_KIND, &extended_public_key->internal_place,
                        extended_public_key->internal_public_key.internal_encoding);
    return P521_SCHNORR_OK;
}

/* Reads the place, the chain code and the secret. */
static P521_NEVER_INLINE p521_schnorr_status
p521_read_secret_envelope(p521_schnorr_extended_secret_key *extended_secret_key, const unsigned char *bytes,
                          size_t length_bytes, p521_schnorr_error_detail *detail) {
    p521_schnorr_status status = p521_read_envelope(&extended_secret_key->internal_place, P521_ENVELOPE_SECRET_KIND,
                                                    bytes, length_bytes, detail);
    if (status != P521_SCHNORR_OK) {
        return status;
    }
    p521_place_copy(&extended_secret_key->internal_place_again, &extended_secret_key->internal_place);
    return p521_read_secret_key(&extended_secret_key->internal_secret_key, &bytes[P521_ENVELOPE_KEY_AT]);
}

p521_schnorr_status p521_schnorr_extended_secret_key_parse(p521_schnorr_extended_secret_key *extended_secret_key,
                                                           const unsigned char *bytes, size_t length_bytes,
                                                           p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_schnorr_status status = p521_read_secret_envelope(extended_secret_key, bytes, length_bytes, used_detail);
    p521_clean_up();
    if (status != P521_SCHNORR_OK) {
        p521_schnorr_extended_secret_key_clear(extended_secret_key);
    }
    return status;
}

p521_schnorr_status p521_schnorr_extended_public_key_parse(p521_schnorr_extended_public_key *extended_public_key,
                                                           const unsigned char *bytes, size_t length_bytes,
                                                           p521_schnorr_error_detail *detail) {
    p521_schnorr_error_detail own_detail;
    p521_schnorr_error_detail *used_detail = p521_start_detail(detail, &own_detail);
    p521_schnorr_status status = p521_read_envelope(&extended_public_key->internal_place, P521_ENVELOPE_PUBLIC_KIND,
                                                    bytes, length_bytes, used_detail);
    if (status == P521_SCHNORR_OK) {
        p521_place_copy(&extended_public_key->internal_place_again, &extended_public_key->internal_place);
        status = p521_schnorr_public_key_parse(&extended_public_key->internal_public_key, &bytes[P521_ENVELOPE_KEY_AT],
                                               P521_POINT_BYTES, used_detail);
    }
    if (status != P521_SCHNORR_OK) {
        p521_extended_public_key_zero(extended_public_key);
    }
    return status;
}

#endif
