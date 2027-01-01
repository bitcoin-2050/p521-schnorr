# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Plants one fault at a time in a copy of the library, and runs the tests: every fault must be caught.

Usage: python3 -I tests/plant_faults.py <empty folder> [part of the name of the faults to plant]
       python3 -I tests/plant_faults.py --texts    says only whether each fault still finds the text it changes

The copies go into the folder given, one for each of the faults tried at the same time. A fault is a change that
compiles and that a hurried programmer could write: a reserved bit let through, a nonce that signs twice, a proof
that nobody checks. The program ends with an error if the tests pass on a fault, or if they fail without one. It
takes a few minutes.
"""

import collections
import concurrent.futures
import os
import pathlib
import re
import shutil
import subprocess
import sys

LIBRARY = pathlib.Path(__file__).resolve().parent.parent
COPIED_FOLDERS = ("include", "src", "tests", "benchmarks", "examples")
MODULES = ("TWEAK", "DERIVATION", "MUSIG2", "ADAPTOR", "FROST", "BIP")
TEST_TIMEOUT_SECONDS = 600
FAULTS_AT_ONCE = min(4, os.cpu_count() or 1)

Change = collections.namedtuple("Change", "file old new")

SIGN, VERIFY, ENCODING, BATCH = "src/sign.h", "src/verify.h", "src/encoding.h", "src/batch.h"
POINT, LIBRARY_FILE = "src/point.h", "src/p521_schnorr.c"
GENERATOR, INVERSION, FIELD = "src/generator_multiply.h", "src/secret_inversion.h", "src/field.h"
TWEAK, DERIVATION, ADAPTOR = "src/modules/tweak.h", "src/modules/derivation.h", "src/modules/adaptor.h"
BIP, SHA256 = "src/modules/bip.h", "src/modules/sha256.h"
KEY_ADDITION, OWN = "src/modules/key_addition.h", "src/modules/own_signature.h"
MUSIG_GROUP, MUSIG_NONCE, MUSIG_SESSION = (
    "src/modules/musig2_group.h", "src/modules/musig2_nonce.h", "src/modules/musig2_session.h")
FROST_GROUP, FROST_NONCE, FROST_SESSION, FROST_CREATION = (
    "src/modules/frost_group.h", "src/modules/frost_nonce.h", "src/modules/frost_session.h",
    "src/modules/frost_creation.h")


def never(condition):
    """The test of a condition that no longer refuses anything. What it computes is still computed."""
    return condition.replace("if (", "if (0 && (", 1).replace(") {", ")) {", 1)


def without_check(file, condition):
    return [Change(file, condition, never(condition))]


OWN_SIGNATURE = "    *cause = p521_check_own_signature(&made, &secret_key->internal_public_key, message);\n"
WEIGHT_RANGE = "        if (!p521_scalar_from_bytes(weight, draw) || p521_scalar_is_zero(weight)) {"

# The faults that each suite must catch.
FAULTS = {
    "test_p521_schnorr.c": {
        # What is read.
        "reserved bits of a signature ignored": without_check(
            VERIFY, "    if ((signature->bytes[0] & P521_SIGNATURE_RESERVED_BITS) != 0) {"),
        "bytes after a signature ignored": [
            Change(VERIFY, "if (signature->length_bytes != P521_WIRE_SIGNATURE_BYTES) {",
                   "if (signature->length_bytes < P521_WIRE_SIGNATURE_BYTES) {")],
        "bytes after a public key ignored": [
            Change(LIBRARY_FILE, "    if (length_bytes != P521_POINT_BYTES) {",
                   "    if (length_bytes < P521_POINT_BYTES) {")],
        "bytes after a secret key ignored": [
            Change(LIBRARY_FILE, "    if (length_bytes != P521_SCALAR_BYTES) {",
                   "    if (length_bytes < P521_SCALAR_BYTES) {")],
        "response at or above n accepted": [
            Change(VERIFY, "    if (!p521_scalar_from_bytes(&decoded->response, decoded->parts.response)) {",
                   "    if (!p521_scalar_from_bytes(&decoded->response, decoded->parts.response) && 0) {")],
        "nonce off the curve not named": [
            Change(VERIFY, "    if (!p521_affine_from_x_and_parity(&decoded->nonce_point, &x_coordinate, y_is_odd)) {",
                   "    if (!p521_affine_from_x_and_parity(&decoded->nonce_point, &x_coordinate, y_is_odd) && 0) {")],
        "reserved bits of a key ignored": [
            Change(ENCODING, "    if ((encoding[0] & P521_POINT_RESERVED_BITS) != 0) {", "    if (0) {"),
            Change(ENCODING, "(x_bytes[0] & ~P521_POINT_PARITY_BIT)", "(x_bytes[0] & 1u)")],
        "coordinate at or above p accepted": [
            Change(ENCODING, "    if (!p521_field_from_bytes(x_coordinate, x_bytes)) {",
                   "    if (!p521_field_from_bytes(x_coordinate, x_bytes) && 0) {")],
        "key off the curve accepted": [
            Change(ENCODING, "    if (!p521_affine_from_x_and_parity(point, &x_coordinate, y_is_odd)) {",
                   "    if (!p521_affine_from_x_and_parity(point, &x_coordinate, y_is_odd) && 0) {")],
        # What is computed.
        "check of the signer blind to the bytes of R": without_check(
            LIBRARY_FILE, "    if (memcmp(nonce_encoding, made->parts.nonce_point, P521_POINT_BYTES) != 0) {"),
        "check of the signer blind to an s too large": without_check(
            LIBRARY_FILE, "    if (!p521_scalar_from_bytes(&made->response, made->parts.response)) {"),
        "folded product of the field product taken once": [
            Change(FIELD, "p521_uint128_add_product(&column, left_1, twice_right_8);",
                   "p521_uint128_add_product(&column, left_1, right_8);")],
        "folded product of the field square taken twice instead of four times": [
            Change(FIELD, "p521_uint128_add_product(&column, four_limb_1, limb_8);",
                   "p521_uint128_add_product(&column, twice_limb_1, limb_8);")],
        "inversion of the signer with fewer rounds than the bound": [
            Change(INVERSION, "#define P521_INVERSION_ROUNDS 25", "#define P521_INVERSION_ROUNDS 24")],
        "step of the inversion that swaps whatever delta is": [
            Change(INVERSION, "p521_mask swaps = is_odd & is_delta_positive;", "p521_mask swaps = is_odd;")],
        "last addition of the signer by the mixed formula": [
            Change(GENERATOR, """    p521_projective_from_jacobian(&work);
    p521_projective_add_affine(&work.sum, &work.entry, &work.terms);
""", """    p521_jacobian_add_affine_unchecked(&work.running_sum, &work.running_sum, &work.entry);
    p521_projective_from_jacobian(&work);
""")],
        "secret key of zero accepted": [
            Change(LIBRARY_FILE, "    } else if (p521_scalar_is_zero(&scalar)) {", "    } else if (0) {")],
        "refused key left as it was": [
            Change(LIBRARY_FILE, """        used_detail->first_byte = error == P521_POINT_RESERVED_BITS_SET ? bytes[0] : 0u;
        p521_public_key_zero(public_key);
""", """        used_detail->first_byte = error == P521_POINT_RESERVED_BITS_SET ? bytes[0] : 0u;
""")],
        # What a signature binds.
        "points compared by x alone": [
            Change(POINT, """    if (!p521_field_equals(&point->x_numerator, &scaled_x)) {
        return 0;
    }
    p521_field_element z_cubed;
    p521_field_mul(&z_cubed, &z_squared, &point->z_denominator);
    p521_field_element scaled_y;
    p521_field_mul(&scaled_y, &affine->y_coordinate, &z_cubed);
""", """    if (!p521_field_equals(&point->x_numerator, &scaled_x)) {
        return 0;
    }
    return 1;
    p521_field_element z_cubed;
    p521_field_mul(&z_cubed, &z_squared, &point->z_denominator);
    p521_field_element scaled_y;
    p521_field_mul(&scaled_y, &affine->y_coordinate, &z_cubed);
""")],
        "challenge that does not bind the key": [
            Change(VERIFY, "{nonce_point, P521_POINT_BYTES}, {public_key, P521_POINT_BYTES}, {message",
                   "{nonce_point, P521_POINT_BYTES}, {nonce_point, P521_POINT_BYTES}, {message")],
        "nonce that does not depend on the message": [
            Change(SIGN, "p521_hash_fields(&P521_NONCE_TAG, nonce_inputs, 3u,",
                   "p521_hash_fields(&P521_NONCE_TAG, nonce_inputs, 2u,")],
        "signature given without being verified": [
            Change(LIBRARY_FILE, OWN_SIGNATURE, OWN_SIGNATURE + "    *cause = P521_SCHNORR_OK;\n")],
        "signature checked over the bytes that made it": [
            Change(LIBRARY_FILE, "    p521_challenge(challenge, made->parts.nonce_point, key_encoding, message);",
                   "    p521_challenge(challenge, made->parts.nonce_point, public_key->internal_encoding, message);")],
        "point refused before the number of a signature": [
            Change(VERIFY, """    if (!p521_scalar_from_bytes(&decoded->response, decoded->parts.response)) {
        return P521_SCHNORR_RESPONSE_NOT_BELOW_ORDER;
    }
    if (!p521_affine_from_x_and_parity(&decoded->nonce_point, &x_coordinate, y_is_odd)) {
        return P521_SCHNORR_NONCE_NOT_ON_CURVE;
    }
""", """    if (!p521_affine_from_x_and_parity(&decoded->nonce_point, &x_coordinate, y_is_odd)) {
        return P521_SCHNORR_NONCE_NOT_ON_CURVE;
    }
    if (!p521_scalar_from_bytes(&decoded->response, decoded->parts.response)) {
        return P521_SCHNORR_RESPONSE_NOT_BELOW_ORDER;
    }
""")],
        "second byte of a coordinate not compared with p": [
            Change(FIELD, "    for (size_t i = 1; i < P521_FIELD_BYTES; i++) {\n        if (bytes[i] != ",
                   "    for (size_t i = 2; i < P521_FIELD_BYTES; i++) {\n        if (bytes[i] != ")],
        "one carry instead of two before the canonical form": [
            Change(FIELD, "    p521_field_ripple_carry(canonical);\n    p521_field_ripple_carry(canonical);\n"
                          "    p521_field_turn_prime_into_zero(canonical);",
                   "    p521_field_ripple_carry(canonical);\n    p521_field_turn_prime_into_zero(canonical);")],
        "product given without a look at the curve": [
            Change(GENERATOR, "    return p521_affine_is_on_curve(product);",
                   "    return p521_affine_is_on_curve(product) || 1;")],
        "sum that is infinity compared with a point": [
            Change(POINT, """const p521_affine_point *affine) {
    if (p521_jacobian_is_infinity(point)) {
        return 0;
    }
""", """const p521_affine_point *affine) {
""")],
        # The batch.
        "batch of exactly 64 verified one by one": [
            Change(LIBRARY_FILE, "    if (item_count < P521_SMALLEST_BATCH_FOR_THE_EQUATION) {",
                   "    if (item_count <= P521_SMALLEST_BATCH_FOR_THE_EQUATION) {")],
        "every weight equal to one": [
            Change(BATCH, WEIGHT_RANGE, "        p521_scalar_copy(weight, &P521_SCALAR_ONE);\n        if (0) {")],
        "weight of zero accepted": [
            Change(BATCH, WEIGHT_RANGE, "        if (!p521_scalar_from_bytes(weight, draw)) {")],
        "window that the fast additions could not sum left as it is": [
            Change("src/multiscalar.h", "    if (p521_may_be_spoiled(&window_sum)) {", "    if (0) {")],
        "sum that a fast addition could not make left as it is": [
            Change("src/multiscalar.h", "    if (p521_may_be_spoiled(sum)) {", "    if (0) {")],
        "weight source that fails not seen": [
            Change(BATCH, "        if (!weight_source(source_context, draw)) {",
                   "        if (!weight_source(source_context, draw) && 0) {")],
        "scratch space one byte too small accepted": [
            Change(LIBRARY_FILE, "scratch_length_bytes < layout.total_bytes) {",
                   "scratch_length_bytes + 1u < layout.total_bytes) {")],
        "misaligned scratch space accepted": without_check(LIBRARY_FILE, "    if (!p521_is_aligned(scratch)) {"),
        "bad batch refused without a name": [
            Change(LIBRARY_FILE, """        return P521_SCHNORR_OK;
    }
    return p521_verify_one_by_one(items, item_count, used_detail);""", """        return P521_SCHNORR_OK;
    }
    return P521_SCHNORR_BATCH_INVALID_SIGNATURE;""")],
        "key never read accepted in a batch": [
            Change(BATCH, "    if (!p521_public_key_point(&prepared->key_point, item->public_key)) {",
                   "    if (!p521_public_key_point(&prepared->key_point, item->public_key) && 0) {")],
    },
    "test_tweak.c": {
        "tweak of zero accepted": [
            Change(TWEAK, "    if (p521_scalar_is_zero(tweak)) {", "    if (0) {"),
            Change(TWEAK, "    if (status == P521_SCHNORR_OK && p521_scalar_is_zero(tweak)) {", "    if (0) {")],
        "tweak at or above n accepted": [
            Change(TWEAK, "    if (!p521_scalar_from_bytes(tweak, bytes)) {",
                   "    if (!p521_scalar_from_bytes(tweak, bytes) && 0) {")],
        "secret that changed opened": [
            Change(KEY_ADDITION, "return is_its_secret ? P521_SCHNORR_OK :",
                   "return is_its_secret || 1 ? P521_SCHNORR_OK :")],
        "secret that became zero taken for a cleared key": [
            Change(TWEAK, "    p521_schnorr_status status = p521_open_secret_key(&secret, secret_key);",
                   "    if (!p521_secret_of_key(&secret, secret_key)) {\n        return P521_SCHNORR_SECRET_KEY_ZERO;\n    }\n"
                   "    p521_schnorr_status status = p521_open_secret_key(&secret, secret_key);")],
        "key whose bytes changed opened": [
            Change(KEY_ADDITION, "return is_whole ? P521_SCHNORR_OK :", "return is_whole || 1 ? P521_SCHNORR_OK :")],
        "commitment never compared": [
            Change(TWEAK, "return is_same ? P521_SCHNORR_OK :", "return is_same || 1 ? P521_SCHNORR_OK :")],
        "commitment that does not bind the internal key": [
            Change(TWEAK, "inputs[2] = {{internal_key, P521_POINT_BYTES},", "inputs[2] = {{internal_key, 1u},")],
    },
    "test_derivation.c": {
        "bits above a word of the secret not seen": [
            Change(KEY_ADDITION, "!p521_secret_words_fit(secret) ||", "(0 && !p521_secret_words_fit(secret)) ||")],
        "child of a secret that changed": [
            Change(DERIVATION, "    p521_schnorr_status status = p521_open_secret_key(&secret, &key->internal_secret_key);",
                   "    (void)p521_open_secret_key(&secret, &key->internal_secret_key);\n"
                   "    p521_schnorr_status status = p521_check_public_part(&key->internal_secret_key);")],
        "place that changed not seen": [
            Change(DERIVATION, "return difference == 0 ? P521_SCHNORR_OK :",
                   "return difference == 0 || 1 ? P521_SCHNORR_OK :")],
        "chain code compared without its last byte": [
            Change(DERIVATION, "    for (size_t i = 0; i < P521_SCHNORR_CHAIN_CODE_BYTES; i++) {\n        difference",
                   "    for (size_t i = 0; i + 1u < P521_SCHNORR_CHAIN_CODE_BYTES; i++) {\n        difference")],
        "tree without a last level": [
            Change(DERIVATION, "if (key->internal_place.internal_depth >= P521_DEPTH_MAX) {\n"
                               "        return P521_SCHNORR_DERIVATION_TOO_DEEP;\n    }\n    p521_secret_descent work;",
                   "p521_secret_descent work;")],
        "hardened child of a public key": without_check(DERIVATION, "    if (index >= P521_SCHNORR_HARDENED) {"),
        "seed of 31 bytes accepted": [
            Change(DERIVATION, "if (seed_length_bytes < P521_SCHNORR_SEED_MIN_BYTES ||",
                   "if (seed_length_bytes + 1u < P521_SCHNORR_SEED_MIN_BYTES ||")],
        "bytes after a seed ignored": [
            Change(DERIVATION, "|| seed_length_bytes > P521_SCHNORR_SEED_MAX_BYTES) {",
                   "|| seed_length_bytes > P521_SCHNORR_SEED_MAX_BYTES + 1u) {")],
        "bytes after an extended key ignored": [
            Change(DERIVATION, "    if (length_bytes != P521_SCHNORR_EXTENDED_KEY_BYTES) {",
                   "    if (length_bytes < P521_SCHNORR_EXTENDED_KEY_BYTES) {")],
        "root that names a parent accepted": without_check(
            DERIVATION, "    if (place->internal_depth == 0 && has_a_parent) {"),
        "public key read as a secret one": without_check(
            DERIVATION, "    if (bytes[P521_ENVELOPE_KIND_AT] != expected_kind) {"),
        "extended key of another version accepted": [
            Change(DERIVATION, "    if (p521_compare_public_bytes(bytes, P521_ENVELOPE_FORMAT, P521_ENVELOPE_FORMAT_BYTES)",
                   "    if (p521_compare_public_bytes(bytes, P521_ENVELOPE_FORMAT, 4u)")],
    },
    "test_bip.c": {
        "first byte of a key not looked at": [
            Change(BIP, "    if ((bytes[0] & ~(P521_BIP_PARITY_BIT | P521_BIP_X_HIGH_BIT)) != P521_BIP_CONTAINS_A_POINT) {", "    if (0) {")],
        "first byte of a secret key not looked at": [
            Change(BIP, "    if ((bytes[0] & ~P521_BIP_NUMBER_HIGH_BIT) != P521_BIP_CONTAINS_A_NUMBER) {", "    if (0) {")],
        "first byte of a signature not looked at": [
            Change(BIP, "    if ((signature[0] & ~free_bits) != (P521_BIP_CONTAINS_A_POINT | P521_BIP_CONTAINS_A_NUMBER)) {",
                   "    if ((signature[0] & 0u) != free_bits - 7u) {")],
        "high bit of s lost": [
            Change(BIP, "    parts->response[0] = (unsigned char)((wire[0] & P521_BIP_NUMBER_HIGH_BIT) >> P521_BIP_NUMBER_HIGH_BIT_SHIFT);",
                   "    parts->response[0] = 0;")],
        "parity of a point lost": [
            Change(BIP, "    return (unsigned char)(parity | ((unsigned)first_byte & P521_BIP_X_HIGH_BIT));",
                   "    return (unsigned char)((parity & 0u) | ((unsigned)first_byte & P521_BIP_X_HIGH_BIT));")],
        "challenge that does not bind the public key": [
            Change(BIP, "    p521_bip_write_point(written_point, public_key);\n    p521_sha256_absorb(&state, written_point, sizeof(written_point));\n",
                   "    (void)public_key;\n")],
        "challenge under the tag of the nonce": [
            Change(BIP, "    p521_bip_start_hash(&state, &P521_BIP_CHALLENGE_TAG);", "    p521_bip_start_hash(&state, &P521_BIP_NONCE_TAG);")],
        "counter of the expansion that stays at zero": [Change(BIP, "        counter++;\n", "        (void)counter;\n")],
        "length left out of the expansion": [
            Change(BIP, "    p521_bip_write_number(encoded_number, input_length_bytes);\n    p521_sha256_absorb(&common, encoded_number, sizeof(encoded_number));\n",
                   "    (void)input_length_bytes;\n")],
        "nonce without the random bytes": [
            Change(BIP, "(work->masked_secret[i] ^ work->mask[i])", "(work->masked_secret[i] ^ (work->mask[i] & 0u))")],
        "signature given without a check": [
            Change(BIP, "        *cause = p521_bip_verify_parts(&made, &key_point, message);", "        *cause = P521_SCHNORR_OK;")],
        "message too long signed": [
            Change(BIP, "    if (message_length_bytes > P521_SCHNORR_BIP_SIGNED_MESSAGE_MAX_BYTES) {", "    if (message_length_bytes == SIZE_MAX) {")],
        "padding of a hash that forgets the longer case": [
            Change(SHA256, "(P521_SHA256_LENGTH_FIELD_OFFSET + P521_SHA256_BLOCK_SIZE_BYTES - used_in_last_block) %\n                               P521_SHA256_BLOCK_SIZE_BYTES;",
                   "used_in_last_block <= P521_SHA256_LENGTH_FIELD_OFFSET ? P521_SHA256_LENGTH_FIELD_OFFSET - used_in_last_block : 0u;")],
    },
    "test_adaptor.c": {
        "pre-signature without a nonce accepted": without_check(
            ADAPTOR, "    if (p521_compare_public_bytes(decoded->parts.nonce_point, adaptor_encoding, "
                     "P521_POINT_BYTES) == 0) {"),
        "bytes after a pre-signature ignored": [
            Change(ADAPTOR, "    if (presignature->length_bytes != P521_SCHNORR_PRESIGNATURE_BYTES) {",
                   "    if (presignature->length_bytes < P521_SCHNORR_PRESIGNATURE_BYTES) {")],
        "nonce that does not depend on the point": [
            Change(ADAPTOR, "{statement->adaptor_point->internal_encoding, P521_POINT_BYTES},",
                   "{statement->public_key->internal_encoding, P521_POINT_BYTES},")],
        "pre-signature completed without being checked": [
            Change(ADAPTOR, "    p521_schnorr_status status = p521_verify_presignature(decoded, statement, presignature, "
                            "detail);\n    if (status == P521_SCHNORR_OK) {\n        p521_scalar_add",
                   "    p521_schnorr_status status = p521_read_presignature(decoded, presignature, "
                   "detail);\n    if (status == P521_SCHNORR_OK) {\n        p521_scalar_add")],
        "secret that changed written": [
            Change(ADAPTOR, "    p521_schnorr_status status = p521_open_secret_key(&secret, adaptor_secret);",
                   "    (void)p521_open_secret_key(&secret, adaptor_secret);\n"
                   "    p521_schnorr_status status = p521_check_public_part(adaptor_secret);")],
        "bytes of a cleared secret said to be good": [
            Change(ADAPTOR, "    p521_schnorr_status status = p521_write_adaptor_secret(bytes, adaptor_secret);",
                   "    (void)p521_write_adaptor_secret(bytes, adaptor_secret);\n"
                   "    p521_schnorr_status status = P521_SCHNORR_OK;")],
        "secret given without being compared with its point": [
            Change(ADAPTOR, "adaptor_point->internal_encoding, P521_POINT_BYTES) != 0) {",
                   "adaptor_point->internal_encoding, P521_POINT_BYTES) == 2) {")],
        "signature of another pre-signature accepted": [
            Change(ADAPTOR, """                                  P521_POINT_BYTES) != 0) {
        return P521_SCHNORR_PRESIGNATURE_OF_ANOTHER_SIGNATURE;""", """                                  P521_POINT_BYTES) == 2) {
        return P521_SCHNORR_PRESIGNATURE_OF_ANOTHER_SIGNATURE;""")],
        "pre-signature checked over the bytes that made it": [
            Change(ADAPTOR, "    p521_encode_point(key_encoding, key_point);",
                   "    p521_encode_point(key_encoding, key_point);\n    p521_copy_bytes(key_encoding, "
                   "kept_encoding, P521_POINT_BYTES);"),
            Change(ADAPTOR, "static int p521_presignature_equation_holds(const p521_decoded_signature *decoded,",
                   "static int p521_presignature_equation_holds(const unsigned char *kept_encoding, "
                   "const p521_decoded_signature *decoded,"),
            Change(ADAPTOR, "p521_presignature_equation_holds(decoded, statement->message,",
                   "p521_presignature_equation_holds(statement->public_key->internal_encoding, decoded, "
                   "statement->message,")],
        "signature of a module checked over the bytes that made it": [
            Change(OWN, "    return p521_verify_parts(made, &key_point, key_encoding, message);",
                   "    return p521_verify_parts(made, &key_point, public_key->internal_encoding, message);")],
        "pre-signature given without being verified": [
            Change(ADAPTOR, "    return *cause == P521_SCHNORR_OK ? P521_SCHNORR_OK : "
                            "P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED;", "    return P521_SCHNORR_OK;")],
    },
    "test_musig2.c": {
        "key that comes twice accepted": [
            Change(MUSIG_GROUP, "    p521_schnorr_status status = p521_musig_check_members_differ(members, member_count, "
                                "used_detail);", "    p521_schnorr_status status = P521_SCHNORR_OK;")],
        "weights that do not bind the list": [
            Change(MUSIG_GROUP, "{group->internal_list_hash, P521_SCHNORR_MUSIG_LIST_HASH_BYTES},",
                   "{group->internal_list_hash, 0u},")],
        "random bytes of zero accepted": without_check(
            MUSIG_NONCE, "    if (p521_secret_bytes_are_zero(request->fresh, P521_SCHNORR_MUSIG_FRESH_BYTES)) {"),
        "random bytes left after a nonce": [
            Change(MUSIG_NONCE, "    p521_wipe(fresh, P521_SCHNORR_MUSIG_FRESH_BYTES);\n", "    (void)fresh;\n")],
        "nonce kept after a share": [
            Change(MUSIG_SESSION, "    p521_schnorr_musig_secret_nonce_clear(secret_nonce);\n    p521_clean_up();",
                   "    p521_clean_up();")],
        "nonce kept after a refused share": [
            Change(MUSIG_SESSION, "    p521_schnorr_musig_secret_nonce_clear(secret_nonce);\n    p521_clean_up();",
                   "    if (status == P521_SCHNORR_OK) {\n        p521_schnorr_musig_secret_nonce_clear(secret_nonce);\n"
                   "    }\n    p521_clean_up();")],
        "nonce of another message accepted": without_check(
            MUSIG_SESSION, "    if (secret_nonce->internal_is_for_a_message != 0) {"),
        "nonce of another group accepted": [
            Change(MUSIG_SESSION, "    if (secret_nonce->internal_is_for_a_group != 0 &&", "    if (0 &&")],
        "nonce that is not in the session accepted": [
            Change(MUSIG_SESSION, "return is_registered ? P521_SCHNORR_OK :",
                   "return is_registered || 1 ? P521_SCHNORR_OK :")],
        "binding that does not cover the message": [
            Change(MUSIG_SESSION, "p521_hash_fields(&P521_MUSIG_BINDING_TAG, inputs, 4u,",
                   "p521_hash_fields(&P521_MUSIG_BINDING_TAG, inputs, 3u,")],
        "public nonce that comes twice accepted": [
            Change(MUSIG_SESSION, "        status = p521_musig_check_nonces_differ(public_nonces, member_count, detail);\n",
                   "")],
        "share joined without being checked": [
            Change(MUSIG_SESSION, "    p521_schnorr_status status = p521_musig_check_share(session, member_index, share);",
                   "    p521_schnorr_status status = P521_SCHNORR_OK;")],
        "share given without being verified": [
            Change(MUSIG_SESSION, "    *cause = p521_musig_check_own_share(session, signer_index, share);\n", "")],
        "session that changed not seen": without_check(
            MUSIG_SESSION, "    if (status == P521_SCHNORR_OK && !p521_musig_session_is_whole(session)) {"),
        "nonce compared with the session by its first point alone": [
            Change(MUSIG_SESSION, "registered,\n                                                  "
                                  "P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES) == 0;",
                   "registered,\n                                                  P521_POINT_BYTES) == 0;")],
    },
    "test_frost.c": {
        "threshold of one accepted": [
            Change(FROST_GROUP, "return threshold >= P521_SCHNORR_FROST_SMALLEST_THRESHOLD &&",
                   "return threshold >= 1u &&")],
        "share dealt from a key that changed": [
            Change(FROST_GROUP, "        status = p521_open_secret_key(&coefficient, &dealer_keys[i]);",
                   "        (void)p521_open_secret_key(&coefficient, &dealer_keys[i]);\n"
                   "        status = p521_check_public_part(&dealer_keys[i]);")],
        "secret share not compared with the commitment": [
            Change(FROST_GROUP, "expected_encoding, P521_POINT_BYTES) != 0) {",
                   "expected_encoding, P521_POINT_BYTES) == 2) {")],
        "zeroes written for a share that is not there": [
            Change(FROST_GROUP, "return status == P521_SCHNORR_SECRET_KEY_ZERO ? P521_SCHNORR_FROST_NOT_READY : status;",
                   "return status == P521_SCHNORR_SECRET_KEY_ZERO ? P521_SCHNORR_OK : status;")],
        "share that changed written": [
            Change(FROST_GROUP, "    p521_schnorr_status status = p521_open_secret_key(&scalar, "
                                "&key_share->internal_secret_share);",
                   "    (void)p521_open_secret_key(&scalar, &key_share->internal_secret_share);\n"
                   "    p521_schnorr_status status = p521_check_public_part(&key_share->internal_secret_share);")],
        "share written without the last bit": [
            Change(FROST_GROUP, "        p521_scalar_to_bytes(secret_share, &scalar);\n",
                   "        p521_scalar_to_bytes(secret_share, &scalar);\n        secret_share[P521_SCALAR_BYTES - 1u] &= 0xfeu;\n")],
        "two equal halves of random bytes accepted": [
            Change(FROST_NONCE, """                 p521_secret_bytes_are_zero(second_half, P521_FROST_HALF_FRESH_BYTES) ||
                 p521_secret_bytes_are_zero(difference, P521_FROST_HALF_FRESH_BYTES);""",
                   "                 p521_secret_bytes_are_zero(second_half, P521_FROST_HALF_FRESH_BYTES);")],
        "signer that comes twice accepted": [
            Change(FROST_SESSION, "if (signers[i].identifier <= earlier_identifier) {",
                   "if (signers[i].identifier < earlier_identifier) {")],
        "one signer too few accepted": [
            Change(FROST_SESSION, "if (session->internal_signer_count < session->internal_group->internal_threshold) {",
                   "if (session->internal_signer_count + 1u < session->internal_group->internal_threshold) {")],
        "binding factor that does not cover the list": [
            Change(FROST_SESSION, "    p521_shake256_squeeze(&sponge, hash, P521_SCHNORR_FROST_SESSION_HASH_BYTES);",
                   "    p521_zero_bytes(hash, P521_SCHNORR_FROST_SESSION_HASH_BYTES);")],
        "nonce of another share accepted": [
            Change(FROST_SESSION, """                                  P521_POINT_BYTES) != 0) {
        return P521_SCHNORR_FROST_NONCE_OF_ANOTHER_SHARE;""", """                                  P521_POINT_BYTES) == 2) {
        return P521_SCHNORR_FROST_NONCE_OF_ANOTHER_SHARE;""")],
        "share of another group accepted": [
            Change(FROST_SESSION, """                                  P521_SCHNORR_FROST_GROUP_HASH_BYTES) != 0) {""",
                   """                                  P521_SCHNORR_FROST_GROUP_HASH_BYTES) == 2) {""")],
        "nonce kept after a refused share": [
            Change(FROST_SESSION, "    p521_schnorr_frost_secret_nonce_clear(secret_nonce);\n    p521_clean_up();",
                   "    if (status == P521_SCHNORR_OK) {\n        p521_schnorr_frost_secret_nonce_clear(secret_nonce);\n"
                   "    }\n    p521_clean_up();")],
        "share given without being verified": [
            Change(FROST_SESSION, "    *cause = p521_frost_check_own_share(session, signer_index, share);\n", "")],
        "session that changed not seen": without_check(
            FROST_SESSION, "    if (status == P521_SCHNORR_OK && !p521_frost_session_is_whole(session)) {"),
        "nonce compared with the session by its first point alone": [
            Change(FROST_SESSION, "public_nonce,\n                                                  "
                                  "P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES) == 0;",
                   "public_nonce,\n                                                  P521_POINT_BYTES) == 0;")],
        "bad share not named": [
            Change(FROST_SESSION, "P521_SCHNORR_OK : p521_frost_find_bad_share(session, shares, cause, detail);",
                   "P521_SCHNORR_OK : P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED;")],
        # The key created together.
        "proof of possession not checked": [
            Change(FROST_CREATION, "        status = p521_frost_check_possession(creation, member, detail);",
                   "        (void)p521_frost_check_possession(creation, member, detail);")],
        "proof of possession that does not name its member": [
            Change(FROST_CREATION, "    p521_frost_absorb_number(sponge, identifier);",
                   "    p521_frost_absorb_number(sponge, identifier == 0);")],
        "transcripts not compared": [
            Change(FROST_CREATION, "        status = p521_frost_compare_transcripts(creation, transcripts, used_detail);",
                   "        (void)p521_frost_compare_transcripts(creation, transcripts, used_detail);")],
        "transcript that does not cover the proofs": [
            Change(FROST_CREATION, "        p521_shake256_absorb(&sponge, contribution->possession_proof, "
                                   "P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES);\n", "")],
        "dealt share not checked": [
            Change(FROST_CREATION, "    return P521_SCHNORR_FROST_DEALT_SHARE_DOES_NOT_MATCH;",
                   "    return P521_SCHNORR_OK;")],
        "transcript of the first member not compared": [
            Change(FROST_CREATION, "    for (size_t member = 0; member < creation->internal_terms->member_count; member++) {\n"
                                   "        const unsigned char *received",
                   "    for (size_t member = 1; member < creation->internal_terms->member_count; member++) {\n"
                   "        const unsigned char *received")],
        "proof of possession over bytes that changed": without_check(
            FROST_CREATION, "        if (status != P521_SCHNORR_OK) {\n            return status;\n        }\n"
                            "        p521_shake256_absorb(&sponge, own_keys"),
        "fewer members than the threshold accepted": [
            Change(FROST_CREATION, "if (terms->member_count < terms->threshold || terms->member_count > UINT16_MAX) {",
                   "if (terms->member_count > UINT16_MAX) {")],
        "member past the last one accepted": [
            Change(FROST_CREATION, "return identifier <= terms->member_count ? P521_SCHNORR_OK :",
                   "return identifier <= terms->member_count + 1u ? P521_SCHNORR_OK :")],
    },
    "test_failing_product.c": {
        "sum given when the product failed": [
            Change(KEY_ADDITION, """    if (!p521_multiply_generator_secret(&multiple, scalar)) {
        return P521_SCHNORR_COMPUTATION_FAULT;""", """    if (!p521_multiply_generator_secret(&multiple, scalar)) {
        p521_affine_copy(sum, point);
        return P521_SCHNORR_OK;""")],
        "member accused when the product failed": [
            Change(FROST_CREATION, "    if (status == P521_SCHNORR_OK || status == P521_SCHNORR_COMPUTATION_FAULT) {",
                   "    if (status == P521_SCHNORR_OK) {")],
    },
}


def copy_library(copy):
    shutil.rmtree(copy, ignore_errors=True)
    for folder in COPIED_FOLDERS:
        shutil.copytree(LIBRARY / folder, copy / folder)


def plant(copy, name, changes):
    for change in changes:
        path = copy / change.file
        source = path.read_text(encoding="utf-8")
        if source.count(change.old) != 1:
            raise SystemExit(f"{name}: {change.file} does not hold this text once: {change.old}")
        path.write_text(source.replace(change.old, change.new), encoding="utf-8")


def build(copy, suite, program):
    header = (copy / "include/p521_schnorr.h").read_text(encoding="utf-8")
    version = ".".join(re.search(rf"P521_SCHNORR_VERSION_{part} (\d+)", header).group(1)
                       for part in ("MAJOR", "MINOR", "PATCH"))
    command = [os.environ.get("CC", "cc"), "-std=c99", "-O1", "-w",
               *(f"-DP521_SCHNORR_MODULE_{module}" for module in MODULES),
               f'-DP521_SCHNORR_TEST_DATA_DIRECTORY="{copy / "tests/data"}"',
               f'-DP521_SCHNORR_TEST_BUILD_VERSION="{version}"',
               "-I", str(copy / "include"), "-o", str(program), str(copy / "tests" / suite), "-pthread"]
    compilation = subprocess.run(command, capture_output=True, text=True, check=False)
    if compilation.returncode != 0:
        raise SystemExit(f"the copy does not compile:\n{compilation.stderr[:2000]}")


def failed_tests(program):
    """The names of the tests that failed, or None when all of them passed."""
    try:
        run = subprocess.run([str(program)], capture_output=True, text=True, check=False,
                             timeout=TEST_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        return [f"the tests did not end in {TEST_TIMEOUT_SECONDS} seconds"]
    if run.returncode == 0:
        return None
    failures = [line for line in run.stderr.splitlines() if "FAILED" in line]
    names = sorted(set(re.findall(r"in (test_\w+):", "\n".join(failures))))
    return names or [f"the program stopped with status {run.returncode}"]


def try_fault(fault_folder, suite, name, changes):
    copy, program = fault_folder / "p521-schnorr", fault_folder / "suite"
    copy_library(copy)
    plant(copy, name, changes)
    build(copy, suite, program)
    failures = failed_tests(program)
    shutil.rmtree(fault_folder)
    return failures


def try_every_fault(work_folder, suite, faults):
    """Each fault of a suite with the tests that failed on it, in the order of the list."""
    def attempt(numbered_fault):
        number, (name, changes) = numbered_fault
        return name, try_fault(work_folder / f"fault-{number}", suite, name, changes)

    with concurrent.futures.ThreadPoolExecutor(FAULTS_AT_ONCE) as pool:
        yield from pool.map(attempt, enumerate(faults.items()))


def refuse_lost_faults(faults):
    """Stops before anything is built when the code has changed under a fault: its text must be there, once."""
    lost = [f"{name}: {change.file}" for name, changes in faults.items() for change in changes
            if (LIBRARY / change.file).read_text(encoding="utf-8").count(change.old) != 1]
    if lost:
        raise SystemExit("these faults no longer find the text they change:\n  " + "\n  ".join(lost))


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    every_fault = {f"{programs}, {name}": changes
                   for programs, faults in FAULTS.items() for name, changes in faults.items()}
    refuse_lost_faults(every_fault)
    if sys.argv[1] == "--texts":
        print(f"{len(every_fault)} faults find the text they change")
        return
    work_folder = pathlib.Path(sys.argv[1]).resolve()
    work_folder.mkdir(parents=True, exist_ok=True)
    if any(work_folder.iterdir()):
        raise SystemExit(f"{work_folder} is not empty")
    wanted = sys.argv[2] if len(sys.argv) == 3 else ""
    planted, missed = 0, []
    for suite, faults in FAULTS.items():
        chosen = {name: changes for name, changes in faults.items() if wanted in name}
        if chosen and try_fault(work_folder / "no-fault", suite, "no fault", []) is not None:
            raise SystemExit(f"{suite} fails without any fault")
        for name, failures in try_every_fault(work_folder, suite, chosen):
            planted += 1
            if failures is None:
                missed.append(name)
            print(f"{'MISSED' if failures is None else 'caught'}  {name}: {', '.join(failures or [])}", flush=True)
    print(f"{planted} faults planted, {planted - len(missed)} caught, {len(missed)} missed")
    if missed:
        raise SystemExit("the tests let through: " + "; ".join(missed))


if __name__ == "__main__":
    main()
