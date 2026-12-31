/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The library against the vectors published with draft 6 of libp521 (README.md). A file holds one
 * value per line: a label, a space, hexadecimal bytes.
 */
#include "../../src/p521_schnorr.c"

#include "../support/test_framework.h"
#include "../test_support.h"

#define DRAFT_FILE(name) P521_SCHNORR_TEST_DRAFT_DIRECTORY "/" name

/* The message of the vectors: the text "libp521", or the number 1 in 32 bytes. */
typedef struct draft_message {
    unsigned char bytes[32];
    size_t length;
} draft_message;

/* A final signature: its file, the labels of its key and of its bytes, and its message. */
typedef struct draft_signature {
    const char *file;
    const char *key_label;
    const char *signature_label;
    int signs_the_number_one;
} draft_signature;

static const draft_signature DRAFT_SIGNATURES[7] = {
    {DRAFT_FILE("masked521/compact131/shake256.txt"), "public", "signature", 0},
    {DRAFT_FILE("masked521/compact131/shake256.txt"), "aggregate", "combined", 0},
    {DRAFT_FILE("masked521/compact131/session.txt"), "aggregate", "combined", 1},
    {DRAFT_FILE("masked521/compact131/preprocess.txt"), "aggregate", "combined", 1},
    {DRAFT_FILE("masked521/compact131/tweaked.txt"), "aggregate", "combined", 1},
    {DRAFT_FILE("masked521/compact131/adaptor.txt"), "public", "even.signature", 0},
    {DRAFT_FILE("masked521/compact131/adaptor.txt"), "public", "odd.signature", 0},
};

static void draft_message_of(draft_message *message, int is_the_number_one) {
    memset(message, 0, sizeof(*message));
    if (is_the_number_one) {
        message->length = sizeof(message->bytes);
        message->bytes[sizeof(message->bytes) - 1u] = 1u;
        return;
    }
    message->length = strlen("libp521");
    memcpy(message->bytes, "libp521", message->length);
}

/* Reads the value of a label that comes several times, `skipped` times after the first. A file or a label
 * that is not there fails the test. */
static void draft_read_next(test_context *context, test_value *value, const char *file, const char *label,
                            size_t skipped) {
    static char contents[TEST_FILE_CAPACITY];
    value->length = 0;
    int was_read = read_text_file(contents, sizeof(contents), file);
    CHECK(context, was_read);
    size_t label_length = strlen(label);
    const char *line = was_read ? contents : "";
    while (*line != '\0') {
        size_t line_length = strcspn(line, "\n");
        int is_the_label =
            line_length > label_length && memcmp(line, label, label_length) == 0 && line[label_length] == ' ';
        if (is_the_label && skipped > 0) {
            skipped--;
        } else if (is_the_label) {
            CHECK(context, hex_decode(value->bytes, sizeof(value->bytes), &value->length, &line[label_length + 1u],
                                      line_length - label_length - 1u));
            return;
        }
        line += line_length + (line[line_length] == '\n' ? 1u : 0u);
    }
    CHECK(context, 0);
}

/* Reads the first value of a label. */
static void draft_read(test_context *context, test_value *value, const char *file, const char *label) {
    draft_read_next(context, value, file, label, 0);
}

/* A node of the tree of the draft: its label, which one it is among those of the same label, and its path from
 * the root. */
typedef struct draft_node {
    const char *label;
    size_t skipped;
    uint32_t path[3];
    size_t path_length;
} draft_node;

static const draft_node DRAFT_NODES[4] = {
    {"hd/master", 0, {0}, 0},
    {"hd/hardened", 0, {P521_SCHNORR_HARDENED + 7u}, 1u},
    {"hd/normal", 0, {P521_SCHNORR_HARDENED + 7u, 42u}, 2u},
    {"hd/normal", 1u, {P521_SCHNORR_HARDENED + 7u, 42u, 17u}, 3u},
};

/* Reads one of the values of a node: its input, stream, scalar, id, private or public. */
static void draft_read_node(test_context *context, test_value *value, const draft_node *node, const char *field) {
    char label[64];
    snprintf(label, sizeof(label), "%s.%s", node->label, field);
    draft_read_next(context, value, DRAFT_FILE("masked521/hd.txt"), label, node->skipped);
}

static void test_passing_every_final_signature_of_draft_6_verifies(test_context *context) {
    for (size_t i = 0; i < 7u; i++) {
        const draft_signature *vector = &DRAFT_SIGNATURES[i];
        test_value key;
        test_value signature;
        draft_read(context, &key, vector->file, vector->key_label);
        draft_read(context, &signature, vector->file, vector->signature_label);
        draft_message message;
        draft_message_of(&message, vector->signs_the_number_one);
        p521_schnorr_public_key public_key;
        CHECK_INTEGER(context, p521_schnorr_public_key_parse(&public_key, key.bytes, key.length, NULL),
                      P521_SCHNORR_OK);
        CHECK_INTEGER(
            context,
            p521_schnorr_verify(&public_key, message.bytes, message.length, signature.bytes, signature.length, NULL),
            P521_SCHNORR_OK);
    }
}

/* Secret 3, auxiliary 4 in 32 bytes, message "libp521". */
static void test_passing_the_draft_single_key_signature_is_reproduced(test_context *context) {
    unsigned char secret[P521_SCHNORR_SECRET_KEY_BYTES];
    test_small_number(secret, 3u);
    unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {0};
    auxiliary[P521_SCHNORR_AUXILIARY_BYTES - 1u] = 4u;
    p521_schnorr_secret_key secret_key;
    CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&secret_key, secret, sizeof(secret), NULL), P521_SCHNORR_OK);
    draft_message message;
    draft_message_of(&message, 0);
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    CHECK_INTEGER(context, p521_schnorr_sign(&secret_key, message.bytes, message.length, auxiliary, signature, NULL),
                  P521_SCHNORR_OK);
    test_value expected;
    draft_read(context, &expected, DRAFT_FILE("masked521/compact131/shake256.txt"), "signature");
    CHECK_INTEGER(context, expected.length, sizeof(signature));
    CHECK_BYTES(context, signature, expected.bytes, sizeof(signature));
    unsigned char public_key[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(p521_schnorr_secret_key_public_key(&secret_key), public_key);
    draft_read(context, &expected, DRAFT_FILE("masked521/compact131/shake256.txt"), "public");
    CHECK_INTEGER(context, expected.length, sizeof(public_key));
    CHECK_BYTES(context, public_key, expected.bytes, sizeof(public_key));
}

/* The two forms the draft prints: C(R) || S(s) in 132 bytes, and the 131 bytes of the wire. */
static void test_inverse_compact_and_expanded_forms_convert_into_each_other(test_context *context) {
    static const char *const files[2][2] = {
        {DRAFT_FILE("masked521/compact131/shake256.txt"), DRAFT_FILE("masked521/shake256.txt")},
        {DRAFT_FILE("masked521/compact131/session.txt"), DRAFT_FILE("masked521/session.txt")}};
    static const char *const labels[2] = {"signature", "combined"};
    for (size_t i = 0; i < 2u; i++) {
        test_value compact;
        test_value expanded;
        draft_read(context, &compact, files[i][0], labels[i]);
        draft_read(context, &expanded, files[i][1], labels[i]);
        CHECK_INTEGER(context, compact.length, P521_WIRE_SIGNATURE_BYTES);
        CHECK_INTEGER(context, expanded.length, P521_EXPANDED_SIGNATURE_BYTES);
        p521_signature_parts parts;
        p521_split_signature(&parts, compact.bytes);
        CHECK_BYTES(context, parts.nonce_point, expanded.bytes, P521_POINT_BYTES);
        CHECK_BYTES(context, parts.response, &expanded.bytes[P521_POINT_BYTES], P521_SCALAR_BYTES);
        p521_copy_bytes(parts.nonce_point, expanded.bytes, P521_POINT_BYTES);
        p521_copy_bytes(parts.response, &expanded.bytes[P521_POINT_BYTES], P521_SCALAR_BYTES);
        unsigned char joined[P521_WIRE_SIGNATURE_BYTES];
        p521_join_signature(joined, &parts);
        CHECK_BYTES(context, joined, compact.bytes, sizeof(joined));
    }
}

/* The key derivation of the draft prints the exact input of each hash, its output and the scalar of
 * its first 66 bytes: the framing, SHAKE256 and the draw are those of the signatures. */
static void test_passing_hd_transcripts_frame_hash_and_reduce_like_the_draft(test_context *context) {
    unsigned char seed[64];
    for (unsigned i = 0; i < sizeof(seed); i++) {
        seed[i] = (unsigned char)i;
    }
    const p521_byte_span tag = P521_SPAN_OF_LITERAL("hd/master");
    const p521_byte_span input = {seed, sizeof(seed)};
    test_value expected_stream;
    draft_read(context, &expected_stream, DRAFT_FILE("masked521/hd.txt"), "hd/master.stream");
    unsigned char stream[TEST_VALUE_CAPACITY];
    p521_hash_fields(&tag, &input, 1u, stream, expected_stream.length);
    CHECK_BYTES(context, stream, expected_stream.bytes, expected_stream.length);

    for (size_t node = 0; node < 4u; node++) {
        test_value node_input;
        test_value node_stream;
        test_value node_scalar;
        draft_read_node(context, &node_input, &DRAFT_NODES[node], "input");
        draft_read_node(context, &node_stream, &DRAFT_NODES[node], "stream");
        draft_read_node(context, &node_scalar, &DRAFT_NODES[node], "scalar");
        p521_shake256 sponge;
        p521_shake256_init(&sponge);
        p521_shake256_absorb(&sponge, node_input.bytes, node_input.length);
        p521_shake256_squeeze(&sponge, stream, node_stream.length);
        CHECK_BYTES(context, stream, node_stream.bytes, node_stream.length);
        p521_scalar scalar;
        p521_scalar_from_draw(&scalar, stream);
        unsigned char scalar_bytes[P521_SCALAR_BYTES];
        p521_scalar_to_bytes(scalar_bytes, &scalar);
        CHECK_INTEGER(context, node_scalar.length, sizeof(scalar_bytes));
        CHECK_BYTES(context, scalar_bytes, node_scalar.bytes, sizeof(scalar_bytes));
    }
}

static void draft_check_node(test_context *context, const draft_node *node,
                             const p521_schnorr_extended_secret_key *root) {
    test_value expected;
    p521_schnorr_extended_secret_key secret_side;
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    CHECK_INTEGER(context,
                  p521_schnorr_extended_secret_key_derive(&secret_side, root, node->path, node->path_length, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_serialize(&secret_side, bytes, NULL), P521_SCHNORR_OK);
    draft_read_node(context, &expected, node, "private");
    CHECK_INTEGER(context, expected.length, sizeof(bytes));
    CHECK_BYTES(context, bytes, expected.bytes, sizeof(bytes));

    p521_schnorr_extended_public_key public_side;
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&public_side, &secret_side, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_serialize(&public_side, bytes, NULL), P521_SCHNORR_OK);
    draft_read_node(context, &expected, node, "public");
    CHECK_INTEGER(context, expected.length, sizeof(bytes));
    CHECK_BYTES(context, bytes, expected.bytes, sizeof(bytes));

    unsigned char identifier[P521_SCHNORR_KEY_IDENTIFIER_BYTES];
    p521_schnorr_public_key_identifier(p521_schnorr_extended_public_key_public_key(&public_side), identifier);
    draft_read_node(context, &expected, node, "id");
    CHECK_INTEGER(context, expected.length, sizeof(identifier));
    CHECK_BYTES(context, identifier, expected.bytes, sizeof(identifier));
}

static void test_passing_the_extended_keys_of_the_draft_are_reproduced(test_context *context) {
    unsigned char seed[64];
    for (unsigned i = 0; i < sizeof(seed); i++) {
        seed[i] = (unsigned char)i;
    }
    p521_schnorr_extended_secret_key root;
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_from_seed(&root, seed, sizeof(seed), NULL),
                  P521_SCHNORR_OK);
    for (size_t i = 0; i < 4u; i++) {
        draft_check_node(context, &DRAFT_NODES[i], &root);
    }
    /* The watcher starts from m/7' and follows 42/17 on the public side. */
    p521_schnorr_extended_public_key watcher;
    p521_schnorr_extended_secret_key hardened;
    CHECK_INTEGER(context, p521_schnorr_extended_secret_key_derive(&hardened, &root, DRAFT_NODES[1].path, 1u, NULL),
                  P521_SCHNORR_OK);
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_of(&watcher, &hardened, NULL), P521_SCHNORR_OK);
    CHECK_INTEGER(context,
                  p521_schnorr_extended_public_key_derive(&watcher, &watcher, &DRAFT_NODES[3].path[1], 2u, NULL),
                  P521_SCHNORR_OK);
    unsigned char bytes[P521_SCHNORR_EXTENDED_KEY_BYTES];
    CHECK_INTEGER(context, p521_schnorr_extended_public_key_serialize(&watcher, bytes, NULL), P521_SCHNORR_OK);
    test_value expected;
    draft_read_node(context, &expected, &DRAFT_NODES[3], "public");
    CHECK_BYTES(context, bytes, expected.bytes, sizeof(bytes));
}

/* What the members of a session know when they draw their nonce. */
typedef enum draft_nonce_kind {
    DRAFT_FOR_THE_MESSAGE,
    DRAFT_BEFORE_THE_MESSAGE,
    DRAFT_BEFORE_THE_GROUP
} draft_nonce_kind;

/* A session of the draft, by the secrets 3 and 5. */
typedef struct draft_session {
    const char *file;
    int signs_the_number_one;
    draft_nonce_kind nonce_kinds[2];
    /* The last of the 32 random bytes of each member; the others are zero. */
    unsigned char fresh_bytes[2];
    /* Whether 7 and 11 are added to the joint key. */
    int is_tweaked;
} draft_session;

static const draft_session DRAFT_SESSIONS[4] = {
    {DRAFT_FILE("masked521/compact131/shake256.txt"), 0, {DRAFT_FOR_THE_MESSAGE, DRAFT_FOR_THE_MESSAGE}, {6u, 7u}, 0},
    {DRAFT_FILE("masked521/compact131/session.txt"), 1, {DRAFT_FOR_THE_MESSAGE, DRAFT_FOR_THE_MESSAGE}, {8u, 9u}, 0},
    {DRAFT_FILE("masked521/compact131/preprocess.txt"),
     1,
     {DRAFT_BEFORE_THE_MESSAGE, DRAFT_BEFORE_THE_MESSAGE},
     {10u, 11u},
     0},
    {DRAFT_FILE("masked521/compact131/tweaked.txt"), 1, {DRAFT_BEFORE_THE_GROUP, DRAFT_FOR_THE_MESSAGE}, {12u, 13u}, 1},
};

static void draft_check_value(test_context *context, const char *file, const char *label, const unsigned char *bytes,
                              size_t length) {
    test_value expected;
    draft_read(context, &expected, file, label);
    CHECK_INTEGER(context, expected.length, length);
    CHECK_BYTES(context, bytes, expected.bytes, length);
}

static p521_schnorr_status draft_draw_nonce(p521_schnorr_musig_secret_nonce *secret_nonce,
                                            const p521_schnorr_secret_key *secret_key,
                                            const p521_schnorr_musig_group *group, const draft_message *message,
                                            draft_nonce_kind kind, unsigned char last_fresh_byte) {
    unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES] = {0};
    fresh[P521_SCHNORR_MUSIG_FRESH_BYTES - 1u] = last_fresh_byte;
    if (kind == DRAFT_BEFORE_THE_GROUP) {
        return p521_schnorr_musig_nonce_generate_before_group(secret_nonce, secret_key, fresh, NULL);
    }
    if (kind == DRAFT_BEFORE_THE_MESSAGE) {
        return p521_schnorr_musig_nonce_generate_before_message(secret_nonce, secret_key, group, fresh, NULL);
    }
    return p521_schnorr_musig_nonce_generate(secret_nonce, secret_key, group, message->bytes, message->length, fresh,
                                             NULL);
}

static void draft_check_session(test_context *context, const draft_session *vector) {
    static const unsigned secrets[2] = {3u, 5u};
    static const unsigned tweaks[2] = {7u, 11u};
    p521_schnorr_secret_key secret_keys[2];
    p521_schnorr_public_key public_keys[2];
    unsigned char number[P521_NUMBER_BYTES];
    for (size_t i = 0; i < 2u; i++) {
        test_small_number(number, secrets[i]);
        CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&secret_keys[i], number, sizeof(number), NULL),
                      P521_SCHNORR_OK);
        p521_public_key_copy(&public_keys[i], &secret_keys[i].internal_public_key);
    }
    p521_schnorr_musig_group group;
    CHECK_INTEGER(context, p521_schnorr_musig_group_from_keys(&group, public_keys, 2u, NULL), P521_SCHNORR_OK);
    for (size_t i = 0; vector->is_tweaked && i < 2u; i++) {
        test_small_number(number, tweaks[i]);
        CHECK_INTEGER(context, p521_schnorr_musig_group_add_raw_tweak(&group, number, NULL), P521_SCHNORR_OK);
    }
    draft_check_value(context, vector->file, "aggregate", group.internal_public_key.internal_encoding,
                      P521_POINT_BYTES);

    draft_message message;
    draft_message_of(&message, vector->signs_the_number_one);
    p521_schnorr_musig_secret_nonce secret_nonces[2];
    unsigned char public_nonces[2][P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
    for (size_t i = 0; i < 2u; i++) {
        CHECK_INTEGER(context,
                      draft_draw_nonce(&secret_nonces[i], &secret_keys[i], &group, &message, vector->nonce_kinds[i],
                                       vector->fresh_bytes[i]),
                      P521_SCHNORR_OK);
        p521_schnorr_musig_public_nonce(&secret_nonces[i], public_nonces[i]);
        draft_check_value(context, vector->file, i == 0 ? "nonceA" : "nonceB", public_nonces[i],
                          sizeof(public_nonces[i]));
    }
    p521_schnorr_musig_session session;
    CHECK_INTEGER(
        context,
        p521_schnorr_musig_session_start(&session, &group, public_nonces[0], 2u, message.bytes, message.length, NULL),
        P521_SCHNORR_OK);
    unsigned char shares[2][P521_SCHNORR_MUSIG_SHARE_BYTES];
    for (size_t i = 0; i < 2u; i++) {
        CHECK_INTEGER(context,
                      p521_schnorr_musig_sign_share(&session, &secret_nonces[i], &secret_keys[i], shares[i], NULL),
                      P521_SCHNORR_OK);
        draft_check_value(context, vector->file, i == 0 ? "shareA" : "shareB", shares[i], sizeof(shares[i]));
    }
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    CHECK_INTEGER(context, p521_schnorr_musig_combine(&session, shares[0], 2u, signature, NULL), P521_SCHNORR_OK);
    draft_check_value(context, vector->file, "combined", signature, sizeof(signature));
}

static void test_passing_the_joint_signatures_of_the_draft_are_reproduced(test_context *context) {
    for (size_t i = 0; i < 4u; i++) {
        draft_check_session(context, &DRAFT_SESSIONS[i]);
    }
}

/* Secret 3, auxiliary 4 in 32 bytes, message "libp521", locked to the secrets of the file. */
static void test_passing_the_adaptor_signatures_of_the_draft_are_reproduced(test_context *context) {
    static const char *const file = DRAFT_FILE("masked521/compact131/adaptor.txt");
    static const char *const labels[2][4] = {{"even.secret", "even.adaptor", "even.presignature", "even.signature"},
                                             {"odd.secret", "odd.adaptor", "odd.presignature", "odd.signature"}};
    unsigned char number[P521_NUMBER_BYTES];
    test_small_number(number, 3u);
    p521_schnorr_secret_key signer;
    CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&signer, number, sizeof(number), NULL), P521_SCHNORR_OK);
    unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES] = {0};
    auxiliary[P521_SCHNORR_AUXILIARY_BYTES - 1u] = 4u;
    draft_message message;
    draft_message_of(&message, 0);
    for (size_t i = 0; i < 2u; i++) {
        test_value secret;
        draft_read(context, &secret, file, labels[i][0]);
        p521_schnorr_secret_key lock;
        CHECK_INTEGER(context, p521_schnorr_secret_key_parse(&lock, secret.bytes, secret.length, NULL),
                      P521_SCHNORR_OK);
        const p521_schnorr_public_key *adaptor_point = &lock.internal_public_key;
        draft_check_value(context, file, labels[i][1], adaptor_point->internal_encoding, P521_POINT_BYTES);
        unsigned char presignature[P521_SCHNORR_PRESIGNATURE_BYTES];
        CHECK_INTEGER(context,
                      p521_schnorr_adaptor_presign(&signer, message.bytes, message.length, adaptor_point, auxiliary,
                                                   presignature, NULL),
                      P521_SCHNORR_OK);
        draft_check_value(context, file, labels[i][2], presignature, sizeof(presignature));
        unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
        CHECK_INTEGER(context,
                      p521_schnorr_adaptor_complete(&signer.internal_public_key, message.bytes, message.length, &lock,
                                                    presignature, sizeof(presignature), signature, NULL),
                      P521_SCHNORR_OK);
        draft_check_value(context, file, labels[i][3], signature, sizeof(signature));
        p521_schnorr_secret_key found;
        CHECK_INTEGER(context,
                      p521_schnorr_adaptor_extract(&found, adaptor_point, presignature, sizeof(presignature), signature,
                                                   sizeof(signature), NULL),
                      P521_SCHNORR_OK);
    }
}

int main(int argument_count, char **arguments) {
    static const test_case cases[] = {
        TEST_CASE(test_passing_every_final_signature_of_draft_6_verifies),
        TEST_CASE(test_passing_the_draft_single_key_signature_is_reproduced),
        TEST_CASE(test_passing_hd_transcripts_frame_hash_and_reduce_like_the_draft),
        TEST_CASE(test_passing_the_extended_keys_of_the_draft_are_reproduced),
        TEST_CASE(test_passing_the_joint_signatures_of_the_draft_are_reproduced),
        TEST_CASE(test_passing_the_adaptor_signatures_of_the_draft_are_reproduced),
        TEST_CASE(test_inverse_compact_and_expanded_forms_convert_into_each_other),
    };
    const char *filter = argument_count > 1 ? arguments[1] : NULL;
    return test_run_suite("draft_vectors", cases, TEST_CASE_COUNT(cases), filter);
}
