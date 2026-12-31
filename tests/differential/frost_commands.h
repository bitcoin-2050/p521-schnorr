/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The commands of the threshold signatures. The points of a commitment, the secret keys of a dealer, the public
 * nonces and the shares are one field each, one value after the other; a list of identifiers is a field of 2
 * bytes for each, a single one is a number. A secret nonce never leaves the oracle, so a request says how to draw
 * it again.
 *
 *   p521-frost-group <commitment>                                                      ok <hash>
 *   p521-frost-deal <dealer keys> <identifier>                                         ok <secret share>
 *   p521-frost-accept <commitment> <identifier> <secret share>                         ok <public share>
 *   p521-frost-nonce <commitment> <identifier> <secret share> <fresh>                  ok <public nonce>
 *   p521-frost-share <commitment> <identifiers> <public nonces> <message> <identifier> <secret share>
 *       <identifier of the nonce> <secret share of the nonce> <fresh>                  ok <share>
 *   p521-frost-verify-share <commitment> <identifiers> <public nonces> <message> <place> <share>    ok
 *   p521-frost-combine <commitment> <identifiers> <public nonces> <message> <shares>   ok <signature>
 *   p521-frost-prove <context> <threshold> <member count> <identifier> <own keys> <auxiliary>    ok <proof>
 *   p521-frost-create <context> <threshold> <member count> <commitments> <proofs>
 *                                                                    ok <transcript> <hash of the group>
 *   p521-frost-finish <context> <threshold> <member count> <commitments> <proofs> <identifier> <dealt shares>
 *       <transcripts>                                                ok <public share>
 *
 * Included by commands.h, after the functions that read the keys.
 */
#ifndef DIFFERENTIAL_FROST_COMMANDS_H
#define DIFFERENTIAL_FROST_COMMANDS_H

/* The largest threshold, and the most signers, of a request. */
#define P521_ORACLE_MAX_SIGNERS 64u
#define P521_ORACLE_IDENTIFIER_BYTES 2u

/* Values of one size, one after the other in a field. */
typedef struct p521_oracle_values {
    unsigned char bytes[P521_ORACLE_MAX_SIGNERS * P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES];
    size_t count;
} p521_oracle_values;

/* A commitment and its group. The group points to the commitment. */
typedef struct p521_oracle_group {
    p521_schnorr_public_key commitment[P521_ORACLE_MAX_SIGNERS];
    p521_schnorr_frost_group group;
} p521_oracle_group;

/* A session and what it points to. */
typedef struct p521_oracle_threshold_session {
    p521_oracle_group shared;
    p521_schnorr_frost_signer signers[P521_ORACLE_MAX_SIGNERS];
    size_t signer_count;
    unsigned char message[P521_ORACLE_MAX_MESSAGE_BYTES];
    size_t message_length;
    p521_schnorr_frost_session session;
} p521_oracle_threshold_session;

static int p521_oracle_read_values(p521_oracle_values *values, size_t value_bytes, const oracle_request *request,
                                   size_t field) {
    size_t length = 0;
    if (!oracle_field_bytes(values->bytes, sizeof(values->bytes), &length, request, field)) {
        return 0;
    }
    if (length % value_bytes != 0 || length / value_bytes > P521_ORACLE_MAX_SIGNERS) {
        oracle_bad_request("field-length");
        return 0;
    }
    values->count = length / value_bytes;
    return 1;
}

static int p521_oracle_read_identifier(uint16_t *identifier, const oracle_request *request, size_t field) {
    unsigned long long number = 0;
    if (!oracle_field_number(&number, request, field)) {
        return 0;
    }
    if (number > UINT16_MAX) {
        oracle_bad_request("identifier");
        return 0;
    }
    *identifier = (uint16_t)number;
    return 1;
}

/* Reads a commitment and makes its group; answers on failure. */
static int p521_oracle_read_group(p521_oracle_group *shared, const oracle_request *request, size_t field) {
    static p521_oracle_values points;
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = P521_SCHNORR_OK;
    if (!p521_oracle_read_values(&points, P521_POINT_BYTES, request, field)) {
        return 0;
    }
    for (size_t i = 0; status == P521_SCHNORR_OK && i < points.count; i++) {
        status = p521_schnorr_public_key_parse(&shared->commitment[i], &points.bytes[i * P521_POINT_BYTES],
                                               P521_POINT_BYTES, &detail);
    }
    if (status == P521_SCHNORR_OK) {
        status = p521_schnorr_frost_group_from_commitment(&shared->group, shared->commitment, points.count, &detail);
    }
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return 0;
    }
    return 1;
}

/* Reads an identifier and the secret share after it, and accepts the share; answers on failure. */
static int p521_oracle_accept_share(p521_schnorr_frost_key_share *key_share, const p521_schnorr_frost_group *group,
                                    const oracle_request *request, size_t field) {
    uint16_t identifier = 0;
    unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    if (!p521_oracle_read_identifier(&identifier, request, field) ||
        !oracle_field_exact_bytes(secret_share, sizeof(secret_share), request, field + 1u)) {
        return 0;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status =
        p521_schnorr_frost_key_share_accept(key_share, group, identifier, secret_share, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return 0;
    }
    return 1;
}

/* Draws the nonce of a share from the random bytes of a field; answers on failure. */
static int p521_oracle_draw_threshold_nonce(p521_schnorr_frost_secret_nonce *secret_nonce,
                                            const p521_schnorr_frost_key_share *key_share,
                                            const oracle_request *request, size_t field) {
    unsigned char fresh[P521_SCHNORR_FROST_FRESH_BYTES];
    if (!oracle_field_exact_bytes(fresh, sizeof(fresh), request, field)) {
        return 0;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_frost_nonce_generate(secret_nonce, key_share, fresh, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return 0;
    }
    return 1;
}

/* Reads the identifiers and the public nonces of the signers. */
static int p521_oracle_read_signers(p521_oracle_threshold_session *started, const oracle_request *request,
                                    size_t identifiers_field) {
    static p521_oracle_values identifiers;
    static p521_oracle_values nonces;
    if (!p521_oracle_read_values(&identifiers, P521_ORACLE_IDENTIFIER_BYTES, request, identifiers_field) ||
        !p521_oracle_read_values(&nonces, P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES, request, identifiers_field + 1u)) {
        return 0;
    }
    if (identifiers.count != nonces.count) {
        oracle_bad_request("signer-count");
        return 0;
    }
    started->signer_count = identifiers.count;
    for (size_t i = 0; i < identifiers.count; i++) {
        const unsigned char *identifier = &identifiers.bytes[i * P521_ORACLE_IDENTIFIER_BYTES];
        started->signers[i].identifier = (uint16_t)((unsigned)identifier[0] << 8 | identifier[1]);
        memcpy(started->signers[i].public_nonce, &nonces.bytes[i * P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES],
               P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES);
    }
    return 1;
}

/* Starts the session of the first four fields; answers on failure. */
static int p521_oracle_start_threshold_session(p521_oracle_threshold_session *started, const oracle_request *request) {
    if (!p521_oracle_read_group(&started->shared, request, 1u) || !p521_oracle_read_signers(started, request, 2u) ||
        !oracle_field_bytes(started->message, sizeof(started->message), &started->message_length, request, 4u)) {
        return 0;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status =
        p521_schnorr_frost_session_start(&started->session, &started->shared.group, started->signers,
                                         started->signer_count, started->message, started->message_length, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return 0;
    }
    return 1;
}

/* Reads secret keys one after the other; answers on failure. */
static int p521_oracle_read_secret_keys(p521_schnorr_secret_key *keys, const p521_oracle_values *secrets) {
    for (size_t i = 0; i < secrets->count; i++) {
        p521_schnorr_error_detail detail;
        p521_schnorr_status status =
            p521_schnorr_secret_key_parse(&keys[i], &secrets->bytes[i * P521_SCALAR_BYTES], P521_SCALAR_BYTES, &detail);
        if (status != P521_SCHNORR_OK) {
            p521_answer_status(status, &detail);
            return 0;
        }
    }
    return 1;
}

static void p521_command_frost_group(const oracle_request *request) {
    static p521_oracle_group shared;
    if (!oracle_expect_arguments(request, 1u) || !p521_oracle_read_group(&shared, request, 1u)) {
        return;
    }
    unsigned char hash[P521_SCHNORR_FROST_GROUP_HASH_BYTES];
    p521_schnorr_frost_group_hash(&shared.group, hash);
    oracle_answer_bytes(hash, sizeof(hash));
}

static void p521_command_frost_deal(const oracle_request *request) {
    static p521_oracle_values secrets;
    static p521_schnorr_secret_key dealer_keys[P521_ORACLE_MAX_SIGNERS];
    uint16_t identifier = 0;
    if (!oracle_expect_arguments(request, 2u) || !p521_oracle_read_values(&secrets, P521_SCALAR_BYTES, request, 1u) ||
        !p521_oracle_read_identifier(&identifier, request, 2u)) {
        return;
    }
    if (!p521_oracle_read_secret_keys(dealer_keys, &secrets)) {
        return;
    }
    p521_schnorr_error_detail detail;
    unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
    p521_schnorr_status status =
        p521_schnorr_frost_deal_share(secret_share, dealer_keys, secrets.count, identifier, &detail);
    p521_answer_made_bytes(status, secret_share, sizeof(secret_share), &detail);
}

static void p521_command_frost_accept(const oracle_request *request) {
    static p521_oracle_group shared;
    p521_schnorr_frost_key_share key_share;
    if (!oracle_expect_arguments(request, 3u) || !p521_oracle_read_group(&shared, request, 1u) ||
        !p521_oracle_accept_share(&key_share, &shared.group, request, 2u)) {
        return;
    }
    p521_schnorr_public_key public_share;
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_frost_public_share(
        &public_share, &shared.group, p521_schnorr_frost_key_share_identifier(&key_share), &detail);
    unsigned char encoding[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(&public_share, encoding);
    p521_answer_made_bytes(status, encoding, sizeof(encoding), &detail);
}

static void p521_command_frost_nonce(const oracle_request *request) {
    static p521_oracle_group shared;
    p521_schnorr_frost_key_share key_share;
    p521_schnorr_frost_secret_nonce secret_nonce;
    if (!oracle_expect_arguments(request, 4u) || !p521_oracle_read_group(&shared, request, 1u) ||
        !p521_oracle_accept_share(&key_share, &shared.group, request, 2u) ||
        !p521_oracle_draw_threshold_nonce(&secret_nonce, &key_share, request, 4u)) {
        return;
    }
    unsigned char public_nonce[P521_SCHNORR_FROST_PUBLIC_NONCE_BYTES];
    p521_schnorr_frost_public_nonce(&secret_nonce, public_nonce);
    oracle_answer_bytes(public_nonce, sizeof(public_nonce));
}

static void p521_command_frost_share(const oracle_request *request) {
    static p521_oracle_threshold_session started;
    p521_schnorr_frost_key_share signer_share;
    p521_schnorr_frost_key_share nonce_share;
    p521_schnorr_frost_secret_nonce secret_nonce;
    if (!oracle_expect_arguments(request, 9u) || !p521_oracle_start_threshold_session(&started, request) ||
        !p521_oracle_accept_share(&nonce_share, &started.shared.group, request, 7u) ||
        !p521_oracle_draw_threshold_nonce(&secret_nonce, &nonce_share, request, 9u) ||
        !p521_oracle_accept_share(&signer_share, &started.shared.group, request, 5u)) {
        return;
    }
    unsigned char share[P521_SCHNORR_FROST_SHARE_BYTES];
    p521_schnorr_error_detail detail;
    p521_schnorr_status status =
        p521_schnorr_frost_sign_share(&started.session, &secret_nonce, &signer_share, share, &detail);
    p521_answer_made_bytes(status, share, sizeof(share), &detail);
}

static void p521_command_frost_verify_share(const oracle_request *request) {
    static p521_oracle_threshold_session started;
    unsigned long long place = 0;
    unsigned char share[P521_SCHNORR_FROST_SHARE_BYTES];
    if (!oracle_expect_arguments(request, 6u) || !p521_oracle_start_threshold_session(&started, request) ||
        !oracle_field_number(&place, request, 5u) || !oracle_field_exact_bytes(share, sizeof(share), request, 6u)) {
        return;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_frost_verify_share(&started.session, (size_t)place, share, &detail);
    p521_answer_status(status, &detail);
}

static void p521_command_frost_combine(const oracle_request *request) {
    static p521_oracle_threshold_session started;
    static p521_oracle_values shares;
    if (!oracle_expect_arguments(request, 5u) || !p521_oracle_start_threshold_session(&started, request) ||
        !p521_oracle_read_values(&shares, P521_SCHNORR_FROST_SHARE_BYTES, request, 5u)) {
        return;
    }
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_schnorr_error_detail detail;
    p521_schnorr_status status =
        p521_schnorr_frost_combine(&started.session, shares.bytes, shares.count, signature, &detail);
    p521_answer_made_bytes(status, signature, sizeof(signature), &detail);
}

/* A creation and what it points to. */
typedef struct p521_oracle_creation {
    p521_schnorr_frost_creation_terms terms;
    p521_schnorr_public_key points[P521_ORACLE_MAX_SIGNERS];
    p521_schnorr_frost_contribution contributions[P521_ORACLE_MAX_SIGNERS];
    p521_schnorr_public_key group_commitment[P521_ORACLE_MAX_SIGNERS];
    p521_schnorr_frost_creation creation;
} p521_oracle_creation;

/* Reads the context, the threshold and the number of members of the first three fields. */
static int p521_oracle_read_terms(p521_schnorr_frost_creation_terms *terms, const oracle_request *request) {
    unsigned long long threshold = 0;
    unsigned long long member_count = 0;
    if (!oracle_field_exact_bytes(terms->context, sizeof(terms->context), request, 1u) ||
        !oracle_field_number(&threshold, request, 2u) || !oracle_field_number(&member_count, request, 3u)) {
        return 0;
    }
    terms->threshold = (size_t)threshold;
    terms->member_count = (size_t)member_count;
    return 1;
}

static void p521_command_frost_prove(const oracle_request *request) {
    static p521_oracle_values secrets;
    static p521_schnorr_secret_key own_keys[P521_ORACLE_MAX_SIGNERS];
    p521_schnorr_frost_creation_terms terms;
    uint16_t identifier = 0;
    unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES];
    if (!oracle_expect_arguments(request, 6u) || !p521_oracle_read_terms(&terms, request) ||
        !p521_oracle_read_values(&secrets, P521_SCALAR_BYTES, request, 5u) ||
        !p521_oracle_read_secret_keys(own_keys, &secrets) ||
        !oracle_field_exact_bytes(auxiliary, sizeof(auxiliary), request, 6u) ||
        !p521_oracle_read_identifier(&identifier, request, 4u)) {
        return;
    }
    unsigned char proof[P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES];
    p521_schnorr_error_detail detail;
    p521_schnorr_status status =
        p521_schnorr_frost_prove_possession(proof, &terms, identifier, own_keys, auxiliary, &detail);
    p521_answer_made_bytes(status, proof, sizeof(proof), &detail);
}

/* Starts the creation of the first five fields; answers on failure. */
static int p521_oracle_start_creation(p521_oracle_creation *started, const oracle_request *request) {
    static p521_oracle_values points;
    static p521_oracle_values proofs;
    p521_schnorr_error_detail detail;
    if (!p521_oracle_read_terms(&started->terms, request) ||
        !p521_oracle_read_values(&points, P521_POINT_BYTES, request, 4u) ||
        !p521_oracle_read_values(&proofs, P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES, request, 5u)) {
        return 0;
    }
    for (size_t i = 0; i < points.count; i++) {
        p521_schnorr_status status = p521_schnorr_public_key_parse(
            &started->points[i], &points.bytes[i * P521_POINT_BYTES], P521_POINT_BYTES, &detail);
        if (status != P521_SCHNORR_OK) {
            p521_answer_status(status, &detail);
            return 0;
        }
    }
    for (size_t i = 0; i < proofs.count; i++) {
        started->contributions[i].commitment =
            &started->points[(i * started->terms.threshold) % P521_ORACLE_MAX_SIGNERS];
        memcpy(started->contributions[i].possession_proof, &proofs.bytes[i * P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES],
               P521_SCHNORR_FROST_POSSESSION_PROOF_BYTES);
    }
    p521_schnorr_status status = p521_schnorr_frost_creation_start(
        &started->creation, &started->terms, started->contributions, started->group_commitment, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return 0;
    }
    return 1;
}

static void p521_command_frost_create(const oracle_request *request) {
    static p521_oracle_creation started;
    if (!oracle_expect_arguments(request, 5u) || !p521_oracle_start_creation(&started, request)) {
        return;
    }
    unsigned char transcript[P521_SCHNORR_FROST_TRANSCRIPT_BYTES];
    unsigned char hash[P521_SCHNORR_FROST_GROUP_HASH_BYTES];
    p521_schnorr_frost_creation_transcript(&started.creation, transcript);
    p521_schnorr_frost_group_hash(&started.creation.internal_group, hash);
    printf("ok");
    oracle_write_hex_field(transcript, sizeof(transcript));
    oracle_write_hex_field(hash, sizeof(hash));
    printf("\n");
}

static void p521_command_frost_finish(const oracle_request *request) {
    static p521_oracle_creation started;
    static p521_oracle_values dealt_shares;
    static p521_oracle_values transcripts;
    uint16_t identifier = 0;
    if (!oracle_expect_arguments(request, 8u) || !p521_oracle_start_creation(&started, request) ||
        !p521_oracle_read_identifier(&identifier, request, 6u) ||
        !p521_oracle_read_values(&dealt_shares, P521_SCALAR_BYTES, request, 7u) ||
        !p521_oracle_read_values(&transcripts, P521_SCHNORR_FROST_TRANSCRIPT_BYTES, request, 8u)) {
        return;
    }
    p521_schnorr_frost_key_share key_share;
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_frost_creation_finish(&key_share, &started.creation, identifier,
                                                                    dealt_shares.bytes, transcripts.bytes, &detail);
    unsigned char encoding[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(p521_schnorr_secret_key_public_key(&key_share.internal_secret_share), encoding);
    p521_answer_made_bytes(status, encoding, sizeof(encoding), &detail);
}

#endif
