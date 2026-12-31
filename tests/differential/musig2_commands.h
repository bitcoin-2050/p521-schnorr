/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The commands of the joint signatures. Several numbers, nonces or shares are one field, one after the
 * other; the keys of the group come last, one field each. A mode says what a nonce is drawn for: "message",
 * "group" or "key" (nothing but the key of the signer). A secret nonce never leaves the oracle, so a request
 * says how to draw it again.
 *
 *   p521-musig-sort <key>...                                              ok <key>...
 *   p521-musig-group <tweaks> <key>...                                    ok <joint key>
 *   p521-musig-nonce <mode> <secret> <fresh> <tweaks> <message> <key>...  ok <public nonce>
 *   p521-musig-share <mode> <secret> <fresh> <tweaks> <message>
 *       <signing secret> <session tweaks> <session message> <public nonces> <key>...   ok <share>
 *   p521-musig-verify-share <tweaks> <message> <public nonces> <place> <share> <key>...   ok
 *   p521-musig-combine <tweaks> <message> <public nonces> <shares> <key>...   ok <signature>
 *
 * Included by commands.h, after the functions that read the keys.
 */
#ifndef DIFFERENTIAL_MUSIG2_COMMANDS_H
#define DIFFERENTIAL_MUSIG2_COMMANDS_H

/* The largest group of a request. */
#define P521_ORACLE_MAX_MEMBERS 64u

/* The keys of a request. */
typedef struct p521_oracle_members {
    p521_schnorr_public_key keys[P521_ORACLE_MAX_MEMBERS];
    size_t count;
} p521_oracle_members;

/* Values of one size, one after the other in a field. */
typedef struct p521_oracle_list {
    unsigned char bytes[P521_ORACLE_MAX_MEMBERS * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
    size_t count;
} p521_oracle_list;

/* A message of a request. */
typedef struct p521_oracle_message {
    unsigned char bytes[P521_ORACLE_MAX_MESSAGE_BYTES];
    size_t length;
} p521_oracle_message;

static int p521_oracle_read_members(p521_oracle_members *members, const oracle_request *request, size_t first_field) {
    members->count = 0;
    if (request->field_count < first_field || request->field_count - first_field > P521_ORACLE_MAX_MEMBERS) {
        oracle_bad_request("argument-count");
        return 0;
    }
    for (size_t field = first_field; field < request->field_count; field++) {
        if (!p521_oracle_public_key(&members->keys[members->count], request, field)) {
            return 0;
        }
        members->count++;
    }
    return 1;
}

static int p521_oracle_read_list(p521_oracle_list *list, size_t value_bytes, const oracle_request *request,
                                 size_t field) {
    size_t length = 0;
    if (!oracle_field_bytes(list->bytes, sizeof(list->bytes), &length, request, field)) {
        return 0;
    }
    if (length % value_bytes != 0) {
        oracle_bad_request("field-length");
        return 0;
    }
    list->count = length / value_bytes;
    return 1;
}

static int p521_oracle_read_message(p521_oracle_message *message, const oracle_request *request, size_t field) {
    return oracle_field_bytes(message->bytes, sizeof(message->bytes), &message->length, request, field);
}

/* Joins the keys and adds the numbers of a field; answers on failure. */
static int p521_oracle_make_group(p521_schnorr_musig_group *group, const p521_oracle_members *members,
                                  const oracle_request *request, size_t tweaks_field) {
    static p521_oracle_list tweaks;
    if (!p521_oracle_read_list(&tweaks, P521_SCHNORR_MUSIG_TWEAK_BYTES, request, tweaks_field)) {
        return 0;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_musig_group_from_keys(group, members->keys, members->count, &detail);
    for (size_t i = 0; status == P521_SCHNORR_OK && i < tweaks.count; i++) {
        const unsigned char *tweak = &tweaks.bytes[i * P521_SCHNORR_MUSIG_TWEAK_BYTES];
        status = p521_schnorr_musig_group_add_raw_tweak(group, tweak, &detail);
    }
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return 0;
    }
    return 1;
}

/* Draws the nonce that five fields describe: mode, secret, fresh, tweaks, message. Answers on failure. */
static int p521_oracle_draw_nonce(p521_schnorr_musig_secret_nonce *secret_nonce, const p521_oracle_members *members,
                                  const oracle_request *request) {
    static p521_oracle_message message;
    p521_schnorr_secret_key secret_key;
    unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES];
    if (!p521_oracle_secret_key(&secret_key, request, 2u) ||
        !oracle_field_exact_bytes(fresh, sizeof(fresh), request, 3u) ||
        !p521_oracle_read_message(&message, request, 5u)) {
        return 0;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = P521_SCHNORR_OK;
    if (strcmp(request->fields[1], "key") == 0) {
        status = p521_schnorr_musig_nonce_generate_before_group(secret_nonce, &secret_key, fresh, &detail);
    } else {
        p521_schnorr_musig_group group;
        if (!p521_oracle_make_group(&group, members, request, 4u)) {
            return 0;
        }
        if (strcmp(request->fields[1], "group") == 0) {
            status =
                p521_schnorr_musig_nonce_generate_before_message(secret_nonce, &secret_key, &group, fresh, &detail);
        } else {
            status = p521_schnorr_musig_nonce_generate(secret_nonce, &secret_key, &group, message.bytes, message.length,
                                                       fresh, &detail);
        }
    }
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return 0;
    }
    return 1;
}

/* Everything of a session. It points to its own fields. */
typedef struct p521_oracle_session {
    p521_oracle_members members;
    p521_oracle_message message;
    p521_oracle_list public_nonces;
    p521_schnorr_musig_group group;
    p521_schnorr_musig_session session;
} p521_oracle_session;

/* Starts the session of three fields, tweaks, message and public nonces, and of the keys from another field. */
static int p521_oracle_start_session(p521_oracle_session *started, const oracle_request *request, size_t first_field,
                                     size_t members_field) {
    if (!p521_oracle_read_members(&started->members, request, members_field) ||
        !p521_oracle_make_group(&started->group, &started->members, request, first_field) ||
        !p521_oracle_read_message(&started->message, request, first_field + 1u) ||
        !p521_oracle_read_list(&started->public_nonces, P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES, request,
                               first_field + 2u)) {
        return 0;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_musig_session_start(
        &started->session, &started->group, started->public_nonces.bytes, started->public_nonces.count,
        started->message.bytes, started->message.length, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return 0;
    }
    return 1;
}

static void p521_command_musig_sort(const oracle_request *request) {
    static p521_oracle_members members;
    if (!p521_oracle_read_members(&members, request, 1u)) {
        return;
    }
    p521_schnorr_musig_sort_keys(members.keys, members.count);
    printf("ok");
    for (size_t i = 0; i < members.count; i++) {
        unsigned char encoding[P521_SCHNORR_PUBLIC_KEY_BYTES];
        p521_schnorr_public_key_serialize(&members.keys[i], encoding);
        oracle_write_hex_field(encoding, sizeof(encoding));
    }
    printf("\n");
}

static void p521_command_musig_group(const oracle_request *request) {
    static p521_oracle_members members;
    p521_schnorr_musig_group group;
    if (!p521_oracle_read_members(&members, request, 2u) || !p521_oracle_make_group(&group, &members, request, 1u)) {
        return;
    }
    unsigned char encoding[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(p521_schnorr_musig_group_public_key(&group), encoding);
    oracle_answer_bytes(encoding, sizeof(encoding));
}

static void p521_command_musig_nonce(const oracle_request *request) {
    static p521_oracle_members members;
    p521_schnorr_musig_secret_nonce secret_nonce;
    if (!p521_oracle_read_members(&members, request, 6u) || !p521_oracle_draw_nonce(&secret_nonce, &members, request)) {
        return;
    }
    unsigned char public_nonce[P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
    p521_schnorr_musig_public_nonce(&secret_nonce, public_nonce);
    oracle_answer_bytes(public_nonce, sizeof(public_nonce));
}

static void p521_command_musig_share(const oracle_request *request) {
    static p521_oracle_session started;
    p521_schnorr_musig_secret_nonce secret_nonce;
    p521_schnorr_secret_key secret_key;
    if (!p521_oracle_start_session(&started, request, 7u, 10u) ||
        !p521_oracle_draw_nonce(&secret_nonce, &started.members, request) ||
        !p521_oracle_secret_key(&secret_key, request, 6u)) {
        return;
    }
    unsigned char share[P521_SCHNORR_MUSIG_SHARE_BYTES];
    p521_schnorr_error_detail detail;
    p521_schnorr_status status =
        p521_schnorr_musig_sign_share(&started.session, &secret_nonce, &secret_key, share, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return;
    }
    oracle_answer_bytes(share, sizeof(share));
}

static void p521_command_musig_verify_share(const oracle_request *request) {
    static p521_oracle_session started;
    unsigned long long place = 0;
    unsigned char share[P521_SCHNORR_MUSIG_SHARE_BYTES];
    if (!p521_oracle_start_session(&started, request, 1u, 6u) || !oracle_field_number(&place, request, 4u) ||
        !oracle_field_exact_bytes(share, sizeof(share), request, 5u)) {
        return;
    }
    p521_schnorr_error_detail detail;
    p521_schnorr_status status = p521_schnorr_musig_verify_share(&started.session, (size_t)place, share, &detail);
    p521_answer_status(status, &detail);
}

static void p521_command_musig_combine(const oracle_request *request) {
    static p521_oracle_session started;
    static p521_oracle_list shares;
    if (!p521_oracle_start_session(&started, request, 1u, 5u) ||
        !p521_oracle_read_list(&shares, P521_SCHNORR_MUSIG_SHARE_BYTES, request, 4u)) {
        return;
    }
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_schnorr_error_detail detail;
    p521_schnorr_status status =
        p521_schnorr_musig_combine(&started.session, shares.bytes, shares.count, signature, &detail);
    if (status != P521_SCHNORR_OK) {
        p521_answer_status(status, &detail);
        return;
    }
    oracle_answer_bytes(signature, sizeof(signature));
}

#endif
