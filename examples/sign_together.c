/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Two people sign one contract together: one signature of 131 bytes, that neither can make alone.
 *
 * Both are played by this program. What one sends the other goes through `letters`, bytes and nothing else: in
 * your program, that is a connection, and each member runs its own part on its own machine.
 *
 *   cc -std=c99 -O2 -Iinclude -DP521_SCHNORR_MODULE_MUSIG2 examples/sign_together.c src/p521_schnorr*.c \
 *      -o sign_together
 */
/* rand_s on Windows, for random_bytes.h. */
#define _CRT_RAND_S

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "p521_schnorr.h"
#include "p521_schnorr_musig2.h"
#include "p521_schnorr_status_text.h"
#include "random_secret_key.h"

#define MEMBER_COUNT 2u

static const unsigned char contract[] = "Ana sells her boat to Ben for 12,000 euros.";
#define CONTRACT_LENGTH (sizeof(contract) - 1u)

/* What the members send each other, at the place of each one. Nothing here is secret. */
typedef struct letters {
    unsigned char public_keys[MEMBER_COUNT][P521_SCHNORR_PUBLIC_KEY_BYTES];
    unsigned char public_nonces[MEMBER_COUNT * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
    unsigned char shares[MEMBER_COUNT * P521_SCHNORR_MUSIG_SHARE_BYTES];
} letters;

/* What a member keeps on its own machine. The group points to the keys, and the session to the group: they stay in
 * one place until the end. */
typedef struct member {
    size_t place;
    p521_schnorr_secret_key secret_key;
    p521_schnorr_public_key keys[MEMBER_COUNT];
    p521_schnorr_musig_group group;
    p521_schnorr_musig_secret_nonce secret_nonce;
    p521_schnorr_musig_session session;
} member;

static int is_done(p521_schnorr_status status, const char *step) {
    if (status != P521_SCHNORR_OK) {
        fprintf(stderr, "%s: %s\n", step, p521_schnorr_status_text(status));
    }
    return status == P521_SCHNORR_OK;
}

/* Step 1. Each one sends its public key. Know whose keys you receive: read them to each other, for instance. */
static int send_public_key(member *signer, letters *sent) {
    if (!make_secret_key(&signer->secret_key)) {
        return 0;
    }
    const p521_schnorr_public_key *public_key = p521_schnorr_secret_key_public_key(&signer->secret_key);
    p521_schnorr_public_key_serialize(public_key, sent->public_keys[signer->place]);
    return 1;
}

/* Step 2. With both keys, always in the same order, each one draws a nonce for this contract alone, and sends its
 * public part. */
static int send_public_nonce(member *signer, letters *sent) {
    for (size_t place = 0; place < MEMBER_COUNT; place++) {
        p521_schnorr_status status = p521_schnorr_public_key_parse(&signer->keys[place], sent->public_keys[place],
                                                                   P521_SCHNORR_PUBLIC_KEY_BYTES, NULL);
        if (!is_done(status, "the key of a member")) {
            return 0;
        }
    }
    p521_schnorr_status status = p521_schnorr_musig_group_from_keys(&signer->group, signer->keys, MEMBER_COUNT, NULL);
    if (!is_done(status, "the group")) {
        return 0;
    }
    unsigned char fresh[P521_SCHNORR_MUSIG_FRESH_BYTES];
    if (!random_bytes(fresh, sizeof(fresh))) {
        fprintf(stderr, "the system gave no random bytes\n");
        return 0;
    }
    status = p521_schnorr_musig_nonce_generate(&signer->secret_nonce, &signer->secret_key, &signer->group, contract,
                                               CONTRACT_LENGTH, fresh, NULL);
    p521_schnorr_musig_public_nonce(&signer->secret_nonce,
                                    &sent->public_nonces[signer->place * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES]);
    return is_done(status, "the nonce");
}

/* Step 3. With both nonces, each one signs a share and sends it. The nonce is wiped: it signs once. */
static int send_share(member *signer, letters *sent) {
    p521_schnorr_status status = p521_schnorr_musig_session_start(&signer->session, &signer->group, sent->public_nonces,
                                                                  MEMBER_COUNT, contract, CONTRACT_LENGTH, NULL);
    if (!is_done(status, "the session")) {
        return 0;
    }
    status = p521_schnorr_musig_sign_share(&signer->session, &signer->secret_nonce, &signer->secret_key,
                                           &sent->shares[signer->place * P521_SCHNORR_MUSIG_SHARE_BYTES], NULL);
    return is_done(status, "the share");
}

/* Step 4. Whoever has both shares has the signature. The one who receives the last share has it first: a member that
 * sent its own and hears nothing more must take the contract as signed. */
static int join_shares(const member *signer, const letters *sent, unsigned char *signature) {
    p521_schnorr_error_detail detail;
    p521_schnorr_status status =
        p521_schnorr_musig_combine(&signer->session, sent->shares, MEMBER_COUNT, signature, &detail);
    if (status == P521_SCHNORR_OK) {
        return 1;
    }
    printf("the share of member %zu is refused\n", detail.index);
    return 0;
}

/* Anybody checks the signature with the joint key, as any other. */
static int is_good_signature(const member *signer, const unsigned char *signature) {
    const p521_schnorr_public_key *joint_key = p521_schnorr_musig_group_public_key(&signer->group);
    p521_schnorr_status status =
        p521_schnorr_verify(joint_key, contract, CONTRACT_LENGTH, signature, P521_SCHNORR_SIGNATURE_BYTES, NULL);
    return is_done(status, "the signature");
}

/* One step for every member: nobody starts the next one before it has what all the others sent. */
static int everybody(int (*step)(member *signer, letters *sent), member *members, letters *sent) {
    for (size_t place = 0; place < MEMBER_COUNT; place++) {
        members[place].place = place;
        if (!step(&members[place], sent)) {
            return 0;
        }
    }
    return 1;
}

static int sign_together(member *members, letters *sent) {
    if (!everybody(send_public_key, members, sent) || !everybody(send_public_nonce, members, sent) ||
        !everybody(send_share, members, sent)) {
        return 0;
    }
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    if (!join_shares(&members[0], sent, signature) || !is_good_signature(&members[1], signature)) {
        return 0;
    }
    printf("signed by both: one signature of %zu bytes\n", sizeof(signature));

    /* A share that somebody changed on the way: the refusal names its place, and there is no signature. */
    sent->shares[2u * P521_SCHNORR_MUSIG_SHARE_BYTES - 1u] ^= 1u;
    return !join_shares(&members[0], sent, signature);
}

int main(void) {
    static member members[MEMBER_COUNT];
    static letters sent;
    int is_signed = sign_together(members, &sent);
    for (size_t place = 0; place < MEMBER_COUNT; place++) {
        /* Whatever happened: the keys and the nonces have no more use. */
        p521_schnorr_musig_secret_nonce_clear(&members[place].secret_nonce);
        p521_schnorr_secret_key_clear(&members[place].secret_key);
    }
    return is_signed ? EXIT_SUCCESS : EXIT_FAILURE;
}
