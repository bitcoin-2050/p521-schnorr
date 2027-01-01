/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Make a key and keep it, then sign files with it.
 *
 *   sign_file new-key <folder>        makes the folder, with a new key in it
 *   sign_file sign <folder> <file>    writes <file>.signature, unless there is one
 *
 * The folder holds `public_key`, to give to everyone, and `secret_key`. Both have 66 bytes, and one public key in
 * two can be read as a secret key: before it signs, the program checks that its two files go together.
 *
 * The key is stored in clear, readable by its owner only.
 *
 *   cc -std=c99 -O2 -Iinclude examples/sign_file.c src/p521_schnorr.c src/p521_schnorr_status_text.c \
 *       src/p521_schnorr_key_pair.c -o sign_file
 */
/* The BSDs hide flock from a program that asks for POSIX by name. */
#if !defined(_POSIX_C_SOURCE) && !defined(__FreeBSD__) && !defined(__NetBSD__) && !defined(__OpenBSD__)
#define _POSIX_C_SOURCE 200809L
#endif
/* F_FULLFSYNC on macOS. */
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
/* rand_s on Windows, for random_bytes.h. */
#define _CRT_RAND_S

#include <stdlib.h>
#include <string.h>

#include "durable_files.h"
#include "private_file.h"
#include "random_bytes.h"
#include "whole_file.h"

#include "p521_schnorr.h"
#include "p521_schnorr_key_pair.h"
#include "p521_schnorr_status_text.h"

/* What the name of a signature adds to that of its file. */
#define SIGNATURE_ENDING ".signature"

/* The files of a key. */
typedef struct key_files {
    const char *folder;
    char secret_key[PATH_CAPACITY];
    char public_key[PATH_CAPACITY];
    char lock[PATH_CAPACITY];
} key_files;

static int refused(const char *what, p521_schnorr_status status) {
    fprintf(stderr, "%s: %s\n", what, p521_schnorr_status_text(status));
    return 0;
}

static int fill_key_files(key_files *files, const char *folder) {
    files->folder = folder;
    if (folder[0] != '\0' && join_path(files->secret_key, folder, "secret_key") &&
        join_path(files->public_key, folder, "public_key") && join_path(files->lock, folder, "lock")) {
        return 1;
    }
    fprintf(stderr, "the path of the folder is empty or too long\n");
    return 0;
}

/* Draws bytes until they are a secret key: one draw in 2^262 is refused. The bytes are the key too. */
static int draw_secret_key(p521_schnorr_secret_key *secret_key, unsigned char bytes[P521_SCHNORR_SECRET_KEY_BYTES]) {
    int is_made = 0;
    while (!is_made && random_bytes(bytes, P521_SCHNORR_SECRET_KEY_BYTES)) {
        /* 521 bits: only the lowest bit of the first byte counts. */
        bytes[0] &= 1u;
        is_made =
            p521_schnorr_secret_key_parse(secret_key, bytes, P521_SCHNORR_SECRET_KEY_BYTES, NULL) == P521_SCHNORR_OK;
    }
    if (!is_made) {
        fprintf(stderr, "the system gave no random bytes\n");
    }
    return is_made;
}

/* The secret key goes last: a folder without it is a key that was never finished, and that signed nothing. */
static int store_key(const key_files *files, const p521_schnorr_secret_key *secret_key,
                     const unsigned char secret_bytes[P521_SCHNORR_SECRET_KEY_BYTES]) {
    unsigned char public_bytes[P521_SCHNORR_PUBLIC_KEY_BYTES];
    p521_schnorr_public_key_serialize(p521_schnorr_secret_key_public_key(secret_key), public_bytes);
    return store_file(files->public_key, public_bytes, sizeof(public_bytes), PUBLIC_MODE) &&
           store_file(files->secret_key, secret_bytes, P521_SCHNORR_SECRET_KEY_BYTES, PRIVATE_MODE);
}

/* Makes a key. The folder must be new: no key is ever replaced. */
static int make_key(const key_files *files) {
    if (!make_private_folder(files->folder)) {
        return 0;
    }
    unsigned char secret_bytes[P521_SCHNORR_SECRET_KEY_BYTES];
    p521_schnorr_secret_key secret_key;
    int is_stored = draw_secret_key(&secret_key, secret_bytes) && store_key(files, &secret_key, secret_bytes);
    p521_schnorr_wipe(secret_bytes, sizeof(secret_bytes));
    p521_schnorr_secret_key_clear(&secret_key);
    return is_stored;
}

/* Reads the secret key, and checks that it goes with the public key beside it. */
static int read_secret_key(const key_files *files, p521_schnorr_secret_key *secret_key) {
    unsigned char public_bytes[P521_SCHNORR_PUBLIC_KEY_BYTES];
    unsigned char secret_bytes[P521_SCHNORR_SECRET_KEY_BYTES];
    int is_read = is_for_its_owner_alone(files->secret_key) &&
                  read_exactly(files->public_key, public_bytes, sizeof(public_bytes)) &&
                  read_exactly(files->secret_key, secret_bytes, sizeof(secret_bytes));
    if (!is_read) {
        p521_schnorr_wipe(secret_bytes, sizeof(secret_bytes));
        return 0;
    }
    p521_schnorr_status status = p521_schnorr_secret_key_parse(secret_key, secret_bytes, sizeof(secret_bytes), NULL);
    p521_schnorr_wipe(secret_bytes, sizeof(secret_bytes));
    if (status != P521_SCHNORR_OK) {
        return refused(files->secret_key, status);
    }
    if (!p521_schnorr_is_key_pair(secret_key, public_bytes, sizeof(public_bytes))) {
        fprintf(stderr, "%s and %s do not go together\n", files->secret_key, files->public_key);
        return 0;
    }
    return 1;
}

/* Signs with 32 bytes drawn for this signature alone. */
static int sign_bytes(const p521_schnorr_secret_key *secret_key, const whole_file *file,
                      unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES]) {
    unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES];
    if (!random_bytes(auxiliary, sizeof(auxiliary))) {
        fprintf(stderr, "the system gave no random bytes\n");
        return 0;
    }
    p521_schnorr_status status = p521_schnorr_sign(secret_key, file->bytes, file->length, auxiliary, signature, NULL);
    return status == P521_SCHNORR_OK || refused("the file could not be signed", status);
}

static int sign_and_store(const key_files *files, const char *path, const char *signature_path) {
    whole_file file = read_whole_file(path);
    if (file.bytes == NULL) {
        return 0;
    }
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_schnorr_secret_key secret_key;
    int is_signed = read_secret_key(files, &secret_key) && sign_bytes(&secret_key, &file, signature);
    p521_schnorr_secret_key_clear(&secret_key);
    free(file.bytes);
    /* Another key may have signed the same file since has_no_signature_yet(). */
    if (!is_signed || !store_new_file(signature_path, signature, sizeof(signature), PUBLIC_MODE)) {
        return 0;
    }
    printf("%s: %zu bytes\n", signature_path, sizeof(signature));
    return 1;
}

/* Whether the file can be given a signature. One that is there is never replaced: it may be the only one left of what
 * was signed before. */
static int has_no_signature_yet(const char *signature_path) {
    if (is_absent(signature_path)) {
        return 1;
    }
    if (!is_there(signature_path)) {
        return failed("cannot look at", signature_path);
    }
    fprintf(stderr, "%s is already there: move it away to sign this file again\n", signature_path);
    return 0;
}

/* Signs a file while it holds the lock of the key, so that this key signs it once. It first removes what a program
 * killed in the middle of a signature left in this folder. */
static int sign_file(const key_files *files, const char *path) {
    char signature_path[PATH_CAPACITY];
    char folder[PATH_CAPACITY];
    int path_length = snprintf(signature_path, sizeof(signature_path), "%s" SIGNATURE_ENDING, path);
    if (path_length < 0 || (size_t)path_length >= sizeof(signature_path)) {
        fprintf(stderr, "this path is too long: %s\n", path);
        return 0;
    }
    int lock = lock_file(files->lock);
    if (lock < 0) {
        return 0;
    }
    folder_of_path(folder, signature_path);
    remove_unfinished(folder, SIGNATURE_ENDING);
    int is_signed = has_no_signature_yet(signature_path) && sign_and_store(files, path, signature_path);
    unlock_file(lock);
    return is_signed;
}

int main(int argument_count, char **arguments) {
    key_files files;
    int is_done = 0;
    if (argument_count == 3 && strcmp(arguments[1], "new-key") == 0) {
        is_done = fill_key_files(&files, arguments[2]) && make_key(&files);
    } else if (argument_count == 4 && strcmp(arguments[1], "sign") == 0) {
        is_done = fill_key_files(&files, arguments[2]) && sign_file(&files, arguments[3]);
    } else {
        fprintf(stderr, "usage: sign_file new-key <folder>\n       sign_file sign <folder> <file>\n");
    }
    return is_done ? EXIT_SUCCESS : EXIT_FAILURE;
}
