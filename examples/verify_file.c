/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Check a file with its signature and the public key of its author, each read from the disk.
 *
 *   verify_file <public key> <file> <signature>
 *
 * It ends with status 0 for a good signature, and in no other case: 1 for a bad one, and 2 when nothing can be said of
 * the signature, because a file is missing or the key is not one.
 *
 *   cc -std=c99 -O2 -Iinclude examples/verify_file.c src/p521_schnorr.c src/p521_schnorr_status_text.c -o verify_file
 */
#include "whole_file.h"

#include "p521_schnorr.h"
#include "p521_schnorr_status_text.h"

/* A script must not take a file name typed wrong for a false document. */
#define BAD_SIGNATURE 1
#define NOTHING_TO_SAY 2

/* Says whether the signature is good, and if not, why. */
static int check_signature(const char *key_path, const whole_file *key_file, const whole_file *file,
                           const whole_file *signature) {
    p521_schnorr_public_key public_key;
    p521_schnorr_status status = p521_schnorr_public_key_parse(&public_key, key_file->bytes, key_file->length, NULL);
    if (status != P521_SCHNORR_OK) {
        fprintf(stderr, "%s is not a public key: %s. The signature was not checked\n", key_path,
                p521_schnorr_status_text(status));
        return NOTHING_TO_SAY;
    }
    status = p521_schnorr_verify(&public_key, file->bytes, file->length, signature->bytes, signature->length, NULL);
    if (status != P521_SCHNORR_OK) {
        printf("BAD signature: %s\n", p521_schnorr_status_text(status));
        return BAD_SIGNATURE;
    }
    printf("good signature\n");
    return EXIT_SUCCESS;
}

int main(int argument_count, char **arguments) {
    if (argument_count != 4) {
        fprintf(stderr, "usage: verify_file <public key> <file> <signature>\n");
        return NOTHING_TO_SAY;
    }
    whole_file key_file = read_whole_file(arguments[1]);
    whole_file file = read_whole_file(arguments[2]);
    whole_file signature = read_whole_file(arguments[3]);
    int is_read = key_file.bytes != NULL && file.bytes != NULL && signature.bytes != NULL;
    int answer = is_read ? check_signature(arguments[1], &key_file, &file, &signature) : NOTHING_TO_SAY;
    free(key_file.bytes);
    free(file.bytes);
    free(signature.bytes);
    return answer;
}
