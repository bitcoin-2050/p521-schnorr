/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * How long the public functions take (method: timing.h), on 256 keys and messages drawn from a fixed
 * seed. The program makes its own inputs before it measures anything. A call that does not succeed
 * stops it, since its time would mean nothing.
 *
 * Usage: speed [samples] (1 to 101, 15 by default)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "command_line.h"
#include "p521_schnorr.h"
#include "timing.h"

#define DEFAULT_SAMPLES 15u
#define CASE_COUNT 256u
#define MESSAGE_BYTES 32u
/* Passes over the cases in one sample. */
#define ROUNDS_PER_SAMPLE 4u
#define SPEED_SEED UINT64_C(0x2026122300000521)

/* A signer, its message and its signature. */
typedef struct speed_case {
    unsigned char secret[P521_SCHNORR_SECRET_KEY_BYTES];
    unsigned char public_key_bytes[P521_SCHNORR_PUBLIC_KEY_BYTES];
    unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES];
    unsigned char message[MESSAGE_BYTES];
    unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
    p521_schnorr_secret_key secret_key;
    p521_schnorr_public_key public_key;
} speed_case;

typedef struct speed_inputs {
    speed_case cases[CASE_COUNT];
    p521_schnorr_batch_item items[CASE_COUNT];
    void *scratch;
    size_t scratch_bytes;
    uint64_t random_state;
} speed_inputs;

/* One pass of an operation over all the cases; returns 0 when a call was refused. */
typedef int (*speed_operation)(speed_inputs *inputs);

/* SplitMix64 (Steele, Lea and Flood, OOPSLA 2014): inputs that can be drawn again. */
static void draw_bytes(uint64_t *state, unsigned char *bytes, size_t length) {
    for (size_t i = 0; i < length; i++) {
        *state += UINT64_C(0x9e3779b97f4a7c15);
        uint64_t mixed = *state;
        mixed = (mixed ^ (mixed >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
        mixed = (mixed ^ (mixed >> 27)) * UINT64_C(0x94d049bb133111eb);
        bytes[i] = (unsigned char)((mixed ^ (mixed >> 31)) & 0xffu);
    }
}

static int draw_weight(void *context, unsigned char weight[P521_SCHNORR_WEIGHT_BYTES]) {
    draw_bytes((uint64_t *)context, weight, P521_SCHNORR_WEIGHT_BYTES);
    return 1;
}

static int make_keys(speed_inputs *inputs) {
    int is_done = 1;
    for (size_t i = 0; i < CASE_COUNT; i++) {
        speed_case *subject = &inputs->cases[i];
        is_done &= p521_schnorr_secret_key_parse(&subject->secret_key, subject->secret, sizeof(subject->secret),
                                                 NULL) == P521_SCHNORR_OK;
    }
    return is_done;
}

static int read_public_keys(speed_inputs *inputs) {
    int is_done = 1;
    for (size_t i = 0; i < CASE_COUNT; i++) {
        speed_case *subject = &inputs->cases[i];
        is_done &= p521_schnorr_public_key_parse(&subject->public_key, subject->public_key_bytes,
                                                 sizeof(subject->public_key_bytes), NULL) == P521_SCHNORR_OK;
    }
    return is_done;
}

static int sign_messages(speed_inputs *inputs) {
    int is_done = 1;
    for (size_t i = 0; i < CASE_COUNT; i++) {
        speed_case *subject = &inputs->cases[i];
        is_done &= p521_schnorr_sign(&subject->secret_key, subject->message, sizeof(subject->message),
                                     subject->auxiliary, subject->signature, NULL) == P521_SCHNORR_OK;
    }
    return is_done;
}

static int verify_one_by_one(speed_inputs *inputs) {
    int is_done = 1;
    for (size_t i = 0; i < CASE_COUNT; i++) {
        const speed_case *subject = &inputs->cases[i];
        is_done &= p521_schnorr_verify(&subject->public_key, subject->message, sizeof(subject->message),
                                       subject->signature, sizeof(subject->signature), NULL) == P521_SCHNORR_OK;
    }
    return is_done;
}

static int read_key_and_verify(speed_inputs *inputs) {
    return read_public_keys(inputs) && verify_one_by_one(inputs);
}

static int verify_as_a_batch(speed_inputs *inputs) {
    return p521_schnorr_verify_batch(inputs->items, CASE_COUNT, draw_weight, &inputs->random_state, inputs->scratch,
                                     inputs->scratch_bytes, NULL) == P521_SCHNORR_OK;
}

/* Draws the cases and fills them with the functions that will be measured. */
static int prepare(speed_inputs *inputs) {
    inputs->random_state = SPEED_SEED;
    for (size_t i = 0; i < CASE_COUNT; i++) {
        speed_case *subject = &inputs->cases[i];
        draw_bytes(&inputs->random_state, subject->secret, sizeof(subject->secret));
        subject->secret[0] &= 1u;
        draw_bytes(&inputs->random_state, subject->auxiliary, sizeof(subject->auxiliary));
        draw_bytes(&inputs->random_state, subject->message, sizeof(subject->message));
    }
    if (!make_keys(inputs) || !sign_messages(inputs)) {
        return 0;
    }
    for (size_t i = 0; i < CASE_COUNT; i++) {
        speed_case *subject = &inputs->cases[i];
        p521_schnorr_public_key_serialize(p521_schnorr_secret_key_public_key(&subject->secret_key),
                                          subject->public_key_bytes);
        inputs->items[i].public_key = &subject->public_key;
        inputs->items[i].message = subject->message;
        inputs->items[i].message_length_bytes = sizeof(subject->message);
        inputs->items[i].signature = subject->signature;
        inputs->items[i].signature_length_bytes = sizeof(subject->signature);
    }
    inputs->scratch_bytes = p521_schnorr_batch_scratch_bytes(CASE_COUNT);
    inputs->scratch = malloc(inputs->scratch_bytes);
    return inputs->scratch != NULL && read_public_keys(inputs);
}

/* One pass to warm up, then the samples. */
static int measure(const char *name, speed_operation run, speed_inputs *inputs, size_t sample_count) {
    static double samples[TIMING_MAX_SAMPLES];
    int is_done = run(inputs);
    for (size_t sample = 0; sample < sample_count; sample++) {
        uint64_t start_ns = timing_now_ns();
        for (size_t round = 0; round < ROUNDS_PER_SAMPLE; round++) {
            is_done &= run(inputs);
        }
        samples[sample] = (double)(timing_now_ns() - start_ns) / (double)(ROUNDS_PER_SAMPLE * CASE_COUNT);
    }
    if (!is_done) {
        fprintf(stderr, "speed: a call of \"%s\" was refused\n", name);
        return 0;
    }
    timing_report(name, samples, sample_count, CASE_COUNT);
    return 1;
}

int main(int argument_count, char **arguments) {
    static speed_inputs inputs;
    uint64_t sample_count = DEFAULT_SAMPLES;
    int is_understood =
        argument_count == 1 || (argument_count == 2 && command_line_parse_number(arguments[1], &sample_count) &&
                                sample_count >= 1u && sample_count <= TIMING_MAX_SAMPLES);
    if (!is_understood) {
        fprintf(stderr, "usage: speed [samples] (1 to %u)\n", TIMING_MAX_SAMPLES);
        return EXIT_FAILURE;
    }
    if (!prepare(&inputs)) {
        fprintf(stderr, "speed: the inputs could not be made\n");
        return EXIT_FAILURE;
    }
    int is_done = measure("make a key", make_keys, &inputs, (size_t)sample_count) &&
                  measure("read a public key", read_public_keys, &inputs, (size_t)sample_count) &&
                  measure("sign", sign_messages, &inputs, (size_t)sample_count) &&
                  measure("verify", verify_one_by_one, &inputs, (size_t)sample_count) &&
                  measure("read a public key and verify", read_key_and_verify, &inputs, (size_t)sample_count) &&
                  measure("verify, in a batch of 256", verify_as_a_batch, &inputs, (size_t)sample_count);
    free(inputs.scratch);
    return is_done ? EXIT_SUCCESS : EXIT_FAILURE;
}
