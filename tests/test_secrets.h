/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * What the library leaves behind. A function that handles a secret runs in a thread whose stack is
 * a buffer of ours, or on Windows in a fiber; once it is over, that stack is searched for the secret and for what is
 * computed from it. So are the registers of the processor, copied as the function returns. The search sees the named buffers and what the compiler spilled as well, for
 * this compiler and these options only.
 */
#ifndef TEST_SECRETS_H
#define TEST_SECRETS_H

#include "support/registers.h"
#include "test_secret_values.h"
#include "test_support.h"

/*
 * The search needs POSIX threads or the fibers of Windows, and the stack that the library works on: the address
 * sanitizer moves the variables to one of its own. The thread and memory sanitizers leave them where they are, and make
 * the compiler write more of them there. A secret found under these two was left by the library, and another compiler
 * may leave it as well: never turn the search off for them.
 */
#if defined(__SANITIZE_ADDRESS__)
#define TEST_HAS_ADDRESS_SANITIZER 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define TEST_HAS_ADDRESS_SANITIZER 1
#endif
#endif
#if (defined(__unix__) || defined(__APPLE__) || defined(_WIN32)) && !defined(TEST_HAS_ADDRESS_SANITIZER)
#define TEST_CAN_SEARCH_THE_STACK 1
#endif

static void test_derived_wiping_zeroes_every_byte_and_no_other(test_context *context) {
    unsigned char bytes[48];
    memset(bytes, 0xa5, sizeof(bytes));
    p521_wipe(&bytes[8], 32u);
    for (size_t i = 0; i < sizeof(bytes); i++) {
        int is_wiped = i >= 8u && i < 40u;
        CHECK_INTEGER(context, bytes[i], is_wiped ? 0 : 0xa5);
    }
}

static void test_derived_clearing_a_secret_key_zeroes_every_byte(test_context *context) {
    test_signed_case signed_case;
    test_make_signed_case(context, &signed_case, TEST_SEED + 12u);
    /* The numbers alone: nothing wrote the bytes that the compiler added after them. */
    CHECK(context, test_nonzero_length(signed_case.secret_key.internal_secret_words,
                                       sizeof(signed_case.secret_key.internal_secret_words)) != 0);
    CHECK(context, test_nonzero_length(signed_case.secret_key.internal_public_key.internal_encoding,
                                       sizeof(signed_case.secret_key.internal_public_key.internal_encoding)) != 0);
    p521_schnorr_secret_key_clear(&signed_case.secret_key);
    CHECK_INTEGER(context, test_nonzero_length(&signed_case.secret_key, sizeof(signed_case.secret_key)), 0);
}

#ifdef TEST_CAN_SEARCH_THE_STACK

#ifdef _WIN32
#include "support/fiber_stack.h"
#else
#include <pthread.h>
#endif

#define TEST_STACK_BYTES (1024u * 1024u)
/* What the start and the end of a thread may use of its stack, and far more. */
#define TEST_STACK_MARGIN_BYTES (64u * 1024u)
/* What the stack holds before the thread. */
#define TEST_STACK_PAINT 0xeeu

typedef struct test_thread_call {
    void (*function)(void *argument);
    void *argument;
} test_thread_call;

#ifdef _WIN32

/* The stack of the last fiber. */
static unsigned char *test_stack_of_the_fiber;

static unsigned char *test_stack(void) {
    return test_stack_of_the_fiber;
}

#else

/* The largest page of the systems this runs on. */
#define TEST_STACK_ALIGNMENT_BYTES (64u * 1024u)

/* The stack of the thread. */
static unsigned char *test_stack(void) {
    static unsigned char storage[TEST_STACK_BYTES + TEST_STACK_ALIGNMENT_BYTES];
    size_t excess = (size_t)((uintptr_t)storage % TEST_STACK_ALIGNMENT_BYTES);
    return &storage[TEST_STACK_ALIGNMENT_BYTES - excess];
}

#endif

/*
 * Where the stack of the function begins. What is above belongs to the
 * system and to this file: with glibc, the block of the thread, and the registers that the thread got from the
 * one that made it, where this program may have had a secret in its hands.
 */
static const unsigned char *test_top_of_the_function;

/* The registers as the function left them. */
static unsigned char test_registers[TEST_REGISTERS_BYTES];

/* Calls the function from deep in the stack: the end of a thread writes over the first bytes of its
 * stack, and would hide what the function left there. */
static void test_thread_main(void *argument) {
    const test_thread_call *call = (const test_thread_call *)argument;
    unsigned char margin[TEST_STACK_MARGIN_BYTES];
    test_top_of_the_function = margin;
    /* A call that the compiler cannot see through: the margin really takes its place. Nothing is
     * called after the function, so nothing writes over what it left. The registers start from zero too:
     * a thread gets those of the one that made it. */
    p521_wipe(margin, sizeof(margin));
    p521_clear_registers();
    test_call_and_read_registers(call->function, call->argument, test_registers);
}

/* What the thread runs first. It is born with the registers of the one that made it, where this program may have a
 * secret: they are saved here, above what is searched, and the rest starts without them. */
static void *test_thread_entry(void *argument) {
    unsigned char unused[TEST_REGISTERS_BYTES];
    test_call_and_read_registers(test_thread_main, argument, unused);
    return NULL;
}

#ifdef _WIN32

static void test_fiber_main(void *argument) {
    (void)test_thread_entry(argument);
}

/* Runs a function on that stack; returns 1 once it is over. */
static int test_run_on_the_stack(void (*function)(void *argument), void *argument) {
    test_thread_call call = {function, argument};
    test_stack_of_the_fiber = run_on_a_fiber(test_fiber_main, &call, TEST_STACK_BYTES, TEST_STACK_PAINT);
    return test_stack_of_the_fiber != NULL;
}

#else

/* Runs a function on that stack; returns 1 once it is over. */
static int test_run_on_the_stack(void (*function)(void *argument), void *argument) {
    memset(test_stack(), TEST_STACK_PAINT, TEST_STACK_BYTES);
    test_thread_call call = {function, argument};
    pthread_attr_t attributes;
    pthread_t thread;
    if (pthread_attr_init(&attributes) != 0) {
        return 0;
    }
    int is_over = pthread_attr_setstack(&attributes, test_stack(), TEST_STACK_BYTES) == 0 &&
                  pthread_create(&thread, &attributes, test_thread_entry, &call) == 0 &&
                  pthread_join(thread, NULL) == 0;
    return pthread_attr_destroy(&attributes) == 0 && is_over;
}

#endif

/* The bytes of its stack that the function wrote, or had written by the ones it called. */
static size_t test_used_stack_bytes(void) {
    const unsigned char *deepest = test_stack();
    while (deepest < test_top_of_the_function && *deepest == TEST_STACK_PAINT) {
        deepest++;
    }
    return (size_t)(test_top_of_the_function - deepest);
}

/* Counts the needles found in the memory, `place` being its name, and names them when `is_reported`. */
static size_t test_search(const unsigned char *memory, size_t length_bytes, const char *place,
                          const test_needles *needles, int is_reported) {
    size_t found_count = 0;
    for (size_t offset = 0; offset + 8u <= length_bytes; offset++) {
        uint64_t word = 0;
        memcpy(&word, &memory[offset], sizeof(word));
        for (size_t i = 0; i < needles->count; i++) {
            if (needles->words[i] != word) {
                continue;
            }
            found_count++;
            if (is_reported && found_count <= 10u) {
                fprintf(stderr, "    left %s, %zu bytes from its end: %s\n", place, length_bytes - offset,
                        needles->names[i]);
            }
        }
    }
    return found_count;
}

/* Counts the needles that the function left in the registers. */
static size_t test_search_the_registers(const test_needles *needles, int is_reported) {
    return test_search(test_registers, sizeof(test_registers), "in the registers", needles, is_reported);
}

/* What the public function, and the function of the test that calls it, may use above what is written over. */
#define TEST_OWN_FRAMES_BYTES 4096u
/* What must be left between the deepest work and the end of what is written over: another compiler may go deeper. */
#define TEST_SMALLEST_MARGIN_BYTES (8u * 1024u)
/* What signing and reading a key stay below, whatever the level of optimisation. */
#define TEST_MOST_TO_SIGN_BYTES (P521_CLEANED_STACK_BYTES - TEST_SMALLEST_MARGIN_BYTES)

/* Whether the function wrote over the stack, and over more of it than it used itself. A library that cleans nothing
 * has nothing to show here. */
static int test_stack_is_written_over(void) {
#ifdef TEST_WITHOUT_CLEANING
    return 1;
#else
    size_t used_bytes = test_used_stack_bytes();
    return used_bytes >= P521_CLEANED_STACK_BYTES && used_bytes < P521_CLEANED_STACK_BYTES + TEST_OWN_FRAMES_BYTES;
#endif
}

#ifdef TEST_WITHOUT_CLEANING
/* The library cleans nothing here, and secrets are left. What is checked is the depth: one is counted when the work
 * does not fit in what the library writes over, with a margin. */
static size_t test_search_what_is_left(const test_needles *needles, int is_reported) {
    size_t used_bytes = test_used_stack_bytes();
    if (used_bytes + TEST_SMALLEST_MARGIN_BYTES <= P521_CLEANED_STACK_BYTES) {
        return 0;
    }
    if (is_reported) {
        fprintf(stderr, "    %zu bytes of stack for the work of %s: less than %u more are cleaned\n", used_bytes,
                needles->count > 0 ? needles->names[0] : "a function", TEST_SMALLEST_MARGIN_BYTES);
    }
    return 1;
}
#else
/* Counts the needles that the function left on the stack and in the registers. */
static size_t test_search_what_is_left(const test_needles *needles, int is_reported) {
    size_t used_bytes = test_used_stack_bytes();
    const unsigned char *used_stack = test_top_of_the_function - used_bytes;
    return test_search(used_stack, used_bytes, "on the stack", needles, is_reported) +
           test_search_the_registers(needles, is_reported);
}
#endif

/* What the signing thread reads and writes. */
typedef struct test_signing_call {
    test_signed_case signed_case;
    unsigned char auxiliary[P521_SCHNORR_AUXILIARY_BYTES];
    p521_schnorr_status status;
} test_signing_call;

static void test_call_sign(void *argument) {
    test_signing_call *call = (test_signing_call *)argument;
    call->status =
        p521_schnorr_sign(&call->signed_case.secret_key, call->signed_case.message, sizeof(call->signed_case.message),
                          call->auxiliary, call->signed_case.signature, NULL);
}

/* The secret, the nonce, and what signing computes from them. */
static void test_signing_needles(test_context *context, test_needles *needles, const test_signing_call *call) {
    p521_signing_workspace work;
    p521_copy_words(work.secret.limbs, call->signed_case.secret_key.internal_secret_words, P521_LIMB_COUNT);
    const unsigned char *public_key = call->signed_case.secret_key.internal_public_key.internal_encoding;
    const p521_byte_span message = {call->signed_case.message, sizeof(call->signed_case.message)};
    p521_derive_nonce(&work, public_key, &message, call->auxiliary);
    p521_affine_point nonce_point;
    CHECK(context, p521_multiply_generator_secret(&nonce_point, &work.nonce));
    p521_signature_parts parts;
    p521_encode_point(parts.nonce_point, &nonce_point);
    p521_respond(&parts, &work, public_key, &message);
    p521_scalar negated;
    p521_scalar_negate(&negated, &work.nonce);
    unsigned char challenge_bytes[P521_CHALLENGE_BYTES];
    p521_challenge(challenge_bytes, parts.nonce_point, public_key, &message);
    p521_scalar challenge;
    p521_scalar_from_bytes_reduced(&challenge, challenge_bytes, sizeof(challenge_bytes));

    needles->count = 0;
    test_add_scalar(needles, &work.secret, "the secret key");
    test_add_scalar(needles, &work.nonce, "the nonce");
    test_add_scalar(needles, &negated, "n minus the nonce");
    test_add_scalar(needles, &work.challenge_times_secret, "challenge times secret");
    test_add_scalar_minus_order(needles, &work.nonce);
    test_add_scalar_minus_order(needles, &work.challenge_times_secret);
    test_add_product(needles, &challenge, &work.secret);
    test_add_bytes(needles, work.mask, sizeof(work.mask), "the mask");
    test_add_bytes(needles, work.masked_secret, sizeof(work.masked_secret), "the masked secret");
    test_add_bytes(needles, work.nonce_draw, sizeof(work.nonce_draw), "the draw of the nonce");
    const p521_byte_span nonce_inputs[3] = {{work.masked_secret, sizeof(work.masked_secret)},
                                            {public_key, P521_POINT_BYTES},
                                            {message.bytes, message.length_bytes}};
    test_add_hash(needles, &P521_NONCE_TAG, nonce_inputs, 3u, sizeof(work.nonce_draw));
}

static void test_make_signing_call(test_context *context, test_signing_call *call, uint64_t seed) {
    test_make_signed_case(context, &call->signed_case, seed);
    test_generator generator = {seed + 500u};
    test_fill(&generator, call->auxiliary, sizeof(call->auxiliary));
    call->status = P521_SCHNORR_EQUATION_FAILS;
}

static void test_derived_signing_leaves_no_secret_on_its_stack(test_context *context) {
    static test_signing_call call;
    for (uint64_t seed = 0; seed < 4u; seed++) {
        test_make_signing_call(context, &call, TEST_SEED + 50u + seed);
        static test_needles needles;
        test_signing_needles(context, &needles, &call);
        CHECK(context, needles.count > 200u && needles.count < TEST_MAX_NEEDLES);
        CHECK(context, test_run_on_the_stack(test_call_sign, &call));
        CHECK_INTEGER(context, call.status, P521_SCHNORR_OK);
        CHECK_INTEGER(context, test_search_what_is_left(&needles, 1), 0);
    }
}

/* What the key-making thread reads and writes. */
typedef struct test_parsing_call {
    unsigned char secret[P521_SCHNORR_SECRET_KEY_BYTES];
    p521_schnorr_secret_key secret_key;
    p521_schnorr_status status;
} test_parsing_call;

static void test_call_parse(void *argument) {
    test_parsing_call *call = (test_parsing_call *)argument;
    call->status = p521_schnorr_secret_key_parse(&call->secret_key, call->secret, sizeof(call->secret), NULL);
}

static void test_derived_reading_a_secret_key_leaves_none_of_it_on_its_stack(test_context *context) {
    static test_parsing_call call;
    test_generator generator = {TEST_SEED + 60u};
    for (unsigned round = 0; round < 4u; round++) {
        p521_scalar scalar;
        p521_scalar negated;
        test_random_scalar(&generator, &scalar, call.secret);
        p521_scalar_negate(&negated, &scalar);
        static test_needles needles;
        needles.count = 0;
        test_add_scalar(&needles, &scalar, "the secret key");
        test_add_scalar(&needles, &negated, "n minus the secret key");
        test_add_scalar_minus_order(&needles, &scalar);
        CHECK(context, test_run_on_the_stack(test_call_parse, &call));
        CHECK_INTEGER(context, call.status, P521_SCHNORR_OK);
        CHECK_INTEGER(context, test_search_what_is_left(&needles, 1), 0);
    }
}

/* A signature that fails its own verification is a secret too: with a good one of the same nonce, it
 * gives the key. */
static void test_derived_a_failed_signature_leaves_no_trace(test_context *context) {
    static test_signing_call call;
    test_make_signing_call(context, &call, TEST_SEED + 90u);
    call.signed_case.secret_key.internal_secret_words[3] ^= 4u;
    const p521_byte_span message = {call.signed_case.message, sizeof(call.signed_case.message)};
    p521_signature_parts parts;
    p521_affine_point nonce_point;
    CHECK_INTEGER(context,
                  p521_sign_parts(&parts, &nonce_point, &call.signed_case.secret_key, &message, call.auxiliary),
                  P521_SCHNORR_OK);
    static test_needles needles;
    needles.count = 0;
    p521_scalar response;
    CHECK(context, p521_scalar_from_bytes(&response, parts.response));
    test_add_scalar(&needles, &response, "the response of a failed signature");
    CHECK(context, test_run_on_the_stack(test_call_sign, &call));
    CHECK_INTEGER(context, call.status, P521_SCHNORR_SIGN_SELF_VERIFICATION_FAILED);
    CHECK_INTEGER(context, test_search_what_is_left(&needles, 1), 0);
}

/* The part of the two functions that comes before p521_clean_stack. */
static void test_call_sign_uncleaned(void *argument) {
    test_signing_call *call = (test_signing_call *)argument;
    const p521_byte_span message = {call->signed_case.message, sizeof(call->signed_case.message)};
    p521_schnorr_status cause = P521_SCHNORR_OK;
    call->status = p521_sign_and_verify(call->signed_case.signature, &call->signed_case.secret_key, &message,
                                        call->auxiliary, &cause);
}

static void test_call_parse_uncleaned(void *argument) {
    test_parsing_call *call = (test_parsing_call *)argument;
    call->status = p521_read_secret_key(&call->secret_key, call->secret);
}

static void test_call_nothing(void *argument) {
    (void)argument;
}

/* What the system and this file put on the stack of the thread is not counted, and not searched. */
static void test_neutral_a_function_that_does_nothing_uses_no_stack_and_leaves_nothing(test_context *context) {
    static test_signing_call call;
    static test_needles needles;
    test_make_signing_call(context, &call, TEST_SEED + 97u);
    test_signing_needles(context, &needles, &call);
    CHECK(context, test_run_on_the_stack(test_call_nothing, &call));
    CHECK(context, test_used_stack_bytes() < 512u);
    CHECK_INTEGER(context, test_search_what_is_left(&needles, 1), 0);
}

/* What is written over is larger than what they use, with the margin. */
static void test_derived_the_cleaned_stack_is_larger_than_the_used_one(test_context *context) {
    static test_signing_call signing_call;
    test_make_signing_call(context, &signing_call, TEST_SEED + 95u);
    CHECK(context, test_run_on_the_stack(test_call_sign_uncleaned, &signing_call));
    CHECK_INTEGER(context, signing_call.status, P521_SCHNORR_OK);
    size_t signing_bytes = test_used_stack_bytes();
    static test_parsing_call parsing_call;
    test_small_number(parsing_call.secret, 3u);
    CHECK(context, test_run_on_the_stack(test_call_parse_uncleaned, &parsing_call));
    CHECK_INTEGER(context, parsing_call.status, P521_SCHNORR_OK);
    size_t parsing_bytes = test_used_stack_bytes();
    printf("       stack used: %zu bytes to sign, %zu to read a key\n", signing_bytes, parsing_bytes);
    CHECK(context, signing_bytes > 1024u && signing_bytes < TEST_MOST_TO_SIGN_BYTES);
    CHECK(context, parsing_bytes > 1024u && parsing_bytes < TEST_MOST_TO_SIGN_BYTES);
    /* Both functions of the header do write over it. */
    CHECK(context, test_run_on_the_stack(test_call_sign, &signing_call));
    CHECK(context, test_stack_is_written_over());
    CHECK(context, test_run_on_the_stack(test_call_parse, &parsing_call));
    CHECK(context, test_stack_is_written_over());
}

/* Leaves a copy of the secret behind, as a function that forgets to wipe does. */
static void test_call_forgetful_function(void *argument) {
    const test_signing_call *call = (const test_signing_call *)argument;
    volatile uint64_t forgotten_copy[P521_LIMB_COUNT];
    for (size_t i = 0; i < P521_LIMB_COUNT; i++) {
        forgotten_copy[i] = call->signed_case.secret_key.internal_secret_words[i];
    }
    (void)forgotten_copy[0];
}

/* How many words the function below leaves. */
static size_t test_careless_words(void) {
#if defined(__GNUC__) && defined(__aarch64__) && !P521_X18_IS_RESERVED
    return 3u;
#elif defined(__GNUC__) && defined(__x86_64__)
    return p521_widest_registers() == P521_SSE_REGISTERS ? 2u : 4u;
#else
    return 2u;
#endif
}

/* Leaves two words of the secret in a vector register, and one in x18 where a function may change it, as a
 * computation that does not zero them does. On x86-64, two more in the widest part that the processor has: memset
 * itself zeroes that part with one instruction, and the test would pass with nothing else to zero the registers. */
static void test_call_careless_function(void *argument) {
    const test_signing_call *call = (const test_signing_call *)argument;
#if defined(__GNUC__) && defined(__aarch64__)
#if !P521_X18_IS_RESERVED
    __asm__ volatile("ldr x18, [%0]" : : "r"(call->signed_case.secret_key.internal_secret_words) : "x18");
#endif
    __asm__ volatile("ldr q21, [%0]" : : "r"(call->signed_case.secret_key.internal_secret_words) : "v21");
#elif defined(__GNUC__) && defined(__x86_64__)
    const uint64_t *secret_words = call->signed_case.secret_key.internal_secret_words;
    switch (p521_widest_registers()) {
    case P521_SSE_REGISTERS:
        __asm__ volatile("movups (%0), %%xmm9" : : "r"(secret_words) : "xmm9");
        break;
    case P521_AVX_REGISTERS:
        __asm__ volatile("vmovups (%0), %%xmm9\n\t"
                         "vinsertf128 $1, (%0), %%ymm9, %%ymm9"
                         :
                         : "r"(secret_words)
                         : "xmm9");
        break;
    case P521_AVX512_REGISTERS:
        __asm__ volatile("vinserti32x4 $0, (%0), %%zmm21, %%zmm21\n\t"
                         "vinserti32x4 $3, (%0), %%zmm21, %%zmm21"
                         :
                         : "r"(secret_words)
                         : "memory");
        break;
    }
#else
    (void)call;
#endif
}

/* A program that was careless with a secret, then calls a function of the library, or none. */
typedef struct test_careless_call {
    test_signing_call signing;
    void (*next)(void);
} test_careless_call;

static void test_call_careless_program(void *argument) {
    test_careless_call *call = (test_careless_call *)argument;
    test_call_careless_function(&call->signing);
    if (call->next != NULL) {
        call->next();
    }
}

/* The words of the secret still in the registers when that program ends. */
static size_t test_words_left_in_the_registers(test_context *context, void (*next)(void)) {
    static test_careless_call call;
    static test_needles needles;
    test_make_signing_call(context, &call.signing, TEST_SEED + 71u);
    test_signing_needles(context, &needles, &call.signing);
    call.next = next;
    CHECK(context, test_run_on_the_stack(test_call_careless_program, &call));
    return test_search_the_registers(&needles, 0);
}

static void test_wipe_one_byte(void) {
    unsigned char unused[1] = {0};
    p521_schnorr_wipe(unused, sizeof(unused));
}

static void test_clear_a_secret_key(void) {
    p521_schnorr_secret_key unused;
    p521_schnorr_secret_key_clear(&unused);
}

static void test_breaking_the_search_finds_a_secret_left_in_a_register(test_context *context) {
    CHECK_INTEGER(context, test_words_left_in_the_registers(context, NULL),
                  TEST_READS_REGISTERS ? test_careless_words() : 0u);
}

#if TEST_READS_REGISTERS

/* What the test holds in its own registers is not what a function leaves: the function starts without it. */
static void test_neutral_a_function_starts_without_what_the_test_holds_in_its_registers(test_context *context) {
    uint64_t found[TEST_KEPT_REGISTER_WORDS];
    memset(found, 0xff, sizeof(found));
    unsigned char registers[TEST_REGISTERS_BYTES];
    test_fill_kept_registers(UINT64_C(0x5ec2e75ec2e75ec2));
    test_call_and_read_registers(test_note_kept_registers, found, registers);
    for (size_t i = 0; i < TEST_KEPT_REGISTER_WORDS; i++) {
        CHECK(context, found[i] == 0);
    }
}

#endif

static void test_derived_wiping_and_clearing_zero_the_registers(test_context *context) {
    CHECK_INTEGER(context, test_words_left_in_the_registers(context, test_wipe_one_byte), 0);
    CHECK_INTEGER(context, test_words_left_in_the_registers(context, test_clear_a_secret_key), 0);
}

static void test_breaking_the_search_finds_a_secret_left_behind(test_context *context) {
    static test_signing_call call;
    test_make_signing_call(context, &call, TEST_SEED + 70u);
    static test_needles needles;
    test_signing_needles(context, &needles, &call);
    CHECK(context, test_run_on_the_stack(test_call_forgetful_function, &call));
    CHECK(context, test_search_what_is_left(&needles, 0) >= P521_LIMB_COUNT);
}

#endif

#endif
