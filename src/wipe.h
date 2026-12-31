/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * Overwriting secrets once they are no longer needed.
 *
 * A plain memset on memory that is never read again is a dead store, which an optimising
 * compiler may remove. Calling memset through a volatile function pointer forces the
 * call: the compiler cannot know which function the pointer holds when the call runs.
 * This is standard C99, with no extension and no platform function (explicit_bzero and
 * memset_s are not available everywhere).
 *
 * The compiler also keeps copies that have no name in C: values it moved to the stack for lack of
 * registers, and those the registers still hold. Every public function that handles a secret ends with
 * p521_clean_up, which writes over the stack its calls used and zeroes the registers (registers.h).
 */
#ifndef P521_WIPE_H
#define P521_WIPE_H

#include <stddef.h>
#include <string.h>

#include "registers.h"

/* A call that keeps a stack frame of its own. */
#if defined(__GNUC__) || defined(__clang__)
#define P521_NEVER_INLINE __attribute__((noinline))
#elif defined(_MSC_VER)
#define P521_NEVER_INLINE __declspec(noinline)
#else
#define P521_NEVER_INLINE
#endif

/* At least 8 KiB more than the deepest work on a secret uses. A test measures each of them, and refuses less. */
#define P521_CLEANED_STACK_BYTES (40u * 1024u)

typedef void *(*p521_memset_function)(void *destination, int fill_byte, size_t length_bytes);

/* The volatile pointer the wipes call through. */
static p521_memset_function const volatile p521_memset_through_volatile = memset;

/* Zeroes `length_bytes` bytes at `secret`, in a way the optimiser keeps. */
static void p521_wipe(void *secret, size_t length_bytes) {
    p521_memset_through_volatile(secret, 0, length_bytes);
}

/* Writes over the stack below the caller, where the functions it called before had their own. */
static P521_NEVER_INLINE void p521_clean_stack(void) {
    unsigned char used_stack[P521_CLEANED_STACK_BYTES];
    p521_wipe(used_stack, sizeof(used_stack));
}

/* What a public function that handled a secret does last. */
static void p521_clean_up(void) {
    p521_clean_stack();
    p521_clear_registers();
}

#endif
