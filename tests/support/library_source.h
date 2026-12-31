/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * The source of the library, for the programs that reach its internal functions.
 *
 * With TEST_WITHOUT_CLEANING, the library writes over nothing once a work on a secret is done: the tests of the stack
 * then see how deep each work really goes, and refuse one that goes deeper than what the library writes over.
 */
#ifndef TEST_LIBRARY_SOURCE_H
#define TEST_LIBRARY_SOURCE_H

#include "../../src/wipe.h"

#ifdef TEST_WITHOUT_CLEANING
/* Read each time, so that the compiler keeps the call and says nothing of a function that is never used. */
static const volatile int test_library_cleans = 0;
#define p521_clean_up()                                                                                                \
    do {                                                                                                               \
        if (test_library_cleans) {                                                                                     \
            p521_clean_up();                                                                                           \
        }                                                                                                              \
    } while (0)
#endif

#include "../../src/p521_schnorr.c"

#endif
