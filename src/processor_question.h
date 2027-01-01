/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/*
 * What an x86-64 processor answers to CPUID. The macros of <cpuid.h> save rbx in the register of their answer, and do
 * not say that it is written before the question is read: Clang 18, at -O1, can give that place to the question itself.
 * The answer is then wrong, and the caller finds another rbx than its own. Here the register is set apart (`=&r`).
 */
#ifndef P521_PROCESSOR_QUESTION_H
#define P521_PROCESSOR_QUESTION_H

#if defined(__GNUC__) && defined(__x86_64__)

#include <stdint.h>

/* The questions of this library (Intel SDM, volume 2, "CPUID"). */
#define P521_CPUID_FEATURES_LEAF 1u
#define P521_CPUID_EXTENDED_FEATURES_LEAF 7u

typedef struct p521_processor_answer {
    uint32_t eax;
    uint32_t ebx;
    uint32_t ecx;
    uint32_t edx;
} p521_processor_answer;

static p521_processor_answer p521_ask_processor(uint32_t leaf, uint32_t subleaf) {
    uint64_t kept_rbx;
    p521_processor_answer answer;
    __asm__ volatile("movq %%rbx, %1\n\t"
                     "cpuid\n\t"
                     "xchgq %%rbx, %1"
                     : "=a"(answer.eax), "=&r"(kept_rbx), "=c"(answer.ecx), "=d"(answer.edx)
                     : "0"(leaf), "2"(subleaf));
    answer.ebx = (uint32_t)kept_rbx;
    return answer;
}

/* The highest leaf that this processor answers to. */
static uint32_t p521_highest_processor_leaf(void) {
    return p521_ask_processor(0, 0).eax;
}

#endif

#endif
