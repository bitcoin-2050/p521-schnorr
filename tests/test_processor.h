/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* What the library asks an x86-64 processor (processor_question.h), to know which registers it has. */
#ifndef TEST_PROCESSOR_H
#define TEST_PROCESSOR_H

#include "test_support.h"

#if defined(__GNUC__) && defined(__x86_64__)

#define TEST_ASKS_THE_PROCESSOR 1

/* The same question, the compiler being told that rbx changes. */
static p521_processor_answer test_ask_with_rbx(uint32_t leaf, uint32_t subleaf) {
    p521_processor_answer answer;
    __asm__ volatile("cpuid"
                     : "=a"(answer.eax), "=b"(answer.ebx), "=c"(answer.ecx), "=d"(answer.edx)
                     : "0"(leaf), "2"(subleaf));
    return answer;
}

/* Some answers depend on which part of the processor gives them, and the program may move to another: these do not. */
static void test_passing_the_processor_answers_as_it_does_to_the_compiler(test_context *context) {
    CHECK_INTEGER(context, p521_highest_processor_leaf(), test_ask_with_rbx(0, 0).eax);
    CHECK_INTEGER(context, p521_ask_processor(P521_CPUID_FEATURES_LEAF, 0).edx,
                  test_ask_with_rbx(P521_CPUID_FEATURES_LEAF, 0).edx);
    p521_processor_answer extended_features = p521_ask_processor(P521_CPUID_EXTENDED_FEATURES_LEAF, 0);
    p521_processor_answer expected = test_ask_with_rbx(P521_CPUID_EXTENDED_FEATURES_LEAF, 0);
    CHECK_INTEGER(context, extended_features.eax, expected.eax);
    CHECK_INTEGER(context, extended_features.ebx, expected.ebx);
    CHECK_INTEGER(context, extended_features.ecx, expected.ecx);
}

static volatile p521_vector_registers test_widest_registers;

static P521_NEVER_INLINE void test_ask_which_registers(void) {
    test_widest_registers = p521_widest_registers();
}

/* A function gives rbx back to its caller. CPUID changes it, and the compiler is not told. */
static void test_neutral_asking_the_processor_gives_rbx_back(test_context *context) {
    static const uint64_t word = UINT64_C(0x5ec2e75ec2e75ec2);
    register uint64_t rbx_of_the_compiler __asm__("r12") = 0;
    register void *stack_pointer __asm__("r13") = NULL;
    register uint64_t left_in_rbx __asm__("r14") = word;
    void (*function)(void) = test_ask_which_registers;
    /* Below the 128 bytes that a function may use under its stack pointer. */
    __asm__ volatile("movq %%rbx, %%r12\n\t"
                     "movq %%rsp, %%r13\n\t"
                     "subq $128, %%rsp\n\t"
                     "andq $-64, %%rsp\n\t"
                     "movq %%r14, %%rbx\n\t"
                     "callq *%%rax\n\t"
                     "movq %%rbx, %%r14\n\t"
                     "movq %%r13, %%rsp\n\t"
                     "movq %%r12, %%rbx\n\t"
                     : "+a"(function), "+r"(rbx_of_the_compiler), "+r"(stack_pointer), "+r"(left_in_rbx)
                     :
                     : "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4",
                       "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15",
                       "cc", "memory");
    CHECK(context, left_in_rbx == word);
    CHECK_INTEGER(context, test_widest_registers, p521_widest_registers());
}

#endif

#endif
