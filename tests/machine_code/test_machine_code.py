# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The tests of the reader of the machine code: python3 -I tests/machine_code/test_machine_code.py

It must find a jump or an address that follows a secret, planted in a few lines and in the library itself, and must not
take the counter of a loop for one.
"""

import os
import pathlib
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import aarch64  # noqa: E402
import read_library  # noqa: E402
import x86_64  # noqa: E402
from flow import ADDRESS, BRANCH, NUMBERS_FOLLOWED, findings  # noqa: E402
from step import Unreadable  # noqa: E402

COMPILER = os.environ.get("CC", "cc").split()

# A loop over the nine words of a number, as every function has them.
COUNTED_LOOP = {
    x86_64: """
        xorl %ecx, %ecx
    .L1:
        movq (%rsi,%rcx,8), %rax
        addq %rax, (%rdi,%rcx,8)
        incq %rcx
        cmpq $9, %rcx
        jne .L1
        retq
    """,
    aarch64: """
        mov x8, #0
    .L1:
        ldr x9, [x1, x8, lsl #3]
        str x9, [x0, x8, lsl #3]
        add x8, x8, #1
        cmp x8, #9
        b.ne .L1
        ret
    """,
}
# What a compiler once made of the masks of a division step: the choice was right, and its time told the secret.
JUMP_ON_A_MASK = {
    x86_64: """
        movq (%rdi), %rsi
        andl $1, %esi
        negq %rsi
        testb $1, %sil
        je .L2
        negq %rdx
    .L2:
        retq
    """,
    aarch64: """
        ldr x8, [x0]
        tbz w8, #0, .L2
        neg x9, x9
    .L2:
        ret
    """,
}
TABLE_READ_AT_A_SECRET_PLACE = {
    x86_64: "movq (%rdi), %rax\n movq (%rsi,%rax,8), %rcx\n retq",
    aarch64: "ldr x8, [x0]\n ldr x9, [x1, x8, lsl #3]\n ret",
}
CHOICE_WITHOUT_A_JUMP = {
    x86_64: "movq (%rdi), %rax\n andq %rax, %rdx\n testq %rax, %rax\n cmovneq %rsi, %rdx\n retq",
    aarch64: "ldr x8, [x0]\n and x9, x9, x8\n cmp x8, #0\n csel x9, x9, x1, ne\n ret",
}
# The counter is put aside at 8(%rsp), and secrets are written from `first_place` on, at an address that moves.
COUNTER_PUT_ASIDE = """
    subq $64, %rsp
    movq $3, 8(%rsp)
    xorl %ecx, %ecx
.L1:
    movq (%rdi,%rcx,8), %rax
    movq %rax, {first_place}(%rsp,%rcx,8)
    incq %rcx
    cmpq $4, %rcx
    jne .L1
    decq 8(%rsp)
    jne .L1
    retq
"""
# The counter is put aside at `place`, above a number of `turns` words that an inner loop fills with secrets. Clang 17
# and 18 do it at -O3 in p521_scalar_reduce_wide: only the last place that the inner loop writes says that the counter
# is still there.
COUNTER_ABOVE_A_NUMBER = {
    x86_64: """
        subq $1024, %rsp
        xorl %eax, %eax
    .L1:
        movq %rax, {place}(%rsp)
        {inner_loop}
        movq {place}(%rsp), %rax
        incl %eax
        cmpl $3, %eax
        jne .L1
        retq
    """,
    aarch64: """
        sub sp, sp, #1024
        mov x8, #0
    .L1:
        str x8, [sp, #{place}]
        {inner_loop}
        ldr x8, [sp, #{place}]
        add w8, w8, #1
        cmp w8, #3
        b.ne .L1
        ret
    """,
}
FILLED_UPWARDS = {
    x86_64: """
        xorl %ecx, %ecx
    .L2:
        movq (%rdi,%rcx,8), %rdx
        movq %rdx, (%rsp,%rcx,8)
        addq $1, %rcx
        cmpq ${turns}, %rcx
        jne .L2
    """,
    aarch64: """
        mov x9, #0
    .L2:
        ldr x10, [x0, x9, lsl #3]
        str x10, [sp, x9, lsl #3]
        add x9, x9, #1
        cmp x9, #{turns}
        b.ne .L2
    """,
}
FILLED_DOWNWARDS = {
    x86_64: """
        movl ${turns}, %ecx
    .L2:
        movq -8(%rdi,%rcx,8), %rdx
        movq %rdx, -8(%rsp,%rcx,8)
        decq %rcx
        jne .L2
    """,
    aarch64: """
        mov x9, #{turns}
    .L2:
        sub x9, x9, #1
        ldr x10, [x0, x9, lsl #3]
        str x10, [sp, x9, lsl #3]
        cbnz x9, .L2
    """,
}
# The same loop, left by the other way of the same jump.
JUMPS_BACK = {x86_64: ("jne .L2", "je .L3\n jmp .L2\n .L3:"), aarch64: ("b.ne .L2", "b.eq .L3\n b .L2\n .L3:")}
# A secret is in %rax, or in x9, and the word at 24(%rsp) decides a jump. What is written between the two puts the
# secret there, for one value of the argument at least, at a place that a hasty reading takes for another one.
JUMP_ON_A_WORD = {
    x86_64: "subq $64, %rsp\n movq $3, 24(%rsp)\n movq (%rdi), %rax\n {lines}\n"
            " cmpq $3, 24(%rsp)\n jne .L1\n .L1:\n retq",
    aarch64: "sub sp, sp, #64\n mov x8, #3\n str x8, [sp, #24]\n ldr x9, [x0]\n {lines}\n"
             " ldr x8, [sp, #24]\n cmp x8, #3\n b.ne .L1\n .L1:\n ret",
}
SECRET_WRITTEN_THERE = (
    ("a number of the memory, added to an argument", x86_64,
     "movq $1, 8(%rsp)\n movq %rsi, %rcx\n addq 8(%rsp), %rcx\n movq %rax, 32(%rsp,%rcx,8)"),
    ("twice a number of the memory", x86_64,
     "movq $1, 8(%rsp)\n imulq $2, 8(%rsp), %rcx\n movq %rax, 8(%rsp,%rcx,8)"),
    ("256, whose low byte becomes 4", x86_64, "movl $256, %ecx\n movb $4, %cl\n movq %rax, -2056(%rsp,%rcx,8)"),
    ("-1, written by its two halves", x86_64,
     "movq $4294967295, 8(%rsp)\n movl $-1, 12(%rsp)\n movq 8(%rsp), %rcx\n movq %rax, 32(%rsp,%rcx,8)"),
    ("256, written one byte before the word that is read", x86_64,
     "movq $0, 8(%rsp)\n movq $1, 9(%rsp)\n movq 8(%rsp), %rcx\n movq %rax, -2024(%rsp,%rcx,8)"),
    ("5, or 2 when a public number took its place", x86_64,
     "movq $5, 8(%rsp)\n andl $1, %esi\n movq $2, 8(%rsp,%rsi,8)\n movq 8(%rsp), %rcx\n movq %rax, 8(%rsp,%rcx,8)"),
    ("-1 of 32 bits, widened by its load", x86_64,
     "movq $4294967295, 8(%rsp)\n movslq 8(%rsp), %rcx\n movq %rax, 32(%rsp,%rcx,8)"),
    ("2, exchanged with 5", x86_64,
     "movl $5, %ecx\n movl $2, %edx\n xchgq %rcx, %rdx\n movq %rax, 8(%rsp,%rcx,8)"),
    ("1, once a sum of 32 bits has gone past its end", x86_64,
     "movl $4294967295, %ecx\n addl $2, %ecx\n movq %rax, 16(%rsp,%rcx,8)"),
    ("0 or 1, of which only another bit is tested", x86_64,
     "xorl %ecx, %ecx\n testq %rsi, %rsi\n je .L4\n movl $1, %ecx\n .L4:\n testq $2, %rcx\n jne .L5\n"
     " movq %rax, 16(%rsp,%rcx,8)\n .L5:"),
    ("0 or 1, when it is not 0", aarch64,
     "mov x10, #0\n cbz x1, .L4\n mov x10, #1\n .L4:\n add x11, sp, #16\n cbz x10, .L5\n"
     " str x9, [x11, x10, lsl #3]\n .L5:"),
    ("1 or 4096, when it is 1 moved by 12 bits", aarch64,
     "mov x10, #1\n cbz x1, .L4\n mov x10, #4096\n .L4:\n sub x11, sp, #32744\n cmp x10, #1, lsl #12\n b.ne .L5\n"
     " str x9, [x11, x10, lsl #3]\n .L5:"),
    ("-1 of 32 bits, widened by its load", aarch64,
     "mov x10, #4294967295\n str x10, [sp, #8]\n ldrsw x10, [sp, #8]\n add x11, sp, #32\n str x9, [x11, x10, lsl #3]"),
    ("-1 of 32 bits, widened by the address", aarch64,
     "mov w10, #-1\n add x11, sp, #32\n str x9, [x11, w10, sxtw #3]"),
    ("-1 of 32 bits, widened by the sum", aarch64,
     "mov w10, #-1\n add x11, sp, #32\n add x11, x11, w10, sxtw #3\n str x9, [x11]"),
)


def counter_above(processor, inner_loop, turns, place):
    return COUNTER_ABOVE_A_NUMBER[processor].format(place=place, inner_loop=inner_loop[processor].format(turns=turns))


def leaks_of(processor, text, secret_arguments=()):
    lines = read_library.read_lines(processor, text)
    return [finding.leak for finding in findings(lines, processor, secret_arguments)]


class ReaderTests(unittest.TestCase):
    def test_passing_the_counter_of_a_loop_is_public(self):
        for processor, text in COUNTED_LOOP.items():
            with self.subTest(processor=processor.__name__):
                self.assertEqual(leaks_of(processor, text), [])

    def test_breaking_a_jump_on_a_mask_made_from_a_secret_is_found(self):
        for processor, text in JUMP_ON_A_MASK.items():
            with self.subTest(processor=processor.__name__):
                self.assertEqual(leaks_of(processor, text), [BRANCH])

    def test_breaking_a_table_read_at_a_secret_place_is_found(self):
        for processor, text in TABLE_READ_AT_A_SECRET_PLACE.items():
            with self.subTest(processor=processor.__name__):
                self.assertEqual(leaks_of(processor, text), [ADDRESS])

    def test_breaking_an_argument_that_is_a_secret_is_followed(self):
        text = "testq %rdx, %rdx\n je .L1\n .L1:\n retq"
        self.assertEqual(leaks_of(x86_64, text), [])
        self.assertEqual(leaks_of(x86_64, text, secret_arguments=(2,)), [BRANCH])

    def test_breaking_the_answer_of_another_function_is_a_secret(self):
        self.assertEqual(leaks_of(aarch64, "bl next_digit\n cbz x0, .L1\n .L1:\n ret"), [BRANCH])

    def test_breaking_a_counter_that_a_secret_may_have_replaced_is_no_longer_public(self):
        self.assertEqual(leaks_of(x86_64, COUNTER_PUT_ASIDE.format(first_place=16)), [])
        self.assertIn(BRANCH, leaks_of(x86_64, COUNTER_PUT_ASIDE.format(first_place=8)))

    def test_passing_a_counter_above_the_last_place_that_a_loop_writes_is_public(self):
        for processor in COUNTER_ABOVE_A_NUMBER:
            for turns in (2, 6, NUMBERS_FOLLOWED):
                with self.subTest(processor=processor.__name__, turns=turns):
                    text = counter_above(processor, FILLED_UPWARDS, turns, place=8 * turns)
                    self.assertEqual(leaks_of(processor, text), [])

    def test_breaking_a_counter_that_the_last_turn_of_a_loop_replaces_is_found(self):
        for processor in COUNTER_ABOVE_A_NUMBER:
            for inner_loop in (FILLED_UPWARDS, FILLED_DOWNWARDS):
                with self.subTest(processor=processor.__name__, upwards=inner_loop is FILLED_UPWARDS):
                    self.assertEqual(leaks_of(processor, counter_above(processor, inner_loop, 7, place=48)), [BRANCH])

    def test_breaking_a_secret_counter_above_a_number_is_found(self):
        from_a_secret = {x86_64: ("xorl %eax, %eax", "movq (%rsi), %rax"), aarch64: ("mov x8, #0", "ldr x8, [x1]")}
        for processor, (public, secret) in from_a_secret.items():
            with self.subTest(processor=processor.__name__):
                text = counter_above(processor, FILLED_UPWARDS, 6, place=48)
                self.assertEqual(leaks_of(processor, text.replace(public, secret)), [BRANCH])

    def test_breaking_a_loop_whose_last_turn_is_not_known_may_replace_a_counter(self):
        ends_at_an_argument = {x86_64: ("cmpq $6, %rcx", "cmpq %rsi, %rcx"), aarch64: ("cmp x9, #6", "cmp x9, x1")}
        for processor, (number, argument) in ends_at_an_argument.items():
            with self.subTest(processor=processor.__name__):
                text = counter_above(processor, FILLED_UPWARDS, 6, place=48)
                self.assertEqual(leaks_of(processor, text.replace(number, argument)), [BRANCH])
                turns = NUMBERS_FOLLOWED + 1
                text = counter_above(processor, FILLED_UPWARDS, turns, place=8 * turns)
                self.assertEqual(leaks_of(processor, text), [BRANCH])

    def test_breaking_a_counter_that_moves_between_its_comparison_and_the_jump_is_found(self):
        compared_first = {x86_64: ("addq $1, %rcx\n        cmpq $6, %rcx", "cmpq $6, %rcx\n leaq 1(%rcx), %rcx"),
                          aarch64: ("add x9, x9, #1\n        cmp x9, #6", "cmp x9, #6\n add x9, x9, #1")}
        for processor, (moved_first, compared) in compared_first.items():
            with self.subTest(processor=processor.__name__):
                text = counter_above(processor, FILLED_UPWARDS, 6, place=48)
                self.assertEqual(text.count(moved_first), 1)
                self.assertEqual(leaks_of(processor, text.replace(moved_first, compared)), [BRANCH])

    def test_breaking_a_secret_written_where_a_number_is_not_what_it_seems_is_found(self):
        for what, processor, lines in SECRET_WRITTEN_THERE:
            with self.subTest(what):
                self.assertEqual(leaks_of(processor, JUMP_ON_A_WORD[processor].format(lines=lines)), [BRANCH])

    def test_breaking_what_cannot_be_followed_is_refused(self):
        jump_by_a_table = "leaq table(%rip), %rax\n movq (%rax,%rsi,8), %rax\n jmp *%rax\n .L1:\n incl %ecx\n retq"
        with self.assertRaisesRegex(Unreadable, "nothing that this program follows goes to .L1"):
            leaks_of(x86_64, jump_by_a_table)

    def test_breaking_another_processor_is_refused(self):
        for target in ("riscv64-linux-gnu", "armv7-linux-gnueabihf", "powerpc64le-linux-gnu", "x86_64-w64-mingw32"):
            with self.assertRaisesRegex(read_library.UnknownProcessor, target):
                read_library.processor_of(target)

    def test_breaking_clang_cl_is_refused_by_its_name(self):
        with self.assertRaisesRegex(read_library.UnknownProcessor, "clang-cl"):
            read_library.target_of(["C:/Program Files/LLVM/bin/clang-cl.exe"])

    def test_neutral_a_choice_by_a_mask_or_by_a_conditional_move_is_not_a_jump(self):
        for processor, text in CHOICE_WITHOUT_A_JUMP.items():
            with self.subTest(processor=processor.__name__):
                self.assertEqual(leaks_of(processor, text), [])

    def test_neutral_an_address_that_its_own_load_replaces_is_still_the_one_that_was_read(self):
        self.assertEqual(leaks_of(aarch64, "ldp x1, x2, [x1, #64]\n ret"), [])
        self.assertEqual(leaks_of(aarch64, "ldp x1, x2, [x1, #64]\n ldr x3, [x1]\n ret"), [ADDRESS])

    def test_neutral_a_secret_written_beside_a_word_leaves_it_public(self):
        beside = {x86_64: "movl $1, %ecx\n movq %rax, 24(%rsp,%rcx,8)\n movq %rax, 8(%rsp,%rcx,8)",
                  aarch64: "mov x10, #1\n add x11, sp, #24\n str x9, [x11, x10, lsl #3]\n str x9, [sp, x10, lsl #4]"}
        for processor, lines in beside.items():
            with self.subTest(processor=processor.__name__):
                self.assertEqual(leaks_of(processor, JUMP_ON_A_WORD[processor].format(lines=lines)), [])

    def test_neutral_an_index_of_32_bits_never_goes_below_its_table(self):
        text = """
            subq $64, %rsp
            movq $3, 8(%rsp)
            movl %esi, %ecx
            subl %edx, %ecx
            movq (%rdi), %rax
            movq %rax, 16(%rsp,%rcx,8)
            cmpq $3, 8(%rsp)
            jne .L1
        .L1:
            retq
        """
        self.assertEqual(leaks_of(x86_64, text), [])
        # Of 64 bits, it can be negative: the secret may be at 8(%rsp).
        self.assertEqual(leaks_of(x86_64, text.replace("subl %edx, %ecx", "subq %rdx, %rcx")), [BRANCH])

    def test_neutral_words_copied_at_once_are_as_secret_as_they_were(self):
        copied = "leaq {source}, %rsi\n leaq 16(%rsp), %rdi\n movl $4, %ecx\n rep movsl\n retq"
        self.assertEqual(leaks_of(x86_64, copied.format(source="table(%rip)")), [])
        read_after = "subq $64, %rsp\n movq $3, 24(%rsp)\n leaq 16(%rsp), %rdi\n movl $4, %ecx\n rep movsl\n"
        jump = "cmpq $3, 24(%rsp)\n jne .L1\n .L1:\n retq"
        self.assertEqual(leaks_of(x86_64, read_after + jump), [BRANCH])

    def test_inverse_a_constant_takes_the_place_of_a_secret_and_a_secret_that_of_a_constant(self):
        secret = "movq (%rdi), %rax\n movq %rax, 16(%rsp)\n"
        constant = "movq $3, 16(%rsp)\n"
        jump = "cmpq $3, 16(%rsp)\n jne .L1\n .L1:\n retq"
        self.assertEqual(leaks_of(x86_64, secret + constant + jump), [])
        self.assertEqual(leaks_of(x86_64, constant + secret + jump), [BRANCH])

    def test_inverse_a_number_filled_from_its_end_or_left_by_the_other_way_of_the_jump_is_the_same(self):
        for processor, (back, out) in JUMPS_BACK.items():
            with self.subTest(processor=processor.__name__):
                self.assertEqual(leaks_of(processor, counter_above(processor, FILLED_DOWNWARDS, 6, place=48)), [])
                for turns, leaks in ((6, []), (7, [BRANCH])):
                    text = counter_above(processor, FILLED_UPWARDS, turns, place=48).replace(back, out)
                    self.assertEqual(leaks_of(processor, text), leaks)

    def test_derived_a_place_of_the_stack_is_the_same_once_the_stack_pointer_has_moved(self):
        text = "movq (%rdi), %rax\n movq %rax, -8(%rsp)\n subq $32, %rsp\n cmpq $0, 24(%rsp)\n jne .L1\n .L1:\n retq"
        self.assertEqual(leaks_of(x86_64, text), [BRANCH])
        self.assertEqual(leaks_of(x86_64, text.replace("movq (%rdi), %rax", "movq $1, %rax")), [])


class LibraryTests(unittest.TestCase):
    """The library compiled by the compiler of this machine, with one line changed."""

    def setUp(self):
        try:
            self.processor = read_library.processor_of(read_library.target_of(COMPILER))
        except read_library.UnknownProcessor as reason:
            self.skipTest(str(reason))
        self.library = pathlib.Path(tempfile.mkdtemp(prefix="p521-machine-code-"))
        self.addCleanup(shutil.rmtree, self.library)
        for folder in ("include", "src"):
            shutil.copytree(read_library.LIBRARY / folder, self.library / folder)

    def leaks_after(self, file, old, new):
        path = self.library / file
        source = path.read_text(encoding="utf-8")
        self.assertEqual(source.count(old), 1, f"{file} no longer holds {old!r} once")
        path.write_text(source.replace(old, new), encoding="utf-8")
        machine_code = read_library.machine_code_of(COMPILER, self.library)
        found = read_library.read_functions(machine_code, self.processor)
        return {finding.leak for _, of_the_function in found.values() for finding in of_the_function}

    def test_breaking_a_point_of_the_table_read_at_the_place_of_a_digit_is_found(self):
        loop = "    for (uint64_t i = 0; i < P521_SIGNING_ENTRIES; i++) {"
        at_once = "    for (uint64_t i = wanted_index; i < wanted_index + 1u; i++) {"
        self.assertIn(ADDRESS, self.leaks_after("src/generator_multiply.h", loop, at_once))

    def test_breaking_a_point_negated_after_a_jump_is_found(self):
        without_a_jump = "    p521_field_negate_if(&entry->y_coordinate, &entry->y_coordinate, is_negative);\n"
        after_a_jump = ("    if (is_negative != 0) {\n        p521_field_negate(&entry->y_coordinate, "
                        "&entry->y_coordinate);\n    }\n")
        self.assertIn(BRANCH, self.leaks_after("src/generator_multiply.h", without_a_jump, after_a_jump))


if __name__ == "__main__":
    unittest.main()
