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
from flow import ADDRESS, BRANCH, findings  # noqa: E402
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
