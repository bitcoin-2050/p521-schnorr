#!/usr/bin/env python3
# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Compiles the library, and reads the machine code of the functions that every secret goes through.

Usage: python3 -I tests/machine_code/read_library.py <compiler> [its options, -O2 when there is none]

A choice written without a branch can come back as one: a compiler that sees that a mask takes two values may jump on it.
The source does not show it, and the results stay right. This program looks for the jumps and for the addresses that a
secret decides; flow.py says how. It knows x86-64 and 64-bit ARM, called as Linux, macOS and the BSDs call a function,
and refuses the code of another processor. It ends with 0 when it finds nothing, with 1 when it finds something, each
line of it being shown, with 2 when it cannot tell, and with 3 for a processor that it does not know. What it shows can
be a false alarm: read it. At -O2 and at -O3, GCC 11 to 15 and Clang 14 to 20 give none.
"""

import pathlib
import re
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import aarch64  # noqa: E402
import x86_64  # noqa: E402
from flow import BRANCH, findings  # noqa: E402
from step import Label, Unreadable  # noqa: E402

LIBRARY = pathlib.Path(__file__).resolve().parent.parent.parent
MODULES = ("TWEAK", "DERIVATION", "MUSIG2", "ADAPTOR", "FROST", "BIP")
PROCESSORS = {"x86_64": x86_64, "amd64": x86_64, "aarch64": aarch64, "arm64": aarch64}
# Windows gives the arguments in other registers.
OTHER_CONVENTIONS = ("windows", "mingw", "cygwin", "msvc")
NOTHING_FOUND, SOMETHING_FOUND, CANNOT_TELL, NOT_FOR_THIS_PROCESSOR = 0, 1, 2, 3


class UnknownProcessor(Exception):
    """The instructions, or the way to call a function, are not among those that this program reads."""


# The functions, each with the arguments that are secrets themselves and not the address of one, by their places, and with
# how many answers it gives away, each by one jump, as its comment says. The compiler may put any of them inside those that
# call it, where it is read.
SECRET_FUNCTIONS = {
    # Whether the product is on the curve.
    "p521_multiply_generator_secret": ((), 1),
    "p521_finish_multiplication": ((), 1),
    "p521_choose_odd_scalar": ((), 0),
    "p521_start_recoding": ((), 0),
    "p521_next_digit": ((), 0),
    "p521_select_entry": ((2,), 0),
    "p521_jacobian_add_affine_unchecked": ((), 0),
    "p521_projective_from_jacobian": ((), 0),
    "p521_projective_add_affine": ((), 0),
    "p521_invert_secret": ((), 0),
    "p521_run_round": ((), 0),
    "p521_division_step": ((), 0),
    "p521_apply_modulo_prime": ((), 0),
    "p521_bring_below_prime": ((), 0),
    "p521_add_prime_if": ((1,), 0),
    "p521_field_mul": ((), 0),
    "p521_field_square": ((), 0),
    "p521_field_select": ((1,), 0),
    "p521_field_negate_if": ((2,), 0),
    "p521_field_canonical_limbs": ((), 0),
    "p521_field_to_bytes": ((), 0),
    "p521_scalar_add": ((), 0),
    "p521_scalar_mul": ((), 0),
    "p521_scalar_negate": ((), 0),
    "p521_scalar_reduce_wide": ((), 0),
    "p521_scalar_to_bytes": ((), 0),
    # Whether the number is below n.
    "p521_scalar_from_bytes": ((), 1),
    "p521_fold_at_bit_521": ((), 0),
    "p521_limbs_from_bytes": ((), 0),
    "p521_bytes_from_limbs": ((), 0),
    "p521_keccak_permute": ((), 0),
    "p521_sha256_compress_block": ((), 0),
}
# Too large, and called from too many places, to be put inside another one: without it, nothing was read.
ALWAYS_THERE = "p521_multiply_generator_secret"
END_OF_A_FUNCTION = re.compile(r"^\s*\.(cfi_endproc|size\s)|^\.?Lfunc_end|^\.?LFE\d+:", re.MULTILINE)


def processor_of(target):
    """How to read the code of a target such as x86_64-linux-gnu."""
    name = target.split("-")[0]
    if name not in PROCESSORS or any(system in target for system in OTHER_CONVENTIONS):
        raise UnknownProcessor(f"this program does not read the machine code of {target}: it knows x86-64 and 64-bit "
                               "ARM, on Linux, macOS and the BSDs")
    return PROCESSORS[name]


def output_of(command):
    run = subprocess.run(command, capture_output=True, text=True, check=False)
    if run.returncode != 0:
        raise Unreadable(f"{' '.join(command)}\n{run.stderr.strip()[:2000]}")
    return run.stdout


# None of these options changes a choice that the program makes. The guard of the stack compares a word that the function
# read from the memory, and says nothing of the secrets. Without a frame pointer, the compiler puts its own values below
# the numbers of the program, where flow.py tells them apart.
READABLE = ("-fno-stack-protector", "-fomit-frame-pointer")
# GCC knows which registers its own functions leave alone, and keeps values there: a call then keeps what flow.py says.
READABLE_FROM_GCC = ("-fno-ipa-ra",)


def target_of(compiler):
    if pathlib.PurePath(compiler[0]).stem == "clang-cl":
        raise UnknownProcessor("this program does not read what clang-cl makes: it gives the options of Clang and GCC, "
                               "which clang-cl does not take")
    return output_of([*compiler, "-dumpmachine"]).strip()


def machine_code_of(compiler, library=LIBRARY):
    """The library with all its modules, for the assembler."""
    options = [] if any(option.startswith("-O") for option in compiler) else ["-O2"]
    is_gcc = "Free Software Foundation" in output_of([*compiler, "--version"])
    options += [*READABLE, *(READABLE_FROM_GCC if is_gcc else ())]
    modules = [f"-DP521_SCHNORR_MODULE_{module}" for module in MODULES]
    return output_of([*compiler, *options, "-std=c99", *modules, "-I", str(library / "include"), "-S", "-o", "-",
                      str(library / "src/p521_schnorr.c")])


def read_line(processor, line):
    """A label, the steps of an instruction, or nothing for a comment and for what only speaks to the assembler."""
    code = processor.code_of(line)
    if code.endswith(":"):
        return [Label(code[:-1])]
    if not code or code.startswith((".", "#", "@")):
        return []
    return processor.steps_of(" ".join(code.split()))


def read_lines(processor, text):
    return [step for line in text.splitlines() for step in read_line(processor, line)]


def bodies_of(machine_code, function):
    """The lines of a function, and of the copies that the compiler made of it for some of its callers."""
    label = re.compile(rf"^_?({re.escape(function)}(?:\.(?:constprop|isra|part|cold)[.\d]*)*):.*$", re.MULTILINE)
    for start in label.finditer(machine_code):
        end = END_OF_A_FUNCTION.search(machine_code, start.end())
        yield start.group(1), machine_code[start.end():end.start() if end else len(machine_code)]


def read_functions(machine_code, processor):
    """The findings of each function that is there, by its name."""
    found = {}
    for function, (secret_arguments, revealed_answers) in SECRET_FUNCTIONS.items():
        for name, body in bodies_of(machine_code, function):
            lines = read_lines(processor, body)
            of_the_function = findings(lines, processor, secret_arguments)
            is_revealed_on_purpose = (len(of_the_function) <= revealed_answers
                                      and all(finding.leak == BRANCH for finding in of_the_function))
            found[name] = (len(lines), [] if is_revealed_on_purpose else of_the_function)
    if not any(name.startswith(ALWAYS_THERE) for name in found):
        raise Unreadable(f"{ALWAYS_THERE} is not in the machine code")
    return found


def main():
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    compiler = sys.argv[1:]
    try:
        processor = processor_of(target_of(compiler))
        found = read_functions(machine_code_of(compiler), processor)
    except UnknownProcessor as reason:
        print(reason, file=sys.stderr)
        return NOT_FOR_THIS_PROCESSOR
    except Unreadable as reason:
        print(f"cannot tell: {reason}", file=sys.stderr)
        return CANNOT_TELL
    for name, (line_count, of_the_function) in found.items():
        print(f"{name}: {line_count} lines, {len(of_the_function)} findings")
        for finding in of_the_function:
            print(f"  line {finding.line_number}, {finding.leak}: {finding.text}")
    return SOMETHING_FOUND if any(of_the_function for _, of_the_function in found.values()) else NOTHING_FOUND


if __name__ == "__main__":
    sys.exit(main())
