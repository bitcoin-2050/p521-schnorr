# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""What one instruction does to the values that the reading of the machine code follows."""

import dataclasses
import enum


class Unreadable(Exception):
    """An instruction that the reader does not follow: nothing may be said of its function."""


class Next(enum.Enum):
    """Where the program goes after an instruction."""
    LINE = "to the next line"
    JUMP = "always to a label"
    BRANCH = "to a label or to the next line, by the flags or by the registers read"
    CALL = "into another function, and back"
    LEAVE = "out of the function, to another one when the address is computed"


@dataclasses.dataclass(frozen=True)
class Sum:
    """Registers, each one times a number, and a constant: an address, or what an addition gives."""
    terms: tuple = ()
    constant: int = 0
    # The name of a constant or of a table of the program is part of it.
    has_a_name: bool = False

    def registers(self):
        return tuple(register for register, _ in self.terms)


@dataclasses.dataclass(frozen=True)
class Memory:
    """The memory that an instruction reaches."""
    address: Sum
    size_bytes: int
    # The instruction goes on from there by itself, word after word.
    goes_on: bool = False


@dataclasses.dataclass(frozen=True)
class Step:
    """One instruction, or one of the moves that an instruction makes."""
    text: str
    reads: tuple = ()
    writes: tuple = ()
    loads: Memory | None = None
    stores: Memory | None = None
    reads_flags: bool = False
    writes_flags: bool = False
    # What the result is, when it is a sum of registers. A copy is a sum of one.
    result: Sum | None = None
    # It is written in the low half of a register, and the high half becomes zero: the whole is never negative.
    clears_the_high_half: bool = False
    next: Next = Next.LINE
    # Where a jump goes, or the function that is called.
    label: str = ""


@dataclasses.dataclass(frozen=True)
class Label:
    """A place of the function where a jump can go."""
    name: str


def operands_of(text):
    """Cuts at the commas that are not inside an address or a list."""
    operands, current, depth = [], "", 0
    for letter in text:
        depth += (letter in "([{") - (letter in ")]}")
        if letter == "," and depth == 0:
            operands.append(current.strip())
            current = ""
        else:
            current += letter
    if current.strip():
        operands.append(current.strip())
    return operands


def number_of(text):
    """The number that is written there, or nothing."""
    try:
        return int(text.lstrip("#$"), 0)
    except ValueError:
        return None
