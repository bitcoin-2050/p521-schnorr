# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Reads the instructions of 64-bit ARM, as the compilers write them for the assembler: the result comes first."""

import dataclasses
import re

from step import WORD_BYTES, Equality, Memory, Next, Step, Sum, Unreadable, number_of, operands_of

STACK_POINTER = "sp"
# x8 holds the place of a result that the memory carries.
ARGUMENTS = tuple(f"x{number}" for number in range(9))
ANSWER = "x0"
KEPT_BY_CALLS = frozenset([f"x{number}" for number in range(19, 30)] + [STACK_POINTER])

SIZES_OF_REGISTERS = {"q": 16, "x": 8, "d": 8, "w": 4, "s": 4, "h": 2, "b": 1}
# Instructions that change a part of their result, and so read it first.
READS_ITS_RESULT = ("movk", "bfi", "bfxil", "bfc", "bif", "bit", "bsl", "ins", "mla", "mls", "umlal", "smlal", "usra",
                    "ssra", "sli", "sri", "tbx")
ONLY_COMPARES = ("cmp", "cmn", "tst", "ccmp", "ccmn")
READS_FLAGS = ("adc", "adcs", "sbc", "sbcs", "ccmp", "ccmn", "ngc", "ngcs")
CHOOSES_BY_FLAGS = ("cs", "cin", "cneg")
JUMPS_ON_AN_EQUALITY = {"eq": True, "ne": False, "cbz": True, "cbnz": False}
WRITES_FLAGS = (*ONLY_COMPARES, "adds", "subs", "ands", "adcs", "sbcs", "negs", "bics", "ngcs")


def whole_register(operand):
    """`x8` and `w8` are the same register, and so are `v0.2d`, `q0` and `d0`. Nothing for the zero register."""
    name = re.split(r"[.\[]", operand)[0]
    if name in ("sp", "wsp"):
        return STACK_POINTER
    parts = re.fullmatch(r"([xwvqdshb])(\d+)", name)
    if parts is None:
        return None
    return ("x" if parts.group(1) in "xw" else "v") + parts.group(2)


def registers_in(operands):
    """The registers of some operands, those of a list `{ v0.2d, v1.2d }` included."""
    names = [name.strip() for operand in operands for name in operand.strip("{}").split(",")]
    return tuple(register for register in map(whole_register, names) if register is not None)


def address_of(operand):
    """`[sp, #16]`, `[x0, x1, lsl #3]`, `[x0, table@PAGEOFF]`."""
    terms, constant, has_a_name, widens_a_half = [], 0, False, False
    for part in operand.rstrip("!").strip("[]").split(","):
        part = part.strip()
        register, number = whole_register(part), number_of(part)
        shift = re.fullmatch(r"(?:lsl|[us]xt[wx]) ?#?(\d*)", part)
        if register is not None:
            terms.append((register, 1))
        elif shift is not None:
            terms[-1] = (terms[-1][0], 1 << int(shift.group(1) or 0))
            widens_a_half = "xtw" in part
        elif number is not None:
            constant += number
        else:
            has_a_name = True
    return Sum(tuple(terms), constant, has_a_name, widens_a_half)


def equality_of(operand, number):
    """A register beside a number, or nothing when one of them is not known."""
    register = whole_register(operand)
    if number is None or register is None:
        return None
    return Equality(register, number, SIZES_OF_REGISTERS.get(operand[0], WORD_BYTES))


def equality_told_by_the_flags(family, operands):
    """What the zero flag tells of a register, after a comparison with a number or after a sum."""
    if family in ("adds", "subs"):
        return equality_of(operands[0], 0)
    return equality_of(operands[0], number_of(operands[1])) if family == "cmp" and len(operands) == 2 else None


def jump_of(text, name, operands):
    """The step of a jump, of a call or of a return, or nothing for another instruction."""
    target = operands[-1] if operands else ""
    if name == "br":
        return Step(text, reads=registers_in(operands), next=Next.LEAVE)
    if name == "b":
        return Step(text, next=Next.JUMP, label=target)
    if name in ("bl", "blr"):
        return Step(text, next=Next.CALL, label=target if name == "bl" else "")
    if name in ("ret", "retaa", "brk", "udf"):
        return Step(text, next=Next.LEAVE)
    if name in ("tbz", "tbnz"):
        return Step(text, reads=registers_in(operands[:1]), next=Next.BRANCH, label=target)
    if name in ("cbz", "cbnz"):
        return Step(text, reads=registers_in(operands[:1]), next=Next.BRANCH, label=target,
                    equality=equality_of(operands[0], 0), jumps_when_equal=JUMPS_ON_AN_EQUALITY[name])
    if re.fullmatch(r"b\.?(eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)", name):
        return Step(text, reads_flags=True, next=Next.BRANCH, label=target,
                    jumps_when_equal=JUMPS_ON_AN_EQUALITY.get(name[-2:]))
    return None


def size_of(name, operand):
    if name.endswith("b"):
        return 1
    if name.endswith("h"):
        return 2
    return 4 if name.endswith("sw") else SIZES_OF_REGISTERS.get(operand[0], WORD_BYTES)


def memory_steps(text, name, operands):
    """`str x0, [x1]`, and `ldp x0, x1, [sp, #16]`, which is one step for each register."""
    place = next((position for position, operand in enumerate(operands) if operand.startswith("[")), None)
    if place is None or name.startswith(("ldx", "stx", "ldax", "stlx")):
        raise Unreadable(text)
    address = address_of(operands[place])
    base = address.registers()[:1]
    moves_first, moves_after = operands[place].endswith("!"), len(operands) > place + 1
    steps, moved = [], []
    if moves_first:
        moved = [Step(text, reads=base, writes=base, result=address)]
        address = Sum(((base[0], 1),))
    elif moves_after:
        distance = number_of(operands[place + 1])
        moved = [Step(text, reads=base + registers_in(operands[place + 1:]), writes=base,
                      result=Sum(((base[0], 1),), distance) if distance is not None else None)]
    distance = 0
    for register_text in (part.strip() for operand in operands[:place] for part in operand.strip("{}").split(",")):
        size_bytes = 16 if name.startswith(("ld1", "st1")) else size_of(name, register_text)
        memory = Memory(dataclasses.replace(address, constant=address.constant + distance), size_bytes)
        distance += size_bytes
        register = registers_in([register_text])
        if name.startswith("ld"):
            steps.append(Step(text, writes=register, loads=memory, clears_the_high_half=register_text.startswith("w"),
                              changes_what_it_loads=name.endswith("sw")))
        else:
            is_whole = register_text.startswith(("x", "w"))
            stored = Sum(tuple((name, 1) for name in register)) if is_whole else None
            steps.append(Step(text, reads=register, stores=memory, result=stored))
    # `ldp x0, x1, [x0]`: the address is read once, before either register is written.
    steps.sort(key=lambda step: any(register in address.registers() for register in step.writes))
    return moved + steps if moves_first else steps + moved


def sum_of(family, operands):
    """The result of an instruction as a sum of registers, or nothing when it is not one."""
    if not operands[0].startswith(("x", "w", "sp")):
        return None
    if family in ("adrp", "adr"):
        return Sum(has_a_name=True)
    registers = [whole_register(operand) for operand in operands]
    numbers = [number_of(operand) for operand in operands]
    if family == "mov" and len(operands) == 2:
        if registers[1] is None:
            return Sum((), numbers[1] or 0)
        return Sum(((registers[1], 1),))
    if family == "movz" or (family == "movi" and numbers[1] is not None):
        return Sum((), numbers[1] or 0) if len(operands) == 2 else None
    if family in ("eor", "sub") and len(operands) == 3 and operands[1] == operands[2]:
        return Sum()
    if family == "lsl" and numbers[2] is not None:
        return Sum(((registers[1], 1 << numbers[2]),))
    if family in ("add", "adds", "sub", "subs") and registers[1] is not None:
        return sum_of_an_addition(family, operands, registers, numbers)
    return None


def sum_of_an_addition(family, operands, registers, numbers):
    """`add x0, sp, #16`, `add x0, x1, x2, lsl #3`, `add x0, x0, table@PAGEOFF`."""
    is_added = family.startswith("add")
    shift = re.fullmatch(r"(?:lsl|[us]xt[wx]) ?#?(\d*)", operands[3]) if len(operands) > 3 else None
    if len(operands) > 3 and shift is None:
        return None
    times = 1 << int(shift.group(1) or 0) if shift else 1
    if registers[2] is not None:
        widens_a_half = shift is not None and "xtw" in operands[3]
        return Sum(((registers[1], 1), (registers[2], times)), widens_a_half=widens_a_half) if is_added else None
    if numbers[2] is not None:
        return Sum(((registers[1], 1),), numbers[2] * times if is_added else -numbers[2] * times)
    return Sum(((registers[1], 1),), 0, has_a_name=True) if is_added else None


def computing_step(text, name, operands):
    """What reads registers and writes one: everything but the jumps and the memory."""
    family = name.split(".")[0]
    only_compares = family in ONLY_COMPARES
    changes_one_lane = "[" in operands[0]
    reads_all = only_compares or changes_one_lane or family in READS_ITS_RESULT
    result = None if only_compares or changes_one_lane else sum_of(family, operands)
    reads = registers_in(operands if reads_all else operands[1:])
    return Step(text, reads=() if result == Sum() else reads, writes=() if only_compares else registers_in(operands[:1]),
                reads_flags=family in READS_FLAGS or family.startswith(CHOOSES_BY_FLAGS),
                writes_flags=family in WRITES_FLAGS, result=result,
                equality=equality_told_by_the_flags(family, operands),
                clears_the_high_half=not only_compares and operands[0].startswith("w"))


def code_of(line):
    """A line of the assembler without its comment, which starts with a semicolon on macOS."""
    return line.split("//")[0].split(";")[0].strip()


def steps_of(text):
    """The steps of one line of the assembler."""
    name, _, rest = text.partition(" ")
    operands = operands_of(rest)
    jump = jump_of(text, name, operands)
    if jump is not None:
        return [jump]
    if name in ("nop", "hint", "bti", "paciasp", "autiasp", "yield", "dmb", "isb"):
        return []
    if name.startswith(("ld", "st")):
        return memory_steps(text, name.split(".")[0], operands)
    return [computing_step(text, name, operands)]
