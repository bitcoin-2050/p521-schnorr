# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Reads the instructions of x86-64, as the compilers write them for the assembler: the result comes last."""

import re

from step import WORD_BYTES, Equality, Memory, Next, Step, Sum, Unreadable, number_of, operands_of

STACK_POINTER = "rsp"
# How Linux, macOS and the BSDs call a function.
ARGUMENTS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
ANSWER = "rax"
KEPT_BY_CALLS = frozenset(("rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"))

HALF_BYTES, VECTOR_BYTES = 4, 16
PARTS_OF_REGISTERS = {
    part: whole
    for whole, parts in {
        "rax": "al ah ax eax", "rbx": "bl bh bx ebx", "rcx": "cl ch cx ecx", "rdx": "dl dh dx edx",
        "rsi": "sil si esi", "rdi": "dil di edi", "rbp": "bpl bp ebp", "rsp": "spl sp esp",
    }.items()
    for part in parts.split()
}
# The families of names that write no flag. What is not here is taken to write them.
KEEPS_FLAGS = ("mov", "lea", "push", "pop", "set", "cmov", "not", "p", "punpck", "unpck", "shuf", "bswap", "cltq",
               "cqto", "cltd", "cwtl", "rorx", "mulx", "sarx", "shlx", "shrx", "nop", "endbr", "xchg", "v", "stos")
WRITES_FLAGS_ALL_THE_SAME = ("popcnt", "ptest", "vptest")
LOGIC = ("and", "or", "xor")
ONLY_COMPARES = ("cmp", "test", "btq", "btl", "ptest", "vptest")
ONLY_WRITES = ("mov", "set", "pshufd", "pshuflw", "pshufhw")
SIZES_OF_NAMES = {
    "movzbl": 1, "movzbw": 1, "movzbq": 1, "movsbl": 1, "movsbq": 1, "movsbw": 1,
    "movzwl": 2, "movzwq": 2, "movswl": 2, "movswq": 2, "movslq": 4, "movd": 4,
    "movq": 8, "movlps": 8, "movhps": 8, "movlpd": 8, "movhpd": 8, "movsd": 8,
}
SIZES_OF_LAST_LETTERS = {"b": 1, "w": 2, "l": 4}


LOW_HALF = re.compile(r"%(e[a-z]{2}|r\d+d)")
# The zero flag tells whether what these ones give is zero.
SUMS = ("add", "sub", "inc", "dec")
JUMPS_ON_AN_EQUALITY = {"je": True, "jz": True, "jne": False, "jnz": False}


def whole_register(operand):
    """`%r8b`, `%r8d` and `%r8` are parts of one register, and so are `%xmm0` and `%ymm0`."""
    name = operand.lstrip("%")
    if re.fullmatch(r"r\d+[bwd]?", name):
        return name.rstrip("bwd")
    if re.fullmatch(r"[xyz]mm\d+", name):
        return "x" + name[1:]
    return PARTS_OF_REGISTERS.get(name, name)


def is_whole_or_half(operand):
    """Whether what is written there replaces the register. A byte or two would leave the others as they were."""
    return operand == "%" + whole_register(operand) or LOW_HALF.fullmatch(operand) is not None


def address_of(operand):
    """`16(%rsp,%rcx,8)`, `table(%rip)`."""
    distance_text, _, inside = operand.partition("(")
    parts = [part.strip() for part in inside.rstrip(")").split(",")]
    distance = number_of(distance_text) if distance_text else 0
    has_a_name = distance is None or parts[0] == "%rip" or not inside
    scale = int(parts[2]) if len(parts) > 2 else 1
    registers = [(part, times) for part, times in zip(parts, (1, scale)) if part and part != "%rip"]
    return Sum(tuple((whole_register(part), times) for part, times in registers), distance or 0, has_a_name)


def family_of(name):
    """The name without the letter that says the size."""
    return name[:-1] if name.endswith(("q", "l", "w", "b")) else name


def is_vector(operand):
    return "mm" in operand


def size_of(name, operands):
    """The bytes that an instruction moves."""
    if name in SIZES_OF_NAMES:
        return SIZES_OF_NAMES[name]
    if any(is_vector(operand) for operand in operands):
        return VECTOR_BYTES
    return 1 if name.startswith("set") else SIZES_OF_LAST_LETTERS.get(name[-1], WORD_BYTES)


def jump_of(text, name, operands):
    """The step of a jump, of a call or of a return, or nothing for another instruction."""
    target = operands[0] if operands else ""
    if name == "jmp":
        if target.startswith("*%"):
            return Step(text, reads=(whole_register(target[1:]),), next=Next.LEAVE)
        if target.startswith("*"):
            return Step(text, loads=Memory(address_of(target[1:]), WORD_BYTES), next=Next.LEAVE)
        return Step(text, next=Next.JUMP, label=target)
    if name in ("call", "callq"):
        return Step(text, next=Next.CALL, label="" if target.startswith("*") else target)
    if name in ("ret", "retq", "ud2", "hlt"):
        return Step(text, next=Next.LEAVE)
    if name in ("jrcxz", "jecxz"):
        return Step(text, reads=("rcx",), next=Next.BRANCH, label=target)
    if name.startswith("j"):
        return Step(text, reads_flags=True, next=Next.BRANCH, label=target,
                    jumps_when_equal=JUMPS_ON_AN_EQUALITY.get(name))
    return None


def sum_of(name, operands):
    """The result of an instruction as a sum of registers, or nothing when it is not one."""
    family = family_of(name)
    source, target = operands[0], operands[-1]
    if not target.startswith("%") or is_vector(target) or not is_whole_or_half(target):
        return None
    itself = whole_register(target)
    if len(operands) == 1:
        return {"inc": Sum(((itself, 1),), 1), "dec": Sum(((itself, 1),), -1)}.get(family)
    if source == target and family in ("xor", "sub"):
        return Sum()
    value = number_of(source) if source.startswith("$") else None
    if source.startswith("$") and value is None:
        return Sum(has_a_name=True) if name.startswith("mov") else None
    if value is not None:
        shifted = Sum(((itself, 1 << (value % 64)),))
        return {"mov": Sum((), value), "movabs": Sum((), value), "add": Sum(((itself, 1),), value),
                "sub": Sum(((itself, 1),), -value), "shl": shifted, "sal": shifted}.get(family)
    if not source.startswith("%") or is_vector(source):
        return None
    other = whole_register(source)
    return {"mov": Sum(((other, 1),)), "add": Sum(((itself, 1), (other, 1)))}.get(family)


def equality_of(name, operands):
    """What the zero flag tells of a register, after a comparison with a number or after a sum."""
    family, register = family_of(name), operands[-1] if operands else ""
    if not register.startswith("%") or is_vector(register) or not is_whole_or_half(register):
        return None
    number = None
    if family in SUMS or (family == "test" and operands[0] == register):
        number = 0
    elif family == "cmp" and operands[0].startswith("$"):
        number = number_of(operands[0])
    size_bytes = HALF_BYTES if LOW_HALF.fullmatch(register) else WORD_BYTES
    return None if number is None else Equality(whole_register(register), number, size_bytes)


def push_and_pop(text, name, operands):
    """The stack pointer moves, and a word goes through the memory."""
    top = Memory(Sum(((STACK_POINTER, 1),)), WORD_BYTES)
    is_a_register = operands[0].startswith("%")
    register = (whole_register(operands[0]),) if is_a_register else ()
    if name.startswith("push"):
        copied = Sum(((register[0], 1),)) if is_a_register else None
        return [move_the_stack(text, -WORD_BYTES), Step(text, reads=register, stores=top, result=copied)]
    return [Step(text, writes=register, loads=top), move_the_stack(text, WORD_BYTES)]


def move_the_stack(text, distance):
    return Step(text, reads=(STACK_POINTER,), writes=(STACK_POINTER,), result=Sum(((STACK_POINTER, 1),), distance))


def repeated_steps(text, name):
    """`rep stosq` writes rax at rdi, and `rep movsl` copies from rsi to rdi, as many times as rcx says."""
    size_bytes = SIZES_OF_LAST_LETTERS.get(name[-1], WORD_BYTES)
    is_a_copy = name.startswith("movs")
    source, target = (Memory(Sum(((register, 1),)), size_bytes, goes_on=True) for register in ("rsi", "rdi"))
    moved = [Step(text, reads=(register, "rcx"), writes=(register,), result=Sum(((register, 1), ("rcx", size_bytes))))
             for register in (("rsi", "rdi") if is_a_copy else ("rdi",))]
    return [Step(text, reads=("rcx",) if is_a_copy else ("rax", "rcx"), loads=source if is_a_copy else None, stores=target),
            *moved, Step(text, writes=("rcx",), result=Sum())]


def keeps_flags(name, operands):
    if name.startswith(WRITES_FLAGS_ALL_THE_SAME):
        return False
    if name.startswith(LOGIC):
        return any(is_vector(operand) for operand in operands)
    return name.startswith(KEEPS_FLAGS)


def only_writes_its_result(name, operand_count):
    return name.startswith(ONLY_WRITES) or (name.startswith("imul") and operand_count == 3) or (
        name.startswith("v") and operand_count >= 2) or name.startswith(("mulx", "rorx", "sarx", "shlx", "shrx"))


def registers_of_the_wide_pair(name, operand_count):
    """What the products and the divisions of 128 bits read and write without saying so."""
    family = family_of(name)
    if family in ("mul", "imul") and operand_count == 1:
        return ("rax",), ("rax", "rdx")
    if family in ("div", "idiv") and operand_count == 1:
        return ("rax", "rdx"), ("rax", "rdx")
    if name in ("cqto", "cltd"):
        return ("rax",), ("rdx",)
    if name in ("cltq", "cwtl"):
        return ("rax",), ("rax",)
    if family == "mulx":
        return ("rdx",), ()
    return (), ()


def code_of(line):
    """A line of the assembler without its comment. Clang writes `rep;stosq` for one instruction."""
    return line.split("#")[0].replace("rep;", "rep ").strip()


def steps_of(text):
    """The steps of one line of the assembler."""
    name, _, rest = text.partition(" ")
    if name in ("rep", "notrack", "lock", "bnd", "data16", "cs"):
        if name == "rep" and rest.startswith(("stos", "movs")):
            return repeated_steps(text, rest.split()[0])
        if rest.startswith("ret"):
            return [Step(text, next=Next.LEAVE)]
        raise Unreadable(text)
    operands = operands_of(rest)
    jump = jump_of(text, name, operands)
    if jump is not None:
        return [jump]
    if name.startswith(("nop", "endbr")):
        return []
    if name.startswith(("push", "pop")) and not name.startswith("popcnt"):
        return push_and_pop(text, name, operands)
    if name.startswith("lea"):
        address = address_of(operands[0])
        return [Step(text, reads=address.registers(), writes=(whole_register(operands[1]),), result=address,
                     clears_the_high_half=LOW_HALF.fullmatch(operands[1]) is not None)]
    return [computing_step(text, name, operands)]


def computing_step(text, name, operands):
    """Everything but the jumps and what moves the stack."""
    reads, writes = map(list, registers_of_the_wide_pair(name, len(operands)))
    is_a_wide_pair = bool(writes)
    only_compares = name.startswith(ONLY_COMPARES)
    only_writes = only_writes_its_result(name, len(operands))
    loads = stores = None
    for position, operand in enumerate(operands):
        is_result = position == len(operands) - 1 and not only_compares and not is_a_wide_pair
        # The product of mulx has two registers, and xchg changes both of its operands.
        is_result = is_result or (name.startswith(("mulx", "xchg")) and position == len(operands) - 2)
        is_read = not (is_result and only_writes)
        if operand.startswith("%"):
            reads += [whole_register(operand)] * is_read
            writes += [whole_register(operand)] * is_result
        elif not operand.startswith("$"):
            memory = Memory(address_of(operand), size_of(name, operands))
            loads = memory if is_read else loads
            stores = memory if is_result else stores
    result = sum_of(name, operands) if operands and not is_a_wide_pair else None
    if stores is not None:
        # What is put in the memory, to be found again there.
        is_a_move_of_a_register = name in ("movq", "movl") and operands[0].startswith("%") and not is_vector(operands[0])
        result = Sum(((whole_register(operands[0]), 1),)) if is_a_move_of_a_register else None
        value = number_of(operands[0]) if name in ("movq", "movl") and operands[0].startswith("$") else None
        result = Sum((), value) if value is not None else result
    is_cancelled = is_a_vector_that_cancels(name, operands)
    return Step(text, reads=() if result == Sum() or is_cancelled else tuple(reads), writes=tuple(writes), loads=loads,
                stores=stores, reads_flags=name.startswith(("adc", "sbb", "set", "cmov")),
                writes_flags=not keeps_flags(name, operands), result=result,
                equality=equality_of(name, operands),
                changes_what_it_loads=family_of(name) != "mov",
                clears_the_high_half=bool(writes and operands and LOW_HALF.fullmatch(operands[-1])))


def is_a_vector_that_cancels(name, operands):
    """`pxor %xmm0, %xmm0` is zero whatever the register held."""
    return name.startswith(("pxor", "xorps", "xorpd", "psub", "vpxor")) and len(set(operands[:2])) == 1
