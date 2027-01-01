# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Follows what is public through a function, line by line, until nothing changes.

Public: the constants and the tables of the program, the addresses that the function was given, and what is computed from
public values alone, such as the counter of a loop. Secret: everything that comes from the memory, unless this function
put a public value there, what another function answers, and what is computed from it. A jump or an address that comes
from a secret is a finding. When in doubt, a value is secret: a finding can be a false alarm, and has to be read.

The compiler keeps values of its own on the stack, beside the numbers of the program. A secret written at an address
that moves may have replaced everything from the lowest place where that address can be. Nothing is written outside a
number: the address sanitizer watches over that.

It replaced nothing above the highest place where that address can be, when that place is known. A counter is followed
number by number: each turn of its loop adds one, and a jump that is taken when the counter is equal to a number, or
when it is not, says which ones go on. When there are more than NUMBERS_FOLLOWED, the highest is not known.
"""

import collections
import dataclasses
import enum
import itertools
import math

from step import WORD_BYTES, Equality, Label, Next, Unreadable

# Four bytes: what a place of the stack stands for.
PLACE_BYTES = 4
# How many numbers a register may take, one at each turn of a loop, before only the lowest is kept.
NUMBERS_FOLLOWED = 64
# After so many visits of a line, a value that is still going down has no lowest one.
VISITS_BEFORE_THE_BOTTOM = 8
# The functions of the C library that write as many bytes as their third argument says, at the address that their first one
# is, and answer that address. The library calls one of them by an address that it reads each time, to wipe: wipe.h.
WRITES_ITS_FIRST_ARGUMENT = ("memset", "memcpy", "memmove")
A_COMPUTED_CALL = ""


class Base(enum.Enum):
    """What an address starts from."""
    NOTHING = "it is a number"
    STACK = "the stack pointer at the first line"
    PROGRAM = "a constant or a table of the program"


@dataclasses.dataclass(frozen=True)
class Value:
    """What is known of a number or of an address: the lowest that it can be, from its base."""
    base: Base
    lowest: float
    # It is one of these, from its base, whatever the program does. Nothing when they are too many, or not known.
    numbers: frozenset | None = None

    @property
    def is_exact(self):
        return self.numbers is not None and len(self.numbers) == 1

    def joined(self, other):
        """What holds for both. An address of the stack stays one."""
        if other is None or other.base != self.base:
            stack = next((value for value in (self, other) if value and value.base == Base.STACK), None)
            return stack and Value(Base.STACK, -math.inf if other else stack.lowest)
        if self.numbers is None or other.numbers is None:
            return Value(self.base, min(self.lowest, other.lowest))
        return one_of(self.base, self.numbers | other.numbers)

    def low_half(self):
        """The value once its high half is zero. An address is never cut."""
        if self.base != Base.NOTHING:
            return self
        if self.numbers is None:
            return Value(Base.NOTHING, max(self.lowest, 0))
        return one_of(Base.NOTHING, {number % (1 << 32) for number in self.numbers})

    def when(self, equality, is_equal):
        """What is left of the value once it is known to be equal to a number, or not to be."""
        if self.base != Base.NOTHING or self.numbers is None:
            return self
        modulus = 1 << (8 * equality.size_bytes)
        left = {number for number in self.numbers if ((number - equality.number) % modulus == 0) == is_equal}
        # Nothing left: the program does not go that way, as far as is known. What is there is read all the same.
        return one_of(Base.NOTHING, left) if left else self


def one_of(base, numbers):
    """One of these numbers of 64 bits, each of them read between -2^63 and 2^63 as the addresses take it."""
    read = frozenset((number + (1 << 63)) % (1 << 64) - (1 << 63) for number in numbers)
    return Value(base, min(read), read if len(read) <= NUMBERS_FOLLOWED else None)


@dataclasses.dataclass(frozen=True)
class Finding:
    """A line where a secret decides."""
    leak: str
    line_number: int
    text: str


BRANCH = "the program goes one way or the other"
ADDRESS = "the program reads or writes one place or another"


@dataclasses.dataclass
class Knowledge:
    """What is known before one line. A place is a register, by its name, or four bytes of the stack, by their number."""
    public: set
    # Among them, the addresses that the function was given, and those of its own stack. The compiler puts them aside in
    # places that no address of the program reaches: only a direct store there replaces them.
    kept_addresses: set
    values: dict
    # The lowest address of the stack that was put in the memory, where any function may find it.
    lowest_put_away: float = math.inf
    are_flags_public: bool = False
    # What the flags tell, as long as the register still holds what it held then.
    equality: Equality | None = None

    def copy(self):
        return Knowledge(set(self.public), set(self.kept_addresses), dict(self.values), self.lowest_put_away,
                         self.are_flags_public, self.equality)

    # ---- What a step reads.

    def value_of(self, result):
        """The value of a sum of registers, or nothing."""
        values = [(self.values.get(register), times) for register, times in result.terms]
        base = Base.PROGRAM if result.has_a_name else Base.NOTHING
        for value, _ in values:
            if value is not None and value.base != Base.NOTHING:
                base = value.base
        is_one_address_at_most = sum(times for value, times in values if value and value.base != Base.NOTHING) <= 1
        if result.widens_a_half or not is_one_address_at_most or any(value is None for value, _ in values):
            return Value(base, -math.inf) if base != Base.NOTHING else None
        if result.has_a_name or any(value.numbers is None for value, _ in values):
            return Value(base, result.constant + sum(value.lowest * times for value, times in values))
        multiples = [[number * times for number in value.numbers] for value, times in values]
        return one_of(base, {result.constant + sum(chosen) for chosen in itertools.product(*multiples)})

    def places_of(self, memory):
        """The places of the stack that an instruction reaches, when they are known without running the program."""
        address = self.value_of(memory.address)
        if address is None or address.base != Base.STACK or not address.is_exact or memory.goes_on:
            return None
        first = int(address.lowest) // PLACE_BYTES
        return range(first, (int(address.lowest) + memory.size_bytes - 1) // PLACE_BYTES + 1)

    def is_load_public(self, memory):
        address = self.value_of(memory.address)
        if address is not None and address.base == Base.PROGRAM:
            return True
        places = self.places_of(memory)
        return places is not None and all(place in self.public for place in places)

    def is_public(self, step):
        """Whether what a step computes, or what its jump follows, is public."""
        return (all(register in self.public for register in step.reads)
                and (not step.reads_flags or self.are_flags_public)
                and (step.loads is None or self.is_load_public(step.loads)))

    def result_of(self, step):
        """The value that a step gives, as far as it is known."""
        value = self.whole_result_of(step)
        if step.clears_the_high_half:
            return Value(Base.NOTHING, 0) if value is None else value.low_half()
        return value

    def whole_result_of(self, step):
        if step.result is not None:
            return self.value_of(step.result)
        loaded = self.value_loaded(step.loads) if step.loads is not None else None
        if step.loads is not None and not step.changes_what_it_loads:
            return loaded
        read = [loaded, *(self.values.get(register) for register in step.reads)]
        is_on_the_stack = any(value is not None and value.base == Base.STACK for value in read)
        return Value(Base.STACK, -math.inf) if is_on_the_stack else None

    def value_loaded(self, memory):
        """The word that was put there. A load of its low half is cut where it is written."""
        places = self.places_of(memory)
        is_a_word_or_its_half = places and len(places) * PLACE_BYTES == memory.size_bytes <= WORD_BYTES
        return self.values.get(places[0]) if is_a_word_or_its_half else None

    def gives_a_kept_address(self, step, result):
        """Whether a step copies an address that has a place of its own."""
        if step.loads is not None:
            places = self.places_of(step.loads)
            return bool(places) and all(place in self.kept_addresses for place in places)
        if result is not None and result.base == Base.STACK:
            return True
        is_a_copy = step.result is not None and len(step.result.terms) == 1 and step.result.terms[0][1] == 1
        return is_a_copy and step.result.terms[0][0] in self.kept_addresses

    # ---- What a step changes.

    def set(self, place, is_public, is_kept, value):
        for places, belongs in ((self.public, is_public), (self.kept_addresses, is_public and is_kept)):
            (places.add if belongs else places.discard)(place)
        if value is None:
            self.values.pop(place, None)
        else:
            self.values[place] = value

    def forget_the_stack(self, lowest, end=math.inf, is_public=False):
        """Everything from this address on may have been written, up to the end: by a secret, or by a public number that
        is not the one that was there."""
        def is_reached(place, size_bytes):
            first = place * PLACE_BYTES if isinstance(place, int) else -math.inf
            return first + size_bytes > lowest and first < end and place not in self.kept_addresses
        if not is_public:
            self.public = {place for place in self.public if not is_reached(place, PLACE_BYTES)}
        self.values = {place: value for place, value in self.values.items() if not is_reached(place, WORD_BYTES)}

    def store(self, memory, is_public, is_kept, value):
        places = self.places_of(memory)
        if places is None:
            address = self.value_of(memory.address)
            if address is None or address.base != Base.STACK:
                self.forget_the_stack(self.lowest_put_away, is_public=is_public)
                return
            is_end_known = address.numbers is not None and not memory.goes_on
            end = max(address.numbers) + memory.size_bytes if is_end_known else math.inf
            self.forget_the_stack(address.lowest, end, is_public)
            return
        # Not a byte or two, nor a word that starts in the middle of a place.
        is_whole = len(places) * PLACE_BYTES == memory.size_bytes
        is_a_word = is_whole and memory.size_bytes == WORD_BYTES
        # The values of the stack are words: whatever is written in the second half of one changes it.
        self.values.pop(places[0] - 1, None)
        for position, place in enumerate(places):
            # A part of a place is public only if the rest of it was.
            is_place_public = is_public and (is_whole or place in self.public)
            self.set(place, is_place_public, is_kept, value if position == 0 and is_a_word else None)

    def forget_what_a_call_writes(self, function, processor):
        """From where the function was given an address on, and from where it can find one."""
        given = [self.values.get(register) for register in processor.ARGUMENTS]
        target, _, length = given[:3]
        writes_there_alone = function in (A_COMPUTED_CALL, *WRITES_ITS_FIRST_ARGUMENT)
        if writes_there_alone and target is not None and target.is_exact and length is not None and length.is_exact:
            if target.base == Base.STACK:
                self.forget_the_stack(target.lowest, target.lowest + length.lowest)
            return
        on_the_stack = [value.lowest for value in given if value is not None and value.base == Base.STACK]
        self.forget_the_stack(min([self.lowest_put_away, *on_the_stack]))

    def after_a_call(self, function, processor):
        after = self.copy()
        after.forget_what_a_call_writes(function, processor)

        def is_left(place):
            return isinstance(place, int) or place in processor.KEPT_BY_CALLS
        after.public = {place for place in after.public if is_left(place)}
        after.kept_addresses = {place for place in after.kept_addresses if is_left(place)}
        after.values = {place: value for place, value in after.values.items() if is_left(place)}
        after.are_flags_public, after.equality = False, None
        if function in WRITES_ITS_FIRST_ARGUMENT:
            argument = processor.ARGUMENTS[0]
            after.set(processor.ANSWER, argument in self.public, argument in self.kept_addresses,
                      self.values.get(argument))
        return after

    def after(self, step, processor):
        if step.next == Next.CALL:
            return self.after_a_call(step.label.lstrip("_").split("@")[0], processor)
        after = self.copy()
        is_public, result = self.is_public(step), self.result_of(step)
        is_kept = self.gives_a_kept_address(step, result)
        for register in step.writes:
            after.set(register, is_public, is_kept, result)
        if step.stores is not None:
            after.store(step.stores, is_public, is_kept, result)
            if result is not None and result.base == Base.STACK:
                after.lowest_put_away = min(after.lowest_put_away, result.lowest)
        if step.writes_flags:
            after.are_flags_public, after.equality = is_public, step.equality
        elif after.equality is not None and after.equality.register in step.writes:
            after.equality = None
        return after

    def after_a_jump(self, step, is_taken):
        """What the way that the program goes tells of a register."""
        equality = self.equality if step.reads_flags else step.equality
        if step.jumps_when_equal is None or equality is None or equality.register not in self.values:
            return self
        after = self.copy()
        is_equal = step.jumps_when_equal == is_taken
        after.values[equality.register] = self.values[equality.register].when(equality, is_equal)
        return after

    def join(self, other, has_no_bottom):
        """What both ways agree on; says whether this changed."""
        before = self.copy()
        self.public &= other.public
        self.kept_addresses &= other.kept_addresses
        for place in set(self.values) | set(other.values):
            mine, theirs = self.values.get(place), other.values.get(place)
            joined = mine.joined(theirs) if mine is not None else theirs.joined(None)
            if joined is None:
                self.values.pop(place, None)
                continue
            is_going_down = mine is not None and joined.lowest < mine.lowest
            if has_no_bottom and is_going_down and joined.numbers is None:
                joined = Value(joined.base, -math.inf)
            self.values[place] = joined
        self.lowest_put_away = min(self.lowest_put_away, other.lowest_put_away)
        self.are_flags_public &= other.are_flags_public
        self.equality = self.equality if self.equality == other.equality else None
        return self != before


def at_the_first_line(processor, secret_arguments):
    given = {register for position, register in enumerate(processor.ARGUMENTS) if position not in secret_arguments}
    return Knowledge(given | {processor.STACK_POINTER}, given | {processor.STACK_POINTER},
                     {processor.STACK_POINTER: one_of(Base.STACK, {0})})


def what_follows(lines, line_number, labels, before, processor):
    """The lines where the program can go from there, each with what is known on the way."""
    line = lines[line_number]
    if isinstance(line, Label):
        return [(line_number + 1, before)]
    after = before.after(line, processor)
    if line.next in (Next.LINE, Next.CALL):
        return [(line_number + 1, after)]
    # A label that is not in the function is another function: the work ends there.
    target = [(labels[line.label], after.after_a_jump(line, is_taken=True))] if line.label in labels else []
    if line.next == Next.BRANCH:
        return [(line_number + 1, after.after_a_jump(line, is_taken=False)), *target]
    return target if line.next == Next.JUMP else []


def knowledge_of(lines, processor, secret_arguments):
    """What is known before each line that can be reached."""
    labels = {line.name: line_number for line_number, line in enumerate(lines) if isinstance(line, Label)}
    known = {0: at_the_first_line(processor, secret_arguments)}
    visits = collections.Counter()
    waiting = [0]
    while waiting:
        line_number = waiting.pop()
        for following, after in what_follows(lines, line_number, labels, known[line_number], processor):
            if following >= len(lines):
                continue
            if following not in known:
                known[following] = after.copy()
                waiting.append(following)
                continue
            visits[following] += 1
            if known[following].join(after, visits[following] > VISITS_BEFORE_THE_BOTTOM):
                waiting.append(following)
    return known


def refuse_lines_never_reached(lines, known):
    """A jump by a table goes to lines that no other jump names: they would be left out without a word."""
    for line_number, line in enumerate(lines):
        if line_number not in known and isinstance(line, Label) and line_number + 1 < len(lines):
            raise Unreadable(f"nothing that this program follows goes to {line.name}: {lines[line_number + 1]}")


def findings(lines, processor, secret_arguments=()):
    """The jumps and the addresses of a function that a secret decides."""
    known = knowledge_of(lines, processor, secret_arguments)
    refuse_lines_never_reached(lines, known)
    found = []
    for line_number, step in enumerate(lines):
        before = known.get(line_number)
        if before is None or isinstance(step, Label):
            continue
        if step.next in (Next.BRANCH, Next.LEAVE) and not before.is_public(step):
            found.append(Finding(BRANCH, line_number, step.text))
        addresses = [memory.address for memory in (step.loads, step.stores) if memory is not None]
        if any(register not in before.public for address in addresses for register in address.registers()):
            found.append(Finding(ADDRESS, line_number, step.text))
    return found
