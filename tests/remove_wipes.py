# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Takes out the wipes of the library and of its examples, one at a time: a test must fail for each.

Usage: python3 -I tests/remove_wipes.py <empty folder> [part of the name of the files to try]

A wipe that no test sees could go away in a later change without anyone knowing. The copies go into the folder
given, one for each of the wipes tried at the same time. The program ends with an error if the tests pass
without a wipe, or if they fail with all of them. It takes some minutes.
"""

import collections
import concurrent.futures
import os
import pathlib
import re
import shutil
import subprocess
import sys
import threading

LIBRARY = pathlib.Path(__file__).resolve().parent.parent
COPIED_FOLDERS = ("include", "src", "tests", "benchmarks", "examples")
MODULES = ("TWEAK", "DERIVATION", "MUSIG2", "ADAPTOR", "FROST", "BIP")
WIPE_CALL = re.compile(
    r"^ +p521_(?:wipe|clean_stack|clean_up|clear_registers|schnorr_wipe|schnorr_[a-z0-9_]*clear)\([^;]*;\n", re.MULTILINE)
# Every suite that records the wipes or searches the stack.
SUITES = ("test_wiping", "test_module_wiping", "test_examples", "test_file_signer", "test_p521_schnorr",
          "test_tweak", "test_derivation", "test_musig2", "test_adaptor", "test_frost", "test_bip")
COPIES = min(4, os.cpu_count() or 1)
TEST_TIMEOUT_SECONDS = 600

# A call of a wiping function: the file it is in, its line, where it starts and ends, and its text.
Wipe = collections.namedtuple("Wipe", "file line start end text")


def wipes_of(file):
    source = (LIBRARY / file).read_text(encoding="utf-8")
    return [Wipe(file, source[:call.start()].count("\n") + 1, call.start(), call.end(), call.group(0).strip())
            for call in WIPE_CALL.finditer(source)]


def every_wipe():
    files = [*sorted((LIBRARY / "src").rglob("*.[ch]")), *sorted((LIBRARY / "examples").glob("*.[ch]"))]
    return [wipe for file in files for wipe in wipes_of(file.relative_to(LIBRARY))]


def make_copy(copy):
    for folder in COPIED_FOLDERS:
        shutil.copytree(LIBRARY / folder, copy / folder)
    return copy


def compile_command(copy, suite):
    return [os.environ.get("CC", "cc"), "-std=c99", "-O2", "-w", "-I", str(copy / "include"),
            *(f"-DP521_SCHNORR_MODULE_{module}" for module in MODULES),
            '-DP521_SCHNORR_TEST_BUILD_VERSION="1.1.0"',
            f'-DP521_SCHNORR_TEST_DATA_DIRECTORY="{copy / "tests/data"}"',
            str(copy / "tests" / f"{suite}.c"), "-o", str(copy / "suite"), "-pthread"]


def failing_suite(copy):
    """The first suite that fails on a copy, or that does not compile any more; None when all of them pass."""
    for suite in SUITES:
        compilation = subprocess.run(compile_command(copy, suite), capture_output=True, check=False)
        if compilation.returncode != 0:
            return f"{suite}, which does not compile"
        run = subprocess.run([str(copy / "suite")], capture_output=True, check=False, timeout=TEST_TIMEOUT_SECONDS)
        if run.returncode != 0:
            return suite
    return None


def suite_that_misses(copy, wipe):
    """Takes a wipe out of a copy, runs the tests, and puts it back."""
    file = copy / wipe.file
    source = file.read_text(encoding="utf-8")
    file.write_text(source[:wipe.start] + source[wipe.end:], encoding="utf-8")
    try:
        return failing_suite(copy)
    finally:
        file.write_text(source, encoding="utf-8")


def try_every(wipes, work_folder):
    """The wipes with the suite that saw each one was gone, several copies at the same time."""
    own = threading.local()

    def attempt(wipe):
        if not hasattr(own, "copy"):
            own.copy = make_copy(work_folder / f"copy-{threading.get_ident()}")
        return wipe, suite_that_misses(own.copy, wipe)

    with concurrent.futures.ThreadPoolExecutor(COPIES) as pool:
        yield from pool.map(attempt, wipes)


def main():
    if len(sys.argv) not in (2, 3):
        raise SystemExit(__doc__)
    work_folder = pathlib.Path(sys.argv[1]).resolve()
    work_folder.mkdir(parents=True, exist_ok=True)
    if any(work_folder.iterdir()):
        raise SystemExit(f"{work_folder} is not empty")
    failure = failing_suite(make_copy(work_folder / "unchanged"))
    if failure is not None:
        raise SystemExit(f"without any change, {failure} fails")
    wanted = sys.argv[2] if len(sys.argv) == 3 else ""
    wipes = [wipe for wipe in every_wipe() if wanted in str(wipe.file)]
    missed = []
    for wipe, suite in try_every(wipes, work_folder):
        if suite is None:
            missed.append(f"{wipe.file}:{wipe.line}")
        print(f"{'MISSED' if suite is None else 'seen'}  {wipe.file}:{wipe.line} {wipe.text}: {suite}", flush=True)
    print(f"{len(wipes)} wipes taken out, {len(wipes) - len(missed)} seen, {len(missed)} missed")
    if missed:
        raise SystemExit("no test sees these: " + "; ".join(missed))


if __name__ == "__main__":
    main()
