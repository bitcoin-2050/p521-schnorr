# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The checks of this library, in the order they run. ../reproduce.sh calls this program."""

import os
import pathlib
import platform
import sys

import run_checks
from run_checks import Check, Command

LIBRARY = pathlib.Path(__file__).resolve().parent.parent
CLANG = os.environ.get("CLANG", "clang")
GCC = os.environ.get("GCC", "gcc")
JOBS = str(min(4, os.cpu_count() or 1))
PREFIX = "BITCOIN2050_P521_SCHNORR"

EVERY_MODULE = tuple(f"-D{PREFIX}_MODULE_{module}=ON" for module in ("TWEAK", "DERIVATION", "MUSIG2", "ADAPTOR", "FROST", "BIP"))
PORTABLE_INTEGERS = f"-D{PREFIX}_PORTABLE_INT128=ON"
ADDRESS_SANITIZER = "-O1 -fsanitize=address,undefined -fno-sanitize-recover=all"
MEMORY_SANITIZER = "-O1 -fsanitize=memory -fno-sanitize-recover=all -fno-omit-frame-pointer"
# These two also make the compiler spill more values to the stack than it does alone: the tests that search it for a
# secret then find what an ordinary build leaves there only by bad luck.
OPTIMISED_MEMORY_SANITIZER = ("-O2 -fsanitize=memory -fsanitize-memory-track-origins=2 -fno-sanitize-recover=all "
                              "-fno-omit-frame-pointer")
OPTIMISED_THREAD_SANITIZER = "-O2 -fsanitize=thread -fno-sanitize-recover=all -fno-omit-frame-pointer"
OPTIMISATION_LEVELS = ("O0", "O1", "O2", "O3", "Os")
# The labels of tests/CMakeLists.txt.
NEEDS_THIS_MACHINE, DRAFT_VECTORS = "needs_this_machine", "draft_vectors"

# A test that is skipped or disabled is not counted.
PASSED_TESTS = r"^ *\d+/\d+ Test +#\d+: .* Passed "
COMPARED_CASES = r"^done: (\d+) cases, no difference"
PASSED_UNIT_TESTS = r" \.\.\. ok$"
FUZZED_INPUTS = r"^stat::number_of_executed_units: (\d+)"

# What the long comparisons draw: a hundred cases take a minute, the version in Python being slow on purpose. The
# same word gives the same cases.
QUICK_CASES, SEED = "10", "reproduce"
FUZZING_SECONDS = 180
TIMING_MEASUREMENTS = "100000"

# Each kind of signature is compared alone, so that the table says which one was checked: its name, how many cases
# of it, and the module to ask for.
COMPARISONS = (
    ("keys, signatures and batches, against Python", "500", ()),
    ("tweaked keys, against Python", "100", ("tweak",)),
    ("derived keys, against Python", "100", ("derivation",)),
    ("joint signatures (MuSig2), against Python", "100", ("musig2",)),
    ("adaptor signatures, against Python", "100", ("adaptor",)),
    ("threshold signatures (FROST), against Python", "100", ("frost",)),
    ("the format of the draft BIP, against Python", "100", ("bip",)),
)
SAME_VECTORS = """
for file in "$0"/*.txt; do
    cmp "$file" "tests/data/$(basename "$file")" || exit 1
    echo "$(grep -vc '^#' "$file") vectors are the same"
done
"""


def cxx_compiler(c_compiler):
    """The C++ side of a compiler of C: clang++-19 for clang-19. The projects that use the library need it."""
    folder, name = os.path.split(c_compiler)
    return os.path.join(folder, name.replace("clang", "clang++").replace("gcc", "g++"))


class Lists:
    """Makes the checks, given where the programs are built and where the downloaded files are."""

    def __init__(self, options):
        self.quick = options.quick
        self.work = options.work.resolve()
        self.reference = options.reference.resolve()
        # Each version of a compiler has warnings of its own: one that we have never seen must not stop anybody.
        self.warnings_as_errors = "ON" if options.known_compilers else "OFF"

    def command(self, *arguments, **environment):
        return Command(arguments, LIBRARY, environment)

    def build(self, name, compiler, *settings):
        """Configures and compiles in a folder of its own, a warning being an error of the compilers that we know."""
        folder = self.work / name
        return (
            self.command("cmake", "-S", LIBRARY, "-B", folder, f"-DCMAKE_C_COMPILER={compiler}",
                         f"-DCMAKE_CXX_COMPILER={cxx_compiler(compiler)}",
                         f"-D{PREFIX}_WARNINGS_AS_ERRORS={self.warnings_as_errors}", *settings),
            self.command("cmake", "--build", folder, "--parallel", JOBS),
        )

    def tests(self, name, *choice):
        return self.command("ctest", "--test-dir", self.work / name, "--parallel", JOBS, "--output-on-failure",
                            "--no-tests=error", *choice)

    def test_suite(self, title, name, compiler, *settings, is_quick=False, needed_programs=()):
        return Check(title, (*self.build(name, compiler, *settings), self.tests(name)), PASSED_TESTS, "tests", is_quick,
                     needed_programs=needed_programs)

    def suites(self):
        checks = [
            self.test_suite("Clang, optimised, every module", "clang", CLANG, *EVERY_MODULE, is_quick=True),
            self.test_suite("GCC, optimised, every module", "gcc", GCC, *EVERY_MODULE, is_quick=True),
            self.test_suite("Clang, debug", "clang-debug", CLANG, *EVERY_MODULE, "-DCMAKE_BUILD_TYPE=Debug"),
            self.test_suite("GCC, debug", "gcc-debug", GCC, *EVERY_MODULE, "-DCMAKE_BUILD_TYPE=Debug"),
            self.test_suite("Clang, shared library", "clang-shared", CLANG, *EVERY_MODULE, "-DBUILD_SHARED_LIBS=ON"),
            self.test_suite("GCC, shared library", "gcc-shared", GCC, *EVERY_MODULE, "-DBUILD_SHARED_LIBS=ON"),
            self.test_suite("without any module", "bare", CLANG),
            self.test_suite("without 128-bit integers", "portable", CLANG, *EVERY_MODULE, PORTABLE_INTEGERS),
            self.test_suite("address and undefined-behaviour sanitizers", "sanitized", CLANG, *EVERY_MODULE,
                            "-DCMAKE_BUILD_TYPE=Debug", f"-DCMAKE_C_FLAGS={ADDRESS_SANITIZER}", is_quick=True),
            self.test_suite("the same, without 128-bit integers", "sanitized-portable", CLANG, *EVERY_MODULE,
                            PORTABLE_INTEGERS, "-DCMAKE_BUILD_TYPE=Debug", f"-DCMAKE_C_FLAGS={ADDRESS_SANITIZER}"),
        ]
        if platform.system() == "Linux":
            checks += [
                self.test_suite("memory sanitizer", "memory", CLANG, *EVERY_MODULE, "-DCMAKE_BUILD_TYPE=Debug",
                                f"-DCMAKE_C_FLAGS={MEMORY_SANITIZER}"),
                self.test_suite("memory sanitizer, optimised", "memory-optimised", CLANG, *EVERY_MODULE,
                                "-DCMAKE_BUILD_TYPE=Debug", f"-DCMAKE_C_FLAGS={OPTIMISED_MEMORY_SANITIZER}"),
                self.test_suite("thread sanitizer, optimised", "threads-optimised", CLANG, *EVERY_MODULE,
                                "-DCMAKE_BUILD_TYPE=Debug", f"-DCMAKE_C_FLAGS={OPTIMISED_THREAD_SANITIZER}"),
                # The compiler of musl has no C++, which the projects that use the library are written in.
                self.test_suite("musl instead of glibc", "musl", "musl-gcc", *EVERY_MODULE, "-DCMAKE_CXX_COMPILER=",
                                needed_programs=("musl-gcc",)),
            ]
        return checks

    def search_for_secrets(self, title, prefix, compiler, *settings):
        """What each function leaves on the stack and in the registers, the library being compiled at each level."""
        commands = []
        for level in OPTIMISATION_LEVELS:
            name = f"{prefix}-{level}"
            commands += self.build(name, compiler, *EVERY_MODULE, *settings, "-DCMAKE_BUILD_TYPE=None",
                                   f"-DCMAKE_C_FLAGS=-{level}")
            commands.append(self.tests(name, "--label-exclude", NEEDS_THIS_MACHINE))
        return Check(title, tuple(commands), PASSED_TESTS, "tests")

    def published_signatures(self):
        name = "draft-vectors"
        build = self.build(name, CLANG, *EVERY_MODULE,
                           f"-D{PREFIX}_DRAFT_VECTORS={self.reference / 'draft-vectors'}")
        return Check("the signatures published with the draft",
                     (*build, self.tests(name, "--label-regex", DRAFT_VECTORS)), PASSED_TESTS, "tests", is_quick=True)

    def installed_library(self, title, name, *settings):
        """The library installed from a build, then a C and a C++ program that find it with pkg-config."""
        prefix = self.work / f"{name}-installed"
        paths = {"PKG_CONFIG_PATH": f"{prefix}/lib/pkgconfig", "LD_LIBRARY_PATH": f"{prefix}/lib"}
        flags = "$(pkg-config --cflags --libs bitcoin2050_p521_schnorr)"
        c_program, cxx_program = self.work / f"{name}-in-c", self.work / f"{name}-in-cxx"
        return Check(title, (
            *self.build(name, CLANG, "-DCMAKE_INSTALL_LIBDIR=lib", *settings),
            self.command("cmake", "--install", self.work / name, "--prefix", prefix),
            self.command("sh", "-c", f"cc -std=c99 examples/sign_and_verify.c {flags} -o {c_program}", **paths),
            self.command(c_program, **paths),
            self.command("sh", "-c", f"c++ -std=c++11 tests/consumers/main.cc {flags} -o {cxx_program}", **paths),
            self.command(cxx_program, **paths),
            self.command("echo", "2 programs used the installed library"),
        ), r"^(\d+) programs used", "programs", is_quick=True)

    def comparisons(self):
        build = self.build("oracle", CLANG, f"-D{PREFIX}_BUILD_DIFFERENTIAL=ON", f"-D{PREFIX}_BUILD_TESTS=OFF")
        oracle = self.work / "oracle/tests/differential/p521_schnorr_oracle"
        scripts, made_again = LIBRARY / "tests/differential", self.work / "vectors"
        checks = [
            Check(title, (*build, self.command(sys.executable, scripts / "compare_with_reference.py", oracle,
                                               QUICK_CASES if self.quick else cases, SEED, *modules)),
                  COMPARED_CASES, "cases", is_quick=True)
            for title, cases, modules in COMPARISONS
        ]
        return [
            *checks,
            Check("the comparison of two programs, on stand-ins",
                  (self.command(sys.executable, "-I", "-m", "unittest", "discover", "-v", "-s", scripts, "-p",
                                "test_compare_programs.py"),),
                  PASSED_UNIT_TESTS, "tests", is_quick=True),
            Check("the version in Python, against the vectors of RFC 9591",
                  (self.command(sys.executable, scripts / "check_frost_against_rfc.py", self.reference / "rfc9591.txt"),),
                  r"^ok ", "values", is_quick=True),
            Check("the test vectors, made again",
                  (self.command("mkdir", "-p", made_again),
                   self.command(sys.executable, scripts / "make_vectors.py", made_again),
                   self.command("sh", "-c", SAME_VECTORS, made_again)),
                  r"^(\d+) vectors are the same", "vectors"),
        ]

    def faults(self):
        planted, removed = self.work / "faults", self.work / "wipes"
        return [
            Check("faults planted in the code, each caught by a test",
                  (self.command("rm", "-rf", planted),
                   self.command(sys.executable, "-I", LIBRARY / "tests/plant_faults.py", planted)),
                  r"^\d+ faults planted, (\d+) caught", "faults"),
            Check("wipes of secrets taken out, each seen by a test",
                  (self.command("rm", "-rf", removed),
                   self.command(sys.executable, "-I", LIBRARY / "tests/remove_wipes.py", removed)),
                  r"^\d+ wipes taken out, (\d+) seen", "wipes"),
        ]

    def fuzzing(self, title, target):
        corpus = self.work / "corpus"
        return Check(title, (
            *self.build("fuzz", CLANG, f"-D{PREFIX}_BUILD_FUZZERS=ON", f"-D{PREFIX}_BUILD_TESTS=OFF"),
            self.command(sys.executable, LIBRARY / "fuzz/make_seeds.py", corpus),
            self.command(self.work / f"fuzz/fuzz/fuzz_{target}", f"-max_total_time={FUZZING_SECONDS}",
                         "-print_final_stats=1", f"-artifact_prefix={self.work}/", corpus / target),
        ), FUZZED_INPUTS, "inputs")

    def measures(self):
        build = self.build("measures", CLANG, *EVERY_MODULE, f"-D{PREFIX}_BUILD_BENCHMARKS=ON",
                           f"-D{PREFIX}_BUILD_TESTS=OFF")
        return [
            Check("does the time of the signer follow its secret?",
                  (*build, self.command(self.work / "measures/benchmarks/constant_time", TIMING_MEASUREMENTS)),
                  rf"dudect, ({TIMING_MEASUREMENTS}) measurements", "measures", is_measure=run_checks.is_emulated(),
                  shown_pattern=r" \| "),
            Check("speeds", (*build, self.command(self.work / "measures/benchmarks/speed")),
                  r"samples=(\d+)", "samples", is_measure=True, shown_pattern=r"median_ns="),
        ]

    def all(self):
        return [
            *self.suites(),
            self.search_for_secrets("secrets left on the stack or in a register, Clang, five levels", "clang", CLANG),
            self.search_for_secrets("secrets left on the stack or in a register, GCC, five levels", "gcc", GCC),
            self.search_for_secrets("the same, Clang, without 128-bit integers", "clang-portable", CLANG,
                                    PORTABLE_INTEGERS),
            self.search_for_secrets("the same, GCC, without 128-bit integers", "gcc-portable", GCC, PORTABLE_INTEGERS),
            self.published_signatures(),
            self.installed_library("the installed library, from C and C++", "static"),
            self.installed_library("the installed shared library, from C and C++", "shared", "-DBUILD_SHARED_LIBS=ON"),
            *self.comparisons(),
            Check("the tests of this command itself",
                  (self.command(sys.executable, "-B", "-m", "unittest", "discover", "-v", "-s",
                                LIBRARY / "reproduce"),),
                  PASSED_UNIT_TESTS, "tests", is_quick=True),
            Check("each fault to plant finds the text it changes",
                  (self.command(sys.executable, "-I", LIBRARY / "tests/plant_faults.py", "--texts"),),
                  r"^(\d+) faults find", "faults", is_quick=True),
            *self.faults(),
            self.fuzzing("fuzzing the verifier", "verify"),
            self.fuzzing("fuzzing the modules", "modules"),
            *self.measures(),
        ]


def main():
    parser = run_checks.option_parser(__doc__)
    parser.add_argument("--reference", type=pathlib.Path, required=True, help="the folder reproduce/fetch.sh filled")
    parser.add_argument("--known-compilers", action="store_true", help="those of the image: a warning is an error")
    options = parser.parse_args()
    versions = ((CLANG, "--version"), (GCC, "--version"), ("cmake", "--version"), (sys.executable, "--version"))
    return run_checks.main(Lists(options).all(), options, versions)


if __name__ == "__main__":
    sys.exit(main())
