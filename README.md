# bitcoin2050-p521-schnorr

[![tests](https://github.com/bitcoin-2050/p521-schnorr/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/bitcoin-2050/p521-schnorr/actions/workflows/tests.yml) [![license](https://img.shields.io/badge/license-MIT-blue)](https://github.com/bitcoin-2050/p521-schnorr/blob/main/LICENSE)

![bitcoin2050-p521-schnorr signs a file with a key of 66 bytes on the curve P-521: the signature has 131 bytes.](https://bitcoin2050.org/pictures/p521-schnorr/cover.svg)

Schnorr signatures on the curve P-521, in C: keys of 66 bytes, signatures of 131. One source file to compile, no dependency, no memory allocation: 360 KB of code and tables, and 9 KB of stack to verify. It follows draft 6 of [libp521](https://github.com/Roasbeef/libp521), a proposal for Bitcoin.

Sign a file and verify it, with two programs that you can keep: `new-key` makes a folder with a new key in it, and `sign` writes `release.tar.signature`. You need git and a C compiler:

```sh
git clone https://github.com/bitcoin-2050/p521-schnorr && cd p521-schnorr
cc -std=c99 -O2 -Iinclude examples/sign_file.c src/p521_schnorr*.c -o sign_file
cc -std=c99 -O2 -Iinclude examples/verify_file.c src/p521_schnorr*.c -o verify_file

./sign_file new-key my-key
echo "any file of yours" > release.tar
./sign_file sign my-key release.tar
./verify_file my-key/public_key release.tar release.tar.signature
```

```text
release.tar.signature: 131 bytes
good signature
```

Then:

| You want to | Look at |
| --- | --- |
| put the library in your program | [add it to your project](#add-it-to-your-project), then [sign and verify](#sign-and-verify) |
| verify thousands of signatures | [many at once](#verify-many-signatures-at-once) |
| sign with several people, make a tree of keys, lock a signature to a secret, follow the draft BIP | [six modules](#modules) |
| compare it with other signatures | [beside other signatures](#beside-other-signatures) |
| run every test, and see what is proved | [check it yourself](#check-it-yourself) |

**Want a whole program?** The [cookbook](https://bitcoin2050.org/cookbook/p521-schnorr/) has whole programs made with these signatures, in Rust, to run as they are and to take in your project: [recipes](#recipes).

**This is not post-quantum.** P-521 is an elliptic curve: a large quantum computer breaks it, as it breaks the curve Bitcoin uses today. It only has a wider margin against ordinary computers. For what must still be proved in twenty years, take [`shrincs`](https://github.com/bitcoin-2050/shrincs): its signatures rest on SHA-256 alone.

**The draft can still change.** Every version 1 of this library verifies what version 1.0.0 signs. A version 2, made for a later draft, may refuse it: write the version beside your signatures.

`verify_file` ends with 0 for a good signature, with 1 for a bad one, and with 2 when it can say nothing: a file is missing, or the key is not one. `sign_file` never replaces a signature: when `release.tar.signature` is there, it stops, and you move the old one away.

| | Size | Time |
| --- | ---: | ---: |
| Make a key | 66 bytes | 31 µs |
| Sign, with the check of the result | 131 bytes | 86.4 µs |
| Verify | | 57.9 µs |
| Read a public key | 66 bytes | 5.7 µs |
| Verify in a batch of 256, for each signature | | 39.7 µs |

One thread of a 64-bit ARM processor, Clang 17. Measure it yourself: `-DBITCOIN2050_P521_SCHNORR_BUILD_BENCHMARKS=ON`, then `build/benchmarks/speed`.

## Beside other signatures

On the same processor, one after the other:

| | Public key | Signature | Verify | Sign |
| --- | ---: | ---: | ---: | ---: |
| **This library** | 66 bytes | 131 bytes | 58 µs | 86 µs |
| ECDSA on P-521, OpenSSL 4.1.1 | 67 bytes | 132 bytes | 250 µs | 139 µs |
| ECDSA on P-521, the crate `p521` 0.14.1, in Rust | 67 bytes | 132 bytes | 273 µs | 87 µs |
| ECDSA on P-256, OpenSSL 4.1.1 | 33 bytes | 64 bytes | 35 µs | 12 µs |
| Ed25519, the crate `ring` 0.17.14, in Rust | 32 bytes | 64 bytes | 22 µs | 7.6 µs |

Where another one is ahead, and why:

- **ECDSA by the crate `p521`** signs in the same time, without a check. This library verifies each signature before it gives it out, which takes more than half of the time, so a signature that was computed wrong never leaves.
- **ECDSA on P-256, and Ed25519**, do both in less time, on a curve half as wide. Take them when one person signs and 128 bits of security are enough. This curve gives about 256, and so does the hash of what is signed.

## Beside libsecp521r1

[libsecp521r1](https://github.com/rbitcoin-org/libsecp521r1), in C too, also makes Schnorr signatures on P-521, in a format of its own: its version 4, with a challenge of 521 bits and signatures of 132 bytes. So each library verifies the signatures it made, and the public keys are the same bytes on both sides. Both verify a signature before they give it out, and both take the same time whatever the secret is; libsecp521r1 also masks its nonce. One thread, the same 256 keys and messages, each in turn, both built by the same compiler with `-O3`. The figure is the time of libsecp521r1 divided by the time of this library: above 1, this library is ahead.

| | 64-bit ARM, Clang 17 | x86-64, GCC 12 | x86-64, Clang 14 |
| --- | ---: | ---: | ---: |
| Read a public key | 1.18 | **0.97** | **0.97** |
| Sign, with the check of the result | 1.31 | **0.83** | 1.08 |
| Verify | 1.35 | **0.86** | 1.10 |
| Verify 256 signatures | 1.93 | 1.33 | 1.66 |

Where libsecp521r1 is ahead, and why:

- **Signing and verifying on x86-64, built by GCC 12.** The compiler: the same source verifies in 179 µs with Clang 14 and in 219 with GCC, and signs in 269 against 326. On x86-64, build this library with Clang.
- **Reading a key** takes a square root on both sides, 520 squarings in a row of 45 products each: 14.4 µs here and 14.0 there with GCC, 15.7 and 15.3 with Clang.

## Sign and verify

![A secret key signs a message in 131 bytes; with the public key, anyone checks them.](https://bitcoin2050.org/pictures/p521-schnorr/sign-verify.svg)

Every function is explained in [include/p521_schnorr.h](include/p521_schnorr.h). The library draws no random byte: [examples/random_bytes.h](examples/random_bytes.h) asks the operating system for them, on Linux, macOS and Windows, and `make_secret_key`, in [examples/random_secret_key.h](examples/random_secret_key.h), makes a key of them, for as long as the program runs: it wipes the 66 bytes, and no function gives them back. To keep a key, do as [examples/sign_file.c](examples/sign_file.c), which writes them first.

```c
#include <p521_schnorr.h>
#include <p521_schnorr_status_text.h>

/* secret_bytes: 66 bytes of your system's random generator, with secret_bytes[0] &= 1.
 * auxiliary: 32 more, fresh for each signature. */
p521_schnorr_secret_key secret_key;
if (p521_schnorr_secret_key_parse(&secret_key, secret_bytes, 66, NULL) != P521_SCHNORR_OK) {
    return 0; /* zero, or too large: draw again */
}
/* Keep secret_bytes in a file that only its owner reads. Then: */
p521_schnorr_wipe(secret_bytes, 66);

/* What the others need: your public key, 66 bytes, and the signature, 131. */
unsigned char key_bytes[P521_SCHNORR_PUBLIC_KEY_BYTES];
p521_schnorr_public_key_serialize(p521_schnorr_secret_key_public_key(&secret_key), key_bytes);

unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
p521_schnorr_status status =
    p521_schnorr_sign(&secret_key, message, message_length, auxiliary, signature, NULL);
p521_schnorr_secret_key_clear(&secret_key);
if (status != P521_SCHNORR_OK) {
    return 0; /* there is no signature: the bytes are zeroes */
}
```

On the other side, with the bytes received, `key_bytes` and `signature`:

```c
p521_schnorr_public_key public_key;
p521_schnorr_status status = p521_schnorr_public_key_parse(&public_key, key_bytes, 66, NULL);
if (status == P521_SCHNORR_OK) {
    status = p521_schnorr_verify(&public_key, message, message_length, signature, 131, NULL);
}
printf("%s\n", status == P521_SCHNORR_OK ? "good signature" : p521_schnorr_status_text(status));
```

`p521_schnorr_status_text` says any answer in words. It has its own header, as here, and its own file, `src/p521_schnorr_status_text.c`: CMake and the installed library have it already, and with `cc` you add it.

The whole programs are [examples/sign_and_verify.c](examples/sign_and_verify.c), all in memory, and the two of the top of this page: [examples/sign_file.c](examples/sign_file.c) and [examples/verify_file.c](examples/verify_file.c), for Linux, macOS and Windows. The message is in memory whole: for a file larger than that, sign its SHA-256 or another hash that you trust, and say so in the message.

**A public key has 66 bytes, as a secret one has, and nothing in the bytes says which of the two they are.** Half of all public keys can be read as a secret key: a program given the wrong file would sign with a key that everybody knows. Keep them in two files, with names that nobody can confuse, and ask `p521_schnorr_is_key_pair` before you sign (`src/p521_schnorr_key_pair.c`): the example does.

66 zeroes are read as a public key: they are a point of the curve. Nobody has its secret key, and no signature is good for it. When every signature is refused, look whether the file of the key was ever filled.

## Verify many signatures at once

![From 64 signatures on, a batch is checked at once, and names the place of a bad one.](https://bitcoin2050.org/pictures/p521-schnorr/batch.svg)

From 64 signatures on, a batch is faster than one call for each:

```c
for (size_t i = 0; i < count; i++) {
    items[i].public_key = &customers[i].key; /* a p521_schnorr_public_key, read before */
    items[i].message = tickets[i].text;
    items[i].message_length_bytes = tickets[i].length;
    items[i].signature = tickets[i].signature;
    items[i].signature_length_bytes = P521_SCHNORR_SIGNATURE_BYTES;
}
size_t scratch_bytes = p521_schnorr_batch_scratch_bytes(count);
void *scratch = malloc(scratch_bytes);
if (scratch == NULL) {
    return 0;
}
p521_schnorr_error_detail detail;
p521_schnorr_status status = p521_schnorr_verify_batch(
    items, count, draw_weight, NULL, scratch, scratch_bytes, &detail);
if (status == P521_SCHNORR_BATCH_INVALID_SIGNATURE) {
    printf("signature %zu is bad: %s\n", detail.index, p521_schnorr_status_text(detail.cause));
}
free(scratch);
```

The place given is that of a bad signature, and not always of the first one: to find them all, check each with `p521_schnorr_verify`.

`draw_weight` is a function of yours that gives 66 random bytes. They must come from your system: with bytes that can be guessed, false signatures can be built that pass together. See [examples/verify_many.c](examples/verify_many.c).

## Add it to your project

Copy `include/` and `src/`, and compile one file. The two others, the answers in words and the check of a pair of keys, are there if you want them:

```sh
cc -std=c99 -O2 -Iinclude -c src/p521_schnorr.c
```

With CMake, as a folder of your project. This is its whole `CMakeLists.txt`:

```cmake
cmake_minimum_required(VERSION 3.16)
project(my_program C)
add_subdirectory(p521-schnorr)
add_executable(my_program main.c)
target_link_libraries(my_program PRIVATE bitcoin2050::p521_schnorr)
```

Or installed:

```sh
cmake -B build && cmake --build build
cmake --install build --prefix <folder>
```

then `find_package(bitcoin2050_p521_schnorr 1.0)`, or `pkg-config bitcoin2050_p521_schnorr`. A folder that is not one of your system's goes in `CMAKE_PREFIX_PATH`, or its `lib/pkgconfig` in `PKG_CONFIG_PATH`. The library is `libbitcoin2050_p521_schnorr.a`, and it exports nothing but the functions of its header. Without either of the two, the headers are in `<folder>/include/bitcoin2050`: that is what `-I` takes.

## Modules

Each one is a header of its own, and off unless you ask for it: the library then holds nothing of it.

| Module | What it does | Whose format | Ask for it with |
| --- | --- | --- | --- |
| [Tweaks](docs/tweak.md) | A key that commits to data; the sum of a key and a number | **ours**: no public text defines one | `P521_SCHNORR_MODULE_TWEAK` |
| [Joint signatures](docs/musig2.md) | One signature made by several keys together (MuSig2): [a whole program](examples/sign_together.c) | draft 6 of libp521 | `P521_SCHNORR_MODULE_MUSIG2` |
| [Threshold signatures](docs/frost.md) | A key shared between members, some of whom sign for all (FROST) | **ours**: RFC 9591 has no suite for P-521 | `P521_SCHNORR_MODULE_FROST` |
| [Adaptor signatures](docs/adaptor.md) | A signature locked to a secret, which it reveals: two payments together or not at all | draft 6 of libp521 | `P521_SCHNORR_MODULE_ADAPTOR` |
| [Key derivation](docs/derivation.md) | A tree of keys from one seed; a watcher that finds the public ones | draft 6 of libp521 | `P521_SCHNORR_MODULE_DERIVATION` |
| [The draft BIP](docs/bip.md) | The same signatures in the format of the draft BIP for secp521r1. The default format does not change | the draft BIP, at commit `32ad5511` | `P521_SCHNORR_MODULE_BIP` |

With CMake, `-DBITCOIN2050_P521_SCHNORR_MODULE_TWEAK=ON`, and so on. In a project that adds this folder, one line before `add_subdirectory`:

```cmake
set(BITCOIN2050_P521_SCHNORR_MODULE_FROST ON)
```

With `cc`, `-DP521_SCHNORR_MODULE_FROST`. The page of each module has its whole path, step by step.

## What it does for you

- The nonce comes from the key, the message and your 32 bytes together: a weak random generator does not give the key away.
- A signature is verified before it is given out, under the public key that is computed again from its point: a bit lost in what the key keeps in memory is seen too. If the processor or the memory failed, you get an error and zeroes, not a signature that could reveal the key. So it is for a pre-signature, a share, and what several signers join.
- Before another key or a share is made of a secret key, and before its bytes are written, its public key is computed again and compared. With a bit lost in memory, the child, the tweaked key, the share or the backup would look good and open nothing: you get `P521_SCHNORR_COMPUTATION_FAULT` instead. It takes the time of making a key. A chain code has no public side to be compared with: it is kept twice.
- A key that was refused is written as zeroes, and every function refuses such a key: an answer you forgot to look at does not let a bad signature pass.
- Secrets are wiped, and the stack the functions used is written over. On x86-64 and on 64-bit ARM, with GCC and Clang, the registers of the processor are zeroed too. A test looks for the secrets in both after each function, and must find them when a wipe is taken out.

## Limits

- The code takes 360 KB, of which 226 are tables that make it fast. For a device where that is too much, [bitcoin2050-shrincs](https://github.com/bitcoin-2050/shrincs) verifies with 27 KB.
- Making a key and signing take 42 KB of stack, and verifying takes 21 KB without optimisation, 9 with it. With `musig2` and `frost`, making a group, starting a session, checking a share and joining them take up to 19 KB, 30 without optimisation. Give 64 KB to a thread that signs, 128 KB on Windows, which keeps 12 of them for itself, or what your system asks for if it is more, 128 KB for Linux on 64-bit ARM: with too little, the system stops the program without a word.
- With the compiler of Microsoft, and on other processors than x86-64 and 64-bit ARM, the registers are not zeroed: the last values of a computation stay there until the program puts others in their place. On x86-64, the library asks the processor which registers it has. In a virtual machine that takes from 2 to 4 µs, about 1 % of a signature.
- It draws no random byte: you give them.
- It does not wipe the bytes you keep: the ones a secret key was read from, a seed, a share. Wipe them with `p521_schnorr_wipe` when you no longer need them: it zeroes the registers too.
- The time of signing is written not to depend on the secret. A trial compares the time of two kinds of secret, for one key and for each module: it finds no difference, and finds the one put there on purpose. The compiler and the processor have the last word, so run it on yours: `build/benchmarks/constant_time`. The jumps that a compiler made of the masks can be read too, on x86-64 and 64-bit ARM: `python3 -I tests/machine_code/read_library.py cc`.

## Recipes

Whole programs made with these signatures, in Rust, to run as they are and to take in your project: `cookbook play api-tokens` shows the first one at work, once you have [the command](https://bitcoin2050.org/cookbook/#play-one).

| You want to | Take |
| --- | --- |
| give the tokens of an API | [api-tokens](https://bitcoin2050.org/cookbook/p521-schnorr/api-tokens/) |
| make a key that nobody ever has | [make-key-together](https://bitcoin2050.org/cookbook/p521-schnorr/make-key-together/) |
| sell a file to a stranger | [sell-a-file](https://bitcoin2050.org/cookbook/p521-schnorr/sell-a-file/) |
| sign a message, and verify it | [sign-messages](https://bitcoin2050.org/cookbook/p521-schnorr/sign-messages/) |
| sign one contract, both of you | [sign-together](https://bitcoin2050.org/cookbook/p521-schnorr/sign-together/) |
| sign what a fleet of sensors measures | [signed-readings](https://bitcoin2050.org/cookbook/p521-schnorr/signed-readings/) |
| let two out of three people sign | [two-of-three](https://bitcoin2050.org/cookbook/p521-schnorr/two-of-three/) |

It is also in [ward-orders](https://bitcoin2050.org/cookbook/trades/ward-orders/). [Every recipe](https://bitcoin2050.org/cookbook/all/), by trade or by a word.

## Check it yourself

One command builds the library and checks it, in Docker, which is all it needs:

```sh
./reproduce.sh --quick
```

On three cores of a 64-bit ARM processor, it takes about eight minutes, and a few more the first time, to build its image. It prints this:

```text
check                                                   result    count                      time
Clang, optimised, every module                          passed    135 tests            1 min 05 s
GCC, optimised, every module                            passed    135 tests            1 min 06 s
address and undefined-behaviour sanitizers              passed    131 tests            1 min 33 s
the signatures published with the draft                 passed    2 tests                    49 s
the installed library, from C and C++                   passed    2 programs                 48 s
the installed shared library, from C and C++            passed    2 programs                 46 s
keys, signatures and batches, against Python            passed    10 cases                    9 s
tweaked keys, against Python                            passed    10 cases                    8 s
derived keys, against Python                            passed    10 cases                    5 s
joint signatures (MuSig2), against Python               passed    10 cases                   23 s
adaptor signatures, against Python                      passed    10 cases                    8 s
threshold signatures (FROST), against Python            passed    10 cases                   24 s
the format of the draft BIP, against Python             passed    10 cases                    6 s
the comparison of two programs, on stand-ins            passed    5 tests                     0 s
the version in Python, against the vectors of RFC 9591  passed    13 values                   0 s
the tests of this command itself                        passed    22 tests                    1 s
each fault to plant finds the text it changes           passed    124 faults                  0 s

17 checks in 7 min 32 s: all passed.
```

The command fails if one line fails. The compilers are at fixed versions, and once the image is built, nothing more is downloaded. The full output of each line stays in `reproduce-results`, and what each one runs is in [reproduce/checks.py](reproduce/checks.py).

- `./reproduce.sh` runs everything, in one to two hours on four cores: the planted faults, the wipes taken out, the fuzzers, and more drawn cases of each kind of signature too.
- `./reproduce.sh --only fuzzing` runs what holds this word in its name.
- `DOCKER_DEFAULT_PLATFORM=linux/amd64 ./reproduce.sh --quick` runs it on x86-64, and `linux/arm64` on ARM. Docker emulates the processor you do not have, and takes longer.
- `./reproduce.sh --here` does without Docker, with the compilers of your machine: a warning of theirs is only shown in the output, where the image takes it for an error. It downloads RFC 9591 and the signatures published with the draft first, as the image does.
- To compare the library with the Rust crate, answer for answer, run the command of [the crate](https://github.com/bitcoin-2050/p521-schnorr-rs) with this folder: `C_LIBRARY=<folder> ./reproduce.sh`.

The tests alone need a C99 compiler, CMake 3.20, and Python 3 for the scripts (CMake 3.16 is enough to build). They take less than a minute:

```sh
cmake -B build && cmake --build build && ctest --test-dir build
```

Visual Studio keeps several types of build in one folder, and wants to know which one: `cmake --build build --config Release`, then `ctest --test-dir build -C Release`.

On macOS 26, a program built with the address sanitizer of Apple's Clang never starts: with `--here`, give the Clang of LLVM in `CLANG`.

Two programs check the tests themselves, each in a copy: [tests/plant_faults.py](tests/plant_faults.py) plants faults one at a time, [tests/remove_wipes.py](tests/remove_wipes.py) takes the wipes of secrets out one at a time, and a test must fail for each.

To read the code, start with [src/draft.h](src/draft.h), the tags and the profile of the draft, then [src/verify.h](src/verify.h) and [src/encoding.h](src/encoding.h): what comes from someone else goes through these two. [src/sign.h](src/sign.h) is what touches a secret, [src/batch.h](src/batch.h) the batch, [src/field.h](src/field.h) and [src/scalar.h](src/scalar.h) the arithmetic. Each module is in [src/modules](src/modules).

## How it was checked

- a second version of the scheme, in Python, written from the text of the draft and sharing nothing with the C, made the 64 keys and signatures of [tests/data](tests/data/README.md): the C gives the same bytes;
- 2,500 keys and signatures drawn at random, with 21 changed copies of each, judged by both: no difference. Run it yourself: [tests/differential](tests/differential);
- a Rust version from the same author gives the same answer to 14,224,491 requests drawn at random, 3,771,338 of them refusals, five of the modules included: it does not have the format of the draft BIP;
- the seven signatures published with the draft are accepted, and the one made by a single key is reproduced ([tests/draft_vectors](tests/draft_vectors/README.md));
- the tests pass with Clang and GCC, optimised or not, as a static and as a shared library, with glibc and with musl, with and without 128-bit integers, and under the address, undefined-behaviour and memory sanitizers;
- 618,087 inputs made by a fuzzer for the verification and 1,255,028 for the first five modules, under the same sanitizers: no report. Then 408,407 for the six modules together, the draft BIP included: no report;
- the stack and the registers are searched for secrets after each function, at five levels of optimisation, then under the memory and thread sanitizers, which make the compiler leave more there: nothing is found;
- the timing trial, 100,000 measurements for each operation, on 64-bit ARM and on x86-64, with Clang and with GCC: no alarm for the making of a key, `k G`, the response, signing, nor any step of the first five modules, and the difference put there on purpose is seen each time. Signing for the draft BIP was measured on 64-bit ARM, with Clang: no alarm;
- 124 faults planted in the code one at a time, such as a reserved bit let through or a nonce kept after a refusal, are all caught by the tests, and so are the 124 wipes of secrets, taken out one at a time.

The verification is proved by machine, in Rocq. For a key that `p521_schnorr_public_key_parse` read, `p521_schnorr_verify` answers `P521_SCHNORR_OK` exactly when draft 6 accepts the signature, whatever the message and the bytes given as a signature, and it touches no memory but its own and what it was given. It read version 1.0.0; the files it read are the same in this one, but for the number of the version, two more answers in the list of the header, the three lines that include the sixth module when it is asked for, and the way an x86-64 processor is asked which registers to zero, which verifying never does. The proof goes through every function it calls, the field, SHAKE256, the points and the product `s G - e P` with its 520 points included. Signing, the making of keys, the batch, the six modules, and the time that the code takes are tested; no proof speaks of the machine code. The proofs are in [bitcoin2050-p521-schnorr-proofs](https://github.com/bitcoin-2050/p521-schnorr-proofs), with the command that replays them.

The tests pass on Linux and macOS on 64-bit ARM, on Linux on x86-64, on a real processor and emulated, and on Windows on x86-64, built by the compiler of Microsoft and by clang-cl. The library was built with GCC 11 to 15 and with Clang 14, 17, 18, 19, 21 and 23.

On a real x86-64 processor, a Haswell of 2013 in a virtual machine, signing takes 0.27 ms with Clang 14 and 0.33 with GCC 12, verifying 0.18 and 0.22, and each signature of a batch of 256 takes 0.12 and 0.14.

## The draft

The format is the profile `libp521/v6`, at commit [`88cba290`](https://github.com/Roasbeef/libp521/blob/88cba2909059b9b554085a8a4d6020663c1f728e/docs/wiki/specs/packed.md). Draft 6 changes the way a nonce is drawn. Two drafts never accept each other's signatures. `P521_SCHNORR_DRAFT` gives the number this version follows.

## License

Copyright 2026 Mounir R'Quiba. MIT: keep the LICENSE file if you reuse this code.

To report a bug or send a change, read [CONTRIBUTING.md](CONTRIBUTING.md) first. Part of [Bitcoin 2050](https://bitcoin2050.org).
