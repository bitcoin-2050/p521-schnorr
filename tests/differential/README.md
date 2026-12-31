# Compare it with another implementation

`p521_schnorr_oracle` is this library behind a line protocol: a request on its standard input, an answer on its standard output. The commands are at the top of [commands.h](commands.h). It is a development tool, built only on request.

Against [reference.py](reference.py), the scheme written a second time in Python:

```sh
cmake -B build -DBITCOIN2050_P521_SCHNORR_BUILD_DIFFERENTIAL=ON
cmake --build build
python3 tests/differential/compare_with_reference.py build/tests/differential/p521_schnorr_oracle 1000 any-seed
```

For each case it compares a key and a signature byte for byte, then the verdicts on sixteen changed signatures and five changed keys, then the arithmetic. It stops at the first difference. A thousand cases take a few minutes: the reference is slow on purpose, so that it stays simple.

Another implementation, in Rust or anything else, can answer the same protocol. Two programs are then compared with each other, much faster than with the reference:

```sh
python3 tests/differential/compare_programs.py <first program> <second program> 10000 any-seed
```

The crate `bitcoin2050-p521-schnorr` has such a program, `examples/differential_oracle`.

The comparison itself is tested on stand-ins that answer as they are told, a share refused by both programs included: `cd tests/differential && python3 -m unittest test_compare_programs`.

Both comparisons check a module too when its name comes at the end: `tweak`, `derivation`, `musig2`, `adaptor` or `frost`.

RFC 9591 has no vector for P-521. [check_frost_against_rfc.py](check_frost_against_rfc.py) checks the reference of the threshold signatures with the vectors the RFC gives for another curve.
