# The vectors of the draft

libp521 publishes signatures with its draft. The repository has no license, so its files are not copied here: you download them yourself, and the tests read them where they are.

```sh
tests/draft_vectors/fetch.sh /tmp/draft-vectors
cmake -B build -DBITCOIN2050_P521_SCHNORR_DRAFT_VECTORS=/tmp/draft-vectors
cmake --build build
ctest --test-dir build -R draft_vectors
```

They come from `testdata/masked521/` at commit [`88cba290`](https://github.com/Roasbeef/libp521/tree/88cba2909059b9b554085a8a4d6020663c1f728e/testdata/masked521), draft 6. The script knows the SHA-256 of each file and refuses any other.

| Test | What it reads |
| --- | --- |
| The seven final signatures are accepted | `masked521/compact131/` |
| The one made by a single key is reproduced, byte for byte: secret 3, auxiliary 4, message `libp521` | `masked521/compact131/shake256.txt` |
| The signatures of 131 and 132 bytes turn into each other | `masked521/compact131/`, `masked521/` |
| The transcripts of the key derivation are framed, hashed and reduced the same way | `masked521/hd.txt` |
| The two adaptor signatures give the same pre-signatures, signatures and secrets | `masked521/compact131/adaptor.txt` |
| The four sessions of two members give the same joint key, nonces, shares and signature | `masked521/compact131/` |
| `m`, `m/7'`, `m/7'/42` and `m/7'/42/17` give the same extended keys and identifiers, from both sides | `masked521/hd.txt` |
