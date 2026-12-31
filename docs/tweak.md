# Tweaks

A key that is also a commitment, and the sum of a key and a number. Off by default:

```sh
cc -std=c99 -O2 -Iinclude -DP521_SCHNORR_MODULE_TWEAK -c src/p521_schnorr.c
```

or `-DBITCOIN2050_P521_SCHNORR_MODULE_TWEAK=ON` with CMake. The functions are in [p521_schnorr_tweak.h](../include/p521_schnorr_tweak.h).

A committed key looks like any other. Whoever knows the internal key and the data can check that it was made from them, and nobody can find other data for the same key, not even its owner:

```c
/* Anyone can make the committed key, and check it. */
p521_schnorr_public_key committed_key;
p521_schnorr_public_key_commit(&committed_key, &internal_key, data, data_length, NULL);

if (p521_schnorr_commitment_verify(&committed_key, &internal_key, data, data_length, NULL) != P521_SCHNORR_OK) {
    /* another key, or other data */
}

/* Only the owner of the internal key can sign for it. */
p521_schnorr_secret_key committed_secret;
p521_schnorr_secret_key_commit(&committed_secret, &internal_secret, data, data_length, NULL);
/* When it has signed: p521_schnorr_secret_key_clear(&committed_secret). */
```

## The format

**This format is ours.** No public text defines a commitment inside a P-521 key, so no other library knows this one. It has a name of its own, which starts every hash, so it cannot be mistaken for anything else: `bitcoin2050/p521-tweak/v1`.

```text
t  = the low 521 bits of D(66, "tweak/commitment", C(P), data), modulo n
Q  = P + t G
d' = d + t modulo n
```

`C(P)` is the 66 bytes of the internal key. `D(L, tag, x1, ..., xN)` is the hash of libp521, draft 6, with our name in place of its own:

```text
D(L, tag, x1, ..., xN) = SHAKE256(F(name) || F("SHAKE256") || F(tag) || U64(L) || F(x1) || ... || F(xN)), L bytes
F(x) = U64(length of x) || x
U64  = 8 bytes, the first one weighing the most
```

The secret of the internal key becomes the secret of Q, and signatures under Q are ordinary ones. It is the idea of [BIP 341](https://bips.dev/341/) for secp256k1, with the real sign of the points: a key of 66 bytes says which of the two it is, so nothing is negated.

## The raw way

`p521_schnorr_public_key_add_raw_tweak` and `p521_schnorr_secret_key_add_raw_tweak` add a number of yours, `Q = P + t G`, and commit to nothing: Q is also `P' + t' G` for any t' you like, with `P' = Q - t' G`, so showing t proves nothing. It is there for the protocols that make their own numbers, as a key derivation does.

Zero, a number that is not below n, and a number that cancels the key are refused.

## What to know

- If you know the secret of Q and the tweak, you know the secret of P: `d = d' - t`. Publishing the data and the internal key publishes the tweak.
- The secret of the internal key is compared with its public key before the tweak is added. If the memory lost a bit of it, the answer is `P521_SCHNORR_COMPUTATION_FAULT`, not a key that is not the one of Q.
- The data is hashed whole, whatever its length. Give the root of a tree if there are many pieces.
- The library does not hide the data: with little of it to guess, anyone can try it all. Add 32 random bytes to it if it must stay hidden.

## How it was checked

A second version, in Python, written from this page and sharing nothing with the C ([reference_tweak.py](../tests/differential/reference_tweak.py)), made the 32 commitments of [tests/data/tweaks.txt](../tests/data/README.md): the C gives the same bytes.
