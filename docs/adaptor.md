# Adaptor signatures

A signature locked to a secret. The signer gives a **pre-signature**, made for a point T. Whoever knows the secret t of T completes it into an ordinary signature of 131 bytes. Whoever sees both the pre-signature and the signature learns t.

It makes two payments happen together, or not at all: to take the first one, someone must publish a signature, and that signature gives the other one the secret it was waiting for.

Off by default:

```sh
cc -std=c99 -O2 -Iinclude -DP521_SCHNORR_MODULE_ADAPTOR -c src/p521_schnorr.c
```

or `-DBITCOIN2050_P521_SCHNORR_MODULE_ADAPTOR=ON` with CMake. The functions are in [p521_schnorr_adaptor.h](../include/p521_schnorr_adaptor.h). The format is draft 6 of libp521.

```c
/* The holder of the secret: t is drawn and read as a secret key is, and T is its public key. */
p521_schnorr_secret_key adaptor_secret;
p521_schnorr_secret_key_parse(&adaptor_secret, random_bytes, 66, NULL);
p521_schnorr_wipe(random_bytes, 66);
const p521_schnorr_public_key *adaptor_point = p521_schnorr_secret_key_public_key(&adaptor_secret);

/* The signer knows the point, and not its secret. auxiliary: 32 random bytes of your system. */
unsigned char presignature[P521_SCHNORR_PRESIGNATURE_BYTES];
p521_schnorr_adaptor_presign(&signer, message, message_length, adaptor_point, auxiliary, presignature, NULL);

/* The holder of the secret checks what came before doing anything in return, then completes it. */
unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
if (p521_schnorr_adaptor_verify(signer_key, message, message_length, adaptor_point, presignature,
                                sizeof(presignature), NULL) != P521_SCHNORR_OK ||
    p521_schnorr_adaptor_complete(signer_key, message, message_length, &adaptor_secret, presignature,
                                  sizeof(presignature), signature, NULL) != P521_SCHNORR_OK) {
    /* not what was agreed */
}

/* The signature is published. The signer sees it, and learns the secret. */
p521_schnorr_secret_key learned;
p521_schnorr_adaptor_extract(&learned, adaptor_point, presignature, sizeof(presignature), signature,
                             sizeof(signature), NULL);

/* The secret is worth something by itself, the key of a file that was paid for? Here are its bytes. */
unsigned char secret_bytes[P521_SCHNORR_SECRET_KEY_BYTES];
p521_schnorr_adaptor_secret_serialize(&learned, secret_bytes);
p521_schnorr_wipe(secret_bytes, sizeof(secret_bytes));

/* Each side clears its secrets once it no longer needs them. */
p521_schnorr_secret_key_clear(&adaptor_secret);
p521_schnorr_secret_key_clear(&learned);
```

Look at each answer: what was refused is written as zeroes.

## What to know before you use it

- **The signature gives the secret away.** That is what it is for. Draw a new t for each exchange, and never use a key that holds something: t is written like a secret key and T like a public key, which makes the mistake easy.
- **Check a pre-signature before you act on it.** It is good for one key, one message and one point.
- **Know that the other side has t.** T proves nothing by itself: anybody can send a point whose secret nobody knows. Their protocol must show it, with a signature by T for instance.
- **A pre-signature is not a signature**, but it is one step from it: whoever holds t can publish at any time.
- **The signer needs the signature** to learn t. If it can be published where the signer does not look, the exchange is broken; the module cannot see to that.
- Signing the same message again, for another point or for none, is safe: each one has a nonce of its own.

A pre-signature whose point is T itself is refused: its maker used no nonce, and it gives their key to everybody.

## How far it is proved

The idea is described by Aumayr and others (ASIACRYPT 2021), with proofs for Schnorr signatures on their own. No proof covers this exact format: the draft lists what is still open.

## Format

`D(L, tag, ...)` is the hash of the signatures, profile `libp521/v6`. "Scalar" is the number of the low 521 bits of 66 bytes, modulo n. C(P) is the 66 bytes of a point, S(d) those of a number.

```text
w  = S(d) xor D(66, "schnorr/aux", auxiliary)            as for a signature
k  = scalar of D(66, "schnorr/adaptor/nonce", w, C(P), C(T), message)
R  = k G + T            e = the challenge of an ordinary signature
s' = k + e d            the pre-signature is C(R) then S(s'), 132 bytes
s  = s' + t             the signature is C(R) and S(s) in 131 bytes
```

It is good when `s' G - e P = R - T` and R is not T.

## How it was checked

- the two exchanges published with the draft are reproduced, pre-signatures included ([tests/draft_vectors](../tests/draft_vectors/README.md));
- a second version, in Python, written from the text of the draft and sharing nothing with the C ([reference_adaptor.py](../tests/differential/reference_adaptor.py)), made the 24 exchanges of [tests/data/adaptor_signatures.txt](../tests/data/README.md): the C gives the same bytes.
