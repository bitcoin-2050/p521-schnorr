# Joint signatures: MuSig2

Several keys make one signature together. It is an ordinary signature of 131 bytes under one joint key: `p521_schnorr_verify` checks it, and nobody can tell from it that several people signed. All the members must sign: this is not a threshold.

Off by default:

```sh
cc -std=c99 -O2 -Iinclude -DP521_SCHNORR_MODULE_MUSIG2 -c src/p521_schnorr.c
```

or `-DBITCOIN2050_P521_SCHNORR_MODULE_MUSIG2=ON` with CMake. The functions are in [p521_schnorr_musig2.h](../include/p521_schnorr_musig2.h). The format is draft 6 of libp521, which follows [BIP 327](https://bips.dev/327/).

What the first of two members does. The other one does the same with its own key:

```c
/* 1. Everybody joins the same keys, in the same order. */
p521_schnorr_public_key keys[2]; /* read with p521_schnorr_public_key_parse */
p521_schnorr_musig_group group;
if (p521_schnorr_musig_group_from_keys(&group, keys, 2, NULL) != P521_SCHNORR_OK) {
    /* a key that comes twice, or that was never read */
}

/* 2. Everybody draws a nonce, and sends its public part. fresh: 32 random bytes of your system. */
p521_schnorr_musig_secret_nonce secret_nonce;
p521_schnorr_musig_nonce_generate(&secret_nonce, &secret_key, &group, message, message_length, fresh, NULL);
unsigned char public_nonces[2 * P521_SCHNORR_MUSIG_PUBLIC_NONCE_BYTES];
p521_schnorr_musig_public_nonce(&secret_nonce, &public_nonces[0]);
/* The one that came from the other member goes into the 132 bytes after it. */

/* 3. With all the public nonces, everybody signs a share, and sends it. */
p521_schnorr_musig_session session;
p521_schnorr_musig_session_start(&session, &group, public_nonces, 2, message, message_length, NULL);
unsigned char shares[2 * P521_SCHNORR_MUSIG_SHARE_BYTES];
p521_schnorr_musig_sign_share(&session, &secret_nonce, &secret_key, &shares[0], NULL);
/* The nonce is wiped. When the key has no more use: p521_schnorr_secret_key_clear. */

/* 4. Anyone joins the shares. */
unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
p521_schnorr_error_detail detail;
if (p521_schnorr_musig_combine(&session, shares, 2, signature, &detail) != P521_SCHNORR_OK) {
    /* detail.index: the place of the member whose share is bad */
}
```

Look at every answer: this page leaves most of them out to stay short. What was refused is written as zeroes, and the next step refuses it. The whole program, with both members and every answer looked at, is [examples/sign_together.c](../examples/sign_together.c).

## What travels

| Step | From each member | Bytes | Secret |
| --- | --- | ---: | --- |
| 1 | its public key | 66 | no |
| 2 | its public nonce | 132 | no |
| 3 | its share | 66 | no |

The secret nonce never leaves its machine. The other values may be seen by anyone. Someone who changes one on the way makes the signature fail, and learns no secret.

## What to know before you use it

- **A nonce signs once.** Two shares made with one nonce give the secret key away. A share wipes its nonce, even when it is refused; no function writes a secret nonce as bytes. A copy of a whole machine, taken between the steps 2 and 3 and started again, is a copy of the nonce: do not do that.
- **Fresh random bytes for each nonce**, from your system. They are wiped once used, and 32 zero bytes are refused, so the same buffer cannot serve twice by mistake. The draft does not ask for this.
- **Tell the nonce what it is for** when you can: the group and the message. It then signs nothing else. `p521_schnorr_musig_nonce_generate_before_message` and `..._before_group` save a round when they are not known yet.
- **The order of the keys counts**: another order is another joint key. `p521_schnorr_musig_sort_keys` gives everybody the same one.
- **Know whose keys they are.** A member cannot choose its key so as to sign without the others, and no proof of possession is asked for. But if two of the keys belong to one person, the library cannot tell you.
- **The last share gives the signature to the one who receives it, first.** A member who sent its share and hears nothing more must take the message as signed: the others may have the signature.
- **One who does not answer blocks the signature.** A bad share is named by its place, and the refusal comes before any signature.
- **A share proves nothing** to someone outside the session: only the signature does.

`p521_schnorr_musig_group_add_raw_tweak` adds a number to the joint key, as the module of the tweaks does to a key. All the members add the same ones, before they draw a nonce for the group.

## How far it is proved

MuSig2 has a proof by its authors (Nick, Ruffing and Seurin, CRYPTO 2021). With two nonces for each member, as here, it is in a model that supposes more of the attacker's methods than with four. No proof covers this exact format, on this curve with a challenge of 256 bits: the draft lists what is still open.

## Format

`D(L, tag, ...)` is the hash of the signatures, profile `libp521/v6`. "Scalar" is the number of the low 521 bits of 66 bytes, modulo n. C(P) is the 66 bytes of a point, S(d) those of a number.

```text
L    = D(64, "musig/list", C(P1) || C(P2) || ...)
a_i  = scalar of D(66, "musig/weight", L, C(P_i))          a_2 = 1, for the second key
Q    = a_1 P_1 + a_2 P_2 + ... + T G                       T: the sum of the numbers added
u, v = scalars of D(66, "musig/nonce1", ...) and D(66, "musig/nonce2", ...),
       of fresh, S(d), C(P), L, C(Q), message
b    = scalar of D(66, "musig/binding", C(U), C(V), C(Q), message)     U, V: the sums of the public nonces
R    = U + b V            e = the challenge of an ordinary signature
s_i  = u_i + b v_i + e a_i d_i
s    = s_1 + s_2 + ... + e T
```

Without the message, the tags of the nonces are `musig/pre/nonce1` and `musig/pre/nonce2`, and the message is left out. Without the group, they are `musig/early/nonce1` and `musig/early/nonce2`, of fresh, S(d) and C(P).

The draft signs messages of 32 bytes in its Go version. Here a message has any length, and 32 bytes give the same signature.

## How it was checked

- the four sessions published with the draft are reproduced, nonces, shares and signatures included ([tests/draft_vectors](../tests/draft_vectors/README.md));
- a second version, in Python, written from the text of the draft and sharing nothing with the C ([reference_musig2.py](../tests/differential/reference_musig2.py)), made the 16 sessions of [tests/data/joint_signatures.txt](../tests/data/README.md), of 2 to 7 members: the C gives the same bytes.
