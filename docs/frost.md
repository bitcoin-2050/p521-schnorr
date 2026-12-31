# Threshold signatures: FROST

A key shared between several members. Any `threshold` of them sign together; fewer sign nothing, and learn nothing of the key. The signature is an ordinary one of 131 bytes under one group key: `p521_schnorr_verify` checks it, and nobody can tell from it who signed, or that several people did.

Off by default:

```sh
cc -std=c99 -O2 -Iinclude -DP521_SCHNORR_MODULE_FROST -c src/p521_schnorr.c
```

or `-DBITCOIN2050_P521_SCHNORR_MODULE_FROST=ON` with CMake. The functions are in [p521_schnorr_frost.h](../include/p521_schnorr_frost.h).

> **The suite is ours.** The protocol is the one of [RFC 9591](https://www.rfc-editor.org/rfc/rfc9591), which has no suite for P-521. We wrote one, after its section 6.6: no other text defines it, and no other program speaks it. It can change in another major version.

The dealer, for a threshold of 2:

```c
/* As many keys as the threshold, drawn at random. The first one is the key of the group. */
p521_schnorr_secret_key dealer_keys[2]; /* read with p521_schnorr_secret_key_parse */
/* Their public keys, in the same order, are the commitment: every member receives it. */

/* The share of the member 3, to send in secret, to this member only. */
unsigned char secret_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
p521_schnorr_frost_deal_share(secret_share, dealer_keys, 2, 3, NULL);
/* Once it is sent: */
p521_schnorr_wipe(secret_share, sizeof(secret_share));
/* Once every member has its share: p521_schnorr_secret_key_clear on each key. */
```

The member 3 keeps its share, then signs with the member 1:

```c
p521_schnorr_public_key commitment[2]; /* read with p521_schnorr_public_key_parse */
p521_schnorr_frost_group group;
p521_schnorr_frost_group_from_commitment(&group, commitment, 2, NULL);
p521_schnorr_frost_key_share key_share;
if (p521_schnorr_frost_key_share_accept(&key_share, &group, 3, secret_share, NULL) != P521_SCHNORR_OK) {
    /* the dealer made a mistake, or cheats */
}
p521_schnorr_wipe(secret_share, sizeof(secret_share));

/* A nonce, whose public part goes to the other signer. fresh: 64 random bytes of your system. */
p521_schnorr_frost_secret_nonce secret_nonce;
p521_schnorr_frost_nonce_generate(&secret_nonce, &key_share, fresh, NULL);
p521_schnorr_frost_signer signers[2] = {{1, {0}}, {3, {0}}};
p521_schnorr_frost_public_nonce(&secret_nonce, signers[1].public_nonce);
/* signers[0].public_nonce: the 132 bytes that came from the member 1 */

/* With the nonces of all the signers, a share of the signature. */
p521_schnorr_frost_session session;
p521_schnorr_frost_session_start(&session, &group, signers, 2, message, message_length, NULL);
unsigned char shares[2 * P521_SCHNORR_FROST_SHARE_BYTES];
p521_schnorr_frost_sign_share(&session, &secret_nonce, &key_share, &shares[P521_SCHNORR_FROST_SHARE_BYTES], NULL);
/* The nonce is wiped. When the key share has no more use: p521_schnorr_frost_key_share_clear. */

/* Anyone joins the shares, in the order of the list. */
unsigned char signature[P521_SCHNORR_SIGNATURE_BYTES];
p521_schnorr_error_detail detail;
if (p521_schnorr_frost_combine(&session, shares, 2, signature, &detail) != P521_SCHNORR_OK) {
    /* detail.index: the place of the signer whose share is bad */
}
```

Look at every answer: this page leaves most of them out to stay short. What was refused is written as zeroes, and the next step refuses it.

`detail.index` counts from 0 in the list you gave: the member is `signers[detail.index].identifier`. In a [creation](#a-key-without-a-dealer), where the identifiers are 1, 2, 3 and so on, it is `detail.index + 1`.

## Keep a share

A signature is often asked for days after the key was shared. Write the share, store its 66 bytes as you store a key, and read them again on that day:

```c
unsigned char kept_share[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
if (p521_schnorr_frost_key_share_secret(kept_share, &key_share, NULL) != P521_SCHNORR_OK) {
    /* there is no share here: it was refused, or cleared. Store nothing. */
}
/* Once it is stored: */
p521_schnorr_wipe(kept_share, sizeof(kept_share));
p521_schnorr_frost_key_share_clear(&key_share);

/* The day of the signature, with the same commitment and the same identifier. */
p521_schnorr_frost_group_from_commitment(&group, commitment, 2, NULL);
if (p521_schnorr_frost_key_share_accept(&key_share, &group, 3, kept_share, NULL) != P521_SCHNORR_OK) {
    /* another group, another member, or bytes that have changed */
}
p521_schnorr_wipe(kept_share, sizeof(kept_share));
```

- **Whoever has these bytes signs as this member.** With as many shares as the threshold, they have the key.
- Beside them, keep the public keys of the commitment and the identifier of the member. They are not secret, and the share cannot be read without them. After a creation without a dealer, the commitment is `group_commitment`.
- They are the bytes that a dealer gave, when there was one. After a creation without a dealer, nobody else has them: a member who loses its share has lost it.
- Keep the share, never a nonce: one is drawn for each signature.

## What travels

| | From | Bytes | Secret |
| --- | --- | ---: | --- |
| the commitment | the dealer | 66 for each unit of the threshold | no |
| the share of the key | the dealer | 66, to each member, who keeps it | **yes** |
| a public nonce | each signer | 132 | no |
| a share of the signature | each signer | 66 | no |

## What to know before you use it

- **The dealer is trusted.** For a moment it has the whole key, and nothing can show that it forgot it. The members check that their shares belong together, not that the dealer is honest. [Without a dealer](#a-key-without-a-dealer), nobody has the key.
- **Compare the hash of the group** (`p521_schnorr_frost_group_hash`) between all the members before you use the shares. A dealer who cheats could give each one a commitment of its own.
- **A nonce signs once.** Two shares made with one nonce give the share of the key away. A share of a signature wipes its nonce, even when it is refused, and no function writes a secret nonce as bytes. A copy of a whole machine, taken between the nonce and the share and started again, is a copy of the nonce: do not do that.
- **The signers must be there at the same time.** A secret nonce stays in the memory of a running program, from the first exchange to the second: if one of them stops in between, all start again with new nonces.
- **Fresh random bytes for each nonce**, from your system. They are wiped once used, and bytes that cannot be random are refused.
- **Read the message before you sign.** Whoever asks for the shares chooses it.
- **One signer who does not answer blocks the signature**: start again with another one. A bad share is named by its place, and a new session leaves that signer out.
- **Threshold minus one is the limit.** As many members as the threshold, if they agree, have the key.
- **Losing shares**: with fewer than the threshold left, the key is lost. This module neither renews shares nor adds members.

## A key without a dealer

The members can create the key together: each one deals a key of its own to all, and the key of the group is the sum (Pedersen, 1991). **This part is ours too**: the RFC leaves it out, and no other text defines this one.

What the member 1 of two does, for a threshold of 2:

```c
/* The same for all. context: 32 random bytes that all agreed on, for this creation only. */
p521_schnorr_frost_creation_terms terms = {{0}, 2, 2};
memcpy(terms.context, context, sizeof(terms.context));

/* 1. Two keys of its own, drawn at random. It publishes their public keys, and a proof that it has the first. */
p521_schnorr_secret_key own_keys[2]; /* read with p521_schnorr_secret_key_parse */
p521_schnorr_public_key commitments[2][2]; /* its own public keys, then those of the member 2 */
p521_schnorr_frost_contribution contributions[2] = {{commitments[0], {0}}, {commitments[1], {0}}};
p521_schnorr_frost_prove_possession(contributions[0].possession_proof, &terms, 1, own_keys, auxiliary, NULL);
/* contributions[1].possession_proof: the 131 bytes that came from the member 2 */

/* 2. It checks both contributions, and sends the transcript. */
p521_schnorr_public_key group_commitment[2];
p521_schnorr_frost_creation creation;
p521_schnorr_error_detail detail;
if (p521_schnorr_frost_creation_start(&creation, &terms, contributions, group_commitment, &detail) != P521_SCHNORR_OK) {
    /* detail.index: the place of the member whose contribution is bad */
}
unsigned char transcripts[2 * P521_SCHNORR_FROST_TRANSCRIPT_BYTES];
p521_schnorr_frost_creation_transcript(&creation, &transcripts[0]);

/* 3. It deals a share of its keys to the member 2, in secret, and one to itself. */
unsigned char for_the_other[P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
p521_schnorr_frost_deal_share(for_the_other, own_keys, 2, 2, NULL);
unsigned char dealt_shares[2 * P521_SCHNORR_FROST_SECRET_SHARE_BYTES];
p521_schnorr_frost_deal_share(&dealt_shares[0], own_keys, 2, 1, NULL);

/* 4. With the share and the transcript of the member 2 in their places, it has its share of the key. */
p521_schnorr_frost_key_share key_share;
if (p521_schnorr_frost_creation_finish(&key_share, &creation, 1, dealt_shares, transcripts, &detail) != P521_SCHNORR_OK) {
    /* detail.index: the place of the member who cheated, or who did not see the same thing */
}
/* To sign another day: "Keep a share", above, with group_commitment. */
/* What it drew and what it received give the shares away: nothing of it stays. */
p521_schnorr_wipe(for_the_other, sizeof(for_the_other));
p521_schnorr_wipe(dealt_shares, sizeof(dealt_shares));
p521_schnorr_secret_key_clear(&own_keys[0]);
p521_schnorr_secret_key_clear(&own_keys[1]);
/* The group: p521_schnorr_frost_group_from_commitment(group_commitment, 2) */
```

What it changes, and what it does not:

- **Nobody ever has the key**, if one member at least is honest and forgets what it drew.
- **Send the shares in secret**, each one to its member, by a way that shows who speaks. The library neither encrypts nor sends anything.
- **Each member proves that it has the key it brings.** Without that, the last one to speak could choose a key that takes the others away, and sign alone.
- **All compare the transcripts**, by a way that shows who speaks. Without that, a member could give different contributions to different members. The end of the creation asks for the transcripts of all, and gives no share before they are the same.
- **Do not use the key before every member has said that its creation is finished.** If some have no share, a payment to this key could be lost.
- **One member who cheats or stops makes the creation fail**, and is named when it can be. All start again with another context, and without this member if they choose.
- The last member to speak can still try many keys and keep the one it likes, among those that nobody can guess. It chooses a few bits of the public key, and learns nothing of the secret.

## How far it is proved

FROST has proofs (Komlo and Goldberg, 2020; Bellare and others, CRYPTO 2022), for hashes whose outputs cover all the numbers below n. In our suite, as in the signatures of the draft, the challenge has 256 bits and does not: this is the one requirement of section 6.6 that it does not meet. No proof covers this exact suite. With proofs of possession, FROST and a key created this way have a proof together (Crites, Komlo and Maller, 2021), for their own protocol, not for this one.

## The suite: FROST(P-521, SHAKE256)

`D(L, tag, ...)` is the hash of the [signatures](../README.md), with the profile `bitcoin2050/p521-frost/v1` in the place of `libp521/v6`. "Scalar" is the number of the low 521 bits of 66 bytes, modulo n.

| In the RFC | Here |
| --- | --- |
| Group | P-521. An element is written in 66 bytes, C(P), as a public key; infinity has no bytes and is refused |
| Scalar | 66 bytes, the first one weighing the most; a number not below n is refused, never reduced |
| H1(m) | scalar of `D(66, "rho", m)` |
| H2(m) | the challenge of an ordinary signature: `D(32, "schnorr/challenge", C(R), C(Q), message)`, profile `libp521/v6` |
| H3(m) | scalar of `D(66, "nonce", m)` |
| H4(m) | `D(64, "msg", m)` |
| H5(m) | `D(64, "com", m)` |
| Signature | C(R) and the number z, in 131 bytes, as an ordinary signature |
| Identifiers | numbers from 1 to 65535 |

H2 has no context of its own, so that the ordinary verification accepts the signature: the RFC does the same for Ed25519.

Beside the RFC, the hash of a group is `D(64, "commitment", C(C_0) || C(C_1) || ...)`.

### The key created together

A creation is about `terms`, that is the context (32 bytes), the threshold and the number of members (2 bytes each). The member j draws the numbers `a_j0`, `a_j1`, ..., as many as the threshold t.

```text
C_jk       = a_jk G                                     the commitment of the member j
message    = D(64, "possession", terms || j on 2 bytes || C(C_j0) || C(C_j1) || ...)
proof of j = the ordinary signature of this message by a_j0
transcript = D(64, "transcript", terms || C(C_10) || C(C_11) || ... || proof of 1 || C(C_20) || ... )
share of i = the sum of f_j(i), with f_j(x) = a_j0 + a_j1 x + ...
C_k        = the sum of C_jk, the commitment of the group
```

## How it was checked

- a second version, in Python ([reference_frost.py](../tests/differential/reference_frost.py)), follows the pseudocode of the RFC. With the P-256 suite of the RFC in the place of ours, it gives every value of the vectors of the RFC, appendix E.4 ([check_frost_against_rfc.py](../tests/differential/check_frost_against_rfc.py));
- with our suite, it made the 12 signatures of [tests/data/threshold_signatures.txt](../tests/data/README.md), of 2 to 7 signers, and the 6 keys created together of [tests/data/key_creations.txt](../tests/data/README.md): the C gives the same bytes. The RFC has no vector for P-521: these are ours.
