# The format of the draft BIP

The same signatures in another format: that of "Schnorr Signatures for secp521r1", a draft BIP for Bitcoin. Off by default:

```sh
cc -std=c99 -O2 -Iinclude -DP521_SCHNORR_MODULE_BIP -c src/p521_schnorr.c
```

or `-DBITCOIN2050_P521_SCHNORR_MODULE_BIP=ON` with CMake. The functions are in [p521_schnorr_bip.h](../include/p521_schnorr_bip.h).

```c
/* 66 bytes: 0x10 or 0x14, then 65 random bytes. */
p521_schnorr_secret_key secret_key;
if (p521_schnorr_bip_secret_key_parse(&secret_key, secret_bytes, 66, NULL) != P521_SCHNORR_OK) {
    /* draw other bytes */
}
unsigned char public_bytes[66];
p521_schnorr_bip_public_key_serialize(p521_schnorr_secret_key_public_key(&secret_key), public_bytes);

unsigned char signature[131];
p521_schnorr_bip_sign(&secret_key, message, message_length, fresh_32_bytes, signature, NULL);
p521_schnorr_secret_key_clear(&secret_key);

/* The other side has the 66 bytes of the public key. */
p521_schnorr_public_key public_key;
if (p521_schnorr_bip_public_key_parse(&public_key, public_bytes, 66, NULL) != P521_SCHNORR_OK ||
    p521_schnorr_bip_verify(&public_key, message, message_length, signature, 131, NULL) != P521_SCHNORR_OK) {
    /* not a signature of this message by this key */
}
```

## Which format to take

Take this one if you follow the BIP. Take that of [p521_schnorr.h](../include/p521_schnorr.h), the default one, for everything else: the other modules are made for it, and so is the batch.

**The BIP is a draft, and says itself that it may still change in incompatible ways.** This is its text at commit [`32ad5511`](https://github.com/BitcoinWaystone/bips/blob/32ad551193791e36c4aad572d3f42951129798d9/bip-schnorr-secp521r1.md).

## What differs

The curve, the equation `s G = R + e P` and the sizes are the same. The first bytes and the hashes are not:

| | libp521, draft 6 | the draft BIP |
| --- | --- | --- |
| first byte of a public key | `y000000x` | `000010yx` |
| first byte of a secret key | `0000000d` | `00010d00` |
| first byte of a signature | `y00000sx` | `00011syx` |
| the challenge, the mask, the nonce | SHAKE256 | SHA-256, with tags |

In a first byte, `x`, `s` and `d` are the bit 520 of each number, and `y` the parity of the point. Neither format accepts a signature of the other one. Use one key with one format only.

## How it was checked

- the 103 vectors of the BIP and its 13 points: the same answers, and the same bytes for the 22 that its default signing makes;
- its own reference in Python, on drawn cases: the same 1,478 signatures, and the same answer on 5,912 signatures, good and damaged;
- a second version, in Python, written from the text of the BIP: [tests/differential/reference_bip.py](../tests/differential/reference_bip.py);
- 13 faults planted in its code one at a time, all caught, and so are its 10 wipes of secrets, taken out one at a time;
- its secrets looked for in the stack, in the registers and, on 64-bit ARM and x86-64, in the jumps and the addresses of the machine code.

The machine proof of the library is about the default format. This one has none yet. It reads and computes points and numbers with the functions that are proved; SHA-256, the first bytes and the way they are put together are tested.
