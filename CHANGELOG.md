# Changelog

Versions follow [semantic versioning](https://semver.org). A new draft of libp521 that changes a key or a signature is a new major version here.

## 1.0.0

First version. Schnorr signatures on the curve P-521, as draft 6 of libp521 writes them, profile `libp521/v6` (Roasbeef/libp521@88cba2909059b9b554085a8a4d6020663c1f728e).

- Read a secret key of 66 random bytes and get its public key: `p521_schnorr_secret_key_parse`, `p521_schnorr_secret_key_public_key`.
- Read and write a public key of 66 bytes: `p521_schnorr_public_key_parse`, `p521_schnorr_public_key_serialize`.
- Sign a message, with 32 fresh random bytes; the signature, 131 bytes, is verified before it is given: `p521_schnorr_sign`.
- Verify a signature, with an exact reason for each refusal: `p521_schnorr_verify`, `p521_schnorr_status`.
- Verify many signatures at once, in memory of yours: `p521_schnorr_verify_batch`, `p521_schnorr_batch_scratch_bytes`.
- Check that a secret key and a public key go together: `p521_schnorr_is_key_pair`, in a header of its own.
- Be told when the processor or the memory failed, instead of being given a wrong key or signature: `P521_SCHNORR_COMPUTATION_FAULT`.
- Say each answer in words: `p521_schnorr_status_text`, in a file of its own.
- Wipe a key, `p521_schnorr_secret_key_clear`, and secret bytes of yours, `p521_schnorr_wipe`.
- Nothing is allocated.
- Built by CMake, and installed with its headers and its package files: `BITCOIN2050_P521_SCHNORR_INSTALL`.
- Build it for a compiler without integers of 128 bits: `BITCOIN2050_P521_SCHNORR_PORTABLE_INT128`.

### Five modules, off by default

Each one has its header and its option of CMake, `BITCOIN2050_P521_SCHNORR_MODULE_TWEAK` and so on.

- Tweak: a key that commits to data, `p521_schnorr_public_key_commit`, in a format of our own.
- Tweak: a key to which a number is added: `p521_schnorr_public_key_add_raw_tweak`.
- Derivation: a tree of keys from one seed, by paths of indexes: `p521_schnorr_extended_secret_key_from_seed`, `p521_schnorr_extended_secret_key_derive`.
- Derivation: watch the normal children with public keys alone: `p521_schnorr_extended_public_key_derive`, `p521_schnorr_public_key_identifier`.
- MuSig2: one ordinary signature made by several keys together, all of them needed: `p521_schnorr_musig_group_from_keys`, `p521_schnorr_musig_combine`.
- MuSig2: nonces drawn before the message or the group is known, and the member who made a signature fail: `p521_schnorr_musig_verify_share`.
- Adaptor: a signature locked to a secret, `p521_schnorr_adaptor_presign`; the secret opens it, `p521_schnorr_adaptor_complete`.
- Adaptor: the finished signature reveals the secret: `p521_schnorr_adaptor_extract`.
- FROST: a key shared by a dealer, and an ordinary signature by enough of its members: `p521_schnorr_frost_deal_share`, `p521_schnorr_frost_combine`.
- FROST: a key made by its members with no dealer: `p521_schnorr_frost_creation_start`, `p521_schnorr_frost_prove_possession`. RFC 9591, our own format.
