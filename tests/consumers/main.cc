/* Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org */

/* A C++ program that uses the library as another project would: it makes a key, signs, verifies, and
 * refuses the signature of another message. */
#include <p521_schnorr.h>
#include <p521_schnorr_key_pair.h>
#include <p521_schnorr_status_text.h>

#include <array>
#include <cstdio>
#include <string>

namespace {

using Signature = std::array<unsigned char, P521_SCHNORR_SIGNATURE_BYTES>;

const unsigned char *Bytes(const std::string &text) {
    return reinterpret_cast<const unsigned char *>(text.data());
}

p521_schnorr_status Verify(const p521_schnorr_public_key &public_key, const std::string &message,
                           const Signature &signature) {
    return p521_schnorr_verify(&public_key, Bytes(message), message.size(), signature.data(), signature.size(),
                               nullptr);
}

} // namespace

int main() {
    std::array<unsigned char, P521_SCHNORR_SECRET_KEY_BYTES> secret{};
    secret.back() = 7;
    const std::array<unsigned char, P521_SCHNORR_AUXILIARY_BYTES> auxiliary{};
    const std::string message = "signed by a C++ program";
    p521_schnorr_secret_key secret_key;
    Signature signature{};
    const bool is_signed =
        p521_schnorr_secret_key_parse(&secret_key, secret.data(), secret.size(), nullptr) == P521_SCHNORR_OK &&
        p521_schnorr_sign(&secret_key, Bytes(message), message.size(), auxiliary.data(), signature.data(), nullptr) ==
            P521_SCHNORR_OK;
    if (!is_signed) {
        std::fprintf(stderr, "signing failed\n");
        return 1;
    }
    const p521_schnorr_public_key public_key = *p521_schnorr_secret_key_public_key(&secret_key);
    std::array<unsigned char, P521_SCHNORR_PUBLIC_KEY_BYTES> public_bytes{};
    p521_schnorr_public_key_serialize(&public_key, public_bytes.data());
    if (p521_schnorr_is_key_pair(&secret_key, public_bytes.data(), public_bytes.size()) != 1) {
        std::fprintf(stderr, "a secret key does not go with its own public key\n");
        return 1;
    }
    p521_schnorr_secret_key_clear(&secret_key);
    if (Verify(public_key, message, signature) != P521_SCHNORR_OK) {
        std::fprintf(stderr, "a good signature was refused\n");
        return 1;
    }
    const p521_schnorr_status refusal = Verify(public_key, "another message", signature);
    if (refusal != P521_SCHNORR_EQUATION_FAILS) {
        std::fprintf(stderr, "the signature of another message was not refused\n");
        return 1;
    }
    if (std::string("this is not a signature of this message by this key") != p521_schnorr_status_text(refusal)) {
        std::fprintf(stderr, "the refusal says: %s\n", p521_schnorr_status_text(refusal));
        return 1;
    }
    return 0;
}
