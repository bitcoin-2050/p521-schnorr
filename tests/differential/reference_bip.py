# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""The format of the draft BIP for secp521r1 written a second time, from its text, on the curve of reference.py.

Source: bip-schnorr-secp521r1.md of BitcoinWaystone/bips, at commit 32ad551193791e36c4aad572d3f42951129798d9. Like
reference.py, it is slow, not constant-time, and must never sign for real.
"""
import hashlib

import reference
from reference import G, N, P, Refusal, add, multiply

LOW_BYTES = 65
NUMBER_BYTES = 66
SIGNATURE_BYTES = 131
CONTAINS_A_POINT, CONTAINS_A_NUMBER = 8, 16


def tagged_hash(name, data):
    tag = hashlib.sha256(name.encode()).digest()
    return hashlib.sha256(tag + tag + data).digest()


def expand(name, data, length):
    """xSHA256."""
    prefixed = len(data).to_bytes(4, "big") + data
    blocks = [tagged_hash(name, prefixed + counter.to_bytes(4, "big")) for counter in range((length + 31) // 32)]
    return b"".join(blocks)[:length]


def split_number(number):
    """The bit 520 of a number, and its 65 low bytes."""
    return number >> 520, (number & ((1 << 520) - 1)).to_bytes(LOW_BYTES, "big")


def encode_point(point):
    high_bit, low_bytes = split_number(point[0])
    return bytes([CONTAINS_A_POINT + 2 * (point[1] & 1) + high_bit]) + low_bytes


def encode_number(number):
    high_bit, low_bytes = split_number(number)
    return bytes([CONTAINS_A_NUMBER + 4 * high_bit]) + low_bytes


def encode_signature(nonce_point, response):
    point, number = encode_point(nonce_point), encode_number(response)
    return bytes([point[0] + number[0]]) + point[1:] + number[1:]


def decode_point(encoding, names):
    """`names` are the refusals of the first byte, of a coordinate too large and of a point off the curve."""
    if not CONTAINS_A_POINT <= encoding[0] < CONTAINS_A_POINT + 4:
        raise Refusal(names[0])
    x_coordinate = ((encoding[0] & 1) << 520) + int.from_bytes(encoding[1:], "big")
    if x_coordinate >= P:
        raise Refusal(names[1])
    square = (pow(x_coordinate, 3, P) + reference.A * x_coordinate + reference.B) % P
    y_coordinate = pow(square, (P + 1) // 4, P)
    if y_coordinate * y_coordinate % P != square:
        raise Refusal(names[2])
    is_odd = (encoding[0] >> 1) & 1
    return x_coordinate, y_coordinate if y_coordinate & 1 == is_odd else P - y_coordinate


def decode_public_key(encoding):
    if len(encoding) != NUMBER_BYTES:
        raise Refusal("PUBLIC_KEY_WRONG_LENGTH")
    return decode_point(encoding, ("PUBLIC_KEY_RESERVED_BITS_SET", "PUBLIC_KEY_COORDINATE_NOT_BELOW_PRIME", "PUBLIC_KEY_NOT_ON_CURVE"))


def decode_secret_key(encoding):
    if len(encoding) != NUMBER_BYTES:
        raise Refusal("SECRET_KEY_WRONG_LENGTH")
    if encoding[0] not in (CONTAINS_A_NUMBER, CONTAINS_A_NUMBER + 4):
        raise Refusal("SECRET_KEY_WRONG_FIRST_BYTE")
    secret = ((encoding[0] >> 2 & 1) << 520) + int.from_bytes(encoding[1:], "big")
    if secret >= N:
        raise Refusal("SECRET_KEY_NOT_BELOW_ORDER")
    if secret == 0:
        raise Refusal("SECRET_KEY_ZERO")
    return secret


def public_key_of(secret_key):
    return encode_point(multiply(decode_secret_key(secret_key), G))


def challenge(nonce_point, public_key, message):
    return int.from_bytes(tagged_hash("secp521r1-schnorr/challenge", encode_point(nonce_point) + public_key + message), "big")


def sign(secret_key, auxiliary, message):
    secret = decode_secret_key(secret_key)
    public_key = public_key_of(secret_key)
    mask = expand("secp521r1-schnorr/aux", auxiliary + public_key, NUMBER_BYTES)
    masked = bytes(left ^ right for left, right in zip(secret.to_bytes(NUMBER_BYTES, "big"), mask))
    nonce = int.from_bytes(expand("secp521r1-schnorr/nonce", masked + public_key + message, NUMBER_BYTES), "big") % 2**521
    if nonce == 0 or nonce >= N:
        raise Refusal("SIGN_NONCE_IS_ZERO")
    nonce_point = multiply(nonce, G)
    return encode_signature(nonce_point, (nonce + challenge(nonce_point, public_key, message) * secret) % N)


def verify(public_key, message, signature):
    """Raises the refusal that the library must give, the cheapest check first as it does."""
    key_point = decode_public_key(public_key)
    if len(signature) != SIGNATURE_BYTES:
        raise Refusal("SIGNATURE_WRONG_LENGTH")
    if signature[0] & ~7 != CONTAINS_A_POINT + CONTAINS_A_NUMBER:
        raise Refusal("SIGNATURE_RESERVED_BITS_SET")
    names = ("SIGNATURE_RESERVED_BITS_SET", "NONCE_COORDINATE_NOT_BELOW_PRIME", "NONCE_NOT_ON_CURVE")
    response = ((signature[0] >> 2 & 1) << 520) + int.from_bytes(signature[NUMBER_BYTES:], "big")
    x_coordinate = ((signature[0] & 1) << 520) + int.from_bytes(signature[1:NUMBER_BYTES], "big")
    if x_coordinate < P and response >= N:
        raise Refusal("RESPONSE_NOT_BELOW_ORDER")
    nonce_point = decode_point(bytes([signature[0] & 11]) + signature[1:NUMBER_BYTES], names)
    if multiply(response, G) != add(nonce_point, multiply(challenge(nonce_point, public_key, message), key_point)):
        raise Refusal("EQUATION_FAILS")
