# Copyright (c) 2026 Mounir R'Quiba. MIT license, see LICENSE. https://bitcoin2050.org
"""Writes the vectors of the draft BIP for secp521r1 as the tests read them.

    take_bip_vectors.py <folder bip-schnorr-secp521r1 of the BIP> <output folder>

The source is BitcoinWaystone/bips at commit 32ad551193791e36c4aad572d3f42951129798d9. Its document and auxiliary files
are available under CC0 1.0 or the MIT license, at the choice of whoever uses them: here, MIT. No value is changed. The
number in the name of a line is the index of the vector in the file of the BIP.
"""
import csv
from pathlib import Path
import sys

HEADER = "# Vectors of bip-schnorr-secp521r1, BitcoinWaystone/bips@32ad5511, written by tests/differential/take_bip_vectors.py. See README.md.\n"
# The hash that the default signing of the draft makes its nonce with. A signer that uses another one gives signatures
# that are just as valid, and the library does not make them.
DEFAULT_NONCE_HASH = "xSHA256"


def field(value):
    return value.lower() or "-"


def write(path, names, rows):
    lines = [" ".join([name, *map(field, values)]) + "\n" for name, *values in rows]
    path.write_text(f"{HEADER}# name {' '.join(names)}, in hexadecimal, - for no byte\n" + "".join(lines), encoding="ascii")
    print(f"{path.name}: {len(lines)} lines")


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    source, output = Path(sys.argv[1]), Path(sys.argv[2])
    with open(source / "test-vectors.csv", newline="", encoding="utf8") as file:
        vectors = list(csv.DictReader(file))
    with open(source / "point-test-vectors.csv", newline="", encoding="utf8") as file:
        points = list(csv.DictReader(file))

    signed = [vector for vector in vectors if vector["cXOF"] == DEFAULT_NONCE_HASH]
    write(output / "bip_signatures.txt", ["secret", "auxiliary", "message", "public_key", "signature"],
          [(f"signed-{v['index']}", v["secret key"], v["aux_rand"], v["message"], v["public key"], v["signature"]) for v in signed])
    verified = [vector for vector in vectors if vector["public key"]]
    write(output / "bip_verifications.txt", ["is_valid", "message", "public_key", "signature"],
          [(f"verified-{v['index']}", {"TRUE": "01", "FALSE": "00"}[v["verification result"]], v["message"], v["public key"], v["signature"])
           for v in verified])
    refused = [vector for vector in vectors if not vector["public key"]]
    write(output / "bip_refused_secret_keys.txt", ["secret"], [(f"secret-{v['index']}", v["secret key"]) for v in refused])
    write(output / "bip_points.txt", ["encoding", "x", "y"], [(f"point-{p['index']}", p["encoded point"], p["X"], p["Y"]) for p in points])


if __name__ == "__main__":
    main()
