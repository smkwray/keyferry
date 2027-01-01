#!/usr/bin/env python3
"""Create NOTE4 update keys or sign one application image (DECK.md)."""

import argparse
import hashlib
import os
import struct
import time
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils


def generate(private, public):
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                            serialization.NoEncryption())
    with os.fdopen(os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600),
                   "wb") as out:
        out.write(pem)
    with public.open("xb") as out:
        out.write(key.public_key().public_bytes(serialization.Encoding.X962,
                                                serialization.PublicFormat.UncompressedPoint))


def sign(private, image, output):
    key = serialization.load_pem_private_key(private.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("expected a P-256 private key")
    data = image.read_bytes()
    if not 0 < len(data) <= 4 << 20 or data[0] != 0xE9 or data[12:14] != b"\x09\x00" or b"zectrix_note4" not in data:
        raise ValueError("expected a NOTE4 application image of at most 4 MiB")
    header = struct.pack("<4sIQ32s32s", b"NKU1", len(data), int(time.time()), b"zectrix_note4",
                         hashlib.sha256(data).digest())
    r, s = utils.decode_dss_signature(key.sign(header, ec.ECDSA(hashes.SHA256())))
    with output.open("xb") as out:
        out.write(header + r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        out.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(required=True)
    create = actions.add_parser("generate", help="create a private PEM and a raw public key")
    create.add_argument("private", type=Path)
    create.add_argument("public", type=Path)
    create.set_defaults(run=generate)
    update = actions.add_parser("sign", help="write a signed update from an application .bin")
    update.add_argument("private", type=Path)
    update.add_argument("image", type=Path)
    update.add_argument("output", type=Path)
    update.set_defaults(run=sign)
    args = vars(parser.parse_args())
    try:
        args.pop("run")(**args)
    except (OSError, ValueError, TypeError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    main()
