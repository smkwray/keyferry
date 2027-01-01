"""Check the NOTE4 signing tool against the wire format, with temporary keys only."""

import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import sign_note4


class SigningTest(unittest.TestCase):
    def test_signed_file(self):
        with tempfile.TemporaryDirectory() as directory:
            private, public, image, output = (Path(directory) / name for name in ("key", "point", "app", "update"))
            sign_note4.generate(private, public)
            with self.assertRaises(FileExistsError):
                sign_note4.generate(private, public)
            point = public.read_bytes()
            self.assertEqual((len(point), point[0]), (65, 4))
            key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
            app = b"\xe9" + bytes(11) + b"\x09\x00" + bytes(4000)
            image.write_bytes(app)
            with self.assertRaises(ValueError):
                sign_note4.sign(private, image, output)
            app += b"zectrix_note4"
            image.write_bytes(app)
            with patch("time.time", return_value=1800000000):
                sign_note4.sign(private, image, output)
            data = output.read_bytes()
            self.assertEqual(data[:16], b"NKU1" + struct.pack("<IQ", len(app), 1800000000))
            self.assertEqual(data[16:48], b"zectrix_note4" + bytes(19))
            self.assertEqual(data[48:80], hashlib.sha256(app).digest())
            self.assertEqual(data[144:], app)
            signature = utils.encode_dss_signature(int.from_bytes(data[80:112], "big"),
                                                   int.from_bytes(data[112:144], "big"))
            key.verify(signature, data[:80], ec.ECDSA(hashes.SHA256()))
            with self.assertRaises(InvalidSignature):
                key.verify(signature, b"X" + data[1:80], ec.ECDSA(hashes.SHA256()))


if __name__ == "__main__":
    unittest.main()
