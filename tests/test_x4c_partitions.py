import tempfile
import unittest
from pathlib import Path

from scripts import check_x4c_partitions as partitions


class X4ClassicPartitionTests(unittest.TestCase):
    def test_reader_entries_are_byte_identical(self):
        stock = partitions.encode(partitions.REFERENCE)
        derivative = partitions.check()
        self.assertEqual(derivative[:128], stock[:128])
        self.assertEqual(derivative[288:320], stock[160:192])
        self.assertEqual(len(derivative), 0xC00)

    def test_only_reference_table_or_sector_is_admitted(self):
        stock = partitions.encode(partitions.REFERENCE)
        with tempfile.TemporaryDirectory() as folder:
            reference = Path(folder) / "reference.bin"
            for raw in (stock, stock.ljust(0x1000, b"\xff")):
                with self.subTest(length=len(raw)):
                    reference.write_bytes(raw)
                    partitions.check(reference=reference)
            oem = list(partitions.REFERENCE)
            oem[2] = ("app0", 0, 0x10, 0x10000, 0x7E0000, 0)
            oem[3] = ("app1", 0, 0x11, 0x7F0000, 0x7E0000, 0)
            oem[4] = ("spiffs", 1, 0x82, 0xFD0000, 0x20000, 0)
            for raw in (partitions.encode(oem), bytes(0x1000), stock[:160], partitions.check()):
                with self.subTest(length=len(raw)):
                    reference.write_bytes(raw)
                    with self.assertRaisesRegex(ValueError, "unsupported reference"):
                        partitions.check(reference=reference)

    def test_derivative_rejects_misalignment_overlap_bad_labels_and_moved_reader_data(self):
        csv = partitions.TABLE.read_text(encoding="utf-8")
        changes = {
            "wrong subtype": ("app,  test", "app,  ota_1"),
            "misaligned app": ("0xDB0000", "0xDB1000"),
            "out of bounds": ("0xFF0000, 0x10000", "0xFF0000, 0x11000"),
            "overlap": ("0xFB4000", "0xFB0000"),
            "duplicate name": ("kf_cfg_b", "kf_cfg_a"),
            "substituted name": ("keyferry", "other"),
            "moved reader NVS": ("0x9000,   0x5000", "0xA000,   0x4000"),
            "changed reader cache geometry": ("0x120000", "0x110000"),
        }
        with tempfile.TemporaryDirectory() as folder:
            derivative = Path(folder) / "derivative.csv"
            for case, (original, modified) in changes.items():
                with self.subTest(case=case):
                    self.assertIn(original, csv)
                    derivative.write_text(csv.replace(original, modified, 1), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        partitions.check(derivative)


if __name__ == "__main__":
    unittest.main()
