import hashlib
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from scripts import package_board_firmware as packager


class BoardFirmwarePackageTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.output = self.root / "package"

    def build(self, board: str, **changes: str) -> Path:
        path = self.root / f"generic-{board}"
        (path / "bootloader").mkdir(parents=True)
        (path / "partition_table").mkdir()
        cache = {**packager.REQUIRED, "KEYFERRY_BOARD": board, **changes}
        (path / "CMakeCache.txt").write_text(
            "".join(f"{name}:STRING={value}\n" for name, value in cache.items()))
        (path / "bootloader/bootloader.bin").write_bytes(b"\xe9loader")
        (path / "partition_table/partition-table.bin").write_bytes(b"\xaa\x50table")
        application = bytearray(128)
        application[48:53] = b"1.2.3"
        application[80:101] = b"keyferry_hil_endpoint"
        (path / "keyferry_hil_endpoint.bin").write_bytes(application)
        return path

    def test_every_board_is_packaged_with_its_digests(self):
        builds = {board: self.build(board) for board in packager.BOARDS}
        packager.package(builds, self.output)
        manifest = json.loads((self.output / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual({entry["id"] for entry in manifest["boards"]}, set(packager.BOARDS))
        for entry in manifest["boards"]:
            self.assertEqual(entry["version"], "1.2.3")
            for part, name in (("bootloader", "bootloader.bin"), ("partition_table", "partition-table.bin"),
                               ("application", "application.bin")):
                data = (self.output / entry["id"] / name).read_bytes()
                self.assertEqual(entry[f"{part}_sha256"], hashlib.sha256(data).hexdigest())

    def test_a_board_that_memory_cannot_identify_is_packaged_only_by_name(self):
        for board in packager.BOARDS:
            self.build(board)
        for name, arguments in (("default", []), ("named", ["--board", "zectrix_note4"])):
            output = self.root / name
            with patch.object(sys, "argv", ["package", "--builds", str(self.root), "--output", str(output),
                                            *arguments]), redirect_stdout(io.StringIO()):
                self.assertEqual(packager.main(), 0)
            manifest = json.loads((output / "manifest.json").read_text(encoding="utf-8"))
            packaged = {entry["id"] for entry in manifest["boards"]}
            self.assertEqual(packaged, {"zectrix_note4"} if arguments
                             else set(packager.BOARDS) - {"zectrix_note4"})

    def test_builds_that_hold_credentials_or_test_features_are_refused(self):
        board = "m5stack_atoms3_lite"
        for index, changes in enumerate((
            {"KEYFERRY_GENERIC": "OFF"}, {"KEYFERRY_PRIVATE_HEADER": "private.h"},
            {"KEYFERRY_RESOURCE_ONLY": "ON"}, {"KEYFERRY_BOARD": "x4_classic"},
        )):
            with self.subTest(changes=changes):
                path = self.build(board, **changes)
                with self.assertRaisesRegex(ValueError, "not a generic build"):
                    packager.package({board: path}, self.output)
                self.assertFalse(self.output.exists())
                path.rename(self.root / f"refused-{index}")

    def test_a_finished_package_is_never_overwritten(self):
        board = "m5stack_atoms3_lite"
        path = self.build(board)
        packager.package({board: path}, self.output)
        with self.assertRaises(FileExistsError):
            packager.package({board: path}, self.output)


if __name__ == "__main__":
    unittest.main()
