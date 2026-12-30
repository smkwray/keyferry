import os
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from scripts import check_x4c_artifacts as checker, x4c_package as package
from scripts.check_x4c_partitions import check

TABLE = check()
APP = b"\xe9" + b"\x00" * 11 + b"\x09\x00"
LOADER = APP + bytes.fromhex(package.sha256(APP)) + bytes.fromhex(package.sha256(TABLE))


class SdkTargetsTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("cmake") and shutil.which("ninja"), "CMake and Ninja required")
    def test_direct_sdk_targets_refuse_before_inert_writer(self):
        denied = ("flash", "app-flash", "encrypted-app-flash", "erase-flash", "erase_flash",
                  "erase-otadata", "erase_otadata", "read-otadata", "read_otadata",
                  "otadata-flash", "dfu", "dfu-list", "dfu-flash", "monitor", "merge-bin")
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            build = source / "build"
            guard = (Path(__file__).resolve().parents[1] / "firmware/x4-classic/deny_sdk_flash.cmake").as_posix()
            (source / "CMakeLists.txt").write_text(f'''cmake_minimum_required(VERSION 3.20)
project(sdk_target_fixture NONE)
include("{guard}")
foreach(target {' '.join(denied)})
    add_custom_target(${{target}} COMMAND "${{CMAKE_COMMAND}}" -E touch "writer-ran")
    add_custom_command(TARGET ${{target}} POST_BUILD COMMAND "${{CMAKE_COMMAND}}" -E touch "writer-ran")
endforeach()
add_dependencies(erase_otadata erase-otadata)
add_custom_target(app COMMAND "${{CMAKE_COMMAND}}" -E echo "offline;image" VERBATIM)
keyferry_x4_disable_sdk_flash()
''', encoding="utf-8")
            subprocess.run(["cmake", "-S", source, "-B", build, "-G", "Ninja"],
                           check=True, capture_output=True, text=True)
            for target in denied:
                with self.subTest(target=target):
                    result = subprocess.run(["cmake", "--build", build, "--target", target],
                                            capture_output=True, text=True)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("X4 Classic SDK flash targets are disabled", result.stdout + result.stderr)
                    self.assertFalse((build / "writer-ran").exists())
            result = subprocess.check_output(["cmake", "--build", build, "--target", "app"], text=True)
            self.assertIn("offline;image", result)
            self.assertEqual(set(checker.ninja_guard(build)), set(denied))


class PackageBuildTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.sdk = self.root / "sdk"
        self.sdk.mkdir()
        self.phy = self.sdk / "phy.c"
        self.phy.write_bytes(b"original source\n")
        git = ["git", "-C", self.sdk, "-c", "user.name=Build Test", "-c", "user.email=build@example.com",
               "-c", "commit.gpgsign=false", "-c", f"core.hooksPath={os.devnull}"]
        for args in (["init"], ["add", "phy.c"], ["commit", "-m", "Fixture source"]):
            subprocess.run([*git, *args], check=True, capture_output=True)
        revision = subprocess.check_output([*git, "rev-parse", "HEAD"], text=True).strip()
        pins = mock.patch.dict(checker.SDK_PINS, {
            "6.0.3": (revision, b"v6.0.3\n"), "5.5.5": (revision, None),
        })
        pins.start()
        self.addCleanup(pins.stop)
        self.loader_sdk = self.root / "loader-sdk"
        shutil.copytree(self.sdk, self.loader_sdk)
        self.output = self.root / "package"
        self.output.mkdir()
        self.reader = self.root / "reader.elf"
        for name, blob in {"app/keyferry_hil_endpoint.bin": APP, "app/partition_table/partition-table.bin": TABLE,
                           "loader/partition_table/partition-table.bin": TABLE,
                           "loader/bootloader/bootloader.bin": LOADER}.items():
            path = self.root / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(blob)
        self.write_build_metadata()

    def write_build_metadata(self):
        for stage, version, sdk in (("app", "6.0.3", self.sdk), ("loader", "5.5.5", self.loader_sdk)):
            state = checker.idf_source_state(sdk, version)
            (self.root / stage / "project_description.json").write_text(
                json.dumps({"idf_path": str(sdk)}), encoding="utf-8")
            (self.root / f"{stage}-tools.json").write_text(json.dumps({
                **state, "esp_idf": version, "compiler": "compiler", "python": "python", "nm": "nm",
            }), encoding="utf-8")

    def assemble(self):
        with mock.patch("sys.argv", ["x4c_package", str(self.root), str(self.output), "0" * 40,
                                     "--reader-elf", str(self.reader)]), \
                mock.patch.object(package.shutil, "which", return_value="host-cc"):
            package.main()

    def test_package_rejects_sdk_or_rtc_failure_before_assembly(self):
        with mock.patch.object(checker, "sdk_guard", side_effect=SystemExit("unsafe SDK target")):
            with self.assertRaisesRegex(SystemExit, "unsafe SDK target"):
                self.assemble()
        self.assertEqual(list(self.output.iterdir()), [])

        record = {"s_bootloader_retain_mem": (0x600FFFF0, 16)}
        reader = {**record, "s_rtc_timer_retain_mem": (0x600FFFD8, 24)}
        app = {**record, "s_rtc_timer_retain_mem": (0x600FFFD0, 24)}
        loader = {"kf_rtc_boot_record_start": (0x600FFFF0, 0),
                  "kf_rtc_boot_record_end": (0x60100000, 0)}
        with mock.patch.object(checker, "sdk_guard", return_value=self.sdk), \
                mock.patch.object(checker, "wrapper_guard"), \
                mock.patch.object(checker, "symbols", side_effect=[app, loader, reader]):
            with self.assertRaisesRegex(SystemExit, "RTC timer does not match"):
                self.assemble()
        self.assertEqual(list(self.output.iterdir()), [])

    def test_only_pinned_sdk_and_exact_marker_qualify(self):
        pristine = checker.idf_source_state(self.sdk, "6.0.3")
        self.phy.write_bytes(b"modified source\n")
        with mock.patch.object(package, "verify_builds") as verify:
            with self.assertRaisesRegex(ValueError, "unapproved source change"):
                self.assemble()
            verify.assert_not_called()
        self.assertEqual(list(self.output.iterdir()), [])

        self.phy.write_bytes(b"original source\n")
        marker = self.sdk / "version.txt"
        marker.write_bytes(b"v6.0.3\r\n")
        with self.assertRaisesRegex(ValueError, "unapproved source change"):
            self.write_build_metadata()
        marker.write_bytes(b"v6.0.3\n")
        with self.assertRaisesRegex(ValueError, "source changed after the app build"):
            self.assemble()
        self.write_build_metadata()
        with mock.patch.object(package, "verify_builds") as verify:
            self.assemble()
            verify.assert_called_once()
        manifest, _ = package.read_package(self.output)
        provenance = manifest["artifacts"]["app"]["toolchain"]
        self.assertEqual(provenance["idf_commit"], pristine["idf_commit"])
        self.assertEqual(provenance["idf_dirty_sha256"], package.sha256(b"v6.0.3\n"))
        self.assertNotIn("python", provenance)
        for key in ("idf_commit", "idf_dirty_sha256"):
            with self.subTest(key=key):
                original, provenance[key] = provenance[key], "0" * 64
                (self.output / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "unexpected app manifest entry"):
                    package.read_package(self.output)
                provenance[key] = original
