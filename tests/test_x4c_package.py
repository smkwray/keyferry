"""Exercise the offline package plan against 16 MiB NOR flash images."""

import copy
import hashlib
import importlib.util
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from functools import reduce
from operator import xor
from zlib import crc32

from scripts.check_x4c_partitions import FLASH_SIZE, REFERENCE, SECTOR_SIZE, TABLE_SIZE, check, encode
from scripts.x4c_package import assemble, read_package, sha256
from scripts.x4c_plan import (
    CARVED_END, CARVED_START, CLEAR_FUSES, PARTS, PRIVATE_PARTS, STOCK_TABLE, TABLE_OFFSET,
    Write, install_plan, preserved_hashes, protect_reader, restore_plans,
    validate_stock, verify_backup,
)

HEADER = {"chip_id": 9, "flash_mode": 2, "flash_speed_code": 15, "flash_size_code": 4,
          "min_chip_rev": 0, "max_chip_rev": 99}


def image(tag, *, bootloader=False, embedded=b""):
    header = bytearray(24)
    struct.pack_into("<BBBBI", header, 0, 0xE9, 1, 2, 0x4F, 0x40378000)
    struct.pack_into("<HBHH", header, 12, 9, 0, 0, 99)
    header[-1] = 1
    body = bytearray(0x2900)
    if bootloader:
        body[0] = 0x50
        body[8:14] = b"v5.5.5"
    else:
        struct.pack_into("<I", body, 0, 0xABCD5432)
        body[16:16 + len(tag)] = tag
    body[256:256 + len(tag)] = tag
    body[512:512 + len(embedded)] = embedded
    body[-4:] = b"tail"
    result = header + struct.pack("<II", 0x3FC90000, len(body)) + body
    result += b"\x00" * ((15 - len(result)) % 16) + bytes([reduce(xor, body, 0xEF)])
    return bytes(result + hashlib.sha256(result).digest())


STOCK_LOADER = image(b"stock", bootloader=True)
READER_A = image(b"2.0.0")
READER_B = image(b"2.1.0")
APP = image(b"board-five")
TABLE = check()
LOADER = image(b"selector", bootloader=True, embedded=hashlib.sha256(APP).digest()
               + hashlib.sha256(TABLE).digest())
BLOBS = {"app": APP, "loader": LOADER, "table": TABLE}
PROFILES = {"readers": {sha256(READER_A): "2.0.0", sha256(READER_B): "2.1.0"},
            "loader_digest": sha256(STOCK_LOADER)}
OEM_TABLE = encode(REFERENCE[:2] + (
    ("app0", 0, 0x10, 0x10000, 0x7E0000, 0),
    ("app1", 0, 0x11, 0x7F0000, 0x7E0000, 0),
    ("spiffs", 1, 0x82, 0xFD0000, 0x14000, 0),
    ("coredump", 1, 3, 0xFE4000, 0x1C000, 0),
)).ljust(SECTOR_SIZE, b"\xff")


def ota_record(sequence, state, corrupt=False):
    first = struct.pack("<I", sequence)
    return first + b"\xff" * 20 + struct.pack("<II", state, crc32(first, 0xFFFFFFFF) ^ int(corrupt))


def put(flash, offset, data):
    flash[offset:offset + len(data)] = data


def fixture(active=0, state=2, *, corrupt=False, empty=False, oem=False, second=READER_B):
    flash = bytearray(b"\xff") * FLASH_SIZE
    put(flash, 0, STOCK_LOADER)
    put(flash, TABLE_OFFSET, OEM_TABLE if oem else STOCK_TABLE)
    put(flash, PARTS["nvs"][0], b"calibration-fixture")
    put(flash, PARTS["spiffs"][0], b"reader-cache-fixture")
    put(flash, PARTS["coredump"][0], b"crash-fixture")
    put(flash, CARVED_START, b"\xa5" * (CARVED_END - CARVED_START))
    put(flash, PARTS["app0"][0], READER_A)
    put(flash, 0x7F0000 if oem else PARTS["app1"][0], second)
    if not empty:
        put(flash, PARTS["otadata"][0], ota_record(active + 1, state, corrupt))
    return bytes(flash)


def receipt_for(stock):
    return {
        "schema": "keyferry.x4-first-session.v1", "capture_status": "complete",
        "unavailable_observations": [], "sha256_match": True,
        "dumps": [{"file": name, "size_bytes": FLASH_SIZE, "sha256": sha256(stock)}
                  for name in ("stock-a.bin", "stock-b.bin")],
        "identity": {
            "chip-id": {"chip": "ESP32-S3", "chip_id": 9, "rom_usb_serial_jtag": True,
                        "description": "ESP32-S3 (QFN56) (revision v0.2)"},
            "flash-id": {"size_bytes": FLASH_SIZE, "manufacturer_id": "0x01", "device_id": "0x0218"},
            "read-mac": "02:00:00:00:00:01",
        },
        "security": {
            "contradictions": [], "stock_usb_observation": "serial", "native_usb_rom_observed": True,
            "secure_boot": False, "flash_encryption": False, "secure_download": False,
            "usb_serial_rom_restricted": False, "usb_otg_rom_restricted": False,
            "rom_security_info": {"chip_id": 9, "rom_secure_download": False, "flash_crypt_cnt": 0,
                                  "parsed_flags": dict.fromkeys(
                                      ("SECURE_BOOT_EN", "SECURE_DOWNLOAD_ENABLE", "DIS_USB"), False)},
            "efuse_summary": {name: {"value": 0, "readable": True} for name in CLEAR_FUSES},
        },
    }


def apply(flash, operations, interruption=None):
    result = bytearray(flash)
    for op in operations:
        put(result, op.offset, b"\xff" * op.erase_length)
        if op.erase_only:
            continue
        for relative in range(0, op.erase_length, SECTOR_SIZE):
            start = op.offset + relative
            chunk = op.data[relative:relative + SECTOR_SIZE]
            if interruption and interruption[:2] == (op.name, start):
                put(result, start, chunk[:interruption[2]])
                return result
            put(result, start, chunk)
    return result


def load_kit():
    path = os.environ.get("KEYFERRY_X4C_METADATA")
    if not path:
        return None
    spec = importlib.util.spec_from_file_location("x4_first_session_metadata", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


KIT = load_kit()
SELECTOR = os.environ.get("KEYFERRY_X4C_SELECTOR")


class PackageTest(unittest.TestCase):
    def test_round_trip_manifest_and_hash_mismatch(self):
        with tempfile.TemporaryDirectory() as scratch_name:
            scratch = Path(scratch_name)
            output = scratch / "package"
            output.mkdir()
            for relative, data in {
                "app/keyferry_hil_endpoint.bin": APP, "loader/bootloader/bootloader.bin": LOADER,
                "app/partition_table/partition-table.bin": TABLE,
                "loader/partition_table/partition-table.bin": TABLE,
                "app-tools.json": b'{"esp_idf":"6.0.3"}', "loader-tools.json": b'{"esp_idf":"5.5.5"}',
            }.items():
                path = scratch / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            assemble(scratch, output, "0" * 40)
            manifest, blobs = read_package(output)
            self.assertEqual(manifest["install_image_sha256"], sha256(APP))
            self.assertEqual(blobs, BLOBS)
            (output / "keyferry.bin").write_bytes(APP + b"extra")
            with self.assertRaisesRegex(ValueError, "match the manifest"):
                read_package(output)

    def test_changed_app_or_table_and_oversize_are_refused(self):
        for role, data in (("app", image(b"substituted")), ("table", bytes(TABLE_SIZE)),
                           ("loader", LOADER.ljust(TABLE_OFFSET + 1, b"\xff"))):
            with self.subTest(role=role), self.assertRaises(ValueError):
                install_plan(BLOBS | {role: data})

    def test_only_allowed_writes_and_sector_erase_ranges(self):
        writes = install_plan(BLOBS)
        self.assertEqual([op.name for op in writes],
                         ["keyferry", *PRIVATE_PARTS, "loader", "table"])
        for op in writes:
            with self.subTest(operation=op.name):
                self.assertEqual(op.describe()["sha256"], sha256(op.data))
                self.assertEqual(op.offset % SECTOR_SIZE, 0)
                self.assertEqual(op.erase_length % SECTOR_SIZE, 0)
                self.assertGreaterEqual(op.erase_length, len(op.data))
        self.assertEqual(writes[-2].erase_length, TABLE_OFFSET)
        self.assertEqual(writes[-1].erase_length, SECTOR_SIZE)
        for name in ("nvs", "otadata", "app0", "app1", "spiffs", "coredump"):
            with self.subTest(partition=name), self.assertRaisesRegex(ValueError, "unsafe"):
                protect_reader((Write("overlap", PARTS[name][0] - SECTOR_SIZE, bytes(SECTOR_SIZE + 1)),))

    def test_matching_dual_reads_and_identity(self):
        stock = fixture()
        receipt = receipt_for(stock)
        self.assertEqual(verify_backup(receipt, stock, stock), 2)
        other = stock[:-1] + b"\x00"
        for second in (stock[:-1], other):
            with self.assertRaises(ValueError):
                verify_backup(receipt, stock, second)
        bad = copy.deepcopy(receipt)
        bad["dumps"][1]["sha256"] = sha256(other)
        with self.assertRaisesRegex(ValueError, "receipt hashes"):
            verify_backup(bad, stock, stock)

    def test_wrong_chip_or_flash_size(self):
        stock = fixture()
        for group, key, value in (("chip-id", "chip_id", 5), ("flash-id", "size_bytes", FLASH_SIZE // 2)):
            receipt = receipt_for(stock)
            receipt["identity"][group][key] = value
            with self.assertRaisesRegex(ValueError, "ESP32-S3"):
                verify_backup(receipt, stock, stock)

    def test_unknown_or_locked_security_posture(self):
        stock = fixture()
        for field, value in (
            ("secure_boot", True), ("flash_encryption", None), ("secure_download", True),
            ("usb_serial_rom_restricted", None), ("stock_usb_observation", "msc-only"),
            ("stock_usb_observation", "unknown"), ("contradictions", ["fuse mismatch"]),
        ):
            with self.subTest(field=field, value=value):
                receipt = receipt_for(stock)
                receipt["security"][field] = value
                with self.assertRaisesRegex(ValueError, "security posture"):
                    verify_backup(receipt, stock, stock)
        receipt = receipt_for(stock)
        receipt["security"]["efuse_summary"]["SECURE_VERSION"]["readable"] = False
        with self.assertRaisesRegex(ValueError, "security posture"):
            verify_backup(receipt, stock, stock)

    def test_install_preserves_reader_regions_byte_for_byte(self):
        for slot in (0, 1):
            with self.subTest(slot=slot):
                stock = fixture(slot)
                writes = install_plan(BLOBS)
                installed = apply(stock, writes)
                self.assertEqual(preserved_hashes(stock), preserved_hashes(installed))
                for name in ("nvs", "otadata", "app0", "app1", "spiffs", "coredump"):
                    offset, count = PARTS[name]
                    self.assertEqual(installed[offset:offset + count], stock[offset:offset + count])
                last_end = 0
                for op in sorted(writes, key=lambda op: op.offset):
                    self.assertEqual(installed[last_end:op.offset], stock[last_end:op.offset])
                    self.assertEqual(installed[op.offset:op.offset + len(op.data)], op.data)
                    last_end = op.offset + op.erase_length
                self.assertEqual(installed[last_end:], stock[last_end:])

    def test_full_and_partial_restore(self):
        stock = fixture(1)
        installed = apply(stock, install_plan(BLOBS))
        put(installed, PARTS["kf_cfg_a"][0], b"private-config-marker")
        put(installed, PARTS["kf_nvs"][0], b"private-nvs-marker")
        decommission, full, partial = restore_plans(stock)
        cleared = apply(installed, (decommission,))
        self.assertEqual(cleared[CARVED_START:CARVED_END], b"\xff" * decommission.erase_length)
        self.assertEqual(cleared[TABLE_OFFSET:TABLE_OFFSET + TABLE_SIZE], TABLE)
        self.assertEqual(apply(cleared, (full,)), stock)
        self.assertEqual(apply(cleared, partial), stock)
        put(cleared, PARTS["nvs"][0], b"changed-reader-calibration")
        removed = apply(cleared, partial)
        self.assertEqual(preserved_hashes(cleared), preserved_hashes(removed))
        self.assertNotEqual(removed, stock)
        with self.assertRaisesRegex(ValueError, "original full reference dump"):
            restore_plans(fixture(oem=True))


@unittest.skipUnless(KIT, "set KEYFERRY_X4C_METADATA to the first-session flash parser")
class KitSimulationTest(unittest.TestCase):
    selector_cases = 0

    @classmethod
    def tearDownClass(cls):
        if SELECTOR:
            print(f"X4 Classic flash snapshots checked with native selector: {cls.selector_cases}")

    def stock(self, flash):
        analysis = KIT.analyze_flash(flash)
        validate_stock(flash, analysis, revision=2, **PROFILES)
        return analysis

    def boot(self, flash, chord=True):
        table = KIT.partition_table(flash)
        loader = KIT.image_metadata(flash[:TABLE_OFFSET], bootloader=True)
        if table["status"] != "valid" or loader["status"] != "valid":
            return "rom-recovery"
        ota = KIT.ota_metadata(flash, table["entries"])
        selected = ota["selected_slot"]
        # A surviving PENDING record is aborted before stock selects the fallback.
        pending = any(row["eligible"] and row["state"] == "pending_verify" for row in ota["sectors"])
        if pending:
            remaining = [row for row in ota["sectors"] if row["eligible"] and row["state"] != "pending_verify"]
            highest = max(remaining, key=lambda row: row["sequence"], default={"slot": 0})
            selected = f"ota_{highest['slot']}"
        if loader["image_sha256"] == sha256(LOADER) and SELECTOR:
            records = [flash[pos:pos + 32].hex() for pos in
                       (PARTS["otadata"][0], PARTS["otadata"][0] + SECTOR_SIZE)]
            recognized = flash[TABLE_OFFSET:TABLE_OFFSET + TABLE_SIZE] == TABLE
            candidate = flash[CARVED_START:CARVED_START + len(APP)]
            match = sha256(candidate) == sha256(APP) and KIT.image_metadata(candidate)["status"] == "valid"
            result = subprocess.check_output(
                [SELECTOR, "--simulate-flash", "derivative" if recognized else "other",
                 "match" if match else "wrong", "chord" if chord else "ordinary", *records], text=True,
            ).strip()
            type(self).selector_cases += 1
            if result == "keyferry":
                return result
        return selected or "rom-recovery"

    def test_reference_slots_and_erased_ota(self):
        for slot, empty in ((0, False), (1, False), (0, True)):
            with self.subTest(slot=slot, empty=empty):
                stock = fixture(slot, empty=empty)
                self.assertEqual(self.stock(stock)["otadata"]["selected_slot"], f"ota_{slot}")
                flash = apply(stock, install_plan(BLOBS))
                self.assertEqual(self.boot(flash, chord=False), f"ota_{slot}")
                self.assertEqual(self.boot(flash), "keyferry" if SELECTOR and not empty else f"ota_{slot}")

    def test_oem_pending_new_corrupt_and_older_fallback_refused(self):
        for stock, reason in (
            (fixture(oem=True), "reference table"),
            (fixture(1, state=1), "pending verification"),
            (fixture(1, state=0), "has not booted"),
            (fixture(corrupt=True), "degraded or ambiguous"),
            (fixture(second=image(b"1.9.0")), "qualified baseline"),
        ):
            with self.subTest(reason=reason), self.assertRaisesRegex(ValueError, reason):
                self.stock(stock)

    def test_reader_trial_then_confirm_and_rollback(self):
        installed = apply(fixture(), install_plan(BLOBS))
        future_reader = image(b"later-reader")
        # The stock updaters share the inactive OTA slot and OTA record geometry.
        flash = apply(installed, (Write("reader-update", PARTS["app1"][0], future_reader),))
        second = PARTS["otadata"][0] + SECTOR_SIZE
        for state, expected in ((0, "ota_1"), (1, "ota_0"), (2, "keyferry" if SELECTOR else "ota_1"),
                                (4, "keyferry" if SELECTOR else "ota_0")):
            with self.subTest(state=state):
                put(flash, second, ota_record(2, state))
                self.assertEqual(self.boot(flash), expected)
                self.assertEqual(flash[CARVED_START:], installed[CARVED_START:])
                self.assertEqual(KIT.image_metadata(flash[PARTS["app1"][0]:])["image_sha256"],
                                 sha256(future_reader))
        put(flash, second, ota_record(2, 2, corrupt=True))
        self.assertEqual(self.boot(flash), "ota_0")

    def test_interruption_at_every_written_boot_critical_sector(self):
        stock = fixture(1)
        writes = install_plan(BLOBS)
        _, full, _ = restore_plans(stock)
        for op in (writes[0], writes[-2], writes[-1]):
            for start in range(op.offset, op.offset + op.erase_length, SECTOR_SIZE):
                for programmed in (0, 32):
                    with self.subTest(operation=op.name, sector=hex(start), programmed=programmed):
                        flash = apply(stock, writes, (op.name, start, programmed))
                        if op.name == "table" or (op.name == "loader" and start < len(LOADER)):
                            self.assertEqual(self.boot(flash), "rom-recovery")
                        else:
                            self.assertEqual(self.boot(flash), "ota_1")
                        self.assertEqual(preserved_hashes(flash), preserved_hashes(stock))
                        self.assertEqual(apply(flash, (full,)), stock)

    def test_loader_only_and_table_only_stock_replacement(self):
        stock = fixture(1)
        installed = apply(stock, install_plan(BLOBS))
        decommission, _, partial = restore_plans(stock)
        loader_only = apply(installed, (partial[1],))
        self.assertEqual(self.boot(loader_only), "ota_1")
        self.assertEqual(KIT.partition_table(loader_only)["entries"][5]["name"], "keyferry")
        self.assertEqual(loader_only[CARVED_START:CARVED_START + len(APP)], APP)
        table_only = apply(installed, (partial[2],))
        self.assertEqual(self.boot(table_only), "ota_1")
        self.assertEqual(KIT.partition_table(table_only)["layout"], "CrossPoint reference x4c")
        self.assertEqual(table_only[CARVED_START:CARVED_START + len(APP)], APP)
        removed = apply(installed, (decommission, *partial))
        self.assertEqual(self.boot(removed), "ota_1")
        self.assertEqual(removed, stock)


if __name__ == "__main__":
    unittest.main()
