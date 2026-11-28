"""Plan X4 Classic flash operations from bytes and offline parser results."""

import re
from dataclasses import dataclass

from scripts.check_x4c_partitions import (
    FLASH_SIZE, REFERENCE, SECTOR_SIZE, TABLE, encode, read_csv,
)
from scripts.x4c_package import LOCATIONS, sha256, validate_artifacts

TABLE_OFFSET = LOCATIONS["table"][0]
STOCK_TABLE = encode(REFERENCE).ljust(SECTOR_SIZE, b"\xff")
DERIVATIVE = read_csv(TABLE)
PARTS = {name: (offset, size) for name, _, _, offset, size, _ in DERIVATIVE}
PRIVATE_PARTS = ("kf_cfg_a", "kf_cfg_b", "kf_nvs")
CARVED_START = PARTS["keyferry"][0]
CARVED_END = PARTS["coredump"][0]
STOCK_LOADER = "15f88ae11793eddc5b7e1f770fba54b10a6f59809c14d7c51cfbf0db8d2fa3ca"
# Oldest admitted profile first. These are exact X4 Classic assets, including
# the rollback target in the other slot. A newer version alone grants no access.
READERS = {
    "4e33ec8fa161f43715d420ec76bf5aac9b5e6560bd2339a1c48ca88fb157a816": "2.0.0",
    "c8285164f8aad03d2189b63ab78d5c64f8c462301b8054c63e677c51a5a68b15": "2.1.0-dev-develop-dd86a5e",
}
CLEAR_FUSES = (
    "SECURE_BOOT_EN", "SPI_BOOT_CRYPT_CNT", "DIS_DOWNLOAD_MODE",
    "ENABLE_SECURITY_DOWNLOAD", "DIS_USB_SERIAL_JTAG", "DIS_USB_SERIAL_JTAG_DOWNLOAD_MODE",
    "DIS_USB_OTG", "DIS_USB_OTG_DOWNLOAD_MODE", "DIS_FORCE_DOWNLOAD", "USB_PHY_SEL",
    "SECURE_VERSION",
)


def verify_backup(receipt, first, second):
    if (receipt.get("schema") != "keyferry.x4-first-session.v1"
            or receipt.get("capture_status") != "complete" or receipt.get("failure")
            or receipt.get("unavailable_observations") != []):
        raise ValueError("complete first-session observations required")
    identity = receipt["identity"]
    chip, flash = identity["chip-id"], identity["flash-id"]
    security = receipt["security"]
    rom = security.get("rom_security_info") or {}
    if (chip["chip"] != "ESP32-S3" or chip["chip_id"] != 9 or rom.get("chip_id") != 9
            or flash["size_bytes"] != FLASH_SIZE or len(first) != FLASH_SIZE
            or len(second) != FLASH_SIZE):
        raise ValueError("expected an ESP32-S3 with two full 16 MiB dumps")
    revision = re.search(r"\(revision v([0-9]+)\.([0-9]+)\)$", chip.get("description") or "")
    if (not revision or not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", identity["read-mac"])
            or not re.fullmatch(r"0x[0-9a-f]{2}", flash["manufacturer_id"])
            or not re.fullmatch(r"0x[0-9a-f]{4}", flash["device_id"])):
        raise ValueError("incomplete unit identity")
    if (security.get("contradictions") != [] or security.get("stock_usb_observation") != "serial"
            or chip.get("rom_usb_serial_jtag") is not True
            or security.get("native_usb_rom_observed") is not True
            or any(security.get(field) is not False for field in (
                "secure_boot", "flash_encryption", "secure_download",
                "usb_serial_rom_restricted", "usb_otg_rom_restricted"))
            or rom.get("rom_secure_download") is not False or rom.get("flash_crypt_cnt") != 0
            or any(rom.get("parsed_flags", {}).get(key) is not False for key in (
                "SECURE_BOOT_EN", "SECURE_DOWNLOAD_ENABLE", "DIS_USB"))
            or any(security["efuse_summary"].get(key, {}).get("readable") is not True
                   or security["efuse_summary"][key].get("value") != 0 for key in CLEAR_FUSES)):
        raise ValueError("unknown, contradictory or locked security posture")
    digest = sha256(first)
    expected = [{"file": name, "size_bytes": FLASH_SIZE, "sha256": digest}
                for name in ("stock-a.bin", "stock-b.bin")]
    if receipt.get("sha256_match") is not True or receipt.get("dumps") != expected or first != second:
        raise ValueError("the two full-flash reads and receipt hashes must match")
    return int(revision[1]) * 100 + int(revision[2])


def validate_image_profile(image, revision):
    header = image.get("header") or {}
    if (image["status"] != "valid" or (image.get("descriptor") or {}).get("secure_version") != 0
            or image.get("appended_digest_valid") is not True
            or (header.get("chip_id"), header.get("flash_mode"), header.get("flash_speed_code"),
                header.get("flash_size_code")) != (9, 2, 15, 4)):
        raise ValueError("invalid or incompatible ESP32-S3 image profile")
    if not header["min_chip_rev"] <= revision <= header["max_chip_rev"]:
        raise ValueError("image does not support the captured chip revision")


def validate_stock(flash, analysis, revision, *, readers=READERS, loader_digest=STOCK_LOADER):
    table = analysis["partition_table"]
    if (table.get("layout") != "CrossPoint reference x4c" or table.get("md5") != "valid"
            or flash[TABLE_OFFSET:TABLE_OFFSET + SECTOR_SIZE] != STOCK_TABLE):
        raise ValueError("unsupported reference table")
    loader = analysis["bootloader"]
    validate_image_profile(loader, revision)
    if loader["image_sha256"] != loader_digest:
        raise ValueError("unqualified stock loader")
    ota = analysis["otadata"]
    if any(row["state"] == "pending_verify" for row in ota["sectors"]):
        raise ValueError("reader OTA pending verification")
    if any(row["eligible"] and row["state"] == "new" for row in ota["sectors"]):
        raise ValueError("reader OTA trial has not booted")
    sequences = [row["sequence"] for row in ota["sectors"] if row["eligible"]]
    if ota["status"] not in {"selected", "default"} or len(sequences) != len(set(sequences)):
        raise ValueError("degraded or ambiguous reader OTA state")
    found = set()
    for image in analysis["apps"]:
        part = image["partition"]
        slot = f"ota_{part['subtype'] - 0x10}"
        offset, size = part["offset"], part["size_bytes"]
        if image["status"] == "missing" and slot != ota["selected_slot"]:
            if flash[offset:offset + size] == b"\xff" * size:
                continue
        validate_image_profile(image, revision)
        if image["image_sha256"] not in readers:
            raise ValueError(f"{slot} reader is outside the qualified baseline table")
        found.add(slot)
    if ota["selected_slot"] not in found:
        raise ValueError("selected reader image is unavailable")


@dataclass(frozen=True)
class Write:
    name: str
    offset: int
    data: bytes
    erase_only: bool = False

    @property
    def erase_length(self):
        return ((len(self.data) + SECTOR_SIZE - 1) // SECTOR_SIZE) * SECTOR_SIZE

    def describe(self):
        return {
            "name": self.name, "offset": self.offset, "length": len(self.data),
            "sha256": sha256(self.data), "operation": "erase" if self.erase_only else "write",
            "erase": {"offset": self.offset, "length": self.erase_length},
        }


def erased(name, offset, length):
    return Write(name, offset, b"\xff" * length, erase_only=True)


def protect_reader(writes):
    # Use the shortened SPIFFS geometry, preserving its full retained prefix.
    protected = [PARTS[name] for name in ("nvs", "otadata", "app0", "app1", "spiffs", "coredump")]
    last_end = 0
    for write in sorted(writes, key=lambda item: item.offset):
        end = write.offset + write.erase_length
        if (not write.data or write.offset % SECTOR_SIZE or write.offset < last_end
                or end > FLASH_SIZE or any(write.offset < pos + size and pos < end
                                          for pos, size in protected)):
            raise ValueError(f"unsafe erase/write extent for {write.name}")
        last_end = end


def install_plan(blobs):
    validate_artifacts(blobs)
    writes = (
        Write("keyferry", CARVED_START, blobs["app"]),
        *(erased(name, *PARTS[name]) for name in PRIVATE_PARTS),
        Write("loader", 0, blobs["loader"].ljust(TABLE_OFFSET, b"\xff")),
        Write("table", TABLE_OFFSET, blobs["table"].ljust(SECTOR_SIZE, b"\xff")),
    )
    protect_reader(writes)
    return writes


def restore_plans(stock):
    if (len(stock) != FLASH_SIZE
            or stock[TABLE_OFFSET:TABLE_OFFSET + SECTOR_SIZE] != STOCK_TABLE):
        raise ValueError("restore requires the original full reference dump")
    # Use the derivative's existing span, including its unallocated reserve and
    # app bytes. A live exact-table check must precede this operation.
    decommission = erased("decommission", CARVED_START, CARVED_END - CARVED_START)
    partial = (
        Write("original-carved", CARVED_START, stock[CARVED_START:CARVED_END]),
        Write("original-loader", 0, stock[:TABLE_OFFSET]),
        Write("original-table", TABLE_OFFSET, STOCK_TABLE),
    )
    protect_reader((decommission,))
    protect_reader(partial)
    return decommission, Write("original-full", 0, stock), partial


def preserved_hashes(flash):
    return {name: sha256(flash[offset:offset + size])
            for name, (offset, size) in PARTS.items()
            if name in {"nvs", "otadata", "app0", "app1", "spiffs", "coredump"}}
