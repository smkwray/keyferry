"""Plan X4 Classic flash operations from bytes and offline parser results."""

import csv
from functools import cache
import json
import os
from pathlib import Path
import re
import subprocess
from uuid import UUID
from zlib import crc32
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
RECOVERY_NAMESPACE = "kf_recovery"
RECOVERY_KEY = "anchor"
PROVISION_SCHEMA = "keyferry.x4c-provisioning.v1"
BOARD_PROFILE = Path(__file__).resolve().parents[1] / "firmware/esp32s3/boards/x4_classic/board.json"
BOARD_ID = json.loads(BOARD_PROFILE.read_text(encoding="utf-8"))["compatibility_id"]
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
    try:
        return _verify_backup(receipt, first, second)
    except (AttributeError, KeyError, TypeError, OverflowError) as exc:
        raise ValueError("malformed first-session observations") from exc


def _verify_backup(receipt, first, second):
    if (receipt.get("schema") != "keyferry.x4-first-session.v1"
            or receipt.get("capture_status") != "complete" or receipt.get("failure")
            or receipt.get("unavailable_observations") != []):
        raise ValueError("complete first-session observations required")
    # Older X4-specific receipts predate an explicit board field. They still
    # require the qualified X4 stock image and layout in validate_stock.
    board = receipt.get("board_compatibility_id", BOARD_ID)
    if type(board) is not int or board != BOARD_ID:
        raise ValueError("first-session receipt is for the wrong board")
    identity = receipt["identity"]
    chip, flash = identity["chip-id"], identity["flash-id"]
    security = receipt["security"]
    rom = security.get("rom_security_info") or {}
    if (chip["chip"] != "ESP32-S3" or chip["chip_id"] != 9 or rom.get("chip_id") != 9
            or flash["size_bytes"] != FLASH_SIZE or len(first) != FLASH_SIZE
            or len(second) != FLASH_SIZE):
        raise ValueError("expected an ESP32-S3 with two full 16 MiB dumps")
    revision = re.search(r"\(revision v([0-9]{1,2})\.([0-9]{1,2})\)$", chip.get("description") or "")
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
            or rom.get("rom_secure_download") is not False
            or type(rom.get("flash_crypt_cnt")) is not int or rom["flash_crypt_cnt"] != 0
            or any(rom.get("parsed_flags", {}).get(key) is not False for key in (
                "SECURE_BOOT_EN", "SECURE_DOWNLOAD_ENABLE", "DIS_USB"))
            or any(security["efuse_summary"].get(key, {}).get("readable") is not True
                   or type(security["efuse_summary"][key].get("value")) is not int
                   or security["efuse_summary"][key]["value"] != 0 for key in CLEAR_FUSES)):
        raise ValueError("unknown, contradictory or locked security posture")
    digest = sha256(first)
    expected = [{"file": name, "size_bytes": FLASH_SIZE, "sha256": digest}
                for name in ("stock-a.bin", "stock-b.bin")]
    if receipt.get("sha256_match") is not True or receipt.get("dumps") != expected or first != second:
        raise ValueError("the two full-flash reads and receipt hashes must match")
    return int(revision[1]) * 100 + int(revision[2])


def read_limited(path, limit):
    if path.is_symlink() or not path.is_file():
        raise ValueError("X4 dry-run input must be an unlinked regular file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("X4 dry-run input exceeds its size bound")
    return data


def parse_metadata(data):
    def unique(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            raise ValueError("duplicate X4 metadata field")
        return result

    def reject_non_json(_):
        raise ValueError("invalid X4 metadata number")

    try:
        value = json.loads(data, object_pairs_hook=unique, parse_constant=reject_non_json)
    except (UnicodeError, RecursionError, ValueError):
        raise ValueError("invalid X4 dry-run metadata") from None
    if not isinstance(value, dict):
        raise ValueError("X4 dry-run metadata must be an object")
    return value


def read_first_session(receipt_path):
    raw = read_limited(receipt_path, 128 * 1024)
    receipt = parse_metadata(raw)
    stock = read_limited(receipt_path.with_name("stock-a.bin"), FLASH_SIZE)
    revision = verify_backup(receipt, stock, read_limited(receipt_path.with_name("stock-b.bin"), FLASH_SIZE))
    return receipt, stock, revision, sha256(raw)


def private_path(path, root):
    root = root.resolve()
    path = path.resolve()
    if not any(path.is_relative_to(root / directory)
               for directory in ("build", "hardware/evidence/private")):
        raise ValueError("X4 dry-run files must stay within the private workspace")
    return path


@cache
def windows_user_sid():
    result = subprocess.check_output(
        ["whoami.exe", "/user", "/fo", "csv", "/nh"], text=True, timeout=15,
    )
    _, sid = next(csv.reader(result.splitlines()))
    if not re.fullmatch(r"S-1(?:-[0-9]+)+", sid):
        raise ValueError("could not identify the owner of the private output")
    return sid


def protect_windows_output(path, *, directory=False):
    import ctypes
    from ctypes import wintypes

    # Replace the entire DACL, including any explicit default system entries.
    # This is the protected owner-only descriptor the pairing helper uses.
    inheritance = "OICI" if directory else ""
    sddl = f"D:P(A;{inheritance};FA;;;{windows_user_sid()})"
    advapi = ctypes.WinDLL("Advapi32", use_last_error=True)
    convert = advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW
    convert.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    convert.restype = wintypes.BOOL
    set_security = advapi.SetFileSecurityW
    set_security.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    set_security.restype = wintypes.BOOL
    free = ctypes.WinDLL("Kernel32").LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p
    descriptor = ctypes.c_void_p()
    if not convert(sddl, 1, ctypes.byref(descriptor), None):
        raise ValueError("could not protect the private output")
    try:
        # PROTECTED_DACL_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
        if not set_security(str(path), 0x80000004, descriptor):
            raise ValueError("could not protect the private output")
    finally:
        free(descriptor)


def create_private_directory(path):
    path.mkdir(mode=0o700)
    if os.name == "nt":
        protect_windows_output(path, directory=True)


def write_private_file(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
        if os.name == "nt":
            protect_windows_output(path)
        stream.write(data)


def check_provisioning_metadata(metadata, receipt_sha256):
    if (set(metadata) != {"schema", "board_compatibility_id", "device_id",
                         "first_session_sha256", "efuse_operations"}
            or metadata["schema"] != PROVISION_SCHEMA
            or type(metadata["board_compatibility_id"]) is not int
            or metadata["board_compatibility_id"] != BOARD_ID
            or metadata["first_session_sha256"] != receipt_sha256
            or metadata["efuse_operations"] != []):
        raise ValueError("X4 provisioning metadata does not match the first session or board")
    device = metadata["device_id"]
    if (not isinstance(device, str)
            or not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", device)
            or UUID(device).int == 0):
        raise ValueError("invalid X4 provisioning device ID")
    return UUID(device).bytes


def recovery_anchor(nvs):
    """Read the single-namespace, single-chunk factory NVS v2 image."""
    page_size, entry_size, anchor_size = 4096, 32, 180
    span = 1 + (anchor_size + entry_size - 1) // entry_size
    page = nvs[:page_size]
    error = "expected one readable Keyferry recovery anchor in the factory NVS namespace"

    def le(data):
        return int.from_bytes(data, "little")

    def nvs_crc(data):
        return crc32(data, 0xffffffff)

    if (len(nvs) != PARTS["kf_nvs"][1] or nvs[page_size:] != b"\xff" * (len(nvs) - page_size)
            or page[:9] != b"\xfe\xff\xff\xff\0\0\0\0\xfe"
            or nvs_crc(page[4:28]) != le(page[28:32])):
        raise ValueError(error)
    bitmap = le(page[32:64])
    written = 2 + span
    if any((bitmap >> (2 * i)) & 3 != (2 if i < written else 3) for i in range(126)):
        raise ValueError(error)

    def entry(slot, namespace, kind, count, chunk, name):
        start = 64 + entry_size * slot
        item = page[start:start + entry_size]
        if (item[:4] != bytes((namespace, kind, count, chunk))
                or item[8:24].split(b"\0", 1)[0] != name.encode("ascii")
                or nvs_crc(item[:4] + item[8:]) != le(item[4:8])):
            raise ValueError(error)
        return item[24:]

    namespace = entry(0, 0, 0x01, 1, 0xff, RECOVERY_NAMESPACE)[0]
    if not 0 < namespace < 0xff:
        raise ValueError(error)
    data = entry(1, namespace, 0x42, span, 0, RECOVERY_KEY)
    index = entry(1 + span, namespace, 0x48, 1, 0xff, RECOVERY_KEY)
    anchor = page[128:128 + anchor_size]
    if (le(index[:4]) != anchor_size or index[4:6] != b"\x01\x00"
            or le(data[:2]) != anchor_size or le(data[4:]) != nvs_crc(anchor)
            or anchor[:16] != b"KFR2\0\x01\0\xb4\x02" + b"\0" * 7):
        raise ValueError(error)
    return anchor


def check_provisioning_storage(images, receipt_sha256, device):
    if set(images) != set(PRIVATE_PARTS):
        raise ValueError("unexpected X4 provisioning regions")
    if any(len(images[name]) != PARTS[name][1] for name in PRIVATE_PARTS):
        raise ValueError("X4 provisioning image must fill its assigned partition")
    slot, other, nvs = (images[name] for name in PRIVATE_PARTS)
    end = 28 + int.from_bytes(slot[16:20], "big")
    if (slot != other or slot[:16] != b"KFC2\0\x02\0\x1c" + (1).to_bytes(8, "big")
            or slot[24:28] != b"CMIT" or slot[28:44] != device
            or not 212 < end <= len(slot) or slot[end:] != b"\xff" * (len(slot) - end)
            or crc32(slot[:20] + slot[24:end]) != int.from_bytes(slot[20:24], "big")):
        raise ValueError("X4 slots do not contain the prepared device")
    binding = bytes.fromhex(sha256(b"keyferry.x4c-provisioning.v1\0"
                                   + bytes.fromhex(receipt_sha256) + device))[:16]
    anchor = recovery_anchor(nvs)
    if (len(anchor) != 180 or anchor[32:96] != slot[28:92]
            or anchor[16:32] != slot[92:108] or anchor[128:160] != slot[116:148]
            or anchor[160:176] != binding
            or crc32(anchor[:-4]) != int.from_bytes(anchor[-4:], "big")):
        raise ValueError("X4 recovery anchor does not match the prepared device and first session")
    return anchor


def storage_grant_digest(pairing, installation, anchor, slot):
    end = 28 + int.from_bytes(slot[16:20], "big")
    result = subprocess.run(
        [str(pairing.resolve()), "validate-x4-storage-grant", "--installation", str(installation)],
        input=anchor + slot[28:end], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30,
    )
    digest = result.stdout.strip()
    if result.returncode or not re.fullmatch(rb"[0-9a-f]{64}", digest):
        raise ValueError("controller grant is missing or does not match authenticated staged X4 storage")
    return digest.decode("ascii")


def prepare_provisioning(receipt_path, output, pairing, idf_python, root, owner=None):
    """Stage X4 storage via the shared stick provisioner and clear NVS generator.

    Without `owner` the storage is synthetic. With `owner` (owner_kit, installation, network_bundle,
    secret_runner) it mints a real device from the owner kit; `secret_runner` prefixes the command
    with a masked prompt that delivers the one owner-kit passphrase on stdin.
    """
    receipt_path = private_path(receipt_path, root)
    output = private_path(output, root)
    _, stock, _, receipt_sha256 = read_first_session(receipt_path)
    if stock[TABLE_OFFSET:TABLE_OFFSET + SECTOR_SIZE] != STOCK_TABLE:
        raise ValueError("X4 provisioning requires the original X4 reference table")
    if owner is None:
        command = [str(pairing.resolve()), "prepare-stick", "--x4-dry-run", receipt_sha256, "--output", str(output)]
        result = subprocess.run(command, cwd=root, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=120)
    else:
        create_private_directory(output)
        command = [*owner["secret_runner"], str(pairing.resolve()), "prepare-stick",
                   "--owner-kit", str(owner["owner_kit"]), "--installation", str(owner["installation"]),
                   "--network-bundle", str(owner["network_bundle"]), "--x4-receipt", receipt_sha256,
                   "--output", str(output / "prepare")]
        result = subprocess.run(command, cwd=root, stdin=subprocess.DEVNULL, timeout=None)
    if result.returncode:
        raise ValueError("stick preparation failed")
    staged = output / "prepare"
    metadata = parse_metadata(read_limited(staged / "prepared.json", 4096))
    device = check_provisioning_metadata(metadata, receipt_sha256)
    slot = read_limited(staged / "roaming-slot.bin", PARTS["kf_cfg_a"][1])
    for name in PRIVATE_PARTS[:2]:
        write_private_file(output / f"{name}.bin", slot.ljust(PARTS[name][1], b"\xff"))
    config = staged / "nvs.csv"
    with config.open("x", encoding="utf-8", newline="") as stream:
        csv.writer(stream).writerows([
            ("key", "type", "encoding", "value"),
            (RECOVERY_NAMESPACE, "namespace", "", ""),
            (RECOVERY_KEY, "file", "binary", "anchor.bin"),
        ])
    command = [str(idf_python.resolve()), "-I", "-B", "-m", "esp_idf_nvs_partition_gen", "generate",
               config.name, "kf_nvs.bin", hex(PARTS["kf_nvs"][1]), "--outdir", str(staged)]
    result = subprocess.run(command, cwd=staged, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    if result.returncode:
        raise ValueError("clear Keyferry NVS image generation failed")
    nvs = read_limited(staged / "kf_nvs.bin", PARTS["kf_nvs"][1])
    write_private_file(output / "kf_nvs.bin", nvs)
    images = {name: read_limited(output / f"{name}.bin", PARTS[name][1]) for name in PRIVATE_PARTS}
    anchor = check_provisioning_storage(images, receipt_sha256, device)
    grant = storage_grant_digest(pairing, staged / "installation", anchor, images["kf_cfg_a"])
    for name in ("anchor.bin", "roaming-slot.bin", "nvs.csv", "prepared.json", "kf_nvs.bin"):
        (staged / name).unlink()
    # The completed binding is always written last and contains metadata only.
    completed = metadata | {"images_sha256": {name: sha256(data) for name, data in images.items()},
                            "grant_sha256": grant}
    write_private_file(output / "provisioning.json", (json.dumps(completed) + "\n").encode("utf-8"))


def load_provisioning(directory, receipt_sha256, root, *, pairing):
    directory = private_path(directory, root)
    metadata = parse_metadata(read_limited(directory / "provisioning.json", 4096))
    expected = metadata.pop("images_sha256", None)
    expected_grant = metadata.pop("grant_sha256", None)
    device = check_provisioning_metadata(metadata, receipt_sha256)
    images = {}
    for name in PRIVATE_PARTS:
        path = directory / f"{name}.bin"
        if path.is_symlink() or path.resolve().parent != directory:
            raise ValueError("X4 provisioning image path escapes its preparation")
        images[name] = read_limited(path, PARTS[name][1])
    if expected != {name: sha256(data) for name, data in images.items()}:
        raise ValueError("X4 provisioning image digest mismatch")
    anchor = check_provisioning_storage(images, receipt_sha256, device)
    if expected_grant != storage_grant_digest(pairing, directory / "prepare/installation", anchor, images["kf_cfg_a"]):
        raise ValueError("controller grant does not match the staged X4 preparation")
    return images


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


def install_plan(blobs, provisioning=None):
    validate_artifacts(blobs)
    if provisioning is not None and (set(provisioning) != set(PRIVATE_PARTS)
            or any(len(provisioning[name]) != PARTS[name][1] for name in PRIVATE_PARTS)):
        raise ValueError("unexpected X4 provisioning image extents")
    state = tuple(erased(name, *PARTS[name]) if provisioning is None
                  else Write(name, PARTS[name][0], provisioning[name]) for name in PRIVATE_PARTS)
    writes = (
        Write("keyferry", CARVED_START, blobs["app"]),
        *state,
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
