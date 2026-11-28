#!/usr/bin/env python3
"""Validate the X4 Classic reference table and its Keyferry derivative."""

import argparse
import csv
import hashlib
import struct
from pathlib import Path

TABLE = Path(__file__).resolve().parents[1] / "firmware/x4-classic/partitions-x4c-keyferry.csv"
TABLE_SIZE = 0xC00
SECTOR_SIZE = 0x1000
FLASH_SIZE = 0x1000000
ENTRY = struct.Struct("<HBBII16sI")
TYPES = {"app": 0, "data": 1}
SUBTYPES = {
    0: {"ota_0": 0x10, "ota_1": 0x11, "test": 0x20},
    1: {"ota": 0, "nvs": 2, "coredump": 3, "spiffs": 0x82},
}

# CrossPoint X4 Classic reference partitions in on-flash order.
REFERENCE = (
    ("nvs", 1, 2, 0x9000, 0x5000, 0),
    ("otadata", 1, 0, 0xE000, 0x2000, 0),
    ("app0", 0, 0x10, 0x10000, 0x640000, 0),
    ("app1", 0, 0x11, 0x650000, 0x640000, 0),
    ("spiffs", 1, 0x82, 0xC90000, 0x360000, 0),
    ("coredump", 1, 3, 0xFF0000, 0x10000, 0),
)


def read_csv(path):
    with path.open(encoding="utf-8", newline="") as source:
        rows = csv.reader(line for line in source if line.strip() and not line.lstrip().startswith("#"))
        entries = []
        for row in rows:
            name, part_type, subtype, offset, size, flags = (value.strip() for value in row)
            part_type = TYPES[part_type]
            subtype = int(subtype, 0) if subtype.startswith("0x") else SUBTYPES[part_type][subtype]
            if flags:
                raise ValueError(f"unexpected flags for {name}")
            entries.append((name, part_type, subtype, int(offset, 0), int(size, 0), 0))
        return tuple(entries)


def encode(entries):
    records = [ENTRY.pack(0x50AA, part_type, subtype, offset, size, name.encode("ascii"), flags)
               for name, part_type, subtype, offset, size, flags in entries]
    body = b"".join(records)
    return (body + b"\xeb\xeb" + b"\xff" * 14 + hashlib.md5(body).digest()).ljust(TABLE_SIZE, b"\xff")


def check(derivative=TABLE, reference=None):
    stock = encode(REFERENCE)
    if reference is not None:
        supplied = encode(read_csv(reference)) if reference.suffix.lower() == ".csv" else reference.read_bytes()
        if supplied not in (stock, stock.ljust(SECTOR_SIZE, b"\xff")):
            raise ValueError("unsupported reference table (expected the CrossPoint X4 Classic layout)")

    entries = read_csv(derivative)
    labels = set()
    end = 0x9000
    for name, part_type, _, offset, size, _ in entries:
        alignment = 0x10000 if part_type == 0 else SECTOR_SIZE
        if (not name or len(name) > 15 or name in labels or offset < end or
                offset % alignment or size <= 0 or size % SECTOR_SIZE or offset + size > FLASH_SIZE):
            raise ValueError(f"invalid label, alignment, or bounds for {name}")
        labels.add(name)
        end = offset + size

    middle = (
        ("spiffs", 1, 0x82, 0xC90000, 0x120000, 0),
        ("keyferry", 0, 0x20, 0xDB0000, 0x200000, 0),
        ("kf_cfg_a", 1, 0x40, 0xFB0000, 0x4000, 0),
        ("kf_cfg_b", 1, 0x40, 0xFB4000, 0x4000, 0),
        ("kf_nvs", 1, 2, 0xFB8000, 0x6000, 0),
    )
    encoded = encode(entries)
    if (entries[4:-1] != middle or encoded[:4 * ENTRY.size] != stock[:4 * ENTRY.size] or
            encoded[9 * ENTRY.size:10 * ENTRY.size] != stock[5 * ENTRY.size:6 * ENTRY.size]):
        raise ValueError("derivative must preserve both reader slots, reader data and the coredump")
    return encoded


def c_bytes(data):
    return ", ".join(f"0x{byte:02x}" for byte in data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--table", type=Path, default=TABLE)
    parser.add_argument("--reference", type=Path, help="reference CSV, binary table or table sector")
    parser.add_argument("--encoded", type=Path, help="compare with an ESP-IDF generated derivative binary")
    parser.add_argument("--header", type=Path, help="emit the loader's expected table digest")
    args = parser.parse_args()
    try:
        encoded = check(args.table, args.reference)
        if args.encoded and args.encoded.read_bytes() != encoded:
            raise ValueError("ESP-IDF encoding does not match the checked derivative")
        if args.header:
            digest = c_bytes(hashlib.sha256(encoded).digest())
            args.header.write_text(f"#define KF_TABLE_DIGEST {{ {digest} }}\n", encoding="ascii")
    except (ValueError, KeyError, OSError, struct.error) as exc:
        parser.exit(1, f"X4 Classic partition check failed: {exc}\n")
    print("X4 Classic partition check passed")


if __name__ == "__main__":
    main()
