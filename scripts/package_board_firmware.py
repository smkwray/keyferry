#!/usr/bin/env python3
"""Collect generic board builds into the firmware package that keyferry-pairing embeds."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Name and PSRAM (MB) per board. With the flash size, PSRAM tells the boards apart before a write.
BOARDS = {
    "lilygo_t_dongle_s3": ("LILYGO T-Dongle-S3", 0),
    "m5stack_atoms3_lite": ("M5Stack AtomS3 Lite", 0),
    "waveshare_geek_v1_1_reference": ("Waveshare ESP32-S3-GEEK", 2),
    "zectrix_note4": ("ZecTrix NOTE4", 8),
}
# Many other ESP32-S3 boards have the NOTE4's memory, so a package holds it only when asked for
# by name. Setup would otherwise write its firmware to any of them.
BY_NAME = {"zectrix_note4"}
FILES = {
    "bootloader": "bootloader/bootloader.bin",
    "partition_table": "partition_table/partition-table.bin",
    "application": "keyferry_hil_endpoint.bin",
}
REQUIRED = {"KEYFERRY_GENERIC": "ON", "KEYFERRY_RESOURCE_ONLY": "OFF", "KEYFERRY_PRIVATE_HEADER": "",
            "KEYFERRY_X4_STORAGE_PROVISIONING": "OFF", "KEYFERRY_BLE_HID_SPIKE": "off",
            "KEYFERRY_MSC_SIZE_PROBE": "OFF", "KEYFERRY_MSC_MEMORY_PROBE": "OFF"}


def board_entry(board: str, build: Path, destination: Path, root: Path = ROOT) -> dict[str, object]:
    cache = dict(re.findall(r"(?m)^(KEYFERRY_\w+):\w+=(.*?)\r?$",
                            (build / "CMakeCache.txt").read_text(encoding="utf-8")))
    for name, value in {**REQUIRED, "KEYFERRY_BOARD": board}.items():
        if cache.get(name) != value:
            raise ValueError(f"{board}: not a generic build ({name} is {cache.get(name)!r})")
    profile = json.loads((root / f"firmware/esp32s3/boards/{board}/board.json").read_text(encoding="utf-8"))
    name, psram = BOARDS[board]
    destination.mkdir()
    digests = {}
    for part, relative in FILES.items():
        data = (build / relative).read_bytes()
        (destination / f"{part.replace('_', '-')}.bin").write_bytes(data)
        digests[f"{part}_sha256"] = hashlib.sha256(data).hexdigest()
    # The ESP application descriptor starts at byte 32; its version field at byte 48.
    version = data[48:80].split(b"\0")[0].decode("ascii")
    if not version or data[80:112].split(b"\0")[0] != b"keyferry_hil_endpoint":
        raise ValueError(f"{board}: application has no Keyferry descriptor")
    return {"id": board, "name": name, "version": version, "flash_mb": profile["flash"]["size_mb"],
            "psram_mb": psram, **digests}


def package(builds: dict[str, Path], output: Path) -> dict[str, object]:
    if output.exists():
        raise FileExistsError(f"refusing to overwrite {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".board-firmware-", dir=output.parent))
    try:
        entries = [board_entry(board, build, stage / board) for board, build in sorted(builds.items())]
        sizes = [(entry["flash_mb"], entry["psram_mb"]) for entry in entries]
        if len(set(sizes)) != len(sizes):
            raise ValueError("two boards have the same memory, so setup could not tell them apart")
        manifest = {"schema": "keyferry.board-firmware.v1", "boards": entries}
        (stage / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8",
                                             newline="\n")
        stage.rename(output)
    except BaseException:
        shutil.rmtree(stage, ignore_errors=True)
        raise
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--builds", type=Path, default=ROOT / "build",
                        help="folder holding generic-<board> builds (default: build)")
    parser.add_argument("--output", type=Path, default=ROOT / "build" / "board-firmware")
    parser.add_argument("--board", action="append", choices=sorted(BOARDS),
                        help=f"package only this board; repeatable (default: all but {', '.join(BY_NAME)})")
    args = parser.parse_args()
    boards = args.board or sorted(BOARDS.keys() - BY_NAME)
    try:
        manifest = package({board: args.builds / f"generic-{board}" for board in boards}, args.output)
    except (OSError, ValueError, KeyError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    for entry in manifest["boards"]:
        print(f"{entry['name']}: {entry['version']}")
    print(f"created {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
