"""Assemble and verify the three offline X4 Classic package artifacts."""

import argparse
import hashlib
import json
import re
import shutil
from pathlib import Path

from .check_x4c_artifacts import SDK_PINS, idf_source_state, verify_builds
from .check_x4c_partitions import TABLE, TABLE_SIZE, check, read_csv

SCHEMA = "keyferry.x4c-package.v1"
ARTIFACTS = {
    "app": ("keyferry.bin", "app/keyferry_hil_endpoint.bin", "app", "6.0.3"),
    "loader": ("bootloader.bin", "loader/bootloader/bootloader.bin", "loader", "5.5.5"),
    "table": ("partition-table.bin", "loader/partition_table/partition-table.bin", "loader", "5.5.5"),
}
APP = next(row for row in read_csv(TABLE) if row[0] == "keyferry")
LOCATIONS = {"app": (APP[3], APP[4]), "loader": (0, 0x8000), "table": (0x8000, TABLE_SIZE)}
STAGE_VERSION = {stage: version for _, _, stage, version in ARTIFACTS.values()}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def json_text(value):
    return json.dumps(value, indent=2, sort_keys=True) + "\n"


def validate_artifacts(blobs):
    for role, (_, capacity) in LOCATIONS.items():
        if not 0 < len(blobs[role]) <= capacity:
            raise ValueError(f"{role} artifact does not fit")
    if blobs["table"] != check():
        raise ValueError("package does not contain the checked partition derivative")
    for role in ("app", "loader"):
        if blobs[role][:1] != b"\xe9" or blobs[role][12:14] != b"\x09\x00":
            raise ValueError(f"{role} is not an ESP32-S3 image")
    loader = blobs["loader"]
    for role in ("table", "app"):
        if loader.count(bytes.fromhex(sha256(blobs[role]))) != 1:
            raise ValueError(f"loader is not bound to the package {role}")


def read_package(directory):
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    if manifest["schema"] != SCHEMA or not re.fullmatch(r"[0-9a-f]{40}", manifest["producer_commit"]):
        raise ValueError("invalid package provenance")
    if set(manifest["artifacts"]) != set(ARTIFACTS):
        raise ValueError("unexpected package artifacts")
    blobs = {}
    for role, (name, _, _, version) in ARTIFACTS.items():
        entry = manifest["artifacts"][role]
        tools = entry["toolchain"]
        pin, marker = SDK_PINS[version]
        fingerprints = {None, sha256(marker)} if marker is not None else {None}
        if (entry["path"] != name or entry["offset"] != LOCATIONS[role][0]
                or entry["producer_commit"] != manifest["producer_commit"]
                or tools["esp_idf"] != version or tools.get("idf_commit") != pin
                or "idf_dirty_sha256" not in tools or tools["idf_dirty_sha256"] not in fingerprints):
            raise ValueError(f"unexpected {role} manifest entry")
        blob = (directory / name).read_bytes()
        if len(blob) != entry["size_bytes"] or sha256(blob) != entry["sha256"]:
            raise ValueError(f"{role} artifact does not match the manifest")
        blobs[role] = blob
    validate_artifacts(blobs)
    if manifest["install_image_sha256"] != sha256(blobs["app"]):
        raise ValueError("unexpected install-bound app digest")
    return manifest, blobs


def assemble(scratch, output, commit):
    blobs = {role: (scratch / source).read_bytes() for role, (_, source, _, _) in ARTIFACTS.items()}
    validate_artifacts(blobs)
    if (scratch / "app/partition_table/partition-table.bin").read_bytes() != blobs["table"]:
        raise ValueError("app and loader builds disagree on the partition table")
    artifacts = {}
    for role, (name, _, stage, _) in ARTIFACTS.items():
        tools = json.loads((scratch / f"{stage}-tools.json").read_text(encoding="utf-8"))
        toolchain = {key: tools[key] for key in ("esp_idf", "idf_commit", "compiler", "idf_dirty_sha256")
                     if key in tools}
        (output / name).write_bytes(blobs[role])
        artifacts[role] = {
            "path": name, "offset": LOCATIONS[role][0], "size_bytes": len(blobs[role]),
            "sha256": sha256(blobs[role]), "producer_commit": commit, "toolchain": toolchain,
        }
    (output / "manifest.json").write_text(json_text({
        "schema": SCHEMA, "producer_commit": commit, "install_image_sha256": sha256(blobs["app"]),
        "artifacts": artifacts,
    }), encoding="utf-8", newline="\n")
    read_package(output)


def verify_package_build(scratch, reader):
    def check_sdk(build):
        tools = json.loads((scratch / f"{build.name}-tools.json").read_text(encoding="utf-8"))
        project = json.loads((build / "project_description.json").read_text(encoding="utf-8"))
        version = STAGE_VERSION[build.name]
        state = idf_source_state(Path(project["idf_path"]), version)
        if tools.get("esp_idf") != version or any(tools.get(key) != value for key, value in state.items()):
            raise ValueError(f"ESP-IDF source changed after the {build.name} build")
        return tools

    compiler = shutil.which("g++") or shutil.which("clang++") or shutil.which("cl")
    if not compiler:
        raise ValueError("linked RTC verification requires a native C compiler")
    app, loader = scratch / "app", scratch / "loader"
    app_tools, loader_tools = check_sdk(app), check_sdk(loader)
    verify_builds(app, loader, reader, Path(app_tools["python"]), Path(loader_tools["python"]),
                  app_tools["nm"], compiler)
    check_sdk(app)
    check_sdk(loader)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scratch", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("commit", nargs="?")
    parser.add_argument("--compare", action="store_true")
    parser.add_argument("--reader-elf", type=Path)
    args = parser.parse_args()
    if args.compare:
        if read_package(args.scratch) != read_package(args.output):
            parser.exit(1, "Rebuild differs from the existing package for this commit.\n")
    elif args.commit and args.reader_elf:
        verify_package_build(args.scratch, args.reader_elf)
        assemble(args.scratch, args.output, args.commit)
    else:
        parser.error("commit and --reader-elf are required when assembling")


if __name__ == "__main__":
    main()
