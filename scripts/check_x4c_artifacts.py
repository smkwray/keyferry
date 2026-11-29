"""Check X4 Classic SDK write denial and linked RTC compatibility offline."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "firmware/x4-classic/deny_sdk_flash.py"
DEVICE_TARGET = runpy.run_path(str(GUARD))["DEVICE_TARGET"]
REFUSAL = "X4 Classic SDK flash targets are disabled"
SDK_PINS = {
    "6.0.3": (next(line.removeprefix("commit = ") for line in
                   (ROOT / "firmware/esp32s3/IDF_VERSION").read_text().splitlines()
                   if line.startswith("commit = ")), b"v6.0.3\n"),
    "5.5.5": ("b774170ff46c393eeb5e495ea37936038d3f4f4f", None),
}


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def idf_source_state(idf, version):
    commit, marker = SDK_PINS[version]
    marker_present = check_sdk_tree(idf, commit, marker)
    return {"idf_commit": commit,
            "idf_dirty_sha256": hashlib.sha256(marker).hexdigest() if marker_present else None}


def check_sdk_tree(idf, expected_commit, marker=None):
    def git(*args):
        return subprocess.check_output(["git", "--no-optional-locks", "-C", idf, *args])

    if git("rev-parse", "--show-prefix").strip() or git("rev-parse", "HEAD").strip().decode() != expected_commit:
        raise ValueError("ESP-IDF revision does not match the pin")
    if any(entry[:1] != b"H" for entry in git("ls-files", "-v", "-z").split(b"\0")[:-1]):
        raise ValueError("ESP-IDF index hides tracked files")
    status = git("status", "--porcelain=v1", "-z", "--untracked-files=all",
                 "--no-renames", "--ignore-submodules=none", "--ignored=matching")
    marker_present = False
    for entry in status.split(b"\0")[:-1]:
        kind, name = entry[:2], os.fsdecode(entry[3:])
        path = idf / name
        if kind == b"??" and name == "version.txt" and marker is not None:
            if not path.is_symlink() and path.is_file() and path.read_bytes() == marker:
                marker_present = True
                continue
        # The build uses a fresh PYTHONPYCACHEPREFIX, outside the SDK source.
        if kind == b"!!" and path.parent.name == "__pycache__" and path.suffix == ".pyc" and not path.is_symlink():
            continue
        if kind == b" M" and not path.is_symlink() and path.is_file():
            raw = git("diff", "--raw", "--no-ext-diff", "HEAD", "--", name)
            if not raw and path.read_bytes() == git("show", f"HEAD:{name}"):
                continue
        # Submodule status is qualified against its pinned gitlink below.
        if kind == b" M" and path.is_dir() and not path.is_symlink():
            if git("ls-tree", "HEAD", "--", name).startswith(b"160000 commit "):
                continue
        raise ValueError(f"ESP-IDF has an unapproved source change: {name}")
    for entry in git("ls-tree", "-rz", "HEAD").split(b"\0")[:-1]:
        if entry.startswith(b"160000 commit "):
            header, name = entry.split(b"\t", 1)
            submodule = idf / os.fsdecode(name)
            if submodule.is_symlink() or not (submodule / ".git").exists():
                raise ValueError("ESP-IDF submodule is not initialized")
            check_sdk_tree(submodule, header.split()[-1].decode())
    return marker_present


def ninja_guard(build):
    cache = (build / "CMakeCache.txt").read_text(encoding="utf-8")
    ninja = re.search(r"^CMAKE_MAKE_PROGRAM:[^=]+=(.+)$", cache, re.MULTILINE)[1]
    graph = (build / "build.ninja").read_text(encoding="utf-8")
    require(not re.search(r"(?mi)^\s*COMMAND\s*=.*(?:run_serial_tool\.cmake|run_dfu_util\.cmake|"
                          r"otatool\.py|dfu-util|\b(?:write|erase)[_-]flash\b)", graph),
            "SDK graph contains a device recipe")
    targets = subprocess.check_output([ninja, "-t", "targets", "all"], cwd=build, text=True)
    entries = dict(line.split(": ", 1) for line in targets.splitlines())
    names = sorted(name for name in re.findall(r"^# Utility command for ([\w-]+)$", graph, re.MULTILINE)
                   if DEVICE_TARGET.search(name))
    recipes = {Path(path).name: path for path, rule in entries.items()
               if rule == "CUSTOM_COMMAND" and not Path(path).is_absolute()}
    for name in names:
        require(name in recipes, f"SDK direct target {name} has no command")
        command = subprocess.check_output([ninja, "-t", "commands", "-s", recipes[name]],
                                          cwd=build, text=True).strip()
        require(re.search(r' -P [^\n]*[/\\]deny_sdk_flash\.cmake"*$', command) is not None,
                f"SDK direct target {name} has no refusal recipe")
    return names


def sdk_guard(build, python):
    project = json.loads((build / "project_description.json").read_text(encoding="utf-8"))
    idf = Path(project["idf_path"])
    version_file = (idf / "tools/cmake/version.cmake").read_text(encoding="utf-8")
    version = ".".join(re.search(rf"set\(IDF_VERSION_{part}\s+(\d+)\)", version_file)[1]
                       for part in ("MAJOR", "MINOR", "PATCH"))
    python_environment = python.parent.parent
    environment = {**os.environ, "IDF_PATH": str(idf), "ESP_IDF_VERSION": version,
                   "IDF_PYTHON_ENV_PATH": str(python_environment)}
    if python_environment.parent.name == "python_env":
        environment["IDF_TOOLS_PATH"] = str(python_environment.parent.parent)
    manifest = json.loads((build / "flasher_args.json").read_text(encoding="utf-8"))
    require(manifest["flash_files"] == {}, "SDK flash manifest contains write destinations")
    for path in build.glob("*args*"):
        if path.is_file() and path.suffix != ".json":
            require(not re.search(r"(?mi)^\s*0x[0-9a-f]+\s+\S", path.read_text(encoding="utf-8")),
                    f"SDK write destinations remain in {path.name}")
    direct_targets = ninja_guard(build)
    require({"flash", "app-flash"} <= set(direct_targets), "SDK graph is missing expected flash targets")
    # The app package builds no SDK bootloader. Check the guard injection into
    # the external project even when the app's bootloader was never configured.
    graph = (build / "build.ninja").read_text(encoding="utf-8")
    require(re.search(r"CMAKE_PROJECT_INCLUDE_BEFORE=[^\r\n]*[/\\]deny_sdk_flash\.cmake", graph),
            "SDK bootloader configure recipe does not inherit the guard")
    bootloader = build / "bootloader"
    bootloader_targets = ninja_guard(bootloader) if (bootloader / "build.ninja").is_file() else []
    cli_targets = sorted(set(direct_targets) | {"erase-flash"})
    for target in cli_targets:
        # Exercise the real idf.py callbacks without allowing any action or
        # port discovery if the expected refusal ever regresses.
        result = subprocess.run([python, idf / "tools/idf.py", "-C", project["project_path"],
                                 "-B", build, "--dry-run", target],
                                capture_output=True, text=True, env=environment)
        require(result.returncode != 0 and REFUSAL in result.stdout + result.stderr,
                f"idf.py {target} did not refuse as expected:\n{result.stdout}{result.stderr}")
    print(f"{project['project_name']}: {len(direct_targets) + len(bootloader_targets)} direct SDK targets, "
          f"{len(cli_targets)} CLI refusals and empty manifests verified")
    return idf


def wrapper_guard():
    with tempfile.TemporaryDirectory(prefix="x4c-sdk-guard-") as directory:
        offline = Path(directory) / "offline.py"
        offline.write_text("raise SystemExit(23)\n", encoding="utf-8")
        for verb in ("write-flash", "write_flash", "erase-flash", "erase_flash"):
            result = subprocess.run([sys.executable, GUARD, offline, "--chip", "esp32s3", verb],
                                    capture_output=True, text=True)
            require(result.returncode == 1 and REFUSAL in result.stderr, f"SDK wrapper allowed {verb}")
    print("4 SDK write/erase command spellings refused")


def symbols(nm, elf):
    output = subprocess.check_output([nm, "-S", elf], text=True)
    table = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) in (3, 4):
            table[fields[-1]] = (int(fields[0], 16), int(fields[1], 16) if len(fields) == 4 else 0)
    return table


def span(table, name):
    matches = [entry for key, entry in table.items() if key.split("$")[0] == name]
    require(len(matches) == 1 and matches[0][1], f"missing or ambiguous ELF symbol {name}")
    start, size = matches[0]
    return start, start + size


def check_rtc(nm, app, loader, reader):
    app_symbols, loader_symbols, reader_symbols = (symbols(nm, image) for image in (app, loader, reader))
    loader_start = loader_symbols["kf_rtc_boot_record_start"][0]
    loader_end = loader_symbols["kf_rtc_boot_record_end"][0]
    record = (loader_start, loader_end)
    app_timer, reader_timer = (span(table, "s_rtc_timer_retain_mem")
                               for table in (app_symbols, reader_symbols))
    for table in (app_symbols, reader_symbols):
        require(span(table, "s_bootloader_retain_mem") == record,
                "app does not reserve the same RTC boot record as the loader")
    require(record == (0x600FFFF0, 0x60100000), "loader RTC record moved")
    require(app_timer == reader_timer == (0x600FFFD8, loader_start),
            "app RTC timer does not match the reader timer beside the loader record")
    print("Linked RTC layout: timer [0x600fffd8, 0x600ffff0), boot record [0x600ffff0, 0x60100000)")
    return reader_timer[0], app_timer[0], loader_start


def timer_source(idf, name, address):
    source = (idf / "components/esp_hw_support/esp_clk.c").read_text(encoding="utf-8")
    start = source.index("typedef struct {\n    uint64_t rtc_time_us;")
    checksum = source.index("static ESP_CLK_FN_ATTR uint32_t calc_checksum", start)
    layout = source[start:source.index("#if !NON_OS_BUILD", start)]
    validation = source[checksum:source.index("#endif // NON_OS_BUILD", checksum)]
    clock = source[source.index("uint64_t esp_rtc_get_time_us(void)\n{"):]
    clock = clock[:clock.index("\n}\n") + 3].replace("esp_rtc_get_time_us(void)", f"{name}(void)", 1)
    # Compile the real SDK checksum and timer code, with its retained object
    # backed by the same emulated RTC address space across each app startup.
    return f"""#include "rtc_switch_test.h"
{layout}
#define s_rtc_timer_retain_mem (*(retain_mem_t *)rtc_at(0x{address:x}))
{validation}
{clock}
"""


def check_rtc_switch(compiler, reader_idf, app_idf, addresses):
    fixtures = Path(__file__).resolve().parents[1] / "firmware/x4-classic/loader/test"
    with tempfile.TemporaryDirectory(prefix="x4c-rtc-") as directory:
        tmp = Path(directory)
        units = []
        for idf, name, address in ((reader_idf, "reader_before", addresses[0]),
                                   (app_idf, "bridge", addresses[1]),
                                   (reader_idf, "reader_after", addresses[0])):
            path = tmp / f"{name}.c"
            path.write_text(timer_source(idf, name, address), encoding="utf-8")
            units.append(path)
        units.append(fixtures / "rtc_switch_test.c")
        output = tmp / "rtc-switch-test.exe"
        if Path(compiler).name.lower() in {"cl", "cl.exe"}:
            flags = ["/nologo", "/std:c11", f"/I{fixtures}", f"/Fe:{output}"]
            define = "/D"
        else:
            flags = ["-std=c11", f"-I{fixtures}", "-o", output]
            define = "-D"
        subprocess.run([compiler, *flags, f"{define}RTC_LOADER_START={addresses[2]}", *units],
                       cwd=tmp, check=True)
        subprocess.run([output], cwd=tmp, check=True)


def verify_builds(app, loader, reader, app_python, loader_python, nm, compiler):
    app_idf = sdk_guard(app, app_python)
    loader_idf = sdk_guard(loader, loader_python)
    wrapper_guard()
    addresses = check_rtc(nm, app / "keyferry_hil_endpoint.elf",
                          loader / "bootloader/bootloader.elf", reader)
    check_rtc_switch(compiler, loader_idf, app_idf, addresses)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--idf-source", type=Path)
    parser.add_argument("--idf-version", choices=SDK_PINS)
    for name in ("app-build", "loader-build", "reader-elf", "app-python", "loader-python"):
        parser.add_argument(f"--{name}", type=Path)
    parser.add_argument("--nm")
    parser.add_argument("--cc")
    args = parser.parse_args()
    if args.idf_source is not None:
        if not args.idf_version:
            parser.error("--idf-source requires --idf-version")
        print(json.dumps(idf_source_state(args.idf_source, args.idf_version)))
    elif all((args.app_build, args.loader_build, args.reader_elf, args.app_python,
              args.loader_python, args.nm, args.cc)):
        verify_builds(args.app_build.resolve(), args.loader_build.resolve(), args.reader_elf.resolve(),
                      args.app_python.resolve(), args.loader_python.resolve(), args.nm, args.cc)
    else:
        parser.error("supply --idf-source or both build directories, ELFs and tools")


if __name__ == "__main__":
    main()
