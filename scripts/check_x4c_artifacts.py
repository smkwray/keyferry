"""Check X4 Classic SDK write denial and linked RTC compatibility offline."""

import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def require(condition, message):
    if not condition:
        raise SystemExit(message)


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
    for ninja_file in (build / "build.ninja", build / "bootloader/build.ninja"):
        if not ninja_file.exists():
            continue
        rules = [line for line in ninja_file.read_text(encoding="utf-8").splitlines()
                 if "SERIAL_TOOL_ARGS=" in line and re.search(r"(?:write|erase)[_-]flash", line)]
        require(rules and all("deny_sdk_flash.py" in rule for rule in rules),
                "SDK device write recipe can bypass the guard")
    for target in ("flash", "app-flash", "bootloader-flash", "partition-table-flash", "erase-flash"):
        # Exercise the real idf.py callbacks without allowing any action or
        # port discovery if the expected refusal ever regresses.
        result = subprocess.run([python, idf / "tools/idf.py", "-C", project["project_path"],
                                 "-B", build, "--dry-run", target],
                                capture_output=True, text=True, env=environment)
        require(result.returncode != 0 and "X4 Classic SDK flash targets are disabled" in
                result.stdout + result.stderr,
                f"idf.py {target} did not refuse as expected:\n{result.stdout}{result.stderr}")
    print(f"{project['project_name']}: 5 SDK target refusals and empty manifests verified")
    return idf


def wrapper_guard():
    wrapper = Path(__file__).resolve().parents[1] / "firmware/x4-classic/deny_sdk_flash.py"
    with tempfile.TemporaryDirectory(prefix="x4c-sdk-guard-") as directory:
        offline = Path(directory) / "offline.py"
        offline.write_text("raise SystemExit(23)\n", encoding="utf-8")
        for verb in ("write-flash", "write_flash", "erase-flash", "erase_flash"):
            result = subprocess.run([sys.executable, wrapper, offline, "--chip", "esp32s3", verb],
                                    capture_output=True, text=True)
            require(result.returncode == 1 and "X4 Classic SDK flash targets are disabled" in
                    result.stderr, f"SDK wrapper allowed {verb}")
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("app-build", "loader-build", "reader-elf", "app-python", "loader-python"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--nm", required=True)
    parser.add_argument("--cc", required=True)
    args = parser.parse_args()
    app = args.app_build.resolve()
    loader = args.loader_build.resolve()
    app_idf = sdk_guard(app, args.app_python.resolve())
    loader_idf = sdk_guard(loader, args.loader_python.resolve())
    wrapper_guard()
    addresses = check_rtc(args.nm, app / "keyferry_hil_endpoint.elf",
                          loader / "bootloader/bootloader.elf", args.reader_elf)
    check_rtc_switch(args.cc, loader_idf, app_idf, addresses)


if __name__ == "__main__":
    main()
