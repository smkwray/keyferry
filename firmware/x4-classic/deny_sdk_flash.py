"""Restrict the X4 Classic SDK to offline image generation."""

from pathlib import Path
import re
import runpy
import sys


REFUSAL = "X4 Classic SDK flash targets are disabled. Use a verified X4 Classic install/restore package."


def actions(off_device):
    def reject_device_access(_ctx, args, tasks):
        if off_device(args) and any(
            name == "flash" or name.endswith("-flash") or name in {
                "erase_flash", "erase-otadata", "read-otadata", "monitor",
            }
            for name in (task.name for task in tasks)
        ):
            from idf_py_actions.errors import FatalError
            raise FatalError(REFUSAL)

    return {"version": "1.0", "global_action_callbacks": [reject_device_access]}


def app_build(args):
    if any(re.fullmatch(r"KEYFERRY_BOARD(?::[^=]+)?=x4_classic", definition)
           for definition in args.define_cache_entry):
        return True
    cache = Path(args.build_dir) / "CMakeCache.txt"
    return cache.is_file() and re.search(
        r"^KEYFERRY_BOARD:[^=]+=x4_classic$", cache.read_text(encoding="utf-8"), re.MULTILINE
    ) is not None


def main():
    if len(sys.argv) < 2:
        raise SystemExit(REFUSAL)
    tool, *args = sys.argv[1:]
    if args[:2] != ["--chip", "esp32s3"] or args[2:3] != ["elf2image"]:
        raise SystemExit(REFUSAL)
    sys.argv = [tool, *args]
    if tool == "esptool":  # IDF 6 uses python -m esptool.
        runpy.run_module(tool, run_name="__main__", alter_sys=True)
    else:  # IDF 5 passes the path of its pinned esptool entry point.
        runpy.run_path(tool, run_name="__main__")


if __name__ == "__main__":
    main()
