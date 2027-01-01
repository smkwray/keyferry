#!/usr/bin/env python3
"""Validate one declarative ESP32-S3 board profile and emit its C++ view."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from gen_protocol import parse_registry


SCHEMA = "keyferry.board-profile.v1"
IDENTIFIER = re.compile(r"^[a-z0-9][a-z0-9_]*$")
CONTROLLERS = {"st7735", "st7789"}
PRESENTATIONS = {"compact", "normal"}
HANDHELD_SHELLS = {"waveshare_amoled_1_8"}
DASHBOARDS = {"zectrix_note4": "KEYFERRY_BOARD_NOTE4"}


def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate field: {key}")
        result[key] = value
    return result


def exact_fields(value: Any, fields: set[str], location: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError(f"{location} must be an object")
    actual = set(value)
    if actual != fields:
        missing = sorted(fields - actual)
        unknown = sorted(actual - fields)
        raise ValueError(
            f"{location} fields differ; missing={missing!r} unknown={unknown!r}"
        )
    return value


def integer(value: Any, minimum: int, maximum: int, location: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{location} must be an integer")
    if not minimum <= value <= maximum:
        raise ValueError(f"{location} must be in {minimum}..{maximum}")
    return value


def boolean(value: Any, location: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{location} must be boolean")
    return value


def load_profile(path: Path) -> dict[str, Any]:
    profile = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=reject_duplicates)
    exact_fields(
        profile,
        {
            "schema",
            "id",
            "compatibility_id",
            "qualified",
            "flash",
            "display",
            "capabilities",
            "pins",
        } | ({"indicators"} if "indicators" in profile else set())
          | ({"handheld"} if "handheld" in profile else set())
          | ({"dashboard"} if "dashboard" in profile else set())
          | ({"eink"} if "eink" in profile else set()),
        "profile",
    )
    if profile["schema"] != SCHEMA:
        raise ValueError(f"schema must be {SCHEMA}")
    if not isinstance(profile["id"], str) or not IDENTIFIER.fullmatch(profile["id"]):
        raise ValueError("id must be a lowercase underscore identifier")
    compatibility_id = integer(profile["compatibility_id"], 1, 255, "compatibility_id")
    board = next((board for board in parse_registry().boards
                  if board.name.lower() == profile["id"]), None)
    if board is None:
        raise ValueError(f"unregistered board profile: {profile['id']}")
    if compatibility_id != board.value:
        raise ValueError(f"compatibility_id for {profile['id']} must be {board.value} per protocol registry")
    boolean(profile["qualified"], "qualified")

    flash = exact_fields(profile["flash"], {"size_mb"}, "flash")
    integer(flash["size_mb"], 2, 32, "flash.size_mb")

    if profile["display"] == {"present": False}:
        if not {"indicators", "handheld", "dashboard", "eink"} & profile.keys():
            raise ValueError("a displayless profile requires indicators or a board shell")
        # No LCD hardware is initialized. Keep the C++ layout compatible.
        profile["display"] = dict(present=False, controller="st7735",
            presentation="normal", dc_gpio=0, cs_gpio=0, clk_gpio=0,
            mosi_gpio=0, reset_gpio=0, backlight_gpio=0, width=1, height=1,
            x_gap=0, y_gap=0, madctl=0, invert_colors=False,
            swap_color_bytes=False, backlight_active_high=True,
            backlight_percent=1, pixel_clock_hz=1000000)
    display = exact_fields(
        profile["display"],
        {
            "present",
            "controller",
            "presentation",
            "dc_gpio",
            "cs_gpio",
            "clk_gpio",
            "mosi_gpio",
            "reset_gpio",
            "backlight_gpio",
            "width",
            "height",
            "x_gap",
            "y_gap",
            "madctl",
            "invert_colors",
            "swap_color_bytes",
            "backlight_active_high",
            "backlight_percent",
            "pixel_clock_hz",
        },
        "display",
    )
    boolean(display["present"], "display.present")
    if display["controller"] not in CONTROLLERS:
        raise ValueError(f"display.controller must be one of {sorted(CONTROLLERS)!r}")
    if display["presentation"] not in PRESENTATIONS:
        raise ValueError(
            f"display.presentation must be one of {sorted(PRESENTATIONS)!r}"
        )
    for field in ("dc_gpio", "cs_gpio", "clk_gpio", "mosi_gpio", "reset_gpio", "backlight_gpio"):
        integer(display[field], 0, 48, f"display.{field}")
    integer(display["width"], 1, 320, "display.width")
    integer(display["height"], 1, 320, "display.height")
    integer(display["x_gap"], 0, 320, "display.x_gap")
    integer(display["y_gap"], 0, 320, "display.y_gap")
    integer(display["madctl"], 0, 255, "display.madctl")
    boolean(display["invert_colors"], "display.invert_colors")
    boolean(display["swap_color_bytes"], "display.swap_color_bytes")
    boolean(display["backlight_active_high"], "display.backlight_active_high")
    integer(display["backlight_percent"], 1, 100, "display.backlight_percent")
    integer(display["pixel_clock_hz"], 1_000_000, 40_000_000, "display.pixel_clock_hz")

    capabilities = exact_fields(
        profile["capabilities"],
        {"display", "touch", "button", "led", "removable_storage", "uart0_header"},
        "capabilities",
    )
    for field, value in capabilities.items():
        boolean(value, f"capabilities.{field}")
    if capabilities["display"] != display["present"]:
        raise ValueError("capabilities.display must equal display.present")

    pins = exact_fields(
        profile["pins"],
        {"usb_dm_gpio", "usb_dp_gpio", "boot_gpio", "uart0_rx_gpio", "uart0_tx_gpio"},
        "pins",
    )
    for field, value in pins.items():
        integer(value, 0, 48, f"pins.{field}")
    if "indicators" in profile:
        indicators = exact_fields(profile["indicators"],
            {"rgb_gpio", "button_gpio", "ir_gpio", "max_channel"}, "indicators")
        for field in ("rgb_gpio", "button_gpio", "ir_gpio"):
            integer(indicators[field], 0, 48, f"indicators.{field}")
        integer(indicators["max_channel"], 1, 16, "indicators.max_channel")
        used = list(indicators[field] for field in ("rgb_gpio", "button_gpio", "ir_gpio"))
        if len(set(used)) != 3 or set(used) & {pins["usb_dm_gpio"], pins["usb_dp_gpio"], pins["boot_gpio"]}:
            raise ValueError("indicator pins overlap each other, USB, or ROM BOOT")
        if display["present"] or not capabilities["led"] or not capabilities["button"]:
            raise ValueError("indicators require displayless LED/button capabilities")
    if "handheld" in profile:
        # The handheld shell (firmware/esp32s3/handheld) drives the panel, touch and buttons;
        # keyferry's own status renderer stays off on these boards.
        handheld = exact_fields(profile["handheld"], {"shell"}, "handheld")
        if handheld["shell"] not in HANDHELD_SHELLS:
            raise ValueError(f"handheld.shell must be one of {sorted(HANDHELD_SHELLS)!r}")
        if (display["present"] or "indicators" in profile or not capabilities["touch"]
                or not capabilities["button"]):
            raise ValueError("a handheld profile needs touch and button and no keyferry display")
    if "dashboard" in profile:
        # The dashboard (firmware/esp32s3/note4) drives the panel, buttons and storage of its
        # settings; keyferry's own status renderer and USB storage stay off on these boards.
        dashboard = exact_fields(profile["dashboard"], {"device"}, "dashboard")
        if dashboard["device"] not in DASHBOARDS:
            raise ValueError(f"dashboard.device must be one of {sorted(DASHBOARDS)!r}")
        if (display["present"] or {"indicators", "handheld", "eink"} & profile.keys()
                or not capabilities["button"] or capabilities["touch"]
                or capabilities["removable_storage"]):
            raise ValueError("a dashboard profile needs buttons and no other display, touch or storage")
    if "eink" in profile:
        gpio_fields = {
            "rail_gpio", "next_gpio", "previous_gpio", "side_next_gpio",
            "confirm_gpio", "back_gpio", "reset_gpio", "mosi_gpio", "clk_gpio",
            "cs_gpio", "dc_gpio", "busy_gpio",
        }
        eink = exact_fields(profile["eink"], gpio_fields | {
            "width", "height", "pixel_clock_hz",
        }, "eink")
        integer(eink["width"], 800, 800, "eink.width")
        integer(eink["height"], 480, 480, "eink.height")
        integer(eink["pixel_clock_hz"], 1_000_000, 10_000_000, "eink.pixel_clock_hz")
        used = {integer(eink[field], 1, 48, f"eink.{field}") for field in gpio_fields}
        if len(used) != len(gpio_fields) or used & {0, 3, 45, 46, *pins.values()}:
            raise ValueError("e-ink pins overlap each other, USB, UART or a strap")
        if (display["present"] or {"indicators", "handheld"} & profile.keys()
                or not capabilities["button"] or capabilities["touch"]
                or capabilities["removable_storage"]):
            raise ValueError("an e-ink profile requires buttons and the dedicated status shell")
    return profile


def cpp_bool(value: bool) -> str:
    return "true" if value else "false"


def render(profile: dict[str, Any], source: Path) -> str:
    display = profile["display"]
    capabilities = profile["capabilities"]
    pins = profile["pins"]
    controller = "kSt7735" if display["controller"] == "st7735" else "kSt7789"
    presentation = "kCompact" if display["presentation"] == "compact" else "kNormal"
    values = ",\n    ".join(
        [
            f"{cpp_bool(display['present'])}",
            f"DisplayController::{controller}",
            f"DisplayPresentation::{presentation}",
            f"{display['dc_gpio']}, {display['cs_gpio']}, {display['clk_gpio']}, {display['mosi_gpio']}",
            f"{display['reset_gpio']}, {display['backlight_gpio']}",
            f"{display['width']}, {display['height']}, {display['x_gap']}, {display['y_gap']}",
            f"0x{display['madctl']:02X}",
            f"{cpp_bool(display['invert_colors'])}, {cpp_bool(display['swap_color_bytes'])}",
            f"{cpp_bool(display['backlight_active_high'])}",
            f"{display['backlight_percent']}, {display['pixel_clock_hz']}U",
        ]
    )
    extra = ""
    if "indicators" in profile:
        indicators = profile["indicators"]
        extra = "\n#define KEYFERRY_BOARD_RGB_STATUS 1\n"
        for name, value in indicators.items():
            extra += f"inline constexpr std::int32_t {name} = {value};\n"
    if "handheld" in profile:
        extra += "\n#define KEYFERRY_BOARD_HANDHELD 1\n"
    if "dashboard" in profile:
        extra += f"\n#define {DASHBOARDS[profile['dashboard']['device']]} 1\n"
    if "eink" in profile:
        extra += "\n#define KEYFERRY_BOARD_EINK 1\nnamespace eink {\n"
        for name, value in sorted(profile["eink"].items()):
            extra += f"inline constexpr std::int32_t {name} = {value};\n"
        extra += "}  // namespace eink\n"
    return f"""// Generated from {source.name}; do not edit.
#pragma once

#include <cstdint>

namespace keyferry::board {{

enum class DisplayController : std::uint8_t {{ kSt7735, kSt7789 }};
enum class DisplayPresentation : std::uint8_t {{ kNormal, kCompact }};

struct DisplayProfile {{
  bool present;
  DisplayController controller;
  DisplayPresentation presentation;
  std::int32_t dc_gpio;
  std::int32_t cs_gpio;
  std::int32_t clk_gpio;
  std::int32_t mosi_gpio;
  std::int32_t reset_gpio;
  std::int32_t backlight_gpio;
  std::int32_t width;
  std::int32_t height;
  std::int32_t x_gap;
  std::int32_t y_gap;
  std::uint8_t madctl;
  bool invert_colors;
  bool swap_color_bytes;
  bool backlight_active_high;
  std::uint32_t backlight_percent;
  std::uint32_t pixel_clock_hz;
}};

struct Capabilities {{
  bool display;
  bool touch;
  bool button;
  bool led;
  bool removable_storage;
  bool uart0_header;
}};

inline constexpr char id[] = "{profile['id']}";
inline constexpr std::uint32_t compatibility_id = {profile['compatibility_id']}U;
inline constexpr bool qualified = {cpp_bool(profile['qualified'])};
inline constexpr std::uint32_t flash_size_mb = {profile['flash']['size_mb']}U;
inline constexpr DisplayProfile display{{
    {values},
}};
inline constexpr Capabilities capabilities{{
    {cpp_bool(capabilities['display'])},
    {cpp_bool(capabilities['touch'])},
    {cpp_bool(capabilities['button'])},
    {cpp_bool(capabilities['led'])},
    {cpp_bool(capabilities['removable_storage'])},
    {cpp_bool(capabilities['uart0_header'])},
}};
inline constexpr std::int32_t usb_dm_gpio = {pins['usb_dm_gpio']};
inline constexpr std::int32_t usb_dp_gpio = {pins['usb_dp_gpio']};
inline constexpr std::int32_t boot_gpio = {pins['boot_gpio']};
inline constexpr std::int32_t uart0_rx_gpio = {pins['uart0_rx_gpio']};
inline constexpr std::int32_t uart0_tx_gpio = {pins['uart0_tx_gpio']};{extra.rstrip()}

}}  // namespace keyferry::board
"""


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    profile = load_profile(args.input)
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(render(profile, args.input), encoding="utf-8", newline="\n")
    print(f"board profile ok: {profile['id']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
