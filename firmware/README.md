# Firmware

The boards are ESP32-S3 boards with native USB. Firmware builds with ESP-IDF v6.0.3 through
`idf.py`, for exactly one board profile under `esp32s3/boards/<profile>/`.

| Profile | Display | Tested |
| --- | --- | --- |
| `waveshare_geek_v1_1_reference` | ST7789, 240×135 | recovery and production firmware on one unit |
| `lilygo_t_dongle_s3` | ST7735, 160×80 | control and USB input on one unit; USB file capacity untested |
| `m5stack_atoms3_lite` | none (RGB LED) | control, USB keyboard and pointer used with Windows targets; full profile not yet tested |
| `waveshare_amoled_1_8` | CO5300 AMOLED, 368×448, touch | handheld shell (`esp32s3/handheld/`); its Keyferry function authenticated over the Bluetooth control link on one unit; full profile not yet tested |
| `zectrix_note4` | SSD2683 e-ink, 400×300 | desk dashboard (`esp32s3/note4/`) with Keyferry as a second function; the dashboard runs on one unit, where Keyferry has started and ended but not yet connected |

Results on one board do not carry over to another, and a successful build says nothing about how
the firmware behaves on hardware.

## Building

Validate a board profile without ESP-IDF:

```text
python scripts/gen_board_profile.py \
  --input firmware/esp32s3/boards/lilygo_t_dongle_s3/board.json
```

Build the firmware that the desktop app installs, once for each of `lilygo_t_dongle_s3`,
`m5stack_atoms3_lite` and `waveshare_geek_v1_1_reference`, then collect the three builds:

```text
powershell -File scripts/build_first_hil.ps1 -Generic \
  -BuildDir build/generic-lilygo_t_dongle_s3 -BoardProfile lilygo_t_dongle_s3
python scripts/package_board_firmware.py    # writes build/board-firmware
```

Setup tells boards apart by their flash and PSRAM sizes. Many other boards share the NOTE4's sizes, so
its firmware goes into a package only when you name it: build `zectrix_note4` the same way and add
`--board zectrix_note4`.

Set `KEYFERRY_BOARD_FIRMWARE` to the full path of `build/board-firmware` when you
[build the app](../apps/keyferry/README.md#build-and-install). These images fit every board of their
model and hold no credentials; [setting up a board](../apps/keyferry/README.md#set-up-a-board) writes
its identity into separate partitions.

You can also build an image for one particular board:

```text
powershell -File scripts/build_first_hil.ps1 \
  -BuildDir build/lilygo -BoardProfile lilygo_t_dongle_s3 \
  -PrivateHeader PATH/keyferry_hil_private.h
```

That image carries the board's credentials, from the `keyferry_hil_private.h` that
`keyferry-pairing prepare-stick` or `materialize-device-bootstrap` writes from your owner kit. Keep
that header and the build directory private. `-Jobs N` lowers
build concurrency; builds use at most the CPU share set in `project.toml`.

## USB identities

| USB ID | Mode |
| --- | --- |
| `303A:4004` | USB keyboard mode: keyboard, mouse and configuration interface |
| `303A:4005` | Bluetooth keyboard mode: configuration interface only, no keyboard or mouse |
| `303A:4008` | USB keyboard mode with the file drive |
| `303A:4009` | Bluetooth keyboard mode with the file drive |

In Bluetooth keyboard mode the USB cable still lets the desktop app repair Wi-Fi and settings, but
the board cannot type over USB.

## USB file handoff

`-FileHandoff` builds firmware with a read-only USB drive named `KEYFERRY` held in RAM.
`keyctl file DEVICE PATH` publishes `MESSAGE.TXT`. Firmware with multi-file support also accepts
`keyctl files DEVICE PATH...` for 1–16 named files sharing 256 KiB. Names are 1–64 ASCII bytes of
letters, digits, spaces, dots, underscores and hyphens; leading or trailing spaces and dots,
reserved Windows names, and names that differ only by case are rejected. `keyctl file-status
DEVICE` lists what is published, and `keyctl file-clear DEVICE` clears the drive.

Publishing replaces the whole set. An incomplete or invalid upload shows no files, and power or
controller-session loss clears the drive. Publishing does not copy files into a folder on the
target or type them, and the target may keep its own copies after the drive is cleared. A file
request fails with a memory error when the board lacks the memory for it.

File firmware needs a different flash layout, so install it with `scripts/install_file_firmware.py`
(`--help` lists its steps), never with generated full-flash commands. It needs a current full backup
of that board, keeps the installed bootloader, original app and pairing settings in place, and
asks for the plan's digest before writing. USB file handoff is tested on one Waveshare GEEK with a
Windows target; LILYGO file capacity and Mac or Linux drive mounting are not yet tested.

## Flashing safely

Setting up a board from the desktop app erases what was on it and makes no backup. The app first
checks that the board's USB download mode is not disabled, and it writes the bootloader last. After an
interrupted write, the board should still be reachable: start setup again, and hold BOOT while plugging
the board in if it doesn't answer. This has not been tried on a physical board yet.

Before you flash a board any other way, confirm you can put it into ROM download mode and keep a
full backup of its flash. Keyferry does not use Secure Boot, flash encryption, anti-rollback or eFuse changes.
eFuse changes are permanent; never try them on a board you cannot replace.
