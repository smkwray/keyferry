# Keyferry mode for the Xteink X4 Classic

This ESP32-S3 bootloader starts CrossPoint by default. To enter Keyferry on a cold start, hold Bottom Confirm and Power together. To enter from deep sleep, hold Bottom Confirm and wake the reader with Power. Side Next gives CrossPoint priority, including its SD recovery gesture. A software restart returns to CrossPoint.

The selector uses the CrossPoint reference flash layout and keeps both reader OTA slots. It verifies the selected Keyferry app against a SHA-256 digest bound into the loader. An absent or invalid Keyferry app returns control to the reader in the same boot. The alternate OEM layout with the second reader slot at `0x7F0000` is unsupported.

## Build

On Windows with the pinned ESP-IDF v6.0.3 and v5.5.5 environments installed, run this
from a clean checkout in PowerShell 7 with a native C compiler on PATH. Supply
the supported reader's ELF to verify the retained RTC layout before packaging.

```powershell
python scripts/build_governor.py pwsh -NoProfile -File scripts/build_x4c_package.ps1 -ReaderElf path/to/reader.elf
```

Use `-ToolchainRoot` when the toolchains live under another checkout's `.tools`
directory. The package in `build/x4c-package/<commit>/` contains the board-5
resource-only app, its bound loader, the partition table, and a manifest with the
image hashes, offsets and SDK provenance. A dirty SDK has an `idf_dirty_sha256`
fingerprint. The resource-only app uses fixture credentials.

### Loader only

Activate the ESP-IDF **v5.5.5** environment and run from the repository root.

```text
idf.py -C firmware/x4-classic/loader -B build/x4c-loader bootloader partition-table
python scripts/check.py --x4c-loader
```

The build produces `bootloader/bootloader.bin` and `partition_table/partition-table.bin` under `build/x4c-loader`. To enable Keyferry selection, add `-D KF_X4C_APP_IMAGE=/absolute/path/to/keyferry.bin` before the build targets. Supply the exact Keyferry app binary for the installation. The app slot holds up to 2 MiB. Rebuild the loader when the bound app changes. Without a bound app, the loader starts CrossPoint.

Both X4 Classic SDK projects refuse flash, erase, DFU and OTA-data targets. Use a verified X4 Classic install or restore package with a write plan for the inspected device. The SDK flash manifests omit all write destinations.

The production dispatch check uses the pinned SDK sources. Set `KEYFERRY_X4_LOADER_IDF` to the ESP-IDF v5.5.5 checkout if it lives outside `.tools/esp-idf-v5.5.5`. Keep CMake and a native C compiler on PATH.

## Limits

This bootloader and partition table require validation and a recoverable backup on the exact device before installation. Replacing just the bootloader with a stock bootloader while keeping the Keyferry table is unsupported. The apps share the same flash trust boundary, so the reader can access Keyferry data. Board-level wake behavior and boot timing still require hardware qualification.
