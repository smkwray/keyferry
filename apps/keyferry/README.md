# Desktop app

The Keyferry desktop app runs on the controller. It sends text and hotkeys, manages each board's settings and USB files, and opens the secure-text dialog. Closing the app leaves the Keyferry service running.

## Build and install

You need Rust (the version in `rust-toolchain.toml`) and Python 3.11 or newer. From the repository root:

```text
cargo build --release --locked    # keyferry, keyferryd, keyferry-pairing and keyctl in target/release
```

To let the app set up new boards, first [build the board firmware](../../firmware/README.md#building) and set `KEYFERRY_BOARD_FIRMWARE` to its folder for the command above. The firmware then becomes part of the app. Without it, the app works as usual but doesn't offer to set up boards.

Then install for the current user. Without `Apply`, each installer only prints what it would do.

```text
# Windows
powershell -File scripts/install_windows_controller.ps1 -Mode Apply `
  -ControllerExecutable target\release\keyferry.exe -DaemonExecutable target\release\keyferryd.exe `
  -PairingExecutable target\release\keyferry-pairing.exe -CliExecutable target\release\keyctl.exe

# macOS
sh scripts/package_macos_app.sh target/release/keyferry target/release/keyferryd \
  target/release/keyferry-pairing target/release/keyctl Keyferry.app
sh scripts/install_unix_controller.sh --controller Keyferry.app --mode Apply
```

`keyctl` is installed next to the app: `%LOCALAPPDATA%\Programs\Keyferry\keyctl.exe` on Windows, `~/Applications/Keyferry.app/Contents/MacOS/keyctl` on macOS. macOS may ask you to [approve the first launch](https://support.apple.com/en-us/102445), and to allow Bluetooth.

## Set up a board

Open Keyferry, choose an owner password, enter your Wi-Fi network if you want to use it, and select **Set up a board**. Plug the board in when Keyferry asks. Keyferry recognizes the board, installs its firmware, gives it its own identity and authorizes this computer. Then move the board to the computer you want to control; it should connect by itself.

This supports the Waveshare GEEK, LILYGO T-Dongle-S3 and AtomS3 Lite. It has been tested with simulated boards and an ESP32-S3 emulator, not yet with a physical board. Everything on the board is replaced. Unplug any other ESP32 boards first: Keyferry looks for the one you plug in after selecting **Set up a board**, but it can only go by what the system reports. It refuses one whose memory doesn't match a supported model, and asks before replacing a board that already runs Keyferry.

If the board doesn't answer, Keyferry asks you to hold its BOOT button while plugging it in. A board that already runs Keyferry always needs this. If setup is interrupted, start it again with the same board and it continues.

The first setup creates your owner kit: `%LOCALAPPDATA%\keyferry\owner\owner-kit.json` on Windows, `~/Library/Application Support/keyferry/owner/owner-kit.json` on macOS. You need that file and the owner password to add boards and computers, so back up both. Keyferry can't recover either one. To add another board later, use **Setup & security**.

To let another computer control a board that is already set up, open Keyferry there, select **I already have a Keyferry…** if the button is shown, pick your owner-kit file, enter the owner password and choose the board. Do this on each computer; never copy one computer's authorization to another.

Boards connect to your computer over the private network, or over a Bluetooth control link while they act as a USB keyboard. Don't pair that link in the system's Bluetooth settings. Your authorized computers can share a board with each other over Tailscale, on TCP ports 18043 and 18044 ([network settings](../keyctl/README.md#controller-network)).

To check changes to the code, run `cargo fetch --locked`, then `python scripts/check.py --strict`, which also needs a C++17 compiler.

## Send

**Send** shows the board's status, a text box and a hotkey field. Send when it shows **Ready**; **Stop** or Esc cancels active work. The text box and hotkey field clear after sending. **Send a file…** types the contents of a text file instead. Choosing a file this way may add its name to the operating system's recent files; pasting the path avoids that.

**Save as USB file** publishes the text as `MESSAGE.TXT` on the board's read-only `KEYFERRY` drive, replacing whatever was there. On firmware that supports several files, **Choose USB files…** shows names and sizes before publishing up to 16 files (256 KiB in all) together, and **Refresh drive** shows what is published. Open the files on the computer connected by USB; publishing does not copy them anywhere or type them. [Firmware](../../firmware/README.md#usb-file-handoff) describes the file name rules.

## Devices

**Devices** lists your boards by model (**LILYGO**, **Waveshare GEEK**, **AtomS3 Lite**, **Waveshare AMOLED**), as each board reports it, with the start of its device ID beside it. A board keeps its model name while offline; one this computer has never seen online shows **Unknown model**. The same name appears in the secure-text dialog, `keyctl devices` and the agent tools.

Select a board to open **Connection / Wi-Fi**, **Keyboard & display** or **USB maintenance**. Each page acts only on that board and shows its device ID. USB maintenance needs that board plugged into this computer and the owner-kit password.

To switch to Bluetooth keyboard output, choose **Bluetooth keyboard** under **Keyboard & display**; the board restarts, and you pair it from the target's Bluetooth settings. **USB keyboard** switches back.

**Screen on** and **Screen off** apply without a restart and persist across unplugging. To protect the panel, **Screen on** lights the display for 60 seconds after boot, a status change, a BOOT press or choosing **Screen on** again, then lets it sleep. The image shifts by a couple of pixels while lit.

In USB keyboard mode, a board that no controller holds advertises its Bluetooth control link; choose it under **Devices** (there is no manual controller selection). Pairing the board as a Bluetooth keyboard for the target is separate.

## Secure text

For passwords, use **Secure text…** on the Send page instead of the text box. With the target's password field focused, type into the masked dialog and press Enter (or **Send once**); Esc cancels.

An agent can open the same dialog with `keyctl secure-text DEVICE_UUID [--wake none|mouse|mac-login]`; the request itself sends no input. Run it in the logged-in desktop session where the person will type, with the local Keyferry service running. On macOS the dialog keeps running after `keyctl` exits.

- The dialog accepts 1–256 printable ASCII characters and rejects anything else without replacing it. Use the U.S. or ABC input source with Caps Lock off. **Enter after text** is on by default; change the default under **Typing**.
- An optional wake step, not saved, runs first: **Mouse movement** (a tiny move out and back, no click; needs a board with relative mouse support) or **Mac login screen (Shift)** (a Shift tap, then a two-second wait). A failed or uncertain wake sends no text.
- The dialog keeps checking the board while it is open. If a Wi-Fi board is briefly reconnecting, **Send once** waits up to 10 seconds for it; a board that is busy, armed or in maintenance is never waited for, and nothing is sent.
- The dialog expires after two minutes, and its result closes after 30 seconds. `REQUESTED` means only that the dialog opened, not that typing or an unlock succeeded. Nothing is retried automatically.
- Never put the secret in chat, arguments or stdin, and never let an agent inspect the dialog.

Secure text keeps the secret out of agents, logs and files, but not out of the controller. It assumes the controller and its operating system are trusted: a program already running there can impersonate the local Keyferry service and capture the text. Copies in RAM, operating-system paging or crash files, and anything you copy or select in the dialog are outside Keyferry's control. Keyferry cannot see where the target's focus is, and it cannot confirm a macOS unlock or a FileVault password typed before startup.
