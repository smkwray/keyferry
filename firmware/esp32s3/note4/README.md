# ZecTrix NOTE4 dashboard

Firmware that turns a ZecTrix NOTE4 (ESP32-S3, 4.2" e-ink screen, three buttons, microphone, battery)
into a dashboard. A host draws the screens and the device shows them, keeps the clock, and sends back
what the user decides. This is the device's side only: [DECK.md](DECK.md) describes what a host has to
provide.

- `kf_note4/` is the dashboard as an ESP-IDF component. In a Keyferry image, the device runs either the
  dashboard or the bridge; choosing the other one restarts it.
- `check/` is the dashboard by itself.
- `setup_note4.py` sets up a device over USB and reports how it is doing. It needs Python and pyserial.

## Build and install

With the toolchain from the project setup, in PowerShell from the repository root:

```powershell
. scripts/idf_env.ps1 -ToolchainRoot .
idf.py -C firmware/esp32s3/note4/check -B build/note4 build
idf.py -C firmware/esp32s3/note4/check -B build/note4 -p PORT flash
```

The first time, run `erase-flash` instead of `flash`, then `flash`. That removes the firmware the device
came with, and its settings.

## Set up

Each password and the token is read from a file of its own. `--host` can be given up to three times for
different ways to reach the same host, and the two Wi-Fi options up to three times for more networks.

```powershell
python firmware/esp32s3/note4/setup_note4.py --port PORT setup --host dashboard.example.com `
    --host-port 8443 --tls-name dashboard.example.com --cert server.crt --token-file token.txt `
    --wifi-ssid-file ssid.txt --wifi-password-file password.txt
python firmware/esp32s3/note4/setup_note4.py --port PORT status
```

Settings can be replaced (`setup`) or erased (`forget`), but not read back.

## Buttons

The host decides what the buttons do on its screens. On the screens the device draws by itself, tap OK to
try again, hold the upper button for Keyferry, and hold the lower one to turn the device off. In Keyferry,
hold OK to come back; it also comes back by itself after half an hour without a controller. The host can
restart the device and switch it to Keyferry over the network, but not turn it off. While the USB cable is plugged in the device can't turn itself off; it waits, and a
press starts it again.

## Security

The device trusts one certificate, stored at setup, and checks the name in it. There is no other trust
store and no unencrypted mode. Anyone who can plug in a USB cable can replace the settings or the firmware,
and the stored Wi-Fi password and token are not encrypted in flash: revoke the token on the host if the
device is lost.

`-DKEYFERRY_NOTE4_TEST=ON` adds serial commands that press the buttons and read the screen. A computer
attached to such a build can approve things, so use it for tests only.

## Tests

`python scripts/check.py` runs the host tests of the deck parser, the dashboard logic and the settings
format (`kf_note4/test/`) with the rest of the project's checks.
