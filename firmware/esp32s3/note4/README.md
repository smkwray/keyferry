# ZecTrix NOTE4 dashboard

Firmware that turns a ZecTrix NOTE4 (ESP32-S3, 4.2" e-ink screen, three buttons, microphone, speaker,
battery) into a dashboard. A host draws the screens and the device shows them, keeps the clock, rings alarms, and
sends back what the user decides. This is the device's side only: [DECK.md](DECK.md) describes what a host has to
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

## Signed Wi-Fi updates

Install the bootloader, partition table, application and blank OTA selection together by cable
with the full `flash` command above. This boots the first of two 4 MiB slots and keeps existing
dashboard and bridge settings. Use a fresh build directory when changing layouts. An app-only
write can leave the other slot selected. The separate `setup-board` provisioning command
replaces NVS, including the dashboard settings, update key and saved sequence.

Use Python with `cryptography` to create a key pair once. Keep the unencrypted private PEM in a
private directory outside the checkout and the host's download directory. The dashboard receives
only the 65-byte public key, over USB. Neither `setup` nor `forget` changes that key.

```powershell
$tools = "firmware/esp32s3/note4"
python "$tools/sign_note4.py" generate "$HOME/note4.pem" "$HOME/note4.pub"
python "$tools/setup_note4.py" --port PORT update-key "$HOME/note4.pub"
python "$tools/sign_note4.py" sign "$HOME/note4.pem" build/note4/keyferry_note4_check.bin build/update.nku
```

Sign the application you intend to run. For the combined dashboard and bridge, use its
`keyferry_hil_endpoint.bin`. The standalone example above installs only the dashboard.
Use a fresh output filename and a later signing second for each new release. The host serves
the signed file and requests an update as described in [DECK.md](DECK.md). Leave it reachable
during the trial. Check `app` and `update` with `status` or in the next host report.

Anyone with the private key can authorize code that runs with full access to both functions
and their stored credentials. To replace a lost key, install a new public key over USB. This
changes which signatures are trusted and keeps the saved sequence. Cable installs need no key.

A signed file can be installed until a later-signed one has been confirmed over Wi-Fi. That includes one whose
trial failed, and a cable install does not change it. To retire such a file, sign and install a newer one over Wi-Fi.

## Buttons

The host decides what the buttons do on its screens. On the screens the device draws by itself, tap OK to
try again, hold the upper button for Keyferry, and hold the lower one to turn the device off. In Keyferry,
hold OK to come back; it also comes back by itself after half an hour without a controller. The host can
restart the device and switch it to Keyferry over the network, but not turn it off. While the USB cable is plugged in the device can't turn itself off; it waits, and a
press starts it again.

## Alarms

The host can give a screen an alarm time. The device then shows that screen, chimes and blinks its light, also on
battery and while the host can't be reached. Any button silences it, and it stops by itself after a minute.
Nothing rings in Keyferry, while the device is off, or after a restart until the host has been reached again.

## Security

The device trusts one certificate, stored at setup, and checks the name in it. There is no other trust
store and no unencrypted mode. Anyone who can plug in a USB cable can replace the settings or the firmware,
and the stored Wi-Fi password and token are not encrypted in flash: revoke the token on the host if the
device is lost.

`-DKEYFERRY_NOTE4_TEST=ON` adds serial commands that press the buttons, read the screen and ring the chime. A computer
attached to such a build can approve things, so use it for tests only.

## Tests

`python scripts/check.py` runs the host tests of the deck parser, the dashboard logic, the chime and the settings
format (`kf_note4/test/`) with the rest of the project's checks. Run
`python firmware/esp32s3/note4/kf_note4/test/test_sign.py` with `cryptography` to check signing.
