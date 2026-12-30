<div align="center">
  <img src="apps/keyferry/assets/icons/png/keyferry-256.png" width="112" alt="Keyferry"/>
  <h1>Keyferry</h1>
</div>

Keyferry lets you, or an AI agent, control one computer from another. A small ESP32-S3 board plugs into the computer you want to control and shows up there as an ordinary USB keyboard and mouse. You drive it from your own Windows PC or Mac over encrypted Wi-Fi or Bluetooth.

Nothing gets installed on the other computer, and it doesn't need a network connection. Keyferry can type at a login screen, before any remote desktop software would be running.

## What it does

- **Types for you.** Send text of any length, hotkeys, or saved key sequences.
- **Enters passwords.** A masked window keeps them out of agents, logs and files.
- **Hands over files.** Up to 16 small files (256 KiB in all) appear on the other computer as a read-only USB drive.
- **Works as a Bluetooth keyboard.** Pair it with a computer or tablet that has no free USB port.
- **Lets an agent take over.** Add an HDMI capture dongle, and any MCP client can see the other screen, move the mouse and type.

## Boards

| Board | What it is |
| --- | --- |
| Waveshare ESP32-S3-GEEK | USB stick with a color screen |
| LILYGO T-Dongle-S3 | USB stick with a small color screen |
| M5Stack AtomS3 Lite | Tiny cube with a status light |
| Waveshare ESP32-S3-Touch-AMOLED-1.8 | Touchscreen handheld |
| Xteink X4 Classic | E-reader |

The file drive has been tested on the Waveshare GEEK with Windows. The AtomS3 Lite, handheld and X4 don't have it.

### Built into other devices

Keyferry can share a device with the firmware already on it. The [X4 Classic](firmware/x4-classic/README.md) still starts as a CrossPoint e-reader, and the reader keeps both of its update slots. Hold Bottom Confirm and Power as it turns on, and it starts as a USB keyboard and mouse instead.

On the [handheld](firmware/esp32s3/handheld/README.md), Keyferry is one app in a touchscreen menu, next to a macro pad, a microSD drive, a USB microphone and a keep-awake timer.

## Get started

There are no ready-made downloads yet, so you build the [app](apps/keyferry/README.md#build-and-install) and the [firmware](firmware/README.md) from source. The app runs on Windows (x64) and Apple silicon Macs.

Once a board is set up, wait for **Ready** in the app, type into **Send** and press Ctrl+Enter. The same things work from a terminal:

```text
keyctl devices                            # list your boards
keyctl stream DEVICE --input message.txt  # type out a text file
keyctl secure-text DEVICE                 # open the password window
keyctl mcp                                # MCP server for agents
```

Keyferry knows when the keys were sent, but not whether the right window received them.

Guides: [desktop app](apps/keyferry/README.md) · [command line](apps/keyctl/README.md) · [agent control](apps/keyctl/AGENT-CONTROL.md) · [firmware](firmware/README.md)

## Security

- Only computers you authorize can control a board. Each one has its own key, so you can revoke one and keep the rest.
- The board connects out to your computer over mutually authenticated TLS. It has no web page or open port.
- If the connection drops, the board releases every key and discards unfinished work. It never retries by itself.
- Keyferry doesn't save what you send. An MCP client may keep its own history, including screenshots.

## License

MIT; see [`LICENSE`](LICENSE). Third-party components are listed in [`THIRD_PARTY.md`](THIRD_PARTY.md).

The desktop app uses [Slint](https://slint.dev) under the Slint Royalty-free License 2.0.

<a href="https://slint.dev"><img src="https://raw.githubusercontent.com/slint-ui/slint/master/logo/MadeWithSlint-logo-whitebg.png" alt="Made with Slint" height="48"></a>
