#!/usr/bin/env python3
"""Set up a ZecTrix NOTE4 dashboard over its USB cable, or ask how it is doing.

Passwords and the token are read from files and never shown.
"""

import argparse
import base64
import ssl
import struct
import sys
import time
import zlib
from pathlib import Path

import serial
from serial.tools import list_ports

WIDTH, HEIGHT = 400, 300


def secret(path, keep_spaces=False):
    data = Path(path).read_bytes()
    return data.rstrip(b"\r\n") if keep_spaces else data.strip()


def certificate(path):
    data = Path(path).read_bytes()
    if b"-----BEGIN CERTIFICATE-----" in data:
        return ssl.PEM_cert_to_DER_cert(data.decode("ascii"))
    return data


def text(value, what, least, most):
    data = value if isinstance(value, bytes) else value.encode("ascii")
    if not least <= len(data) <= most:
        sys.exit(f"The {what} must be {least} to {most} characters long.")
    return bytes([len(data)]) + data


def settings_record(args):
    """The record described in kf_note4/src/settings.h."""
    if len(args.wifi_ssid_file) != len(args.wifi_password_file) or not 1 <= len(args.wifi_ssid_file) <= 3:
        sys.exit("Give one to three Wi-Fi networks, each with a name file and a password file.")
    if not 1 <= len(args.host) <= 3:
        sys.exit("Give one to three hosts.")
    record = b"KFD1" + bytes([len(args.wifi_ssid_file)])
    for name, password in zip(args.wifi_ssid_file, args.wifi_password_file):
        record += text(secret(name, keep_spaces=True), "Wi-Fi name", 1, 32)
        password = secret(password, keep_spaces=True)
        record += text(password, "Wi-Fi password", 8 if password else 0, 64)
    record += struct.pack("<HB", args.host_port, len(args.host))
    for host in args.host:
        record += text(host, "host", 1, 63)
    record += text(args.tls_name, "certificate name", 1, 63)
    record += text(secret(args.token_file), "token", 16, 128)
    der = certificate(args.cert)
    record += struct.pack("<H", len(der)) + der
    return record + struct.pack("<I", zlib.crc32(record))


def open_port(name):
    """Opens the port only when it belongs to an ESP32-S3's built-in USB, without resetting the board."""
    found = {port.device.upper(): port for port in list_ports.comports()}.get(name.upper())
    if found is None:
        raise ConnectionError(f"{name} is not there. Is the cable plugged in?")
    if (found.vid, found.pid) != (0x303A, 0x1001):
        sys.exit(f"{name} is some other device.")
    port = serial.Serial()
    port.port = name
    port.timeout = 0.2
    port.write_timeout = 5
    port.dtr = port.rts = False  # the board reads some changes of these as a reset
    port.open()
    return port


def ask(port, command, timeout=5.0):
    """Sends one line and returns the device's answer."""
    port.reset_input_buffer()
    port.write(command.encode("ascii") + b"\n")
    received = b""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        received += port.read(4096)
        lines = received.split(b"\n")
        for line in lines[:-1]:
            if line.startswith(b"@"):
                return line[1:].decode("ascii", "replace").strip()
    raise ConnectionError("The device did not answer. Does it run the dashboard?")


def expect_ok(answer):
    if answer != "ok":
        sys.exit(f"The device refused: {answer.removeprefix('error ')}.")


def status(port):
    return dict(item.split("=", 1) for item in ask(port, "status").split()[1:])


def wait_for_host(name):
    """After setup the device restarts; say whether it reaches the host."""
    print("Stored. Waiting for the device to reach the host...")
    now = {}
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        time.sleep(2)
        try:
            with open_port(name) as port:
                now = status(port)
        except (ConnectionError, OSError):
            continue  # still restarting
        if int(now["contact_s"]) >= 0:
            print("The dashboard is connected.")
            return
    if now.get("wifi") == "on":
        sys.exit("Wi-Fi works, but the host gives no usable answer. Check the host, port, certificate and token.")
    sys.exit("The device did not join Wi-Fi. Check the network name and password.")


def write_png(path, picture):
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    stride = WIDTH // 8
    rows = b"".join(b"\0" + picture[y * stride : (y + 1) * stride] for y in range(HEIGHT))
    header = struct.pack(">IIBBBBB", WIDTH, HEIGHT, 1, 0, 0, 0, 0)
    Path(path).write_bytes(
        b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--port", required=True, help="the device's serial port, such as COM3 or /dev/ttyACM0")
    actions = parser.add_subparsers(dest="action", required=True)
    setup = actions.add_parser("setup", help="store Wi-Fi, host and token, replacing what was there")
    setup.add_argument("--host", action="append", required=True, help="name or address of the host; up to three ways")
    setup.add_argument("--host-port", type=int, default=8443)
    setup.add_argument("--tls-name", required=True, help="the name in the host's certificate")
    setup.add_argument("--cert", required=True, help="the host's certificate, PEM or DER")
    setup.add_argument("--token-file", required=True)
    setup.add_argument("--wifi-ssid-file", action="append", required=True, help="up to three networks")
    setup.add_argument("--wifi-password-file", action="append", required=True, help="in the same order")
    key = actions.add_parser("update-key", help="store a raw P-256 public key for signed firmware updates")
    key.add_argument("public", type=Path)
    actions.add_parser("status", help="show what the device is doing")
    actions.add_parser("restart")
    actions.add_parser("forget", help="erase Wi-Fi, host and token")
    press = actions.add_parser("press", help="press a button (test builds only)")
    press.add_argument("button", choices=["up", "down", "ok"])
    press.add_argument("ms", type=int)
    screen = actions.add_parser("screen", help="save what the screen shows as a PNG (test builds only)")
    screen.add_argument("file")
    args = parser.parse_args()

    record = settings_record(args) if args.action == "setup" else None
    if args.action == "update-key":
        point = args.public.read_bytes()
        if len(point) != 65 or point[0] != 4:
            sys.exit("Expected a 65-byte uncompressed P-256 public key.")
    with open_port(args.port) as port:
        if args.action == "setup":
            expect_ok(ask(port, "setup " + base64.b64encode(record).decode("ascii")))
        elif args.action == "update-key":
            expect_ok(ask(port, "update-key " + base64.b64encode(point).decode("ascii")))
        elif args.action == "status":
            for name, value in status(port).items():
                print(f"{name:14} {value}")
        elif args.action in ("restart", "forget"):
            expect_ok(ask(port, args.action))
        elif args.action == "press":
            expect_ok(ask(port, f"press {args.button} {args.ms}", args.ms / 1000 + 5))
        elif args.action == "screen":
            answer = ask(port, "screen", 15)
            if not answer.startswith("screen "):
                expect_ok(answer)
            write_png(args.file, base64.b64decode(answer[7:]))
    if args.action == "setup":
        wait_for_host(args.port)


if __name__ == "__main__":
    try:
        main()
    except (ConnectionError, serial.SerialException) as error:
        sys.exit(str(error))
