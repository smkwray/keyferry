# Deck protocol v1

The ZecTrix NOTE4 dashboard is a thin client. A host draws every screen the device can reach as a
1-bit picture and sends them together as one **deck**. The device moves between screens without the
network, keeps the clock by itself, and contacts the host to fetch a newer deck, send a decision or
download signed firmware. The host owns wording, layout and screen rotation, so those change without
new firmware.

All integers are little-endian. Pixels are 1 bit, most significant bit first, 1 = white, 400 x 300,
always in **panel orientation**: for other rotations the host draws rotated pictures and assigns the
buttons to match.

## Transport

- HTTPS only, TLS 1.2, `ECDHE-ECDSA-CHACHA20-POLY1305` with a P-256 certificate. The device trusts exactly one
  certificate, installed over USB, and checks the certificate name. There is no other trust store
  and no plaintext mode.
- On battery every poll is a new connection. A host that issues TLS session tickets lets the device resume
  its last session, which spares it most of the handshake.
- Every request carries `Authorization: Bearer <token>`. The host stores only a hash of the token
  and can revoke it. The device opens connections and never listens.
- Every `200` and `304` carries `X-Time: <unix seconds>`, the time at which the answer leaves. The device sets its
  clock from it.
- The host writes TLS records of at most 4096 bytes, and answers with HTTP/1.1 and a
  `Content-Length` (no chunked bodies). The device waits 10 seconds for an answer, 30 for voice.

| Request | Body | Success |
| --- | --- | --- |
| `GET /v1/deck` with `If-None-Match: "<deck id>"` | none | `200` deck, or `304` |
| `GET /v1/firmware` | none | `200` signed update |
| `POST /v1/act` with `Content-Type: application/octet-stream` | 16-byte action token | `200` deck |
| `POST /v1/voice` with `Content-Type: audio/L16;rate=16000` and `X-Act: <token hex>` | 16-bit mono samples, at most 60 s; little-endian, unlike the registered `audio/L16` | `200` deck |

Every POST also carries `X-Press: <16 lowercase hex digits>`, chosen at random for each press. An automatic
repeat sends the same value and a new press always a new one, so the host can tell "the device asks again"
from "the user pressed again". The host refuses a POST without it.

A `200` answer to a POST is complete whatever its outcome: the deck's start screen tells the user
what happened. Anything else shows the *failed* patch. An action token names one decision about one
item as it was displayed; sending the same token twice has the effect of sending it once, so the
device may repeat an unanswered POST, at most twice and within 15 seconds of the press. It never
repeats a token after the user has done something else.

Every request also carries a device report, which the host logs to measure battery life:

`X-Device: deck=2;fw=1.0.0;app=0123abcd;update=ok;mv=3912;pct=71;power=usb;rssi=-58;up=86400;asleep=85900;radio=190;wakes=1440;polls=288;full=24;partial=1500`

`deck` is the revision of the deck format that the device understands. Without it, the revision is 1. Revision 2
added alarms, and a device of revision 1 discards a deck that has one. A device can return to older firmware
by itself, so the host looks at each request and uses alarms only for revision 2 or higher.

`power` is `usb` or `battery`; `up` is seconds since start, and `asleep` and `radio` are how many of them the
device slept and had its radio on; the last four are counters since start.
The first eight lowercase hex digits of the running application's ELF SHA-256 identify the build in
`app`. The `update` field reports the last known outcome. Other unknown values are omitted.

## Deck layout

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | `NKD1` |
| 4 | 4 | total length of the deck in bytes |
| 8 | 8 | deck id (lowercase hex in `ETag` and `If-None-Match`); covers everything but the start frame |
| 16 | 1 | frame count, 1 to 96 |
| 17 | 1 | action count, 0 to 160 |
| 18 | 1 | patch count, 0 to 8 |
| 19 | 1 | flags, 0 |
| 20 | 1 | home frame |
| 21 | 1 | start frame |
| 22 | 2 | seconds between polls on external power, at least 5 |
| 24 | 2 | seconds between polls on battery, at least 5 |
| 26 | 2 | reserved, 0 |
| 28 | 4 | seconds without contact before the *stale* patch is shown, 0 = never |
| 32 | 4 | alert number: when it differs from the previous deck's, blink the LED three times |
| 36 | 4 | offset of the clock block, or 0 |
| 40 | 48 | POSIX time zone, NUL padded |
| 88 | 4 | command number: when it differs from the previous deck's, do the command once |
| 92 | 1 | command: 0 nothing, 5 restart into Keyferry, 7 restart, 8 fetch firmware |
| 93 | 3 | reserved, 0 |
| 96 | 36 x frames | frame table |
| | 16 x actions | action tokens |
| | 16 x patches | patch table |
| | | clock block and pictures |

The total length is at most 1 MiB. Every offset is from the start of the deck, and every block lies
after the tables and within the total length. A deck that breaks any rule is discarded whole and the
device keeps the one it has.

### Frame entry (36 bytes)

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | picture offset |
| 4 | 4 | picture length |
| 8 | 4 | key: unique in the deck; the same subject keeps the same key from deck to deck |
| 12 | 1 | encoding: 0 raw, 1 packed |
| 13 | 1 | flags: bit 0 draw the clock |
| 14 | 2 | idle seconds, 0 = stay |
| 16 | 1 | frame to show after the idle time |
| 17 | 3 | reserved, 0 |
| 20 | 6 | tap: up, down, OK; two bytes each, kind and argument |
| 26 | 6 | hold: up, down, OK; the same |
| 32 | 4 | alarm: Unix seconds, 0 = none |

| Kind | Meaning | Argument |
| --- | --- | --- |
| 0 | nothing | 0 |
| 1 | show a frame | frame |
| 2 | send an action | action |
| 3 | record while held, then send with an action (hold only) | action |
| 4 | fetch now | 0 |
| 5 | restart into Keyferry | 0 |
| 6 | power off | 0 |

*Packed* pictures are PackBits; after unpacking to exactly 15,000 bytes, each row after the first is
XORed with the finished row above it. PackBits: a control byte `n` of 0 to 127 is followed by `n + 1`
literal bytes, 129 to 255 repeats the next byte `257 - n` times, and 128 is invalid.

### Patches (16 bytes each)

`x, y, width, height` (2 bytes each), picture offset (4), picture length (4). `x` and `width` are
multiples of 8 and the picture is raw. By position in the table: 0 *busy*, 1 *failed*, 2 *stale*,
3 *listening*, 4 *powered off* (a full screen left on the panel). The device draws a patch over the
current screen and restores what was under it when the state ends. *Failed* stays for 4 seconds. *Stale* is drawn only on
frames that show the clock; the others go over any frame.

### Clock block

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 8 | rectangle: x, y, width, height; x and width multiples of 8 |
| 8 | 4 | digit width and height |
| 12 | 4 | colon width and height |
| 16 | 1 | 1 = 12-hour time without a leading zero, 0 = 24-hour with two digits |
| 17 | 3 | reserved, 0 |
| 20 | 16 | positions of `H : M M` (x, y each) for a one-digit hour |
| 36 | 20 | positions of `H H : M M` for a two-digit hour |
| 56 | | raw pictures of `0` to `9`, then the colon; each row padded to a byte |

Widths, heights and positions are in panel orientation and every glyph lies inside the rectangle.
The device clears the rectangle to white and draws the glyphs, where 0 bits are black. Without a
valid time it leaves the rectangle white.

## Signed firmware updates

Change the command number and set kind 8 in a poll response. Keep the HTTPS connection open for
`GET /v1/firmware`, which uses the same pinned TLS, bearer token and device report. The first deck
after a boot establishes the command number without acting on it. Use a new number for each attempt. Set the
kind back to 0 under the same number once the device has the deck: on battery, kind 8 keeps its radio on.
The device allows two minutes for the body. Its exact `Content-Length` is 144 plus the image length.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | `NKU1` |
| 4 | 4 | image length in bytes, 1 through 4194304 |
| 8 | 8 | unsigned sequence, Unix seconds when signed |
| 16 | 32 | ASCII `zectrix_note4` padded with zero bytes |
| 48 | 32 | SHA-256 of the application image |
| 80 | 64 | ECDSA P-256 signature of SHA-256 of bytes 0 through 79, raw r then s, 32 bytes each, big-endian |
| 144 | variable | ESP-IDF application image |

The dashboard needs external power or at least 50% battery and an update key installed over USB.
It refuses commands during recording or a POST, and while an alarm rings or is due within three minutes.
The sequence must exceed the stored sequence.
It checks the header and signature, then receives the whole image and checks its length and digest before
it writes the inactive slot. It selects the new image only after ESP-IDF's image checks pass. Button presses during transfer are ignored.

| `update` | Meaning |
| --- | --- |
| `none` | No update known |
| `refused` | Preconditions, HTTP response, signed header or sequence rejected |
| `failed` | Transfer, image validation or storage failed |
| `pending` | Trial boot of the new image |
| `rolled-back` | The previous slot booted after an unsuccessful trial |
| `ok` | Trial confirmed |

During a trial the dashboard limits poll intervals to 15 seconds, including on battery. It ignores
restart and Keyferry requests, and turning it off returns to the previous slot. Confirmation needs both a valid deck this boot and 30 seconds of
uptime. It stores the sequence before marking the slot valid. A reset before confirmation, including
the automatic reset at five minutes, makes the bootloader return to the previous slot. If power fails
between saving the sequence and confirming the slot, sign again with a later timestamp. Refusal and
transfer failure reports last until another attempt or a restart. A full cable install clears the
trial result and keeps the stored sequence.

## Alarms

When a frame's alarm is due, the device shows that frame, plays a chime and blinks the LED until somebody presses
a button, or for 60 seconds. That press does nothing else, whatever the button is bound to. Nor does one within a
second after an alarm has ended by itself. It works on battery and without the network, within about a second of
the host's time.

- An alarm is its frame's key and its time. It rings once, also when later decks still carry it and after a restart.
  The device remembers the last 16. Another time under the same key is a new alarm.
- One that is already more than 60 seconds past when its deck arrives does not ring.
- Alarms that are due together ring one after the other, and each needs its own press.
- A press that may still become a hold, and a recording, go first. A refresh that has begun does too; a full one
  takes about two seconds.
- While it rings, the device goes on polling. A deck without that alarm, or with another time for it, ends it. Any
  other answer to a POST is shown, and a restart or Keyferry command carried out, once it is silent. So is a frame
  that the alarm kept from being drawn.
- No patch covers the frame while it rings, and its idle time starts afterwards.
- The device needs the time and the deck. After a restart it has no alarms until it has reached the host. Nothing
  rings in Keyferry or while the device is off.

## Device behavior

- A press shorter than 500 ms is a tap, and a longer one is a hold, which acts while the button is still
  down. Where a hold records, that starts after 400 ms and ends on release. A button without a hold on the
  frame acts as soon as it goes down. The LED is on while holding on will do something, and goes off when it
  has.
- A hold counts only if it began after the displayed picture finished changing, so a decision always refers
  to a screen the user could see. Taps count at any time, also one after the other while the panel is still busy. Put
  only things on a tap that need no reading first.
- No hold decides anything on a frame that a patch covers, other than *stale*. When a POST fails, the device
  returns to the frame it was sent from and shows *failed* there. The buttons stay live under that one
  patch, so the same press tries again, unless a new deck has arrived since the decision.
- When a new deck arrives, the device stays on the frame with the same key and redraws only if its
  picture changed. If that key is gone it goes home. Answers to a POST show the start frame,
  and so does the first deck after power-up.
- Idle time counts from the last press or from the arrival of the frame, whichever is later.
- After a press, screens change with a fast refresh that leaves slight traces. A full refresh clears them with
  the first change after ten seconds without a press.
- A command in the first deck after power-up is taken as done. In Keyferry, the device comes back to the
  dashboard after half an hour without a controller.
- On external power the radio stays on. On battery the device sleeps between minutes, redraws only
  the clock, and turns the radio on for a poll or a decision, or as soon as a recording starts. Failed
  polls back off to once an hour (once a minute on external power); a press retries sooner. On battery,
  a press also starts a poll when the last contact is more than 60 seconds old; what the press does never
  waits for it.
