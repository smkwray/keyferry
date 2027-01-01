#include "deck.h"

#include <algorithm>
#include <cstring>

namespace keyferry::note4 {
namespace {

constexpr std::size_t kHeaderBytes = 96;
constexpr std::size_t kFrameBytes = 36;
constexpr std::size_t kPatchBytes = 16;
constexpr std::size_t kClockBytes = 56;
constexpr std::size_t kZoneBytes = 48;
constexpr int kMaxFrames = 96;
constexpr int kMaxActions = 160;
constexpr int kMaxPatches = 8;
constexpr int kMinPollSeconds = 5;

std::uint32_t U16(const std::uint8_t* p) { return p[0] | (p[1] << 8); }
std::uint32_t U32(const std::uint8_t* p) { return U16(p) | (U16(p + 2) << 16); }

bool Zero(const std::uint8_t* p, std::size_t size) {
  return std::all_of(p, p + size, [](std::uint8_t byte) { return byte == 0; });
}

// Walks PackBits; with `out` null it only checks. True when `size` bytes make exactly one picture.
bool Unpack(const std::uint8_t* in, std::size_t size, std::uint8_t* out) {
  std::size_t read = 0;
  std::size_t written = 0;
  while (read < size) {
    const std::uint8_t control = in[read++];
    if (control == 128) return false;
    const bool literal = control < 128;
    const std::size_t count = literal ? control + 1u : 257u - control;
    const std::size_t needed = literal ? count : 1;
    if (needed > size - read || count > kPictureBytes - written) return false;
    if (out != nullptr) {
      if (literal) {
        std::memcpy(out + written, in + read, count);
      } else {
        std::memset(out + written, in[read], count);
      }
    }
    read += needed;
    written += count;
  }
  return written == kPictureBytes;
}

bool ByteAlignedOnPanel(const Rect& area) {
  return area.x % 8 == 0 && area.width % 8 == 0 && area.width > 0 && area.height > 0 &&
         area.x + area.width <= kPanelWidth && area.y + area.height <= kPanelHeight;
}

Rect ReadRect(const std::uint8_t* p) {
  return Rect{static_cast<int>(U16(p)), static_cast<int>(U16(p + 2)), static_cast<int>(U16(p + 4)),
              static_cast<int>(U16(p + 6))};
}

// Clock glyphs may start at any pixel; only their 0 bits are drawn, in black.
void DrawBlackBits(const std::uint8_t* bits, int width, int height, int x, int y, std::uint8_t* canvas) {
  const int stride = (width + 7) / 8;
  for (int row = 0; row < height; ++row, bits += stride) {
    for (int column = 0; column < width; ++column) {
      if ((bits[column / 8] & (0x80 >> (column % 8))) != 0) continue;
      const int at = x + column;
      canvas[(y + row) * kPanelStride + at / 8] &= static_cast<std::uint8_t>(~(0x80 >> (at % 8)));
    }
  }
}

struct ClockShape {
  explicit ClockShape(const std::uint8_t* block)
      : digit_width(static_cast<int>(U16(block + 8))), digit_height(static_cast<int>(U16(block + 10))),
        colon_width(static_cast<int>(U16(block + 12))), colon_height(static_cast<int>(U16(block + 14))) {}
  std::size_t digit_bytes() const { return static_cast<std::size_t>((digit_width + 7) / 8) * digit_height; }
  std::size_t colon_bytes() const { return static_cast<std::size_t>((colon_width + 7) / 8) * colon_height; }
  int digit_width, digit_height, colon_width, colon_height;
};

// Positions 1 and 6 are the colons of "H : M M" and "H H : M M".
constexpr bool IsColon(int position) { return position == 1 || position == 6; }

bool ClockValid(const std::uint8_t* block, std::size_t available) {
  if (available < kClockBytes) return false;
  const Rect area = ReadRect(block);
  const ClockShape shape(block);
  if (!ByteAlignedOnPanel(area) || block[16] > 1 || !Zero(block + 17, 3)) return false;
  // Sizes are bounded by the rectangle before they are multiplied.
  if (shape.digit_width == 0 || shape.digit_height == 0 || shape.colon_width == 0 || shape.colon_height == 0 ||
      std::max(shape.digit_width, shape.colon_width) > area.width ||
      std::max(shape.digit_height, shape.colon_height) > area.height) {
    return false;
  }
  for (int i = 0; i < 9; ++i) {
    const int x = static_cast<int>(U16(block + 20 + 4 * i));
    const int y = static_cast<int>(U16(block + 22 + 4 * i));
    const int width = IsColon(i) ? shape.colon_width : shape.digit_width;
    const int height = IsColon(i) ? shape.colon_height : shape.digit_height;
    if (x < area.x || y < area.y || x + width > area.x + area.width || y + height > area.y + area.height) {
      return false;
    }
  }
  return 10 * shape.digit_bytes() + shape.colon_bytes() <= available - kClockBytes;
}

bool ZoneValid(const std::uint8_t* zone) {
  const std::uint8_t* const end = std::find(zone, zone + kZoneBytes, std::uint8_t{0});
  return end != zone + kZoneBytes && Zero(end, static_cast<std::size_t>(zone + kZoneBytes - end)) &&
         std::all_of(zone, end, [](std::uint8_t c) { return c > 32 && c < 127; });
}

bool BindingsValid(const std::uint8_t* pairs, bool hold, int frames, int actions) {
  for (int i = 0; i < kButtonCount; ++i) {
    const std::uint8_t argument = pairs[2 * i + 1];
    switch (static_cast<Choice>(pairs[2 * i])) {
      case Choice::kShowFrame:
        if (argument >= frames) return false;
        break;
      case Choice::kRecord:
        if (!hold) return false;  // recording lasts as long as the button is down
        [[fallthrough]];
      case Choice::kAct:
        if (argument >= actions) return false;
        break;
      case Choice::kNothing:
      case Choice::kFetch:
      case Choice::kKeyferry:
      case Choice::kPowerOff:
        if (argument != 0) return false;
        break;
      default:
        return false;
    }
  }
  return true;
}

bool CommandValid(std::uint8_t kind) {
  const auto choice = static_cast<Choice>(kind);
  return choice == Choice::kNothing || choice == Choice::kKeyferry || choice == Choice::kRestart ||
         choice == Choice::kUpdate;
}

bool DeckValid(const std::uint8_t* data, std::size_t size) {
  if (data == nullptr || size < kHeaderBytes || size > kMaxDeckBytes || std::memcmp(data, "NKD1", 4) != 0 ||
      U32(data + 4) != size) {
    return false;
  }
  const int frames = data[16];
  const int actions = data[17];
  const int patches = data[18];
  if (frames < 1 || frames > kMaxFrames || actions > kMaxActions || patches > kMaxPatches || data[19] != 0 ||
      data[20] >= frames || data[21] >= frames || !Zero(data + 26, 2) || !Zero(data + 93, 3) ||
      !CommandValid(data[92]) || !ZoneValid(data + 40)) {
    return false;
  }
  const std::size_t tables = kHeaderBytes + frames * kFrameBytes + actions * kTokenBytes + patches * kPatchBytes;
  if (tables > size) return false;
  const auto block_fits = [&](std::uint32_t offset, std::uint32_t length) {
    return offset >= tables && offset <= size && length <= size - offset;
  };

  const std::uint32_t clock = U32(data + 36);
  if (clock != 0 && (!block_fits(clock, 0) || !ClockValid(data + clock, size - clock))) return false;

  for (int i = 0; i < frames; ++i) {
    const std::uint8_t* const entry = data + kHeaderBytes + i * kFrameBytes;
    const std::uint32_t offset = U32(entry);
    const std::uint32_t length = U32(entry + 4);
    if (!block_fits(offset, length) || entry[12] > 1 || entry[13] > 1 || (entry[13] == 1 && clock == 0) ||
        entry[16] >= frames || !Zero(entry + 17, 3) || !BindingsValid(entry + 20, false, frames, actions) ||
        !BindingsValid(entry + 26, true, frames, actions)) {
      return false;
    }
    if (entry[12] == 0 ? length != kPictureBytes : !Unpack(data + offset, length, nullptr)) return false;
    for (int j = 0; j < i; ++j) {
      if (U32(entry + 8) == U32(data + kHeaderBytes + j * kFrameBytes + 8)) return false;
    }
  }
  for (int i = 0; i < patches; ++i) {
    const std::uint8_t* const entry = data + tables - (patches - i) * kPatchBytes;
    const Rect area = ReadRect(entry);
    if (!ByteAlignedOnPanel(area) || U32(entry + 12) != static_cast<std::uint32_t>(area.width / 8 * area.height) ||
        !block_fits(U32(entry + 8), U32(entry + 12))) {
      return false;
    }
  }
  return true;
}

}  // namespace

bool Deck::Load(const std::uint8_t* data, std::size_t size) {
  if (!DeckValid(data, size)) return false;
  data_ = data;
  return true;
}

void Deck::IdHex(char out[17]) const {
  constexpr char kDigits[] = "0123456789abcdef";
  for (int i = 0; i < 8; ++i) {
    out[2 * i] = kDigits[data_[8 + i] >> 4];
    out[2 * i + 1] = kDigits[data_[8 + i] & 15];
  }
  out[16] = '\0';
}

int Deck::poll_seconds(bool external_power) const {
  return std::max(kMinPollSeconds, static_cast<int>(U16(data_ + (external_power ? 22 : 24))));
}
std::uint32_t Deck::stale_seconds() const { return U32(data_ + 28); }
std::uint32_t Deck::alert() const { return U32(data_ + 32); }
std::uint32_t Deck::command_number() const { return U32(data_ + 88); }

const std::uint8_t* Deck::frame(int index) const { return data_ + kHeaderBytes + index * kFrameBytes; }

std::uint32_t Deck::key(int index) const { return U32(frame(index) + 8); }

int Deck::Find(std::uint32_t wanted) const {
  for (int i = 0; i < frames(); ++i) {
    if (key(i) == wanted) return i;
  }
  return -1;
}

bool Deck::shows_clock(int index) const { return frame(index)[13] != 0; }
int Deck::idle_seconds(int index) const { return static_cast<int>(U16(frame(index) + 14)); }
int Deck::idle_frame(int index) const { return frame(index)[16]; }
std::uint32_t Deck::alarm(int index) const { return U32(frame(index) + 32); }

Binding Deck::binding(int index, Button button, bool hold) const {
  const std::uint8_t* const pair = frame(index) + (hold ? 26 : 20) + 2 * static_cast<int>(button);
  return Binding{static_cast<Choice>(pair[0]), pair[1]};
}

const std::uint8_t* Deck::token(int action) const {
  return data_ + kHeaderBytes + data_[16] * kFrameBytes + action * kTokenBytes;
}

void Deck::DrawFrame(int index, std::uint8_t* canvas) const {
  const std::uint8_t* const entry = frame(index);
  const std::uint8_t* const picture = data_ + U32(entry);
  if (entry[12] == 0) {
    std::memcpy(canvas, picture, kPictureBytes);
    return;
  }
  Unpack(picture, U32(entry + 4), canvas);
  for (std::size_t i = kPanelStride; i < kPictureBytes; ++i) canvas[i] ^= canvas[i - kPanelStride];
}

Rect Deck::clock_area() const { return ReadRect(data_ + U32(data_ + 36)); }

void Deck::DrawClock(int hour, int minute, std::uint8_t* canvas) const {
  const std::uint8_t* const block = data_ + U32(data_ + 36);
  const Rect area = ReadRect(block);
  for (int y = area.y; y < area.y + area.height; ++y) {
    std::memset(canvas + y * kPanelStride + area.x / 8, 0xFF, static_cast<std::size_t>(area.width / 8));
  }
  if (hour < 0) return;
  const bool twelve_hour = block[16] == 1;
  if (twelve_hour) hour = (hour + 11) % 12 + 1;
  const ClockShape shape(block);
  const std::uint8_t* const digits = block + kClockBytes;
  const std::uint8_t* const colon = digits + 10 * shape.digit_bytes();
  // A 24-hour clock always has two hour digits.
  const bool one_digit = twelve_hour && hour < 10;
  const int values[] = {hour / 10, hour % 10, -1, minute / 10, minute % 10};
  const int first_position = one_digit ? 0 : 4;
  for (int i = one_digit ? 1 : 0; i < 5; ++i) {
    const std::uint8_t* const at = block + 20 + 4 * (first_position + i - (one_digit ? 1 : 0));
    const int x = static_cast<int>(U16(at));
    const int y = static_cast<int>(U16(at + 2));
    if (values[i] < 0) {
      DrawBlackBits(colon, shape.colon_width, shape.colon_height, x, y, canvas);
    } else {
      DrawBlackBits(digits + values[i] * shape.digit_bytes(), shape.digit_width, shape.digit_height, x, y, canvas);
    }
  }
}

const std::uint8_t* Deck::patch_entry(Patch patch) const {
  return data_ + kHeaderBytes + data_[16] * kFrameBytes + data_[17] * kTokenBytes +
         static_cast<int>(patch) * kPatchBytes;
}

Rect Deck::area(Patch patch) const { return ReadRect(patch_entry(patch)); }

void Deck::Draw(Patch patch, std::uint8_t* canvas) const {
  const std::uint8_t* const entry = patch_entry(patch);
  const Rect area = ReadRect(entry);
  const std::uint8_t* row = data_ + U32(entry + 8);
  const std::size_t stride = static_cast<std::size_t>(area.width / 8);
  for (int y = area.y; y < area.y + area.height; ++y, row += stride) {
    std::memcpy(canvas + y * kPanelStride + area.x / 8, row, stride);
  }
}

}  // namespace keyferry::note4
