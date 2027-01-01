#include "screens.h"

#include <cstring>

#include "deck.h"
#include "font.h"

namespace keyferry::note4 {
namespace {

constexpr int kMargin = 28;

const font::Glyph& GlyphFor(const font::Font& font, char c) {
  return font.glyphs[(c >= 32 && c < 127 ? c : '?') - 32];
}

int Width(const font::Font& font, const char* text, std::size_t length) {
  int width = 0;
  for (std::size_t i = 0; i < length; ++i) width += GlyphFor(font, text[i]).advance;
  return width;
}

void DrawLine(const font::Font& font, const char* text, std::size_t length, int x, int baseline,
              std::uint8_t* canvas) {
  for (std::size_t i = 0; i < length; ++i) {
    const font::Glyph& glyph = GlyphFor(font, text[i]);
    const std::uint8_t* const bits = font.bits + glyph.offset;
    const int stride = (glyph.width + 7) / 8;
    for (int row = 0; row < glyph.height; ++row) {
      for (int column = 0; column < glyph.width; ++column) {
        if ((bits[row * stride + column / 8] & (0x80 >> (column % 8))) == 0) continue;
        const int px = x + glyph.left + column;
        const int py = baseline - glyph.top + row;
        if (px < 0 || px >= kPanelWidth || py < 0 || py >= kPanelHeight) continue;
        canvas[py * kPanelStride + px / 8] &= static_cast<std::uint8_t>(~(0x80 >> (px % 8)));
      }
    }
    x += glyph.advance;
  }
}

// Left-aligned and wrapped at spaces; returns the next baseline.
int DrawText(const font::Font& font, const char* text, int baseline, std::uint8_t* canvas) {
  while (*text != '\0') {
    std::size_t take = 0;
    std::size_t at = 0;
    while (text[at] != '\0' && text[at] != '\n') {
      std::size_t end = at + 1;
      while (text[end] != '\0' && text[end] != '\n' && text[end] != ' ') ++end;
      if (take > 0 && Width(font, text, end) > kPanelWidth - 2 * kMargin) break;
      take = at = end;
    }
    DrawLine(font, text, take, kMargin, baseline, canvas);
    baseline += font.line_height;
    text += take;
    if (*text == '\n' || *text == ' ') ++text;
  }
  return baseline;
}

void DrawMessage(const char* title, const char* body, const char* keys, std::uint8_t* canvas) {
  std::memset(canvas, 0xFF, kPictureBytes);
  const int below = DrawText(font::kTitle, title, 66, canvas);
  DrawText(font::kBody, body, below - 4, canvas);
  if (keys == nullptr) return;
  int lines = 1;
  for (const char* c = keys; *c != '\0'; ++c) lines += *c == '\n';
  DrawText(font::kBody, keys, kPanelHeight - 22 - (lines - 1) * font::kBody.line_height, canvas);
}

constexpr char kKeys[] = "OK: try again\nHold up: Keyferry\nHold down: turn off";
constexpr char kKeysNoRetry[] = "Hold up: Keyferry\nHold down: turn off";

}  // namespace

void DrawScreen(Screen screen, std::uint8_t* canvas) {
  switch (screen) {
    case Screen::kNothing:
    case Screen::kDeck:
      break;
    case Screen::kNotSetUp:
      DrawMessage("Not set up yet", "Plug it into your computer and run the setup tool.", kKeysNoRetry, canvas);
      break;
    case Screen::kConnecting:
      DrawMessage("Connecting", "Getting your dashboard.", kKeysNoRetry, canvas);
      break;
    case Screen::kNoWifi:
      DrawMessage("No Wi-Fi", "None of the saved networks could be joined. It keeps trying.", kKeys, canvas);
      break;
    case Screen::kNoHost:
      DrawMessage("No answer", "Wi-Fi works, but the dashboard computer isn't answering. It keeps trying.", kKeys,
                  canvas);
      break;
    case Screen::kRefused:
      DrawMessage("Not accepted", "The dashboard computer turned this device away. Set it up again.", kKeys, canvas);
      break;
    case Screen::kLowBattery:
      DrawMessage("Battery empty", "Charge it with a USB-C cable, then press the lower side button.", nullptr, canvas);
      break;
    case Screen::kOff:
      DrawMessage("Off", "Press the lower side button to turn it on.", nullptr, canvas);
      break;
    case Screen::kUpdating:
      DrawMessage("Updating...", "", nullptr, canvas);
      break;
    case Screen::kNoKeyferry:
      DrawMessage("No Keyferry here", "This version only has the dashboard.", nullptr, canvas);
      break;
  }
}

void DrawKeyferryScreen(const char* status, std::uint8_t* canvas) {
  DrawMessage("Keyferry", status, "Hold OK: back to the dashboard", canvas);
}

}  // namespace keyferry::note4
