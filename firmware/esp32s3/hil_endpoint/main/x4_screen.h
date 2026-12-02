// X4 Classic Keyferry status screen. Platform-free so native tests render the production layout.
#pragma once

#include <cstdint>
#include <cstring>

#include "x4_policy.h"
#include "x4_screen_assets.h"

namespace keyferry::x4::render {

inline constexpr int kWidth = 800;
inline constexpr int kHeight = 480;
inline constexpr int kRow = kWidth / 8;
// Partial refreshes redraw only these unrotated rows, so every state-dependent pixel stays inside.
inline constexpr int kDynamicTop = 106;
inline constexpr int kDynamicEnd = 306;
inline constexpr int kMargin = 48;

class Canvas {
 public:
  Canvas(std::uint8_t* frame, bool rotated) : frame_(frame), rotated_(rotated) {}

  void Clear() { std::memset(frame_, 0xFF, static_cast<std::size_t>(kRow) * kHeight); }

  void Set(int x, int y, bool ink) {
    if (x < 0 || y < 0 || x >= kWidth || y >= kHeight) return;
    if (rotated_) {
      x = kWidth - 1 - x;
      y = kHeight - 1 - y;
    }
    const auto mask = static_cast<std::uint8_t>(0x80U >> (x % 8));
    auto& byte = frame_[y * kRow + x / 8];
    byte = ink ? static_cast<std::uint8_t>(byte & ~mask) : static_cast<std::uint8_t>(byte | mask);
  }

  void Fill(int x, int y, int width, int height) {
    for (int row = y; row < y + height; ++row) {
      for (int column = x; column < x + width; ++column) Set(column, row, true);
    }
  }

  void Bits(const std::uint8_t* bits, int width, int height, int x, int y) {
    const int stride = (width + 7) / 8;
    for (int row = 0; row < height; ++row) {
      for (int column = 0; column < width; ++column) {
        if (bits[row * stride + column / 8] & (0x80U >> (column % 8))) Set(x + column, y + row, true);
      }
    }
  }

  void Disc(int cx, int cy, int radius, int hole = 0) {
    for (int dy = -radius; dy <= radius; ++dy) {
      for (int dx = -radius; dx <= radius; ++dx) {
        const int distance = dx * dx + dy * dy;
        if (distance <= radius * radius && distance >= hole * hole) Set(cx + dx, cy + dy, true);
      }
    }
  }

  static const assets::Glyph* Find(const assets::Font& font, char character) {
    if (character < font.first || character > font.last) return nullptr;
    return &font.glyphs[character - font.first];
  }

  static int Width(const assets::Font& font, const char* text) {
    int width = 0;
    for (; *text != '\0'; ++text) {
      if (const auto* glyph = Find(font, *text)) width += glyph->advance;
    }
    return width;
  }

  // Draws from a left baseline origin and returns the x after the text.
  int Text(const assets::Font& font, int x, int baseline, const char* text) {
    for (; *text != '\0'; ++text) {
      const auto* glyph = Find(font, *text);
      if (glyph == nullptr) continue;
      Bits(font.bits + glyph->offset, glyph->width, glyph->height, x + glyph->left,
           baseline - glyph->top);
      x += glyph->advance;
    }
    return x;
  }

 private:
  std::uint8_t* frame_;
  bool rotated_;
};

inline const char* LinkWord(Link link) {
  switch (link) {
    case Link::kStarting: return "Starting...";
    case Link::kLocked: return "Locked";
    case Link::kConnecting: return "Connecting...";
    case Link::kAuthenticated: return "Connected";
    case Link::kFault: return "Needs attention";
  }
  return "Unknown";
}

inline const char* ResultWord(protocol::ResultCode result) {
  switch (result) {
    case protocol::ResultCode::kEmitted: return "Sent";
    case protocol::ResultCode::kAborted: return "Stopped";
    case protocol::ResultCode::kRejected: return "Refused";
    case protocol::ResultCode::kUnknown: return "Uncertain";
    default: return "None yet";
  }
}

// One notice line: a storage fault outranks exit progress; empty while idle.
inline const char* Notice(const Screen& screen) {
  switch (screen.stores) {
    case StoreStatus::kMissing: return "Setup data missing";
    case StoreStatus::kInvalid: return "Setup data invalid";
    case StoreStatus::kOverlap: return "Setup data conflict";
    case StoreStatus::kNvsError: return "Private storage error";
    case StoreStatus::kReady: break;
  }
  switch (screen.exit) {
    case ExitState::kWaiting: return "Releasing keys...";
    case ExitState::kConfirmed:
    case ExitState::kOffline: return "Keys released. Opening the reader...";
    case ExitState::kUnconfirmed:
    case ExitState::kTimeout: return "Unplug USB: key release not confirmed";
    case ExitState::kUsbError: return "USB handoff failed. Press Reset.";
    case ExitState::kPanelError: return "Display handoff failed. Press Reset.";
    case ExitState::kIdle: break;
  }
  return "";
}

inline void Paint(Canvas& canvas, const Screen& screen) {
  canvas.Clear();
  // Header and footer are identical in every state.
  canvas.Bits(assets::kMarkBits, assets::kMarkSize, assets::kMarkSize, kMargin, 20);
  canvas.Text(assets::kTitle, kMargin + assets::kMarkSize + 22, 78, "Keyferry");
  canvas.Fill(kMargin, 99, kWidth - 2 * kMargin, 2);
  canvas.Fill(kMargin, 332, kWidth - 2 * kMargin, 2);
  int x = canvas.Text(assets::kBody, kMargin, 384, "Hold ");
  x = canvas.Text(assets::kBodyBold, x, 384, "Back");
  canvas.Text(assets::kBody, x, 384, " to return to the reader");
  canvas.Text(assets::kSmall, kMargin, 428, "If typing gets stuck, unplug the USB cable.");

  // State-dependent rows, all inside the partial-refresh window.
  const bool connected = screen.link == Link::kAuthenticated;
  canvas.Disc(kMargin + 14, 157, 14, connected ? 0 : 10);
  canvas.Text(assets::kStatus, kMargin + 44, 172, LinkWord(screen.link));
  const int value_x = kMargin + Canvas::Width(assets::kBody, "Last command") + 28;
  canvas.Text(assets::kBody, kMargin, 222, "Typing");
  canvas.Text(assets::kBodyBold, value_x, 222, screen.armed ? "Active" : "Ready");
  canvas.Text(assets::kBody, kMargin, 258, "Last command");
  canvas.Text(assets::kBodyBold, value_x, 258, ResultWord(screen.result));
  canvas.Text(assets::kBodyBold, kMargin, 294, Notice(screen));
}

}  // namespace keyferry::x4::render
