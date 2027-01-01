// The deck: every screen the dashboard can show, as one validated block of bytes (DECK.md).
// Plain C++ without ESP-IDF, so the host tests run the same code.
#pragma once

#include <cstddef>
#include <cstdint>

namespace keyferry::note4 {

inline constexpr int kPanelWidth = 400;
inline constexpr int kPanelHeight = 300;
inline constexpr int kPanelStride = kPanelWidth / 8;
inline constexpr std::size_t kPictureBytes = static_cast<std::size_t>(kPanelStride) * kPanelHeight;
inline constexpr std::size_t kMaxDeckBytes = 1u << 20;
inline constexpr std::size_t kTokenBytes = 16;
inline constexpr int kMaxFrames = 96;
inline constexpr int kDeckRevision = 2;  // of the format, for the host: 2 added alarms

struct Rect {
  int x = 0;
  int y = 0;
  int width = 0;
  int height = 0;
};
inline constexpr Rect kWholePanel{0, 0, kPanelWidth, kPanelHeight};

enum class Button : std::uint8_t { kUp, kDown, kOk };
inline constexpr int kButtonCount = 3;

enum class Choice : std::uint8_t { kNothing, kShowFrame, kAct, kRecord, kFetch, kKeyferry, kPowerOff, kRestart, kUpdate };
struct Binding {
  Choice choice = Choice::kNothing;
  std::uint8_t argument = 0;
};

enum class Patch : std::uint8_t { kBusy, kFailed, kStale, kListening, kPoweredOff };

// Views a deck that lives elsewhere; nothing is copied or allocated.
class Deck {
 public:
  // Checks every rule, including that every picture unpacks. False leaves this view as it was;
  // after true, drawing cannot fail. The bytes must stay unchanged while the view is in use.
  bool Load(const std::uint8_t* data, std::size_t size);

  bool loaded() const { return data_ != nullptr; }
  const std::uint8_t* data() const { return data_; }
  void IdHex(char out[17]) const;
  int home() const { return data_[20]; }
  int start() const { return data_[21]; }
  int poll_seconds(bool external_power) const;
  std::uint32_t stale_seconds() const;  // 0 = never
  std::uint32_t alert() const;
  std::uint32_t command_number() const;
  Choice command() const { return static_cast<Choice>(data_[92]); }
  const char* zone() const { return reinterpret_cast<const char*>(data_ + 40); }

  int frames() const { return data_[16]; }
  std::uint32_t key(int frame) const;
  int Find(std::uint32_t key) const;  // -1 when no frame has it
  bool shows_clock(int frame) const;
  int idle_seconds(int frame) const;
  int idle_frame(int frame) const;
  std::uint32_t alarm(int frame) const;  // Unix seconds, 0 = none
  Binding binding(int frame, Button button, bool hold) const;
  const std::uint8_t* token(int action) const;

  void DrawFrame(int frame, std::uint8_t* canvas) const;
  // An hour below 0 means the time is unknown and leaves the rectangle white.
  void DrawClock(int hour, int minute, std::uint8_t* canvas) const;
  Rect clock_area() const;
  bool has(Patch patch) const { return static_cast<int>(patch) < data_[18]; }
  Rect area(Patch patch) const;
  void Draw(Patch patch, std::uint8_t* canvas) const;

 private:
  const std::uint8_t* frame(int index) const;
  const std::uint8_t* patch_entry(Patch patch) const;
  const std::uint8_t* data_ = nullptr;
};

}  // namespace keyferry::note4
