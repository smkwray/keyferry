// The screens the device draws by itself, for when there is no deck. Plain C++, host-tested.
#pragma once

#include <cstdint>

namespace keyferry::note4 {

enum class Screen : std::uint8_t {
  kNothing,  // leave the panel as it is
  kDeck,
  kNotSetUp,
  kConnecting,
  kNoWifi,
  kNoHost,
  kRefused,
  kLowBattery,
  kOff,
  kNoKeyferry,
  kUpdating,
};

// `canvas` is one whole panel picture.
void DrawScreen(Screen screen, std::uint8_t* canvas);
// The status may hold several lines.
void DrawKeyferryScreen(const char* status, std::uint8_t* canvas);

}  // namespace keyferry::note4
