// What the device keeps between starts, and the line protocol on USB Serial/JTAG that sets it up.
//
//   setup <base64 of a settings record>   checks and stores it, then restarts
//   update-key <base64 P-256 point>       installs the verification key independently
//   forget                                erases it, then restarts
//   status                                one line of numbers
//   restart
//
// Every answer is one line that starts with "@". Settings can be written but never read back, and
// neither the answers nor the log name a network, the host or the token.
#pragma once

#include <cstddef>
#include <cstdint>

#include "deck.h"
#include "settings.h"

namespace keyferry::note4 {

// False when there are none, or they are not usable.
bool LoadSettings(Settings* out);
// The address where the host last answered; empty when unknown.
void LoadAddress(char out[16]);
void SaveAddress(const char* address);

struct SerialHooks {
  void (*status)(char* text, std::size_t size) = nullptr;
  // Only used by builds with KEYFERRY_NOTE4_TEST, which add four commands:
  //   press <up|down|ok> <ms>   presses a button
  //   screen                    sends what the panel shows, in base64
  //   unplug <seconds>          leaves USB and behaves as on battery for that long
  //   ring <seconds>            rings like an alarm for that long, or until a button is pressed
  void (*press)(Button button, bool down) = nullptr;
  const std::uint8_t* (*screen)() = nullptr;
  void (*unplug)(int seconds) = nullptr;
  void (*ring)(int seconds) = nullptr;
};
bool SerialStart(const SerialHooks& hooks);

}  // namespace keyferry::note4
