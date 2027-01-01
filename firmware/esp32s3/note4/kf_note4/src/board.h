// The NOTE4's own hardware apart from the panel and the audio chip: power latch, buttons, battery,
// LED, clock chip and sleep.
#pragma once

#include <cstdint>

#include "deck.h"
#include "driver/i2c_master.h"

namespace keyferry::note4 {

std::int64_t NowMs();   // since start, including sleep
std::int64_t UnixMs();  // 0 when the time is unknown
// What the host said at `told_ms`, in whole seconds. Also sets the clock chip, once an hour.
void SetUnixTime(std::int64_t seconds, std::int64_t told_ms);
// Only for a start without the time: the chip can fall minutes behind within hours. Light sleep does not.
void ReadClockChip();
bool ClockChipAhead(int* seconds);  // of the time the device goes by; false when either is unknown

// Called from the button task with debounced edges. A button already down at start reports nothing
// until it is pressed again.
using ButtonHandler = void (*)(Button button, bool down, std::int64_t at_ms);
bool BoardInit(ButtonHandler handler);
bool ButtonDown(Button button);
bool ButtonsReported();  // the handler has been told everything the buttons did so far

struct Power {
  bool external = true;
  bool powered_now = false;  // without the grace period after disconnect
  int battery_mv = 0;  // 0 = unknown
  int percent = 0;
};
Power ReadPower();

void BlinkLed(int times);  // in the background; 0 stops
void SetLed(bool on);

// Rail of the audio chip, and of the I2C pull-ups. On while anyone who switched it on needs it.
void AudioPower(bool on);
i2c_master_bus_handle_t I2cBus();
void SpeakerPower(bool on);  // the amplifier

// Light sleep until `until_ms`, a button, or a change of the charger. Only on battery: it drops USB.
// Returns soon while a button is down, the LED blinks or a computer is attached.
void LightSleep(std::int64_t until_ms);
std::int64_t AsleepMs();  // in total since start

// Releases the battery latch once no button is down. Returns only while USB powers the board.
void CutPower();
// A full system reset, once the OK button (the ROM download strap) is up. RTC memory survives.
[[noreturn]] void RestartBoard();

}  // namespace keyferry::note4
