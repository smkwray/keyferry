#pragma once

#include <optional>

#include "x4_policy.h"

namespace keyferry::x4 {

bool InitializePins();
std::uint8_t ReadButtons();
StoreStatus InitializeStores();
std::optional<std::uint8_t> ReadFactoryScreenType();
bool RestoreReaderUsb(UsbHandoff& handoff);

using TakeScreen = bool (*)(void*, DisplayUpdates&, Screen*);
using EndRefresh = void (*)(void*);
bool StartDisplay(Screen initial, bool rotated, void* context = nullptr,
                  TakeScreen take = nullptr, EndRefresh end = nullptr);
bool DisplayReady();
bool DisplayFailed();
bool StopDisplay();

}  // namespace keyferry::x4
