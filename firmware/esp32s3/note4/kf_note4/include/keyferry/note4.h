#pragma once
#include <cstddef>

namespace keyferry::note4 {

// Runs the dashboard and never returns, unless this boot was launched into Keyferry; then it
// returns at once and the caller starts the bridge.
void RunDashboardUnlessKeyferry();

struct KeyferryHooks {
  void* context = nullptr;
  // Writes bounded, metadata-only status text for the Keyferry screen.
  void (*status)(void* context, char* text, std::size_t size) = nullptr;
  // Non-blocking: closes admission for this boot and starts the release barrier. False when the
  // bridge is busy (provisioning or maintenance) and nothing changed.
  bool (*begin_leave)(void* context) = nullptr;
  // True once every key and button is confirmed released after begin_leave.
  bool (*neutral_confirmed)(void* context) = nullptr;
};

// Shows the Keyferry status screen and watches OK: a long hold leaves the bridge and restarts into
// the dashboard once the release is confirmed.
void StartKeyferryScreen(const KeyferryHooks& hooks);

}  // namespace keyferry::note4
