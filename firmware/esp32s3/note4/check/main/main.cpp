#include "keyferry/note4.h"

#include <cstdio>

extern "C" void app_main() {
  keyferry::note4::RunDashboardUnlessKeyferry();
#if defined(KEYFERRY_NOTE4_BRIDGE)
  keyferry::note4::KeyferryHooks hooks;
  hooks.status = [](void*, char* text, std::size_t size) { std::snprintf(text, size, "Stand-in for the bridge"); };
  hooks.in_use = [](void*) { return false; };
  hooks.begin_leave = [](void*, bool) { return true; };
  hooks.neutral_confirmed = [](void*) { return true; };
  keyferry::note4::StartKeyferryScreen(hooks);
#endif
}
