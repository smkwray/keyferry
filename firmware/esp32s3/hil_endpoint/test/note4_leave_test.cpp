// Leaving Keyferry for the NOTE4 dashboard, on the production runtime methods.
#define KEYFERRY_BOARD_NOTE4 1
#include "x4_release_test.cpp"

namespace {
// Completes one release report at a time. Only the mouse report that follows the keyboard's
// can confirm the pair.
void ReleaseUntilConfirmed(HilRuntime& runtime) {
  bool keyboard_released = false;
  for (unsigned reports = 0; !runtime.HandheldNeutralConfirmed(); ++reports) {
    assert(reports < 6);
    runtime.SubmitUsbReport();
    assert(usb.length != 0);
    assert(std::all_of(usb.report.begin(), usb.report.begin() + usb.length,
                       [](std::uint8_t byte) { return byte == 0; }));
    const bool mouse = usb.instance == hil::kMouseHidInstance;
    runtime.Complete();
    if (runtime.HandheldNeutralConfirmed()) assert(mouse && keyboard_released);
    keyboard_released = keyboard_released || !mouse;
  }
}

void LeavingWaitsForFreshKeyboardAndMouseNeutral() {
  HilRuntime runtime;
  HoldWithLiveSession(runtime);
  assert(!runtime.HandheldNeutralConfirmed());
  assert(runtime.BeginHandheldLeave());
  assert(runtime.Revoked() && !runtime.CommandScopedArm(2, 3));
  runtime.Complete();  // The key-down report that was in flight proves no release.
  assert(!runtime.HandheldNeutralConfirmed());
  ReleaseUntilConfirmed(runtime);
}

void AnUnusedBridgeLeavesByItselfAndAUsedOneStays() {
  HilRuntime runtime;
  HoldWithLiveSession(runtime);
  assert(!runtime.BeginHandheldLeave(true));
  assert(!runtime.Revoked());
  assert(runtime.BeginHandheldLeave());

  HilRuntime never_connected;
  assert(never_connected.BeginHandheldLeave(true));
}

void UnpluggedWithEveryKeyUpCanLeave() {
  HilRuntime never_connected;
  assert(!never_connected.HandheldNeutralConfirmed());
  assert(never_connected.BeginHandheldLeave());
  assert(never_connected.HandheldNeutralConfirmed());

  HilRuntime runtime;
  runtime.Mount();
  runtime.NeutralPair();
  runtime.SetUsbMounted(false);
  runtime.SetUsbMounted(false);
  assert(runtime.BeginHandheldLeave());
  assert(runtime.HandheldNeutralConfirmed());
}

void UnpluggedWithAKeyDownNeedsAConnectionToLeave() {
  HilRuntime runtime;
  HoldWithLiveSession(runtime);
  runtime.Complete();
  usb.length = 0;
  g_usb_attachment.End();
  runtime.SetUsbMounted(false);
  assert(runtime.BeginHandheldLeave());
  assert(!runtime.HandheldNeutralConfirmed());
  runtime.SetUsbMounted(false);  // A repeated report of the same unplug is no new evidence.
  assert(!runtime.HandheldNeutralConfirmed());
  runtime.Mount();
  assert(!runtime.HandheldNeutralConfirmed());
  ReleaseUntilConfirmed(runtime);
}
}  // namespace

int main() {
  LeavingWaitsForFreshKeyboardAndMouseNeutral();
  AnUnusedBridgeLeavesByItselfAndAUsedOneStays();
  UnpluggedWithEveryKeyUpCanLeave();
  UnpluggedWithAKeyDownNeedsAConnectionToLeave();
  std::puts("note4_leave_test: 4 cases passed");
}
