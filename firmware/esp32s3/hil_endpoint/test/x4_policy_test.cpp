#include "x4_policy.h"

#include <cassert>
#include <cstdio>

#include "keyferry/hid_executor.h"
#include "keyferry/output_mode.h"

namespace {

using namespace keyferry;
using namespace keyferry::x4;

void HeldBootButtonNeedsRelease() {
  BackButton back;
  assert(!back.Update(true, 10));
  assert(!back.Update(true, 50));
  assert(!back.Update(true, 3000));
  assert(!back.Update(false, 3100));
  assert(!back.Update(false, 3140));
  assert(!back.Update(true, 3200));
  assert(!back.Update(true, 3230));
  assert(back.Update(true, 4730));
  assert(!back.Update(true, 7000));
}

void BounceAndShortPressDoNotExit() {
  BackButton back;
  assert(!back.Update(false, 0));
  assert(!back.Update(false, 30));
  assert(!back.Update(true, 100));
  assert(!back.Update(false, 115));
  assert(!back.Update(true, 130));
  assert(!back.Update(true, 160));
  assert(!back.Update(false, 500));
  assert(!back.Update(false, 530));
  assert(!back.Update(true, 2000));
  assert(!back.Update(true, 2030));
  assert(!back.Update(true, 3529));
  assert(back.Update(true, 3530));
}

constexpr std::uint32_t kRunningApp = 0xDB0000;
constexpr std::array<Partition, 9> kLayout{{
    {"nvs", 0x9000, 0x5000, 1, 0x02},
    {"otadata", 0xE000, 0x2000, 1, 0},
    {"app0", 0x10000, 0x640000, 0, 0x10},
    {"app1", 0x650000, 0x640000, 0, 0x11},
    {"spiffs", 0xC90000, 0x120000, 1, 0x82},
    {"keyferry", kRunningApp, 0x200000, 0, 0x20},
    {"kf_cfg_a", 0xFB0000, 0x4000, 1, 0x40},
    {"kf_cfg_b", 0xFB4000, 0x4000, 1, 0x40},
    {kNvsLabel, 0xFB8000, 0x6000, 1, 0x02},
}};

void StoresAcceptOnlyTheNamedMap() {
  assert(CheckStores(kLayout.data(), kLayout.size(), kRunningApp) == StoreStatus::kReady);
  assert(CheckStores(kLayout.data(), kLayout.size(), kRunningApp + 0x20) == StoreStatus::kReady);
  assert(CheckStores(kLayout.data(), kLayout.size() - 1, kRunningApp) == StoreStatus::kMissing);
  assert(CheckStores(kLayout.data(), kLayout.size(), 0x10000) == StoreStatus::kInvalid);
  auto changed = kLayout;
  changed[5].subtype = 0x10;
  assert(CheckStores(changed.data(), changed.size(), kRunningApp) == StoreStatus::kInvalid);
  changed = kLayout;
  changed[7].subtype = 0x41;
  assert(CheckStores(changed.data(), changed.size(), kRunningApp) == StoreStatus::kInvalid);
}

void RejectsUnusableStores() {
  for (const auto& bad : std::array<Partition, 7>{{
           {"kf_cfg_a", 0xFB0000, 0x2000, 1, 0x40},
           {"kf_cfg_a", 0xFB0000, 0x4000, 1, 0x41},
           {"kf_cfg_a", 0xFB0001, 0x4000, 1, 0x40},
           {"kf_cfg_a", 0xDA0000, 0x4000, 1, 0x40},
           {"kf_cfg_a", 0xFED000, 0x4000, 1, 0x40},
           {"kf_cfg_a", 0xFB0000, 0x4000, 1, 0x40, true},
           {"kf_cfg_a", 0xFB0000, 0x4000, 1, 0x40, false, true},
       }}) {
    auto changed = kLayout;
    changed[6] = bad;
    assert(CheckStores(changed.data(), changed.size(), kRunningApp) == StoreStatus::kInvalid);
  }
}

void RejectsAliasesAndOverlapWithReader() {
  auto changed = kLayout;
  changed[7].address -= 0x1000;
  assert(CheckStores(changed.data(), changed.size(), kRunningApp) == StoreStatus::kOverlap);
  changed = kLayout;
  changed[4].size += 0x1000;
  assert(CheckStores(changed.data(), changed.size(), kRunningApp) == StoreStatus::kOverlap);
  changed = kLayout;
  changed[0].label = kNvsLabel;
  assert(CheckStores(changed.data(), changed.size(), kRunningApp) == StoreStatus::kOverlap);
  changed = kLayout;
  changed[0].address = kLayout.back().address;
  assert(CheckStores(changed.data(), changed.size(), kRunningApp) == StoreStatus::kOverlap);
}

void BoardFiveAdvertisesOnlyUsbAndReadyManagement() {
  endpoint::FirmwareIdentity source{};
  source.board_compatibility_id = static_cast<std::uint32_t>(protocol::BoardId::kX4Classic);
  source.ble_hid_output_v1 = true;
  source.ble_hid_bond_reset_v1 = true;
  source.targeted_gateway_transfer_v1 = true;
  source.pointer_extended_v1 = true;
  source.display_orientation_v1 = true;
  source.screen_power_v1 = true;
  source.usb_file_handoff_v1 = true;
  source.usb_file_set_v2 = true;
  const auto identity = UsbIdentity(source, true);
  assert(identity.board_compatibility_id == 5);
  constexpr auto kUsb =
      static_cast<std::uint32_t>(protocol::Capability::kKeyboard) |
      static_cast<std::uint32_t>(protocol::Capability::kFirmwareIdentityV1) |
      static_cast<std::uint32_t>(protocol::Capability::kMouseRelativeV1);
  assert(endpoint::FirmwareCapabilityMask(identity) ==
         (kUsb | static_cast<std::uint32_t>(protocol::Capability::kLocalManagementV1)));
  assert(endpoint::FirmwareCapabilityMask(UsbIdentity(source, false)) == kUsb);
  assert(AllowsOutputMode(protocol::OutputMode::kUsbHid));
  const auto stored = protocol::OutputMode::kBleHid;
  assert(!AllowsOutputMode(stored));
  assert(output_mode::EffectiveBootMode(stored, !AllowsOutputMode(stored)) ==
         protocol::OutputMode::kUsbHid);
}

void ExitNeedsBothNeutralCallbacks() {
  hid::ExecutorState reports;
  assert(reports.enable_mouse_interface());
  reports.on_transport_ready();
  reports.request_dual_neutral();
  ExitBarrier exit;
  exit.Begin(100);
  constexpr auto both = hid::kKeyboardNeutral | hid::kMouseNeutral;
  auto confirmed = [&]() { return !reports.report_needed() && reports.neutral_mask() == both; };
  assert(exit.Poll(101, confirmed(), false) == ExitState::kWaiting);
  assert(reports.mark_report_accepted(hid::BootKeyboardReport{}));
  // A keyboard zero already pending before the button hold is only drained.
  assert(reports.mark_report_accepted(hid::BootKeyboardReport{}));
  assert(exit.Poll(102, confirmed(), false) == ExitState::kWaiting);
  assert(reports.mark_mouse_report_accepted(hid::PointerReport{}, 0));
  assert(exit.Poll(103, confirmed(), false) == ExitState::kConfirmed);
}

void ExitRemainsUncertainAfterTransportFailure() {
  ExitBarrier exit;
  exit.Begin(100);
  assert(exit.Poll(101, false, true) == ExitState::kUnconfirmed);
  assert(exit.Poll(102, true, false) == ExitState::kUnconfirmed);
}

void ExitTimeoutCannotBeUpgradedByLateReports() {
  ExitBarrier exit;
  exit.Begin(100);
  assert(exit.Poll(3099, false, false) == ExitState::kWaiting);
  exit.Begin(3099);
  assert(exit.Poll(3100, true, false) == ExitState::kTimeout);
  assert(exit.Poll(3101, true, false) == ExitState::kTimeout);
}

void BatteryOnlyExitDoesNotClaimUsbEvidence() {
  ExitBarrier exit;
  exit.Begin(100, false);
  assert(exit.Poll(101, false, false) == ExitState::kOffline);
}

void DisplayCoalescesUntilInputIsIdle() {
  DisplayUpdates updates;
  Screen visible{};
  const Screen connected{Link::kAuthenticated};
  updates.Publish(connected);
  assert(updates.Take(false, &visible) && visible == connected);
  updates.Publish({Link::kAuthenticated, true});
  assert(!updates.Take(true, &visible) && visible == connected);
  updates.Publish({Link::kAuthenticated, false, protocol::ResultCode::kEmitted});
  assert(!updates.Take(true, &visible));
  const Screen last{Link::kLocked, false, protocol::ResultCode::kUnknown};
  updates.Publish(last);
  assert(updates.Take(false, &visible) && visible == last);
  assert(!updates.Take(false, &visible));
}

}  // namespace

int main() {
  HeldBootButtonNeedsRelease();
  BounceAndShortPressDoNotExit();
  StoresAcceptOnlyTheNamedMap();
  RejectsUnusableStores();
  RejectsAliasesAndOverlapWithReader();
  BoardFiveAdvertisesOnlyUsbAndReadyManagement();
  ExitNeedsBothNeutralCallbacks();
  ExitRemainsUncertainAfterTransportFailure();
  ExitTimeoutCannotBeUpgradedByLateReports();
  BatteryOnlyExitDoesNotClaimUsbEvidence();
  DisplayCoalescesUntilInputIsIdle();
  std::puts("x4_policy_test: 11 cases passed");
}
