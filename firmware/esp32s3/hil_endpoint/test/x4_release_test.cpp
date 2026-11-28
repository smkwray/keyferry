#include "keyferry/command_executor.h"
#include "usb_attachment.h"
#include "x4_board.h"

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstring>

#define KEYFERRY_BOARD_EINK 1

namespace {
std::uint64_t fake_ms{};
keyferry::x4::DisplayHealth panel;
}

namespace keyferry::command {
struct IdfHeldKeyWatchdog {
  static std::uint64_t NowMs() { return fake_ms; }
};
}

namespace keyferry::x4 {
bool DisplayReady() { return panel.Ready(); }
bool DisplayFailed() { return panel.Failed(static_cast<std::uint32_t>(fake_ms)); }
}

namespace {
using namespace keyferry;
using hid::BootKeyboardReport;
using hid::PointerReport;
using protocol::MessageType;
using x4::ExitState;

constexpr bool kX4Classic = true;
constexpr std::array<std::uint8_t, 32> kProfile{0x55};
int g_x4_usb_service_handle;
auto* const g_x4_usb_service_task = &g_x4_usb_service_handle;
hil::UsbAttachmentLatch g_usb_attachment;

struct Device {
  void (*during_submit)(void*){};
  void* context{};
  std::array<std::uint8_t, 8> report{};
  std::uint16_t length{};
  std::uint8_t instance{};
  unsigned requests{};
} usb;

void xTaskNotifyGive(int*) { ++usb.requests; }
bool tud_hid_n_ready(std::uint8_t) { return usb.length == 0; }
bool tud_hid_n_report(std::uint8_t instance, std::uint8_t, const void* bytes, std::uint16_t length) {
  assert(usb.length == 0 && length <= usb.report.size());
  if (usb.during_submit != nullptr) usb.during_submit(usb.context);
  usb.instance = instance;
  usb.length = length;
  std::memcpy(usb.report.data(), bytes, length);
  return true;
}

class Watchdog final : public command::HeldKeyDeadlineScheduler {
 public:
  bool Schedule(std::uint64_t token, std::uint64_t deadline) override {
    token_ = token;
    deadline_ = deadline;
    return succeeds;
  }
  void Cancel(std::uint64_t token) override {
    assert(token == token_);
    token_ = 0;
  }

  bool succeeds{true};
  std::uint64_t token_{};
  std::uint64_t deadline_{};
};

// ESP adapters are replaced at their boundaries. All methods in the include
// are also compiled into the firmware's HilRuntime.
class HilRuntime final : public endpoint::Effects, public command::ResultSink {
 public:
  HilRuntime() : command_(hid_, *this, watchdog, kProfile), tls_({1}, *this) {
    fake_ms = 100;
    usb = {};
    g_usb_attachment.End();
    assert(hid_.enable_mouse_interface());
    assert(panel.Start(100, [] { return true; }));
    panel.EndPaint(true);
  }

#include "hil_usb_runtime.inc"

  void Mount() {
    g_usb_attachment.Confirm(g_usb_attachment.Ends());
    SetUsbMounted(true);
  }
  void Complete() {
    assert(usb.length != 0);
    const auto length = usb.length;
    usb.length = 0;
    UsbReportCompleted(usb.instance, usb.report.data(), length);
  }
  void NeutralPair() {
    SubmitUsbReport();
    assert(usb.instance == hil::kKeyboardHidInstance && usb.length == 8);
    assert(hid::is_zero(CurrentReport()));
    Complete();
    SubmitUsbReport();
    assert(usb.instance == hil::kMouseHidInstance && usb.length == 3);
    Complete();
  }
  void FireWatchdog() {
    fake_ms = watchdog.deadline_;
    WatchdogCallback(this, watchdog.token_, fake_ms);
  }
  void FinishAuthentication() {
    endpoint::TlsClientPolicy policy{};
    policy.server_name = "example.com";
    policy.server_name_length = 11;
    policy.port = 443;
    policy.peer_spki_sha256.fill(0xa5);
    assert(tls_.BeginTls(policy, {endpoint::kTls12Version, endpoint::kRequiredCipherSuite,
                                endpoint::PeerKeyAlgorithm::kEcdsaP256, policy.peer_spki_sha256}));
    std::array<std::uint8_t, 66> challenge{};
    challenge.fill(1);
    challenge[64] = protocol::kMajor;
    challenge[65] = protocol::kMinor;
    assert(Receive(MessageType::kAuthChallenge, 0, challenge));
    std::array<std::uint8_t, 34> ready{};
    std::fill_n(ready.begin(), 16, std::uint8_t{1});
    ready[16] = protocol::kMajor;
    ready[17] = protocol::kMinor;
    WriteLe32(ready.data() + 18, static_cast<std::uint32_t>(protocol::Capability::kKeyboard));
    WriteLe32(ready.data() + 22, 45000);
    WriteLe32(ready.data() + 26, 10000);
    WriteLe32(ready.data() + 30, 500);
    assert(Receive(MessageType::kSessionReady, 1, ready));
    assert(tls_.authenticated());
  }
  void HoldKey() {
    assert(Receive(MessageType::kArm, 2, std::array<std::uint8_t, 5>{1}));
    const std::array<std::uint8_t, 16> actions{
        1, 8, 0x02, 0, 0x04, 0, 0, 0, 0, 0,  // Shift down with a placeholder usage.
        2, 2, 100, 0,
        3, 0};
    std::array<std::uint8_t, 55 + actions.size()> command{};
    command[0] = 1;
    WriteLe32(command.data() + 16, 5000);
    std::copy(kProfile.begin(), kProfile.end(), command.begin() + 20);
    command[52] = 1;
    command[53] = static_cast<std::uint8_t>(actions.size());
    std::copy(actions.begin(), actions.end(), command.begin() + 55);
    assert(Receive(MessageType::kCommand, 3, command));
    SubmitUsbReport();
    assert(usb.length == 8 && usb.report[0] == 0x02 && usb.report[2] == 0x04);
  }
  bool Revoked() const {
    return session_abort_requested_ && authenticated_epoch_ == 0 && command_.epoch() == 0;
  }
  auto LastResult() const { return x4_result_; }
  bool Neutral() { return NeutralConfirmedLocked(); }
  Watchdog watchdog;

 private:
  static void WriteLe32(std::uint8_t* bytes, std::uint32_t value) {
    for (unsigned i = 0; i < 4; ++i) bytes[i] = static_cast<std::uint8_t>(value >> (8 * i));
  }
  template <std::size_t Size>
  bool Receive(MessageType type, std::uint32_t seq, const std::array<std::uint8_t, Size>& payload) {
    std::array<std::uint8_t, 160> wire{};
    std::size_t length = 0;
    assert(protocol::EncodeWireFrame(protocol::kMajor, protocol::kMinor,
        static_cast<std::uint8_t>(type), 0, seq, payload.data(), Size, wire.data(), wire.size(),
        &length) == protocol::CodecError::kOk);
    return tls_.ConsumeTls(wire.data(), length);
  }
  bool Lock() { assert(!locked_); locked_ = true; return true; }
  void Unlock() { assert(locked_); locked_ = false; }
  std::uint64_t MonotonicMilliseconds() const { return fake_ms; }
  void ServiceBleHid() { assert(false); }
  void ClearResults() {}

  bool FillRandom(std::uint8_t* bytes, std::size_t length) override {
    std::fill_n(bytes, length, std::uint8_t{0x80});
    return true;
  }
  bool HmacSha256(const std::uint8_t*, const std::uint8_t*, std::size_t,
                  std::uint8_t* digest) override {
    std::fill_n(digest, 32, std::uint8_t{0x40});
    return true;
  }
  bool SendTls(const std::uint8_t*, std::size_t) override { return true; }
  bool BuildRouteProof(std::uint64_t, const std::uint8_t*, const std::uint8_t*,
                      std::uint8_t*) override { return false; }
  bool HandleGatewayHandoff(std::uint64_t, const protocol::GatewayHandoffRequest&,
                            protocol::GatewayHandoffStatusPayload*, bool*) override { return false; }
  bool ServiceGatewayHandoff(std::uint64_t, protocol::GatewayHandoffStatusPayload*,
                             bool*) override { return false; }
  void GatewayHandoffReplySent(std::uint64_t, protocol::GatewayHandoffOperation) override {}
  bool AuthenticatedFrame(std::uint64_t epoch, const protocol::DecodedFrame& frame) override {
    return command_.HandleAuthenticated(epoch, frame, fake_ms);
  }
  void CommandResult(std::uint32_t, const std::array<std::uint8_t, 16>&,
                     protocol::ResultCode result) override { x4_result_ = result; }
  void InputCommandResult(std::uint32_t, const command::InputResultEvidence& result) override {
    x4_result_ = result.result;
  }

  hid::ExecutorState hid_;
  command::CommandExecutor command_;
  endpoint::EndpointSession tls_;
  hil::UsbReportTransfer usb_transfer_{};
  hid::InputInterface usb_transfer_interface_{hid::InputInterface::keyboard};
  BootKeyboardReport usb_transfer_report_{};
  PointerReport usb_transfer_mouse_report_{};
  std::array<std::uint8_t, 8> usb_transfer_pointer_bytes_{};
  std::size_t usb_transfer_pointer_length_{};
  std::uint64_t usb_transfer_mouse_token_{};
  std::uint64_t usb_attachment_generation_{};
  std::uint64_t authenticated_epoch_{};
  std::uint64_t restart_not_before_ms_{};
  std::uint64_t x4_usb_submit_deadline_ms_{};
  std::uint64_t x4_last_input_ms_{};
  x4::ExitBarrier x4_exit_;
  protocol::ResultCode x4_result_{};
  protocol::OutputMode output_mode_{protocol::OutputMode::kUsbHid};
  bool locked_{}, usb_mounted_{}, peer_input_v1_{}, peer_input_v2_{};
  bool provisioning_active_{}, local_maintenance_active_{}, restart_committed_{};
  bool restart_requested_{}, disarm_waiting_{}, handheld_leaving_{};
  bool session_abort_requested_{}, ble_release_in_flight_{};
  bool x4_fault_releasing_{}, x4_refresh_in_flight_{}, x4_panel_failed_{};
};

void HoldWithLiveSession(HilRuntime& runtime) {
  runtime.Mount();
  runtime.NeutralPair();
  runtime.FinishAuthentication();
  runtime.NeutralPair();
  runtime.HoldKey();
}

void WatchdogTimeoutRequiresUnplug() {
  HilRuntime runtime;
  HoldWithLiveSession(runtime);
  runtime.FireWatchdog();
  assert(runtime.Revoked());
  assert(runtime.PollX4Exit() == ExitState::kWaiting);
  runtime.ServiceUsb();
  assert(usb.requests == 1);
  runtime.Complete();  // The pre-watchdog pressed transfer only drains.
  runtime.SubmitUsbReport();
  runtime.Complete();  // Keyboard released. Withhold mouse completion.
  runtime.SubmitUsbReport();
  assert(usb.instance == hil::kMouseHidInstance);
  fake_ms += 3000;
  assert(runtime.PollX4Exit() == ExitState::kTimeout);
  x4::DisplayUpdates updates;
  x4::Screen screen;
  assert(runtime.TakeX4Screen(true, updates, &screen));
  assert(screen.exit == ExitState::kTimeout && screen.result == protocol::ResultCode::kUnknown);
  runtime.Complete();
  assert(runtime.PollX4Exit() == ExitState::kTimeout);
}

void ScheduleFailureAndFreshNeutralPair() {
  HilRuntime runtime;
  runtime.watchdog.succeeds = false;
  HoldWithLiveSession(runtime);
  assert(runtime.Revoked() && runtime.PollX4Exit() == ExitState::kWaiting);
  runtime.Complete();
  runtime.NeutralPair();
  assert(runtime.PollX4Exit() == ExitState::kIdle);
  assert(runtime.LastResult() == protocol::ResultCode::kUnknown);
}

void BusResetClosesControlAndCompletionAdmission() {
  HilRuntime runtime;
  HoldWithLiveSession(runtime);
  assert(runtime.CurrentReport().modifiers == 0x02);
  g_usb_attachment.End();
  assert(hid::is_zero(runtime.CurrentReport()));
  runtime.Complete();  // An ended attachment cannot acknowledge input.
  runtime.SetUsbMounted(false);
  runtime.Mount();
  assert(hid::is_zero(runtime.CurrentReport()));
  runtime.NeutralPair();
  assert(runtime.PollX4Exit() == ExitState::kUnconfirmed);
  assert(!runtime.BeginHandheldLeave());
}

void IdleUnplugAndStaleNeutral() {
  HilRuntime runtime;
  runtime.Mount();
  runtime.NeutralPair();
  assert(runtime.Neutral());
  g_usb_attachment.End();
  runtime.SetUsbMounted(false);
  assert(runtime.BeginHandheldLeave());
  assert(runtime.PollX4Exit() == ExitState::kOffline);

  HilRuntime with_old_zero;
  with_old_zero.Mount();
  with_old_zero.SubmitUsbReport();
  assert(with_old_zero.BeginHandheldLeave());
  with_old_zero.Complete();
  assert(with_old_zero.PollX4Exit() == ExitState::kWaiting);
  with_old_zero.NeutralPair();
  assert(with_old_zero.PollX4Exit() == ExitState::kConfirmed);
}

void PanelFailureAndShutdownLeaveUsbLive() {
  HilRuntime runtime;
  runtime.Mount();
  runtime.NeutralPair();
  runtime.FinishAuthentication();
  runtime.NeutralPair();
  assert(!panel.Start(100, [] { return false; }));
  runtime.Poll();
  assert(runtime.Revoked() && !runtime.CommandScopedArm(2, 3));

  HilRuntime paint_failure;
  HoldWithLiveSession(paint_failure);
  panel.BeginPaint(100);
  panel.EndPaint(false);
  paint_failure.Poll();
  assert(paint_failure.Revoked() && paint_failure.PollX4Exit() == ExitState::kWaiting);
  paint_failure.Complete();
  paint_failure.NeutralPair();
  assert(paint_failure.PollX4Exit() == ExitState::kIdle);

  HilRuntime stalled_panel;
  stalled_panel.Mount();
  stalled_panel.NeutralPair();
  assert(stalled_panel.BeginHandheldLeave());
  panel.BeginPaint(100);
  fake_ms = 8100;
  assert(x4::DisplayFailed());
  fake_ms = 100;  // Start the bounded shutdown while release callbacks are still runnable.
  assert(!x4::DisplayHealth::WaitForStop(
      [] { return fake_ms; },
      [&] { if (fake_ms == 100) stalled_panel.NeutralPair(); fake_ms += 10; },
      [] { return false; }));
  assert(fake_ms == 600 && stalled_panel.PollX4Exit() == ExitState::kConfirmed);
}

void SubmissionStallKeepsDeadlineRunnable() {
  HilRuntime runtime;
  runtime.Mount();
  runtime.NeutralPair();
  runtime.FinishAuthentication();
  runtime.NeutralPair();
  usb.context = &runtime;
  usb.during_submit = [](void* context) {
    auto& supervisor = *static_cast<HilRuntime*>(context);
    fake_ms += 2000;
    supervisor.Poll();
    assert(supervisor.Revoked());
    fake_ms += 3000;
    assert(supervisor.PollX4Exit() == ExitState::kTimeout);
  };
  runtime.HoldKey();
  assert(runtime.PollX4Exit() == ExitState::kTimeout);
}

void PhyHandoffAfterPartialInstall() {
  x4::UsbHandoff handoff;
  unsigned route = 0;
  unsigned disconnected = 0;
  unsigned uninstalled = 0;
  assert(!handoff.InstallOtg([&] { route = 1; return false; }));  // PHY acquired, task start failed.
  auto disconnect = [&] { ++disconnected; return true; };
  auto uninstall = [&] { ++uninstalled; return true; };
  assert(!handoff.Restore(disconnect, uninstall, [] { return false; }));
  assert(route == 1 && disconnected == 0 && uninstalled == 0);
  auto reader_route = [&] { route = 2; return true; };
  assert(handoff.Restore(disconnect, uninstall, reader_route));
  assert(route == 2 && disconnected == 0 && uninstalled == 0);
  assert(handoff.InstallOtg([&] { route = 1; return true; }));
  assert(!handoff.Restore([] { return false; }, uninstall, reader_route));
  assert(route == 1 && uninstalled == 0);
  assert(!handoff.Restore(disconnect, [] { return false; }, reader_route));
  assert(route == 1);
  assert(handoff.Restore(disconnect, uninstall, reader_route));
  assert(route == 2 && disconnected == 2 && uninstalled == 1);
}

void MismatchedCompletionCannotConfirmRelease() {
  HilRuntime runtime;
  HoldWithLiveSession(runtime);
  runtime.FireWatchdog();
  runtime.Complete();
  runtime.SubmitUsbReport();
  assert(usb.instance == hil::kKeyboardHidInstance);
  runtime.UsbReportCompleted(hil::kMouseHidInstance, usb.report.data(), usb.length);
  assert(runtime.PollX4Exit() == ExitState::kUnconfirmed);
  runtime.Complete();
  assert(runtime.PollX4Exit() == ExitState::kUnconfirmed);
}
}  // namespace

int main() {
  WatchdogTimeoutRequiresUnplug();
  ScheduleFailureAndFreshNeutralPair();
  BusResetClosesControlAndCompletionAdmission();
  IdleUnplugAndStaleNeutral();
  PanelFailureAndShutdownLeaveUsbLive();
  SubmissionStallKeepsDeadlineRunnable();
  PhyHandoffAfterPartialInstall();
  MismatchedCompletionCannotConfirmRelease();
  std::puts("x4_release_test: 8 cases passed");
}
