#include "keyferry/command_executor.h"
#include "provisioning_adapter.h"
#include "usb_attachment.h"
#include "x4_board.h"

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstring>

// note4_leave_test.cpp runs the other boards' leave path through this same harness.
#if defined(KEYFERRY_BOARD_NOTE4)
#include "keyferry/local_management_coordinator.h"
#else
#define KEYFERRY_BOARD_EINK 1
#endif

namespace {
std::uint64_t fake_ms{};
keyferry::x4::DisplayHealth panel;
std::uint8_t buttons{};
unsigned route{}, disconnects{}, uninstalls{};
bool restore_succeeds{};
keyferry::x4::Screen startup_screen;
}

namespace keyferry::command {
struct IdfHeldKeyWatchdog {
  static std::uint64_t NowMs() { return fake_ms; }
};
}

namespace keyferry::x4 {
bool DisplayReady() { return panel.Ready(); }
bool DisplayFailed() { return panel.Failed(static_cast<std::uint32_t>(fake_ms)); }
std::uint8_t ReadButtons() { return buttons; }
bool StartDisplay(Screen screen, bool, void*, TakeScreen, EndRefresh) {
  startup_screen = screen;
  return true;
}
bool StopDisplay() { return true; }
bool RestoreReaderUsb(UsbHandoff& handoff) {
  return handoff.Restore([] { ++disconnects; return true; },
                         [] { ++uninstalls; return true; },
                         [] { if (!restore_succeeds) return false; route = 2; return true; });
}
}

namespace {
using namespace keyferry;
using hid::BootKeyboardReport;
using hid::PointerReport;
using protocol::MessageType;
using x4::ExitState;

#if defined(KEYFERRY_BOARD_NOTE4)
constexpr bool kX4Classic = false;
void RequestUsbReportService() { assert(false); }
#else
constexpr bool kX4Classic = true;
#endif
constexpr std::array<std::uint8_t, 32> kProfile{0x55};
struct FakeTask {
  void (*entry)(void*){};
  void* context{};
  unsigned notifications{};
};
using TaskHandle_t = FakeTask*;
FakeTask g_x4_usb_service_handle, provisioning_task;
auto* const g_x4_usb_service_task = &g_x4_usb_service_handle;
hil::UsbAttachmentLatch g_usb_attachment;

struct Device {
  void (*during_submit)(void*){};
  void (*during_provisioning_submit)(void*){};
  void* context{};
  std::array<std::uint8_t, 8> report{};
  std::uint16_t length{};
  std::uint8_t instance{};
  unsigned requests{};
  unsigned provisioning_submits{};
} usb;

void xTaskNotifyGive(TaskHandle_t task) {
  if (task == g_x4_usb_service_task) ++usb.requests;
  else ++task->notifications;
}
unsigned provisioning_stack_bytes{};
int xTaskCreate(void (*entry)(void*), const char*, unsigned stack_bytes, void* context, unsigned,
                TaskHandle_t* handle) {
  provisioning_stack_bytes = stack_bytes;
  provisioning_task = {entry, context, 0};
  *handle = &provisioning_task;
  return pdPASS;
}
struct TaskSuspended {};
struct Restarted {};
struct StartupStopped {};
unsigned ulTaskNotifyTake(int, std::uint32_t) {
  const auto count = provisioning_task.notifications;
  assert(count != 0);
  provisioning_task.notifications = 0;
  return count;
}
void vTaskSuspend(TaskHandle_t) { throw TaskSuspended{}; }
void esp_restart() { throw Restarted{}; }
void vTaskDelay(unsigned) {
  fake_ms += 100;
  buttons = fake_ms >= 400 ? x4::kBackButtonMask : 0;
  if (startup_screen.exit == ExitState::kUsbError || fake_ms >= 4000) throw StartupStopped{};
}
}  // namespace

bool tud_hid_n_ready(std::uint8_t instance) {
  return instance == keyferry::hil::kProvisioningHidInstance || usb.length == 0;
}
bool tud_hid_n_report(std::uint8_t instance, std::uint8_t, const void* bytes, std::uint16_t length) {
  if (instance == keyferry::hil::kProvisioningHidInstance) {
    assert(length == keyferry::provisioning::kReportBytes);
    ++usb.provisioning_submits;
    if (usb.during_provisioning_submit != nullptr) usb.during_provisioning_submit(usb.context);
    return true;
  }
  assert(usb.length == 0 && length <= usb.report.size());
  if (usb.during_submit != nullptr) usb.during_submit(usb.context);
  usb.instance = instance;
  usb.length = length;
  std::memcpy(usb.report.data(), bytes, length);
  return true;
}

namespace {
extern "C" void tud_hid_report_complete_cb(std::uint8_t, const std::uint8_t*, std::uint16_t);
class HilRuntime;
HilRuntime* g_runtime{};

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
class HilRuntime final : public endpoint::Effects, public command::ResultSink,
                         public provisioning::Effects, public hil::ProvisioningPolicy {
 public:
  HilRuntime() : command_(hid_, *this, watchdog, kProfile), tls_({1}, *this) {
    g_runtime = this;
    fake_ms = 100;
    buttons = 0;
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
    tud_hid_report_complete_cb(usb.instance, usb.report.data(), length);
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
  void HoldKey(std::uint32_t lifetime_ms = 5000) {
    assert(Receive(MessageType::kArm, 2, std::array<std::uint8_t, 5>{1}));
    const std::array<std::uint8_t, 16> actions{
        1, 8, 0x02, 0, 0x04, 0, 0, 0, 0, 0,  // Shift down with a placeholder usage.
        2, 2, 100, 0,
        3, 0};
    std::array<std::uint8_t, 55 + actions.size()> command{};
    command[0] = 1;
    WriteLe32(command.data() + 16, lifetime_ms);
    std::copy(kProfile.begin(), kProfile.end(), command.begin() + 20);
    command[52] = 1;
    command[53] = static_cast<std::uint8_t>(actions.size());
    std::copy(actions.begin(), actions.end(), command.begin() + 55);
    assert(Receive(MessageType::kCommand, 3, command));
    SubmitUsbReport();
    assert(usb.length == 8 && usb.report[0] == 0x02 && usb.report[2] == 0x04);
  }
  void Cancel() {
    std::array<std::uint8_t, 55> command{};
    command[0] = 1;
    WriteLe32(command.data() + 16, 5000);
    std::copy(kProfile.begin(), kProfile.end(), command.begin() + 20);
    command[52] = static_cast<std::uint8_t>(protocol::CommandKind::kCancel);
    assert(Receive(MessageType::kCommand, 4, command));
  }
  void RequestDisarm() {
    assert(Receive(MessageType::kDisarm, 4, std::array<std::uint8_t, 0>{}));
  }
  bool DisarmAcknowledged() {
    static_cast<void>(tls_.Service());
    return disarm_acknowledged_;
  }
  bool Revoked() const {
    return session_abort_requested_ && authenticated_epoch_ == 0 && command_.epoch() == 0;
  }
  auto LastResult() const { return x4_result_; }
  auto TerminalResult() const { return terminal_result_; }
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
  std::uint64_t MonotonicMilliseconds() override { return fake_ms; }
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
  bool SendTls(const std::uint8_t* wire, std::size_t length) override {
    std::array<std::uint8_t, endpoint::kMaxWireFrame> scratch{};
    protocol::DecodedFrame frame{};
    assert(protocol::DecodeWireFrame(wire, length, scratch.data(), scratch.size(), &frame) ==
           protocol::CodecError::kOk);
    if (frame.message_type == static_cast<std::uint8_t>(MessageType::kAck) &&
        frame.payload[0] == static_cast<std::uint8_t>(MessageType::kDisarm)) {
      disarm_acknowledged_ = true;
    }
    return true;
  }
  bool HmacSha256(const std::array<std::uint8_t, 32>&, const provisioning::ByteSpan*,
                  std::size_t, std::array<std::uint8_t, 32>*) override { return false; }
  config::StorageStatus Commit(const config::EndpointConfig&, config::Selection*) override {
    assert(false);
    return {};
  }
  config::MigrationStatus MigrateToRoaming(const config::RoamingEndpointConfig&,
      const config::RecoverySecret&, const config::RecoveryTransactionId&) override {
    assert(false);
    return {};
  }
  bool EnterProvisioning(bool) override { return false; }
  bool ProvisioningActive() override { return false; }
  bool CommitAllowed() override { return false; }
  void LeaveProvisioning() override {}
  void ProvisioningFault() override { assert(false); }
  void ProvisioningCommitResponseCompleted() override { assert(false); }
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
                     protocol::ResultCode result) override {
    if (result >= protocol::ResultCode::kEmitted) {
      x4_result_ = result;
      terminal_result_ = result;
    }
  }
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
  bool disarm_acknowledged_{};
  protocol::ResultCode terminal_result_{};
#if defined(KEYFERRY_BOARD_NOTE4)
  struct { bool ready() const { return false; } } ble_hid_;
  bool ble_transport_ready_{};
  bool ended_released_{true};
#endif
};

hil::ProvisioningAdapter* g_provisioning{};
std::atomic_bool g_ble_control_usb{};

#define ESP_LOGE(...) static_cast<void>(0)
#include "hil_usb_callbacks.inc"
#if !defined(KEYFERRY_BOARD_NOTE4)
#include "x4_application.inc"
#endif
#undef ESP_LOGE

void HoldWithLiveSession(HilRuntime& runtime) {
  runtime.Mount();
  runtime.NeutralPair();
  runtime.FinishAuthentication();
  runtime.NeutralPair();
  runtime.HoldKey();
}

}  // namespace

#if !defined(KEYFERRY_BOARD_NOTE4)
namespace {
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

void CancelDuringSubmissionStaysSupervised() {
  for (const bool expired : {false, true}) {
    HilRuntime runtime;
    runtime.Mount();
    runtime.NeutralPair();
    runtime.FinishAuthentication();
    runtime.NeutralPair();
    usb.context = &runtime;
    usb.during_submit = expired ? +[](void* context) {
      fake_ms += 130;
      static_cast<HilRuntime*>(context)->Poll();
    } : +[](void* context) { static_cast<HilRuntime*>(context)->Cancel(); };
    runtime.HoldKey(expired ? 120 : 5000);
    usb.during_submit = nullptr;
    assert(runtime.Revoked() && runtime.PollX4Exit() == ExitState::kWaiting);
    assert(runtime.TerminalResult() == protocol::ResultCode::kUnknown);
    if (expired) {
      runtime.Complete();
      runtime.NeutralPair();
      assert(runtime.PollX4Exit() == ExitState::kIdle);
    } else {
      fake_ms += 3000;
      assert(runtime.PollX4Exit() == ExitState::kTimeout);
    }
  }
}

void DisarmWaitsForBothNeutralCompletions() {
  for (const bool timeout : {true, false}) {
    HilRuntime runtime;
    HoldWithLiveSession(runtime);
    runtime.Complete();
    runtime.RequestDisarm();
    assert(!runtime.DisarmAcknowledged());
    runtime.SubmitUsbReport();
    runtime.Complete();
    assert(!runtime.DisarmAcknowledged());
    runtime.SubmitUsbReport();
    assert(usb.instance == hil::kMouseHidInstance);
    if (timeout) {
      fake_ms += 3000;
      assert(runtime.PollX4Exit() == ExitState::kTimeout && runtime.Revoked());
      assert(runtime.LastResult() == protocol::ResultCode::kUnknown);
    }
    runtime.Complete();
    assert(runtime.DisarmAcknowledged() == !timeout);
    assert(runtime.PollX4Exit() == (timeout ? ExitState::kTimeout : ExitState::kIdle));
  }
}

void NewPaintAfterClockSampleKeepsInputReady() {
  HilRuntime runtime;
  runtime.Mount();
  runtime.NeutralPair();
  runtime.FinishAuthentication();
  runtime.NeutralPair();
  panel.BeginPaint(101);
  runtime.Poll();  // The supervisor saw the clock at 100, then observed the new paint.
  panel.EndPaint(true);
  assert(x4::DisplayReady() && !runtime.Revoked());
  runtime.HoldKey();
}

void StalledProvisioningResponseCannotDelayRelease() {
  HilRuntime runtime;
  HoldWithLiveSession(runtime);
  provisioning::Session session({1}, {2}, 0, runtime);
  hil::ProvisioningAdapter adapter(session, runtime, runtime, hil::kProvisioningHidInstance);
  assert(adapter.Initialize());
  g_provisioning = &adapter;
  x4::BackButton back;
  X4ProvisioningWorker worker(adapter);
  assert(worker.Start());
  assert(provisioning_stack_bytes >= 9440 + 12288);
  const std::array<std::uint8_t, provisioning::kReportBytes> status{
      static_cast<std::uint8_t>(provisioning::Operation::kPolicyStatus)};
  tud_hid_set_report_cb(hil::kProvisioningHidInstance, 0, HID_REPORT_TYPE_OUTPUT,
                        status.data(), static_cast<std::uint16_t>(status.size()));
  struct Context { HilRuntime& runtime; x4::BackButton& back; X4ProvisioningWorker& worker; };
  Context context{runtime, back, worker};
  usb.context = &context;
  usb.during_provisioning_submit = [](void* raw) {
    auto& ctx = *static_cast<Context*>(raw);
    // The provisioning task is inside tud_hid_n_report. Run the supervisor
    // independently while neither that call nor the pressed HID transfer returns.
    ctx.runtime.FireWatchdog();
    assert(PollX4Application(ctx.runtime, ctx.back, ctx.worker, true) == ExitState::kWaiting);
    fake_ms += 3000;
    assert(PollX4Application(ctx.runtime, ctx.back, ctx.worker, true) == ExitState::kTimeout);
    assert(ctx.runtime.Revoked() && !ctx.worker.Closed());
    x4::DisplayUpdates updates;
    x4::Screen screen;
    assert(ctx.runtime.TakeX4Screen(true, updates, &screen));
    assert(screen.exit == ExitState::kTimeout && screen.result == protocol::ResultCode::kUnknown);
  };
  assert(PollX4Application(runtime, back, worker, true) == ExitState::kIdle);
  assert(usb.provisioning_submits == 0);
  try {
    provisioning_task.entry(provisioning_task.context);
    assert(false);
  } catch (const TaskSuspended&) {}
  assert(worker.Closed() && usb.provisioning_submits == 1);
  g_provisioning = nullptr;
}

void StartupInstallFailureRestoresReaderRoute() {
  for (const bool restored : {true, false}) {
    HilRuntime runtime;
    x4::UsbHandoff handoff;
    route = disconnects = uninstalls = 0;
    restore_succeeds = restored;
    try {
      InstallX4Usb(runtime, handoff, [] { route = 1; return false; });
      assert(false);
    } catch (const Restarted&) {
      assert(restored && route == 2);
    } catch (const StartupStopped&) {
      assert(!restored && route == 1 && startup_screen.exit == ExitState::kUsbError);
    }
    assert(disconnects == 0 && uninstalls == 0);
  }
}

void PhyHandoffAfterPartialInstall() {
  x4::UsbHandoff handoff;
  unsigned current_route = 0;
  unsigned disconnected = 0;
  unsigned uninstalled = 0;
  assert(!handoff.InstallOtg([&] { current_route = 1; return false; }));
  auto disconnect = [&] { ++disconnected; return true; };
  auto uninstall = [&] { ++uninstalled; return true; };
  assert(!handoff.Restore(disconnect, uninstall, [] { return false; }));
  assert(current_route == 1 && disconnected == 0 && uninstalled == 0);
  auto reader_route = [&] { current_route = 2; return true; };
  assert(handoff.Restore(disconnect, uninstall, reader_route));
  assert(current_route == 2 && disconnected == 0 && uninstalled == 0);
  assert(handoff.InstallOtg([&] { current_route = 1; return true; }));
  assert(!handoff.Restore([] { return false; }, uninstall, reader_route));
  assert(current_route == 1 && uninstalled == 0);
  assert(!handoff.Restore(disconnect, [] { return false; }, reader_route));
  assert(current_route == 1);
  assert(handoff.Restore(disconnect, uninstall, reader_route));
  assert(current_route == 2 && disconnected == 2 && uninstalled == 1);
}

void MismatchedCompletionCannotConfirmRelease() {
  HilRuntime runtime;
  HoldWithLiveSession(runtime);
  runtime.FireWatchdog();
  runtime.Complete();
  runtime.SubmitUsbReport();
  assert(usb.instance == hil::kKeyboardHidInstance);
  tud_hid_report_complete_cb(hil::kMouseHidInstance, usb.report.data(), usb.length);
  assert(runtime.PollX4Exit() == ExitState::kUnconfirmed);
  runtime.Complete();
  assert(runtime.PollX4Exit() == ExitState::kUnconfirmed);
}

void CompletionCallbackForwardsKeyboardAndMouse() {
  HilRuntime runtime;
  runtime.Mount();
  runtime.NeutralPair();
  assert(runtime.Neutral());
}
}  // namespace

int main() {
  WatchdogTimeoutRequiresUnplug();
  ScheduleFailureAndFreshNeutralPair();
  BusResetClosesControlAndCompletionAdmission();
  IdleUnplugAndStaleNeutral();
  PanelFailureAndShutdownLeaveUsbLive();
  SubmissionStallKeepsDeadlineRunnable();
  CancelDuringSubmissionStaysSupervised();
  DisarmWaitsForBothNeutralCompletions();
  NewPaintAfterClockSampleKeepsInputReady();
  StalledProvisioningResponseCannotDelayRelease();
  StartupInstallFailureRestoresReaderRoute();
  CompletionCallbackForwardsKeyboardAndMouse();
  PhyHandoffAfterPartialInstall();
  MismatchedCompletionCannotConfirmRelease();
  std::puts("x4_release_test: 14 cases passed");
}
#endif
