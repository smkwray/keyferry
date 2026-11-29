// X4 USB startup and foreground supervision. The native test substitutes only platform adapters.

[[noreturn]] void HoldX4StartupFault(const keyferry::x4::StoreStatus stores,
                                     keyferry::x4::UsbHandoff* handoff = nullptr) {
  using namespace keyferry::x4;
  Screen screen{};
  screen.link = Link::kFault;
  screen.stores = stores;
  ESP_LOGE(kTag, "X4 startup inhibited: stores=%u", static_cast<unsigned>(stores));
  StartDisplay(screen, false);
  BackButton back;
  for (;;) {
    if (back.Update((ReadButtons() & kBackButtonMask) != 0,
                    keyferry::command::IdfHeldKeyWatchdog::NowMs()) &&
        screen.exit != ExitState::kUsbError && screen.exit != ExitState::kPanelError) {
      // Startup never admitted an attachment or a command.
      if (handoff == nullptr || RestoreReaderUsb(*handoff)) {
        if (StopDisplay()) esp_restart();
        screen.exit = ExitState::kPanelError;
      } else {
        screen.exit = ExitState::kUsbError;
        if (StopDisplay()) StartDisplay(screen, false);
      }
    }
    vTaskDelay(1);
  }
}

template <typename Install>
void InstallX4Usb(HilRuntime& runtime, keyferry::x4::UsbHandoff& handoff, Install install) {
  if (handoff.InstallOtg(install)) return;
  runtime.FailClosed(0);
  ESP_LOGE(kTag, "TinyUSB install failed");
  HoldX4StartupFault(keyferry::x4::StoreStatus::kReady, &handoff);
}

// Only the worker owns the adapter's mutable session state. The supervisor
// can request service or close while a provisioning IN submission is blocked
// inside TinyUSB. USB teardown waits for the worker to leave the adapter.
class X4ProvisioningWorker {
 public:
  explicit X4ProvisioningWorker(keyferry::hil::ProvisioningAdapter& adapter) : adapter_(adapter) {}

  bool Start() {
    return xTaskCreate(Run, "kf-x4-prov", KEYFERRY_X4_PROVISIONING_STACK_BYTES, this, 2, &task_) == pdPASS;
  }

  void RequestService() { xTaskNotifyGive(task_); }

  void RequestClose() {
    if (!close_requested_.exchange(true, std::memory_order_acq_rel)) xTaskNotifyGive(task_);
  }

  bool Closed() const { return closed_.load(std::memory_order_acquire); }

 private:
  static void Run(void* context) {
    auto& self = *static_cast<X4ProvisioningWorker*>(context);
    for (;;) {
      ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
      if (self.close_requested_.load(std::memory_order_acquire)) {
        self.adapter_.Close();
        self.closed_.store(true, std::memory_order_release);
        vTaskSuspend(nullptr);
        return;
      }
      if (g_usb_attachment.Admits()) self.adapter_.Service();
    }
  }

  keyferry::hil::ProvisioningAdapter& adapter_;
  TaskHandle_t task_{};
  std::atomic_bool close_requested_{};
  std::atomic_bool closed_{};
};

keyferry::x4::ExitState PollX4Application(HilRuntime& runtime, keyferry::x4::BackButton& back,
                                        X4ProvisioningWorker& provisioning, bool mounted) {
  using namespace keyferry::x4;
  runtime.Poll();
  runtime.ServiceUsb();
  const bool exit_requested = back.Update((ReadButtons() & kBackButtonMask) != 0,
                                          keyferry::command::IdfHeldKeyWatchdog::NowMs());
  if ((exit_requested || runtime.CommitRestart()) && runtime.BeginHandheldLeave()) {
    provisioning.RequestClose();
  }
  const auto exit = runtime.PollX4Exit();
  if (exit == ExitState::kUnconfirmed || exit == ExitState::kTimeout ||
      exit == ExitState::kConfirmed || exit == ExitState::kOffline) {
    provisioning.RequestClose();
  } else if (mounted && exit == ExitState::kIdle) {
    provisioning.RequestService();
  }
  return exit;
}
