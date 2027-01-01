// HilRuntime USB and release methods. The native X4 harness supplies
// TinyUSB, RTOS, and transport adapters for this same implementation.

  void SetUsbMounted(const bool mounted) {
    if (!Lock()) {
      return;
    }
#if defined(KEYFERRY_BOARD_EINK)
    if (!mounted && usb_mounted_) {
      x4_exit_.AttachmentEnded(NeutralConfirmedLocked());
      if (x4_exit_.state() == keyferry::x4::ExitState::kUnconfirmed) {
        handheld_leaving_ = true;
        x4_result_ = keyferry::protocol::ResultCode::kUnknown;
      }
    }
#endif
#if defined(KEYFERRY_BOARD_NOTE4)
    if (!mounted && usb_mounted_) ended_released_ = FileNeutralIdleLocked();
#endif
    usb_mounted_ = mounted;
#if defined(KEYFERRY_FILE_HANDOFF)
    if (mounted) file_refresh_in_flight_ = false;
#endif
    if (output_mode_ == keyferry::protocol::OutputMode::kBleHid) {
      Unlock();
      return;
    }
    ++usb_attachment_generation_;
    if (usb_attachment_generation_ == 0) {
      ++usb_attachment_generation_;
    }
    if (mounted) {
      hid_.on_transport_ready();
#if defined(KEYFERRY_BOARD_EINK)
      hid_.request_dual_neutral(true);
#endif
    } else {
#if defined(KEYFERRY_BOARD_EINK)
      command_.UsbFault(X4SubmissionUnresolvedLocked());
#else
      command_.UsbFault();
#endif
      hid_.on_transport_lost();
#if defined(KEYFERRY_FILE_HANDOFF)
      ReleaseFileVolumeLocked();
      file_neutral_pending_ = false;
#endif
      authenticated_epoch_ = 0;
      peer_input_v2_ = false;
      peer_input_v1_ = false;
#if defined(KEYFERRY_FILE_HANDOFF)
      file_negotiated_ = false;
      file_set_negotiated_ = false;
#endif
      disarm_waiting_ = false;
      provisioning_active_ = false;
      usb_transfer_ = {};
      usb_transfer_interface_ = keyferry::hid::InputInterface::keyboard;
      usb_transfer_mouse_report_ = {};
      usb_transfer_mouse_token_ = 0;
      session_abort_requested_ = true;
      ClearResults();
    }
    Unlock();
  }

  BootKeyboardReport CurrentReport() {
    if (!Lock()) {
      return {};
    }
    const bool releasing = hid_.report_needed() &&
                           hid_.desired_interface() == keyferry::hid::InputInterface::keyboard &&
                           keyferry::hid::is_zero(hid_.desired_report());
    const auto report = keyferry::hil::ControlSnapshot(
        g_usb_attachment, UsbControlHasAuthorityLocked() && !releasing, hid_.current_report());
    Unlock();
    return report;
  }

  PointerReport CurrentMouseReport(const bool absolute = false) {
    if (!Lock()) {
      return {};
    }
    // Relative displacement is an event and is never cached for GET_REPORT or idle traffic.
    auto report = hid_.pointer_snapshot(absolute);
    report.buttons = keyferry::hil::ControlSnapshot(
        g_usb_attachment, UsbControlHasAuthorityLocked(), report.buttons);
    Unlock();
    return report;
  }

  // Main task. BLE-HID output is serviced here; USB reports are submitted from the TinyUSB
  // task, where bus reset and (re)configuration processing cannot interleave with them.
  void ServiceUsb() {
    if (output_mode_ != keyferry::protocol::OutputMode::kUsbHid) {
      ServiceBleHid();
      return;
    }
#if defined(KEYFERRY_BOARD_EINK)
    // TinyUSB's task-context defer can block on a full event queue.
    if (g_x4_usb_service_task != nullptr) xTaskNotifyGive(g_x4_usb_service_task);
#else
    RequestUsbReportService();
#endif
  }

  // TinyUSB task only (deferred by RequestUsbReportService). TinyUSB reopens endpoints only
  // while processing SET_CONFIGURATION in this same task, so an attachment admitted here is
  // still the one a report is submitted to.
  void SubmitUsbReport() {
    if (output_mode_ != keyferry::protocol::OutputMode::kUsbHid || !Lock()) {
      return;
    }
    // A bus reset, unplug or unconfiguration since the main loop confirmed this attachment
    // closes admission until the loop has ended the old session.
    const auto attachment = g_usb_attachment.Ends();
    if (!usb_mounted_ || usb_transfer_.pending || !hid_.report_needed() ||
        !g_usb_attachment.Admits(attachment)) {
      Unlock();
      return;
    }
    const auto interface = hid_.desired_interface();
    const auto instance = interface == keyferry::hid::InputInterface::keyboard
                              ? keyferry::hil::kKeyboardHidInstance
                              : keyferry::hil::kMouseHidInstance;
    if (!tud_hid_n_ready(instance)) {
      Unlock();
      return;
    }
#if defined(KEYFERRY_BOARD_EINK)
    SubmitX4UsbReportLocked(interface, instance, attachment);
#else
    bool queued = false;
    if (interface == keyferry::hid::InputInterface::keyboard) {
      const auto report = hid_.desired_report();
      queued = tud_hid_n_report(instance, 0, &report, sizeof(report));
      if (queued) {
        usb_transfer_report_ = report;
        usb_transfer_mouse_report_ = {};
        usb_transfer_mouse_token_ = 0;
        if (!keyferry::hid::is_zero(report)) {
          command_.UsbReportAccepted(
              report, keyferry::command::IdfHeldKeyWatchdog::NowMs());
        }
      }
    } else {
      const auto report = hid_.desired_mouse_report();
      const auto token = hid_.desired_mouse_logical_token();
#if defined(KEYFERRY_POINTER_EXTENDED)
      usb_transfer_pointer_length_ = keyferry::hid::SerializePointerReport(report, &usb_transfer_pointer_bytes_);
      queued = tud_hid_n_report(instance, 0, usb_transfer_pointer_bytes_.data(), usb_transfer_pointer_length_);
#else
      const keyferry::hid::BootMouseReport boot{report.buttons, report.x, report.y};
      usb_transfer_pointer_length_ = sizeof(boot);
      std::memcpy(usb_transfer_pointer_bytes_.data(), &boot, sizeof(boot));
      queued = tud_hid_n_report(instance, 0, &boot, sizeof(boot));
#endif
      if (queued) {
        usb_transfer_report_ = {};
        usb_transfer_mouse_report_ = report;
        usb_transfer_mouse_token_ = token;
        if (!keyferry::hid::is_zero(report)) {
          command_.UsbMouseReportAccepted(
              report, token, keyferry::command::IdfHeldKeyWatchdog::NowMs());
        }
      }
    }
    if (queued) {
      usb_transfer_ = {true, usb_attachment_generation_, authenticated_epoch_, attachment};
      usb_transfer_interface_ = interface;
    }
    Unlock();
#endif
  }

  void UsbReportCompleted(const std::uint8_t instance,
                          const std::uint8_t* report_bytes,
                          const std::uint16_t length) {
    if (!Lock()) {
      return;
    }
    const auto expected_instance =
        usb_transfer_interface_ == keyferry::hid::InputInterface::keyboard
            ? keyferry::hil::kKeyboardHidInstance
            : keyferry::hil::kMouseHidInstance;
    const bool keyboard =
        usb_transfer_interface_ == keyferry::hid::InputInterface::keyboard;
    const auto expected_length = keyboard ? sizeof(BootKeyboardReport)
                                          : usb_transfer_pointer_length_;
    const void* expected_report = keyboard
                                      ? static_cast<const void*>(&usb_transfer_report_)
                                      : static_cast<const void*>(usb_transfer_pointer_bytes_.data());
    using Completion = keyferry::hil::UsbReportTransfer::Completion;
    const auto completion = usb_transfer_.Complete(
        g_usb_attachment, usb_attachment_generation_, authenticated_epoch_,
        instance, expected_instance, report_bytes, expected_report, length, expected_length);
    if (completion == Completion::kInvalid) {
      UsbTransferFailedLocked();
    }
    if (completion == Completion::kInvalid || completion == Completion::kStaleAttachment) {
      Unlock();
      return;
    }
    const auto keyboard_report = usb_transfer_report_;
    const auto mouse_report = usb_transfer_mouse_report_;
    const auto mouse_token = usb_transfer_mouse_token_;
    usb_transfer_report_ = {};
    usb_transfer_mouse_report_ = {};
    usb_transfer_mouse_token_ = 0;
    if (completion == Completion::kDrained) {
      Unlock();
      return;
    }
    // Neutral evidence advances only after a matching TinyUSB completion callback.
    if (keyboard && keyferry::hid::is_zero(keyboard_report)) {
      command_.UsbReportAccepted(
          keyboard_report, keyferry::command::IdfHeldKeyWatchdog::NowMs());
    } else if (!keyboard && keyferry::hid::is_zero(mouse_report)) {
      command_.UsbMouseReportAccepted(
          mouse_report, mouse_token,
          keyferry::command::IdfHeldKeyWatchdog::NowMs());
    }
    Unlock();
  }

  void UsbReportFailed(const std::uint8_t instance) {
    if (!Lock()) {
      return;
    }
    // Any failed callback is terminal. The instance still participates in the
    // explicit callback dispatch; there is no safe report to acknowledge.
    static_cast<void>(instance);
    if (g_usb_attachment.Admits()) UsbTransferFailedLocked();
    Unlock();
  }

  // The main loop restarts only through this commitment, taken under the same lock as
  // BeginHandheldLeave(): once leaving wins no earlier restart decision can execute, and once a
  // restart is committed leaving is refused.
  bool CommitRestart() {
    if (!Lock()) {
      return false;
    }
    const bool requested = !handheld_leaving_ && (restart_requested_ ||
                           (restart_not_before_ms_ != 0 &&
                            keyferry::command::IdfHeldKeyWatchdog::NowMs() >=
                                restart_not_before_ms_));
    restart_committed_ = restart_committed_ || requested;
    Unlock();
    return requested;
  }

  void Poll() {
    if (!Lock()) {
      return;
    }
    command_.Poll(keyferry::command::IdfHeldKeyWatchdog::NowMs());
#if defined(KEYFERRY_BOARD_EINK)
    ServiceX4WatchdogFaultLocked();
    if (!handheld_leaving_ && x4_usb_submit_deadline_ms_ != 0 &&
        MonotonicMilliseconds() >= x4_usb_submit_deadline_ms_) {
      AbortX4AndReleaseLocked();
    }
    if (!x4_panel_failed_ && keyferry::x4::DisplayFailed()) {
      x4_panel_failed_ = true;
      if (!handheld_leaving_) {
        if (usb_mounted_ && !NeutralConfirmedLocked()) {
          AbortX4AndReleaseLocked();
        } else {
          command_.EndSession();
          authenticated_epoch_ = 0;
          session_abort_requested_ = true;
          ClearResults();
        }
      }
    }
#endif
#if defined(KEYFERRY_FILE_HANDOFF)
    const auto now_ms = keyferry::command::IdfHeldKeyWatchdog::NowMs();
    if (file_volume_ != nullptr &&
        file_volume_->Status().state == keyferry::file_handoff::State::kReceiving &&
        now_ms - file_upload_last_ms_ > 30000) {
      ReleaseFileVolumeLocked();
    }
#endif
    Unlock();
  }

  void FailClosed(std::uint64_t) override {
    if (!Lock()) {
      return;
    }
#if defined(KEYFERRY_BOARD_EINK)
    // A TLS teardown after exit admission closes must leave the fresh USB
    // neutral barrier owned by the supervisor.
    if (handheld_leaving_) {
      Unlock();
      return;
    }
    const bool supervise_release = StartX4FaultReleaseLocked();
    EndX4SessionLocked();
#else
    command_.EndSession();
#endif
#if defined(KEYFERRY_FILE_HANDOFF)
    ReleaseFileVolumeLocked();
#endif
    hid_.fault();
#if defined(KEYFERRY_BOARD_EINK)
    if (supervise_release) hid_.request_dual_neutral(true);
#endif
    ClearResults();
    authenticated_epoch_ = 0;
    peer_input_v1_ = false;
    peer_input_v2_ = false;
#if defined(KEYFERRY_FILE_HANDOFF)
    file_negotiated_ = false;
    file_set_negotiated_ = false;
    file_neutral_pending_ = false;
#endif
    disarm_waiting_ = false;
    provisioning_active_ = false;
    Unlock();
  }

#if defined(KEYFERRY_BOARD_HANDHELD) || defined(KEYFERRY_BOARD_NOTE4) || defined(KEYFERRY_BOARD_EINK)
  // End the session, close admission, cancel work and request fresh keyboard
  // and mouse neutral reports. The board supervisor owns the ensuing restart.
  // With `only_unused`, nothing happens while a controller is connected.
  bool BeginHandheldLeave(bool only_unused = false) {
    if (!Lock()) {
      return false;
    }
    if (only_unused && authenticated_epoch_ != 0) {
      Unlock();
      return false;
    }
    const bool maintenance_busy =
        provisioning_active_ || local_maintenance_active_ || restart_committed_;
    if (kX4Classic ? handheld_leaving_ : !handheld_leaving_ && maintenance_busy) {
      Unlock();
      return false;
    }
    handheld_leaving_ = true;
    restart_requested_ = false;
    restart_not_before_ms_ = 0;
#if defined(KEYFERRY_BOARD_EINK)
    EndX4SessionLocked();
    disarm_waiting_ = false;
#else
    command_.EndSession();
#endif
#if defined(KEYFERRY_FILE_HANDOFF)
    ReleaseFileVolumeLocked();
#endif
#if defined(KEYFERRY_BOARD_EINK)
    hid_.request_dual_neutral(true);
#else
    hid_.request_dual_neutral();
#endif
    authenticated_epoch_ = 0;
    session_abort_requested_ = true;
#if defined(KEYFERRY_BOARD_EINK)
    BeginX4ReleaseLocked();
    ClearResults();
#endif
    Unlock();
    return true;
  }

#if defined(KEYFERRY_BOARD_HANDHELD) || defined(KEYFERRY_BOARD_NOTE4)
  bool HandheldNeutralConfirmed() {
    if (!Lock()) {
      return false;
    }
    bool confirmed = handheld_leaving_ && NeutralConfirmedLocked();
#if defined(KEYFERRY_BOARD_NOTE4)
    // The battery keeps this board running unplugged, when no report can confirm anything. A
    // connection that ended with every key up, or never started, left nothing to release.
    confirmed = confirmed || (handheld_leaving_ && ended_released_ && !usb_mounted_ &&
                              output_mode_ == keyferry::protocol::OutputMode::kUsbHid);
#endif
    Unlock();
    return confirmed;
  }
#endif
#endif

#if defined(KEYFERRY_BOARD_EINK)
  keyferry::x4::ExitState PollX4Exit() {
    if (!Lock()) return keyferry::x4::ExitState::kUnconfirmed;
    const auto state = PollX4ExitLocked();
    Unlock();
    return state;
  }

  void X4UsbRestoreFailed() {
    if (!Lock()) return;
    x4_exit_.UsbRestoreFailed();
    Unlock();
  }

  void X4PanelStopFailed() {
    if (!Lock()) return;
    x4_exit_.PanelStopFailed();
    Unlock();
  }

  bool TakeX4Screen(const bool transport_allowed, keyferry::x4::DisplayUpdates& updates,
                    keyferry::x4::Screen* screen) {
    if (!Lock()) return false;
    using keyferry::x4::ExitState;
    using keyferry::x4::Link;
    const auto exit = x4_exit_.state();
    const bool uncertain = exit == ExitState::kUnconfirmed || exit == ExitState::kTimeout;
    const Link link = uncertain || exit == ExitState::kUsbError || exit == ExitState::kPanelError
                         ? Link::kFault
                     : !transport_allowed ? Link::kLocked
                     : authenticated_epoch_ != 0 ? Link::kAuthenticated : Link::kConnecting;
    const auto result = uncertain ? keyferry::protocol::ResultCode::kUnknown : x4_result_;
    updates.Publish({link, hid_.armed(), result, keyferry::x4::StoreStatus::kReady, exit});
    const auto now = MonotonicMilliseconds();
    const bool typing = !handheld_leaving_ &&
                        (command_.active() || hid_.armed() || usb_transfer_.pending);
    if (typing) x4_last_input_ms_ = now;
    // Reserve the panel before releasing the ARM lock. BUSY waits never
    // hold that lock, so DISARM and USB release keep running.
    const bool painting = updates.Take(
        keyferry::x4::DisplayReady() && !handheld_leaving_ && now - x4_last_input_ms_ < 250,
        screen);
    x4_refresh_in_flight_ = painting;
    Unlock();
    return painting;
  }

  void EndX4Refresh() {
    if (!Lock()) return;
    x4_refresh_in_flight_ = false;
    Unlock();
  }
#endif

  bool SessionAuthenticated(const std::uint64_t epoch,
                            const keyferry::endpoint::SessionReady& ready) override {
    if (epoch == 0 ||
        (ready.capability_mask &
         static_cast<std::uint32_t>(keyferry::protocol::Capability::kKeyboard)) == 0 ||
        !Lock()) {
      return false;
    }
    ClearResults();
    // The authenticated control plane remains available while a paired BLE
    // keyboard is idle or temporarily disconnected. Effectful admission is
    // separately gated on OutputReadyLocked() in CommandScopedArm().
    if (provisioning_active_ || local_maintenance_active_ || handheld_leaving_
#if defined(KEYFERRY_BOARD_EINK)
        || x4_panel_failed_
#endif
    ) {
      Unlock();
      return false;
    }
    authenticated_epoch_ = epoch;
#if defined(KEYFERRY_BOARD_EINK)
    usb_transfer_.Drain(epoch);
#endif
#if defined(KEYFERRY_FILE_HANDOFF)
    file_negotiated_ =
        (ready.capability_mask & static_cast<std::uint32_t>(
            keyferry::protocol::Capability::kUsbFileHandoffV1)) != 0;
    file_set_negotiated_ =
        (ready.capability_mask & static_cast<std::uint32_t>(
            keyferry::protocol::Capability::kUsbFileSetV2)) != 0;
    file_neutral_pending_ = false;
#endif
    peer_input_v2_ = (ready.capability_mask & static_cast<std::uint32_t>(keyferry::protocol::Capability::kPointerExtendedV1)) != 0;
    peer_input_v1_ =
        (ready.capability_mask &
         static_cast<std::uint32_t>(
             keyferry::protocol::Capability::kMouseRelativeV1)) != 0;
    command_.BeginSession(epoch, peer_input_v1_, peer_input_v2_);
    Unlock();
    return true;
  }

  bool CommandScopedArm(const std::uint64_t epoch,
                        const std::uint32_t next_command_sequence) override {
    if (!Lock()) {
      return false;
    }
    const bool armed = !provisioning_active_ && !local_maintenance_active_ &&
                         !handheld_leaving_ && OutputReadyLocked() &&
#if defined(KEYFERRY_BOARD_EINK)
                         !disarm_waiting_ && !x4_refresh_in_flight_ &&
                         keyferry::x4::DisplayReady() &&
#endif
#if defined(KEYFERRY_FILE_HANDOFF)
                         !FileArmBlockedLocked() &&
#endif
                         epoch == authenticated_epoch_ &&
                        command_.CommandScopedArm(epoch, next_command_sequence);
#if defined(KEYFERRY_FILE_HANDOFF)
    if (armed) file_neutral_pending_ = false;
#endif
    Unlock();
    return armed;
  }

  bool Disarm(const std::uint64_t epoch) override {
    if (!Lock()) {
      return false;
    }
    const bool matched = epoch != 0 && epoch == authenticated_epoch_ &&
                         (!kX4Classic || !handheld_leaving_);
    if (matched) {
#if defined(KEYFERRY_BOARD_EINK)
      EndX4SessionLocked();
#else
      command_.EndSession();
#endif
      command_.BeginSession(epoch, peer_input_v1_, peer_input_v2_);
#if defined(KEYFERRY_BOARD_EINK)
      if (usb_mounted_) {
        // The command watchdog is ending with the session. Transfer ownership
        // of release to the attachment barrier before returning to TLS.
        BeginX4ReleaseLocked(epoch);
        hid_.request_dual_neutral(true);
      }
#endif
      disarm_waiting_ = true;
    }
    Unlock();
    return matched;
  }

  bool DisarmComplete(const std::uint64_t epoch) override {
    if (!Lock()) {
      return false;
    }
#if defined(KEYFERRY_BOARD_EINK)
    const bool release_confirmed = PollX4ExitLocked() == keyferry::x4::ExitState::kIdle &&
                                   g_usb_attachment.Admits() && NeutralConfirmedLocked();
#else
    const bool release_confirmed = keyferry::hid::is_zero(hid_.current_report()) &&
        keyferry::hid::is_zero(hid_.current_mouse_report()) &&
        !hid_.report_needed() && !usb_transfer_.pending;
#endif
    const bool complete =
        disarm_waiting_ && epoch != 0 && epoch == authenticated_epoch_ &&
        release_confirmed;
    if (complete) {
      disarm_waiting_ = false;
    }
    Unlock();
    return complete;
  }

 private:
  bool FileNeutralIdleLocked() const {
    return
         !command_.active() && !hid_.armed() &&
         keyferry::hid::is_zero(hid_.current_report()) &&
         keyferry::hid::is_zero(hid_.desired_report()) &&
         keyferry::hid::is_zero(hid_.current_mouse_report()) &&
         keyferry::hid::is_zero(hid_.desired_mouse_report()) &&
         !hid_.report_needed() && !usb_transfer_.pending &&
         !ble_release_in_flight_;
  }

  bool NeutralConfirmedLocked() {
    const bool stable = FileNeutralIdleLocked();
#if defined(KEYFERRY_BOARD_EINK)
    constexpr auto required = keyferry::hid::kKeyboardNeutral | keyferry::hid::kMouseNeutral;
    return stable && (hid_.neutral_mask() & required) == required;
#else
    const auto required_neutral =
        output_mode_ == keyferry::protocol::OutputMode::kUsbHid
            ? static_cast<std::uint8_t>(keyferry::hid::kKeyboardNeutral |
                                        keyferry::hid::kMouseNeutral)
            : static_cast<std::uint8_t>(keyferry::hid::kKeyboardNeutral);
    const bool output_transport_unavailable =
        output_mode_ == keyferry::protocol::OutputMode::kBleHid &&
        !ble_transport_ready_ && !ble_hid_.ready();
    return keyferry::local_management::NeutralizationSatisfied(
        stable, hid_.neutral_mask(), required_neutral,
        output_transport_unavailable);
#endif
  }

  bool OutputReadyLocked() const {
#if defined(KEYFERRY_BOARD_EINK)
    return usb_mounted_ && g_usb_attachment.Admits();
#else
    return output_mode_ == keyferry::protocol::OutputMode::kUsbHid
               ? usb_mounted_
               : ble_hid_.ready();
#endif
  }

  bool UsbControlHasAuthorityLocked() const {
    return usb_mounted_ && authenticated_epoch_ != 0 && hid_.armed() &&
           !handheld_leaving_ && !disarm_waiting_;
  }

#if defined(KEYFERRY_BOARD_EINK)
  void SubmitX4UsbReportLocked(const keyferry::hid::InputInterface interface,
                               const std::uint8_t instance, const std::uint32_t attachment) {
    const bool keyboard = interface == keyferry::hid::InputInterface::keyboard;
    const auto report = keyboard ? hid_.desired_report() : BootKeyboardReport{};
    const auto mouse = keyboard ? PointerReport{} : hid_.desired_mouse_report();
    const auto mouse_token = keyboard ? 0 : hid_.desired_mouse_logical_token();
    const keyferry::hid::BootMouseReport boot{mouse.buttons, mouse.x, mouse.y};
    const bool effectful = !keyferry::hid::is_zero(report) || !keyferry::hid::is_zero(mouse);
    if (effectful && (handheld_leaving_ || !keyferry::x4::DisplayReady())) {
      Unlock();
      return;
    }
    const auto generation = usb_attachment_generation_;
    usb_transfer_ = {true, generation, authenticated_epoch_, attachment};
    usb_transfer_interface_ = interface;
    usb_transfer_report_ = report;
    usb_transfer_mouse_report_ = mouse;
    usb_transfer_mouse_token_ = mouse_token;
    usb_transfer_pointer_length_ = sizeof(boot);
    std::memcpy(usb_transfer_pointer_bytes_.data(), &boot, sizeof(boot));
    if (effectful) {
      x4_usb_submit_deadline_ms_ = MonotonicMilliseconds() + keyferry::command::kHeldKeyMaximumMs;
    }
    // TinyUSB may block inside the submit call. The reserved transfer is considered
    // unresolved until this task returns. Neither the timer nor release supervisor waits on it.
    Unlock();
    const bool queued = g_usb_attachment.Admits(attachment) &&
                        (keyboard ? tud_hid_n_report(instance, 0, &report, sizeof(report))
                                  : tud_hid_n_report(instance, 0, &boot, sizeof(boot)));
    if (!Lock()) return;
    x4_usb_submit_deadline_ms_ = 0;
    if (usb_transfer_.pending && usb_transfer_.generation == generation &&
        g_usb_attachment.Admits(attachment)) {
      if (!queued) {
        UsbTransferFailedLocked();
      } else if (effectful && !usb_transfer_.draining) {
        const bool still_desired = hid_.report_needed() && hid_.desired_interface() == interface &&
            (keyboard ? report == hid_.desired_report() :
                mouse == hid_.desired_mouse_report() && mouse_token == hid_.desired_mouse_logical_token());
        if (!still_desired) {
          // Cancel or expiry changed the desired report while TinyUSB owned
          // the submission. Its callback may still arrive, so drain it.
          AbortX4AndReleaseLocked(true);
        } else {
          const auto now = MonotonicMilliseconds();
          if (keyboard) {
            command_.UsbReportAccepted(report, now);
          } else {
            command_.UsbMouseReportAccepted(mouse, mouse_token, now);
          }
          ServiceX4WatchdogFaultLocked();
        }
      }
    }
    Unlock();
  }

  void BeginX4ReleaseLocked(const std::uint64_t epoch = 0) {
    // Drain a queued transfer from this attachment without treating its
    // completion as evidence for the newly requested neutral pair.
    x4_exit_.Begin(MonotonicMilliseconds(), usb_mounted_, g_usb_attachment.Ends());
    usb_transfer_.Drain(epoch);
  }

  keyferry::x4::ExitState PollX4ExitLocked() {
    using keyferry::x4::ExitState;
    const bool lost = !usb_mounted_ || !g_usb_attachment.Admits(x4_exit_.attachment());
    const auto state = x4_exit_.Poll(MonotonicMilliseconds(), NeutralConfirmedLocked(), lost);
    if (state == ExitState::kConfirmed && (x4_fault_releasing_ || disarm_waiting_)) {
      // Fault recovery may admit another disarmed session. DISARM keeps its
      // existing session and may now acknowledge the two neutral reports.
      x4_fault_releasing_ = false;
      handheld_leaving_ = false;
      x4_exit_ = {};
      return ExitState::kIdle;
    }
    if (disarm_waiting_ && (state == ExitState::kUnconfirmed || state == ExitState::kTimeout)) {
      handheld_leaving_ = true;
      usb_transfer_.Drain();
      EndX4SessionLocked();
      RevokeX4SessionLocked();
    }
    return state;
  }

  bool X4SubmissionUnresolvedLocked() const {
    return x4_usb_submit_deadline_ms_ != 0 && usb_transfer_.pending;
  }

  void EndX4SessionLocked(const bool submission_uncertain = false) {
    if (submission_uncertain || X4SubmissionUnresolvedLocked()) command_.UsbFault(true);
    command_.EndSession();
  }

  bool StartX4FaultReleaseLocked(const bool required = false) {
    const bool possible_input =
        disarm_waiting_ || command_.active() || !keyferry::hid::is_zero(hid_.current_report()) ||
        !keyferry::hid::is_zero(hid_.current_mouse_report()) ||
        (usb_transfer_.pending &&
         (!keyferry::hid::is_zero(usb_transfer_report_) ||
          !keyferry::hid::is_zero(usb_transfer_mouse_report_)));
    if (handheld_leaving_ || !usb_mounted_ || (!required && !possible_input)) {
      return false;
    }
    handheld_leaving_ = true;
    x4_fault_releasing_ = true;
    BeginX4ReleaseLocked();
    return true;
  }

  void AbortX4AndReleaseLocked(const bool submission_uncertain = false) {
    if (!StartX4FaultReleaseLocked(true)) return;
    EndX4SessionLocked(submission_uncertain);
    RevokeX4SessionLocked();
  }

  void RevokeX4SessionLocked() {
    hid_.request_dual_neutral(true);
    authenticated_epoch_ = 0;
    peer_input_v1_ = false;
    peer_input_v2_ = false;
    disarm_waiting_ = false;
    session_abort_requested_ = true;
    ClearResults();
    x4_result_ = keyferry::protocol::ResultCode::kUnknown;
  }

  void ServiceX4WatchdogFaultLocked() {
    if (command_.TakeHeldKeyWatchdogFault()) AbortX4AndReleaseLocked();
  }
#endif

  void UsbTransferFailedLocked() {
#if defined(KEYFERRY_BOARD_EINK)
    if (handheld_leaving_) x4_exit_.AttachmentEnded(false);
    const bool supervise_release = StartX4FaultReleaseLocked();
#endif
    usb_transfer_ = {};
    usb_transfer_interface_ = keyferry::hid::InputInterface::keyboard;
    usb_transfer_report_ = {};
    usb_transfer_mouse_report_ = {};
    usb_transfer_mouse_token_ = 0;
    command_.UsbFault();
#if defined(KEYFERRY_BOARD_EINK)
    if (supervise_release) hid_.request_dual_neutral(true);
#endif
#if defined(KEYFERRY_FILE_HANDOFF)
    ReleaseFileVolumeLocked();
    file_negotiated_ = false;
    file_set_negotiated_ = false;
#endif
    authenticated_epoch_ = 0;
    peer_input_v1_ = false;
    peer_input_v2_ = false;
    disarm_waiting_ = false;
    session_abort_requested_ = true;
    ClearResults();
  }

  static void WatchdogCallback(void* context, const std::uint64_t token,
                               const std::uint64_t now_ms) {
    auto* self = static_cast<HilRuntime*>(context);
    if (!self->Lock()) {
      return;
    }
    self->command_.HeldKeyDeadlineFired(token, now_ms);
#if defined(KEYFERRY_BOARD_EINK)
    self->ServiceX4WatchdogFaultLocked();
#endif
    self->Unlock();
  }

 public:
