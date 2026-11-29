// TinyUSB report callbacks shared by the firmware and native test.

extern "C" void tud_hid_set_report_cb(
    const std::uint8_t instance, const std::uint8_t report_id,
    const hid_report_type_t report_type, const std::uint8_t* buffer,
    const std::uint16_t length) {
#if defined(KEYFERRY_BOARD_HANDHELD)
  if (keyferry::handheld::UsbOwnedByHandheld()) {
    return;
  }
#endif
  const auto provisioning_instance =
      g_ble_control_usb.load(std::memory_order_acquire)
          ? keyferry::hil::kBleControlProvisioningHidInstance
          : keyferry::hil::kProvisioningHidInstance;
  if (!g_ble_control_usb.load(std::memory_order_acquire) &&
      instance == keyferry::hil::kKeyboardHidInstance) {
    // Boot-keyboard LED output is intentionally ignored and never routed to
    // provisioning or command authority.
    return;
  }
  // Only the provisioning interface accepts output reports. Any other interface has none, so
  // a stray SET_REPORT from the target is ignored: it must not end the authenticated session.
  if (instance == provisioning_instance && g_provisioning != nullptr) {
    g_provisioning->SetReport(instance, report_id, report_type, buffer, length);
  }
}

extern "C" void tud_hid_report_complete_cb(
    const std::uint8_t instance, const std::uint8_t* report,
    const std::uint16_t length) {
#if defined(KEYFERRY_BOARD_HANDHELD)
  if (keyferry::handheld::UsbOwnedByHandheld()) {
    keyferry::handheld::HandheldHidReportComplete(instance);
    return;
  }
#endif
  const bool control_only = g_ble_control_usb.load(std::memory_order_acquire);
  const auto provisioning_instance =
      control_only ? keyferry::hil::kBleControlProvisioningHidInstance
                   : keyferry::hil::kProvisioningHidInstance;
  if (!control_only && instance == keyferry::hil::kKeyboardHidInstance &&
      g_runtime != nullptr) {
    g_runtime->UsbReportCompleted(instance, report, length);
  } else if (!control_only && instance == keyferry::hil::kMouseHidInstance &&
             g_runtime != nullptr) {
    g_runtime->UsbReportCompleted(instance, report, length);
  } else if (instance == provisioning_instance && g_provisioning != nullptr) {
    g_provisioning->ReportCompleted(instance, length);
  } else if (g_runtime != nullptr) {
    g_runtime->FailClosed(0);
  }
}

extern "C" void tud_hid_report_failed_cb(
    const std::uint8_t instance, hid_report_type_t report_type,
    const std::uint8_t*, std::uint16_t) {
#if defined(KEYFERRY_BOARD_HANDHELD)
  if (keyferry::handheld::UsbOwnedByHandheld()) {
    keyferry::handheld::HandheldHidReportFailed(
        instance, report_type == HID_REPORT_TYPE_INPUT);
    return;
  }
#endif
  static_cast<void>(report_type);
  const bool control_only = g_ble_control_usb.load(std::memory_order_acquire);
  const auto provisioning_instance =
      control_only ? keyferry::hil::kBleControlProvisioningHidInstance
                   : keyferry::hil::kProvisioningHidInstance;
  if (!control_only && instance == keyferry::hil::kKeyboardHidInstance &&
      g_runtime != nullptr) {
    g_runtime->UsbReportFailed(instance);
  } else if (!control_only && instance == keyferry::hil::kMouseHidInstance &&
             g_runtime != nullptr) {
    g_runtime->UsbReportFailed(instance);
  } else if (instance == provisioning_instance && g_provisioning != nullptr) {
    g_provisioning->ReportFailed(instance);
  } else if (g_runtime != nullptr) {
    g_runtime->FailClosed(0);
  }
}
