#pragma once

#include <atomic>
#include <cstdint>
#include <cstring>

namespace keyferry::hil {

inline constexpr std::uint8_t kKeyboardHidInstance = 0;
inline constexpr std::uint8_t kProvisioningHidInstance = 1;
inline constexpr std::uint8_t kMouseHidInstance = 2;
inline constexpr std::uint8_t kBleControlProvisioningHidInstance = 0;

// Counts the ends of USB attachments: bus resets and unplugs (reported from the USB interrupt
// before the host re-enumerates the device), unconfiguration (SET_CONFIGURATION(0)) and every
// new configuration, since a change between nonzero configurations reopens the endpoints
// without a detach. TinyUSB does not tell the main loop the old attachment ended. Input
// reports are admitted only on the attachment the main loop last confirmed: an end counted any
// time after the loop observed the count blocks submission until the loop has ended the old
// session and confirmed the new attachment.
class UsbAttachmentLatch final {
 public:
  // Interrupt-safe: one lock-free atomic increment.
  void End() noexcept { ends_.fetch_add(1, std::memory_order_acq_rel); }

  [[nodiscard]] std::uint32_t Ends() const noexcept {
    return ends_.load(std::memory_order_acquire);
  }

  // Confirms an attachment with the count observed before its mount state was checked.
  void Confirm(const std::uint32_t observed_ends) noexcept {
    confirmed_.store(observed_ends, std::memory_order_release);
  }

  [[nodiscard]] bool Admits() const noexcept {
    return Admits(confirmed_.load(std::memory_order_acquire));
  }

  [[nodiscard]] bool Admits(const std::uint32_t observed_ends) const noexcept {
    return observed_ends == confirmed_.load(std::memory_order_acquire) &&
           observed_ends == Ends();
  }

 private:
  std::atomic<std::uint32_t> ends_{0};
  std::atomic<std::uint32_t> confirmed_{0};
};

// Accessed under the runtime mutex, with the attachment latch also writable by USB ISR.
struct UsbReportTransfer {
  enum class Completion { kStaleAttachment, kInvalid, kDrained, kAccepted };

  bool pending{};
  std::uint64_t generation{};
  std::uint64_t epoch{};
  std::uint32_t attachment{};
  bool draining{};

  Completion Complete(const UsbAttachmentLatch& latch,
                      const std::uint64_t current_generation, const std::uint64_t current_epoch,
                      const std::uint8_t instance, const std::uint8_t expected_instance,
                      const void* bytes, const void* expected, const std::size_t length,
                      const std::size_t expected_length) {
    if (!latch.Admits() || (pending && !latch.Admits(attachment))) {
      return Completion::kStaleAttachment;
    }
    if (!pending || generation != current_generation || epoch != current_epoch ||
        instance != expected_instance || bytes == nullptr || length != expected_length ||
        std::memcmp(bytes, expected, length) != 0) {
      return Completion::kInvalid;
    }
    const auto result = draining ? Completion::kDrained : Completion::kAccepted;
    *this = {};
    return result;
  }

  void Drain(const std::uint64_t new_epoch = 0) {
    draining = pending;
    epoch = new_epoch;
  }
};

template <typename Report>
Report ControlSnapshot(const UsbAttachmentLatch& attachment, const bool has_authority,
                       const Report& current) {
  const auto generation = attachment.Ends();
  const auto snapshot = has_authority ? current : Report{};
  return attachment.Admits(generation) ? snapshot : Report{};
}

}  // namespace keyferry::hil
