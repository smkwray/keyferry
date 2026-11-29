#pragma once

#define KEYFERRY_X4_PROVISIONING_STACK_BYTES 24576

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "keyferry/secure_endpoint.h"

namespace keyferry::x4 {

inline constexpr char kNvsLabel[] = "kf_nvs";
inline constexpr std::uint8_t kRawStoreSubtype = 0x40;
inline constexpr std::uint8_t kBackButtonMask = 1;

enum class StoreStatus : std::uint8_t { kReady, kMissing, kInvalid, kOverlap, kNvsError };

struct Partition {
  std::string_view label;
  std::uint32_t address;
  std::uint32_t size;
  std::uint8_t type;
  std::uint8_t subtype;
  bool encrypted{};
  bool readonly{};
};

inline StoreStatus CheckStores(const Partition* partitions, const std::size_t count,
                               const std::uint32_t running_address) {
  constexpr std::array<Partition, 4> required{{
      {"keyferry", 0xDB0000, 0x200000, 0, 0x20},
      {"kf_cfg_a", 0, 0x4000, 1, kRawStoreSubtype},
      {"kf_cfg_b", 0, 0x4000, 1, kRawStoreSubtype},
      {kNvsLabel, 0, 0x6000, 1, 0x02},
  }};
  for (const auto& spec : required) {
    const Partition* found = nullptr;
    for (std::size_t index = 0; index < count; ++index) {
      const auto& entry = partitions[index];
      if (entry.label != spec.label) continue;
      if (found != nullptr) return StoreStatus::kOverlap;
      found = &entry;
    }
    if (found == nullptr) return StoreStatus::kMissing;
    const auto& entry = *found;
    if (entry.size != spec.size || entry.type != spec.type ||
        entry.subtype != spec.subtype || entry.address % 0x1000 != 0 ||
        entry.encrypted ||
        (spec.type == 0 ? (entry.address != spec.address || running_address < entry.address ||
                           running_address - entry.address >= entry.size)
                        : (entry.readonly || entry.address < 0xFB0000 ||
                           entry.address > 0xFF0000 - spec.size))) {
      return StoreStatus::kInvalid;
    }
    const auto end = entry.address + entry.size;
    for (std::size_t index = 0; index < count; ++index) {
      const auto& other = partitions[index];
      if (&other != found && other.size != 0 && other.address < end &&
          entry.address < static_cast<std::uint64_t>(other.address) + other.size) {
        return StoreStatus::kOverlap;
      }
    }
  }
  return StoreStatus::kReady;
}

constexpr endpoint::FirmwareIdentity UsbIdentity(
    endpoint::FirmwareIdentity source, const bool local_management) {
  endpoint::FirmwareIdentity identity{};
  identity.board_compatibility_id = source.board_compatibility_id;
  identity.release = source.release;
  identity.elf_sha256 = source.elf_sha256;
  identity.mouse_relative_v1 = true;
  identity.local_management_v1 = local_management;
  return identity;
}

constexpr bool AllowsOutputMode(const protocol::OutputMode mode) {
  return mode == protocol::OutputMode::kUsbHid;
}

class BackButton {
 public:
  bool Update(const bool down, const std::uint64_t now_ms) {
    if (down != raw_) {
      raw_ = down;
      changed_ms_ = now_ms;
    }
    if (now_ms - changed_ms_ >= 30 && (!settled_ || stable_ != raw_)) {
      settled_ = true;
      stable_ = raw_;
      if (!stable_) {
        released_ = true;
        fired_ = false;
      }
      pressed_ms_ = now_ms;
    }
    if (released_ && stable_ && raw_ && !fired_ && now_ms - pressed_ms_ >= 1500) {
      fired_ = true;
      return true;
    }
    return false;
  }

 private:
  std::uint64_t changed_ms_{};
  std::uint64_t pressed_ms_{};
  bool raw_{};
  bool stable_{};
  bool settled_{};
  bool released_{};
  bool fired_{};
};

enum class ExitState : std::uint8_t {
  kIdle, kWaiting, kConfirmed, kOffline, kUnconfirmed, kTimeout, kUsbError, kPanelError,
};

class ExitBarrier {
 public:
  void Begin(const std::uint64_t now_ms, const bool attached = true,
             const std::uint32_t attachment = 0) {
    if (state_ != ExitState::kIdle) return;
    state_ = attached ? ExitState::kWaiting : ExitState::kOffline;
    started_ms_ = now_ms;
    attachment_ = attachment;
  }

  void AttachmentEnded(const bool idle_neutral_confirmed) {
    if (state_ == ExitState::kWaiting || state_ == ExitState::kConfirmed ||
        (state_ == ExitState::kIdle && !idle_neutral_confirmed)) {
      state_ = ExitState::kUnconfirmed;
    }
  }

  ExitState Poll(const std::uint64_t now_ms, const bool neutral_confirmed,
                 const bool confirmation_lost) {
    if (state_ != ExitState::kWaiting) return state_;
    if (confirmation_lost) {
      state_ = ExitState::kUnconfirmed;
    } else if (now_ms - started_ms_ >= 3000) {
      state_ = ExitState::kTimeout;
    } else if (neutral_confirmed) {
      state_ = ExitState::kConfirmed;
    }
    return state_;
  }

  ExitState state() const { return state_; }
  std::uint32_t attachment() const { return attachment_; }
  void UsbRestoreFailed() { state_ = ExitState::kUsbError; }
  void PanelStopFailed() { state_ = ExitState::kPanelError; }

 private:
  ExitState state_{};
  std::uint64_t started_ms_{};
  std::uint32_t attachment_{};
};

class UsbHandoff {
 public:
  template <typename Install>
  bool InstallOtg(Install install) {
    state_ = State::kOtgTouched;
    if (!install()) return false;
    state_ = State::kOtgInstalled;
    return true;
  }

  template <typename Disconnect, typename Uninstall, typename RouteReader>
  bool Restore(Disconnect disconnect, Uninstall uninstall, RouteReader route_reader) {
    if (state_ == State::kUntouched) return true;
    if (state_ == State::kOtgInstalled) {
      if (!disconnect() || !uninstall()) return false;
      state_ = State::kOtgTouched;
    }
    if (!route_reader()) return false;
    state_ = State::kUntouched;
    return true;
  }

 private:
  enum class State : std::uint8_t { kUntouched, kOtgTouched, kOtgInstalled };
  State state_{};
};

enum class Link : std::uint8_t { kStarting, kLocked, kConnecting, kAuthenticated, kFault };

struct Screen {
  Link link{};
  bool armed{};
  protocol::ResultCode result{};
  StoreStatus stores{};
  ExitState exit{};

  bool operator==(const Screen& other) const {
    return link == other.link && armed == other.armed && result == other.result &&
           stores == other.stores && exit == other.exit;
  }
};

class DisplayUpdates {
 public:
  void Publish(const Screen state) { pending_ = state; }

  bool Take(const bool typing, Screen* output) {
    if (typing || (rendered_ && pending_ == last_)) return false;
    *output = last_ = pending_;
    rendered_ = true;
    return true;
  }

 private:
  Screen pending_{};
  Screen last_{};
  bool rendered_{};
};

class DisplayHealth {
 public:
  template <typename StartTask>
  bool Start(const std::uint32_t now_ms, StartTask start_task) {
    state_.store(State::kStarting);
    BeginPaint(now_ms);
    if (start_task()) return true;
    EndPaint(false);
    return false;
  }
  void BeginPaint(const std::uint32_t now_ms) {
    paint_started_.store(now_ms);
    painting_.store(true);
  }
  void EndPaint(const bool succeeded) {
    if (succeeded) {
      auto initial = State::kStarting;
      state_.compare_exchange_strong(initial, State::kReady);
    } else {
      Fail();
    }
    painting_.store(false);
  }
  void Fail() { state_.store(State::kFailed); }
  bool Ready() const { return state_.load() == State::kReady; }
  bool Failed(const std::uint32_t now_ms) {
    if (painting_.load()) {
      const auto elapsed = now_ms - paint_started_.load();
      // The display task can start a new paint after the monitor samples now_ms.
      // A future timestamp is in the upper half of the modular clock range.
      if (elapsed >= 8000 && elapsed < 0x80000000U) Fail();
    }
    return state_.load() == State::kFailed;
  }

  template <typename Clock, typename Delay, typename Stopped>
  static bool WaitForStop(Clock now, Delay delay, Stopped stopped) {
    const auto started = now();
    while (!stopped()) {
      if (now() - started >= 500) return false;
      delay();
    }
    return true;
  }

 private:
  enum class State : std::uint8_t { kStarting, kReady, kFailed };
  std::atomic<State> state_{};
  std::atomic<std::uint32_t> paint_started_{};
  std::atomic_bool painting_{};
};

}  // namespace keyferry::x4
