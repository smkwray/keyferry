// Signed NOTE4 updates (DECK.md). Header and boot decisions also run in the native tests.
#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace keyferry::note4 {

inline constexpr std::size_t kUpdateHeader = 144;
inline constexpr std::size_t kUpdateKey = 65;
inline constexpr std::size_t kSlotBytes = 4u << 20;

struct UpdateHeader {
  std::uint32_t length;
  std::uint64_t sequence;
};

inline bool ParseUpdate(const std::uint8_t* data, std::size_t have, std::size_t body_bytes,
                        std::uint64_t confirmed, UpdateHeader* out) {
  constexpr char kBoard[32] = "zectrix_note4";
  if (data == nullptr || have < kUpdateHeader || std::memcmp(data, "NKU1", 4) != 0 ||
      std::memcmp(data + 16, kBoard, sizeof(kBoard)) != 0) {
    return false;
  }
  UpdateHeader header{};
  for (int i = 0; i < 4; ++i) header.length |= std::uint32_t{data[4 + i]} << (8 * i);
  for (int i = 0; i < 8; ++i) header.sequence |= std::uint64_t{data[8 + i]} << (8 * i);
  if (header.length == 0 || header.length > kSlotBytes || body_bytes != kUpdateHeader + header.length ||
      header.sequence <= confirmed) {
    return false;
  }
  *out = header;
  return true;
}

enum class Trial { kWait, kConfirm, kRollBack };
inline constexpr std::int64_t kConfirmMs = 30000;
inline constexpr std::int64_t kRollBackMs = 300000;

inline Trial CheckTrial(std::int64_t up_ms, bool received_deck) {
  if (up_ms >= kRollBackMs) return Trial::kRollBack;
  return received_deck && up_ms >= kConfirmMs ? Trial::kConfirm : Trial::kWait;
}

inline bool EnoughPower(bool external, int percent) { return external || percent >= 50; }

// Only the USB setup task can replace the key. It cannot change during a download or trial.
bool StoreUpdateKey(const std::uint8_t* point);
void CheckUpdateBoot();
bool PendingUpdate();
bool ConfirmUpdate();
const char* UpdateStatus();

bool StartUpdate(bool allowed);
void EndUpdate(bool refused);
// The first bytes came with the HTTP head. Read the rest in bounded pieces.
using ReadBody = std::size_t (*)(void*, std::size_t, std::int64_t);
enum class Reply : std::uint8_t;
Reply InstallUpdate(std::uint8_t* buffer, std::size_t have, std::size_t body_bytes,
                   ReadBody read, std::int64_t deadline);

}  // namespace keyferry::note4
