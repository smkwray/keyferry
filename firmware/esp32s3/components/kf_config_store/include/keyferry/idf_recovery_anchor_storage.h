#pragma once

#include <cstddef>
#include <cstdint>

#include "keyferry/roaming_storage.h"

namespace keyferry::config {

// The caller initializes the named partition before use and keeps its label alive.
// This adapter never erases or reformats NVS.
class IdfRecoveryAnchorStorage final : public RecoveryAnchorStorage {
 public:
  explicit IdfRecoveryAnchorStorage(const char* partition = "nvs") : partition_(partition) {}

  AnchorReadStatus Read(std::uint8_t* output, std::size_t length) override;
  bool Write(const std::uint8_t* data, std::size_t length) override;

 private:
  const char* const partition_;
};

}  // namespace keyferry::config
