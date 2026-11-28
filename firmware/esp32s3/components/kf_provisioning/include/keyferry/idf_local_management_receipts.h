#pragma once

#include "keyferry/local_management_receipts.h"

namespace keyferry::local_management {

// The caller initializes the named partition before use and keeps its label alive.
// This adapter never erases or reformats NVS.
class IdfReceiptBlobStorage final : public ReceiptBlobStorage {
 public:
  explicit IdfReceiptBlobStorage(const char* partition = "nvs") : partition_(partition) {}

  ReceiptBlobReadStatus Read(std::uint8_t slot,
                             ReceiptJournalBlob* output) override;
  bool Write(std::uint8_t slot,
             const ReceiptJournalBlob& data) override;

 private:
  const char* const partition_;
};

}  // namespace keyferry::local_management
