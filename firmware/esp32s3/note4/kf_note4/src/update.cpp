#include "update.h"

#include <algorithm>
#include <atomic>

#include "dashboard.h"
#include "esp_heap_caps.h"
#include "esp_ota_ops.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs.h"
#include "psa/crypto.h"

#ifndef CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE
#error "NOTE4 updates need a bootloader with rollback"
#endif

namespace keyferry::note4 {
namespace {

// One NVS blob, independent of the settings that setup and forget replace. A missing or damaged
// record can never turn an installed key into a key with a lower sequence.
struct Record {
  std::uint64_t confirmed;
  std::uint64_t candidate;
  std::uint8_t slot;
  std::uint8_t key[kUpdateKey];
};

Record g_record{};
std::atomic_flag g_busy = ATOMIC_FLAG_INIT;  // USB key changes and downloads exclude one another
std::atomic<const char*> g_status{"none"};
bool g_pending = false;

bool Save(const Record& record) {
  nvs_handle_t nvs = 0;
  if (nvs_open("kf_update", NVS_READWRITE, &nvs) != ESP_OK) return false;
  const bool ok = nvs_set_blob(nvs, "state", &record, sizeof(record)) == ESP_OK && nvs_commit(nvs) == ESP_OK;
  nvs_close(nvs);
  if (ok) g_record = record;
  return ok;
}

bool Import(const std::uint8_t* point, psa_key_id_t* key) {
  if (point[0] != 4 || psa_crypto_init() != PSA_SUCCESS) return false;
  psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
  psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_PUBLIC_KEY(PSA_ECC_FAMILY_SECP_R1));
  psa_set_key_bits(&attributes, 256);
  psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_HASH);
  psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
  const bool ok = psa_import_key(&attributes, point, kUpdateKey, key) == PSA_SUCCESS;
  psa_reset_key_attributes(&attributes);
  return ok;
}

bool Signed(const std::uint8_t* header) {
  psa_key_id_t key;
  if (!Import(g_record.key, &key)) return false;
  std::uint8_t hash[32];
  std::size_t length = 0;
  const bool ok = psa_hash_compute(PSA_ALG_SHA_256, header, 80, hash, sizeof(hash), &length) == PSA_SUCCESS &&
                  length == sizeof(hash) &&
                  psa_verify_hash(key, PSA_ALG_ECDSA(PSA_ALG_SHA_256), hash, length, header + 80, 64) == PSA_SUCCESS;
  psa_destroy_key(key);
  return ok;
}

// Every 64 KB, the other tasks get a turn.
bool Write(const esp_partition_t* slot, const std::uint8_t* image, std::size_t length) {
  esp_ota_handle_t handle;
  if (esp_ota_begin(slot, OTA_WITH_SEQUENTIAL_WRITES, &handle) != ESP_OK) return false;
  for (std::size_t at = 0; at < length; at += 65536) {
    if (esp_ota_write(handle, image + at, std::min<std::size_t>(65536, length - at)) != ESP_OK) {
      esp_ota_abort(handle);
      return false;
    }
    vTaskDelay(1);
  }
  return esp_ota_end(handle) == ESP_OK;
}

}  // namespace

bool StoreUpdateKey(const std::uint8_t* point) {
  if (g_busy.test_and_set()) return false;
  psa_key_id_t key;
  bool ok = Import(point, &key);
  if (ok) {
    psa_destroy_key(key);
    Record record = g_record;
    std::memcpy(record.key, point, kUpdateKey);
    ok = Save(record);
  }
  g_busy.clear();
  return ok;
}

void CheckUpdateBoot() {
  const auto* running = esp_ota_get_running_partition();
  esp_ota_img_states_t state;
  if (esp_ota_get_state_partition(running, &state) != ESP_OK ||
      (state != ESP_OTA_IMG_VALID && state != ESP_OTA_IMG_PENDING_VERIFY)) {
    g_busy.test_and_set();  // no reliable rollback slot
    g_status = "failed";
    return;
  }
  g_pending = state == ESP_OTA_IMG_PENDING_VERIFY;
  nvs_handle_t nvs = 0;
  std::size_t size = sizeof(g_record);
  Record record{};
  esp_err_t loaded = nvs_open("kf_update", NVS_READONLY, &nvs);
  if (loaded == ESP_OK) {
    loaded = nvs_get_blob(nvs, "state", &record, &size);
    nvs_close(nvs);
  }
  if (loaded == ESP_OK && size == sizeof(record)) {
    g_record = record;
  } else if (loaded != ESP_ERR_NVS_NOT_FOUND) {
    g_busy.test_and_set();  // don't let a key change overwrite an unreadable sequence
    g_status = "failed";
  }
  if (g_pending) {
    g_busy.test_and_set();
    g_status = "pending";
  } else if (g_record.candidate != 0) {
    // A cable install clears both selectors but keeps the sequence. Only a trial leaves a
    // selector for the other slot, marked aborted by the bootloader if the trial reset.
    const auto* other = esp_ota_get_next_update_partition(nullptr);
    if (other != nullptr && esp_ota_get_state_partition(other, &state) == ESP_OK) {
      if (g_record.slot == running->subtype && g_record.confirmed == g_record.candidate) {
        g_status = "ok";
      } else if (state == ESP_OTA_IMG_ABORTED || state == ESP_OTA_IMG_INVALID) {
        g_status = "rolled-back";
      }
    }
  }
}

bool PendingUpdate() { return g_pending; }

bool ConfirmUpdate() {
  Record record = g_record;
  if (record.slot != esp_ota_get_running_partition()->subtype || record.candidate <= record.confirmed) return false;
  record.confirmed = record.candidate;
  if (!Save(record) || esp_ota_mark_app_valid_cancel_rollback() != ESP_OK) return false;
  g_status = "ok";
  g_pending = false;
  g_busy.clear();
  return true;
}

const char* UpdateStatus() { return g_status.load(); }

bool StartUpdate(bool allowed) {
  if (g_pending) return false;
  if (allowed && !g_busy.test_and_set()) {
    if (g_record.key[0] == 4) return true;
    g_busy.clear();
  }
  g_status = "refused";
  return false;
}

void EndUpdate(bool refused) {
  g_status = refused ? "refused" : "failed";
  g_busy.clear();
}

Reply InstallUpdate(std::uint8_t* buffer, std::size_t have, std::size_t body_bytes,
                   ReadBody read, std::int64_t deadline) {
  if (body_bytes <= kUpdateHeader || body_bytes > kUpdateHeader + kSlotBytes || have > body_bytes) {
    return Reply::kRefused;
  }
  while (have < kUpdateHeader) {
    const std::size_t got = read(buffer + have, kUpdateHeader - have, deadline);
    if (got == 0) return Reply::kNoAnswer;
    have += got;
  }
  UpdateHeader header;
  if (!ParseUpdate(buffer, have, body_bytes, g_record.confirmed, &header) || !Signed(buffer)) {
    return Reply::kRefused;
  }

  // The whole image comes before the first write. Flash writes stop the radio's code, which would lose
  // packets, and this way nothing unverified gets that far.
  auto* const image = static_cast<std::uint8_t*>(heap_caps_malloc(header.length, MALLOC_CAP_SPIRAM));
  if (image == nullptr) return Reply::kNoAnswer;
  std::size_t count = have - kUpdateHeader;
  std::memcpy(image, buffer + kUpdateHeader, count);
  while (count < header.length) {
    const std::size_t got = read(image + count, header.length - count, deadline);
    if (got == 0) break;
    count += got;
  }
  const auto* slot = esp_ota_get_next_update_partition(nullptr);
  const bool written = count == header.length &&
                       psa_hash_compare(PSA_ALG_SHA_256, image, count, buffer + 48, 32) == PSA_SUCCESS &&
                       slot != nullptr && slot->size == kSlotBytes && slot != esp_ota_get_running_partition() &&
                       Write(slot, image, count);
  heap_caps_free(image);
  if (!written) return Reply::kNoAnswer;
  Record record = g_record;
  record.candidate = header.sequence;
  record.slot = slot->subtype;
  return Save(record) && esp_ota_set_boot_partition(slot) == ESP_OK ? Reply::kInstalled : Reply::kNoAnswer;
}

}  // namespace keyferry::note4
