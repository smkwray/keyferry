#include "setup.h"

#include <cstdlib>
#include <cstring>

#include "board.h"
#include "driver/usb_serial_jtag.h"
#include "driver/usb_serial_jtag_vfs.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "mbedtls/base64.h"
#include "mbedtls/pk.h"
#include "mbedtls/x509_crt.h"
#include "nvs.h"
#include "update.h"

namespace keyferry::note4 {
namespace {

constexpr char kTag[] = "setup";
constexpr char kNamespace[] = "kf_dash";
constexpr char kSettingsKey[] = "settings";
constexpr char kAddressKey[] = "address";
constexpr std::size_t kMaxLine = 6 + (kMaxSettingsBytes + 2) / 3 * 4 + 1;  // "setup " and the record
constexpr TickType_t kWriteTicks = pdMS_TO_TICKS(1000);

SerialHooks g_hooks;
EXT_RAM_BSS_ATTR char g_line[kMaxLine + 1];
EXT_RAM_BSS_ATTR std::uint8_t g_record[kMaxSettingsBytes];
EXT_RAM_BSS_ATTR Settings g_checked;

// The whole record is one certificate with a P-256 key, the only kind the connection accepts.
bool UsableCertificate(const Settings& settings) {
  mbedtls_x509_crt certificate;
  mbedtls_x509_crt_init(&certificate);
  const bool usable =
      mbedtls_x509_crt_parse_der(&certificate, settings.certificate, settings.certificate_bytes) == 0 &&
      certificate.raw.len == settings.certificate_bytes && mbedtls_pk_get_bitlen(&certificate.pk) == 256 &&
      mbedtls_pk_can_do_psa(&certificate.pk, PSA_ALG_ECDSA(PSA_ALG_SHA_256), PSA_KEY_USAGE_VERIFY_HASH) == 1;
  mbedtls_x509_crt_free(&certificate);
  return usable;
}

bool Store(const std::uint8_t* record, std::size_t size) {
  nvs_handle_t nvs = 0;
  if (nvs_open(kNamespace, NVS_READWRITE, &nvs) != ESP_OK) return false;
  // One blob, so a power cut leaves either the old settings or the new ones.
  esp_err_t result = nvs_erase_key(nvs, kAddressKey);
  if (result == ESP_ERR_NVS_NOT_FOUND) result = ESP_OK;
  if (result == ESP_OK) result = nvs_set_blob(nvs, kSettingsKey, record, size);
  if (result == ESP_OK) result = nvs_commit(nvs);
  nvs_close(nvs);
  return result == ESP_OK;
}

bool Forget() {
  nvs_handle_t nvs = 0;
  if (nvs_open(kNamespace, NVS_READWRITE, &nvs) != ESP_OK) return false;
  const bool erased = nvs_erase_all(nvs) == ESP_OK && nvs_commit(nvs) == ESP_OK;
  nvs_close(nvs);
  return erased;
}

void Write(const char* text, std::size_t size) {
  while (size > 0) {
    const int wrote = usb_serial_jtag_write_bytes(text, size < 512 ? size : 512, kWriteTicks);
    if (wrote <= 0) return;  // nobody is reading
    text += wrote;
    size -= static_cast<std::size_t>(wrote);
  }
}

// On a line of its own, whatever the log was writing.
void Answer(const char* text) {
  Write("\r\n@", 3);
  Write(text, std::strlen(text));
  Write("\r\n", 2);
}

void Setup(const char* encoded) {
  std::size_t size = 0;
  if (mbedtls_base64_decode(g_record, sizeof(g_record), &size, reinterpret_cast<const unsigned char*>(encoded),
                            std::strlen(encoded)) != 0 ||
      !ParseSettings(g_record, size, &g_checked)) {
    Answer("error these settings are malformed");
  } else if (!UsableCertificate(g_checked)) {
    Answer("error the certificate is not usable; it needs a P-256 key");
  } else if (!Store(g_record, size)) {
    Answer("error the settings could not be stored");
  } else {
    Answer("ok");
    usb_serial_jtag_wait_tx_done(kWriteTicks);
    RestartBoard();
  }
  std::memset(g_record, 0, sizeof(g_record));
  std::memset(&g_checked, 0, sizeof(g_checked));
}

#if defined(KEYFERRY_NOTE4_TEST)
void Press(const char* arguments) {
  constexpr const char* kNames[kButtonCount] = {"up ", "down ", "ok "};
  for (int i = 0; i < kButtonCount; ++i) {
    const std::size_t length = std::strlen(kNames[i]);
    if (std::strncmp(arguments, kNames[i], length) != 0) continue;
    const int ms = std::atoi(arguments + length);
    if (ms < 1 || ms > 60000) break;
    g_hooks.press(static_cast<Button>(i), true);
    vTaskDelay(pdMS_TO_TICKS(ms));
    g_hooks.press(static_cast<Button>(i), false);
    Answer("ok");
    return;
  }
  Answer("error press <up|down|ok> <ms>");
}

void SendScreen() {
  Write("\r\n@screen ", 10);
  constexpr std::size_t kChunk = 300;  // a multiple of three, so the pieces join up
  unsigned char text[kChunk / 3 * 4 + 1];
  for (std::size_t at = 0; at < kPictureBytes; at += kChunk) {
    std::size_t size = 0;
    mbedtls_base64_encode(text, sizeof(text), &size, g_hooks.screen() + at, kChunk);
    Write(reinterpret_cast<const char*>(text), size);
  }
  Write("\r\n", 2);
}
#endif

void Handle(const char* line) {
  if (std::strncmp(line, "setup ", 6) == 0) {
    Setup(line + 6);
  } else if (std::strncmp(line, "update-key ", 11) == 0) {
    std::uint8_t point[kUpdateKey];
    std::size_t size = 0;
    const auto* encoded = reinterpret_cast<const unsigned char*>(line + 11);
    const bool ok = mbedtls_base64_decode(point, sizeof(point), &size, encoded, std::strlen(line + 11)) == 0 &&
                    size == sizeof(point) && StoreUpdateKey(point);
    Answer(ok ? "ok" : "error cannot store update key");
  } else if (std::strcmp(line, "status") == 0) {
    static char text[640];
    std::strcpy(text, "status ");
    g_hooks.status(text + 7, sizeof(text) - 7);
    Answer(text);
  } else if (std::strcmp(line, "forget") == 0) {
    if (!Forget()) {
      Answer("error the settings could not be erased");
      return;
    }
    Answer("ok");
    usb_serial_jtag_wait_tx_done(kWriteTicks);
    RestartBoard();
  } else if (std::strcmp(line, "restart") == 0) {
    Answer("ok");
    usb_serial_jtag_wait_tx_done(kWriteTicks);
    RestartBoard();
#if defined(KEYFERRY_NOTE4_TEST)
  } else if (std::strncmp(line, "press ", 6) == 0) {
    Press(line + 6);
  } else if (std::strcmp(line, "screen") == 0) {
    SendScreen();
  } else if (std::strncmp(line, "unplug ", 7) == 0 && g_hooks.unplug != nullptr) {
    Answer("ok");
    usb_serial_jtag_wait_tx_done(kWriteTicks);
    g_hooks.unplug(std::atoi(line + 7));
  } else if (std::strncmp(line, "ring ", 5) == 0 && g_hooks.ring != nullptr) {
    const int seconds = std::atoi(line + 5);
    const bool ok = seconds >= 1 && seconds <= 60;
    if (ok) g_hooks.ring(seconds);
    Answer(ok ? "ok" : "error ring <1 to 60>");
#endif
  } else {
    Answer("error unknown command");
  }
}

void SerialTask(void*) {
  std::size_t length = 0;
  bool too_long = false;
  for (;;) {
    char bytes[64];
    const int got = usb_serial_jtag_read_bytes(bytes, sizeof(bytes), portMAX_DELAY);
    for (int i = 0; i < got; ++i) {
      const char c = bytes[i];
      if (c != '\n' && c != '\r') {
        if (length < kMaxLine) {
          g_line[length++] = c;
        } else {
          too_long = true;
        }
        continue;
      }
      g_line[length] = '\0';
      if (too_long) {
        Answer("error line too long");
      } else if (length > 0) {
        Handle(g_line);
      }
      std::memset(g_line, 0, sizeof(g_line));
      length = 0;
      too_long = false;
    }
  }
}

}  // namespace

bool LoadSettings(Settings* out) {
  nvs_handle_t nvs = 0;
  if (nvs_open(kNamespace, NVS_READONLY, &nvs) != ESP_OK) return false;
  std::size_t size = sizeof(g_record);
  const bool loaded = nvs_get_blob(nvs, kSettingsKey, g_record, &size) == ESP_OK && ParseSettings(g_record, size, out);
  nvs_close(nvs);
  std::memset(g_record, 0, sizeof(g_record));
  return loaded;
}

void LoadAddress(char out[16]) {
  out[0] = '\0';
  nvs_handle_t nvs = 0;
  if (nvs_open(kNamespace, NVS_READONLY, &nvs) != ESP_OK) return;
  std::size_t size = 16;
  if (nvs_get_str(nvs, kAddressKey, out, &size) != ESP_OK) out[0] = '\0';
  nvs_close(nvs);
}

void SaveAddress(const char* address) {
  nvs_handle_t nvs = 0;
  if (nvs_open(kNamespace, NVS_READWRITE, &nvs) != ESP_OK) return;
  if (nvs_set_str(nvs, kAddressKey, address) != ESP_OK || nvs_commit(nvs) != ESP_OK) {
    ESP_LOGW(kTag, "the address could not be stored");
  }
  nvs_close(nvs);
}

bool SerialStart(const SerialHooks& hooks) {
  g_hooks = hooks;
  usb_serial_jtag_driver_config_t config{};
  config.rx_buffer_size = 4096;  // room for a whole line: what does not fit is lost
  config.tx_buffer_size = 1024;
  if (usb_serial_jtag_driver_install(&config) != ESP_OK) return false;
  usb_serial_jtag_vfs_use_driver();
  return xTaskCreate(SerialTask, "setup", 6144, nullptr, 4, nullptr) == pdPASS;
}

}  // namespace keyferry::note4
