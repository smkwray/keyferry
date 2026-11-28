#include "x4_board.h"

#include <cstring>

#include "board_profile.h"
#include "driver/gpio.h"
#include "esp_app_desc.h"
#include "esp_log.h"
#include "esp_partition.h"
#include "esp_private/usb_phy.h"
#include "esp_rom_crc.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "sdkconfig.h"
#include "spi_flash_mmap.h"

#if defined(CONFIG_ESP_WIFI_NVS_ENABLED) || defined(CONFIG_ESP_PHY_CALIBRATION_AND_DATA_STORAGE) || \
    defined(CONFIG_BT_NIMBLE_NVS_PERSIST) || !defined(CONFIG_ESP_COREDUMP_ENABLE_TO_NONE) || \
    !defined(CONFIG_ESP_SYSTEM_PANIC_SILENT_REBOOT) || defined(CONFIG_TINYUSB_MSC_ENABLED) || \
    !defined(CONFIG_TINYUSB_DFU_MODE_NONE) || CONFIG_TINYUSB_HID_COUNT != 3 || \
    !defined(CONFIG_SPIRAM_MODE_OCT) || !defined(CONFIG_SPIRAM_TYPE_ESPPSRAM64) || \
    !defined(CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY) || \
    !defined(CONFIG_ESPTOOLPY_FLASHMODE_DIO) || !defined(CONFIG_ESPTOOLPY_FLASHSIZE_16MB)
#error "X4 Classic sdkconfig does not satisfy storage, USB and memory isolation"
#endif

#include "tinyusb.h"
#include "tusb.h"

namespace keyferry::x4 {
namespace {

using namespace board::eink;
constexpr char kTag[] = "kf_x4";
constexpr std::array<int, 5> kButtons{back_gpio, confirm_gpio, next_gpio,
                                      previous_gpio, side_next_gpio};

std::uint32_t Le32(const std::uint8_t* bytes) {
  return std::uint32_t{bytes[0]} | (std::uint32_t{bytes[1]} << 8) |
         (std::uint32_t{bytes[2]} << 16) | (std::uint32_t{bytes[3]} << 24);
}

// NVS initialization can repair pages even when every application handle is
// read-only. Inspect only a named live u8 entry in a read-only flash mapping.
std::optional<std::uint8_t> ReadNvsU8(const std::uint8_t* bytes, std::size_t size,
                                      std::uint8_t ns, const char* key) {
  constexpr std::size_t kPage = 4096;
  constexpr std::size_t kEntry = 32;
  constexpr std::size_t kEntries = (kPage - 2 * kEntry) / kEntry;
  std::optional<std::uint8_t> value;
  std::uint32_t newest = 0;
  for (std::size_t offset = 0; offset + kPage <= size; offset += kPage) {
    const auto* page = bytes + offset;
    const std::uint32_t state = Le32(page);
    const std::uint32_t sequence = Le32(page + 4);
    if ((state != 0xFFFFFFFE && state != 0xFFFFFFFC && state != 0xFFFFFFF8) ||
        (page[8] != 0xFF && page[8] != 0xFE) ||
        esp_rom_crc32_le(0xFFFFFFFFU, page + 4, 24) != Le32(page + 28) ||
        (value && sequence < newest)) {
      continue;
    }
    for (std::size_t index = 0; index < kEntries;) {
      const auto* entry = page + (index + 2) * kEntry;
      const unsigned status = (page[kEntry + index / 4] >> (2 * (index % 4))) & 3U;
      if (status != 2) {
        ++index;
        continue;
      }
      // The entry CRC excludes the stored CRC itself.
      const auto crc = esp_rom_crc32_le(0xFFFFFFFFU, entry, 4);
      const std::size_t span = entry[2];
      if (span == 0 || span > kEntries - index ||
          esp_rom_crc32_le(crc, entry + 8, 24) != Le32(entry + 4)) {
        ++index;
        continue;
      }
      if (entry[0] == ns && entry[1] == 0x01 && span == 1 &&
          std::strncmp(reinterpret_cast<const char*>(entry + 8), key, 16) == 0) {
        newest = sequence;
        value = entry[24];
      }
      index += span;
    }
  }
  return value;
}

}  // namespace

bool InitializePins() {
  constexpr auto rail = static_cast<gpio_num_t>(rail_gpio);
  // Set up the latch before releasing any reader sleep hold.
  gpio_config_t power{};
  power.pin_bit_mask = 1ULL << rail;
  power.mode = GPIO_MODE_OUTPUT;
  const bool rail_ready = gpio_set_level(rail, 1) == ESP_OK &&
                          gpio_config(&power) == ESP_OK &&
                          gpio_hold_dis(rail) == ESP_OK;
  gpio_config_t input{};
  for (const auto pin : kButtons) input.pin_bit_mask |= 1ULL << pin;
  input.mode = GPIO_MODE_INPUT;
  input.pull_up_en = GPIO_PULLUP_ENABLE;
  return gpio_config(&input) == ESP_OK && rail_ready;
}

std::uint8_t ReadButtons() {
  std::uint8_t down = 0;
  for (std::size_t index = 0; index < kButtons.size(); ++index) {
    if (gpio_get_level(static_cast<gpio_num_t>(kButtons[index])) == 0) {
      down |= static_cast<std::uint8_t>(1U << index);
    }
  }
  return down;
}

StoreStatus InitializeStores() {
  // The physical table holds at most 95 entries (32 bytes each below 0xC00).
  std::array<Partition, 95> partitions{};
  std::size_t count = 0;
  auto iterator = esp_partition_find(ESP_PARTITION_TYPE_ANY, ESP_PARTITION_SUBTYPE_ANY, nullptr);
  while (iterator != nullptr && count < partitions.size()) {
    const auto* p = esp_partition_get(iterator);
    partitions[count++] = {p->label, p->address, p->size,
                           static_cast<std::uint8_t>(p->type),
                           static_cast<std::uint8_t>(p->subtype), p->encrypted, p->readonly};
    iterator = esp_partition_next(iterator);
  }
  if (iterator != nullptr) {
    esp_partition_iterator_release(iterator);
    return StoreStatus::kInvalid;
  }
  // The app descriptor is flash-mapped from this image. Looking it up without
  // OTA APIs lets a missing/corrupt table report a status instead of aborting.
  const auto running_address = spi_flash_cache2phys(esp_app_get_description());
  const auto status = CheckStores(partitions.data(), count, running_address);
  if (status != StoreStatus::kReady) return status;
  const auto result = nvs_flash_init_partition(kNvsLabel);
  if (result != ESP_OK) {
    ESP_LOGE(kTag, "private NVS initialization failed (%d)", static_cast<int>(result));
    return StoreStatus::kNvsError;
  }
  return StoreStatus::kReady;
}

std::optional<std::uint8_t> ReadFactoryScreenType() {
  const auto* factory = esp_partition_find_first(ESP_PARTITION_TYPE_DATA,
                                                 ESP_PARTITION_SUBTYPE_DATA_NVS, "nvs");
  if (factory == nullptr || factory->address != 0x9000 || factory->size != 0x5000 ||
      factory->encrypted) {
    return std::nullopt;
  }
  const void* mapping = nullptr;
  esp_partition_mmap_handle_t handle{};
  if (esp_partition_mmap(factory, 0, factory->size, ESP_PARTITION_MMAP_DATA,
                        &mapping, &handle) != ESP_OK) {
    return std::nullopt;
  }
  const auto* bytes = static_cast<const std::uint8_t*>(mapping);
  const auto ns = ReadNvsU8(bytes, factory->size, 0, "hw_calib");
  const auto value = ns && *ns != 0 ? ReadNvsU8(bytes, factory->size, *ns, "screenType")
                                    : std::nullopt;
  esp_partition_munmap(handle);
  return value;
}

bool RestoreReaderUsb(UsbHandoff& handoff) {
  return handoff.Restore(
      [] {
        if (!tud_disconnect()) return false;
        vTaskDelay(pdMS_TO_TICKS(50));
        return true;
      },
      [] { return tinyusb_driver_uninstall() == ESP_OK; },
      [] {
        usb_phy_config_t configuration{};
        configuration.controller = USB_PHY_CTRL_SERIAL_JTAG;
        configuration.target = USB_PHY_TARGET_INT;
        usb_phy_handle_t reader_phy = nullptr;
        // The Serial/JTAG controller retains the PHY until the software reset.
        return usb_new_phy(&configuration, &reader_phy) == ESP_OK;
      });
}

}  // namespace keyferry::x4
