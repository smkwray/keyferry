#ifndef KF_BOOT_TEST_SDK_H
#define KF_BOOT_TEST_SDK_H

#include "kf_boot_select.h"

#include <inttypes.h>
#include <stddef.h>
#include <string.h>

#define IRAM_ATTR
#ifdef _MSC_VER
#define __attribute__(attribute)
#define KF_TEST_NORETURN __declspec(noreturn)
#else
#define KF_TEST_NORETURN _Noreturn
#endif
#define BOOTLOADER_BUILD 1
#define CONFIG_IDF_TARGET_ESP32S3 1
#define CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE 1
#define CONFIG_BOOTLOADER_SKIP_VALIDATE_IN_DEEP_SLEEP 1
#define CONFIG_BOOTLOADER_RESERVE_RTC_MEM 1
#define CONFIG_BOOTLOADER_RESERVE_RTC_SIZE 16
#define CONFIG_ESPTOOLPY_FLASHMODE_DIO 1
#define CONFIG_ESPTOOLPY_FLASHFREQ_80M 1
#define CONFIG_ESPTOOLPY_FLASHSIZE_16MB 1
#define CONFIG_MMU_PAGE_SIZE 0x10000
#define CONFIG_PARTITION_TABLE_OFFSET 0x8000
#define CONFIG_PARTITION_TABLE_MD5 1
#define SOC_RTC_FAST_MEM_SUPPORTED 1
#define SOC_RTC_IRAM_LOW 0x600fe000
#define SOC_RTC_IRAM_HIGH 0x60100000
#define SOC_RTC_DATA_LOW 0x50000000
#define SOC_RTC_DATA_HIGH 0x50002000
#define ESP_PARTITION_TABLE_MAX_LEN 0xc00
#define KF_EXPECTED_IMAGE_SIZE 0x18000u
#define KF_EXPECTED_IMAGE_DIGEST {0x81, 0xa2, 0x35}
#define TEST_APP_INDEX (-2)
#define RESET_REASON_CHIP_POWER_ON 1
#define RESET_REASON_CORE_DEEP_SLEEP 5

#define MAX(a, b) ((a) > (b) ? (a) : (b))
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#define BIT(i) (UINT32_C(1) << (i))
#define bzero(pointer, length) memset(pointer, 0, length)
#define ESP_LOGE(tag, ...) test_log(tag, __VA_ARGS__)
#define ESP_LOGD(tag, ...) ESP_LOGE(tag, __VA_ARGS__)
#define ESP_LOGI(tag, ...) ESP_LOGE(tag, __VA_ARGS__)
#define ESP_LOGW(tag, ...) ESP_LOGE(tag, __VA_ARGS__)

enum {
    SPI_SEC_SIZE = 4096, FLASH_SECTOR_SIZE = SPI_SEC_SIZE, MAX_OTA_SLOTS = 16,
    FACTORY_INDEX = -1, INVALID_INDEX = -99,
    ESP_OTA_IMG_NEW = 0, ESP_OTA_IMG_PENDING_VERIFY, ESP_OTA_IMG_VALID,
    ESP_OTA_IMG_INVALID, ESP_OTA_IMG_ABORTED,
    ESP_OK = 0, ESP_FAIL = -1, ESP_ERR_NOT_FOUND = 1, ESP_IMAGE_LOAD = 2,
};

typedef int esp_err_t;
typedef struct { uint32_t offset, size; } esp_partition_pos_t;
typedef struct {
    uint32_t ota_seq;
    uint8_t seq_label[20];
    uint32_t ota_state, crc;
} esp_ota_select_entry_t;
typedef struct {
    esp_partition_pos_t ota_info, factory, test, ota[MAX_OTA_SLOTS];
    uint32_t app_count;
} bootloader_state_t;
typedef struct { uint32_t load_addr, data_len; } esp_image_segment_header_t;
typedef struct {
    struct { uint8_t segment_count; } image;
    esp_image_segment_header_t segments[16];
    uint32_t segment_data[16], start_addr, image_len;
} esp_image_metadata_t;
typedef struct { unsigned sample; } pad_snapshot;

extern void (*bootloader_before_init)(void);
extern void (*bootloader_after_init)(void);
void identify_reset(kf_boot_inputs *in);
void prepare_buttons(pad_snapshot *pads, kf_reset reset);
kf_buttons sample_buttons(pad_snapshot *pads);
void restore_buttons(const pad_snapshot *pads);
int esp_rom_get_reset_reason(unsigned core);
uint32_t esp_rom_crc32_le(uint32_t seed, const uint8_t *data, uint32_t length);
bool esp_flash_encryption_enabled(void);
bool esp_secure_boot_enabled(void);
esp_err_t bootloader_init(void);
const void *bootloader_mmap(uint32_t offset, uint32_t length);
void bootloader_munmap(const void *data);
esp_err_t bootloader_flash_erase_sector(uint32_t sector);
esp_err_t bootloader_flash_write(uint32_t offset, void *data, uint32_t length, bool encrypted);
esp_err_t bootloader_sha256_flash_contents(uint32_t offset, uint32_t length, uint8_t *digest);
esp_err_t esp_image_verify(int mode, const esp_partition_pos_t *partition, esp_image_metadata_t *image);
esp_err_t bootloader_load_image(const esp_partition_pos_t *partition, esp_image_metadata_t *image);
esp_err_t bootloader_load_image_no_verify(const esp_partition_pos_t *partition, esp_image_metadata_t *image);
esp_partition_pos_t *bootloader_common_get_rtc_retain_mem_partition(void);
void bootloader_common_update_rtc_retain_mem(esp_partition_pos_t *partition, bool reboot);
void bootloader_common_reset_rtc_retain_mem(void);
esp_err_t bootloader_common_read_otadata(const esp_partition_pos_t *partition, esp_ota_select_entry_t *entries);
uint32_t bootloader_common_ota_select_crc(const esp_ota_select_entry_t *entry);
int bootloader_common_select_otadata(const esp_ota_select_entry_t *entries, bool *valid, bool max);
bool bootloader_utility_load_partition_table(bootloader_state_t *partitions);
int bootloader_utility_get_selected_boot_partition(const bootloader_state_t *partitions);
void bootloader_utility_load_boot_image_from_deep_sleep(void);
KF_TEST_NORETURN void bootloader_utility_load_boot_image(const bootloader_state_t *partitions, int index);
KF_TEST_NORETURN void bootloader_reset(void);
KF_TEST_NORETURN void test_start_image(const esp_image_metadata_t *image);
KF_TEST_NORETURN void call_start_cpu0(void);
static inline void test_log(const char *tag, const char *format, ...) {
    (void)tag;
    (void)format;
}

#endif
