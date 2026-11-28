#ifndef KF_BOOT_SELECT_H
#define KF_BOOT_SELECT_H

#include <stdbool.h>
#include <stdint.h>

#define KF_OTA_RECORD_SIZE 32
#define KF_BOOT_DIGEST_SIZE 32
#define KF_POWER_GPIO 3
#define KF_SIDE_NEXT_GPIO 7
#define KF_CONFIRM_GPIO 8
#define KF_POWER_MASK (UINT32_C(1) << KF_POWER_GPIO)
#define KF_SIDE_NEXT_MASK (UINT32_C(1) << KF_SIDE_NEXT_GPIO)
#define KF_CONFIRM_MASK (UINT32_C(1) << KF_CONFIRM_GPIO)
#define KF_KEYFERRY_OFFSET UINT32_C(0xDB0000)
#define KF_KEYFERRY_SIZE UINT32_C(0x200000)

typedef enum {
    KF_RESET_POR = 0x01,
    KF_RESET_DEEP_SLEEP = 0x05,
} kf_reset;

typedef enum {
    KF_WAKE_NONE,
    KF_WAKE_EXT1_ONLY,
    KF_WAKE_OTHER_OR_MIXED,
} kf_wake;

typedef enum {
    KF_RTC_NO_READER,
    KF_RTC_READER_SLOT,
    KF_RTC_STUB_BYPASSED_LOADER,
} kf_rtc;

typedef struct {
    uint32_t down;
    uint32_t readable;
} kf_buttons;

typedef struct {
    uint32_t reset;
    kf_wake wake;
    uint32_t ext1_gpio_mask;
    kf_rtc rtc;
    kf_buttons buttons[2];
    bool rollback_enabled;
    bool ota_readable;
    uint8_t ota[2][KF_OTA_RECORD_SIZE];
    bool table_recognized;
    bool keyferry_present;
    uint32_t keyferry_offset;
    uint32_t keyferry_size;
    uint32_t expected_image_size;
    const uint8_t *expected_digest;
} kf_boot_inputs;

typedef enum {
    KF_BOOT_READER,
    KF_BOOT_READER_FAST,
    KF_BOOT_KEYFERRY = -2, // ESP-IDF TEST_APP_INDEX, entered only by the explicit selector.
} kf_boot_route;

typedef bool (*kf_read_digest)(void *context, uint32_t size, uint8_t digest[KF_BOOT_DIGEST_SIZE]);
typedef bool (*kf_verify_load)(void *context, uint32_t size);

bool kf_boot_can_sample(const kf_boot_inputs *in);
bool kf_boot_chord_sample(const kf_boot_inputs *in, kf_buttons sample);
kf_boot_route kf_boot_select(const kf_boot_inputs *in, kf_read_digest read_digest,
                             kf_verify_load verify_load, void *context);

#endif
