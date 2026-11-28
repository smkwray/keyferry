#include "kf_boot_select.h"

#include <string.h>

#ifndef KF_BOOT_LOAD_ATTR
#define KF_BOOT_LOAD_ATTR
#endif

enum {
    OTA_NEW = 0,
    OTA_PENDING_VERIFY = 1,
    OTA_INVALID = 3,
    OTA_ABORTED = 4,
    OTA_STATE_OFFSET = 24,
    OTA_CRC_OFFSET = 28,
};

static uint32_t read_le32(const uint8_t *bytes)
{
    return (uint32_t)bytes[0] | (uint32_t)bytes[1] << 8 |
           (uint32_t)bytes[2] << 16 | (uint32_t)bytes[3] << 24;
}

// esp_rom_crc32_le(UINT32_MAX, seq_bytes, 4) with reflected IEEE polynomial.
static uint32_t ota_crc(const uint8_t *seq_bytes)
{
    uint32_t crc = 0;
    for (unsigned i = 0; i < 4; ++i) {
        crc ^= seq_bytes[i];
        for (unsigned bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1) ^ ((crc & 1) ? UINT32_C(0xEDB88320) : 0);
        }
    }
    return ~crc;
}

static bool ota_erased(const uint8_t *record)
{
    for (unsigned i = 0; i < KF_OTA_RECORD_SIZE; ++i) {
        if (record[i] != 0xff) {
            return false;
        }
    }
    return true;
}

static bool ota_reader_stable(const kf_boot_inputs *in)
{
    if (!in->ota_readable) {
        return false;
    }

    uint32_t selected_seq = 0;
    uint32_t selected_state = OTA_INVALID;
    for (unsigned i = 0; i < 2; ++i) {
        const uint8_t *record = in->ota[i];
        if (ota_erased(record)) {
            continue;
        }
        const uint32_t seq = read_le32(record);
        const uint32_t state = read_le32(record + OTA_STATE_OFFSET);
        if (seq == 0 || seq == UINT32_MAX || state == OTA_PENDING_VERIFY ||
            (state > OTA_ABORTED && state != UINT32_MAX) ||
            read_le32(record + OTA_CRC_OFFSET) != ota_crc(record)) {
            return false;
        }
        if (state == OTA_INVALID || state == OTA_ABORTED) {
            continue;
        }
        if (seq == selected_seq) {
            return false;
        }
        if (seq > selected_seq) {
            selected_seq = seq;
            selected_state = state;
        }
    }
    return selected_seq != 0 && (!in->rollback_enabled || selected_state != OTA_NEW);
}

bool kf_boot_can_sample(const kf_boot_inputs *in)
{
    if (in->rtc == KF_RTC_STUB_BYPASSED_LOADER) {
        return false;
    }
    if (in->reset == KF_RESET_POR) {
        return in->wake == KF_WAKE_NONE && in->ext1_gpio_mask == 0;
    }
    return in->reset == KF_RESET_DEEP_SLEEP && in->wake == KF_WAKE_EXT1_ONLY &&
           in->ext1_gpio_mask == KF_POWER_MASK;
}

bool kf_boot_chord_sample(const kf_boot_inputs *in, kf_buttons sample)
{
    uint32_t required_down = KF_CONFIRM_MASK;
    if (in->reset == KF_RESET_POR) {
        required_down |= KF_POWER_MASK;
    }
    uint32_t relevant = required_down | KF_SIDE_NEXT_MASK;
    return (sample.readable & relevant) == relevant &&
           (sample.down & relevant) == required_down;
}

static bool partition_bound(const kf_boot_inputs *in)
{
    return in->table_recognized && in->keyferry_present && in->expected_digest &&
           in->keyferry_offset == KF_KEYFERRY_OFFSET && in->keyferry_size == KF_KEYFERRY_SIZE &&
           in->expected_image_size != 0 && in->expected_image_size <= in->keyferry_size;
}

// The callbacks can read and verify/load the single image. Neither callback writes OTA metadata.
KF_BOOT_LOAD_ATTR kf_boot_route kf_boot_select(const kf_boot_inputs *in, kf_read_digest read_digest,
                                              kf_verify_load verify_load, void *context)
{
    if (!kf_boot_can_sample(in) || !kf_boot_chord_sample(in, in->buttons[0]) ||
        !kf_boot_chord_sample(in, in->buttons[1])) {
        return in->reset == KF_RESET_DEEP_SLEEP && in->rtc == KF_RTC_READER_SLOT
               ? KF_BOOT_READER_FAST : KF_BOOT_READER;
    }
    uint8_t digest[KF_BOOT_DIGEST_SIZE];
    if (partition_bound(in) && ota_reader_stable(in) &&
        read_digest(context, in->expected_image_size, digest) &&
        memcmp(in->expected_digest, digest, sizeof(digest)) == 0 &&
        verify_load(context, in->expected_image_size)) {
        return KF_BOOT_KEYFERRY;
    }
    return KF_BOOT_READER;
}
