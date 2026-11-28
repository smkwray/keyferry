#include <stddef.h>
#include <string.h>

#ifdef KF_BOOT_HOST_TEST
#include "boot_test_sdk.h"
#else
#include "bootloader_common.h"
#include "bootloader_flash_priv.h"
#include "bootloader_hooks.h"
#include "bootloader_init.h"
#include "bootloader_utility.h"
#include "esp_attr.h"
#include "esp_flash_encrypt.h"
#include "esp_rom_sys.h"
#include "esp_secure_boot.h"
#include "hal/rtc_cntl_ll.h"
#include "soc/gpio_reg.h"
#include "soc/gpio_sig_map.h"
#include "soc/io_mux_reg.h"
#include "soc/rtc.h"
#include "soc/rtc_io_reg.h"
#include "kf_install.h"
#endif

#include "kf_boot_select.h"
#include "kf_table.h"

#if !CONFIG_IDF_TARGET_ESP32S3 || !CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE || \
    !CONFIG_BOOTLOADER_SKIP_VALIDATE_IN_DEEP_SLEEP || CONFIG_BOOTLOADER_RESERVE_RTC_SIZE != 0x10 || \
    !CONFIG_ESPTOOLPY_FLASHMODE_DIO || !CONFIG_ESPTOOLPY_FLASHFREQ_80M || \
    !CONFIG_ESPTOOLPY_FLASHSIZE_16MB || CONFIG_MMU_PAGE_SIZE != 0x10000 || \
    CONFIG_PARTITION_TABLE_OFFSET != 0x8000 || !CONFIG_PARTITION_TABLE_MD5 || \
    CONFIG_BOOTLOADER_FACTORY_RESET || CONFIG_BOOTLOADER_APP_TEST || \
    CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK || CONFIG_SECURE_SIGNED_ON_BOOT || \
    CONFIG_SECURE_BOOT || CONFIG_SECURE_FLASH_ENC_ENABLED || CONFIG_SECURE_ENABLE_TEE || \
    CONFIG_BOOTLOADER_SKIP_VALIDATE_ALWAYS || CONFIG_BOOTLOADER_SKIP_VALIDATE_ON_POWER_ON
#error "The loader requires the reviewed X4 Classic configuration"
#endif

_Static_assert(sizeof(esp_ota_select_entry_t) == KF_OTA_RECORD_SIZE, "OTA record size");
_Static_assert(offsetof(esp_ota_select_entry_t, ota_state) == 24, "OTA state offset");
_Static_assert(offsetof(esp_ota_select_entry_t, crc) == 28, "OTA CRC offset");
_Static_assert((int)KF_BOOT_KEYFERRY == (int)TEST_APP_INDEX, "Keyferry test index");
_Static_assert((int)KF_RESET_POR == (int)RESET_REASON_CHIP_POWER_ON &&
               (int)KF_RESET_DEEP_SLEEP == (int)RESET_REASON_CORE_DEEP_SLEEP, "S3 reset reasons");

typedef struct {
    uint32_t offset;
    bool deep_sleep;
    esp_image_metadata_t image;
} image_attempt;

static const uint8_t table_digest[KF_BOOT_DIGEST_SIZE] = KF_TABLE_DIGEST;
static const uint8_t image_digest[KF_BOOT_DIGEST_SIZE] = KF_EXPECTED_IMAGE_DIGEST;

void __attribute__((noreturn)) kf_start_verified_image(const esp_image_metadata_t *image);

#ifndef KF_BOOT_HOST_TEST
// IDF's loader uses a computed pointer in this build and emits no symbol
// for the record. Expose its reservation in the ELF for offline comparison.
#define KF_STRINGIFY_INNER(value) #value
#define KF_STRINGIFY(value) KF_STRINGIFY_INNER(value)
_Static_assert(sizeof(rtc_retain_mem_t) == CONFIG_BOOTLOADER_RESERVE_RTC_SIZE,
               "bootloader RTC record size");
__asm__(".global kf_rtc_boot_record_start, kf_rtc_boot_record_end\n"
        ".set kf_rtc_boot_record_end, " KF_STRINGIFY(SOC_RTC_DRAM_HIGH) "\n"
        ".set kf_rtc_boot_record_start, kf_rtc_boot_record_end - "
        KF_STRINGIFY(CONFIG_BOOTLOADER_RESERVE_RTC_SIZE));

typedef struct {
    uint32_t gpio_mask;
    uint32_t io_mux;
    uint32_t rtc_mux;
    uint32_t output_mux;
} button_pad;

static const button_pad button_pads[] = {
    {KF_POWER_MASK, IO_MUX_GPIO3_REG, RTC_IO_TOUCH_PAD3_REG, GPIO_FUNC3_OUT_SEL_CFG_REG},
    {KF_SIDE_NEXT_MASK, IO_MUX_GPIO7_REG, RTC_IO_TOUCH_PAD7_REG, GPIO_FUNC7_OUT_SEL_CFG_REG},
    {KF_CONFIRM_MASK, IO_MUX_GPIO8_REG, RTC_IO_TOUCH_PAD8_REG, GPIO_FUNC8_OUT_SEL_CFG_REG},
};

typedef struct {
    uint32_t original_mux[3];
    uint32_t configured;
    uint32_t digital_readable;
    bool rtc_power_readable;
} pad_snapshot;

static void identify_reset(kf_boot_inputs *in)
{
    in->reset = esp_rom_get_reset_reason(0);
    if (in->reset != KF_RESET_POR && in->reset != KF_RESET_DEEP_SLEEP) {
        return;
    }
    // On S3 the RTC IO numbers of GPIO0 through GPIO21 equal their GPIO numbers.
    uint32_t cause = rtc_cntl_ll_get_wakeup_cause();
    in->ext1_gpio_mask = rtc_cntl_ll_ext1_get_wakeup_status();
    in->wake = cause == RTC_EXT1_TRIG_EN ? KF_WAKE_EXT1_ONLY :
               cause == 0 ? KF_WAKE_NONE : KF_WAKE_OTHER_OR_MIXED;
}

static void prepare_buttons(pad_snapshot *pads, kf_reset reset)
{
    const uint32_t output_enable = REG_READ(GPIO_ENABLE_REG);
    const uint32_t rtc_hold = REG_READ(RTC_CNTL_PAD_HOLD_REG);
    for (unsigned i = 0; i < sizeof(button_pads) / sizeof(button_pads[0]); ++i) {
        const button_pad *pad = &button_pads[i];
        const uint32_t rtc_mux = REG_READ(pad->rtc_mux);
        const uint32_t io_mux = REG_READ(pad->io_mux);
        if (reset == KF_RESET_DEEP_SLEEP && pad->gpio_mask == KF_POWER_MASK) {
            // Power's latched RTC wake establishes the gesture. Leave this pad in place.
            pads->rtc_power_readable = (rtc_mux & RTC_IO_TOUCH_PAD3_MUX_SEL) &&
                                       (rtc_mux & RTC_IO_TOUCH_PAD3_FUN_IE);
            if (!(rtc_mux & RTC_IO_TOUCH_PAD3_MUX_SEL) && (io_mux & FUN_IE)) {
                pads->digital_readable |= KF_POWER_MASK;
            }
            continue;
        }
        // S3 touch pads 3, 7 and 8 share the same RTC mux-select bit position.
        const uint32_t output_mux = REG_READ(pad->output_mux);
        if ((rtc_mux & RTC_IO_TOUCH_PAD3_MUX_SEL) || (output_enable & pad->gpio_mask) ||
            (output_mux & (GPIO_FUNC3_OUT_SEL_M | GPIO_FUNC3_OEN_INV_SEL)) != SIG_GPIO_OUT_IDX) {
            continue;
        }
        if (rtc_hold & pad->gpio_mask) {
            if ((io_mux & (FUN_IE | FUN_PU | FUN_PD | SLP_SEL | MCU_SEL_M)) ==
                (FUN_IE | FUN_PU | (PIN_FUNC_GPIO << MCU_SEL_S))) {
                pads->digital_readable |= pad->gpio_mask;
            }
            continue;
        }
        pads->original_mux[i] = io_mux;
        pads->configured |= pad->gpio_mask;
        pads->digital_readable |= pad->gpio_mask;
        REG_WRITE(pad->io_mux, (io_mux & ~(SLP_SEL | FUN_PD | MCU_SEL_M)) |
                               FUN_IE | FUN_PU | (PIN_FUNC_GPIO << MCU_SEL_S));
    }
}

static kf_buttons sample_buttons(const pad_snapshot *pads)
{
    kf_buttons sample = {
        .down = ~REG_READ(GPIO_IN_REG) & pads->digital_readable,
        .readable = pads->digital_readable,
    };
    if (pads->rtc_power_readable) {
        sample.readable |= KF_POWER_MASK;
        sample.down |= ~REG_GET_FIELD(RTC_GPIO_IN_REG, RTC_GPIO_IN_NEXT) & KF_POWER_MASK;
    }
    return sample;
}

static void restore_buttons(const pad_snapshot *pads)
{
    for (unsigned i = 0; i < sizeof(button_pads) / sizeof(button_pads[0]); ++i) {
        if (pads->configured & button_pads[i].gpio_mask) {
            REG_WRITE(button_pads[i].io_mux, pads->original_mux[i]);
        }
    }
}
#endif

static bool retained_reader(const bootloader_state_t *bs)
{
    const esp_partition_pos_t *retained = bootloader_common_get_rtc_retain_mem_partition();
    if (!retained || bs->app_count != 2 || bs->factory.size ||
        bs->ota[0].offset != 0x10000 || bs->ota[1].offset != 0x650000 ||
        bs->ota[0].size != 0x640000 || bs->ota[1].size != 0x640000) {
        return false;
    }
    return retained->offset != bs->test.offset && retained->size == bs->ota[0].size &&
           (retained->offset == bs->ota[0].offset || retained->offset == bs->ota[1].offset);
}

static void read_install(const bootloader_state_t *bs, kf_boot_inputs *in)
{
    uint8_t digest[KF_BOOT_DIGEST_SIZE];
    if (esp_secure_boot_enabled() || esp_flash_encryption_enabled() ||
        bootloader_sha256_flash_contents(CONFIG_PARTITION_TABLE_OFFSET, ESP_PARTITION_TABLE_MAX_LEN, digest) != ESP_OK ||
        memcmp(digest, table_digest, sizeof(digest)) != 0) {
        return;
    }
    in->table_recognized = true;
    // The exact encoded table authenticates the type, subtype and name of this slot.
    in->keyferry_present = bs->test.offset != 0;
    in->keyferry_offset = bs->test.offset;
    in->keyferry_size = bs->test.size;
    esp_ota_select_entry_t ota[2];
    if (bootloader_common_read_otadata(&bs->ota_info, ota) == ESP_OK) {
        memcpy(in->ota, ota, sizeof(ota));
        in->ota_readable = true;
    }
}

static bool read_image_digest(void *context, uint32_t size, uint8_t digest[KF_BOOT_DIGEST_SIZE])
{
    const image_attempt *attempt = context;
    return bootloader_sha256_flash_contents(attempt->offset, size, digest) == ESP_OK;
}

static bool IRAM_ATTR load_keyferry_rtc(const esp_image_metadata_t *image)
{
    // IDF verifies RTC segments on wake but skips loading them. A mode switch
    // needs the incoming app's initialized RTC bytes. Check every span before
    // writing any, so a failed attempt leaves CrossPoint's RTC data intact.
    uint32_t rtc_segments = 0;
    for (unsigned i = 0; i < image->image.segment_count; ++i) {
        const esp_image_segment_header_t *segment = &image->segments[i];
        const uint32_t address = segment->load_addr;
        uint32_t end;
        if (address >= SOC_RTC_IRAM_LOW && address < SOC_RTC_IRAM_HIGH) {
            end = SOC_RTC_IRAM_HIGH - CONFIG_BOOTLOADER_RESERVE_RTC_SIZE;
        } else if (address >= SOC_RTC_DATA_LOW && address < SOC_RTC_DATA_HIGH) {
            end = SOC_RTC_DATA_HIGH;
        } else {
            continue;
        }
        const uint32_t offset = image->segment_data[i] - image->start_addr;
        if (address > end || segment->data_len > end - address ||
            offset > image->image_len || segment->data_len > image->image_len - offset) {
            return false;
        }
        rtc_segments |= BIT(i);
    }
    if (!rtc_segments) {
        return true;
    }

    const uint8_t *mapped = bootloader_mmap(image->start_addr, image->image_len);
    if (!mapped) {
        return false;
    }
    for (unsigned i = 0; i < image->image.segment_count; ++i) {
        if (rtc_segments & BIT(i)) {
            const esp_image_segment_header_t *segment = &image->segments[i];
            memcpy((void *)(uintptr_t)segment->load_addr,
                   mapped + (image->segment_data[i] - image->start_addr), segment->data_len);
        }
    }
    bootloader_munmap(mapped);
    return true;
}

static bool IRAM_ATTR verify_load_image(void *context, uint32_t size)
{
    image_attempt *attempt = context;
    const esp_partition_pos_t image = { .offset = attempt->offset, .size = size };
    return esp_image_verify(ESP_IMAGE_LOAD, &image, &attempt->image) == ESP_OK &&
           attempt->image.image_len == size && (!attempt->deep_sleep || load_keyferry_rtc(&attempt->image));
}

void IRAM_ATTR __attribute__((noreturn)) call_start_cpu0(void)
{
    if (bootloader_before_init) {
        bootloader_before_init();
    }
    kf_boot_inputs in = {
        .expected_image_size = KF_EXPECTED_IMAGE_SIZE,
        .expected_digest = image_digest,
        .rollback_enabled = CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE,
    };
    pad_snapshot pads = {0};
    identify_reset(&in);
    const bool sample = kf_boot_can_sample(&in);
    if (sample) {
        prepare_buttons(&pads, in.reset);
    }

    if (bootloader_init() != ESP_OK) {
        restore_buttons(&pads);
        bootloader_reset();
    }
    if (bootloader_after_init) {
        bootloader_after_init();
    }
    if (sample) {
        in.buttons[0] = sample_buttons(&pads);
    }

    bootloader_state_t bs = {0};
    bool table_valid = bootloader_utility_load_partition_table(&bs);
    if (sample) {
        in.buttons[1] = sample_buttons(&pads);
        restore_buttons(&pads);
    }
    if (!table_valid) {
        bootloader_reset();
    }
    if (in.reset == KF_RESET_DEEP_SLEEP && retained_reader(&bs)) {
        // Reaching here means any ROM wake stub returned or was absent.
        in.rtc = KF_RTC_READER_SLOT;
    }
    if (sample && kf_boot_chord_sample(&in, in.buttons[0]) && kf_boot_chord_sample(&in, in.buttons[1])) {
        read_install(&bs, &in);
    }

    image_attempt attempt = { .offset = bs.test.offset, .deep_sleep = in.reset == KF_RESET_DEEP_SLEEP };
    const kf_boot_route route = kf_boot_select(&in, read_image_digest, verify_load_image, &attempt);
    if (route == KF_BOOT_KEYFERRY) {
        kf_start_verified_image(&attempt.image);
    }
    if (route == KF_BOOT_READER_FAST) {
        bootloader_utility_load_boot_image_from_deep_sleep();
    }

    const int reader = bootloader_utility_get_selected_boot_partition(&bs);
    if (reader == INVALID_INDEX) {
        bootloader_reset();
    }
    bootloader_utility_load_boot_image(&bs, reader);
}

#if CONFIG_LIBC_NEWLIB
struct _reent *__getreent(void)
{
    return _GLOBAL_REENT;
}
#endif
