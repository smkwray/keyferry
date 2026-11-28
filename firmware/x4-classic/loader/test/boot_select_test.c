#include "kf_boot_select.h"

#include <assert.h>
#include <ctype.h>
#include <stdio.h>
#include <string.h>

enum { SECTOR_SIZE = 4096, STATE_OFFSET = 24, CRC_OFFSET = 28 };
enum { NEW, PENDING, VALID, INVALID, ABORTED };
enum { IMAGE_OK, IMAGE_ABSENT, IMAGE_SUBSTITUTED, IMAGE_INVALID, IMAGE_UNREADABLE };

static const uint8_t expected_digest[KF_BOOT_DIGEST_SIZE] = {0x81, 0xa2, 0x35};
// ESP-IDF CRC32-LE with seed UINT32_MAX over little-endian sequences 0 through 4.
static const uint32_t sequence_crc[] = {
    0xffffffff, 0x4743989a, 0x55f63774, 0xed4a5011, 0x709d68a8,
};
static const uint32_t all_buttons = KF_POWER_MASK | KF_SIDE_NEXT_MASK | KF_CONFIRM_MASK;
static const uint32_t cold_chord = KF_POWER_MASK | KF_CONFIRM_MASK;

typedef struct {
    uint8_t sectors[2][SECTOR_SIZE];
    unsigned image;
    unsigned loads;
    unsigned hashes;
} flash_model;

static unsigned cases;
static unsigned keyferry_cases;
static unsigned fast_cases;

static void set32(uint8_t *dest, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) {
        dest[i] = (uint8_t)(value >> (i * 8));
    }
}

static void record(uint8_t *entry, uint32_t seq, uint32_t state, uint8_t label_fill)
{
    assert(seq < sizeof(sequence_crc) / sizeof(sequence_crc[0]));
    memset(entry, label_fill, KF_OTA_RECORD_SIZE);
    set32(entry, seq);
    set32(entry + STATE_OFFSET, state);
    set32(entry + CRC_OFFSET, sequence_crc[seq]);
}

static void reset_flash(flash_model *flash)
{
    memset(flash, 0, sizeof(*flash));
    memset(flash->sectors, 0xff, sizeof(flash->sectors));
    record(flash->sectors[0], 1, VALID, 0xff);
}

static kf_boot_inputs default_inputs(void)
{
    return (kf_boot_inputs){
        .reset = KF_RESET_POR,
        .buttons = {{cold_chord, all_buttons}, {cold_chord, all_buttons}},
        .rollback_enabled = true,
        .ota_readable = true,
        .table_recognized = true,
        .keyferry_present = true,
        .keyferry_offset = KF_KEYFERRY_OFFSET,
        .keyferry_size = KF_KEYFERRY_SIZE,
        .expected_image_size = 0x18000,
        .expected_digest = expected_digest,
    };
}

static bool hash_image(void *context, uint32_t size, uint8_t *digest)
{
    flash_model *flash = context;
    assert(size == 0x18000);
    ++flash->hashes;
    memcpy(digest, expected_digest, KF_BOOT_DIGEST_SIZE);
    if (flash->image == IMAGE_ABSENT || flash->image == IMAGE_SUBSTITUTED) {
        digest[0] ^= 1;
    }
    return flash->image != IMAGE_UNREADABLE;
}

static bool verify_image(void *context, uint32_t size)
{
    flash_model *flash = context;
    assert(size == 0x18000);
    ++flash->loads;
    return flash->image == IMAGE_OK;
}

static void check(kf_boot_inputs in, flash_model flash, kf_boot_route route,
                  unsigned hashes, unsigned loads)
{
    uint8_t before[2][SECTOR_SIZE];
    memcpy(before, flash.sectors, sizeof(before));
    for (unsigned i = 0; i < 2; ++i) {
        memcpy(in.ota[i], before[i], KF_OTA_RECORD_SIZE);
    }
    kf_boot_route actual = kf_boot_select(&in, hash_image, verify_image, &flash);
    assert(actual == route);
    assert(flash.hashes == hashes && flash.loads == loads);
    assert(memcmp(flash.sectors, before, sizeof(before)) == 0);
    ++cases;
    keyferry_cases += actual == KF_BOOT_KEYFERRY;
    fast_cases += actual == KF_BOOT_READER_FAST;
}

static void check_reset_and_buttons(void)
{
    // Every S3 raw CPU0 reason, both USB reasons and unknown values included.
    static const uint32_t masks[] = {0, KF_POWER_MASK, KF_CONFIRM_MASK, KF_POWER_MASK | KF_CONFIRM_MASK, UINT32_MAX};
    static const uint32_t bits[] = {KF_POWER_MASK, KF_SIDE_NEXT_MASK, KF_CONFIRM_MASK};
    flash_model flash;
    reset_flash(&flash);
    for (uint32_t reset = 0; reset <= 0x18; ++reset) {
        for (kf_wake wake = KF_WAKE_NONE; wake <= KF_WAKE_OTHER_OR_MIXED; ++wake) {
            for (unsigned mask = 0; mask < sizeof(masks) / sizeof(masks[0]); ++mask) {
                for (kf_rtc rtc = KF_RTC_NO_READER; rtc <= KF_RTC_STUB_BYPASSED_LOADER; ++rtc) {
                    for (unsigned levels = 0; levels < 64; ++levels) {
                        kf_boot_inputs in = default_inputs();
                        in.reset = reset;
                        in.wake = wake;
                        in.ext1_gpio_mask = masks[mask];
                        in.rtc = rtc;
                        for (unsigned sample = 0; sample < 2; ++sample) {
                            in.buttons[sample].down = 0;
                            for (unsigned button = 0; button < 3; ++button) {
                                if (levels & (1u << (sample * 3 + button))) {
                                    in.buttons[sample].down |= bits[button];
                                }
                            }
                        }
                        bool cold = reset == 1 && wake == KF_WAKE_NONE && mask == 0 && levels == 45;
                        bool power_wake = reset == 5 && wake == KF_WAKE_EXT1_ONLY && mask == 1 &&
                                          (levels & 54) == 36;
                        if (rtc != KF_RTC_STUB_BYPASSED_LOADER && (cold || power_wake)) {
                            check(in, flash, KF_BOOT_KEYFERRY, 1, 1);
                        } else if (reset == 5 && rtc == KF_RTC_READER_SLOT) {
                            check(in, flash, KF_BOOT_READER_FAST, 0, 0);
                        } else {
                            check(in, flash, KF_BOOT_READER, 0, 0);
                        }
                    }
                }
            }
        }
    }
    for (unsigned sample = 0; sample < 2; ++sample) {
        for (unsigned button = 0; button < 3; ++button) {
            kf_boot_inputs in = default_inputs();
            in.buttons[sample].readable &= ~bits[button];
            check(in, flash, KF_BOOT_READER, 0, 0);
        }
    }
}

static void check_ota(void)
{
    flash_model flash;
    kf_boot_inputs in = default_inputs();
    // Network OTA starts from an erased record, SD clears the label to FF, and
    // the web writer preserves the target label bytes. They share the sequence CRC.
    static const uint8_t labels[] = {0xff, 0xff, 0};
    for (unsigned writer = 0; writer < sizeof(labels); ++writer) {
        for (unsigned target = 0; target < 2; ++target) {
            for (unsigned state = NEW; state <= ABORTED; ++state) {
                reset_flash(&flash);
                record(flash.sectors[1 - target], 1 + target, VALID, 0xff);
                record(flash.sectors[target], 2 + target, state, labels[writer]);
                for (unsigned rollback = 0; rollback < 2; ++rollback) {
                    in.rollback_enabled = rollback != 0;
                    bool reader_trial = state == PENDING || (state == NEW && rollback);
                    check(in, flash, reader_trial ? KF_BOOT_READER : KF_BOOT_KEYFERRY,
                          !reader_trial, !reader_trial);
                }
            }
        }
    }
    in.rollback_enabled = true;
    reset_flash(&flash);
    record(flash.sectors[1], 2, UINT32_MAX, 0xff);
    check(in, flash, KF_BOOT_KEYFERRY, 1, 1);
    record(flash.sectors[1], 1, VALID, 0xff);
    check(in, flash, KF_BOOT_READER, 0, 0);
    record(flash.sectors[1], 2, 5, 0xff);
    check(in, flash, KF_BOOT_READER, 0, 0);
    record(flash.sectors[1], 2, VALID, 0xff);
    flash.sectors[1][CRC_OFFSET] ^= 1;
    check(in, flash, KF_BOOT_READER, 0, 0);
    set32(flash.sectors[1] + STATE_OFFSET, PENDING);
    check(in, flash, KF_BOOT_READER, 0, 0);
    flash.sectors[0][CRC_OFFSET] ^= 1;
    check(in, flash, KF_BOOT_READER, 0, 0);
    set32(flash.sectors[0] + STATE_OFFSET, INVALID);
    check(in, flash, KF_BOOT_READER, 0, 0);
    memset(flash.sectors, 0xff, sizeof(flash.sectors));
    check(in, flash, KF_BOOT_READER, 0, 0);
    in.ota_readable = false;
    check(in, flash, KF_BOOT_READER, 0, 0);

    reset_flash(&flash);
    in.ota_readable = true;
    record(flash.sectors[0], 1, PENDING, 0xff);
    record(flash.sectors[1], 2, PENDING, 0xff);
    check(in, flash, KF_BOOT_READER, 0, 0);
    record(flash.sectors[1], 2, NEW, 0xff);
    check(in, flash, KF_BOOT_READER, 0, 0);
    record(flash.sectors[0], 1, NEW, 0xff);
    record(flash.sectors[1], 2, VALID, 0xff);
    check(in, flash, KF_BOOT_KEYFERRY, 1, 1);

    reset_flash(&flash);
    record(flash.sectors[0], 0, VALID, 0xff);
    check(in, flash, KF_BOOT_READER, 0, 0);
}

static void check_install_and_recovery(void)
{
    flash_model flash;
    reset_flash(&flash);
    for (unsigned image = IMAGE_OK; image <= IMAGE_UNREADABLE; ++image) {
        for (unsigned layout = 0; layout < 6; ++layout) {
            kf_boot_inputs in = default_inputs();
            in.reset = KF_RESET_DEEP_SLEEP;
            in.wake = KF_WAKE_EXT1_ONLY;
            in.ext1_gpio_mask = KF_POWER_MASK;
            in.rtc = KF_RTC_READER_SLOT;
            flash.image = image;
            switch (layout) {
            case 1: in.keyferry_present = false; break;
            case 2: in.table_recognized = false; break;
            case 3: in.keyferry_offset = 0x7f0000; break;
            case 4: in.keyferry_size = UINT32_MAX; break;
            case 5: in.expected_digest = NULL; break;
            }
            bool try_hash = layout == 0;
            bool try_load = try_hash && (image == IMAGE_OK || image == IMAGE_INVALID);
            bool selected = try_load && image == IMAGE_OK;

            check(in, flash, selected ? KF_BOOT_KEYFERRY : KF_BOOT_READER, try_hash, try_load);
        }
    }
    kf_boot_inputs in = default_inputs();
    in.expected_image_size = KF_KEYFERRY_SIZE + 1;
    reset_flash(&flash);
    check(in, flash, KF_BOOT_READER, 0, 0);
    in.expected_image_size = 0;
    check(in, flash, KF_BOOT_READER, 0, 0);
    in = default_inputs();
    in.buttons[0].down = in.buttons[1].down = KF_CONFIRM_MASK;
    check(in, flash, KF_BOOT_READER, 0, 0);
}

static unsigned nibble(char digit)
{
    return (unsigned)(isdigit((unsigned char)digit) ? digit - '0' : tolower((unsigned char)digit) - 'a' + 10);
}

static void simulate_flash(char **argv)
{
    kf_boot_inputs in = default_inputs();
    flash_model flash;
    reset_flash(&flash);
    in.table_recognized = strcmp(argv[2], "derivative") == 0;
    flash.image = strcmp(argv[3], "match") == 0 ? IMAGE_OK : IMAGE_SUBSTITUTED;
    if (strcmp(argv[4], "chord") != 0) {
        in.buttons[0].down = in.buttons[1].down = 0;
    }
    for (unsigned i = 0; i < 2; ++i) {
        const char *hex = argv[5 + i];
        assert(strlen(hex) == KF_OTA_RECORD_SIZE * 2);
        for (unsigned j = 0; j < KF_OTA_RECORD_SIZE; ++j) {
            assert(isxdigit((unsigned char)hex[j * 2]) && isxdigit((unsigned char)hex[j * 2 + 1]));
            in.ota[i][j] = (uint8_t)(nibble(hex[j * 2]) * 16 + nibble(hex[j * 2 + 1]));
        }
    }
    puts(kf_boot_select(&in, hash_image, verify_image, &flash) == KF_BOOT_KEYFERRY
         ? "keyferry" : "reader");
}

int main(int argc, char **argv)
{
    if (argc == 7 && strcmp(argv[1], "--simulate-flash") == 0) {
        simulate_flash(argv);
        return 0;
    }
    check_reset_and_buttons();
    check_ota();
    check_install_and_recovery();
    printf("X4 Classic boot decisions: %u passed (%u Keyferry, %u reader fast, %u reader normal)\n",
           cases, keyferry_cases, fast_cases, cases - keyferry_cases - fast_cases);
    return 0;
}
