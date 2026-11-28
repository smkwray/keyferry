#include "boot_test_sdk.h"
#include "kf_table.h"

#include <assert.h>
#include <setjmp.h>
#include <stdio.h>

enum { OTA_BASE = 0xe000, APP_A = 0x10000, APP_B = 0x650000, APP_SIZE = 0x640000 };
static const uint8_t table_hash[] = KF_TABLE_DIGEST;
static const uint8_t bridge_hash[KF_BOOT_DIGEST_SIZE] = KF_EXPECTED_IMAGE_DIGEST;
static jmp_buf handoff;
static unsigned cases;
static struct {
    uint8_t ota[2][SPI_SEC_SIZE];
    unsigned erase[2], write[2], ota_reads, bridge_loads, fast_loads, normal_loads;
    unsigned rtc_clears, rtc_updates, reset;
    uint32_t booted;
    esp_partition_pos_t retained;
    bool chord, recognized_table, bridge_valid, reader_a_valid, reader_b_valid;
} hw;

void (*bootloader_before_init)(void);
void (*bootloader_after_init)(void);

static void record(unsigned sector, uint32_t seq, uint32_t state, uint8_t label_fill)
{
    esp_ota_select_entry_t entry;
    memset(&entry, label_fill, sizeof(entry));
    entry.ota_seq = seq;
    entry.ota_state = state;
    entry.crc = bootloader_common_ota_select_crc(&entry);
    memcpy(hw.ota[sector], &entry, sizeof(entry));
}

static void reset_fixture(void)
{
    memset(&hw, 0, sizeof(hw));
    memset(hw.ota, 0xff, sizeof(hw.ota));
    hw.reset = KF_RESET_POR;
    hw.chord = hw.recognized_table = hw.bridge_valid = true;
    hw.reader_a_valid = hw.reader_b_valid = true;
    record(0, 1, ESP_OTA_IMG_VALID, 0xff);
}

void identify_reset(kf_boot_inputs *in)
{
    in->reset = hw.reset;
    if (hw.reset == KF_RESET_DEEP_SLEEP) {
        in->wake = KF_WAKE_EXT1_ONLY;
        in->ext1_gpio_mask = KF_POWER_MASK;
    }
}
void prepare_buttons(pad_snapshot *pads, kf_reset reset) { (void)reset; pads->sample = 0; }
kf_buttons sample_buttons(pad_snapshot *pads)
{
    assert(++pads->sample <= 2);
    return (kf_buttons){hw.chord ? KF_POWER_MASK | KF_CONFIRM_MASK : 0,
                        KF_POWER_MASK | KF_CONFIRM_MASK | KF_SIDE_NEXT_MASK};
}
void restore_buttons(const pad_snapshot *pads) { assert(pads->sample == 2); }

int esp_rom_get_reset_reason(unsigned core) { assert(core == 0); return (int)hw.reset; }
bool esp_flash_encryption_enabled(void) { return false; }
bool esp_secure_boot_enabled(void) { return false; }
esp_err_t bootloader_init(void) { return ESP_OK; }
uint32_t esp_rom_crc32_le(uint32_t seed, const uint8_t *data, uint32_t length)
{
    // ROM CRC peripheral substitute. The record validity/selection functions
    // using it are from the pinned IDF source.
    uint32_t crc = ~seed;
    while (length--) {
        crc ^= *data++;
        for (unsigned bit = 0; bit < 8; ++bit) {
            crc = (crc >> 1) ^ ((crc & 1) ? UINT32_C(0xedb88320) : 0);
        }
    }
    return ~crc;
}
bool bootloader_utility_load_partition_table(bootloader_state_t *partitions)
{
    partitions->ota_info = (esp_partition_pos_t){OTA_BASE, 2 * SPI_SEC_SIZE};
    partitions->ota[0] = (esp_partition_pos_t){APP_A, APP_SIZE};
    partitions->ota[1] = (esp_partition_pos_t){APP_B, APP_SIZE};
    partitions->app_count = 2;
    partitions->test = (esp_partition_pos_t){KF_KEYFERRY_OFFSET, KF_KEYFERRY_SIZE};
    return true;
}

const void *bootloader_mmap(uint32_t offset, uint32_t length)
{
    assert(offset == OTA_BASE && length == sizeof(hw.ota));
    ++hw.ota_reads;
    return hw.ota;
}
void bootloader_munmap(const void *mapping) { assert(mapping == hw.ota); }
esp_err_t bootloader_flash_erase_sector(uint32_t sector)
{
    assert(sector == OTA_BASE / SPI_SEC_SIZE || sector == OTA_BASE / SPI_SEC_SIZE + 1);
    const unsigned index = sector - OTA_BASE / SPI_SEC_SIZE;
    memset(hw.ota[index], 0xff, SPI_SEC_SIZE);
    ++hw.erase[index];
    return ESP_OK;
}
esp_err_t bootloader_flash_write(uint32_t offset, void *data, uint32_t length, bool encrypted)
{
    assert(offset == OTA_BASE || offset == OTA_BASE + SPI_SEC_SIZE);
    assert(length == KF_OTA_RECORD_SIZE && !encrypted);
    const unsigned index = (offset - OTA_BASE) / SPI_SEC_SIZE;
    assert(hw.erase[index] == hw.write[index] + 1);
    ++hw.write[index];
    memcpy(hw.ota[index], data, length);
    return ESP_OK;
}
esp_err_t bootloader_sha256_flash_contents(uint32_t offset, uint32_t length, uint8_t *digest)
{
    if (offset == CONFIG_PARTITION_TABLE_OFFSET) {
        assert(length == ESP_PARTITION_TABLE_MAX_LEN);
        memcpy(digest, table_hash, KF_BOOT_DIGEST_SIZE);
        if (!hw.recognized_table) digest[0] ^= 1;
    } else {
        assert(offset == KF_KEYFERRY_OFFSET && length == KF_EXPECTED_IMAGE_SIZE);
        assert(hw.ota_reads == 1 && hw.write[0] == 0 && hw.write[1] == 0);
        memcpy(digest, bridge_hash, KF_BOOT_DIGEST_SIZE);
    }
    return ESP_OK;
}
esp_err_t esp_image_verify(int mode, const esp_partition_pos_t *partition, esp_image_metadata_t *image)
{
    assert(mode == ESP_IMAGE_LOAD && partition->offset == KF_KEYFERRY_OFFSET);
    ++hw.bridge_loads;
    image->start_addr = partition->offset;
    image->image_len = partition->size;
    return hw.bridge_valid ? ESP_OK : ESP_FAIL;
}

static esp_err_t load_reader(const esp_partition_pos_t *partition, esp_image_metadata_t *image)
{
    image->start_addr = partition->offset;
    // A viable bridge makes an accidental SDK TEST fallback detectable.
    if (partition->offset == KF_KEYFERRY_OFFSET) return ESP_OK;
    assert(partition->offset == APP_A || partition->offset == APP_B);
    return (partition->offset == APP_A ? hw.reader_a_valid : hw.reader_b_valid) ? ESP_OK : ESP_FAIL;
}
esp_err_t bootloader_load_image(const esp_partition_pos_t *partition, esp_image_metadata_t *image)
{
    ++hw.normal_loads;
    return load_reader(partition, image);
}
esp_err_t bootloader_load_image_no_verify(const esp_partition_pos_t *partition, esp_image_metadata_t *image)
{
    ++hw.fast_loads;
    return load_reader(partition, image);
}
esp_partition_pos_t *bootloader_common_get_rtc_retain_mem_partition(void)
{
    return hw.retained.offset == 0 ? NULL : &hw.retained;
}
void bootloader_common_update_rtc_retain_mem(esp_partition_pos_t *partition, bool reboot)
{
    assert(reboot);
    ++hw.rtc_updates;
    if (partition != NULL) hw.retained = *partition;
}
void bootloader_common_reset_rtc_retain_mem(void)
{
    ++hw.rtc_clears;
    hw.retained = (esp_partition_pos_t){0};
}
void bootloader_reset(void) { longjmp(handoff, 1); }
void test_start_image(const esp_image_metadata_t *image)
{
    hw.booted = image->start_addr;
    longjmp(handoff, 1);
}

static void boot(uint32_t expected, unsigned read_count, unsigned writes_a, unsigned writes_b)
{
    uint8_t before[sizeof(hw.ota)];
    memcpy(before, hw.ota, sizeof(before));
    if (setjmp(handoff) == 0) call_start_cpu0();
    assert(hw.booted == expected && hw.ota_reads == read_count);
    assert(hw.write[0] == writes_a && hw.erase[0] == writes_a);
    assert(hw.write[1] == writes_b && hw.erase[1] == writes_b);
    if (writes_a == 0) assert(memcmp(before, hw.ota[0], SPI_SEC_SIZE) == 0);
    if (writes_b == 0) assert(memcmp(before + SPI_SEC_SIZE, hw.ota[1], SPI_SEC_SIZE) == 0);
    ++cases;
}

int main(void)
{
    reset_fixture();
    assert(bootloader_common_ota_select_crc(&(esp_ota_select_entry_t){.ota_seq = 1}) == 0x4743989a);
    hw.reset = KF_RESET_DEEP_SLEEP;
    hw.retained = (esp_partition_pos_t){APP_A, APP_SIZE};
    boot(KF_KEYFERRY_OFFSET, 1, 0, 0);
    assert(hw.bridge_loads == 1 && hw.fast_loads == 0 && hw.normal_loads == 0);
    assert(hw.rtc_clears == 1 && hw.rtc_updates == 0 && hw.retained.offset == 0);

    reset_fixture();
    hw.reset = KF_RESET_DEEP_SLEEP;
    hw.chord = false;
    hw.retained = (esp_partition_pos_t){APP_B, APP_SIZE};
    boot(APP_B, 0, 0, 0);
    assert(hw.fast_loads == 1 && hw.normal_loads == 0 && hw.rtc_updates == 1);

    reset_fixture();
    hw.reset = KF_RESET_DEEP_SLEEP;
    hw.chord = false;
    hw.retained = (esp_partition_pos_t){KF_KEYFERRY_OFFSET, KF_KEYFERRY_SIZE};
    boot(APP_A, 1, 0, 0);
    assert(hw.fast_loads == 0 && hw.normal_loads == 1);

    reset_fixture();
    hw.bridge_valid = false;
    boot(APP_A, 2, 0, 0);
    assert(hw.bridge_loads == 1 && hw.normal_loads == 1);

    reset_fixture();
    hw.recognized_table = false;
    boot(APP_A, 1, 0, 0);
    assert(hw.bridge_loads == 0 && hw.normal_loads == 1);

    reset_fixture();
    hw.chord = false;
    hw.reader_a_valid = hw.reader_b_valid = false;
    boot(0, 1, 0, 0);
    assert(hw.normal_loads == 2 && hw.rtc_updates == 0);

    reset_fixture();
    memset(hw.ota, 0xff, sizeof(hw.ota));
    hw.reader_a_valid = false;
    boot(APP_B, 2, 1, 0);
    assert(hw.normal_loads == 2 && hw.retained.offset == APP_B);

    for (unsigned writer = 0; writer < 3; ++writer) {
        reset_fixture();
        record(1, 2, ESP_OTA_IMG_NEW, writer == 2 ? 0 : 0xff);
        boot(APP_B, 2, 0, 1);
        assert(hw.ota[1][offsetof(esp_ota_select_entry_t, ota_state)] == ESP_OTA_IMG_PENDING_VERIFY);

        reset_fixture();
        record(1, 2, ESP_OTA_IMG_PENDING_VERIFY, writer == 2 ? 0 : 0xff);
        boot(APP_A, 2, 0, 1);
        assert(hw.ota[1][offsetof(esp_ota_select_entry_t, ota_state)] == ESP_OTA_IMG_ABORTED);
    }

    reset_fixture();
    hw.reset = 3;  // Software restart with the selection chord still held.
    boot(APP_A, 1, 0, 0);
    assert(hw.bridge_loads == 0);
    printf("X4 Classic production boot dispatch: %u cases passed\n", cases);
    return 0;
}
