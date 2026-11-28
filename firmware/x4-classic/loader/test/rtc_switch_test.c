#include "rtc_switch_test.h"

#include <assert.h>
#include <stdio.h>

static union {
    uint64_t align;
    uint8_t bytes[64];
} rtc;
uint64_t ticks;
uint32_t calibration;

uint64_t reader_before(void);
uint64_t bridge(void);
uint64_t reader_after(void);

void *rtc_at(uint32_t address)
{
    assert(address >= 0x60100000 - sizeof(rtc.bytes) && address < 0x60100000);
    return rtc.bytes + (address - (0x60100000 - sizeof(rtc.bytes)));
}

int main(void)
{
    memset(&rtc, 0xa5, sizeof(rtc));
    ticks = 100;
    calibration = 2U << RTC_CLK_CAL_FRACT;
    assert(reader_before() == 200);
    unsigned char *record = rtc_at(RTC_LOADER_START);
    memset(record, 0, 16);  // The selector clears the previous reader identity.
    ticks = 150;
    calibration = 3U << RTC_CLK_CAL_FRACT;
    assert(bridge() == 350);
    const unsigned char cleared[16] = {0};
    assert(memcmp(record, cleared, sizeof(cleared)) == 0);
    ticks = 200;
    calibration = 4U << RTC_CLK_CAL_FRACT;
    assert(reader_after() == 550);
    assert(memcmp(record, cleared, sizeof(cleared)) == 0);
    puts("X4 Classic reader / bridge / reader RTC continuity: 1 case passed");
    return 0;
}
