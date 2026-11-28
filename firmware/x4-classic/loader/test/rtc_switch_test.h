#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define SOC_RTC_MEM_SUPPORTED 1
#define RTC_CLK_CAL_FRACT 19
#define ESP_CLK_FN_ATTR
#define portENTER_CRITICAL_SAFE(lock) ((void)0)
#define portEXIT_CRITICAL_SAFE(lock) ((void)0)
#define esp_os_enter_critical_safe(lock) ((void)0)
#define esp_os_exit_critical_safe(lock) ((void)0)

extern uint64_t ticks;
extern uint32_t calibration;
void *rtc_at(uint32_t address);
static inline uint32_t esp_clk_slowclk_cal_get(void) { return calibration; }
static inline uint64_t rtc_time_get(void) { return ticks; }
