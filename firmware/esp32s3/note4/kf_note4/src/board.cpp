#include "board.h"

#include <sys/time.h>

#include <algorithm>
#include <atomic>
#include <ctime>

#include "driver/gpio.h"
#include "driver/usb_serial_jtag.h"
#include "esp_adc/adc_cali_scheme.h"
#include "esp_adc/adc_oneshot.h"
#include "esp_log.h"
#include "esp_rom_sys.h"
#include "esp_sleep.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

namespace keyferry::note4 {
namespace {

constexpr char kTag[] = "board";
constexpr gpio_num_t kButtonPins[kButtonCount] = {GPIO_NUM_39, GPIO_NUM_18, GPIO_NUM_0};  // low = pressed
constexpr gpio_num_t kOkPin = GPIO_NUM_0;  // also the ROM download strap
constexpr gpio_num_t kLatch = GPIO_NUM_17;  // high keeps the battery connected
constexpr gpio_num_t kFull = GPIO_NUM_1;      // high = charged
constexpr gpio_num_t kCharging = GPIO_NUM_2;  // low = charging
constexpr gpio_num_t kLed = GPIO_NUM_3;       // low = on
constexpr gpio_num_t kAudioRail = GPIO_NUM_42;
constexpr gpio_num_t kSpeaker = GPIO_NUM_46;
constexpr gpio_num_t kNfcPower = GPIO_NUM_21;
constexpr adc_channel_t kBatteryChannel = ADC_CHANNEL_3;
constexpr int kClockChip = 0x51;  // PCF8563
constexpr std::int64_t kDebounceMs = 20;
// USB counts as gone only after this long without frames or charging, so a computer that resets
// the bus never finds the device asleep.
constexpr std::int64_t kExternalHoldMs = 8000;
constexpr std::time_t kEarliestTime = 1767225600;  // 2026: anything earlier is an unset clock
constexpr std::int64_t kSetChipEveryMs = 3600000;

ButtonHandler g_handler = nullptr;
TaskHandle_t g_button_task = nullptr;
std::atomic<std::uint32_t> g_edges{0};           // of the buttons, counted as they happen
std::atomic<std::uint32_t> g_edges_reported{0};  // of those, how many have gone to the handler
adc_oneshot_unit_handle_t g_adc = nullptr;
adc_cali_handle_t g_adc_scale = nullptr;
i2c_master_bus_handle_t g_i2c = nullptr;
i2c_master_dev_handle_t g_clock = nullptr;
esp_timer_handle_t g_led_timer = nullptr;
std::atomic<int> g_led_steps{0};
std::int64_t g_external_seen = 0;
std::int64_t g_chip_set = -1;  // when the clock chip last took the time
std::int64_t g_asleep_us = 0;

// Before anything else runs: the button that switched the device on is soon released.
__attribute__((constructor)) void HoldPowerLatch() {
  gpio_set_level(kLatch, 1);
  gpio_set_direction(kLatch, GPIO_MODE_OUTPUT);
  gpio_hold_dis(kLatch);
  gpio_hold_en(kLatch);
}

// --- Buttons -------------------------------------------------------------------------------------

void IRAM_ATTR OnButtonEdge(void*) {
  g_edges.fetch_add(1);
  BaseType_t woken = pdFALSE;
  vTaskNotifyGiveFromISR(g_button_task, &woken);
  portYIELD_FROM_ISR(woken);
}

// Sleeps until an edge, then samples until every level has been steady for the debounce time.
void ButtonTask(void*) {
  struct {
    bool reported;
    bool seen;
    std::int64_t since;
  } states[kButtonCount];
  for (int i = 0; i < kButtonCount; ++i) {
    const bool down = gpio_get_level(kButtonPins[i]) == 0;
    states[i] = {down, down, 0};
  }
  for (;;) {
    const std::uint32_t edges = g_edges.load();
    bool steady = true;
    for (int i = 0; i < kButtonCount; ++i) {
      auto& state = states[i];
      const bool down = gpio_get_level(kButtonPins[i]) == 0;
      const std::int64_t now = NowMs();
      if (down != state.seen) {
        state.seen = down;
        state.since = now;
      }
      if (state.seen == state.reported) continue;
      if (now - state.since < kDebounceMs) {
        steady = false;
        continue;
      }
      state.reported = state.seen;
      g_handler(static_cast<Button>(i), state.reported, state.since);
    }
    if (!steady) {
      vTaskDelay(pdMS_TO_TICKS(5) + 1);
      continue;
    }
    g_edges_reported.store(edges);
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
  }
}

void ListenToButtons(bool on) {
  for (const gpio_num_t pin : kButtonPins) {
    if (on) {
      gpio_wakeup_disable(pin);
      gpio_set_intr_type(pin, GPIO_INTR_ANYEDGE);
      gpio_intr_enable(pin);
    } else {
      // Waking needs a level trigger, which must not reach the edge handler.
      gpio_intr_disable(pin);
      gpio_wakeup_enable(pin, GPIO_INTR_LOW_LEVEL);
    }
  }
}

// --- Clock chip ----------------------------------------------------------------------------------

std::uint8_t ToBcd(int value) { return static_cast<std::uint8_t>(value / 10 << 4 | value % 10); }
int FromBcd(std::uint8_t value) { return (value >> 4) * 10 + (value & 15); }

// The chip's pull-ups hang on the audio rail, so each access switches it on for a moment.
class ClockChip {
 public:
  ClockChip() {
    AudioPower(true);
    vTaskDelay(pdMS_TO_TICKS(5) + 1);
  }
  ~ClockChip() { AudioPower(false); }
  bool Read(std::time_t* unix_seconds) {
    const std::uint8_t first = 2;
    std::uint8_t r[7];
    if (i2c_master_transmit_receive(g_clock, &first, 1, r, sizeof(r), 50) != ESP_OK) return false;
    if ((r[0] & 0x80) != 0) return false;  // it lost power since it was set
    std::tm utc{};
    utc.tm_sec = FromBcd(r[0] & 0x7F);
    utc.tm_min = FromBcd(r[1] & 0x7F);
    utc.tm_hour = FromBcd(r[2] & 0x3F);
    utc.tm_mday = FromBcd(r[3] & 0x3F);
    utc.tm_mon = FromBcd(r[5] & 0x1F) - 1;
    utc.tm_year = FromBcd(r[6]) + 100;
    *unix_seconds = Seconds(utc);
    return *unix_seconds >= kEarliestTime;
  }
  bool Write(std::time_t unix_seconds) {
    std::tm utc{};
    gmtime_r(&unix_seconds, &utc);
    const std::uint8_t registers[] = {0,  // from register 0: running, no alarms
                                      0, 0, ToBcd(utc.tm_sec), ToBcd(utc.tm_min), ToBcd(utc.tm_hour),
                                      ToBcd(utc.tm_mday), ToBcd(utc.tm_wday), ToBcd(utc.tm_mon + 1),
                                      ToBcd(utc.tm_year % 100)};
    return i2c_master_transmit(g_clock, registers, sizeof(registers), 50) == ESP_OK;
  }

 private:
  // mktime without the time zone (Howard Hinnant's days-from-civil, for years after 2000).
  static std::time_t Seconds(const std::tm& utc) {
    const int month = utc.tm_mon + 1;
    const int year = utc.tm_year + 1900 - (month <= 2);
    const int era_year = year - 2000;
    const int day_of_year = (153 * (month + (month > 2 ? -3 : 9)) + 2) / 5 + utc.tm_mday - 1;
    const std::int64_t days = 365LL * era_year + era_year / 4 - era_year / 100 + era_year / 400 + day_of_year + 11017;
    return static_cast<std::time_t>(days * 86400 + utc.tm_hour * 3600 + utc.tm_min * 60 + utc.tm_sec);
  }
};

bool InitAdc() {
  adc_oneshot_unit_init_cfg_t unit{};
  unit.unit_id = ADC_UNIT_1;
  adc_oneshot_chan_cfg_t channel{};
  channel.atten = ADC_ATTEN_DB_12;
  channel.bitwidth = ADC_BITWIDTH_12;
  adc_cali_curve_fitting_config_t scale{};
  scale.unit_id = ADC_UNIT_1;
  scale.chan = kBatteryChannel;
  scale.atten = ADC_ATTEN_DB_12;
  scale.bitwidth = ADC_BITWIDTH_12;
  return adc_oneshot_new_unit(&unit, &g_adc) == ESP_OK &&
         adc_oneshot_config_channel(g_adc, kBatteryChannel, &channel) == ESP_OK &&
         adc_cali_create_scheme_curve_fitting(&scale, &g_adc_scale) == ESP_OK;
}

void LedStep(void*) {
  const int left = g_led_steps.fetch_sub(1) - 1;
  gpio_set_level(kLed, left > 0 && left % 2 == 1 ? 0 : 1);
  if (left <= 0) esp_timer_stop(g_led_timer);
}

}  // namespace

std::int64_t NowMs() { return esp_timer_get_time() / 1000; }

std::int64_t UnixMs() {
  timeval now{};
  gettimeofday(&now, nullptr);
  return now.tv_sec < kEarliestTime ? 0 : now.tv_sec * 1000LL + now.tv_usec / 1000;
}

void SetUnixTime(std::int64_t seconds, std::int64_t told_ms) {
  if (seconds < kEarliestTime) return;
  const std::int64_t least = seconds * 1000 + NowMs() - told_ms;  // the host left out the fraction
  const std::int64_t error = UnixMs() - least;
  if (error < 0 || error >= 1500) {
    const timeval now{static_cast<std::time_t>(least / 1000), static_cast<suseconds_t>(least % 1000 * 1000)};
    settimeofday(&now, nullptr);
  }
  if (g_chip_set >= 0 && NowMs() - g_chip_set < kSetChipEveryMs) return;
  if (ClockChip().Write(static_cast<std::time_t>(least / 1000))) {
    g_chip_set = NowMs();
  } else {
    ESP_LOGW(kTag, "clock chip did not take the time");
  }
}

void ReadClockChip() {
  std::time_t seconds = 0;
  if (UnixMs() != 0 || !ClockChip().Read(&seconds)) return;
  const timeval now{seconds, 0};
  settimeofday(&now, nullptr);
}

bool ClockChipAhead(int* seconds) {
  std::time_t chip = 0;
  if (UnixMs() == 0 || !ClockChip().Read(&chip)) return false;
  *seconds = static_cast<int>(chip - UnixMs() / 1000);
  return true;
}

bool BoardInit(ButtonHandler handler) {
  g_handler = handler;
  for (const gpio_num_t pin : {kLed, kAudioRail, kSpeaker, kNfcPower}) {
    gpio_set_level(pin, pin == kLed);
    gpio_set_direction(pin, GPIO_MODE_OUTPUT);
    gpio_sleep_sel_dis(pin);
  }
  gpio_sleep_sel_dis(kLatch);
  gpio_config_t inputs{};
  inputs.pin_bit_mask = 1ULL << kFull | 1ULL << kCharging;
  inputs.mode = GPIO_MODE_INPUT;
  gpio_config_t buttons{};
  for (const gpio_num_t pin : kButtonPins) buttons.pin_bit_mask |= 1ULL << pin;
  buttons.mode = GPIO_MODE_INPUT;
  buttons.pull_up_en = GPIO_PULLUP_ENABLE;
  if (gpio_config(&inputs) != ESP_OK || gpio_config(&buttons) != ESP_OK) return false;

  esp_timer_create_args_t led{};
  led.callback = LedStep;
  led.name = "led";
  i2c_master_bus_config_t bus{};
  bus.i2c_port = I2C_NUM_0;
  bus.sda_io_num = GPIO_NUM_47;
  bus.scl_io_num = GPIO_NUM_48;
  bus.clk_source = I2C_CLK_SRC_DEFAULT;
  bus.glitch_ignore_cnt = 7;
  i2c_device_config_t chip{};
  chip.device_address = kClockChip;
  chip.scl_speed_hz = 100000;
  if (esp_timer_create(&led, &g_led_timer) != ESP_OK || i2c_new_master_bus(&bus, &g_i2c) != ESP_OK ||
      i2c_master_bus_add_device(g_i2c, &chip, &g_clock) != ESP_OK) {
    return false;
  }
  if (!InitAdc()) ESP_LOGE(kTag, "battery cannot be measured");
  if (xTaskCreate(ButtonTask, "buttons", 3072, nullptr, 10, &g_button_task) != pdPASS) return false;
  const esp_err_t service = gpio_install_isr_service(0);
  if (service != ESP_OK && service != ESP_ERR_INVALID_STATE) return false;  // already installed is fine
  for (const gpio_num_t pin : kButtonPins) {
    if (gpio_isr_handler_add(pin, OnButtonEdge, nullptr) != ESP_OK) return false;
  }
  ListenToButtons(true);
  return true;
}

bool ButtonsReported() { return g_edges.load() == g_edges_reported.load(); }

bool ButtonDown(Button button) { return gpio_get_level(kButtonPins[static_cast<int>(button)]) == 0; }

Power ReadPower() {
  Power power;
  const std::int64_t now = NowMs();
  power.powered_now = gpio_get_level(kCharging) == 0 || gpio_get_level(kFull) != 0 || usb_serial_jtag_is_connected();
  if (power.powered_now) {
    g_external_seen = now;
  }
  power.external = now - g_external_seen < kExternalHoldMs;
  int sum = 0;
  constexpr int kSamples = 16;
  for (int i = 0; i < kSamples; ++i) {
    int raw = 0;
    int mv = 0;
    if (g_adc_scale == nullptr || adc_oneshot_read(g_adc, kBatteryChannel, &raw) != ESP_OK ||
        adc_cali_raw_to_voltage(g_adc_scale, raw, &mv) != ESP_OK) {
      return power;
    }
    sum += mv;
  }
  power.battery_mv = 2 * sum / kSamples;  // behind a divider by two
  const int mv = power.battery_mv;
  power.percent = std::clamp((-mv * mv + 9016 * mv - 19189000) / 10000, 0, 100);  // the vendor's curve
  return power;
}

void BlinkLed(int times) {
  // The last step switches it off and stops the timer.
  if (g_led_steps.exchange(std::max(2 * times, 1)) <= 0) esp_timer_start_periodic(g_led_timer, 150000);
}

void SetLed(bool on) { gpio_set_level(kLed, on ? 0 : 1); }

void AudioPower(bool on) {
  static portMUX_TYPE lock = portMUX_INITIALIZER_UNLOCKED;
  static int users = 0;
  taskENTER_CRITICAL(&lock);
  users += on ? 1 : -1;
  gpio_set_level(kAudioRail, users > 0 ? 1 : 0);
  taskEXIT_CRITICAL(&lock);
}

i2c_master_bus_handle_t I2cBus() { return g_i2c; }

void SpeakerPower(bool on) { gpio_set_level(kSpeaker, on ? 1 : 0); }

void LightSleep(std::int64_t until_ms) {
  const std::int64_t length = until_ms - NowMs();
  const bool pressed = ButtonDown(Button::kUp) || ButtonDown(Button::kDown) || ButtonDown(Button::kOk);
  if (length < 20 || pressed || !ButtonsReported() || g_led_steps.load() > 0 || usb_serial_jtag_is_connected()) {
    vTaskDelay(pdMS_TO_TICKS(std::clamp<std::int64_t>(length, 1, 20)));
    return;
  }
  ListenToButtons(false);
  for (const gpio_num_t pin : {kCharging, kFull}) {
    gpio_wakeup_enable(pin, gpio_get_level(pin) != 0 ? GPIO_INTR_LOW_LEVEL : GPIO_INTR_HIGH_LEVEL);
  }
  esp_sleep_enable_gpio_wakeup();
  esp_sleep_enable_timer_wakeup(static_cast<std::uint64_t>(length) * 1000);
  const std::int64_t start = esp_timer_get_time();
  esp_light_sleep_start();
  g_asleep_us += esp_timer_get_time() - start;
  for (const gpio_num_t pin : {kCharging, kFull}) {
    gpio_wakeup_disable(pin);
    gpio_set_intr_type(pin, GPIO_INTR_DISABLE);
  }
  ListenToButtons(true);
  g_edges.fetch_add(1);  // the one that woke the chip was not seen
  xTaskNotifyGive(g_button_task);
}

std::int64_t AsleepMs() { return g_asleep_us / 1000; }

void CutPower() {
  while (ButtonDown(Button::kUp) || ButtonDown(Button::kDown) || ButtonDown(Button::kOk)) vTaskDelay(pdMS_TO_TICKS(20));
  vTaskDelay(pdMS_TO_TICKS(100));
  gpio_hold_dis(kLatch);
  gpio_set_level(kLatch, 0);
  gpio_hold_en(kLatch);
  vTaskDelay(pdMS_TO_TICKS(2000));
}

void RestartBoard() {
  vTaskDelay(pdMS_TO_TICKS(50));
  for (std::int64_t up_since = -1;;) {
    if (gpio_get_level(kOkPin) == 0) {
      up_since = -1;
    } else {
      const std::int64_t now = esp_timer_get_time();
      if (up_since < 0) up_since = now;
      if (now - up_since >= 50000) break;
    }
    vTaskDelay(1);
  }
  esp_rom_software_reset_system();
  for (;;) {
  }
}

}  // namespace keyferry::note4
