// Command sequences from the ZecTrix NOTE4 EPD demo, Copyright (c) 2026 Zectrix Lab, MIT License
// (zectrix-epd-LICENSE.txt), reduced to three black and white refreshes: two with the panel's own waveforms,
// and one with the demo's 0.3 s waveform.
#include "panel.h"

#include <algorithm>
#include <array>
#include <initializer_list>
#include <optional>

#include "board.h"
#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_log.h"
#include "esp_rom_sys.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

namespace keyferry::note4 {
namespace {

constexpr char kTag[] = "panel";
constexpr gpio_num_t kPower = GPIO_NUM_6;  // high = on
constexpr gpio_num_t kBusy = GPIO_NUM_8;   // low = busy
constexpr gpio_num_t kReset = GPIO_NUM_9;
constexpr gpio_num_t kData = GPIO_NUM_10;  // low = command
constexpr gpio_num_t kSelect = GPIO_NUM_11;
constexpr gpio_num_t kClock = GPIO_NUM_12;
constexpr gpio_num_t kMosi = GPIO_NUM_13;
constexpr std::int64_t kBusyTimeoutMs = 6000;  // a full refresh takes under 2 s at room temperature
constexpr std::size_t kRowBytes = 2 * kPanelStride;  // two bits per pixel, and the longest transfer

spi_device_handle_t g_write = nullptr;
spi_device_handle_t g_read = nullptr;  // the controller answers on the same data line, more slowly
PanelWait g_wait = nullptr;
int g_celsius = 0;

// Seven bytes of voltages and timing, then a table for each change of a pixel. What is not listed is 0xFF.
constexpr std::array<std::uint8_t, 535> MakeFastWaveform() {
  constexpr std::uint16_t kSet[][2] = {
      {0, 0x00},   {1, 0x2D},   {2, 0x2C},   {3, 0x78},   {4, 0x2D},   {5, 0x94},   {6, 0x08},   {7, 0xEF},
      {9, 0xEF},   {10, 0xEE},  {11, 0xBF},  {13, 0xEF},  {14, 0xEF},  {17, 0xEF},  {19, 0x7F},  {30, 0x7F},
      {41, 0x7F},  {52, 0x7F},  {63, 0x7F},  {74, 0x7F},  {85, 0x7F},  {95, 0xEF},  {96, 0xFB},  {98, 0x7F},
      {99, 0x6E},  {101, 0xEF}, {102, 0xEF}, {105, 0xEF}, {183, 0xEF}, {184, 0xD7}, {185, 0xDF}, {186, 0xEE},
      {187, 0xBF}, {189, 0xEF}, {190, 0xEF}, {193, 0xEF}, {204, 0xEF}, {271, 0xEF}, {272, 0xFA}, {274, 0xEE},
      {275, 0xBF}, {277, 0xEF}, {278, 0xEF}, {281, 0xEF}, {359, 0xEF}, {362, 0xEE}, {363, 0xBF}, {365, 0xEF},
      {366, 0xEF}, {369, 0xEF}, {447, 0xEF}, {450, 0xEE}, {451, 0xBF}, {453, 0xEF}, {454, 0xEF}, {457, 0xEF}};
  std::array<std::uint8_t, 535> waveform{};
  for (std::uint8_t& byte : waveform) byte = 0xFF;
  for (const auto& set : kSet) waveform[set[0]] = static_cast<std::uint8_t>(set[1]);
  return waveform;
}
constexpr auto kFastWaveform = MakeFastWaveform();

constexpr std::uint32_t Fnv1a(const std::array<std::uint8_t, 535>& bytes) {
  std::uint32_t hash = 2166136261u;
  for (const std::uint8_t byte : bytes) hash = (hash ^ byte) * 16777619u;
  return hash;
}
static_assert(Fnv1a(kFastWaveform) == 0x6AFBA464u);  // as the demo checks it

void Sleep(int ms) { vTaskDelay(pdMS_TO_TICKS(ms) + 1); }

// One refresh, or several fast ones. After the first error every later step is skipped, and the rail goes
// off at the end.
class Session {
 public:
  explicit Session(bool fast = false) : fast_(fast) {
    gpio_set_pull_mode(kBusy, GPIO_PULLUP_ONLY);
    gpio_sleep_sel_dis(kBusy);  // it has to work in light sleep
    gpio_hold_dis(kPower);
    gpio_set_level(kPower, 1);
    gpio_set_level(kSelect, 1);
    gpio_set_level(kReset, 1);
    Sleep(10);
    gpio_set_level(kReset, 0);
    Sleep(20);
    gpio_set_level(kReset, 1);
    Sleep(10);
    Wait();
    if (fast) {
      const auto& w = kFastWaveform;
      Command(0x00, {0x2F, 0x8E});  // a waveform of our own
      Command(0x01, {0x07, w[0], w[1], w[2], w[3], w[4]});
      Command(0x30, {w[6]});
      Command(0x82, {w[5]});
      Command(0x06, {0x0F, 0x8B, 0x9C, 0xAA});
      Command(0xE7, {0x98});
      Command(0x50, {0x37});
      Command(0x61, {0x01, 0x90, 0x01, 0x2C});
      Command(0x62, {0x64, 0x53});
      Command(0x65, {0x00, 0x00, 0x00, 0x00});
      Command(0xE9, {0x01});
      Wait();
      Command(0x20);
      for (std::size_t at = 0; at < w.size(); at += kRowBytes) Send(w.data() + at, std::min(kRowBytes, w.size() - at));
    } else {
      Command(0x00, {0x2F, 0x0E});  // the waveforms stored in the panel
      Command(0xE9, {0x01});
      Wait();
    }
  }
  ~Session() {
    gpio_set_level(kPower, 0);
    gpio_hold_en(kPower);
    // No current into the unpowered controller.
    gpio_set_level(kReset, 0);
    gpio_set_level(kSelect, 0);
    gpio_set_level(kData, 0);
    gpio_set_pull_mode(kBusy, GPIO_FLOATING);
    gpio_sleep_sel_en(kBusy);
  }
  Session(const Session&) = delete;
  Session& operator=(const Session&) = delete;

  bool ok() const { return ok_; }

  void Command(std::uint8_t command, std::initializer_list<std::uint8_t> data = {}) {
    gpio_set_level(kData, 0);
    Send(&command, 1);
    gpio_set_level(kData, 1);
    for (const std::uint8_t byte : data) Send(&byte, 1);
  }

  void Send(const std::uint8_t* bytes, std::size_t size) {
    if (!ok_) return;
    spi_transaction_t transfer{};
    transfer.length = size * 8;
    if (size == 1) {  // straight from the transaction: a byte on the stack may not suit the DMA
      transfer.flags = SPI_TRANS_USE_TXDATA;
      transfer.tx_data[0] = *bytes;
    } else {
      transfer.tx_buffer = bytes;
    }
    gpio_set_level(kSelect, 0);
    ok_ = spi_device_polling_transmit(g_write, &transfer) == ESP_OK;
    gpio_set_level(kSelect, 1);
  }

  std::uint8_t Read() {
    if (!ok_) return 0;
    spi_transaction_t transfer{};
    transfer.flags = SPI_TRANS_USE_RXDATA;
    transfer.rxlength = 8;
    gpio_set_level(kData, 1);
    gpio_set_level(kSelect, 0);
    ok_ = spi_device_polling_transmit(g_read, &transfer) == ESP_OK;
    gpio_set_level(kSelect, 1);
    return transfer.rx_data[0];
  }

  void Wait() {
    const std::int64_t until = NowMs() + kBusyTimeoutMs;
    esp_rom_delay_us(20);
    if (!ok_ || gpio_get_level(kBusy) != 0) return;
    gpio_wakeup_enable(kBusy, GPIO_INTR_HIGH_LEVEL);
    while (ok_ && gpio_get_level(kBusy) == 0) {
      if (NowMs() > until) {
        ESP_LOGE(kTag, "the panel stays busy");
        ok_ = false;
      } else {
        g_wait(until + 1);
      }
    }
    gpio_wakeup_disable(kBusy);
    gpio_set_intr_type(kBusy, GPIO_INTR_DISABLE);
  }

  // The panel's drive voltages.
  void VoltagesOn() {
    Command(0x04);
    Wait();
    if (fast_) Sleep(10);
  }
  void VoltagesOff() {
    Command(0x02, {0x00});
    Wait();
  }
  void RunWaveform() {
    Command(0x12, {0x00});
    if (fast_) Sleep(10);
    Wait();
  }
  void Refresh() {
    VoltagesOn();
    RunWaveform();
    VoltagesOff();
  }

 private:
  bool fast_;
  bool ok_ = true;
};

std::optional<Session> g_warm;  // ready for a fast refresh

// Two bits per pixel: bit i of the value moves to bit 2i.
std::uint16_t Spread(std::uint8_t value) {
  std::uint16_t x = value;
  x = (x | (x << 4)) & 0x0F0F;
  x = (x | (x << 2)) & 0x3333;
  return (x | (x << 1)) & 0x5555;
}

// Each pixel's pair of bits is (high, low); both inputs are one bit per pixel.
void SendRow(Session& panel, const std::uint8_t* high, const std::uint8_t* low, int bytes) {
  DRAM_ATTR static WORD_ALIGNED_ATTR std::uint8_t row[kRowBytes];
  for (int i = 0; i < bytes; ++i) {
    const std::uint16_t pairs =
        static_cast<std::uint16_t>((high != nullptr ? Spread(high[i]) << 1 : 0) | Spread(low[i]));
    row[2 * i] = static_cast<std::uint8_t>(pairs >> 8);
    row[2 * i + 1] = static_cast<std::uint8_t>(pairs);
  }
  panel.Send(row, static_cast<std::size_t>(2 * bytes));
}

}  // namespace

bool PanelInit(PanelWait wait) {
  g_wait = wait;
  gpio_config_t outputs{};
  outputs.pin_bit_mask = 1ULL << kPower | 1ULL << kReset | 1ULL << kData | 1ULL << kSelect;
  outputs.mode = GPIO_MODE_OUTPUT;
  gpio_config_t input{};
  input.pin_bit_mask = 1ULL << kBusy;
  input.mode = GPIO_MODE_INPUT;
  for (const gpio_num_t pin : {kPower, kReset, kData, kSelect}) gpio_set_level(pin, 0);
  gpio_hold_dis(kPower);
  if (gpio_config(&outputs) != ESP_OK || gpio_config(&input) != ESP_OK) return false;
  gpio_hold_en(kPower);
  for (const gpio_num_t pin : {kPower, kReset, kData, kSelect}) gpio_sleep_sel_dis(pin);

  spi_bus_config_t bus{};
  bus.mosi_io_num = kMosi;
  bus.miso_io_num = -1;
  bus.sclk_io_num = kClock;
  bus.quadwp_io_num = -1;
  bus.quadhd_io_num = -1;
  bus.max_transfer_sz = kRowBytes;
  spi_device_interface_config_t device{};
  device.clock_speed_hz = 20 * 1000 * 1000;
  device.spics_io_num = -1;
  device.queue_size = 1;
  device.flags = SPI_DEVICE_HALFDUPLEX;
  spi_device_interface_config_t reader = device;
  reader.clock_speed_hz = 5 * 1000 * 1000;
  reader.flags = SPI_DEVICE_HALFDUPLEX | SPI_DEVICE_3WIRE;
  return spi_bus_initialize(SPI3_HOST, &bus, SPI_DMA_CH_AUTO) == ESP_OK &&
         spi_bus_add_device(SPI3_HOST, &device, &g_write) == ESP_OK &&
         spi_bus_add_device(SPI3_HOST, &reader, &g_read) == ESP_OK;
}

int PanelCelsius() { return g_celsius; }

bool PanelFull(const std::uint8_t* picture) {
  PanelRest();
  Session panel;
  panel.Command(0x40);  // measure the temperature
  panel.Wait();
  const auto celsius = static_cast<std::int8_t>(panel.Read());
  g_celsius = celsius;
  const std::uint8_t waveform = celsius <= 5 ? 232 : celsius <= 10 ? 235 : celsius <= 20 ? 238 : celsius <= 30 ? 241 : 244;
  panel.Command(0xE0, {0x02});
  panel.Command(0xE6, {waveform});
  panel.Command(0xA5);
  panel.Wait();
  Sleep(10);
  panel.Command(0x10);
  for (int y = 0; y < kPanelHeight; ++y) SendRow(panel, nullptr, picture + y * kPanelStride, kPanelStride);
  panel.Refresh();
  return panel.ok();
}

bool PanelPartial(const std::uint8_t* old, const std::uint8_t* picture, const Rect& area) {
  PanelRest();
  Session panel;
  panel.Command(0x50, {0x77});
  panel.Command(0xE0, {0x00});
  panel.Command(0xA5);
  panel.Wait();
  Sleep(10);
  const int right = area.x + area.width - 1;
  const int bottom = area.y + area.height - 1;
  const auto high = [](int value) { return static_cast<std::uint8_t>(value >> 8); };
  const auto low = [](int value) { return static_cast<std::uint8_t>(value); };
  panel.Command(0x83, {high(area.x), low(area.x), high(right), low(right), high(area.y), low(area.y), high(bottom),
                       low(bottom), 0x01});
  panel.Command(0x10);
  panel.Wait();
  for (int y = area.y; y <= bottom; ++y) {
    const int at = y * kPanelStride + area.x / 8;
    SendRow(panel, old + at, picture + at, area.width / 8);
  }
  panel.Refresh();
  return panel.ok();
}

bool PanelFast(const std::uint8_t* old, const std::uint8_t* picture) {
  if (!PanelWarm()) return false;
  Session& panel = *g_warm;
  panel.Command(0x10);
  panel.Wait();
  for (int at = 0; at < static_cast<int>(kPictureBytes); at += kPanelStride) {
    SendRow(panel, old + at, picture + at, kPanelStride);
  }
  panel.RunWaveform();
  const bool ok = panel.ok();
  if (!ok) g_warm.reset();
  return ok;
}

bool PanelWarm() {
  if (g_warm) return true;
  g_warm.emplace(true);
  g_warm->VoltagesOn();
  if (!g_warm->ok()) g_warm.reset();
  return g_warm.has_value();
}

void PanelRest() {
  if (!g_warm) return;
  g_warm->VoltagesOff();
  g_warm.reset();
}

}  // namespace keyferry::note4
