// Monochrome panel sequences and probe adapted from FreeInk SDK's
// XteinkDetect, Ssd1677Driver, Uc8179Driver, and Uc8279X4Driver.
// Copyright (c) 2026 FreeInk. See FREEINK-LICENSE.txt.
#include "x4_board.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <initializer_list>

#include "board_profile.h"
#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_rom_sys.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "keyferry/status_display_layout.h"

namespace keyferry::x4 {
namespace {

using namespace board::eink;
constexpr auto kCs = static_cast<gpio_num_t>(cs_gpio);
constexpr auto kReset = static_cast<gpio_num_t>(reset_gpio);
constexpr auto kData = static_cast<gpio_num_t>(mosi_gpio);
constexpr auto kClock = static_cast<gpio_num_t>(clk_gpio);
constexpr auto kDc = static_cast<gpio_num_t>(dc_gpio);
constexpr auto kBusy = static_cast<gpio_num_t>(busy_gpio);
constexpr auto kSpi = SPI2_HOST;
constexpr int kRow = width / 8;
constexpr int kStatusTop = 106;
constexpr int kStatusEnd = 306;
constexpr char kTag[] = "kf_x4";

EXT_RAM_BSS_ATTR std::array<std::uint8_t, kRow * height> frame;
DMA_ATTR std::array<std::uint8_t, 12 * kRow> spi_buffer;
std::atomic_bool stop_requested{};
std::atomic_bool stopped{true};
std::atomic_bool quiesced{true};
DisplayHealth health;
// If completion times out, the descriptor and DMA buffer remain owned by
// the peripheral until reset. Never reuse them or free a live transaction.
spi_transaction_t transaction;

enum class Controller { kSsd1677, kUc8179, kUc8279 };

void Delay(const int milliseconds) {
  vTaskDelay(std::max<TickType_t>(1, pdMS_TO_TICKS(milliseconds)));
}

std::uint32_t NowMs() {
  return static_cast<std::uint32_t>(esp_timer_get_time() / 1000);
}

bool IsolatePanel() {
  // CS and RESET are GPIO-controlled independently of the SPI peripheral.
  const bool deselected = gpio_set_level(kCs, 1) == ESP_OK;
  const bool reset = gpio_set_level(kReset, 0) == ESP_OK;
  gpio_config_t pins{};
  pins.pin_bit_mask = (1ULL << kCs) | (1ULL << kReset);
  pins.mode = GPIO_MODE_OUTPUT;
  return gpio_config(&pins) == ESP_OK && deselected && reset;
}

bool ConfigurePanelPins() {
  gpio_config_t config{};
  for (auto pin : {kCs, kClock, kData, kDc, kReset}) {
    config.pin_bit_mask |= 1ULL << pin;
  }
  config.mode = GPIO_MODE_OUTPUT;
  gpio_set_level(kCs, 1);
  gpio_set_level(kReset, 1);
  gpio_set_level(kClock, 0);
  if (gpio_config(&config) != ESP_OK || gpio_hold_dis(kReset) != ESP_OK) return false;
  config.pin_bit_mask = 1ULL << kBusy;
  config.mode = GPIO_MODE_INPUT;
  return gpio_config(&config) == ESP_OK;
}

void ResetPulse() {
  gpio_set_level(kReset, 1);
  Delay(10);
  gpio_set_level(kReset, 0);
  Delay(50);
  gpio_set_level(kReset, 1);
  Delay(50);
}

Controller DetectController() {
  ResetPulse();
  // The stock X4C probe reads three VER bytes on the bidirectional MOSI.
  // BUSY polarity is unknown here. Try VER even if the bounded wait expires.
  const auto deadline = esp_timer_get_time() + 300000;
  while (gpio_get_level(kBusy) == 0 && esp_timer_get_time() < deadline &&
         !stop_requested.load()) {
    Delay(10);
  }
  gpio_set_level(kCs, 0);
  gpio_set_level(kDc, 0);
  for (std::uint8_t mask = 0x80; mask != 0; mask >>= 1) {
    gpio_set_level(kData, (0x70 & mask) != 0);
    esp_rom_delay_us(1);
    gpio_set_level(kClock, 1);
    esp_rom_delay_us(1);
    gpio_set_level(kClock, 0);
  }
  gpio_set_level(kDc, 1);
  gpio_set_direction(kData, GPIO_MODE_INPUT);
  esp_rom_delay_us(2);
  std::array<std::uint8_t, 3> version{};
  for (auto& byte : version) {
    for (int bit = 0; bit < 8; ++bit) {
      gpio_set_level(kClock, 0);
      esp_rom_delay_us(1);
      gpio_set_level(kClock, 1);
      esp_rom_delay_us(1);
      byte = static_cast<std::uint8_t>((byte << 1) | gpio_get_level(kData));
    }
  }
  gpio_set_level(kCs, 1);
  gpio_set_level(kClock, 0);

  switch (version[2]) {
    case 0x01: case 0x40:
      return Controller::kUc8179;
    case 0x02: case 0x03: case 0x41: case 0x42: case 0x67: case 0x68: case 0x69:
      return Controller::kUc8279;
    default: {
      const auto factory = ReadFactoryScreenType();
      if (factory == 1 || factory == 0x0B) return Controller::kUc8179;
      if (!factory || factory == 2 || factory == 0x0C) return Controller::kUc8279;
      return Controller::kSsd1677;
    }
  }
}

class Panel {
 public:
  bool Initialize() {
    if (!ConfigurePanelPins()) return false;
    controller_ = DetectController();
    ResetPulse();
    spi_bus_config_t bus{};
    bus.mosi_io_num = kData;
    bus.miso_io_num = -1;
    bus.sclk_io_num = kClock;
    bus.quadwp_io_num = -1;
    bus.quadhd_io_num = -1;
    bus.data4_io_num = -1;
    bus.data5_io_num = -1;
    bus.data6_io_num = -1;
    bus.data7_io_num = -1;
    bus.max_transfer_sz = spi_buffer.size();
    if (spi_bus_initialize(kSpi, &bus, SPI_DMA_CH_AUTO) != ESP_OK) return false;
    bus_ready_ = true;
    spi_device_interface_config_t device{};
    device.clock_speed_hz = pixel_clock_hz;
    device.spics_io_num = -1;
    device.queue_size = 1;
    if (spi_bus_add_device(kSpi, &device, &device_) != ESP_OK) return false;
    if (IsSsd()) {
      return Send(0x12) && WaitIdle(1000) && Send(0x18, {0x80}) &&
             Send(0x0C, {0xAE, 0xC7, 0xC3, 0xC0, 0x80}) &&
             Send(0x01, {0xDF, 0x01, 0x02}) && Send(0x3C, {0x80});
    }
    return SendPsr(false) && Send(0x61, {0x03, 0x20, 0x02, 0x58}) &&
           Send(0x65, {0, 0, 0, 0}) && Send(0x03, {0x20}) &&
           (!Is8179() || Send(0x06, {0x25, 0x25, 0x3C, 0x25})) &&
           Send(0xE1, {0x02}) && (!Is8179() || Send(0xE3, {0x22}));
  }

  bool Paint(const bool partial, const bool rotated) {
    const int top = partial ? (rotated ? height - kStatusEnd : kStatusTop) : 0;
    const int bottom = partial ? (rotated ? height - kStatusTop : kStatusEnd) : height;
    return IsSsd() ? PaintSsd(partial, top, bottom) : PaintUc(partial, top, bottom);
  }

  bool Stop() {
    if (outstanding_) {
      // Leave the board inhibited when SPI ownership can't be established.
      IsolatePanel();
      return false;
    }
    const bool removed = device_ == nullptr || spi_bus_remove_device(device_) == ESP_OK;
    const bool released = !bus_ready_ || (removed && spi_bus_free(kSpi) == ESP_OK);
    // Assert reset even on a BUSY timeout. Keep the board rail asserted for
    // the next app, with the serial bus deselected and electrically idle.
    return IsolatePanel() && released;
  }

 private:
  bool IsSsd() const { return controller_ == Controller::kSsd1677; }
  bool Is8179() const { return controller_ == Controller::kUc8179; }

  bool WaitIdle(const int timeout_ms, const bool require_busy = false) {
    const auto deadline = esp_timer_get_time() + std::int64_t{timeout_ms} * 1000;
    const int busy_level = IsSsd() ? 1 : 0;
    // The BUSY pin may lag the command transfer. Require a pulse for display
    // refreshes, where a stuck or unsupported controller must fail visibly.
    if (require_busy) {
      const auto start_deadline = esp_timer_get_time() + 50000;
      while (gpio_get_level(kBusy) != busy_level) {
        if (stop_requested.load() || esp_timer_get_time() >= start_deadline) return false;
        esp_rom_delay_us(50);
      }
    } else {
      Delay(10);
    }
    while (gpio_get_level(kBusy) == busy_level) {
      if (stop_requested.load() || esp_timer_get_time() >= deadline) return false;
      Delay(10);
    }
    return !stop_requested.load();
  }

  bool Transmit(const std::uint8_t* data, const std::size_t count) {
    transaction = {};
    transaction.length = count * 8;
    if (count <= sizeof(transaction.tx_data)) {
      transaction.flags = SPI_TRANS_USE_TXDATA;
      std::memcpy(transaction.tx_data, data, count);
    } else {
      transaction.tx_buffer = data;
    }
    const auto timeout = std::max<TickType_t>(1, pdMS_TO_TICKS(50));
    if (spi_device_queue_trans(device_, &transaction, timeout) != ESP_OK) return false;
    outstanding_ = true;
    spi_transaction_t* completed = nullptr;
    if (spi_device_get_trans_result(device_, &completed, timeout) != ESP_OK ||
        completed != &transaction) return false;
    outstanding_ = false;
    return true;
  }

  bool Send(const std::uint8_t command, std::initializer_list<std::uint8_t> data = {}) {
    if (stop_requested.load()) return false;
    gpio_set_level(kDc, 0);
    gpio_set_level(kCs, 0);
    bool sent = Transmit(&command, 1);
    if (sent && data.size() != 0) {
      gpio_set_level(kDc, 1);
      std::copy(data.begin(), data.end(), spi_buffer.begin());
      sent = Transmit(spi_buffer.data(), data.size());
    }
    gpio_set_level(kCs, 1);
    return sent;
  }

  bool Plane(const std::uint8_t command, const int first, const int end,
             const bool invert = false) {
    if (!Send(command)) return false;
    gpio_set_level(kDc, 1);
    gpio_set_level(kCs, 0);
    bool sent = true;
    const int rows = IsSsd() ? end - first : 600;
    for (int row = 0; row < rows && sent; row += 12) {
      const int chunk = std::min(12, rows - row);
      for (int line = 0; line < chunk; ++line) {
        const int gate = row + line;
        const int source = IsSsd() ? first + gate : (Is8179() ? height - 1 - gate : gate - 120);
        auto* target = spi_buffer.data() + line * kRow;
        if (source < 0 || source >= height) {
          std::memset(target, 0xFF, kRow);
        } else {
          std::memcpy(target, frame.data() + source * kRow, kRow);
          if (invert) {
            for (int index = 0; index < kRow; ++index) target[index] ^= 0xFF;
          }
        }
      }
      sent = !stop_requested.load() && Transmit(spi_buffer.data(), chunk * kRow);
    }
    gpio_set_level(kCs, 1);
    return sent;
  }

  bool SsdWindow(const int top, const int bottom) {
    const auto first = static_cast<std::uint16_t>(height - 1 - top);
    const auto last = static_cast<std::uint16_t>(height - bottom);
    return Send(0x11, {0x01}) && Send(0x44, {0, 0, 0x1F, 0x03}) &&
           Send(0x45, {Low(first), High(first), Low(last), High(last)}) &&
           Send(0x4E, {0, 0}) && Send(0x4F, {Low(first), High(first)});
  }

  bool PaintSsd(const bool partial, const int top, const int bottom) {
    if (!SsdWindow(top, bottom) || !Plane(0x24, top, bottom) ||
        (!partial && (!SsdWindow(top, bottom) || !Plane(0x26, top, bottom))) ||
        !Send(0x21, {static_cast<std::uint8_t>(partial ? 0x00 : 0x40)}) ||
        !Send(0x3C, {0xC0}) || (!partial && !Send(0x1A, {0x5A})) ||
        !Send(0x22, {static_cast<std::uint8_t>(partial ? 0xFC : 0xD7)}) ||
        !Send(0x20) || !WaitIdle(4500, true)) {
      return false;
    }
    if (!SsdWindow(top, bottom) || !Plane(0x24, top, bottom) ||
        !SsdWindow(top, bottom) || !Plane(0x26, top, bottom)) {
      return false;
    }
    return !partial || (Send(0x3C, {0x80}) && Send(0x22, {0x03}) &&
                        Send(0x20) && WaitIdle(1000));
  }

  bool SendPsr(const bool otp) {
    const std::uint8_t active = Is8179() ? 0x3F : 0x37;
    const std::uint8_t configured = static_cast<std::uint8_t>(otp ? active & 0xDF : active);
    const std::uint8_t second = Is8179() ? 0x0A : 0x4D;
    return Send(0x00, {configured, second});
  }

  bool PaintUc(const bool partial, const int top, const int bottom) {
    if (!Plane(0x13, 0, height) ||
        (!partial && !Plane(0x10, 0, height, true)) ||
        !(Is8179() ? Send(0x50, {0x29, 0x07})
                   : Send(0x50, {static_cast<std::uint8_t>(partial ? 0xD7 : 0x97)})) ||
        !Send(0xE0, {0x02}) || !Send(0xE5, {static_cast<std::uint8_t>(partial ? 0x5A : 0x1E)}) ||
        (Is8179() && !SendPsr(true)) ||
        (partial && (!Send(0x03, {0x20}) || !Send(0xE1, {0x02}))) ||
        !Send(0x04) || !WaitIdle(1000)) {
      return false;
    }
    const auto start = static_cast<std::uint16_t>(120 + top);
    const auto end = static_cast<std::uint16_t>(119 + bottom);
    if ((partial && (!Send(0x91) ||
                     (!Is8179() && !Send(0x90, {0, 0, 0x03, 0x1F, High(start), Low(start),
                                                High(end), Low(end), 0x01})))) ||
        (!Is8179() && !SendPsr(true)) || !Send(0x12) || !WaitIdle(4500, true) ||
        (partial && !Send(0x92)) || (Is8179() && !Send(0x50, {0xA9, 0x07}))) {
      return false;
    }
    return Plane(0x10, 0, height) && Send(0x02) && WaitIdle(1000);
  }

  static std::uint8_t High(std::uint16_t value) { return static_cast<std::uint8_t>(value >> 8); }
  static std::uint8_t Low(std::uint16_t value) { return static_cast<std::uint8_t>(value); }

  Controller controller_{};
  spi_device_handle_t device_{};
  bool bus_ready_{};
  bool outstanding_{};
};

const char* LinkText(Link link) {
  switch (link) {
    case Link::kStarting: return "STARTING";
    case Link::kLocked: return "LOCKED";
    case Link::kConnecting: return "CONNECTING";
    case Link::kAuthenticated: return "AUTHENTICATED";
    case Link::kFault: return "FAULT";
  }
  return "UNKNOWN";
}

const char* ResultText(protocol::ResultCode result) {
  switch (result) {
    case protocol::ResultCode::kEmitted: return "EMITTED";
    case protocol::ResultCode::kAborted: return "ABORTED";
    case protocol::ResultCode::kRejected: return "REJECTED";
    case protocol::ResultCode::kUnknown: return "UNCERTAIN";
    default: return "NONE";
  }
}

const char* ExitText(const Screen& screen) {
  switch (screen.exit) {
    case ExitState::kWaiting: return "RELEASING USB INPUT";
    case ExitState::kConfirmed:
    case ExitState::kOffline: return "USB INPUT SAFE";
    case ExitState::kUnconfirmed:
    case ExitState::kTimeout: return "UNPLUG USB - RELEASE UNCERTAIN";
    case ExitState::kUsbError: return "USB HANDOFF FAILED - RESET";
    case ExitState::kPanelError: return "DISPLAY HANDOFF FAILED - RESET";
    default: return "HOLD BACK TO RETURN TO READER";
  }
}

const char* StoreText(StoreStatus status) {
  switch (status) {
    case StoreStatus::kMissing: return "STORES MISSING";
    case StoreStatus::kInvalid: return "STORES INVALID";
    case StoreStatus::kOverlap: return "STORES OVERLAP";
    case StoreStatus::kNvsError: return "PRIVATE NVS ERROR";
    case StoreStatus::kReady: return "";
  }
  return "";
}

status::display_layout::Glyph Glyph(const char character) {
  switch (character) {
    case 'e': return {0, 0, 14, 17, 31, 16, 14};
    case 'y': return {0, 0, 17, 17, 15, 1, 14};
    case 'f': return {6, 9, 8, 28, 8, 8, 8};
    case 'r': return {0, 0, 22, 25, 16, 16, 16};
    default: return status::display_layout::GlyphRows(character);
  }
}

void Draw(int x, int y, int scale, const char* text, bool rotated) {
  for (; *text != '\0' && x + 5 * scale <= width; ++text, x += 6 * scale) {
    const auto glyph = Glyph(*text);
    for (int row = 0; row < 7 * scale; ++row) {
      const int y_pixel = rotated ? height - 1 - y - row : y + row;
      for (int column = 0; column < 5 * scale; ++column) {
        if ((glyph[row / scale] & (16U >> (column / scale))) == 0) continue;
        const int x_pixel = rotated ? width - 1 - x - column : x + column;
        frame[y_pixel * kRow + x_pixel / 8] &=
            static_cast<std::uint8_t>(~(0x80U >> (x_pixel % 8)));
      }
    }
  }
}

struct DisplayContext {
  Screen initial{};
  bool rotated{};
  void* hooks_context{};
  TakeScreen take{};
  EndRefresh end{};
};

void DisplayTask(void* raw_context) {
  const auto& context = *static_cast<const DisplayContext*>(raw_context);
  Panel panel;
  bool ready = panel.Initialize();
  if (!ready && !stop_requested.load()) health.Fail();
  bool partial = false;
  DisplayUpdates updates;
  updates.Publish(context.initial);
  while (ready && !stop_requested.load()) {
    Screen screen{};
    const bool paint = context.take != nullptr
                           ? context.take(context.hooks_context, updates, &screen)
                           : updates.Take(false, &screen);
    if (paint) {
      health.BeginPaint(NowMs());
      frame.fill(0xFF);
      Draw(36, 32, 7, "Keyferry", context.rotated);
      Draw(36, 115, 3, "LINK:", context.rotated);
      Draw(142, 115, 3, LinkText(screen.link), context.rotated);
      Draw(36, 154, 3, "INPUT:", context.rotated);
      Draw(160, 154, 3, screen.armed ? "ARMED" : "DISARMED", context.rotated);
      Draw(36, 193, 3, "LAST RESULT:", context.rotated);
      Draw(270, 193, 3, ResultText(screen.result), context.rotated);
      Draw(36, 232, 3, StoreText(screen.stores), context.rotated);
      Draw(36, 271, 3, ExitText(screen), context.rotated);
      Draw(36, 365, 3, "IF DISPLAY STALLS OR INPUT STICKS", context.rotated);
      Draw(36, 399, 3, "UNPLUG USB", context.rotated);
      ready = panel.Paint(partial, context.rotated);
      health.EndPaint(ready);
      partial = true;
      if (context.end != nullptr) context.end(context.hooks_context);
    }
    Delay(50);
  }
  if (!ready && !stop_requested.load()) ESP_LOGE(kTag, "panel unavailable");
  quiesced.store(panel.Stop());
  stopped.store(true);
  vTaskDelete(nullptr);
}

}  // namespace

bool StartDisplay(Screen initial, bool rotated, void* context, TakeScreen take, EndRefresh end) {
  static DisplayContext configuration;
  configuration = {initial, rotated, context, take, end};
  stop_requested.store(false);
  stopped.store(false);
  quiesced.store(false);
  if (health.Start(NowMs(), [] {
        return xTaskCreate(DisplayTask, "kf-x4-display", 4096, &configuration, 1, nullptr) ==
               pdPASS;
      })) {
    return true;
  }
  quiesced.store(true);
  stopped.store(true);
  return false;
}

bool DisplayReady() { return health.Ready(); }
bool DisplayFailed() { return health.Failed(NowMs()); }

bool StopDisplay() {
  stop_requested.store(true);
  if (!DisplayHealth::WaitForStop(NowMs, [] { Delay(10); },
                                  [] { return stopped.load(); })) {
    IsolatePanel();
    return false;
  }
  return quiesced.load();
}

}  // namespace keyferry::x4
