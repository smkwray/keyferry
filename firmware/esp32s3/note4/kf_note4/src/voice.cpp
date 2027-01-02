#include "voice.h"

#include <algorithm>
#include <atomic>
#include <iterator>

#include "board.h"
#include "chime.h"
#include "driver/gpio.h"
#include "driver/i2s_std.h"
#include "esp_codec_dev.h"
#include "esp_codec_dev_defaults.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

namespace keyferry::note4 {
namespace {

constexpr char kTag[] = "voice";
constexpr int kSampleRate = 16000;
static_assert(kSampleRate == kChimeRate);
constexpr float kGainDb = 30.0f;
constexpr std::size_t kBlockBytes = 20 * 2 * kSampleRate / 1000;  // 20 ms
constexpr std::size_t kLeastBytes = 300 * 2 * kSampleRate / 1000;
constexpr std::size_t kThumpBytes = 200 * 2 * kSampleRate / 1000;  // the chip's input settling after power-up
// MCLK, BCLK, WS, data in, data out
constexpr gpio_num_t kPins[] = {GPIO_NUM_14, GPIO_NUM_15, GPIO_NUM_38, GPIO_NUM_16, GPIO_NUM_45};
constexpr int kSettleMs = 60;     // silence before the amplifier goes on, and before the first tone
constexpr int kBufferedMs = 100;  // at least what waits in the DMA buffers

std::uint8_t* g_buffer = nullptr;
std::atomic<std::size_t> g_bytes{0};
std::atomic<bool> g_stop{false};
SemaphoreHandle_t g_done = nullptr;
bool g_recording = false;            // a task runs that will give g_done
std::atomic<bool> g_ringing{false};  // the same

// Everything that one recording or ringing needs; the destructor puts it all away, also after a partial start.
class AudioChip {
 public:
  explicit AudioChip(bool speaker) : speaker_(speaker) {
    AudioPower(true);
    vTaskDelay(pdMS_TO_TICKS(20) + 1);
  }
  ~AudioChip() {
    if (device_ != nullptr) {
      esp_codec_dev_close(device_);
      esp_codec_dev_delete(device_);
    }
    if (codec_ != nullptr) audio_codec_delete_codec_if(codec_);
    if (gpio_ != nullptr) audio_codec_delete_gpio_if(gpio_);
    if (control_ != nullptr) audio_codec_delete_ctrl_if(control_);
    if (data_ != nullptr) audio_codec_delete_data_if(data_);
    if (channel_ != nullptr) {
      if (!open_) i2s_channel_disable(channel_);  // closing the device did it
      i2s_del_channel(channel_);
    }
    // No current into the unpowered chip.
    gpio_config_t pins{};
    for (const gpio_num_t pin : kPins) pins.pin_bit_mask |= 1ULL << pin;
    pins.mode = GPIO_MODE_DISABLE;
    gpio_config(&pins);
    AudioPower(false);
  }
  AudioChip(const AudioChip&) = delete;
  AudioChip& operator=(const AudioChip&) = delete;

  bool Start() {
    i2s_chan_config_t channel = I2S_CHANNEL_DEFAULT_CONFIG(I2S_NUM_0, I2S_ROLE_MASTER);
    if (!speaker_) channel.dma_desc_num = 16;  // 240 ms: Wi-Fi starts at the same time, and sound can't wait for it
    channel.auto_clear_after_cb = true;  // silence when nothing is written
    if (i2s_new_channel(&channel, speaker_ ? &channel_ : nullptr, speaker_ ? nullptr : &channel_) != ESP_OK) {
      return false;
    }
    i2s_std_config_t format{};
    format.clk_cfg = I2S_STD_CLK_DEFAULT_CONFIG(kSampleRate);
    format.slot_cfg = I2S_STD_PHILIPS_SLOT_DEFAULT_CONFIG(I2S_DATA_BIT_WIDTH_16BIT, I2S_SLOT_MODE_MONO);
    format.gpio_cfg.mclk = kPins[0];
    format.gpio_cfg.bclk = kPins[1];
    format.gpio_cfg.ws = kPins[2];
    format.gpio_cfg.dout = speaker_ ? kPins[4] : I2S_GPIO_UNUSED;
    format.gpio_cfg.din = speaker_ ? I2S_GPIO_UNUSED : kPins[3];
    if (i2s_channel_init_std_mode(channel_, &format) != ESP_OK || i2s_channel_enable(channel_) != ESP_OK) return false;

    audio_codec_i2s_cfg_t i2s{};
    i2s.port = I2S_NUM_0;
    (speaker_ ? i2s.tx_handle : i2s.rx_handle) = channel_;
    data_ = audio_codec_new_i2s_data(&i2s);
    audio_codec_i2c_cfg_t i2c{};
    i2c.port = I2C_NUM_0;
    i2c.addr = ES8311_CODEC_DEFAULT_ADDR;
    i2c.bus_handle = I2cBus();
    control_ = audio_codec_new_i2c_ctrl(&i2c);
    gpio_ = audio_codec_new_gpio();
    if (data_ == nullptr || control_ == nullptr || gpio_ == nullptr) return false;
    es8311_codec_cfg_t es8311{};
    es8311.ctrl_if = control_;
    es8311.gpio_if = gpio_;
    es8311.codec_mode = speaker_ ? ESP_CODEC_DEV_WORK_MODE_DAC : ESP_CODEC_DEV_WORK_MODE_ADC;
    es8311.pa_pin = -1;  // the amplifier goes on later than the driver would do it
    es8311.hw_gain.pa_voltage = es8311.hw_gain.codec_dac_voltage = 3.3f;  // full volume is 0 dB, not above
    es8311.use_mclk = true;
    codec_ = es8311_codec_new(&es8311);
    if (codec_ == nullptr) return false;
    esp_codec_dev_cfg_t config{};
    config.dev_type = speaker_ ? ESP_CODEC_DEV_TYPE_OUT : ESP_CODEC_DEV_TYPE_IN;
    config.codec_if = codec_;
    config.data_if = data_;
    device_ = esp_codec_dev_new(&config);
    if (device_ == nullptr) return false;
    esp_codec_dev_sample_info_t sample{};
    sample.sample_rate = kSampleRate;
    sample.channel = 1;
    sample.bits_per_sample = 16;
    open_ = esp_codec_dev_open(device_, &sample) == ESP_CODEC_DEV_OK;
    if (!open_) return false;
    return (speaker_ ? esp_codec_dev_set_out_vol(device_, 100) : esp_codec_dev_set_in_gain(device_, kGainDb)) ==
           ESP_CODEC_DEV_OK;
  }

  bool Read(std::uint8_t* block, std::size_t bytes) {
    return esp_codec_dev_read(device_, block, static_cast<int>(bytes)) == ESP_CODEC_DEV_OK;
  }
  bool Write(std::int16_t* block, std::size_t bytes) {
    return esp_codec_dev_write(device_, block, static_cast<int>(bytes)) == ESP_CODEC_DEV_OK;
  }

 private:
  const bool speaker_;
  i2s_chan_handle_t channel_ = nullptr;
  const audio_codec_data_if_t* data_ = nullptr;
  const audio_codec_ctrl_if_t* control_ = nullptr;
  const audio_codec_gpio_if_t* gpio_ = nullptr;
  const audio_codec_if_t* codec_ = nullptr;
  esp_codec_dev_handle_t device_ = nullptr;
  bool open_ = false;
};

void RecordTask(void*) {
  {
    AudioChip microphone(false);
    bool ok = microphone.Start();
    std::size_t at = 0;
    while (ok && !g_stop.load() && at + kBlockBytes <= kMaxVoiceBytes) {
      ok = microphone.Read(g_buffer + at, kBlockBytes);
      if (ok) at += kBlockBytes;
    }
    if (!ok) ESP_LOGE(kTag, "the audio chip did not deliver");
    std::fill_n(g_buffer, std::min(at, kThumpBytes), 0);
    // A live microphone is never exactly silent.
    const bool sound = std::any_of(g_buffer, g_buffer + at, [](std::uint8_t byte) { return byte != 0; });
    g_bytes.store(ok && sound && at >= kLeastBytes ? at : 0);
  }
  xSemaphoreGive(g_done);
  vTaskDelete(nullptr);
}

void RingTask(void*) {
  {
    AudioChip speaker(true);
    bool ok = speaker.Start();
    if (ok) {
      // The chip's output settles before the amplifier can be heard, and the amplifier goes off first.
      vTaskDelay(pdMS_TO_TICKS(kSettleMs) + 1);
      SpeakerPower(true);
      vTaskDelay(pdMS_TO_TICKS(kSettleMs) + 1);
      Chime chime;
      std::int16_t block[kBlockBytes / 2];
      for (bool last = false; ok && !last;) {
        last = g_stop.load();
        chime.Fill(block, std::size(block), last);
        ok = speaker.Write(block, sizeof(block));
      }
      vTaskDelay(pdMS_TO_TICKS(kBufferedMs) + 1);
      SpeakerPower(false);
      vTaskDelay(pdMS_TO_TICKS(10) + 1);
    }
    if (!ok) ESP_LOGE(kTag, "the speaker did not work");
  }
  xSemaphoreGive(g_done);
  vTaskDelete(nullptr);
}

bool StartTask(TaskFunction_t task, const char* name) {
  if (g_done == nullptr) g_done = xSemaphoreCreateBinary();
  g_stop.store(false);
  return g_done != nullptr && xTaskCreate(task, name, 4096, nullptr, 8, nullptr) == pdPASS;
}

void StopTask() {
  g_stop.store(true);
  xSemaphoreTake(g_done, portMAX_DELAY);
}

}  // namespace

bool VoiceStart(std::uint8_t* buffer) {
  if (buffer == nullptr) return false;
  g_buffer = buffer;
  g_bytes.store(0);
  g_recording = StartTask(RecordTask, "voice");
  return g_recording;
}

std::size_t VoiceStop() {
  if (!g_recording) return 0;
  g_recording = false;
  StopTask();
  return g_bytes.load();
}

bool RingStart() {
  g_ringing = StartTask(RingTask, "ring");
  return g_ringing;
}

void RingHush() {
  if (g_ringing) g_stop.store(true);
}

void RingStop() {
  if (g_ringing.exchange(false)) StopTask();
}

}  // namespace keyferry::note4
