// Ties the dashboard logic to the device, and switches between the dashboard and Keyferry. The two
// never run together: changing over records the choice in RTC memory and restarts.
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <new>

#include "board.h"
#include "dashboard.h"
#include "esp_app_desc.h"
#include "esp_attr.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_rom_sys.h"
#include "esp_sleep.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "hal/usb_serial_jtag_ll.h"
#include "keyferry/note4.h"
#include "network.h"
#include "nvs_flash.h"
#include "panel.h"
#include "rom/rtc.h"
#include "screens.h"
#include "setup.h"
#include "update.h"
#include "voice.h"

namespace keyferry::note4 {
namespace {

constexpr char kTag[] = "note4";

#if defined(KEYFERRY_NOTE4_BRIDGE)
constexpr bool kHasKeyferry = true;
#else
constexpr bool kHasKeyferry = false;
#endif

// --- Dashboard or Keyferry -----------------------------------------------------------------------

// RTC memory keeps these through a restart; after power-up they are garbage, which the checks reject.
struct BootChoice {
  std::uint32_t magic;
  std::uint32_t check;   // ties the choice to this image
  std::uint32_t starts;  // of Keyferry, without a stable minute in between
};
RTC_NOINIT_ATTR BootChoice g_boot_choice;
RTC_NOINIT_ATTR std::uint32_t g_reset_cause;  // of a restart that was followed by a full one
RTC_NOINIT_ATTR struct {
  std::uint32_t magic;
  RungAlarms alarms;
} g_rung;
constexpr std::uint32_t kRungMagic = 0x4B465247;
constexpr std::uint32_t kKeyferryMagic = 0x4B464E34;
constexpr std::uint32_t kMaxStarts = 3;
constexpr std::int64_t kStableMs = 60000;

std::uint32_t ImageTag() {
  std::uint32_t tag = 0;
  std::memcpy(&tag, esp_app_get_description()->app_elf_sha256, sizeof(tag));
  return tag;
}

void ChooseKeyferry() { g_boot_choice = {kKeyferryMagic, ~ImageTag(), 0}; }

bool KeyferryChosen() {
  BootChoice& choice = g_boot_choice;
  if (!kHasKeyferry || choice.magic != kKeyferryMagic || choice.check != ~ImageTag() || choice.starts >= kMaxStarts) {
    choice = {};
    return false;
  }
  ++choice.starts;  // restarts inside Keyferry, its own or a crash, come back to it
  return true;
}

// A restart of only the CPU leaves the peripherals as they were; make it a full one.
void CompleteReset() {
  const auto cause = static_cast<std::uint32_t>(esp_rom_get_reset_reason(0));
  switch (cause) {
    case RESET_REASON_CPU0_SW:
    case RESET_REASON_CPU0_MWDT0:
    case RESET_REASON_CPU0_MWDT1:
    case RESET_REASON_CPU0_RTC_WDT:
      g_reset_cause = cause;
      esp_rom_software_reset_system();
      break;
    case RESET_REASON_CORE_SW:
      break;  // keep the cause recorded just before
    default:
      g_reset_cause = cause;
      break;
  }
}

// --- Dashboard -----------------------------------------------------------------------------------

struct Event {
  enum class Kind : std::uint8_t { kButton, kAnswer, kRing } kind;
  Button button;
  bool down;
  std::int64_t at_ms;  // kRing: for how long
  NetworkAnswer answer;
};

constexpr std::int64_t kPowerEveryMs = 2000;
constexpr std::int64_t kPowerEveryOnBatteryMs = 300000;  // and after every sleep
constexpr std::int64_t kPanelWarmMs = 10000;             // after a press

QueueHandle_t g_events = nullptr;
Dashboard* g_dashboard = nullptr;
std::uint8_t* g_decks[2] = {};
std::uint8_t* g_voice = nullptr;
std::size_t g_voice_bytes = 0;
char g_press[17] = "";
Power g_power;
char g_app[9];
bool g_updating = false;
std::int64_t g_ignore_before = 0;
std::atomic<std::int64_t> g_unplugged_until{0};  // only ever set by test builds
bool g_recording = false;
bool g_ringing = false;
bool g_hold_shown = false;  // the LED is on for a button that is down
std::int64_t g_warm_until = 0;
int g_polls = 0;
int g_wakes = 0;
struct {
  int full_ms, partial_ms, fast_ms, clock_ms, awake_ms;
} g_times;
bool g_drew_clock = false;  // or another small part, since the last sleep
EXT_RAM_BSS_ATTR Settings g_settings;

void OnButtonEdge(Button button, bool down, std::int64_t at_ms) {
  if (down) RingHush();  // a refresh may keep the dashboard from saying so
  Event event{};
  event.kind = Event::Kind::kButton;
  event.button = button;
  event.down = down;
  event.at_ms = at_ms;
  xQueueSend(g_events, &event, portMAX_DELAY);
}

void OnAnswer(const NetworkAnswer& answer) {
  Event event{};
  event.kind = Event::Kind::kAnswer;
  event.answer = answer;
  xQueueSend(g_events, &event, portMAX_DELAY);
}

void LocalTime(std::int64_t unix_seconds, const char* zone, int* hour, int* minute) {
  static char current[49] = "";
  if (std::strncmp(current, zone, sizeof(current) - 1) != 0) {
    std::snprintf(current, sizeof(current), "%s", zone);
    setenv("TZ", current, 1);
    tzset();
  }
  const auto seconds = static_cast<std::time_t>(unix_seconds);
  std::tm local{};
  localtime_r(&seconds, &local);
  *hour = local.tm_hour;
  *minute = local.tm_min;
}

void StatusText(char* text, std::size_t size) {
  const NetworkStatus network = ReadNetworkStatus();
  const std::int64_t contact = g_dashboard->last_contact_ms();
  char chip[12] = "unknown";
  if (int ahead = 0; ClockChipAhead(&ahead)) std::snprintf(chip, sizeof(chip), "%d", ahead);
  std::snprintf(
      text, size,
      "fw=%s app=%s update=%s power=%s battery_mv=%d battery_pct=%d wifi=%s rssi=%d contact_s=%lld "
      "time=%lld chip_ahead_s=%s up_s=%lld "
      "asleep_ms=%lld radio_ms=%lld polls=%d failures=%d joins=%d connects=%d full=%lu partial=%lu wakes=%d "
      "full_ms=%d partial_ms=%d fast_ms=%d clock_ms=%d tick_awake_ms=%d join_ms=%d connect_ms=%d answer_ms=%d panel_c=%d "
      "heap=%u heap_low=%u heap_block=%u psram=%u reset=%lu",
      esp_app_get_description()->version, g_app, UpdateStatus(), g_power.external ? "usb" : "battery",
      g_power.battery_mv, g_power.percent,
      network.connected ? "on" : "off", network.rssi, contact < 0 ? -1LL : (NowMs() - contact) / 1000LL,
      UnixMs() / 1000LL, chip, NowMs() / 1000LL, static_cast<long long>(AsleepMs()),
      static_cast<long long>(network.radio_ms), g_polls, network.failures, network.joins, network.connects,
      static_cast<unsigned long>(g_dashboard->full_refreshes()),
      static_cast<unsigned long>(g_dashboard->partial_refreshes()), g_wakes, g_times.full_ms, g_times.partial_ms,
      g_times.fast_ms, g_times.clock_ms, g_times.awake_ms, network.join_ms, network.connect_ms, network.answer_ms, PanelCelsius(),
      static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_INTERNAL)),
      static_cast<unsigned>(heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL)),
      static_cast<unsigned>(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL)),
      static_cast<unsigned>(heap_caps_get_free_size(MALLOC_CAP_SPIRAM)), static_cast<unsigned long>(g_reset_cause));
}

void SendRequest(const Step& step) {
  const Deck& deck = g_dashboard->deck();
  NetworkRequest request;
  request.kind = step.request;
  request.answer = deck.loaded() && deck.data() == g_decks[0] ? g_decks[1] : g_decks[0];
  if (step.request == RequestKind::kPoll) {
    ++g_polls;
    if (deck.loaded()) deck.IdHex(request.deck_id);
  } else if (step.request != RequestKind::kFirmware) {
    if (!step.repeat) {
      std::snprintf(g_press, sizeof(g_press), "%08lx%08lx", static_cast<unsigned long>(esp_random()),
                    static_cast<unsigned long>(esp_random()));
    }
    std::memcpy(request.press, g_press, sizeof(request.press));
    std::memcpy(request.token, g_dashboard->token(), sizeof(request.token));
    request.voice = g_voice;
    request.voice_bytes = g_voice_bytes;
  }
  char battery[32] = "";
  if (g_power.battery_mv > 0) {
    std::snprintf(battery, sizeof(battery), "mv=%d;pct=%d;", g_power.battery_mv, g_power.percent);
  }
  std::snprintf(request.report, sizeof(request.report),
                "deck=%d;fw=%s;app=%s;update=%s;%spower=%s;up=%lld;asleep=%lld;radio=%lld;wakes=%d;polls=%d;full=%lu;"
                "partial=%lu",
                kDeckRevision, esp_app_get_description()->version, g_app, UpdateStatus(), battery,
                g_power.external ? "usb" : "battery", NowMs() / 1000LL,
                AsleepMs() / 1000LL, ReadNetworkStatus().radio_ms / 1000LL, g_wakes, g_polls,
                static_cast<unsigned long>(g_dashboard->full_refreshes()),
                static_cast<unsigned long>(g_dashboard->partial_refreshes()));
  NetworkSend(request);
}

// The chip has nothing to do for most of a refresh, so on battery it sleeps meanwhile.
void WaitForPanel(std::int64_t until_ms) {
  if (g_power.external || g_recording || g_ringing || g_updating || NetworkBusy()) {
    vTaskDelay(1);
  } else {
    LightSleep(until_ms);
  }
}

void Draw(const Step& step) {
  const std::int64_t start = NowMs();
  const bool ok = step.full   ? PanelFull(g_dashboard->canvas())
                  : step.fast ? PanelFast(g_dashboard->shown(), g_dashboard->canvas())
                              : PanelPartial(g_dashboard->shown(), g_dashboard->canvas(), step.area);
  const std::int64_t end = NowMs();
  g_drew_clock = !step.full && !step.fast && step.area.height < kPanelHeight;
  (step.full      ? g_times.full_ms
   : step.fast    ? g_times.fast_ms
   : g_drew_clock ? g_times.clock_ms
                  : g_times.partial_ms) = static_cast<int>(end - start);
  g_dashboard->OnDrawn(ok, end);
}

void PullUpUsb(bool on) {
  usb_serial_jtag_pull_override_vals_t pulls{};
  pulls.dp_pu = on;
  usb_serial_jtag_ll_phy_enable_pull_override(&pulls);
}

void SamplePower(std::int64_t* next_ms) {
  g_power = ReadPower();
  if (const std::int64_t until = g_unplugged_until.load(); until > NowMs()) {
    g_power.external = false;
    g_power.powered_now = false;
  } else if (until > 0) {
    g_unplugged_until.store(0);
    PullUpUsb(true);
    usb_serial_jtag_ll_phy_disable_pull_override();
    usb_serial_jtag_ll_phy_enable_pad(true);
  }
  g_dashboard->OnPower(g_power.external, g_power.battery_mv, NowMs());
  NetworkSetExternal(g_power.external);
  *next_ms = NowMs() + (g_power.external ? kPowerEveryMs : kPowerEveryOnBatteryMs);
}

// On while holding the button longer will do something, and off as soon as it has.
void ShowHold() {
  const bool counts = g_dashboard->HoldCounts();
  if (counts != g_hold_shown && !g_recording) SetLed(counts);
  g_hold_shown = counts;
}

void Take(const Event& event) {
  if (event.kind == Event::Kind::kButton) {
    if (event.at_ms < g_ignore_before) return;
    g_dashboard->OnButton(event.button, event.down, event.at_ms);
    ShowHold();
    if (event.down) {
      PanelWarm();  // whatever the press means, the screen is likely to change
      g_warm_until = NowMs() + kPanelWarmMs;
    }
    return;
  }
  if (event.kind == Event::Kind::kRing) {
    g_dashboard->Ring(NowMs(), event.at_ms);
    return;
  }
  if (event.answer.unix_seconds > 0) SetUnixTime(event.answer.unix_seconds, event.answer.told_ms);
  g_dashboard->OnReply(event.answer.reply, event.answer.deck, {NowMs(), UnixMs()});
}

// The panel already says so. USB power keeps the device running whatever the latch does; then a press
// starts it again.
[[noreturn]] void PowerOff() {
  PanelRest();
  CutPower();
  while (!ButtonDown(Button::kUp) && !ButtonDown(Button::kDown) && !ButtonDown(Button::kOk)) {
    vTaskDelay(pdMS_TO_TICKS(50));
  }
  RestartBoard();
}

// The network task owns TLS. While it streams, drain button events without acting on them.
void Update(const Step& step, std::int64_t* next_power) {
  SamplePower(next_power);
  if (!StartUpdate(EnoughPower(g_power.powered_now, g_power.percent))) return;
  g_updating = true;
  PanelFull(g_dashboard->canvas());
  SendRequest(step);
  Event event{};
  do {
    xQueueReceive(g_events, &event, portMAX_DELAY);
  } while (event.kind != Event::Kind::kAnswer);
  if (event.answer.reply == Reply::kInstalled) {
    PanelRest();
    RestartBoard();
  }
  EndUpdate(event.answer.reply == Reply::kRefused);
  g_ignore_before = NowMs();
  g_updating = false;
}

bool Prepare(bool configured) {
  const auto allocate = [](std::size_t size) {
    return static_cast<std::uint8_t*>(heap_caps_malloc(size, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT));
  };
  void* const room = allocate(sizeof(Dashboard));
  g_decks[0] = allocate(kMaxDeckBytes);
  g_decks[1] = allocate(kMaxDeckBytes);
  g_voice = allocate(kMaxVoiceBytes);
  g_events = xQueueCreate(32, sizeof(Event));
  if (room == nullptr || g_decks[0] == nullptr || g_decks[1] == nullptr || g_voice == nullptr || g_events == nullptr) {
    return false;
  }
  if (g_rung.magic != kRungMagic) g_rung = {kRungMagic, {}};
  g_dashboard = new (room) Dashboard(LocalTime, &g_rung.alarms, configured, kHasKeyferry);
  g_dashboard->SetPending(PendingUpdate());
  const auto* sha = esp_app_get_description()->app_elf_sha256;
  std::snprintf(g_app, sizeof(g_app), "%02x%02x%02x%02x", sha[0], sha[1], sha[2], sha[3]);
  SerialHooks serial;
  serial.status = StatusText;
  serial.press = [](Button button, bool down) { OnButtonEdge(button, down, NowMs()); };
  serial.screen = [] { return g_dashboard->shown(); };
  serial.unplug = [](int seconds) {
    g_unplugged_until.store(NowMs() + seconds * 1000LL);
    PullUpUsb(false);  // so that the computer sees it go
    usb_serial_jtag_ll_phy_enable_pad(false);
  };
  serial.ring = [](int seconds) {
    Event event{};
    event.kind = Event::Kind::kRing;
    event.at_ms = seconds * 1000LL;
    xQueueSend(g_events, &event, portMAX_DELAY);
  };
  // Without this memory for what they hold, light sleep leaves the processors powered.
  if (esp_sleep_cpu_retention_init() != ESP_OK) ESP_LOGE(kTag, "sleep will use more power");
  return SerialStart(serial) && BoardInit(OnButtonEdge) && PanelInit(WaitForPanel);
}

[[noreturn]] void RunDashboard() {
  // Keyferry may have left the USB pins to the other controller; that choice survives a restart.
  usb_serial_jtag_ll_phy_enable_external(false);
  vTaskPrioritySet(nullptr, 6);  // above the network: a screen change must not wait for cryptography
  const bool configured = LoadSettings(&g_settings);
  if (!Prepare(configured)) {
    ESP_LOGE(kTag, "the dashboard could not start");
    if (PendingUpdate()) esp_restart();
    for (;;) vTaskDelay(portMAX_DELAY);  // USB keeps working, so it can be flashed again
  }
  ReadClockChip();
  std::int64_t next_power = 0;
  std::int64_t woke = 0;
  SamplePower(&next_power);
  if (configured && !NetworkStart(g_settings, OnAnswer)) ESP_LOGE(kTag, "the network could not start");

  for (;;) {
    // In this order, a button that was let go before `now` can't count as held: its release is among the
    // events, or still on its way, which `reported` tells.
    const std::int64_t now = NowMs();
    if (PendingUpdate()) {
      const Trial trial = CheckTrial(now, g_dashboard->deck().loaded());
      // Resetting an unconfirmed image makes the bootloader select the old slot.
      if (trial == Trial::kRollBack || (trial == Trial::kConfirm && !ConfirmUpdate())) RestartBoard();
      g_dashboard->SetPending(PendingUpdate());
    }
    const bool reported = ButtonsReported();
    static Event event;
    while (xQueueReceive(g_events, &event, 0) == pdTRUE) Take(event);
    if (!reported && g_dashboard->HoldCounts()) {
      vTaskDelay(1);
      continue;
    }
    if (NowMs() >= next_power) SamplePower(&next_power);
    const Step step = g_dashboard->Next({now, UnixMs()});
    ShowHold();
    switch (step.kind) {
      case Step::Kind::kWait: {
        std::int64_t until = std::min(step.until_ms, next_power);
        if (PendingUpdate()) {
          until = std::min(until, g_dashboard->deck().loaded() ? kConfirmMs : kRollBackMs);
        }
        if (g_warm_until > NowMs()) {
          until = std::min(until, g_warm_until);
        } else {
          PanelRest();
        }
        if (!g_power.external && !g_ringing && !NetworkBusy() && uxQueueMessagesWaiting(g_events) == 0) {
          if (woke > 0 && g_drew_clock) g_times.awake_ms = static_cast<int>(NowMs() - woke);
          g_drew_clock = false;
          LightSleep(until);
          woke = NowMs();
          ++g_wakes;
          next_power = 0;  // the charger may be why it woke
          break;
        }
        woke = 0;
        if (!g_power.external) until = std::min(until, NowMs() + 200);  // until the radio is off
        const std::int64_t wait = std::max<std::int64_t>(until - NowMs(), 0);
        if (xQueueReceive(g_events, &event, pdMS_TO_TICKS(wait) + 1) == pdTRUE) Take(event);
        break;
      }
      case Step::Kind::kDraw:
        Draw(step);
        break;
      case Step::Kind::kRequest:
        SendRequest(step);
        break;
      case Step::Kind::kBlink:
        BlinkLed(3);
        break;
      case Step::Kind::kRecord:
        SetLed(true);  // at once; the panel takes a moment
        g_recording = VoiceStart(g_voice);
        if (!g_recording) ESP_LOGE(kTag, "recording could not start");
        NetworkExpect(g_recording);  // joining takes up to a few seconds, which pass while somebody speaks
        break;
      case Step::Kind::kStopRecording:
        g_voice_bytes = VoiceStop();
        g_recording = false;
        SetLed(false);
        NetworkExpect(false);
        g_dashboard->OnRecorded(g_voice_bytes > 0, NowMs());
        break;
      case Step::Kind::kRing:
        g_ringing = true;
        BlinkLed(1000);  // until it stops
        if (!RingStart()) ESP_LOGE(kTag, "the chime could not start");
        break;
      case Step::Kind::kStopRinging:
        RingStop();
        BlinkLed(0);
        g_ringing = false;
        break;
      case Step::Kind::kRefuseUpdate:
        StartUpdate(false);
        break;
      case Step::Kind::kUpdate:
        Update(step, &next_power);
        break;
      case Step::Kind::kKeyferry:
        ChooseKeyferry();
        [[fallthrough]];
      case Step::Kind::kRestart:
        PanelRest();
        RestartBoard();
      case Step::Kind::kPowerOff:
        if (PendingUpdate()) RestartBoard();
        PowerOff();
    }
  }
}

// --- Keyferry ------------------------------------------------------------------------------------

constexpr std::int64_t kLeaveHoldMs = 1500;
#if defined(KEYFERRY_NOTE4_TEST)
constexpr std::int64_t kUnusedMs = 60000;
#else
constexpr std::int64_t kUnusedMs = 30 * 60000;  // without a controller, before the dashboard returns
#endif
constexpr std::int64_t kStatusEveryMs = 5000;  // the panel is slow, and the text changes often
constexpr int kPartialsBeforeFull = 20;

KeyferryHooks g_hooks;
std::uint8_t* g_pictures = nullptr;  // what the panel shows, then the next one
std::atomic<std::int64_t> g_ok_since{-1};

// Leaving works even when the panel does not: the watch task never waits for a refresh.
[[noreturn]] void LeaveTask(void*) {
  std::int64_t used = NowMs();
  for (bool leaving = false;;) {
    if (g_hooks.in_use(g_hooks.context)) used = NowMs();
    const std::int64_t since = g_ok_since.load();
    const bool asked = since >= 0 && NowMs() - since >= kLeaveHoldMs;
    if (!leaving && (asked || NowMs() - used >= kUnusedMs)) {
      leaving = g_hooks.begin_leave(g_hooks.context, !asked);
      if (!leaving) {  // busy: hold again
        g_ok_since.store(-1);
        used = NowMs();
      }
    }
    if (leaving && g_hooks.neutral_confirmed(g_hooks.context)) {
      g_boot_choice = {};
      RestartBoard();
    }
    if (NowMs() >= kStableMs) g_boot_choice.starts = 0;
    vTaskDelay(pdMS_TO_TICKS(20) + 1);
  }
}

[[noreturn]] void KeyferryScreenTask(void*) {
  const bool panel = g_pictures != nullptr && PanelInit([](std::int64_t) { vTaskDelay(1); });
  int partials = kPartialsBeforeFull;  // what the panel shows is not known yet
  for (;;) {
    if (panel) {
      static char text[256];
      text[0] = '\0';
      g_hooks.status(g_hooks.context, text, sizeof(text));
      text[sizeof(text) - 1] = '\0';
      std::uint8_t* const shown = g_pictures;
      std::uint8_t* const next = g_pictures + kPictureBytes;
      DrawKeyferryScreen(text, next);
      if (partials >= kPartialsBeforeFull || std::memcmp(shown, next, kPictureBytes) != 0) {
        const bool full = partials >= kPartialsBeforeFull;
        const bool drawn = full ? PanelFull(next) : PanelPartial(shown, next, kWholePanel);
        partials = !drawn ? kPartialsBeforeFull : full ? 0 : partials + 1;
        std::memcpy(shown, next, kPictureBytes);
      }
    }
    vTaskDelay(pdMS_TO_TICKS(kStatusEveryMs));
  }
}

}  // namespace

void RunDashboardUnlessKeyferry() {
  CompleteReset();
  const esp_err_t nvs = nvs_flash_init();  // never erases: Keyferry keeps its identity there
  CheckUpdateBoot();
  if (PendingUpdate()) g_boot_choice = {};
  if (KeyferryChosen()) return;
  if (nvs != ESP_OK) ESP_LOGE(kTag, "stored settings are unavailable");
  RunDashboard();
}

void StartKeyferryScreen(const KeyferryHooks& hooks) {
  g_hooks = hooks;
  const ButtonHandler handler = [](Button button, bool down, std::int64_t at_ms) {
    if (button == Button::kOk) g_ok_since.store(down ? at_ms : -1);
  };
  if (!BoardInit(handler) || xTaskCreate(LeaveTask, "leave", 3072, nullptr, 4, nullptr) != pdPASS) {
    // Without a way back the bridge must not stay: stop its input, and restart into the dashboard.
    ESP_LOGE(kTag, "the buttons could not start");
    hooks.begin_leave(hooks.context, false);
    g_boot_choice = {};
    while (!hooks.neutral_confirmed(hooks.context)) vTaskDelay(pdMS_TO_TICKS(20) + 1);
    RestartBoard();
  }
  g_pictures = static_cast<std::uint8_t*>(heap_caps_calloc(2, kPictureBytes, MALLOC_CAP_SPIRAM));
  xTaskCreate(KeyferryScreenTask, "screen", 4096, nullptr, 2, nullptr);
#if defined(KEYFERRY_NOTE4_TEST)
  SerialHooks serial;
  serial.status = [](char* text, std::size_t size) { std::snprintf(text, size, "keyferry"); };
  serial.press = [](Button button, bool down) {
    if (button == Button::kOk) g_ok_since.store(down ? NowMs() : -1);
  };
  serial.screen = [] { return static_cast<const std::uint8_t*>(g_pictures); };
  SerialStart(serial);
#endif
}

}  // namespace keyferry::note4
