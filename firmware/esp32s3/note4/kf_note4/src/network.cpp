#include "network.h"

#include <sys/socket.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <limits>

#include "board.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_tls.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "lwip/netdb.h"
#include "mbedtls/ssl_ciphersuites.h"
#include "setup.h"
#include "update.h"

namespace keyferry::note4 {
namespace {

constexpr char kTag[] = "network";
constexpr int kCipherSuites[] = {MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, 0};
constexpr int kConnectTimeoutMs = 6000;
constexpr std::int64_t kAnswerMs = 10000;
constexpr std::int64_t kVoiceAnswerMs = 30000;
constexpr std::int64_t kBodyMs = 20000;
constexpr std::int64_t kKeepMs = 25000;          // the host closes an idle connection after 30 s
constexpr std::int64_t kLingerMs = 15000;        // on battery, after a decision: another may follow
constexpr int kKnownAccessPointMs = 4000;
constexpr int kJoinMs = 10000;
constexpr EventBits_t kOnline = BIT0;
constexpr EventBits_t kOffline = BIT1;

const Settings* g_settings = nullptr;
AnswerHandler g_handler = nullptr;
QueueHandle_t g_requests = nullptr;
EventGroupHandle_t g_events = nullptr;
std::atomic<bool> g_external{true};
std::atomic<bool> g_radio{false};
std::atomic<std::int64_t> g_expected_until{0};  // another request may come until then
std::atomic<bool> g_preparing{false};           // the connection for that one
std::atomic<int> g_pending{0};  // requests whose answer is not delivered yet
bool g_running = false;
std::atomic<int> g_disconnect_reason{0};
std::atomic<int> g_join_ms{0}, g_connect_ms{0}, g_answer_ms{0}, g_joins{0}, g_connects{0}, g_failures{0};
std::atomic<std::int64_t> g_radio_since{0}, g_radio_ms{0};  // while it is on, and in total before that

// The network task's own state.
int g_network = 0;  // the one to try first
struct {
  bool known = false;
  std::uint8_t bssid[6];
  std::uint8_t channel;
} g_access_points[kMaxNetworks];
char g_address[16] = "";  // the last one where the host answered
esp_tls_t* g_tls = nullptr;
// From the latest connection. Resuming it spares the next one most of the handshake. It is only in RAM, and
// only a host that proved itself has the other half.
esp_tls_client_session_t* g_session = nullptr;
std::int64_t g_used_ms = 0;  // when the connection was last used

// --- Wi-Fi ---------------------------------------------------------------------------------------

void OnEvent(void*, esp_event_base_t base, std::int32_t id, void* data) {
  if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
    g_disconnect_reason.store(static_cast<const wifi_event_sta_disconnected_t*>(data)->reason);
    xEventGroupClearBits(g_events, kOnline);
    xEventGroupSetBits(g_events, kOffline);
  } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
    xEventGroupSetBits(g_events, kOnline);
  }
}

bool Online() { return (xEventGroupGetBits(g_events) & kOnline) != 0; }

bool StartWifi() {
  if (esp_netif_init() != ESP_OK || esp_event_loop_create_default() != ESP_OK ||
      esp_netif_create_default_wifi_sta() == nullptr) {
    return false;
  }
  wifi_init_config_t config = WIFI_INIT_CONFIG_DEFAULT();
  return esp_wifi_init(&config) == ESP_OK && esp_wifi_set_storage(WIFI_STORAGE_RAM) == ESP_OK &&
         esp_wifi_set_mode(WIFI_MODE_STA) == ESP_OK &&
         esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, OnEvent, nullptr) == ESP_OK &&
         esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, OnEvent, nullptr) == ESP_OK;
}

void LeaveWifi() {
  xEventGroupClearBits(g_events, kOnline | kOffline);
  if (esp_wifi_disconnect() == ESP_OK) {
    // Its event must not be taken for the end of the next attempt.
    xEventGroupWaitBits(g_events, kOffline, pdFALSE, pdFALSE, pdMS_TO_TICKS(300));
  }
}

bool JoinOne(int index, bool known_access_point, int timeout_ms) {
  const Settings::Network& network = g_settings->networks[index];
  wifi_config_t config{};
  std::memcpy(config.sta.ssid, network.name, std::min(std::strlen(network.name), sizeof(config.sta.ssid)));
  std::memcpy(config.sta.password, network.password,
              std::min(std::strlen(network.password), sizeof(config.sta.password)));
  // An impostor without encryption must not be joined with the same name.
  config.sta.threshold.authmode = network.password[0] != '\0' ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
  config.sta.pmf_cfg.capable = true;
  config.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
  config.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
  if (known_access_point) {
    config.sta.scan_method = WIFI_FAST_SCAN;
    config.sta.bssid_set = true;
    std::memcpy(config.sta.bssid, g_access_points[index].bssid, sizeof(config.sta.bssid));
    config.sta.channel = g_access_points[index].channel;
  }
  xEventGroupClearBits(g_events, kOnline | kOffline);
  if (esp_wifi_set_config(WIFI_IF_STA, &config) != ESP_OK || esp_wifi_connect() != ESP_OK) return false;
  const EventBits_t bits =
      xEventGroupWaitBits(g_events, kOnline | kOffline, pdFALSE, pdFALSE, pdMS_TO_TICKS(timeout_ms));
  if ((bits & kOnline) != 0) return true;
  if ((bits & kOffline) == 0) LeaveWifi();
  return false;
}

bool Join() {
  const std::int64_t start = NowMs();
  if (!g_radio.load()) {
    if (esp_wifi_start() != ESP_OK) return false;
    g_radio_since.store(NowMs());
    g_radio.store(true);
  }
  for (int i = 0; i < g_settings->network_count; ++i) {
    const int index = (g_network + i) % g_settings->network_count;
    bool joined = g_access_points[index].known && JoinOne(index, true, kKnownAccessPointMs);
    if (!joined) {
      g_access_points[index].known = false;
      joined = JoinOne(index, false, kJoinMs);
    }
    // Access points sometimes drop the first attempt; one that is not there will not be there now.
    const int reason = g_disconnect_reason.load();
    if (!joined && reason < WIFI_REASON_NO_AP_FOUND) joined = JoinOne(index, false, kJoinMs);
    if (!joined) continue;
    g_network = index;
    wifi_ap_record_t record{};
    if (esp_wifi_sta_get_ap_info(&record) == ESP_OK) {
      g_access_points[index].known = true;
      g_access_points[index].channel = record.primary;
      std::memcpy(g_access_points[index].bssid, record.bssid, sizeof(record.bssid));
    }
    g_join_ms.store(static_cast<int>(NowMs() - start));
    g_joins.fetch_add(1);
    return true;
  }
  ESP_LOGW(kTag, "no Wi-Fi (reason %d)", g_disconnect_reason.load());
  return false;
}

// --- Connection ----------------------------------------------------------------------------------

void Disconnect() {
  if (g_tls != nullptr) esp_tls_conn_destroy(g_tls);
  g_tls = nullptr;
}

void KeepSession(esp_tls_client_session_t* session) {
  esp_tls_free_client_session(g_session);
  g_session = session;
}

int Socket() {
  int fd = -1;
  return g_tls != nullptr && esp_tls_get_conn_sockfd(g_tls, &fd) == ESP_OK ? fd : -1;
}

// An idle connection has nothing to say; anything readable is the host closing it.
bool ConnectionUsable() {
  const int fd = Socket();
  if (fd < 0 || NowMs() - g_used_ms > kKeepMs) return false;
  std::uint8_t byte;
  return recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
}

// Whatever the address, the host must prove that it holds the one certificate, under its name.
bool ConnectTo(const char* address) {
  const std::int64_t start = NowMs();
  esp_tls_cfg_t config{};
  config.cacert_buf = g_settings->certificate;
  config.cacert_bytes = g_settings->certificate_bytes;
  config.common_name = g_settings->tls_name;
  config.timeout_ms = kConnectTimeoutMs;
  config.ciphersuites_list = kCipherSuites;
  config.tls_version = ESP_TLS_VER_TLS_1_2;
  config.client_session = g_session;
  g_tls = esp_tls_init();
  if (g_tls == nullptr) return false;
  if (esp_tls_conn_new_sync(address, static_cast<int>(std::strlen(address)), g_settings->port, &config, g_tls) != 1) {
    Disconnect();
    KeepSession(nullptr);  // in case that was why
    return false;
  }
  KeepSession(esp_tls_get_client_session(g_tls));
  const int on = 1;
  setsockopt(Socket(), IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
  g_used_ms = NowMs();
  g_connect_ms.store(static_cast<int>(g_used_ms - start));
  g_connects.fetch_add(1);
  return true;
}

bool Resolve(const char* host, char out[16]) {
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* found = nullptr;
  if (getaddrinfo(host, nullptr, &hints, &found) != 0 || found == nullptr) return false;
  inet_ntoa_r(reinterpret_cast<const sockaddr_in*>(found->ai_addr)->sin_addr, out, 16);
  freeaddrinfo(found);
  return true;
}

bool Connect() {
  Disconnect();
  char tried[1 + kMaxHosts][16] = {};
  std::strcpy(tried[0], g_address);
  if (g_address[0] != '\0' && ConnectTo(g_address)) return true;
  for (int i = 0; i < g_settings->host_count; ++i) {
    char* const address = tried[1 + i];
    if (!Resolve(g_settings->hosts[i], address)) {
      address[0] = '\0';
      continue;
    }
    bool again = false;
    for (int j = 0; j <= i; ++j) again = again || std::strcmp(address, tried[j]) == 0;
    if (again || !ConnectTo(address)) continue;
    std::strcpy(g_address, address);
    SaveAddress(g_address);
    return true;
  }
  return false;
}

// --- HTTP ----------------------------------------------------------------------------------------

bool Write(const void* data, std::size_t size) {
  const auto* bytes = static_cast<const std::uint8_t*>(data);
  while (size > 0) {
    const ssize_t wrote = esp_tls_conn_write(g_tls, bytes, size);
    if (wrote <= 0) return false;
    bytes += wrote;
    size -= static_cast<std::size_t>(wrote);
  }
  return true;
}

// At least one byte, or 0 when the connection is over or the deadline has passed.
std::size_t Read(void* data, std::size_t room, std::int64_t deadline_ms) {
  const std::int64_t left = deadline_ms - NowMs();
  if (left <= 0) return 0;
  const timeval wait{static_cast<std::time_t>(left / 1000), static_cast<suseconds_t>(left % 1000 * 1000)};
  setsockopt(Socket(), SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof(wait));
  const ssize_t got = esp_tls_conn_read(g_tls, data, room);
  return got > 0 ? static_cast<std::size_t>(got) : 0;
}

int ReadRssi() {
  int rssi = 0;
  return Online() && esp_wifi_sta_get_rssi(&rssi) == ESP_OK ? rssi : 0;
}

bool SendRequest(const NetworkRequest& request) {
  static char head[896];
  char token[2 * kTokenBytes + 1];
  for (std::size_t i = 0; i < kTokenBytes; ++i) std::snprintf(token + 2 * i, 3, "%02x", request.token[i]);
  char extra[192] = "";
  const char* line = "GET /v1/deck";
  std::size_t body_bytes = 0;
  const void* body = nullptr;
  switch (request.kind) {
    case RequestKind::kPoll:
      if (request.deck_id[0] != '\0') {
        std::snprintf(extra, sizeof(extra), "If-None-Match: \"%s\"\r\n", request.deck_id);
      }
      break;
    case RequestKind::kFirmware:
      line = "GET /v1/firmware";
      break;
    case RequestKind::kAct:
      line = "POST /v1/act";
      body = request.token;
      body_bytes = kTokenBytes;
      std::snprintf(extra, sizeof(extra),
                    "Content-Type: application/octet-stream\r\nContent-Length: %u\r\nX-Press: %s\r\n",
                    static_cast<unsigned>(body_bytes), request.press);
      break;
    case RequestKind::kVoice:
      line = "POST /v1/voice";
      body = request.voice;
      body_bytes = request.voice_bytes;
      std::snprintf(extra, sizeof(extra),
                    "Content-Type: audio/L16;rate=16000\r\nContent-Length: %u\r\nX-Press: %s\r\nX-Act: %s\r\n",
                    static_cast<unsigned>(body_bytes), request.press, token);
      break;
  }
  char rssi[16] = "";
  const int level = ReadRssi();
  if (level != 0) std::snprintf(rssi, sizeof(rssi), ";rssi=%d", level);
  const int length = std::snprintf(head, sizeof(head),
                                   "%s HTTP/1.1\r\nHost: %s\r\nAuthorization: Bearer %s\r\nX-Device: %s%s\r\n%s\r\n",
                                   line, g_settings->tls_name, g_settings->token, request.report, rssi, extra);
  return length > 0 && static_cast<std::size_t>(length) < sizeof(head) &&
         Write(head, static_cast<std::size_t>(length)) && Write(body, body_bytes);
}

Reply ReadAnswer(const NetworkRequest& request, NetworkAnswer* answer) {
  std::int64_t deadline = NowMs() + (request.kind == RequestKind::kVoice ? kVoiceAnswerMs : kAnswerMs);
  static char head[1024];
  std::size_t have = 0;
  const char* end = nullptr;
  while (end == nullptr) {
    const std::size_t got = Read(head + have, sizeof(head) - 1 - have, deadline);
    if (got == 0) return Reply::kNoAnswer;  // also when a head does not fit
    have += got;
    head[have] = '\0';
    end = std::strstr(head, "\r\n\r\n");
  }
  const std::size_t head_bytes = static_cast<std::size_t>(end - head) + 4;
  AnswerHead parsed;
  const bool understood = ParseAnswerHead(head, head_bytes, &parsed);
  if (understood && (parsed.status == 200 || parsed.status == 304)) {
    answer->unix_seconds = parsed.unix_seconds;
    answer->told_ms = NowMs();
  }
  if (understood && parsed.status == 304 && request.kind == RequestKind::kPoll && request.deck_id[0] != '\0') {
    if (parsed.close) Disconnect();
    return Reply::kUnchanged;
  }
  std::size_t at = have - head_bytes;
  const bool firmware = request.kind == RequestKind::kFirmware;
  if (!understood || parsed.status != 200 || (!firmware && parsed.body_bytes > kMaxDeckBytes) ||
      at > parsed.body_bytes) {
    ESP_LOGW(kTag, "answered with status %d", parsed.status);
    Disconnect();  // the rest of the answer is not worth reading
    return Reply::kRefused;
  }
  std::memcpy(request.answer, head + head_bytes, at);
  if (firmware) {
    const Reply result = InstallUpdate(request.answer, at, parsed.body_bytes, Read, NowMs() + 120000);
    Disconnect();
    return result;
  }
  deadline += kBodyMs;
  while (at < parsed.body_bytes) {
    const std::size_t got = Read(request.answer + at, parsed.body_bytes - at, deadline);
    if (got == 0) return Reply::kNoAnswer;
    at += got;
  }
  if (parsed.close) Disconnect();
  if (!answer->deck.Load(request.answer, parsed.body_bytes)) {
    ESP_LOGW(kTag, "the host sent a deck that breaks the rules");
    return Reply::kRefused;
  }
  return Reply::kDeck;
}

Reply Exchange(const NetworkRequest& request, NetworkAnswer* answer) {
  const std::int64_t start = NowMs();
  const Reply reply = SendRequest(request) ? ReadAnswer(request, answer) : Reply::kNoAnswer;
  g_used_ms = NowMs();
  if (reply == Reply::kNoAnswer) {
    Disconnect();
  } else {
    g_answer_ms.store(static_cast<int>(g_used_ms - start));
  }
  return reply;
}

// Gets a connection to the host. Returns false with what is in the way.
bool Ready(bool* reused, Reply* problem) {
  if (!Online()) Disconnect();
  if (!Online() && !Join()) {
    *problem = Reply::kNoWifi;
    return false;
  }
  *reused = ConnectionUsable();
  if (*reused || Connect()) return true;
  // With several networks, the host may be on another one.
  if (g_settings->network_count > 1) {
    g_network = (g_network + 1) % g_settings->network_count;
    LeaveWifi();
  }
  *problem = Reply::kNoAnswer;
  return false;
}

Reply Perform(const NetworkRequest& request, NetworkAnswer* answer) {
  bool reused = false;
  Reply problem = Reply::kNoAnswer;
  if (!Ready(&reused, &problem)) return problem;
  const Reply reply = Exchange(request, answer);
  // The host may have closed the old connection just as it was used. A decision is not repeated here:
  // the dashboard decides that.
  if (reply == Reply::kNoAnswer && reused && request.kind == RequestKind::kPoll && Connect()) {
    return Exchange(request, answer);
  }
  return reply;
}

bool Expected() { return NowMs() < g_expected_until.load(); }

void RadioOff() {
  Disconnect();
  LeaveWifi();
  esp_wifi_stop();
  g_radio_ms.fetch_add(NowMs() - g_radio_since.load());
  g_radio.store(false);
}

void NetworkTask(void*) {
  std::int64_t keep_until = 0;
  for (;;) {
    if (g_radio.load() && !g_external.load() && !Expected() && NowMs() >= keep_until) RadioOff();
    static NetworkRequest request;
    // While the radio is on, look now and then whether it should be.
    if (xQueueReceive(g_requests, &request, g_radio.load() ? pdMS_TO_TICKS(500) : portMAX_DELAY) != pdTRUE) continue;
    if (request.answer == nullptr) {  // only to be ready; if this fails, the request tries again
      bool reused = false;
      Reply problem = Reply::kNoAnswer;
      Ready(&reused, &problem);
      g_preparing.store(false);
      continue;
    }
    NetworkAnswer answer;
    esp_wifi_set_ps(WIFI_PS_NONE);  // sooner done, sooner off
    answer.reply = Perform(request, &answer);
    esp_wifi_set_ps(WIFI_PS_MIN_MODEM);
    if (answer.reply == Reply::kNoAnswer || answer.reply == Reply::kNoWifi) g_failures.fetch_add(1);
    // Keep the connection for a firmware request even on battery.
    const bool poll = request.kind == RequestKind::kPoll &&
                      !(answer.reply == Reply::kDeck && answer.deck.command() == Choice::kUpdate);
    keep_until = NowMs() + (poll ? 0 : kLingerMs);
    if (!g_external.load() && !Expected() && poll) RadioOff();
    g_handler(answer);
    g_pending.fetch_sub(1);
  }
}

}  // namespace

bool NetworkStart(const Settings& settings, AnswerHandler handler) {
  g_settings = &settings;
  g_handler = handler;
  LoadAddress(g_address);
  g_requests = xQueueCreate(2, sizeof(NetworkRequest));  // one to get ready, and the one that follows
  g_events = xEventGroupCreate();
  g_running = g_requests != nullptr && g_events != nullptr && StartWifi() &&
              xTaskCreate(NetworkTask, "network", 8192, nullptr, 5, nullptr) == pdPASS;
  return g_running;
}

void NetworkSend(const NetworkRequest& request) {
  if (!g_running) {
    NetworkAnswer answer;
    answer.reply = Reply::kNoWifi;
    g_handler(answer);
    return;
  }
  g_pending.fetch_add(1);
  xQueueSend(g_requests, &request, portMAX_DELAY);
}

void NetworkExpect(bool soon) {
  // A poll that began with the same press must not switch the radio off just before the request.
  g_expected_until.store(soon ? std::numeric_limits<std::int64_t>::max() : NowMs() + kLingerMs);
  // Once is enough, and a second one could fill the queue: then the request would block its sender.
  if (!soon || !g_running || g_preparing.exchange(true)) return;
  static const NetworkRequest kOnlyReady;
  xQueueSend(g_requests, &kOnlyReady, portMAX_DELAY);
}

void NetworkSetExternal(bool external) { g_external.store(external); }

bool NetworkBusy() { return g_radio.load() || g_preparing.load() || g_pending.load() > 0; }

NetworkStatus ReadNetworkStatus() {
  const bool connected = g_events != nullptr && Online();
  return {connected,           connected ? ReadRssi() : 0, g_join_ms.load(),  g_connect_ms.load(),
          g_answer_ms.load(),  g_joins.load(),             g_connects.load(), g_failures.load(),
          g_radio_ms.load() + (g_radio.load() ? NowMs() - g_radio_since.load() : 0)};
}

}  // namespace keyferry::note4
