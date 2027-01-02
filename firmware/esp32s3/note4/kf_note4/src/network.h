// Wi-Fi and the one HTTPS connection to the host. Its task handles one request at a time, and is the
// only one that touches the radio: on battery it switches it off once the request is done.
#pragma once

#include <cstddef>
#include <cstdint>

#include "dashboard.h"
#include "deck.h"
#include "settings.h"

namespace keyferry::note4 {

struct NetworkRequest {
  RequestKind kind = RequestKind::kPoll;
  char deck_id[17] = {};           // kPoll: the deck in use, empty when there is none
  std::uint8_t token[kTokenBytes] = {};  // kAct and kVoice
  char press[17] = {};             // the same for each repeat of one press
  const std::uint8_t* voice = nullptr;
  std::size_t voice_bytes = 0;
  std::uint8_t* answer = nullptr;  // room for kMaxDeckBytes, left alone until the next request
  char report[288] = {};           // for X-Device
};

struct NetworkAnswer {
  Reply reply = Reply::kNoAnswer;
  Deck deck;
  std::int64_t unix_seconds = 0;  // 0 = not told
  std::int64_t told_ms = 0;       // when that was
};

// Called from the network task. `settings` must stay in place.
using AnswerHandler = void (*)(const NetworkAnswer& answer);
bool NetworkStart(const Settings& settings, AnswerHandler handler);
void NetworkSend(const NetworkRequest& request);
// A request will follow soon: joins Wi-Fi and connects to the host now. That stays until a while after `soon` is false.
void NetworkExpect(bool soon);
// On external power the radio stays on and the connection stays open.
void NetworkSetExternal(bool external);
bool NetworkBusy();  // the radio is on or about to be

struct NetworkStatus {
  bool connected;
  int rssi;  // 0 = unknown
  // Milliseconds of the latest: joining Wi-Fi until there is an address, connecting to the host
  // (TCP and TLS), and the host's answer to a request.
  int join_ms;
  int connect_ms;
  int answer_ms;
  int joins;
  int connects;
  int failures;
  std::int64_t radio_ms;  // on, in total since start
};
NetworkStatus ReadNetworkStatus();

}  // namespace keyferry::note4
