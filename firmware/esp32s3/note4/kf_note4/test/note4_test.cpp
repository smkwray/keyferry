// Host tests for the NOTE4 dashboard: the deck parser, the settings record, the HTTP answer head and
// the state machine, all production code.
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <memory>
#include <random>
#include <string>
#include <utility>
#include <vector>

#include "chime.h"
#include "dashboard.h"
#include "deck.h"
#include "screens.h"
#include "settings.h"
#include "update.h"

using namespace keyferry::note4;

#define CHECK(condition) Check((condition), __LINE__, #condition)

namespace {

void Check(bool ok, int line, const char* text) {
  if (ok) return;
  std::printf("FAILED line %d: %s\n", line, text);
  std::exit(1);
}

using Bytes = std::vector<std::uint8_t>;

void Put(Bytes& out, std::uint32_t value, int bytes) {
  for (int i = 0; i < bytes; ++i) out.push_back(static_cast<std::uint8_t>(value >> (8 * i)));
}
void Poke(Bytes& out, std::size_t at, std::uint32_t value, int bytes) {
  for (int i = 0; i < bytes; ++i) out[at + i] = static_cast<std::uint8_t>(value >> (8 * i));
}

Bytes Pack(const Bytes& picture) {
  Bytes rows = picture;
  for (std::size_t i = rows.size(); i-- > static_cast<std::size_t>(kPanelStride);) rows[i] ^= rows[i - kPanelStride];
  Bytes out;
  for (std::size_t i = 0; i < rows.size();) {
    std::size_t run = 1;
    while (run < 128 && i + run < rows.size() && rows[i + run] == rows[i]) ++run;
    out.push_back(static_cast<std::uint8_t>(run > 1 ? 257 - run : 0));
    out.push_back(rows[i]);
    i += run;
  }
  return out;
}

struct FrameSpec {
  std::uint32_t key = 0;
  std::uint8_t fill = 0xFF;
  bool clock = false;
  int idle = 0;
  int idle_frame = 0;
  Binding tap[3] = {};
  Binding hold[3] = {};
  bool raw = false;
  std::uint32_t alarm = 0;
};

struct DeckSpec {
  std::uint8_t id = 1;
  std::vector<FrameSpec> frames;
  int actions = 2;
  int home = 0;
  int start = 0;
  int poll_usb = 10;
  int poll_battery = 300;
  std::uint32_t stale = 1200;
  std::uint32_t alert = 0;
  std::uint32_t command_number = 0;
  Choice command = Choice::kNothing;
  bool clock_24 = false;
  std::string zone = "UTC0";
};

constexpr int kPatches = 5;
constexpr Rect kPatchAreas[kPatches] = {
    {80, 120, 240, 60}, {80, 120, 240, 60}, {0, 270, 400, 30}, {80, 120, 240, 60}, {0, 0, 400, 300}};
constexpr std::uint8_t kPatchFill[kPatches] = {0x11, 0x22, 0x33, 0x44, 0x55};
constexpr Rect kClockArea{80, 40, 240, 80};
constexpr std::size_t kGlyphBytes = 10 * 6 * 70 + 2 * 40;

Bytes Picture(const FrameSpec& frame) {
  Bytes picture(kPictureBytes, frame.fill);
  for (int i = 0; i < 20; ++i) picture[12000 + i] = static_cast<std::uint8_t>(i * 7);
  return picture;
}

Bytes Encode(const DeckSpec& spec) {
  const std::size_t frames = spec.frames.size();
  const std::size_t tables = 96 + 36 * frames + 16 * static_cast<std::size_t>(spec.actions) + 16 * kPatches;
  Bytes table;
  Bytes blocks;
  const auto put = [](Bytes& out, std::size_t value, int bytes) { Put(out, static_cast<std::uint32_t>(value), bytes); };
  for (const FrameSpec& frame : spec.frames) {
    const Bytes picture = frame.raw ? Picture(frame) : Pack(Picture(frame));
    put(table, tables + blocks.size(), 4);
    put(table, picture.size(), 4);
    put(table, frame.key, 4);
    put(table, frame.raw ? 0 : 1, 1);
    put(table, frame.clock ? 1 : 0, 1);
    put(table, static_cast<std::size_t>(frame.idle), 2);
    put(table, static_cast<std::size_t>(frame.idle_frame), 1);
    put(table, 0, 3);
    for (const auto* set : {frame.tap, frame.hold}) {
      for (int i = 0; i < 3; ++i) {
        put(table, static_cast<std::size_t>(set[i].choice), 1);
        put(table, set[i].argument, 1);
      }
    }
    put(table, frame.alarm, 4);
    blocks.insert(blocks.end(), picture.begin(), picture.end());
  }
  for (int i = 0; i < spec.actions; ++i) table.insert(table.end(), 16, static_cast<std::uint8_t>(0xA0 + i));
  for (int i = 0; i < kPatches; ++i) {
    const Rect& area = kPatchAreas[i];
    const auto bytes = static_cast<std::size_t>(area.width / 8 * area.height);
    for (const int value : {area.x, area.y, area.width, area.height}) put(table, static_cast<std::size_t>(value), 2);
    put(table, tables + blocks.size(), 4);
    put(table, bytes, 4);
    blocks.insert(blocks.end(), bytes, kPatchFill[i]);
  }
  const std::size_t clock = tables + blocks.size();
  for (const int value : {kClockArea.x, kClockArea.y, kClockArea.width, kClockArea.height, 42, 70, 12, 40}) {
    put(blocks, static_cast<std::size_t>(value), 2);
  }
  put(blocks, spec.clock_24 ? 0 : 1, 1);
  put(blocks, 0, 3);
  for (const int x : {100, 150, 170, 220, 81, 130, 180, 200, 250}) {
    put(blocks, static_cast<std::size_t>(x), 2);
    put(blocks, 45, 2);
  }
  for (int digit = 0; digit < 10; ++digit) blocks.insert(blocks.end(), 6 * 70, static_cast<std::uint8_t>(digit));
  blocks.insert(blocks.end(), 2 * 40, std::uint8_t{0});

  Bytes out{'N', 'K', 'D', '1'};
  put(out, tables + blocks.size(), 4);
  out.insert(out.end(), 8, spec.id);
  for (const int value : {static_cast<int>(frames), spec.actions, kPatches, 0, spec.home, spec.start}) {
    put(out, static_cast<std::size_t>(value), 1);
  }
  put(out, static_cast<std::size_t>(spec.poll_usb), 2);
  put(out, static_cast<std::size_t>(spec.poll_battery), 2);
  put(out, 0, 2);
  put(out, spec.stale, 4);
  put(out, spec.alert, 4);
  put(out, clock, 4);
  Bytes zone(spec.zone.begin(), spec.zone.end());
  zone.resize(48);
  out.insert(out.end(), zone.begin(), zone.end());
  put(out, spec.command_number, 4);
  put(out, static_cast<std::size_t>(spec.command), 4);
  CHECK(out.size() == 96);
  out.insert(out.end(), table.begin(), table.end());
  CHECK(out.size() == tables);
  out.insert(out.end(), blocks.begin(), blocks.end());
  return out;
}

// Home with a clock, an item with a decision, and a page that records.
DeckSpec Sample() {
  DeckSpec spec;
  FrameSpec home;
  home.key = 100;
  home.fill = 0xF0;
  home.clock = true;
  home.tap[1] = {Choice::kShowFrame, 1};
  home.tap[2] = {Choice::kFetch, 0};
  home.hold[0] = {Choice::kKeyferry, 0};
  home.hold[1] = {Choice::kPowerOff, 0};
  FrameSpec item;
  item.key = 101;
  item.fill = 0xF1;
  item.idle = 60;
  item.tap[0] = {Choice::kShowFrame, 0};
  item.tap[1] = {Choice::kShowFrame, 2};
  item.hold[2] = {Choice::kAct, 0};
  FrameSpec voice = item;
  voice.key = 102;
  voice.fill = 0xF2;
  voice.tap[0] = {Choice::kShowFrame, 1};
  voice.tap[1] = {};
  voice.tap[2] = {Choice::kAct, 1};
  voice.hold[2] = {Choice::kRecord, 1};
  voice.raw = true;
  spec.frames = {home, item, voice};
  return spec;
}

// Loads from a block of exactly this size, so the address sanitizer sees any read past the end,
// and draws everything a loaded deck offers between guard bytes.
bool Loads(const Bytes& bytes) {
  const std::unique_ptr<std::uint8_t[]> copy(new std::uint8_t[bytes.size()]);
  std::copy(bytes.begin(), bytes.end(), copy.get());
  Deck deck;
  if (!deck.Load(copy.get(), bytes.size())) return false;
  constexpr std::size_t kGuard = 64;
  Bytes canvas(kPictureBytes + 2 * kGuard, 0xC3);
  std::uint8_t* const inside = canvas.data() + kGuard;
  for (int i = 0; i < copy[16]; ++i) {
    deck.DrawFrame(i, inside);
    if (!deck.shows_clock(i)) continue;
    for (int hour = -1; hour < 24; ++hour) deck.DrawClock(hour, 59, inside);
  }
  for (int i = 0; i < kPatches; ++i) {
    if (deck.has(static_cast<Patch>(i))) deck.Draw(static_cast<Patch>(i), inside);
  }
  const auto untouched = [](std::uint8_t byte) { return byte == 0xC3; };
  CHECK(std::all_of(canvas.begin(), canvas.begin() + kGuard, untouched));
  CHECK(std::all_of(canvas.end() - kGuard, canvas.end(), untouched));
  return true;
}

// --- Deck ----------------------------------------------------------------------------------------

void TestDeckDrawing() {
  const DeckSpec spec = Sample();
  const Bytes bytes = Encode(spec);
  Deck deck;
  CHECK(!deck.loaded());
  CHECK(deck.Load(bytes.data(), bytes.size()));
  Bytes canvas(kPictureBytes);
  for (int i = 0; i < 3; ++i) {
    deck.DrawFrame(i, canvas.data());
    CHECK(canvas == Picture(spec.frames[static_cast<std::size_t>(i)]));
  }
  char id[17];
  deck.IdHex(id);
  CHECK(std::strcmp(id, "0101010101010101") == 0);
  CHECK(deck.Find(102) == 2 && deck.Find(7) == -1);
  CHECK(deck.token(1)[15] == 0xA1);

  // Each digit's picture is its own value in every byte, so the 0 bits show which digit is where.
  const auto black = [&](int x, int y) { return (canvas[y * kPanelStride + x / 8] & (0x80 >> (x % 8))) == 0; };
  const auto digit_at = [&](int x) {
    int value = 0;
    for (int bit = 0; bit < 8; ++bit) value = value * 2 + !black(x + bit, 50);
    return value;
  };
  deck.DrawFrame(0, canvas.data());
  deck.DrawClock(21, 5, canvas.data());  // 9:05
  CHECK(digit_at(100) == 9 && digit_at(170) == 0 && digit_at(220) == 5);
  CHECK(black(150, 50) && black(161, 50) && !black(162, 50) && !black(81, 50));
  deck.DrawClock(0, 34, canvas.data());  // 12:34
  CHECK(digit_at(81) == 1 && digit_at(130) == 2 && digit_at(200) == 3 && digit_at(250) == 4);
  deck.DrawClock(-1, 0, canvas.data());
  CHECK(digit_at(100) == 0xFF && digit_at(200) == 0xFF);
  DeckSpec day = Sample();
  day.clock_24 = true;
  const Bytes day_bytes = Encode(day);
  CHECK(deck.Load(day_bytes.data(), day_bytes.size()));
  deck.DrawClock(9, 5, canvas.data());  // 09:05
  CHECK(digit_at(81) == 0 && digit_at(130) == 9 && digit_at(200) == 0 && digit_at(250) == 5);

  // Patches land on their rectangle only.
  deck.DrawFrame(1, canvas.data());
  deck.Draw(Patch::kBusy, canvas.data());
  CHECK(canvas[120 * kPanelStride + 10] == 0x11 && canvas[120 * kPanelStride + 9] == 0xF1);
  CHECK(canvas[179 * kPanelStride + 39] == 0x11 && canvas[180 * kPanelStride + 10] == 0xF1);
}

void TestDeckRejects() {
  const Bytes good = Encode(Sample());
  CHECK(Loads(good));
  const auto with = [&](std::size_t at, std::uint32_t value, int size) {
    Bytes bad = good;
    Poke(bad, at, value, size);
    return Loads(bad);
  };
  const auto total = static_cast<std::uint32_t>(good.size());
  const std::size_t frame1 = 96 + 36;
  const std::size_t patches = 96 + 3 * 36 + 2 * 16;
  const auto tables = static_cast<std::uint32_t>(patches + kPatches * 16);
  const auto clock = static_cast<std::uint32_t>(total - 56 - kGlyphBytes);

  CHECK(!with(0, 'X', 1));
  CHECK(!with(4, total - 1, 4) && !with(4, total + 1, 4));
  CHECK(!with(16, 0, 1) && !with(16, 97, 1) && !with(16, 4, 1));
  CHECK(!with(17, 161, 1) && !with(18, 9, 1) && !with(19, 1, 1));
  CHECK(!with(20, 3, 1) && !with(21, 3, 1) && !with(26, 1, 2));
  CHECK(with(88, 1, 4) && with(92, 5, 1) && with(92, 7, 1) && with(92, 8, 1));
  CHECK(!with(92, 2, 1) && !with(92, 6, 1) && !with(92, 9, 1) && !with(93, 1, 1) && !with(95, 1, 1));
  CHECK(!with(frame1 + 20, 8, 1) && !with(frame1 + 26, 8, 1));  // never a button binding
  CHECK(!with(36, tables - 1, 4) && !with(36, total - 10, 4) && !with(36, 0xFFFFFFFF, 4));
  CHECK(!with(36, 0, 4));                                      // a frame wants the clock
  CHECK(!with(40, ' ', 1));                                    // zone with a space
  CHECK(!with(87, 'x', 1) && !with(60, 'x', 1));               // zone with text after its end
  CHECK(!with(frame1, tables - 1, 4) && !with(frame1, total, 4) && !with(frame1, 0xFFFFFFF0, 4));
  CHECK(!with(frame1 + 4, 0, 4) && !with(frame1 + 4, 0xFFFFFFFF, 4) && !with(frame1 + 4, 3, 4));
  CHECK(!with(frame1 + 8, 100, 4));                            // a key used twice
  CHECK(!with(frame1 + 12, 2, 1) && !with(frame1 + 12, 0, 1) && !with(frame1 + 13, 2, 1));
  CHECK(!with(frame1 + 16, 3, 1) && !with(frame1 + 17, 1, 1));
  CHECK(with(frame1 + 32, 0xFFFFFFFF, 4));                     // an alarm may be at any time
  CHECK(!with(frame1 + 20, 7, 1));                             // unknown kind
  CHECK(!with(frame1 + 21, 3, 1));                             // frame out of range
  CHECK(!with(frame1 + 30, 2 | 2 << 8, 2));                    // action out of range
  CHECK(!with(frame1 + 20, 4 | 1 << 8, 2));                    // fetch takes no argument
  CHECK(!with(frame1 + 20, 3, 1) && with(frame1 + 30, 3, 1));  // recording needs a hold
  CHECK(!with(patches, 84, 2) && !with(patches + 4, 244, 2));  // not byte aligned
  CHECK(!with(patches, 168, 2) && !with(patches + 2, 241, 2));  // over the edge
  CHECK(!with(patches + 4, 0, 2) && !with(patches + 6, 0, 2) && !with(patches + 12, 1, 4));
  CHECK(!with(patches + 8, tables - 8, 4) && !with(patches + 8, total - 8, 4));
  CHECK(!with(clock, 84, 2) && !with(clock + 4, 400, 2) && !with(clock + 6, 300, 2));
  CHECK(!with(clock + 8, 0, 2) && !with(clock + 8, 65535, 2) && !with(clock + 10, 81, 2));
  CHECK(!with(clock + 12, 0, 2) && !with(clock + 14, 0, 2) && !with(clock + 16, 2, 1) && !with(clock + 19, 1, 1));
  CHECK(!with(clock + 20, 79, 2) && !with(clock + 20, 279, 2) && !with(clock + 54, 51, 2));
  CHECK(!with(clock + 12, 50, 2));                             // more glyph bytes than the deck holds
}

void TestPackBits() {
  const auto loads_with = [](const Bytes& packed) {
    Bytes deck = Encode(Sample());
    const auto at = static_cast<std::uint32_t>(deck.size());
    deck.insert(deck.end(), packed.begin(), packed.end());
    Poke(deck, 4, static_cast<std::uint32_t>(deck.size()), 4);
    Poke(deck, 96, at, 4);
    Poke(deck, 100, static_cast<std::uint32_t>(packed.size()), 4);
    return Loads(deck);
  };
  Bytes most;  // 15000 = 117 * 128 + 24
  for (int i = 0; i < 117; ++i) most.insert(most.end(), {std::uint8_t{129}, std::uint8_t{0}});
  const auto ending = [&](std::initializer_list<int> tail) {
    Bytes packed = most;
    for (const int byte : tail) packed.push_back(static_cast<std::uint8_t>(byte));
    return packed;
  };
  const Bytes exact = ending({257 - 24, 0});
  CHECK(loads_with(exact));
  Bytes literal = ending({23});
  literal.insert(literal.end(), 24, std::uint8_t{0});
  CHECK(loads_with(literal));
  CHECK(!loads_with(most));                           // too short
  CHECK(!loads_with(ending({257 - 25, 0})));          // too long
  CHECK(!loads_with(ending({257 - 24, 0, 0, 0})));    // more after the end
  CHECK(!loads_with(ending({257 - 24})));             // a run without its byte
  literal.pop_back();
  CHECK(!loads_with(literal));                        // literals cut short
  Bytes reserved = exact;
  reserved[0] = 128;
  CHECK(!loads_with(reserved));
}

void TestDeckFuzz() {
  DeckSpec small = Sample();
  for (FrameSpec& frame : small.frames) frame.raw = false;
  const Bytes good = Encode(small);
  for (std::size_t size = 0; size < good.size(); ++size) {
    Bytes cut(good.begin(), good.begin() + static_cast<std::ptrdiff_t>(size));
    CHECK(!Loads(cut));
    if (size < 8) continue;
    Poke(cut, 4, static_cast<std::uint32_t>(size), 4);  // also when the stated length agrees
    CHECK(!Loads(cut));
  }
  const std::size_t clock = good.size() - 56 - kGlyphBytes;
  const std::size_t tables = 96 + 3 * 36 + 2 * 16 + kPatches * 16;
  std::mt19937 random(4);
  int loaded = 0;
  for (int round = 0; round < 60000; ++round) {
    Bytes bad = good;
    for (int changes = 1 + static_cast<int>(random() % 4); changes > 0; --changes) {
      // Mostly in the header, tables and clock, where the structure is.
      const auto where = random() % 8;
      const std::size_t at = where == 0   ? random() % good.size()
                             : where <= 2 ? clock + random() % 56
                                          : random() % tables;
      bad[at] = static_cast<std::uint8_t>(random() % 2 == 0 ? random() : bad[at] + 1u);
    }
    loaded += Loads(bad);
  }
  CHECK(loaded > 0);  // harmless changes, such as a key or a token
}

// --- Settings and answers ------------------------------------------------------------------------

std::uint32_t Crc(const Bytes& data) {
  std::uint32_t crc = 0xFFFFFFFFu;
  for (const std::uint8_t byte : data) {
    crc ^= byte;
    for (int i = 0; i < 8; ++i) crc = (crc >> 1) ^ ((crc & 1) != 0 ? 0xEDB88320u : 0u);
  }
  return ~crc;
}

struct Record {
  std::vector<std::pair<std::string, std::string>> networks{{"example-network", "example-password"}, {"open", ""}};
  std::uint32_t port = 8443;
  std::vector<std::string> hosts{"example-host.local", "192.0.2.10"};
  std::string name = "dashboard.example.com";
  std::string token = "0123456789abcdef0123456789abcdef";
  std::size_t certificate = 400;

  Bytes Build() const {
    Bytes out{'K', 'F', 'D', '1'};
    const auto text = [&](const std::string& value) {
      out.push_back(static_cast<std::uint8_t>(value.size()));
      out.insert(out.end(), value.begin(), value.end());
    };
    out.push_back(static_cast<std::uint8_t>(networks.size()));
    for (const auto& network : networks) {
      text(network.first);
      text(network.second);
    }
    Put(out, port, 2);
    out.push_back(static_cast<std::uint8_t>(hosts.size()));
    for (const std::string& host : hosts) text(host);
    text(name);
    text(token);
    Put(out, static_cast<std::uint32_t>(certificate), 2);
    out.insert(out.end(), certificate, std::uint8_t{0x30});
    Put(out, Crc(out), 4);
    return out;
  }
};

void TestSettings() {
  const auto settings = std::make_unique<Settings>();
  const auto parses = [&](const Bytes& bytes) {
    const std::unique_ptr<std::uint8_t[]> copy(new std::uint8_t[bytes.size()]);
    std::copy(bytes.begin(), bytes.end(), copy.get());
    return ParseSettings(copy.get(), bytes.size(), settings.get());
  };
  const Bytes good = Record{}.Build();
  CHECK(parses(good));
  CHECK(settings->network_count == 2 && std::strcmp(settings->networks[0].password, "example-password") == 0);
  CHECK(settings->port == 8443 && settings->host_count == 2 && std::strcmp(settings->hosts[1], "192.0.2.10") == 0);
  CHECK(settings->certificate_bytes == 400 && settings->certificate[399] == 0x30);
  for (std::size_t size = 0; size < good.size(); ++size) {
    Bytes cut(good.begin(), good.begin() + static_cast<std::ptrdiff_t>(size));
    CHECK(!parses(cut));
    if (size + 4 == good.size()) continue;
    Put(cut, Crc(cut), 4);  // even with a matching checksum
    CHECK(!parses(cut));
  }
  const auto rejects = [&](auto change) {
    Record record;
    change(record);
    return !parses(record.Build());
  };
  CHECK(!rejects([](Record&) {}));
  CHECK(rejects([](Record& r) { r.networks.clear(); }));
  CHECK(rejects([](Record& r) { r.networks.assign(4, {"a", ""}); }));
  CHECK(rejects([](Record& r) { r.networks[0].first = ""; }));
  CHECK(rejects([](Record& r) { r.networks[0].first = std::string(33, 'a'); }));
  CHECK(rejects([](Record& r) { r.networks[0].second = "short"; }));
  CHECK(rejects([](Record& r) { r.networks[0].second = std::string(65, 'a'); }));
  CHECK(rejects([](Record& r) { r.port = 0; }));
  CHECK(rejects([](Record& r) { r.hosts[0] = "a b"; }));
  CHECK(rejects([](Record& r) { r.hosts.clear(); }));
  CHECK(rejects([](Record& r) { r.hosts.assign(4, "a"); }));
  CHECK(rejects([](Record& r) { r.name = ""; }));
  CHECK(rejects([](Record& r) { r.token = "short"; }));
  CHECK(rejects([](Record& r) { r.token[3] = '\n'; }));
  CHECK(rejects([](Record& r) { r.certificate = 0; }));
  CHECK(rejects([](Record& r) { r.certificate = kMaxCertificateBytes + 1; }));
}

void TestAnswerHead() {
  AnswerHead head;
  const auto parses = [&](const std::string& text) {
    const std::unique_ptr<char[]> copy(new char[text.size()]);
    std::copy(text.begin(), text.end(), copy.get());
    return ParseAnswerHead(copy.get(), text.size(), &head);
  };
  CHECK(parses("HTTP/1.1 200 OK\r\nContent-Length: 1234\r\nX-Time: 1800000000\r\nETag: \"ab\"\r\n\r\n"));
  CHECK(head.status == 200 && head.body_bytes == 1234 && head.unix_seconds == 1800000000 && !head.close);
  CHECK(parses("HTTP/1.1 304 Not Modified\r\nx-time:1800000000\r\nConnection: Close\r\n\r\n"));
  CHECK(head.status == 304 && head.body_bytes == 0 && head.close);
  CHECK(!parses("HTTP/1.1 200 OK\r\n\r\n"));
  CHECK(!parses("HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\n"));
  CHECK(!parses("HTTP/1.1 100 Continue\r\nContent-Length: 1\r\n\r\n"));
  CHECK(!parses("HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"));
  CHECK(!parses("HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n"));
  CHECK(!parses("HTTP/1.1 200 OK\r\nContent-Length: 9999999999999\r\n\r\n"));
  CHECK(!parses("HTTP/1.1 200 OK\r\nContent-Length: 4294967297\r\n\r\n"));
  CHECK(!parses("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"));
  CHECK(!parses("HTTP/1.1 200 OK\r\nbroken\r\nContent-Length: 1\r\n\r\n"));
  CHECK(!parses("HTTP/1.1 200 OK\r\nX-Time: soon\r\nContent-Length: 1\r\n\r\n"));
  const std::string good = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\nX-Time: 18\r\n\r\n";
  std::mt19937 random(7);
  for (int i = 0; i < 20000; ++i) {
    std::string bad = i % 2 == 0 ? good : good.substr(0, 1 + random() % good.size());
    for (int changes = static_cast<int>(random() % 3); changes >= 0; --changes) {
      bad[random() % bad.size()] = "\r\n: 9aZ"[random() % 8];
    }
    parses(bad);
  }
}

// --- State machine -------------------------------------------------------------------------------

void Utc(std::int64_t unix_seconds, const char*, int* hour, int* minute) {
  *hour = static_cast<int>(unix_seconds / 3600 % 24);
  *minute = static_cast<int>(unix_seconds / 60 % 60);
}

constexpr auto kWait = Step::Kind::kWait;
constexpr auto kRequest = Step::Kind::kRequest;
constexpr std::int64_t kFullMs = 1500;
constexpr std::int64_t kPartialMs = 500;
constexpr std::int64_t kFastMs = 300;

// Plays the device around the state machine: performs its steps, with refreshes that take time.
struct Bench {
  explicit Bench(bool configured = true, bool keyferry = true)
      : rung(std::make_unique<RungAlarms>()),
        dashboard(std::make_unique<Dashboard>(Utc, rung.get(), configured, keyferry)) {}

  Time Clock() const { return {now, unix_base == 0 ? 0 : unix_base + now}; }
  Step Ask() { return dashboard->Next(Clock()); }

  // Performs refreshes until something else is due: waiting, or a step the test must answer.
  Step Run() {
    for (int i = 0; i < 50; ++i) {
      const Step step = Ask();
      if (step.kind == Step::Kind::kRing) {
        CHECK(!ringing);
        ringing = true;
        rings.push_back({now, now});
        continue;
      }
      if (step.kind == Step::Kind::kStopRinging) {
        CHECK(ringing);
        ringing = false;
        rings.back().second = now;
        continue;
      }
      if (step.kind != Step::Kind::kDraw) {
        CHECK(!ringing || step.kind == kWait || step.kind == kRequest || step.kind == Step::Kind::kRefuseUpdate);
        return step;
      }
      draws.push_back(step);
      CHECK(!step.full || !step.fast);
      now += step.full ? kFullMs : step.fast ? kFastMs : kPartialMs;
      dashboard->OnDrawn(true, now);
      for (const Edge& edge : during_draw) dashboard->OnButton(edge.button, edge.down, edge.at);
      during_draw.clear();
    }
    CHECK(!"never waits");
    return {};
  }
  // Passes time until `end`, or until a step the test must answer.
  Step Until(std::int64_t end) {
    Step step = Run();
    while (step.kind == kWait && step.until_ms <= end) {
      CHECK(step.until_ms > now);
      now = step.until_ms;
      step = Run();
    }
    if (step.kind == kWait) now = std::max(now, end);
    return step;
  }
  Step For(std::int64_t length) { return Until(now + length); }
  // The same, with a host that has nothing new.
  Step Quietly(std::int64_t length) {
    const std::int64_t end = now + length;
    Step step = Until(end);
    while (step.kind == kRequest && step.request == RequestKind::kPoll) {
      Answer(Reply::kUnchanged);
      step = Until(std::max(end, now));
    }
    return step;
  }
  void Answer(Reply reply, const Bytes* bytes = nullptr) {
    Deck deck;
    if (bytes != nullptr) CHECK(deck.Load(bytes->data(), bytes->size()));
    dashboard->OnReply(reply, deck, Clock());
  }
  void Down(Button button) { dashboard->OnButton(button, true, now); }
  void Up(Button button) { dashboard->OnButton(button, false, now); }
  void Tap(Button button) {
    Down(button);
    now += 80;
    Up(button);
  }
  bool Shows(std::uint8_t fill) const { return dashboard->shown()[0] == fill; }
  std::uint8_t At(int x, int y) const { return dashboard->shown()[y * kPanelStride + x / 8]; }
  std::uint8_t Patched() const { return At(80, 120); }

  struct Edge {
    Button button;
    bool down;
    std::int64_t at;
  };
  std::unique_ptr<RungAlarms> rung;
  std::unique_ptr<Dashboard> dashboard;
  std::int64_t now = 0;
  std::int64_t unix_base = 0;
  std::vector<Step> draws;
  std::vector<std::pair<std::int64_t, std::int64_t>> rings;  // from and to
  bool ringing = false;
  std::vector<Edge> during_draw;
};

// Connected and showing the start frame for a second.
Bench Started(const Bytes& deck, bool keyferry = true, std::int64_t unix_base = 0) {
  Bench bench(true, keyferry);
  bench.unix_base = unix_base;
  CHECK(bench.Run().kind == kRequest);
  bench.now = 1500;
  bench.Answer(Reply::kDeck, &deck);
  CHECK(bench.Run().kind == kWait);
  CHECK(bench.draws.size() == 1 && bench.draws[0].full);
  bench.now += 1000;
  return bench;
}

// The same on the item, or with two taps on the page that records.
Bench OnItem(const Bytes& deck, int taps = 1) {
  Bench bench = Started(deck);
  for (int i = 0; i < taps; ++i) {
    bench.Tap(Button::kDown);
    bench.Run();
  }
  CHECK(bench.Shows(static_cast<std::uint8_t>(0xF0 + taps)));
  bench.Quietly(1000);
  return bench;
}

void TestStart() {
  const Bytes deck = Encode(Sample());
  Bench bench = Started(deck);
  CHECK(bench.Shows(0xF0));
  CHECK(bench.At(100, 50) == 0xFF);  // no valid time yet: the clock stays white

  // Nothing appears for six seconds; then what is going on, and the deck as soon as it comes.
  Bench slow;
  CHECK(slow.Run().kind == kRequest);
  CHECK(slow.Until(5999).kind == kWait && slow.draws.empty());
  CHECK(slow.Until(6000).kind == kWait && slow.draws.size() == 1 && slow.draws[0].full);
  slow.Answer(Reply::kNoWifi);
  CHECK(slow.Run().kind == kWait && slow.draws.size() == 2);
  CHECK(slow.For(2500).kind == kRequest && slow.draws.size() == 2);  // a retry does not flicker
  slow.Answer(Reply::kDeck, &deck);
  slow.Run();
  CHECK(slow.Shows(0xF0));

  // The screen that says so still leads to Keyferry and to power off.
  Bench unconfigured(false);
  CHECK(unconfigured.For(3600000).kind == kWait && unconfigured.draws.size() == 1);
  unconfigured.Down(Button::kUp);
  CHECK(unconfigured.For(1000).kind == Step::Kind::kKeyferry);
  unconfigured.Up(Button::kUp);
  unconfigured.Down(Button::kDown);
  CHECK(unconfigured.For(1000).kind == Step::Kind::kPowerOff);
}

void TestNavigation() {
  const Bytes deck = Encode(Sample());
  Bench bench = OnItem(deck);
  CHECK(!bench.draws.back().full && bench.draws.back().area.width == kPanelWidth);
  // Taps made while the panel is busy all count, one after the other.
  bench.Tap(Button::kDown);
  const std::int64_t t = bench.now;
  bench.during_draw = {{Button::kUp, true, t + 50},
                       {Button::kUp, false, t + 100},
                       {Button::kUp, true, t + 200},
                       {Button::kUp, false, t + 300}};
  bench.Run();
  CHECK(bench.Shows(0xF0));
  // Two buttons at once mean nothing.
  const std::size_t draws = bench.draws.size();
  bench.Quietly(1000);
  bench.Down(Button::kDown);
  bench.now += 10;
  bench.Down(Button::kUp);
  bench.now += 60;
  bench.Up(Button::kDown);
  bench.Up(Button::kUp);
  bench.Quietly(1000);
  CHECK(bench.Shows(0xF0) && bench.draws.size() == draws);
  // A button that can't be held for anything acts at once, and otherwise when it is let go.
  const auto presses = [&](Button button) {
    bench.Down(button);
    const bool pending = bench.dashboard->HoldCounts();
    bench.now += 80;
    bench.Run();
    return pending;
  };
  CHECK(presses(Button::kDown) && bench.Shows(0xF0));
  bench.Up(Button::kDown);
  bench.Run();
  CHECK(bench.Shows(0xF1) && bench.draws.back().fast);
  CHECK(!presses(Button::kDown) && bench.Shows(0xF2));
  bench.now += 2000;
  bench.Up(Button::kDown);
  CHECK(!presses(Button::kUp) && bench.Shows(0xF1));
  bench.Up(Button::kUp);
  // Idle: home 60 s after the frame came.
  bench.Quietly(59999);
  CHECK(bench.Shows(0xF1));
  bench.Quietly(1);
  CHECK(bench.Shows(0xF0));
}

void TestHolds() {
  const Bytes deck = Encode(Sample());
  Bench bench = Started(deck);
  // Begun while the picture was still changing, it may have meant the one before.
  bench.Tap(Button::kDown);
  bench.during_draw = {{Button::kOk, true, bench.now + 50}};
  CHECK(bench.Run().kind == kWait && !bench.dashboard->HoldCounts());
  CHECK(bench.Quietly(5000).kind == kWait);
  bench.Up(Button::kOk);
  CHECK(bench.Quietly(1000).kind == kWait);
  // Released just in time.
  bench.Down(Button::kOk);
  bench.Quietly(499);
  bench.Up(Button::kOk);
  CHECK(bench.Quietly(1000).kind == kWait);
  // The same when a change of frame touches only the place of the clock.
  DeckSpec alike = Sample();
  for (FrameSpec& frame : alike.frames) frame.clock = true;
  alike.frames[1].fill = alike.frames[0].fill;
  const Bytes twins = Encode(alike);
  Bench close = Started(twins);
  close.unix_base = 1800000000000LL;
  close.Quietly(1000);
  close.Tap(Button::kDown);
  close.unix_base += 60000;  // a tick falls together with it, so there is something to draw
  close.during_draw = {{Button::kOk, true, close.now + 50}};
  const std::size_t before = close.draws.size();
  CHECK(close.Run().kind == kWait && close.draws.size() == before + 1);
  CHECK(!close.dashboard->HoldCounts() && close.Quietly(5000).kind == kWait);
  // Otherwise it acts while still held, and says so.
  const std::int64_t down = bench.now;
  bench.Down(Button::kOk);
  CHECK(bench.dashboard->HoldCounts());
  Step step = bench.Quietly(2000);
  CHECK(step.kind == kRequest && step.request == RequestKind::kAct && bench.now == down + 500);
  CHECK(!bench.dashboard->HoldCounts());
  CHECK(bench.dashboard->token()[0] == 0xA0);
  // The busy patch comes only when the answer takes a while.
  const std::size_t draws = bench.draws.size();
  CHECK(bench.For(399).kind == kWait && bench.draws.size() == draws);
  CHECK(bench.For(1).kind == kWait && bench.draws.size() == draws + 1);
  CHECK(bench.draws.back().fast && bench.Patched() == 0x11);
  bench.Up(Button::kOk);
  // The answer shows its start frame.
  DeckSpec next = Sample();
  next.id = 2;
  next.start = 2;
  const Bytes answer = Encode(next);
  bench.Answer(Reply::kDeck, &answer);
  bench.Run();
  CHECK(bench.Shows(0xF2) && bench.Patched() == 0xF2);
  // A tap does what it does at any time.
  bench.Tap(Button::kOk);
  step = bench.Run();
  CHECK(step.kind == kRequest && step.request == RequestKind::kAct && bench.dashboard->token()[0] == 0xA1);
}

// The request has just left.
Bench Acting(const Bytes& deck) {
  Bench bench = OnItem(deck);
  bench.Down(Button::kOk);
  const Step step = bench.Quietly(950);
  CHECK(step.kind == kRequest && step.request == RequestKind::kAct);
  bench.Up(Button::kOk);
  return bench;
}

void TestPostRepeats() {
  const Bytes deck = Encode(Sample());
  // Unanswered: sent three times at most, then the failed patch for four seconds, then a poll.
  Bench bench = Acting(deck);
  int sends = 1;
  for (;;) {
    bench.Answer(Reply::kNoAnswer);
    const Step step = bench.For(2000);
    if (step.kind != kRequest) break;
    CHECK(step.request == RequestKind::kAct && step.repeat);
    ++sends;
  }
  CHECK(sends == 3 && bench.Patched() == 0x22);
  const Step poll = bench.For(5000);
  CHECK(poll.kind == kRequest && poll.request == RequestKind::kPoll && !poll.repeat);
  bench.Answer(Reply::kUnchanged);
  bench.For(1000);
  CHECK(bench.Patched() == 0xF1);
  // The same choice made again is a new press.
  bench.For(1000);
  bench.Down(Button::kOk);
  const Step again = bench.For(2000);
  CHECK(again.kind == kRequest && again.request == RequestKind::kAct && !again.repeat);
  bench.Up(Button::kOk);

  // Refused: never repeated.
  bench = Acting(deck);
  bench.Answer(Reply::kRefused);
  CHECK(bench.For(2000).kind == kWait && bench.Patched() == 0x22);

  // Any press in between ends the repeats, and the screens stay usable meanwhile.
  bench = Acting(deck);
  bench.now += 200;
  bench.Tap(Button::kUp);
  bench.Run();
  CHECK(bench.Shows(0xF0));
  bench.Answer(Reply::kNoAnswer);
  // The failure comes back to the screen it is about, where the same button means the same again.
  CHECK(bench.For(2000).kind == kWait && bench.Shows(0xF1) && bench.Patched() == 0x22);
  bench.Down(Button::kOk);
  const Step retry = bench.Quietly(1000);
  CHECK(retry.kind == kRequest && retry.request == RequestKind::kAct && !retry.repeat && bench.dashboard->token()[0] == 0xA0);
  bench.Up(Button::kOk);

  // On any other screen nothing is decided while the patch covers it.
  bench = Acting(deck);
  bench.Answer(Reply::kRefused);
  bench.Run();
  bench.Tap(Button::kDown);
  CHECK(bench.Quietly(1500).kind == kWait && bench.Shows(0xF2) && bench.Patched() == 0x22);
  bench.Down(Button::kOk);
  CHECK(bench.Quietly(1000).kind == kWait);
  bench.Up(Button::kOk);

  // Nor while the busy patch has taken the place of the failed one.
  DeckSpec fetching = Sample();
  fetching.frames[1].tap[2] = {Choice::kFetch, 0};
  const Bytes fetched = Encode(fetching);
  bench = Acting(fetched);
  bench.now += 100;
  bench.Tap(Button::kOk);
  CHECK(bench.For(1000).kind == kWait && bench.Patched() == 0x11);
  bench.Answer(Reply::kRefused);
  CHECK(bench.For(900).kind == kWait && bench.Patched() == 0x22);
  bench.Tap(Button::kOk);
  const Step fetch = bench.Run();
  CHECK(fetch.kind == kRequest && fetch.request == RequestKind::kPoll);
  CHECK(bench.For(1850).kind == kWait && bench.Patched() == 0x11);
  bench.Down(Button::kOk);
  CHECK(bench.For(1000).kind == kWait);
  bench.Up(Button::kOk);
  bench.Answer(Reply::kUnchanged);
  CHECK(bench.For(1000).kind == kWait);

  // The answer to the decision also answers a fetch asked for meanwhile.
  bench = Acting(fetched);
  bench.now += 100;
  bench.Tap(Button::kOk);
  CHECK(bench.For(1000).kind == kWait && bench.Patched() == 0x11);
  bench.Answer(Reply::kDeck, &fetched);
  CHECK(bench.For(1500).kind == kWait && bench.Shows(0xF0) && bench.Patched() == 0xF0);

  // A deck that comes between the decision and its failure may hold something else in that place.
  for (const std::size_t frames : {std::size_t{3}, std::size_t{1}}) {
    DeckSpec other = Sample();
    other.id = 2;
    other.frames[1].key = 55;
    other.frames[0].tap[1] = {};
    other.frames.resize(frames);
    const Bytes replaced = Encode(other);
    bench = OnItem(deck);
    CHECK(bench.For(600000).request == RequestKind::kPoll);
    bench.now += 1000;
    bench.Down(Button::kOk);
    CHECK(bench.For(1000).kind == kWait);
    bench.Up(Button::kOk);
    bench.Answer(Reply::kDeck, &replaced);
    const Step act = bench.For(100);
    CHECK(act.kind == kRequest && act.request == RequestKind::kAct && bench.dashboard->token()[0] == 0xA0);
    bench.Answer(Reply::kRefused);
    CHECK(bench.For(1500).kind == kWait && bench.Shows(0xF0) && bench.Patched() == 0x22);
  }

  // A press in the second before a repeat cancels it too.
  bench = Acting(deck);
  bench.Answer(Reply::kNoAnswer);
  CHECK(bench.For(300).kind == kWait);
  bench.Tap(Button::kUp);
  CHECK(bench.For(3000).kind == kWait && bench.Shows(0xF1) && bench.Patched() == 0x22);

  // Too late after the press, also when the repeat was already planned.
  bench = Acting(deck);
  bench.For(14000);
  bench.Answer(Reply::kNoAnswer);
  CHECK(bench.For(2000).kind == kWait);
  bench = Acting(deck);
  bench.For(12500);
  bench.Answer(Reply::kNoAnswer);
  CHECK(bench.Run().kind == kWait);
  bench.now += 5000;
  CHECK(bench.Run().kind == kWait && bench.Patched() == 0x22);
}

void TestVoice() {
  const Bytes deck = Encode(Sample());
  Bench bench = OnItem(deck, 2);
  std::int64_t down = bench.now;
  bench.Down(Button::kOk);
  CHECK(bench.Quietly(2000).kind == Step::Kind::kRecord && bench.now == down + 400);
  CHECK(bench.Quietly(3000).kind == kWait && bench.Patched() == 0x44);
  bench.Up(Button::kOk);
  CHECK(bench.Run().kind == Step::Kind::kStopRecording);
  bench.dashboard->OnRecorded(true, bench.now);
  const Step step = bench.Run();
  CHECK(step.kind == kRequest && step.request == RequestKind::kVoice && bench.dashboard->token()[0] == 0xA1);
  bench.Run();
  CHECK(bench.Patched() == 0x11);  // busy at once
  bench.Answer(Reply::kDeck, &deck);
  bench.Run();
  CHECK(bench.Shows(0xF0));

  // It stops by itself after a minute; an unusable recording is a failure.
  bench = OnItem(deck, 2);
  bench.Down(Button::kOk);
  CHECK(bench.Quietly(2000).kind == Step::Kind::kRecord);
  down = bench.now;
  CHECK(bench.Quietly(70000).kind == Step::Kind::kStopRecording && bench.now == down + 60000);
  bench.dashboard->OnRecorded(false, bench.now);
  bench.Quietly(1000);
  CHECK(bench.Patched() == 0x22);
}

void TestDecksArriving() {
  const Bytes deck = Encode(Sample());
  Bench bench = OnItem(deck);
  // The same key elsewhere in the table keeps its place, and the same picture is not redrawn.
  DeckSpec moved = Sample();
  moved.id = 3;
  std::swap(moved.frames[1], moved.frames[2]);
  const Bytes second = Encode(moved);
  CHECK(bench.For(20000).kind == kRequest);
  const std::size_t draws = bench.draws.size();
  bench.Answer(Reply::kDeck, &second);
  CHECK(bench.Run().kind == kWait && bench.draws.size() == draws && bench.Shows(0xF1));

  // A deck that arrives during a press waits until the press is decided.
  DeckSpec gone = Sample();
  gone.id = 4;
  gone.alert = 9;
  gone.frames.pop_back();
  gone.frames[1].key = 55;
  gone.frames[1].tap[1] = {};
  const Bytes third = Encode(gone);
  CHECK(bench.For(20000).kind == kRequest);
  bench.Down(Button::kOk);
  bench.Answer(Reply::kDeck, &third);
  CHECK(bench.For(499).kind == kWait && bench.draws.size() == draws);
  // The hold acts on what was shown; then the deck is used, with its alert and its home.
  Step step = bench.For(1);
  CHECK(step.kind == kRequest && step.request == RequestKind::kAct && bench.dashboard->token()[0] == 0xA0);
  CHECK(bench.Run().kind == Step::Kind::kBlink);
  bench.Run();
  CHECK(bench.Shows(0xF0));
}

void TestClock() {
  const Bytes deck = Encode(Sample());
  Bench bench = Started(deck);
  bench.unix_base = 1800000000000LL;  // the first answer set the time
  bench.Run();
  CHECK(bench.draws.size() == 2);
  const std::int64_t from = bench.now;
  CHECK(bench.Quietly(2 * 3600000).kind == kWait);
  int fulls = 0;
  for (std::size_t i = 1; i < bench.draws.size(); ++i) {
    fulls += bench.draws[i].full;
    CHECK(bench.draws[i].full || (bench.draws[i].area.x == kClockArea.x && bench.draws[i].area.y == kClockArea.y &&
                                  bench.draws[i].area.width == kClockArea.width &&
                                  bench.draws[i].area.height == kClockArea.height));
  }
  CHECK(fulls == 1 || fulls == 2);  // one an hour
  CHECK(bench.draws.size() >= 120 && bench.draws.size() <= 123 && bench.now == from + 2 * 3600000);

  // A tick neither restarts the settle time nor happens while a press is undecided.
  const auto to_tick = [&] { return 60000 - (bench.unix_base + bench.now) % 60000; };
  bench.Quietly(to_tick() + 200);
  CHECK(bench.now > 0);
  bench.Quietly(to_tick() - 400);
  const std::size_t draws = bench.draws.size();
  bench.Down(Button::kUp);
  CHECK(bench.Quietly(499).kind == kWait && bench.draws.size() == draws);
  CHECK(bench.Quietly(1).kind == Step::Kind::kKeyferry);
  bench.Up(Button::kUp);
  bench.Quietly(to_tick());  // the tick is drawn
  bench.Down(Button::kUp);
  CHECK(bench.Quietly(500).kind == Step::Kind::kKeyferry);
}

void TestRefreshPolicy() {
  const Bytes deck = Encode(Sample());
  Bench bench = Started(deck);
  const auto tap = [&](Button button) {
    bench.Tap(button);
    bench.Quietly(100);
    return bench.draws.back();
  };
  // Fast while someone presses buttons, without a full refresh for a long time.
  for (int i = 0; i < 40; ++i) CHECK(tap(i % 2 == 0 ? Button::kDown : Button::kUp).fast);
  CHECK(tap(Button::kDown).full);
  CHECK(tap(Button::kUp).fast && tap(Button::kDown).fast && bench.Shows(0xF1));
  // The next change after that cleans up; one fast refresh alone is not worth it.
  bench.Quietly(61000);
  CHECK(bench.Shows(0xF0) && bench.draws.back().full);
  CHECK(tap(Button::kDown).fast);
  bench.Quietly(61000);
  CHECK(bench.Shows(0xF0) && !bench.draws.back().full && !bench.draws.back().fast);

  // A failed refresh is tried again later, in full.
  bench.Tap(Button::kDown);
  CHECK(bench.Ask().kind == Step::Kind::kDraw);
  bench.dashboard->OnDrawn(false, bench.now);
  const std::size_t draws = bench.draws.size();
  bench.Quietly(29999);
  CHECK(bench.draws.size() == draws);
  bench.Quietly(1);
  CHECK(bench.draws.size() == draws + 1 && bench.draws.back().full);
}

void TestUpdate() {
  Bytes bytes(kUpdateHeader);
  std::memcpy(bytes.data(), "NKU1", 4);
  Poke(bytes, 4, 4096, 4);
  Poke(bytes, 8, 17, 4);
  Poke(bytes, 12, 1, 4);
  std::memcpy(bytes.data() + 16, "zectrix_note4", 13);
  constexpr std::uint64_t sequence = (1ULL << 32) + 17;
  constexpr std::size_t total = kUpdateHeader + 4096;
  UpdateHeader header{};
  CHECK(ParseUpdate(bytes.data(), bytes.size(), total, sequence - 1, &header));
  CHECK(header.sequence == sequence && header.length == 4096);
  CHECK(!ParseUpdate(bytes.data(), bytes.size(), total, sequence, &header));
  CHECK(!ParseUpdate(bytes.data(), bytes.size(), total, sequence + 1, &header));
  CHECK(!ParseUpdate(bytes.data(), bytes.size(), total - 1, 0, &header));
  CHECK(!ParseUpdate(bytes.data(), bytes.size(), total + 1, 0, &header));
  for (std::size_t i = 0; i < bytes.size(); ++i) CHECK(!ParseUpdate(bytes.data(), i, total, 0, &header));
  for (int i = 0; i < 48; ++i) {
    if (i >= 4 && i < 16) continue;
    bytes[i] ^= 1;
    CHECK(!ParseUpdate(bytes.data(), bytes.size(), total, 0, &header));
    bytes[i] ^= 1;
  }
  for (const auto length : {0u, 1u, 4u << 20, (4u << 20) + 1, 0xFFFFFFFFu}) {
    Poke(bytes, 4, length, 4);
    CHECK(ParseUpdate(bytes.data(), bytes.size(), kUpdateHeader + length, 0, &header) ==
          (length > 0 && length <= kSlotBytes));
  }
  CHECK(!EnoughPower(false, 49) && EnoughPower(false, 50) && EnoughPower(true, 0));
  CHECK(CheckTrial(29999, true) == Trial::kWait && CheckTrial(30000, true) == Trial::kConfirm);
  CHECK(CheckTrial(299999, false) == Trial::kWait && CheckTrial(299999, true) == Trial::kConfirm);
  CHECK(CheckTrial(300000, false) == Trial::kRollBack && CheckTrial(300000, true) == Trial::kRollBack);

  DeckSpec spec = Sample();
  const Bytes first = Encode(spec);
  spec.command = Choice::kUpdate;
  spec.command_number = 1;
  const Bytes update = Encode(spec);
  Bench bench = Started(first);
  CHECK(bench.For(20000).kind == kRequest);
  bench.Answer(Reply::kDeck, &update);
  Step step = bench.Run();
  CHECK(step.kind == Step::Kind::kUpdate && step.request == RequestKind::kFirmware);
  CHECK(bench.Run().kind == kWait && bench.Shows(0xF0));  // transfer failed
  CHECK(bench.For(20000).kind == kRequest);
  bench.Answer(Reply::kDeck, &update);
  CHECK(bench.Run().kind == kWait);  // one attempt per command
  bench = Acting(first);
  bench.Answer(Reply::kDeck, &update);
  step = bench.Run();
  CHECK(step.kind == Step::Kind::kRefuseUpdate);
  bench = OnItem(first, 2);
  CHECK(bench.For(20000).kind == kRequest);
  bench.Down(Button::kOk);
  CHECK(bench.For(500).kind == Step::Kind::kRecord);
  bench.Answer(Reply::kDeck, &update);
  CHECK(bench.For(500).kind == kWait);
  bench.Up(Button::kOk);
  CHECK(bench.Run().kind == Step::Kind::kStopRecording);
  bench.dashboard->OnRecorded(false, bench.now);
  CHECK(bench.Run().kind == Step::Kind::kRefuseUpdate);
  bench = Started(update);  // first command ignored
  bench.dashboard->SetPending(true);
  bench.dashboard->OnPower(false, 3900, bench.now);
  for (int i = 0; i < 4; ++i) {
    CHECK(bench.For(15000).kind == kRequest);
    bench.Answer(Reply::kNoWifi);
  }
  spec.command = Choice::kKeyferry;
  spec.command_number = 2;
  const Bytes bridge = Encode(spec);
  CHECK(bench.For(15000).kind == kRequest);
  bench.Answer(Reply::kDeck, &bridge);
  CHECK(bench.Run().kind == kWait);
}

void TestCommands() {
  DeckSpec spec = Sample();
  const auto answer = [&](Bench& bench, std::uint32_t number, Choice command) {
    spec.id = static_cast<std::uint8_t>(spec.id + 1);
    spec.command_number = number;
    spec.command = command;
    static std::vector<Bytes> kept;  // the machine reads from them
    kept.push_back(Encode(spec));
    CHECK(bench.For(20000).kind == kRequest);
    bench.Answer(Reply::kDeck, &kept.back());
    return bench.Run().kind;
  };
  // The deck after a start may still carry the command that led to it.
  spec.command_number = 7;
  spec.command = Choice::kRestart;
  const Bytes first = Encode(spec);
  Bench bench = Started(first);
  CHECK(answer(bench, 7, Choice::kRestart) == kWait);
  CHECK(answer(bench, 8, Choice::kRestart) == Step::Kind::kRestart && bench.Run().kind == kWait);
  CHECK(answer(bench, 9, Choice::kKeyferry) == Step::Kind::kKeyferry);
  CHECK(answer(bench, 0, Choice::kNothing) == kWait);
}

void TestPollingAndStale() {
  DeckSpec spec = Sample();
  spec.stale = 100;
  const Bytes deck = Encode(spec);
  Bench bench = Started(deck);
  // On USB: every 10 s, and failures never wait longer than a minute.
  std::int64_t last = bench.now;
  CHECK(bench.For(20000).kind == kRequest && bench.now - last <= 10000);
  for (int i = 0; i < 12; ++i) {
    bench.Answer(Reply::kNoAnswer);
    last = bench.now;
    CHECK(bench.For(90000).kind == kRequest);
  }
  CHECK(bench.now - last == 60000);
  // Old news is marked, but only on the screen with the clock.
  CHECK(bench.At(0, 280) == 0x33);
  bench.Tap(Button::kDown);
  bench.Run();
  CHECK(bench.Shows(0xF1) && bench.At(0, 280) == 0xF1);
  bench.Tap(Button::kUp);
  bench.Run();
  CHECK(bench.At(0, 280) == 0x33);
  bench.Answer(Reply::kUnchanged);
  bench.Run();
  CHECK(bench.At(0, 280) == 0xF0);

  // On battery: the deck's interval, and failures back off to an hour.
  bench.dashboard->OnPower(false, 3900, bench.now);
  last = bench.now;
  CHECK(bench.For(400000).kind == kRequest && bench.now - last > 200000 && bench.now - last <= 300000);
  for (int i = 0; i < 12; ++i) {
    bench.Answer(Reply::kNoWifi);
    last = bench.now;
    CHECK(bench.For(4000000).kind == kRequest);
  }
  CHECK(bench.now - last == 3600000);
  // A press tries again sooner.
  bench.Answer(Reply::kNoWifi);
  CHECK(bench.For(20000).kind == kWait);
  bench.Tap(Button::kDown);
  CHECK(bench.Run().kind == kRequest);
  bench.Answer(Reply::kUnchanged);
  // Picked up after a while: a press also asks for news, without holding up what it does.
  CHECK(bench.For(50000).kind == kWait);
  bench.Tap(Button::kDown);
  CHECK(bench.Run().kind == kWait);
  CHECK(bench.For(20000).kind == kWait);
  bench.Tap(Button::kUp);
  CHECK(bench.Run().kind == kRequest);
  CHECK(bench.Run().kind == kWait && bench.Shows(0xF1));
  bench.Answer(Reply::kUnchanged);
  // Plugged in: fresh at once.
  CHECK(bench.For(1000).kind == kWait);
  bench.dashboard->OnPower(true, 4000, bench.now);
  CHECK(bench.Run().kind == kRequest);
  bench.Answer(Reply::kUnchanged);

  // Asking by hand shows the busy patch when it takes long, and a failure as one.
  bench.Tap(Button::kUp);
  bench.Run();
  CHECK(bench.Shows(0xF0));
  bench.Tap(Button::kOk);
  CHECK(bench.Run().kind == kRequest);
  bench.For(500);
  CHECK(bench.Patched() == 0x11);
  bench.Answer(Reply::kNoAnswer);
  bench.Run();
  CHECK(bench.Patched() == 0x22);
}

void TestPower() {
  const Bytes deck = Encode(Sample());
  Bench bench = Started(deck);
  bench.Down(Button::kDown);
  CHECK(bench.Quietly(1000).kind == Step::Kind::kPowerOff);
  CHECK(bench.Shows(0x55) && bench.At(200, 299) == 0x55 && bench.draws.back().full);
  CHECK(bench.Run().kind == Step::Kind::kPowerOff);

  bench = Started(deck);
  const auto reads = [&](bool external, int mv) {
    bench.dashboard->OnPower(external, mv, bench.now);
    Step step = bench.Run();
    if (step.kind == kRequest) {
      bench.Answer(Reply::kUnchanged);
      step = bench.Run();
    }
    return step.kind;
  };
  CHECK(reads(true, 3300) == kWait && reads(true, 3300) == kWait);  // charging
  CHECK(reads(false, 3440) == kWait && reads(false, 3500) == kWait && reads(false, 3440) == kWait);  // dips
  CHECK(reads(false, 3440) == Step::Kind::kPowerOff && bench.draws.back().full);

  // An image without Keyferry says so for a moment.
  bench = Started(deck, false);
  bench.Down(Button::kUp);
  CHECK(bench.Quietly(1000).kind == kWait && bench.draws.size() == 2 && !bench.Shows(0xF0));
  bench.Up(Button::kUp);
  bench.Quietly(5000);
  CHECK(bench.Shows(0xF0));
}

// --- Alarms --------------------------------------------------------------------------------------

constexpr std::int64_t kUnixBase = 1800000000000LL;
constexpr std::uint32_t At(std::int64_t ms) { return static_cast<std::uint32_t>((kUnixBase + ms) / 1000); }

// The sample deck with alarms on its second and third frame.
DeckSpec Alarms(std::int64_t second, std::int64_t third = 0) {
  static std::uint8_t id = 100;
  DeckSpec spec = Sample();
  spec.id = id++;
  spec.frames[1].alarm = At(second);
  if (third != 0) spec.frames[2].alarm = At(third);
  return spec;
}

Bench Timed(const Bytes& deck) { return Started(deck, true, kUnixBase); }

// Waits for the next poll and answers it.
void Polled(Bench& bench, const Bytes& deck) {
  const Step step = bench.For(20000);
  CHECK(step.kind == kRequest && step.request == RequestKind::kPoll);
  bench.Answer(Reply::kDeck, &deck);
}

using Rings = std::vector<std::pair<std::int64_t, std::int64_t>>;

void TestAlarms() {
  // On battery, without the network and without a clock that wakes it: to the millisecond, before the refresh,
  // for a minute, and once.
  DeckSpec spec = Alarms(100000);
  spec.frames[0].clock = false;
  spec.poll_battery = 3600;
  const Bytes plain = Encode(spec);
  Bench bench = Timed(plain);
  bench.dashboard->OnPower(false, 3900, bench.now);
  CHECK(bench.Run().until_ms == 100000);
  CHECK(bench.Until(100000).kind == kWait && bench.ringing && bench.Shows(0xF1));
  CHECK(bench.For(300000).kind == kWait && bench.rings == Rings({{100000, 160000}}));
  CHECK(bench.Shows(0xF0));  // the frame's idle time counts from the end

  // Any press silences and does nothing else, however long it is; the next one is a press like any other.
  const Bytes deck = Encode(Alarms(100000));
  for (const Button button : {Button::kUp, Button::kDown, Button::kOk}) {
    bench = Timed(deck);
    bench.Quietly(105000 - bench.now);
    CHECK(bench.ringing && bench.Shows(0xF1));
    bench.Down(button);
    CHECK(!bench.dashboard->HoldCounts() && bench.Quietly(2000).kind == kWait && bench.Shows(0xF1));
    CHECK(bench.rings == Rings({{100000, 105000}}));
    bench.Up(button);
    CHECK(bench.Quietly(3000).kind == kWait && bench.Shows(0xF1));
  }
  bench.Down(Button::kOk);
  CHECK(bench.Quietly(1000).request == RequestKind::kAct);

  // Nor does a press that came too late to stop it, seen before or after the end.
  const struct {
    std::int64_t down, seen;
    bool acts;
  } kPresses[] = {{159990, 160010, false}, {160900, 160900, false}, {161100, 161100, true}};
  for (const auto& press : kPresses) {
    bench = Timed(deck);
    bench.Quietly(press.seen - bench.now);
    CHECK(!bench.ringing && bench.Shows(0xF1));
    bench.dashboard->OnButton(Button::kDown, true, press.down);
    bench.Up(Button::kDown);
    bench.Quietly(1000);
    CHECK(bench.Shows(press.acts ? 0xF2 : 0xF1));
    bench.Tap(Button::kUp);  // and the next one acts
    bench.Quietly(1000);
    CHECK(bench.Shows(press.acts ? 0xF1 : 0xF0));
  }

  // Without the time, never.
  bench = Started(deck);
  bench.Quietly(300000);
  CHECK(bench.rings.empty());
}

void TestSeveralAlarms() {
  // At the same time and during one another: one after the other, also when nobody comes.
  DeckSpec spec = Alarms(100000, 100000);
  spec.frames[0].alarm = At(130000);
  const Bytes deck = Encode(spec);
  Bench bench = Timed(deck);
  bench.Quietly(159000 - bench.now);
  CHECK(bench.Shows(0xF1));
  bench.Quietly(60000);
  CHECK(bench.Shows(0xF2));
  bench.Quietly(300000);
  CHECK(bench.Shows(0xF0) && bench.rings == Rings({{100000, 160000}, {160000, 220000}, {220000, 280000}}));
  // Each needs its own press.
  bench = Timed(deck);
  bench.Quietly(101000 - bench.now);
  bench.Tap(Button::kOk);
  bench.Quietly(1000);
  CHECK(bench.ringing && bench.Shows(0xF2) && bench.rings.size() == 2);
  bench.Tap(Button::kOk);
  bench.Quietly(1000);
  CHECK(!bench.ringing);
  bench.Quietly(130000 - bench.now);
  CHECK(bench.ringing && bench.Shows(0xF0) && bench.rings.back().first == 130000);

  // More than the device remembers, and each of them once.
  spec.frames = std::vector<FrameSpec>(20, FrameSpec(spec.frames[1]));
  for (std::uint32_t i = 0; i < 20; ++i) spec.frames[i].key = i;
  const Bytes many = Encode(spec);
  bench = Timed(many);
  bench.Quietly(3600000);
  CHECK(!bench.ringing && bench.rings.size() == 20);
}

void TestAlarmOnce() {
  const Bytes deck = Encode(Alarms(100000));
  const Bytes same = Encode(Alarms(100000));
  const Bytes later = Encode(Alarms(140000));
  Bench bench = Timed(deck);
  bench.Quietly(101000 - bench.now);
  bench.Tap(Button::kOk);
  Polled(bench, same);
  bench.Quietly(15000);
  CHECK(bench.rings.size() == 1);
  // After a restart too, which forgets everything else.
  for (const bool kept : {true, false}) {
    Bench again;
    again.unix_base = kUnixBase + 110000;
    if (kept) *again.rung = *bench.rung;
    CHECK(again.Run().kind == kRequest);
    again.Answer(Reply::kDeck, &same);
    again.Quietly(10000);
    CHECK(again.ringing == !kept);
  }
  // Another time on the same frame is another alarm.
  Polled(bench, later);
  bench.Quietly(150000 - bench.now);
  CHECK(bench.ringing && bench.rings.size() == 2 && bench.rings.back().first == 140000);
}

void TestAlarmWaits() {
  const Bytes deck = Encode(Alarms(30000));
  // For a button that may still become a hold.
  Bench bench = Timed(deck);
  bench.Tap(Button::kDown);
  bench.Quietly(29700 - bench.now);
  CHECK(bench.Shows(0xF1));
  bench.Down(Button::kOk);
  Step step = bench.Quietly(1000);
  CHECK(step.request == RequestKind::kAct && bench.now == 30200);
  CHECK(bench.ringing && bench.rings == Rings({{30200, 30200}}));
  bench.Up(Button::kOk);
  bench.For(1000);
  CHECK(bench.ringing && bench.Patched() == 0xF1);  // no busy patch on the alarm's screen
  // What became of the decision comes after the alarm, good or bad.
  DeckSpec answer = Alarms(30000);
  answer.start = 2;
  const Bytes answered = Encode(answer);
  bench.Answer(Reply::kDeck, &answered);
  bench.For(1000);
  CHECK(bench.ringing && bench.Shows(0xF1));
  bench.Tap(Button::kUp);
  bench.Run();
  CHECK(!bench.ringing && bench.Shows(0xF2));

  // The same when both come during one refresh, or when the last attempt fails just then.
  for (const Reply reply : {Reply::kDeck, Reply::kRefused}) {
    bench = Timed(deck);
    bench.Tap(Button::kDown);
    bench.Quietly(28000 - bench.now);
    bench.Down(Button::kOk);
    CHECK(bench.Quietly(1000).request == RequestKind::kAct && bench.now < 30000);
    bench.Up(Button::kOk);
    bench.now = 30100;
    bench.Answer(reply, &answered);
    bench.Run();
    CHECK(bench.ringing && bench.Shows(0xF1) && bench.Patched() == 0xF1);
    bench.Tap(Button::kUp);
    bench.Run();
    CHECK(!bench.ringing && bench.Shows(reply == Reply::kDeck ? 0xF2 : 0xF1));
    CHECK(reply == Reply::kDeck || bench.Patched() == 0x22);
  }
  // An answer that takes the alarm away ends it, or keeps it from ringing.
  DeckSpec cancelled = Sample();
  cancelled.id = 77;
  cancelled.start = 2;
  const Bytes without = Encode(cancelled);
  for (const std::int64_t at : {30100, 31000}) {
    bench = Timed(deck);
    bench.Tap(Button::kDown);
    bench.Quietly(28000 - bench.now);
    bench.Down(Button::kOk);
    CHECK(bench.Quietly(1000).request == RequestKind::kAct);
    bench.Up(Button::kOk);
    if (at == 31000) CHECK(bench.Until(at).kind == kWait && bench.ringing);
    bench.now = at;
    bench.Answer(Reply::kDeck, &without);
    bench.Run();
    CHECK(!bench.ringing && bench.Shows(0xF2) && bench.rings.size() == (at == 31000 ? 1u : 0u));
  }

  // An answer that brings an alarm that is due is shown after it, also when a poll ends the ringing.
  const Bytes none = Encode(Sample());
  for (const bool pressed : {true, false}) {
    bench = Timed(none);
    bench.Tap(Button::kDown);
    bench.Quietly(28000 - bench.now);
    bench.Down(Button::kOk);
    CHECK(bench.Quietly(1000).request == RequestKind::kAct);
    bench.Up(Button::kOk);
    bench.now = 30000;
    bench.Answer(Reply::kDeck, &answered);
    bench.Run();
    CHECK(bench.ringing && bench.Shows(0xF1));
    if (pressed) bench.Tap(Button::kUp);
    else Polled(bench, without);
    bench.Run();
    CHECK(!bench.ringing && bench.Shows(0xF2));
  }

  // For a recording, and then for no longer.
  bench = Timed(deck);
  bench.Tap(Button::kDown);
  bench.Run();
  bench.Tap(Button::kDown);
  bench.Quietly(29000 - bench.now);
  CHECK(bench.Shows(0xF2));
  bench.Down(Button::kOk);
  CHECK(bench.Quietly(1000).kind == Step::Kind::kRecord && bench.now == 29400);
  step = bench.Quietly(70000);
  CHECK(step.kind == Step::Kind::kStopRecording && bench.rings.empty() && bench.now == 89400);
  bench.dashboard->OnRecorded(true, bench.now);
  const std::int64_t over = bench.now;
  CHECK(bench.Run().request == RequestKind::kVoice && bench.rings == Rings({{over, over}}));
  // Unanswered, the recording is sent again, and its failure shows after the alarm.
  for (int i = 0; i < 2; ++i) {
    bench.Answer(Reply::kNoAnswer);
    CHECK(bench.For(2000).request == RequestKind::kVoice);
  }
  bench.Answer(Reply::kNoAnswer);
  CHECK(bench.For(5000).kind == kWait && bench.ringing && bench.Shows(0xF1) && bench.Patched() == 0xF1);
  bench.Up(Button::kOk);
  CHECK(bench.ringing);
  bench.Tap(Button::kOk);
  bench.Run();
  CHECK(!bench.ringing && bench.Shows(0xF2) && bench.Patched() == 0x22);

  // For a refresh.
  bench = Timed(deck);
  bench.Quietly(29900 - bench.now);
  bench.Tap(Button::kDown);
  bench.Quietly(1000);
  CHECK(bench.rings == Rings({{29980 + kFastMs, 29980 + kFastMs}}) && bench.ringing);
}

void TestAlarmDecks() {
  const Bytes none = Encode(Sample());
  // One that comes late still rings within a minute, and only then.
  for (const std::int64_t late : {60000, 61000}) {
    Bench bench = Timed(none);
    bench.Quietly(200000 - bench.now);
    const Step step = bench.For(20000);
    CHECK(step.kind == kRequest);
    bench.now = (bench.now + 999) / 1000 * 1000;
    const Bytes deck = Encode(Alarms(bench.now - late));
    const std::int64_t came = bench.now;
    bench.Answer(Reply::kDeck, &deck);
    bench.Quietly(5000);
    CHECK(bench.ringing == (late == 60000) && (!bench.ringing || bench.rings[0].first == came));
  }
  // Also while another waits for its turn, which itself stays in time.
  Bench bench;
  const Bytes two = Encode(Alarms(100000, 100000));
  bench = Timed(two);
  bench.Quietly(145000 - bench.now);
  CHECK(bench.ringing && bench.Shows(0xF1));
  DeckSpec more = Alarms(100000, 100000);
  more.frames[0].alarm = At(80000);
  const Bytes three = Encode(more);
  Polled(bench, three);
  CHECK(bench.now < 159000);
  bench.Quietly(200000);
  CHECK(bench.rings == Rings({{100000, 160000}, {160000, 220000}}));

  // The clock was behind: the alarm was there in time.
  const Bytes deck = Encode(Alarms(100000));
  bench = Timed(deck);
  CHECK(bench.For(20000).kind == kRequest);
  bench.unix_base += 200000;
  bench.Answer(Reply::kUnchanged);
  bench.Run();
  CHECK(bench.ringing);

  // While it rings: the same alarm in another deck goes on, and one that is gone or moved stops.
  DeckSpec moved = Alarms(100000);
  std::swap(moved.frames[1], moved.frames[2]);
  DeckSpec gone = Sample();
  gone.frames.resize(1);
  gone.frames[0].tap[1] = {};
  const struct {
    DeckSpec spec;
    bool rings;
    std::uint8_t shows;
  } kCases[] = {{moved, true, 0xF1}, {Sample(), false, 0xF1}, {Alarms(300000), false, 0xF1}, {gone, false, 0xF0}};
  for (const auto& next : kCases) {
    bench = Timed(deck);
    bench.Quietly(101000 - bench.now);
    const Bytes bytes = Encode(next.spec);
    Polled(bench, bytes);
    bench.Run();
    CHECK(bench.ringing == next.rings && bench.Shows(next.shows));
  }
}

void TestAlarmAndCommands() {
  const auto commanded = [](DeckSpec spec, Choice command) {
    spec.command = command;
    spec.command_number = 5;
    return Encode(spec);
  };
  const Bytes deck = Encode(Alarms(100000));
  // An update is refused while it rings and shortly before.
  const Bytes update = commanded(Alarms(100000), Choice::kUpdate);
  for (const std::int64_t at : {101000, 20000}) {
    Bench bench = Timed(deck);
    bench.Quietly(at - bench.now);
    Polled(bench, update);
    CHECK(bench.Run().kind == Step::Kind::kRefuseUpdate && bench.ringing == (at > 100000));
    bench.Quietly(150000 - bench.now);
    CHECK(bench.ringing && bench.rings.size() == 1);
  }
  const Bytes far = commanded(Alarms(300000), Choice::kUpdate);
  Bench bench = Timed(deck);
  Polled(bench, far);
  CHECK(bench.Run().kind == Step::Kind::kUpdate);
  // Keyferry and a restart wait until it is silent.
  for (const auto& [command, kind] : {std::pair{Choice::kKeyferry, Step::Kind::kKeyferry},
                                      std::pair{Choice::kRestart, Step::Kind::kRestart}}) {
    const Bytes bytes = commanded(Alarms(100000), command);
    bench = Timed(deck);
    bench.Quietly(100000 - bench.now);
    Polled(bench, bytes);
    CHECK(bench.Quietly(2000).kind == kWait && bench.ringing);
    CHECK(bench.Quietly(100000).kind == kind && bench.rings == Rings({{100000, 160000}}));
  }
  // An empty battery ends it.
  bench = Timed(deck);
  bench.Quietly(101000 - bench.now);
  for (int i = 0; i < 2; ++i) bench.dashboard->OnPower(false, 3300, bench.now);
  CHECK(bench.Run().kind == Step::Kind::kPowerOff && !bench.ringing);

  // The one for a test, on any screen.
  bench = Bench(false);
  bench.Quietly(10000);
  bench.dashboard->Ring(bench.now, 5000);
  const std::int64_t from = bench.now;
  CHECK(bench.Quietly(10000).kind == kWait && bench.rings == Rings({{from, from + 5000}}));
}

void TestChime() {
  Chime chime;
  constexpr std::size_t kBlock = 320;
  std::vector<std::int16_t> samples(kBlock * 50 * 60);
  for (std::size_t at = 0; at < samples.size(); at += kBlock) chime.Fill(&samples[at], kBlock, false);
  const auto peak = [&](double from, double to) {
    int most = 0;
    for (auto i = static_cast<std::size_t>(from * kChimeRate); i < static_cast<std::size_t>(to * kChimeRate); ++i) {
      most = std::max(most, std::abs(samples[i]));
    }
    return most;
  };
  // Softer at first, then as loud as it can be without clipping, with pauses, and the same every time.
  CHECK(peak(0, 2) > 13000 && peak(0, 2) < 17000);
  CHECK(peak(2, 60) > 29000 && peak(2, 60) < 31500 && peak(58, 60) == peak(2, 4));
  CHECK(peak(3.6, 4) < 1500 && std::abs(samples[0]) < 100);
  CHECK(peak(0, 0.001) < 4000);  // it swells
  // The end fades.
  Chime ending;
  for (int i = 0; i < 20; ++i) ending.Fill(samples.data(), kBlock, i == 19);
  CHECK(std::abs(samples[kBlock - 1]) < 200);
}

// Random use: the machine never spins, never has two requests out, and always ends up waiting. No alarm rings
// early or twice, or while anything else uses the audio chip.
void TestRandomUse() {
  DeckSpec other = Sample();
  other.id = 9;
  other.start = 1;
  other.alert = 1;
  other.frames[0].fill = 0xE0;
  std::mt19937 random(11);
  std::size_t rings = 0;
  const auto one_in = [&](unsigned n) { return random() % n == 0; };
  for (int round = 0; round < 300; ++round) {
    Bench bench;
    bench.unix_base = kUnixBase;
    DeckSpec specs[] = {Sample(), other, other};
    for (DeckSpec& spec : specs) {
      if (round % 2 == 0) spec.frames[0].hold[1] = {};  // stays on for longer
      for (FrameSpec& frame : spec.frames) frame.alarm = one_in(2) ? 0 : At(random() % 2000000);
    }
    specs[2].id = 10;
    specs[2].command_number = 1;
    specs[2].command = one_in(2) ? Choice::kUpdate : Choice::kKeyferry;
    const Bytes decks[] = {Encode(specs[0]), Encode(specs[1]), Encode(specs[2])};
    bool down[3] = {};
    bool flying = false;
    bool recording = false;
    for (int i = 0; i < 400; ++i) {
      const std::size_t before = bench.rings.size();
      const Step step = bench.Run();
      CHECK(!bench.ringing || (!recording && bench.now - bench.rings.back().first <= 62000));
      if (bench.rings.size() > before) {
        const auto& last = bench.rung->last[(bench.rung->count - 1) % 16];
        CHECK(last.at <= At(bench.rings.back().first));
        for (std::uint32_t j = 0; j + 1 < std::min(bench.rung->count, 16u); ++j) {
          const auto& earlier = bench.rung->last[(bench.rung->count - 2 - j) % 16];
          CHECK(earlier.at != last.at || earlier.key != last.key);
        }
      }
      if (step.kind == Step::Kind::kPowerOff) break;
      if (step.kind == kRequest) {
        CHECK(!flying);
        flying = true;
      }
      if (step.kind == Step::Kind::kRecord) {
        CHECK(!recording);
        recording = true;
      }
      if (step.kind == Step::Kind::kStopRecording) {
        CHECK(recording);
        recording = false;
        bench.dashboard->OnRecorded(!one_in(4), bench.now);
      }
      if (step.kind != kWait) continue;
      CHECK(step.until_ms > bench.now);
      bench.now = one_in(4) ? std::min(step.until_ms, bench.now + 400000) : bench.now + random() % 1200;
      if (one_in(2)) {
        const auto button = random() % 3;
        down[button] = !down[button];
        bench.dashboard->OnButton(static_cast<Button>(button), down[button], bench.now);
      }
      if (flying && one_in(3)) {
        flying = false;
        const auto reply = static_cast<Reply>(random() % 5);
        bench.Answer(reply, reply == Reply::kDeck ? &decks[random() % 3] : nullptr);
      }
      if (one_in(20)) bench.dashboard->OnPower(one_in(2), 3900, bench.now);
    }
    rings += bench.rings.size();
  }
  CHECK(rings > 100);
}

void TestScreens() {
  Bytes canvas(kPictureBytes);
  for (int i = static_cast<int>(Screen::kNotSetUp); i <= static_cast<int>(Screen::kUpdating); ++i) {
    DrawScreen(static_cast<Screen>(i), canvas.data());
    CHECK(canvas[0] == 0xFF);
    CHECK(std::any_of(canvas.begin(), canvas.end(), [](std::uint8_t byte) { return byte != 0xFF; }));
  }
  DrawKeyferryScreen("A-status-without-any-spaces-that-is-much-wider-than-the-panel\n\n\nand \x01 more", canvas.data());
}

}  // namespace

int main(int argc, char** argv) {
  for (int i = 1; i < argc; ++i) {  // real decks, by hand
    std::ifstream file(argv[i], std::ios::binary);
    const Bytes deck{std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>()};
    std::printf("%s: %s\n", argv[i], Loads(deck) ? "loads" : "REJECTED");
  }
  TestDeckDrawing();
  TestDeckRejects();
  TestPackBits();
  TestDeckFuzz();
  TestSettings();
  TestAnswerHead();
  TestStart();
  TestNavigation();
  TestHolds();
  TestPostRepeats();
  TestVoice();
  TestDecksArriving();
  TestClock();
  TestRefreshPolicy();
  TestUpdate();
  TestCommands();
  TestPollingAndStale();
  TestPower();
  TestAlarms();
  TestSeveralAlarms();
  TestAlarmOnce();
  TestAlarmWaits();
  TestAlarmDecks();
  TestAlarmAndCommands();
  TestChime();
  TestRandomUse();
  TestScreens();
  std::puts("note4: ok");
  return 0;
}
