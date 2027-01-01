// What the dashboard does, as a state machine without ESP-IDF: button edges, replies and time go
// in, and Next() says what to do. The caller performs each step, reports back and asks again.
#pragma once

#include <cstddef>
#include <cstdint>
#include <limits>

#include "deck.h"
#include "screens.h"

namespace keyferry::note4 {

struct Time {
  std::int64_t ms = 0;       // since start, including sleep
  std::int64_t unix_ms = 0;  // 0 = unknown
};

// The alarms that rang last. The caller keeps them through a restart.
struct RungAlarms {
  std::uint32_t count;
  struct {
    std::uint32_t key, at;
  } last[16];
};

// Converts to local time in a POSIX time zone.
using LocalClock = void (*)(std::int64_t unix_seconds, const char* zone, int* hour, int* minute);

enum class RequestKind : std::uint8_t { kPoll, kAct, kVoice, kFirmware };
enum class Reply : std::uint8_t {
  kDeck,
  kUnchanged,
  kRefused,   // answered, but not with a usable deck
  kNoAnswer,  // may or may not have reached the host
  kNoWifi,
  kInstalled,
};

struct Step {
  enum class Kind : std::uint8_t {
    kWait,           // until `until_ms`, or until something happens
    kDraw,           // put canvas() on the panel, then OnDrawn
    kRequest,        // start a request; its result goes to OnReply
    kBlink,          // three LED blinks
    kRecord,         // start recording
    kStopRecording,  // stop, then OnRecorded
    kRing,           // start the chime and blink the LED
    kStopRinging,
    kKeyferry,       // restart into Keyferry
    kRestart,
    kUpdate,         // show canvas and fetch firmware, ignoring buttons until done
    kRefuseUpdate,   // busy when the command arrived
    kPowerOff,       // the panel already shows the last picture
  };
  Kind kind = Kind::kWait;
  std::int64_t until_ms = 0;
  bool full = false;  // kDraw: a full refresh of the panel, otherwise a partial one of `area`
  bool fast = false;  // or a quick one of the whole panel, for someone who is pressing buttons
  Rect area{};
  RequestKind request = RequestKind::kPoll;
  bool repeat = false;  // kRequest: the same POST again, for the same press
};

class Dashboard {
 public:
  Dashboard(LocalClock local_clock, RungAlarms* rung, bool configured, bool has_keyferry);

  void SetPending(bool pending) { pending_ = pending; }
  void OnButton(Button button, bool down, std::int64_t at_ms);
  void OnPower(bool external, int battery_mv, std::int64_t now_ms);
  // `deck` is used only with Reply::kDeck. Its bytes must stay until the next reply's deck is taken;
  // no request is issued between a reply and the moment its deck is in use.
  void OnReply(Reply reply, const Deck& deck, const Time& time);
  void OnRecorded(bool usable, std::int64_t now_ms);
  void OnDrawn(bool ok, std::int64_t now_ms);
  // For a test, without an alarm.
  void Ring(std::int64_t now_ms, std::int64_t length_ms);

  // Every button edge up to `time` has to have been passed on.
  Step Next(const Time& time);
  // A button is down, and holding it on will do something.
  bool HoldCounts() const;

  const Deck& deck() const { return deck_; }
  const std::uint8_t* canvas() const { return canvas_; }
  const std::uint8_t* shown() const { return shown_; }  // what the panel shows
  const std::uint8_t* token() const { return token_; }  // of the POST being sent
  std::int64_t last_contact_ms() const { return last_contact_; }  // -1 = never
  std::uint32_t full_refreshes() const { return full_refreshes_; }
  std::uint32_t partial_refreshes() const { return partial_refreshes_; }

 private:
  struct Press {
    bool down = false;
    bool used = false;  // already acted on, or part of a chord
    std::int64_t at = 0;
  };

  Binding BindingFor(Button button, bool hold) const;
  bool PressPending() const;
  std::int64_t HoldAt(Button button) const;
  bool SawPicture(const Press& press) const;
  bool HandsOn(std::int64_t now) const;
  void Do(Binding binding, std::int64_t press_ms, std::int64_t now);
  void Hold(Button button, std::int64_t now);
  void Go(int frame, std::int64_t now);
  void Show(Screen screen);
  void StartPost(RequestKind kind, std::int64_t press_ms, std::int64_t now);
  void Fail(int frame, std::int64_t now);
  void GiveUpPost(std::int64_t now);
  void SchedulePoll(std::int64_t now);
  void ApplyReply(std::int64_t now);
  void TakeDeck(bool answer, std::int64_t now);
  void Advance(const Time& time);
  void AdvanceBackground(const Time& time);
  void SortAlarms();
  int FirstAlarm() const;
  std::int64_t AlarmIn(const Time& time) const;
  bool AlarmFirst(const Time& time) const;
  void RingAlarm(std::int64_t now);
  void StopRinging(std::int64_t now);
  bool Waiting() const { return posting_ || user_fetch_; }
  bool RepeatOver(std::int64_t now) const;
  bool RepeatNext(std::int64_t now) const;
  bool ClockShown() const;
  bool PatchNow(Patch* patch) const;
  void Compose();
  bool SameOutside(const Rect& area) const;
  Step DrawStep(std::int64_t now);
  std::int64_t WakeAt(const Time& time) const;

  LocalClock local_clock_;
  RungAlarms* rung_;
  bool configured_;
  bool has_keyferry_;

  Deck deck_;
  Screen screen_ = Screen::kNothing;
  Screen screen_after_note_ = Screen::kNothing;
  Screen problem_ = Screen::kConnecting;  // what to say while there is no deck
  std::int64_t note_until_ = 0;
  int frame_ = 0;
  std::int64_t arrived_ = 0;
  bool arriving_ = false;
  std::int64_t last_press_ = -1000000;  // long ago
  int clock_ = -1;  // minute of the day to draw, or -1

  Press presses_[kButtonCount];

  bool external_ = true;
  int low_readings_ = 0;

  bool in_flight_ = false;
  RequestKind in_flight_kind_ = RequestKind::kPoll;
  bool has_reply_ = false;
  Reply reply_ = Reply::kNoAnswer;
  Deck incoming_;
  std::int64_t incoming_unix_ = 0;  // when it came
  std::int64_t last_contact_ = -1;
  std::int64_t last_poll_ = 0;
  std::int64_t next_poll_ = 0;
  int failures_ = 0;
  bool user_fetch_ = false;

  bool posting_ = false;
  RequestKind post_kind_ = RequestKind::kAct;
  std::uint8_t token_[kTokenBytes] = {};
  int post_frame_ = -1;  // the one it was decided on, while its deck is here
  std::int64_t post_press_ = 0;
  std::int64_t post_at_ = 0;
  int post_sends_ = 0;
  bool may_repeat_ = false;
  std::int64_t busy_from_ = 0;

  bool failed_ = false;
  bool failed_new_ = false;
  int failed_frame_ = -1;  // the one that may be tried again under the failed patch
  std::int64_t failed_until_ = 0;
  bool stale_ = false;
  bool busy_shown_ = false;

  bool recording_ = false;
  bool record_step_ = false;
  bool stop_step_ = false;
  std::int64_t record_from_ = 0;

  bool to_ring_[kMaxFrames] = {};  // the frame's alarm came in time and has not rung
  bool ringing_ = false;
  bool sounding_ = false;  // what the caller was last told
  std::int64_t ring_until_ = 0;
  std::int64_t deaf_until_ = 0;  // a press from before is meant for an alarm that has just ended
  std::uint32_t ring_alarm_ = 0;  // when it was due
  bool unseen_ = false;           // the alarm came before this frame was drawn
  std::uint32_t unseen_key_ = 0;

  bool blink_step_ = false;
  bool keyferry_step_ = false;
  bool restart_step_ = false;
  bool update_step_ = false;
  bool update_busy_ = false;
  bool pending_ = false;

  bool dirty_ = false;      // canvas_ may differ from the panel
  bool need_full_ = true;   // the panel's contents are unknown
  bool full_due_ = false;   // the hourly refresh
  Rect patch_area_{};        // of the patch on the panel; no width when there is none
  bool covered_ = false;     // that patch hides part of what a decision is about
  bool failure_shown_ = false;  // that patch says a request failed
  bool drawing_clock_only_ = false;
  bool drawing_full_ = false;
  bool drawing_fast_ = false;
  bool off_drawn_ = false;
  std::int64_t settled_at_ = 0;  // a refresh of more than the clock finished
  std::int64_t draw_retry_at_ = 0;
  std::int64_t last_full_ = 0;
  int partials_ = 0;  // since the last full refresh, without clock ticks
  int fasts_ = 0;     // of any kind
  std::uint32_t full_refreshes_ = 0;
  std::uint32_t partial_refreshes_ = 0;

  std::uint8_t canvas_[kPictureBytes] = {};
  std::uint8_t shown_[kPictureBytes] = {};
};

}  // namespace keyferry::note4
