#include "dashboard.h"

#include <algorithm>
#include <cstring>
#include <iterator>

namespace keyferry::note4 {
namespace {

constexpr std::int64_t kHoldMs = 500;         // shorter is a tap
constexpr std::int64_t kRecordMs = 400;       // the same where a hold records: speech should not wait
constexpr std::int64_t kHandsOnMs = 10000;    // after a press, speed matters more than a perfect picture
constexpr std::int64_t kBusyAfterMs = 400;    // quick answers skip the busy patch
constexpr std::int64_t kFailedMs = 4000;
constexpr std::int64_t kNoteMs = 4000;
constexpr std::int64_t kQuietStartMs = 6000;  // before any local screen appears after power-up
constexpr std::int64_t kRecordMaxMs = 60000;
constexpr std::int64_t kRingMs = 60000;
constexpr std::int64_t kRungMs = 1000;         // to react to an alarm that has just ended by itself
constexpr std::int64_t kAlarmLateMs = 60000;  // at most, when its deck arrives
constexpr std::int64_t kUpdateMs = 180000;    // nothing can ring while one is fetched, written and started
constexpr std::int64_t kNever = std::numeric_limits<std::int64_t>::max();
constexpr std::int64_t kRepeatWindowMs = 15000;
constexpr std::int64_t kRepeatDelayMs = 1000;
constexpr int kMaxSends = 3;
constexpr std::int64_t kHourMs = 3600000;
constexpr std::int64_t kMinuteMs = 60000;
constexpr std::int64_t kDrawRetryMs = 30000;
constexpr std::int64_t kPressRetryMs = 5000;
constexpr std::int64_t kOldNewsMs = 60000;    // on battery, a press refreshes a deck older than this
constexpr int kLowBatteryMv = 3450;
constexpr int kLowReadings = 2;
constexpr int kMaxFasts = 1;                  // they leave traces, which go once nobody is pressing buttons
constexpr int kMaxPartials = 20;
constexpr int kMaxHandsOn = 40;               // even then

}  // namespace

Dashboard::Dashboard(LocalClock local_clock, RungAlarms* rung, bool configured, bool has_keyferry)
    : local_clock_(local_clock), rung_(rung), configured_(configured), has_keyferry_(has_keyferry) {
  if (!configured) Show(Screen::kNotSetUp);
}

// --- Buttons -------------------------------------------------------------------------------------

Binding Dashboard::BindingFor(Button button, bool hold) const {
  if (screen_ == Screen::kDeck) return deck_.binding(frame_, button, hold);
  if (screen_ == Screen::kNothing || screen_ == Screen::kNoKeyferry) return {};
  // The local screens name these at the bottom.
  if (hold && button == Button::kUp) return Binding{Choice::kKeyferry, 0};
  if (hold && button == Button::kDown) return Binding{Choice::kPowerOff, 0};
  if (!hold && button == Button::kOk && configured_) return Binding{Choice::kFetch, 0};
  return {};
}

bool Dashboard::PressPending() const {
  return std::any_of(presses_, presses_ + kButtonCount, [](const Press& press) { return press.down && !press.used; });
}

// When the button will have been held long enough.
std::int64_t Dashboard::HoldAt(Button button) const {
  const bool records = BindingFor(button, true).choice == Choice::kRecord;
  return presses_[static_cast<int>(button)].at + (records ? kRecordMs : kHoldMs);
}

// The press began on the picture that is on the panel, not on the one before. What a hold does has to have
// been there to read.
bool Dashboard::SawPicture(const Press& press) const { return !dirty_ && press.at >= settled_at_; }

bool Dashboard::HoldCounts() const {
  return std::any_of(presses_, presses_ + kButtonCount,
                     [this](const Press& press) { return press.down && !press.used && SawPicture(press); });
}

bool Dashboard::HandsOn(std::int64_t now) const { return now - last_press_ < kHandsOnMs; }

void Dashboard::OnButton(Button button, bool down, std::int64_t at_ms) {
  Press& press = presses_[static_cast<int>(button)];
  if (down == press.down) return;
  if (down) {
    const bool for_alarm = ringing_ || at_ms < deaf_until_;
    press = Press{true, for_alarm, at_ms};
    last_press_ = at_ms;
    if (ringing_) StopRinging(at_ms);
    deaf_until_ = 0;  // the next one is a press like any other
    if (for_alarm) return;  // it does nothing else
    may_repeat_ = false;
    for (const Press& other : presses_) {
      if (&other != &press && other.down) {
        for (Press& each : presses_) each.used = true;  // two buttons at once mean nothing
        break;
      }
    }
    const bool old_news = !external_ && deck_.loaded() && at_ms - last_contact_ > kOldNewsMs;
    if ((failures_ > 0 || old_news) && at_ms - last_poll_ >= kPressRetryMs) next_poll_ = std::min(next_poll_, at_ms);
    if (!press.used && BindingFor(button, true).choice == Choice::kNothing) {  // nothing to wait for
      press.used = true;
      Do(BindingFor(button, false), at_ms, at_ms);
    }
    return;
  }
  press.down = false;
  if (press.used) return;
  press.used = true;
  const bool records = BindingFor(button, true).choice == Choice::kRecord;
  if (at_ms - press.at < (records ? kRecordMs : kHoldMs)) {
    Do(BindingFor(button, false), press.at, at_ms);
  } else if (!records) {
    Hold(button, at_ms);  // a refresh kept the caller from asking in time
  }
}

// A patch may cover the picture only to say that this very screen's own request failed: then the same
// button tries again.
void Dashboard::Hold(Button button, std::int64_t now) {
  Press& press = presses_[static_cast<int>(button)];
  press.used = true;
  if (!SawPicture(press)) return;
  if (!covered_ || (failure_shown_ && frame_ == failed_frame_)) Do(BindingFor(button, true), press.at, now);
}

void Dashboard::Do(Binding binding, std::int64_t press_ms, std::int64_t now) {
  if (recording_) return;
  switch (binding.choice) {
    case Choice::kNothing:
      break;
    case Choice::kShowFrame:
      Go(binding.argument, now);
      break;
    case Choice::kAct:
      if (posting_) break;
      std::memcpy(token_, deck_.token(binding.argument), kTokenBytes);
      busy_from_ = now + kBusyAfterMs;
      StartPost(RequestKind::kAct, press_ms, now);
      break;
    case Choice::kRecord:
      if (posting_) break;
      std::memcpy(token_, deck_.token(binding.argument), kTokenBytes);
      recording_ = true;
      record_step_ = true;
      record_from_ = now;
      failed_ = false;
      dirty_ = true;
      break;
    case Choice::kFetch:
      next_poll_ = now;
      if (screen_ == Screen::kDeck) {
        if (!Waiting()) busy_from_ = now + kBusyAfterMs;
        user_fetch_ = true;
      } else {
        problem_ = Screen::kConnecting;
        Show(problem_);
      }
      break;
    case Choice::kKeyferry:
      if (pending_) break;
      if (has_keyferry_) {
        keyferry_step_ = true;
      } else {
        screen_after_note_ = screen_;
        note_until_ = now + kNoteMs;
        Show(Screen::kNoKeyferry);
      }
      break;
    case Choice::kPowerOff:
      Show(Screen::kOff);
      break;
    case Choice::kRestart:
      if (!pending_) restart_step_ = true;
      break;
    case Choice::kUpdate:
      update_step_ = true;
      break;
  }
}

// --- Screens and requests ------------------------------------------------------------------------

void Dashboard::Show(Screen screen) {
  if (screen_ == Screen::kOff || screen_ == Screen::kLowBattery) return;  // final
  if (screen_ == screen) return;
  screen_ = screen;
  dirty_ = true;
}

void Dashboard::Go(int frame, std::int64_t now) {
  if (frame == frame_) return;
  frame_ = frame;
  arrived_ = now;
  arriving_ = true;
  dirty_ = true;
}

void Dashboard::StartPost(RequestKind kind, std::int64_t press_ms, std::int64_t now) {
  posting_ = true;
  post_kind_ = kind;
  post_frame_ = frame_;
  post_press_ = press_ms;
  post_at_ = now;
  post_sends_ = 0;
  may_repeat_ = true;
  failed_ = false;
  dirty_ = true;
}

void Dashboard::Fail(int frame, std::int64_t now) {
  failed_ = true;
  failed_frame_ = frame;
  failed_new_ = true;
  failed_until_ = now + kFailedMs;
  dirty_ = true;
}

// The user has done something else since, or it is too late.
bool Dashboard::RepeatOver(std::int64_t now) const {
  return post_sends_ > 0 && (!may_repeat_ || now >= post_press_ + kRepeatWindowMs);
}

// The reply leaves it open whether the POST arrived, and there is time to send it again.
bool Dashboard::RepeatNext(std::int64_t now) const {
  return (reply_ == Reply::kNoAnswer || reply_ == Reply::kNoWifi) && post_sends_ < kMaxSends &&
         !RepeatOver(now + kRepeatDelayMs);
}

// Back to the screen that was decided on, so that trying again means the same thing. A deck that came
// since may have moved it or changed it: then nothing may be tried again under the patch.
void Dashboard::GiveUpPost(std::int64_t now) {
  posting_ = false;
  user_fetch_ = false;  // or its busy patch would hide the failure
  if (screen_ == Screen::kDeck && post_frame_ >= 0) Go(post_frame_, now);
  Fail(post_frame_, now);
  next_poll_ = now + kFailedMs;  // find out what the host made of it
}

void Dashboard::SchedulePoll(std::int64_t now) {
  if (failures_ == 0) {
    next_poll_ = now + (deck_.loaded() ? deck_.poll_seconds(external_) : 60) * std::int64_t{1000};
    return;
  }
  const std::int64_t first = external_ ? 2000 : 15000;
  const std::int64_t most = external_ ? kMinuteMs : kHourMs;
  next_poll_ = now + std::min(most, first << std::min(failures_ - 1, 10));
}

void Dashboard::OnPower(bool external, int battery_mv, std::int64_t now_ms) {
  if (external != external_) {
    external_ = external;
    if (external) {
      next_poll_ = now_ms;
    } else if (failures_ == 0 && deck_.loaded()) {
      next_poll_ = last_poll_ + deck_.poll_seconds(false) * std::int64_t{1000};
    }
  }
  // Radio bursts sag the battery, so one low reading is not enough.
  low_readings_ = !external && battery_mv > 0 && battery_mv < kLowBatteryMv ? low_readings_ + 1 : 0;
}

void Dashboard::OnReply(Reply reply, const Deck& deck, const Time& time) {
  // Applying a poll may wait until after a recording has ended.
  update_busy_ = recording_ || posting_;
  has_reply_ = true;
  reply_ = reply;
  if (reply == Reply::kDeck) {
    incoming_ = deck;
    incoming_unix_ = time.unix_ms;
  }
  if (reply == Reply::kDeck || reply == Reply::kUnchanged) last_contact_ = time.ms;
}

void Dashboard::ApplyReply(std::int64_t now) {
  has_reply_ = false;
  in_flight_ = false;
  const bool good = reply_ == Reply::kDeck || (reply_ == Reply::kUnchanged && in_flight_kind_ == RequestKind::kPoll);
  failures_ = good ? 0 : failures_ + 1;
  if (in_flight_kind_ == RequestKind::kPoll) {
    SchedulePoll(now);
    if (!good && deck_.loaded()) {
      if (user_fetch_) Fail(-1, now);
    } else if (!good) {
      problem_ = reply_ == Reply::kNoWifi    ? Screen::kNoWifi
                 : reply_ == Reply::kRefused ? Screen::kRefused
                                             : Screen::kNoHost;
      if (screen_ == Screen::kNoKeyferry) screen_after_note_ = problem_;
      else if (screen_ != Screen::kNothing) Show(problem_);
    }
    user_fetch_ = false;
  } else if (good) {
    posting_ = false;
    user_fetch_ = false;  // a fetch asked for meanwhile has its deck too
    SchedulePoll(now);
  } else if (RepeatNext(now)) {
    post_at_ = now + kRepeatDelayMs;
    return;
  } else {
    GiveUpPost(now);
  }
  if (reply_ == Reply::kDeck) TakeDeck(in_flight_kind_ != RequestKind::kPoll, now);
}

void Dashboard::TakeDeck(bool answer, std::int64_t now) {
  const bool first = !deck_.loaded();
  if (ringing_) {
    const int same = first || answer ? -1 : incoming_.Find(deck_.key(frame_));
    if (same < 0 || incoming_.alarm(same) != ring_alarm_) StopRinging(now);
  }
  const int kept = first || answer ? -1 : incoming_.Find(deck_.key(frame_));
  post_frame_ = -1;
  failed_frame_ = -1;
  if (!first && incoming_.alert() != deck_.alert()) blink_step_ = true;
  const bool commanded = !first && incoming_.command_number() != deck_.command_number();
  SortAlarms();
  deck_ = incoming_;
  if (kept >= 0) {
    frame_ = kept;
  } else {
    frame_ = first || answer ? deck_.start() : deck_.home();
    arrived_ = now;
    arriving_ = true;
  }
  SchedulePoll(now);
  dirty_ = true;
  if (screen_ == Screen::kNoKeyferry) {
    screen_after_note_ = Screen::kDeck;
  } else {
    Show(Screen::kDeck);
  }
  if (commanded) Do(Binding{deck_.command(), 0}, now, now);
}

void Dashboard::OnRecorded(bool usable, std::int64_t now_ms) {
  recording_ = false;
  dirty_ = true;
  if (!usable) {
    Fail(frame_, now_ms);
    return;
  }
  busy_from_ = now_ms;
  StartPost(RequestKind::kVoice, now_ms, now_ms);
}

// --- Alarms --------------------------------------------------------------------------------------

// Which alarms of the incoming deck are to ring. One that the present deck has too stays as it is, so it is not
// late while it waits for its turn.
void Dashboard::SortAlarms() {
  bool to_ring[kMaxFrames] = {};
  for (int i = 0; i < incoming_.frames(); ++i) {
    const std::uint32_t at = incoming_.alarm(i);
    if (at == 0) continue;
    const std::uint32_t key = incoming_.key(i);
    const int before = deck_.loaded() ? deck_.Find(key) : -1;
    if (before >= 0 && deck_.alarm(before) == at) {
      to_ring[i] = to_ring_[before];
      continue;
    }
    const bool rang = std::any_of(std::begin(rung_->last), std::end(rung_->last),
                                  [&](const auto& rung) { return rung.at == at && rung.key == key; });
    to_ring[i] = !rang && at * std::int64_t{1000} >= incoming_unix_ - kAlarmLateMs;
  }
  std::copy(std::begin(to_ring), std::end(to_ring), to_ring_);
}

// The frame with the earliest alarm that is still to ring, or -1.
int Dashboard::FirstAlarm() const {
  int first = -1;
  for (int i = 0; deck_.loaded() && i < deck_.frames(); ++i) {
    if (to_ring_[i] && (first < 0 || deck_.alarm(i) < deck_.alarm(first))) first = i;
  }
  return first;
}

// Milliseconds until then, not above 0 once it is due.
std::int64_t Dashboard::AlarmIn(const Time& time) const {
  const int first = FirstAlarm();
  return first < 0 || time.unix_ms <= 0 ? kNever : deck_.alarm(first) * std::int64_t{1000} - time.unix_ms;
}

// What became of a POST is shown once the alarm's screen has been: of one that rings or is due. An answer
// without that alarm ends it instead.
bool Dashboard::AlarmFirst(const Time& time) const {
  if (!ringing_ && (screen_ != Screen::kDeck || AlarmIn(time) > 0)) return false;
  if (!has_reply_ || reply_ != Reply::kDeck) return true;
  const int frame = ringing_ ? frame_ : FirstAlarm();
  const int next = incoming_.Find(deck_.key(frame));
  return next >= 0 && incoming_.alarm(next) == deck_.alarm(frame);
}

void Dashboard::RingAlarm(std::int64_t now) {
  const int frame = FirstAlarm();
  to_ring_[frame] = false;
  rung_->last[rung_->count++ % std::size(rung_->last)] = {deck_.key(frame), deck_.alarm(frame)};
  unseen_ = arriving_;
  unseen_key_ = deck_.key(frame_);
  Go(frame, now);
  Ring(now, kRingMs);
}

void Dashboard::Ring(std::int64_t now_ms, std::int64_t length_ms) {
  if (ringing_ || recording_) return;
  ringing_ = true;
  ring_until_ = now_ms + length_ms;
  ring_alarm_ = deck_.loaded() ? deck_.alarm(frame_) : 0;
  dirty_ = true;  // without a patch
}

void Dashboard::StopRinging(std::int64_t now) {
  ringing_ = false;
  deaf_until_ = now + kRungMs;
  arrived_ = now;  // the idle time starts here
  dirty_ = true;
  if (unseen_) {
    const int frame = deck_.Find(unseen_key_);
    Go(frame < 0 ? deck_.home() : frame, now);
  }
  unseen_ = false;
}

// --- Time ----------------------------------------------------------------------------------------

bool Dashboard::ClockShown() const { return screen_ == Screen::kDeck && deck_.shows_clock(frame_); }

void Dashboard::Advance(const Time& time) {
  const std::int64_t now = time.ms;
  for (int i = 0; i < kButtonCount; ++i) {
    const auto button = static_cast<Button>(i);
    if (presses_[i].down && !presses_[i].used && now >= HoldAt(button)) Hold(button, now);
  }
  if (recording_ && !record_step_ && !stop_step_) {
    const bool released = std::none_of(presses_, presses_ + kButtonCount, [](const Press& press) { return press.down; });
    if (released || now - record_from_ >= kRecordMaxMs) stop_step_ = true;
  }
  // While a press is undecided, nothing may change the screen it refers to.
  if (!PressPending() && !recording_) AdvanceBackground(time);
}

void Dashboard::AdvanceBackground(const Time& time) {
  const std::int64_t now = time.ms;
  if (ringing_ && now >= ring_until_) StopRinging(now);
  if (has_reply_ && (in_flight_kind_ == RequestKind::kPoll || RepeatNext(now) || !AlarmFirst(time))) ApplyReply(now);
  if (posting_ && !in_flight_ && RepeatOver(now) && !AlarmFirst(time)) GiveUpPost(now);
  if (low_readings_ >= kLowReadings) {
    Show(Screen::kLowBattery);
    ringing_ = false;
  }
  if (screen_ == Screen::kNothing && now >= kQuietStartMs) Show(problem_);
  if (screen_ == Screen::kNoKeyferry && now >= note_until_) Show(screen_after_note_);
  if (failed_ && now >= failed_until_) {
    failed_ = false;
    dirty_ = true;
  }
  const bool busy = Waiting() && now >= busy_from_;
  if (busy != busy_shown_) {
    busy_shown_ = busy;
    dirty_ = true;
  }
  if (!deck_.loaded()) return;

  const std::int64_t stale_after = deck_.stale_seconds() * std::int64_t{1000};
  const bool stale = stale_after > 0 && now - last_contact_ >= stale_after;
  if (stale != stale_) {
    stale_ = stale;
    dirty_ = true;
  }
  if (screen_ != Screen::kDeck) return;

  // The next alarm starts anew, once the caller has ended the last one.
  if (!ringing_ && !sounding_ && AlarmIn(time) <= 0) RingAlarm(now);

  const int idle = deck_.idle_seconds(frame_);
  if (idle > 0 && !arriving_ && !Waiting() && !ringing_ &&
      now >= std::max(arrived_, last_press_) + idle * std::int64_t{1000}) {
    Go(deck_.idle_frame(frame_), now);
    arrived_ = now;  // a frame may name itself
  }
  int minute_of_day = -1;
  if (ClockShown() && time.unix_ms > 0) {
    int hour = 0;
    int minute = 0;
    local_clock_(time.unix_ms / 1000, deck_.zone(), &hour, &minute);
    minute_of_day = hour * 60 + minute;
  }
  if (ClockShown() && minute_of_day != clock_) {
    if (now - last_full_ >= kHourMs) full_due_ = true;
    dirty_ = true;
  }
  clock_ = minute_of_day;
}

// --- Drawing -------------------------------------------------------------------------------------

bool Dashboard::PatchNow(Patch* patch) const {
  if (screen_ != Screen::kDeck || ringing_) return false;
  if (recording_) {
    *patch = Patch::kListening;
  } else if (busy_shown_) {
    *patch = Patch::kBusy;
  } else if (failed_) {
    *patch = Patch::kFailed;
  } else if (stale_ && ClockShown()) {  // it covers part of the screen with the clock
    *patch = Patch::kStale;
  } else {
    return false;
  }
  return deck_.has(*patch);
}

void Dashboard::Compose() {
  if (screen_ == Screen::kOff && deck_.loaded() && deck_.has(Patch::kPoweredOff)) {
    std::memset(canvas_, 0xFF, sizeof(canvas_));
    deck_.Draw(Patch::kPoweredOff, canvas_);
    return;
  }
  if (screen_ != Screen::kDeck) {
    DrawScreen(screen_, canvas_);
    return;
  }
  deck_.DrawFrame(frame_, canvas_);
  if (deck_.shows_clock(frame_)) deck_.DrawClock(clock_ < 0 ? -1 : clock_ / 60, clock_ % 60, canvas_);
  Patch patch;
  if (PatchNow(&patch)) deck_.Draw(patch, canvas_);
}

bool Dashboard::SameOutside(const Rect& area) const {
  for (int y = 0; y < kPanelHeight; ++y) {
    const std::uint8_t* const a = canvas_ + y * kPanelStride;
    const std::uint8_t* const b = shown_ + y * kPanelStride;
    if (y < area.y || y >= area.y + area.height) {
      if (std::memcmp(a, b, kPanelStride) != 0) return false;
      continue;
    }
    const int left = area.x / 8;
    const int right = (area.x + area.width) / 8;
    if (std::memcmp(a, b, static_cast<std::size_t>(left)) != 0 ||
        std::memcmp(a + right, b + right, static_cast<std::size_t>(kPanelStride - right)) != 0) {
      return false;
    }
  }
  return true;
}

Step Dashboard::DrawStep(std::int64_t now) {
  Step step;
  step.kind = Step::Kind::kDraw;
  step.area = kWholePanel;
  const bool last = screen_ == Screen::kOff || screen_ == Screen::kLowBattery;
  drawing_clock_only_ = ClockShown() && SameOutside(deck_.clock_area());
  drawing_fast_ = HandsOn(now);
  step.full = need_full_ || full_due_ || last ||
              (drawing_fast_ ? partials_ >= kMaxHandsOn
                             : fasts_ > kMaxFasts || (partials_ >= kMaxPartials && !drawing_clock_only_));
  step.fast = drawing_fast_ = drawing_fast_ && !step.full;
  drawing_full_ = step.full;
  if (step.full) drawing_clock_only_ = false;
  if (step.full || step.fast) return step;
  if (drawing_clock_only_) {
    step.area = deck_.clock_area();
    return step;
  }
  Patch patch;
  if (PatchNow(&patch) && SameOutside(deck_.area(patch))) {
    step.area = deck_.area(patch);
  } else if (patch_area_.width > 0 && SameOutside(patch_area_)) {
    step.area = patch_area_;
  }
  return step;
}

void Dashboard::OnDrawn(bool ok, std::int64_t now_ms) {
  if (screen_ == Screen::kOff || screen_ == Screen::kLowBattery) off_drawn_ = true;  // even if it failed
  if (!ok) {
    need_full_ = true;
    draw_retry_at_ = now_ms + kDrawRetryMs;
    return;
  }
  dirty_ = false;
  std::memcpy(shown_, canvas_, sizeof(shown_));
  Patch patch;
  const bool patched = PatchNow(&patch);
  patch_area_ = patched ? deck_.area(patch) : Rect{};
  covered_ = patched && patch != Patch::kStale;
  failure_shown_ = patched && patch == Patch::kFailed;
  if (drawing_full_) {
    need_full_ = false;
    full_due_ = false;
    partials_ = 0;
    fasts_ = 0;
    last_full_ = now_ms;
    ++full_refreshes_;
  } else {
    ++partial_refreshes_;
    if (!drawing_clock_only_) ++partials_;
    if (drawing_fast_) ++fasts_;
  }
  if (!drawing_clock_only_ || arriving_) settled_at_ = now_ms;  // a tick leaves the same screen to read
  if (arriving_) {
    arriving_ = false;
    arrived_ = now_ms;
  }
  if (failed_new_) {
    failed_new_ = false;
    failed_until_ = now_ms + kFailedMs;
  }
}

// --- What next -----------------------------------------------------------------------------------

std::int64_t Dashboard::WakeAt(const Time& time) const {
  std::int64_t at = kNever;
  const auto consider = [&](bool applies, std::int64_t when) {
    if (applies) at = std::min(at, when);
  };
  for (int i = 0; i < kButtonCount; ++i) {
    consider(presses_[i].down && !presses_[i].used, HoldAt(static_cast<Button>(i)));
  }
  consider(recording_, record_from_ + kRecordMaxMs);
  consider(dirty_ && screen_ != Screen::kNothing, draw_retry_at_);
  const bool over = posting_ && RepeatOver(time.ms);
  consider(configured_ && !in_flight_ && !recording_ && !over, posting_ ? post_at_ : next_poll_);
  if (PressPending() || recording_) return at;  // the rest waits for the button
  consider(ringing_, ring_until_);
  consider(screen_ == Screen::kNothing, kQuietStartMs);
  consider(screen_ == Screen::kNoKeyferry, note_until_);
  consider(failed_, failed_until_);
  consider(Waiting() && !busy_shown_, busy_from_);
  if (screen_ == Screen::kDeck) {
    const int idle = deck_.idle_seconds(frame_);
    consider(idle > 0 && !Waiting() && !ringing_, std::max(arrived_, last_press_) + idle * std::int64_t{1000});
    const std::int64_t alarm = AlarmIn(time);
    consider(alarm != kNever && !ringing_, time.ms + alarm);
    consider(!stale_ && deck_.stale_seconds() > 0, last_contact_ + deck_.stale_seconds() * std::int64_t{1000});
    consider(ClockShown() && time.unix_ms > 0, time.ms + kMinuteMs - time.unix_ms % kMinuteMs);
  }
  return at;
}

Step Dashboard::Next(const Time& time) {
  Step step;
  if (off_drawn_) {
    step.kind = Step::Kind::kPowerOff;
    return step;
  }
  Advance(time);
  const bool leaving = screen_ == Screen::kOff || screen_ == Screen::kLowBattery;
  if (pending_) next_poll_ = std::min(next_poll_, last_poll_ + 15000);
  if (ringing_ != sounding_) {  // before anything that restarts or records
    sounding_ = ringing_;
    step.kind = ringing_ ? Step::Kind::kRing : Step::Kind::kStopRinging;
    return step;
  }
  if (update_step_ && !leaving) {
    update_step_ = false;
    if (pending_ || update_busy_ || posting_ || recording_ || ringing_ || AlarmIn(time) < kUpdateMs) {
      step.kind = Step::Kind::kRefuseUpdate;
      return step;
    }
    step.kind = Step::Kind::kUpdate;
    step.request = RequestKind::kFirmware;
    DrawScreen(Screen::kUpdating, canvas_);
    need_full_ = dirty_ = true;  // restore the dashboard if the transfer fails
    draw_retry_at_ = 0;
    for (Press& press : presses_) press = {};
    return step;
  }
  if (keyferry_step_ && !leaving && !ringing_) {
    keyferry_step_ = false;
    step.kind = Step::Kind::kKeyferry;
    return step;
  }
  if (restart_step_ && !leaving && !ringing_) {
    restart_step_ = false;
    step.kind = Step::Kind::kRestart;
    return step;
  }
  if (record_step_) {
    record_step_ = false;
    step.kind = Step::Kind::kRecord;
    return step;
  }
  if (stop_step_) {
    stop_step_ = false;
    step.kind = Step::Kind::kStopRecording;
    return step;
  }
  // Requests run alongside a refresh, so they start before it.
  const bool over = posting_ && RepeatOver(time.ms);
  if (configured_ && !leaving && !in_flight_ && !recording_ && !over && time.ms >= (posting_ ? post_at_ : next_poll_)) {
    in_flight_ = true;
    in_flight_kind_ = posting_ ? post_kind_ : RequestKind::kPoll;
    if (posting_) {
      ++post_sends_;
    } else {
      last_poll_ = time.ms;
    }
    step.kind = Step::Kind::kRequest;
    step.request = in_flight_kind_;
    step.repeat = posting_ && post_sends_ > 1;
    return step;
  }
  if (blink_step_ && !ringing_) {
    blink_step_ = false;
    step.kind = Step::Kind::kBlink;
    return step;
  }
  if (dirty_ && screen_ != Screen::kNothing && time.ms >= draw_retry_at_) {
    Compose();
    if (!need_full_ && !full_due_ && !leaving && std::memcmp(canvas_, shown_, sizeof(canvas_)) == 0) {
      dirty_ = false;  // the panel already shows it
      if (arriving_) arrived_ = time.ms;
      arriving_ = false;
    } else {
      return DrawStep(time.ms);
    }
  }
  step.until_ms = WakeAt(time);
  return step;
}

}  // namespace keyferry::note4
