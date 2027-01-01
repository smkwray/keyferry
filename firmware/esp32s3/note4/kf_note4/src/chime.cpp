#include "chime.h"

#include <algorithm>
#include <cmath>
#include <iterator>

namespace keyferry::note4 {
namespace {

// D6, F sharp, A and D7: high enough for a small speaker to be loud.
constexpr float kHertz[] = {1174.66f, 1479.98f, 1760.0f, 2349.32f};
constexpr std::uint32_t kApart = kChimeRate * 13 / 100;  // from one tone to the next
constexpr std::uint32_t kAgain = kChimeRate * 6 / 10;    // from the first chord to the second
constexpr std::uint32_t kRepeat = kChimeRate * 2;
constexpr std::uint32_t kAttack = kChimeRate * 4 / 1000;
constexpr float kFadeSeconds = 0.16f;  // to 37 %
constexpr float kLevel = 18500.0f;     // of one tone; they overlap and together reach 92 %
constexpr float kFirstLevel = 0.5f;    // of that, the first time

}  // namespace

Chime::Chime() {
  for (std::size_t i = 0; i < std::size(tones_); ++i) {
    const float turn = 2 * 3.14159265f * kHertz[i] / kChimeRate;
    tones_[i] = {std::cos(turn), std::sin(turn), 1, 0, 0};
  }
}

void Chime::Fill(std::int16_t* samples, std::size_t count, bool last) {
  static const float shrink = std::exp(-1.0f / (kFadeSeconds * kChimeRate));
  for (std::size_t n = 0; n < count; ++n, ++at_) {
    const std::uint32_t at = at_ % kRepeat;
    float sum = 0;
    for (std::uint32_t i = 0; i < std::size(tones_); ++i) {
      Tone& tone = tones_[i];
      if (at == 0) tone = {tone.cosine, tone.sine, 1, 0, 0};
      for (const std::uint32_t start : {i * kApart, i * kApart + kAgain}) {
        if (at >= start && at < start + kAttack) tone.loudness += 1.0f / kAttack;  // swells, without a click
      }
      const float x = tone.x * tone.cosine - tone.y * tone.sine;
      tone.y = tone.x * tone.sine + tone.y * tone.cosine;
      tone.x = x;
      tone.loudness *= shrink;
      sum += tone.loudness * tone.y;
    }
    sum *= at_ < kRepeat ? kLevel * kFirstLevel : kLevel;
    if (last) sum *= static_cast<float>(count - n) / static_cast<float>(count);
    samples[n] = static_cast<std::int16_t>(std::clamp(sum, -32767.0f, 32767.0f));
  }
}

}  // namespace keyferry::note4
