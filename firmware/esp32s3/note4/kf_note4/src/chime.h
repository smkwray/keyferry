// The sound of an alarm: two quick rising chords of fading tones, a pause, and again. Plain C++, host-tested.
#pragma once

#include <cstddef>
#include <cstdint>

namespace keyferry::note4 {

inline constexpr int kChimeRate = 16000;  // samples a second

class Chime {
 public:
  Chime();
  // The next samples. The last ones fade to silence.
  void Fill(std::int16_t* samples, std::size_t count, bool last);

 private:
  struct Tone {
    float cosine, sine;  // of its turn from one sample to the next
    float x, y;
    float loudness;
  };
  Tone tones_[4];
  std::uint32_t at_ = 0;
};

}  // namespace keyferry::note4
