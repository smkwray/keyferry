// The microphone: 16 kHz, mono, 16 bits, into one buffer. The audio chip has power only while it records.
#pragma once

#include <cstddef>
#include <cstdint>

namespace keyferry::note4 {

inline constexpr std::size_t kMaxVoiceBytes = 60 * 16000 * 2;

// `buffer` holds kMaxVoiceBytes.
bool VoiceStart(std::uint8_t* buffer);
// Ends the recording and returns its length in bytes, or 0 when it is too short or the chip failed.
std::size_t VoiceStop();

}  // namespace keyferry::note4
