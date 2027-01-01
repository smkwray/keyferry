// The microphone and the speaker, never both: 16 kHz, mono, 16 bits. The audio chip has power only while one
// of them is in use.
#pragma once

#include <cstddef>
#include <cstdint>

namespace keyferry::note4 {

inline constexpr std::size_t kMaxVoiceBytes = 60 * 16000 * 2;

// `buffer` holds kMaxVoiceBytes.
bool VoiceStart(std::uint8_t* buffer);
// Ends the recording and returns its length in bytes, or 0 when it is too short or the chip failed.
std::size_t VoiceStop();

// Repeats the chime.
bool RingStart();
// Lets it fade at once, from any task; RingStop is still due.
void RingHush();
void RingStop();

}  // namespace keyferry::note4
