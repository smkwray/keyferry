// The 4.2" black and white panel (SSD2683, 400 x 300). Its power rail is on only during a refresh, and
// between fast ones until PanelRest.
#pragma once

#include <cstdint>

#include "deck.h"

namespace keyferry::note4 {

// Passes time while the panel works, until `until_ms` at the latest; returning early is fine. If it uses
// light sleep, the panel wakes the chip when it is done.
using PanelWait = void (*)(std::int64_t until_ms);
bool PanelInit(PanelWait wait);

// Both block until the panel is done. False means it did not answer: what it shows is then unknown,
// and only a full refresh may follow.
bool PanelFull(const std::uint8_t* picture);
// Turns `old` into `picture` within the area, whose x and width are multiples of 8. `old` is what
// the panel shows now.
bool PanelPartial(const std::uint8_t* old, const std::uint8_t* picture, const Rect& area);
// The same for the whole panel, sooner: the picture starts to change at once if PanelWarm came before or
// the last one was fast too. It leaves traces that a full refresh removes.
bool PanelFast(const std::uint8_t* old, const std::uint8_t* picture);
bool PanelWarm();
void PanelRest();
int PanelCelsius();  // at the last full refresh

}  // namespace keyferry::note4
