#define _CRT_SECURE_NO_WARNINGS
#include "x4_screen.h"

#include <array>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace {

using namespace keyferry;
using namespace keyferry::x4;
using Frame = std::vector<std::uint8_t>;

constexpr std::array kLinks{Link::kStarting, Link::kLocked, Link::kConnecting, Link::kAuthenticated,
                            Link::kFault};
constexpr std::array kResults{protocol::ResultCode::kEmitted, protocol::ResultCode::kAborted,
                              protocol::ResultCode::kRejected, protocol::ResultCode::kUnknown,
                              protocol::ResultCode{}};
constexpr std::array kStores{StoreStatus::kReady, StoreStatus::kMissing, StoreStatus::kInvalid,
                             StoreStatus::kOverlap, StoreStatus::kNvsError};
constexpr std::array kExits{ExitState::kIdle, ExitState::kWaiting, ExitState::kConfirmed,
                            ExitState::kOffline, ExitState::kUnconfirmed, ExitState::kTimeout,
                            ExitState::kUsbError, ExitState::kPanelError};

Frame Render(const Screen& screen, bool rotated) {
  Frame frame(render::kRow * render::kHeight);
  render::Canvas canvas(frame.data(), rotated);
  render::Paint(canvas, screen);
  return frame;
}

bool SameRows(const Frame& a, const Frame& b, int first, int end) {
  for (int row = first; row < end; ++row) {
    for (int column = 0; column < render::kRow; ++column) {
      if (a[row * render::kRow + column] != b[row * render::kRow + column]) return false;
    }
  }
  return true;
}

// Partial refreshes redraw only the dynamic band; everything else must never change.
void StateChangesStayInsidePartialWindow() {
  for (const bool rotated : {false, true}) {
    const Frame base = Render(Screen{}, rotated);
    const int top = rotated ? render::kHeight - render::kDynamicEnd : render::kDynamicTop;
    const int end = rotated ? render::kHeight - render::kDynamicTop : render::kDynamicEnd;
    for (const auto link : kLinks)
      for (const bool armed : {false, true})
        for (const auto result : kResults)
          for (const auto stores : kStores)
            for (const auto exit : kExits) {
              const Frame frame = Render(Screen{link, armed, result, stores, exit}, rotated);
              assert(SameRows(frame, base, 0, top));
              assert(SameRows(frame, base, end, render::kHeight));
            }
  }
}

void TextFitsTheScreen() {
  constexpr int right = render::kWidth - render::kMargin;
  for (const auto link : kLinks) {
    assert(render::kMargin + 44 + render::Canvas::Width(assets::kStatus, render::LinkWord(link)) <= right);
  }
  const int value_x = render::kMargin + render::Canvas::Width(assets::kBody, "Last command") + 28;
  for (const auto result : kResults) {
    assert(value_x + render::Canvas::Width(assets::kBodyBold, render::ResultWord(result)) <= right);
  }
  for (const auto stores : kStores)
    for (const auto exit : kExits) {
      const Screen screen{Link::kAuthenticated, false, {}, stores, exit};
      assert(render::kMargin + render::Canvas::Width(assets::kBodyBold, render::Notice(screen)) <= right);
    }
}

void WritePreviews() {
  const char* directory = std::getenv("KF_X4_SCREEN_PREVIEW_DIR");
  if (directory == nullptr) return;
  const std::array<std::pair<const char*, Screen>, 4> samples{{
      {"connected", {Link::kAuthenticated, false, protocol::ResultCode::kEmitted, StoreStatus::kReady,
                     ExitState::kIdle}},
      {"connecting", {Link::kConnecting, false, protocol::ResultCode{}, StoreStatus::kReady, ExitState::kIdle}},
      {"typing", {Link::kAuthenticated, true, protocol::ResultCode::kEmitted, StoreStatus::kReady,
                  ExitState::kIdle}},
      {"leaving", {Link::kAuthenticated, false, protocol::ResultCode::kEmitted, StoreStatus::kReady,
                   ExitState::kWaiting}},
  }};
  for (const auto& [name, screen] : samples) {
    const Frame frame = Render(screen, false);
    const std::string path = std::string(directory) + "/" + name + ".pbm";
    FILE* file = std::fopen(path.c_str(), "wb");
    assert(file != nullptr);
    std::fprintf(file, "P4\n%d %d\n", render::kWidth, render::kHeight);
    // PBM uses 1 for black; the panel frame uses 0 for black.
    for (const auto byte : frame) std::fputc(static_cast<std::uint8_t>(~byte), file);
    std::fclose(file);
  }
}

}  // namespace

int main() {
  StateChangesStayInsidePartialWindow();
  TextFitsTheScreen();
  WritePreviews();
  std::puts("x4 screen tests passed");
  return 0;
}
