#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

enum hid_report_type_t { HID_REPORT_TYPE_INPUT = 1, HID_REPORT_TYPE_OUTPUT = 2 };
bool tud_hid_n_ready(std::uint8_t instance);
bool tud_hid_n_report(std::uint8_t instance, std::uint8_t id, const void* bytes,
                      std::uint16_t length);

inline constexpr int pdTRUE = 1;
inline constexpr int pdPASS = 1;
inline constexpr std::uint32_t portMAX_DELAY = UINT32_MAX;

struct StaticQueue_t {
  std::size_t size{};
  std::uint8_t* storage{};
  bool full{};
};
using QueueHandle_t = StaticQueue_t*;

inline QueueHandle_t xQueueCreateStatic(unsigned, std::size_t size, std::uint8_t* storage,
                                        StaticQueue_t* queue) {
  *queue = {size, storage, false};
  return queue;
}
inline int xQueueSend(QueueHandle_t queue, const void* item, unsigned) {
  if (queue->full) return 0;
  std::memcpy(queue->storage, item, queue->size);
  queue->full = true;
  return pdTRUE;
}
inline int xQueueReceive(QueueHandle_t queue, void* item, unsigned) {
  if (!queue->full) return 0;
  std::memcpy(item, queue->storage, queue->size);
  queue->full = false;
  return pdTRUE;
}
inline void xQueueReset(QueueHandle_t queue) { queue->full = false; }
