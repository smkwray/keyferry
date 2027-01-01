#include "settings.h"

#include <cstring>

namespace keyferry::note4 {
namespace {

std::uint32_t Crc32(const std::uint8_t* data, std::size_t size) {
  std::uint32_t crc = 0xFFFFFFFFu;
  for (std::size_t i = 0; i < size; ++i) {
    crc ^= data[i];
    for (int bit = 0; bit < 8; ++bit) crc = (crc >> 1) ^ ((crc & 1) != 0 ? 0xEDB88320u : 0u);
  }
  return ~crc;
}

struct Reader {
  const std::uint8_t* at;
  std::size_t left;
  bool ok = true;

  const std::uint8_t* Take(std::size_t count) {
    if (!ok || count > left) {
      ok = false;
      return nullptr;
    }
    const std::uint8_t* const taken = at;
    at += count;
    left -= count;
    return taken;
  }
  std::uint32_t Number(int bytes) {
    const std::uint8_t* const p = Take(static_cast<std::size_t>(bytes));
    std::uint32_t value = 0;
    for (int i = 0; p != nullptr && i < bytes; ++i) value |= static_cast<std::uint32_t>(p[i]) << (8 * i);
    return value;
  }
  template <std::size_t N>
  std::size_t Text(char (&out)[N], std::size_t least, bool (*allowed)(std::uint8_t)) {
    const std::size_t length = Number(1);
    const std::uint8_t* const p = length >= least && length < N ? Take(length) : nullptr;
    if (p == nullptr) {
      ok = false;
      return 0;
    }
    for (std::size_t i = 0; i < length; ++i) ok = ok && allowed(p[i]);
    std::memcpy(out, p, length);
    out[length] = '\0';
    return length;
  }
};

bool NotNul(std::uint8_t c) { return c != 0; }
bool Visible(std::uint8_t c) { return c > 32 && c < 127; }
bool HostCharacter(std::uint8_t c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '.';
}

bool SameIgnoringCase(const char* a, const char* b, std::size_t size) {
  for (std::size_t i = 0; i < size; ++i) {
    const char lower = a[i] >= 'A' && a[i] <= 'Z' ? static_cast<char>(a[i] + 32) : a[i];
    if (lower != b[i]) return false;
  }
  return true;
}

bool Digits(const char* text, std::size_t size, std::int64_t* out) {
  if (size == 0 || size > 12) return false;
  *out = 0;
  for (std::size_t i = 0; i < size; ++i) {
    if (text[i] < '0' || text[i] > '9') return false;
    *out = *out * 10 + (text[i] - '0');
  }
  return true;
}

}  // namespace

bool ParseSettings(const std::uint8_t* data, std::size_t size, Settings* out) {
  if (data == nullptr || size < 8 || size > kMaxSettingsBytes || std::memcmp(data, "KFD1", 4) != 0) return false;
  Reader crc{data + size - 4, 4};
  if (crc.Number(4) != Crc32(data, size - 4)) return false;
  Reader in{data + 4, size - 8};
  out->network_count = static_cast<int>(in.Number(1));
  if (out->network_count < 1 || out->network_count > kMaxNetworks) return false;
  for (int i = 0; i < out->network_count; ++i) {
    in.Text(out->networks[i].name, 1, NotNul);
    const std::size_t length = in.Text(out->networks[i].password, 0, NotNul);
    if (length > 0 && length < 8) return false;  // WPA's minimum; empty is an open network
  }
  out->port = static_cast<std::uint16_t>(in.Number(2));
  out->host_count = static_cast<int>(in.Number(1));
  if (out->host_count < 1 || out->host_count > kMaxHosts) return false;
  for (int i = 0; i < out->host_count; ++i) in.Text(out->hosts[i], 1, HostCharacter);
  in.Text(out->tls_name, 1, HostCharacter);
  in.Text(out->token, 16, Visible);
  out->certificate_bytes = in.Number(2);
  const std::uint8_t* const certificate =
      out->certificate_bytes > 0 && out->certificate_bytes <= kMaxCertificateBytes ? in.Take(out->certificate_bytes)
                                                                                 : nullptr;
  if (certificate == nullptr || !in.ok || in.left != 0 || out->port == 0) return false;
  std::memcpy(out->certificate, certificate, out->certificate_bytes);
  return true;
}

bool ParseAnswerHead(const char* text, std::size_t size, AnswerHead* out) {
  *out = AnswerHead{};
  constexpr char kVersion[] = "HTTP/1.1 ";
  constexpr std::size_t kVersionBytes = sizeof(kVersion) - 1;
  if (size < kVersionBytes + 7 || std::memcmp(text, kVersion, kVersionBytes) != 0 ||
      std::memcmp(text + size - 4, "\r\n\r\n", 4) != 0) {
    return false;
  }
  std::int64_t number = 0;
  if (!Digits(text + kVersionBytes, 3, &number) || number < 200) return false;
  out->status = static_cast<int>(number);
  bool has_length = false;

  const char* const end = text + size - 2;  // the blank line
  const char* line = static_cast<const char*>(std::memchr(text, '\n', size)) + 1;
  while (line < end) {
    const char* const stop = static_cast<const char*>(std::memchr(line, '\n', static_cast<std::size_t>(end - line)));
    if (stop == nullptr || stop == line || stop[-1] != '\r') return false;
    const char* const colon = static_cast<const char*>(std::memchr(line, ':', static_cast<std::size_t>(stop - line)));
    if (colon == nullptr) return false;
    const auto name_is = [&](const char* name) {
      const std::size_t length = std::strlen(name);
      return static_cast<std::size_t>(colon - line) == length && SameIgnoringCase(line, name, length);
    };
    const char* value = colon + 1;
    while (*value == ' ') ++value;  // stops at the '\r' at the latest
    const auto length = static_cast<std::size_t>(stop - 1 - value);
    if (name_is("content-length")) {
      if (has_length || !Digits(value, length, &number) || number > INT32_MAX) return false;
      has_length = true;
      out->body_bytes = static_cast<std::size_t>(number);
    } else if (name_is("transfer-encoding")) {
      return false;
    } else if (name_is("x-time")) {
      if (!Digits(value, length, &out->unix_seconds)) return false;
    } else if (name_is("connection")) {
      out->close = length == 5 && SameIgnoringCase(value, "close", 5);
    }
    line = stop + 1;
  }
  if (out->status == 204 || out->status == 304) {
    out->body_bytes = 0;
    return true;
  }
  return has_length;
}

}  // namespace keyferry::note4
