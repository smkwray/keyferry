// What setup installs: Wi-Fi networks, where the host is and how to recognize it, and the device's token.
// Plain C++, host-tested; setup_note4.py writes the same record.
//
//   "KFD1"  networks (1)  { name, password } x networks  port (2)  hosts (1)  { host } x hosts
//   certificate name  token  certificate length (2)  certificate (DER)
//   CRC-32 of everything before it (4)
//
// Integers are little-endian. Each text is one length byte and that many characters.
#pragma once

#include <cstddef>
#include <cstdint>

namespace keyferry::note4 {

inline constexpr int kMaxNetworks = 3;
inline constexpr int kMaxHosts = 3;  // names or addresses of the same host
inline constexpr std::size_t kMaxCertificateBytes = 1536;
inline constexpr std::size_t kMaxSettingsBytes = 2432;

struct Settings {
  struct Network {
    char name[33];
    char password[65];
  };
  Network networks[kMaxNetworks];
  int network_count;
  std::uint16_t port;
  char hosts[kMaxHosts][64];
  int host_count;
  char tls_name[64];
  char token[129];
  std::size_t certificate_bytes;
  std::uint8_t certificate[kMaxCertificateBytes];
};

// False for anything malformed; `out` is then meaningless.
bool ParseSettings(const std::uint8_t* data, std::size_t size, Settings* out);

// The part of an HTTP/1.1 answer before the body.
struct AnswerHead {
  int status = 0;
  std::size_t body_bytes = 0;
  std::int64_t unix_seconds = 0;  // X-Time, 0 when absent
  bool close = false;             // the host ends the connection after this answer
};
// `text` ends with the blank line. Only answers with a stated length are accepted.
bool ParseAnswerHead(const char* text, std::size_t size, AnswerHead* out);

}  // namespace keyferry::note4
