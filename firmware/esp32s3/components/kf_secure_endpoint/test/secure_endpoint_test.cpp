#include "keyferry/secure_endpoint.h"

#include <algorithm>
#include <array>
#include <cassert>
#include <cstdlib>
#include <cstdint>
#include <cstdio>
#include <vector>
#include <fstream>
#include <string>
#include "keyferry/command_executor.h"

namespace keyferry::endpoint {
struct EndpointSessionTestPeer {
  static bool ReceiveCleared(const EndpointSession& session) {
    return session.wire_length_ == 0 &&
           std::all_of(session.wire_.begin(), session.wire_.end(),
                       [](std::uint8_t byte) { return byte == 0; }) &&
           std::all_of(session.decoded_.begin(), session.decoded_.end(),
                       [](std::uint8_t byte) { return byte == 0; });
  }
};
}  // namespace keyferry::endpoint

namespace {

#undef assert
#define assert(condition)                                                          \
  do {                                                                             \
    if (!(condition)) {                                                            \
      std::fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__,    \
                   #condition);                                                    \
      std::exit(1);                                                                \
    }                                                                              \
  } while (false)

using keyferry::endpoint::Effects;
using keyferry::endpoint::EndpointSession;
using keyferry::endpoint::FirmwareIdentity;
using keyferry::endpoint::PeerKeyAlgorithm;
using keyferry::endpoint::SessionReady;
using keyferry::endpoint::TlsClientPolicy;
using keyferry::endpoint::TlsObservation;
using keyferry::protocol::BoardId;
using keyferry::protocol::Capability;
using keyferry::protocol::DecodedFrame;
using keyferry::protocol::MessageType;

void WriteLe32(std::uint8_t* output, std::uint32_t value) {
  output[0] = static_cast<std::uint8_t>(value);
  output[1] = static_cast<std::uint8_t>(value >> 8);
  output[2] = static_cast<std::uint8_t>(value >> 16);
  output[3] = static_cast<std::uint8_t>(value >> 24);
}

std::uint32_t ReadLe32(const std::uint8_t* input) {
  return static_cast<std::uint32_t>(input[0]) |
         (static_cast<std::uint32_t>(input[1]) << 8) |
         (static_cast<std::uint32_t>(input[2]) << 16) |
         (static_cast<std::uint32_t>(input[3]) << 24);
}

std::vector<std::uint8_t> Frame(MessageType type, std::uint32_t sequence,
                                const std::vector<std::uint8_t>& payload) {
  std::array<std::uint8_t, keyferry::endpoint::kMaxWireFrame> output{};
  std::size_t output_length = 0;
  assert(keyferry::protocol::EncodeWireFrame(
             keyferry::protocol::kMajor, keyferry::protocol::kMinor,
             static_cast<std::uint8_t>(type), 0, sequence, payload.data(), payload.size(),
             output.data(), output.size(), &output_length) ==
         keyferry::protocol::CodecError::kOk);
  return {output.begin(), output.begin() + static_cast<std::ptrdiff_t>(output_length)};
}

DecodedFrame Decode(const std::vector<std::uint8_t>& wire,
                    std::array<std::uint8_t, keyferry::protocol::kMaxDecodedFrame>& scratch) {
  DecodedFrame frame{};
  assert(keyferry::protocol::DecodeWireFrame(wire.data(), wire.size(), scratch.data(),
                                             scratch.size(), &frame) ==
         keyferry::protocol::CodecError::kOk);
  return frame;
}

class FakeEffects : public Effects {
 public:
  void FailClosed(std::uint64_t epoch) override {
    ++fail_closed_count;
    last_epoch = epoch;
    armed = false;
  }

  bool FillRandom(std::uint8_t* output, std::size_t length) override {
    if (!random_ok) {
      return false;
    }
    for (std::size_t index = 0; index < length; ++index) {
      output[index] = static_cast<std::uint8_t>(0x80 + index);
    }
    return true;
  }

  bool HmacSha256(const std::uint8_t host_id[16], const std::uint8_t* input,
                  std::size_t input_length, std::uint8_t output[32]) override {
    if (!hmac_ok) {
      return false;
    }
    captured_host.assign(host_id, host_id + 16);
    captured_hmac_input.assign(input, input + input_length);
    for (std::size_t index = 0; index < 32; ++index) {
      output[index] = static_cast<std::uint8_t>(0x40 + index);
    }
    return true;
  }

  bool SendTls(const std::uint8_t* data, std::size_t length) override {
    if (!send_ok) {
      return false;
    }
    sent.assign(data, data + length);
    ++send_count;
    return true;
  }

  bool SessionAuthenticated(std::uint64_t epoch, const SessionReady& ready) override {
    ++authenticated_count;
    last_epoch = epoch;
    last_ready = ready;
    return authenticate_ok;
  }

  bool CommandScopedArm(std::uint64_t epoch,
                        std::uint32_t next_command_sequence) override {
    last_epoch = epoch;
    next_sequence = next_command_sequence;
    armed = true;
    ++arm_count;
    return arm_ok;
  }

  bool Disarm(std::uint64_t epoch) override {
    last_epoch = epoch;
    armed = false;
    ++disarm_count;
    return disarm_ok;
  }

  bool DisarmComplete(std::uint64_t epoch) override {
    last_epoch = epoch;
    return disarm_complete;
  }

  bool BuildRouteProof(
      std::uint64_t epoch, const std::uint8_t controller_id[16],
      const std::uint8_t controller_nonce[32],
      std::uint8_t output[keyferry::protocol::kRoamingRouteProofResponseBytes])
      override {
    last_epoch = epoch;
    captured_route_controller.assign(controller_id, controller_id + 16);
    captured_route_nonce.assign(controller_nonce, controller_nonce + 32);
    if (!route_proof_ok) {
      return false;
    }
    for (std::size_t index = 0;
         index < keyferry::protocol::kRoamingRouteProofResponseBytes; ++index) {
      output[index] = static_cast<std::uint8_t>(index + 1);
    }
    return true;
  }

  bool HandleGatewayHandoff(
      std::uint64_t epoch,
      const keyferry::protocol::GatewayHandoffRequest& request,
      keyferry::protocol::GatewayHandoffStatusPayload* status,
      bool* defer_reply) override {
    last_epoch = epoch;
    if (!gateway_handoff_ok || status == nullptr || defer_reply == nullptr) {
      return false;
    }
    captured_handoff = request;
    status->reply_operation = request.operation;
    status->status = keyferry::protocol::GatewayHandoffStatus::kOk;
    status->transaction_id = request.transaction_id;
    status->phase = keyferry::protocol::GatewayHandoffPhase::kTargeting;
    *defer_reply = gateway_handoff_deferred;
    return true;
  }

  bool ServiceGatewayHandoff(
      std::uint64_t epoch,
      keyferry::protocol::GatewayHandoffStatusPayload* status,
      bool* reply_ready) override {
    last_epoch = epoch;
    if (status == nullptr || reply_ready == nullptr) {
      return false;
    }
    status->reply_operation = captured_handoff.operation;
    status->status = keyferry::protocol::GatewayHandoffStatus::kOk;
    status->transaction_id = captured_handoff.transaction_id;
    status->phase = keyferry::protocol::GatewayHandoffPhase::kTargeting;
    *reply_ready = gateway_handoff_reply_ready;
    return true;
  }

  void GatewayHandoffReplySent(
      std::uint64_t epoch,
      keyferry::protocol::GatewayHandoffOperation operation) override {
    last_epoch = epoch;
    last_handoff_reply = operation;
    ++handoff_reply_count;
  }

  bool AuthenticatedFrame(std::uint64_t epoch, const DecodedFrame& frame) override {
    last_epoch = epoch;
    last_forwarded_type = frame.message_type;
    ++forwarded_count;
    return forward_ok;
  }

  bool random_ok{true};
  bool hmac_ok{true};
  bool send_ok{true};
  bool authenticate_ok{true};
  bool arm_ok{true};
  bool disarm_ok{true};
  bool disarm_complete{false};
  bool route_proof_ok{true};
  bool gateway_handoff_ok{true};
  bool gateway_handoff_deferred{false};
  bool gateway_handoff_reply_ready{false};
  bool forward_ok{true};
  bool armed{false};
  std::size_t fail_closed_count{0};
  std::size_t authenticated_count{0};
  std::size_t arm_count{0};
  std::size_t disarm_count{0};
  std::size_t forwarded_count{0};
  std::size_t send_count{0};
  std::size_t handoff_reply_count{0};
  std::uint64_t last_epoch{0};
  std::uint32_t next_sequence{0};
  std::uint8_t last_forwarded_type{0};
  keyferry::protocol::GatewayHandoffOperation last_handoff_reply{
      keyferry::protocol::GatewayHandoffOperation::kQuery};
  keyferry::protocol::GatewayHandoffRequest captured_handoff{};
  SessionReady last_ready{};
  std::vector<std::uint8_t> captured_host;
  std::vector<std::uint8_t> captured_hmac_input;
  std::vector<std::uint8_t> captured_route_controller;
  std::vector<std::uint8_t> captured_route_nonce;
  std::vector<std::uint8_t> sent;
};

void TestConfigurationValidation() {
  const std::array<std::uint8_t, 4> ssid{'t', 'e', 's', 't'};
  const std::array<std::uint8_t, 8> password{'1', '2', '3', '4', '5', '6', '7', '8'};
  assert(keyferry::endpoint::ValidateWifiStation(
      {ssid.data(), ssid.size(), password.data(), password.size(),
       keyferry::endpoint::WifiAuth::kWpa2Personal, false}));
  assert(!keyferry::endpoint::ValidateWifiStation(
      {ssid.data(), ssid.size(), password.data(), 7,
       keyferry::endpoint::WifiAuth::kWpa2Personal, false}));
  assert(keyferry::endpoint::ValidateWifiStation(
      {ssid.data(), ssid.size(), nullptr, 0,
       keyferry::endpoint::WifiAuth::kOpenExplicit, true}));
  assert(!keyferry::endpoint::ValidateWifiStation(
      {ssid.data(), ssid.size(), nullptr, 0,
       keyferry::endpoint::WifiAuth::kOpenExplicit, false}));

  FirmwareIdentity identity{};
  const std::array<std::uint8_t, 5> release{'0', '.', '1', '.', '0'};
  std::copy(release.begin(), release.end(), identity.release.begin());
  identity.board_compatibility_id =
      static_cast<std::uint32_t>(BoardId::kWaveshareGeekV11Reference);
  identity.elf_sha256.fill(0xA5);
  assert(keyferry::endpoint::ValidateFirmwareIdentity(identity));
  const auto file_bit = static_cast<std::uint32_t>(
      keyferry::protocol::Capability::kUsbFileHandoffV1);
  assert((keyferry::endpoint::FirmwareCapabilityMask(identity) & file_bit) == 0);
  identity.usb_file_handoff_v1 = true;
  assert((keyferry::endpoint::FirmwareCapabilityMask(identity) & file_bit) != 0);
  const auto file_set_bit = static_cast<std::uint32_t>(
      keyferry::protocol::Capability::kUsbFileSetV2);
  assert((keyferry::endpoint::FirmwareCapabilityMask(identity) & file_set_bit) == 0);
  identity.usb_file_set_v2 = true;
  assert((keyferry::endpoint::FirmwareCapabilityMask(identity) & file_set_bit) != 0);
  const auto screen_bit = static_cast<std::uint32_t>(
      keyferry::protocol::Capability::kScreenPowerV1);
  assert((keyferry::endpoint::FirmwareCapabilityMask(identity) & screen_bit) == 0);
  identity.screen_power_v1 = true;
  assert((keyferry::endpoint::FirmwareCapabilityMask(identity) & screen_bit) != 0);
  identity.release[5] = '+';
  assert(!keyferry::endpoint::ValidateFirmwareIdentity(identity));
  identity.release[5] = 0;
  for (const auto board : {BoardId::kLilygoTDongleS3, BoardId::kM5stackAtoms3Lite,
                           BoardId::kWaveshareAmoled18, BoardId::kX4Classic, BoardId::kZectrixNote4}) {
    identity.board_compatibility_id = static_cast<std::uint32_t>(board);
    assert(keyferry::endpoint::ValidateFirmwareIdentity(identity));
  }
  for (const auto board : {0U, 0x100U, UINT32_MAX}) {
    identity.board_compatibility_id = board;
    assert(!keyferry::endpoint::ValidateFirmwareIdentity(identity));
  }
}

void TestHandshakeAndControlBoundary(BoardId board) {
  const auto board_id = static_cast<std::uint32_t>(board);
  std::array<std::uint8_t, 16> device_id{};
  for (std::size_t index = 0; index < device_id.size(); ++index) {
    device_id[index] = static_cast<std::uint8_t>(0x20 + index);
  }
  TlsClientPolicy policy{};
  policy.server_name = "controller.invalid";
  policy.server_name_length = 18;
  policy.port = 4433;
  policy.peer_spki_sha256.fill(0xA5);
  assert(keyferry::endpoint::ValidateTlsPolicy(policy));

  FakeEffects effects;
  FirmwareIdentity identity{};
  const std::array<std::uint8_t, 5> release{'0', '.', '1', '.', '0'};
  std::copy(release.begin(), release.end(), identity.release.begin());
  identity.board_compatibility_id = board_id;
  identity.mouse_relative_v1 = true;
  identity.ble_hid_output_v1 = true;
  identity.targeted_gateway_transfer_v1 = true;
  identity.local_management_v1 = true;
  for (std::size_t index = 0; index < identity.elf_sha256.size(); ++index) {
    identity.elf_sha256[index] = static_cast<std::uint8_t>(index + 1);
  }
  EndpointSession session(device_id, effects, identity);
  session.Boot();
  assert(session.epoch() == 1 && effects.fail_closed_count == 1 && !session.authenticated());

  TlsObservation tls{keyferry::endpoint::kTls12Version,
                     keyferry::endpoint::kRequiredCipherSuite,
                     PeerKeyAlgorithm::kEcdsaP256, policy.peer_spki_sha256};
  TlsObservation wrong = tls;
  wrong.cipher_suite = 0x1301;
  assert(!session.BeginTls(policy, wrong));
  assert(session.epoch() == 2 && effects.fail_closed_count == 2);
  assert(session.BeginTls(policy, tls));
  assert(session.epoch() == 3 && effects.fail_closed_count == 3);

  std::vector<std::uint8_t> challenge(66);
  for (std::size_t index = 0; index < 64; ++index) {
    challenge[index] = static_cast<std::uint8_t>(index + 1);
  }
  challenge[64] = keyferry::protocol::kMajor;
  challenge[65] = keyferry::protocol::kMinor;
  const std::vector<std::uint8_t> challenge_wire = Frame(MessageType::kAuthChallenge, 0, challenge);
  const std::size_t split = challenge_wire.size() / 2;
  assert(session.ConsumeTls(challenge_wire.data(), split));
  assert(!keyferry::endpoint::EndpointSessionTestPeer::ReceiveCleared(session));
  assert(session.ConsumeTls(challenge_wire.data() + split, challenge_wire.size() - split));
  assert(keyferry::endpoint::EndpointSessionTestPeer::ReceiveCleared(session));

  assert(effects.captured_host == std::vector<std::uint8_t>(challenge.begin(),
                                                            challenge.begin() + 16));
  assert(effects.captured_hmac_input.size() == 131);
  const std::array<std::uint8_t, 17> domain{
      'h', 'i', 'd', 'b', 'r', 'i', 'd', 'g', 'e', '-', 'a', 'u', 't', 'h', '-', 'v', '1'};
  std::vector<std::uint8_t> expected_hmac_input;
  expected_hmac_input.insert(expected_hmac_input.end(), domain.begin(), domain.end());
  expected_hmac_input.insert(expected_hmac_input.end(), challenge.begin(), challenge.begin() + 16);
  expected_hmac_input.insert(expected_hmac_input.end(), device_id.begin(), device_id.end());
  expected_hmac_input.insert(expected_hmac_input.end(), challenge.begin() + 16,
                             challenge.begin() + 64);
  for (std::size_t index = 0; index < 32; ++index) {
    expected_hmac_input.push_back(static_cast<std::uint8_t>(0x80 + index));
  }
  expected_hmac_input.insert(expected_hmac_input.end(), challenge.begin() + 64, challenge.end());
  assert(effects.captured_hmac_input == expected_hmac_input);

  std::array<std::uint8_t, keyferry::protocol::kMaxDecodedFrame> scratch{};
  DecodedFrame response = Decode(effects.sent, scratch);
  assert(response.message_type == static_cast<std::uint8_t>(MessageType::kAuthResponse));
  assert(response.sequence == 0 && response.payload_length == 80);
  assert(std::equal(device_id.begin(), device_id.end(), response.payload));
  for (std::size_t index = 0; index < 32; ++index) {
    assert(response.payload[16 + index] == static_cast<std::uint8_t>(0x80 + index));
    assert(response.payload[48 + index] == static_cast<std::uint8_t>(0x40 + index));
  }

  std::vector<std::uint8_t> ready(34);
  for (std::size_t index = 0; index < 16; ++index) {
    ready[index] = static_cast<std::uint8_t>(0xC0 + index);
  }
  ready[16] = keyferry::protocol::kMajor;
  ready[17] = keyferry::protocol::kMinor;
  WriteLe32(ready.data() + 18,
            static_cast<std::uint32_t>(keyferry::protocol::Capability::kKeyboard) |
                static_cast<std::uint32_t>(
                    keyferry::protocol::Capability::kFirmwareIdentityV1));
  WriteLe32(ready.data() + 22, 45000);
  WriteLe32(ready.data() + 26, 10000);
  WriteLe32(ready.data() + 30, 500);
  const std::vector<std::uint8_t> ready_wire = Frame(MessageType::kSessionReady, 1, ready);
  assert(session.ConsumeTls(ready_wire.data(), ready_wire.size()));
  assert(keyferry::endpoint::EndpointSessionTestPeer::ReceiveCleared(session));
  assert(session.authenticated() && effects.authenticated_count == 1 && !effects.armed);
  DecodedFrame identity_response = Decode(effects.sent, scratch);
  assert(identity_response.message_type ==
         static_cast<std::uint8_t>(MessageType::kCapabilities));
  assert(identity_response.sequence == 1 &&
         identity_response.payload_length ==
             keyferry::endpoint::kFirmwareIdentityPayloadBytes);
  assert(identity_response.payload[0] == 1);
  assert(ReadLe32(identity_response.payload + 1) ==
         (static_cast<std::uint32_t>(
              keyferry::protocol::Capability::kKeyboard) |
          static_cast<std::uint32_t>(
              keyferry::protocol::Capability::kFirmwareIdentityV1) |
          static_cast<std::uint32_t>(
              keyferry::protocol::Capability::kMouseRelativeV1) |
          static_cast<std::uint32_t>(
              keyferry::protocol::Capability::kBleHidOutputV1) |
          static_cast<std::uint32_t>(
              keyferry::protocol::Capability::kTargetedGatewayTransferV1) |
          static_cast<std::uint32_t>(
              keyferry::protocol::Capability::kLocalManagementV1)));
  assert(std::equal(release.begin(), release.end(), identity_response.payload + 8));
  assert(ReadLe32(identity_response.payload + 40) == board_id &&
         identity_response.payload[44] == 1);
  assert(std::equal(identity.elf_sha256.begin(), identity.elf_sha256.end(),
                    identity_response.payload + 45));

  effects.sent.clear();
  std::vector<std::uint8_t> route_request(48);
  for (std::size_t index = 0; index < route_request.size(); ++index) {
    route_request[index] = static_cast<std::uint8_t>(0x30 + index);
  }
  const auto route_wire =
      Frame(MessageType::kRouteProofRequest, 2, route_request);
  assert(session.ConsumeTls(route_wire.data(), route_wire.size()));
  assert(keyferry::endpoint::EndpointSessionTestPeer::ReceiveCleared(session));
  DecodedFrame route_response = Decode(effects.sent, scratch);
  assert(route_response.message_type ==
         static_cast<std::uint8_t>(MessageType::kRouteProofResponse));
  assert(route_response.sequence == 2 &&
         route_response.payload_length ==
             keyferry::protocol::kRoamingRouteProofResponseBytes);
  assert(effects.captured_route_controller ==
         std::vector<std::uint8_t>(route_request.begin(),
                                   route_request.begin() + 16));
  assert(effects.captured_route_nonce ==
         std::vector<std::uint8_t>(route_request.begin() + 16,
                                   route_request.end()));

  effects.sent.clear();
  const std::vector<std::uint8_t> bad_arm_payload{0x02, 1, 0, 0, 0};
  const std::vector<std::uint8_t> bad_arm = Frame(MessageType::kArm, 3, bad_arm_payload);
  assert(session.ConsumeTls(bad_arm.data(), bad_arm.size()));
  assert(keyferry::endpoint::EndpointSessionTestPeer::ReceiveCleared(session));
  DecodedFrame error = Decode(effects.sent, scratch);
  assert(error.message_type == static_cast<std::uint8_t>(MessageType::kError));
  assert(error.sequence == 3 && error.payload_length == 2);
  assert(error.payload[0] == 0x09 && error.payload[1] == 0x00);
  assert(!effects.armed && effects.arm_count == 0);

  effects.sent.clear();
  const std::vector<std::uint8_t> arm_payload{0x01, 0, 0, 0, 0};
  const std::vector<std::uint8_t> arm = Frame(MessageType::kArm, 4, arm_payload);
  assert(session.ConsumeTls(arm.data(), arm.size()));
  DecodedFrame ack = Decode(effects.sent, scratch);
  assert(ack.message_type == static_cast<std::uint8_t>(MessageType::kAck));
  assert(ack.sequence == 4 && ack.payload_length == 3);
  assert(ack.payload[0] == static_cast<std::uint8_t>(MessageType::kArm));
  assert(ack.payload[1] == 0 && ack.payload[2] == 0);
  assert(effects.armed && effects.arm_count == 1);
  assert(effects.next_sequence == 5);

  effects.sent.clear();
  const std::vector<std::uint8_t> disarm = Frame(MessageType::kDisarm, 5, {});
  assert(session.ConsumeTls(disarm.data(), disarm.size()));
  assert(!effects.armed && effects.disarm_count == 1);
  assert(effects.sent.empty());
  assert(session.Service());
  assert(effects.sent.empty());
  effects.disarm_complete = true;
  assert(session.Service());
  ack = Decode(effects.sent, scratch);
  assert(ack.message_type == static_cast<std::uint8_t>(MessageType::kAck));
  assert(ack.sequence == 5 && ack.payload_length == 3);
  assert(ack.payload[0] == static_cast<std::uint8_t>(MessageType::kDisarm));

  effects.sent.clear();
  std::vector<std::uint8_t> handoff_query(
      keyferry::protocol::kRoamingGatewayHandoffQueryPayloadBytes);
  handoff_query[0] = keyferry::protocol::kGatewayHandoffSchema;
  handoff_query[1] = static_cast<std::uint8_t>(
      keyferry::protocol::GatewayHandoffOperation::kQuery);
  std::fill(handoff_query.begin() + 2, handoff_query.end(), std::uint8_t{0x19});
  const auto query_wire =
      Frame(MessageType::kGatewayHandoff, 6, handoff_query);
  assert(session.ConsumeTls(query_wire.data(), query_wire.size()));
  const auto query_response = Decode(effects.sent, scratch);
  assert(query_response.message_type ==
         static_cast<std::uint8_t>(MessageType::kGatewayHandoffStatus));
  assert(query_response.sequence == 6 &&
         query_response.payload_length ==
             keyferry::protocol::kRoamingGatewayHandoffStatusPayloadBytes);
  assert(effects.handoff_reply_count == 1 &&
         effects.last_handoff_reply ==
             keyferry::protocol::GatewayHandoffOperation::kQuery);

  effects.sent.clear();
  // The secure endpoint rejects malformed V2 shapes before the runtime can
  // dereference BEGIN fields or accept an overlong CHUNK.
  const auto short_begin = Frame(MessageType::kFileSetRequest, 7, {1, 0});
  assert(session.ConsumeTls(short_begin.data(), short_begin.size()));
  assert(Decode(effects.sent, scratch).message_type ==
         static_cast<std::uint8_t>(MessageType::kError));
  assert(effects.forwarded_count == 0);
  const auto long_chunk = Frame(MessageType::kFileSetRequest, 8,
                                std::vector<std::uint8_t>(206, 2));
  assert(session.ConsumeTls(long_chunk.data(), long_chunk.size()));
  assert(Decode(effects.sent, scratch).message_type ==
         static_cast<std::uint8_t>(MessageType::kError));
  assert(effects.forwarded_count == 0);
  const std::vector<std::uint8_t> command = Frame(MessageType::kCommand, 9, {0x31, 0x53, 0x71, 0x92});
  assert(session.ConsumeTls(command.data(), command.size()));
  assert(keyferry::endpoint::EndpointSessionTestPeer::ReceiveCleared(session));
  assert(effects.forwarded_count == 1 &&
         effects.last_forwarded_type == static_cast<std::uint8_t>(MessageType::kCommand));

  // A settings request the runtime declines is answered BUSY on its sequence; the session lives.
  effects.forward_ok = false;
  const auto screen = Frame(MessageType::kSetScreenPower, 10, {1});
  assert(session.ConsumeTls(screen.data(), screen.size()));
  const auto busy = Decode(effects.sent, scratch);
  assert(busy.message_type == static_cast<std::uint8_t>(MessageType::kError) &&
         busy.sequence == 10 &&
         busy.payload[0] == static_cast<std::uint8_t>(keyferry::protocol::ErrorCode::kBusy));
  assert(session.authenticated() && effects.forwarded_count == 2);

  // A COMMAND the executor reports as a session fault still fails closed.
  const auto faulted = Frame(MessageType::kCommand, 11, {});
  const std::uint64_t authenticated_epoch = session.epoch();
  assert(!session.ConsumeTls(faulted.data(), faulted.size()));
  assert(keyferry::endpoint::EndpointSessionTestPeer::ReceiveCleared(session));
  assert(!session.authenticated() && !effects.armed);
  assert(session.epoch() == authenticated_epoch + 1);
  const auto failed_epoch = session.epoch();
  const auto fail_closed_count = effects.fail_closed_count;
  session.TransportFault();
  session.TransportFault();
  assert(session.epoch() == failed_epoch);
  assert(effects.fail_closed_count == fail_closed_count);
}

void TestMalformedAndOversizeFailClosed() {
  std::array<std::uint8_t, 16> device_id{};
  device_id.fill(1);
  TlsClientPolicy policy{"controller.invalid", 18, 4433, {}};
  policy.peer_spki_sha256.fill(2);
  FakeEffects effects;
  EndpointSession session(device_id, effects);
  TlsObservation tls{keyferry::endpoint::kTls12Version,
                     keyferry::endpoint::kRequiredCipherSuite,
                     PeerKeyAlgorithm::kEcdsaP256, policy.peer_spki_sha256};
  assert(session.BeginTls(policy, tls));
  const std::uint8_t empty_frame = 0;
  assert(!session.ConsumeTls(&empty_frame, 1));
  assert(keyferry::endpoint::EndpointSessionTestPeer::ReceiveCleared(session));
  assert(session.reject_diagnostic().site == 3);
  assert(session.reject_diagnostic().message_type == 0);
  assert(session.reject_diagnostic().sequence == 0);
  const std::uint64_t malformed_epoch = session.epoch();

  assert(session.BeginTls(policy, tls));
  assert(session.reject_diagnostic().site == 0);
  std::array<std::uint8_t, keyferry::endpoint::kMaxWireFrame + 1> oversized{};
  oversized.fill(1);
  assert(!session.ConsumeTls(oversized.data(), oversized.size()));
  assert(keyferry::endpoint::EndpointSessionTestPeer::ReceiveCleared(session));
  assert(session.epoch() == malformed_epoch + 2);
}

void TestHandshakeSequenceAndEpochOverflow() {
  std::uint64_t next = 0;
  assert(keyferry::endpoint::NextEpoch(0, &next) && next == 1);
  assert(keyferry::endpoint::NextEpoch(UINT64_MAX - 1, &next) && next == UINT64_MAX);
  assert(!keyferry::endpoint::NextEpoch(UINT64_MAX, &next));
  assert(!keyferry::endpoint::NextEpoch(0, nullptr));

  std::array<std::uint8_t, 16> device_id{};
  device_id.fill(1);
  TlsClientPolicy policy{"controller.invalid", 18, 4433, {}};
  policy.peer_spki_sha256.fill(2);
  FakeEffects effects;
  EndpointSession session(device_id, effects);
  TlsObservation tls{keyferry::endpoint::kTls12Version,
                     keyferry::endpoint::kRequiredCipherSuite,
                     PeerKeyAlgorithm::kEcdsaP256, policy.peer_spki_sha256};
  assert(session.BeginTls(policy, tls));
  std::vector<std::uint8_t> challenge(66, 1);
  challenge[64] = keyferry::protocol::kMajor;
  challenge[65] = keyferry::protocol::kMinor;
  const std::vector<std::uint8_t> wrong_sequence =
      Frame(MessageType::kAuthChallenge, 7, challenge);
  assert(!session.ConsumeTls(wrong_sequence.data(), wrong_sequence.size()));
  assert(!session.authenticated());
}

}  // namespace

// Exercise the real session and executor with Rust-produced production bytes.
class StressEffects final : public FakeEffects, public keyferry::command::ResultSink,
                            public keyferry::command::HeldKeyDeadlineScheduler {
 public:
  keyferry::hid::ExecutorState hid;
  keyferry::command::CommandExecutor executor;
  std::uint64_t now{1};
  bool terminal{};
  unsigned completed{};
  unsigned failed{};
  keyferry::command::InputResultEvidence last_failure{};
  StressEffects(const std::array<std::uint8_t, 32>& profile)
      : executor(hid, *this, *this, profile) {
    assert(hid.enable_extended_pointer());
    hid.on_transport_ready();
    while (hid.report_needed()) Tick();
  }
  bool SessionAuthenticated(std::uint64_t epoch, const SessionReady&) override {
    executor.BeginSession(epoch, true, true);
    while (hid.report_needed()) Tick();
    return true;
  }
  bool CommandScopedArm(std::uint64_t epoch, std::uint32_t sequence) override {
    return executor.CommandScopedArm(epoch, sequence);
  }
  bool AuthenticatedFrame(std::uint64_t epoch, const DecodedFrame& frame) override {
    terminal = false;
    return executor.HandleAuthenticated(epoch, frame, now);
  }
  void FailClosed(std::uint64_t epoch) override {
    FakeEffects::FailClosed(epoch);
    executor.EndSession();
  }
  void CommandResult(std::uint32_t, const std::array<std::uint8_t, 16>&,
                     keyferry::protocol::ResultCode result) override {
    if (result == keyferry::protocol::ResultCode::kEmitted) {
      terminal = true;
      ++completed;
    }
  }
  bool Schedule(std::uint64_t, std::uint64_t) override { return true; }
  void InputCommandResult(std::uint32_t, const keyferry::command::InputResultEvidence& evidence) override {
    if (evidence.result == keyferry::protocol::ResultCode::kEmitted) {
      assert(evidence.neutral_mask == 3);
      terminal = true;
      ++completed;
    } else if (evidence.result != keyferry::protocol::ResultCode::kAccepted &&
               evidence.result != keyferry::protocol::ResultCode::kStarted) {
      ++failed;
      last_failure = evidence;
    }
  }
  void Cancel(std::uint64_t) override {}
  void Tick() {
    ++now;
    if (hid.report_needed()) {
      if (hid.desired_interface() == keyferry::hid::InputInterface::keyboard)
        executor.UsbReportAccepted(hid.desired_report(), now);
      else
        executor.UsbMouseReportAccepted(hid.desired_mouse_report(),
                                        hid.desired_mouse_logical_token(), now);
    }
    executor.Poll(now);
  }
};

std::vector<std::uint8_t> DecodeHex(const std::string& hex) {
  assert(!hex.empty() && hex.size() % 2 == 0);
  std::vector<std::uint8_t> bytes;
  for (std::size_t i = 0; i < hex.size(); i += 2)
    bytes.push_back(static_cast<std::uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16)));
  return bytes;
}

// Splits a Rust-exported wire vector into frames. C++ re-encoding must agree byte for byte, and
// the production SHA256 profile comes from the commands, not a second authority.
std::vector<std::vector<std::uint8_t>> ReadVectorFrames(const char* path,
                                                        std::array<std::uint8_t, 32>* profile) {
  std::ifstream input(path);
  std::string hex;
  input >> hex;
  const auto bytes = DecodeHex(hex);
  std::array<std::uint8_t, keyferry::protocol::kMaxDecodedFrame> scratch{};
  std::vector<std::vector<std::uint8_t>> frames;
  std::size_t begin = 0;
  for (std::size_t i = 0; i < bytes.size(); ++i) if (bytes[i] == 0) {
    frames.emplace_back(bytes.begin() + begin, bytes.begin() + i + 1);
    const auto frame = Decode(frames.back(), scratch);
    assert(Frame(static_cast<MessageType>(frame.message_type), frame.sequence,
                 {frame.payload, frame.payload + frame.payload_length}) == frames.back());
    if (frame.message_type == static_cast<std::uint8_t>(MessageType::kCommand) &&
        std::all_of(profile->begin(), profile->end(), [](std::uint8_t b) { return b == 0; }))
      std::copy_n(frame.payload + 20, 32, profile->begin());
    begin = i + 1;
  }
  return frames;
}

void AuthenticateSession(
    EndpointSession& session,
    std::uint32_t capabilities = static_cast<std::uint32_t>(Capability::kKeyboard)) {
  TlsClientPolicy policy{};
  policy.server_name = "controller.invalid"; policy.server_name_length = 18;
  policy.port = 4433; policy.peer_spki_sha256.fill(0xA5);
  assert(session.BeginTls(policy, {keyferry::endpoint::kTls12Version,
      keyferry::endpoint::kRequiredCipherSuite, PeerKeyAlgorithm::kEcdsaP256,
      policy.peer_spki_sha256}));
  std::vector<std::uint8_t> challenge(66, 1);
  challenge[64] = keyferry::protocol::kMajor; challenge[65] = keyferry::protocol::kMinor;
  auto wire = Frame(MessageType::kAuthChallenge, 0, challenge);
  assert(session.ConsumeTls(wire.data(), wire.size()));
  std::vector<std::uint8_t> ready(34, 0);
  std::fill_n(ready.begin(), 16, std::uint8_t{1});
  ready[16] = keyferry::protocol::kMajor; ready[17] = keyferry::protocol::kMinor;
  WriteLe32(ready.data() + 18, capabilities); WriteLe32(ready.data() + 22, 45000);
  WriteLe32(ready.data() + 26, 10000); WriteLe32(ready.data() + 30, 500);
  wire = Frame(MessageType::kSessionReady, 1, ready);
  assert(session.ConsumeTls(wire.data(), wire.size()));
}

void TestX4FirmwareIdentity(const char* expected_wire) {
  const std::array<std::uint8_t, 16> device_id{1};
  FirmwareIdentity identity{};
  const std::array<std::uint8_t, 5> release{'0', '.', '1', '.', '0'};
  std::copy(release.begin(), release.end(), identity.release.begin());
  identity.board_compatibility_id = static_cast<std::uint32_t>(BoardId::kX4Classic);
  identity.mouse_relative_v1 = true;
  identity.local_management_v1 = true;
  for (std::size_t index = 0; index < identity.elf_sha256.size(); ++index) {
    identity.elf_sha256[index] = static_cast<std::uint8_t>(index + 1);
  }
  FakeEffects effects;
  EndpointSession session(device_id, effects, identity);
  AuthenticateSession(session, static_cast<std::uint32_t>(Capability::kKeyboard) |
                                   static_cast<std::uint32_t>(Capability::kFirmwareIdentityV1));
  assert(session.authenticated());
  assert(effects.sent == DecodeHex(expected_wire));

  FakeEffects legacy_effects;
  EndpointSession legacy(device_id, legacy_effects, identity);
  AuthenticateSession(legacy);
  assert(legacy.authenticated());
  std::array<std::uint8_t, keyferry::protocol::kMaxDecodedFrame> scratch{};
  assert(legacy_effects.send_count == 1);
  assert(Decode(legacy_effects.sent, scratch).message_type ==
         static_cast<std::uint8_t>(MessageType::kAuthResponse));
}

// Feeds `wire` in reads of `split` bytes, so frames straddle TLS record reads.
bool ConsumeSplit(EndpointSession& session, const std::vector<std::uint8_t>& wire,
                  std::size_t split) {
  for (std::size_t offset = 0; offset < wire.size(); offset += split) {
    const auto count = std::min<std::size_t>(split, wire.size() - offset);
    if (!session.ConsumeTls(wire.data() + offset, count)) return false;
  }
  return true;
}

// A long `keyctl mcp` session on one epoch (calibration probes, glides, clicks, drags, scrolls,
// chords, text), exported by keyferryd. Every command completes with dual-neutral EMITTED and
// the next ARM arrives at the exact boundary; the daemon's UNKNOWN-recovery tail (a frame the
// endpoint answers itself, then RELEASE_INPUT_ALL) also completes on the same session.
void TestRustPointerSession(const char* path) {
  std::array<std::uint8_t, 32> profile{};
  const auto frames = ReadVectorFrames(path, &profile);
  std::array<std::uint8_t, keyferry::protocol::kMaxDecodedFrame> scratch{};
  for (const auto split : {1U, 7U, 512U, 513U}) {
    StressEffects effects(profile);
    std::array<std::uint8_t, 16> id{}; id[0] = 1;
    EndpointSession session(id, effects);
    AuthenticateSession(session);
    std::size_t f = 0;
    unsigned chunks = 0;
    for (; Decode(frames[f], scratch).message_type == static_cast<std::uint8_t>(MessageType::kArm);
         f += 2) {
      auto wire = frames[f];
      wire.insert(wire.end(), frames[f + 1].begin(), frames[f + 1].end());
      const bool consumed = ConsumeSplit(session, wire, split);
      const auto deadline = effects.now + 2000;
      while (consumed && !effects.terminal && effects.failed == 0 && effects.now < deadline)
        effects.Tick();
      if (!consumed || !effects.terminal) {
        std::fprintf(stderr,
                     "pointer session: chunk=%u split=%u consumed=%d site=%u type=0x%02x "
                     "sequence=%u failed=%u result=%u reason=0x%04x active=%d pending=%d\n",
                     chunks, split, consumed, session.reject_diagnostic().site,
                     session.reject_diagnostic().message_type,
                     session.reject_diagnostic().sequence, effects.failed,
                     static_cast<unsigned>(effects.last_failure.result),
                     static_cast<unsigned>(effects.last_failure.reason),
                     effects.executor.active(), effects.hid.report_needed());
        assert(false);
      }
      ++chunks;
      assert(!effects.hid.report_needed() && session.authenticated());
    }
    assert(chunks > 64 && effects.completed == chunks);
    const auto renew = frames[f];
    assert(Decode(renew, scratch).message_type ==
           static_cast<std::uint8_t>(MessageType::kLeaseRenew));
    assert(ConsumeSplit(session, renew, split));
    assert(Decode(effects.sent, scratch).message_type ==
           static_cast<std::uint8_t>(MessageType::kError));
    assert(ConsumeSplit(session, frames[f + 1], split));
    while (!effects.terminal && effects.now < 1000000) effects.Tick();
    assert(f + 2 == frames.size() && effects.completed == chunks + 1 && effects.failed == 0);
    assert(session.authenticated() && !effects.hid.armed() && !effects.hid.report_needed());
    assert(keyferry::hid::is_zero(effects.hid.current_report()));
    assert(keyferry::hid::is_zero(effects.hid.current_mouse_report()));
  }
}

void TestRustTypingStress(const char* path) {
  std::array<std::uint8_t, keyferry::protocol::kMaxDecodedFrame> scratch{};
  std::array<std::uint8_t, 32> profile{};
  const auto frames = ReadVectorFrames(path, &profile);
  for (const auto split : {1U, 7U, 128U, 512U, 513U}) {
    StressEffects effects(profile);
    std::array<std::uint8_t, 16> id{}; id[0] = 1;
    EndpointSession session(id, effects);
    AuthenticateSession(session);
    std::vector<std::uint8_t> wire;
    for (std::size_t f = 0; f < frames.size(); f += 2) {
      wire = frames[f]; wire.insert(wire.end(), frames[f + 1].begin(), frames[f + 1].end());
      for (std::size_t offset = 0; offset < wire.size(); offset += split) {
        const auto count = std::min<std::size_t>(split, wire.size() - offset);
        if (!session.ConsumeTls(wire.data() + offset, count)) {
          std::fprintf(stderr, "stress rejection: frame=%zu split=%u completed=%u pending=%d\n",
                       f, split, effects.completed, effects.hid.report_needed());
          assert(false);
        }
      }
      if (split == 513 && f == 0) {
        const auto next = Decode(frames[3], scratch);
        const auto busy_command = Frame(MessageType::kCommand, 4,
                                        {next.payload, next.payload + next.payload_length});
        assert(session.ConsumeTls(busy_command.data(), busy_command.size()));
        assert(effects.executor.active() && session.authenticated());
        const auto busy_arm = Frame(MessageType::kArm, 5, {1, 0, 0, 0, 0});
        assert(session.ConsumeTls(busy_arm.data(), busy_arm.size()));
        const auto reply = Decode(effects.sent, scratch);
        assert(reply.message_type == static_cast<std::uint8_t>(MessageType::kError));
        assert(reply.payload[0] == static_cast<std::uint8_t>(keyferry::protocol::ErrorCode::kBusy));
      }
      const auto deadline = effects.now + 2000;
      while (!effects.terminal && effects.now < deadline) effects.Tick();
      assert(effects.terminal);
      // Rearm at exactly the boundary promised to the host, before any extra USB callback.
      // No extra USB callback is allowed between terminal receipt and rearm.
      assert(!effects.hid.report_needed());
      assert(session.authenticated());
      if (split == 513) {
        const auto stale_arm = frames[2];
        assert(!session.ConsumeTls(stale_arm.data(), stale_arm.size()));
        assert(session.reject_diagnostic().site == 6);
        assert(session.reject_diagnostic().sequence == 4);
        assert(session.reject_diagnostic().message_type == static_cast<std::uint8_t>(MessageType::kArm));
        assert(!effects.hid.armed());
        while (effects.hid.report_needed()) effects.Tick();
        assert(keyferry::hid::is_zero(effects.hid.current_report()));
        assert(keyferry::hid::is_zero(effects.hid.current_mouse_report()));
        break;
      }
    }
    assert(split == 513 ? effects.completed == 1 : effects.completed > 40);
  }
}

int main(int argc, char** argv) {
  if (argc >= 2) TestRustTypingStress(argv[1]);
  if (argc >= 3) TestRustPointerSession(argv[2]);
  std::puts("test: configuration");
  std::fflush(stdout);
  TestConfigurationValidation();
  std::puts("test: handshake-control");
  std::fflush(stdout);
  TestHandshakeAndControlBoundary(BoardId::kWaveshareGeekV11Reference);
  TestHandshakeAndControlBoundary(BoardId::kM5stackAtoms3Lite);
  if (argc >= 4) TestX4FirmwareIdentity(argv[3]);
  std::puts("test: malformed-oversize");
  std::fflush(stdout);
  TestMalformedAndOversizeFailClosed();
  std::puts("test: sequence-epoch");
  std::fflush(stdout);
  TestHandshakeSequenceAndEpochOverflow();
  std::puts("secure_endpoint_test: ok");
  return 0;
}
