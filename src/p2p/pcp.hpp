// SPDX-License-Identifier: MIT
#pragma once

// Port Control Protocol (RFC 6887) MAP requests: an IPv4 port mapping on a home router, or an
// IPv6 firewall pinhole, for this node's P2P port. Nothing here is consensus. The node falls back to
// NAT-PMP (RFC 6886) when the router answers in that older format (node_network.cpp).

#include <array>
#include <cstdint>
#include <optional>
#include <string>

#include "common/types.hpp"

namespace finalis::p2p::pcp {

inline constexpr std::uint16_t kServerPort = 5351;
inline constexpr std::uint8_t kVersion = 2;
inline constexpr std::uint8_t kOpcodeMap = 1;
inline constexpr std::uint8_t kProtocolTcp = 6;
inline constexpr std::size_t kMapMessageSize = 60;  // 24-byte header + 36-byte MAP opcode data
inline constexpr std::size_t kMaxMessageSize = 1100;

inline constexpr std::uint8_t kResultSuccess = 0;
inline constexpr std::uint8_t kResultUnsuppVersion = 1;

using Addr16 = std::array<std::uint8_t, 16>;  // IPv6, or IPv4 as ::ffff:a.b.c.d
using Nonce = std::array<std::uint8_t, 12>;

struct MapRequest {
  Addr16 client_ip{};  // the source address of the request; zero: filled in by request_map
  Nonce nonce{};       // the same for every renewal of one mapping
  std::uint8_t protocol{kProtocolTcp};
  std::uint16_t internal_port{0};
  std::uint16_t suggested_external_port{0};
  Addr16 suggested_external_ip{};  // all zero (or ::ffff:0.0.0.0 for IPv4): no preference
  std::uint32_t lifetime_secs{0};
};

struct MapResponse {
  std::uint8_t result_code{0};
  std::uint32_t lifetime_secs{0};
  std::uint32_t epoch_secs{0};
  std::uint16_t external_port{0};
  Addr16 external_ip{};
};

enum class ParseStatus {
  Ok,            // a MAP response to this request (check result_code)
  NatPmpServer,  // version 0: the router speaks NAT-PMP only
  Malformed,
  NotOurs,  // another opcode, nonce, protocol or internal port: ignore it and keep waiting
};

Bytes encode_map_request(const MapRequest& req);
ParseStatus parse_map_response(const Bytes& msg, const MapRequest& req, MapResponse* out);

Addr16 ipv4_mapped(std::uint32_t ipv4_host_order);
bool is_ipv4_mapped(const Addr16& a);
std::optional<Addr16> parse_ip(const std::string& ip);  // IPv4 (mapped) or IPv6 literal
std::string format_ip(const Addr16& a);                 // dotted for mapped IPv4, else IPv6 text
const char* result_code_name(std::uint8_t code);

// The default IPv6 router from /proc/net/ipv6_route text (lowest metric), usually link-local.
struct Ipv6Route {
  std::string gateway;
  std::string ifname;
};
std::optional<Ipv6Route> default_ipv6_route(const std::string& proc_ipv6_route);

// A stable global unicast address of `ifname` from /proc/net/if_inet6 text: 2000::/3, not a
// temporary (privacy) address, not deprecated, tentative or failed duplicate detection. The pinhole
// is opened for it, so it must outlive the mapping.
std::optional<std::string> stable_global_ipv6(const std::string& proc_if_inet6, const std::string& ifname);

struct MapOutcome {
  enum class Kind { Mapped, NatPmpServer, Refused, Timeout, Error };
  Kind kind{Kind::Error};
  MapResponse response;  // Mapped and Refused
  std::string error;
};

// Sends one MAP request to server_ip:server_port (scope_id for a link-local IPv6 server) from a socket
// bound to bind_ip (empty: the system's choice) and waits up to timeout_ms for the matching answer.
// A zero req.client_ip is set to the socket's source address.
MapOutcome request_map(const std::string& server_ip, std::uint32_t scope_id, std::uint16_t server_port,
                       const std::string& bind_ip, MapRequest req, std::uint32_t timeout_ms);

}  // namespace finalis::p2p::pcp
