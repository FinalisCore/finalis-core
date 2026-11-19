// SPDX-License-Identifier: MIT

#include "p2p/pcp.hpp"

#include <algorithm>
#include <chrono>
#include <cstring>
#include <iterator>
#include <sstream>
#include <vector>

#include "common/socket_compat.hpp"

namespace finalis::p2p::pcp {
namespace {

void put_u16(Bytes& b, std::size_t at, std::uint16_t v) {
  b[at] = static_cast<std::uint8_t>(v >> 8);
  b[at + 1] = static_cast<std::uint8_t>(v & 0xFF);
}

void put_u32(Bytes& b, std::size_t at, std::uint32_t v) {
  for (int i = 0; i < 4; ++i) b[at + i] = static_cast<std::uint8_t>((v >> (24 - 8 * i)) & 0xFF);
}

std::uint16_t get_u16(const Bytes& b, std::size_t at) {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(b[at]) << 8) | b[at + 1]);
}

std::uint32_t get_u32(const Bytes& b, std::size_t at) {
  std::uint32_t v = 0;
  for (int i = 0; i < 4; ++i) v = (v << 8) | b[at + i];
  return v;
}

bool hex_nibble(char c, std::uint8_t* out) {
  if (c >= '0' && c <= '9') *out = static_cast<std::uint8_t>(c - '0');
  else if (c >= 'a' && c <= 'f') *out = static_cast<std::uint8_t>(c - 'a' + 10);
  else if (c >= 'A' && c <= 'F') *out = static_cast<std::uint8_t>(c - 'A' + 10);
  else return false;
  return true;
}

// 32 hex digits as written in /proc/net/*6* files.
std::optional<Addr16> parse_proc_hex16(const std::string& s) {
  if (s.size() != 32) return std::nullopt;
  Addr16 a{};
  for (std::size_t i = 0; i < 16; ++i) {
    std::uint8_t hi = 0;
    std::uint8_t lo = 0;
    if (!hex_nibble(s[2 * i], &hi) || !hex_nibble(s[2 * i + 1], &lo)) return std::nullopt;
    a[i] = static_cast<std::uint8_t>((hi << 4) | lo);
  }
  return a;
}

std::optional<std::uint32_t> parse_hex_u32(const std::string& s) {
  if (s.empty() || s.size() > 8) return std::nullopt;
  std::uint32_t v = 0;
  for (const char c : s) {
    std::uint8_t n = 0;
    if (!hex_nibble(c, &n)) return std::nullopt;
    v = (v << 4) | n;
  }
  return v;
}

std::string format_v6(const Addr16& a) {
  in6_addr a6{};
  std::memcpy(&a6, a.data(), 16);
  char buf[INET6_ADDRSTRLEN] = {};
  if (::inet_ntop(AF_INET6, &a6, buf, sizeof(buf)) == nullptr) return {};
  return buf;
}

}  // namespace

Bytes encode_map_request(const MapRequest& req) {
  Bytes b(kMapMessageSize, 0);
  b[0] = kVersion;
  b[1] = kOpcodeMap;  // R bit clear: a request
  put_u32(b, 4, req.lifetime_secs);
  std::copy(req.client_ip.begin(), req.client_ip.end(), b.begin() + 8);
  std::copy(req.nonce.begin(), req.nonce.end(), b.begin() + 24);
  b[36] = req.protocol;
  put_u16(b, 40, req.internal_port);
  put_u16(b, 42, req.suggested_external_port);
  std::copy(req.suggested_external_ip.begin(), req.suggested_external_ip.end(), b.begin() + 44);
  return b;
}

ParseStatus parse_map_response(const Bytes& msg, const MapRequest& req, MapResponse* out) {
  if (msg.size() >= 2 && msg[0] == 0) return ParseStatus::NatPmpServer;  // RFC 6887 section 9
  if (msg.size() < 24 || msg.size() > kMaxMessageSize || msg.size() % 4 != 0) return ParseStatus::Malformed;
  if (msg[1] != (0x80 | kOpcodeMap)) return ParseStatus::NotOurs;
  MapResponse r;
  r.result_code = msg[3];
  r.lifetime_secs = get_u32(msg, 4);
  r.epoch_secs = get_u32(msg, 8);
  // An error answer to another version, or one sent before the server parsed the opcode data, may
  // carry no MAP data; only a success must match this request.
  if (msg.size() < kMapMessageSize || msg[0] != kVersion) {
    if (r.result_code == kResultSuccess) return ParseStatus::Malformed;
    if (out) *out = r;
    return ParseStatus::Ok;
  }
  if (!std::equal(req.nonce.begin(), req.nonce.end(), msg.begin() + 24)) return ParseStatus::NotOurs;
  if (msg[36] != req.protocol || get_u16(msg, 40) != req.internal_port) return ParseStatus::NotOurs;
  r.external_port = get_u16(msg, 42);
  std::copy(msg.begin() + 44, msg.begin() + 60, r.external_ip.begin());
  if (r.result_code == kResultSuccess) {
    if (r.external_port == 0 || r.lifetime_secs == 0) return ParseStatus::Malformed;
    // An IPv4 request gets an IPv4 external address, an IPv6 one an IPv6 address.
    if (is_ipv4_mapped(req.client_ip) != is_ipv4_mapped(r.external_ip)) return ParseStatus::Malformed;
  }
  if (out) *out = r;
  return ParseStatus::Ok;
}

Addr16 ipv4_mapped(std::uint32_t ipv4_host_order) {
  Addr16 a{};
  a[10] = 0xFF;
  a[11] = 0xFF;
  for (int i = 0; i < 4; ++i) a[12 + i] = static_cast<std::uint8_t>((ipv4_host_order >> (24 - 8 * i)) & 0xFF);
  return a;
}

bool is_ipv4_mapped(const Addr16& a) {
  for (int i = 0; i < 10; ++i) {
    if (a[i] != 0) return false;
  }
  return a[10] == 0xFF && a[11] == 0xFF;
}

std::optional<Addr16> parse_ip(const std::string& ip) {
  in_addr a4{};
  if (::inet_pton(AF_INET, ip.c_str(), &a4) == 1) return ipv4_mapped(ntohl(a4.s_addr));
  in6_addr a6{};
  if (::inet_pton(AF_INET6, ip.c_str(), &a6) == 1) {
    Addr16 a{};
    std::memcpy(a.data(), &a6, 16);
    return a;
  }
  return std::nullopt;
}

std::string format_ip(const Addr16& a) {
  if (is_ipv4_mapped(a)) {
    return std::to_string(a[12]) + "." + std::to_string(a[13]) + "." + std::to_string(a[14]) + "." +
           std::to_string(a[15]);
  }
  return format_v6(a);
}

const char* result_code_name(std::uint8_t code) {
  static const char* const kNames[] = {"success",          "unsupp_version",      "not_authorized",
                                       "malformed_request", "unsupp_opcode",       "unsupp_option",
                                       "malformed_option",  "network_failure",     "no_resources",
                                       "unsupp_protocol",   "user_ex_quota",       "cannot_provide_external",
                                       "address_mismatch",  "excessive_remote_peers"};
  return code < std::size(kNames) ? kNames[code] : "unknown";
}

std::optional<Ipv6Route> default_ipv6_route(const std::string& proc_ipv6_route) {
  // dest dest_len src src_len next_hop metric refcnt use flags ifname
  constexpr std::uint32_t kRtfUp = 0x1;
  constexpr std::uint32_t kRtfGateway = 0x2;
  std::optional<Ipv6Route> best;
  std::uint32_t best_metric = 0;
  std::istringstream in(proc_ipv6_route);
  std::string line;
  while (std::getline(in, line)) {
    std::istringstream f(line);
    std::string dest, dest_len, src, src_len, hop, metric, refcnt, use, flags, ifname;
    if (!(f >> dest >> dest_len >> src >> src_len >> hop >> metric >> refcnt >> use >> flags >> ifname)) continue;
    const auto d = parse_proc_hex16(dest);
    const auto h = parse_proc_hex16(hop);
    const auto m = parse_hex_u32(metric);
    const auto fl = parse_hex_u32(flags);
    if (!d || !h || !m || !fl || dest_len != "00") continue;
    if (std::any_of(d->begin(), d->end(), [](std::uint8_t b) { return b != 0; })) continue;
    if (std::all_of(h->begin(), h->end(), [](std::uint8_t b) { return b == 0; })) continue;
    if ((*fl & kRtfUp) == 0 || (*fl & kRtfGateway) == 0 || ifname == "lo") continue;
    if (!best || *m < best_metric) {
      best = Ipv6Route{format_v6(*h), ifname};
      best_metric = *m;
    }
  }
  return best;
}

std::optional<std::string> stable_global_ipv6(const std::string& proc_if_inet6, const std::string& ifname) {
  // address ifindex prefix_len scope flags ifname
  constexpr std::uint32_t kTemporary = 0x01;
  constexpr std::uint32_t kDadFailed = 0x08;
  constexpr std::uint32_t kDeprecated = 0x20;
  constexpr std::uint32_t kTentative = 0x40;
  std::vector<std::string> found;
  std::istringstream in(proc_if_inet6);
  std::string line;
  while (std::getline(in, line)) {
    std::istringstream f(line);
    std::string addr, index, plen, scope, flags, name;
    if (!(f >> addr >> index >> plen >> scope >> flags >> name) || name != ifname) continue;
    const auto a = parse_proc_hex16(addr);
    const auto fl = parse_hex_u32(flags);
    if (!a || !fl || scope != "00") continue;
    if ((*a)[0] < 0x20 || (*a)[0] > 0x3F) continue;  // 2000::/3 global unicast only
    if ((*fl & (kTemporary | kDadFailed | kDeprecated | kTentative)) != 0) continue;
    found.push_back(format_v6(*a));
  }
  if (found.empty()) return std::nullopt;
  std::sort(found.begin(), found.end());
  return found.front();
}

MapOutcome request_map(const std::string& server_ip, std::uint32_t scope_id, std::uint16_t server_port,
                       const std::string& bind_ip, MapRequest req, std::uint32_t timeout_ms) {
  MapOutcome out;
  const auto fail = [&](MapOutcome::Kind kind, const std::string& why) {
    out.kind = kind;
    out.error = why;
    return out;
  };
  const auto server = parse_ip(server_ip);
  if (!server) return fail(MapOutcome::Kind::Error, "pcp_server_invalid");
  const bool v4 = is_ipv4_mapped(*server);
  if (!net::ensure_sockets()) return fail(MapOutcome::Kind::Error, "pcp_socket_init_failed");
  net::SocketHandle fd = ::socket(v4 ? AF_INET : AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
  if (!net::valid_socket(fd)) return fail(MapOutcome::Kind::Error, "pcp_socket_create_failed");
  net::set_close_on_exec(fd);
  struct Closer {
    net::SocketHandle fd;
    ~Closer() { net::close_socket(fd); }
  } closer{fd};

  sockaddr_storage to{};
  socklen_t to_len = 0;
  if (v4) {
    auto* s = reinterpret_cast<sockaddr_in*>(&to);
    s->sin_family = AF_INET;
    s->sin_port = htons(server_port);
    (void)::inet_pton(AF_INET, server_ip.c_str(), &s->sin_addr);
    to_len = sizeof(sockaddr_in);
  } else {
    auto* s = reinterpret_cast<sockaddr_in6*>(&to);
    s->sin6_family = AF_INET6;
    s->sin6_port = htons(server_port);
    std::memcpy(&s->sin6_addr, server->data(), 16);
    s->sin6_scope_id = scope_id;
    to_len = sizeof(sockaddr_in6);
  }
  if (!bind_ip.empty()) {
    sockaddr_storage local{};
    socklen_t local_len = 0;
    const auto b = parse_ip(bind_ip);
    if (!b || is_ipv4_mapped(*b) != v4) return fail(MapOutcome::Kind::Error, "pcp_bind_invalid");
    if (v4) {
      auto* s = reinterpret_cast<sockaddr_in*>(&local);
      s->sin_family = AF_INET;
      (void)::inet_pton(AF_INET, bind_ip.c_str(), &s->sin_addr);
      local_len = sizeof(sockaddr_in);
    } else {
      auto* s = reinterpret_cast<sockaddr_in6*>(&local);
      s->sin6_family = AF_INET6;
      std::memcpy(&s->sin6_addr, b->data(), 16);
      local_len = sizeof(sockaddr_in6);
    }
    if (::bind(fd, reinterpret_cast<const sockaddr*>(&local), local_len) != 0) {
      return fail(MapOutcome::Kind::Error, "pcp_bind_failed");
    }
  }
  // A connected UDP socket receives only from the server, and getsockname gives the source address
  // the server sees, which the request must carry (else ADDRESS_MISMATCH).
  if (::connect(fd, reinterpret_cast<const sockaddr*>(&to), to_len) != 0) {
    return fail(MapOutcome::Kind::Error, "pcp_connect_failed");
  }
  if (std::all_of(req.client_ip.begin(), req.client_ip.end(), [](std::uint8_t b) { return b == 0; })) {
    sockaddr_storage self{};
    socklen_t self_len = sizeof(self);
    if (::getsockname(fd, reinterpret_cast<sockaddr*>(&self), &self_len) != 0) {
      return fail(MapOutcome::Kind::Error, "pcp_source_unknown");
    }
    if (self.ss_family == AF_INET) {
      req.client_ip = ipv4_mapped(ntohl(reinterpret_cast<const sockaddr_in*>(&self)->sin_addr.s_addr));
    } else {
      std::memcpy(req.client_ip.data(), &reinterpret_cast<const sockaddr_in6*>(&self)->sin6_addr, 16);
    }
  }
  (void)net::set_nonblocking(fd, true);
  const Bytes msg = encode_map_request(req);
  if (::send(fd, reinterpret_cast<const char*>(msg.data()), static_cast<int>(msg.size()), 0) !=
      static_cast<int>(msg.size())) {
    return fail(MapOutcome::Kind::Error, "pcp_send_failed");
  }
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(std::max<std::uint32_t>(100, timeout_ms));
  while (true) {
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
    if (left.count() <= 0 || !net::wait_readable(fd, static_cast<std::uint32_t>(left.count()))) {
      return fail(MapOutcome::Kind::Timeout, "pcp_timeout");
    }
    std::array<std::uint8_t, kMaxMessageSize + 4> buf{};
    const auto n = ::recv(fd, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0);
    if (n <= 0) {
      // ICMP port unreachable on a connected socket: nothing listens on 5351.
      return fail(MapOutcome::Kind::Timeout, "pcp_no_server");
    }
    const Bytes resp(buf.begin(), buf.begin() + n);
    MapResponse r;
    switch (parse_map_response(resp, req, &r)) {
      case ParseStatus::NatPmpServer:
        return fail(MapOutcome::Kind::NatPmpServer, "pcp_nat_pmp_only");
      case ParseStatus::Malformed:
        return fail(MapOutcome::Kind::Error, "pcp_malformed_response");
      case ParseStatus::NotOurs:
        continue;
      case ParseStatus::Ok:
        out.response = r;
        if (r.result_code != kResultSuccess) {
          return fail(MapOutcome::Kind::Refused, std::string("pcp_") + result_code_name(r.result_code));
        }
        out.kind = MapOutcome::Kind::Mapped;
        return out;
    }
  }
}

}  // namespace finalis::p2p::pcp
