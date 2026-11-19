// SPDX-License-Identifier: MIT
// PCP (RFC 6887) MAP requests for the P2P port: wire format, answer matching, the /proc readers that
// find the IPv6 router and address, one exchange with a fake router, and which endpoint is announced.

#include "test_framework.hpp"

#include "node/node_internal.hpp"
#include "p2p/pcp.hpp"
#include "support/fake_udp_server.hpp"

using namespace finalis;
namespace pcp = finalis::p2p::pcp;

namespace {

pcp::MapRequest sample_request() {
  pcp::MapRequest r;
  r.client_ip = *pcp::parse_ip("192.168.1.20");
  for (std::size_t i = 0; i < r.nonce.size(); ++i) r.nonce[i] = static_cast<std::uint8_t>(i + 1);
  r.internal_port = 19540;
  r.suggested_external_port = 19540;
  r.suggested_external_ip = pcp::ipv4_mapped(0);
  r.lifetime_secs = 3600;
  return r;
}

// A router's answer to `req`: MAP data copied from the request, as RFC 6887 section 11.4 has it.
Bytes answer(const Bytes& req, std::uint8_t result, std::uint32_t lifetime, const std::string& external_ip,
             std::uint16_t external_port) {
  Bytes r(pcp::kMapMessageSize, 0);
  r[0] = pcp::kVersion;
  r[1] = 0x80 | pcp::kOpcodeMap;
  r[3] = result;
  for (int i = 0; i < 4; ++i) r[4 + i] = static_cast<std::uint8_t>(lifetime >> (24 - 8 * i));
  r[11] = 7;  // epoch
  std::copy(req.begin() + 24, req.begin() + 44, r.begin() + 24);  // nonce, protocol, internal port
  r[42] = static_cast<std::uint8_t>(external_port >> 8);
  r[43] = static_cast<std::uint8_t>(external_port);
  const auto ip = *pcp::parse_ip(external_ip);
  std::copy(ip.begin(), ip.end(), r.begin() + 44);
  return r;
}

bool ipv6_loopback_bindable() {
  test::FakeUdpServer probe(true, [](const Bytes&) { return std::vector<Bytes>{}; });
  return probe.port() != 0;
}

}  // namespace

TEST(test_pcp_map_request_matches_rfc6887_layout) {
  const auto bytes = pcp::encode_map_request(sample_request());
  ASSERT_EQ(bytes.size(), pcp::kMapMessageSize);
  ASSERT_EQ(hex_encode(bytes),
            std::string("02010000") + "00000e10" + "00000000000000000000ffffc0a80114" +  // header: lifetime, client
                "0102030405060708090a0b0c" + "06000000" + "4c54" + "4c54" +              // nonce, TCP, ports
                "00000000000000000000ffff00000000");                                     // no address preference
}

TEST(test_pcp_map_response_is_matched_to_its_request) {
  const auto req = sample_request();
  const auto wire = pcp::encode_map_request(req);
  pcp::MapResponse r;

  ASSERT_TRUE(pcp::parse_map_response(answer(wire, 0, 1800, "203.0.113.9", 4711), req, &r) == pcp::ParseStatus::Ok);
  ASSERT_EQ(r.result_code, 0);
  ASSERT_EQ(r.lifetime_secs, 1800u);
  ASSERT_EQ(r.external_port, 4711);
  ASSERT_EQ(pcp::format_ip(r.external_ip), std::string("203.0.113.9"));

  auto other_nonce = answer(wire, 0, 1800, "203.0.113.9", 4711);
  other_nonce[30] ^= 1;
  ASSERT_TRUE(pcp::parse_map_response(other_nonce, req, &r) == pcp::ParseStatus::NotOurs);
  auto other_port = answer(wire, 0, 1800, "203.0.113.9", 4711);
  other_port[41] ^= 1;
  ASSERT_TRUE(pcp::parse_map_response(other_port, req, &r) == pcp::ParseStatus::NotOurs);
  auto a_request = answer(wire, 0, 1800, "203.0.113.9", 4711);
  a_request[1] = pcp::kOpcodeMap;  // R bit clear: our own request echoed back
  ASSERT_TRUE(pcp::parse_map_response(a_request, req, &r) == pcp::ParseStatus::NotOurs);

  // A success must name a port, a lifetime and an address of the request's family.
  ASSERT_TRUE(pcp::parse_map_response(answer(wire, 0, 1800, "203.0.113.9", 0), req, &r) == pcp::ParseStatus::Malformed);
  ASSERT_TRUE(pcp::parse_map_response(answer(wire, 0, 0, "203.0.113.9", 4711), req, &r) == pcp::ParseStatus::Malformed);
  ASSERT_TRUE(pcp::parse_map_response(answer(wire, 0, 1800, "2001:db8::1", 4711), req, &r) == pcp::ParseStatus::Malformed);
  ASSERT_TRUE(pcp::parse_map_response(Bytes(wire.begin(), wire.begin() + 23), req, &r) == pcp::ParseStatus::Malformed);
  auto short_success = answer(wire, 0, 1800, "203.0.113.9", 4711);
  short_success.resize(24);
  ASSERT_TRUE(pcp::parse_map_response(short_success, req, &r) == pcp::ParseStatus::Malformed);

  // An error may come without MAP data.
  auto refused = answer(wire, 2, 30, "0.0.0.0", 0);
  refused.resize(24);
  ASSERT_TRUE(pcp::parse_map_response(refused, req, &r) == pcp::ParseStatus::Ok);
  ASSERT_EQ(r.result_code, 2);
  ASSERT_EQ(std::string(pcp::result_code_name(2)), std::string("not_authorized"));

  // A NAT-PMP router answers version 2 with its own "unsupported version" (RFC 6886 section 3.5).
  const Bytes nat_pmp = {0, 0x81, 0, 1, 0, 0, 0, 9};
  ASSERT_TRUE(pcp::parse_map_response(nat_pmp, req, &r) == pcp::ParseStatus::NatPmpServer);
}

TEST(test_pcp_finds_the_ipv6_router_and_a_stable_global_address) {
  // /proc/net/ipv6_route: dest len src len next_hop metric refcnt use flags ifname
  const std::string routes =
      "fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n"
      "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe80000000000000021122fffe334455 00000400 00000001 00000000 00000003 wlan0\n"
      "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0\n"
      "00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n";
  const auto route = pcp::default_ipv6_route(routes);
  ASSERT_TRUE(route.has_value());
  ASSERT_EQ(route->gateway, std::string("fe80::1"));  // the lower metric wins
  ASSERT_EQ(route->ifname, std::string("eth0"));
  ASSERT_TRUE(!pcp::default_ipv6_route(routes.substr(0, routes.find('\n') + 1)).has_value());

  // /proc/net/if_inet6: address ifindex prefix_len scope flags ifname
  const std::string addrs =
      "fe800000000000000211223344556677 02 40 20 80 eth0\n"   // link local
      "20010db8000000001a2b3c4d5e6f7081 02 40 00 01 eth0\n"   // temporary (privacy)
      "20010db800000000aaaabbbbccccdddd 02 40 00 20 eth0\n"   // deprecated
      "20010db8000000000000000000000099 02 40 00 40 eth0\n"   // tentative
      "fd000000000000000000000000000001 02 40 00 80 eth0\n"   // unique local
      "20010db8000000000211223344556677 02 40 00 00 eth0\n"   // stable: this one
      "20010db8000000000000000000000001 03 40 00 80 wlan0\n";  // another interface
  ASSERT_EQ(pcp::stable_global_ipv6(addrs, "eth0").value_or(""), std::string("2001:db8::211:2233:4455:6677"));
  ASSERT_EQ(pcp::stable_global_ipv6(addrs, "wlan0").value_or(""), std::string("2001:db8::1"));
  ASSERT_TRUE(!pcp::stable_global_ipv6(addrs, "eth1").has_value());
}

TEST(test_pcp_request_map_talks_to_a_router) {
  using Answers = std::vector<Bytes>;
  const auto client_of = [](const Bytes& req) {
    pcp::Addr16 a{};
    std::copy(req.begin() + 8, req.begin() + 24, a.begin());
    return pcp::format_ip(a);
  };
  // Success, with the client address filled in from the socket (else ADDRESS_MISMATCH).
  test::FakeUdpServer ok(false, [&](const Bytes& req) -> Answers {
    if (req.size() != pcp::kMapMessageSize || req[0] != 2) return {};
    if (client_of(req) != "127.0.0.1") return {answer(req, 12, 0, "0.0.0.0", 0)};
    return {answer(req, 0, 1800, "203.0.113.9", 4711)};
  });
  ASSERT_TRUE(ok.port() != 0);
  auto req = sample_request();
  req.client_ip = {};
  auto out = pcp::request_map("127.0.0.1", 0, ok.port(), "", req, 2000);
  ASSERT_TRUE(out.kind == pcp::MapOutcome::Kind::Mapped);
  ASSERT_EQ(pcp::format_ip(out.response.external_ip), std::string("203.0.113.9"));
  ASSERT_EQ(out.response.external_port, 4711);

  // An answer to another request is skipped; the matching one that follows counts.
  test::FakeUdpServer noisy(false, [](const Bytes& req) -> Answers {
    Bytes stray = answer(req, 0, 60, "198.51.100.1", 1);
    stray[24] ^= 0xFF;  // another nonce
    return {stray, answer(req, 0, 60, "203.0.113.10", 4712)};
  });
  out = pcp::request_map("127.0.0.1", 0, noisy.port(), "", sample_request(), 2000);
  ASSERT_TRUE(out.kind == pcp::MapOutcome::Kind::Mapped);
  ASSERT_EQ(out.response.external_port, 4712);

  // Refused, NAT-PMP only, and silence.
  test::FakeUdpServer refuses(false, [](const Bytes& req) -> Answers { return {answer(req, 8, 30, "0.0.0.0", 0)}; });
  out = pcp::request_map("127.0.0.1", 0, refuses.port(), "", sample_request(), 2000);
  ASSERT_TRUE(out.kind == pcp::MapOutcome::Kind::Refused);
  ASSERT_EQ(out.error, std::string("pcp_no_resources"));
  test::FakeUdpServer nat_pmp(false, [](const Bytes&) -> Answers { return {Bytes{0, 0x81, 0, 1, 0, 0, 0, 9}}; });
  out = pcp::request_map("127.0.0.1", 0, nat_pmp.port(), "", sample_request(), 2000);
  ASSERT_TRUE(out.kind == pcp::MapOutcome::Kind::NatPmpServer);
  test::FakeUdpServer silent(false, [](const Bytes&) -> Answers { return {}; });
  out = pcp::request_map("127.0.0.1", 0, silent.port(), "", sample_request(), 300);
  ASSERT_TRUE(out.kind == pcp::MapOutcome::Kind::Timeout);
  ASSERT_TRUE(silent.requests() == 1);

  if (!ipv6_loopback_bindable()) return;  // no IPv6 loopback here
  test::FakeUdpServer v6(true, [&](const Bytes& req) -> Answers {
    return {answer(req, 0, 900, client_of(req), 19540)};  // a pinhole: same address and port
  });
  pcp::MapRequest pin;
  pin.client_ip = *pcp::parse_ip("::1");
  pin.internal_port = 19540;
  pin.suggested_external_port = 19540;
  pin.suggested_external_ip = pin.client_ip;
  pin.lifetime_secs = 900;
  out = pcp::request_map("::1", 0, v6.port(), "::1", pin, 2000);
  ASSERT_TRUE(out.kind == pcp::MapOutcome::Kind::Mapped);
  ASSERT_EQ(pcp::format_ip(out.response.external_ip), std::string("::1"));
}

TEST(test_advertised_endpoint_prefers_public_ipv4_and_falls_back_to_the_ipv6_pinhole) {
  using A = std::optional<p2p::NetAddress>;
  const A router{p2p::NetAddress{"203.0.113.9", 19540}};
  const A cgnat_router{p2p::NetAddress{"100.64.3.4", 19540}};
  const A upnp{p2p::NetAddress{"198.51.100.2", 19540}};
  const A stun{p2p::NetAddress{"198.51.100.7", 19540}};
  const A stun_v6{p2p::NetAddress{"2001:db8::7", 19540}};
  const A pinhole{p2p::NetAddress{"2001:db8::5", 19540}};
  const std::string none;

  ASSERT_TRUE(node::detail::choose_advertised_endpoint(router, upnp, stun, pinhole, stun->key()) == router);
  ASSERT_TRUE(node::detail::choose_advertised_endpoint(std::nullopt, upnp, stun, pinhole, stun->key()) == upnp);
  // A router behind carrier-grade NAT maps an address nobody can dial: STUN decides.
  ASSERT_TRUE(node::detail::choose_advertised_endpoint(cgnat_router, std::nullopt, stun, std::nullopt, none) == stun);
  // STUN's IPv4 address is kept until no peer reached it; then the pinhole.
  ASSERT_TRUE(node::detail::choose_advertised_endpoint(cgnat_router, std::nullopt, stun, pinhole, none) == stun);
  ASSERT_TRUE(node::detail::choose_advertised_endpoint(cgnat_router, std::nullopt, stun, pinhole, stun->key()) == pinhole);
  ASSERT_TRUE(node::detail::choose_advertised_endpoint(std::nullopt, std::nullopt, stun, pinhole, "198.51.100.8:19540") == stun);
  // No STUN result, or an IPv6 one (the pinhole is what opens it): the pinhole.
  ASSERT_TRUE(node::detail::choose_advertised_endpoint(std::nullopt, std::nullopt, std::nullopt, pinhole, none) == pinhole);
  ASSERT_TRUE(node::detail::choose_advertised_endpoint(std::nullopt, std::nullopt, stun_v6, pinhole, none) == pinhole);
  ASSERT_TRUE(node::detail::choose_advertised_endpoint(std::nullopt, std::nullopt, stun, std::nullopt, stun->key()) == stun);
  ASSERT_TRUE(!node::detail::choose_advertised_endpoint(std::nullopt, std::nullopt, std::nullopt, std::nullopt, none).has_value());
}
