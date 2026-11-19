// SPDX-License-Identifier: MIT
// finalis-cli reachability: the verdict and next step for each case a home operator meets.

#include "test_framework.hpp"

#include "node/reachability_advice.hpp"

using namespace finalis;

namespace {

storage::NodeRuntimeStatusSnapshot base(const std::string& reachability, const std::string& source,
                                        const std::string& endpoint) {
  storage::NodeRuntimeStatusSnapshot s;
  s.listen_public = true;
  s.p2p_port = 19540;
  s.inbound_reachability = reachability;
  s.advertised_endpoint_source = source;
  s.advertised_endpoint = endpoint;
  s.advertised_endpoint_present = !endpoint.empty();
  return s;
}

bool any_step_has(const node::ReachabilityAdvice& a, const std::string& text) {
  for (const auto& step : a.steps) {
    if (step.find(text) != std::string::npos) return true;
  }
  return false;
}

bool has(const std::string& s, const std::string& text) { return s.find(text) != std::string::npos; }

}  // namespace

TEST(test_reachability_advice_reachable_waiting_and_no_address) {
  auto s = base("reachable", "upnp", "203.0.113.7:19540");
  auto a = node::reachability_advice(s);
  ASSERT_EQ(a.verdict, std::string("reachable"));
  ASSERT_EQ(a.exit_code, 0);
  ASSERT_TRUE(a.steps.empty());
  ASSERT_TRUE(has(a.summary, "203.0.113.7:19540") && has(a.summary, "UPnP"));

  // A router mapping that is not reached yet only needs time; a STUN-only address gets the fix early.
  a = node::reachability_advice(base("waiting", "pcp", "203.0.113.7:19540"));
  ASSERT_EQ(a.verdict, std::string("waiting"));
  ASSERT_EQ(a.exit_code, 2);
  ASSERT_TRUE(a.steps.empty());
  s = base("waiting", "stun", "203.0.113.7:19540");
  s.upnp_mapping_error = "upnp_discovery_failed";
  a = node::reachability_advice(s);
  ASSERT_TRUE(any_step_has(a, "Turn on UPnP"));

  s = base("none", "", "");
  s.stun_last_error_code = "stun_timeout";
  a = node::reachability_advice(s);
  ASSERT_EQ(a.verdict, std::string("no_address"));
  ASSERT_EQ(a.exit_code, 3);
  ASSERT_TRUE(any_step_has(a, "stun_timeout") && any_step_has(a, "EXTERNAL_ENDPOINT=<your public IP>:19540"));

  s.listen_public = false;
  ASSERT_EQ(node::reachability_advice(s).verdict, std::string("not_listening"));
}

TEST(test_reachability_advice_names_the_router_problem) {
  // The router opened nothing: turn on UPnP or forward by hand, with the router's own reasons.
  auto s = base("not_seen", "stun", "203.0.113.7:19540");
  s.upnp_mapping_error = "upnp_discovery_failed";
  s.router_mapping_error = "pcp_timeout";
  auto a = node::reachability_advice(s);
  ASSERT_EQ(a.verdict, std::string("not_reachable"));
  ASSERT_EQ(a.exit_code, 3);
  ASSERT_TRUE(any_step_has(a, "UPnP: upnp_discovery_failed, PCP/NAT-PMP: pcp_timeout"));
  ASSERT_TRUE(any_step_has(a, "forward TCP 19540"));
  ASSERT_TRUE(any_step_has(a, "sudo ufw allow 19540/tcp"));

  // The router mapped a private address: a second router in front of it.
  s = base("not_seen", "stun", "203.0.113.7:19540");
  s.router_mapping_protocol = "pcp";
  s.router_mapping_endpoint = "192.168.0.5:19540";
  a = node::reachability_advice(s);
  ASSERT_TRUE(any_step_has(a, "double NAT") && any_step_has(a, "192.168.0.5"));

  // The router mapped only its 100.64/10 address: carrier-grade NAT; the IPv6 way depends on what PCP said.
  s = base("not_seen", "stun", "203.0.113.7:19540");
  s.upnp_mapping_endpoint = "100.72.1.2:19540";
  s.ipv6_pinhole_error = "no_global_ipv6_address";
  a = node::reachability_advice(s);
  ASSERT_TRUE(any_step_has(a, "carrier-grade NAT") && any_step_has(a, "100.72.1.2"));
  ASSERT_TRUE(any_step_has(a, "Ask the ISP to turn on IPv6"));
  s.ipv6_pinhole_error = "pcp_not_authorized";
  a = node::reachability_advice(s);
  ASSERT_TRUE(any_step_has(a, "IPv6 firewall") && any_step_has(a, "pcp_not_authorized"));
  s.ipv6_pinhole_error.clear();
  s.ipv6_pinhole_endpoint = "[2001:db8::5]:19540";
  a = node::reachability_advice(s);
  ASSERT_TRUE(any_step_has(a, "[2001:db8::5]:19540"));

  // The router did open the port, or the user set it: the computer's firewall, or a router in front.
  a = node::reachability_advice(base("not_seen", "nat-pmp", "203.0.113.7:19540"));
  ASSERT_TRUE(any_step_has(a, "sudo ufw allow 19540/tcp") && any_step_has(a, "bridge mode"));
  a = node::reachability_advice(base("not_seen", "config", "203.0.113.7:19540"));
  ASSERT_TRUE(any_step_has(a, "You set this address yourself"));
  a = node::reachability_advice(base("not_seen", "ipv6-pinhole", "2001:db8::5:19540"));
  ASSERT_TRUE(any_step_has(a, "Only nodes that have IPv6"));
}

TEST(test_reachability_advice_says_whether_wallets_are_served) {
  auto s = base("reachable", "pcp", "203.0.113.7:19540");
  s.lightserver_announce_state = "announced";
  s.lightserver_announced_url = "http://203.0.113.7:19540/rpc";
  ASSERT_TRUE(has(node::reachability_advice(s).wallets, "Serving wallets at http://203.0.113.7:19540/rpc"));
  s.lightserver_announce_state = "validator-not-announcing";
  ASSERT_TRUE(has(node::reachability_advice(s).wallets, "ANNOUNCE_AS_VALIDATOR=1"));
  s.lightserver_announce_state = "waiting-for-inbound";
  ASSERT_TRUE(has(node::reachability_advice(s).wallets, "once other nodes are seen connecting in"));
  s.lightserver_announce_state = "check-failed";
  ASSERT_TRUE(has(node::reachability_advice(s).wallets, "did not reach"));
  s.lightserver_announce_state = "off";
  ASSERT_TRUE(has(node::reachability_advice(s).wallets, "Not serving wallets"));
}
