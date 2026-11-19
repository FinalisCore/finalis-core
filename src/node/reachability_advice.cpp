// SPDX-License-Identifier: MIT

#include "node/reachability_advice.hpp"

#include "common/socket_compat.hpp"

namespace finalis::node {
namespace {

// "1.2.3.4:5", "[2001:db8::1]:5" or "2001:db8::1:5" (NetAddress::key) -> the address.
std::string host_of(const std::string& endpoint) {
  if (!endpoint.empty() && endpoint.front() == '[') {
    const auto close = endpoint.find(']');
    return close == std::string::npos ? std::string() : endpoint.substr(1, close - 1);
  }
  const auto colon = endpoint.rfind(':');
  return colon == std::string::npos ? endpoint : endpoint.substr(0, colon);
}

enum class AddrKind { Public, Cgnat, Private, Ipv6, Unknown };

AddrKind kind_of(const std::string& endpoint) {
  const std::string host = host_of(endpoint);
  in_addr v4{};
  if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
    const std::uint32_t h = ntohl(v4.s_addr);
    if ((h >> 22) == (0x64400000u >> 22)) return AddrKind::Cgnat;  // 100.64.0.0/10
    const std::uint8_t a = static_cast<std::uint8_t>(h >> 24);
    const std::uint8_t b = static_cast<std::uint8_t>(h >> 16);
    if (a == 10 || (a == 172 && b >= 16 && b <= 31) || (a == 192 && b == 168) || a == 127 || (a == 169 && b == 254)) {
      return AddrKind::Private;
    }
    return AddrKind::Public;
  }
  in6_addr v6{};
  if (::inet_pton(AF_INET6, host.c_str(), &v6) == 1) return AddrKind::Ipv6;
  return AddrKind::Unknown;
}

std::string source_name(const std::string& source) {
  if (source == "config") return "set by you (EXTERNAL_ENDPOINT / --external-endpoint)";
  if (source == "pcp") return "opened by the router, PCP";
  if (source == "nat-pmp") return "opened by the router, NAT-PMP";
  if (source == "upnp") return "opened by the router, UPnP";
  if (source == "ipv6-pinhole") return "IPv6, opened in the router's firewall by PCP";
  if (source == "stun") return "seen from outside by STUN, not opened by the router";
  return "unknown source";
}

}  // namespace

ReachabilityAdvice reachability_advice(const storage::NodeRuntimeStatusSnapshot& s) {
  ReachabilityAdvice a;
  const std::string port = std::to_string(s.p2p_port);
  const std::string firewall =
      "Allow the port in this computer's firewall: sudo ufw allow " + port + "/tcp (Windows: see testnet/README.md, Open ports).";
  const std::string ep = s.advertised_endpoint;

  // Serving wallets.
  const std::string& ls = s.lightserver_announce_state;
  if (ls == "announced") {
    a.wallets = "Serving wallets at " + s.lightserver_announced_url + " (announced to the network).";
  } else if (ls == "checking") {
    a.wallets = "Checking that " + s.lightserver_announced_url + " reaches this node before announcing it to wallets.";
  } else if (ls == "check-failed") {
    a.wallets = s.lightserver_announced_url + " did not reach this node's lightserver, so it is not announced; retrying every 10 minutes.";
  } else if (ls == "waiting-for-inbound") {
    a.wallets = "Will serve wallets on port " + port + " once other nodes are seen connecting in.";
  } else if (ls == "validator-not-announcing") {
    a.wallets = "Not announced to wallets because this node is a validator. To announce it anyway: "
                "ANNOUNCE_AS_VALIDATOR=1 in start.sh, or --announce-endpoint-as-validator.";
  } else if (ls == "off") {
    a.wallets = "Not serving wallets (no lightserver running, or --no-lightserver-on-p2p).";
  }

  if (!s.listen_public) {
    a.verdict = "not_listening";
    a.summary = "This node does not accept connections from other nodes. It still works over the connections it opens.";
    a.steps.push_back("To accept peers, run it with --public (scripts/start.sh does this).");
    a.exit_code = 3;
    return a;
  }
  if (!s.advertised_endpoint_present || ep.empty()) {
    a.verdict = "no_address";
    a.summary = "This node found no public address to announce, so no peer can dial it. It still works over the "
                "connections it opens.";
    if (!s.stun_last_error_code.empty()) {
      a.steps.push_back("STUN found no public address (" + s.stun_last_error_code +
                        "): outgoing UDP may be blocked on this network.");
    }
    a.steps.push_back("Set the address yourself: EXTERNAL_ENDPOINT=<your public IP>:" + port + " in start.sh.");
    a.exit_code = 3;
    return a;
  }

  const std::string where = ep + " (" + source_name(s.advertised_endpoint_source) + ")";
  if (s.inbound_reachability == "reachable") {
    a.verdict = "reachable";
    a.summary = "Reachable: other nodes connect in to " + where + ".";
    a.exit_code = 0;
    return a;
  }

  // Why peers may not get in, from what the router said.
  const std::string& src = s.advertised_endpoint_source;
  std::vector<std::string> steps;
  if (src == "config") {
    steps.push_back("You set this address yourself. Check that the router forwards TCP " + port +
                    " to this computer (docs/operations/HOME_NODE.md section 3).");
    steps.push_back(firewall);
  } else if (src == "ipv6-pinhole") {
    steps.push_back(firewall);
    steps.push_back("Only nodes that have IPv6 can dial this address; give it time, and keep the node running.");
  } else if (src == "pcp" || src == "nat-pmp" || src == "upnp") {
    steps.push_back(firewall);
    steps.push_back("If there is a second router in front of yours (an ISP box), forward TCP " + port +
                    " there too, or put that box in bridge mode (HOME_NODE.md section 3c).");
  } else {
    // STUN only: the router did not open a usable port.
    const std::string router_ep = !s.router_mapping_endpoint.empty() ? s.router_mapping_endpoint : s.upnp_mapping_endpoint;
    const AddrKind router_kind = router_ep.empty() ? AddrKind::Unknown : kind_of(router_ep);
    if (router_kind == AddrKind::Cgnat) {
      steps.push_back("Your router's own internet address is " + host_of(router_ep) +
                      ": carrier-grade NAT. The ISP shares one IPv4 address among customers, so no port "
                      "forward can work for IPv4.");
      if (!s.ipv6_pinhole_endpoint.empty()) {
        steps.push_back("The router opened IPv6 " + s.ipv6_pinhole_endpoint +
                        "; the node announces it once the IPv4 address has gone 30 minutes unreached.");
      } else if (s.ipv6_pinhole_error == "no_global_ipv6_address" || s.ipv6_pinhole_error == "no_ipv6_default_route") {
        steps.push_back("This computer has no public IPv6 address. Ask the ISP to turn on IPv6 (many do on request); "
                        "then the node opens it by itself (HOME_NODE.md section 7).");
      } else {
        steps.push_back("Use IPv6: allow incoming TCP " + port + " for this computer in the router's IPv6 firewall, "
                        "then set EXTERNAL_ENDPOINT=[<your IPv6 address>]:" + port +
                        " (HOME_NODE.md section 7)" +
                        (s.ipv6_pinhole_error.empty() ? "." : ". The router refused to do it by PCP: " + s.ipv6_pinhole_error + "."));
      }
    } else if (router_kind == AddrKind::Private) {
      steps.push_back("Your router got the address " + host_of(router_ep) +
                      " from another router in front of it (double NAT). Forward TCP " + port + " on that one too, to " +
                      host_of(router_ep) + ", or put it in bridge mode (HOME_NODE.md section 3c).");
      steps.push_back(firewall);
    } else {
      std::string why;
      if (!s.upnp_mapping_error.empty()) why += "UPnP: " + s.upnp_mapping_error;
      if (!s.router_mapping_error.empty()) why += std::string(why.empty() ? "" : ", ") + "PCP/NAT-PMP: " + s.router_mapping_error;
      steps.push_back("The router did not open the port" + (why.empty() ? std::string() : " (" + why + ")") +
                      ". Turn on UPnP (on some routers \"UPnP/PCP\") in its settings, or forward TCP " + port +
                      " to this computer by hand (HOME_NODE.md section 3).");
      steps.push_back(firewall);
    }
  }

  if (s.inbound_reachability == "waiting") {
    a.verdict = "waiting";
    a.summary = "Announced " + where + "; waiting for a first node to connect in (usually minutes, at most 30).";
    // Only steps that point at a likely problem; a working router mapping just needs time.
    if (src == "stun") a.steps = steps;
    a.exit_code = 2;
    return a;
  }
  a.verdict = "not_reachable";
  a.summary = "No node has connected in to " + where +
              " for 30 minutes. This node still works over the connections it opens; accepting peers makes the "
              "network harder to cut off.";
  a.steps = steps;
  a.exit_code = 3;
  return a;
}

}  // namespace finalis::node
