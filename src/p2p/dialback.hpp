// SPDX-License-Identifier: MIT

#pragma once

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "p2p/addrman.hpp"

// Dial-back verification of announced endpoints (docs/operations/HOME_NODE.md). A peer announces
// the address others should dial (VERSION tag external_endpoint) and a random per-process
// instance id (tag instance). Before that address goes into addrman, this node dials it once and
// compares the instance id the node there presents. That accepts an address that differs from the
// connection's source IP (IPv6 behind carrier-grade NAT), keeps dead endpoints out of addrman, and
// gives the announcing node a real inbound connection, so its reachability status is true.
//
// Bounded so that announcing someone else's address cannot turn the network into a dialer
// against them: one attempt per endpoint per kRetryMs, at most kProbesPerMinute overall, and at
// most kMaxPending queued. Pure bookkeeping; the node does the dialing.
//
// Gossip (issue #3): an ADDR entry on a non-default port is stored only after a probe too. Gossip
// carries no instance id, so the probe verifies that a node of this network answers there (VERSION
// passed the genesis and network checks) with a valid instance id that is not our own. Gossip
// cannot point the network at a host's ports: on top of the limits above, a node probes at most
// kGossipPortsPerIp distinct ports per IP per kRetryMs, at most kGossipProbesPerMinute gossip
// probes a minute (announcements keep the rest of the budget), and queues at most
// kMaxGossipPending; the node takes at most kMaxGossipPerAddrMsg from one ADDR message.
namespace finalis::p2p {

class DialbackTracker {
 public:
  static constexpr std::uint64_t kRetryMs = 6ULL * 3600 * 1000;     // per endpoint, after any attempt
  static constexpr std::uint64_t kVerifiedTtlMs = 6ULL * 3600 * 1000;
  static constexpr std::uint64_t kProbeTimeoutMs = 30'000;          // connect + VERSION
  static constexpr std::size_t kProbesPerMinute = 6;
  static constexpr std::size_t kMaxPending = 256;
  static constexpr std::size_t kMaxRemembered = 4096;
  static constexpr std::size_t kGossipProbesPerMinute = 2;
  static constexpr std::size_t kGossipPortsPerIp = 2;
  static constexpr std::size_t kMaxGossipPending = 64;
  static constexpr std::size_t kMaxGossipPerAddrMsg = 16;

  enum class Result { Verified, Mismatch, Unreachable };
  struct Outcome {
    NetAddress endpoint;
    Result result{Result::Unreachable};
    bool ip_matched{false};  // the announcement came from a connection with the same IP
  };

  // Queue a probe of `endpoint`, announced with `instance`. False when it is not needed or not
  // allowed now (verified recently, attempted recently, already queued, queue full, bad input).
  bool request(const NetAddress& endpoint, const std::string& instance, bool ip_matched, std::uint64_t now_ms);
  // Queue a probe of `endpoint`, learned from gossip (no instance id). False when not needed or
  // not allowed now: the request() rules plus the gossip limits above.
  bool request_gossip(const NetAddress& endpoint, std::uint64_t now_ms);
  // Endpoints to dial now, within the global rate. They move to in-flight.
  std::vector<NetAddress> take_due(std::uint64_t now_ms);
  // A probe take_due() would start now (gossip probes wait for their per-minute budget).
  bool has_due(std::uint64_t now_ms) const;
  // A VERSION arrived on an outbound connection to `endpoint_key` (NetAddress::key()). Returns the
  // outcome when that connection was a probe.
  std::optional<Outcome> on_version(const std::string& endpoint_key, const std::string& instance, std::uint64_t now_ms);
  std::optional<Outcome> on_connect_failed(const std::string& endpoint_key, std::uint64_t now_ms);
  // In-flight probes older than kProbeTimeoutMs, reported as Unreachable.
  std::vector<Outcome> expire(std::uint64_t now_ms);
  bool recently_verified(const std::string& endpoint_key, const std::string& instance, std::uint64_t now_ms) const;
  // The announcement arrived on a connection this node dialed to that same endpoint: verified
  // without a probe.
  void mark_verified(const std::string& endpoint_key, const std::string& instance, std::uint64_t now_ms);

 private:
  struct Pending {
    NetAddress endpoint;
    std::string instance;  // empty for gossip: any valid instance id verifies
    bool ip_matched{false};
    std::uint64_t started_ms{0};
    bool gossip{false};
  };
  bool may_queue(const std::string& key, std::uint64_t now_ms) const;
  struct Verified {
    std::string instance;
    std::uint64_t at_ms{0};
  };
  void remember_attempt(const std::string& key, std::uint64_t now_ms);

  std::vector<Pending> queue_;
  std::map<std::string, Pending> in_flight_;
  std::map<std::string, std::uint64_t> last_attempt_ms_;
  std::map<std::string, Verified> verified_;
  std::vector<std::uint64_t> recent_probe_ms_;
  std::vector<std::uint64_t> recent_gossip_probe_ms_;
  // Per IP: the distinct ports gossip queued probes for, and when (kGossipPortsPerIp per kRetryMs).
  std::map<std::string, std::map<std::uint16_t, std::uint64_t>> gossip_ports_;
};

// A random 16-hex-digit instance id for the VERSION tag.
std::string make_dialback_instance_id();
// The instance tag value is exactly 16 lowercase hex digits; anything else is ignored.
bool valid_dialback_instance_id(const std::string& s);

}  // namespace finalis::p2p
