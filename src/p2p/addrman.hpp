// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <tuple>
#include <vector>

#include "common/socket_compat.hpp"

namespace finalis::p2p {

struct NetAddress {
  std::string ip;
  std::uint16_t port{0};

  std::string key() const;
  bool operator<(const NetAddress& o) const { return std::tie(ip, port) < std::tie(o.ip, o.port); }
  bool operator==(const NetAddress& o) const { return ip == o.ip && port == o.port; }
};

struct AddrEntry {
  NetAddress addr;
  std::uint64_t last_seen{0};
  std::uint64_t last_attempt{0};
  std::uint32_t success_count{0};
  std::uint32_t fail_count{0};
  std::string last_error;
  int score{0};
  // Verified by a dial-back probe (p2p/dialback.hpp): the port was open and the announcing node
  // answered there, so the network's default-port rule does not apply to this entry.
  bool port_verified{false};
};

struct AddrPolicy {
  std::optional<std::uint16_t> required_port;
  bool reject_unroutable{false};
};

enum class AddrRejectReason : std::uint8_t {
  NONE = 0,
  EMPTY_IP,
  ZERO_PORT,
  PORT_MISMATCH,
  UNROUTABLE_IP,
};

class AddrMan {
 public:
  explicit AddrMan(std::size_t max_entries = 10'000) : max_entries_(max_entries) {}

  void set_policy(AddrPolicy policy);
  const AddrPolicy& policy() const { return policy_; }
  // port_exempt: skip the required-port rule (dial-back verified entries); the other rules apply.
  AddrRejectReason validate(const NetAddress& addr, bool port_exempt = false) const;
  bool accepts(const NetAddress& addr) const { return validate(addr) == AddrRejectReason::NONE; }

  void add_or_update(const NetAddress& addr, std::uint64_t last_seen);
  // A dial-back verified endpoint: stored even on a non-default port (still not if unroutable).
  void add_verified(const NetAddress& addr, std::uint64_t now);
  void mark_attempt(const NetAddress& addr, std::uint64_t now);
  void mark_success(const NetAddress& addr, std::uint64_t now);
  void mark_fail(const NetAddress& addr, std::uint64_t now, const std::string& err = {});

  // Stored and verified by a dial-back probe (exempt from the port rule).
  bool is_port_verified(const NetAddress& addr) const;

  std::vector<NetAddress> select_candidates(std::size_t n, std::uint64_t now) const;
  // For a GETADDR reply: up to n valid entries, most recently seen first. Unlike
  // select_candidates, an entry this node dialed a moment ago (dial backoff) is still shared.
  std::vector<NetAddress> select_for_gossip(std::size_t n) const;
  std::size_t size() const { return entries_.size(); }

  bool save(const std::string& path) const;
  bool load(const std::string& path);

  std::vector<AddrEntry> all() const;

 private:
  void prune_invalid_locked();
  void enforce_limit();
  static std::uint64_t backoff_seconds(const AddrEntry& e);
  // accepts(), but an existing port-verified entry is exempt from the port rule.
  bool accepts_existing(const NetAddress& addr) const;

  std::size_t max_entries_{10'000};
  AddrPolicy policy_{};
  std::map<std::string, AddrEntry> entries_;
};

std::optional<NetAddress> parse_endpoint(const std::string& endpoint);

}  // namespace finalis::p2p
