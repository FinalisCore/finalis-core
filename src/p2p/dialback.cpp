// SPDX-License-Identifier: MIT

#include "p2p/dialback.hpp"

#include <algorithm>
#include <array>
#include <random>

namespace finalis::p2p {

bool DialbackTracker::may_queue(const std::string& key, std::uint64_t now_ms) const {
  if (const auto it = last_attempt_ms_.find(key); it != last_attempt_ms_.end() && now_ms < it->second + kRetryMs) {
    return false;
  }
  if (in_flight_.count(key) != 0) return false;
  if (std::any_of(queue_.begin(), queue_.end(), [&](const Pending& p) { return p.endpoint.key() == key; })) {
    return false;
  }
  return queue_.size() < kMaxPending;
}

bool DialbackTracker::request(const NetAddress& endpoint, const std::string& instance, bool ip_matched,
                              std::uint64_t now_ms) {
  if (endpoint.ip.empty() || endpoint.port == 0 || !valid_dialback_instance_id(instance)) return false;
  const auto key = endpoint.key();
  if (recently_verified(key, instance, now_ms)) return false;
  if (!may_queue(key, now_ms)) return false;
  queue_.push_back(Pending{endpoint, instance, ip_matched, 0, false});
  return true;
}

bool DialbackTracker::request_gossip(const NetAddress& endpoint, std::uint64_t now_ms) {
  if (endpoint.ip.empty() || endpoint.port == 0) return false;
  const auto key = endpoint.key();
  if (const auto it = verified_.find(key); it != verified_.end() && now_ms < it->second.at_ms + kVerifiedTtlMs) {
    return false;
  }
  if (!may_queue(key, now_ms)) return false;
  const auto gossip_queued =
      static_cast<std::size_t>(std::count_if(queue_.begin(), queue_.end(), [](const Pending& p) { return p.gossip; }));
  if (gossip_queued >= kMaxGossipPending) return false;
  auto& ports = gossip_ports_[endpoint.ip];
  for (auto it = ports.begin(); it != ports.end();) {
    it = now_ms >= it->second + kRetryMs ? ports.erase(it) : std::next(it);
  }
  if (ports.count(endpoint.port) == 0 && ports.size() >= kGossipPortsPerIp) return false;
  if (gossip_ports_.size() > kMaxRemembered) {
    // Bounded: drop IPs whose ports have all expired (the current one stays).
    for (auto it = gossip_ports_.begin(); it != gossip_ports_.end();) {
      it = (it->second.empty() && it->first != endpoint.ip) ? gossip_ports_.erase(it) : std::next(it);
    }
    if (gossip_ports_.size() > kMaxRemembered) return false;
  }
  ports[endpoint.port] = now_ms;
  queue_.push_back(Pending{endpoint, std::string{}, false, 0, true});
  return true;
}

bool DialbackTracker::has_due(std::uint64_t now_ms) const {
  const auto live = [&](const std::vector<std::uint64_t>& v) {
    return static_cast<std::size_t>(std::count_if(v.begin(), v.end(), [&](std::uint64_t t) { return now_ms < t + 60'000; }));
  };
  if (live(recent_probe_ms_) >= kProbesPerMinute) return false;
  const bool gossip_budget = live(recent_gossip_probe_ms_) < kGossipProbesPerMinute;
  return std::any_of(queue_.begin(), queue_.end(), [&](const Pending& p) { return !p.gossip || gossip_budget; });
}

std::vector<NetAddress> DialbackTracker::take_due(std::uint64_t now_ms) {
  const auto expired = [&](std::uint64_t t) { return now_ms >= t + 60'000; };
  recent_probe_ms_.erase(std::remove_if(recent_probe_ms_.begin(), recent_probe_ms_.end(), expired),
                         recent_probe_ms_.end());
  recent_gossip_probe_ms_.erase(
      std::remove_if(recent_gossip_probe_ms_.begin(), recent_gossip_probe_ms_.end(), expired),
      recent_gossip_probe_ms_.end());
  std::vector<NetAddress> out;
  for (auto it = queue_.begin(); it != queue_.end() && recent_probe_ms_.size() < kProbesPerMinute;) {
    if (it->gossip && recent_gossip_probe_ms_.size() >= kGossipProbesPerMinute) {
      ++it;  // stays queued for a later minute; announcements behind it go first
      continue;
    }
    auto p = *it;
    it = queue_.erase(it);
    const auto key = p.endpoint.key();
    p.started_ms = now_ms;
    remember_attempt(key, now_ms);
    recent_probe_ms_.push_back(now_ms);
    if (p.gossip) recent_gossip_probe_ms_.push_back(now_ms);
    out.push_back(p.endpoint);
    in_flight_[key] = std::move(p);
  }
  return out;
}

std::optional<DialbackTracker::Outcome> DialbackTracker::on_version(const std::string& endpoint_key,
                                                                    const std::string& instance,
                                                                    std::uint64_t now_ms) {
  const auto it = in_flight_.find(endpoint_key);
  if (it == in_flight_.end()) return std::nullopt;
  Outcome out{it->second.endpoint, Result::Mismatch, it->second.ip_matched};
  const bool gossip_ok = it->second.gossip && valid_dialback_instance_id(instance);
  if (gossip_ok || (valid_dialback_instance_id(instance) && instance == it->second.instance)) {
    out.result = Result::Verified;
    if (verified_.size() >= kMaxRemembered) verified_.erase(verified_.begin());
    verified_[endpoint_key] = Verified{instance, now_ms};
  }
  in_flight_.erase(it);
  return out;
}

std::optional<DialbackTracker::Outcome> DialbackTracker::on_connect_failed(const std::string& endpoint_key,
                                                                           std::uint64_t /*now_ms*/) {
  const auto it = in_flight_.find(endpoint_key);
  if (it == in_flight_.end()) return std::nullopt;
  Outcome out{it->second.endpoint, Result::Unreachable, it->second.ip_matched};
  in_flight_.erase(it);
  return out;
}

std::vector<DialbackTracker::Outcome> DialbackTracker::expire(std::uint64_t now_ms) {
  std::vector<Outcome> out;
  for (auto it = in_flight_.begin(); it != in_flight_.end();) {
    if (now_ms >= it->second.started_ms + kProbeTimeoutMs) {
      out.push_back(Outcome{it->second.endpoint, Result::Unreachable, it->second.ip_matched});
      it = in_flight_.erase(it);
    } else {
      ++it;
    }
  }
  return out;
}

bool DialbackTracker::recently_verified(const std::string& endpoint_key, const std::string& instance,
                                        std::uint64_t now_ms) const {
  const auto it = verified_.find(endpoint_key);
  return it != verified_.end() && it->second.instance == instance && now_ms < it->second.at_ms + kVerifiedTtlMs;
}

void DialbackTracker::mark_verified(const std::string& endpoint_key, const std::string& instance,
                                    std::uint64_t now_ms) {
  if (!valid_dialback_instance_id(instance)) return;
  if (verified_.size() >= kMaxRemembered && verified_.count(endpoint_key) == 0) verified_.erase(verified_.begin());
  verified_[endpoint_key] = Verified{instance, now_ms};
}

void DialbackTracker::remember_attempt(const std::string& key, std::uint64_t now_ms) {
  if (last_attempt_ms_.size() >= kMaxRemembered && last_attempt_ms_.count(key) == 0) {
    // Drop the oldest attempt record; it is past its retry window or close to it.
    auto oldest = std::min_element(last_attempt_ms_.begin(), last_attempt_ms_.end(),
                                   [](const auto& a, const auto& b) { return a.second < b.second; });
    last_attempt_ms_.erase(oldest);
  }
  last_attempt_ms_[key] = now_ms;
}

std::string make_dialback_instance_id() {
  std::random_device rd;
  std::array<std::uint32_t, 2> w{rd(), rd()};
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(16);
  for (const auto x : w) {
    for (int shift = 28; shift >= 0; shift -= 4) out.push_back(kHex[(x >> shift) & 0xF]);
  }
  return out;
}

bool valid_dialback_instance_id(const std::string& s) {
  return s.size() == 16 && std::all_of(s.begin(), s.end(), [](char c) {
           return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
         });
}

}  // namespace finalis::p2p
