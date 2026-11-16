// SPDX-License-Identifier: MIT

#include "p2p/dialback.hpp"

#include <algorithm>
#include <array>
#include <random>

namespace finalis::p2p {

bool DialbackTracker::request(const NetAddress& endpoint, const std::string& instance, bool ip_matched,
                              std::uint64_t now_ms) {
  if (endpoint.ip.empty() || endpoint.port == 0 || !valid_dialback_instance_id(instance)) return false;
  const auto key = endpoint.key();
  if (recently_verified(key, instance, now_ms)) return false;
  if (const auto it = last_attempt_ms_.find(key); it != last_attempt_ms_.end() && now_ms < it->second + kRetryMs) {
    return false;
  }
  if (in_flight_.count(key) != 0) return false;
  if (std::any_of(queue_.begin(), queue_.end(), [&](const Pending& p) { return p.endpoint.key() == key; })) {
    return false;
  }
  if (queue_.size() >= kMaxPending) return false;
  queue_.push_back(Pending{endpoint, instance, ip_matched, 0});
  return true;
}

std::vector<NetAddress> DialbackTracker::take_due(std::uint64_t now_ms) {
  recent_probe_ms_.erase(std::remove_if(recent_probe_ms_.begin(), recent_probe_ms_.end(),
                                        [&](std::uint64_t t) { return now_ms >= t + 60'000; }),
                         recent_probe_ms_.end());
  std::vector<NetAddress> out;
  while (!queue_.empty() && recent_probe_ms_.size() < kProbesPerMinute) {
    auto p = queue_.front();
    queue_.erase(queue_.begin());
    const auto key = p.endpoint.key();
    p.started_ms = now_ms;
    remember_attempt(key, now_ms);
    recent_probe_ms_.push_back(now_ms);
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
  if (valid_dialback_instance_id(instance) && instance == it->second.instance) {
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
