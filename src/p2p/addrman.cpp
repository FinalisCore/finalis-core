// SPDX-License-Identifier: MIT

#include "p2p/addrman.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>

#include <nlohmann/json.hpp>

namespace finalis::p2p {
namespace {

bool is_unroutable_ip(const std::string& ip) {
  in_addr v4{};
  if (inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
    const std::uint32_t host = ntohl(v4.s_addr);
    const std::uint8_t a = static_cast<std::uint8_t>((host >> 24) & 0xFF);
    const std::uint8_t b = static_cast<std::uint8_t>((host >> 16) & 0xFF);
    if (a == 0 || a == 10 || a == 127) return true;
    if (a == 169 && b == 254) return true;
    if (a == 172 && b >= 16 && b <= 31) return true;
    if (a == 192 && b == 168) return true;
    if (a >= 224) return true;  // multicast/reserved/broadcast.
    return false;
  }

  in6_addr v6{};
  if (inet_pton(AF_INET6, ip.c_str(), &v6) == 1) {
    if (IN6_IS_ADDR_UNSPECIFIED(&v6) || IN6_IS_ADDR_LOOPBACK(&v6) || IN6_IS_ADDR_MULTICAST(&v6)) return true;
    const std::uint8_t first = v6.s6_addr[0];
    const std::uint8_t second = v6.s6_addr[1];
    if ((first & 0xFE) == 0xFC) return true;  // fc00::/7
    if (first == 0xFE && (second & 0xC0) == 0x80) return true;  // fe80::/10
    return false;
  }

  return true;
}

}  // namespace

std::string NetAddress::key() const { return ip + ":" + std::to_string(port); }

std::optional<NetAddress> parse_endpoint(const std::string& endpoint) {
  const auto pos = endpoint.rfind(':');
  if (pos == std::string::npos) return std::nullopt;
  std::string host = endpoint.substr(0, pos);
  const std::string port_s = endpoint.substr(pos + 1);
  // "[2001:db8::1]:19540" is how people write IPv6 endpoints. Store the address without brackets,
  // the same as the plain "2001:db8::1:19540" that key() writes and older nodes parse.
  if (!host.empty() && host.front() == '[') {
    if (host.size() < 3 || host.back() != ']') return std::nullopt;
    host = host.substr(1, host.size() - 2);
    in6_addr v6{};
    if (inet_pton(AF_INET6, host.c_str(), &v6) != 1) return std::nullopt;
  } else if (host.find_first_of("[]") != std::string::npos) {
    return std::nullopt;
  }
  if (host.empty() || port_s.empty()) return std::nullopt;
  try {
    const auto p = static_cast<std::uint16_t>(std::stoul(port_s));
    return NetAddress{host, p};
  } catch (...) {
    return std::nullopt;
  }
}

void AddrMan::set_policy(AddrPolicy policy) {
  policy_ = policy;
  prune_invalid_locked();
  enforce_limit();
}

AddrRejectReason AddrMan::validate(const NetAddress& addr, bool port_exempt) const {
  if (addr.ip.empty()) return AddrRejectReason::EMPTY_IP;
  if (addr.port == 0) return AddrRejectReason::ZERO_PORT;
  if (!port_exempt && policy_.required_port.has_value() && addr.port != *policy_.required_port) {
    return AddrRejectReason::PORT_MISMATCH;
  }
  if (policy_.reject_unroutable && is_unroutable_ip(addr.ip)) return AddrRejectReason::UNROUTABLE_IP;
  return AddrRejectReason::NONE;
}

void AddrMan::add_or_update(const NetAddress& addr, std::uint64_t last_seen) {
  if (!accepts(addr)) return;
  auto& e = entries_[addr.key()];
  if (e.addr.ip.empty()) e.addr = addr;
  e.last_seen = std::max(e.last_seen, last_seen);
  enforce_limit();
}

bool AddrMan::is_port_verified(const NetAddress& addr) const {
  const auto it = entries_.find(addr.key());
  return it != entries_.end() && it->second.port_verified;
}

bool AddrMan::accepts_existing(const NetAddress& addr) const {
  const auto it = entries_.find(addr.key());
  const bool exempt = it != entries_.end() && it->second.port_verified;
  return validate(addr, exempt) == AddrRejectReason::NONE;
}

void AddrMan::add_verified(const NetAddress& addr, std::uint64_t now) {
  if (validate(addr, true) != AddrRejectReason::NONE) return;
  auto& e = entries_[addr.key()];
  if (e.addr.ip.empty()) e.addr = addr;
  e.port_verified = true;
  e.last_seen = std::max(e.last_seen, now);
  enforce_limit();
}

void AddrMan::mark_attempt(const NetAddress& addr, std::uint64_t now) {
  if (!accepts_existing(addr)) return;
  auto& e = entries_[addr.key()];
  e.addr = addr;
  e.last_attempt = now;
}

void AddrMan::mark_success(const NetAddress& addr, std::uint64_t now) {
  if (!accepts_existing(addr)) return;
  auto& e = entries_[addr.key()];
  e.addr = addr;
  e.last_seen = std::max(e.last_seen, now);
  e.last_attempt = now;
  e.success_count += 1;
  if (e.score < 1000) e.score += 10;
  if (e.fail_count > 0) e.fail_count -= 1;
}

void AddrMan::mark_fail(const NetAddress& addr, std::uint64_t now, const std::string& err) {
  if (!accepts_existing(addr)) return;
  auto& e = entries_[addr.key()];
  e.addr = addr;
  e.last_attempt = now;
  e.fail_count += 1;
  e.last_error = err;
  if (e.score > -1000) e.score -= 20;
}

std::uint64_t AddrMan::backoff_seconds(const AddrEntry& e) {
  const std::uint32_t exp = std::min<std::uint32_t>(e.fail_count, 10U);
  const std::uint64_t base = (1ULL << exp) * 5ULL;
  return std::min<std::uint64_t>(base, 3600ULL);
}

std::vector<NetAddress> AddrMan::select_for_gossip(std::size_t n) const {
  std::vector<const AddrEntry*> all;
  all.reserve(entries_.size());
  for (const auto& [_, e] : entries_) {
    if (validate(e.addr, e.port_verified) == AddrRejectReason::NONE) all.push_back(&e);
  }
  std::sort(all.begin(), all.end(), [](const AddrEntry* a, const AddrEntry* b) {
    if (a->last_seen != b->last_seen) return a->last_seen > b->last_seen;
    return a->addr.key() < b->addr.key();
  });
  std::vector<NetAddress> out;
  out.reserve(std::min(n, all.size()));
  for (std::size_t i = 0; i < all.size() && out.size() < n; ++i) out.push_back(all[i]->addr);
  return out;
}

std::vector<NetAddress> AddrMan::select_candidates(std::size_t n, std::uint64_t now) const {
  std::vector<const AddrEntry*> all;
  all.reserve(entries_.size());
  for (const auto& [_, e] : entries_) {
    if (validate(e.addr, e.port_verified) != AddrRejectReason::NONE) continue;
    const auto bo = backoff_seconds(e);
    if (e.last_attempt > 0 && now < e.last_attempt + bo) continue;
    all.push_back(&e);
  }

  std::sort(all.begin(), all.end(), [](const AddrEntry* a, const AddrEntry* b) {
    if (a->score != b->score) return a->score > b->score;
    if (a->last_seen != b->last_seen) return a->last_seen > b->last_seen;
    return a->addr.key() < b->addr.key();
  });

  std::vector<NetAddress> out;
  out.reserve(std::min(n, all.size()));
  for (std::size_t i = 0; i < all.size() && out.size() < n; ++i) out.push_back(all[i]->addr);
  return out;
}

void AddrMan::prune_invalid_locked() {
  for (auto it = entries_.begin(); it != entries_.end();) {
    if (validate(it->second.addr, it->second.port_verified) == AddrRejectReason::NONE) {
      ++it;
    } else {
      it = entries_.erase(it);
    }
  }
}

void AddrMan::enforce_limit() {
  if (entries_.size() <= max_entries_) return;
  std::vector<std::reference_wrapper<const AddrEntry>> vals;
  vals.reserve(entries_.size());
  for (const auto& [_, e] : entries_) vals.emplace_back(e);
  std::sort(vals.begin(), vals.end(), [](const AddrEntry& a, const AddrEntry& b) {
    if (a.score != b.score) return a.score < b.score;
    if (a.last_seen != b.last_seen) return a.last_seen < b.last_seen;
    return a.addr.key() < b.addr.key();
  });
  const std::size_t drop = entries_.size() - max_entries_;
  for (std::size_t i = 0; i < drop; ++i) {
    entries_.erase(vals[i].get().addr.key());
  }
}

bool AddrMan::save(const std::string& path) const {
  std::filesystem::create_directories(std::filesystem::path(path).parent_path());
  std::ofstream out(path, std::ios::trunc);
  if (!out.good()) return false;
  for (const auto& [_, e] : entries_) {
    // CLEANSLATE: JSON Lines preserves IPv6 addresses and error text without
    // relying on ambiguous TSV escaping rules.
    nlohmann::json line{{"ip", e.addr.ip}, {"port", e.addr.port}, {"last_seen", e.last_seen},
                        {"last_attempt", e.last_attempt}, {"success_count", e.success_count},
                        {"fail_count", e.fail_count}, {"score", e.score}, {"last_error", e.last_error},
                        {"port_verified", e.port_verified}};
    out << line.dump() << '\n';
  }
  return out.good();
}

bool AddrMan::load(const std::string& path) {
  entries_.clear();
  std::ifstream in(path);
  if (!in.good()) return true;
  std::string line;
  while (std::getline(in, line)) {
    if (line.empty()) continue;
    AddrEntry e;
    try {
      // CLEANSLATE: Parse each persisted address as a self-contained JSON value.
      const auto parsed = nlohmann::json::parse(line);
      e.addr.ip = parsed.at("ip").get<std::string>();
      e.addr.port = parsed.at("port").get<std::uint16_t>();
      e.last_seen = parsed.at("last_seen").get<std::uint64_t>();
      e.last_attempt = parsed.at("last_attempt").get<std::uint64_t>();
      e.success_count = parsed.at("success_count").get<std::uint32_t>();
      e.fail_count = parsed.at("fail_count").get<std::uint32_t>();
      e.score = parsed.at("score").get<int>();
      e.last_error = parsed.at("last_error").get<std::string>();
      e.port_verified = parsed.value("port_verified", false);  // absent in files before dial-back
    } catch (const nlohmann::json::exception&) {
      continue;
    }
    if (validate(e.addr, e.port_verified) != AddrRejectReason::NONE) continue;
    entries_[e.addr.key()] = std::move(e);
  }
  prune_invalid_locked();
  enforce_limit();
  return true;
}

std::vector<AddrEntry> AddrMan::all() const {
  std::vector<AddrEntry> out;
  out.reserve(entries_.size());
  for (const auto& [_, e] : entries_) out.push_back(e);
  return out;
}

}  // namespace finalis::p2p
