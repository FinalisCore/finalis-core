// SPDX-License-Identifier: MIT

#include "node_internal.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <limits>
#include <set>
#include <sstream>
#include <string_view>

#include "codec/bytes.hpp"
#include "consensus/state_commitment.hpp"
#include "crypto/hash.hpp"
#include "crypto/smt.hpp"

namespace finalis::node::detail {

std::mutex g_local_bus_mu;
std::vector<Node*> g_local_bus_nodes;

std::string short_pub_hex(const PubKey32& pub) {
  Bytes b(pub.begin(), pub.begin() + 4);
  return hex_encode(b);
}

std::string short_hash_hex(const Hash32& h) {
  Bytes b(h.begin(), h.begin() + 4);
  return hex_encode(b);
}

const char* msg_type_name(std::uint16_t msg_type) {
  switch (msg_type) {
    case p2p::MsgType::VERSION:
      return "VERSION";
    case p2p::MsgType::VERACK:
      return "VERACK";
    case p2p::MsgType::GET_FINALIZED_TIP:
      return "GET_FINALIZED_TIP";
    case p2p::MsgType::FINALIZED_TIP:
      return "FINALIZED_TIP";
    case p2p::MsgType::PROPOSE:
      return "PROPOSE";
    case p2p::MsgType::VOTE:
      return "VOTE";
    case p2p::MsgType::PREVOTE:
      return "PREVOTE";
    case p2p::MsgType::TIMEOUT_VOTE:
      return "TIMEOUT_VOTE";
    case p2p::MsgType::TIME_SIGNATURE:
      return "TIME_SIGNATURE";
    case p2p::MsgType::GET_TRANSITION:
      return "GET_TRANSITION";
    case p2p::MsgType::TRANSITION:
      return "TRANSITION";
    case p2p::MsgType::TX:
      return "TX";
    case p2p::MsgType::SUBMIT_TX:
      return "SUBMIT_TX";
    case p2p::MsgType::TX_RESULT:
      return "TX_RESULT";
    case p2p::MsgType::GETADDR:
      return "GETADDR";
    case p2p::MsgType::GET_ENDPOINTS:
      return "GET_ENDPOINTS";
    case p2p::MsgType::ENDPOINTS:
      return "ENDPOINTS";
    case p2p::MsgType::ADDR:
      return "ADDR";
    case p2p::MsgType::PING:
      return "PING";
    case p2p::MsgType::PONG:
      return "PONG";
    case p2p::MsgType::GET_TRANSITION_BY_HEIGHT:
      return "GET_TRANSITION_BY_HEIGHT";
    case p2p::MsgType::EPOCH_TICKET:
      return "EPOCH_TICKET";
    case p2p::MsgType::GET_EPOCH_TICKETS:
      return "GET_EPOCH_TICKETS";
    case p2p::MsgType::EPOCH_TICKETS:
      return "EPOCH_TICKETS";
    case p2p::MsgType::INGRESS_RECORD:
      return "INGRESS_RECORD";
    case p2p::MsgType::GET_INGRESS_TIPS:
      return "GET_INGRESS_TIPS";
    case p2p::MsgType::INGRESS_TIPS:
      return "INGRESS_TIPS";
    case p2p::MsgType::GET_INGRESS_RANGE:
      return "GET_INGRESS_RANGE";
    case p2p::MsgType::INGRESS_RANGE:
      return "INGRESS_RANGE";
    default:
      return "UNKNOWN";
  }
}

const char* availability_status_name(availability::AvailabilityOperatorStatus status) {
  switch (status) {
    case availability::AvailabilityOperatorStatus::WARMUP:
      return "WARMUP";
    case availability::AvailabilityOperatorStatus::ACTIVE:
      return "ACTIVE";
    case availability::AvailabilityOperatorStatus::PROBATION:
      return "PROBATION";
    case availability::AvailabilityOperatorStatus::EJECTED:
      return "EJECTED";
  }
  return "UNKNOWN";
}

const char* checkpoint_derivation_mode_name(storage::FinalizedCommitteeDerivationMode mode) {
  switch (mode) {
    case storage::FinalizedCommitteeDerivationMode::NORMAL:
      return "normal";
    case storage::FinalizedCommitteeDerivationMode::FALLBACK:
      return "fallback";
  }
  return "unknown";
}

const char* checkpoint_fallback_reason_name(storage::FinalizedCommitteeFallbackReason reason) {
  switch (reason) {
    case storage::FinalizedCommitteeFallbackReason::NONE:
      return "none";
    case storage::FinalizedCommitteeFallbackReason::INSUFFICIENT_ELIGIBLE_OPERATORS:
      return "insufficient_eligible_operators";
    case storage::FinalizedCommitteeFallbackReason::HYSTERESIS_RECOVERY_PENDING:
      return "hysteresis_recovery_pending";
    case storage::FinalizedCommitteeFallbackReason::EMERGENCY_PRIOR_COMMITTEE:
      return "emergency_prior_committee";
  }
  return "unknown";
}

std::size_t ingress_record_wire_size(const p2p::IngressRecordMsg& record) {
  constexpr std::size_t kIngressRecordOverhead = 24;
  const std::size_t cert_size = record.certificate.serialize().size();
  if (cert_size > std::numeric_limits<std::size_t>::max() - record.tx_bytes.size()) {
    return std::numeric_limits<std::size_t>::max();
  }
  const std::size_t payload_size = cert_size + record.tx_bytes.size();
  if (payload_size > std::numeric_limits<std::size_t>::max() - kIngressRecordOverhead) {
    return std::numeric_limits<std::size_t>::max();
  }
  return payload_size + kIngressRecordOverhead;
}

std::size_t ingress_range_wire_size(const p2p::IngressRangeMsg& msg) {
  std::size_t total = 32;
  for (const auto& record : msg.records) {
    const std::size_t record_size = ingress_record_wire_size(record);
    if (record_size > std::numeric_limits<std::size_t>::max() - total) {
      return std::numeric_limits<std::size_t>::max();
    }
    total += record_size;
  }
  return total;
}

bool load_certified_ingress_record_from_db(const storage::DB& db, std::uint32_t lane, std::uint64_t seq,
                                           consensus::CertifiedIngressRecord* out, std::string* error) {
  if (!out) {
    if (error) *error = "missing-certified-ingress-output";
    return false;
  }
  const auto cert_bytes = db.get_ingress_certificate(lane, seq);
  if (!cert_bytes.has_value()) {
    if (error) *error = "missing-certified-lane-record lane=" + std::to_string(lane) + " seq=" + std::to_string(seq);
    return false;
  }
  const auto cert = IngressCertificate::parse(*cert_bytes);
  if (!cert.has_value() || cert->lane != lane || cert->seq != seq) {
    if (error) *error = "invalid-certified-lane-record lane=" + std::to_string(lane) + " seq=" + std::to_string(seq);
    return false;
  }
  const auto tx_bytes = db.get_ingress_bytes(cert->txid);
  if (!tx_bytes.has_value()) {
    if (error) *error = "missing-certified-ingress-bytes lane=" + std::to_string(lane) +
                        " seq=" + std::to_string(seq);
    return false;
  }
  *out = consensus::CertifiedIngressRecord{*cert, *tx_bytes};
  return true;
}

std::vector<std::string> parse_endpoint_list(const std::string& raw) {
  std::vector<std::string> out;
  std::string current;
  current.reserve(raw.size());
  bool escaping = false;
  for (char ch : raw) {
    if (escaping) {
      current.push_back(ch);
      escaping = false;
      continue;
    }
    if (ch == '\\') {
      escaping = true;
      continue;
    }
    if (ch == ',') {
      if (!current.empty()) out.push_back(current);
      current.clear();
      continue;
    }
    current.push_back(ch);
  }
  if (escaping) current.push_back('\\');
  if (!current.empty()) out.push_back(current);
  return out;
}

bool is_local_only_bind(const std::string& host) {
  return host == "127.0.0.1" || host == "localhost" || host == "::1";
}

bool is_unroutable_ip_literal(const std::string& ip) {
  in_addr v4{};
  if (inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
    const std::uint32_t host = ntohl(v4.s_addr);
    const std::uint8_t a = static_cast<std::uint8_t>((host >> 24) & 0xFF);
    const std::uint8_t b = static_cast<std::uint8_t>((host >> 16) & 0xFF);
    if (a == 0 || a == 10 || a == 127) return true;
    if (a == 169 && b == 254) return true;
    if (a == 172 && b >= 16 && b <= 31) return true;
    if (a == 192 && b == 168) return true;
    if (a == 100 && b >= 64 && b <= 127) return true;  // 100.64.0.0/10 (CGNAT)
    if (a >= 224) return true;
    return false;
  }
  in6_addr v6{};
  if (inet_pton(AF_INET6, ip.c_str(), &v6) == 1) {
    if (IN6_IS_ADDR_UNSPECIFIED(&v6) || IN6_IS_ADDR_LOOPBACK(&v6) || IN6_IS_ADDR_MULTICAST(&v6)) return true;
    const std::uint8_t first = v6.s6_addr[0];
    const std::uint8_t second = v6.s6_addr[1];
    if ((first & 0xFE) == 0xFC) return true;                // fc00::/7
    if (first == 0xFE && (second & 0xC0) == 0x80) return true;  // fe80::/10
    return false;
  }
  return false;
}

bool endpoint_fingerprint_safe(const std::string& endpoint) {
  return endpoint.find(';') == std::string::npos;
}

bool advertised_endpoint_likely_public(const p2p::NetAddress& addr) {
  if (addr.ip.empty() || addr.port == 0) return false;
  if (is_unroutable_ip_literal(addr.ip)) return false;
  return true;
}

std::optional<p2p::NetAddress> choose_advertised_endpoint(const std::optional<p2p::NetAddress>& router_mapping,
                                                          const std::optional<p2p::NetAddress>& upnp_mapping,
                                                          const std::optional<p2p::NetAddress>& stun,
                                                          const std::optional<p2p::NetAddress>& ipv6_pinhole,
                                                          const std::string& stun_not_seen_key) {
  // A router behind carrier-grade NAT maps its own WAN address (100.64.0.0/10), which nobody can dial.
  if (router_mapping.has_value() && advertised_endpoint_likely_public(*router_mapping)) return router_mapping;
  if (upnp_mapping.has_value() && advertised_endpoint_likely_public(*upnp_mapping)) return upnp_mapping;
  if (ipv6_pinhole.has_value()) {
    if (!stun.has_value() || stun->ip.find(':') != std::string::npos || stun->key() == stun_not_seen_key) {
      return ipv6_pinhole;
    }
  }
  return stun;
}

std::string inbound_reachability_state(bool endpoint_announced, std::uint64_t announced_since_ms,
                                       std::uint64_t last_public_inbound_ms, std::size_t public_inbound_connected,
                                       std::uint64_t now_ms, std::uint64_t grace_ms) {
  if (!endpoint_announced) return "none";
  if (public_inbound_connected > 0) return "reachable";
  if (last_public_inbound_ms != 0 && last_public_inbound_ms >= announced_since_ms) return "reachable";
  if (now_ms < announced_since_ms || now_ms - announced_since_ms < grace_ms) return "waiting";
  return "not_seen";
}

std::optional<std::pair<std::uint32_t, std::uint64_t>> parse_lane_seq_from_error(const std::string& error) {
  const std::string lane_marker = "lane=";
  const std::string seq_marker = "seq=";
  const auto lane_pos = error.find(lane_marker);
  const auto seq_pos = error.find(seq_marker);
  if (lane_pos == std::string::npos || seq_pos == std::string::npos) return std::nullopt;
  const std::size_t lane_start = lane_pos + lane_marker.size();
  std::size_t lane_end = lane_start;
  while (lane_end < error.size() && error[lane_end] >= '0' && error[lane_end] <= '9') ++lane_end;
  if (lane_end == lane_start) return std::nullopt;
  const std::size_t seq_start = seq_pos + seq_marker.size();
  std::size_t seq_end = seq_start;
  while (seq_end < error.size() && error[seq_end] >= '0' && error[seq_end] <= '9') ++seq_end;
  if (seq_end == seq_start) return std::nullopt;
  try {
    const auto lane = static_cast<std::uint32_t>(std::stoul(error.substr(lane_start, lane_end - lane_start)));
    const auto seq = static_cast<std::uint64_t>(std::stoull(error.substr(seq_start, seq_end - seq_start)));
    if (lane >= INGRESS_LANE_COUNT || seq == 0) return std::nullopt;
    return std::make_pair(lane, seq);
  } catch (...) {
    return std::nullopt;
  }
}

bool same_epoch_committee_snapshot(const consensus::EpochCommitteeSnapshot& a,
                                   const consensus::EpochCommitteeSnapshot& b) {
  if (a.epoch != b.epoch || a.challenge_anchor != b.challenge_anchor || a.ordered_members != b.ordered_members ||
      a.selected_winners.size() != b.selected_winners.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.selected_winners.size(); ++i) {
    const auto& lhs = a.selected_winners[i];
    const auto& rhs = b.selected_winners[i];
    if (lhs.participant_pubkey != rhs.participant_pubkey || lhs.work_hash != rhs.work_hash || lhs.nonce != rhs.nonce ||
        lhs.source_height != rhs.source_height) {
      return false;
    }
  }
  return true;
}

std::string endpoint_to_ip(std::string endpoint) {
  // host:port, where host may be IPv6 ("2001:db8::1:19540" or "[2001:db8::1]:19540").
  if (const auto parsed = p2p::parse_endpoint(endpoint); parsed.has_value()) return parsed->ip;
  const auto pos = endpoint.rfind(':');
  if (pos == std::string::npos) return endpoint;
  return endpoint.substr(0, pos);
}

std::string token_value(const std::string& s, const std::string& key) {
  const std::string needle = key + "=";
  const auto pos = s.find(needle);
  if (pos == std::string::npos) return "";
  auto end = s.find(' ', pos + needle.size());
  if (end == std::string::npos) end = s.size();
  return s.substr(pos + needle.size(), end - (pos + needle.size()));
}

std::string ascii_lower(std::string s) {
  for (auto& ch : s) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
  return s;
}

std::string network_id_hex(const NetworkConfig& cfg) {
  return hex_encode(Bytes(cfg.network_id.begin(), cfg.network_id.end()));
}


bool debug_economics_logs_enabled() {
  const char* enabled = std::getenv("FINALIS_DEBUG_ECONOMICS");
  return enabled && std::string_view(enabled) == "1";
}

bool debug_finality_logs_enabled() {
  const char* enabled = std::getenv("FINALIS_DEBUG_FINALITY");
  return enabled && std::string_view(enabled) == "1";
}

bool debug_liveness_logs_enabled() {
  const char* enabled = std::getenv("FINALIS_DEBUG_LIVENESS");
  return enabled && std::string_view(enabled) == "1";
}

consensus::ValidatorBestTicket checkpoint_best_ticket_for_member(
    const NetworkConfig& network, const consensus::ValidatorRegistry& validators,
    const storage::FinalizedCommitteeCheckpoint& checkpoint, std::size_t index) {
  const auto& pub = checkpoint.ordered_members[index];
  if (index < checkpoint.ordered_ticket_hashes.size() && index < checkpoint.ordered_ticket_nonces.size()) {
    return consensus::ValidatorBestTicket{pub, checkpoint.ordered_ticket_hashes[index], checkpoint.ordered_ticket_nonces[index]};
  }

  const auto epoch = checkpoint.epoch_start_height;
  PubKey32 operator_id = pub;
  if (index < checkpoint.ordered_operator_ids.size() && checkpoint.ordered_operator_ids[index] != PubKey32{}) {
    operator_id = checkpoint.ordered_operator_ids[index];
      } else if (auto it = validators.all().find(pub); it != validators.all().end()) {
    operator_id = consensus::canonical_operator_id(pub, it->second);
  }
  auto ticket =
      consensus::best_epoch_ticket_for_operator_id(epoch, checkpoint.epoch_seed, operator_id, epoch,
                                                   consensus::EPOCH_TICKET_MAX_NONCE);
  if (ticket.has_value() && consensus::epoch_ticket_meets_difficulty(*ticket, checkpoint.ticket_difficulty_bits)) {
    return consensus::ValidatorBestTicket{pub, ticket->work_hash, ticket->nonce};
  }
  return consensus::ValidatorBestTicket{pub, Hash32{}, 0};
}

std::vector<consensus::ValidatorBestTicket> checkpoint_winners(
    const NetworkConfig& network, const consensus::ValidatorRegistry& validators,
    const storage::FinalizedCommitteeCheckpoint& checkpoint) {
  std::vector<consensus::ValidatorBestTicket> winners;
  winners.reserve(checkpoint.ordered_members.size());
  for (std::size_t i = 0; i < checkpoint.ordered_members.size(); ++i) {
    winners.push_back(checkpoint_best_ticket_for_member(network, validators, checkpoint, i));
  }
  return winners;
}

std::vector<PubKey32> proposer_schedule_from_checkpoint(const NetworkConfig& network,
                                                        const consensus::ValidatorRegistry& validators,
                                                        const storage::FinalizedCommitteeCheckpoint& checkpoint,
                                                        std::uint64_t height) {
  const auto winners = checkpoint_winners(network, validators, checkpoint);
  return consensus::proposer_schedule_from_committee(
      winners, consensus::compute_proposer_seed(checkpoint.epoch_seed, height, consensus::compute_committee_root(winners)));
}

bool finalized_checkpoint_matches_epoch_snapshot(const storage::FinalizedCommitteeCheckpoint& checkpoint,
                                                 const consensus::EpochCommitteeSnapshot& snapshot) {
  if (checkpoint.ordered_members != snapshot.ordered_members) return false;
  if (checkpoint.ordered_ticket_hashes.size() != snapshot.selected_winners.size()) return false;
  if (checkpoint.ordered_ticket_nonces.size() != snapshot.selected_winners.size()) return false;
  for (std::size_t i = 0; i < snapshot.selected_winners.size(); ++i) {
    if (checkpoint.ordered_members[i] != snapshot.selected_winners[i].participant_pubkey) return false;
    if (checkpoint.ordered_ticket_hashes[i] != snapshot.selected_winners[i].work_hash) return false;
    if (checkpoint.ordered_ticket_nonces[i] != snapshot.selected_winners[i].nonce) return false;
  }
  return true;
}

consensus::EpochCommitteeSnapshot epoch_committee_snapshot_from_checkpoint(
    const storage::FinalizedCommitteeCheckpoint& checkpoint) {
  consensus::EpochCommitteeSnapshot snapshot;
  snapshot.epoch = checkpoint.epoch_start_height;
  snapshot.challenge_anchor = checkpoint.epoch_seed;
  snapshot.ordered_members = checkpoint.ordered_members;
  snapshot.selected_winners.reserve(checkpoint.ordered_members.size());
  for (std::size_t i = 0; i < checkpoint.ordered_members.size(); ++i) {
    if (i >= checkpoint.ordered_ticket_hashes.size() || i >= checkpoint.ordered_ticket_nonces.size()) break;
    snapshot.selected_winners.push_back(consensus::EpochCommitteeMember{
        .participant_pubkey = checkpoint.ordered_members[i],
        .work_hash = checkpoint.ordered_ticket_hashes[i],
        .nonce = checkpoint.ordered_ticket_nonces[i],
        .source_height = checkpoint.epoch_start_height,
    });
  }
  return snapshot;
}

bool same_validator_info(const consensus::ValidatorInfo& a, const consensus::ValidatorInfo& b) {
  return a.status == b.status && a.joined_height == b.joined_height && a.bonded_amount == b.bonded_amount &&
         a.operator_id == b.operator_id && a.has_bond == b.has_bond && a.bond_outpoint.txid == b.bond_outpoint.txid &&
         a.bond_outpoint.index == b.bond_outpoint.index && a.unbond_height == b.unbond_height &&
         a.eligible_count_window == b.eligible_count_window && a.participated_count_window == b.participated_count_window &&
         a.liveness_window_start == b.liveness_window_start && a.suspended_until_height == b.suspended_until_height &&
         a.last_join_height == b.last_join_height && a.last_exit_height == b.last_exit_height &&
         a.penalty_strikes == b.penalty_strikes;
}

bool same_validator_maps(const std::map<PubKey32, consensus::ValidatorInfo>& a,
                         const std::map<PubKey32, consensus::ValidatorInfo>& b) {
  if (a.size() != b.size()) return false;
  auto ita = a.begin();
  auto itb = b.begin();
  for (; ita != a.end(); ++ita, ++itb) {
    if (ita->first != itb->first) return false;
    if (!same_validator_info(ita->second, itb->second)) return false;
  }
  return true;
}

bool maybe_reactivate_single_exiting_validator_for_startup_migration(
    const NetworkConfig& network, consensus::CanonicalDerivedState* state, PubKey32* reactivated_pubkey) {
  if (state == nullptr) return false;
  const std::uint64_t next_height = state->finalized_height + 1;
  if (deferred_exit_fork_active(network, next_height)) return false;
  if (next_height > network.deferred_exit_activation_height) return false;
  if (!state->validators.active_sorted(next_height).empty()) return false;

  std::optional<PubKey32> chosen;
  for (const auto& [pub, info] : state->validators.all()) {
    if (info.status != consensus::ValidatorStatus::EXITING) continue;
    if (!info.has_bond || info.bonded_amount == 0) continue;
    if (!chosen.has_value() || pub < *chosen) chosen = pub;
  }
  if (!chosen.has_value()) return false;

  auto& all = state->validators.mutable_all();
  auto it = all.find(*chosen);
  if (it == all.end()) return false;
  it->second.status = consensus::ValidatorStatus::ACTIVE;
  if (reactivated_pubkey != nullptr) *reactivated_pubkey = *chosen;
  return true;
}

std::string validator_info_debug_string(const consensus::ValidatorInfo& info) {
  std::ostringstream oss;
  oss << "{status=" << static_cast<int>(info.status) << ",joined=" << info.joined_height
      << ",bonded=" << info.bonded_amount << ",operator=" << short_pub_hex(info.operator_id)
      << ",has_bond=" << (info.has_bond ? "1" : "0")
      << ",bond_outpoint=" << short_hash_hex(info.bond_outpoint.txid) << ":" << info.bond_outpoint.index
      << ",unbond=" << info.unbond_height << ",eligible=" << info.eligible_count_window
      << ",participated=" << info.participated_count_window << ",liveness=" << info.liveness_window_start
      << ",suspended_until=" << info.suspended_until_height << ",last_join=" << info.last_join_height
      << ",last_exit=" << info.last_exit_height << ",penalties=" << info.penalty_strikes << "}";
  return oss.str();
}

std::string validator_map_mismatch_reason(const std::map<PubKey32, consensus::ValidatorInfo>& a,
                                          const std::map<PubKey32, consensus::ValidatorInfo>& b) {
  if (a.size() != b.size()) {
    return "size persisted=" + std::to_string(a.size()) + " derived=" + std::to_string(b.size());
  }
  auto ita = a.begin();
  auto itb = b.begin();
  for (; ita != a.end(); ++ita, ++itb) {
    if (ita->first != itb->first) {
      return "pubkey persisted=" + short_pub_hex(ita->first) + " derived=" + short_pub_hex(itb->first);
    }
    if (!same_validator_info(ita->second, itb->second)) {
      return "info pubkey=" + short_pub_hex(ita->first) + " persisted=" + validator_info_debug_string(ita->second) +
             " derived=" + validator_info_debug_string(itb->second);
    }
  }
  return "unknown";
}

bool same_join_request(const ValidatorJoinRequest& a, const ValidatorJoinRequest& b) {
  return a.request_txid == b.request_txid && a.validator_pubkey == b.validator_pubkey &&
         a.payout_pubkey == b.payout_pubkey && a.bond_outpoint.txid == b.bond_outpoint.txid &&
         a.bond_outpoint.index == b.bond_outpoint.index && a.bond_amount == b.bond_amount &&
         a.requested_height == b.requested_height && a.approved_height == b.approved_height && a.status == b.status &&
         a.bls_pubkey == b.bls_pubkey;
}

bool same_join_request_maps(const std::map<Hash32, ValidatorJoinRequest>& a,
                            const std::map<Hash32, ValidatorJoinRequest>& b) {
  if (a.size() != b.size()) return false;
  auto ita = a.begin();
  auto itb = b.begin();
  for (; ita != a.end(); ++ita, ++itb) {
    if (ita->first != itb->first) return false;
    if (!same_join_request(ita->second, itb->second)) return false;
  }
  return true;
}

bool same_epoch_reward_state(const storage::EpochRewardSettlementState& a, const storage::EpochRewardSettlementState& b) {
  return a.epoch_start_height == b.epoch_start_height && a.total_reward_units == b.total_reward_units &&
         a.fee_pool_units == b.fee_pool_units && a.reserve_accrual_units == b.reserve_accrual_units &&
         a.reserve_subsidy_units == b.reserve_subsidy_units && a.recycled_units == b.recycled_units &&
         a.settled == b.settled && a.reward_score_units == b.reward_score_units &&
         a.onboarding_score_units == b.onboarding_score_units &&
         a.expected_participation_units == b.expected_participation_units &&
         a.observed_participation_units == b.observed_participation_units;
}

bool same_epoch_reward_maps(const std::map<std::uint64_t, storage::EpochRewardSettlementState>& a,
                            const std::map<std::uint64_t, storage::EpochRewardSettlementState>& b) {
  if (a.size() != b.size()) return false;
  auto ita = a.begin();
  auto itb = b.begin();
  for (; ita != a.end(); ++ita, ++itb) {
    if (ita->first != itb->first) return false;
    if (!same_epoch_reward_state(ita->second, itb->second)) return false;
  }
  return true;
}

bool same_finalized_checkpoint(const storage::FinalizedCommitteeCheckpoint& a,
                               const storage::FinalizedCommitteeCheckpoint& b) {
  return a.epoch_start_height == b.epoch_start_height && a.epoch_seed == b.epoch_seed &&
         a.ticket_difficulty_bits == b.ticket_difficulty_bits && a.derivation_mode == b.derivation_mode &&
         a.fallback_reason == b.fallback_reason &&
         a.availability_eligible_operator_count == b.availability_eligible_operator_count &&
         a.availability_min_eligible_operators == b.availability_min_eligible_operators &&
         a.adaptive_target_committee_size == b.adaptive_target_committee_size &&
         a.adaptive_min_eligible == b.adaptive_min_eligible && a.adaptive_min_bond == b.adaptive_min_bond &&
         a.qualified_depth == b.qualified_depth && a.target_expand_streak == b.target_expand_streak &&
         a.target_contract_streak == b.target_contract_streak &&
         a.ordered_members == b.ordered_members &&
         a.ordered_operator_ids == b.ordered_operator_ids && a.ordered_base_weights == b.ordered_base_weights &&
         a.ordered_ticket_bonus_bps == b.ordered_ticket_bonus_bps && a.ordered_final_weights == b.ordered_final_weights &&
         a.ordered_ticket_hashes == b.ordered_ticket_hashes && a.ordered_ticket_nonces == b.ordered_ticket_nonces &&
         a.ordered_bls_keys == b.ordered_bls_keys;
}

bool same_finalized_checkpoint_maps(const std::map<std::uint64_t, storage::FinalizedCommitteeCheckpoint>& a,
                                    const std::map<std::uint64_t, storage::FinalizedCommitteeCheckpoint>& b) {
  if (a.size() != b.size()) return false;
  auto ita = a.begin();
  auto itb = b.begin();
  for (; ita != a.end(); ++ita, ++itb) {
    if (ita->first != itb->first) return false;
    if (!same_finalized_checkpoint(ita->second, itb->second)) return false;
  }
  return true;
}

consensus::FinalizedIdentity finalized_identity_for_runtime_tip(std::uint64_t height, const Hash32& id) {
  // Tip persistence is intentionally type-erased. Runtime rehydrates the
  // semantic kind from finalized height in the frontier-only runtime.
  if (height == 0) return consensus::FinalizedIdentity::genesis(id);
  return consensus::FinalizedIdentity::transition(id);
}

bool finalized_identity_valid_for_frontier_runtime(std::uint64_t finalized_height,
                                                   const consensus::FinalizedIdentity& identity) {
  if (identity.is_transition()) return true;
  return finalized_height == 0 && identity.is_genesis();
}

FinalityCertificate make_finality_certificate(std::uint64_t height, std::uint32_t round, const Hash32& transition_id,
                                              std::size_t quorum_threshold, const std::vector<PubKey32>& committee,
                                              const std::vector<FinalitySig>& signatures) {
  FinalityCertificate cert;
  cert.height = height;
  cert.round = round;
  cert.frontier_transition_id = transition_id;
  cert.quorum_threshold = static_cast<std::uint32_t>(quorum_threshold);
  cert.committee_members = committee;
  cert.signatures = signatures;
  return cert;
}

// Core: all reads (scan_prefix, to diff stale rows) stay against `db`'s
// committed state, exactly as before; every write stages into `batch`
// instead of hitting the WAL immediately.
void stage_canonical_scalars(storage::DB::Batch& batch, const consensus::CanonicalDerivedState& state) {
  batch.put(kFinalizedRandomnessKey, Bytes(state.finalized_randomness.begin(), state.finalized_randomness.end()));
  codec::ByteWriter w_start;
  w_start.u64le(state.validator_join_window_start_height);
  batch.put(kValidatorJoinWindowStartKey, w_start.take());
  codec::ByteWriter w_count;
  w_count.u32le(state.validator_join_count_in_window);
  batch.put(kValidatorJoinWindowCountKey, w_count.take());
  codec::ByteWriter w_liveness;
  w_liveness.u64le(state.validator_liveness_window_start_height);
  batch.put(kValidatorLivenessWindowStartKey, w_liveness.take());
}

std::string timed_escrow_db_key(const consensus::TimedEscrowKey& key) {
  codec::ByteWriter w;
  w.u64le(key.unlock_height);
  w.u64le(key.inclusion_height);
  w.u32le(key.inclusion_index);
  return "TE:" + hex_encode(w.data());
}

std::string timed_key_set_db_key(const Hash32& root) { return "TK:" + hex_encode(Bytes(root.begin(), root.end())); }

Bytes encode_timed_key_set(const std::vector<crypto::BlsPublicKey>& keys) {
  codec::ByteWriter w;
  w.varint(keys.size());
  for (const auto& key : keys) w.bytes_fixed(key);
  return w.take();
}

consensus::TimedKeySets load_timed_key_sets(const storage::DB& db) {
  consensus::TimedKeySets out;
  for (const auto& [key, value] : db.scan_prefix("TK:")) {
    std::vector<crypto::BlsPublicKey> keys;
    const bool ok = codec::parse_exact(value, [&](codec::ByteReader& r) {
      auto n = r.varint();
      if (!n || *n == 0 || *n > MAX_COMMITTEE) return false;
      for (std::uint64_t i = 0; i < *n; ++i) {
        auto k = r.bytes_fixed<crypto::kBlsPublicKeyBytes>();
        if (!k) return false;
        keys.push_back(*k);
      }
      return true;
    });
    if (!ok) continue;
    const auto root = consensus::committee_bls_key_root(keys);
    if (timed_key_set_db_key(root) != key) continue;
    out[root] = std::move(keys);
  }
  return out;
}

consensus::TimedEscrowState load_timed_escrows(const storage::DB& db) {
  consensus::TimedEscrowState out;
  for (const auto& [key, value] : db.scan_prefix("TE:")) {
    const auto raw = hex_decode(key.substr(3));
    if (!raw.has_value()) continue;
    consensus::TimedEscrowKey k;
    const bool ok = codec::parse_exact(*raw, [&](codec::ByteReader& r) {
      auto unlock = r.u64le();
      auto inclusion = r.u64le();
      auto index = r.u32le();
      if (!unlock || !inclusion || !index) return false;
      k = consensus::TimedEscrowKey{*unlock, *inclusion, *index};
      return true;
    });
    auto tx = TxTimed::parse(value);
    if (ok && tx.has_value()) out[k] = std::move(*tx);
  }
  return out;
}

bool persist_canonical_cache_rows(storage::DB& db, storage::DB::Batch& batch, const consensus::CanonicalDerivedState& state) {
  const std::string utxo_prefix = storage::key_utxo_prefix();
  std::set<std::string> desired_utxos;
  desired_utxos.clear();
  for (const auto& [op, _] : state.utxos) desired_utxos.insert(storage::key_utxo(op));
  std::vector<std::string> utxos_to_erase;
  for (const auto& [key, _] : db.scan_prefix(utxo_prefix)) {
    if (desired_utxos.find(key) == desired_utxos.end()) {
      utxos_to_erase.push_back(key);
    }
  }
  for (const auto& key : utxos_to_erase) batch.erase(key);
  for (const auto& [op, entry] : state.utxos) batch.put_utxo_v2(op, entry);

  const std::string script_utxo_prefix = storage::key_script_utxo_prefix(Hash32{}).substr(0, 3);
  std::set<std::string> desired_script_utxos;
  desired_script_utxos.clear();
  for (const auto& [op, entry] : state.utxos) {
    const auto transparent = transparent_txout_from_utxo_entry(entry);
    if (!transparent.has_value()) continue;
    for (const auto& scripthash : script_index_hashes(transparent->script_pubkey)) {
      desired_script_utxos.insert(storage::key_script_utxo(scripthash, op));
    }
  }
  std::vector<std::string> script_utxos_to_erase;
  std::set<std::string> existing_script_utxos;
  for (const auto& [key, _] : db.scan_prefix(script_utxo_prefix)) {
    if (desired_script_utxos.find(key) == desired_script_utxos.end()) {
      script_utxos_to_erase.push_back(key);
    } else {
      existing_script_utxos.insert(key);
    }
  }
  for (const auto& key : script_utxos_to_erase) batch.erase(key);
  // Existing rows keep the height they were written at (the output's finalization height).
  for (const auto& [op, entry] : state.utxos) {
    const auto transparent = transparent_txout_from_utxo_entry(entry);
    if (!transparent.has_value()) continue;
    for (const auto& scripthash : script_index_hashes(transparent->script_pubkey)) {
      if (existing_script_utxos.contains(storage::key_script_utxo(scripthash, op))) continue;
      batch.put_script_utxo(scripthash, op, *transparent, state.finalized_height);
    }
  }

  for (const auto& [pub, info] : state.validators.all()) batch.put_validator(pub, info);
  for (const auto& [txid, req] : state.validator_join_requests) batch.put_validator_join_request(txid, req);
  for (const auto& [epoch, reward_state] : state.epoch_reward_states) {
    (void)epoch;
    batch.put_epoch_reward_settlement(reward_state);
  }
  batch.put_protocol_reserve_balance(state.protocol_reserve_balance_units);
  batch.put_confidential_pool_value(state.confidential_pool_value);
  batch.put_base_fee_per_kib(state.base_fee_per_kib);
  std::set<std::uint64_t> desired_checkpoint_epochs;
  for (const auto& [epoch, _] : state.finalized_committee_checkpoints) {
    desired_checkpoint_epochs.insert(epoch);
  }
  std::vector<std::string> checkpoint_keys_to_erase;
  for (const auto& [key, _] : db.scan_prefix("CE:")) {
    const auto epoch_bytes = hex_decode(key.substr(3));
    if (!epoch_bytes.has_value() || epoch_bytes->size() != sizeof(std::uint64_t)) {
      checkpoint_keys_to_erase.push_back(key);
      continue;
    }
    codec::ByteReader r(*epoch_bytes);
    const auto epoch = r.u64le();
    // Rows below the state's oldest retained checkpoint are history the state pruned: keep them.
    const bool below_retained =
        epoch.has_value() && (desired_checkpoint_epochs.empty() || *epoch < *desired_checkpoint_epochs.begin());
    if (!epoch.has_value() || (!below_retained && desired_checkpoint_epochs.find(*epoch) == desired_checkpoint_epochs.end())) {
      checkpoint_keys_to_erase.push_back(key);
    }
  }
  for (const auto& key : checkpoint_keys_to_erase) batch.erase(key);
  for (const auto& [epoch, checkpoint] : state.finalized_committee_checkpoints) {
    (void)epoch;
    batch.put_finalized_committee_checkpoint(checkpoint);
  }
  for (const auto& [key, _] : db.scan_prefix(storage::key_upgrade_record_prefix())) batch.erase(key);
  for (const auto& [id, rec] : state.upgrade_records) batch.put_upgrade_record(id, rec);
  for (const auto& [key, _] : db.scan_prefix("TE:")) batch.erase(key);
  for (const auto& [key, tx] : state.timed_escrows) batch.put(timed_escrow_db_key(key), tx.serialize());
  for (const auto& [key, _] : db.scan_prefix("TK:")) batch.erase(key);
  for (const auto& [root, keys] : state.timed_key_sets) batch.put(timed_key_set_db_key(root), encode_timed_key_set(keys));
  stage_canonical_scalars(batch, state);
  return true;
}

storage::TimedSettlementRow timed_settlement_row(const consensus::TimedSettlementRecord& record) {
  storage::TimedSettlementRow row;
  row.timed_txid = record.timed_txid;
  if (record.expired) {
    row.outcome = storage::TimedSettlementOutcome::Expired;
  } else if (record.revealed_data.has_value()) {
    row.outcome = storage::TimedSettlementOutcome::Revealed;
  } else if (record.body_applied) {
    row.outcome = storage::TimedSettlementOutcome::Applied;
  }
  // A forfeited body's txid names a transfer that never happened: readers must not list it.
  if (record.applied_body.has_value()) row.body_txid = txid_any(*record.applied_body);
  return row;
}

bool persist_canonical_cache_delta(storage::DB::Batch& batch, const consensus::CanonicalDerivedState& prev,
                                   const consensus::CanonicalDerivedState& next, const Hash32& next_utxo_root) {
  std::vector<crypto::SmtChange> tree_changes;  // published per height for readers' in-memory trees
  const auto stage_put = [&](const OutPoint& op, const UtxoEntryV2& entry) {
    batch.put_utxo_v2(op, entry);
    const auto key = consensus::utxo_commitment_key(op);
    const auto value = consensus::utxo_commitment_value(entry);
    batch.put(storage::key_smt_leaf(kSmtTreeUtxo, key), value);
    tree_changes.push_back({key, crypto::SparseMerkleTree::leaf_hash(key, value)});
    if (const auto transparent = transparent_txout_from_utxo_entry(entry); transparent.has_value()) {
      for (const auto& scripthash : script_index_hashes(transparent->script_pubkey)) {
        batch.put_script_utxo(scripthash, op, *transparent, next.finalized_height);
      }
    }
  };
  const auto stage_erase = [&](const OutPoint& op, const UtxoEntryV2& entry) {
    batch.erase(storage::key_utxo(op));
    batch.erase(storage::key_smt_leaf(kSmtTreeUtxo, consensus::utxo_commitment_key(op)));
    tree_changes.push_back({consensus::utxo_commitment_key(op), std::nullopt});
    if (const auto transparent = transparent_txout_from_utxo_entry(entry); transparent.has_value()) {
      for (const auto& scripthash : script_index_hashes(transparent->script_pubkey)) {
        batch.erase(storage::key_script_utxo(scripthash, op));
      }
    }
  };
  // Ordered merge of the two UTXO sets: only spent, created or changed outputs touch storage.
  auto a = prev.utxos.begin();
  auto b = next.utxos.begin();
  while (a != prev.utxos.end() || b != next.utxos.end()) {
    if (b == next.utxos.end() || (a != prev.utxos.end() && a->first < b->first)) {
      stage_erase(a->first, a->second);
      ++a;
    } else if (a == prev.utxos.end() || b->first < a->first) {
      stage_put(b->first, b->second);
      ++b;
    } else {
      if (!(a->second == b->second)) {
        stage_erase(a->first, a->second);
        stage_put(b->first, b->second);
      }
      ++a;
      ++b;
    }
  }

  for (const auto& [pub, info] : next.validators.all()) batch.put_validator(pub, info);
  for (const auto& [txid, req] : next.validator_join_requests) {
    // New, or admitted from the queue (REQUESTED -> APPROVED).
    const auto it = prev.validator_join_requests.find(txid);
    if (it == prev.validator_join_requests.end() || !same_join_request(it->second, req)) batch.put_validator_join_request(txid, req);
  }
  // Both maps are bounded by prune_consensus_history; pruned entries keep their history rows.
  for (const auto& [epoch, reward_state] : next.epoch_reward_states) {
    (void)epoch;
    batch.put_epoch_reward_settlement(reward_state);
  }
  for (const auto& [epoch, checkpoint] : next.finalized_committee_checkpoints) {
    const auto it = prev.finalized_committee_checkpoints.find(epoch);
    if (it == prev.finalized_committee_checkpoints.end() || !consensus::canonical_checkpoints_equal(it->second, checkpoint)) {
      batch.put_finalized_committee_checkpoint(checkpoint);
    }
  }
  batch.put_protocol_reserve_balance(next.protocol_reserve_balance_units);
  batch.put_confidential_pool_value(next.confidential_pool_value);
  batch.put_base_fee_per_kib(next.base_fee_per_kib);
  for (const auto& [id, _] : prev.upgrade_records) {
    if (!next.upgrade_records.contains(id)) batch.erase(storage::key_upgrade_record(id));
  }
  for (const auto& [id, rec] : next.upgrade_records) {
    const auto it = prev.upgrade_records.find(id);
    if (it == prev.upgrade_records.end() || !(it->second == rec)) batch.put_upgrade_record(id, rec);
  }
  for (const auto& [key, _] : prev.timed_escrows) {
    if (!next.timed_escrows.contains(key)) batch.erase(timed_escrow_db_key(key));
  }
  for (const auto& [key, tx] : next.timed_escrows) {
    if (!prev.timed_escrows.contains(key)) batch.put(timed_escrow_db_key(key), tx.serialize());
  }
  for (const auto& [root, _] : prev.timed_key_sets) {
    if (!next.timed_key_sets.contains(root)) batch.erase(timed_key_set_db_key(root));
  }
  for (const auto& [root, keys] : next.timed_key_sets) {
    if (!prev.timed_key_sets.contains(root)) batch.put(timed_key_set_db_key(root), encode_timed_key_set(keys));
  }
  stage_canonical_scalars(batch, next);
  batch.put(storage::key_smt_delta(kSmtTreeUtxo, next.finalized_height), crypto::encode_smt_delta(tree_changes));
  if (next.finalized_height > kRetainedSmtDeltaHeights) {
    batch.erase(storage::key_smt_delta(kSmtTreeUtxo, next.finalized_height - kRetainedSmtDeltaHeights));
  }
  // The UTXO root was verified against the transition when the state was applied.
  batch.put(storage::key_smt_root(kSmtTreeUtxo, next.finalized_height), Bytes(next_utxo_root.begin(), next_utxo_root.end()));
  batch.put(storage::key_root_index("UTXO", next.finalized_height), Bytes(next_utxo_root.begin(), next_utxo_root.end()));
  return true;
}

// Convenience wrapper for non-hot-path callers (genesis/rebuild/fast-sync
// fixups): stages into a throwaway batch and commits it immediately.
bool persist_canonical_cache_rows(storage::DB& db, const consensus::CanonicalDerivedState& state) {
  storage::DB::Batch batch(db);
  if (!persist_canonical_cache_rows(db, batch, state)) return false;
  return db.write_batch(batch);
}

bool certificate_matches_checkpoint_committee(const FinalityCertificate& cert,
                                              const storage::FinalizedCommitteeCheckpoint& checkpoint) {
  return cert.committee_members == consensus::checkpoint_committee_for_round(checkpoint, cert.round);
}

std::string key_consensus_locked_proposal(std::uint64_t height) {
  codec::ByteWriter w;
  w.u64le(height);
  return std::string(kConsensusLockedProposalPrefix) + hex_encode(w.data());
}

std::string key_consensus_safety_state(std::uint64_t height) {
  codec::ByteWriter w;
  w.u64le(height);
  return std::string(kConsensusSafetyStatePrefix) + hex_encode(w.data());
}

std::string key_consensus_safety_mirror(std::uint64_t height) {
  codec::ByteWriter w;
  w.u64le(height);
  return std::string(kConsensusSafetyMirrorPrefix) + hex_encode(w.data());
}

std::string key_consensus_safety_quarantine(std::uint64_t height) {
  codec::ByteWriter w;
  w.u64le(height);
  return std::string(kConsensusSafetyQuarantinePrefix) + hex_encode(w.data());
}

std::uint64_t load_consensus_safety_highwater(const storage::DB& db) {
  const auto row = db.get(kConsensusSafetyHighwaterKey);
  if (!row.has_value() || row->size() != 8) return 0;
  std::uint64_t height = 0;
  for (std::size_t i = 0; i < 8; ++i) height |= static_cast<std::uint64_t>((*row)[i]) << (8 * i);
  return height;
}

namespace {

// Legacy rows start with a 0/1 has-lock flag, so this magic cannot collide with them.
constexpr std::array<std::uint8_t, 4> kConsensusSafetyRowMagic{'C', 'S', 'F', '2'};
constexpr std::uint8_t kConsensusSafetyRowVersion = 2;

Hash32 consensus_safety_row_checksum(const Bytes& inner, bool mirror) {
  const std::string domain = mirror ? "SC-CSAFE-MIRROR-V2" : "SC-CSAFE-PRIMARY-V2";
  codec::ByteWriter w;
  w.bytes(Bytes(domain.begin(), domain.end()));
  w.varbytes(inner);
  return crypto::sha256d(w.data());
}

}  // namespace

Bytes seal_consensus_safety_row(const Bytes& inner, bool mirror) {
  codec::ByteWriter w;
  w.bytes(Bytes(kConsensusSafetyRowMagic.begin(), kConsensusSafetyRowMagic.end()));
  w.u8(kConsensusSafetyRowVersion);
  w.varbytes(inner);
  w.bytes_fixed(consensus_safety_row_checksum(inner, mirror));
  return w.take();
}

std::optional<Bytes> unseal_consensus_safety_row(const Bytes& row, bool mirror) {
  const bool has_magic = row.size() >= kConsensusSafetyRowMagic.size() &&
                         std::equal(kConsensusSafetyRowMagic.begin(), kConsensusSafetyRowMagic.end(), row.begin());
  if (!has_magic) {
    if (mirror) return std::nullopt;
    return row;
  }
  std::optional<Bytes> inner;
  const bool ok = codec::parse_exact(row, [&](codec::ByteReader& r) {
    auto magic = r.bytes_fixed<4>();
    auto version = r.u8();
    auto body = r.varbytes();
    auto checksum = r.bytes_fixed<32>();
    if (!magic || !version || !body || !checksum) return false;
    if (*version != kConsensusSafetyRowVersion) return false;
    if (*checksum != consensus_safety_row_checksum(*body, mirror)) return false;
    inner = std::move(*body);
    return true;
  });
  if (!ok) return std::nullopt;
  return inner;
}

bool parse_consensus_safety_state(const Bytes& b, std::optional<std::pair<Hash32, std::uint32_t>>* lock_state,
                                  std::optional<QuorumCertificate>* valid_polka,
                                  std::map<std::uint32_t, Hash32>* prevotes) {
  std::optional<std::pair<Hash32, std::uint32_t>> parsed_lock;
  std::optional<QuorumCertificate> parsed_polka;
  std::map<std::uint32_t, Hash32> parsed_prevotes;
  const bool ok = codec::parse_exact(b, [&](codec::ByteReader& r) {
    auto has_lock = r.u8();
    if (!has_lock) return false;
    if (*has_lock != 0) {
      auto lock_id = r.bytes_fixed<32>();
      auto lock_round = r.u32le();
      if (!lock_id || !lock_round) return false;
      parsed_lock = std::make_pair(*lock_id, *lock_round);
    }
    auto has_polka = r.u8();
    if (!has_polka) return false;
    if (*has_polka != 0) {
      QuorumCertificate polka;
      auto height = r.u64le();
      auto round = r.u32le();
      auto transition_id = r.bytes_fixed<32>();
      auto sig_count = r.varint();
      if (!height || !round || !transition_id || !sig_count) return false;
      if (*sig_count > MAX_COMMITTEE) return false;
      polka.height = *height;
      polka.round = *round;
      polka.frontier_transition_id = *transition_id;
      polka.signatures.reserve(*sig_count);
      for (std::uint64_t i = 0; i < *sig_count; ++i) {
        auto pub = r.bytes_fixed<32>();
        auto sig = r.bytes_fixed<64>();
        if (!pub || !sig) return false;
        polka.signatures.push_back(FinalitySig{*pub, *sig});
      }
      parsed_polka = std::move(polka);
    }
    auto prevote_count = r.varint();
    if (!prevote_count) return false;
    for (std::uint64_t i = 0; i < *prevote_count; ++i) {
      auto round = r.u32le();
      auto transition_id = r.bytes_fixed<32>();
      if (!round || !transition_id) return false;
      if (!parsed_prevotes.emplace(*round, *transition_id).second) return false;
    }
    return true;
  });
  if (!ok) return false;
  if (lock_state) *lock_state = parsed_lock;
  if (valid_polka) *valid_polka = std::move(parsed_polka);
  if (prevotes) *prevotes = std::move(parsed_prevotes);
  return true;
}

void sync_smt_tree(storage::DB& db, storage::DB::Batch& batch, const std::string& tree_id,
                   const std::vector<std::pair<Hash32, Bytes>>& leaves) {
  const std::string prefix = storage::key_smt_leaf_prefix(tree_id);
  std::set<std::string> desired;
  desired.clear();
  for (const auto& [k, _] : leaves) desired.insert(storage::key_smt_leaf(tree_id, k));
  for (const auto& [k, _] : db.scan_prefix(prefix)) {
    // Delete, not an empty tombstone: tombstones would keep a row for every leaf ever removed.
    if (desired.find(k) == desired.end()) batch.erase(k);
  }
  for (const auto& [k, v] : leaves) batch.put(storage::key_smt_leaf(tree_id, k), v);
}

void persist_validator_roots(storage::DB& db, storage::DB::Batch& batch, std::uint64_t height,
                             const consensus::ValidatorRegistry& validators, std::uint32_t validation_rules_version) {
  std::vector<std::pair<Hash32, Bytes>> validator_leaves;
  validator_leaves.reserve(validators.all().size());
  for (const auto& [pub, info] : validators.all()) {
    validator_leaves.push_back(
        {consensus::validator_commitment_key(pub), consensus::validator_commitment_value(info, validation_rules_version)});
  }
  sync_smt_tree(db, batch, kSmtTreeValidators, validator_leaves);
  const auto root = crypto::SparseMerkleTree::compute_root_from_leaves(validator_leaves);
  batch.put(storage::key_smt_root(kSmtTreeValidators, height), Bytes(root.begin(), root.end()));
  batch.put(storage::key_root_index("VAL", height), Bytes(root.begin(), root.end()));
}

// Core: stages every root/leaf write into `batch` instead of writing immediately.
// `db` is still needed for the scan_prefix reads sync_smt_tree uses to diff stale leaves.
StateRoots persist_state_roots(storage::DB& db, storage::DB::Batch& batch, std::uint64_t height, const UtxoSetV2& utxos,
                               const consensus::ValidatorRegistry& validators, std::uint32_t validation_rules_version) {
  std::vector<std::pair<Hash32, Bytes>> utxo_leaves;
  utxo_leaves.reserve(utxos.size());
  for (const auto& [op, ue] : utxos) {
    utxo_leaves.push_back({consensus::utxo_commitment_key(op), consensus::utxo_commitment_value(ue)});
  }
  std::vector<std::pair<Hash32, Bytes>> validator_leaves;
  validator_leaves.reserve(validators.all().size());
  for (const auto& [pub, info] : validators.all()) {
    validator_leaves.push_back(
        {consensus::validator_commitment_key(pub), consensus::validator_commitment_value(info, validation_rules_version)});
  }

  sync_smt_tree(db, batch, kSmtTreeUtxo, utxo_leaves);
  sync_smt_tree(db, batch, kSmtTreeValidators, validator_leaves);

  StateRoots roots{};
  roots.utxo_root = crypto::SparseMerkleTree::compute_root_from_leaves(utxo_leaves);
  roots.validators_root = crypto::SparseMerkleTree::compute_root_from_leaves(validator_leaves);
  // SparseMerkleTree::set_root_for_height is just storage::key_smt_root(tree_id, height) -> db.put;
  // stage it directly rather than constructing a tree object bound to the immediate-write db.
  batch.put(storage::key_smt_root(kSmtTreeUtxo, height), Bytes(roots.utxo_root.begin(), roots.utxo_root.end()));
  batch.put(storage::key_smt_root(kSmtTreeValidators, height), Bytes(roots.validators_root.begin(), roots.validators_root.end()));
  batch.put(storage::key_root_index("UTXO", height), Bytes(roots.utxo_root.begin(), roots.utxo_root.end()));
  batch.put(storage::key_root_index("VAL", height), Bytes(roots.validators_root.begin(), roots.validators_root.end()));
  return roots;
}

// Convenience wrapper for the non-hot-path callers (genesis/rebuild/fast-sync
// fixups): stages into a throwaway batch and commits it immediately, so
// callers that don't share a batch with surrounding writes still get a single
// atomic commit instead of the previous handful of separate Put calls.
StateRoots persist_state_roots(storage::DB& db, std::uint64_t height, const UtxoSetV2& utxos,
                               const consensus::ValidatorRegistry& validators, std::uint32_t validation_rules_version) {
  storage::DB::Batch batch(db);
  StateRoots roots = persist_state_roots(db, batch, height, utxos, validators, validation_rules_version);
  (void)db.write_batch(batch);
  return roots;
}

bool rate_limit_drop_is_scored(std::uint16_t msg_type) {
  switch (msg_type) {
    case p2p::MsgType::TX_RESULT:
    case p2p::MsgType::GET_FINALIZED_TIP:
    case p2p::MsgType::GET_INGRESS_RANGE:
    case p2p::MsgType::GET_EPOCH_TICKETS:
    case p2p::MsgType::GETADDR:
    case p2p::MsgType::ADDR:
    case p2p::MsgType::GET_ENDPOINTS:
    case p2p::MsgType::ENDPOINTS:
    case p2p::MsgType::PING:
    case p2p::MsgType::PONG:
      return true;
    default:
      return false;
  }
}

std::vector<std::size_t> next_reforward_window(std::size_t total, std::size_t max_items, std::size_t* cursor) {
  std::vector<std::size_t> window;
  if (total == 0) {
    *cursor = 0;
    return window;
  }
  const std::size_t start = *cursor % total;
  const std::size_t count = std::min(total, max_items);
  window.reserve(count);
  for (std::size_t i = 0; i < count; ++i) window.push_back((start + i) % total);
  *cursor = (start + count) % total;
  return window;
}

QuorumDiagnosis diagnose_quorum(const std::string& state, std::size_t peers, const std::vector<PubKey32>& committee,
                                std::size_t quorum, const std::set<PubKey32>& present,
                                const std::map<PubKey32, std::uint64_t>& other_rules_seen_ms, std::uint64_t now_ms) {
  QuorumDiagnosis d;
  d.state = state;
  d.committee_size = committee.size();
  d.quorum = quorum;
  for (const auto& pub : committee) {
    if (present.count(pub) != 0) {
      ++d.observed;
      continue;
    }
    d.missing.push_back(pub);
    const auto it = other_rules_seen_ms.find(pub);
    if (it != other_rules_seen_ms.end() && now_ms <= it->second + kOtherRulesSeenWindowMs) {
      d.missing_other_rules.push_back(pub);
    }
  }
  if (state != "WAITING_FOR_QUORUM") return d;
  if (peers == 0 && d.committee_size > 1) d.halt_reason = "no_peers";
  else if (!d.missing_other_rules.empty()) d.halt_reason = "other_consensus_rules";
  else d.halt_reason = "missing_signers";
  return d;
}

bool quorum_wait_is_overdue(std::uint64_t now_ms, std::uint64_t last_finalized_progress_ms,
                            std::uint64_t min_block_interval_ms, std::uint64_t round_timeout_ms) {
  if (now_ms < last_finalized_progress_ms) return false;
  return now_ms - last_finalized_progress_ms > min_block_interval_ms + round_timeout_ms;
}

std::string submission_refusal(const SubmissionState& s) {
  const std::string prefix = kSubmissionRefusedPrefix;
  if (s.upgrade_required) return prefix + "upgrade required; install the new release";
  if (s.needs_peers && s.network_peers == 0) return prefix + "no network connection to other nodes";
  // Peers alone prove nothing: they may be as outdated as this node. No coin exists at height 0.
  if (s.finalized_height != 0 && s.now_unix > s.finalized_timestamp &&
      s.now_unix - s.finalized_timestamp > s.max_tip_age_s) {
    return prefix + "not following the chain (last block is " + std::to_string(s.now_unix - s.finalized_timestamp) +
           " s old); it is syncing, outdated or cut off, or the chain has stopped";
  }
  return {};
}

std::uint64_t max_submission_tip_age_s(const NetworkConfig& network) {
  return std::max<std::uint64_t>(600, 3 * (network.min_block_interval_ms / 1'000));
}

std::vector<std::string> lightserver_network_args(const NetworkConfig& network) {
  std::vector<std::string> args;
  if (is_testnet_name(network.name)) args.push_back("--testnet");
  // A local devnet's interval (D11): the fingerprint covers it where the block interval rule is configured.
  if (network.min_block_interval_ms != network_by_name(network.name).min_block_interval_ms) {
    args.push_back("--min-block-interval-ms");
    args.push_back(std::to_string(network.min_block_interval_ms));
  }
  return args;
}

bool proposal_clock_ready(const NetworkConfig& network, const consensus::CanonicalDerivedState& parent,
                          std::uint64_t now_unix) {
  if (consensus::block_interval_rule_active(network, parent)) {
    return parent.finalized_timestamp + block_interval_seconds(network) <=
           now_unix + consensus::kMaxProposalTimestampLeadS;
  }
  // Without the block interval rule only height 1 waits for the clock. Before genesis time it would carry
  // genesis + 1, and the quorum-1 self-vote finalizes without the prevote timestamp bound, so a lone
  // validator would start the chain early. (Test chains run blocks faster than one per second.)
  return parent.finalized_height != 0 ||
         parent.finalized_timestamp + 1 <= now_unix + consensus::kMaxTransitionTimestampDriftS;
}

std::string quorum_blocked_log_line(std::uint64_t height, const QuorumDiagnosis& d) {
  if (d.halt_reason.empty()) return {};
  std::ostringstream oss;
  oss << "quorum-blocked h=" << height << " signers=" << d.observed << "/" << d.quorum << " committee=" << d.committee_size
      << " missing=" << d.missing.size() << " other_rules=" << d.missing_other_rules.size() << " reason=" << d.halt_reason;
  if (!d.missing.empty()) {
    oss << " missing_ids=";
    for (std::size_t i = 0; i < d.missing.size(); ++i) {
      if (i) oss << ",";
      oss << hex_encode(Bytes(d.missing[i].begin(), d.missing[i].begin() + 4));
    }
  }
  // Plain-language hint last; no quotes, log_line output may be JSON.
  if (d.halt_reason == "upgrade_required") {
    oss << " -- this binary does not implement upgrade " << hex_encode32(d.upgrade_required_id)
        << " active since " << d.upgrade_required_height << "; install a release that does";
  } else if (d.halt_reason == "no_peers") {
    oss << " -- no peers connected, check the network and peer settings";
  } else if (d.halt_reason == "other_consensus_rules") {
    oss << " -- " << d.missing_other_rules.size()
        << " missing signer(s) run different consensus rules; the chain resumes once they upgrade";
  } else {
    oss << " -- waiting for votes from offline or unreachable validators";
  }
  return oss.str();
}

void apply_upgrade_required(std::uint64_t next_height, const Hash32& id, std::uint64_t activation_height,
                            QuorumDiagnosis* d) {
  d->upgrade_required_height = activation_height;
  d->upgrade_required_id = id;
  if (next_height >= activation_height) d->halt_reason = "upgrade_required";
}

std::string upgrade_required_log_line(std::uint64_t next_height, const QuorumDiagnosis& d) {
  if (d.upgrade_required_height == 0) return {};
  std::ostringstream oss;
  oss << "UPGRADE REQUIRED name=" << hex_encode32(d.upgrade_required_id) << " activates_at=" << d.upgrade_required_height;
  if (next_height >= d.upgrade_required_height) {
    oss << " -- active now: this node no longer signs or follows the chain; install a release that implements it";
  } else {
    oss << " -- locked in by the validators; install a release that implements it before height "
        << d.upgrade_required_height << ", after that this node stops signing";
  }
  return oss.str();
}

}  // namespace finalis::node::detail
