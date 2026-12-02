// SPDX-License-Identifier: MIT

// Transaction admission and certified ingress lanes: tx handling, local certification, designated-
// certifier forwarding, ingress tips/range sync.

#include "node.hpp"
#include "node_internal.hpp"

#include <algorithm>
#include <array>
#include <sstream>

#include "consensus/canonical_derivation.hpp"
#include "consensus/frontier_execution.hpp"
#include "consensus/randomness.hpp"
#include "consensus/ingress.hpp"
#include "consensus/validator_registry.hpp"
#include "crypto/ed25519.hpp"
#include "crypto/hash.hpp"
#include "utxo/confidential_tx.hpp"

namespace finalis::node {
using namespace detail;

namespace {

constexpr std::size_t kMaxIngressPrevalidationBytes = 512 * 1024;
constexpr std::size_t kMaxOutstandingIngressRequestsPerPeer = 8;
constexpr std::uint64_t kIngressRangeRequestTimeoutMs = 10'000;
// Peers asked for the same missing range of a proposal the local validator wants to vote for.
constexpr std::size_t kMaxProposalIngressPeersPerLane = 3;
constexpr std::uint64_t kDefaultPolicyMinRelayFeeUnits = 1'000ULL;

p2p::MisbehaviorReason ingress_fault_reason_for(const std::string& error) {
  if (error == "ingress-equivocation-detected" || error == "ingress-equivocation-evidence-store-failed") {
    return p2p::MisbehaviorReason::INGRESS_EQUIVOCATION;
  }
  return p2p::MisbehaviorReason::INVALID_INGRESS;
}

// Ingress rejections that honest peers cause: a different committee epoch (one side is ahead), a late
// answer to an expired range request, or a lane view that differs from ours (lag, or the stale-epoch
// truncation at an epoch boundary has not happened on one side yet). None is penalized.
bool ingress_error_is_peer_fault(const std::string& error) {
  return error != "ingress-epoch-mismatch" && error != "unexpected-range" &&
         error != "ingress-prev-lane-root-mismatch" && error != "ingress-seq-discontinuity";
}
}  // namespace

void Node::on_get_ingress_tips(int peer_id, const Bytes& payload) {
  constexpr std::uint16_t msg_type = p2p::MsgType::GET_INGRESS_TIPS;
  auto req = p2p::de_get_ingress_tips(payload);
  if (!req.has_value()) {
    score_peer(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-get-ingress-tips");
    return;
  }
  log_trace("recv " + std::string(msg_type_name(msg_type)) + " peer_id=" + std::to_string(peer_id));
  // A peer asks on every FINALIZED_TIP we announce, which is once per block while we catch up.
  // Answer at most twice a second so our replies stay inside its INGRESS_TIPS bucket (20, 10/s).
  constexpr std::uint64_t kIngressTipsReplyMinIntervalMs = 500;
  {
    std::lock_guard<std::mutex> lk(mu_);
    const std::uint64_t tms = now_ms();
    auto [it, inserted] = peer_last_ingress_tips_sent_ms_.try_emplace(peer_id, tms);
    if (!inserted) {
      if (tms < it->second + kIngressTipsReplyMinIntervalMs) return;
      it->second = tms;
    }
  }
  send_ingress_tips(peer_id);
  return;
}

void Node::on_ingress_tips(int peer_id, const Bytes& payload) {
  constexpr std::uint16_t msg_type = p2p::MsgType::INGRESS_TIPS;
  auto tips = p2p::de_ingress_tips(payload);
  if (!tips.has_value()) {
    score_peer(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-ingress-tips");
    return;
  }
  std::ostringstream oss;
  oss << "recv " << msg_type_name(msg_type) << " peer_id=" << peer_id << " tips=";
  for (std::size_t lane = 0; lane < tips->lane_tips.size(); ++lane) {
    if (lane) oss << ",";
    oss << lane << ":" << tips->lane_tips[lane];
  }
  log_trace(oss.str());
  std::lock_guard<std::mutex> lk(mu_);
  (void)handle_ingress_tips_locked(peer_id, *tips);
  return;
}

void Node::on_get_ingress_range(int peer_id, const Bytes& payload) {
  constexpr std::uint16_t msg_type = p2p::MsgType::GET_INGRESS_RANGE;
  auto req = p2p::de_get_ingress_range(payload);
  if (!req.has_value() || req->lane >= INGRESS_LANE_COUNT || req->from_seq == 0 || req->to_seq < req->from_seq) {
    score_peer(peer_id, p2p::MisbehaviorReason::INVALID_INGRESS, "bad-get-ingress-range");
    return;
  }
  const std::uint64_t requested_count = req->to_seq - req->from_seq + 1;
  if (requested_count > kMaxIngressRangeRequestRecords) {
    log_line("ingress-range-request-clamped peer_id=" + std::to_string(peer_id) + " lane=" +
             std::to_string(req->lane) + " requested=[" + std::to_string(req->from_seq) + "," +
             std::to_string(req->to_seq) + "] limit=" + std::to_string(kMaxIngressRangeRequestRecords));
    req->to_seq = req->from_seq + static_cast<std::uint64_t>(kMaxIngressRangeRequestRecords) - 1;
  }
  log_trace("recv " + std::string(msg_type_name(msg_type)) + " peer_id=" + std::to_string(peer_id) +
           " lane=" + std::to_string(req->lane) + " range=[" + std::to_string(req->from_seq) + "," +
           std::to_string(req->to_seq) + "]");
  p2p::IngressRangeMsg msg;
  msg.lane = req->lane;
  msg.from_seq = req->from_seq;
  msg.to_seq = req->to_seq;
  for (std::uint64_t seq = req->from_seq; seq <= req->to_seq; ++seq) {
    auto cert_bytes = db_.get_ingress_certificate(req->lane, seq);
    if (!cert_bytes.has_value()) {
      break;  // send what precedes the gap, if anything
    }
    auto cert = IngressCertificate::parse(*cert_bytes);
    if (!cert.has_value()) {
      break;  // send what precedes the gap, if anything
    }
    auto tx_bytes = db_.get_ingress_bytes(cert->txid);
    if (!tx_bytes.has_value()) {
      break;  // send what precedes the gap, if anything
    }
    msg.records.push_back(p2p::IngressRecordMsg{*cert, *tx_bytes});
    if (msg.records.size() > kMaxIngressRangeResponseRecords ||
        ingress_range_wire_size(msg) > kMaxIngressRangeResponseBytes) {
      // Send the prefix that fits; the requester asks again from where it ends. (Sending nothing left
      // a lane of large records, e.g. confidential txs, unsyncable: the same range was re-requested forever.)
      msg.records.pop_back();
      break;
    }
  }
  if (msg.records.empty()) {
    log_line("ingress-range-response-skipped peer_id=" + std::to_string(peer_id) + " lane=" +
             std::to_string(req->lane) + " range=[" + std::to_string(req->from_seq) + "," +
             std::to_string(req->to_seq) + "] reason=incomplete-local-range");
    return;
  }
  msg.to_seq = msg.from_seq + msg.records.size() - 1;
  const bool ok = p2p_.send_to(peer_id, p2p::MsgType::INGRESS_RANGE, p2p::ser_ingress_range(msg), true);
  log_trace("send-ingress-range peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(req->lane) +
           " range=[" + std::to_string(msg.from_seq) + "," + std::to_string(msg.to_seq) +
           "] status=" + (ok ? "ok" : "failed"));
  return;
}

void Node::on_ingress_range(int peer_id, const Bytes& payload) {
  constexpr std::uint16_t msg_type = p2p::MsgType::INGRESS_RANGE;
  auto range = p2p::de_ingress_range(payload);
  if (!range.has_value()) {
    score_peer(peer_id, p2p::MisbehaviorReason::INVALID_INGRESS, "bad-ingress-range");
    return;
  }
  log_trace("recv " + std::string(msg_type_name(msg_type)) + " peer_id=" + std::to_string(peer_id) +
           " lane=" + std::to_string(range->lane) + " range=[" + std::to_string(range->from_seq) + "," +
           std::to_string(range->to_seq) + "] records=" + std::to_string(range->records.size()));
  {
    std::lock_guard<std::mutex> lk(mu_);
    std::string ingress_error;
    if (!handle_ingress_range_locked(peer_id, *range, &ingress_error)) {
      if (ingress_error_is_peer_fault(ingress_error)) {
        const auto reason = ingress_fault_reason_for(ingress_error);
        const std::string note = ingress_error.empty() ? "invalid-ingress-range" : ingress_error;
        score_peer_locked(peer_id, reason, note);
      }
      return;
    }
  }
  retry_deferred_certified_votes();
}

void Node::on_ingress_record(int peer_id, const Bytes& payload) {
  constexpr std::uint16_t msg_type = p2p::MsgType::INGRESS_RECORD;
  auto record = p2p::de_ingress_record(payload);
  if (!record.has_value()) {
    score_peer(peer_id, p2p::MisbehaviorReason::INVALID_INGRESS, "bad-ingress-record");
    return;
  }
  log_trace("recv " + std::string(msg_type_name(msg_type)) + " peer_id=" + std::to_string(peer_id) +
           " lane=" + std::to_string(record->certificate.lane) +
           " seq=" + std::to_string(record->certificate.seq) +
           " txid=" + short_hash_hex(record->certificate.txid));
  bool appended = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    std::string ingress_error;
    if (!handle_ingress_record_locked(peer_id, *record, &appended, &ingress_error)) {
      if (ingress_error_is_peer_fault(ingress_error)) {
        const auto reason = ingress_fault_reason_for(ingress_error);
        const std::string note = ingress_error.empty() ? "invalid-ingress-record" : ingress_error;
        score_peer_locked(peer_id, reason, note);
      }
      return;
    }
    if (appended) broadcast_ingress_record(record->certificate, record->tx_bytes, peer_id);
  }
  if (appended) retry_deferred_certified_votes();
}

void Node::on_tx(int peer_id, const Bytes& payload, const Hash32& payload_id, bool reply) {
  // A SUBMIT_TX sender (lightserver relay) waits for the verdict, so a rejection is never silent.
  auto send_result = [&](const Hash32& txid, bool accepted, const std::string& reason) {
    if (!reply) return;
    (void)p2p_.send_to(peer_id, p2p::MsgType::TX_RESULT, p2p::ser_tx_result(p2p::TxResultMsg{txid, accepted, reason}));
  };
  if (!reply) {
    std::lock_guard<std::mutex> lk(mu_);
    if (accepted_tx_payloads_.contains(payload_id)) return;
  }
  // SAFETY (U1): "accepted" tells a wallet that the transaction is on its way. Checked before the pools,
  // so one this node already holds is not called accepted again either. Gossip is unaffected.
  if (reply) {
    std::string refusal;
    {
      std::lock_guard<std::mutex> lk(mu_);
      refusal = submission_refusal_locked();
    }
    if (!refusal.empty()) {
      log_line("tx-submission-refused peer_id=" + std::to_string(peer_id) + " reason=\"" + refusal + "\"");
      send_result(zero_hash(), false, refusal);
      return;
    }
  }
  auto m = p2p::de_tx(payload);
  if (!m.has_value()) {
    {
      std::lock_guard<std::mutex> lk(mu_);
      invalid_message_payloads_.insert(payload_id);
      score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-tx-msg");
    }
    send_result(zero_hash(), false, "bad tx message");
    return;
  }
  auto tx = parse_any_tx(m->tx_bytes);
  if (!tx.has_value()) {
    if (const auto timed = TxTimed::parse(m->tx_bytes); timed.has_value()) {
      const Hash32 timed_txid = timed->txid();
      log_trace("recv " + std::string(reply ? "SUBMIT_TX" : "TX") + " peer_id=" + std::to_string(peer_id) +
               " txid=" + hex_encode32(timed_txid) + " kind=timed");
      std::string reason;
      if (handle_timed_tx(*timed, true, peer_id, &reason)) {
        {
          std::lock_guard<std::mutex> lk(mu_);
          accepted_tx_payloads_.insert(payload_id);
        }
        send_result(timed_txid, true, "");
      } else {
        send_result(timed_txid, false, reason);
      }
      return;
    }
    {
      std::lock_guard<std::mutex> lk(mu_);
      invalid_message_payloads_.insert(payload_id);
      score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-tx-parse");
    }
    send_result(zero_hash(), false, "tx parse failed");
    return;
  }
  const Hash32 txid = txid_any(*tx);
  log_trace("recv " + std::string(reply ? "SUBMIT_TX" : "TX") + " peer_id=" + std::to_string(peer_id) +
           " txid=" + hex_encode32(txid));
  std::string reason;
  if (!handle_tx(*tx, true, peer_id, &reason)) {
    // Not blacklisted or scored: a mempool rejection is often transient (input not yet seen, rate
    // limit, conflicting spend) and the same payload can be valid later, e.g. at the certifier after
    // a restart or a stale-epoch lane truncation. Malformed TX messages are penalized above, and TX
    // traffic is rate-limited per peer.
    send_result(txid, false, reason);
  } else {
    {
      std::lock_guard<std::mutex> lk(mu_);
      accepted_tx_payloads_.insert(payload_id);
    }
    send_result(txid, true, "");
  }
}

bool Node::handle_tx(const AnyTx& tx, bool from_network, int from_peer_id, std::string* reject_reason) {
  auto reject = [&](const std::string& reason) {
    if (reject_reason) *reject_reason = reason;
    return false;
  };
  if (from_network && !running_) return reject("node not running");
  Hash32 txid{};
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (from_network && !running_) return reject("node not running");
    auto& verify_bucket = tx_verify_buckets_[from_peer_id];
    verify_bucket.configure(cfg_.tx_verify_capacity, cfg_.tx_verify_refill);
    const auto input_count = std::visit([](const auto& value) { return value.inputs.size(); }, tx);
    if (from_network && !verify_bucket.consume(static_cast<double>(std::max<std::size_t>(1, input_count)), now_ms())) {
      log_line("tx-reject txid=" + hex_encode32(txid_any(tx)) + " peer_id=" + std::to_string(from_peer_id) +
               " reason=verify-rate-limited");
      return reject("verify rate limited");
    }
    // Already held: a duplicate, not a rejection. A re-forward of an uncertified transaction lands
    // here at the designated certifier, so try to certify it.
    if (mempool_.contains(txid_any(tx))) {
      std::string ingress_error;
      (void)maybe_certify_locally_accepted_tx_locked(tx, &ingress_error);
      return true;
    }
    const auto next_height = finalized_height_ + 1;
    const auto min_bond_amount = effective_validator_min_bond_for_height(next_height);
    mempool_.set_validation_context(special_validation_context_locked(next_height));
    (void)mempool_.set_confidential_pool_value(mempool_confidential_pool_value_locked());
    std::string err;
    std::uint64_t fee = 0;
    const auto min_relay_fee = effective_min_relay_fee_for_height(next_height);
    if (!mempool_.accept_tx(tx, utxos_, &err, min_relay_fee, &fee)) {
      log_line("tx-reject txid=" + hex_encode32(txid_any(tx)) + " peer_id=" + std::to_string(from_peer_id) +
               " reason=mempool detail=" + err);
      if (debug_economics_logs_enabled()) {
        PubKey32 reg_pub{};
        std::optional<std::uint64_t> offered_bond;
        if (std::holds_alternative<Tx>(tx)) {
          for (const auto& out : std::get<Tx>(tx).outputs) {
            if (!is_validator_register_script(out.script_pubkey, &reg_pub)) continue;
            offered_bond = out.value;
            break;
          }
        }
        if (offered_bond.has_value()) {
          std::ostringstream oss;
          oss << "economics-admission-reject height=" << next_height
              << " validator=" << short_pub_hex(reg_pub)
              << " offered_bond=" << *offered_bond
              << " required_min_bond=" << min_bond_amount
              << " max_bond=" << effective_validator_bond_max_for_height(next_height)
              << " active_operators=" << active_operator_count_for_height_locked(next_height)
              << " reason=" << err;
          log_line(oss.str());
        }
      }
      return reject(err);
    }
    if (fee < min_relay_fee && !is_upgrade_signal_tx(tx)) {
      log_line("tx-reject txid=" + hex_encode32(txid_any(tx)) + " reason=fee-below-min-relay");
      return reject("fee below min relay fee");
    }
    txid = txid_any(tx);
    std::string ingress_error;
    if (!maybe_certify_locally_accepted_tx_locked(tx, &ingress_error) && !ingress_error.empty()) {
      log_line("ingress-local-certify-skip txid=" + hex_encode32(txid) + " reason=" + ingress_error);
    }
    maybe_forward_tx_to_designated_certifier_locked(tx, from_network ? from_peer_id : 0);
    log_line("mempool-accept txid=" + hex_encode32(txid) + " mempool_size=" + std::to_string(mempool_.size()));
  }

  if (from_network && !should_mute_peer(from_peer_id)) broadcast_tx(tx, from_peer_id);
  return true;
}

bool Node::handle_record_bytes(const Bytes& raw, bool from_network, int from_peer_id, std::string* reject_reason) {
  if (const auto tx = parse_any_tx(raw); tx.has_value()) return handle_tx(*tx, from_network, from_peer_id, reject_reason);
  if (const auto timed = TxTimed::parse(raw); timed.has_value()) {
    return handle_timed_tx(*timed, from_network, from_peer_id, reject_reason);
  }
  if (reject_reason) *reject_reason = "tx parse failed";
  return false;
}

bool Node::handle_timed_tx(const TxTimed& tx, bool from_network, int from_peer_id, std::string* reject_reason) {
  auto reject = [&](const std::string& reason) {
    if (reject_reason) *reject_reason = reason;
    return false;
  };
  if (from_network && !running_) return reject("node not running");
  const Hash32 txid = tx.txid();
  const Bytes raw = tx.serialize();
  // Everything but the SWE proof, under mu_; nullopt once the envelope may be pooled, else the result.
  std::vector<crypto::BlsPublicKey> keys;
  Hash32 chain_domain{};
  const auto cheap_checks_locked = [&](bool charge) -> std::optional<bool> {
    if (from_network && !running_) return reject("node not running");
    if (!canonical_state_.has_value()) return reject("no canonical state");
    const auto identity = consensus::ingress_record_identity(raw);
    if (!identity.has_value()) return reject("tx parse failed");
    if (timed_pool_.contains(txid)) {
      std::string ingress_error;
      (void)maybe_certify_record_locked(raw, *identity, &ingress_error);
      return true;
    }
    if (charge && from_network) {
      // The SWE proof check costs about as much as a thousand signature checks: per peer, and in all
      // (many peers must not add up to more proof checks than the node can afford).
      auto& verify_bucket = tx_verify_buckets_[from_peer_id];
      verify_bucket.configure(cfg_.tx_verify_capacity, cfg_.tx_verify_refill);
      if (!verify_bucket.consume(64.0, now_ms())) return reject("verify rate limited");
      if (!timed_verify_bucket_.consume(1.0, now_ms())) return reject("timed verify rate limited");
    }
    if (timed_pool_.size() >= kMaxTimedPoolEntries) return reject("timed pool full");
    const OutPoint fee_outpoint{tx.fee_input.prev_txid, tx.fee_input.prev_index};
    for (const auto& [_, pooled] : timed_pool_) {
      if (pooled.fee_input.prev_txid == fee_outpoint.txid && pooled.fee_input.prev_index == fee_outpoint.index) {
        return reject("fee input already used by a pending timed tx");
      }
    }
    if (mempool_.spends(fee_outpoint)) return reject("fee input already spent in mempool");
    const auto next_height = finalized_height_ + 1;
    if (tx.prepaid_fee < effective_min_relay_fee_for_height(next_height)) return reject("prepaid fee below min relay fee");
    const TimeSignatureAggregate no_settlement;
    const auto timed = consensus::timed_execution_context_for(canonical_derivation_config_locked(), *canonical_state_,
                                                              next_height, no_settlement);
    std::string reason;
    if (!consensus::check_timed_inclusion(tx, timed, canonical_state_->utxos, nullptr, &reason,
                                          consensus::TimedInclusionCheck::SkipSweProof)) {
      log_line("tx-reject txid=" + hex_encode32(txid) + " kind=timed reason=" + reason);
      return reject(reason);
    }
    keys = timed.committee_keys(tx.committee_epoch).value_or(std::vector<crypto::BlsPublicKey>{});
    chain_domain = timed.chain_domain;
    return std::nullopt;
  };
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (const auto done = cheap_checks_locked(true); done.has_value()) return *done;
  }
  // LIVENESS: the proof check runs without mu_, so a flood of costly envelopes cannot stall consensus.
  if (!consensus::verify_timed_swe_proof(tx, keys, chain_domain)) {
    std::lock_guard<std::mutex> lk(mu_);
    log_line("tx-reject txid=" + hex_encode32(txid) + " kind=timed reason=swe-proof-invalid");
    return reject("swe-proof-invalid");
  }
  {
    std::lock_guard<std::mutex> lk(mu_);
    // The state may have moved while unlocked: check again (the proof is bound to the envelope).
    if (const auto done = cheap_checks_locked(false); done.has_value()) return *done;
    const auto identity = consensus::ingress_record_identity(raw);
    if (!identity.has_value()) return reject("tx parse failed");  // never: cheap_checks_locked parsed raw
    timed_pool_.emplace(txid, tx);
    std::string ingress_error;
    if (!maybe_certify_record_locked(raw, *identity, &ingress_error) && !ingress_error.empty()) {
      log_line("ingress-local-certify-skip txid=" + hex_encode32(txid) + " reason=" + ingress_error);
    }
    maybe_forward_record_to_designated_certifier_locked(raw, identity->lane, from_network ? from_peer_id : 0);
    log_line("timed-pool-accept txid=" + hex_encode32(txid) + " unlock_height=" + std::to_string(tx.unlock_height) +
             " pool_size=" + std::to_string(timed_pool_.size()));
  }
  if (from_network && !should_mute_peer(from_peer_id)) broadcast_record_bytes(raw, from_peer_id);
  return true;
}

void Node::prune_timed_pool_locked() {
  const auto next_height = finalized_height_ + 1;
  for (auto it = timed_pool_.begin(); it != timed_pool_.end();) {
    const OutPoint fee_outpoint{it->second.fee_input.prev_txid, it->second.fee_input.prev_index};
    if (!utxos_.contains(fee_outpoint) || it->second.unlock_height < next_height) {
      it = timed_pool_.erase(it);
    } else {
      ++it;
    }
  }
  certify_waiting_timed_records_locked();
}

void Node::certify_waiting_timed_records_locked() {
  // Earliest unlock first: a lane takes one at a time (maybe_certify_record_locked), and the one due
  // soonest has the least time left to be included.
  std::vector<const TxTimed*> waiting;
  for (const auto& [txid, timed] : timed_pool_) {
    if (!db_.get_ingress_bytes(txid).has_value()) waiting.push_back(&timed);
  }
  std::sort(waiting.begin(), waiting.end(), [](const TxTimed* a, const TxTimed* b) {
    return a->unlock_height != b->unlock_height ? a->unlock_height < b->unlock_height : a->txid() < b->txid();
  });
  for (const auto* timed : waiting) {
    const auto raw = timed->serialize();
    if (const auto identity = consensus::ingress_record_identity(raw); identity.has_value()) {
      (void)maybe_certify_record_locked(raw, *identity, nullptr);
    }
  }
}

bool Node::handle_ingress_record_locked(int peer_id, const p2p::IngressRecordMsg& msg, bool* appended, std::string* error) {
  if (appended) *appended = false;
  if (msg.certificate.lane >= INGRESS_LANE_COUNT || msg.certificate.seq == 0) {
    if (error) *error = "invalid-ingress-record";
    return false;
  }

  if (auto existing_cert_bytes = db_.get_ingress_certificate(msg.certificate.lane, msg.certificate.seq);
      existing_cert_bytes.has_value()) {
    auto existing_cert = IngressCertificate::parse(*existing_cert_bytes);
    if (!existing_cert.has_value()) {
      if (error) *error = "stored-cert-invalid";
      return false;
    }
    if (*existing_cert == msg.certificate) {
      if (auto existing_tx = db_.get_ingress_bytes(msg.certificate.txid);
          existing_tx.has_value() && *existing_tx == msg.tx_bytes) {
        if (error) error->clear();
        return true;
      }
      if (error) *error = "ingress-bytes-conflict";
      return false;
    }
    std::string equivocation_error;
    if (consensus::detect_ingress_equivocation(existing_cert, msg.certificate, &equivocation_error)) {
      std::string persist_error;
      if (!consensus::persist_ingress_equivocation_evidence(db_, *existing_cert, msg.certificate, &persist_error)) {
        equivocation_error = persist_error;
      }
      if (error) *error = equivocation_error;
      return false;
    }
  }

  const auto expected_ingress_epoch = ingress_term_start(finalized_height_ + 1);
  auto committee = ingress_committee_locked(expected_ingress_epoch);
  std::string append_error;
  if (!consensus::append_validated_ingress_record(db_, msg.certificate, msg.tx_bytes, committee,
                                                  expected_ingress_epoch, &append_error)) {
    if (error) *error = append_error;
    return false;
  }

  if (appended) *appended = true;
  if (error) error->clear();
  log_line("ingress-record-accepted peer_id=" + std::to_string(peer_id) +
           " lane=" + std::to_string(msg.certificate.lane) +
           " seq=" + std::to_string(msg.certificate.seq) +
           " txid=" + short_hash_hex(msg.certificate.txid));
  return true;
}

bool Node::maybe_certify_locally_accepted_tx_locked(const AnyTx& tx, std::string* error) {
  return maybe_certify_record_locked(serialize_any_tx(tx),
                                     consensus::IngressRecordIdentity{txid_any(tx), consensus::assign_ingress_lane(tx), false},
                                     error);
}

bool Node::maybe_certify_record_locked(const Bytes& tx_bytes, const consensus::IngressRecordIdentity& identity,
                                       std::string* error) {
  if (!is_validator_) {
    if (error) *error = "local-not-validator";
    return false;
  }

  const std::uint64_t next_height = finalized_height_ + 1;
  auto committee = ingress_committee_locked(next_height);
  if (committee.empty()) {
    if (error) *error = "empty-ingress-committee";
    return false;
  }

  const std::uint32_t lane = identity.lane;
  const auto designated_certifier = designated_ingress_certifier_locked(lane, next_height);
  if (!designated_certifier.has_value()) {
    if (error) *error = "ingress-certifier-unknown";
    return false;
  }
  if (*designated_certifier != local_key_.public_key) {
    if (error) *error = "local-not-designated-ingress-certifier";
    return false;
  }

  const auto txid = identity.txid;
  if (db_.get_ingress_bytes(txid).has_value()) {
    if (error) error->clear();
    return true;
  }

  const auto lane_state = db_.get_lane_state(lane);

  // LIVENESS: a block takes at most kMaxTimedTxPerBlock timed records, and a lane is included in
  // order, so a timed record past the cap holds every record behind it in its lane (testnet-3
  // 2026-11-07: ordinary sends waited 4 blocks). One unfinalized timed record per lane keeps the
  // eight lanes within the cap. The envelope stays pooled and the reforward pass certifies it once
  // the lane's timed record is final. Policy only: blocks and their validation are unchanged.
  static_assert(INGRESS_LANE_COUNT <= consensus::kMaxTimedTxPerBlock);
  if (identity.timed && lane_state.has_value() && canonical_state_.has_value()) {
    const std::uint64_t cursor = canonical_state_->finalized_frontier_vector.lane_max_seq[lane];
    for (std::uint64_t seq = cursor + 1; seq <= lane_state->max_seq; ++seq) {
      const auto cert_bytes = db_.get_ingress_certificate(lane, seq);
      const auto pending = cert_bytes.has_value() ? IngressCertificate::parse(*cert_bytes) : std::nullopt;
      if (!pending.has_value()) continue;
      const auto pending_bytes = db_.get_ingress_bytes(pending->txid);
      if (!pending_bytes.has_value()) continue;
      const auto pending_identity = consensus::ingress_record_identity(*pending_bytes);
      if (pending_identity.has_value() && pending_identity->timed) {
        if (error) *error = "lane-timed-record-pending";
        return false;
      }
    }
  }

  IngressCertificate cert;
  cert.epoch = ingress_term_start(next_height);
  cert.lane = lane;
  cert.seq = lane_state.has_value() ? (lane_state->max_seq + 1) : 1;
  cert.txid = txid;
  cert.tx_hash = crypto::sha256d(tx_bytes);
  cert.prev_lane_root = lane_state.has_value() ? lane_state->lane_root : zero_hash();

  const auto signing_hash = cert.signing_hash();
  const Bytes msg(signing_hash.begin(), signing_hash.end());
  auto sig = sign_consensus_locked(msg);
  if (!sig.has_value()) {
    if (error) *error = "ingress-sign-failed";
    return false;
  }
  cert.sigs.push_back(FinalitySig{local_key_.public_key, *sig});

  std::string append_error;
  if (!consensus::append_validated_ingress_record(db_, cert, tx_bytes, committee, cert.epoch, &append_error)) {
    if (error) *error = append_error;
    return false;
  }

  if (error) error->clear();
  log_line("ingress-local-certified txid=" + hex_encode32(txid) + " lane=" + std::to_string(lane) +
           " seq=" + std::to_string(cert.seq) + " epoch=" + std::to_string(cert.epoch));
  broadcast_ingress_record(cert, tx_bytes);
  return true;
}

void Node::drop_stale_unfinalized_ingress_locked() {
  if (!canonical_state_.has_value()) return;
  const std::uint64_t epoch = ingress_term_start(finalized_height_ + 1);
  for (std::uint32_t lane = 0; lane < INGRESS_LANE_COUNT; ++lane) {
    const std::uint64_t cursor = canonical_state_->finalized_frontier_vector.lane_max_seq[lane];
    const auto state = db_.get_lane_state(lane);
    if (!state.has_value() || state->max_seq <= cursor) continue;
    const auto cert_bytes = db_.get_ingress_certificate(lane, cursor + 1);
    const auto cert = cert_bytes.has_value() ? IngressCertificate::parse(*cert_bytes) : std::nullopt;
    // Only a present record from an earlier term is stale. A missing record is fetched from peers,
    // never dropped. Terms never decrease along a lane, so a current-term first record means
    // nothing above it is stale either.
    if (!cert.has_value() || cert->epoch >= epoch) continue;
    const std::uint64_t stale_epoch = cert->epoch;
    const std::uint64_t lane_max_seq = state->max_seq;
    LaneState restored;
    restored.epoch = epoch;
    restored.lane = lane;
    restored.max_seq = cursor;
    restored.lane_root = canonical_state_->finalized_lane_roots[lane];
    std::vector<Hash32> dropped;
    if (!db_.truncate_ingress_lane(lane, cursor, restored, &dropped)) {
      log_line("ingress-stale-drop-failed lane=" + std::to_string(lane));
      continue;
    }
    for (auto it = quarantined_ingress_records_.begin(); it != quarantined_ingress_records_.end();) {
      it = it->first == lane ? quarantined_ingress_records_.erase(it) : std::next(it);
    }
    log_line("ingress-stale-dropped lane=" + std::to_string(lane) + " from_seq=" + std::to_string(cursor + 1) +
             " to_seq=" + std::to_string(lane_max_seq) + " records=" + std::to_string(dropped.size()) +
             " epoch=" + std::to_string(epoch) + " stale_epoch=" + std::to_string(stale_epoch));
  }
}

std::vector<IngressCertificate> Node::load_finalized_lane_certificates(const FrontierTransition& transition) const {
  std::vector<IngressCertificate> out;
  for (std::uint32_t lane = 0; lane < INGRESS_LANE_COUNT; ++lane) {
    const std::uint64_t from_seq = transition.prev_vector.lane_max_seq[lane] + 1;
    const std::uint64_t to_seq = transition.next_vector.lane_max_seq[lane];
    if (to_seq < from_seq) continue;
    const auto raw = db_.load_ingress_lane_range(lane, from_seq, to_seq);
    if (raw.size() != to_seq - from_seq + 1) return {};
    for (const auto& bytes : raw) {
      auto cert = IngressCertificate::parse(bytes);
      if (!cert.has_value()) return {};
      out.push_back(*cert);
    }
  }
  return out;
}

bool Node::store_finalized_lane_certificates_locked(const FrontierProposal& proposal,
                                                    const std::vector<IngressCertificate>& lane_certificates,
                                                    std::string* error) {
  const auto& transition = proposal.transition;
  auto fail = [&](const std::string& reason) {
    if (error) *error = reason;
    return false;
  };
  if (!canonical_state_.has_value()) return fail("missing-canonical-state");
  if (transition.height != finalized_height_ + 1) return fail("not-next-height");
  std::map<std::pair<std::uint32_t, std::uint64_t>, const IngressCertificate*> offered;
  for (const auto& cert : lane_certificates) offered.emplace(std::make_pair(cert.lane, cert.seq), &cert);
  std::map<Hash32, const Bytes*> tx_bytes_by_id;
  for (const auto& raw : proposal.ordered_records) {
    if (auto identity = consensus::ingress_record_identity(raw); identity.has_value()) {
      tx_bytes_by_id.emplace(identity->txid, &raw);
    }
  }
  const std::uint64_t epoch = ingress_term_start(transition.height);
  const auto committee = ingress_committee_locked(epoch);
  for (std::uint32_t lane = 0; lane < INGRESS_LANE_COUNT; ++lane) {
    const std::uint64_t from_seq = transition.prev_vector.lane_max_seq[lane] + 1;
    const std::uint64_t to_seq = transition.next_vector.lane_max_seq[lane];
    Hash32 lane_root = canonical_state_->finalized_lane_roots[lane];
    for (std::uint64_t seq = from_seq; seq <= to_seq; ++seq) {
      const auto where = " lane=" + std::to_string(lane) + " seq=" + std::to_string(seq);
      const auto offered_it = offered.find({lane, seq});
      const IngressCertificate* cert = offered_it == offered.end() ? nullptr : offered_it->second;
      if (auto stored_bytes = db_.get_ingress_certificate(lane, seq); stored_bytes.has_value()) {
        const auto stored = IngressCertificate::parse(*stored_bytes);
        if (stored.has_value() && (cert == nullptr || *stored == *cert)) {
          lane_root = consensus::compute_lane_root_append(lane_root, stored->tx_hash);
          continue;
        }
        if (cert == nullptr) return fail("stored-cert-invalid" + where);
        // The unfinalized suffix from here conflicts with the certified block (an equivocating
        // certifier): the block decides the lane, so the suffix is dropped and replaced.
        const LaneState restored{epoch, lane, seq - 1, lane_root};
        std::vector<Hash32> dropped;
        if (!db_.truncate_ingress_lane(lane, seq - 1, restored, &dropped)) return fail("lane-truncate-failed" + where);
        for (auto it = quarantined_ingress_records_.begin(); it != quarantined_ingress_records_.end();) {
          it = it->first == lane ? quarantined_ingress_records_.erase(it) : std::next(it);
        }
        log_line("ingress-lane-replaced-by-certified-block height=" + std::to_string(transition.height) + where +
                 " records=" + std::to_string(dropped.size()));
      }
      if (cert == nullptr) return fail("missing-lane-certificate" + where);
      const auto bytes_it = tx_bytes_by_id.find(cert->txid);
      if (bytes_it == tx_bytes_by_id.end()) return fail("lane-certificate-tx-missing" + where);
      std::string append_error;
      if (!consensus::append_validated_ingress_record(db_, *cert, *bytes_it->second, committee, epoch, &append_error)) {
        return fail("lane-certificate-append-failed" + where + " detail=" + append_error);
      }
      lane_root = consensus::compute_lane_root_append(lane_root, cert->tx_hash);
    }
  }
  return true;
}

void Node::reforward_uncertified_mempool_txs_locked() {
  constexpr std::size_t kMaxScanned = 4096;
  // Each item can go to every validator peer, so one pass stays well under a receiver's TX bucket
  // (200 burst, 100/s in check_rate_limit_locked). The rest wait for the next pass.
  constexpr std::size_t kMaxPerPass = 128;
  std::vector<mempool::MempoolEntry> uncertified;
  for (auto& entry : mempool_.entries(kMaxScanned)) {
    if (db_.get_ingress_bytes(entry.txid).has_value()) continue;  // certified; waits for a slice
    uncertified.push_back(std::move(entry));
  }
  std::vector<const TxTimed*> uncertified_timed;
  for (const auto& [txid, timed] : timed_pool_) {
    if (!db_.get_ingress_bytes(txid).has_value()) uncertified_timed.push_back(&timed);
  }
  const auto window =
      next_reforward_window(uncertified.size() + uncertified_timed.size(), kMaxPerPass, &tx_reforward_cursor_);
  for (const std::size_t index : window) {
    std::string error;
    if (index < uncertified.size()) {
      const auto& tx = uncertified[index].tx;
      if (!maybe_certify_locally_accepted_tx_locked(tx, &error)) {
        maybe_forward_tx_to_designated_certifier_locked(tx, 0, false);
      }
      continue;
    }
    const auto raw = uncertified_timed[index - uncertified.size()]->serialize();
    const auto identity = consensus::ingress_record_identity(raw);
    if (!identity.has_value()) continue;
    if (!maybe_certify_record_locked(raw, *identity, &error)) {
      maybe_forward_record_to_designated_certifier_locked(raw, identity->lane, 0, false);
    }
  }
  if (!window.empty()) {
    log_line("tx-reforward-uncertified count=" + std::to_string(window.size()) +
             " pending=" + std::to_string(uncertified.size() + uncertified_timed.size()));
  }
}

void Node::maybe_forward_tx_to_designated_certifier_locked(const AnyTx& tx, int skip_peer_id, bool relay_if_unreachable) {
  maybe_forward_record_to_designated_certifier_locked(serialize_any_tx(tx), consensus::assign_ingress_lane(tx), skip_peer_id,
                                                      relay_if_unreachable);
}

void Node::maybe_forward_record_to_designated_certifier_locked(const Bytes& tx_bytes, std::uint32_t lane, int skip_peer_id,
                                                              bool relay_if_unreachable) {
  const std::uint64_t next_height = finalized_height_ + 1;
  const auto designated = designated_ingress_certifier_locked(lane, next_height);
  if (designated.has_value() && *designated == local_key_.public_key) return;

  if (cfg_.disable_p2p) {
    if (!designated.has_value()) return;
    const PubKey32 designated_certifier = *designated;
    for_each_local_bus_peer([&](Node* peer) {
      // local_key_ is fixed after init(); taking the peer's mu_ here (while holding ours) inverts lock order.
      if (peer->local_key_.public_key != designated_certifier) return false;
      spawn_local_bus_task([peer, tx_bytes]() { (void)peer->handle_record_bytes(tx_bytes, true); });
      log_line("tx-forward-designated lane=" + std::to_string(lane) +
               " designated=" + short_pub_hex(designated_certifier) + " transport=local-bus");
      return true;
    });
    return;
  }

  if (designated.has_value() && skip_peer_id != 0) {
    auto it = peer_validator_pubkeys_.find(skip_peer_id);
    if (it != peer_validator_pubkeys_.end() && it->second == *designated) return;
  }

  const auto payload = p2p::ser_tx(p2p::TxMsg{tx_bytes});
  if (designated.has_value()) {
    for (const auto& [peer_id, peer_pub] : peer_validator_pubkeys_) {
      if (peer_id == skip_peer_id) continue;
      if (peer_pub != *designated) continue;
      const auto info = p2p_.get_peer_info(peer_id);
      if (!info.established()) continue;
      const bool ok = p2p_.send_to(peer_id, p2p::MsgType::TX, payload, true);
      log_line("tx-forward-designated peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(lane) +
               " designated=" + short_pub_hex(*designated) + " status=" + (ok ? "ok" : "failed"));
      if (ok) return;
      break;
    }
  }

  // The certifier is not reachable from here (or not known yet): relay through the other validators,
  // which forward to it themselves. Once per record and term: re-sending every reforward pass to every
  // validator multiplied traffic by the validator count while a lane waited (testnet-3 run 2,
  // 2026-11-08: ~47,000 relays per host in 50 minutes). A new term may have a new certifier, so it
  // relays again then.
  const auto identity = consensus::ingress_record_identity(tx_bytes);
  const std::uint64_t term = ingress_term_start(next_height);
  if (!relay_if_unreachable && identity.has_value()) {
    const auto it = ingress_relayed_all_term_.find(identity->txid);
    if (it != ingress_relayed_all_term_.end() && it->second == term) return;
  }
  // One session per validator: inbound and outbound connections to the same one both appear here.
  std::set<PubKey32> relayed;
  for (const auto& [peer_id, peer_pub] : peer_validator_pubkeys_) {
    if (peer_id == skip_peer_id || (designated.has_value() && peer_pub == *designated) || relayed.contains(peer_pub)) continue;
    if (!p2p_.get_peer_info(peer_id).established()) continue;
    if (p2p_.send_to(peer_id, p2p::MsgType::TX, payload, true)) relayed.insert(peer_pub);
  }
  if (!relayed.empty()) ++ingress_relay_all_count_;
  if (identity.has_value() && !relayed.empty()) {
    std::erase_if(ingress_relayed_all_term_, [&](const auto& entry) { return entry.second < term; });
    ingress_relayed_all_term_[identity->txid] = term;
  }
  log_line("tx-forward-designated-unreachable lane=" + std::to_string(lane) + " designated=" +
           (designated.has_value() ? short_pub_hex(*designated) : std::string("unknown")) +
           " relayed_via=" + std::to_string(relayed.size()));
}

std::uint64_t Node::ingress_term_start(std::uint64_t height) const {
  return consensus::ingress_certifier_term_start(height, cfg_.network.committee_epoch_blocks,
                                                 ingress_certifier_term_blocks_at(cfg_.network, height));
}

std::optional<PubKey32> Node::designated_ingress_certifier_locked(std::uint32_t lane, std::uint64_t height) {
  const std::uint64_t term = ingress_term_start(height);
  if (term == 0) return std::nullopt;
  if (!ingress_certifier_term_.has_value() || ingress_certifier_term_->term_start != term) {
    // Only finalized data, so every node with the same finalized chain picks the same certifier:
    // the parents' signer sets recorded in the last W finalized transitions before the term.
    if (finalized_height_ + 1 < term) return std::nullopt;
    IngressCertifierTerm fresh;
    fresh.term_start = term;
    fresh.committee = ingress_committee_locked(term);
    if (fresh.committee.empty()) return std::nullopt;
    const std::uint64_t window = cfg_.network.ingress_certifier_liveness_blocks;
    const std::uint64_t first = term > window ? term - window : 1;
    for (std::uint64_t h = first; h < term; ++h) {
      const auto id = db_.get_frontier_transition_by_height(h);
      const auto bytes = id.has_value() ? db_.get_frontier_transition(*id) : std::nullopt;
      const auto transition = bytes.has_value() ? FrontierTransition::parse(*bytes) : std::nullopt;
      if (!transition.has_value() || transition->height != h) return std::nullopt;
      for (const auto& sig : transition->prev_finality_signers) fresh.live.insert(sig.validator_pubkey);
    }
    ingress_certifier_term_ = std::move(fresh);
  }
  return consensus::designated_ingress_certifier(ingress_certifier_term_->committee, ingress_certifier_term_->live, lane,
                                                 ingress_certifier_term_->term_start);
}

std::uint64_t Node::effective_min_relay_fee_for_height(std::uint64_t height) const {
  if (cfg_.min_relay_fee_explicit) return cfg_.min_relay_fee;
  // CLEANSLATE: The fee-relay floor applies from genesis without fork gating.
  (void)height;
  return kDefaultPolicyMinRelayFeeUnits;
}

std::vector<PubKey32> Node::ingress_committee_locked(std::uint64_t height) const {
  if (height == 0) return {};
  if (auto checkpoint = finalized_committee_checkpoint_for_height_locked(height); checkpoint.has_value()) {
    return consensus::checkpoint_committee_for_round(*checkpoint, 0);
  }
  auto committee = validators_.active_sorted(height);
  if (committee.empty()) committee = validators_.active_sorted(1);
  return committee;
}

std::array<std::uint64_t, INGRESS_LANE_COUNT> Node::local_ingress_lane_tips_locked() const {
  std::array<std::uint64_t, INGRESS_LANE_COUNT> tips{};
  for (std::uint32_t lane = 0; lane < INGRESS_LANE_COUNT; ++lane) {
    if (auto state = db_.get_lane_state(lane); state.has_value()) tips[lane] = state->max_seq;
  }
  return tips;
}

bool Node::handle_ingress_tips_locked(int peer_id, const p2p::IngressTipsMsg& msg) {
  peer_ingress_tips_[peer_id] = msg;
  // Do not request ingress from a peer that is in a different certifier term.
  // Their certificates carry an epoch we cannot validate against our local
  // finalized state, which would cause spurious ingress-epoch-mismatch errors
  // and incorrectly ban the peer before chain sync completes.
  const auto local_epoch = ingress_term_start(finalized_height_ + 1);
  if (const auto tip_it = peer_finalized_tips_.find(peer_id); tip_it != peer_finalized_tips_.end()) {
    const auto peer_epoch = ingress_term_start(tip_it->second.height + 1);
    if (peer_epoch != local_epoch) {
      // Routine while a peer syncs, and sent on every INGRESS_TIPS: trace only (was ~half of all lines).
      log_trace("ingress-tips-epoch-skipped peer_id=" + std::to_string(peer_id) +
               " local_epoch=" + std::to_string(local_epoch) +
               " peer_epoch=" + std::to_string(peer_epoch) +
               " reason=epoch-mismatch-chain-sync-pending");
      return true;
    }
    std::uint64_t max_peer_height = tip_it->second.height;
    for (const auto& [id, tip] : peer_finalized_tips_) {
      const auto info = p2p_.get_peer_info(id);
      if (!info.established()) continue;
      max_peer_height = std::max(max_peer_height, tip.height);
    }
    if (max_peer_height > tip_it->second.height && (max_peer_height - tip_it->second.height) > 2) {
      log_line("ingress-tips-stale-skipped peer_id=" + std::to_string(peer_id) +
               " peer_height=" + std::to_string(tip_it->second.height) +
               " max_peer_height=" + std::to_string(max_peer_height) +
               " reason=stale-finalized-tip");
      return true;
    }
  }
  const auto local_tips = local_ingress_lane_tips_locked();
  bool requested_any = false;
  std::size_t outstanding_for_peer = 0;
  for (std::uint32_t lane = 0; lane < INGRESS_LANE_COUNT; ++lane) {
    if (ingress_range_request_outstanding_locked(peer_id, lane)) ++outstanding_for_peer;
  }
  for (std::uint32_t lane = 0; lane < INGRESS_LANE_COUNT; ++lane) {
    const auto local_tip = local_tips[lane];
    const auto peer_tip = msg.lane_tips[lane];
    if (peer_tip <= local_tip) continue;
    if (ingress_range_request_outstanding_locked(peer_id, lane)) continue;
    if (outstanding_for_peer >= kMaxOutstandingIngressRequestsPerPeer) {
      log_line("request-ingress-range-skipped peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(lane) +
               " local_tip=" + std::to_string(local_tip) + " peer_tip=" + std::to_string(peer_tip) +
               " reason=too-many-outstanding-ingress-requests");
      continue;
    }
    const std::uint64_t unclamped_to = peer_tip;
    const std::uint64_t max_to = local_tip + static_cast<std::uint64_t>(kMaxIngressRangeRequestRecords);
    const p2p::GetIngressRangeMsg req{lane, local_tip + 1, std::min(unclamped_to, max_to)};
    const bool ok = send_ingress_range_request_locked(peer_id, req);
    std::ostringstream oss;
    oss << "request-ingress-range peer_id=" << peer_id << " lane=" << lane << " local_tip=" << local_tip
        << " peer_tip=" << peer_tip << " range=[" << req.from_seq << "," << req.to_seq << "] status="
        << (ok ? "ok" : "failed");
    if (req.to_seq != unclamped_to) oss << " clamped=1";
    log_line(oss.str());
    requested_any = true;
    ++outstanding_for_peer;
  }
  if (!requested_any) {
    log_trace("ingress-tips-in-sync peer_id=" + std::to_string(peer_id));
  }
  return true;
}

bool Node::handle_ingress_range_locked(int peer_id, const p2p::IngressRangeMsg& msg, std::string* error) {
  if (msg.lane >= INGRESS_LANE_COUNT || msg.from_seq == 0 || msg.to_seq < msg.from_seq) {
    if (error) *error = "invalid-range";
    log_line("ingress-range-reject peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(msg.lane) +
             " reason=invalid-range");
    return false;
  }
  const auto requested_it = requested_ingress_ranges_.find({peer_id, msg.lane});
  // A reply may cover a prefix of the request (the responder caps reply bytes); the rest is asked for next.
  if (requested_it == requested_ingress_ranges_.end() || requested_it->second.from_seq != msg.from_seq ||
      msg.to_seq > requested_it->second.to_seq) {
    if (error) *error = "unexpected-range";
    log_line("ingress-range-reject peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(msg.lane) +
             " range=[" + std::to_string(msg.from_seq) + "," + std::to_string(msg.to_seq) + "] reason=unexpected-range");
    return false;
  }
  const auto expected_count = msg.to_seq - msg.from_seq + 1;
  if (msg.records.size() != expected_count) {
    if (error) *error = "incomplete-range";
    log_line("ingress-range-reject peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(msg.lane) +
             " range=[" + std::to_string(msg.from_seq) + "," + std::to_string(msg.to_seq) +
             "] reason=incomplete-range records=" + std::to_string(msg.records.size()));
    return false;
  }
  if (expected_count > kMaxIngressRangeResponseRecords || msg.records.size() > kMaxIngressRangeResponseRecords) {
    if (error) *error = "too-many-records";
    log_line("ingress-range-reject peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(msg.lane) +
             " range=[" + std::to_string(msg.from_seq) + "," + std::to_string(msg.to_seq) +
             "] reason=too-many-records records=" + std::to_string(msg.records.size()));
    return false;
  }
  const auto wire_bytes = ingress_range_wire_size(msg);
  if (wire_bytes > kMaxIngressRangeResponseBytes) {
    if (error) *error = "response-bytes-exceeded";
    log_line("ingress-range-reject peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(msg.lane) +
             " range=[" + std::to_string(msg.from_seq) + "," + std::to_string(msg.to_seq) +
             "] reason=response-bytes-exceeded bytes=" + std::to_string(wire_bytes));
    return false;
  }

  const auto expected_ingress_epoch = ingress_term_start(finalized_height_ + 1);
  auto simulated_state = db_.get_lane_state(msg.lane);
  std::string validation_error;
  std::size_t prevalidation_bytes = 0;
  for (std::size_t i = 0; i < msg.records.size(); ++i) {
    const auto& record = msg.records[i];
    const auto expected_seq = msg.from_seq + static_cast<std::uint64_t>(i);
    prevalidation_bytes += ingress_record_wire_size(record);
    if (prevalidation_bytes > kMaxIngressPrevalidationBytes) {
      if (error) *error = "prevalidation-bytes-exceeded";
      log_line("ingress-range-reject peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(msg.lane) +
               " range=[" + std::to_string(msg.from_seq) + "," + std::to_string(msg.to_seq) +
               "] reason=prevalidation-bytes-exceeded bytes=" + std::to_string(prevalidation_bytes));
      return false;
    }
    if (record.certificate.lane != msg.lane || record.certificate.seq != expected_seq) {
      if (error) *error = "range-seq-mismatch";
      log_line("ingress-range-reject peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(msg.lane) +
               " seq=" + std::to_string(expected_seq) + " reason=range-seq-mismatch");
      return false;
    }
    bool already_held = false;
    if (auto existing_bytes = db_.get_ingress_certificate(msg.lane, expected_seq); existing_bytes.has_value()) {
      auto existing = IngressCertificate::parse(*existing_bytes);
      if (!existing.has_value()) {
        if (error) *error = "stored-cert-invalid";
        log_line("ingress-range-reject peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(msg.lane) +
                 " seq=" + std::to_string(expected_seq) + " reason=stored-cert-invalid");
        return false;
      }
      validation_error.clear();
      if (consensus::detect_ingress_equivocation(existing, record.certificate, &validation_error)) {
        std::string persist_error;
        if (!consensus::persist_ingress_equivocation_evidence(db_, *existing, record.certificate, &persist_error)) {
          validation_error = persist_error;
        }
        if (error) *error = validation_error;
        log_line("ingress-range-reject peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(msg.lane) +
                 " seq=" + std::to_string(expected_seq) + " reason=" + validation_error);
        return false;
      }
      // Held only if the lane tip covers it: a stored certificate above the tip is an orphan of an
      // interrupted append and is applied again (append_validated_ingress_record repairs it).
      already_held = *existing == record.certificate &&
                     (simulated_state.has_value() ? simulated_state->max_seq : 0) >= expected_seq;
    }
    if (already_held) {
      // Already appended, typically via gossip racing this range response: a no-op, as in
      // append_validated_ingress_record, not a discontinuity to score the peer for. The local tip
      // already covers this seq, so simulated_state stays put. The payload must still match.
      validation_error.clear();
      if (!consensus::validate_ingress_payload(record.certificate, record.tx_bytes, &validation_error)) {
        if (error) *error = validation_error;
        log_line("ingress-range-reject peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(msg.lane) +
                 " seq=" + std::to_string(expected_seq) + " reason=" + validation_error);
        return false;
      }
      continue;
    }
    validation_error.clear();
    if (!consensus::validate_ingress_append(simulated_state, record.certificate, record.tx_bytes,
                                            expected_ingress_epoch, &validation_error)) {
      if (error) *error = validation_error;
      log_line("ingress-range-reject peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(msg.lane) +
               " seq=" + std::to_string(expected_seq) + " reason=" + validation_error);
      return false;
    }
    validation_error.clear();
    const auto committee = ingress_committee_locked(expected_ingress_epoch);
    if (!consensus::verify_ingress_certificate(record.certificate, committee, &validation_error)) {
      if (error) *error = validation_error;
      log_line("ingress-range-reject peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(msg.lane) +
               " seq=" + std::to_string(expected_seq) + " reason=" + validation_error);
      return false;
    }
    if (auto existing_tx = db_.get_ingress_bytes(record.certificate.txid);
        existing_tx.has_value() && *existing_tx != record.tx_bytes) {
      if (error) *error = "ingress-bytes-conflict";
      log_line("ingress-range-reject peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(msg.lane) +
               " seq=" + std::to_string(expected_seq) + " reason=ingress-bytes-conflict");
      return false;
    }
    simulated_state = LaneState{record.certificate.epoch,
                                record.certificate.lane,
                                record.certificate.seq,
                                consensus::compute_lane_root_append(
                                    simulated_state.has_value() ? simulated_state->lane_root : zero_hash(),
                                    record.certificate.tx_hash)};
  }

  for (const auto& record : msg.records) {
    validation_error.clear();
    const auto committee = ingress_committee_locked(expected_ingress_epoch);
    if (!consensus::append_validated_ingress_record(db_, record.certificate, record.tx_bytes, committee,
                                                    expected_ingress_epoch, &validation_error)) {
      if (error) *error = validation_error;
      log_line("ingress-range-append-failed peer_id=" + std::to_string(peer_id) + " lane=" +
               std::to_string(msg.lane) + " seq=" + std::to_string(record.certificate.seq) + " reason=" + validation_error);
      return false;
    }
  }
  requested_ingress_ranges_.erase(requested_it);
  requested_ingress_range_sent_ms_.erase({peer_id, msg.lane});
  const auto local_tip = db_.get_lane_state(msg.lane).value_or(LaneState{}).max_seq;
  log_line("ingress-range-accepted peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(msg.lane) +
           " range=[" + std::to_string(msg.from_seq) + "," + std::to_string(msg.to_seq) + "] local_tip=" +
           std::to_string(local_tip) + " bytes=" + std::to_string(wire_bytes));
  return true;
}


bool Node::ingress_range_request_outstanding_locked(int peer_id, std::uint32_t lane) {
  const auto key = std::make_pair(peer_id, lane);
  if (requested_ingress_ranges_.find(key) == requested_ingress_ranges_.end()) return false;
  const auto sent_it = requested_ingress_range_sent_ms_.find(key);
  if (sent_it != requested_ingress_range_sent_ms_.end() && now_ms() < sent_it->second + kIngressRangeRequestTimeoutMs) {
    return true;
  }
  requested_ingress_ranges_.erase(key);
  requested_ingress_range_sent_ms_.erase(key);
  return false;
}

bool Node::send_ingress_range_request_locked(int peer_id, const p2p::GetIngressRangeMsg& req) {
  requested_ingress_ranges_[{peer_id, req.lane}] = req;
  requested_ingress_range_sent_ms_[{peer_id, req.lane}] = now_ms();
  return p2p_.send_to(peer_id, p2p::MsgType::GET_INGRESS_RANGE, p2p::ser_get_ingress_range(req), true);
}

void Node::request_missing_proposal_ingress_locked(const FrontierTransition& transition, int preferred_peer_id) {
  const auto local_tips = local_ingress_lane_tips_locked();
  for (std::uint32_t lane = 0; lane < INGRESS_LANE_COUNT; ++lane) {
    const auto local_tip = local_tips[lane];
    const auto needed_tip = transition.next_vector.lane_max_seq[lane];
    if (needed_tip <= local_tip) continue;
    // Ranges must extend the local lane, so always ask from local_tip + 1.
    const p2p::GetIngressRangeMsg req{
        lane, local_tip + 1,
        std::min<std::uint64_t>(needed_tip, local_tip + static_cast<std::uint64_t>(kMaxIngressRangeRequestRecords))};
    std::vector<int> peers;
    if (preferred_peer_id > 0) peers.push_back(preferred_peer_id);
    for (const auto& [peer_id, tips] : peer_ingress_tips_) {
      if (peers.size() >= kMaxProposalIngressPeersPerLane) break;
      if (peer_id == preferred_peer_id || tips.lane_tips[lane] < req.to_seq) continue;
      peers.push_back(peer_id);
    }
    for (const int peer_id : peers) {
      if (!p2p_.get_peer_info(peer_id).established()) continue;
      if (ingress_range_request_outstanding_locked(peer_id, lane)) continue;
      const bool ok = send_ingress_range_request_locked(peer_id, req);
      log_line("request-proposal-ingress-range peer_id=" + std::to_string(peer_id) + " lane=" + std::to_string(lane) +
               " height=" + std::to_string(transition.height) + " round=" + std::to_string(transition.round) +
               " range=[" + std::to_string(req.from_seq) + "," + std::to_string(req.to_seq) +
               "] status=" + (ok ? "ok" : "failed"));
    }
  }
}

}  // namespace finalis::node
