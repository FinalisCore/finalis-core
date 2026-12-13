// SPDX-License-Identifier: MIT

// BFT consensus: proposal/vote/timeout handling, QC/TC and finality certificates, vote locks and
// safety state, frontier acceptance and sync buffering, finalization and proposal building.

#include "node.hpp"
#include "node_internal.hpp"

#include <algorithm>
#include <iostream>
#include <array>
#include <set>
#include <sstream>

#include "codec/bytes.hpp"
#include "consensus/canonical_derivation.hpp"
#include "consensus/ingress.hpp"
#include "consensus/validator_registry.hpp"
#include "crypto/ed25519.hpp"
#include "crypto/vrf.hpp"
#include "crypto/hash.hpp"
#include "utxo/confidential_tx.hpp"

namespace finalis::node {
using namespace detail;

namespace {

constexpr std::size_t kMaxCandidateBlocks = 512;
constexpr std::size_t kMaxCandidateBlockBytes = 32 * 1024 * 1024;
constexpr std::uint32_t kProposalRoundWindow = 32;

constexpr std::uint64_t kTimeoutVoteMessageDedupTtlMs = 120'000;
constexpr std::size_t kMaxSeenTimeoutVoteMessages = 65'536;
constexpr std::uint32_t kTimeoutVoteDuplicateLogEvery = 32;

struct FrontierBuildSelection {
  FrontierVector next_vector{};
  consensus::CertifiedIngressLaneRecords lane_records;
  std::vector<Bytes> ordered_records;
};

bool inspect_frontier_ordered_record_supported(const Bytes& raw_record, std::size_t index, Hash32* txid_out,
                                               std::string* error) {
  const auto identity = consensus::ingress_record_identity(raw_record);
  if (!identity.has_value()) {
    if (error) *error = "frontier-ordered-record-parse-failed index=" + std::to_string(index);
    return false;
  }
  if (txid_out) *txid_out = identity->txid;
  return true;
}

std::string justify_summary(const std::optional<QuorumCertificate>& qc, const std::optional<TimeoutCertificate>& tc) {
  if (qc.has_value()) {
    return "pol(height=" + std::to_string(qc->height) + ",round=" + std::to_string(qc->round) +
           ",transition=" + short_hash_hex(qc->frontier_transition_id) + ")";
  }
  if (tc.has_value()) {
    return "tc(height=" + std::to_string(tc->height) + ",round=" + std::to_string(tc->round) + ")";
  }
  return "none";
}

std::string signer_set_summary(const std::vector<FinalitySig>& sigs) {
  std::ostringstream oss;
  bool first = true;
  for (const auto& sig : sigs) {
    if (!first) oss << ",";
    first = false;
    oss << short_pub_hex(sig.validator_pubkey);
  }
  return oss.str();
}

Bytes serialize_consensus_safety_state(const std::optional<std::pair<Hash32, std::uint32_t>>& lock_state,
                                       const std::optional<QuorumCertificate>& valid_polka,
                                       const std::map<std::uint32_t, Hash32>& prevotes) {
  codec::ByteWriter w;
  w.u8(lock_state.has_value() ? 1 : 0);
  if (lock_state.has_value()) {
    w.bytes_fixed(lock_state->first);
    w.u32le(lock_state->second);
  }
  w.u8(valid_polka.has_value() ? 1 : 0);
  if (valid_polka.has_value()) {
    w.u64le(valid_polka->height);
    w.u32le(valid_polka->round);
    w.bytes_fixed(valid_polka->frontier_transition_id);
    w.varint(valid_polka->signatures.size());
    for (const auto& sig : valid_polka->signatures) {
      w.bytes_fixed(sig.validator_pubkey);
      w.bytes_fixed(sig.signature);
    }
  }
  w.varint(prevotes.size());
  for (const auto& [round, transition_id] : prevotes) {
    w.u32le(round);
    w.bytes_fixed(transition_id);
  }
  return w.take();
}

QuorumCertificate make_quorum_certificate(std::uint64_t height, std::uint32_t round, const Hash32& transition_id,
                                          const std::vector<FinalitySig>& signatures) {
  QuorumCertificate qc;
  qc.height = height;
  qc.round = round;
  qc.frontier_transition_id = transition_id;
  qc.signatures = signatures;
  return qc;
}

Hash32 vote_equivocation_record_id(const EquivocationEvidence& ev) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'L', 'V', 'O', 'T', 'E'});
  w.u64le(ev.a.height);
  w.u32le(ev.a.round);
  w.bytes_fixed(ev.a.validator_pubkey);
  w.bytes_fixed(ev.a.frontier_transition_id);
  w.bytes_fixed(ev.a.signature);
  w.bytes_fixed(ev.b.frontier_transition_id);
  w.bytes_fixed(ev.b.signature);
  return crypto::sha256d(w.data());
}

// The evidence ids differ across kinds: the signatures are over different signing domains.
storage::SlashingRecord make_vote_equivocation_record(const EquivocationEvidence& ev, std::uint64_t observed_height,
                                                      storage::SlashingRecordKind kind) {
  storage::SlashingRecord rec;
  rec.record_id = vote_equivocation_record_id(ev);
  rec.kind = kind;
  rec.validator_pubkey = ev.a.validator_pubkey;
  rec.height = ev.a.height;
  rec.round = ev.a.round;
  rec.observed_height = observed_height;
  rec.object_a = ev.a.block_id;
  rec.object_b = ev.b.block_id;
  return rec;
}

storage::SlashingRecord make_proposer_equivocation_record(const PubKey32& leader_pubkey, std::uint64_t height,
                                                          std::uint32_t round, const Hash32& object_a,
                                                          const Hash32& object_b, std::uint64_t observed_height) {
  storage::SlashingRecord rec;
  codec::ByteWriter w;
  w.bytes_fixed(leader_pubkey);
  w.u64le(height);
  w.u32le(round);
  w.bytes_fixed(object_a);
  w.bytes_fixed(object_b);
  rec.record_id = crypto::sha256d(w.data());
  rec.kind = storage::SlashingRecordKind::PROPOSER_EQUIVOCATION;
  rec.validator_pubkey = leader_pubkey;
  rec.height = height;
  rec.round = round;
  rec.observed_height = observed_height;
  rec.object_a = object_a;
  rec.object_b = object_b;
  return rec;
}

}  // namespace

std::string Node::consensus_state_locked(std::uint64_t now_ms, std::size_t* observed_signers,
                                         std::size_t* quorum_threshold) const {
  if (repair_mode_) {
    if (observed_signers) *observed_signers = 0;
    if (quorum_threshold) *quorum_threshold = 0;
    return "REPAIRING";
  }
  const std::uint64_t h = finalized_height_ + 1;
  const auto committee = committee_for_height_round(h, current_round_);
  const std::size_t quorum = consensus::quorum_threshold(committee.size());
  if (quorum_threshold) *quorum_threshold = quorum;

  std::size_t observed = 0;
  if (!committee.empty()) {
    const auto participants = votes_.participants_for(h, current_round_);
    for (const auto& pub : committee) {
      if (participants.find(pub) != participants.end()) ++observed;
    }
    if (is_committee_member_for(local_key_.public_key, h, current_round_)) observed = std::max<std::size_t>(observed, 1);
  }
  if (observed_signers) *observed_signers = observed;

  const std::size_t peers = peer_count();
  const bool single_node_bootstrap = single_node_bootstrap_active_locked(h);
  if (!single_node_bootstrap && (peers == 0 || (finalized_height_ == 0 && observed == 0))) return "SYNCING";
  if (single_node_bootstrap && observed < quorum) return "WAITING_FOR_QUORUM";

  const std::uint64_t stale_ms = cfg_.network.round_timeout_ms * 2ULL;
  if (now_ms > last_finalized_progress_ms_ + stale_ms) {
    if (observed < quorum) return "WAITING_FOR_QUORUM";
    return single_node_bootstrap ? "FINALIZING" : "SYNCING";
  }
  return "FINALIZING";
}

QuorumDiagnosis Node::quorum_diagnosis_locked(std::uint64_t now_ms) const {
  const std::uint64_t h = finalized_height_ + 1;
  const auto committee = committee_for_height_round(h, current_round_);
  std::set<PubKey32> present = votes_.participants_for(h, current_round_);
  if (is_committee_member_for(local_key_.public_key, h, current_round_)) present.insert(local_key_.public_key);
  auto d = detail::diagnose_quorum(consensus_state_locked(now_ms), peer_count(), committee,
                                   consensus::quorum_threshold(committee.size()), present, other_rules_validators_seen_ms_,
                                   now_ms);
  if (canonical_state_.has_value() && !canonical_state_->upgrade_records.empty()) {
    const auto required = consensus::unimplemented_locked_in_upgrades(canonical_state_->upgrade_records,
                                                                      known_upgrades_locked());
    if (!required.empty()) detail::apply_upgrade_required(h, required.front().id, required.front().activation_height, &d);
  }
  return d;
}

bool Node::next_height_requires_repair_locked(std::string* reason) const {
  const std::uint64_t height = finalized_height_ + 1;
  if (bootstrap_template_mode_ && finalized_height_ == 0 && bootstrap_validator_pubkey_.has_value()) {
    const auto active = validators_.active_sorted(1);
    if (active.size() == 1 && active.front() == *bootstrap_validator_pubkey_) {
      if (reason) reason->clear();
      return false;
    }
  }
  if (bootstrap_template_mode_ && finalized_height_ == 0 && !bootstrap_validator_pubkey_.has_value() &&
      validators_.active_sorted(1).empty()) {
    const bool has_bootstrap_sources = !cfg_.disable_p2p && (!bootstrap_peers_.empty() || !dns_seed_peers_.empty());
    if (!has_bootstrap_sources) {
      if (reason) reason->clear();
      return false;
    }
  }
  const auto checkpoint = finalized_committee_checkpoint_for_height_locked(height);
  if (!checkpoint.has_value() || checkpoint->ordered_members.empty()) {
    if (reason) *reason = "missing-finalized-committee-checkpoint";
    return true;
  }

  const auto committee = epoch_committee_for_next_height_locked(height, 0);
  if (committee.empty()) {
    if (reason) *reason = "empty-committee";
    return true;
  }

  if (!cfg_.disable_p2p && established_peer_count() == 0 && current_round_ > 0 &&
      !single_node_bootstrap_active_locked(height)) {
    if (reason) *reason = "no-established-peers";
    return true;
  }

  const auto schedule = proposer_schedule_from_checkpoint(cfg_.network, validators_, *checkpoint, height);
  if (schedule.empty()) {
    if (reason) *reason = "empty-proposer-schedule";
    return true;
  }
  return false;
}

bool Node::maybe_repair_next_height_locked(std::uint64_t now_ms, std::string* reason) {
  std::string local_reason;
  if (!next_height_requires_repair_locked(&local_reason)) {
    if (repair_mode_) {
      log_line("consensus-repair-exit target_height=" + std::to_string(finalized_height_ + 1) + " status=ok");
    }
    repair_mode_ = false;
    repair_target_height_ = 0;
    repair_reason_.clear();
    repair_started_ms_ = 0;
    last_repair_log_ms_ = 0;
    if (reason) reason->clear();
    return true;
  }

  const std::uint64_t target_height = finalized_height_ + 1;
  const bool entering = !repair_mode_ || repair_target_height_ != target_height;
  repair_mode_ = true;
  repair_target_height_ = target_height;
  repair_reason_ = local_reason;
  if (entering) {
    repair_started_ms_ = now_ms;
    current_round_ = 0;
    round_started_ms_ = now_ms;
    arm_round0_deadline_locked(round_started_ms_);
    log_line("consensus-repair-enter target_height=" + std::to_string(target_height) +
             " parent_height=" + std::to_string(target_height - 1) + " reason=" + repair_reason_);
  }

  maybe_finalize_epoch_committees_locked();
  const auto required_epoch = epoch_committee_snapshot_epoch_for_height_locked(target_height);
  if (required_epoch.has_value() && !frozen_epoch_committee_snapshot_for_height_locked(target_height).has_value()) {
    rebuild_epoch_committee_state_locked(*required_epoch, "runtime-repair", true);
    if (!frozen_epoch_committee_snapshot_for_height_locked(target_height).has_value()) {
      const auto tickets = db_.load_epoch_tickets(*required_epoch);
      if (tickets.empty()) (void)recover_single_validator_epoch_committee_locked(*required_epoch, "runtime-repair");
    }
  }
  if (!cfg_.disable_p2p) {
    maybe_request_epoch_ticket_reconciliation_locked(now_ms);
    (void)maybe_request_forward_sync_block_locked();
  }

  if (!next_height_requires_repair_locked(&local_reason)) {
    repair_mode_ = false;
    repair_target_height_ = 0;
    repair_reason_.clear();
    repair_started_ms_ = 0;
    last_repair_log_ms_ = 0;
    current_round_ = 0;
    round_started_ms_ = now_ms;
    arm_round0_deadline_locked(round_started_ms_);
    log_line("consensus-repair-exit target_height=" + std::to_string(target_height) + " status=ok");
    if (reason) reason->clear();
    return true;
  }

  repair_reason_ = local_reason;
  if (reason) *reason = repair_reason_;
  if (now_ms >= last_repair_log_ms_ + 5000) {
    last_repair_log_ms_ = now_ms;
    log_line("consensus-repair-wait target_height=" + std::to_string(target_height) +
             " parent_height=" + std::to_string(target_height - 1) + " reason=" + repair_reason_);
  }
  return false;
}

std::vector<FinalitySig> Node::canonicalize_finality_signatures_locked(const std::vector<FinalitySig>& signatures,
                                                                       std::size_t quorum) const {
  std::vector<FinalitySig> out = signatures;
  std::sort(out.begin(), out.end(), [](const FinalitySig& a, const FinalitySig& b) {
    if (a.validator_pubkey != b.validator_pubkey) return a.validator_pubkey < b.validator_pubkey;
    return a.signature < b.signature;
  });
  out.erase(std::unique(out.begin(), out.end(), [](const FinalitySig& a, const FinalitySig& b) {
              return a.validator_pubkey == b.validator_pubkey;
            }),
            out.end());
  if (out.size() > quorum) out.resize(quorum);
  return out;
}

void Node::arm_round0_deadline_locked(std::uint64_t now_ms) {
  const std::uint64_t min_block_interval_ms = static_cast<std::uint64_t>(cfg_.network.min_block_interval_ms);
  const std::uint64_t half_round_timeout_ms =
      std::max<std::uint64_t>(1, static_cast<std::uint64_t>(cfg_.network.round_timeout_ms) / 2);
  const std::uint64_t grace_ms =
      std::min<std::uint64_t>(static_cast<std::uint64_t>(cfg_.network.round_timeout_ms),
                              std::max<std::uint64_t>(min_block_interval_ms, half_round_timeout_ms));
  round0_deadline_ms_ = now_ms + grace_ms;
}

bool Node::apply_finalized_frontier_effects_locked(const consensus::CanonicalFrontierRecord& record,
                                                   std::uint32_t commit_round,
                                                   std::vector<FinalitySig> finality_signatures,
                                                   bool clear_requested_sync,
                                                   const std::vector<PubKey32>* effective_committee,
                                                   std::string* error) {
  const std::uint64_t previous_finalized_height = finalized_height_;
  const auto committee =
      effective_committee != nullptr ? *effective_committee : committee_for_height_round(record.transition.height, commit_round);
  if (committee.empty()) {
    if (error) *error = "empty-committee";
    return false;
  }
  const std::size_t quorum = consensus::quorum_threshold(committee.size());
  const auto canonical_sigs = canonicalize_finality_signatures_locked(finality_signatures, quorum);
  if (canonical_sigs.size() < quorum) {
    if (error) *error = "quorum-not-met";
    return false;
  }

  const auto transition_id = record.transition.transition_id();
  const FinalityCertificate certificate = make_finality_certificate(record.transition.height, commit_round,
                                                                    transition_id, quorum, committee, canonical_sigs);

  if (!canonical_state_.has_value()) {
    if (error) *error = "missing-canonical-state";
    return false;
  }
  consensus::CanonicalDerivedState next_state;
  std::string derivation_error;
  std::set<Hash32> accepted_txids;
  if (verified_next_state_.has_value() && verified_next_state_->transition_id == transition_id &&
      verified_next_state_->parent_id == canonical_state_->finalized_identity.id) {
    // Applied (and its next_state_commitment checked) by the vote gate on this same parent.
    next_state = std::move(verified_next_state_->state);
    accepted_txids = std::move(verified_next_state_->accepted_txids);
    verified_next_state_.reset();
  } else if (!consensus::apply_frontier_record(canonical_derivation_config_locked(), *canonical_state_, record,
                                               &next_state, &derivation_error, &accepted_txids)) {
    log_line("finalized-state-invariant-violation source=live-frontier-apply height=" +
             std::to_string(record.transition.height) + " detail=" + derivation_error);
    if (error) *error = "apply-frontier-record-failed:" + derivation_error;
    return false;
  }

  // Every write for this finalized block accumulates here and commits once,
  // atomically, at the very end of this function (db_.write_batch(batch))
  // instead of each db_.put_X/erase hitting the WAL as a separate synchronous
  // call while mu_ is held on the network reader thread.
  storage::DB::Batch batch(db_);

  std::string persist_error;
  if (!persist_finalized_frontier_record(record, utxos_, accepted_txids, next_state.last_timed_settlements, batch,
                                         &persist_error)) {
    if (error) *error = "persist-frontier-record-failed" +
                        (persist_error.empty() ? std::string() : ":" + persist_error);
    return false;
  }
  if (!batch.put_finality_certificate(certificate)) {
    if (error) *error = "put-finality-certificate-failed";
    return false;
  }
  // At an epoch's last height: the proof light clients use to learn the next epoch's committee.
  // Only this state has what its signed post-state commitment covers; it cannot be rebuilt later.
  if (std::string handoff_error; auto handoff = consensus::build_committee_handoff(
                                     canonical_derivation_config_locked(), next_state, record.transition, certificate,
                                     &handoff_error)) {
    batch.put(storage::key_committee_handoff(record.transition.height + 1), handoff->serialize());
  } else if (!handoff_error.empty()) {
    log_line("committee-handoff-build-failed height=" + std::to_string(record.transition.height) +
             " detail=" + handoff_error);
  }
  batch.put(kConfidentialSupplyLedgerKey,
            consensus::serialize_confidential_supply_ledger(next_state.confidential_supply, record.transition.height));
  // Before hydrate replaces canonical_state_ with next_state.
  if (!persist_canonical_cache_delta(batch, *canonical_state_, next_state, record.transition.next_state_root)) {
    if (error) *error = "persist-canonical-cache-rows-failed";
    return false;
  }
  const bool block_had_txv2 =
      next_state.confidential_supply.txv2_count != canonical_state_->confidential_supply.txv2_count ||
      next_state.confidential_supply.known != canonical_state_->confidential_supply.known;

  // SAFETY (D7): nothing below is visible before the batch is durable. The new state is hydrated
  // only to stage the rows derived from it (state commitment, validator roots, availability, status
  // snapshot); the previous runtime fields are held aside and put back exactly if the write fails.
  // Every other effect (mempool, round and vote state, safety-row memory, epoch closeout) runs only
  // after the write succeeded. All of it under mu_, so no reader sees the staged state.
  auto previous_runtime = take_canonical_runtime_locked();
  hydrate_runtime_from_canonical_state_locked(std::move(next_state));
  const auto restore_previous = [&] {
    restore_canonical_runtime_locked(std::move(previous_runtime));
  };

  // apply_frontier_record computed next_state.state_commitment; recomputing it here would hash the whole
  // UTXO set again.
  if (!verify_and_persist_consensus_state_commitment_locked(*canonical_state_, batch, /*recompute=*/false)) {
    restore_previous();
    if (error) *error = "persist-consensus-state-commitment-failed";
    return false;
  }
  persist_validator_roots(db_, batch, finalized_height_, validators_, kFixedValidationRulesVersion);
  if (finalized_height_ > 0) stage_consensus_safety_clear(finalized_height_, batch);
  persist_availability_state_locked(batch);
  batch.put_node_runtime_status_snapshot(build_runtime_status_snapshot_locked(now_unix() * 1000));

  // Durable: the finalized tip is reported to peers and to status() once this returns, and a restart
  // must find it (the vote at the next height assumed this height final).
  std::string write_error;
  if (!db_.write_batch_durable(batch, &write_error)) {
    restore_previous();
    enter_safety_fail_stop_locked("finalization height=" + std::to_string(record.transition.height), write_error);
    if (error) *error = "write-batch-commit-failed";
    return false;
  }

  // Published: the batch is durable.
  std::vector<Hash32> confirmed_txids;
  for (const auto& raw : record.ordered_records) {
    if (const auto identity = consensus::ingress_record_identity(raw); identity.has_value()) {
      confirmed_txids.push_back(identity->txid);
    }
  }
  prune_timed_pool_locked();
  if (record.transition.timestamp != 0) {
    mempool_.on_finalized_block_timestamp(record.transition.timestamp);
  }
  mempool_.remove_confirmed(confirmed_txids);
  if (block_had_txv2) run_confidential_supply_audit_locked("finalized-block");
  mempool_.prune_against_utxo(utxos_);
  (void)mempool_.set_confidential_pool_value(canonical_state_->confidential_pool_value);
  const auto now = now_ms();
  if (finalized_height_ > previous_finalized_height) {
    current_round_ = 0;
    round_started_ms_ = now;
    arm_round0_deadline_locked(now);
    last_finalized_progress_ms_ = now;
    proposed_in_round_.clear();

    // Drop stale vote reservations and per-height vote caches at/below the newly finalized tip.
    for (auto it = local_vote_reservations_.begin(); it != local_vote_reservations_.end();) {
      if (it->first <= finalized_height_) {
        it = local_vote_reservations_.erase(it);
      } else {
        ++it;
      }
    }
    for (auto it = local_timeout_vote_reservations_.begin(); it != local_timeout_vote_reservations_.end();) {
      if (it->first <= finalized_height_) {
        it = local_timeout_vote_reservations_.erase(it);
      } else {
        ++it;
      }
    }
    local_timed_out_rounds_.erase(local_timed_out_rounds_.begin(),
                                  local_timed_out_rounds_.lower_bound({finalized_height_ + 1, 0}));
    votes_.clear_height(finalized_height_ + 1);
    prevotes_.clear_height(finalized_height_ + 1);
    timeout_votes_.clear_height(finalized_height_ + 1);
    log_trace("round-state-reset height=" + std::to_string(finalized_height_ + 1) +
             " round=0 reason=finalized-advance previous_height=" + std::to_string(previous_finalized_height) +
             " new_height=" + std::to_string(finalized_height_));
  } else {
    current_round_ = 0;
    round_started_ms_ = now;
    arm_round0_deadline_locked(now);
    last_finalized_progress_ms_ = now;
  }

  if (clear_requested_sync) {
    requested_sync_artifacts_.erase(transition_id);
    requested_sync_heights_.erase(record.transition.height);
    for (auto it = requested_sync_height_peers_.begin(); it != requested_sync_height_peers_.end();) {
      if (it->first.first == record.transition.height) {
        it = requested_sync_height_peers_.erase(it);
      } else {
        ++it;
      }
    }
  }
  candidate_frontier_proposals_.clear();
  candidate_block_sizes_.clear();
  // Keep every verified vote for the finalized transition (not just the
  // quorum-truncated certificate) so the next proposer can record the full
  // participation of this height.
  finalized_tip_votes_ = FinalizedTipVotes{};
  finalized_tip_votes_.height = record.transition.height;
  finalized_tip_votes_.round = commit_round;
  finalized_tip_votes_.transition_id = transition_id;
  finalized_tip_votes_.committee.insert(committee.begin(), committee.end());
  for (const auto& sig : votes_.signatures_for(record.transition.height, commit_round, transition_id)) {
    if (finalized_tip_votes_.committee.count(sig.validator_pubkey) != 0) {
      finalized_tip_votes_.sigs.emplace(sig.validator_pubkey, sig.signature);
    }
  }
  for (const auto& sig : canonical_sigs) finalized_tip_votes_.sigs.emplace(sig.validator_pubkey, sig.signature);
  votes_.clear_height(record.transition.height);
  prevotes_.clear_height(record.transition.height);
  timeout_votes_.clear_height(record.transition.height);
  if (finalized_height_ > 0) forget_consensus_safety_state_locked(finalized_height_);
  // Epoch-committee closeout only fires at epoch boundaries (not every block) and owns its own
  // checkpoint/telemetry persistence on its immediate-write path; it runs once the height it closes
  // on is durable.
  maybe_finalize_epoch_committees_locked();
  drop_stale_unfinalized_ingress_locked();
  maybe_auto_signal_upgrades_locked();
  // A new certifier term starts with the next height: its certifier certifies what waits now, rather
  // than at the next periodic pass (up to 5 s later), and the others route to it.
  if (ingress_term_start(finalized_height_ + 1) != ingress_term_start(finalized_height_)) {
    last_tx_reforward_ms_ = now_ms();
    reforward_uncertified_mempool_txs_locked();
  }
  // Stable, parseable record of every finalization (scripts/chaos_devnet.py compares these across
  // nodes to detect forks and measure rounds per height).
  log_line("finalized height=" + std::to_string(record.transition.height) + " transition=" +
           hex_encode32(transition_id) + " round=" + std::to_string(record.transition.round) +
           " commit_round=" + std::to_string(commit_round) + " source=" +
           (clear_requested_sync ? "delivered" : "quorum"));
  if (canonical_state_.has_value()) {
    for (const auto& settled : canonical_state_->last_timed_settlements) {
      log_line("timed-settled height=" + std::to_string(record.transition.height) + " txid=" +
               hex_encode32(settled.timed_txid) + " unlock_height=" + std::to_string(settled.key.unlock_height) +
               " outcome=" + (settled.expired ? "expired" : settled.body_applied ? "applied" : "forfeited") +
               (settled.body_txid ? " body_txid=" + hex_encode32(*settled.body_txid) : std::string()) +
               (settled.body_reject_reason.empty() ? std::string() : " reason=\"" + settled.body_reject_reason + "\""));
    }
  }
  if (error) error->clear();
  return true;
}
bool Node::verify_polka_locked(const QuorumCertificate& qc, std::vector<FinalitySig>* filtered, std::string* error,
                               bool skip_signature_crypto) const {
  const auto committee = committee_for_height_round(qc.height, qc.round);
  if (committee.empty()) {
    if (error) *error = "empty-committee";
    return false;
  }
  const std::size_t quorum = consensus::quorum_threshold(committee.size());
  std::set<PubKey32> committee_set(committee.begin(), committee.end());
  std::set<PubKey32> seen;
  std::vector<FinalitySig> valid;
  valid.reserve(qc.signatures.size());
  const auto msg = prevote_signing_message(consensus_domain_, qc.height, qc.round, qc.frontier_transition_id);
  for (const auto& sig : qc.signatures) {
    if (committee_set.find(sig.validator_pubkey) == committee_set.end()) continue;
    if (!seen.insert(sig.validator_pubkey).second) continue;
    // See the skip_signature_crypto comment on this method's declaration: only safe when
    // qc.signatures is already-verified prevotes_-sourced data, never for a network-supplied pol.
    if (!skip_signature_crypto && !crypto::ed25519_verify(msg, sig.signature, sig.validator_pubkey)) continue;
    valid.push_back(sig);
  }
  if (valid.size() < quorum) {
    if (error) *error = "insufficient-valid-signatures";
    return false;
  }
  if (filtered) *filtered = std::move(valid);
  return true;
}

bool Node::verify_timeout_certificate_locked(const TimeoutCertificate& tc, std::vector<FinalitySig>* filtered,
                                             std::string* error, bool skip_signature_crypto) const {
  const auto committee = committee_for_height_round(tc.height, tc.round);
  if (committee.empty()) {
    if (error) *error = "empty-committee";
    return false;
  }
  const std::size_t quorum = consensus::quorum_threshold(committee.size());
  std::set<PubKey32> committee_set(committee.begin(), committee.end());
  std::set<PubKey32> seen;
  std::vector<FinalitySig> valid;
  valid.reserve(tc.signatures.size());
  const auto msg = timeout_vote_signing_message(consensus_domain_, tc.height, tc.round);
  for (const auto& sig : tc.signatures) {
    if (committee_set.find(sig.validator_pubkey) == committee_set.end()) continue;
    if (!seen.insert(sig.validator_pubkey).second) continue;
    // See the skip_signature_crypto comment on this method's declaration: only safe when
    // tc.signatures is already-verified timeout_votes_-sourced data, never for a network-supplied TC.
    if (!skip_signature_crypto && !crypto::ed25519_verify(msg, sig.signature, sig.validator_pubkey)) continue;
    valid.push_back(sig);
  }
  if (valid.size() < quorum) {
    if (error) *error = "insufficient-valid-signatures";
    return false;
  }
  if (filtered) *filtered = std::move(valid);
  return true;
}

bool Node::verify_finality_certificate_for_frontier_locked(const FinalityCertificate& cert,
                                                           const FrontierTransition& transition,
                                                           std::vector<FinalitySig>* canonical_signatures,
                                                           std::string* error) const {
  if (cert.height != transition.height) {
    if (error) *error = "certificate-height-mismatch";
    return false;
  }
  // A transition re-proposed as the valid value can be precommitted in a later round.
  if (!consensus::vote_round_covers_transition(cert.round, transition.round)) {
    if (error) *error = "certificate-round-mismatch";
    return false;
  }
  const auto transition_id = transition.transition_id();
  if (cert.frontier_transition_id != transition_id) {
    if (error) *error = "certificate-transition-id-mismatch";
    return false;
  }
  if (cert.committee_members.empty()) {
    if (error) *error = "certificate-empty-committee";
    return false;
  }
  const std::size_t expected_quorum = consensus::quorum_threshold(cert.committee_members.size());
  if (cert.quorum_threshold != expected_quorum) {
    if (error) *error = "certificate-quorum-mismatch";
    return false;
  }

  std::set<PubKey32> committee_set(cert.committee_members.begin(), cert.committee_members.end());
  if (committee_set.size() != cert.committee_members.size()) {
    if (error) *error = "certificate-duplicate-committee-members";
    return false;
  }

  std::set<PubKey32> seen;
  std::vector<FinalitySig> valid;
  valid.reserve(cert.signatures.size());
  const auto msg = vote_signing_message(consensus_domain_, cert.height, cert.round, cert.frontier_transition_id);
  for (const auto& sig : cert.signatures) {
    if (committee_set.find(sig.validator_pubkey) == committee_set.end()) continue;
    if (!seen.insert(sig.validator_pubkey).second) continue;
    if (!crypto::ed25519_verify(msg, sig.signature, sig.validator_pubkey)) continue;
    valid.push_back(sig);
  }
  if (valid.size() < expected_quorum) {
    if (error) *error = "certificate-insufficient-valid-signatures";
    return false;
  }

  const auto canonical = canonicalize_finality_signatures_locked(valid, expected_quorum);
  if (canonical.size() != expected_quorum) {
    if (error) *error = "certificate-canonicalization-failed";
    return false;
  }
  if (canonical_signatures) *canonical_signatures = canonical;
  return true;
}

Node::CertificateCheck Node::precheck_finality_certificate(const FinalityCertificate& cert,
                                                            const FrontierTransition& transition) const {
  // verify_finality_certificate_for_frontier_locked touches only its two parameters --
  // no canonical_state_, no validators_, no committee_for_height_round -- it trusts
  // cert.committee_members (and checks cert.quorum_threshold against it), which is why it
  // is safe to run here, before mu_ is ever locked, despite the "_locked" name it kept for
  // historical reasons. Every handle_frontier_block_locked call site must call this first
  // and pass the result in; see that function's cert_check parameter comment.
  CertificateCheck r;
  r.ok = verify_finality_certificate_for_frontier_locked(cert, transition, &r.canonical_sigs, &r.error);
  return r;
}

std::optional<QuorumCertificate> Node::valid_polka_for_height_locked(std::uint64_t height) const {
  auto it = valid_polka_by_height_.find(height);
  if (it == valid_polka_by_height_.end()) return std::nullopt;
  return it->second;
}

std::optional<TimeoutCertificate> Node::highest_tc_for_height_locked(std::uint64_t height) const {
  auto it = highest_tc_by_height_.find(height);
  if (it == highest_tc_by_height_.end()) return std::nullopt;
  return it->second;
}

std::optional<Vote> Node::on_prevotes_changed_locked(const Hash32& transition_id, std::uint64_t height,
                                                     std::uint32_t round) {
  QuorumCertificate polka =
      make_quorum_certificate(height, round, transition_id, prevotes_.signatures_for(height, round, transition_id));
  std::vector<FinalitySig> filtered;
  // polka.signatures == prevotes_.signatures_for(...): each passed ed25519_verify in
  // handle_prevote_result (or is this node's own prevote) before entering prevotes_.
  if (!verify_polka_locked(polka, &filtered, nullptr, /*skip_signature_crypto=*/true)) return std::nullopt;
  polka.signatures = std::move(filtered);
  auto proposal_it = candidate_frontier_proposals_.find(transition_id);
  if (proposal_it == candidate_frontier_proposals_.end()) return std::nullopt;  // retried when the body arrives
  const FrontierProposal proposal = proposal_it->second;
  // SAFETY (R1): no valid value, lock or precommit from a polka below the transition's own round.
  if (!consensus::vote_round_covers_transition(round, proposal.transition.round)) return std::nullopt;

  // Valid value: the highest-round polka (Tendermint validValue / validRound).
  auto valid_it = valid_polka_by_height_.find(height);
  if (valid_it == valid_polka_by_height_.end() || round > valid_it->second.round) {
    // Published only once durable, like the lock and the prevotes it shares a row with.
    auto candidate = consensus_safety_state_locked(height);
    candidate.valid_polka = polka;
    storage::DB::Batch batch(db_);
    stage_consensus_safety_state(height, candidate, batch);
    batch.put(key_consensus_locked_proposal(height), proposal.serialize());
    std::string error;
    if (db_.write_batch_durable(batch, &error)) {
      valid_polka_by_height_[height] = polka;
      log_trace("polka-valid-value height=" + std::to_string(height) + " round=" + std::to_string(round) +
               " transition=" + short_hash_hex(transition_id));
    } else {
      log_line("polka-valid-value-persist-failed height=" + std::to_string(height) + " round=" + std::to_string(round) +
               " transition=" + short_hash_hex(transition_id));
      enter_safety_fail_stop_locked("valid-polka height=" + std::to_string(height), error);
    }
  }

  // Lock and precommit: only in the current round, once per round.
  const auto key = std::make_pair(height, round);
  if (height != finalized_height_ + 1 || round != current_round_) return std::nullopt;
  if (local_vote_reservations_.contains(key) || local_timed_out_rounds_.contains(key)) return std::nullopt;
  if (round < local_vote_round_floor_locked(height)) {
    log_line("precommit-skip height=" + std::to_string(height) + " round=" + std::to_string(round) +
             " transition=" + short_hash_hex(transition_id) + " reason=below-vote-floor");
    return std::nullopt;
  }
  if (abstaining_at_height_locked(height) || !is_committee_member_for(local_key_.public_key, height, round)) {
    return std::nullopt;
  }
  // DATA AVAILABILITY: precommit only with the slice's certified ingress held and checked.
  std::string ingress_detail;
  if (certified_ingress_status_for_vote_locked(proposal, &ingress_detail) != CertifiedIngressStatus::Ready) {
    log_line("precommit-skip height=" + std::to_string(height) + " round=" + std::to_string(round) +
             " transition=" + short_hash_hex(transition_id) + " reason=certified-ingress detail=" + ingress_detail);
    return std::nullopt;
  }
  auto sig = sign_consensus_locked(vote_signing_message(consensus_domain_, height, round, transition_id));
  if (!sig.has_value()) return std::nullopt;
  // SAFETY: the lock is durable before the precommit leaves this process.
  if (!lock_on_polka_locked(height, round, proposal)) {
    log_line("precommit-skip height=" + std::to_string(height) + " round=" + std::to_string(round) +
             " transition=" + short_hash_hex(transition_id) + " reason=lock-persist-failed");
    return std::nullopt;
  }
  local_vote_reservations_.insert(key);
  log_trace("local-precommit-emit height=" + std::to_string(height) + " round=" + std::to_string(round) +
           " transition=" + short_hash_hex(transition_id));
  return Vote{height, round, transition_id, local_key_.public_key, *sig};
}

void Node::on_candidate_body_locked(const FrontierTransition& transition) {
  const auto transition_id = transition.transition_id();
  const auto height = transition.height;
  for (std::uint32_t r = transition.round; r <= current_round_ && finalized_height_ < height; ++r) {
    if (height != finalized_height_ + 1) return;
    if (auto precommit = on_prevotes_changed_locked(transition_id, height, r); precommit.has_value()) {
      pending_local_precommits_.push_back(*precommit);
    }
    (void)finalize_if_quorum(transition_id, height, r);
  }
}

void Node::maybe_record_timeout_certificate_locked(std::uint64_t height, std::uint32_t round) {
  TimeoutCertificate tc;
  tc.height = height;
  tc.round = round;
  tc.signatures = timeout_votes_.signatures_for(height, round);
  std::vector<FinalitySig> filtered;
  // Same invariant as maybe_record_quorum_certificate_locked above: tc.signatures ==
  // timeout_votes_.signatures_for(...), already verified at insertion.
  if (!verify_timeout_certificate_locked(tc, &filtered, nullptr, /*skip_signature_crypto=*/true)) return;
  tc.signatures = std::move(filtered);
  auto it = highest_tc_by_height_.find(height);
  if (it == highest_tc_by_height_.end() || tc.round > it->second.round) {
    highest_tc_by_height_[height] = std::move(tc);
    if (height == finalized_height_ + 1 && current_round_ <= round) {
      current_round_ = round + 1;
      round_started_ms_ = now_ms();
      log_line("round-catchup height=" + std::to_string(height) + " old_round=" + std::to_string(round) +
               " new_round=" + std::to_string(current_round_) + " reason=timeout-certificate");
    }
  }
}

// LIVENESS (Tendermint's f+1 round skip): when f+1 committee members have timed out of rounds >= R,
// at least one honest validator is past R, so move to R. This is the only timeout-vote round jump.
// With 4 or more members a single vote cannot move a node (it may come from a Byzantine validator);
// with 2 or 3 members f = 0, so f + 1 = 1 and one vote does (liveness there needs every member
// anyway). It is unbounded: a restarted node is back at round 0 and may be any number of rounds
// behind. Without it, honest nodes split between a low and a high round never share a round with a
// quorum, and timeout votes alone never form the TC that would align them (a crash run halted for
// good).
// Safe: the lock rule and the vote-round floor do not depend on the current round.
void Node::maybe_catch_up_round_from_timeout_votes_locked(std::uint64_t height) {
  if (height != finalized_height_ + 1 || repair_mode_ || pause_proposals_.load()) return;
  const auto committee = committee_for_height_round(height, current_round_);
  if (committee.size() < 2) return;
  const std::size_t f_plus_one = committee.size() - consensus::quorum_threshold(committee.size()) + 1;
  const auto reached = timeout_votes_.round_reached_by(height, f_plus_one);
  if (!reached.has_value() || *reached <= current_round_) return;
  const auto old_round = current_round_;
  current_round_ = *reached;
  round_started_ms_ = now_ms();
  log_line("round-catchup height=" + std::to_string(height) + " old_round=" + std::to_string(old_round) +
           " new_round=" + std::to_string(current_round_) + " reason=f-plus-one-timeout-votes");
}

void Node::run_confidential_supply_audit_locked(const char* trigger) {
  if (!canonical_state_.has_value()) return;
  last_confidential_supply_audit_ =
      consensus::audit_confidential_supply(canonical_state_->utxos, canonical_state_->confidential_supply,
                                           canonical_state_->confidential_pool_value);
  const auto& r = last_confidential_supply_audit_;
  const std::string line = std::string("confidential-supply-audit status=") +
                           consensus::confidential_supply_audit_status_name(r.status) + " trigger=" + trigger +
                           " height=" + std::to_string(finalized_height_) + " pool_value=" + std::to_string(r.pool_value) +
                           " confidential_utxos=" + std::to_string(r.confidential_utxo_count) +
                           (r.detail.empty() ? std::string() : " detail=" + r.detail);
  if (r.status == consensus::ConfidentialSupplyAuditStatus::Failed) {
    // Possible hidden inflation or corrupted confidential state: operators must investigate.
    log_line("CRITICAL " + line);
    std::cerr << "CRITICAL " << line << "\n";
  } else {
    log_line(line);
  }
}

bool Node::abstaining_at_height_locked(std::uint64_t height) const {
  if (abstain_heights_.find(height) != abstain_heights_.end()) return true;
  // SIGNALED_ACTIVATION §3.6: never sign under rules this binary does not implement.
  const auto required = upgrade_required_from_height_locked();
  return required.has_value() && height >= *required;
}

void Node::maybe_auto_signal_upgrades_locked() {
  if (!cfg_.auto_upgrade_signal || !canonical_state_.has_value()) return;
  const std::uint64_t next_height = finalized_height_ + 1;
  if (next_height < cfg_.network.upgrade_signal_activation_height) return;
  bool context_set = false;
  for (const auto& def : known_upgrades_locked()) {
    if (next_height < def.signal_start) continue;
    // Not admissible (not an active operator, already signaled, too many open): nothing to send.
    if (!consensus::upgrade_signal_admission_error(canonical_state_->upgrade_records, canonical_state_->validators,
                                                   next_height, local_key_.public_key, def.id)
             .empty()) {
      continue;
    }
    // Signed through the fail-stop guard like every other use of the validator key (none after a
    // storage failure).
    UpgradeSignalScriptData data{};
    data.validator_pubkey = local_key_.public_key;
    data.upgrade_id = def.id;
    data.expiry_height = next_height + cfg_.network.committee_epoch_blocks;
    const auto sig = sign_consensus_locked(
        upgrade_signal_message(consensus_domain_, def.id, local_key_.public_key, data.expiry_height));
    if (!sig.has_value()) return;
    data.sig = *sig;
    std::optional<Tx> tx = Tx{};
    tx->outputs.push_back(TxOut{0, encode_upgrade_signal_script(data)});
    std::string err;
    if (!context_set) {
      mempool_.set_validation_context(special_validation_context_locked(next_height));
      context_set = true;
    }
    std::uint64_t fee = 0;
    if (!mempool_.accept_tx(AnyTx{*tx}, utxos_, &err, 0, &fee)) {
      if (err != "upgrade signal already pending") {
        log_line("upgrade-signal-reject name=" + def.name + " id=" + hex_encode32(def.id) + " error=" + err);
      }
      continue;
    }
    log_line("upgrade-signal-submitted name=" + def.name + " id=" + hex_encode32(def.id) +
             " txid=" + hex_encode32(tx->txid()) + " expiry_height=" +
             std::to_string(next_height + cfg_.network.committee_epoch_blocks));
    std::string ingress_error;
    if (!maybe_certify_locally_accepted_tx_locked(AnyTx{*tx}, &ingress_error)) {
      maybe_forward_tx_to_designated_certifier_locked(AnyTx{*tx}, 0, true);
    }
  }
}

std::vector<consensus::UpgradeDef> Node::known_upgrades_locked() const {
#ifdef FINALIS_CHAOS_BYZANTINE
  if (!known_upgrades_for_test_.has_value() && chaos_known_upgrade_.has_value()) return {*chaos_known_upgrade_};
#endif
  return known_upgrades_for_test_.has_value() ? *known_upgrades_for_test_ : consensus::known_upgrades(cfg_.network);
}

std::optional<std::uint64_t> Node::upgrade_required_from_height_locked() const {
  if (!canonical_state_.has_value() || canonical_state_->upgrade_records.empty()) return std::nullopt;
  return consensus::upgrade_required_from_height(canonical_state_->upgrade_records, known_upgrades_locked());
}

bool Node::can_prevote_locked(std::uint64_t height, const Hash32& transition_id,
                              std::optional<std::uint32_t> pol_round, std::string* reason) const {
  // SAFETY: this node's vote history at `height` was lost (unreadable safety state), so any
  // vote here could contradict one already broadcast. Checked before the lock rule.
  if (abstaining_at_height_locked(height)) {
    if (reason) {
      *reason = abstain_heights_.count(height) != 0 ? "abstain-corrupt-safety-state" : "upgrade-required";
    }
    return false;
  }
  auto it = local_vote_locks_.find(height);
  if (it == local_vote_locks_.end()) return true;
  const auto& [locked_id, locked_round] = it->second;
  if (locked_id == transition_id) return true;
  // A polka for this transition at a round >= the lock round safely moves the lock: had the locked
  // transition finalized, no later polka for anything else could exist.
  if (pol_round.has_value() && locked_round <= *pol_round) return true;
  if (reason) *reason = pol_round.has_value() ? "locked-pol-older-than-lock" : "locked-on-other-transition";
  return false;
}

// SAFETY INVARIANT: this node precommits transition T at (h, r) only after seeing T's polka at r,
// and only after this lock (T, r) is durable. The lock moves only to a newer polka (r' > r) and is
// released when h finalizes. The proposal is persisted alongside so the node can still re-propose
// its valid value after a restart.
// The lock is published to local_vote_locks_ only after its write succeeded, so the early return
// below (and the rebroadcast / reseed paths, which sign from the map) only ever see a durable lock.
// On a failed write the previous lock, if any, stays exactly as it was: it may back a precommit
// already sent.
bool Node::lock_on_polka_locked(std::uint64_t height, std::uint32_t round, const FrontierProposal& proposal) {
  const auto transition_id = proposal.transition.transition_id();
  auto it = local_vote_locks_.find(height);
  if (it != local_vote_locks_.end() && it->second.first == transition_id && it->second.second == round) return true;
  // One polka per round: a second lock at the same round would mean two precommits in it.
  if (it != local_vote_locks_.end() && round <= it->second.second) return false;
  auto candidate = consensus_safety_state_locked(height);
  candidate.lock = std::make_pair(transition_id, round);
  if (!persist_consensus_safety_state_locked(height, candidate, "vote-lock")) return false;
  local_vote_locks_[height] = {transition_id, round};
  return true;
}

std::uint32_t Node::local_vote_round_floor_locked(std::uint64_t height) const {
  std::uint32_t floor = 0;
  if (auto lock = local_vote_locks_.find(height); lock != local_vote_locks_.end()) floor = lock->second.second;
  if (auto it = local_prevotes_.lower_bound({height + 1, 0}); it != local_prevotes_.begin()) {
    --it;
    if (it->first.first == height) floor = std::max(floor, it->first.second);
  }
  return floor;
}

Node::LocalVoteRebroadcast Node::local_votes_for_rebroadcast_locked(std::uint64_t height) const {
  constexpr std::size_t kRounds = 3;  // latest rounds only: older ones cannot complete a useful TC or polka
  LocalVoteRebroadcast out;
  // Fail-stop: nothing, not even votes already signed or relayed signatures of others.
  if (safety_storage_failed()) return out;
  std::vector<std::uint32_t> timed_out;
  for (auto it = local_timed_out_rounds_.lower_bound({height, 0});
       it != local_timed_out_rounds_.end() && it->first == height; ++it) {
    timed_out.push_back(it->second);
  }
  for (std::size_t k = timed_out.size() > kRounds ? timed_out.size() - kRounds : 0; k < timed_out.size(); ++k) {
    if (auto sig = sign_consensus_locked(timeout_vote_signing_message(consensus_domain_, height, timed_out[k]))) {
      out.timeouts.push_back(TimeoutVote{height, timed_out[k], local_key_.public_key, *sig});
    }
  }
  std::vector<std::pair<std::uint32_t, Hash32>> prevotes;
  for (auto it = local_prevotes_.lower_bound({height, 0}); it != local_prevotes_.end() && it->first.first == height; ++it) {
    prevotes.emplace_back(it->first.second, it->second);
  }
  for (std::size_t k = prevotes.size() > kRounds ? prevotes.size() - kRounds : 0; k < prevotes.size(); ++k) {
    const auto& [round, transition_id] = prevotes[k];
    if (auto sig = sign_consensus_locked(prevote_signing_message(consensus_domain_, height, round, transition_id))) {
      out.prevotes.push_back(Vote{height, round, transition_id, local_key_.public_key, *sig});
    }
  }
  // Precommits sign (height, round, transition): a quorum forms per round only. A precommit lost in a
  // partition strands its round even when a quorum was cast there, while later rounds fall short,
  // so a node that only re-sends its latest one can leave the height stuck for many rounds. Re-send
  // every own precommit at the height (one per round at most; newest kOwnPrecommitRounds) and every
  // known signature of the set closest to quorum, so a quorum split across nodes assembles anywhere.
  // Re-sending a vote already cast decides nothing new.
  constexpr std::size_t kOwnPrecommitRounds = 32;
  const auto sets = votes_.vote_sets_for_height(height);
  std::vector<Vote> own;
  std::set<std::uint32_t> own_rounds;
  const consensus::VoteSet* best = nullptr;
  for (const auto& set : sets) {
    for (const auto& sig : set.signatures) {
      if (sig.validator_pubkey != local_key_.public_key) continue;
      own.push_back(Vote{height, set.round, set.transition_id, sig.validator_pubkey, sig.signature});
      own_rounds.insert(set.round);
    }
    if (!best || set.signatures.size() > best->signatures.size() ||
        (set.signatures.size() == best->signatures.size() && set.round > best->round)) {
      best = &set;
    }
  }
  for (std::size_t k = own.size() > kOwnPrecommitRounds ? own.size() - kOwnPrecommitRounds : 0; k < own.size(); ++k) {
    out.precommits.push_back(own[k]);
  }
  if (auto lock = local_vote_locks_.find(height); lock != local_vote_locks_.end() && !own_rounds.count(lock->second.second)) {
    // The lock's precommit is normally in votes_ already; a reconnect reset may have cleared them.
    const auto& [transition_id, round] = lock->second;
    if (auto sig = sign_consensus_locked(vote_signing_message(consensus_domain_, height, round, transition_id))) {
      out.precommits.push_back(Vote{height, round, transition_id, local_key_.public_key, *sig});
    }
  }
  if (best != nullptr) {
    for (const auto& sig : best->signatures) {
      if (sig.validator_pubkey == local_key_.public_key) continue;
      out.precommits.push_back(Vote{height, best->round, best->transition_id, sig.validator_pubkey, sig.signature});
    }
  }
  // The valid value's polka, all signers: a node locked on it refuses every other proposal, so the
  // others must learn the polka (and re-propose its value) or the height can stall for many rounds.
  // Its own votes above stop being re-sent once that round is older than the last kRounds.
  if (auto polka = valid_polka_by_height_.find(height); polka != valid_polka_by_height_.end()) {
    for (const auto& sig : polka->second.signatures) {
      if (sig.validator_pubkey == local_key_.public_key) continue;
      out.prevotes.push_back(Vote{height, polka->second.round, polka->second.frontier_transition_id,
                                  sig.validator_pubkey, sig.signature});
    }
  }
  return out;
}

void Node::reseed_local_votes_locked(std::uint64_t height) {
  if (safety_storage_failed()) return;
  for (auto it = local_prevotes_.lower_bound({height, 0}); it != local_prevotes_.end() && it->first.first == height; ++it) {
    const auto round = it->first.second;
    if (auto sig = sign_consensus_locked(prevote_signing_message(consensus_domain_, height, round, it->second))) {
      (void)prevotes_.add_vote(Vote{height, round, it->second, local_key_.public_key, *sig});
    }
  }
  if (auto lock = local_vote_locks_.find(height); lock != local_vote_locks_.end()) {
    const auto& [transition_id, round] = lock->second;
    if (auto sig = sign_consensus_locked(vote_signing_message(consensus_domain_, height, round, transition_id))) {
      (void)votes_.add_vote(Vote{height, round, transition_id, local_key_.public_key, *sig});
      local_vote_reservations_.insert({height, round});
    }
  }
}

// SAFETY: the prevote record is published only once durable. On a failed write nothing changes in
// memory: the stall rebroadcast and the reconnect reseed, which re-send local_prevotes_, never send a
// prevote a restart could forget. The write may still have reached disk (a failed WAL sync is
// replayed on reopen); that record was never sent, so a restart that loads it is only stricter.
bool Node::record_local_prevote_locked(std::uint64_t height, std::uint32_t round, const Hash32& transition_id) {
  auto candidate = consensus_safety_state_locked(height);
  candidate.prevotes[round] = transition_id;
  if (!persist_consensus_safety_state_locked(height, candidate, "prevote-record")) return false;
  local_prevotes_[{height, round}] = transition_id;
  return true;
}

Node::PrevFinalityRecord Node::prev_finality_record_for_next_height_locked() const {
  if (!canonical_state_.has_value()) return {};
  const auto parent_height = canonical_state_->finalized_height;
  const auto parent_id = canonical_state_->finalized_identity.transition_id();
  if (parent_height == 0 || !parent_id.has_value()) return {};
  // The commit round is the round of the precommits that finalized the parent here: the tip votes
  // when this node finalized it live, otherwise the persisted certificate.
  const auto cert = db_.get_finality_certificate_by_height(parent_height);
  std::optional<std::uint32_t> commit_round;
  if (finalized_tip_votes_.height == parent_height && finalized_tip_votes_.transition_id == *parent_id) {
    commit_round = finalized_tip_votes_.round;
  } else if (cert.has_value() && cert->frontier_transition_id == *parent_id) {
    commit_round = cert->round;
  }
  if (!commit_round.has_value()) return {};
  const auto derivation_cfg = canonical_derivation_config_locked();
  consensus::ParentFinalityContext parent;
  std::string err;
  if (!consensus::resolve_parent_finality_context(derivation_cfg, *canonical_state_, *commit_round, &parent, &err) ||
      !parent.has_parent) {
    return {};
  }
  std::map<PubKey32, Sig64> candidates;
  if (finalized_tip_votes_.height == parent.height && finalized_tip_votes_.transition_id == parent.transition_id &&
      finalized_tip_votes_.round == parent.round) {
    candidates = finalized_tip_votes_.sigs;
  }
  // The persisted certificate always holds at least a quorum, which covers a
  // restart or a tip finalized from a delivered certificate.
  if (cert.has_value() && cert->frontier_transition_id == parent.transition_id && cert->round == parent.round) {
    for (const auto& sig : cert->signatures) candidates.emplace(sig.validator_pubkey, sig.signature);
  }
  const std::set<PubKey32> committee(parent.committee.begin(), parent.committee.end());
  const auto msg = vote_signing_message(consensus_domain_, parent.height, parent.round, parent.transition_id);
  PrevFinalityRecord out;
  out.round = parent.round;
  out.signers.reserve(candidates.size());
  for (const auto& [pub, sig] : candidates) {  // std::map order == pubkey order
    if (committee.count(pub) == 0) continue;
    if (!crypto::ed25519_verify(msg, sig, pub)) continue;
    out.signers.push_back(FinalitySig{pub, sig});
  }
  return out;
}

std::optional<p2p::TimeSignatureMsg> Node::maybe_sign_time_signature_locked() {
  if (safety_storage_failed() || !canonical_state_.has_value()) return std::nullopt;
  const auto height = canonical_state_->finalized_height;
  if (height >= 2) time_signatures_.erase(time_signatures_.begin(), time_signatures_.lower_bound(height - 1));
  if (height == 0 || height <= local_time_signature_height_) return std::nullopt;
  local_time_signature_height_ = height;  // one attempt per height: membership and keys are fixed
  const auto cp = canonical_state_->finalized_committee_checkpoints.find(
      consensus::committee_epoch_start(height, cfg_.network.committee_epoch_blocks));
  if (cp == canonical_state_->finalized_committee_checkpoints.end()) return std::nullopt;
  const auto& members = cp->second.ordered_members;
  const auto member = std::find(members.begin(), members.end(), local_key_.public_key);
  if (member == members.end()) return std::nullopt;
  const auto index = static_cast<std::uint32_t>(member - members.begin());
  if (index >= cp->second.ordered_bls_keys.size()) return std::nullopt;
  const auto sig = bls_time_sign_consensus_locked(time_signature_message(consensus_domain_, height),
                                                  cp->second.ordered_bls_keys[index]);
  if (!sig.has_value()) {
    log_line("time-signature-skip height=" + std::to_string(height) + " reason=sign-failed-or-key-not-registered");
    return std::nullopt;
  }
  time_signatures_[height][index] = *sig;
  local_time_signature_ = p2p::TimeSignatureMsg{height, local_key_.public_key, *sig};
  return local_time_signature_;
}

std::pair<std::size_t, std::size_t> Node::time_signature_progress_for_next_height_locked() const {
  if (!canonical_state_.has_value()) return {0, 1};
  const auto parent = canonical_state_->finalized_height;
  if (parent == 0) return {0, 0};
  const auto keys = consensus::time_signature_committee_keys(canonical_derivation_config_locked(), *canonical_state_, parent);
  if (!keys.has_value()) return {0, 1};
  const auto it = time_signatures_.find(parent);
  return {it == time_signatures_.end() ? 0 : it->second.size(), consensus::time_signature_threshold(keys->size())};
}

std::optional<TimeSignatureAggregate> Node::prev_time_signature_for_next_height_locked() const {
  if (!canonical_state_.has_value()) return std::nullopt;
  const auto parent = canonical_state_->finalized_height;
  if (parent == 0) return TimeSignatureAggregate{};
  const auto keys = consensus::time_signature_committee_keys(canonical_derivation_config_locked(), *canonical_state_, parent);
  const auto it = time_signatures_.find(parent);
  if (!keys.has_value() || it == time_signatures_.end()) return std::nullopt;
  const auto threshold = consensus::time_signature_threshold(keys->size());
  if (it->second.size() < threshold) return std::nullopt;
  return consensus::aggregate_time_signatures(*keys, it->second, threshold);
}

void Node::prewarm_proposal_timed_openings(const p2p::ProposeMsg& msg) {
  std::vector<consensus::TimedOpeningJob> jobs;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!canonical_state_.has_value() || msg.height != finalized_height_ + 1 ||
        msg.prev_finalized_hash != finalized_identity_.id) {
      return;
    }
    const auto proposal = FrontierProposal::parse(msg.frontier_proposal_bytes);
    if (!proposal.has_value() || proposal->transition.height != msg.height) return;
    const auto& transition = proposal->transition;
    const auto transition_id = transition.transition_id();
    if (post_state_verified_transitions_.contains(transition_id) ||
        prewarmed_timed_transitions_.contains(transition_id)) {
      return;
    }
    // The same check handle_propose_result makes first: nobody but the round's leader can make this
    // node decrypt anything.
    const std::optional<std::uint32_t> pol_round =
        msg.pol.has_value() ? std::optional<std::uint32_t>(msg.pol->round) : std::nullopt;
    const auto round_leader = leader_for_height_round(msg.height, msg.round);
    if (!round_leader.has_value() ||
        !crypto::ed25519_verify(propose_signing_message(consensus_domain_, msg.height, msg.round, transition_id, pol_round),
                                msg.proposer_signature, *round_leader)) {
      return;
    }
    std::erase_if(prewarmed_timed_transitions_, [&](const auto& entry) { return entry.second <= finalized_height_; });
    prewarmed_timed_transitions_[transition_id] = transition.height;
    const auto timed = consensus::timed_execution_context_for(canonical_derivation_config_locked(), *canonical_state_,
                                                              transition.height, transition.prev_time_signature,
                                                              &transition.long_time_signatures);
    jobs = consensus::timed_opening_jobs(timed);
  }
  for (const auto& job : jobs) consensus::run_timed_opening_job(job);
}

void Node::prewarm_local_timed_openings() {
  std::vector<consensus::TimedOpeningJob> jobs;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (!canonical_state_.has_value()) return;
    const auto prev_time_signature = prev_time_signature_for_next_height_locked();
    if (!prev_time_signature.has_value()) return;
    const auto long_time_signatures = long_time_signatures_for_next_height_locked();
    const auto timed = consensus::timed_execution_context_for(canonical_derivation_config_locked(), *canonical_state_,
                                                              finalized_height_ + 1, *prev_time_signature,
                                                              &long_time_signatures);
    jobs = consensus::timed_opening_jobs(timed);
  }
  for (const auto& job : jobs) consensus::run_timed_opening_job(job);
}

std::map<std::pair<std::uint64_t, Hash32>, std::size_t> Node::pending_long_openings_locked() const {
  std::map<std::pair<std::uint64_t, Hash32>, std::size_t> out;
  if (!canonical_state_.has_value()) return out;
  const auto next = canonical_state_->finalized_height + 1;
  const auto first = next > consensus::kTimedLongGraceBlocks ? next - consensus::kTimedLongGraceBlocks : 0;
  const auto& escrows = canonical_state_->timed_escrows;
  for (auto it = escrows.lower_bound(consensus::TimedEscrowKey{first, 0, 0});
       it != escrows.end() && it->first.unlock_height < next; ++it) {
    if (!consensus::timed_is_long_lock(it->second, cfg_.network.committee_epoch_blocks)) continue;
    ++out[{it->first.unlock_height, it->second.committee_root}];
  }
  return out;
}

std::vector<p2p::TimeSignatureMsg> Node::maybe_sign_long_time_signatures_locked() {
  std::vector<p2p::TimeSignatureMsg> out;
  const auto pending = pending_long_openings_locked();
  std::erase_if(long_time_signatures_, [&](const auto& entry) { return !pending.contains(entry.first); });
  std::erase_if(local_long_time_signatures_, [&](const auto& entry) {
    const auto it = pending.lower_bound({entry.first, Hash32{}});
    return it == pending.end() || it->first.first != entry.first;
  });
  // pending is empty without a canonical state; the check spells it out.
  if (pending.empty() || safety_storage_failed() || !canonical_state_.has_value()) return out;
  // The registered key (still in the registry after exit); the guarded signer checks it is ours.
  const auto info = canonical_state_->validators.get(local_key_.public_key);
  if (!info.has_value() || info->bls_pubkey == crypto::BlsPublicKey{}) return out;
  const crypto::BlsPublicKey own = info->bls_pubkey;
  for (const auto& [pair, _] : pending) {
    const auto& [unlock, root] = pair;
    const auto keys = canonical_state_->timed_key_sets.find(root);
    if (keys == canonical_state_->timed_key_sets.end()) continue;
    const auto member = std::find(keys->second.begin(), keys->second.end(), own);
    if (member == keys->second.end()) continue;
    const auto index = static_cast<std::uint32_t>(member - keys->second.begin());
    if (long_time_signatures_[pair].contains(index)) continue;
    auto local = local_long_time_signatures_.find(unlock);
    if (local == local_long_time_signatures_.end()) {
      const auto sig = bls_time_sign_consensus_locked(time_signature_message(consensus_domain_, unlock), own);
      if (!sig.has_value()) continue;
      local = local_long_time_signatures_.emplace(unlock, p2p::TimeSignatureMsg{unlock, local_key_.public_key, *sig}).first;
      out.push_back(local->second);
      log_line("long-time-signature-signed height=" + std::to_string(unlock) + " root=" + short_hash_hex(root));
    }
    long_time_signatures_[pair][index] = local->second.signature;
  }
  return out;
}

std::vector<LongTimeSignature> Node::long_time_signatures_for_next_height_locked() const {
  std::vector<LongTimeSignature> out;
  if (!canonical_state_.has_value()) return out;  // pending_long_openings_locked() would be empty
  std::size_t settled = 0;
  for (const auto& [pair, escrow_count] : pending_long_openings_locked()) {  // map order == canonical order
    if (out.size() >= kMaxLongTimeSignaturesPerBlock) break;
    if (settled + escrow_count > consensus::kMaxLongSettlementsPerBlock) continue;
    const auto sigs = long_time_signatures_.find(pair);
    const auto keys = canonical_state_->timed_key_sets.find(pair.second);
    if (sigs == long_time_signatures_.end() || keys == canonical_state_->timed_key_sets.end()) continue;
    const auto threshold = consensus::time_signature_threshold(keys->second.size());
    if (sigs->second.size() < threshold) continue;
    const auto aggregate = consensus::aggregate_time_signatures(keys->second, sigs->second, threshold);
    if (!aggregate.has_value()) continue;
    out.push_back(LongTimeSignature{pair.first, pair.second, *aggregate});
    settled += escrow_count;
  }
  return out;
}

Node::TimeSignatureHandlingResult Node::handle_time_signature_result(const p2p::TimeSignatureMsg& msg, bool from_network,
                                                                     int from_peer_id) {
  bool relay = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if ((from_network && !running_) || !canonical_state_.has_value()) return TimeSignatureHandlingResult::SoftReject;
    if (msg.height == 0) return TimeSignatureHandlingResult::SoftReject;
    const auto message = time_signature_message(consensus_domain_, msg.height);
    // Pending long-lock openings at this height whose key set names the signer's registered BLS key
    // (committee member or not) and that lack its signature.
    std::vector<std::pair<std::pair<std::uint64_t, Hash32>, std::uint32_t>> long_targets;
    std::optional<crypto::BlsPublicKey> long_key;
    const auto pending = pending_long_openings_locked();
    for (auto it = pending.lower_bound({msg.height, Hash32{}}); it != pending.end() && it->first.first == msg.height; ++it) {
      if (!long_key.has_value()) {
        const auto info = canonical_state_->validators.get(msg.validator_pubkey);
        if (!info.has_value() || info->bls_pubkey == crypto::BlsPublicKey{}) break;
        long_key = info->bls_pubkey;
      }
      const auto keys = canonical_state_->timed_key_sets.find(it->first.second);
      if (keys == canonical_state_->timed_key_sets.end()) continue;
      const auto member = std::find(keys->second.begin(), keys->second.end(), *long_key);
      if (member == keys->second.end()) continue;
      const auto index = static_cast<std::uint32_t>(member - keys->second.begin());
      const auto known = long_time_signatures_.find(it->first);
      if (known != long_time_signatures_.end() && known->second.contains(index)) continue;
      long_targets.emplace_back(it->first, index);
    }

    // The committee path: the tip and one height either side (a peer a block ahead signs its tip
    // before we finalize it).
    const auto tip = canonical_state_->finalized_height;
    std::optional<std::uint32_t> committee_index;
    std::optional<crypto::BlsPublicKey> committee_key;
    bool committee_duplicate = false;
    const auto reject_unless_long = [&](TimeSignatureHandlingResult result) {
      return long_targets.empty() ? std::optional<TimeSignatureHandlingResult>(result) : std::nullopt;
    };
    std::optional<TimeSignatureHandlingResult> committee_reject;
    if (msg.height + 1 < tip || msg.height > tip + 1) {
      committee_reject = reject_unless_long(TimeSignatureHandlingResult::SoftReject);
    } else if (const auto cp = canonical_state_->finalized_committee_checkpoints.find(
                   consensus::committee_epoch_start(msg.height, cfg_.network.committee_epoch_blocks));
               cp == canonical_state_->finalized_committee_checkpoints.end()) {
      committee_reject = reject_unless_long(TimeSignatureHandlingResult::SoftReject);
    } else {
      const auto& members = cp->second.ordered_members;
      const auto member = std::find(members.begin(), members.end(), msg.validator_pubkey);
      const auto index = static_cast<std::uint32_t>(member - members.begin());
      if (member == members.end()) {
        // Soft, never hard: a validator outside the committee legitimately signs a height as a long
        // lock's key-set member, and whether that counts here depends on this node's state. One
        // block behind it has no pending opening yet, and once the signature is known (or the escrow
        // settled) a repeat has no target. A hard reject scored the honest relayer and kept the
        // payload known-invalid; on testnet-3 (2026-11-17, h=8749) that banned validators by IP
        // and stalled the chain for 96 min. Only a signature that fails verification is hard.
        committee_reject = reject_unless_long(TimeSignatureHandlingResult::SoftReject);
      } else if (index >= cp->second.ordered_bls_keys.size()) {
        committee_reject = reject_unless_long(TimeSignatureHandlingResult::SoftReject);
      } else {
        const auto known = time_signatures_.find(msg.height);
        committee_duplicate = known != time_signatures_.end() && known->second.contains(index);
        if (!committee_duplicate) {
          committee_index = index;
          committee_key = cp->second.ordered_bls_keys[index];
        }
      }
    }
    if (committee_reject.has_value()) return *committee_reject;
    if (!committee_index.has_value() && long_targets.empty()) return TimeSignatureHandlingResult::Duplicate;

    const auto verified = [&](const crypto::BlsPublicKey& key) {
      return crypto::bls_verify(key, message, crypto::kBlsTimeSignatureDst, msg.signature);
    };
    const bool committee_ok = !committee_key.has_value() || verified(*committee_key);
    // long_targets is filled only after long_key is set.
    const bool long_ok =
        long_targets.empty() ||
        (long_key.has_value() && (committee_key == long_key ? committee_ok : verified(*long_key)));
    if (!committee_ok || !long_ok) {
      log_line("time-signature-reject height=" + std::to_string(msg.height) +
               " signer=" + short_pub_hex(msg.validator_pubkey) + " reason=invalid-signature");
      return TimeSignatureHandlingResult::HardReject;
    }
    if (committee_index.has_value()) time_signatures_[msg.height].emplace(*committee_index, msg.signature);
    for (const auto& [pair, index] : long_targets) long_time_signatures_[pair].emplace(index, msg.signature);
    relay = from_network && !should_mute_peer_locked(from_peer_id);
  }
  if (relay) broadcast_time_signature(msg);
  return TimeSignatureHandlingResult::Accepted;
}

bool Node::handle_time_signature(const p2p::TimeSignatureMsg& msg, bool from_network, int from_peer_id) {
  const auto result = handle_time_signature_result(msg, from_network, from_peer_id);
  return result == TimeSignatureHandlingResult::Accepted || result == TimeSignatureHandlingResult::Duplicate;
}

void Node::on_time_signature(int peer_id, const Bytes& payload, const Hash32& payload_id) {
  const auto msg = p2p::de_time_signature(payload);
  if (!msg.has_value()) {
    std::lock_guard<std::mutex> lk(mu_);
    invalid_message_payloads_.insert(payload_id);
    score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-time-signature-msg");
    return;
  }
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (bootstrap_sync_incomplete_locked(peer_id)) return;
  }
  if (handle_time_signature_result(*msg, true, peer_id) == TimeSignatureHandlingResult::HardReject) {
    std::lock_guard<std::mutex> lk(mu_);
    invalid_message_payloads_.insert(payload_id);
    score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_VOTE_SIGNATURE, "invalid-time-signature");
  }
}

bool Node::record_late_finalized_vote_locked(const Vote& vote) {
  if (finalized_tip_votes_.height == 0 || vote.height != finalized_tip_votes_.height) return false;
  if (vote.round != finalized_tip_votes_.round || vote.frontier_transition_id != finalized_tip_votes_.transition_id) return false;
  if (finalized_tip_votes_.committee.count(vote.validator_pubkey) == 0) return false;
  if (finalized_tip_votes_.sigs.count(vote.validator_pubkey) != 0) return false;
  const auto msg = vote_signing_message(consensus_domain_, vote.height, vote.round, vote.frontier_transition_id);
  if (!crypto::ed25519_verify(msg, vote.signature, vote.validator_pubkey)) return false;
  finalized_tip_votes_.sigs.emplace(vote.validator_pubkey, vote.signature);
  return true;
}

Node::ConsensusSafetyState Node::consensus_safety_state_locked(std::uint64_t height) const {
  ConsensusSafetyState state;
  if (auto it = local_vote_locks_.find(height); it != local_vote_locks_.end()) state.lock = it->second;
  if (auto it = valid_polka_by_height_.find(height); it != valid_polka_by_height_.end()) state.valid_polka = it->second;
  for (auto it = local_prevotes_.lower_bound({height, 0}); it != local_prevotes_.end() && it->first.first == height; ++it) {
    state.prevotes.emplace(it->first.second, it->second);
  }
  return state;
}

void Node::stage_consensus_safety_state(std::uint64_t height, const ConsensusSafetyState& state,
                                        storage::DB::Batch& batch) const {
  if (!state.lock.has_value() && !state.valid_polka.has_value() && state.prevotes.empty()) {
    batch.erase(key_consensus_safety_state(height));
    batch.erase(key_consensus_safety_mirror(height));
    return;
  }
  // Primary and mirror go in the same atomic batch; load_state falls back to the mirror when the
  // primary is unreadable and abstains only if both are.
  const Bytes inner = serialize_consensus_safety_state(state.lock, state.valid_polka, state.prevotes);
  batch.put(key_consensus_safety_state(height), seal_consensus_safety_row(inner, false));
  batch.put(key_consensus_safety_mirror(height), seal_consensus_safety_row(inner, true));
  if (height > load_consensus_safety_highwater(db_)) {
    codec::ByteWriter w;
    w.u64le(height);
    batch.put(kConsensusSafetyHighwaterKey, w.data());
  }
}

bool Node::persist_consensus_safety_state_locked(std::uint64_t height, const ConsensusSafetyState& state,
                                                 const char* operation) {
  storage::DB::Batch batch(db_);
  stage_consensus_safety_state(height, state, batch);
  std::string error;
  if (db_.write_batch_durable(batch, &error)) return true;
  enter_safety_fail_stop_locked(std::string(operation) + " height=" + std::to_string(height), error);
  return false;
}

std::optional<Sig64> Node::sign_consensus_locked(const Bytes& msg) const {
  if (safety_storage_failed()) return std::nullopt;  // includes a DB that fenced itself
  auto sig = crypto::ed25519_sign(msg, local_key_.private_key);
  if (sig.has_value()) ++consensus_signatures_;
  return sig;
}

std::optional<crypto::BlsSignature> Node::bls_time_sign_consensus_locked(const Bytes& msg,
                                                                        const crypto::BlsPublicKey& registered) const {
  if (safety_storage_failed()) return std::nullopt;  // includes a DB that fenced itself
  const auto sk = crypto::bls_key_from_validator_seed(local_key_.private_key);
  if (!sk.has_value() || crypto::bls_public_key(*sk) != registered) return std::nullopt;
  auto sig = crypto::bls_sign(*sk, msg, crypto::kBlsTimeSignatureDst);
  if (sig.has_value()) ++consensus_signatures_;
  return sig;
}

std::optional<VrfProof80> Node::vrf_prove_consensus_locked(const Bytes& alpha) const {
  if (safety_storage_failed()) return std::nullopt;  // includes a DB that fenced itself
  auto proof = crypto::vrf_prove(local_key_.private_key, alpha);
  if (proof.has_value()) ++consensus_signatures_;
  return proof;
}

// SAFETY (fail-stop): after a failed safety-critical write the in-memory state is still backed by
// disk (P1), but the storage engine refuses further writes until reopened (RocksDB background
// error), an ambiguous write is resolved only by a reload, and a second write after an ENOSPC
// failure can abort the process (E1). So the node stops signing at every height, the DB stops
// accepting writes, and the event loop exits; the operator's supervisor restarts the process,
// which reloads the safety state from disk. The failed write is still reported as a failure to
// its caller, which does not emit the vote that needed it.
void Node::enter_safety_fail_stop_locked(const std::string& operation, const std::string& reason) {
  if (safety_storage_failed_.load(std::memory_order_relaxed)) return;  // only the first failure is logged
  // Fence before publishing the flag: a thread that sees the flag also finds the DB fenced. (A failed
  // write has fenced it already; the first reason is kept.)
  db_.fence_writes(operation + ": " + reason);
  safety_storage_failed_.store(true, std::memory_order_release);
  consensus_signatures_at_fail_stop_ = consensus_signatures_;
  safety_storage_failure_ = operation + ": " + reason;
  log_line("CRITICAL safety-storage-failure operation=" + operation + " reason=\"" + reason +
           "\" action=fail-stop (no further consensus signatures or votes; stopping for a restart from disk)");
}

// SAFETY: releases the local vote lock at `height`. Only call this for a height that has
// finalized; calling it for an open height lets this node sign a conflicting payload there.
void Node::clear_consensus_safety_state_locked(std::uint64_t height, storage::DB::Batch& batch) {
  stage_consensus_safety_clear(height, batch);
  forget_consensus_safety_state_locked(height);
}

void Node::stage_consensus_safety_clear(std::uint64_t height, storage::DB::Batch& batch) const {
  batch.erase(key_consensus_safety_state(height));
  batch.erase(key_consensus_safety_mirror(height));
  batch.erase(key_consensus_locked_proposal(height));
  batch.erase(key_consensus_safety_quarantine(height));
}

void Node::forget_consensus_safety_state_locked(std::uint64_t height) {
  local_vote_locks_.erase(height);
  valid_polka_by_height_.erase(height);
  local_prevotes_.erase(local_prevotes_.lower_bound({height, 0}), local_prevotes_.lower_bound({height + 1, 0}));
  highest_tc_by_height_.erase(height);
  for (auto it = local_timeout_vote_reservations_.begin(); it != local_timeout_vote_reservations_.end();) {
    if (it->first == height) {
      it = local_timeout_vote_reservations_.erase(it);
    } else {
      ++it;
    }
  }
  // The height is final, so an abstention there has done its job.
  if (abstain_heights_.erase(height) != 0) {
    log_line("consensus-abstain-end height=" + std::to_string(height) + " reason=height-finalized");
  }
}

void Node::clear_consensus_safety_state_locked(std::uint64_t height) {
  storage::DB::Batch batch(db_);
  clear_consensus_safety_state_locked(height, batch);
  (void)db_.write_batch(batch);
}

void Node::on_get_transition(int peer_id, const Bytes& payload) {
  constexpr std::uint16_t msg_type = p2p::MsgType::GET_TRANSITION;
  auto gb = p2p::de_get_transition(payload);
  if (!gb.has_value()) {
    score_peer(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-get-transition");
    return;
  }
  log_trace("recv " + std::string(msg_type_name(msg_type)) + " peer_id=" + std::to_string(peer_id) +
           " hash=" + short_hash_hex(gb->hash));
  auto transition_bytes = db_.get_frontier_transition(gb->hash);
  if (!transition_bytes.has_value()) return;
  auto transition = FrontierTransition::parse(*transition_bytes);
  if (!transition.has_value()) return;
  auto ordered_records = db_.load_ingress_slice(transition->prev_frontier, transition->next_frontier);
  if (ordered_records.size() != transition->next_frontier - transition->prev_frontier) return;
  auto cert = db_.get_finality_certificate_by_height(transition->height);
  if (!cert.has_value()) {
    log_line("send-frontier peer_id=" + std::to_string(peer_id) + " height=" + std::to_string(transition->height) +
             " hash=" + short_hash_hex(gb->hash) + " status=missing-certificate");
    return;
  }
  if (cert->height != transition->height || cert->frontier_transition_id != gb->hash) {
    log_line("send-frontier peer_id=" + std::to_string(peer_id) + " height=" + std::to_string(transition->height) +
             " hash=" + short_hash_hex(gb->hash) + " status=certificate-mismatch");
    return;
  }
  p2p::TransitionMsg msg;
  msg.frontier_proposal_bytes = FrontierProposal{*transition, ordered_records}.serialize();
  msg.certificate = cert;
  msg.lane_certificates = load_finalized_lane_certificates(*transition);
  const bool ok = p2p_.send_to(peer_id, p2p::MsgType::TRANSITION, p2p::ser_transition(msg), true);
  log_line("send-frontier peer_id=" + std::to_string(peer_id) + " height=" + std::to_string(transition->height) +
           " hash=" + short_hash_hex(gb->hash) + " status=" + (ok ? "ok" : "failed"));
  return;
}

void Node::on_get_transition_by_height(int peer_id, const Bytes& payload) {
  constexpr std::uint16_t msg_type = p2p::MsgType::GET_TRANSITION_BY_HEIGHT;
  constexpr std::uint64_t kGetTransitionByHeightPerPeerHeightMinIntervalMs = 1500;
  constexpr std::uint64_t kGetTransitionByHeightActiveSyncTargetTtlMs = 5 * 60 * 1000;
  constexpr std::uint64_t kGetTransitionByHeightLogCoalesceWindowMs = 30 * 1000;
  constexpr std::uint64_t kGetTransitionByHeightDefaultHistoryWindow = 512;
  auto gbh = p2p::de_get_transition_by_height(payload);
  if (!gbh.has_value()) {
    score_peer(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-get-transition-by-height");
    return;
  }
  const std::uint64_t tms = now_ms();
  auto log_frontier_by_height = [&](const std::string& status, const std::string& extra = std::string()) {
    std::string suffix;
    bool emit = true;
    {
      std::lock_guard<std::mutex> lk(mu_);
      auto& state = send_frontier_by_height_log_state_[status];
      if (state.first != 0 && tms < state.first + kGetTransitionByHeightLogCoalesceWindowMs) {
        ++state.second;
        emit = false;
      } else {
        if (state.second != 0) suffix = " suppressed=" + std::to_string(state.second);
        state.first = tms;
        state.second = 0;
      }
    }
    if (!emit) return;
    log_line("send-frontier-by-height peer_id=" + std::to_string(peer_id) +
             " requested_height=" + std::to_string(gbh->height) +
             " status=" + status + extra + suffix);
  };
  bool throttled_rate_limit = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    bound_throttle_map(get_transition_by_height_last_req_ms_);
    auto& last_req = get_transition_by_height_last_req_ms_[{peer_id, gbh->height}];
    if (last_req != 0 && tms < last_req + kGetTransitionByHeightPerPeerHeightMinIntervalMs) {
      throttled_rate_limit = true;
    } else {
      last_req = tms;
    }
  }
  if (throttled_rate_limit) {
    log_frontier_by_height("throttled-rate-limit",
                           " detail=per-peer-height-min-interval-ms=" +
                               std::to_string(kGetTransitionByHeightPerPeerHeightMinIntervalMs));
    return;
  }
  log_trace("recv " + std::string(msg_type_name(msg_type)) + " peer_id=" + std::to_string(peer_id) +
           " height=" + std::to_string(gbh->height));
  {
    bool allow_historical_replay = false;
    bool active_sync_target = false;
    bool active_validator_peer = false;
    std::uint64_t peer_tip_height = 0;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (gbh->height + kGetTransitionByHeightDefaultHistoryWindow < finalized_height_) {
        for (const auto& [key, requested_ms] : requested_sync_height_peers_) {
          if (key.second != peer_id) continue;
          if (tms < requested_ms + kGetTransitionByHeightActiveSyncTargetTtlMs) {
            active_sync_target = true;
            break;
          }
        }
        if (auto pit = peer_validator_pubkeys_.find(peer_id); pit != peer_validator_pubkeys_.end()) {
          const auto info = p2p_.get_peer_info(peer_id);
          if (info.established() && validators_.is_active_for_height(pit->second, finalized_height_ + 1)) {
            active_validator_peer = true;
          }
        }
        if (auto tip_it = peer_finalized_tips_.find(peer_id); tip_it != peer_finalized_tips_.end()) {
          peer_tip_height = tip_it->second.height;
        }
        auto& last_h = get_transition_by_height_last_progress_height_[peer_id];
        auto& last_ms = get_transition_by_height_last_progress_ms_[peer_id];
        const bool progressing = gbh->height > last_h;
        if (progressing) {
          last_h = gbh->height;
          last_ms = tms;
        }
        const bool recent_progress = (last_ms != 0 && tms < last_ms + kGetTransitionByHeightActiveSyncTargetTtlMs);
        allow_historical_replay = active_sync_target || active_validator_peer || recent_progress;
      } else {
        allow_historical_replay = true;
        auto& last_h = get_transition_by_height_last_progress_height_[peer_id];
        auto& last_ms = get_transition_by_height_last_progress_ms_[peer_id];
        if (gbh->height > last_h) {
          last_h = gbh->height;
          last_ms = tms;
        }
      }
    }
    if (!allow_historical_replay) {
      log_frontier_by_height("throttled-history-window",
                             " local_height=" + std::to_string(finalized_height_) +
                                 " history_window=" + std::to_string(kGetTransitionByHeightDefaultHistoryWindow) +
                                 " peer_tip_height=" + std::to_string(peer_tip_height) +
                                 " active_sync_target=" + std::string(active_sync_target ? "yes" : "no") +
                                 " active_validator_peer=" + std::string(active_validator_peer ? "yes" : "no"));
      return;
    }
  }
  auto bh = db_.get_height_hash(gbh->height);
  if (!bh.has_value()) {
    log_frontier_by_height("not-found");
    return;
  }
  auto transition_bytes = db_.get_frontier_transition(*bh);
  if (!transition_bytes.has_value()) {
    log_frontier_by_height("missing-bytes", " hash=" + short_hash_hex(*bh));
    return;
  }
  auto transition = FrontierTransition::parse(*transition_bytes);
  if (!transition.has_value()) {
    log_frontier_by_height("parse-error", " hash=" + short_hash_hex(*bh));
    return;
  }
  auto ordered_records = db_.load_ingress_slice(transition->prev_frontier, transition->next_frontier);
  if (ordered_records.size() != transition->next_frontier - transition->prev_frontier) {
    log_frontier_by_height("ingress-slice-mismatch",
                           " hash=" + short_hash_hex(*bh) + " expected=" +
                               std::to_string(transition->next_frontier - transition->prev_frontier) +
                               " got=" + std::to_string(ordered_records.size()));
    return;
  }
  auto cert = db_.get_finality_certificate_by_height(transition->height);
  if (!cert.has_value()) {
    log_frontier_by_height("missing-certificate", " hash=" + short_hash_hex(*bh));
    return;
  }
  if (cert->height != transition->height || cert->frontier_transition_id != *bh) {
    log_frontier_by_height("certificate-mismatch", " hash=" + short_hash_hex(*bh));
    return;
  }
  p2p::TransitionMsg msg;
  msg.frontier_proposal_bytes = FrontierProposal{*transition, ordered_records}.serialize();
  msg.certificate = cert;
  msg.lane_certificates = load_finalized_lane_certificates(*transition);
  const bool ok = p2p_.send_to(peer_id, p2p::MsgType::TRANSITION, p2p::ser_transition(msg), true);
  log_frontier_by_height(ok ? "ok" : "failed",
                         " hash=" + short_hash_hex(*bh) +
                             " cert_height=" + std::to_string(cert->height));
  return;
}

void Node::on_transition(int peer_id, const Bytes& payload, const Hash32& payload_id) {
  constexpr std::uint16_t msg_type = p2p::MsgType::TRANSITION;
  auto b = p2p::de_transition(payload);
  if (!b.has_value()) {
    log_line("sync-recv-drop peer_id=" + std::to_string(peer_id) +
             " type=TRANSITION reason=decode-failed payload_size=" + std::to_string(payload.size()));
    log_line("sync-recv-drop peer_id=" + std::to_string(peer_id) +
             " type=TRANSITION reason=decode-failed payload_id=" + short_hash_hex(payload_id));
    std::lock_guard<std::mutex> lk(mu_);
    invalid_message_payloads_.insert(payload_id);
    score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-block-msg");
    return;
  }
  auto proposal = FrontierProposal::parse(b->frontier_proposal_bytes);
  if (!proposal.has_value()) {
    log_line("sync-recv-drop peer_id=" + std::to_string(peer_id) +
             " type=TRANSITION reason=frontier-parse-failed payload_size=" + std::to_string(payload.size()) +
             " proposal_size=" + std::to_string(b->frontier_proposal_bytes.size()));
    log_line("sync-recv-drop peer_id=" + std::to_string(peer_id) +
             " type=TRANSITION reason=frontier-parse-failed payload_id=" + short_hash_hex(payload_id));
    std::lock_guard<std::mutex> lk(mu_);
    invalid_message_payloads_.insert(payload_id);
    score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-frontier-parse");
    return;
  }
  log_trace("recv " + std::string(msg_type_name(msg_type)) + " peer_id=" + std::to_string(peer_id) +
           " height=" + std::to_string(proposal->transition.height) + " hash=" +
           short_hash_hex(proposal->transition.transition_id()) + " prev=" +
           short_hash_hex(proposal->transition.prev_finalized_hash));
  // Runs on this peer's own reader thread, before mu_ is ever locked -- the whole point
  // of precheck_finality_certificate is that the ed25519 loop over the committee's
  // signatures (16-24 verifies) happens here, in parallel with every other peer's reader
  // thread, instead of serializing them all behind mu_ inside handle_frontier_block_locked.
  std::optional<CertificateCheck> cert_check;
  if (b->certificate.has_value()) {
    cert_check = precheck_finality_certificate(*b->certificate, proposal->transition);
    if (!cert_check->ok) {
      // SECURITY: an internally inconsistent certificate is never produced by an honest
      // peer; cache and score it so resends cannot burn signature verification for free.
      log_line("sync-recv-drop peer_id=" + std::to_string(peer_id) +
               " type=TRANSITION reason=certificate-precheck-failed error=" + cert_check->error +
               " payload_id=" + short_hash_hex(payload_id));
      std::lock_guard<std::mutex> lk(mu_);
      invalid_message_payloads_.insert(payload_id);
      score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-transition-certificate");
      return;
    }
  }
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (proposal->transition.height == finalized_height_ + 1) {
      log_line("sync-recv-next-height peer_id=" + std::to_string(peer_id) +
               " height=" + std::to_string(proposal->transition.height) + " has_cert=" +
               (b->certificate.has_value() ? "yes" : "no"));
    }
  }
  {
    std::lock_guard<std::mutex> lk(mu_);
    const bool duplicate_accepted = accepted_block_payloads_.contains(payload_id);
    const std::uint64_t next_height = finalized_height_ + 1;
    if (duplicate_accepted && proposal->transition.height < next_height) {
      log_trace("sync-recv-drop peer_id=" + std::to_string(peer_id) +
               " type=TRANSITION reason=duplicate-accepted payload_id=" + short_hash_hex(payload_id) +
               " height=" + std::to_string(proposal->transition.height) + " next_height=" +
               std::to_string(next_height));
      return;
    }
    if (duplicate_accepted) {
      log_line("sync-recv-duplicate-horizon-bypass peer_id=" + std::to_string(peer_id) +
               " type=TRANSITION payload_id=" + short_hash_hex(payload_id) + " height=" +
               std::to_string(proposal->transition.height) + " next_height=" + std::to_string(next_height));
    }
    bool accepted = false;
    std::string acceptance_path = "none";
    if (!running_) {
      if (b->certificate.has_value() && proposal->transition.height >= finalized_height_ + 1) {
        const auto transition_id = proposal->transition.transition_id();
        accepted = insert_buffered_sync_frontier_locked(*proposal, *b->certificate, b->lane_certificates, peer_id, cert_check);
        if (accepted) {
          acceptance_path = "startup-buffered";
          log_line("startup-sync-defer-transition peer_id=" + std::to_string(peer_id) +
                   " height=" + std::to_string(proposal->transition.height) + " transition=" +
                   short_hash_hex(transition_id));
        }
      } else {
        log_line("startup-sync-drop-transition peer_id=" + std::to_string(peer_id) +
                 " height=" + std::to_string(proposal->transition.height) +
                 " reason=node-not-running");
      }
      if (accepted) accepted_block_payloads_.insert(payload_id);
      if (!accepted) {
        log_line("sync-recv-drop peer_id=" + std::to_string(peer_id) +
                 " type=TRANSITION reason=not-accepted path=startup payload_id=" +
                 short_hash_hex(payload_id) + " height=" + std::to_string(proposal->transition.height));
      }
      return;
    }
    if (proposal->transition.height >= finalized_height_ + 1 && !b->certificate.has_value()) {
      log_line("sync-stall reason=peer-served-uncertified-transition peer_id=" + std::to_string(peer_id) +
               " height=" + std::to_string(proposal->transition.height) + " next_needed=" +
               std::to_string(finalized_height_ + 1) + " transition=" +
               short_hash_hex(proposal->transition.transition_id()));
      acceptance_path = "reject-uncertified";
      score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "uncertified-sync-transition");
      requested_sync_height_peers_.erase({proposal->transition.height, peer_id});
      (void)maybe_request_forward_sync_block_locked();
    } else if (proposal->transition.height > finalized_height_ + 1 && b->certificate.has_value()) {
      acceptance_path = "buffer-forward";
      accepted = maybe_buffer_sync_frontier_locked(*proposal, b->certificate, b->lane_certificates, peer_id, cert_check);
      if (accepted) (void)maybe_apply_buffered_sync_frontiers_locked(peer_id);
    } else {
      acceptance_path = "handle-next";
      accepted = handle_frontier_block_locked(*proposal, b->certificate, b->lane_certificates, peer_id, true, cert_check);
      if (accepted) (void)maybe_apply_buffered_sync_frontiers_locked(peer_id);
    }
    if (accepted) accepted_block_payloads_.insert(payload_id);
    if (!accepted) {
      const std::string drop_line =
          "sync-recv-drop peer_id=" + std::to_string(peer_id) + " type=TRANSITION reason=not-accepted path=" +
          acceptance_path + " payload_id=" + short_hash_hex(payload_id) + " height=" +
          std::to_string(proposal->transition.height) + " has_cert=" + (b->certificate.has_value() ? "yes" : "no");
      // Below the tip it is the duplicate already reported above: trace only.
      if (proposal->transition.height < finalized_height_) log_trace(drop_line);
      else log_line(drop_line);
    }
  }
  return;
}

void Node::on_propose(int peer_id, const Bytes& payload, const Hash32& payload_id) {
  constexpr std::uint16_t msg_type = p2p::MsgType::PROPOSE;
  auto p = p2p::de_propose(payload);
  if (!p.has_value()) {
    std::lock_guard<std::mutex> lk(mu_);
    invalid_message_payloads_.insert(payload_id);
    score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-propose-msg");
    return;
  }
  log_trace("recv " + std::string(msg_type_name(msg_type)) + " peer_id=" + std::to_string(peer_id) +
           " height=" + std::to_string(p->height) + " round=" + std::to_string(p->round));
  {
    std::lock_guard<std::mutex> lk(mu_);
    // Routine for a non-validator: peers run one block ahead right after each block, and every vote
    // in that window is deferred (~70 lines per block on a follower). Trace only.
    if (bootstrap_sync_incomplete_locked(peer_id)) {
      log_trace("defer-consensus peer_id=" + std::to_string(peer_id) + " type=PROPOSE reason=bootstrap-sync-incomplete" +
               " local_height=" + std::to_string(finalized_height_));
      return;
    }
  }
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (accepted_propose_payloads_.contains(payload_id)) {
      Hash32 block_id{};
      if (auto proposal = FrontierProposal::parse(p->frontier_proposal_bytes); proposal.has_value()) {
        block_id = proposal->transition.transition_id();
      }
      const std::string result_name = "duplicate";
      log_trace("proposal-duplicate-skip peer_id=" + std::to_string(peer_id) +
               " height=" + std::to_string(p->height) + " round=" + std::to_string(p->round) +
               " transition=" + short_hash_hex(block_id) + " payload=" +
               hex_encode(Bytes(payload_id.begin(), payload_id.end())) + " result=" + result_name);
      return;
    }
  }
  const auto propose_result = handle_propose_result(*p, true, peer_id);
  Hash32 block_id{};
  if (auto proposal = FrontierProposal::parse(p->frontier_proposal_bytes); proposal.has_value()) {
    block_id = proposal->transition.transition_id();
  }
  const char* result_name = propose_result == ProposeHandlingResult::Accepted
                                ? "accepted"
                                : (propose_result == ProposeHandlingResult::SoftReject ? "soft-reject" : "hard-reject");
  log_trace("proposal-dispatch-result peer_id=" + std::to_string(peer_id) +
           " height=" + std::to_string(p->height) + " round=" + std::to_string(p->round) +
           " transition=" + short_hash_hex(block_id) + " result=" + result_name);
  if (propose_result == ProposeHandlingResult::HardReject) {
    std::lock_guard<std::mutex> lk(mu_);
    invalid_message_payloads_.insert(payload_id);
    score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_PROPOSE, "invalid-propose");
  } else if (propose_result == ProposeHandlingResult::Accepted) {
    bool relay = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      accepted_propose_payloads_.insert(payload_id);
      relay = !should_mute_peer_locked(peer_id);
    }
    // A leader behind NAT reaches only the peers it dialed; the rest of the committee hears it from them.
    if (relay) broadcast_propose(*p);
  }
  return;
}

void Node::on_vote(int peer_id, const Bytes& payload, const Hash32& payload_id) {
  constexpr std::uint16_t msg_type = p2p::MsgType::VOTE;
  auto v = p2p::de_vote(payload);
  if (!v.has_value()) {
    std::lock_guard<std::mutex> lk(mu_);
    invalid_message_payloads_.insert(payload_id);
    score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-vote-msg");
    return;
  }
  log_trace("recv " + std::string(msg_type_name(msg_type)) + " peer_id=" + std::to_string(peer_id) +
           " height=" + std::to_string(v->vote.height) + " round=" + std::to_string(v->vote.round) +
           " transition=" + short_hash_hex(v->vote.frontier_transition_id));
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (bootstrap_sync_incomplete_locked(peer_id)) {
      log_trace("defer-consensus peer_id=" + std::to_string(peer_id) + " type=VOTE reason=bootstrap-sync-incomplete" +
               " local_height=" + std::to_string(finalized_height_));
      return;
    }
  }
  const auto vote_result = handle_vote_result(v->vote, true, peer_id);
  if (vote_result == VoteHandlingResult::HardReject) {
    std::lock_guard<std::mutex> lk(mu_);
    invalid_message_payloads_.insert(payload_id);
    score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_VOTE_SIGNATURE, "invalid-vote");
  }
  return;
}

void Node::on_prevote(int peer_id, const Bytes& payload, const Hash32& payload_id) {
  auto v = p2p::de_prevote(payload);
  if (!v.has_value()) {
    std::lock_guard<std::mutex> lk(mu_);
    invalid_message_payloads_.insert(payload_id);
    score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-prevote-msg");
    return;
  }
  log_trace("recv PREVOTE peer_id=" + std::to_string(peer_id) + " height=" + std::to_string(v->vote.height) +
           " round=" + std::to_string(v->vote.round) + " transition=" + short_hash_hex(v->vote.frontier_transition_id));
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (bootstrap_sync_incomplete_locked(peer_id)) {
      log_trace("defer-consensus peer_id=" + std::to_string(peer_id) + " type=PREVOTE reason=bootstrap-sync-incomplete" +
               " local_height=" + std::to_string(finalized_height_));
      return;
    }
  }
  if (handle_prevote_result(v->vote, true, peer_id) == VoteHandlingResult::HardReject) {
    std::lock_guard<std::mutex> lk(mu_);
    invalid_message_payloads_.insert(payload_id);
    score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_VOTE_SIGNATURE, "invalid-prevote");
  }
}

void Node::on_timeout_vote(int peer_id, const Bytes& payload, const Hash32& payload_id) {
  constexpr std::uint16_t msg_type = p2p::MsgType::TIMEOUT_VOTE;
  auto v = p2p::de_timeout_vote(payload);
  if (!v.has_value()) {
    std::lock_guard<std::mutex> lk(mu_);
    invalid_message_payloads_.insert(payload_id);
    score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-timeout-vote-msg");
    return;
  }
  log_trace("recv " + std::string(msg_type_name(msg_type)) + " peer_id=" + std::to_string(peer_id) +
           " height=" + std::to_string(v->vote.height) + " round=" + std::to_string(v->vote.round));
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (bootstrap_sync_incomplete_locked(peer_id)) {
      log_trace("defer-consensus peer_id=" + std::to_string(peer_id) +
               " type=TIMEOUT_VOTE reason=bootstrap-sync-incomplete" +
               " local_height=" + std::to_string(finalized_height_));
      return;
    }
  }
  const auto timeout_result = handle_timeout_vote_result(v->vote, true, peer_id);
  if (timeout_result == TimeoutVoteHandlingResult::HardReject) {
    std::lock_guard<std::mutex> lk(mu_);
    invalid_message_payloads_.insert(payload_id);
    score_peer_locked(peer_id, p2p::MisbehaviorReason::INVALID_VOTE_SIGNATURE, "invalid-timeout-vote");
  }
  return;
}

Node::ProposeHandlingResult Node::handle_propose_result(const p2p::ProposeMsg& msg, bool from_network, int from_peer_id,
                                                        std::string* reject_reason) {
  const FinalizedBroadcastFlushGuard flush_guard{this};  // destroyed last, after any mu_ scope
  if (from_network && !running_) return ProposeHandlingResult::SoftReject;
  if (from_network) prewarm_proposal_timed_openings(msg);
  std::optional<Vote> maybe_vote;  // this node's prevote
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto set_reject_reason = [&](const std::string& reason) {
      if (reject_reason != nullptr) *reject_reason = reason;
    };
    auto log_propose_soft_reject = [&](const std::string& reason, const std::string& extra = std::string()) {
      set_reject_reason(reason);
      log_line("propose-soft-reject height=" + std::to_string(msg.height) + " round=" + std::to_string(msg.round) +
               " reason=" + reason + extra);
    };
    auto log_propose_hard_reject = [&](const std::string& reason, const std::string& extra = std::string()) {
      set_reject_reason(reason);
      log_line("propose-hard-reject height=" + std::to_string(msg.height) + " round=" + std::to_string(msg.round) +
               " reason=" + reason + extra);
    };
    if (from_network && !running_) return ProposeHandlingResult::SoftReject;
    if (msg.height != finalized_height_ + 1) {
      if (msg.height > finalized_height_ + 1) {
        log_propose_soft_reject("future-height", " local_next=" + std::to_string(finalized_height_ + 1));
        return ProposeHandlingResult::SoftReject;
      }
      // A peer one height behind (restarted, or re-gossiping a stalled round) is stale, not invalid.
      log_propose_soft_reject("stale-height", " local_next=" + std::to_string(finalized_height_ + 1));
      return ProposeHandlingResult::SoftReject;
    }
    if (msg.round < current_round_) {
      log_propose_soft_reject("stale-round", " local_round=" + std::to_string(current_round_) +
                                                 " justify=" + justify_summary(msg.pol, msg.justify_tc));
      return ProposeHandlingResult::SoftReject;
    }
    if (msg.prev_finalized_hash != finalized_identity_.id) {
      log_propose_hard_reject("prev-hash-mismatch",
                              " local_transition=" + short_hash_hex(finalized_identity_.id) +
                                  " remote_prev=" + short_hash_hex(msg.prev_finalized_hash));
      return ProposeHandlingResult::HardReject;
    }
    auto proposal = FrontierProposal::parse(msg.frontier_proposal_bytes);
    if (!proposal.has_value()) {
      log_propose_hard_reject("frontier-proposal-parse-failed");
      return ProposeHandlingResult::HardReject;
    }
    const auto& transition = proposal->transition;
    // Two shapes: a fresh proposal built in this round (no pol), or the leader's valid value
    // re-proposed unchanged with its polka (built in an earlier round, transition.round <= pol round).
    const std::optional<std::uint32_t> pol_round =
        msg.pol.has_value() ? std::optional<std::uint32_t>(msg.pol->round) : std::nullopt;
    const bool shape_ok = pol_round.has_value() ? (transition.round <= *pol_round && *pol_round < msg.round)
                                                : transition.round == msg.round;
    if (transition.height != msg.height || !shape_ok) {
      log_propose_hard_reject("header-mismatch", " transition_height=" + std::to_string(transition.height) +
                                                     " transition_round=" + std::to_string(transition.round) +
                                                     " justify=" + justify_summary(msg.pol, msg.justify_tc));
      return ProposeHandlingResult::HardReject;
    }
    if (transition.prev_finalized_hash != msg.prev_finalized_hash) {
      log_propose_hard_reject("prev-hash-mismatch");
      return ProposeHandlingResult::HardReject;
    }
    const auto transition_id = transition.transition_id();
    // The leader of (height, round) signs the proposal, re-proposals included.
    const auto round_leader = leader_for_height_round(msg.height, msg.round);
    if (!round_leader.has_value() ||
        !crypto::ed25519_verify(propose_signing_message(consensus_domain_, msg.height, msg.round, transition_id, pol_round),
                                msg.proposer_signature, *round_leader)) {
      log_propose_hard_reject("invalid-proposer-signature");
      return ProposeHandlingResult::HardReject;
    }
    const bool local_cached_proposal =
        !from_network && *round_leader == local_key_.public_key &&
        candidate_frontier_proposals_.find(transition_id) != candidate_frontier_proposals_.end();

    std::string validation_error;
    if (!local_cached_proposal && !validate_frontier_proposal_locked(*proposal, &validation_error)) {
      std::string extra;
      if (validation_error == "frontier-settlement-commitment-mismatch" && canonical_state_.has_value()) {
        consensus::CanonicalFrontierRecord diag_record{proposal->transition, proposal->ordered_records};
        consensus::FrontierExecutionResult diag_recomputed;
        std::string diag_error;
        std::string diag_details;
        (void)consensus::verify_frontier_record_against_state(canonical_derivation_config_locked(), *canonical_state_,
                                                              diag_record, &diag_recomputed, &diag_error, &diag_details);
        if (!diag_details.empty()) {
          extra = " details=" + diag_details;
        } else if (!diag_error.empty() && diag_error != validation_error) {
          extra = " detail=" + diag_error;
        }
      }
      log_propose_hard_reject(validation_error, extra);
      return ProposeHandlingResult::HardReject;
    }
    if (local_cached_proposal) {
      log_trace("proposal-local-validation-skip height=" + std::to_string(msg.height) +
               " round=" + std::to_string(msg.round) + " transition=" + short_hash_hex(transition_id) +
               " reason=locally-built-cached-proposal");
    }
    const auto justify_committee = committee_for_height_round(msg.height, msg.round);
    const bool singleton_fallback_round = msg.round > 0 && justify_committee.size() == 1;
    if (msg.round > 0 && !singleton_fallback_round && !msg.pol.has_value() && !msg.justify_tc.has_value()) {
      log_propose_hard_reject("missing-justify", " local_round=" + std::to_string(current_round_) +
                                                   " justify=" + justify_summary(msg.pol, msg.justify_tc));
      return ProposeHandlingResult::HardReject;
    }
    std::vector<FinalitySig> pol_prevotes;
    if (msg.pol.has_value()) {
      std::string pol_error;
      if (!verify_polka_locked(*msg.pol, &pol_prevotes, &pol_error)) {
        log_propose_hard_reject("invalid-pol", " detail=" + pol_error);
        return ProposeHandlingResult::HardReject;
      }
      if (msg.pol->height != msg.height) {
        log_propose_hard_reject("wrong-pol-height");
        return ProposeHandlingResult::HardReject;
      }
      if (msg.pol->frontier_transition_id != transition_id) {
        log_propose_hard_reject("pol-mismatch");
        return ProposeHandlingResult::HardReject;
      }
    }
    if (msg.justify_tc.has_value()) {
      std::vector<FinalitySig> filtered_tc;
      std::string tc_error;
      if (!verify_timeout_certificate_locked(*msg.justify_tc, &filtered_tc, &tc_error)) {
        log_propose_hard_reject("invalid-tc", " detail=" + tc_error);
        return ProposeHandlingResult::HardReject;
      }
      if (msg.justify_tc->height != msg.height) {
        log_propose_hard_reject("wrong-tc-height");
        return ProposeHandlingResult::HardReject;
      }
      if (msg.justify_tc->round >= msg.round) {
        log_propose_hard_reject("non-lower-tc-round");
        return ProposeHandlingResult::HardReject;
      }
    }
    if (msg.round > current_round_) {
      log_line("round-catchup height=" + std::to_string(msg.height) + " old_round=" + std::to_string(current_round_) +
               " new_round=" + std::to_string(msg.round) +
               " reason=justified-propose justify=" + justify_summary(msg.pol, msg.justify_tc));
      current_round_ = msg.round;
    }

    if (candidate_frontier_proposals_.find(transition_id) == candidate_frontier_proposals_.end()) {
      const std::size_t sz = msg.frontier_proposal_bytes.size();
      std::size_t total = 0;
      for (const auto& [_, s] : candidate_block_sizes_) total += s;
      if (candidate_frontier_proposals_.size() >= kMaxCandidateBlocks || total + sz > kMaxCandidateBlockBytes) {
        // Local condition: neither the peer's fault nor a reason to mark the proposal invalid.
        log_propose_soft_reject("candidate-cache-full");
        return ProposeHandlingResult::SoftReject;
      }
      candidate_block_sizes_[transition_id] = sz;
    }
    candidate_frontier_proposals_[transition_id] = *proposal;
    // The pol's prevotes are verified prevotes: record them like received ones (valid value).
    if (pol_round.has_value()) {  // pol_prevotes is empty without a pol
      for (const auto& sig : pol_prevotes) {
        (void)prevotes_.add_vote(Vote{msg.height, *pol_round, transition_id, sig.validator_pubkey, sig.signature});
      }
    }
    prune_caches_locked(msg.height, msg.round);
    // Prevotes (the pol's included) and precommits may have arrived before the body.
    on_candidate_body_locked(transition);
    if (finalized_height_ >= msg.height) {
      log_trace("proposal-local-vote-skip height=" + std::to_string(msg.height) + " round=" + std::to_string(msg.round) +
               " transition=" + short_hash_hex(transition_id) + " reason=already-finalized");
      return ProposeHandlingResult::Accepted;
    }

#ifdef FINALIS_CHAOS_BYZANTINE
    if (chaos_byzantine_ && is_committee_member_for(local_key_.public_key, msg.height, msg.round)) {
      // Vote for everything at both phases: no lock, floor, once-per-round or polka checks, nothing
      // persisted. Honest validators must stay safe against up to f of these.
      auto pv = sign_consensus_locked(prevote_signing_message(consensus_domain_, msg.height, msg.round, transition_id));
      auto pc = sign_consensus_locked(vote_signing_message(consensus_domain_, msg.height, msg.round, transition_id));
      if (pv.has_value()) maybe_vote = Vote{msg.height, msg.round, transition_id, local_key_.public_key, *pv};
      if (pc.has_value()) {
        pending_local_precommits_.push_back(Vote{msg.height, msg.round, transition_id, local_key_.public_key, *pc});
      }
      log_line("CHAOS-BYZANTINE vote-everything height=" + std::to_string(msg.height) +
               " round=" + std::to_string(msg.round) + " transition=" + short_hash_hex(transition_id));
    } else {
#endif
    std::string vote_reason;
    const auto local_vote_key = std::make_pair(msg.height, msg.round);
    const bool local_is_committee_member = is_committee_member_for(local_key_.public_key, msg.height, msg.round);
    const bool already_prevoted = local_prevotes_.contains(local_vote_key);
    // A validator never votes in a round it timed out of.
    const bool local_timed_out = local_timed_out_rounds_.contains(local_vote_key);
    if (local_timed_out) vote_reason = "round-already-timed-out";
    const bool below_vote_floor = msg.round < local_vote_round_floor_locked(msg.height);
    if (below_vote_floor) vote_reason = "below-vote-floor";
    const bool timestamp_in_future = transition.timestamp > now_unix() + consensus::kMaxTransitionTimestampDriftS;
    if (timestamp_in_future) vote_reason = "timestamp-in-future";
    bool local_can_vote = local_is_committee_member && !already_prevoted && !local_timed_out && !below_vote_floor &&
                          !timestamp_in_future &&
                          can_prevote_locked(msg.height, transition_id, pol_round, &vote_reason);
    if (local_can_vote) {
      // DATA AVAILABILITY: prevote only for a slice whose certified ingress this node holds and has
      // checked. Every honest voter then holds the records, so any finalized slice can be fetched.
      std::string ingress_detail;
      switch (certified_ingress_status_for_vote_locked(*proposal, &ingress_detail)) {
        case CertifiedIngressStatus::Ready:
          break;
        case CertifiedIngressStatus::Missing: {
          local_can_vote = false;
          vote_reason = "awaiting-certified-ingress detail=" + ingress_detail;
          if (deferred_certified_votes_.size() >= kMaxDeferredCertifiedVotes) {
            deferred_certified_votes_.erase(deferred_certified_votes_.begin());
          }
          deferred_certified_votes_[transition_id] = {msg, from_peer_id};
          request_missing_proposal_ingress_locked(transition, from_peer_id);
          break;
        }
        case CertifiedIngressStatus::Invalid:
          local_can_vote = false;
          vote_reason = "certified-ingress-invalid detail=" + ingress_detail;
          break;
      }
    }
    if (local_can_vote) {
      auto sig =
          sign_consensus_locked(prevote_signing_message(consensus_domain_, msg.height, msg.round, transition_id));
      if (!sig.has_value()) {
        log_propose_soft_reject("local-prevote-sign-failed");  // local condition, see candidate-cache-full
        return ProposeHandlingResult::SoftReject;
      }
      // SAFETY: the prevote is durable before it leaves this process, so a restart cannot prevote
      // a different transition in the same round.
      if (!record_local_prevote_locked(msg.height, msg.round, transition_id)) {
        log_line("proposal-local-vote-skip height=" + std::to_string(msg.height) + " round=" +
                 std::to_string(msg.round) + " transition=" + short_hash_hex(transition_id) +
                 " reason=prevote-persist-failed");
      } else {
        log_trace("local-prevote-emit height=" + std::to_string(msg.height) + " round=" + std::to_string(msg.round) +
                 " transition=" + short_hash_hex(transition_id) + " pol_round=" +
                 (pol_round.has_value() ? std::to_string(*pol_round) : std::string("none")));
        maybe_vote = Vote{msg.height, msg.round, transition_id, local_key_.public_key, *sig};
      }
    } else {
      if (!local_is_committee_member) vote_reason = "not-committee-member";
      else if (already_prevoted) vote_reason = "already-prevoted";
      else if (vote_reason.empty()) vote_reason = "not-votable";
      const std::string skip_line =
          "proposal-local-vote-skip height=" + std::to_string(msg.height) + " round=" + std::to_string(msg.round) +
          " transition=" + short_hash_hex(transition_id) + " current_round=" + std::to_string(current_round_) +
          " committee_member=" + std::string(local_is_committee_member ? "yes" : "no") + " reason=" + vote_reason;
      // Not a member, or already prevoted (every re-broadcast of the proposal): routine, trace only.
      if (!local_is_committee_member || already_prevoted) log_trace(skip_line);
      else log_line(skip_line);
    }
#ifdef FINALIS_CHAOS_BYZANTINE
    }
#endif
  }

  if (maybe_vote.has_value()) {
    broadcast_prevote(*maybe_vote);
    (void)handle_prevote(*maybe_vote, false, 0);
  }
  return ProposeHandlingResult::Accepted;
}

bool Node::handle_propose(const p2p::ProposeMsg& msg, bool from_network) {
  return handle_propose_result(msg, from_network, 0, nullptr) == ProposeHandlingResult::Accepted;
}

Node::VoteHandlingResult Node::handle_vote_result(const Vote& vote, bool from_network, int from_peer_id,
                                                  std::string* reject_reason) {
  const FinalizedBroadcastFlushGuard flush_guard{this};  // destroyed last, after any mu_ scope
  if (from_network && !running_) {
    if (reject_reason) *reject_reason = "not-running";
    return VoteHandlingResult::SoftReject;
  }
  bool relay_vote = false;
  bool finalize_ok = false;
  bool accepted = false;
  {
    // A vote for the finalized tip that arrived after quorum still counts as participation: the
    // next proposer records it in prev_finality_signers, and the liveness rule counts only those.
    // Relay it once (the first time this node records it), as an accepted vote is relayed, so it
    // reaches every possible next proposer, not only this node's (L3, tests/KNOWN_DEFECTS.md).
    bool late_recorded = false;
    {
      std::lock_guard<std::mutex> lk(mu_);
      if (vote.height == finalized_height_ && record_late_finalized_vote_locked(vote)) {
        late_recorded = true;
        relay_vote = from_network && !should_mute_peer_locked(from_peer_id);
      }
    }
    if (late_recorded) {
      if (relay_vote) broadcast_vote(vote);
      if (reject_reason) *reject_reason = "late-finalized-vote-recorded";
      return VoteHandlingResult::SoftReject;
    }
  }
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto log_vote_soft_reject = [&](const std::string& reason, const std::string& extra = std::string()) {
      log_trace("vote-soft-reject height=" + std::to_string(vote.height) + " round=" + std::to_string(vote.round) +
               " reason=" + reason + extra);
    };
    auto log_vote_hard_reject = [&](const std::string& reason, const std::string& extra = std::string()) {
      log_line("vote-hard-reject height=" + std::to_string(vote.height) + " round=" + std::to_string(vote.round) +
               " reason=" + reason + extra);
    };
    if (from_network && !running_) {
      if (reject_reason) *reject_reason = "not-running";
      return VoteHandlingResult::SoftReject;
    }
    if (vote.height != finalized_height_ + 1) {
      if (vote.height <= finalized_height_) {
        // Late duplicate votes are expected under broadcast races once a block is finalized.
        // Ignore them without peer penalty, but keep a precise operator-visible reason.
        log_vote_soft_reject("stale-finalized-height", " local_finalized=" + std::to_string(finalized_height_));
        if (reject_reason) *reject_reason = "stale-finalized-height";
        return VoteHandlingResult::SoftReject;
      } else {
        log_vote_soft_reject("future-height", " local_next=" + std::to_string(finalized_height_ + 1));
        if (reject_reason) *reject_reason = "future-height";
        return VoteHandlingResult::SoftReject;
      }
    }
    if (vote.round > current_round_) {
      log_vote_soft_reject("future-round", " local_round=" + std::to_string(current_round_));
      if (reject_reason) *reject_reason = "future-round";
      return VoteHandlingResult::SoftReject;
    }
    if (!is_committee_member_for(vote.validator_pubkey, vote.height, vote.round)) {
      log_vote_hard_reject("non-member", " validator=" + short_pub_hex(vote.validator_pubkey));
      if (reject_reason) *reject_reason = "non-member";
      return VoteHandlingResult::HardReject;
    }

    const auto nowm = now_ms();
    auto& verify_bucket = vote_verify_buckets_[from_peer_id];
    verify_bucket.configure(cfg_.vote_verify_capacity, cfg_.vote_verify_refill);
    if (from_network && !verify_bucket.consume(1.0, nowm)) {
      log_vote_soft_reject("rate-limited", " peer_id=" + std::to_string(from_peer_id));
      if (reject_reason) *reject_reason = "rate-limited";
      return VoteHandlingResult::SoftReject;
    }

    const p2p::VoteVerifyCache::Key vkey{vote.height, vote.round, vote.frontier_transition_id, vote.validator_pubkey};
    if (invalid_vote_verify_cache_.contains(vkey)) {
      log_vote_hard_reject("cached-invalid-signature", " validator=" + short_pub_hex(vote.validator_pubkey));
      if (reject_reason) *reject_reason = "cached-invalid-signature";
      return VoteHandlingResult::HardReject;
    }
    if (!vote_verify_cache_.contains(vkey)) {
      const auto msg = vote_signing_message(consensus_domain_, vote.height, vote.round, vote.frontier_transition_id);
      if (!crypto::ed25519_verify(msg, vote.signature, vote.validator_pubkey)) {
        log_vote_hard_reject("invalid-signature", " validator=" + short_pub_hex(vote.validator_pubkey));
        invalid_vote_verify_cache_.insert(vkey);
        if (reject_reason) *reject_reason = "invalid-signature";
        return VoteHandlingResult::HardReject;
      }
      vote_verify_cache_.insert(vkey);
    }

    // LIVENESS: a known equivocator's votes still count, one per round like everyone's (the tracker
    // keeps its first vote and turns a conflicting second into evidence). Ignoring them adds no
    // safety, since the two-phase rules are safe for up to f validators voting arbitrarily (formal/),
    // but it leaves only the honest validators to reach quorum: with f equivocators caught, every
    // honest validator would be needed for every height. Their votes are not relayed (see below).
    const bool known_equivocator = locally_observed_equivocators_.contains(vote.validator_pubkey);

    // INVARIANT: this is the only place (besides the local self-vote in finalize_if_quorum)
    // that inserts into votes_. Every signature reaching this point has just passed
    // crypto::ed25519_verify above (or was already cached as valid). Code elsewhere
    // (verify_quorum_certificate_locked's skip_signature_crypto path,
    // finalize_if_quorum's committee filter) relies on that being true for everything
    // votes_.signatures_for(...) returns. If you add another insertion path into votes_,
    // verify the signature first or that trust breaks silently.
    auto tr = votes_.add_vote(vote);
    if (tr.equivocation && tr.evidence.has_value()) {
      locally_observed_equivocators_.insert(vote.validator_pubkey);
      (void)db_.put_slashing_record(
          make_vote_equivocation_record(*tr.evidence, finalized_height_, storage::SlashingRecordKind::VOTE_EQUIVOCATION));
      log_line("equivocation-observed validator=" +
               hex_encode(Bytes(vote.validator_pubkey.begin(), vote.validator_pubkey.end())) +
               " height=" + std::to_string(vote.height) + " round=" + std::to_string(vote.round));
    }

    if (!tr.accepted) {
      if (!tr.duplicate) {
        // Soft for the same reason: a conflicting vote is the signer's fault, not the relayer's.
        log_vote_soft_reject("tracker-rejected", " transition=" + short_hash_hex(vote.frontier_transition_id) +
                                                    " validator=" + short_pub_hex(vote.validator_pubkey));
        if (reject_reason) *reject_reason = "tracker-rejected";
        return VoteHandlingResult::SoftReject;
      }
      log_vote_soft_reject("duplicate", " transition=" + short_hash_hex(vote.frontier_transition_id) +
                                           " validator=" + short_pub_hex(vote.validator_pubkey) +
                                           " peer_id=" + std::to_string(from_peer_id));
      if (reject_reason) *reject_reason = "duplicate";
      return VoteHandlingResult::SoftReject;
    }
    accepted = true;

    relay_vote = from_network && !should_mute_peer_locked(from_peer_id) && !known_equivocator;
    if (candidate_frontier_proposals_.find(vote.frontier_transition_id) == candidate_frontier_proposals_.end()) {
      (void)maybe_request_candidate_transition_locked(from_peer_id, vote.frontier_transition_id);
    }
    finalize_ok = finalize_if_quorum(vote.frontier_transition_id, vote.height, vote.round);
    if (!finalize_ok) {
      log_trace("vote-accepted-waiting height=" + std::to_string(vote.height) + " round=" + std::to_string(vote.round) +
               " transition=" + short_hash_hex(vote.frontier_transition_id) +
               " validator=" + short_pub_hex(vote.validator_pubkey));
    }
  }

  if (relay_vote) broadcast_vote(vote);
  // A valid vote may arrive before the candidate block body. That is an accepted
  // network message and should not be treated as peer misbehavior just because
  // finalization must wait for block fetch/reassembly.
  return accepted ? VoteHandlingResult::Accepted : VoteHandlingResult::SoftReject;
}

bool Node::handle_vote(const Vote& vote, bool from_network, int from_peer_id) {
  return handle_vote_result(vote, from_network, from_peer_id) == VoteHandlingResult::Accepted;
}

Node::VoteHandlingResult Node::handle_prevote_result(const Vote& vote, bool from_network, int from_peer_id,
                                                     std::string* reject_reason) {
  const FinalizedBroadcastFlushGuard flush_guard{this};  // destroyed last, after any mu_ scope
  if (from_network && !running_) {
    if (reject_reason) *reject_reason = "not-running";
    return VoteHandlingResult::SoftReject;
  }
  bool relay = false;
  bool accepted = false;
  std::optional<Vote> precommit;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto soft = [&](const std::string& reason, const std::string& extra = std::string()) {
      log_trace("prevote-soft-reject height=" + std::to_string(vote.height) + " round=" + std::to_string(vote.round) +
               " reason=" + reason + extra);
      if (reject_reason) *reject_reason = reason;
      return VoteHandlingResult::SoftReject;
    };
    auto hard = [&](const std::string& reason, const std::string& extra = std::string()) {
      log_line("prevote-hard-reject height=" + std::to_string(vote.height) + " round=" + std::to_string(vote.round) +
               " reason=" + reason + extra);
      if (reject_reason) *reject_reason = reason;
      return VoteHandlingResult::HardReject;
    };
    if (vote.height != finalized_height_ + 1) {
      return soft(vote.height <= finalized_height_ ? "stale-finalized-height" : "future-height");
    }
    if (vote.round > current_round_) return soft("future-round", " local_round=" + std::to_string(current_round_));
    if (!is_committee_member_for(vote.validator_pubkey, vote.height, vote.round)) {
      return hard("non-member", " validator=" + short_pub_hex(vote.validator_pubkey));
    }
    auto& verify_bucket = vote_verify_buckets_[from_peer_id];
    verify_bucket.configure(cfg_.vote_verify_capacity, cfg_.vote_verify_refill);
    if (from_network && !verify_bucket.consume(1.0, now_ms())) {
      return soft("rate-limited", " peer_id=" + std::to_string(from_peer_id));
    }
    const p2p::VoteVerifyCache::Key vkey{vote.height, vote.round, vote.frontier_transition_id, vote.validator_pubkey};
    if (invalid_prevote_verify_cache_.contains(vkey)) return hard("cached-invalid-signature");
    if (!prevote_verify_cache_.contains(vkey)) {
      const auto msg = prevote_signing_message(consensus_domain_, vote.height, vote.round, vote.frontier_transition_id);
      if (!crypto::ed25519_verify(msg, vote.signature, vote.validator_pubkey)) {
        invalid_prevote_verify_cache_.insert(vkey);
        return hard("invalid-signature", " validator=" + short_pub_hex(vote.validator_pubkey));
      }
      prevote_verify_cache_.insert(vkey);
    }
    // A known equivocator's prevotes still count (see handle_vote_result); they are not relayed.
    const bool known_equivocator = locally_observed_equivocators_.contains(vote.validator_pubkey);
    // INVARIANT: like votes_, every prevote entering prevotes_ passed ed25519_verify above (or is
    // this node's own, or a verified pol signature); verify_polka_locked's skip path relies on it.
    auto tr = prevotes_.add_vote(vote);
    if (tr.equivocation) {
      // Two prevotes in one round: slashable with SlashVoteKind::Prevote evidence.
      locally_observed_equivocators_.insert(vote.validator_pubkey);
      if (tr.evidence.has_value()) {
        (void)db_.put_slashing_record(make_vote_equivocation_record(*tr.evidence, finalized_height_,
                                                                    storage::SlashingRecordKind::PREVOTE_EQUIVOCATION));
      }
      log_line("prevote-equivocation-observed validator=" + short_pub_hex(vote.validator_pubkey) +
               " height=" + std::to_string(vote.height) + " round=" + std::to_string(vote.round));
    }
    if (!tr.accepted) {
      if (!tr.duplicate) return soft("tracker-rejected");
      return soft("duplicate", " validator=" + short_pub_hex(vote.validator_pubkey));
    }
    accepted = true;
    relay = from_network && !should_mute_peer_locked(from_peer_id) && !known_equivocator;
    if (candidate_frontier_proposals_.find(vote.frontier_transition_id) == candidate_frontier_proposals_.end()) {
      (void)maybe_request_candidate_transition_locked(from_peer_id, vote.frontier_transition_id);
    }
    precommit = on_prevotes_changed_locked(vote.frontier_transition_id, vote.height, vote.round);
  }
  if (relay) broadcast_prevote(vote);
  if (precommit.has_value()) {
    broadcast_vote(*precommit);
    (void)handle_vote(*precommit, false, 0);
  }
  return accepted ? VoteHandlingResult::Accepted : VoteHandlingResult::SoftReject;
}

bool Node::handle_prevote(const Vote& vote, bool from_network, int from_peer_id) {
  return handle_prevote_result(vote, from_network, from_peer_id) == VoteHandlingResult::Accepted;
}

Node::TimeoutVoteHandlingResult Node::handle_timeout_vote_result(const TimeoutVote& vote, bool from_network, int from_peer_id) {
  if (from_network && !running_) return TimeoutVoteHandlingResult::SoftReject;
  bool relay_vote = false;
  bool accepted = false;
  {
    std::lock_guard<std::mutex> lk(mu_);
    const auto now_ms = this->now_ms();
    auto log_timeout_soft_reject = [&](const std::string& reason, const std::string& extra = std::string()) {
      if (reason == "duplicate") {
        const auto key = std::make_tuple(vote.height, vote.round, vote.validator_pubkey, reason);
        auto it = timeout_vote_soft_reject_log_counts_.find(key);
        if (it == timeout_vote_soft_reject_log_counts_.end()) {
          timeout_vote_soft_reject_log_counts_.emplace(key, 1);
        } else {
          ++it->second;
          if ((it->second % kTimeoutVoteDuplicateLogEvery) != 0) return;
        }
      }
      log_trace("timeout-vote-soft-reject height=" + std::to_string(vote.height) + " round=" + std::to_string(vote.round) +
               " reason=" + reason + extra);
    };
    auto log_timeout_hard_reject = [&](const std::string& reason, const std::string& extra = std::string()) {
      log_line("timeout-vote-hard-reject height=" + std::to_string(vote.height) + " round=" + std::to_string(vote.round) +
               " reason=" + reason + extra);
    };
    if (vote.height != finalized_height_ + 1) {
      if (vote.height <= finalized_height_) {
        log_timeout_soft_reject("stale-finalized-height", " local_finalized=" + std::to_string(finalized_height_));
      } else {
        log_timeout_soft_reject("future-height", " local_next=" + std::to_string(finalized_height_ + 1));
      }
      return TimeoutVoteHandlingResult::SoftReject;
    }
    if (!is_committee_member_for(vote.validator_pubkey, vote.height, vote.round)) {
      log_timeout_hard_reject("non-member", " validator=" + short_pub_hex(vote.validator_pubkey));
      return TimeoutVoteHandlingResult::HardReject;
    }
    const auto msg = timeout_vote_signing_message(consensus_domain_, vote.height, vote.round);
    if (!crypto::ed25519_verify(msg, vote.signature, vote.validator_pubkey)) {
      log_timeout_hard_reject("invalid-signature", " validator=" + short_pub_hex(vote.validator_pubkey));
      return TimeoutVoteHandlingResult::HardReject;
    }
    if (vote.round > current_round_ + kProposalRoundWindow) {
      // Too far ahead to store or relay, but it still says where its signer is: f+1 of these
      // move a node that fell behind (a restart resets it to round 0) to their round.
      timeout_votes_.note_latest_round(vote);
      maybe_catch_up_round_from_timeout_votes_locked(vote.height);
      log_timeout_soft_reject("future-round",
                              " local_round=" + std::to_string(current_round_) +
                                  " validator=" + short_pub_hex(vote.validator_pubkey));
      return TimeoutVoteHandlingResult::SoftReject;
    }
    if (from_network) {
      const auto dedup_key = std::make_tuple(vote.height, vote.round, vote.validator_pubkey, vote.signature);
      auto dedup_it = seen_timeout_vote_messages_ms_.find(dedup_key);
      if (dedup_it != seen_timeout_vote_messages_ms_.end()) {
        const bool fresh = now_ms <= dedup_it->second + kTimeoutVoteMessageDedupTtlMs;
        dedup_it->second = now_ms;
        if (fresh) {
          log_timeout_soft_reject("duplicate", " validator=" + short_pub_hex(vote.validator_pubkey));
          return TimeoutVoteHandlingResult::SoftReject;
        }
      } else {
        seen_timeout_vote_messages_ms_.emplace(dedup_key, now_ms);
      }
    }
    // INVARIANT: see the matching comment at votes_.add_vote in handle_vote_result.
    // Everything reaching timeout_votes_.add_vote here has already passed
    // crypto::ed25519_verify above; verify_timeout_certificate_locked's
    // skip_signature_crypto path depends on that staying true.
    const auto tr = timeout_votes_.add_vote(vote);
    if (!tr.accepted) {
      if (tr.stale) {
        log_timeout_soft_reject("stale-round-outside-window", " validator=" + short_pub_hex(vote.validator_pubkey));
        return TimeoutVoteHandlingResult::SoftReject;
      }
      if (!tr.duplicate) {
        log_timeout_hard_reject("tracker-rejected");
        return TimeoutVoteHandlingResult::HardReject;
      }
      log_timeout_soft_reject("duplicate", " validator=" + short_pub_hex(vote.validator_pubkey));
      return TimeoutVoteHandlingResult::SoftReject;
    }
    if (tr.evicted_round.has_value()) {
      log_line("timeout-window-evict height=" + std::to_string(vote.height) +
               " evicted_round=" + std::to_string(*tr.evicted_round) + " new_round=" + std::to_string(vote.round));
    }
    accepted = true;
    relay_vote = from_network && !should_mute_peer_locked(from_peer_id);
    maybe_record_timeout_certificate_locked(vote.height, vote.round);
    maybe_catch_up_round_from_timeout_votes_locked(vote.height);
  }
  if (relay_vote) broadcast_timeout_vote(vote);
  return accepted ? TimeoutVoteHandlingResult::Accepted : TimeoutVoteHandlingResult::SoftReject;
}

bool Node::handle_timeout_vote(const TimeoutVote& vote, bool from_network, int from_peer_id) {
  return handle_timeout_vote_result(vote, from_network, from_peer_id) == TimeoutVoteHandlingResult::Accepted;
}

bool Node::handle_frontier_block_locked(const FrontierProposal& proposal,
                                        const std::optional<FinalityCertificate>& certificate,
                                        const std::vector<IngressCertificate>& lane_certificates, int from_peer_id,
                                        bool from_network, const std::optional<CertificateCheck>& cert_check) {
  auto log_reject = [&](const std::string& reason, const std::string& extra = std::string()) {
    log_line("frontier-block-reject height=" + std::to_string(proposal.transition.height) + " round=" +
             std::to_string(proposal.transition.round) + " transition=" +
             short_hash_hex(proposal.transition.transition_id()) + " reason=" + reason + extra);
  };
  auto clear_sync_request_for_height = [&](std::uint64_t height) {
    requested_sync_heights_.erase(height);
    for (auto it = requested_sync_height_peers_.begin(); it != requested_sync_height_peers_.end();) {
      if (it->first.first == height) {
        it = requested_sync_height_peers_.erase(it);
      } else {
        ++it;
      }
    }
  };
  const auto& transition = proposal.transition;
  const auto transition_id = transition.transition_id();
  if (!running_ && from_network) {
    if (certificate.has_value() && transition.height >= finalized_height_ + 1) {
      const bool buffered = maybe_buffer_sync_frontier_locked(proposal, certificate, lane_certificates, from_peer_id, cert_check);
      if (buffered) {
        log_line("startup-sync-defer-transition path=handle_frontier_block_locked peer_id=" + std::to_string(from_peer_id) +
                 " height=" + std::to_string(transition.height) + " transition=" + short_hash_hex(transition_id));
      } else {
        log_reject("node-not-running-buffer-failed");
      }
      return buffered;
    }
    log_reject("node-not-running");
    return false;
  }
  if (!finalized_identity_valid_for_frontier_runtime(finalized_height_, finalized_identity_)) {
    log_reject("invalid-finalized-identity");
    return false;
  }
  requested_sync_artifacts_.erase(transition_id);
  // Frontier runtime accepts either a transition parent or the explicit
  // genesis block handoff at height 0, so the parent link intentionally uses
  // the raw finalized identity value here.
  if (transition.height <= finalized_height_) {
    const bool is_current_tip = transition.height == finalized_height_ && transition_id == finalized_identity_.id;
    if (is_current_tip) clear_sync_request_for_height(transition.height);
    if (!is_current_tip) {
      const std::string extra = " local_height=" + std::to_string(finalized_height_) +
                                " local_transition=" + short_hash_hex(finalized_identity_.id);
      // Below the tip: a duplicate that arrived after this node applied the height, routine during
      // sync (trace). At the tip height with another id: a conflicting block, always logged.
      if (transition.height < finalized_height_) {
        log_trace("frontier-block-reject height=" + std::to_string(transition.height) + " round=" +
                  std::to_string(transition.round) + " transition=" + short_hash_hex(transition_id) +
                  " reason=stale-or-mismatch-height" + extra);
      } else {
        log_reject("stale-or-mismatch-height", extra);
      }
    }
    return is_current_tip;
  }
  if (transition.height > finalized_height_ + 1 || transition.prev_finalized_hash != finalized_identity_.id) {
    log_reject("noncontiguous-or-prev-mismatch",
               " local_next=" + std::to_string(finalized_height_ + 1) +
                   " local_prev=" + short_hash_hex(finalized_identity_.id) +
                   " remote_prev=" + short_hash_hex(transition.prev_finalized_hash));
    return false;
  }
  if (canonical_state_.has_value()) (void)ensure_settlement_onboarding_scores_loaded_locked(transition.height);
  if (certificate.has_value()) {
    if (!canonical_state_.has_value()) {
      log_line("frontier-block-reject height=" + std::to_string(transition.height) + " round=" +
               std::to_string(transition.round) + " transition=" + short_hash_hex(transition_id) +
               " reason=missing-canonical-state");
      return false;
    }
    // Certificate signatures are verified by the caller via precheck_finality_certificate,
    // BEFORE mu_ was locked -- this function never runs the crypto itself anymore. A missing
    // cert_check here is a caller bug (every handle_frontier_block_locked call site must
    // precheck first), not a valid "retry under lock" state.
    if (!cert_check.has_value()) {
      log_line("frontier-block-reject height=" + std::to_string(transition.height) + " round=" +
               std::to_string(transition.round) + " transition=" + short_hash_hex(transition_id) +
               " reason=missing-certificate-precheck");
      return false;
    }
    if (!cert_check->ok) {
      log_line("frontier-block-reject height=" + std::to_string(transition.height) + " round=" +
               std::to_string(transition.round) + " transition=" + short_hash_hex(transition_id) +
               " reason=" + cert_check->error);
      if (from_network) {
        log_line("sync-stall reason=certificate-verification-failed peer_id=" + std::to_string(from_peer_id) +
                 " height=" + std::to_string(transition.height) + " transition=" + short_hash_hex(transition_id) +
                 " cert_reason=" + cert_check->error);
      }
      return false;
    }
    const auto& canonical_sigs = cert_check->canonical_sigs;
    // The block is applied from its certified lane records, as live finalization and startup replay
    // do, so they must be in local storage first: replay cannot rebuild a block without them.
    if (consensus::frontier_ordered_slice_commitment(proposal.ordered_records) != transition.ordered_slice_commitment) {
      log_reject("ordered-slice-commitment-mismatch");
      return false;
    }
    std::string lane_error;
    if (!store_finalized_lane_certificates_locked(proposal, lane_certificates, &lane_error)) {
      log_reject("lane-certificates-unavailable", " detail=" + lane_error);
      return false;
    }
    consensus::CanonicalFrontierRecord certified_record;
    if (!consensus::load_certified_frontier_record_from_storage(db_, transition, &certified_record, &lane_error)) {
      log_reject("lane-certificates-unavailable", " detail=" + lane_error);
      return false;
    }
    certified_record.ordered_records = proposal.ordered_records;
    consensus::FrontierExecutionResult recomputed;
    std::string validation_error;
    std::string validation_diagnostics;
    // Settlement is valid only if it matches canonical derivation from canonical
    // state. No node-local reward state may substitute for it.
    if (!consensus::verify_frontier_record_against_state(canonical_derivation_config_locked(), *canonical_state_,
                                                         certified_record, &recomputed, &validation_error,
                                                         &validation_diagnostics)) {
      last_test_hook_error_ = "frontier-verify-reject:" + validation_error;
      if (!validation_diagnostics.empty()) {
        last_test_hook_error_ += " details=" + validation_diagnostics;
      }
      log_line("frontier-block-reject height=" + std::to_string(transition.height) + " round=" +
               std::to_string(transition.round) + " transition=" + short_hash_hex(transition_id) +
               " reason=" + validation_error);
      if (!validation_diagnostics.empty()) {
        log_line("frontier-block-reject-diagnostics height=" + std::to_string(transition.height) +
                 " round=" + std::to_string(transition.round) + " transition=" + short_hash_hex(transition_id) +
                 " details=" + validation_diagnostics);
      }
      return false;
    }
    // The committee that precommitted: the certificate's round, which can follow the transition's.
    std::vector<PubKey32> expected_committee = consensus::canonical_committee_for_height_round(
        canonical_derivation_config_locked(), *canonical_state_, transition.height, certificate->round);
    std::size_t expected_quorum = consensus::quorum_threshold(expected_committee.size());
    if (certificate->committee_members != expected_committee || certificate->quorum_threshold != expected_quorum) {
      log_line("frontier-block-reject height=" + std::to_string(transition.height) + " round=" +
               std::to_string(transition.round) + " transition=" + short_hash_hex(transition_id) +
               " reason=certificate-committee-mismatch");
      return false;
    }
    std::string apply_error;
    if (!apply_finalized_frontier_effects_locked(certified_record, certificate->round, canonical_sigs, true,
                                                 &expected_committee,
                                                 &apply_error)) {
      log_reject("apply-finalized-frontier-effects-failed",
                 apply_error.empty() ? std::string() : " detail=" + apply_error);
      return false;
    }
    clear_sync_request_for_height(transition.height);
    pending_finalized_tip_broadcast_ = true;  // mu_ is held; sent by flush_pending_finalized_broadcasts()
    if (from_peer_id != 0) (void)maybe_request_forward_sync_block_locked(from_peer_id);
    return true;
  }
  if (from_network && transition.height == finalized_height_ + 1) {
    log_reject("missing-certificate-for-next-height");
    return false;
  }

  std::string validation_error;
  if (!validate_frontier_proposal_locked(proposal, &validation_error)) {
    log_line("frontier-block-reject height=" + std::to_string(transition.height) + " round=" +
             std::to_string(transition.round) + " transition=" + short_hash_hex(transition_id) +
             " reason=" + validation_error);
    if (from_network && !certificate.has_value()) {
      log_line("sync-stall reason=uncertified-transition-invalid peer_id=" + std::to_string(from_peer_id) +
               " height=" + std::to_string(transition.height) + " transition=" + short_hash_hex(transition_id) +
               " validation_reason=" + validation_error);
    }
    return false;
  }
  candidate_frontier_proposals_[transition_id] = proposal;
  candidate_block_sizes_[transition_id] = proposal.serialize().size();
  clear_sync_request_for_height(transition.height);

  on_candidate_body_locked(transition);
  return true;
}

bool Node::maybe_buffer_sync_frontier_locked(const FrontierProposal& proposal,
                                             const std::optional<FinalityCertificate>& certificate,
                                             const std::vector<IngressCertificate>& lane_certificates, int from_peer_id,
                                             const std::optional<CertificateCheck>& cert_check) {
  if (!certificate.has_value()) {
    if (proposal.transition.height > finalized_height_ + 1) {
      log_line("sync-stall reason=missing-certificate-for-future-height peer_id=" + std::to_string(from_peer_id) +
               " height=" + std::to_string(proposal.transition.height) + " next_needed=" +
               std::to_string(finalized_height_ + 1) + " transition=" +
               short_hash_hex(proposal.transition.transition_id()));
    }
    return false;
  }
  const auto& transition = proposal.transition;
  const auto transition_id = transition.transition_id();
  if (transition.height <= finalized_height_) {
    return transition.height == finalized_height_ && transition_id == finalized_identity_.id;
  }
  if (transition.height == finalized_height_ + 1) return false;
  if (auto existing = db_.get_height_hash(transition.height); existing.has_value()) return *existing == transition_id;
  return insert_buffered_sync_frontier_locked(proposal, *certificate, lane_certificates, from_peer_id, cert_check);
}

bool Node::insert_buffered_sync_frontier_locked(const FrontierProposal& proposal, const FinalityCertificate& certificate,
                                                const std::vector<IngressCertificate>& lane_certificates,
                                                int from_peer_id, const std::optional<CertificateCheck>& cert_check) {
  const auto& transition = proposal.transition;
  const auto transition_id = transition.transition_id();
  auto reject = [&](const std::string& reason) {
    log_line("buffer-sync-reject peer_id=" + std::to_string(from_peer_id) + " height=" +
             std::to_string(transition.height) + " hash=" + short_hash_hex(transition_id) + " reason=" + reason);
    return false;
  };
  if (!cert_check.has_value() || !cert_check->ok) return reject("certificate-precheck-failed");
  if (transition.height <= finalized_height_) return reject("stale-height");
  if (transition.height > finalized_height_ + kMaxBufferedSyncAhead) return reject("beyond-buffer-window");

  std::size_t bytes = sizeof(BufferedSyncFrontier);
  for (const auto& rec : proposal.ordered_records) bytes += rec.size();
  bytes += lane_certificates.size() * sizeof(IngressCertificate);

  auto it = buffered_sync_frontiers_.find(transition.height);
  if (it != buffered_sync_frontiers_.end()) {
    for (auto& candidate : it->second) {
      if (candidate.proposal.transition.transition_id() == transition_id) {
        if (candidate.from_peer_id == 0) candidate.from_peer_id = from_peer_id;
        return true;
      }
    }
    for (const auto& candidate : it->second) {
      if (from_peer_id != 0 && candidate.from_peer_id == from_peer_id) return reject("peer-already-buffered-height");
    }
    if (it->second.size() >= kMaxBufferedSyncCandidatesPerHeight) return reject("height-candidates-full");
    log_line("buffer-sync-conflict height=" + std::to_string(transition.height) + " existing=" +
             short_hash_hex(it->second.front().proposal.transition.transition_id()) + " incoming=" +
             short_hash_hex(transition_id));
  }
  if (buffered_sync_bytes_ + bytes > kMaxBufferedSyncBytes) return reject("buffer-bytes-full");

  buffered_sync_frontiers_[transition.height].push_back(
      BufferedSyncFrontier{proposal, certificate, lane_certificates, from_peer_id, bytes});
  buffered_sync_bytes_ += bytes;
  log_line("buffer-sync-transition peer_id=" + std::to_string(from_peer_id) + " height=" +
           std::to_string(transition.height) + " hash=" + short_hash_hex(transition_id) + " prev=" +
           short_hash_hex(transition.prev_finalized_hash));
  return true;
}

bool Node::maybe_apply_buffered_sync_frontiers_locked(int preferred_peer_id) {
  bool advanced = false;
  // Drop candidates that finalized through another path.
  while (!buffered_sync_frontiers_.empty() && buffered_sync_frontiers_.begin()->first <= finalized_height_) {
    for (const auto& c : buffered_sync_frontiers_.begin()->second) buffered_sync_bytes_ -= c.bytes;
    buffered_sync_frontiers_.erase(buffered_sync_frontiers_.begin());
  }
  while (true) {
    auto it = buffered_sync_frontiers_.find(finalized_height_ + 1);
    if (it == buffered_sync_frontiers_.end()) break;
    std::vector<BufferedSyncFrontier> candidates = std::move(it->second);
    buffered_sync_frontiers_.erase(it);
    for (const auto& c : candidates) buffered_sync_bytes_ -= c.bytes;
    const auto expected_height = finalized_height_ + 1;
    bool applied = false;
    for (const auto& buffered : candidates) {
      // Unlike the live TRANSITION path in handle_message, `buffered.certificate` only
      // becomes known after the locked buffered_sync_frontiers_ lookup above, so this precheck
      // can't be hoisted before mu_ here -- this is the startup/catch-up replay path, not the
      // steady-state hot path precheck_finality_certificate is optimizing for. Still correct
      // (same pure, stateless check), just not off the lock in this call path.
      std::optional<CertificateCheck> cert_check;
      if (buffered.certificate.has_value()) {
        cert_check = precheck_finality_certificate(*buffered.certificate, buffered.proposal.transition);
      }
      const int source_peer = buffered.from_peer_id != 0 ? buffered.from_peer_id : preferred_peer_id;
      if (handle_frontier_block_locked(buffered.proposal, buffered.certificate, buffered.lane_certificates, source_peer,
                                       true, cert_check)) {
        applied = true;
        break;
      }
      log_line("buffer-sync-apply-failed height=" + std::to_string(expected_height) + " hash=" +
               short_hash_hex(buffered.proposal.transition.transition_id()));
      // A finalized transition that fails full validation at its own height was forged.
      if (buffered.from_peer_id != 0 && running_) {
        score_peer_locked(buffered.from_peer_id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "buffered-transition-invalid");
      }
    }
    if (!applied) {
      log_line("sync-stall reason=buffered-transition-apply-failed peer_id=" + std::to_string(preferred_peer_id) +
               " height=" + std::to_string(expected_height) + " candidates=" + std::to_string(candidates.size()));
      break;
    }
    advanced = true;
  }
  return advanced;
}

bool Node::validate_frontier_proposal_locked(const FrontierProposal& proposal, std::string* error) const {
  if (!canonical_state_.has_value()) {
    if (error) *error = "missing-canonical-state";
    return false;
  }
  if (!finalized_identity_valid_for_frontier_runtime(finalized_height_, finalized_identity_)) {
    if (error) *error = "frontier-parent-identity-kind-mismatch";
    return false;
  }
  const auto& transition = proposal.transition;
  const auto finalized_transition_id = finalized_identity_.id;
  if (transition.height != finalized_height_ + 1) {
    if (error) *error = "frontier-height-mismatch";
    return false;
  }
  if (transition.prev_finalized_hash != finalized_transition_id) {
    if (error) *error = "frontier-prev-finalized-hash-mismatch";
    return false;
  }
  for (std::size_t i = 0; i < proposal.ordered_records.size(); ++i) {
    std::string ordered_record_error;
    if (!inspect_frontier_ordered_record_supported(proposal.ordered_records[i], i, nullptr, &ordered_record_error)) {
      if (error) *error = ordered_record_error;
      return false;
    }
  }
  if (auto expected = leader_for_height_round(transition.height, transition.round); !expected.has_value() ||
                                                                      *expected != transition.leader_pubkey) {
    if (error) *error = "invalid-proposer";
    return false;
  }
  for (std::size_t lane = 0; lane < finalis::INGRESS_LANE_COUNT; ++lane) {
    if (transition.next_vector.lane_max_seq[lane] < transition.prev_vector.lane_max_seq[lane]) {
      log_line("frontier-validation-vector-rewind transition=" + short_hash_hex(transition.transition_id()) +
               " lane=" + std::to_string(lane) + " prev=" +
               std::to_string(transition.prev_vector.lane_max_seq[lane]) + " next=" +
               std::to_string(transition.next_vector.lane_max_seq[lane]));
      if (error) *error = "frontier-vector-rewind";
      return false;
    }
  }
  consensus::CanonicalFrontierRecord certified_record{transition, proposal.ordered_records};
  consensus::FrontierExecutionResult recomputed;
  std::string validation_diagnostics;
  if (!consensus::verify_frontier_record_against_state(canonical_derivation_config_locked(), *canonical_state_,
                                                       certified_record, &recomputed, error,
                                                       &validation_diagnostics)) {
    if (error != nullptr && !validation_diagnostics.empty()) {
      if (!error->empty()) *error += " details=" + validation_diagnostics;
      else *error = "details=" + validation_diagnostics;
    }
    log_line("frontier-validation-failed transition=" + short_hash_hex(transition.transition_id()) + " range=(" +
             std::to_string(transition.prev_frontier + 1) + "," + std::to_string(transition.next_frontier) +
             "] detail=" + (error ? *error : std::string("unknown")));
    if (error && error->empty()) *error = "frontier-verification-failed";
    return false;
  }
  return true;
}

Node::CertifiedIngressStatus Node::certified_ingress_status_for_vote_locked(const FrontierProposal& proposal,
                                                                          std::string* detail) const {
  const auto& transition = proposal.transition;
  if (!canonical_state_.has_value()) {
    if (detail) *detail = "missing-canonical-state";
    return CertifiedIngressStatus::Invalid;
  }
  consensus::CanonicalFrontierRecord record;
  std::string error;
  if (!consensus::load_certified_frontier_record_from_storage(db_, transition, &record, &error)) {
    if (detail) *detail = error;
    const bool missing = error.rfind("frontier-storage-missing-lane-record", 0) == 0 ||
                         error.rfind("frontier-storage-missing-ingress-bytes", 0) == 0;
    return missing ? CertifiedIngressStatus::Missing : CertifiedIngressStatus::Invalid;
  }
  // Same certificate checks as finalization and replay (epoch, signatures, committee membership,
  // lane, sequence, prev lane root, tx hash), without executing the slice again.
  const auto vctx = special_validation_context_locked(transition.height);
  consensus::FrontierLaneRoots next_lane_roots{};
  std::vector<Bytes> certified_slice;
  if (!consensus::frontier_merge_certified_ingress(transition.prev_vector, transition.next_vector, record.lane_records,
                                                   canonical_state_->finalized_lane_roots, &next_lane_roots,
                                                   &certified_slice, &vctx, &error)) {
    if (detail) *detail = error;
    return CertifiedIngressStatus::Invalid;
  }
  if (certified_slice != proposal.ordered_records) {
    if (detail) *detail = "certified-ingress-slice-mismatch";
    return CertifiedIngressStatus::Invalid;
  }
  if (consensus::frontier_ingress_commitment(transition.prev_vector, transition.next_vector, next_lane_roots) !=
      transition.ingress_commitment) {
    if (detail) *detail = "certified-ingress-commitment-mismatch";
    return CertifiedIngressStatus::Invalid;
  }
  // A finalized transition with a wrong next_state_commitment would fail every later replay and
  // fast start, so no vote goes to one: apply the slice and compare (once per transition).
  const auto transition_id = transition.transition_id();
  if (!post_state_verified_transitions_.contains(transition_id)) {
    VerifiedNextState verified{canonical_state_->finalized_identity.id, transition_id, {}, {}};
    if (!consensus::apply_frontier_record(canonical_derivation_config_locked(), *canonical_state_, record,
                                          &verified.state, &error, &verified.accepted_txids)) {
      if (detail) *detail = error;
      return CertifiedIngressStatus::Invalid;
    }
    std::erase_if(post_state_verified_transitions_,
                  [&](const auto& entry) { return entry.second <= finalized_height_; });
    post_state_verified_transitions_[transition_id] = transition.height;
    verified_next_state_ = std::move(verified);
  }
  return CertifiedIngressStatus::Ready;
}

void Node::retry_deferred_certified_votes() {
  std::vector<std::pair<p2p::ProposeMsg, int>> ready;
  {
    std::lock_guard<std::mutex> lk(mu_);
    if (deferred_certified_votes_.empty()) return;
    const auto local_tips = local_ingress_lane_tips_locked();
    for (auto it = deferred_certified_votes_.begin(); it != deferred_certified_votes_.end();) {
      const auto& msg = it->second.first;
      if (msg.height != finalized_height_ + 1 || msg.round < current_round_) {
        it = deferred_certified_votes_.erase(it);
        continue;
      }
      // Cheap gate before re-handling: every lane must reach the proposal's next vector.
      const auto proposal = FrontierProposal::parse(msg.frontier_proposal_bytes);
      bool complete = proposal.has_value();
      if (proposal.has_value()) {
        for (std::size_t lane = 0; complete && lane < INGRESS_LANE_COUNT; ++lane) {
          complete = local_tips[lane] >= proposal->transition.next_vector.lane_max_seq[lane];  // NOLINT(bugprone-unchecked-optional-access): checked above
        }
      }
      if (!complete) {
        ++it;
        continue;
      }
      ready.push_back(std::move(it->second));
      it = deferred_certified_votes_.erase(it);
    }
  }
  for (const auto& [msg, peer_id] : ready) {
    log_line("proposal-certified-ingress-retry height=" + std::to_string(msg.height) +
             " round=" + std::to_string(msg.round) + " peer_id=" + std::to_string(peer_id));
    if (handle_propose_result(msg, false, peer_id, nullptr) == ProposeHandlingResult::Accepted) broadcast_propose(msg);
  }
}

bool Node::check_and_record_proposer_equivocation_locked(const FrontierTransition& transition) {
  constexpr std::uint64_t kObservedProposalRetentionDepth = 512;
  const std::uint64_t min_height_to_keep =
      finalized_height_ > kObservedProposalRetentionDepth ? (finalized_height_ - kObservedProposalRetentionDepth) : 0;
  for (auto it = observed_proposals_.begin(); it != observed_proposals_.end();) {
    if (std::get<0>(it->first) < min_height_to_keep) {
      it = observed_proposals_.erase(it);
    } else {
      ++it;
    }
  }
  const auto key = std::make_tuple(transition.height, transition.round, transition.leader_pubkey);
  const auto new_transition_id = transition.transition_id();
  auto it = observed_proposals_.find(key);
  if (it == observed_proposals_.end()) {
    observed_proposals_[key] = new_transition_id;
    return false;
  }
  const auto old_transition_id = it->second;
  if (old_transition_id == new_transition_id) return false;

  locally_observed_equivocators_.insert(transition.leader_pubkey);
  (void)db_.put_slashing_record(make_proposer_equivocation_record(transition.leader_pubkey, transition.height,
                                                                  transition.round, old_transition_id,
                                                                  new_transition_id, finalized_height_));
  log_line("proposer-equivocation-observed validator=" +
           hex_encode(Bytes(transition.leader_pubkey.begin(), transition.leader_pubkey.end())) +
           " height=" + std::to_string(transition.height) + " round=" + std::to_string(transition.round) +
           " block_a=" + hex_encode32(old_transition_id) + " block_b=" + hex_encode32(new_transition_id));
  return true;
}

bool Node::finalize_if_quorum(const Hash32& block_id, std::uint64_t height, std::uint32_t round) {
  auto proposal_it = candidate_frontier_proposals_.find(block_id);
  if (proposal_it == candidate_frontier_proposals_.end()) {
    const bool in_flight = requested_sync_artifacts_.find(block_id) != requested_sync_artifacts_.end();
    log_trace(std::string(in_flight ? "finalize-wait" : "finalize-skip") + " height=" + std::to_string(height) +
             " round=" + std::to_string(round) + " transition=" + short_hash_hex(block_id) + " reason=" +
             (in_flight ? "candidate-pending" : "missing-candidate"));
    return false;
  }
  // SAFETY (R1): a precommit quorum below the transition's own round finalizes nothing, as in the
  // derivation (verify_frontier_finality_certificate), which a restart replays.
  if (!consensus::vote_round_covers_transition(round, proposal_it->second.transition.round)) {
    log_trace("finalize-skip height=" + std::to_string(height) + " round=" + std::to_string(round) +
             " transition=" + short_hash_hex(block_id) + " reason=round-below-transition-round transition_round=" +
             std::to_string(proposal_it->second.transition.round));
    return false;
  }
  // LIVENESS: count votes before re-executing the transition below. That re-execution costs
  // hundreds of ms under mu_, and this runs for every accepted precommit and for every round from
  // the transition's round up when its body arrives. Doing it first stalled prevotes by seconds per
  // round in crash runs (proposal received, prevote 4-7 s later), so rounds timed out just before
  // their polka. Only a certain miss returns here: the count is the committee/dedup filter applied
  // below, so a quorum it lets through is still checked in full. The quorum-1 self-vote path signs
  // below and is left alone.
  if (canonical_state_.has_value()) {
    const auto committee = consensus::canonical_committee_for_height_round(canonical_derivation_config_locked(),
                                                                           *canonical_state_, height, round);
    if (!committee.empty()) {
      const std::size_t quorum = consensus::quorum_threshold(committee.size());
      const bool self_vote_path = quorum == 1 && committee.size() == 1 && committee.front() == local_key_.public_key;
      const std::set<PubKey32> members(committee.begin(), committee.end());
      const auto sigs = votes_.signatures_for(height, round, block_id);
      std::set<PubKey32> counted;
      for (const auto& s : sigs) {
        if (members.contains(s.validator_pubkey)) counted.insert(s.validator_pubkey);
      }
      if (!self_vote_path && counted.size() < quorum) {
        log_trace("finalize-skip height=" + std::to_string(height) + " round=" + std::to_string(round) +
                 " transition=" + short_hash_hex(block_id) + " reason=insufficient-votes votes=" +
                 std::to_string(counted.size()) + " quorum=" + std::to_string(quorum) +
                 " signers=" + signer_set_summary(sigs));
        return false;
      }
    }
  }
  FrontierProposal finalized_proposal = proposal_it->second;

  consensus::CanonicalFrontierRecord certified_record;
  std::string frontier_record_error;
  if (!consensus::load_certified_frontier_record_from_storage(db_, finalized_proposal.transition, &certified_record,
                                                              &frontier_record_error)) {
    log_trace("finalize-skip height=" + std::to_string(height) + " round=" + std::to_string(round) +
             " transition=" + short_hash_hex(block_id) + " reason=" + frontier_record_error);
    return false;
  }
  certified_record.ordered_records = finalized_proposal.ordered_records;

  if (!canonical_state_.has_value()) {
    log_trace("finalize-skip height=" + std::to_string(height) + " round=" + std::to_string(round) +
             " transition=" + short_hash_hex(block_id) + " reason=missing-canonical-state");
    return false;
  }
  consensus::FrontierExecutionResult recomputed;
  std::string validation_error;
  if (!consensus::verify_frontier_record_against_state(canonical_derivation_config_locked(), *canonical_state_,
                                                       certified_record, &recomputed, &validation_error)) {
    log_trace("finalize-skip height=" + std::to_string(height) + " round=" + std::to_string(round) +
             " transition=" + short_hash_hex(block_id) + " reason=" + validation_error);
    return false;
  }
  // The committee that precommitted in `round`, which can follow the transition's own round.
  const auto expected_committee = consensus::canonical_committee_for_height_round(
      canonical_derivation_config_locked(), *canonical_state_, height, round);
  if (expected_committee.empty()) {
    log_trace("finalize-skip height=" + std::to_string(height) + " round=" + std::to_string(round) +
             " transition=" + short_hash_hex(block_id) + " reason=empty-effective-committee");
    return false;
  }
  const std::size_t expected_quorum = consensus::quorum_threshold(expected_committee.size());
  auto sigs = votes_.signatures_for(height, round, block_id);
  std::set<PubKey32> committee_set(expected_committee.begin(), expected_committee.end());
  // The quorum-1 self-vote below signs without going through can_vote_for_frontier_locked, so the
  // abstention must be enforced here as well.
  if (sigs.empty() && expected_quorum == 1 && expected_committee.size() == 1 &&
      expected_committee.front() == local_key_.public_key && !abstaining_at_height_locked(height)) {
    // No prevote came first, so under the block interval rule check its drift bound (D6) here.
    const auto timestamp = finalized_proposal.transition.timestamp;
    if (consensus::block_interval_rule_active(cfg_.network, *canonical_state_) &&
        timestamp > now_unix() + consensus::kMaxTransitionTimestampDriftS) {
      log_line("finalize-skip height=" + std::to_string(height) + " round=" + std::to_string(round) +
               " transition=" + short_hash_hex(block_id) + " reason=timestamp-in-future");
      return false;
    }
    if (auto sig = sign_consensus_locked(vote_signing_message(consensus_domain_, height, round, block_id));
        sig.has_value()) {
      const Vote local_vote{height, round, block_id, local_key_.public_key, *sig};
      // INVARIANT: this is the other insertion path into votes_ (see the matching comment
      // at votes_.add_vote in handle_vote_result). Trusted without a separate verify step
      // because it is signed with our own private key right above, not attacker-supplied.
      const auto tr = votes_.add_vote(local_vote);
      if (tr.accepted || tr.duplicate) {
        sigs = votes_.signatures_for(height, round, block_id);
        log_line("finalize-quorum1-local-self-vote height=" + std::to_string(height) +
                 " round=" + std::to_string(round) + " transition=" + short_hash_hex(block_id));
      }
    } else {
      log_trace("finalize-skip height=" + std::to_string(height) + " round=" + std::to_string(round) +
               " transition=" + short_hash_hex(block_id) + " reason=local-vote-sign-failed");
    }
  }
  if (sigs.size() < expected_quorum) {
    std::ostringstream oss;
    oss << "finalize-skip height=" << height << " round=" << round << " transition=" << short_hash_hex(block_id)
        << " reason=insufficient-votes votes=" << sigs.size() << " quorum=" << expected_quorum
        << " signers=" << signer_set_summary(sigs);
    if (debug_finality_logs_enabled()) {
      oss << " committee_size=" << expected_committee.size();
      if (auto proposer = leader_for_height_round(height, round); proposer.has_value()) {
        oss << " proposer=" << short_pub_hex(*proposer);
      }
    }
    log_line(oss.str());
    return false;
  }

  // sigs (above) == votes_.signatures_for(height, round, block_id): every entry already
  // passed crypto::ed25519_verify in handle_vote_result (or is our own self-signed vote,
  // see the branch above) before it was accepted into votes_. No need to re-verify a third
  // time here -- just the committee-membership/dedup filter.
  std::set<PubKey32> seen;
  std::vector<FinalitySig> filtered;
  for (const auto& s : sigs) {
    if (committee_set.find(s.validator_pubkey) == committee_set.end()) continue;
    if (!seen.insert(s.validator_pubkey).second) continue;
    filtered.push_back(s);
  }
  if (filtered.size() < expected_quorum) {
    log_trace("finalize-skip height=" + std::to_string(height) + " round=" + std::to_string(round) +
             " transition=" + short_hash_hex(block_id) + " reason=insufficient-valid-signatures valid=" +
             std::to_string(filtered.size()) + " quorum=" + std::to_string(expected_quorum));
    return false;
  }
  const auto canonical_sigs = canonicalize_finality_signatures_locked(filtered, expected_quorum);

  std::string apply_error;
  if (!apply_finalized_frontier_effects_locked(certified_record, round, canonical_sigs, false, &expected_committee,
                                               &apply_error)) {
    log_trace("finalize-skip height=" + std::to_string(height) + " round=" + std::to_string(round) +
             " transition=" + short_hash_hex(block_id) + " reason=apply-failed" +
             (apply_error.empty() ? std::string() : " detail=" + apply_error));
    return false;
  }

  const FinalityCertificate cert =
      make_finality_certificate(height, round, block_id, expected_quorum, expected_committee, canonical_sigs);
  // mu_ is held here; the sends happen in flush_pending_finalized_broadcasts().
  last_broadcast_finalized_frontier_ = finalized_proposal;
  last_broadcast_finality_certificate_ = cert;
  pending_finalized_broadcasts_.emplace_back(std::move(finalized_proposal), cert);
  pending_finalized_tip_broadcast_ = true;
  return true;
}

std::optional<FrontierProposal> Node::build_frontier_transition_locked(std::uint64_t height, std::uint32_t round) {
  if (!canonical_state_.has_value()) {
    last_test_hook_error_ = "missing-canonical-state";
    return std::nullopt;
  }
  if (canonical_state_->finalized_frontier != canonical_state_->finalized_frontier_vector.total_count()) {
    std::string repair_error;
    log_line("finalized-state-invariant-violation source=frontier-build-runtime-cursor-mismatch height=" +
             std::to_string(height) + " finalized_frontier=" + std::to_string(canonical_state_->finalized_frontier) +
             " vector_total=" + std::to_string(canonical_state_->finalized_frontier_vector.total_count()));
    if (!refresh_runtime_from_frontier_storage_locked("frontier-build-runtime-cursor-mismatch", &repair_error)) {
      last_test_hook_error_ = "frontier-build-runtime-refresh-failed:" + repair_error;
      return std::nullopt;
    }
    if (!canonical_state_.has_value() ||
        canonical_state_->finalized_frontier != canonical_state_->finalized_frontier_vector.total_count()) {
      last_test_hook_error_ = "frontier-build-runtime-cursor-mismatch-persisted";
      return std::nullopt;
    }
  }
  if (!finalized_identity_valid_for_frontier_runtime(finalized_height_, finalized_identity_)) {
    last_test_hook_error_ = "frontier-parent-identity-kind-mismatch";
    return std::nullopt;
  }
  (void)ensure_settlement_onboarding_scores_loaded_locked(height);

  for (int attempt = 0; attempt < 2; ++attempt) {
    FrontierBuildSelection selection;
    selection.next_vector = canonical_state_->finalized_frontier_vector;
    std::array<std::uint64_t, finalis::INGRESS_LANE_COUNT> lane_tips{};
    std::uint64_t max_delta = 0;
    for (std::size_t lane = 0; lane < finalis::INGRESS_LANE_COUNT; ++lane) {
      if (auto state = db_.get_lane_state(static_cast<std::uint32_t>(lane)); state.has_value()) {
        lane_tips[lane] = state->max_seq;
      } else {
        lane_tips[lane] = 0;
      }
      if (lane_tips[lane] < canonical_state_->finalized_frontier_vector.lane_max_seq[lane]) {
        last_test_hook_error_ = "frontier-build-lane-tip-rewind lane=" + std::to_string(lane);
        return std::nullopt;
      }
      max_delta = std::max(max_delta, lane_tips[lane] - canonical_state_->finalized_frontier_vector.lane_max_seq[lane]);
    }

    std::array<Hash32, finalis::INGRESS_LANE_COUNT> expected_lane_roots = canonical_state_->finalized_lane_roots;
    std::array<bool, finalis::INGRESS_LANE_COUNT> lane_blocked{};
    std::size_t total_bytes = 0;
    std::uint64_t total_verify_weight = 0;
    std::size_t timed_records = 0;  // executor cap: a timed record past it would be rejected (and lost)
    bool capped = false;
    for (std::uint64_t r = 1; r <= max_delta && !capped; ++r) {
      for (std::size_t lane = 0; lane < finalis::INGRESS_LANE_COUNT; ++lane) {
        if (lane_blocked[lane]) continue;
        const auto seq = canonical_state_->finalized_frontier_vector.lane_max_seq[lane] + r;
        if (seq > lane_tips[lane]) continue;
        if (quarantined_ingress_records_.contains({static_cast<std::uint32_t>(lane), seq})) {
          lane_blocked[lane] = true;
          continue;
        }
        consensus::CertifiedIngressRecord ingress;
        std::string ingress_error;
        if (!load_certified_ingress_record_from_db(db_, static_cast<std::uint32_t>(lane), seq, &ingress, &ingress_error)) {
          last_test_hook_error_ = "frontier-build-ingress-load-failed:" + ingress_error;
          log_line("frontier-build-failed height=" + std::to_string(height) + " round=" + std::to_string(round) +
                   " lane=" + std::to_string(lane) + " seq=" + std::to_string(seq) +
                   " reason=" + ingress_error);
          return std::nullopt;
        }
        // A record certified in an earlier certifier term can never be finalized: end the lane here
        // rather than fail the whole build (drop_stale_unfinalized_ingress_locked clears it).
        if (ingress.certificate.epoch != ingress_term_start(height)) {
          log_line("frontier-build-lane-stale-epoch height=" + std::to_string(height) + " lane=" +
                   std::to_string(lane) + " seq=" + std::to_string(seq) +
                   " cert_epoch=" + std::to_string(ingress.certificate.epoch));
          lane_blocked[lane] = true;
          continue;
        }
        if (ingress.certificate.prev_lane_root != expected_lane_roots[lane]) {
          quarantined_ingress_records_.insert({static_cast<std::uint32_t>(lane), seq});
          log_line("frontier-ingress-quarantine lane=" + std::to_string(lane) + " seq=" + std::to_string(seq) +
                   " reason=prev-root-mismatch expected_prev_root=" + short_hash_hex(expected_lane_roots[lane]) +
                   " provided_prev_root=" + short_hash_hex(ingress.certificate.prev_lane_root));
          lane_blocked[lane] = true;
          continue;
        }
        std::string ordered_record_error;
        if (!inspect_frontier_ordered_record_supported(ingress.tx_bytes, selection.ordered_records.size(), nullptr,
                                                       &ordered_record_error)) {
          last_test_hook_error_ = "frontier-build-ordered-record-invalid:" + ordered_record_error;
          log_line("frontier-build-failed height=" + std::to_string(height) + " round=" + std::to_string(round) +
                   " lane=" + std::to_string(lane) + " seq=" + std::to_string(seq) +
                   " reason=" + ordered_record_error);
          return std::nullopt;
        }
        if (const auto identity = consensus::ingress_record_identity(ingress.tx_bytes); identity && identity->timed) {
          if (timed_records >= consensus::kMaxTimedTxPerBlock) {
            lane_blocked[lane] = true;  // the lane resumes here in the next block
            continue;
          }
          ++timed_records;
        }
        const auto record_verify_weight = consensus::ordered_record_confidential_verify_weight(ingress.tx_bytes);
        if (selection.ordered_records.size() >= consensus::kMaxFrontierSliceRecords ||
            total_bytes + ingress.tx_bytes.size() > consensus::kMaxFrontierSliceBytes ||
            total_verify_weight + record_verify_weight > confidential_policy_.max_block_confidential_verify_weight) {
          capped = true;
          break;
        }
        total_verify_weight += record_verify_weight;
        selection.next_vector.lane_max_seq[lane] = seq;
        selection.lane_records[lane].push_back(ingress);
        selection.ordered_records.push_back(ingress.tx_bytes);
        total_bytes += ingress.tx_bytes.size();
        expected_lane_roots[lane] = consensus::compute_lane_root_append(expected_lane_roots[lane], ingress.certificate.tx_hash);
      }
    }

  SpecialValidationContext vctx = special_validation_context_locked(height);
    // The parent's time signature, before execution: settling the escrows due now opens them with it.
    const auto prev_time_signature = prev_time_signature_for_next_height_locked();
    if (!prev_time_signature.has_value()) {
      last_test_hook_error_ = "frontier-build-time-signature-unavailable";
      return std::nullopt;
    }
    // Long-lock openings this block carries (optional: never waited for).
    const auto long_time_signatures = long_time_signatures_for_next_height_locked();
    const auto timed = consensus::timed_execution_context_for(canonical_derivation_config_locked(), *canonical_state_,
                                                              height, *prev_time_signature, &long_time_signatures);

    consensus::FrontierExecutionResult result;
    std::string validation_error;
    const auto parent_tree = consensus::utxo_tree_for(*canonical_state_);
    if (!consensus::execute_frontier_lane_prefix(canonical_state_->utxos, canonical_state_->confidential_pool_value,
                                                 canonical_state_->finalized_frontier_vector,
                                                 selection.next_vector, selection.lane_records,
                                                 canonical_state_->finalized_lane_roots, &vctx, &result, &validation_error,
                                                 /*compute_next_state_root=*/false, &parent_tree, &timed)) {
      if (attempt == 0 &&
          (validation_error.find("frontier-certified-ingress-prev-root-mismatch") != std::string::npos ||
           validation_error.find("frontier-certified-ingress-prev-root-state-mismatch") != std::string::npos)) {
        if (auto lane_seq = parse_lane_seq_from_error(validation_error); lane_seq.has_value()) {
          quarantined_ingress_records_.insert(*lane_seq);
          log_line("frontier-ingress-quarantine lane=" + std::to_string(lane_seq->first) +
                   " seq=" + std::to_string(lane_seq->second) +
                   " reason=execution-prev-root-mismatch retry=1 detail=" + validation_error);
          continue;
        }
      }
      last_test_hook_error_ = "frontier-build-execution-failed:" + validation_error;
      return std::nullopt;
    }
    const auto prev_finality = prev_finality_record_for_next_height_locked();
    // Wall clock; populate raises it to the earliest valid timestamp when the clock is behind that.
    result.transition.timestamp = now_unix();
    if (!consensus::populate_frontier_transition_metadata(canonical_derivation_config_locked(), *canonical_state_, height, round,
                                                          local_key_.public_key, prev_finality.round,
                                                          prev_finality.signers, *prev_time_signature,
                                                          result.accepted_fee_units,
                                                          result.next_utxos, &result.transition, &validation_error,
                                                          result.has_next_utxo_tree ? &result.next_utxo_tree : nullptr)) {
      last_test_hook_error_ = "frontier-build-metadata-failed:" + validation_error;
      return std::nullopt;
    }
    const auto vrf_proof =
        vrf_prove_consensus_locked(consensus::leader_vrf_alpha(canonical_state_->finalized_randomness, height));
    if (!vrf_proof) {
      last_test_hook_error_ = "frontier-build-vrf-failed";
      return std::nullopt;
    }
    result.transition.leader_vrf_proof = *vrf_proof;
    // Last: the post-state depends on the VRF output (finalized randomness) and on every field above.
    if (!consensus::derive_frontier_next_state_commitment(
            canonical_derivation_config_locked(), *canonical_state_,
            consensus::CanonicalFrontierRecord{result.transition, selection.lane_records},
            &result.transition.next_state_commitment, &validation_error)) {
      last_test_hook_error_ = "frontier-build-post-state-failed:" + validation_error;
      log_line("frontier-build-failed height=" + std::to_string(height) + " round=" + std::to_string(round) +
               " reason=post-state:" + validation_error);
      return std::nullopt;
    }
    if (height == finalized_height_ + 1) {
      log_trace("frontier-build-summary height=" + std::to_string(height) + " round=" + std::to_string(round) +
               " transition=" + short_hash_hex(result.transition.transition_id()) +
               " settlement_commitment=" + short_hash_hex(result.transition.settlement_commitment) +
               " settlement_payload_hash=" + short_hash_hex(crypto::sha256(result.transition.settlement.serialize())) +
               " tx_count=" + std::to_string(result.accepted_txs.size()));
    }
    last_test_hook_error_.clear();
    return FrontierProposal{result.transition, selection.ordered_records};
  }
  last_test_hook_error_ = "frontier-build-execution-failed:quarantine-retry-exhausted";
  return std::nullopt;
}

void Node::prune_caches_locked(std::uint64_t height, std::uint32_t round) {
  const auto now = now_ms();
  for (auto it = proposed_in_round_.begin(); it != proposed_in_round_.end();) {
    if (it->first.first < height || (it->first.first == height && it->first.second + kProposalRoundWindow < round)) {
      it = proposed_in_round_.erase(it);
    } else {
      ++it;
    }
  }
  for (auto it = logged_committee_rounds_.begin(); it != logged_committee_rounds_.end();) {
    if (it->first < height || (it->first == height && it->second + kProposalRoundWindow < round)) {
      it = logged_committee_rounds_.erase(it);
    } else {
      ++it;
    }
  }
  for (auto it = seen_timeout_vote_messages_ms_.begin(); it != seen_timeout_vote_messages_ms_.end();) {
    const bool stale = (it->second + kTimeoutVoteMessageDedupTtlMs) < now;
    const bool old_height = std::get<0>(it->first) + 2 < height;
    if (stale || old_height || seen_timeout_vote_messages_ms_.size() > kMaxSeenTimeoutVoteMessages) {
      it = seen_timeout_vote_messages_ms_.erase(it);
    } else {
      ++it;
    }
  }
  for (auto it = timeout_vote_soft_reject_log_counts_.begin(); it != timeout_vote_soft_reject_log_counts_.end();) {
    const bool old_height = std::get<0>(it->first) + 2 < height;
    const bool old_round = std::get<0>(it->first) == height && (std::get<1>(it->first) + kProposalRoundWindow) < round;
    if (old_height || old_round) {
      it = timeout_vote_soft_reject_log_counts_.erase(it);
    } else {
      ++it;
    }
  }
}

}  // namespace finalis::node
