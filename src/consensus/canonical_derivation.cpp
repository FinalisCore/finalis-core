// SPDX-License-Identifier: MIT

#include "consensus/canonical_derivation.hpp"

#include <algorithm>
#include <limits>
#include <map>
#include <set>
#include <sstream>

#include "common/address.hpp"
#include "codec/bytes.hpp"
#include "common/wide_arith.hpp"
#include "consensus/committee_schedule.hpp"
#include "consensus/epoch_tickets.hpp"
#include "consensus/finalized_committee.hpp"
#include "consensus/ingress.hpp"
#include "consensus/monetary.hpp"
#include "consensus/randomness.hpp"
#include "consensus/state_commitment.hpp"
#include "consensus/votes.hpp"
#include "crypto/ed25519.hpp"
#include "crypto/hash.hpp"
#include "crypto/vrf.hpp"
#include "crypto/smt.hpp"
#include "common/merkle.hpp"
#include "utxo/validate.hpp"

namespace finalis::consensus {
namespace {

constexpr std::uint64_t kAdaptiveMinBondFloor = 150ULL * BASE_UNITS_PER_COIN;
// Committee eligibility never asks more than the lowest bond any registration ever required (the
// registration minimum's 150 FLS floor), so no validator that joined legally is ever shut out later.
constexpr std::uint64_t kAdaptiveMinBondCeiling = kAdaptiveMinBondFloor;
constexpr std::uint64_t kAdaptiveMinBondBase = 150ULL * BASE_UNITS_PER_COIN;

// Value of the burn (SCBURN) outputs of accepted transactions.
std::uint64_t burned_output_units(const std::vector<AnyTx>& txs) {
  std::uint64_t total = 0;
  for (const auto& tx : txs) {
    if (const auto* v1 = std::get_if<Tx>(&tx)) {
      for (const auto& out : v1->outputs) {
        if (is_burn_script(out.script_pubkey, nullptr)) total += out.value;
      }
    } else {
      for (const auto& out : std::get<TxV2>(tx).outputs) {
        if (out.kind != TxOutputKind::Transparent) continue;
        const auto& t = std::get<TransparentTxOutV2>(out.body);
        if (is_burn_script(t.script_pubkey, nullptr)) total += t.value;
      }
    }
  }
  return total;
}

inline bool deferred_exit_fork_active(const NetworkConfig& network, std::uint64_t height) {
  return height >= network.deferred_exit_activation_height;
}

bool finalized_identity_valid_for_frontier_parent(const CanonicalDerivedState& prev) {
  if (prev.finalized_identity.is_transition()) return true;
  return prev.finalized_height == 0 && prev.finalized_identity.is_genesis();
}

struct DeterministicEpochRewardInputs {
  std::map<PubKey32, std::uint64_t> reward_score_units;
  std::map<PubKey32, std::uint64_t> expected_participation_units;
  std::map<PubKey32, std::uint64_t> observed_participation_units;
};

std::map<PubKey32, std::uint64_t> availability_operator_bonds(const ValidatorRegistry& validators) {
  std::map<PubKey32, std::uint64_t> operator_bonds;
  for (const auto& [validator_pubkey, info] : validators.all()) {
    operator_bonds[canonical_operator_id(validator_pubkey, info)] += info.bonded_amount;
  }
  return operator_bonds;
}

void refresh_availability_operator_state(const CanonicalDerivationConfig& cfg, const Hash32& finalized_randomness,
                                         const ValidatorRegistry& validators, bool advance_epoch,
                                         availability::AvailabilityPersistentState* state) {
  if (!state) return;
  const auto operator_bonds = availability_operator_bonds(validators);
  availability::refresh_live_availability_state(finalized_randomness, operator_bonds, advance_epoch, state, cfg.availability,
                                                cfg.network.availability_recovery_activation_height);
}

void advance_availability_epoch(const CanonicalDerivationConfig& cfg, const Hash32& finalized_randomness,
                                const ValidatorRegistry& validators, std::uint64_t epoch,
                                availability::AvailabilityPersistentState* state) {
  if (!state) return;
  const auto operator_bonds = availability_operator_bonds(validators);
  availability::advance_live_availability_epoch(finalized_randomness, operator_bonds, epoch, state, cfg.availability,
                                                cfg.network.availability_recovery_activation_height);
}

void update_availability_from_frontier(const CanonicalDerivationConfig& cfg, const CanonicalFrontierRecord& record,
                                       availability::AvailabilityPersistentState* state) {
  if (!state) return;
  const auto retained = availability::build_retained_prefix_payloads_from_lane_records(
      record.lane_records, record.transition.height, cfg.availability.audit_chunk_size);
  if (retained.empty()) return;
  std::map<Hash32, availability::RetainedPrefix> merged;
  for (const auto& prefix : state->retained_prefixes) merged[prefix.prefix_id] = prefix;
  for (const auto& payload : retained) merged[payload.prefix.prefix_id] = payload.prefix;
  state->retained_prefixes.clear();
  state->retained_prefixes.reserve(merged.size());
  for (const auto& [_, prefix] : merged) state->retained_prefixes.push_back(prefix);
  availability::normalize_availability_persistent_state(state);
}

struct AvailabilityCommitteeDecision {
  storage::FinalizedCommitteeDerivationMode mode{storage::FinalizedCommitteeDerivationMode::NORMAL};
  storage::FinalizedCommitteeFallbackReason fallback_reason{storage::FinalizedCommitteeFallbackReason::NONE};
  std::uint64_t eligible_operator_count{0};
  std::uint64_t min_eligible_operators{0};
  std::uint64_t effective_committee_size{0};
  AdaptiveCheckpointParameters adaptive{};
};


std::optional<storage::FinalizedCommitteeCheckpoint> previous_checkpoint_for_epoch(
    const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state, std::uint64_t epoch_start_height) {
  const auto epoch_blocks = std::max<std::uint64_t>(1, cfg.network.committee_epoch_blocks);
  if (epoch_start_height <= epoch_blocks) return std::nullopt;
  const auto previous_epoch_start = epoch_start_height - epoch_blocks;
  auto it = state.finalized_committee_checkpoints.find(previous_epoch_start);
  if (it == state.finalized_committee_checkpoints.end()) return std::nullopt;
  return it->second;
}

AvailabilityCommitteeDecision decide_availability_committee_mode(
    const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state, std::uint64_t epoch_start_height,
    const availability::AvailabilityPersistentState& availability_state, const UpgradeRecords* upgrades) {
  AvailabilityCommitteeDecision decision;
  const auto previous_checkpoint = previous_checkpoint_for_epoch(cfg, state, epoch_start_height);
  const auto prior_adaptive = adaptive_checkpoint_parameters_from_metadata(previous_checkpoint);
  const auto qualified_cfg = availability_config_with_min_bond(cfg.availability, prior_adaptive.min_bond);
  decision.adaptive.qualified_depth = qualified_depth_at_checkpoint(state.validators, epoch_start_height, prior_adaptive.min_bond,
                                                                    availability_state, qualified_cfg, upgrades);
  decision.adaptive = derive_adaptive_checkpoint_parameters(previous_checkpoint, decision.adaptive.qualified_depth);
  if (bootstrap_availability_grace_active(state.validators, epoch_start_height)) {
    decision.adaptive.target_committee_size = 1;
    decision.adaptive.min_eligible_operators = 1;
    decision.adaptive.min_bond = genesis_validator_bond_amount();
    decision.adaptive.qualified_depth = std::max<std::uint64_t>(1, decision.adaptive.qualified_depth);
    decision.adaptive.target_expand_streak = 0;
    decision.adaptive.target_contract_streak = 0;
  }
  decision.eligible_operator_count =
      count_eligible_operators_at_checkpoint(state.validators, epoch_start_height, availability_state,
                                             availability_config_with_min_bond(cfg.availability, decision.adaptive.min_bond),
                                             upgrades);
  decision.min_eligible_operators = decision.adaptive.min_eligible_operators;
  // Spec §11: committee = min(K, len(C)). FALLBACK must not shrink K to the
  // availability-eligible count; len(C) is applied by the callers' take.
  decision.effective_committee_size = std::max<std::uint64_t>(1, decision.adaptive.target_committee_size);
  if (decision.min_eligible_operators == 0) return decision;

  if (decision.eligible_operator_count < decision.min_eligible_operators) {
    decision.mode = storage::FinalizedCommitteeDerivationMode::FALLBACK;
    decision.fallback_reason = storage::FinalizedCommitteeFallbackReason::INSUFFICIENT_ELIGIBLE_OPERATORS;
    return decision;
  }

  const auto previous_mode =
      previous_checkpoint.has_value() ? std::optional<storage::FinalizedCommitteeDerivationMode>(previous_checkpoint->derivation_mode)
                                      : std::nullopt;
  const std::uint64_t recovery_threshold = fallback_recovery_threshold(decision.min_eligible_operators);
  if (previous_mode == storage::FinalizedCommitteeDerivationMode::FALLBACK &&
      decision.eligible_operator_count < recovery_threshold) {
    decision.mode = storage::FinalizedCommitteeDerivationMode::FALLBACK;
    decision.fallback_reason = storage::FinalizedCommitteeFallbackReason::HYSTERESIS_RECOVERY_PENDING;
  }
  return decision;
}

std::vector<FinalitySig> canonicalize_finality_signatures(const std::vector<FinalitySig>& signatures, std::size_t quorum) {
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

bool verify_frontier_finality_certificate_against_state(const CanonicalDerivationConfig& cfg,
                                                        const CanonicalDerivedState& prev,
                                                        const FrontierTransition& transition,
                                                        const FinalityCertificate& cert,
                                                        std::string* error) {
  if (cert.height != transition.height) {
    if (error) *error = "certificate-height-mismatch";
    return false;
  }
  // A transition re-proposed as the valid value can be precommitted in a later round.
  if (!vote_round_covers_transition(cert.round, transition.round)) {
    if (error) *error = "certificate-round-mismatch";
    return false;
  }
  if (cert.frontier_transition_id != transition.transition_id()) {
    if (error) *error = "certificate-transition-id-mismatch";
    return false;
  }
  const auto committee = canonical_committee_for_height_round(cfg, prev, transition.height, cert.round);
  if (committee.empty()) {
    if (error) *error = "missing-canonical-committee";
    return false;
  }
  if (cert.committee_members != committee) {
    if (error) *error = "certificate-committee-mismatch";
    return false;
  }
  const auto& effective_committee = committee;
  std::set<PubKey32> committee_set(effective_committee.begin(), effective_committee.end());
  if (committee_set.size() != effective_committee.size()) {
    if (error) *error = "certificate-committee-duplicates";
    return false;
  }
  const std::size_t quorum = quorum_threshold(effective_committee.size());
  const auto msg = vote_signing_message(consensus_chain_domain(cfg.network, cfg.chain_id), cert.height, cert.round,
                                        cert.frontier_transition_id);
  std::set<PubKey32> seen;
  std::vector<FinalitySig> valid;
  for (const auto& sig : cert.signatures) {
    if (committee_set.find(sig.validator_pubkey) == committee_set.end()) continue;
    if (!seen.insert(sig.validator_pubkey).second) continue;
    if (!crypto::ed25519_verify(msg, sig.signature, sig.validator_pubkey)) continue;
    valid.push_back(sig);
  }
  const auto canonical = canonicalize_finality_signatures(valid, quorum);
  if (canonical.size() < quorum) {
    if (error) *error = "certificate-insufficient-valid-signatures";
    return false;
  }
  return true;
}

Hash32 canonical_finality_certificate_hash_impl(const FinalityCertificate& cert) {
  const auto canonical_signatures =
      canonicalize_finality_signatures(cert.signatures, std::numeric_limits<std::size_t>::max());
  codec::ByteWriter w;
  w.bytes(Bytes{'F', 'I', 'N', 'A', 'L', 'I', 'S', '_', 'F', 'I', 'N', 'A', 'L', 'I', 'T', 'Y',
                '_', 'C', 'E', 'R', 'T', '_', 'V', '1'});
  w.u64le(cert.height);
  w.u32le(cert.round);
  w.bytes_fixed(cert.frontier_transition_id);
  w.varint(cert.committee_members.size());
  for (const auto& member : cert.committee_members) w.bytes_fixed(member);
  w.varint(canonical_signatures.size());
  for (const auto& sig : canonical_signatures) {
    w.bytes_fixed(sig.validator_pubkey);
    w.bytes_fixed(sig.signature);
  }
  return crypto::sha256d(w.data());
}

std::optional<std::uint64_t> settlement_epoch_for_height(const CanonicalDerivationConfig& cfg, std::uint64_t height) {
  const auto epoch_blocks = std::max<std::uint64_t>(1, cfg.network.committee_epoch_blocks);
  const auto epoch_start = committee_epoch_start(height, epoch_blocks);
  if (height != epoch_start || epoch_start <= 1 || epoch_start <= epoch_blocks) return std::nullopt;
  return epoch_start - epoch_blocks;
}

std::map<PubKey32, std::uint64_t> checkpoint_onboarding_scores(
    const std::map<std::uint64_t, storage::FinalizedCommitteeCheckpoint>& checkpoints,
    std::uint64_t epoch_start, std::uint64_t epoch_blocks) {
  std::map<PubKey32, std::uint64_t> out;
  // Primary source: boundary checkpoint at the next epoch start (the block
  // height where settlement is applied). Fallback to the settlement epoch
  // checkpoint for compatibility with historical snapshots.
  const auto boundary_epoch_start = epoch_start + std::max<std::uint64_t>(1, epoch_blocks);
  auto it = checkpoints.find(boundary_epoch_start);
  if (it == checkpoints.end()) it = checkpoints.find(epoch_start);
  if (it == checkpoints.end()) return out;
  for (const auto& member : it->second.ordered_members) out[member] = 1;
  return out;
}

// Post-cap reserve subsidy for closing `reward_state` at settlement height
// `height`, given the reserve balance *before* that epoch's accrual is credited.
// Single source for the settlement payout (derive_frontier_settlement_from_state,
// pre-block state) and the reserve debit (mark_epoch_reward_settled_for_height,
// unmodified copy of that state), so the units paid always equal the units debited.
std::uint64_t epoch_reserve_subsidy_units(const CanonicalDerivationConfig& cfg, std::uint64_t height,
                                          const storage::EpochRewardSettlementState& reward_state,
                                          std::uint64_t reserve_balance_before_accrual) {
  (void)cfg;
  return reserve_payout_units(height, reserve_balance_before_accrual + reward_state.reserve_accrual_units);
}

FrontierSettlement derive_frontier_settlement_from_state(const CanonicalDerivationConfig& cfg,
                                                         const CanonicalDerivedState& prev, std::uint64_t height,
                                                         const PubKey32& leader_pubkey,
                                                         std::uint64_t accepted_fee_units) {
  FrontierSettlement settlement;
  settlement.current_fees = accepted_fee_units;

  std::map<PubKey32, std::uint64_t> settlement_scores;
  std::map<PubKey32, std::uint64_t> onboarding_scores;
  std::uint64_t settlement_rewards = 0;
  std::uint64_t settled_epoch_fees = 0;
  std::uint64_t reserve_subsidy = 0;
  if (auto settlement_epoch = settlement_epoch_for_height(cfg, height); settlement_epoch.has_value()) {
    settlement.settlement_epoch_start = *settlement_epoch;
    auto it = prev.epoch_reward_states.find(*settlement_epoch);
    if (it != prev.epoch_reward_states.end() && !it->second.settled) {
      settlement_rewards = it->second.total_reward_units;
      // Validators' half of the epoch's fees; the other half goes to the reserve at settlement.
      settled_epoch_fees = it->second.fee_pool_units - fee_reserve_share_units(it->second.fee_pool_units);
      // Computed here from the pre-block state, not read back: the stored field
      // is only filled when this same settlement is applied.
      reserve_subsidy = epoch_reserve_subsidy_units(cfg, height, it->second, prev.protocol_reserve_balance_units);
      settlement_scores = it->second.reward_score_units;
      const auto checkpoint_scores =
          checkpoint_onboarding_scores(prev.finalized_committee_checkpoints, *settlement_epoch,
                                       cfg.network.committee_epoch_blocks);
      // Canonical settlement must not depend on mutable runtime ticket replay
      // residue. Restrict onboarding payout inputs to finalized checkpoint
      // membership only; if no checkpoint is available, onboarding payout is
      // deterministically omitted for this settlement.
      onboarding_scores = checkpoint_scores;
      const auto& econ = active_economics_policy(cfg.network, height);
      const auto threshold_bps = econ.participation_threshold_bps;
      for (auto& [pub, score] : settlement_scores) {
        const auto expected_it = it->second.expected_participation_units.find(pub);
        const auto observed_it = it->second.observed_participation_units.find(pub);
        const std::uint64_t expected =
            expected_it == it->second.expected_participation_units.end() ? 0 : expected_it->second;
        const std::uint64_t observed =
            observed_it == it->second.observed_participation_units.end() ? 0 : observed_it->second;
        const std::uint32_t participation_bps =
            expected == 0
                ? 10'000U
                : static_cast<std::uint32_t>(wide::mul_div_u64(std::min(observed, expected), 10'000ULL, expected));
        score = apply_participation_penalty_bps(score, participation_bps, threshold_bps);
      }
    }
  }

  // Frontier transition identity must remain stable across justified round
  // re-proposals of the same ordered ingress slice. Current-block fees are
  // therefore accounted but not paid into the transition settlement outputs.
  // This keeps the live payload independent of the round leader.
  const auto payout =
      compute_epoch_settlement_payout(settlement_rewards, settled_epoch_fees, reserve_subsidy, leader_pubkey,
                      settlement_scores, onboarding_scores);
  settlement.settled_epoch_fees = payout.settled_epoch_fees;
  settlement.settled_epoch_rewards = payout.settled_epoch_rewards;
  settlement.reserve_subsidy_units = payout.reserve_subsidy_units;
  settlement.total = payout.total;
  settlement.outputs = payout.outputs;
  return settlement;
}

void apply_frontier_settlement_to_utxos(const FrontierTransition& transition, UtxoSetV2* utxos) {
  if (!utxos) return;
  const auto settlement_txid = frontier_settlement_txid(transition);
  for (std::uint32_t out_index = 0; out_index < transition.settlement.outputs.size(); ++out_index) {
    const auto& [pub, units] = transition.settlement.outputs[out_index];
    const auto pkh = crypto::h160(Bytes(pub.begin(), pub.end()));
    (*utxos)[OutPoint{settlement_txid, out_index}] =
        UtxoEntryV2{TxOut{units, address::p2pkh_script_pubkey(pkh)}};
  }
}

std::size_t active_operator_count_for_height(const ValidatorRegistry& validators, std::uint64_t height) {
  std::set<PubKey32> operators;
  for (const auto& [pub, info] : validators.all()) {
    if (!validators.is_active_for_height(pub, height)) continue;
    operators.insert(canonical_operator_id(pub, info));
  }
  return operators.size();
}

std::uint64_t effective_validator_min_bond_for_height(const CanonicalDerivationConfig& cfg,
                                                      const CanonicalDerivedState& state, std::uint64_t height) {
  return consensus::effective_validator_min_bond_for_height(cfg.network, cfg.validator_min_bond_override,
                                                            cfg.validator_bond_min_amount, state.validators, height);
}

std::uint8_t ticket_difficulty_bits_for_epoch(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state,
                                              std::uint64_t epoch_start_height, std::size_t active_validator_count) {
  std::uint8_t previous_bits = DEFAULT_TICKET_DIFFICULTY_BITS;
  const auto epoch_blocks = std::max<std::uint64_t>(1, cfg.network.committee_epoch_blocks);
  if (epoch_start_height > 1) {
    const auto previous_epoch_start = epoch_start_height > epoch_blocks ? (epoch_start_height - epoch_blocks) : 1;
    if (auto checkpoint_it = state.finalized_committee_checkpoints.find(previous_epoch_start);
        checkpoint_it != state.finalized_committee_checkpoints.end()) {
      previous_bits = checkpoint_it->second.ticket_difficulty_bits;
    }
  }

  auto accumulate_epoch = [&](std::uint64_t epoch, std::uint64_t* blocks, std::uint64_t* total_round_x1000,
                              std::uint64_t* total_participation_bps) {
    for (std::uint64_t h = epoch; h < epoch + epoch_blocks && h <= state.finalized_height; ++h) {
      auto it = state.finalized_block_metadata.find(h);
      if (it == state.finalized_block_metadata.end()) continue;
      ++(*blocks);
      *total_round_x1000 += static_cast<std::uint64_t>(it->second.round) * 1000ULL;
      *total_participation_bps +=
          quorum_relative_participation_bps(it->second.signature_count, it->second.quorum_threshold);
    }
  };

  constexpr std::size_t kWindowEpochs = 6;
  std::size_t consecutive_healthy_epochs = 0;
  std::size_t consecutive_unhealthy_epochs = 0;
  std::size_t inspected_epochs = 0;
  for (std::uint64_t epoch = epoch_start_height; epoch > 1 && inspected_epochs < kWindowEpochs;) {
    if (epoch <= epoch_blocks) break;
    epoch -= epoch_blocks;
    ++inspected_epochs;
    std::uint64_t blocks = 0;
    std::uint64_t total_round_x1000 = 0;
    std::uint64_t total_participation_bps = 0;
    accumulate_epoch(epoch, &blocks, &total_round_x1000, &total_participation_bps);
    const std::uint32_t average_round_x1000 =
        blocks == 0 ? 0U : static_cast<std::uint32_t>(total_round_x1000 / blocks);
    const std::uint32_t average_participation_bps =
        blocks == 0 ? 10'000U : static_cast<std::uint32_t>(total_participation_bps / blocks);
    const bool healthy = ticket_difficulty_epoch_is_healthy(active_validator_count, cfg.max_committee,
                                                            average_round_x1000, average_participation_bps);
    const bool unhealthy = ticket_difficulty_epoch_is_unhealthy(average_round_x1000, average_participation_bps);
    if (healthy && consecutive_unhealthy_epochs == 0) {
      ++consecutive_healthy_epochs;
    } else if (unhealthy && consecutive_healthy_epochs == 0) {
      ++consecutive_unhealthy_epochs;
    } else {
      break;
    }
  }
  return adjust_bounded_ticket_difficulty_bits(previous_bits, active_validator_count, cfg.max_committee,
                                               consecutive_healthy_epochs, consecutive_unhealthy_epochs);
}

Hash32 committee_epoch_randomness_for_height(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state,
                                             std::uint64_t height) {
  const auto epoch_start = committee_epoch_start(height, cfg.network.committee_epoch_blocks);
  auto it = state.committee_epoch_randomness_cache.find(epoch_start);
  if (it != state.committee_epoch_randomness_cache.end()) return it->second;
  return initial_finalized_randomness(cfg.network, cfg.chain_id);
}

ValidatorBestTicket checkpoint_best_ticket_for_member(const CanonicalDerivationConfig& cfg,
                                                      const CanonicalDerivedState& state,
                                                      const storage::FinalizedCommitteeCheckpoint& checkpoint,
                                                      std::size_t index) {
  const auto& pub = checkpoint.ordered_members[index];
  if (index < checkpoint.ordered_ticket_hashes.size() && index < checkpoint.ordered_ticket_nonces.size()) {
    return ValidatorBestTicket{pub, checkpoint.ordered_ticket_hashes[index], checkpoint.ordered_ticket_nonces[index]};
  }

  PubKey32 operator_id = pub;
  if (index < checkpoint.ordered_operator_ids.size() && checkpoint.ordered_operator_ids[index] != PubKey32{}) {
    operator_id = checkpoint.ordered_operator_ids[index];
  } else if (auto it = state.validators.all().find(pub); it != state.validators.all().end()) {
    operator_id = canonical_operator_id(pub, it->second);
  }
  auto ticket = best_epoch_ticket_for_operator_id(checkpoint.epoch_start_height, checkpoint.epoch_seed, operator_id,
                                                  checkpoint.epoch_start_height, EPOCH_TICKET_MAX_NONCE);
  if (ticket.has_value() && epoch_ticket_meets_difficulty(*ticket, checkpoint.ticket_difficulty_bits)) {
    return ValidatorBestTicket{pub, ticket->work_hash, ticket->nonce};
  }
  return ValidatorBestTicket{pub, Hash32{}, 0};
}

std::vector<ValidatorBestTicket> checkpoint_winners(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state,
                                                    const storage::FinalizedCommitteeCheckpoint& checkpoint) {
  std::vector<ValidatorBestTicket> winners;
  winners.reserve(checkpoint.ordered_members.size());
  for (std::size_t i = 0; i < checkpoint.ordered_members.size(); ++i) {
    winners.push_back(checkpoint_best_ticket_for_member(cfg, state, checkpoint, i));
  }
  return winners;
}

std::vector<PubKey32> proposer_schedule_from_checkpoint(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state,
                                                        const storage::FinalizedCommitteeCheckpoint& checkpoint,
                                                        std::uint64_t height) {
  const auto winners = checkpoint_winners(cfg, state, checkpoint);
  return proposer_schedule_from_committee(
      winners, compute_proposer_seed(checkpoint.epoch_seed, height, compute_committee_root(winners)));
}

std::vector<FinalizedCommitteeCandidate> finalized_committee_candidates_for_height(
    const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state, std::uint64_t height,
    std::uint8_t ticket_difficulty_bits, AvailabilityCommitteeDecision* decision_out = nullptr,
    bool apply_upgrade_filter = true) {
  // The upgrade filter (§6.4); off only for the last-resort derivation (decision 8b).
  const UpgradeRecords* upgrades = apply_upgrade_filter ? &state.upgrade_records : nullptr;
  std::vector<OperatorCommitteeInput> operator_inputs;
  const auto epoch_start = committee_epoch_start(height, cfg.network.committee_epoch_blocks);
  const auto epoch_seed = committee_epoch_seed(committee_epoch_randomness_for_height(cfg, state, height), epoch_start);
  const auto& econ = active_economics_policy(cfg.network, height);
  std::map<PubKey32, const availability::AvailabilityOperatorState*> availability_by_operator;
  for (const auto& operator_state : state.availability_state.operators) {
    availability_by_operator[operator_state.operator_pubkey] = &operator_state;
  }
  auto decision = decide_availability_committee_mode(cfg, state, epoch_start, state.availability_state, upgrades);
  const bool enforce_availability = decision.mode == storage::FinalizedCommitteeDerivationMode::NORMAL;
  if (decision_out) *decision_out = decision;
  auto adaptive_availability_cfg = availability_config_with_min_bond(cfg.availability, decision.adaptive.min_bond);
  auto adaptive_econ = econ;
  adaptive_econ.target_validators = decision.adaptive.target_committee_size;

  struct OperatorSeed {
    PubKey32 representative_pub{};
    std::uint64_t bonded_amount{0};
    bool has_representative{false};
  };
  std::map<PubKey32, OperatorSeed> by_operator;
  for (const auto& [pub, info] : state.validators.all()) {
    const auto operator_id = canonical_operator_id(pub, info);
    // SIGNALED_ACTIVATION §3.4: from an upgrade's activation on, only its signalers are candidates
    // (NORMAL and FALLBACK alike).
    if (!operator_eligible_under_upgrades(upgrades, operator_id, epoch_start)) continue;
    const auto availability_it = availability_by_operator.find(operator_id);
    const auto eligibility = committee_eligibility_at_checkpoint(
        state.validators, pub, info, height, decision.adaptive.min_bond,
        availability_it == availability_by_operator.end() ? nullptr : availability_it->second, adaptive_availability_cfg,
        enforce_availability);
    if (!eligibility.eligible) continue;
    auto& seed = by_operator[operator_id];
    if (seed.bonded_amount > std::numeric_limits<std::uint64_t>::max() - info.bonded_amount) {
      seed.bonded_amount = std::numeric_limits<std::uint64_t>::max();
    } else {
      seed.bonded_amount += info.bonded_amount;
    }
    if (!seed.has_representative || pub < seed.representative_pub) {
      seed.representative_pub = pub;
      seed.has_representative = true;
    }
  }
  operator_inputs.reserve(by_operator.size());
  for (const auto& [operator_id, seed] : by_operator) {
    if (!seed.has_representative) continue;
    OperatorCommitteeInput input;
    input.pubkey = seed.representative_pub;
    input.operator_id = operator_id;
    input.bonded_amount = seed.bonded_amount;
    auto ticket = best_epoch_ticket_for_operator_id(epoch_start, epoch_seed, operator_id, epoch_start, EPOCH_TICKET_MAX_NONCE);
    if (ticket.has_value() && epoch_ticket_meets_difficulty(*ticket, ticket_difficulty_bits)) {
      input.ticket_work_hash = ticket->work_hash;
      input.ticket_nonce = ticket->nonce;
      input.ticket_bonus_bps = ticket_pow_bonus_bps(*ticket, ticket_difficulty_bits, econ.ticket_bonus_cap_bps);
    }
    operator_inputs.push_back(input);
  }
  std::sort(operator_inputs.begin(), operator_inputs.end(), [](const OperatorCommitteeInput& a, const OperatorCommitteeInput& b) {
    const auto a_id = a.operator_id == PubKey32{} ? a.pubkey : a.operator_id;
    const auto b_id = b.operator_id == PubKey32{} ? b.pubkey : b.operator_id;
    if (a_id != b_id) return a_id < b_id;
    if (a.pubkey != b.pubkey) return a.pubkey < b.pubkey;
    if (a.bonded_amount != b.bonded_amount) return a.bonded_amount < b.bonded_amount;
    if (a.ticket_work_hash != b.ticket_work_hash) return a.ticket_work_hash < b.ticket_work_hash;
              if (a.ticket_nonce != b.ticket_nonce) return a.ticket_nonce < b.ticket_nonce;
              return a.ticket_bonus_bps < b.ticket_bonus_bps;
            });
  return aggregate_operator_committee_candidates(operator_inputs, adaptive_econ, height,
                                                 std::max<std::size_t>(1, decision.adaptive.qualified_depth));
}

DeterministicEpochRewardInputs compute_deterministic_epoch_reward_inputs(
    const CanonicalDerivationConfig& cfg, const ValidatorRegistry& validators, std::uint64_t height,
    const PubKey32& leader_pubkey, const std::vector<PubKey32>& parent_committee,
    const std::vector<FinalitySig>& parent_signers) {
  DeterministicEpochRewardInputs out;
  std::set<PubKey32> canonical_members(parent_committee.begin(), parent_committee.end());
  std::set<PubKey32> observed_set;
  for (const auto& sig : parent_signers) observed_set.insert(sig.validator_pubkey);
  const auto active_operator_count = active_operator_count_for_height(validators, height);

  for (const auto& pub : canonical_members) {
    out.expected_participation_units[pub] += 1;
    if (observed_set.find(pub) != observed_set.end()) out.observed_participation_units[pub] += 1;
    auto it = validators.all().find(pub);
    if (it == validators.all().end()) continue;
    out.reward_score_units[pub] += reward_weight(cfg.network, height, active_operator_count, it->second.bonded_amount);
  }
  if (auto it = validators.all().find(leader_pubkey); it != validators.all().end()) {
    out.reward_score_units[leader_pubkey] += reward_weight(cfg.network, height, active_operator_count, it->second.bonded_amount);
  }
  return out;
}

void mark_epoch_reward_settled_for_height(const CanonicalDerivationConfig& cfg, std::uint64_t height,
                                          CanonicalDerivedState* state) {
  const auto epoch_start = committee_epoch_start(height, cfg.network.committee_epoch_blocks);
  if (height != epoch_start || epoch_start <= 1 || epoch_start <= cfg.network.committee_epoch_blocks) return;
  const auto settlement_epoch = epoch_start - cfg.network.committee_epoch_blocks;
  auto& reward_state = state->epoch_reward_states[settlement_epoch];
  reward_state.epoch_start_height = settlement_epoch;
  if (reward_state.settled) return;
  reward_state.reserve_subsidy_units =
      epoch_reserve_subsidy_units(cfg, height, reward_state, state->protocol_reserve_balance_units);
  reward_state.settled = true;
  state->protocol_reserve_balance_units += reward_state.reserve_accrual_units +
                                          fee_reserve_share_units(reward_state.fee_pool_units) +
                                          reward_state.recycled_units;
  if (state->protocol_reserve_balance_units >= reward_state.reserve_subsidy_units) {
    state->protocol_reserve_balance_units -= reward_state.reserve_subsidy_units;
  } else {
    state->protocol_reserve_balance_units = 0;
  }
}

}  // namespace

void update_validator_liveness_from_observed_participants(const CanonicalDerivationConfig& cfg, CanonicalDerivedState* state,
                                                          std::uint64_t height, const std::vector<PubKey32>& committee,
                                                          const std::vector<PubKey32>& participants,
                                                          bool min_heights_rule) {
  if (committee.empty()) return;
  std::set<PubKey32> participant_set(participants.begin(), participants.end());
  state->last_participation_eligible_signers = participant_set.size();

  auto& all = state->validators.mutable_all();
  for (const auto& pub : committee) {
    auto it = all.find(pub);
    if (it == all.end()) continue;
    auto& info = it->second;
    if (info.status != ValidatorStatus::ACTIVE && info.status != ValidatorStatus::SUSPENDED) continue;
    info.liveness_window_start = state->validator_liveness_window_start_height;
    ++info.eligible_count_window;
    if (participant_set.find(pub) != participant_set.end()) ++info.participated_count_window;
  }

  if (!validator_liveness_window_should_rollover(height, state->validator_liveness_window_start_height,
                                                 cfg.validator_liveness_window_blocks)) {
    return;
  }

  // Keep replay behavior aligned with runtime: never let liveness penalties
  // collapse effective active validators for next height to zero.
  std::size_t effective_active_next_height = state->validators.active_sorted(height + 1).size();

  const bool defer_exit_until_epoch_end =
      deferred_exit_fork_active(cfg.network, height) &&
      (committee_epoch_start(height, cfg.network.committee_epoch_blocks) ==
       committee_epoch_start(height + 1, cfg.network.committee_epoch_blocks));

  // Old rule: judge with 10 counted heights or more, then reset everyone. L4 rule: judge only with
  // liveness_min_counted_heights or more; a validator below it keeps its counts into the next window.
  const std::uint64_t min_counted =
      min_heights_rule ? std::max<std::uint64_t>(cfg.network.liveness_min_counted_heights, 1) : 10;
  for (auto& [pub, info] : all) {
    const std::uint64_t eligible = info.eligible_count_window;
    const std::uint64_t participated = info.participated_count_window;
    if (min_heights_rule && eligible < min_counted) continue;  // not judged yet: carry the counts
    if (eligible >= min_counted) {
      const std::uint64_t miss = eligible >= participated ? (eligible - participated) : 0;
      const std::uint32_t miss_rate = static_cast<std::uint32_t>((miss * 100) / eligible);
      const bool currently_effective_active = state->validators.is_active_for_height(pub, height + 1);
      const bool block_for_active_set_floor =
          deferred_exit_fork_active(cfg.network, height) && currently_effective_active && effective_active_next_height <= 1;
      if (miss_rate >= cfg.validator_miss_rate_exit_threshold_percent) {
        if (!block_for_active_set_floor) {
          if (!defer_exit_until_epoch_end) {
            info.status = ValidatorStatus::EXITING;
          }
          info.last_exit_height = height;
          info.unbond_height = height;
          info.penalty_strikes += 1;
          if (currently_effective_active && effective_active_next_height > 0) --effective_active_next_height;
        }
      } else if (miss_rate >= cfg.validator_miss_rate_suspend_threshold_percent) {
        if (!block_for_active_set_floor) {
          info.status = ValidatorStatus::SUSPENDED;
          info.suspended_until_height = height + cfg.validator_suspend_duration_blocks;
          info.penalty_strikes += 1;
          if (currently_effective_active && effective_active_next_height > 0) --effective_active_next_height;
        }
      }
    }
    info.eligible_count_window = 0;
    info.participated_count_window = 0;
    info.liveness_window_start = height + 1;
  }
  state->validator_liveness_window_start_height =
      validator_liveness_next_window_start(height, state->validator_liveness_window_start_height,
                                           cfg.validator_liveness_window_blocks);
}

void apply_validator_state_changes_from_txs(const CanonicalDerivationConfig& cfg, CanonicalDerivedState* state,
                                            const std::vector<AnyTx>& txs, std::size_t input_start_index,
                                            const UtxoSetV2& pre_utxos, std::uint64_t height) {
  state->validators.set_rules(ValidatorRules{
      .min_bond = effective_validator_min_bond_for_height(cfg, *state, height),
      .warmup_blocks = cfg.validator_warmup_blocks,
      .cooldown_blocks = cfg.validator_cooldown_blocks,
  });
  if (cfg.validator_join_limit_window_blocks > 0) {
    advance_validator_join_window(height, cfg.validator_join_limit_window_blocks, &state->validator_join_window_start_height,
                                  &state->validator_join_count_in_window);
  }
  const auto window_full = [&]() {
    return cfg.validator_join_limit_window_blocks > 0 && cfg.validator_join_limit_max_new > 0 &&
           state->validator_join_count_in_window >= cfg.validator_join_limit_max_new;
  };
  // Joins finalized while the window was full wait their turn (oldest first), ahead of this block's.
  // A request that cannot register yet (bond below the current minimum, key already registered)
  // stays queued and does not hold up the ones behind it.
  {
    std::vector<ValidatorJoinRequest*> queued;
    for (auto& [_, req] : state->validator_join_requests) {
      if (req.status == ValidatorJoinRequestStatus::REQUESTED) queued.push_back(&req);
    }
    std::sort(queued.begin(), queued.end(), [](const ValidatorJoinRequest* a, const ValidatorJoinRequest* b) {
      if (a->requested_height != b->requested_height) return a->requested_height < b->requested_height;
      return a->request_txid < b->request_txid;
    });
    for (auto* req : queued) {
      if (window_full()) break;
      std::string err;
      if (!state->validators.register_bond(req->validator_pubkey, req->bond_outpoint, height, req->bond_amount, &err,
                                           canonical_operator_id_from_join_request(req->payout_pubkey), req->bls_pubkey)) {
        continue;
      }
      req->status = ValidatorJoinRequestStatus::APPROVED;
      req->approved_height = height;
      if (cfg.validator_join_limit_window_blocks > 0) ++state->validator_join_count_in_window;
    }
  }

  for (size_t txi = input_start_index; txi < txs.size(); ++txi) {
    const auto& tx = txs[txi];
    if (!std::holds_alternative<Tx>(tx)) continue;
    const auto& legacy = std::get<Tx>(tx);
    for (const auto& in : legacy.inputs) {
      OutPoint op{in.prev_txid, in.prev_index};
      auto it = pre_utxos.find(op);
      if (it == pre_utxos.end()) continue;
      const auto prev_out = transparent_txout_from_utxo_entry(it->second);
      if (!prev_out.has_value()) continue;
      PubKey32 pub{};
      if (is_validator_register_script(prev_out->script_pubkey, &pub)) {
        if (is_slash_script_sig(in.script_sig)) {
          state->validators.ban(pub, height);
          (void)state->validators.finalize_withdrawal(pub);
        } else {
          std::size_t effective_active_next_height = state->validators.active_sorted(height + 1).size();
          const bool currently_effective_active = state->validators.is_active_for_height(pub, height + 1);
          const bool block_for_active_set_floor =
              deferred_exit_fork_active(cfg.network, height) && currently_effective_active && effective_active_next_height <= 1;
          const bool defer_exit_until_epoch_end =
              block_for_active_set_floor ||
              (deferred_exit_fork_active(cfg.network, height) &&
              (committee_epoch_start(height, cfg.network.committee_epoch_blocks) ==
               committee_epoch_start(height + 1, cfg.network.committee_epoch_blocks)));
          if (defer_exit_until_epoch_end) {
            auto it_info = state->validators.mutable_all().find(pub);
            if (it_info != state->validators.mutable_all().end()) {
              auto& vi = it_info->second;
              if (vi.unbond_height == 0) vi.unbond_height = height;
              vi.last_exit_height = std::max(vi.last_exit_height, height);
            }
          } else {
            state->validators.request_unbond(pub, height);
          }
        }
        continue;
      }
      if (is_validator_unbond_script(prev_out->script_pubkey, &pub)) {
        if (is_slash_script_sig(in.script_sig)) state->validators.ban(pub, height);
        (void)state->validators.finalize_withdrawal(pub);
      }
    }
  }

  for (const auto& tx : txs) {
    const Hash32 txid = txid_any(tx);
    struct ScriptOutput {
      std::uint32_t index{0};
      std::uint64_t value{0};
      Bytes script_pubkey;
    };
    std::vector<ScriptOutput> outputs;
    if (std::holds_alternative<Tx>(tx)) {
      const auto& legacy = std::get<Tx>(tx);
      outputs.reserve(legacy.outputs.size());
      for (std::uint32_t out_i = 0; out_i < legacy.outputs.size(); ++out_i) {
        outputs.push_back(ScriptOutput{out_i, legacy.outputs[out_i].value, legacy.outputs[out_i].script_pubkey});
      }
    } else {
      const auto& v2 = std::get<TxV2>(tx);
      outputs.reserve(v2.outputs.size());
      for (std::uint32_t out_i = 0; out_i < v2.outputs.size(); ++out_i) {
        const auto& out = v2.outputs[out_i];
        if (out.kind != TxOutputKind::Transparent) continue;
        const auto& transparent = std::get<TransparentTxOutV2>(out.body);
        outputs.push_back(ScriptOutput{out_i, transparent.value, transparent.script_pubkey});
      }
    }

    for (const auto& out : outputs) {
      UpgradeSignalScriptData upgrade_signal{};
      if (parse_upgrade_signal_script(out.script_pubkey, &upgrade_signal)) {
        (void)apply_upgrade_signal(state->validators, height, upgrade_signal.validator_pubkey,
                                   upgrade_signal.upgrade_id, &state->upgrade_records);
        continue;
      }
      OnboardingRegistrationScriptData onboarding{};
      if (parse_onboarding_registration_script(out.script_pubkey, &onboarding)) {
        std::string err;
        (void)state->validators.register_onboarding(onboarding.validator_pubkey, height, &err,
                                                    canonical_operator_id_from_join_request(onboarding.payout_pubkey),
                                                    onboarding.bls_pubkey);
        continue;
      }
      ValidatorJoinRequestScriptData join{};
      if (!parse_validator_join_request_script(out.script_pubkey, &join)) continue;
      const PubKey32& validator_pub = join.validator_pubkey;
      const PubKey32& payout_pub = join.payout_pubkey;

      for (const auto& bond_out : outputs) {
        PubKey32 bond_pub{};
        if (!is_validator_register_script(bond_out.script_pubkey, &bond_pub) || bond_pub != validator_pub) continue;
        ValidatorJoinRequest req;
        req.request_txid = txid;
        req.validator_pubkey = validator_pub;
        req.payout_pubkey = payout_pub;
        req.bond_outpoint = OutPoint{txid, bond_out.index};
        req.bond_amount = bond_out.value;
        req.requested_height = height;
        req.bls_pubkey = join.bls_pubkey;
        if (window_full()) {
          // The bond is locked on chain either way: queue the join instead of dropping it, which
          // stranded the bond (unbonding needs a registered validator).
          state->validator_join_requests[txid] = req;
          break;
        }
        std::string err;
        if (state->validators.register_bond(req.validator_pubkey, req.bond_outpoint, height, req.bond_amount, &err,
                                            canonical_operator_id_from_join_request(req.payout_pubkey),
                                            join.bls_pubkey)) {
          req.status = ValidatorJoinRequestStatus::APPROVED;
          req.approved_height = height;
          state->validator_join_requests[txid] = req;
          if (cfg.validator_join_limit_window_blocks > 0) ++state->validator_join_count_in_window;
        }
        break;
      }
    }
  }
  const bool crosses_epoch_boundary =
      committee_epoch_start(height, cfg.network.committee_epoch_blocks) !=
      committee_epoch_start(height + 1, cfg.network.committee_epoch_blocks);
  if (deferred_exit_fork_active(cfg.network, height) && crosses_epoch_boundary) {
    std::size_t effective_active_next_height = state->validators.active_sorted(height + 1).size();
    for (auto& [candidate_pub, info] : state->validators.mutable_all()) {
      if (!info.has_bond) continue;
      if (info.unbond_height == 0) continue;
      if (info.status == ValidatorStatus::ACTIVE || info.status == ValidatorStatus::SUSPENDED) {
        const bool currently_effective_active = state->validators.is_active_for_height(candidate_pub, height + 1);
        if (currently_effective_active && effective_active_next_height <= 1) continue;
        info.status = ValidatorStatus::EXITING;
        if (currently_effective_active && effective_active_next_height > 0) --effective_active_next_height;
      }
    }
  }
  state->validators.advance_height(height + 1);
}

Hash32 frontier_settlement_txid(const FrontierTransition& transition) {
  codec::ByteWriter w;
  w.bytes(Bytes{'F', 'I', 'N', 'A', 'L', 'I', 'S', '_', 'F', 'R', 'O', 'N', 'T', 'I', 'E', 'R',
                '_', 'S', 'E', 'T', 'T', 'L', 'E', 'M', 'E', 'N', 'T', '_', 'V', '1'});
  w.bytes_fixed(transition.prev_finalized_hash);
  w.u64le(transition.height);
  w.varbytes(transition.prev_vector.serialize());
  w.varbytes(transition.next_vector.serialize());
  w.bytes_fixed(transition.settlement_commitment);
  return crypto::sha256d(w.data());
}

std::uint64_t effective_validator_min_bond_for_height(const NetworkConfig& network, std::uint64_t min_bond_override,
                                                      std::uint64_t bond_min_amount, const ValidatorRegistry& validators,
                                                      std::uint64_t height) {
  if (min_bond_override != BOND_AMOUNT || bond_min_amount != BOND_AMOUNT) {
    return std::max<std::uint64_t>(min_bond_override, bond_min_amount);
  }
  const auto active_operator_count = active_operator_count_for_height(validators, height);
  return std::max<std::uint64_t>(bond_min_amount, validator_min_bond_units(network, height, active_operator_count));
}

Hash32 canonical_finality_certificate_hash(const FinalityCertificate& cert) {
  return canonical_finality_certificate_hash_impl(cert);
}

Hash32 frontier_finality_link_hash(const FrontierTransition& transition) {
  codec::ByteWriter w;
  w.bytes(Bytes{'F', 'I', 'N', 'A', 'L', 'I', 'S', '_', 'F', 'R', 'O', 'N', 'T', 'I', 'E', 'R',
                '_', 'F', 'I', 'N', 'A', 'L', 'I', 'T', 'Y', '_', 'V', '1'});
  w.u64le(transition.height);
  w.u32le(transition.round);
  w.bytes_fixed(transition.transition_id());
  w.u32le(transition.quorum_threshold);
  w.varint(transition.prev_finality_signers.size());
  for (const auto& sig : transition.prev_finality_signers) {
    w.bytes_fixed(sig.validator_pubkey);
    w.bytes_fixed(sig.signature);
  }
  return crypto::sha256d(w.data());
}

bool resolve_parent_finality_context(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& prev,
                                     std::uint32_t parent_commit_round, ParentFinalityContext* out,
                                     std::string* error) {
  if (!out) {
    if (error) *error = "missing-parent-context-output";
    return false;
  }
  *out = ParentFinalityContext{};
  const auto parent_transition_id = prev.finalized_identity.transition_id();
  if (prev.finalized_height == 0 || !parent_transition_id.has_value()) return true;  // genesis parent

  const auto meta_it = prev.finalized_block_metadata.find(prev.finalized_height);
  if (meta_it == prev.finalized_block_metadata.end()) {
    if (error) *error = "missing-parent-finalized-metadata";
    return false;
  }
  out->has_parent = true;
  out->height = prev.finalized_height;
  // Precommits can finalize the parent in a round after its own; the child names that round.
  if (parent_commit_round < meta_it->second.round) {
    if (error) *error = "parent-commit-round-before-parent-round";
    return false;
  }
  out->round = parent_commit_round;
  out->transition_id = *parent_transition_id;
  out->committee = canonical_committee_for_height_round(cfg, prev, out->height, out->round);
  if (out->committee.empty()) {
    if (error) *error = "missing-parent-committee";
    return false;
  }
  out->quorum = quorum_threshold(out->committee.size());
  return true;
}

bool canonicalize_and_verify_prev_finality_signers(const CanonicalDerivationConfig& cfg,
                                                   const CanonicalDerivedState& prev,
                                                   const std::vector<FinalitySig>& signers,
                                                   std::uint32_t parent_commit_round,
                                                   std::vector<FinalitySig>* canonical, std::string* error) {
  if (!canonical) {
    if (error) *error = "missing-signer-output";
    return false;
  }
  std::vector<FinalitySig> sorted = canonicalize_finality_signatures(signers, std::numeric_limits<std::size_t>::max());
  ParentFinalityContext parent;
  if (!resolve_parent_finality_context(cfg, prev, parent_commit_round, &parent, error)) return false;
  if (!parent.has_parent) {
    if (!sorted.empty() || parent_commit_round != 0) {
      if (error) *error = "frontier-prev-signers-unexpected-for-genesis-parent";
      return false;
    }
    canonical->clear();
    return true;
  }
  std::set<PubKey32> committee_set(parent.committee.begin(), parent.committee.end());
  const auto msg = vote_signing_message(consensus_chain_domain(cfg.network, cfg.chain_id), parent.height, parent.round,
                                        parent.transition_id);
  for (const auto& sig : sorted) {
    if (committee_set.find(sig.validator_pubkey) == committee_set.end()) {
      if (error) *error = "frontier-prev-signer-non-committee";
      return false;
    }
    if (!crypto::ed25519_verify(msg, sig.signature, sig.validator_pubkey)) {
      if (error) *error = "frontier-prev-signer-invalid-signature";
      return false;
    }
  }
  if (sorted.size() < parent.quorum) {
    if (error) *error = "frontier-prev-signers-below-quorum";
    return false;
  }
  *canonical = std::move(sorted);
  return true;
}

std::size_t time_signature_threshold(std::size_t committee_size) { return quorum_threshold(committee_size); }

TimedExecutionContext timed_execution_context_for(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& prev,
                                                  std::uint64_t height,
                                                  const TimeSignatureAggregate& parent_time_signature,
                                                  const std::vector<LongTimeSignature>* long_time_signatures) {
  TimedExecutionContext timed;
  timed.height = height;
  timed.chain_domain = consensus_chain_domain(cfg.network, cfg.chain_id);
  timed.committee_epoch_blocks = cfg.network.committee_epoch_blocks;
  timed.escrows = &prev.timed_escrows;
  timed.parent_time_signature = &parent_time_signature;
  timed.long_time_signatures = long_time_signatures;
  timed.key_sets = &prev.timed_key_sets;
  if (height >= 2) {
    if (auto keys = time_signature_committee_keys(cfg, prev, height - 1)) timed.parent_committee_keys = std::move(*keys);
  }
  const auto* state = &prev;
  timed.committee_keys = [state](std::uint64_t epoch_start) -> std::optional<std::vector<crypto::BlsPublicKey>> {
    const auto it = state->finalized_committee_checkpoints.find(epoch_start);
    if (it == state->finalized_committee_checkpoints.end()) return std::nullopt;
    const auto& checkpoint = it->second;
    if (checkpoint.ordered_members.empty() || checkpoint.ordered_bls_keys.size() != checkpoint.ordered_members.size()) {
      return std::nullopt;
    }
    for (const auto& key : checkpoint.ordered_bls_keys) {
      if (key == crypto::BlsPublicKey{}) return std::nullopt;
    }
    return checkpoint.ordered_bls_keys;
  };
  return timed;
}

void apply_timed_escrows(const FrontierExecutionResult& result, TimedEscrowState* escrows, TimedKeySets* key_sets) {
  for (const auto& settlement : result.settlements) escrows->erase(settlement.key);
  for (const auto& [key, tx] : result.opened_escrows) (*escrows)[key] = tx;
  for (const auto& [root, keys] : result.opened_key_sets) key_sets->emplace(root, keys);
  std::set<Hash32> named;
  for (const auto& [_, tx] : *escrows) named.insert(tx.committee_root);
  std::erase_if(*key_sets, [&](const auto& entry) { return !named.contains(entry.first); });
}

bool timed_bond_lien(const CanonicalDerivedState& state, const PubKey32& validator, std::uint64_t height,
                     std::uint64_t committee_epoch_blocks) {
  const auto info = state.validators.get(validator);
  if (!info.has_value() || info->bls_pubkey == crypto::BlsPublicKey{}) return false;
  for (const auto& [key, tx] : state.timed_escrows) {
    if (height - std::min(height, key.inclusion_height) >= kTimedLongLienBlocks) continue;
    if (!timed_is_long_lock(tx, committee_epoch_blocks)) continue;
    const auto keys = state.timed_key_sets.find(tx.committee_root);
    if (keys == state.timed_key_sets.end()) continue;
    if (std::find(keys->second.begin(), keys->second.end(), info->bls_pubkey) != keys->second.end()) return true;
  }
  return false;
}

std::optional<std::vector<crypto::BlsPublicKey>> time_signature_committee_keys(const CanonicalDerivationConfig& cfg,
                                                                               const CanonicalDerivedState& state,
                                                                               std::uint64_t height) {
  if (height == 0) return std::nullopt;
  const auto it = state.finalized_committee_checkpoints.find(committee_epoch_start(height, cfg.network.committee_epoch_blocks));
  if (it == state.finalized_committee_checkpoints.end()) return std::nullopt;
  const auto& checkpoint = it->second;
  if (checkpoint.ordered_members.empty() || checkpoint.ordered_bls_keys.size() != checkpoint.ordered_members.size()) {
    return std::nullopt;
  }
  for (const auto& key : checkpoint.ordered_bls_keys) {
    if (key == crypto::BlsPublicKey{}) return std::nullopt;
  }
  return checkpoint.ordered_bls_keys;
}

bool verify_prev_time_signature(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& prev,
                                const TimeSignatureAggregate& time_signature, std::string* error) {
  const auto parent_height = prev.finalized_height;
  if (parent_height == 0) {
    if (!time_signature.signer_indices.empty() || time_signature.aggregate != crypto::BlsSignature{}) {
      if (error) *error = "frontier-time-signature-unexpected-for-genesis-parent";
      return false;
    }
    return true;
  }
  const auto keys = time_signature_committee_keys(cfg, prev, parent_height);
  if (!keys.has_value()) {
    if (error) *error = "frontier-time-signature-missing-committee-keys";
    return false;
  }
  std::vector<crypto::BlsPublicKey> signers;
  signers.reserve(time_signature.signer_indices.size());
  for (std::size_t i = 0; i < time_signature.signer_indices.size(); ++i) {
    const auto index = time_signature.signer_indices[i];
    if (index >= keys->size() || (i > 0 && index <= time_signature.signer_indices[i - 1])) {
      if (error) *error = "frontier-time-signature-signers-not-canonical";
      return false;
    }
    signers.push_back((*keys)[index]);
  }
  if (signers.size() < time_signature_threshold(keys->size())) {
    if (error) *error = "frontier-time-signature-below-threshold";
    return false;
  }
  const auto msg = time_signature_message(consensus_chain_domain(cfg.network, cfg.chain_id), parent_height);
  if (!crypto::mcfly_aggregate_verify(signers, msg, crypto::kBlsTimeSignatureDst, time_signature.aggregate)) {
    if (error) *error = "frontier-time-signature-invalid";
    return false;
  }
  return true;
}

std::optional<TimeSignatureAggregate> aggregate_time_signatures(const std::vector<crypto::BlsPublicKey>& committee_keys,
                                                                const std::map<std::uint32_t, crypto::BlsSignature>& sigs,
                                                                std::size_t threshold) {
  if (threshold == 0) return std::nullopt;
  TimeSignatureAggregate out;
  std::vector<crypto::BlsPublicKey> signers;
  std::vector<crypto::BlsSignature> parts;
  for (const auto& [index, sig] : sigs) {  // ascending index
    if (out.signer_indices.size() == threshold) break;
    if (index >= committee_keys.size()) continue;
    out.signer_indices.push_back(index);
    signers.push_back(committee_keys[index]);
    parts.push_back(sig);
  }
  if (out.signer_indices.size() < threshold) return std::nullopt;
  const auto aggregate = crypto::mcfly_aggregate(signers, parts);
  if (!aggregate.has_value()) return std::nullopt;
  out.aggregate = *aggregate;
  return out;
}

void accrue_frontier_epoch_reward(const CanonicalDerivationConfig& cfg, const ValidatorRegistry& validators,
                                  std::map<std::uint64_t, storage::EpochRewardSettlementState>* reward_states,
                                  const FrontierTransition& transition,
                                  const std::vector<PubKey32>& parent_committee) {
  const auto epoch_start = committee_epoch_start(transition.height, cfg.network.committee_epoch_blocks);
  auto& reward_state = (*reward_states)[epoch_start];
  reward_state.epoch_start_height = epoch_start;
  const auto gross_reward = reward_units(transition.height);
  const auto prior_gross_reward = reward_state.total_reward_units + reward_state.reserve_accrual_units;
  const auto next_gross_reward = prior_gross_reward + gross_reward;
  const auto next_reserve =
      wide::mul_div_u64(next_gross_reward, static_cast<std::uint64_t>(RESERVE_ACCRUAL_BPS), 10'000ULL);
  const auto reserve_delta = next_reserve - reward_state.reserve_accrual_units;
  reward_state.reserve_accrual_units = next_reserve;
  reward_state.total_reward_units += gross_reward - reserve_delta;
  reward_state.fee_pool_units += transition.settlement.current_fees;
  const auto inputs = compute_deterministic_epoch_reward_inputs(cfg, validators, transition.height, transition.leader_pubkey,
                                                                parent_committee, transition.prev_finality_signers);
  for (const auto& [pub, units] : inputs.expected_participation_units) reward_state.expected_participation_units[pub] += units;
  for (const auto& [pub, units] : inputs.observed_participation_units) reward_state.observed_participation_units[pub] += units;
  for (const auto& [pub, units] : inputs.reward_score_units) reward_state.reward_score_units[pub] += units;
}

bool populate_frontier_transition_metadata(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& prev,
                                           std::uint64_t height, std::uint32_t round, const PubKey32& leader_pubkey,
                                           std::uint32_t prev_finality_round,
                                           const std::vector<FinalitySig>& prev_finality_signers,
                                           const TimeSignatureAggregate& prev_time_signature,
                                           std::uint64_t accepted_fee_units, const UtxoSetV2& post_execution_utxos,
                                           FrontierTransition* transition,
                                           std::string* error,
                                           const crypto::PersistentSmt* post_execution_tree,
                                           crypto::PersistentSmt* settled_tree_out) {
  if (!transition) {
    if (error) *error = "missing-transition-output";
    return false;
  }
  if (height != prev.finalized_height + 1) {
    if (error) *error = "frontier-height-not-sequential";
    return false;
  }
  const auto committee = canonical_committee_for_height_round(cfg, prev, height, round);
  if (committee.empty()) {
    if (error) *error = "missing-canonical-committee";
    return false;
  }
  const auto leader = canonical_leader_for_height_round(cfg, prev, height, round);
  if (!leader.has_value()) {
    if (error) *error = "missing-canonical-leader";
    return false;
  }
  if (*leader != leader_pubkey) {
    if (error) *error = "frontier-leader-mismatch";
    return false;
  }
  const auto quorum = static_cast<std::uint32_t>(quorum_threshold(committee.size()));
  std::vector<FinalitySig> canonical_signers;
  if (!canonicalize_and_verify_prev_finality_signers(cfg, prev, prev_finality_signers, prev_finality_round,
                                                     &canonical_signers, error)) {
    return false;
  }
  if (!verify_prev_time_signature(cfg, prev, prev_time_signature, error)) return false;

  // Frontier transitions normally chain to a finalized transition identity, but
  // the genesis handoff intentionally uses the raw finalized identity value so
  // height-0 block-artifact genesis can seed the first frontier transition.
  transition->prev_finalized_hash = prev.finalized_identity.id;
  transition->prev_finality_link_hash = prev.last_finality_certificate_hash;
  // The earliest valid timestamp; a proposer sets its wall clock before this and keeps it if later.
  transition->timestamp =
      std::max(transition->timestamp, prev.finalized_timestamp + min_child_timestamp_gap(cfg.network, prev));
  transition->height = height;
  transition->round = round;
  transition->leader_pubkey = leader_pubkey;
  transition->quorum_threshold = quorum;
  transition->prev_finality_round = prev_finality_round;
  transition->prev_finality_signers = std::move(canonical_signers);
  transition->prev_time_signature = prev_time_signature;
  transition->settlement = derive_frontier_settlement_from_state(cfg, prev, height, leader_pubkey, accepted_fee_units);
  transition->settlement_commitment = transition->settlement.commitment();
  if (post_execution_tree != nullptr) {
    // Settlement only adds its own outputs: update the tree with those instead of copying the set.
    UtxoSetV2 settlement_outputs;
    apply_frontier_settlement_to_utxos(*transition, &settlement_outputs);
    std::vector<OutPoint> touched;
    for (const auto& [op, _] : settlement_outputs) touched.push_back(op);
    auto settled = utxo_tree_with(*post_execution_tree, settlement_outputs, touched);
    transition->next_state_root = settled.root();
    if (utxo_tree_crosscheck()) {
      UtxoSetV2 settled_utxos = post_execution_utxos;
      apply_frontier_settlement_to_utxos(*transition, &settled_utxos);
      check_utxo_tree_against(settled, settled_utxos, "populate-settled");
    }
    if (settled_tree_out) *settled_tree_out = std::move(settled);
    return true;
  }
  UtxoSetV2 settled_utxos = post_execution_utxos;
  apply_frontier_settlement_to_utxos(*transition, &settled_utxos);
  transition->next_state_root = frontier_utxo_state_root(settled_utxos);
  return true;
}

bool load_certified_frontier_record_from_storage(const storage::DB& db, const FrontierTransition& transition,
                                                 CanonicalFrontierRecord* out, std::string* error) {
  if (!out) {
    if (error) *error = "missing-frontier-record-output";
    return false;
  }

  CertifiedIngressLaneRecords lane_records;
  for (std::size_t lane = 0; lane < finalis::INGRESS_LANE_COUNT; ++lane) {
    const auto required_seq = transition.next_vector.lane_max_seq[lane];
    if (required_seq == 0) continue;
    const auto from_seq = transition.prev_vector.lane_max_seq[lane] + 1;
    const auto to_seq = transition.next_vector.lane_max_seq[lane];
    if (to_seq < from_seq) continue;
    const auto cert_bytes = db.load_ingress_lane_range(static_cast<std::uint32_t>(lane), from_seq, to_seq);
    const auto expected = to_seq - from_seq + 1;
    if (cert_bytes.size() != expected) {
      if (error) *error = "frontier-storage-missing-lane-record transition=" + hex_encode32(transition.transition_id()) +
                          " lane=" + std::to_string(lane) + " range=(" + std::to_string(from_seq) + "," +
                          std::to_string(to_seq) + "]";
      return false;
    }
    for (const auto& raw_cert : cert_bytes) {
      const auto cert = IngressCertificate::parse(raw_cert);
      if (!cert.has_value()) {
        if (error) *error = "frontier-storage-invalid-lane-record transition=" + hex_encode32(transition.transition_id()) +
                            " lane=" + std::to_string(lane);
        return false;
      }
      const auto tx_bytes = db.get_ingress_bytes(cert->txid);
      if (!tx_bytes.has_value()) {
        if (error) *error = "frontier-storage-missing-ingress-bytes transition=" +
                            hex_encode32(transition.transition_id()) + " lane=" + std::to_string(lane) +
                            " seq=" + std::to_string(cert->seq);
        return false;
      }
      lane_records[lane].push_back(CertifiedIngressRecord{*cert, *tx_bytes});
    }
  }

  *out = CanonicalFrontierRecord{transition, lane_records};
  return true;
}

std::vector<PubKey32> canonical_committee_for_height_round(const CanonicalDerivationConfig& cfg,
                                                           const CanonicalDerivedState& state, std::uint64_t height,
                                                           std::uint32_t round) {
  if (height == 0) return {};
  const auto epoch_start = committee_epoch_start(height, cfg.network.committee_epoch_blocks);
  auto it = state.finalized_committee_checkpoints.find(epoch_start);
  if (it == state.finalized_committee_checkpoints.end()) return {};
  return checkpoint_committee_for_round(it->second, round);
}

std::optional<PubKey32> canonical_leader_for_height_round(const CanonicalDerivationConfig& cfg,
                                                          const CanonicalDerivedState& state, std::uint64_t height,
                                                          std::uint32_t round) {
  if (height == 0) return std::nullopt;
  const auto epoch_start = committee_epoch_start(height, cfg.network.committee_epoch_blocks);
  auto it = state.finalized_committee_checkpoints.find(epoch_start);
  if (it == state.finalized_committee_checkpoints.end()) return std::nullopt;
  if (auto fallback = checkpoint_ticket_pow_fallback_member_for_round(it->second, round); fallback.has_value()) {
    return fallback;
  }
  const auto schedule = proposer_schedule_from_checkpoint(cfg, state, it->second, height);
  if (schedule.empty()) return std::nullopt;
  return schedule[static_cast<std::size_t>(round) % schedule.size()];
}

CanonicalGenesisState canonical_genesis_state_from_document(const genesis::Document& doc) {
  CanonicalGenesisState g;
  g.genesis_artifact_id = genesis::block_id(doc);
  g.initial_validators = doc.initial_validators;
  g.initial_validator_bls_keys = genesis::bls_keys_for(doc, doc.initial_validators);
  g.genesis_time_unix = doc.genesis_time_unix;
  return g;
}

bool build_genesis_canonical_state(const CanonicalDerivationConfig& cfg, const CanonicalGenesisState& genesis,
                                   CanonicalDerivedState* out, std::string* error) {
  if (!out) {
    if (error) *error = "missing-output";
    return false;
  }
  CanonicalDerivedState state;
  state.finalized_height = 0;
  state.finalized_frontier = 0;
  state.finalized_frontier_vector = FrontierVector{};
  state.finalized_lane_roots = FrontierLaneRoots{};
  state.finalized_identity = FinalizedIdentity::genesis(genesis.genesis_artifact_id);
  state.finalized_timestamp = genesis.genesis_time_unix;
  state.last_finality_certificate_hash = zero_hash();
  state.finalized_randomness = initial_finalized_randomness(cfg.network, cfg.chain_id);
  state.committee_epoch_randomness_cache[1] = state.finalized_randomness;
  state.validators.set_rules(ValidatorRules{
      .min_bond = std::max<std::uint64_t>(cfg.validator_bond_min_amount, cfg.validator_min_bond_override),
      .warmup_blocks = cfg.validator_warmup_blocks,
      .cooldown_blocks = cfg.validator_cooldown_blocks,
  });
  if (!genesis.initial_validator_bls_keys.empty() &&
      genesis.initial_validator_bls_keys.size() != genesis.initial_validators.size()) {
    if (error) *error = "genesis-bls-keys-mismatch";
    return false;
  }
  for (std::size_t i = 0; i < genesis.initial_validators.size(); ++i) {
    const auto& pub = genesis.initial_validators[i];
    ValidatorInfo vi;
    vi.status = ValidatorStatus::ACTIVE;
    vi.joined_height = 0;
    vi.bonded_amount = genesis_validator_bond_amount();
    vi.operator_id = pub;
    vi.has_bond = true;
    vi.bond_outpoint = OutPoint{zero_hash(), 0};
    if (!genesis.initial_validator_bls_keys.empty()) vi.bls_pubkey = genesis.initial_validator_bls_keys[i];
    state.validators.upsert(pub, vi);
  }
  state.availability_state.current_epoch = committee_epoch_start(1, cfg.network.committee_epoch_blocks);
  refresh_availability_operator_state(cfg, state.finalized_randomness, state.validators, false, &state.availability_state);
  const auto difficulty_bits = ticket_difficulty_bits_for_epoch(cfg, state, 1, state.validators.active_sorted(1).size());
  AvailabilityCommitteeDecision genesis_decision;
  const auto genesis_active = finalized_committee_candidates_for_height(cfg, state, 1, difficulty_bits, &genesis_decision);
  storage::FinalizedCommitteeCheckpoint checkpoint;
  checkpoint.epoch_start_height = 1;
  checkpoint.epoch_seed = committee_epoch_seed(state.finalized_randomness, 1);
  checkpoint.ticket_difficulty_bits = difficulty_bits;
  checkpoint.derivation_mode = genesis_decision.mode;
  checkpoint.fallback_reason = genesis_decision.fallback_reason;
  checkpoint.availability_eligible_operator_count = genesis_decision.eligible_operator_count;
  checkpoint.availability_min_eligible_operators = genesis_decision.min_eligible_operators;
  checkpoint.adaptive_target_committee_size = genesis_decision.adaptive.target_committee_size;
  checkpoint.adaptive_min_eligible = genesis_decision.adaptive.min_eligible_operators;
  checkpoint.adaptive_min_bond = genesis_decision.adaptive.min_bond;
  checkpoint.qualified_depth = genesis_decision.adaptive.qualified_depth;
  checkpoint.target_expand_streak = genesis_decision.adaptive.target_expand_streak;
  checkpoint.target_contract_streak = genesis_decision.adaptive.target_contract_streak;
  checkpoint.ordered_members = select_finalized_committee(genesis_active, checkpoint.epoch_seed,
                                                          std::min<std::size_t>(
                                                              {cfg.max_committee,
                                                               static_cast<std::size_t>(genesis_decision.effective_committee_size),
                                                               genesis_active.size()}));
  checkpoint.ordered_operator_ids.reserve(checkpoint.ordered_members.size());
  checkpoint.ordered_base_weights.reserve(checkpoint.ordered_members.size());
  checkpoint.ordered_ticket_bonus_bps.reserve(checkpoint.ordered_members.size());
  checkpoint.ordered_final_weights.reserve(checkpoint.ordered_members.size());
  checkpoint.ordered_ticket_hashes.reserve(checkpoint.ordered_members.size());
  checkpoint.ordered_ticket_nonces.reserve(checkpoint.ordered_members.size());
  for (const auto& pub : checkpoint.ordered_members) {
    auto it = std::find_if(genesis_active.begin(), genesis_active.end(), [&](const auto& candidate) {
      return candidate.pubkey == pub;
    });
    if (it == genesis_active.end()) {
      if (error) *error = "genesis-checkpoint-member-missing-from-candidates";
      return false;
    }
    checkpoint.ordered_operator_ids.push_back(it->selection_id == PubKey32{} ? it->pubkey : it->selection_id);
    checkpoint.ordered_base_weights.push_back(it->effective_weight);
    checkpoint.ordered_ticket_bonus_bps.push_back(it->ticket_bonus_bps);
    checkpoint.ordered_final_weights.push_back(finalized_committee_candidate_strength(*it));
    checkpoint.ordered_ticket_hashes.push_back(it->ticket_work_hash);
    checkpoint.ordered_ticket_nonces.push_back(it->ticket_nonce);
  }
  assign_checkpoint_bls_keys(state.validators, &checkpoint);
  state.finalized_committee_checkpoints[1] = checkpoint;
  state.state_commitment = consensus_state_commitment(cfg, state);
  *out = std::move(state);
  return true;
}

std::uint64_t genesis_validator_bond_amount() { return kAdaptiveMinBondFloor; }

bool verify_frontier_record_against_state(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& prev,
                                          const CanonicalFrontierRecord& record,
                                          FrontierExecutionResult* recomputed, std::string* error,
                                          std::string* validation_diagnostics) {
  auto set_diag = [&](std::string msg) {
    if (validation_diagnostics) *validation_diagnostics = std::move(msg);
  };
  auto set_error = [&](const std::string& code) {
    if (error) *error = code;
  };
  auto fail_with = [&](const std::string& code, std::string diag) {
    set_error(code);
    set_diag(std::move(diag));
    return false;
  };
  auto hash_of_bytes = [](const Bytes& b) -> std::string {
    return hex_encode32(crypto::sha256d(b));
  };
  auto signer_list_fingerprint = [](const std::vector<FinalitySig>& sigs) -> std::string {
    codec::ByteWriter w;
    for (const auto& sig : sigs) {
      w.bytes_fixed(sig.validator_pubkey);
      w.bytes_fixed(sig.signature);
    }
    return hex_encode32(crypto::sha256d(w.data()));
  };
  auto pub_u64_map_fingerprint = [](const std::map<PubKey32, std::uint64_t>& values) -> std::string {
    codec::ByteWriter w;
    w.varint(values.size());
    for (const auto& [pub, amount] : values) {
      w.bytes_fixed(pub);
      w.u64le(amount);
    }
    return hex_encode32(crypto::sha256d(w.data()));
  };
  auto settlement_outputs_fingerprint =
      [](const std::vector<std::pair<PubKey32, std::uint64_t>>& outputs) -> std::string {
    codec::ByteWriter w;
    w.varint(outputs.size());
    for (const auto& [pub, amount] : outputs) {
      w.bytes_fixed(pub);
      w.u64le(amount);
    }
    return hex_encode32(crypto::sha256d(w.data()));
  };
  auto append_settlement_input_diagnostics = [&](std::string* diag, const FrontierTransition& received,
                                                 const FrontierTransition& expected) {
    if (!diag) return;
    std::ostringstream oss;
    oss << *diag
        << " settlement received{epoch=" << received.settlement.settlement_epoch_start
        << ",fees_current=" << received.settlement.current_fees
        << ",fees_settled=" << received.settlement.settled_epoch_fees
        << ",rewards_settled=" << received.settlement.settled_epoch_rewards
        << ",reserve_subsidy=" << received.settlement.reserve_subsidy_units
        << ",outputs_count=" << received.settlement.outputs.size()
        << ",outputs_fp=" << settlement_outputs_fingerprint(received.settlement.outputs)
        << ",payload_fp=" << hash_of_bytes(received.settlement.serialize())
        << "} expected{epoch=" << expected.settlement.settlement_epoch_start
        << ",fees_current=" << expected.settlement.current_fees
        << ",fees_settled=" << expected.settlement.settled_epoch_fees
        << ",rewards_settled=" << expected.settlement.settled_epoch_rewards
        << ",reserve_subsidy=" << expected.settlement.reserve_subsidy_units
        << ",outputs_count=" << expected.settlement.outputs.size()
        << ",outputs_fp=" << settlement_outputs_fingerprint(expected.settlement.outputs)
        << ",payload_fp=" << hash_of_bytes(expected.settlement.serialize())
        << "}";
    const auto settlement_epoch = settlement_epoch_for_height(cfg, received.height);
    if (!settlement_epoch.has_value()) {
      oss << " local_inputs{settlement_epoch=none}";
      *diag = oss.str();
      return;
    }
    oss << " local_inputs{settlement_epoch=" << *settlement_epoch;
    auto state_it = prev.epoch_reward_states.find(*settlement_epoch);
    if (state_it == prev.epoch_reward_states.end()) {
      oss << ",state=missing}";
      *diag = oss.str();
      return;
    }
    const auto& state = state_it->second;
    auto adjusted_reward_scores = state.reward_score_units;
    const auto& econ = active_economics_policy(cfg.network, received.height);
    for (auto& [pub, score] : adjusted_reward_scores) {
      const auto expected_it = state.expected_participation_units.find(pub);
      const auto observed_it = state.observed_participation_units.find(pub);
      const std::uint64_t expected_units = expected_it == state.expected_participation_units.end() ? 0 : expected_it->second;
      const std::uint64_t observed_units = observed_it == state.observed_participation_units.end() ? 0 : observed_it->second;
      const std::uint32_t participation_bps =
          expected_units == 0
              ? 10'000U
              : static_cast<std::uint32_t>(wide::mul_div_u64(std::min(observed_units, expected_units), 10'000ULL,
                                                             expected_units));
      score = apply_participation_penalty_bps(score, participation_bps, econ.participation_threshold_bps);
    }
    const std::uint64_t effective_fee_pool = received.height >= EMISSION_BLOCKS ? state.fee_pool_units : 0;
    const std::uint64_t effective_reserve_subsidy = received.height >= EMISSION_BLOCKS ? state.reserve_subsidy_units : 0;
    oss << ",settled=" << (state.settled ? "true" : "false")
        << ",total_reward_units=" << state.total_reward_units
        << ",fee_pool_units_raw=" << state.fee_pool_units
        << ",fee_pool_units_effective=" << effective_fee_pool
        << ",reserve_subsidy_units_raw=" << state.reserve_subsidy_units
        << ",reserve_subsidy_units_effective=" << effective_reserve_subsidy
        << ",reward_scores_raw_count=" << state.reward_score_units.size()
        << ",reward_scores_raw_fp=" << pub_u64_map_fingerprint(state.reward_score_units)
        << ",reward_scores_adjusted_count=" << adjusted_reward_scores.size()
        << ",reward_scores_adjusted_fp=" << pub_u64_map_fingerprint(adjusted_reward_scores)
        << ",onboarding_scores_count=" << state.onboarding_score_units.size()
        << ",onboarding_scores_fp=" << pub_u64_map_fingerprint(state.onboarding_score_units)
        << ",expected_participation_fp=" << pub_u64_map_fingerprint(state.expected_participation_units)
        << ",observed_participation_fp=" << pub_u64_map_fingerprint(state.observed_participation_units)
        << "}";
    *diag = oss.str();
  };
  const auto reconstruct_frontier_cursor_from_ordered_records =
      [&](const std::vector<Bytes>& ordered_records, FrontierVector* next_vector, FrontierLaneRoots* next_lane_roots,
          std::string* cursor_error) -> bool {
    if (!next_vector || !next_lane_roots) {
      if (cursor_error) *cursor_error = "missing-frontier-cursor-output";
      return false;
    }
    *next_vector = prev.finalized_frontier_vector;
    *next_lane_roots = prev.finalized_lane_roots;
    for (const auto& raw : ordered_records) {
      const auto identity = ingress_record_identity(raw);
      if (!identity.has_value()) {
        if (cursor_error) *cursor_error = "frontier-certified-ingress-parse-failed";
        return false;
      }
      const auto lane = identity->lane;
      if (lane >= finalis::INGRESS_LANE_COUNT) {
        if (cursor_error) *cursor_error = "frontier-certified-ingress-lane-out-of-range";
        return false;
      }
      ++next_vector->lane_max_seq[lane];
      (*next_lane_roots)[lane] = compute_lane_root_append((*next_lane_roots)[lane], crypto::sha256d(raw));
    }
    return true;
  };

  const auto build_validation_context = [&](std::uint64_t height) {
    const auto min_bond_amount = effective_validator_min_bond_for_height(cfg, prev, height);
    return SpecialValidationContext{
        .network = &cfg.network,
        .chain_id = &cfg.chain_id,
        .validators = &prev.validators,
        .current_height = height,
        .enforce_variable_bond_range = true,
        .min_bond_amount = min_bond_amount,
        .max_bond_amount = std::max<std::uint64_t>(cfg.validator_bond_max_amount, min_bond_amount),
        .unbond_delay_blocks = cfg.network.unbond_delay_blocks,
        .is_committee_member =
            [&](const PubKey32& pub, std::uint64_t h, std::uint32_t r) {
              const auto committee = canonical_committee_for_height_round(cfg, prev, h, r);
              return std::find(committee.begin(), committee.end(), pub) != committee.end();
            },
        .finalized_hash_at_height =
            [&](std::uint64_t h) -> std::optional<Hash32> {
              if (h == 0) return zero_hash();
              if (cfg.finalized_hash_at_height) return cfg.finalized_hash_at_height(h);
              if (h == prev.finalized_height) return prev.finalized_identity.id;
              return std::nullopt;
            },
        .confidential_policy = &cfg.confidential_policy,
        .base_fee_per_kib = prev.base_fee_per_kib,
        .timed_bond_lien =
            [&](const PubKey32& pub, std::uint64_t h) {
              return timed_bond_lien(prev, pub, h, cfg.network.committee_epoch_blocks);
            },
        .upgrade_signal_admission =
            [&, height](const PubKey32& validator, const Hash32& upgrade_id) {
              return upgrade_signal_admission_error(prev.upgrade_records, prev.validators, height,
                                                    validator, upgrade_id);
            },
    };
  };

  bool has_lane_records = false;
  for (const auto& lane : record.lane_records) {
    if (!lane.empty()) {
      has_lane_records = true;
      break;
    }
  }
  // The leader's only say in finalized randomness is its VRF output for (parent randomness, height).
  if (!crypto::vrf_verify(record.transition.leader_pubkey, record.transition.leader_vrf_proof,
                          leader_vrf_alpha(prev.finalized_randomness, record.transition.height))) {
    if (error) *error = "frontier-leader-vrf-invalid";
    return false;
  }
  if (!has_lane_records) {
    if (record.ordered_records.size() !=
        (record.transition.next_frontier >= record.transition.prev_frontier
             ? static_cast<std::size_t>(record.transition.next_frontier - record.transition.prev_frontier)
             : std::numeric_limits<std::size_t>::max())) {
      if (error) *error = "frontier-ingress-slice-size-mismatch";
      return false;
    }
    const auto expected_height = prev.finalized_height + 1;
    if (record.transition.height != expected_height) {
      if (error) *error = "frontier-height-not-sequential";
      return false;
    }
    if (!finalized_identity_valid_for_frontier_parent(prev)) {
      if (error) *error = "frontier-parent-identity-kind-mismatch";
      return false;
    }
    if (record.transition.prev_finalized_hash != prev.finalized_identity.id) {
      if (error) *error = "frontier-prev-finalized-hash-mismatch";
      return false;
    }
    if (record.transition.prev_finality_link_hash != prev.last_finality_certificate_hash) {
      if (error) *error = "frontier-prev-finality-link-mismatch";
      return false;
    }
    if (!child_timestamp_valid(cfg.network, prev, record.transition.timestamp)) {
      if (error) *error = "frontier-timestamp-not-increasing";
      return false;
    }
    if (record.transition.prev_frontier != prev.finalized_frontier) {
      if (error) *error = "frontier-prev-frontier-mismatch";
      return false;
    }
    if (record.transition.next_frontier < record.transition.prev_frontier) {
      if (error) *error = "frontier-non-monotone";
      return false;
    }
    const auto expected_next_frontier =
        record.transition.prev_frontier + static_cast<std::uint64_t>(record.ordered_records.size());
    if (record.transition.next_frontier != expected_next_frontier) {
      if (error) *error = "frontier-continuity-mismatch";
      return false;
    }
    // prev_state_root is checked against execution's recomputation below.
    const auto expected_slice_commitment = frontier_ordered_slice_commitment(record.ordered_records);
    if (record.transition.ordered_slice_commitment != expected_slice_commitment) {
      if (error) *error = "frontier-ordered-slice-commitment-mismatch";
      return false;
    }
    auto vctx = build_validation_context(record.transition.height);
    const auto timed = timed_execution_context_for(cfg, prev, record.transition.height,
                                                   record.transition.prev_time_signature,
                                                   &record.transition.long_time_signatures);
    FrontierExecutionResult result;
    if (!execute_frontier_slice(prev.utxos, prev.confidential_pool_value, prev.finalized_frontier, record.ordered_records,
                                &vctx, &result, error, true, nullptr, &timed)) {
      if (error && error->empty()) *error = "frontier-execution-failed";
      return false;
    }
    FrontierVector reconstructed_next_vector{};
    FrontierLaneRoots reconstructed_next_lane_roots{};
    if (!reconstruct_frontier_cursor_from_ordered_records(record.ordered_records, &reconstructed_next_vector, &reconstructed_next_lane_roots,
                                            error)) {
      return false;
    }
    result.transition.prev_vector = prev.finalized_frontier_vector;
    result.transition.next_vector = reconstructed_next_vector;
    result.transition.ingress_commitment =
        frontier_ingress_commitment(result.transition.prev_vector, result.transition.next_vector, reconstructed_next_lane_roots);
    result.next_lane_roots = reconstructed_next_lane_roots;
    if (record.transition.prev_vector != result.transition.prev_vector) {
      if (error) *error = "frontier-prev-vector-mismatch";
      return false;
    }
    if (record.transition.next_vector != result.transition.next_vector) {
      if (error) *error = "frontier-next-vector-mismatch";
      return false;
    }
    if (record.transition.ingress_commitment != result.transition.ingress_commitment) {
      if (error) *error = "frontier-ingress-commitment-mismatch";
      return false;
    }
    if (result.transition.prev_frontier != record.transition.prev_frontier) {
      if (error) *error = "frontier-prev-frontier-recompute-mismatch";
      return false;
    }
    if (result.transition.next_frontier != record.transition.next_frontier) {
      if (error) *error = "frontier-next-frontier-mismatch";
      return false;
    }
    if (result.transition.prev_state_root != record.transition.prev_state_root) {
      if (error) *error = "frontier-prev-state-root-recompute-mismatch";
      return false;
    }
    if (result.transition.ordered_slice_commitment != record.transition.ordered_slice_commitment) {
      if (error) *error = "frontier-ordered-slice-recompute-mismatch";
      return false;
    }
    if (result.transition.decisions_commitment != record.transition.decisions_commitment) {
      if (error) *error = "frontier-decisions-commitment-mismatch";
      return false;
    }
    FrontierTransition expected_transition = result.transition;
    const bool have_current_expected = populate_frontier_transition_metadata(
        cfg, prev, record.transition.height, record.transition.round, record.transition.leader_pubkey,
        record.transition.prev_finality_round, record.transition.prev_finality_signers,
        record.transition.prev_time_signature, result.accepted_fee_units,
        result.next_utxos, &expected_transition, error);
    if (!have_current_expected) return false;
    const auto transition_metadata_matches = [&](const FrontierTransition& expected) {
      return record.transition.quorum_threshold == expected.quorum_threshold &&
             record.transition.prev_finality_round == expected.prev_finality_round &&
           record.transition.prev_finality_signers == expected.prev_finality_signers &&
             record.transition.settlement_commitment == record.transition.settlement.commitment() &&
             record.transition.settlement_commitment == expected.settlement_commitment &&
             record.transition.settlement.serialize() == expected.settlement.serialize() &&
             record.transition.next_state_root == expected.next_state_root;
    };
    std::vector<PubKey32> effective_committee = canonical_committee_for_height_round(cfg, prev, record.transition.height,
                                                                                     record.transition.round);
    if (!transition_metadata_matches(expected_transition)) {
      if (record.transition.quorum_threshold != expected_transition.quorum_threshold) {
        return fail_with("frontier-quorum-threshold-mismatch",
                         "field=quorum_threshold height=" + std::to_string(record.transition.height) +
                             " round=" + std::to_string(record.transition.round) +
                             " actual=" + std::to_string(record.transition.quorum_threshold) +
                             " expected=" + std::to_string(expected_transition.quorum_threshold));
      } else if (record.transition.prev_finality_signers != expected_transition.prev_finality_signers) {
        return fail_with("frontier-prev-signers-mismatch",
                         "field=prev_finality_signers height=" + std::to_string(record.transition.height) +
                             " round=" + std::to_string(record.transition.round) +
                             " actual_count=" + std::to_string(record.transition.prev_finality_signers.size()) +
                             " expected_count=" + std::to_string(expected_transition.prev_finality_signers.size()) +
                             " actual_fingerprint=" + signer_list_fingerprint(record.transition.prev_finality_signers) +
                             " expected_fingerprint=" + signer_list_fingerprint(expected_transition.prev_finality_signers));
      } else if (record.transition.settlement_commitment != record.transition.settlement.commitment()) {
        return fail_with("frontier-settlement-self-commitment-mismatch",
                         "field=settlement_commitment_self height=" + std::to_string(record.transition.height) +
                             " round=" + std::to_string(record.transition.round) +
                             " advertised=" + hex_encode32(record.transition.settlement_commitment) +
                             " computed_from_payload=" + hex_encode32(record.transition.settlement.commitment()));
      } else if (record.transition.settlement_commitment != expected_transition.settlement_commitment) {
        std::string diag = "field=settlement_commitment height=" + std::to_string(record.transition.height) +
                           " round=" + std::to_string(record.transition.round) +
                           " actual=" + hex_encode32(record.transition.settlement_commitment) +
                           " expected=" + hex_encode32(expected_transition.settlement_commitment);
        append_settlement_input_diagnostics(&diag, record.transition, expected_transition);
        return fail_with("frontier-settlement-commitment-mismatch", std::move(diag));
      } else if (record.transition.settlement.serialize() != expected_transition.settlement.serialize()) {
        return fail_with("frontier-settlement-mismatch",
                         "field=settlement_payload height=" + std::to_string(record.transition.height) +
                             " round=" + std::to_string(record.transition.round) +
                             " actual_payload_hash=" + hash_of_bytes(record.transition.settlement.serialize()) +
                             " expected_payload_hash=" + hash_of_bytes(expected_transition.settlement.serialize()));
      } else if (record.transition.next_state_root != expected_transition.next_state_root) {
        return fail_with("frontier-next-state-root-mismatch",
                         "field=next_state_root height=" + std::to_string(record.transition.height) +
                             " round=" + std::to_string(record.transition.round) +
                             " actual=" + hex_encode32(record.transition.next_state_root) +
                             " expected=" + hex_encode32(expected_transition.next_state_root));
      }
      return fail_with("frontier-metadata-mismatch",
                       "field=unknown height=" + std::to_string(record.transition.height) +
                           " round=" + std::to_string(record.transition.round));
    }
    result.transition = expected_transition;
    result.effective_committee = std::move(effective_committee);
    apply_frontier_settlement_to_utxos(result.transition, &result.next_utxos);
    if (recomputed) *recomputed = std::move(result);
    return true;
  }

  const auto expected_height = prev.finalized_height + 1;
  if (record.transition.height != expected_height) {
    if (error) *error = "frontier-height-not-sequential";
    return false;
  }
  if (!finalized_identity_valid_for_frontier_parent(prev)) {
    if (error) *error = "frontier-parent-identity-kind-mismatch";
    return false;
  }
  if (record.transition.prev_finalized_hash != prev.finalized_identity.id) {
    if (error) *error = "frontier-prev-finalized-hash-mismatch";
    return false;
  }
  if (record.transition.prev_finality_link_hash != prev.last_finality_certificate_hash) {
    if (error) *error = "frontier-prev-finality-link-mismatch";
    return false;
  }
  if (!child_timestamp_valid(cfg.network, prev, record.transition.timestamp)) {
    if (error) *error = "frontier-timestamp-not-increasing";
    return false;
  }
  if (record.transition.prev_vector != prev.finalized_frontier_vector) {
    if (error) *error = "frontier-prev-vector-mismatch";
    return false;
  }
  for (std::size_t lane = 0; lane < finalis::INGRESS_LANE_COUNT; ++lane) {
    if (record.transition.next_vector.lane_max_seq[lane] < record.transition.prev_vector.lane_max_seq[lane]) {
      if (error) *error = "frontier-vector-rewind lane=" + std::to_string(lane);
      return false;
    }
  }
  if (record.transition.prev_frontier != record.transition.prev_vector.total_count()) {
    if (error) *error = "frontier-prev-frontier-total-mismatch";
    return false;
  }
  if (record.transition.next_frontier != record.transition.next_vector.total_count()) {
    if (error) *error = "frontier-next-frontier-total-mismatch";
    return false;
  }
  if (record.transition.prev_frontier != prev.finalized_frontier) {
    if (error) *error = "frontier-prev-frontier-mismatch";
    return false;
  }
  // prev_state_root is checked against execution's recomputation below.
  auto vctx = build_validation_context(record.transition.height);
  const auto timed = timed_execution_context_for(cfg, prev, record.transition.height,
                                                 record.transition.prev_time_signature,
                                                 &record.transition.long_time_signatures);
  FrontierExecutionResult result;
  const auto parent_tree = utxo_tree_for(prev);
  if (!execute_frontier_lane_prefix(prev.utxos, prev.confidential_pool_value, prev.finalized_frontier_vector,
                                    record.transition.next_vector,
                                    record.lane_records, prev.finalized_lane_roots, &vctx, &result, error,
                                    /*compute_next_state_root=*/false, &parent_tree, &timed)) {
    if (error && error->empty()) *error = "frontier-execution-failed";
    return false;
  }
  if (result.transition.prev_vector != record.transition.prev_vector) {
    if (error) *error = "frontier-prev-vector-recompute-mismatch";
    return false;
  }
  if (result.transition.next_vector != record.transition.next_vector) {
    if (error) *error = "frontier-next-vector-mismatch";
    return false;
  }
  if (result.transition.prev_state_root != record.transition.prev_state_root) {
    if (error) *error = "frontier-prev-state-root-recompute-mismatch";
    return false;
  }
  if (result.transition.ingress_commitment != record.transition.ingress_commitment) {
    if (error) *error = "frontier-ingress-commitment-mismatch";
    return false;
  }
  if (result.transition.ordered_slice_commitment != record.transition.ordered_slice_commitment) {
    if (error) *error = "frontier-ordered-slice-recompute-mismatch";
    return false;
  }
  if (result.transition.decisions_commitment != record.transition.decisions_commitment) {
    if (error) *error = "frontier-decisions-commitment-mismatch";
    return false;
  }
  FrontierTransition expected_transition = result.transition;
  crypto::PersistentSmt settled_tree;
  const bool have_current_expected = populate_frontier_transition_metadata(
      cfg, prev, record.transition.height, record.transition.round, record.transition.leader_pubkey,
      record.transition.prev_finality_round, record.transition.prev_finality_signers,
        record.transition.prev_time_signature, result.accepted_fee_units,
      result.next_utxos, &expected_transition, error, result.has_next_utxo_tree ? &result.next_utxo_tree : nullptr,
      &settled_tree);
  if (!have_current_expected) return false;
  if (result.has_next_utxo_tree) result.next_utxo_tree = std::move(settled_tree);
  const auto transition_metadata_matches = [&](const FrontierTransition& expected) {
    return record.transition.quorum_threshold == expected.quorum_threshold &&
           record.transition.prev_finality_round == expected.prev_finality_round &&
           record.transition.prev_finality_signers == expected.prev_finality_signers &&
           record.transition.settlement_commitment == record.transition.settlement.commitment() &&
           record.transition.settlement_commitment == expected.settlement_commitment &&
           record.transition.settlement.serialize() == expected.settlement.serialize() &&
           record.transition.next_state_root == expected.next_state_root;
  };
  std::vector<PubKey32> effective_committee = canonical_committee_for_height_round(cfg, prev, record.transition.height,
                                                                                   record.transition.round);
  if (!transition_metadata_matches(expected_transition)) {
    if (record.transition.quorum_threshold != expected_transition.quorum_threshold) {
      return fail_with("frontier-quorum-threshold-mismatch",
                       "field=quorum_threshold height=" + std::to_string(record.transition.height) +
                           " round=" + std::to_string(record.transition.round) +
                           " actual=" + std::to_string(record.transition.quorum_threshold) +
                           " expected=" + std::to_string(expected_transition.quorum_threshold));
    } else if (record.transition.prev_finality_signers != expected_transition.prev_finality_signers) {
      return fail_with("frontier-prev-signers-mismatch",
                       "field=prev_finality_signers height=" + std::to_string(record.transition.height) +
                           " round=" + std::to_string(record.transition.round) +
                           " actual_count=" + std::to_string(record.transition.prev_finality_signers.size()) +
                           " expected_count=" + std::to_string(expected_transition.prev_finality_signers.size()) +
                           " actual_fingerprint=" + signer_list_fingerprint(record.transition.prev_finality_signers) +
                           " expected_fingerprint=" + signer_list_fingerprint(expected_transition.prev_finality_signers));
    } else if (record.transition.settlement_commitment != record.transition.settlement.commitment()) {
      return fail_with("frontier-settlement-self-commitment-mismatch",
                       "field=settlement_commitment_self height=" + std::to_string(record.transition.height) +
                           " round=" + std::to_string(record.transition.round) +
                           " advertised=" + hex_encode32(record.transition.settlement_commitment) +
                           " computed_from_payload=" + hex_encode32(record.transition.settlement.commitment()));
    } else if (record.transition.settlement_commitment != expected_transition.settlement_commitment) {
      std::string diag = "field=settlement_commitment height=" + std::to_string(record.transition.height) +
                         " round=" + std::to_string(record.transition.round) +
                         " actual=" + hex_encode32(record.transition.settlement_commitment) +
                         " expected=" + hex_encode32(expected_transition.settlement_commitment);
      append_settlement_input_diagnostics(&diag, record.transition, expected_transition);
      return fail_with("frontier-settlement-commitment-mismatch", std::move(diag));
    } else if (record.transition.settlement.serialize() != expected_transition.settlement.serialize()) {
      return fail_with("frontier-settlement-mismatch",
                       "field=settlement_payload height=" + std::to_string(record.transition.height) +
                           " round=" + std::to_string(record.transition.round) +
                           " actual_payload_hash=" + hash_of_bytes(record.transition.settlement.serialize()) +
                           " expected_payload_hash=" + hash_of_bytes(expected_transition.settlement.serialize()));
    } else if (record.transition.next_state_root != expected_transition.next_state_root) {
      return fail_with("frontier-next-state-root-mismatch",
                       "field=next_state_root height=" + std::to_string(record.transition.height) +
                           " round=" + std::to_string(record.transition.round) +
                           " actual=" + hex_encode32(record.transition.next_state_root) +
                           " expected=" + hex_encode32(expected_transition.next_state_root));
    }
    return fail_with("frontier-metadata-mismatch",
                     "field=unknown height=" + std::to_string(record.transition.height) +
                         " round=" + std::to_string(record.transition.round));
  }
  result.transition = expected_transition;
  result.effective_committee = std::move(effective_committee);
  apply_frontier_settlement_to_utxos(result.transition, &result.next_utxos);
  if (recomputed) *recomputed = std::move(result);
  return true;
}

// check_next_state_commitment is false only for a proposer computing the value it is about to sign.
// An exiting validator whose bond is the outpoint (zero_hash, 0) (genesis bonds; it is not a UTXO, so
// no unbond spend can finalize it) is withdrawn once its unbond delay has passed. Genesis validators
// only while bootstrap penalty-exit protection is active. This is consensus: it changes the committed
// validator set, so every node (live, replaying, syncing) applies it at the same height.
std::uint8_t ticket_difficulty_bits_for_epoch_from_state(const CanonicalDerivationConfig& cfg,
                                                         const CanonicalDerivedState& state,
                                                         std::uint64_t epoch_start_height) {
  return ticket_difficulty_bits_for_epoch(cfg, state, epoch_start_height,
                                          state.validators.active_sorted(epoch_start_height).size());
}

crypto::PersistentSmt utxo_tree_for(const CanonicalDerivedState& state) {
  // apply keeps the tree in step with the UTXO set; a state assembled any other way (genesis, fast
  // start, test fixtures) gets a tree built from its set.
  if (state.utxo_tree.size() == state.utxos.size() && (state.utxos.empty() || state.utxo_tree.size() != 0)) {
    check_utxo_tree_against(state.utxo_tree, state.utxos, "state");
    return state.utxo_tree;
  }
  return utxo_tree_from(state.utxos);
}

static void finalize_matured_unspendable_bond_exits(const CanonicalDerivationConfig& cfg, CanonicalDerivedState* state) {
  const std::uint64_t height = state->finalized_height;
  const std::uint64_t delay = cfg.network.unbond_delay_blocks;
  const bool bootstrap_gate = bootstrap_penalty_exit_protection_active_at_height(
      cfg.network, height == std::numeric_limits<std::uint64_t>::max() ? height : height + 1);
  std::vector<PubKey32> matured;
  for (const auto& [pub, info] : state->validators.all()) {
    if (info.status != ValidatorStatus::EXITING || !info.has_bond) continue;
    if (info.bond_outpoint.txid != zero_hash() || info.bond_outpoint.index != 0) continue;
    if (info.joined_height == 0 && !bootstrap_gate) continue;
    if (info.unbond_height == 0 || info.unbond_height > std::numeric_limits<std::uint64_t>::max() - delay) continue;
    if (height < info.unbond_height + delay) continue;
    matured.push_back(pub);
  }
  for (const auto& pub : matured) (void)state->validators.finalize_withdrawal(pub);
}

bool apply_frontier_record_impl(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& prev,
                                const CanonicalFrontierRecord& record, bool check_next_state_commitment,
                                CanonicalDerivedState* out, std::string* error,
                                std::set<Hash32>* accepted_txids = nullptr, Hash32* post_state_out = nullptr) {
  if (!out) {
    if (error) *error = "missing-output";
    return false;
  }
  FrontierExecutionResult recomputed;
  if (!verify_frontier_record_against_state(cfg, prev, record, &recomputed, error)) {
    return false;
  }

  CanonicalDerivedState next = prev;
  mark_epoch_reward_settled_for_height(cfg, record.transition.height, &next);
  {
    // Invariant: the subsidy paid by this transition's settlement is exactly the
    // amount debited from the reserve by closing the epoch (0 when nothing settles).
    std::uint64_t debited = 0;
    if (const auto settlement_epoch = settlement_epoch_for_height(cfg, record.transition.height);
        settlement_epoch.has_value()) {
      const auto prev_it = prev.epoch_reward_states.find(*settlement_epoch);
      if (prev_it != prev.epoch_reward_states.end() && !prev_it->second.settled) {
        debited = next.epoch_reward_states[*settlement_epoch].reserve_subsidy_units;
      }
    }
    if (record.transition.settlement.reserve_subsidy_units != debited) {
      if (error) *error = "frontier-reserve-subsidy-mismatch";
      return false;
    }
  }
  // Participation recorded in this transition belongs to the parent height:
  // account it against the parent committee. prev_finality_signers has
  // already been verified by verify_frontier_record_against_state above.
  ParentFinalityContext parent;
  if (!resolve_parent_finality_context(cfg, prev, record.transition.prev_finality_round, &parent, error)) return false;
  std::vector<PubKey32> parent_participants;
  parent_participants.reserve(record.transition.prev_finality_signers.size());
  for (const auto& sig : record.transition.prev_finality_signers) parent_participants.push_back(sig.validator_pubkey);
  accrue_frontier_epoch_reward(cfg, next.validators, &next.epoch_reward_states, record.transition, parent.committee);
  update_validator_liveness_from_observed_participants(cfg, &next, record.transition.height, parent.committee,
                                                       parent_participants,
                                                       liveness_min_heights_rule_active(cfg.network, prev));
  // Burned coins (slashed bonds) are not lost to the fixed supply: they return to the reserve.
  if (const auto burned = burned_output_units(recomputed.accepted_txs); burned > 0) {
    next.epoch_reward_states[committee_epoch_start(record.transition.height, cfg.network.committee_epoch_blocks)]
        .recycled_units += burned;
  }
  const UtxoSetV2 pre_utxos = next.utxos;
  if (accepted_txids) {
    accepted_txids->clear();
    for (const auto& tx : recomputed.accepted_txs) accepted_txids->insert(txid_any(tx));
    for (const auto& [key, tx] : recomputed.opened_escrows) accepted_txids->insert(tx.txid());
  }
  apply_validator_state_changes_from_txs(cfg, &next, recomputed.accepted_txs, 0, pre_utxos,
                                         record.transition.height);
  account_confidential_supply(pre_utxos, recomputed.accepted_txs, record.transition.height, &next.confidential_supply);
  next.finalized_height = record.transition.height;
  finalize_matured_unspendable_bond_exits(cfg, &next);
  next.finalized_frontier = recomputed.transition.next_frontier;
  next.finalized_frontier_vector = recomputed.transition.next_vector;
  next.finalized_lane_roots = recomputed.next_lane_roots;
  next.utxos = std::move(recomputed.next_utxos);
  next.utxo_tree = recomputed.has_next_utxo_tree ? std::move(recomputed.next_utxo_tree) : crypto::PersistentSmt{};
  next.confidential_pool_value = recomputed.next_confidential_pool_value;
  {
    // How full this block was, by bytes or by records, steers the next block's base fee.
    std::uint64_t bytes = 0;
    for (const auto& tx : recomputed.accepted_txs) bytes += serialize_any_tx(tx).size();
    const std::uint64_t by_bytes = wide::mul_div_u64(bytes, 1'000'000ULL, kMaxFrontierSliceBytes);
    const std::uint64_t by_records =
        wide::mul_div_u64(recomputed.accepted_txs.size(), 1'000'000ULL, kMaxFrontierSliceRecords);
    next.base_fee_per_kib = next_base_fee_per_kib(prev.base_fee_per_kib, std::max(by_bytes, by_records));
  }
  apply_timed_escrows(recomputed, &next.timed_escrows, &next.timed_key_sets);
  next.last_timed_settlements = recomputed.settlements;
  next.finalized_identity = FinalizedIdentity::transition(record.transition.transition_id());
  next.finalized_timestamp = record.transition.timestamp;
  next.last_finality_certificate_hash = frontier_finality_link_hash(record.transition);
  next.finalized_randomness = advance_finalized_randomness(prev.finalized_randomness, record.transition);
  // The full signer count of a height is only known once its child records it,
  // so the parent entry is completed here, and the new height starts at its
  // quorum (the minimum it is known to have), matching the quorum-truncated
  // certificate that fast-start restores for the tip.
  if (parent.has_parent) {
    if (auto it = next.finalized_block_metadata.find(parent.height); it != next.finalized_block_metadata.end()) {
      it->second.signature_count = static_cast<std::uint32_t>(parent_participants.size());
    }
  }
  next.finalized_block_metadata[next.finalized_height] = CanonicalFinalizedMetadata{
      .round = record.transition.round,
      .quorum_threshold = record.transition.quorum_threshold,
      .signature_count = record.transition.quorum_threshold,
  };
  update_availability_from_frontier(cfg, record, &next.availability_state);
  const auto next_epoch = committee_epoch_start(next.finalized_height + 1, cfg.network.committee_epoch_blocks);
  if (next.availability_state.current_epoch == 0) next.availability_state.current_epoch = next_epoch;
  advance_availability_epoch(cfg, next.finalized_randomness, next.validators, next_epoch, &next.availability_state);
  availability::normalize_availability_persistent_state(&next.availability_state);
  if (!availability::validate_availability_persistent_state_for_live_derivation(next.availability_state, cfg.availability,
                                                                                error)) {
    if (error && error->empty()) *error = "availability-state-invalid-after-frontier-apply";
    return false;
  }
  if (committee_epoch_start(next.finalized_height + 1, cfg.network.committee_epoch_blocks) == next.finalized_height + 1) {
    const auto next_epoch_start = next.finalized_height + 1;
    next.committee_epoch_randomness_cache[next_epoch_start] = next.finalized_randomness;
    // decision 8a: an activation whose support fell below the operator threshold does not happen;
    // decided before committee(next) is derived, so the old rules continue.
    cancel_unsupported_upgrade_activations(next.validators, next_epoch_start, &next.upgrade_records);
    storage::FinalizedCommitteeCheckpoint checkpoint;
    if (!derive_next_epoch_checkpoint_from_state(cfg, next, next_epoch_start, &checkpoint, error)) return false;
    if (!validate_next_epoch_checkpoint_from_state(cfg, next, next_epoch_start, checkpoint, error)) return false;
    if (!validate_checkpoint_schedule_for_height(cfg, next, checkpoint, next_epoch_start, error)) {
      if (error && error->empty()) *error = "checkpoint-schedule-validation-failed";
      return false;
    }
    // Signaled activation §3.3: lock-in is judged against committee(L+1), derived just above.
    advance_upgrade_records_at_epoch_end(cfg, next.validators, checkpoint, &next.upgrade_records);
    next.finalized_committee_checkpoints[next_epoch_start] = std::move(checkpoint);
  }
  prune_consensus_history(cfg, &next);
  // verify_frontier_record_against_state checked next_state_root against the settled UTXO set,
  // which is next.utxos.
  const auto post_state = consensus_post_state_commitment(cfg, next, &record.transition.next_state_root);
  if (check_next_state_commitment && post_state != record.transition.next_state_commitment) {
    if (error) {
      *error = "frontier-next-state-commitment-mismatch height=" + std::to_string(record.transition.height) +
               " actual=" + hex_encode32(record.transition.next_state_commitment) +
               " expected=" + hex_encode32(post_state);
    }
    return false;
  }
  next.state_commitment = consensus_state_commitment_from_post_state(next, post_state);
  if (post_state_out) *post_state_out = post_state;
  *out = std::move(next);
  return true;
}

bool apply_frontier_record(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& prev,
                           const CanonicalFrontierRecord& record, CanonicalDerivedState* out, std::string* error,
                           std::set<Hash32>* accepted_txids) {
  return apply_frontier_record_impl(cfg, prev, record, true, out, error, accepted_txids);
}

bool verify_frontier_finality_certificate(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state,
                                          const FrontierTransition& transition, const FinalityCertificate& cert,
                                          std::string* error) {
  return verify_frontier_finality_certificate_against_state(cfg, state, transition, cert, error);
}

bool derive_frontier_next_state_commitment(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& prev,
                                           const CanonicalFrontierRecord& record, Hash32* out, std::string* error) {
  CanonicalDerivedState next;
  return apply_frontier_record_impl(cfg, prev, record, false, &next, error, nullptr, out);
}

bool derive_canonical_state_from_frontier_chain(const CanonicalDerivationConfig& cfg,
                                                const CanonicalDerivedState& initial_state,
                                                const std::vector<CanonicalFrontierRecord>& chain,
                                                CanonicalDerivedState* out, std::string* error) {
  CanonicalDerivedState state = initial_state;
  for (const auto& record : chain) {
    CanonicalDerivedState next;
    if (!apply_frontier_record_impl(cfg, state, record, true, &next, error)) return false;
    state = std::move(next);
  }
  state.state_commitment = consensus_state_commitment(cfg, state);
  if (out) *out = std::move(state);
  return true;
}

bool derive_canonical_state_from_frontier_storage(const CanonicalDerivationConfig& cfg,
                                                  const CanonicalDerivedState& initial_state,
                                                  const storage::DB& db,
                                                  CanonicalDerivedState* out, std::string* error,
                                                  const FrontierReplayObserver& on_applied) {
  CanonicalDerivedState state = initial_state;
  const auto finalized_frontier_height = db.get_finalized_frontier_height();
  if (!finalized_frontier_height.has_value()) {
    if (out) *out = std::move(state);
    return true;
  }

  for (std::uint64_t height = 1; height <= *finalized_frontier_height; ++height) {
    const auto transition_id = db.get_frontier_transition_by_height(height);
    if (!transition_id.has_value()) {
      if (error) *error = "frontier-storage-missing-height-mapping height=" + std::to_string(height);
      return false;
    }
    const auto transition_bytes = db.get_frontier_transition(*transition_id);
    if (!transition_bytes.has_value()) {
      if (error) *error = "frontier-storage-missing-transition height=" + std::to_string(height) +
                          " transition=" + hex_encode32(*transition_id);
      return false;
    }
    const auto transition = FrontierTransition::parse(*transition_bytes);
    if (!transition.has_value()) {
      if (error) *error = "frontier-storage-invalid-transition height=" + std::to_string(height) +
                          " transition=" + hex_encode32(*transition_id);
      return false;
    }
    if (transition->transition_id() != *transition_id) {
      if (error) *error = "frontier-storage-transition-id-mismatch height=" + std::to_string(height) +
                          " expected=" + hex_encode32(*transition_id) +
                          " actual=" + hex_encode32(transition->transition_id());
      return false;
    }

    const auto cert = db.get_finality_certificate_by_height(height);
    if (!cert.has_value()) {
      if (error) *error = "frontier-storage-missing-finality-certificate height=" + std::to_string(height);
      return false;
    }
    if (!verify_frontier_finality_certificate_against_state(cfg, state, *transition, *cert, error)) return false;

    CanonicalFrontierRecord record;
    if (!load_certified_frontier_record_from_storage(db, *transition, &record, error)) return false;
    CanonicalDerivedState next;
    if (!apply_frontier_record_impl(cfg, state, record, true, &next, error)) return false;
    state = std::move(next);
    if (on_applied) on_applied(state, *transition, *cert);
  }

  state.state_commitment = consensus_state_commitment(cfg, state);
  if (out) *out = std::move(state);
  return true;
}

namespace {

std::uint64_t floor_epochs_back(const CanonicalDerivationConfig& cfg, std::uint64_t finalized_height,
                                std::uint64_t epochs) {
  const std::uint64_t epoch_blocks = std::max<std::uint64_t>(1, cfg.network.committee_epoch_blocks);
  const std::uint64_t next_epoch = committee_epoch_start(finalized_height + 1, cfg.network.committee_epoch_blocks);
  const std::uint64_t span = epochs * epoch_blocks;
  return next_epoch > span ? next_epoch - span : 0;
}

}  // namespace

std::uint64_t retained_checkpoint_floor(const CanonicalDerivationConfig& cfg, std::uint64_t finalized_height) {
  const std::uint64_t epoch_blocks = std::max<std::uint64_t>(1, cfg.network.committee_epoch_blocks);
  const std::uint64_t unbond_epochs = (cfg.network.unbond_delay_blocks + epoch_blocks - 1) / epoch_blocks;
  return floor_epochs_back(cfg, finalized_height, std::max<std::uint64_t>(unbond_epochs + 2, kRetainedMetadataEpochs));
}

std::uint64_t retained_metadata_floor(const CanonicalDerivationConfig& cfg, std::uint64_t finalized_height) {
  return floor_epochs_back(cfg, finalized_height, kRetainedMetadataEpochs);
}

void prune_consensus_history(const CanonicalDerivationConfig& cfg, CanonicalDerivedState* state) {
  if (!state) return;
  const auto checkpoint_floor = retained_checkpoint_floor(cfg, state->finalized_height);
  const auto metadata_floor = retained_metadata_floor(cfg, state->finalized_height);
  const std::uint64_t epoch_blocks = std::max<std::uint64_t>(1, cfg.network.committee_epoch_blocks);
  const std::uint64_t next_epoch = committee_epoch_start(state->finalized_height + 1, cfg.network.committee_epoch_blocks);
  const std::uint64_t reward_floor = next_epoch > 2 * epoch_blocks ? next_epoch - 2 * epoch_blocks : 0;
  // The maps are ordered by height/epoch: drop the prefix below each floor.
  state->finalized_committee_checkpoints.erase(state->finalized_committee_checkpoints.begin(),
                                               state->finalized_committee_checkpoints.lower_bound(checkpoint_floor));
  state->finalized_block_metadata.erase(state->finalized_block_metadata.begin(),
                                        state->finalized_block_metadata.lower_bound(metadata_floor));
  state->committee_epoch_randomness_cache.erase(state->committee_epoch_randomness_cache.begin(),
                                                state->committee_epoch_randomness_cache.lower_bound(metadata_floor));
  std::erase_if(state->epoch_reward_states,
                [&](const auto& entry) { return entry.first < reward_floor && entry.second.settled; });
}

Hash32 checkpoint_commitment_key(std::uint64_t epoch_start_height) {
  codec::ByteWriter key;
  key.bytes(Bytes{'S', 'C', '-', 'C', 'H', 'K'});
  key.u64le(epoch_start_height);
  return crypto::sha256(key.data());
}

Bytes checkpoint_commitment_value(const storage::FinalizedCommitteeCheckpoint& checkpoint) {
  codec::ByteWriter w;
  w.u64le(checkpoint.epoch_start_height);
  w.bytes_fixed(checkpoint.epoch_seed);
  w.u8(checkpoint.ticket_difficulty_bits);
  w.u8(static_cast<std::uint8_t>(checkpoint.derivation_mode));
  w.u8(static_cast<std::uint8_t>(checkpoint.fallback_reason));
  w.u64le(checkpoint.availability_eligible_operator_count);
  w.u64le(checkpoint.availability_min_eligible_operators);
  w.u64le(checkpoint.adaptive_target_committee_size);
  w.u64le(checkpoint.adaptive_min_eligible);
  w.u64le(checkpoint.adaptive_min_bond);
  w.u64le(checkpoint.qualified_depth);
  w.u32le(checkpoint.target_expand_streak);
  w.u32le(checkpoint.target_contract_streak);
  auto append_pubkeys = [&](const std::vector<PubKey32>& pubs) {
    w.varint(pubs.size());
    for (const auto& pub : pubs) w.bytes_fixed(pub);
  };
  auto append_u64s = [&](const std::vector<std::uint64_t>& nums) {
    w.varint(nums.size());
    for (const auto num : nums) w.u64le(num);
  };
  auto append_u32s = [&](const std::vector<std::uint32_t>& nums) {
    w.varint(nums.size());
    for (const auto num : nums) w.u32le(num);
  };
  auto append_hashes = [&](const std::vector<Hash32>& hashes) {
    w.varint(hashes.size());
    for (const auto& hash : hashes) w.bytes_fixed(hash);
  };
  append_pubkeys(checkpoint.ordered_members);
  append_pubkeys(checkpoint.ordered_operator_ids);
  append_u64s(checkpoint.ordered_base_weights);
  append_u32s(checkpoint.ordered_ticket_bonus_bps);
  append_u64s(checkpoint.ordered_final_weights);
  append_hashes(checkpoint.ordered_ticket_hashes);
  append_u64s(checkpoint.ordered_ticket_nonces);
  w.varint(checkpoint.ordered_bls_keys.size());
  for (const auto& key : checkpoint.ordered_bls_keys) w.bytes_fixed(key);
  return w.take();
}

std::optional<storage::FinalizedCommitteeCheckpoint> parse_checkpoint_commitment_value(const Bytes& bytes) {
  storage::FinalizedCommitteeCheckpoint c;
  const bool ok = codec::parse_exact(bytes, [&](codec::ByteReader& r) {
    auto start = r.u64le();
    auto seed = r.bytes_fixed<32>();
    auto difficulty = r.u8();
    auto mode = r.u8();
    auto reason = r.u8();
    auto eligible = r.u64le();
    auto min_eligible = r.u64le();
    auto target = r.u64le();
    auto adaptive_min_eligible = r.u64le();
    auto adaptive_min_bond = r.u64le();
    auto depth = r.u64le();
    auto expand = r.u32le();
    auto contract = r.u32le();
    if (!start || !seed || !difficulty || !mode || !reason || !eligible || !min_eligible || !target ||
        !adaptive_min_eligible || !adaptive_min_bond || !depth || !expand || !contract) {
      return false;
    }
    c.epoch_start_height = *start;
    c.epoch_seed = *seed;
    c.ticket_difficulty_bits = *difficulty;
    c.derivation_mode = static_cast<storage::FinalizedCommitteeDerivationMode>(*mode);
    c.fallback_reason = static_cast<storage::FinalizedCommitteeFallbackReason>(*reason);
    c.availability_eligible_operator_count = *eligible;
    c.availability_min_eligible_operators = *min_eligible;
    c.adaptive_target_committee_size = *target;
    c.adaptive_min_eligible = *adaptive_min_eligible;
    c.adaptive_min_bond = *adaptive_min_bond;
    c.qualified_depth = *depth;
    c.target_expand_streak = *expand;
    c.target_contract_streak = *contract;
    // Each list is bounded by the bytes left, so a hostile count cannot force a large allocation.
    auto read_count = [&](std::size_t item_size) -> std::optional<std::size_t> {
      auto n = r.varint();
      if (!n || *n > r.remaining() / item_size) return std::nullopt;
      return static_cast<std::size_t>(*n);
    };
    auto read_hashes = [&](std::vector<Hash32>* out) {
      auto n = read_count(32);
      if (!n) return false;
      for (std::size_t i = 0; i < *n; ++i) {
        auto h = r.bytes_fixed<32>();
        if (!h) return false;
        out->push_back(*h);
      }
      return true;
    };
    auto read_u64s = [&](std::vector<std::uint64_t>* out) {
      auto n = read_count(8);
      if (!n) return false;
      for (std::size_t i = 0; i < *n; ++i) {
        auto v = r.u64le();
        if (!v) return false;
        out->push_back(*v);
      }
      return true;
    };
    auto read_u32s = [&](std::vector<std::uint32_t>* out) {
      auto n = read_count(4);
      if (!n) return false;
      for (std::size_t i = 0; i < *n; ++i) {
        auto v = r.u32le();
        if (!v) return false;
        out->push_back(*v);
      }
      return true;
    };
    auto read_bls_keys = [&](std::vector<crypto::BlsPublicKey>* out) {
      auto n = read_count(crypto::kBlsPublicKeyBytes);
      if (!n) return false;
      for (std::size_t i = 0; i < *n; ++i) {
        auto k = r.bytes_fixed<crypto::kBlsPublicKeyBytes>();
        if (!k) return false;
        out->push_back(*k);
      }
      return true;
    };
    return read_hashes(&c.ordered_members) && read_hashes(&c.ordered_operator_ids) &&
           read_u64s(&c.ordered_base_weights) && read_u32s(&c.ordered_ticket_bonus_bps) &&
           read_u64s(&c.ordered_final_weights) && read_hashes(&c.ordered_ticket_hashes) &&
           read_u64s(&c.ordered_ticket_nonces) && read_bls_keys(&c.ordered_bls_keys);
  });
  if (!ok) return std::nullopt;
  return c;
}

std::vector<std::pair<Hash32, Bytes>> checkpoint_commitment_leaves(
    const std::map<std::uint64_t, storage::FinalizedCommitteeCheckpoint>& checkpoints) {
  std::vector<std::pair<Hash32, Bytes>> leaves;
  leaves.reserve(checkpoints.size());
  for (const auto& [epoch, checkpoint] : checkpoints) {
    leaves.push_back({checkpoint_commitment_key(epoch), checkpoint_commitment_value(checkpoint)});
  }
  return leaves;
}

Bytes consensus_post_state_preimage(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state,
                                    const Hash32* known_utxo_root) {
  // known_utxo_root lets a caller that already verified frontier_utxo_state_root(state.utxos) skip
  // the most expensive tree; both use the same leaves.
  Hash32 utxo_root{};
  if (known_utxo_root) {
    utxo_root = *known_utxo_root;
  } else {
    std::vector<std::pair<Hash32, Bytes>> utxo_leaves;
    utxo_leaves.reserve(state.utxos.size());
    for (const auto& [op, ue] : state.utxos) {
      utxo_leaves.push_back({utxo_commitment_key(op), utxo_commitment_value(ue)});
    }
    utxo_root = crypto::SparseMerkleTree::compute_root_from_leaves(utxo_leaves);
  }
  std::vector<std::pair<Hash32, Bytes>> validator_leaves;
  validator_leaves.reserve(state.validators.all().size());
  for (const auto& [pub, info] : state.validators.all()) {
    validator_leaves.push_back({validator_commitment_key(pub), validator_commitment_value(info, cfg.validation_rules_version)});
  }
  const auto validator_root = crypto::SparseMerkleTree::compute_root_from_leaves(validator_leaves);

  std::vector<std::pair<Hash32, Bytes>> reward_leaves;
  reward_leaves.reserve(state.epoch_reward_states.size());
  for (const auto& [epoch, reward_state] : state.epoch_reward_states) {
    codec::ByteWriter w;
    w.u64le(epoch);
    w.u64le(reward_state.total_reward_units);
    w.u64le(reward_state.fee_pool_units);
    w.u64le(reward_state.reserve_accrual_units);
    w.u64le(reward_state.reserve_subsidy_units);
    w.u64le(reward_state.recycled_units);
    w.u8(reward_state.settled ? 1 : 0);
    auto append_map = [&](const std::map<PubKey32, std::uint64_t>& m) {
      w.varint(m.size());
      for (const auto& [pub, value] : m) {
        w.bytes_fixed(pub);
        w.u64le(value);
      }
    };
    append_map(reward_state.reward_score_units);
    append_map(reward_state.expected_participation_units);
    append_map(reward_state.observed_participation_units);
    codec::ByteWriter key;
    key.bytes(Bytes{'S', 'C', '-', 'R', 'E', 'W'});
    key.u64le(epoch);
    reward_leaves.push_back({crypto::sha256(key.data()), w.take()});
  }
  const auto reward_root = crypto::SparseMerkleTree::compute_root_from_leaves(reward_leaves);

  const auto checkpoint_root =
      crypto::SparseMerkleTree::compute_root_from_leaves(checkpoint_commitment_leaves(state.finalized_committee_checkpoints));

  std::vector<std::pair<Hash32, Bytes>> availability_operator_leaves;
  availability_operator_leaves.reserve(state.availability_state.operators.size());
  for (const auto& operator_state : state.availability_state.operators) {
    codec::ByteWriter key;
    key.bytes(Bytes{'S', 'C', '-', 'A', 'V', 'O'});
    key.bytes_fixed(operator_state.operator_pubkey);
    codec::ByteWriter value;
    value.bytes_fixed(operator_state.operator_pubkey);
    value.u64le(operator_state.bond);
    value.u8(static_cast<std::uint8_t>(operator_state.status));
    value.u64le(static_cast<std::uint64_t>(operator_state.service_score) ^ 0x8000000000000000ULL);
    value.u64le(operator_state.successful_audits);
    value.u64le(operator_state.late_audits);
    value.u64le(operator_state.missed_audits);
    value.u64le(operator_state.invalid_audits);
    value.u64le(operator_state.warmup_epochs);
    value.u64le(operator_state.retained_prefix_count);
    availability_operator_leaves.push_back({crypto::sha256(key.data()), value.take()});
  }
  const auto availability_operator_root = crypto::SparseMerkleTree::compute_root_from_leaves(availability_operator_leaves);

  std::vector<std::pair<Hash32, Bytes>> availability_prefix_leaves;
  availability_prefix_leaves.reserve(state.availability_state.retained_prefixes.size());
  for (const auto& prefix : state.availability_state.retained_prefixes) {
    codec::ByteWriter key;
    key.bytes(Bytes{'S', 'C', '-', 'A', 'V', 'P'});
    key.bytes_fixed(prefix.prefix_id);
    codec::ByteWriter value;
    value.u32le(prefix.lane_id);
    value.u64le(prefix.start_seq);
    value.u64le(prefix.end_seq);
    value.bytes_fixed(prefix.prefix_id);
    value.bytes_fixed(prefix.payload_commitment);
    value.bytes_fixed(prefix.chunk_root);
    value.u64le(prefix.byte_length);
    value.u32le(prefix.chunk_count);
    value.u64le(prefix.certified_height);
    availability_prefix_leaves.push_back({crypto::sha256(key.data()), value.take()});
  }
  const auto availability_prefix_root = crypto::SparseMerkleTree::compute_root_from_leaves(availability_prefix_leaves);

  // Block metadata in the retained window: ticket difficulty derives from it.
  std::vector<std::pair<Hash32, Bytes>> metadata_leaves;
  metadata_leaves.reserve(state.finalized_block_metadata.size());
  for (const auto& [height, meta] : state.finalized_block_metadata) {
    codec::ByteWriter key;
    key.bytes(Bytes{'S', 'C', '-', 'B', 'M', 'D'});
    key.u64le(height);
    codec::ByteWriter value;
    value.u32le(meta.round);
    value.u32le(meta.quorum_threshold);
    value.u32le(meta.signature_count);
    metadata_leaves.push_back({crypto::sha256(key.data()), value.take()});
  }
  const auto metadata_root = crypto::SparseMerkleTree::compute_root_from_leaves(metadata_leaves);

  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'P', 'O', 'S', 'T', '-', 'S', 'T', 'A', 'T', 'E', '-', 'V', '1'});
  w.u64le(state.finalized_height);
  w.u64le(state.finalized_frontier);
  w.bytes_fixed(utxo_root);
  w.bytes_fixed(validator_root);
  w.bytes_fixed(state.finalized_randomness);
  w.bytes_fixed(reward_root);
  w.u64le(state.protocol_reserve_balance_units);
  w.bytes_fixed(checkpoint_root);
  w.u64le(state.availability_state.current_epoch);
  // Availability evidence is intentionally excluded here. The consensus
  // commitment binds only the consensus-relevant availability epoch, operator
  // state, and retained-prefix set used by live eligibility and checkpoint
  // derivation.
  w.bytes_fixed(availability_operator_root);
  w.bytes_fixed(availability_prefix_root);
  w.u64le(state.validator_join_window_start_height);
  w.u32le(state.validator_join_count_in_window);
  w.u64le(state.validator_liveness_window_start_height);
  w.u64le(state.confidential_pool_value);
  w.bytes_fixed(metadata_root);
  w.bytes_fixed(timed_escrow_commitment_root(state.timed_escrows));
  w.bytes_fixed(queued_join_commitment_root(state.validator_join_requests));
  w.u64le(state.base_fee_per_kib);
  // Appended only once a signal exists, which no height below upgrade_signal_activation_height can
  // hold: every earlier commitment, recorded history included, keeps its preimage (INVARIANTS D10).
  if (!state.upgrade_records.empty()) w.bytes_fixed(upgrade_records_commitment_root(state.upgrade_records));
  return w.take();
}

Hash32 queued_join_commitment_root(const std::map<Hash32, ValidatorJoinRequest>& requests) {
  std::vector<std::pair<Hash32, Bytes>> leaves;
  for (const auto& [txid, req] : requests) {
    if (req.status != ValidatorJoinRequestStatus::REQUESTED) continue;
    codec::ByteWriter k;
    k.bytes(Bytes{'S', 'C', '-', 'P', 'J', 'R'});
    k.u64le(req.requested_height);
    k.bytes_fixed(txid);
    codec::ByteWriter v;
    v.bytes_fixed(req.validator_pubkey);
    v.bytes_fixed(req.payout_pubkey);
    v.bytes_fixed(req.bond_outpoint.txid);
    v.u32le(req.bond_outpoint.index);
    v.u64le(req.bond_amount);
    v.bytes_fixed(req.bls_pubkey);
    leaves.push_back({crypto::sha256(k.data()), v.take()});
  }
  return crypto::SparseMerkleTree::compute_root_from_leaves(leaves);
}

Hash32 timed_escrow_commitment_root(const TimedEscrowState& escrows) {
  std::vector<std::pair<Hash32, Bytes>> leaves;
  leaves.reserve(escrows.size());
  for (const auto& [key, tx] : escrows) {
    codec::ByteWriter k;
    k.bytes(Bytes{'S', 'C', '-', 'T', 'E', 'S'});
    k.u64le(key.unlock_height);
    k.u64le(key.inclusion_height);
    k.u32le(key.inclusion_index);
    const auto txid = tx.txid();  // covers every field of the envelope
    leaves.push_back({crypto::sha256(k.data()), Bytes(txid.begin(), txid.end())});
  }
  return crypto::SparseMerkleTree::compute_root_from_leaves(leaves);
}

Hash32 consensus_post_state_commitment(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state,
                                       const Hash32* known_utxo_root) {
  return crypto::sha256d(consensus_post_state_preimage(cfg, state, known_utxo_root));
}

Hash32 consensus_state_commitment(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state) {
  return consensus_state_commitment_from_post_state(state, consensus_post_state_commitment(cfg, state));
}

Hash32 consensus_state_commitment_from_post_state(const CanonicalDerivedState& state, const Hash32& post_state_commitment) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'C', 'A', 'N', 'O', 'N', '-', 'S', 'T', 'A', 'T', 'E', '-', 'V', '3'});
  // The canonical state commitment intentionally binds only the finalized
  // identity value. Artifact kind remains a compatibility-sensitive concern at
  // storage/runtime boundaries, not part of this commitment format.
  w.bytes_fixed(state.finalized_identity.id);
  w.bytes_fixed(state.last_finality_certificate_hash);
  w.bytes_fixed(post_state_commitment);
  return crypto::sha256d(w.data());
}

std::uint64_t qualified_depth_at_checkpoint(const ValidatorRegistry& validators, std::uint64_t height,
                                            std::uint64_t effective_min_bond,
                                            const availability::AvailabilityPersistentState& availability_state,
                                            const availability::AvailabilityConfig& availability_cfg,
                                            const UpgradeRecords* upgrades) {
  std::set<PubKey32> qualified_operators;
  std::map<PubKey32, const availability::AvailabilityOperatorState*> availability_by_operator;
  for (const auto& operator_state : availability_state.operators) {
    availability_by_operator[operator_state.operator_pubkey] = &operator_state;
  }
  for (const auto& [pub, info] : validators.all()) {
    const auto operator_id = canonical_operator_id(pub, info);
    if (!operator_eligible_under_upgrades(upgrades, operator_id, height)) continue;
    const auto availability_it = availability_by_operator.find(operator_id);
    const auto eligibility = committee_eligibility_at_checkpoint(
        validators, pub, info, height, effective_min_bond,
        availability_it == availability_by_operator.end() ? nullptr : availability_it->second, availability_cfg, true);
    if (eligibility.eligible) qualified_operators.insert(operator_id);
  }
  return static_cast<std::uint64_t>(qualified_operators.size());
}

// Spec §5: availability_min_eligible_operators = committee_size + 3.
std::uint64_t derive_adaptive_min_eligible(std::uint64_t target_committee_size) {
  return target_committee_size + 3;
}

// Spec §8: leaving FALLBACK needs min + 2 eligible operators (min and min + 1 stay
// HYSTERESIS_RECOVERY_PENDING). The +2 margin damps oscillation; it shrinks only for the tiny
// minimums of the single-operator bootstrap regime, where no margin can be reached.
std::uint64_t fallback_recovery_threshold(std::uint64_t min_eligible_operators) {
  if (min_eligible_operators <= 3) return min_eligible_operators;
  if (min_eligible_operators <= 7) return min_eligible_operators + 1;
  return min_eligible_operators + 2;
}

std::uint64_t derive_adaptive_min_bond(std::uint64_t target_committee_size, std::uint64_t qualified_depth) {
  if (qualified_depth <= 3) return kAdaptiveMinBondFloor;
  const std::uint64_t depth = std::max<std::uint64_t>(1, qualified_depth);
  constexpr std::uint64_t kScale = 100'000'000ULL;
  constexpr std::uint64_t kScaleSqrt = 10'000ULL;
  const std::uint64_t scaled_ratio = wide::mul_div_u64(target_committee_size, kScale, depth);
  const std::uint64_t multiplier = integer_sqrt(scaled_ratio);
  const std::uint64_t scaled = wide::mul_div_u64(kAdaptiveMinBondBase, multiplier, kScaleSqrt);
  return std::min<std::uint64_t>(kAdaptiveMinBondCeiling, std::max<std::uint64_t>(kAdaptiveMinBondFloor, scaled));
}

AdaptiveCheckpointParameters adaptive_checkpoint_parameters_from_metadata(
    const std::optional<storage::FinalizedCommitteeCheckpoint>& checkpoint) {
  AdaptiveCheckpointParameters adaptive;
  if (!checkpoint.has_value()) return adaptive;
  if (checkpoint->adaptive_target_committee_size != 0) {
    adaptive.target_committee_size = checkpoint->adaptive_target_committee_size;
  }
  if (checkpoint->adaptive_min_eligible != 0) adaptive.min_eligible_operators = checkpoint->adaptive_min_eligible;
  if (checkpoint->adaptive_min_bond != 0) adaptive.min_bond = checkpoint->adaptive_min_bond;
  adaptive.qualified_depth = checkpoint->qualified_depth;
  adaptive.target_expand_streak = checkpoint->target_expand_streak;
  adaptive.target_contract_streak = checkpoint->target_contract_streak;
  return adaptive;
}

std::uint64_t derive_adaptive_committee_target(const std::optional<storage::FinalizedCommitteeCheckpoint>& previous_checkpoint,
                                               std::uint64_t qualified_depth, std::uint32_t* expand_streak,
                                               std::uint32_t* contract_streak) {
  // Spec §5: allowed_targets = {16, 24}, initial_target = 16,
  // expand 16 -> 24 if qualified_depth >= 30 for 4 consecutive epochs,
  // contract 24 -> 16 if qualified_depth <= 22 for 6 consecutive epochs.
  constexpr std::uint64_t kSmallTarget = 16;
  constexpr std::uint64_t kLargeTarget = 24;
  constexpr std::uint64_t kExpandMinDepth = 30;
  constexpr std::uint32_t kExpandEpochs = 4;
  constexpr std::uint64_t kContractMaxDepth = 22;
  constexpr std::uint32_t kContractEpochs = 6;
  const auto prior = adaptive_checkpoint_parameters_from_metadata(previous_checkpoint);
  std::uint64_t target = (prior.target_committee_size == kSmallTarget || prior.target_committee_size == kLargeTarget)
                             ? prior.target_committee_size
                             : kSmallTarget;
  std::uint32_t expand = 0;
  std::uint32_t contract = 0;
  // Persisted streaks count consecutive qualifying epochs; any non-qualifying epoch resets them,
  // so one-epoch membership fluctuations cannot change the committee target.
  if (target == kSmallTarget && qualified_depth >= kExpandMinDepth) {
    expand = std::min<std::uint32_t>(kExpandEpochs, prior.target_expand_streak + 1);
    if (expand >= kExpandEpochs) target = kLargeTarget;
  } else if (target == kLargeTarget && qualified_depth <= kContractMaxDepth) {
    contract = std::min<std::uint32_t>(kContractEpochs, prior.target_contract_streak + 1);
    if (contract >= kContractEpochs) target = kSmallTarget;
  }
  if (expand_streak) *expand_streak = expand;
  if (contract_streak) *contract_streak = contract;
  return target;
}

AdaptiveCheckpointParameters derive_adaptive_checkpoint_parameters(
    const std::optional<storage::FinalizedCommitteeCheckpoint>& previous_checkpoint, std::uint64_t qualified_depth) {
  AdaptiveCheckpointParameters adaptive = adaptive_checkpoint_parameters_from_metadata(previous_checkpoint);
  adaptive.qualified_depth = qualified_depth;
  adaptive.target_committee_size = derive_adaptive_committee_target(previous_checkpoint, qualified_depth,
                                                                    &adaptive.target_expand_streak,
                                                                    &adaptive.target_contract_streak);
  adaptive.min_eligible_operators = derive_adaptive_min_eligible(adaptive.target_committee_size);
  adaptive.min_bond = derive_adaptive_min_bond(adaptive.target_committee_size, qualified_depth);
  return adaptive;
}

bool bootstrap_availability_grace_active(const ValidatorRegistry& validators, std::uint64_t height) {
  const auto active = validators.active_sorted(height);
  if (active.size() != 1) return false;
  const auto info = validators.get(active.front());
  if (!info.has_value()) return false;
  const bool genesis_bond = info->bond_outpoint.txid == zero_hash() && info->bond_outpoint.index == 0;
  return info->joined_height == 0 && genesis_bond &&
         canonical_operator_id(active.front(), *info) == active.front();
}

std::vector<PubKey32> emergency_fallback_committee_members(
    const ValidatorRegistry& validators,
    const std::map<std::uint64_t, storage::FinalizedCommitteeCheckpoint>& checkpoints, std::uint64_t epoch_start_height,
    std::uint64_t committee_epoch_blocks, const UpgradeRecords* upgrades) {
  const auto epoch_blocks = std::max<std::uint64_t>(1, committee_epoch_blocks);
  std::vector<PubKey32> out;
  std::set<PubKey32> seen;
  std::uint64_t epoch = epoch_start_height;
  for (std::uint64_t i = 0; i < kEmergencyFallbackLookbackEpochs && out.size() < kEmergencyFallbackMaxMembers; ++i) {
    if (epoch <= epoch_blocks) break;
    epoch -= epoch_blocks;
    const auto it = checkpoints.find(epoch);
    if (it == checkpoints.end()) continue;
    for (const auto& pub : it->second.ordered_members) {
      if (out.size() >= kEmergencyFallbackMaxMembers) break;
      if (!seen.insert(pub).second) continue;
      const auto info = validators.get(pub);
      if (!info.has_value() || !info->has_bond || info->bonded_amount == 0) continue;
      // EXITING operators announced departure and may already be offline. SUSPENDED stays
      // eligible: emergencies follow mass liveness failures, when most prior members are suspended.
      if (info->status == ValidatorStatus::BANNED || info->status == ValidatorStatus::ONBOARDING ||
          info->status == ValidatorStatus::EXITING) {
        continue;
      }
      // Otherwise an emergency after an activation would rebuild the committee from pre-upgrade members.
      if (!operator_eligible_under_upgrades(upgrades, canonical_operator_id(pub, *info), epoch_start_height)) continue;
      out.push_back(pub);
    }
  }
  // A2: the upgrade filter must not turn a recovery the old rule completes into a fail-closed halt,
  // after which no signal could be included. Under an active upgrade with no prior member left,
  // recover any signaler that did not leave (suspended or not), lowest pubkeys first.
  const bool upgrade_governs =
      upgrades != nullptr && std::any_of(upgrades->begin(), upgrades->end(), [&](const auto& entry) {
        return upgrade_active(entry.second, epoch_start_height);
      });
  if (out.empty() && upgrade_governs) {
    for (const auto& [pub, info] : validators.all()) {  // ordered by pubkey
      if (out.size() >= kEmergencyFallbackMaxMembers) break;
      if (!info.has_bond || info.bonded_amount == 0) continue;
      if (info.status == ValidatorStatus::BANNED || info.status == ValidatorStatus::ONBOARDING ||
          info.status == ValidatorStatus::EXITING) {
        continue;
      }
      if (!operator_eligible_under_upgrades(upgrades, canonical_operator_id(pub, info), epoch_start_height)) continue;
      out.push_back(pub);
    }
  }
  std::sort(out.begin(), out.end());
  return out;
}

void assign_checkpoint_bls_keys(const ValidatorRegistry& validators, storage::FinalizedCommitteeCheckpoint* checkpoint) {
  checkpoint->ordered_bls_keys.clear();
  checkpoint->ordered_bls_keys.reserve(checkpoint->ordered_members.size());
  for (const auto& pub : checkpoint->ordered_members) {
    const auto info = validators.get(pub);
    checkpoint->ordered_bls_keys.push_back(info.has_value() ? info->bls_pubkey : crypto::BlsPublicKey{});
  }
}

bool apply_emergency_fallback_committee(const ValidatorRegistry& validators,
                                        const std::map<std::uint64_t, storage::FinalizedCommitteeCheckpoint>& checkpoints,
                                        std::uint64_t committee_epoch_blocks,
                                        storage::FinalizedCommitteeCheckpoint* checkpoint,
                                        const UpgradeRecords* upgrades) {
  const auto members = emergency_fallback_committee_members(validators, checkpoints, checkpoint->epoch_start_height,
                                                            committee_epoch_blocks, upgrades);
  if (members.empty()) return false;
  checkpoint->derivation_mode = storage::FinalizedCommitteeDerivationMode::FALLBACK;
  checkpoint->fallback_reason = storage::FinalizedCommitteeFallbackReason::EMERGENCY_PRIOR_COMMITTEE;
  checkpoint->ordered_members.clear();
  checkpoint->ordered_operator_ids.clear();
  checkpoint->ordered_base_weights.clear();
  checkpoint->ordered_ticket_bonus_bps.clear();
  checkpoint->ordered_final_weights.clear();
  checkpoint->ordered_ticket_hashes.clear();
  checkpoint->ordered_ticket_nonces.clear();
  for (const auto& pub : members) {
    const auto info = validators.get(pub);
    if (!info.has_value()) continue;  // never: emergency_fallback_committee_members keeps registered ones only
    checkpoint->ordered_members.push_back(pub);
    checkpoint->ordered_operator_ids.push_back(canonical_operator_id(pub, *info));
    checkpoint->ordered_base_weights.push_back(info->bonded_amount);
    checkpoint->ordered_ticket_bonus_bps.push_back(0);
    checkpoint->ordered_final_weights.push_back(info->bonded_amount);
    checkpoint->ordered_ticket_hashes.push_back(zero_hash());
    checkpoint->ordered_ticket_nonces.push_back(0);
  }
  return true;
}

bool bootstrap_operator_grandfathered_for_availability(const ValidatorRegistry& validators, const PubKey32& operator_id,
                                                       std::uint64_t height) {
  for (const auto& [validator_pubkey, info] : validators.all()) {
    if (!validators.is_active_for_height(validator_pubkey, height)) continue;
    if (canonical_operator_id(validator_pubkey, info) != operator_id) continue;
    const bool genesis_bond = info.bond_outpoint.txid == zero_hash() && info.bond_outpoint.index == 0;
    if (info.joined_height == 0 && genesis_bond) return true;
  }
  return false;
}

std::uint64_t count_eligible_operators_at_checkpoint(const ValidatorRegistry& validators, std::uint64_t height,
                                                     const availability::AvailabilityPersistentState& availability_state,
                                                     const availability::AvailabilityConfig& availability_cfg,
                                                     const UpgradeRecords* upgrades) {
  std::map<PubKey32, const availability::AvailabilityOperatorState*> availability_by_operator;
  for (const auto& operator_state : availability_state.operators) {
    availability_by_operator[operator_state.operator_pubkey] = &operator_state;
  }

  std::set<PubKey32> counted;
  std::uint64_t out = 0;
  for (const auto& validator_pubkey : validators.active_sorted(height)) {
    const auto info = validators.get(validator_pubkey);
    if (!info.has_value()) continue;
    const auto operator_id = canonical_operator_id(validator_pubkey, *info);
    if (!counted.insert(operator_id).second) continue;
    if (!operator_eligible_under_upgrades(upgrades, operator_id, height)) continue;

    if (bootstrap_operator_grandfathered_for_availability(validators, operator_id, height)) {
      ++out;
      continue;
    }

    const auto availability_it = availability_by_operator.find(operator_id);
    if (availability_it == availability_by_operator.end()) continue;
    if (availability::operator_is_eligible(*availability_it->second, availability_cfg)) ++out;
  }
  return out;
}

availability::AvailabilityConfig availability_config_with_min_bond(const availability::AvailabilityConfig& base,
                                                                   std::uint64_t min_bond) {
  auto cfg = base;
  cfg.min_bond = min_bond;
  return cfg;
}

bool canonical_checkpoints_equal(const storage::FinalizedCommitteeCheckpoint& a,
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

std::optional<PubKey32> empty_active_set_escape_member(const ValidatorRegistry& validators, const UpgradeRecords& upgrades,
                                                       std::uint64_t epoch_start_height) {
  std::optional<PubKey32> out;
  for (const auto& [pub, info] : validators.all()) {
    if (!info.has_bond || info.bonded_amount == 0) continue;
    if (info.status == ValidatorStatus::BANNED || info.status == ValidatorStatus::ONBOARDING) continue;
    if (!operator_eligible_under_upgrades(&upgrades, canonical_operator_id(pub, info), epoch_start_height)) continue;
    if (!out.has_value() || pub < *out) out = pub;
  }
  return out;
}

namespace {

bool derive_checkpoint_with_upgrade_filter(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state,
                                           std::uint64_t epoch_start_height, bool apply_upgrade_filter,
                                           storage::FinalizedCommitteeCheckpoint* out, std::string* error) {
  const UpgradeRecords no_upgrades;
  const UpgradeRecords& upgrades = apply_upgrade_filter ? state.upgrade_records : no_upgrades;
  // Normative implementation anchor:
  // docs/spec/CHECKPOINT_DERIVATION_SPEC.md §16 "DeriveCheckpointForEpoch"
  if (!out) {
    if (error) *error = "missing-checkpoint-output";
    return false;
  }
  if (epoch_start_height == 0) {
    if (error) *error = "invalid-epoch-start";
    return false;
  }
  const auto epoch_randomness = committee_epoch_randomness_for_height(cfg, state, epoch_start_height);
  const auto active_validator_count = state.validators.active_sorted(epoch_start_height).size();
  const auto difficulty_bits = ticket_difficulty_bits_for_epoch(cfg, state, epoch_start_height, active_validator_count);
  AvailabilityCommitteeDecision decision;
  const auto active = finalized_committee_candidates_for_height(cfg, state, epoch_start_height, difficulty_bits, &decision,
                                                               apply_upgrade_filter);
  storage::FinalizedCommitteeCheckpoint checkpoint;
  checkpoint.epoch_start_height = epoch_start_height;
  checkpoint.epoch_seed = committee_epoch_seed(epoch_randomness, epoch_start_height);
  checkpoint.ticket_difficulty_bits = difficulty_bits;
  checkpoint.derivation_mode = decision.mode;
  checkpoint.fallback_reason = decision.fallback_reason;
  checkpoint.availability_eligible_operator_count = decision.eligible_operator_count;
  checkpoint.availability_min_eligible_operators = decision.min_eligible_operators;
  checkpoint.adaptive_target_committee_size = decision.adaptive.target_committee_size;
  checkpoint.adaptive_min_eligible = decision.adaptive.min_eligible_operators;
  checkpoint.adaptive_min_bond = decision.adaptive.min_bond;
  checkpoint.qualified_depth = decision.adaptive.qualified_depth;
  checkpoint.target_expand_streak = decision.adaptive.target_expand_streak;
  checkpoint.target_contract_streak = decision.adaptive.target_contract_streak;
  const auto take = std::min<std::size_t>({cfg.max_committee,
                                           static_cast<std::size_t>(decision.effective_committee_size),
                                           active.size()});
  checkpoint.ordered_members = select_finalized_committee(active, checkpoint.epoch_seed, take);
  checkpoint.ordered_members.reserve(take);
  checkpoint.ordered_operator_ids.reserve(take);
  checkpoint.ordered_base_weights.reserve(take);
  checkpoint.ordered_ticket_bonus_bps.reserve(take);
  checkpoint.ordered_final_weights.reserve(take);
  checkpoint.ordered_ticket_hashes.reserve(take);
  checkpoint.ordered_ticket_nonces.reserve(take);
  for (const auto& pub : checkpoint.ordered_members) {
    auto it = std::find_if(active.begin(), active.end(), [&](const auto& candidate) {
      return candidate.pubkey == pub;
    });
    if (it == active.end()) {
      if (error) *error = "checkpoint-member-missing-from-candidates";
      return false;
    }
    const auto& candidate = *it;
    checkpoint.ordered_operator_ids.push_back(candidate.selection_id == PubKey32{} ? candidate.pubkey : candidate.selection_id);
    checkpoint.ordered_base_weights.push_back(candidate.effective_weight);
    checkpoint.ordered_ticket_bonus_bps.push_back(candidate.ticket_bonus_bps);
    checkpoint.ordered_final_weights.push_back(finalized_committee_candidate_strength(candidate));
    checkpoint.ordered_ticket_hashes.push_back(candidate.ticket_work_hash);
    checkpoint.ordered_ticket_nonces.push_back(candidate.ticket_nonce);
  }
  if (checkpoint.ordered_members.empty() && active_validator_count == 0 &&
      empty_active_set_epoch_escape_active_at_height(cfg.network, epoch_start_height)) {
    if (auto fallback = empty_active_set_escape_member(state.validators, upgrades, epoch_start_height); fallback.has_value()) {
      auto info = state.validators.get(*fallback);
      if (!info.has_value()) {
        if (error) *error = "escape-fallback-validator-missing-info";
        return false;
      }
      checkpoint.derivation_mode = storage::FinalizedCommitteeDerivationMode::FALLBACK;
      checkpoint.fallback_reason = storage::FinalizedCommitteeFallbackReason::INSUFFICIENT_ELIGIBLE_OPERATORS;
      checkpoint.ordered_members = {*fallback};
      checkpoint.ordered_operator_ids = {canonical_operator_id(*fallback, *info)};
      checkpoint.ordered_base_weights = {info->bonded_amount};
      checkpoint.ordered_ticket_bonus_bps = {0};
      checkpoint.ordered_final_weights = {info->bonded_amount};
      checkpoint.ordered_ticket_hashes = {zero_hash()};
      checkpoint.ordered_ticket_nonces = {0};
    }
  }
  // Never derive an empty committee: recover from recent prior committees, else fail closed.
  if (checkpoint.ordered_members.empty() &&
      !apply_emergency_fallback_committee(state.validators, state.finalized_committee_checkpoints,
                                          cfg.network.committee_epoch_blocks, &checkpoint,
                                          apply_upgrade_filter ? &state.upgrade_records : nullptr)) {
    if (error) *error = "empty-committee-no-emergency-fallback";
    return false;
  }
  assign_checkpoint_bls_keys(state.validators, &checkpoint);
  *out = std::move(checkpoint);
  return true;
}

}  // namespace

bool derive_next_epoch_checkpoint_from_state(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state,
                                             std::uint64_t epoch_start_height,
                                             storage::FinalizedCommitteeCheckpoint* out, std::string* error) {
  std::string filtered_error;  // local: the retry must not depend on whether the caller wants the error
  if (derive_checkpoint_with_upgrade_filter(cfg, state, epoch_start_height, true, out, &filtered_error)) return true;
  // decision 8b (SIGNALED_ACTIVATION §3.4.2): with no signaler left to seat, even by emergency recovery,
  // derive by the rule without the upgrade filter instead of failing closed. Liveness over "every
  // seat is a signaler": no block could otherwise include a late signal. A seated non-signaler signs
  // once it runs the new binary, which signals in its first block; from then on the filter seats it.
  const bool upgrade_governs = std::any_of(state.upgrade_records.begin(), state.upgrade_records.end(),
                                           [&](const auto& entry) { return upgrade_active(entry.second, epoch_start_height); });
  if (!upgrade_governs || filtered_error != "empty-committee-no-emergency-fallback") {
    if (error) *error = filtered_error;
    return false;
  }
  return derive_checkpoint_with_upgrade_filter(cfg, state, epoch_start_height, false, out, error);
}

bool validate_next_epoch_checkpoint_from_state(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state,
                                               std::uint64_t epoch_start_height,
                                               const storage::FinalizedCommitteeCheckpoint& checkpoint,
                                               std::string* error) {
  storage::FinalizedCommitteeCheckpoint recomputed;
  if (!derive_next_epoch_checkpoint_from_state(cfg, state, epoch_start_height, &recomputed, error)) return false;
  if (!canonical_checkpoints_equal(recomputed, checkpoint)) {
    if (error) *error = "checkpoint-recomputation-mismatch";
    return false;
  }
  return true;
}

bool validate_checkpoint_schedule_for_height(const CanonicalDerivationConfig& cfg, const CanonicalDerivedState& state,
                                             const storage::FinalizedCommitteeCheckpoint& checkpoint,
                                             std::uint64_t height, std::string* error) {
  if (checkpoint.ordered_members.empty()) {
    if (error) *error = "empty-checkpoint-committee";
    return false;
  }
  const auto schedule = proposer_schedule_from_checkpoint(cfg, state, checkpoint, height);
  if (schedule.empty()) {
    if (error) *error = "empty-proposer-schedule";
    return false;
  }
  std::set<PubKey32> committee(checkpoint.ordered_members.begin(), checkpoint.ordered_members.end());
  if (committee.size() != checkpoint.ordered_members.size()) {
    if (error) *error = "duplicate-checkpoint-members";
    return false;
  }
  for (const auto& proposer : schedule) {
    if (committee.find(proposer) == committee.end()) {
      if (error) *error = "schedule-proposer-outside-committee";
      return false;
    }
  }
  return true;
}

bool bootstrap_handoff_complete(const CanonicalDerivedState& state) {
  if (state.finalized_height == 0) return false;
  return state.validators.active_sorted(state.finalized_height + 1).size() >= 2;
}

std::optional<PubKey32> checkpoint_ticket_pow_fallback_member(const storage::FinalizedCommitteeCheckpoint& checkpoint) {
  if (checkpoint.ordered_members.empty()) return std::nullopt;
  const auto ticket_hash_at = [&](std::size_t index) -> Hash32 {
    if (index < checkpoint.ordered_ticket_hashes.size()) return checkpoint.ordered_ticket_hashes[index];
    Hash32 worst{};
    worst.fill(0xff);
    return worst;
  };
  const auto ticket_nonce_at = [&](std::size_t index) -> std::uint64_t {
    if (index < checkpoint.ordered_ticket_nonces.size()) return checkpoint.ordered_ticket_nonces[index];
    return std::numeric_limits<std::uint64_t>::max();
  };

  std::size_t best_index = 0;
  for (std::size_t i = 1; i < checkpoint.ordered_members.size(); ++i) {
    const auto best_hash = ticket_hash_at(best_index);
    const auto cand_hash = ticket_hash_at(i);
    if (cand_hash != best_hash) {
      if (cand_hash < best_hash) best_index = i;
      continue;
    }
    const auto best_nonce = ticket_nonce_at(best_index);
    const auto cand_nonce = ticket_nonce_at(i);
    if (cand_nonce != best_nonce) {
      if (cand_nonce < best_nonce) best_index = i;
      continue;
    }
    if (checkpoint.ordered_members[i] < checkpoint.ordered_members[best_index]) best_index = i;
  }
  return checkpoint.ordered_members[best_index];
}

std::optional<PubKey32> checkpoint_ticket_pow_fallback_member_for_round(const storage::FinalizedCommitteeCheckpoint& checkpoint,
                                                                        std::uint32_t round) {
  if (checkpoint.ordered_members.empty()) return std::nullopt;
  const auto committee_size = static_cast<std::uint32_t>(checkpoint.ordered_members.size());
  if (round < committee_size) return std::nullopt;

  std::vector<std::size_t> ranked(checkpoint.ordered_members.size());
  for (std::size_t i = 0; i < ranked.size(); ++i) ranked[i] = i;

  const auto ticket_hash_at = [&](std::size_t index) -> Hash32 {
    if (index < checkpoint.ordered_ticket_hashes.size()) return checkpoint.ordered_ticket_hashes[index];
    Hash32 worst{};
    worst.fill(0xff);
    return worst;
  };
  const auto ticket_nonce_at = [&](std::size_t index) -> std::uint64_t {
    if (index < checkpoint.ordered_ticket_nonces.size()) return checkpoint.ordered_ticket_nonces[index];
    return std::numeric_limits<std::uint64_t>::max();
  };

  std::sort(ranked.begin(), ranked.end(), [&](std::size_t a, std::size_t b) {
    const auto ah = ticket_hash_at(a);
    const auto bh = ticket_hash_at(b);
    if (ah != bh) return ah < bh;
    const auto an = ticket_nonce_at(a);
    const auto bn = ticket_nonce_at(b);
    if (an != bn) return an < bn;
    return checkpoint.ordered_members[a] < checkpoint.ordered_members[b];
  });

  // LIVENESS: keep rotating by ticket rank. Clamping to the last rank pinned one leader for every
  // round >= 2n - 1; with it down or its proposals out of step, the height never finalized.
  const std::size_t selected = static_cast<std::size_t>(round - committee_size) % ranked.size();
  return checkpoint.ordered_members[ranked[selected]];
}

std::vector<PubKey32> checkpoint_committee_for_round(const storage::FinalizedCommitteeCheckpoint& checkpoint,
                                                     std::uint32_t round) {
  if (checkpoint.ordered_members.size() >= 2) return checkpoint.ordered_members;
  if (round < checkpoint.ordered_members.size()) return checkpoint.ordered_members;
  if (auto fallback = checkpoint_ticket_pow_fallback_member_for_round(checkpoint, round); fallback.has_value()) {
    return {*fallback};
  }
  return {};
}


UpgradeLockInInputs upgrade_lock_in_inputs(const ValidatorRegistry& validators,
                                           const storage::FinalizedCommitteeCheckpoint& next_checkpoint) {
  UpgradeLockInInputs in;
  for (const auto& [pub, info] : validators.all()) {
    if (validators.is_active_for_height(pub, next_checkpoint.epoch_start_height)) {
      in.active_operators.insert(canonical_operator_id(pub, info));
    }
  }
  in.next_committee_operators = next_checkpoint.ordered_operator_ids;
  // Excluding non-signalers must not drop a NORMAL derivation below its minimum. FALLBACK ignores
  // availability already; there the operator threshold keeps the candidate set non-empty.
  if (next_checkpoint.derivation_mode == storage::FinalizedCommitteeDerivationMode::NORMAL) {
    in.min_eligible_operators = static_cast<std::size_t>(next_checkpoint.availability_min_eligible_operators);
  }
  return in;
}

void advance_upgrade_records_at_epoch_end(const CanonicalDerivationConfig& cfg, const ValidatorRegistry& validators,
                                          const storage::FinalizedCommitteeCheckpoint& next_checkpoint,
                                          UpgradeRecords* records) {
  if (records == nullptr || records->empty() || next_checkpoint.epoch_start_height <= 1) return;
  const auto epoch_blocks = std::max<std::uint64_t>(1, cfg.network.committee_epoch_blocks);
  const auto epoch_end_height = next_checkpoint.epoch_start_height - 1;
  const auto in = upgrade_lock_in_inputs(validators, next_checkpoint);
  for (auto it = records->begin(); it != records->end();) {
    advance_upgrade_at_epoch_end(&it->second, epoch_end_height, epoch_blocks, cfg.network.upgrade_signal_window_blocks, in);
    it = it->second.state == UpgradeState::Failed ? records->erase(it) : std::next(it);
  }
}

void cancel_unsupported_upgrade_activations(const ValidatorRegistry& validators, std::uint64_t next_epoch_start,
                                            UpgradeRecords* records) {
  if (records == nullptr || records->empty()) return;
  std::set<PubKey32> active_operators;
  for (const auto& [pub, info] : validators.all()) {
    if (validators.is_active_for_height(pub, next_epoch_start)) active_operators.insert(canonical_operator_id(pub, info));
  }
  for (auto it = records->begin(); it != records->end();) {
    const auto& rec = it->second;
    if (rec.state != UpgradeState::LockedIn || rec.activation_height != next_epoch_start) {
      ++it;
      continue;
    }
    std::size_t support = 0;
    for (const auto& op : rec.signalers) support += active_operators.count(op);
    it = support >= upgrade_operator_threshold(active_operators.size()) ? std::next(it) : records->erase(it);
  }
}

bool canonical_upgrade_active(const CanonicalDerivedState& state, const Hash32& id, std::uint64_t height) {
  const auto it = state.upgrade_records.find(id);
  return it != state.upgrade_records.end() && upgrade_active(it->second, height);
}

bool liveness_min_heights_rule_active(const NetworkConfig& network, const CanonicalDerivedState& parent) {
  const auto height = parent.finalized_height + 1;
  return height >= network.liveness_min_heights_activation_height ||
         canonical_upgrade_active(parent, liveness_min_heights_upgrade_id(network), height);
}

bool block_interval_rule_active(const NetworkConfig& network, const CanonicalDerivedState& parent) {
  if (block_interval_seconds(network) <= 1) return false;  // same as the older rule
  const auto height = parent.finalized_height + 1;
  return height >= network.block_interval_activation_height ||
         canonical_upgrade_active(parent, block_interval_upgrade_id(network), height);
}

std::uint64_t min_child_timestamp_gap(const NetworkConfig& network, const CanonicalDerivedState& parent) {
  return block_interval_rule_active(network, parent) ? block_interval_seconds(network) : 1;
}

bool child_timestamp_valid(const NetworkConfig& network, const CanonicalDerivedState& parent, std::uint64_t timestamp) {
  return timestamp > parent.finalized_timestamp &&
         timestamp - parent.finalized_timestamp >= min_child_timestamp_gap(network, parent);
}

}  // namespace finalis::consensus
