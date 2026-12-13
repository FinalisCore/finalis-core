// SPDX-License-Identifier: MIT

#include "support/test_chain_domain.hpp"
#include "test_framework.hpp"
#include "support/test_validator_bls.hpp"
#include "support/test_leader_vrf.hpp"
#include "support/test_time_signature.hpp"
#include "node/node_internal.hpp"
#include "support/test_paths.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <filesystem>
#include <optional>
#include <random>
#include <set>
#include <stdexcept>

#include "common/address.hpp"
#include "codec/bytes.hpp"
#include "consensus/canonical_derivation.hpp"
#include "consensus/frontier_execution.hpp"
#include "consensus/ingress.hpp"
#include "consensus/randomness.hpp"
#include "crypto/ed25519.hpp"
#include "crypto/hash.hpp"
#include "storage/db.hpp"
#include "utxo/validate.hpp"
#include "utxo/signing.hpp"
#include "wallet/confidential_builder.hpp"

using namespace finalis;

namespace {

Hash32 replay_chain_domain();

using finalis::test::unique_test_base;

crypto::KeyPair key_from_byte(std::uint8_t base) {
  std::array<std::uint8_t, 32> seed{};
  seed.fill(base);
  auto kp = crypto::keypair_from_seed32(seed);
  if (!kp.has_value()) throw std::runtime_error("key derivation failed");
  return *kp;
}

TxOut p2pkh_out_for_pub(const PubKey32& pub, std::uint64_t value) {
  const auto pkh = crypto::h160(Bytes(pub.begin(), pub.end()));
  return TxOut{value, address::p2pkh_script_pubkey(pkh)};
}

Bytes raw_signed_spend(const OutPoint& op, const TxOut& prev, const crypto::KeyPair& from, const PubKey32& to_pub,
                       std::uint64_t value_out) {
  const auto to_pkh = crypto::h160(Bytes(to_pub.begin(), to_pub.end()));
  std::vector<TxOut> outputs{TxOut{value_out, address::p2pkh_script_pubkey(to_pkh)}};
  auto tx = build_signed_p2pkh_tx_single_input(replay_chain_domain(), op, prev, from.private_key, outputs);
  if (!tx.has_value()) throw std::runtime_error("failed to build spend");
  return tx->serialize();
}

Bytes make_p2pkh_script_sig(const Sig64& sig, const PubKey32& pub) {
  Bytes ss;
  ss.push_back(0x40);
  ss.insert(ss.end(), sig.begin(), sig.end());
  ss.push_back(0x20);
  ss.insert(ss.end(), pub.begin(), pub.end());
  return ss;
}

Bytes onboarding_registration_script(const crypto::KeyPair& validator, const PubKey32& payout_pub, const Sig64& pop) {
  const auto bls = test::test_bls_registration(validator);
  OnboardingRegistrationScriptData d{};
  d.validator_pubkey = validator.public_key;
  d.payout_pubkey = payout_pub;
  d.pop = pop;
  d.bls_pubkey = bls.pubkey;
  d.bls_pop = bls.pop;
  return encode_onboarding_registration_script(d);
}

Bytes raw_signed_spend_v2_with_outputs(const OutPoint& op, const crypto::KeyPair& from,
                                       const std::vector<TxOutV2>& outputs, std::uint64_t fee) {
  TxV2 tx;
  tx.inputs.push_back(TxInV2{
      .prev_txid = op.txid,
      .prev_index = op.index,
      .sequence = 0xFFFFFFFF,
      .kind = TxInputKind::Transparent,
      .witness = TransparentInputWitnessV2{},
  });
  tx.outputs = outputs;
  tx.fee = fee;
  tx.balance_proof.excess_commitment = crypto::Commitment33{};
  tx.balance_proof.excess_pubkey.fill(0);
  tx.balance_proof.excess_sig.fill(0);
  auto msg = signing_message_for_input_v2(replay_chain_domain(), tx, 0);
  if (!msg.has_value()) throw std::runtime_error("failed to build v2 sighash");
  auto sig = crypto::ed25519_sign(*msg, from.private_key);
  if (!sig.has_value()) throw std::runtime_error("failed to sign v2 spend");
  std::get<TransparentInputWitnessV2>(tx.inputs[0].witness).script_sig = make_p2pkh_script_sig(*sig, from.public_key);
  return tx.serialize();
}

consensus::CanonicalDerivationConfig test_cfg() {
  consensus::CanonicalDerivationConfig cfg;
  cfg.network = mainnet_network();
  cfg.chain_id.network_name = cfg.network.name;
  cfg.chain_id.magic = cfg.network.magic;
  cfg.chain_id.network_id_hex = hex_encode(Bytes(cfg.network.network_id.begin(), cfg.network.network_id.end()));
  cfg.chain_id.protocol_version = PROTOCOL_VERSION;
  cfg.chain_id.genesis_hash_hex = "frontier-test";
  cfg.chain_id.genesis_source = "test";
  return cfg;
}

// Mainnet's parameters under the old timestamp rule (later than the parent only): testnet-3 below the
// block interval upgrade's activation, and every recorded block there (D10).
consensus::CanonicalDerivationConfig old_timestamp_rule_cfg() {
  auto cfg = test_cfg();
  cfg.network.block_interval_activation_height = std::numeric_limits<std::uint64_t>::max();
  return cfg;
}

// Fixture transactions are signed for test_cfg()'s chain, which replay validates them under.
Hash32 replay_chain_domain() {
  const auto cfg = test_cfg();
  return consensus_chain_domain(cfg.network, cfg.chain_id);
}

consensus::CanonicalDerivationConfig live_activation_cfg() {
  auto cfg = test_cfg();
  cfg.network.committee_epoch_blocks = 4;
  cfg.network.onboarding_admission_pow_difficulty_bits = 0;
  cfg.network.validator_join_admission_pow_difficulty_bits = 0;
  cfg.max_committee = 8;
  cfg.validator_min_bond_override = BOND_AMOUNT;
  cfg.validator_bond_min_amount = BOND_AMOUNT;
  cfg.validator_bond_max_amount = BOND_AMOUNT;
  cfg.validator_warmup_blocks = 1;
  cfg.validator_cooldown_blocks = 2;
  cfg.validator_join_limit_window_blocks = 32;
  cfg.validator_join_limit_max_new = 8;
  cfg.availability.replication_factor = 1;
  cfg.availability.warmup_epochs = 1;
  cfg.availability.min_warmup_audits = 1;
  cfg.availability.min_warmup_success_rate_bps = 10'000;
  cfg.availability.eligibility_min_score = 0;
  cfg.availability_min_eligible_operators = 1;
  return cfg;
}

std::uint64_t live_adaptive_test_bond() {
  return consensus::derive_adaptive_min_bond(16, 1);
}

// Live adaptive target is 16 (spec §5: allowed_targets = {16, 24}); a checkpoint derives in
// NORMAL mode only with at least this many availability-eligible operators.
std::uint64_t live_normal_min_eligible() {
  return consensus::derive_adaptive_checkpoint_parameters(std::nullopt, 0).min_eligible_operators;
}

availability::AvailabilityOperatorState active_availability_operator(const PubKey32& pub) {
  return availability::AvailabilityOperatorState{
      .operator_pubkey = pub,
      .bond = live_adaptive_test_bond(),
      .status = availability::AvailabilityOperatorStatus::ACTIVE,
      .successful_audits = 1,
      .warmup_epochs = 1,
      .retained_prefix_count = 1,
  };
}

// Registers `count` bonded genesis-height operators (key seeds first_seed..) that are
// availability-ACTIVE, so tests exercising NORMAL-mode gating reach the live minimum.
std::vector<crypto::KeyPair> add_active_operators(consensus::CanonicalDerivedState* state, std::uint8_t first_seed,
                                                  std::size_t count) {
  std::vector<crypto::KeyPair> out;
  for (std::size_t i = 0; i < count; ++i) {
    const auto seed = static_cast<std::uint8_t>(first_seed + i);
    auto kp = key_from_byte(seed);
    OutPoint bond{};
    bond.txid.fill(seed);
    bond.txid[0] = 0xEE;
    std::string err;
    if (!state->validators.register_bond(kp.public_key, bond, 0, live_adaptive_test_bond(), &err, kp.public_key)) {
      throw std::runtime_error("add_active_operators register_bond failed: " + err);
    }
    state->availability_state.operators.push_back(active_availability_operator(kp.public_key));
    out.push_back(kp);
  }
  return out;
}

storage::FinalizedCommitteeCheckpoint checkpoint_with_adaptive(
    storage::FinalizedCommitteeDerivationMode mode, const consensus::AdaptiveCheckpointParameters& adaptive) {
  storage::FinalizedCommitteeCheckpoint checkpoint;
  checkpoint.derivation_mode = mode;
  checkpoint.adaptive_target_committee_size = adaptive.target_committee_size;
  checkpoint.adaptive_min_eligible = adaptive.min_eligible_operators;
  checkpoint.adaptive_min_bond = adaptive.min_bond;
  checkpoint.qualified_depth = adaptive.qualified_depth;
  checkpoint.target_expand_streak = adaptive.target_expand_streak;
  checkpoint.target_contract_streak = adaptive.target_contract_streak;
  checkpoint.availability_min_eligible_operators = adaptive.min_eligible_operators;
  return checkpoint;
}

bool committee_eligibility_from_spec_rules(const consensus::ValidatorRegistry& validators, const PubKey32& validator_pubkey,
                                           const consensus::ValidatorInfo& info, std::uint64_t checkpoint_height,
                                           std::uint64_t effective_min_bond,
                                           const availability::AvailabilityOperatorState* availability_state,
                                           const availability::AvailabilityConfig& availability_cfg,
                                           storage::FinalizedCommitteeDerivationMode mode) {
  const bool base_eligible = validators.is_active_for_height(validator_pubkey, checkpoint_height) && info.has_bond &&
                             (info.joined_height == 0 || info.bonded_amount >= effective_min_bond);
  if (!base_eligible) return false;
  if (mode == storage::FinalizedCommitteeDerivationMode::FALLBACK) return true;
  return availability_state != nullptr && availability::operator_is_eligible(*availability_state, availability_cfg);
}

Bytes p2pkh_script_for_pub(const PubKey32& pub) {
  return address::p2pkh_script_pubkey(crypto::h160(Bytes(pub.begin(), pub.end())));
}

availability::InvalidAvailabilityServiceEvidence sample_observability_only_evidence(std::uint8_t base) {
  availability::InvalidAvailabilityServiceEvidence evidence;
  evidence.challenge.challenge_id.fill(base);
  evidence.challenge.epoch = 1;
  evidence.challenge.operator_pubkey = key_from_byte(base).public_key;
  evidence.challenge.prefix_id.fill(static_cast<std::uint8_t>(base + 1));
  evidence.challenge.chunk_index = static_cast<std::uint32_t>(base);
  evidence.challenge.issued_slot = 100 + base;
  evidence.challenge.deadline_slot = 110 + base;
  evidence.challenge.nonce.fill(static_cast<std::uint8_t>(base + 2));
  evidence.response.challenge_id = evidence.challenge.challenge_id;
  evidence.response.operator_pubkey = key_from_byte(static_cast<std::uint8_t>(base + 3)).public_key;
  evidence.response.prefix_id = evidence.challenge.prefix_id;
  evidence.response.chunk_index = evidence.challenge.chunk_index;
  evidence.response.chunk_bytes = Bytes{base, static_cast<std::uint8_t>(base + 4), static_cast<std::uint8_t>(base + 5)};
  evidence.response.responded_slot = 120 + base;
  evidence.response.operator_sig.fill(static_cast<std::uint8_t>(base + 6));
  evidence.violation = availability::InvalidAvailabilityResponseType::INVALID_PROOF;
  return evidence;
}

consensus::CanonicalDerivedState build_parent_state_with_utxo(const consensus::CanonicalDerivationConfig& cfg, std::uint64_t frontier,
                                                              const OutPoint& op, const TxOut& out) {
  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(key_from_byte(90).public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(key_from_byte(90)));

  consensus::CanonicalDerivedState state;
  std::string err;
  if (!consensus::build_genesis_canonical_state(cfg, genesis, &state, &err)) {
    throw std::runtime_error("genesis canonical state failed: " + err);
  }
  state.utxos[op] = UtxoEntry{out};
  state.finalized_frontier = frontier;
  state.finalized_frontier_vector.lane_max_seq[0] = frontier;
  state.state_commitment = consensus::consensus_state_commitment(cfg, state);
  return state;
}

consensus::CertifiedIngressLaneRecords make_lane_records(const consensus::CanonicalDerivedState& parent_state,
                                                         const std::vector<Bytes>& ordered_records,
                                                         FrontierVector* next_vector_out = nullptr,
                                                         std::uint64_t epoch_blocks = 0) {
  consensus::CertifiedIngressLaneRecords lane_records;
  const auto signer = key_from_byte(90);
  FrontierVector next_vector = parent_state.finalized_frontier_vector;
  auto lane_roots = parent_state.finalized_lane_roots;
  const auto next_height = parent_state.finalized_height + 1;
  // A certificate carries its certifier term's first height (the epoch start for the first term).
  const std::uint64_t cert_epoch = (epoch_blocks > 0)
      ? consensus::ingress_certifier_term_start(next_height, epoch_blocks, NetworkConfig{}.ingress_certifier_term_blocks)
      : 1;
  for (const auto& raw : ordered_records) {
    const auto identity = consensus::ingress_record_identity(raw);
    if (!identity.has_value()) throw std::runtime_error("failed to parse ordered test tx");
    const auto lane = identity->lane;
    IngressCertificate cert;
    cert.epoch = cert_epoch;
    cert.lane = lane;
    cert.seq = ++next_vector.lane_max_seq[lane];
    cert.txid = identity->txid;
    cert.tx_hash = crypto::sha256d(raw);
    cert.prev_lane_root = lane_roots[lane];
    const auto signing_hash = cert.signing_hash();
    const auto sig = crypto::ed25519_sign(Bytes(signing_hash.begin(), signing_hash.end()), signer.private_key);
    if (!sig.has_value()) throw std::runtime_error("failed to sign ingress certificate");
    cert.sigs = {FinalitySig{signer.public_key, *sig}};
    lane_roots[lane] = consensus::compute_lane_root_append(lane_roots[lane], cert.tx_hash);
    lane_records[lane].push_back(consensus::CertifiedIngressRecord{cert, raw});
  }
  if (next_vector_out) *next_vector_out = next_vector;
  return lane_records;
}

// Commit round of the parent in these fixtures: the parent's own round (no re-proposals). 0 for genesis.
std::uint32_t fixture_parent_commit_round(const consensus::CanonicalDerivedState& parent_state) {
  auto it = parent_state.finalized_block_metadata.find(parent_state.finalized_height);
  return it == parent_state.finalized_block_metadata.end() ? 0 : it->second.round;
}

// Signs the parent's finalized transition with the single-member test committee
// key (key_from_byte(90)) to form a valid prev_finality_signers record. Empty
// when the parent is genesis.
std::vector<FinalitySig> default_prev_finality_signers(const consensus::CanonicalDerivationConfig& cfg,
                                                       const consensus::CanonicalDerivedState& parent_state) {
  consensus::ParentFinalityContext parent;
  std::string err;
  if (!consensus::resolve_parent_finality_context(cfg, parent_state, fixture_parent_commit_round(parent_state), &parent,
                                                  &err) ||
      !parent.has_parent) {
    return {};
  }
  const auto signer = key_from_byte(90);
  std::vector<FinalitySig> out;
  for (const auto& member : parent.committee) {
    if (member != signer.public_key) continue;
    auto sig = crypto::ed25519_sign(vote_signing_message(consensus_chain_domain(cfg.network, cfg.chain_id), parent.height, parent.round,
                                                         parent.transition_id),
                                    signer.private_key);
    if (sig.has_value()) out.push_back(FinalitySig{member, *sig});
  }
  return out;
}

consensus::CanonicalFrontierRecord make_frontier_record(const consensus::CanonicalDerivedState& parent_state,
                                                        const std::vector<Bytes>& ordered_records,
                                                        const consensus::CanonicalDerivationConfig& cfg = test_cfg(),
                                                        std::uint32_t round = 0,
                                                        const std::vector<FinalitySig>& prev_signers = {},
                                                        const SpecialValidationContext* vctx = nullptr,
                                                        const std::vector<LongTimeSignature>* long_time_signatures = nullptr) {
  FrontierVector next_vector;
  auto lane_records = make_lane_records(parent_state, ordered_records, &next_vector, cfg.network.committee_epoch_blocks);
  // Without an explicit context, validate under the fixture chain identity, as replay does.
  SpecialValidationContext identity_ctx;
  identity_ctx.network = &cfg.network;
  identity_ctx.chain_id = &cfg.chain_id;
  if (!vctx) vctx = &identity_ctx;
  const auto height = parent_state.finalized_height + 1;
  const auto time_signature = test::test_prev_time_signature(cfg, parent_state, {key_from_byte(90)});
  if (!time_signature.has_value()) throw std::runtime_error("parent time signature below threshold");
  const auto timed =
      consensus::timed_execution_context_for(cfg, parent_state, height, *time_signature, long_time_signatures);
  consensus::FrontierExecutionResult result;
  std::string err;
  if (!consensus::execute_frontier_lane_prefix(parent_state.utxos, parent_state.confidential_pool_value, parent_state.finalized_frontier_vector, next_vector,
                                               lane_records, parent_state.finalized_lane_roots, vctx, &result, &err,
                                               true, nullptr, &timed)) {
    throw std::runtime_error("frontier execution failed: " + err);
  }
  const auto leader = consensus::canonical_leader_for_height_round(cfg, parent_state, height, round);
  if (!leader.has_value()) throw std::runtime_error("missing canonical leader");
  const auto signers = prev_signers.empty() ? default_prev_finality_signers(cfg, parent_state) : prev_signers;
  if (!consensus::populate_frontier_transition_metadata(cfg, parent_state, height, round, *leader,
                                                        fixture_parent_commit_round(parent_state), signers,
                                                        *time_signature, result.accepted_fee_units, result.next_utxos, &result.transition,
                                                        &err)) {
    throw std::runtime_error("frontier metadata population failed: " + err);
  }
  if (!test::attach_test_leader_vrf(&result.transition, parent_state.finalized_randomness, {key_from_byte(90)})) {
    throw std::runtime_error("leader vrf: leader is not the fixture validator");
  }
  consensus::CanonicalFrontierRecord record{result.transition, lane_records};
  // Some tests build records that must not apply; those keep a zero commitment and fail elsewhere.
  (void)test::attach_test_next_state_commitment(cfg, parent_state, &record);
  return record;
}

void persist_frontier_record(storage::DB& db, std::uint64_t height, const consensus::CanonicalFrontierRecord& record) {
  ASSERT_TRUE(db.put_frontier_transition(record.transition.transition_id(), record.transition.serialize()));
  ASSERT_TRUE(db.map_height_to_frontier_transition(height, record.transition.transition_id()));
}

void persist_frontier_record_with_certificate(const consensus::CanonicalDerivationConfig& cfg,
                                              const consensus::CanonicalDerivedState& parent_state, storage::DB& db,
                                              std::uint64_t height,
                                              const consensus::CanonicalFrontierRecord& record) {
  persist_frontier_record(db, height, record);
  const auto committee =
      consensus::canonical_committee_for_height_round(cfg, parent_state, record.transition.height, record.transition.round);
  ASSERT_TRUE(!committee.empty());
  ASSERT_EQ(committee.size(), 1u);
  const auto signer = key_from_byte(90);
  ASSERT_EQ(committee.front(), signer.public_key);
  auto sig = crypto::ed25519_sign(vote_signing_message(consensus_chain_domain(cfg.network, cfg.chain_id), record.transition.height,
                                                       record.transition.round,
                                                       record.transition.transition_id()),
                                  signer.private_key);
  ASSERT_TRUE(sig.has_value());
  FinalityCertificate cert;
  cert.height = record.transition.height;
  cert.round = record.transition.round;
  cert.frontier_transition_id = record.transition.transition_id();
  cert.quorum_threshold = static_cast<std::uint32_t>(consensus::quorum_threshold(committee.size()));
  cert.committee_members = committee;
  cert.signatures = {FinalitySig{signer.public_key, *sig}};
  ASSERT_TRUE(db.put_finality_certificate(cert));
}

void persist_lane_state_seed(storage::DB& db, const consensus::CanonicalDerivedState& parent_state) {
  for (std::size_t lane = 0; lane < finalis::INGRESS_LANE_COUNT; ++lane) {
    const auto max_seq = parent_state.finalized_frontier_vector.lane_max_seq[lane];
    if (max_seq == 0) continue;
    LaneState state;
    state.epoch = 0;
    state.lane = static_cast<std::uint32_t>(lane);
    state.max_seq = max_seq;
    state.lane_root = parent_state.finalized_lane_roots[lane];
    ASSERT_TRUE(db.put_lane_state(static_cast<std::uint32_t>(lane), state));
  }
}

void persist_lane_records(storage::DB& db, const consensus::CanonicalFrontierRecord& record) {
  for (std::size_t lane = 0; lane < finalis::INGRESS_LANE_COUNT; ++lane) {
    for (const auto& ingress : record.lane_records[lane]) {
      ASSERT_TRUE(db.put_ingress_bytes(ingress.certificate.txid, ingress.tx_bytes));
      ASSERT_TRUE(db.put_ingress_certificate(static_cast<std::uint32_t>(lane), ingress.certificate.seq,
                                             ingress.certificate.serialize()));
      LaneState state;
      state.epoch = ingress.certificate.epoch;
      state.lane = ingress.certificate.lane;
      state.max_seq = ingress.certificate.seq;
      state.lane_root = consensus::compute_lane_root_append(ingress.certificate.prev_lane_root, ingress.certificate.tx_hash);
      ASSERT_TRUE(db.put_lane_state(state.lane, state));
    }
  }
}

consensus::CanonicalDerivedState apply_frontier_or_throw(const consensus::CanonicalDerivationConfig& cfg,
                                                         const consensus::CanonicalDerivedState& parent,
                                                         const std::vector<Bytes>& ordered_records) {
  const auto record = make_frontier_record(parent, ordered_records, cfg);
  consensus::CanonicalDerivedState out;
  std::string err;
  if (!consensus::apply_frontier_record(cfg, parent, record, &out, &err)) {
    throw std::runtime_error("apply_frontier_record failed: " + err);
  }
  return out;
}

std::map<std::string, Bytes> checkpoint_raw_rows(
    const std::map<std::uint64_t, storage::FinalizedCommitteeCheckpoint>& checkpoints) {
  const auto path = unique_test_base("/tmp/finalis_test_checkpoint_bytes_long_horizon");
  std::filesystem::remove_all(path);
  storage::DB db;
  if (!db.open(path)) throw std::runtime_error("checkpoint byte db open failed");
  for (const auto& [_, checkpoint] : checkpoints) {
    if (!db.put_finalized_committee_checkpoint(checkpoint)) {
      throw std::runtime_error("checkpoint byte db write failed");
    }
  }
  return db.scan_prefix("CE:");
}

}  // namespace

TEST(test_frontier_replay_is_deterministic_for_same_parent_and_record_sequence) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(1);
  const auto to = key_from_byte(2);

  OutPoint op{};
  op.txid.fill(0x11);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 5, op, prev);

  const std::vector<Bytes> ordered{raw_signed_spend(op, prev, from, to.public_key, 9'800)};
  const auto record = make_frontier_record(parent, ordered);

  consensus::CanonicalDerivedState a;
  consensus::CanonicalDerivedState b;
  std::string err_a;
  std::string err_b;
  ASSERT_TRUE(consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {record}, &a, &err_a));
  ASSERT_TRUE(consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {record}, &b, &err_b));
  ASSERT_EQ(a.finalized_frontier, b.finalized_frontier);
  ASSERT_EQ(a.state_commitment, b.state_commitment);
  ASSERT_EQ(consensus::frontier_utxo_state_root(a.utxos), consensus::frontier_utxo_state_root(b.utxos));
}

TEST(test_frontier_transition_identity_matches_across_two_nodes_with_same_parent_and_ingress) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(17);
  const auto to = key_from_byte(18);

  OutPoint op{};
  op.txid.fill(0x19);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent_a = build_parent_state_with_utxo(cfg, 9, op, prev);
  const auto parent_b = build_parent_state_with_utxo(cfg, 9, op, prev);

  const std::vector<Bytes> ordered{raw_signed_spend(op, prev, from, to.public_key, 9'700)};
  const auto record_a = make_frontier_record(parent_a, ordered);
  const auto record_b = make_frontier_record(parent_b, ordered);

  ASSERT_EQ(record_a.transition.serialize(), record_b.transition.serialize());
  ASSERT_EQ(record_a.transition.transition_id(), record_b.transition.transition_id());
}

TEST(test_availability_long_horizon_replay_equivalence_across_continuous_epoch_and_random_restart_schedules) {
  const auto cfg = live_activation_cfg();
  const auto from = key_from_byte(0x80);
  const std::array<crypto::KeyPair, 12> keys = {
      key_from_byte(0x81), key_from_byte(0x82), key_from_byte(0x83), key_from_byte(0x84),
      key_from_byte(0x85), key_from_byte(0x86), key_from_byte(0x87), key_from_byte(0x88),
      key_from_byte(0x89), key_from_byte(0x8a), key_from_byte(0x8b), key_from_byte(0x8c),
  };

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(key_from_byte(90).public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(key_from_byte(90)));

  consensus::CanonicalDerivedState genesis_state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &genesis_state, &err));

  OutPoint op{};
  op.txid.fill(0x31);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 25'000);
  genesis_state.utxos[op] = UtxoEntry{prev};
  genesis_state.state_commitment = consensus::consensus_state_commitment(cfg, genesis_state);

  std::vector<consensus::CanonicalFrontierRecord> chain;
  chain.reserve(keys.size());
  consensus::CanonicalDerivedState build_state = genesis_state;
  OutPoint current_op = op;
  TxOut current_prev = prev;
  crypto::KeyPair current_key = from;
  std::uint64_t next_value = 24'500;
  for (const auto& next_key : keys) {
    const std::vector<Bytes> ordered{raw_signed_spend(current_op, current_prev, current_key, next_key.public_key, next_value)};
    chain.push_back(make_frontier_record(build_state, ordered, cfg));
    build_state = apply_frontier_or_throw(cfg, build_state, ordered);
    auto parsed = Tx::parse(ordered.front());
    ASSERT_TRUE(parsed.has_value());
    current_op = OutPoint{parsed->txid(), 0};
    current_prev = parsed->outputs.at(0);
    current_key = next_key;
    next_value -= 250;
  }

  const auto run_schedule = [&](const std::set<std::size_t>& restart_after_steps) {
    consensus::CanonicalDerivedState state = genesis_state;
    for (std::size_t i = 0; i < chain.size(); ++i) {
      std::string local_err;
      consensus::CanonicalDerivedState next;
      if (!consensus::apply_frontier_record(cfg, state, chain[i], &next, &local_err)) {
        throw std::runtime_error("apply_frontier_record failed at step=" + std::to_string(i + 1) +
                                 " height=" + std::to_string(chain[i].transition.height) + ": " + local_err);
      }
      state = std::move(next);
      if (restart_after_steps.count(i + 1) != 0) {
        auto restored = availability::AvailabilityPersistentState::parse(state.availability_state.serialize());
        if (!restored.has_value()) throw std::runtime_error("availability state restore failed");
        state.availability_state = *restored;
      }
    }
    return state;
  };

  const auto continuous = run_schedule({});
  const auto every_epoch = run_schedule({4, 8, 12});
  const auto randomized = run_schedule({2, 5, 9, 11});

  ASSERT_EQ(every_epoch.availability_state, continuous.availability_state);
  ASSERT_EQ(randomized.availability_state, continuous.availability_state);
  ASSERT_EQ(every_epoch.state_commitment, continuous.state_commitment);
  ASSERT_EQ(randomized.state_commitment, continuous.state_commitment);

  const auto continuous_checkpoint_bytes = checkpoint_raw_rows(continuous.finalized_committee_checkpoints);
  const auto every_epoch_checkpoint_bytes = checkpoint_raw_rows(every_epoch.finalized_committee_checkpoints);
  const auto randomized_checkpoint_bytes = checkpoint_raw_rows(randomized.finalized_committee_checkpoints);
  ASSERT_EQ(every_epoch_checkpoint_bytes, continuous_checkpoint_bytes);
  ASSERT_EQ(randomized_checkpoint_bytes, continuous_checkpoint_bytes);
}

TEST(test_availability_evidence_isolation_preserves_checkpoint_output) {
  auto cfg = live_activation_cfg();
  cfg.availability_min_eligible_operators = 1;
  const auto bootstrap = key_from_byte(0x90);
  const auto second = key_from_byte(0x91);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(bootstrap.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(bootstrap));

  consensus::CanonicalDerivedState base;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &base, &err));
  base.validators.set_rules(
      consensus::ValidatorRules{.min_bond = live_adaptive_test_bond(), .warmup_blocks = 0, .cooldown_blocks = 0});
  ASSERT_TRUE(base.validators.register_bond(second.public_key, OutPoint{Hash32{2}, 0}, 0, live_adaptive_test_bond(), &err,
                                            second.public_key));
  base.validators.advance_height(1);
  base.committee_epoch_randomness_cache[5] = base.finalized_randomness;
  base.availability_state.operators = {
      availability::AvailabilityOperatorState{
          .operator_pubkey = bootstrap.public_key,
          .bond = live_adaptive_test_bond(),
          .status = availability::AvailabilityOperatorStatus::ACTIVE,
          .successful_audits = 1,
          .warmup_epochs = 1,
          .retained_prefix_count = 1,
      },
      availability::AvailabilityOperatorState{
          .operator_pubkey = second.public_key,
          .bond = live_adaptive_test_bond(),
          .status = availability::AvailabilityOperatorStatus::ACTIVE,
          .successful_audits = 1,
          .warmup_epochs = 1,
          .retained_prefix_count = 1,
      },
  };
  availability::normalize_availability_persistent_state(&base.availability_state);

  auto with_evidence = base;
  with_evidence.availability_state.evidence = {
      sample_observability_only_evidence(0x11),
      sample_observability_only_evidence(0x17),
      sample_observability_only_evidence(0x11),
  };
  availability::normalize_availability_persistent_state(&with_evidence.availability_state);

  storage::FinalizedCommitteeCheckpoint checkpoint_a;
  storage::FinalizedCommitteeCheckpoint checkpoint_b;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, base, 5, &checkpoint_a, &err));
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, with_evidence, 5, &checkpoint_b, &err));
  ASSERT_TRUE(consensus::canonical_checkpoints_equal(checkpoint_a, checkpoint_b));

  const auto raw_a = checkpoint_raw_rows({{checkpoint_a.epoch_start_height, checkpoint_a}});
  const auto raw_b = checkpoint_raw_rows({{checkpoint_b.epoch_start_height, checkpoint_b}});
  ASSERT_EQ(raw_a, raw_b);
  ASSERT_EQ(consensus::consensus_state_commitment(cfg, base), consensus::consensus_state_commitment(cfg, with_evidence));
}

TEST(test_availability_evidence_isolation_preserves_restart_boundary_checkpoint_output) {
  const auto cfg = live_activation_cfg();
  const auto from = key_from_byte(0xa0);
  const auto k1 = key_from_byte(0xa1);
  const auto k2 = key_from_byte(0xa2);
  const auto k3 = key_from_byte(0xa3);
  const auto k4 = key_from_byte(0xa4);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(key_from_byte(90).public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(key_from_byte(90)));

  consensus::CanonicalDerivedState genesis_state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &genesis_state, &err));

  OutPoint op{};
  op.txid.fill(0x41);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  genesis_state.utxos[op] = UtxoEntry{prev};
  genesis_state.state_commitment = consensus::consensus_state_commitment(cfg, genesis_state);

  std::vector<consensus::CanonicalFrontierRecord> chain;
  chain.reserve(4);
  consensus::CanonicalDerivedState current = genesis_state;
  OutPoint current_op = op;
  TxOut current_prev = prev;
  crypto::KeyPair current_key = from;
  const std::array<crypto::KeyPair, 4> next_keys{k1, k2, k3, k4};
  std::uint64_t next_value = 9'900;
  for (const auto& next_key : next_keys) {
    const std::vector<Bytes> ordered{raw_signed_spend(current_op, current_prev, current_key, next_key.public_key, next_value)};
    const auto record = make_frontier_record(current, ordered, cfg);
    chain.push_back(record);
    current = apply_frontier_or_throw(cfg, current, ordered);
    auto parsed = Tx::parse(ordered.front());
    ASSERT_TRUE(parsed.has_value());
    current_op = OutPoint{parsed->txid(), 0};
    current_prev = parsed->outputs.at(0);
    current_key = next_key;
    next_value -= 100;
  }

  consensus::CanonicalDerivedState pre_boundary = genesis_state;
  for (std::size_t i = 0; i < 3; ++i) {
    std::string local_err;
    consensus::CanonicalDerivedState next;
    ASSERT_TRUE(consensus::apply_frontier_record(cfg, pre_boundary, chain[i], &next, &local_err));
    pre_boundary = std::move(next);
  }

  auto with_evidence_a = pre_boundary.availability_state;
  with_evidence_a.evidence = {sample_observability_only_evidence(0x21), sample_observability_only_evidence(0x23)};
  auto with_evidence_b = pre_boundary.availability_state;
  with_evidence_b.evidence = {sample_observability_only_evidence(0x31), sample_observability_only_evidence(0x29),
                              sample_observability_only_evidence(0x33)};
  const auto restored_a = availability::AvailabilityPersistentState::parse(with_evidence_a.serialize());
  const auto restored_b = availability::AvailabilityPersistentState::parse(with_evidence_b.serialize());
  ASSERT_TRUE(restored_a.has_value());
  ASSERT_TRUE(restored_b.has_value());

  auto state_a = pre_boundary;
  auto state_b = pre_boundary;
  state_a.availability_state = *restored_a;
  state_b.availability_state = *restored_b;

  consensus::CanonicalDerivedState restarted_a;
  consensus::CanonicalDerivedState restarted_b;
  std::string restart_err;
  ASSERT_TRUE(consensus::apply_frontier_record(cfg, state_a, chain[3], &restarted_a, &restart_err));
  ASSERT_TRUE(consensus::apply_frontier_record(cfg, state_b, chain[3], &restarted_b, &restart_err));

  ASSERT_EQ(availability::consensus_relevant_availability_state(restarted_a.availability_state),
            availability::consensus_relevant_availability_state(restarted_b.availability_state));
  ASSERT_EQ(restarted_a.state_commitment, restarted_b.state_commitment);
  ASSERT_EQ(checkpoint_raw_rows(restarted_a.finalized_committee_checkpoints),
            checkpoint_raw_rows(restarted_b.finalized_committee_checkpoints));
}

TEST(test_availability_evidence_isolation_holds_across_long_horizon_restart_schedules) {
  const auto cfg = live_activation_cfg();
  const auto from = key_from_byte(0xb0);
  const std::array<crypto::KeyPair, 12> keys = {
      key_from_byte(0xb1), key_from_byte(0xb2), key_from_byte(0xb3), key_from_byte(0xb4),
      key_from_byte(0xb5), key_from_byte(0xb6), key_from_byte(0xb7), key_from_byte(0xb8),
      key_from_byte(0xb9), key_from_byte(0xba), key_from_byte(0xbb), key_from_byte(0xbc),
  };

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(key_from_byte(90).public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(key_from_byte(90)));

  consensus::CanonicalDerivedState genesis_state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &genesis_state, &err));

  OutPoint op{};
  op.txid.fill(0x51);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 25'000);
  genesis_state.utxos[op] = UtxoEntry{prev};
  genesis_state.state_commitment = consensus::consensus_state_commitment(cfg, genesis_state);

  std::vector<consensus::CanonicalFrontierRecord> chain;
  chain.reserve(keys.size());
  consensus::CanonicalDerivedState build_state = genesis_state;
  OutPoint current_op = op;
  TxOut current_prev = prev;
  crypto::KeyPair current_key = from;
  std::uint64_t next_value = 24'500;
  for (const auto& next_key : keys) {
    const std::vector<Bytes> ordered{raw_signed_spend(current_op, current_prev, current_key, next_key.public_key, next_value)};
    chain.push_back(make_frontier_record(build_state, ordered, cfg));
    build_state = apply_frontier_or_throw(cfg, build_state, ordered);
    auto parsed = Tx::parse(ordered.front());
    ASSERT_TRUE(parsed.has_value());
    current_op = OutPoint{parsed->txid(), 0};
    current_prev = parsed->outputs.at(0);
    current_key = next_key;
    next_value -= 250;
  }

  const auto run_schedule = [&](const std::set<std::size_t>& restart_after_steps, bool mutate_evidence) {
    consensus::CanonicalDerivedState state = genesis_state;
    for (std::size_t i = 0; i < chain.size(); ++i) {
      std::string local_err;
      consensus::CanonicalDerivedState next;
      if (!consensus::apply_frontier_record(cfg, state, chain[i], &next, &local_err)) {
        throw std::runtime_error("apply_frontier_record failed at step=" + std::to_string(i + 1) +
                                 " height=" + std::to_string(chain[i].transition.height) + ": " + local_err);
      }
      state = std::move(next);
      if (mutate_evidence) {
        state.availability_state.evidence = {sample_observability_only_evidence(static_cast<std::uint8_t>(0x40 + i)),
                                             sample_observability_only_evidence(static_cast<std::uint8_t>(0x70 - i))};
        availability::normalize_availability_persistent_state(&state.availability_state);
      }
      if (restart_after_steps.count(i + 1) != 0) {
        auto restored = availability::AvailabilityPersistentState::parse(state.availability_state.serialize());
        if (!restored.has_value()) throw std::runtime_error("availability state restore failed");
        if (mutate_evidence) {
          restored->evidence = {sample_observability_only_evidence(static_cast<std::uint8_t>(0x90 + i))};
          availability::normalize_availability_persistent_state(&*restored);
        }
        state.availability_state = *restored;
      }
    }
    return state;
  };

  const auto baseline = run_schedule({}, false);
  const auto every_epoch = run_schedule({4, 8, 12}, true);
  const auto randomized = run_schedule({2, 5, 9, 11}, true);

  ASSERT_EQ(availability::consensus_relevant_availability_state(every_epoch.availability_state),
            availability::consensus_relevant_availability_state(baseline.availability_state));
  ASSERT_EQ(availability::consensus_relevant_availability_state(randomized.availability_state),
            availability::consensus_relevant_availability_state(baseline.availability_state));
  ASSERT_EQ(every_epoch.state_commitment, baseline.state_commitment);
  ASSERT_EQ(randomized.state_commitment, baseline.state_commitment);
  ASSERT_EQ(checkpoint_raw_rows(every_epoch.finalized_committee_checkpoints),
            checkpoint_raw_rows(baseline.finalized_committee_checkpoints));
  ASSERT_EQ(checkpoint_raw_rows(randomized.finalized_committee_checkpoints),
            checkpoint_raw_rows(baseline.finalized_committee_checkpoints));
}

TEST(test_availability_state_epoch_boundary_replay_matches_persisted_restore_before_checkpoint_derivation) {
  const auto cfg = live_activation_cfg();
  const auto from = key_from_byte(0x70);
  const auto k1 = key_from_byte(0x71);
  const auto k2 = key_from_byte(0x72);
  const auto k3 = key_from_byte(0x73);
  const auto k4 = key_from_byte(0x74);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(key_from_byte(90).public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(key_from_byte(90)));

  consensus::CanonicalDerivedState genesis_state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &genesis_state, &err));

  OutPoint op{};
  op.txid.fill(0x21);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  genesis_state.utxos[op] = UtxoEntry{prev};
  genesis_state.state_commitment = consensus::consensus_state_commitment(cfg, genesis_state);

  std::vector<consensus::CanonicalFrontierRecord> chain;
  chain.reserve(4);
  consensus::CanonicalDerivedState current = genesis_state;
  OutPoint current_op = op;
  TxOut current_prev = prev;
  crypto::KeyPair current_key = from;
  const std::array<crypto::KeyPair, 4> next_keys{k1, k2, k3, k4};
  std::uint64_t next_value = 9'900;
  for (const auto& next_key : next_keys) {
    const std::vector<Bytes> ordered{raw_signed_spend(current_op, current_prev, current_key, next_key.public_key, next_value)};
    const auto record = make_frontier_record(current, ordered, cfg);
    chain.push_back(record);
    current = apply_frontier_or_throw(cfg, current, ordered);
    auto parsed = Tx::parse(ordered.front());
    ASSERT_TRUE(parsed.has_value());
    current_op = OutPoint{parsed->txid(), 0};
    current_prev = parsed->outputs.at(0);
    current_key = next_key;
    next_value -= 100;
  }
  const auto uninterrupted = current;

  consensus::CanonicalDerivedState pre_boundary = genesis_state;
  for (std::size_t i = 0; i < 3; ++i) {
    std::string local_err;
    consensus::CanonicalDerivedState next;
    ASSERT_TRUE(consensus::apply_frontier_record(cfg, pre_boundary, chain[i], &next, &local_err));
    pre_boundary = std::move(next);
  }
  const auto restored_availability =
      availability::AvailabilityPersistentState::parse(pre_boundary.availability_state.serialize());
  ASSERT_TRUE(restored_availability.has_value());
  pre_boundary.availability_state = *restored_availability;

  consensus::CanonicalDerivedState restarted;
  std::string restart_err;
  ASSERT_TRUE(consensus::apply_frontier_record(cfg, pre_boundary, chain[3], &restarted, &restart_err));

  ASSERT_EQ(restarted.availability_state, uninterrupted.availability_state);
  ASSERT_EQ(restarted.state_commitment, uninterrupted.state_commitment);
  const auto cp_uninterrupted = uninterrupted.finalized_committee_checkpoints.find(5);
  const auto cp_restarted = restarted.finalized_committee_checkpoints.find(5);
  ASSERT_TRUE(cp_uninterrupted != uninterrupted.finalized_committee_checkpoints.end());
  ASSERT_TRUE(cp_restarted != restarted.finalized_committee_checkpoints.end());
  ASSERT_TRUE(consensus::canonical_checkpoints_equal(cp_uninterrupted->second, cp_restarted->second));
}

TEST(test_state_commitment_identical_after_restart_at_each_epoch_boundary) {
  auto cfg = test_cfg();
  cfg.network.committee_epoch_blocks = 3;

  const auto from = key_from_byte(0x61);
  const std::array<crypto::KeyPair, 9> keys = {
      key_from_byte(0x62), key_from_byte(0x63), key_from_byte(0x64), key_from_byte(0x65), key_from_byte(0x66),
      key_from_byte(0x67), key_from_byte(0x68), key_from_byte(0x69), key_from_byte(0x6A),
  };

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(key_from_byte(90).public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(key_from_byte(90)));

  consensus::CanonicalDerivedState genesis_state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &genesis_state, &err));

  OutPoint op{};
  op.txid.fill(0xA6);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 30'000);
  genesis_state.utxos[op] = UtxoEntry{prev};
  genesis_state.state_commitment = consensus::consensus_state_commitment(cfg, genesis_state);

  std::vector<consensus::CanonicalFrontierRecord> chain;
  chain.reserve(keys.size());
  consensus::CanonicalDerivedState build_state = genesis_state;
  OutPoint current_op = op;
  TxOut current_prev = prev;
  crypto::KeyPair current_key = from;
  std::uint64_t next_value = 29'500;
  for (const auto& next_key : keys) {
    const std::vector<Bytes> ordered{raw_signed_spend(current_op, current_prev, current_key, next_key.public_key, next_value)};
    chain.push_back(make_frontier_record(build_state, ordered, cfg));
    build_state = apply_frontier_or_throw(cfg, build_state, ordered);
    auto parsed = Tx::parse(ordered.front());
    ASSERT_TRUE(parsed.has_value());
    current_op = OutPoint{parsed->txid(), 0};
    current_prev = parsed->outputs.at(0);
    current_key = next_key;
    next_value -= 250;
  }

  consensus::CanonicalDerivedState baseline;
  ASSERT_TRUE(consensus::derive_canonical_state_from_frontier_chain(cfg, genesis_state, chain, &baseline, &err));

  consensus::CanonicalDerivedState resumed = genesis_state;
  for (std::size_t i = 0; i < chain.size(); i += cfg.network.committee_epoch_blocks) {
    const std::size_t end = std::min(chain.size(), i + static_cast<std::size_t>(cfg.network.committee_epoch_blocks));
    std::vector<consensus::CanonicalFrontierRecord> slice(chain.begin() + static_cast<std::ptrdiff_t>(i),
                                                          chain.begin() + static_cast<std::ptrdiff_t>(end));
    consensus::CanonicalDerivedState next;
    ASSERT_TRUE(consensus::derive_canonical_state_from_frontier_chain(cfg, resumed, slice, &next, &err));
    resumed = std::move(next);
  }

  ASSERT_EQ(resumed.finalized_height, baseline.finalized_height);
  ASSERT_EQ(resumed.finalized_identity.kind, baseline.finalized_identity.kind);
  ASSERT_EQ(resumed.finalized_identity.id, baseline.finalized_identity.id);
  ASSERT_EQ(resumed.finalized_frontier, baseline.finalized_frontier);
  ASSERT_EQ(resumed.state_commitment, baseline.state_commitment);
}

TEST(test_frontier_transition_diverges_explicitly_when_ingress_diverges) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(19);
  const auto to_a = key_from_byte(20);
  const auto to_b = key_from_byte(21);

  OutPoint op{};
  op.txid.fill(0x29);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 4, op, prev);

  const std::vector<Bytes> ordered_a{raw_signed_spend(op, prev, from, to_a.public_key, 9'700)};
  const std::vector<Bytes> ordered_b{raw_signed_spend(op, prev, from, to_b.public_key, 9'700)};
  const auto record_a = make_frontier_record(parent, ordered_a);
  const auto record_b = make_frontier_record(parent, ordered_b);

  ASSERT_TRUE(record_a.transition.transition_id() != record_b.transition.transition_id());
  ASSERT_TRUE(record_a.transition.ingress_commitment != record_b.transition.ingress_commitment);
}

TEST(test_frontier_replay_rejects_tampered_next_state_root) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(3);
  const auto to = key_from_byte(4);

  OutPoint op{};
  op.txid.fill(0x22);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 0, op, prev);

  auto record = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'900)});
  record.transition.next_state_root[0] ^= 0x01;

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {record}, &out, &err));
}

TEST(test_frontier_replay_rejects_tampered_decisions_commitment) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(5);
  const auto to = key_from_byte(6);

  OutPoint op{};
  op.txid.fill(0x33);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 2, op, prev);

  auto record = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'850)});
  record.transition.decisions_commitment[0] ^= 0x01;

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {record}, &out, &err));
}

TEST(test_frontier_replay_rejects_tampered_ordered_slice_bytes) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(7);
  const auto to = key_from_byte(8);

  OutPoint op{};
  op.txid.fill(0x44);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 1, op, prev);

  auto record = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'850)});
  bool mutated = false;
  for (auto& lane : record.lane_records) {
    if (!lane.empty()) {
      lane[0].tx_bytes[0] ^= 0x01;
      mutated = true;
      break;
    }
  }
  ASSERT_TRUE(mutated);

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {record}, &out, &err));
}

TEST(test_frontier_replay_rejects_mismatched_prev_frontier) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(9);
  const auto to = key_from_byte(10);

  OutPoint op{};
  op.txid.fill(0x55);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 4, op, prev);

  auto record = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'800)});
  record.transition.prev_vector.lane_max_seq[0] += 1;
  record.transition.prev_frontier += 1;

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {record}, &out, &err));
}

TEST(test_frontier_replay_rejects_non_contiguous_transition_range) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(15);
  const auto to = key_from_byte(16);

  OutPoint op{};
  op.txid.fill(0x56);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 4, op, prev);

  auto record = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'800)});
  record.transition.next_vector.lane_max_seq[0] += 1;
  record.transition.next_frontier += 1;

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {record}, &out, &err));
}

TEST(test_frontier_replay_from_persisted_ingress_slice_is_deterministic) {
  const auto cfg = test_cfg();
  const auto from_a = key_from_byte(12);
  const auto from_b = key_from_byte(13);
  const auto to = key_from_byte(14);

  OutPoint op_a{};
  op_a.txid.fill(0x61);
  op_a.index = 0;
  OutPoint op_b{};
  op_b.txid.fill(0x62);
  op_b.index = 0;
  const auto prev_a = p2pkh_out_for_pub(from_a.public_key, 10'000);
  const auto prev_b = p2pkh_out_for_pub(from_b.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 20, op_a, prev_a);

  consensus::CanonicalDerivedState parent_with_two = parent;
  parent_with_two.utxos[op_b] = UtxoEntry{prev_b};
  parent_with_two.state_commitment = consensus::consensus_state_commitment(cfg, parent_with_two);

  const std::string path = unique_test_base("/tmp/finalis_test_frontier_replay_ingress_db");
  std::filesystem::remove_all(path);
  storage::DB db;
  ASSERT_TRUE(db.open(path));

  const Bytes record_a = raw_signed_spend(op_a, prev_a, from_a, to.public_key, 9'900);
  const Bytes record_b = raw_signed_spend(op_b, prev_b, from_b, to.public_key, 9'850);
  const auto record = make_frontier_record(parent_with_two, {record_a, record_b});
  persist_lane_state_seed(db, parent_with_two);
  persist_lane_records(db, record);

  consensus::CanonicalDerivedState a;
  consensus::CanonicalDerivedState b;
  std::string err_a;
  std::string err_b;
  ASSERT_TRUE(consensus::derive_canonical_state_from_frontier_chain(cfg, parent_with_two, {record}, &a, &err_a));
  ASSERT_TRUE(consensus::derive_canonical_state_from_frontier_chain(cfg, parent_with_two, {record}, &b, &err_b));
  ASSERT_EQ(a.finalized_frontier, 22u);
  ASSERT_EQ(a.state_commitment, b.state_commitment);
}

TEST(test_frontier_settlement_is_deterministic_for_identical_parent_and_accepted_set) {
  const auto cfg = test_cfg();
  const auto from_a = key_from_byte(24);
  const auto from_b = key_from_byte(25);
  const auto to = key_from_byte(26);

  OutPoint op_a{};
  op_a.txid.fill(0x91);
  op_a.index = 0;
  OutPoint op_b{};
  op_b.txid.fill(0x92);
  op_b.index = 0;
  const auto prev_a = p2pkh_out_for_pub(from_a.public_key, 10'000);
  const auto prev_b = p2pkh_out_for_pub(from_b.public_key, 12'000);
  auto parent = build_parent_state_with_utxo(cfg, 60, op_a, prev_a);
  parent.utxos[op_b] = UtxoEntry{prev_b};
  parent.state_commitment = consensus::consensus_state_commitment(cfg, parent);

  const std::vector<Bytes> ordered{
      raw_signed_spend(op_a, prev_a, from_a, to.public_key, 9'900),
      raw_signed_spend(op_b, prev_b, from_b, to.public_key, 11'800),
  };

  const auto a = make_frontier_record(parent, ordered);
  const auto b = make_frontier_record(parent, ordered);
  ASSERT_EQ(a.transition.settlement.serialize(), b.transition.settlement.serialize());
  ASSERT_EQ(a.transition.settlement_commitment, b.transition.settlement_commitment);
}

TEST(test_frontier_replay_rejects_tampered_settlement_commitment) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(27);
  const auto to = key_from_byte(28);

  OutPoint op{};
  op.txid.fill(0x93);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 61, op, prev);

  auto record = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'900)});
  record.transition.settlement_commitment[0] ^= 0x01;

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {record}, &out, &err));
}

TEST(test_frontier_replay_rejects_tampered_ingress_commitment) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(41);
  const auto to = key_from_byte(42);

  OutPoint op{};
  op.txid.fill(0x95);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 61, op, prev);

  auto record = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'900)});
  record.transition.ingress_commitment[0] ^= 0x01;

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {record}, &out, &err));
}

// The leader's VRF proof over (parent randomness, height) is checked on every transition, and it is
// the leader's only input to finalized randomness: a different timestamp or slice moves the
// transition id but not the randomness the next committee seed is drawn from.
TEST(test_frontier_leader_vrf_is_checked_and_is_the_only_leader_input_to_randomness) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(31);
  const auto to = key_from_byte(32);
  OutPoint op{};
  op.txid.fill(0x95);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 63, op, prev);

  const auto with_spend = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'900)});
  const auto empty = make_frontier_record(parent, {});
  ASSERT_TRUE(with_spend.transition.transition_id() != empty.transition.transition_id());
  ASSERT_TRUE(with_spend.transition.leader_vrf_proof == empty.transition.leader_vrf_proof);

  consensus::CanonicalDerivedState a, b;
  std::string err;
  ASSERT_TRUE(consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {with_spend}, &a, &err));
  ASSERT_TRUE(consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {empty}, &b, &err));
  ASSERT_TRUE(a.finalized_randomness == b.finalized_randomness);
  ASSERT_TRUE(a.finalized_randomness != parent.finalized_randomness);

  auto later = empty;
  later.transition.timestamp += 7;
  ASSERT_TRUE(consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {later}, &b, &err));
  ASSERT_TRUE(a.finalized_randomness == b.finalized_randomness);

  auto tampered = empty;
  tampered.transition.leader_vrf_proof[50] ^= 0x01;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {tampered}, &b, &err));
  ASSERT_EQ(err, std::string("frontier-leader-vrf-invalid"));

  // A proof by another key, or for another height, does not count either.
  auto other_key = empty;
  ASSERT_TRUE(test::attach_test_leader_vrf(&other_key.transition, parent.finalized_randomness, {key_from_byte(90)}));
  other_key.transition.leader_vrf_proof =
      *crypto::vrf_prove(key_from_byte(91).private_key,
                         consensus::leader_vrf_alpha(parent.finalized_randomness, other_key.transition.height));
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {other_key}, &b, &err));
  ASSERT_EQ(err, std::string("frontier-leader-vrf-invalid"));
  auto other_height = empty;
  other_height.transition.leader_vrf_proof =
      *crypto::vrf_prove(key_from_byte(90).private_key,
                         consensus::leader_vrf_alpha(parent.finalized_randomness, other_height.transition.height + 1));
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {other_height}, &b, &err));
  ASSERT_EQ(err, std::string("frontier-leader-vrf-invalid"));
}

TEST(test_frontier_replay_advances_finalized_metadata_deterministically) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(29);
  const auto to = key_from_byte(30);

  OutPoint op{};
  op.txid.fill(0x94);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 62, op, prev);

  const auto record = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'900)});
  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {record}, &out, &err));
  ASSERT_EQ(out.finalized_height, 1u);
  ASSERT_EQ(out.finalized_frontier, record.transition.next_frontier);
  ASSERT_TRUE(out.finalized_identity.is_transition());
  ASSERT_EQ(out.finalized_identity.id, record.transition.transition_id());
  ASSERT_EQ(out.last_finality_certificate_hash, consensus::frontier_finality_link_hash(record.transition));
  ASSERT_TRUE(out.finalized_randomness != parent.finalized_randomness);
  auto meta_it = out.finalized_block_metadata.find(1);
  ASSERT_TRUE(meta_it != out.finalized_block_metadata.end());
  ASSERT_EQ(meta_it->second.round, record.transition.round);
  ASSERT_EQ(meta_it->second.quorum_threshold, record.transition.quorum_threshold);
  // Height 1 has a genesis parent (no prev signers); its own entry starts at
  // quorum until its child records the full signer count.
  ASSERT_TRUE(record.transition.prev_finality_signers.empty());
  ASSERT_EQ(meta_it->second.signature_count, record.transition.quorum_threshold);
  ASSERT_TRUE(out.epoch_reward_states.find(1) != out.epoch_reward_states.end());
}

TEST(test_frontier_replay_rejects_block_artifact_parent_kind_after_genesis) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(31);
  const auto to = key_from_byte(32);

  OutPoint op{};
  op.txid.fill(0x95);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  auto parent = build_parent_state_with_utxo(cfg, 62, op, prev);
  parent.finalized_height = 3;
  Hash32 wrong_parent{};
  wrong_parent.fill(0x51);
  parent.finalized_identity = consensus::FinalizedIdentity::genesis(wrong_parent);
  parent.state_commitment = consensus::consensus_state_commitment(cfg, parent);

  const auto record = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'900)});
  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {record}, &out, &err));
  ASSERT_EQ(err, "frontier-parent-identity-kind-mismatch");
}

// A genesis bond is not a UTXO, so no unbond spend can complete its exit: consensus withdraws it once
// the unbond delay has passed, identically on every node (it changes the committed validator set).
TEST(test_genesis_bond_exit_is_finalized_by_consensus_after_unbond_delay) {
  auto cfg = test_cfg();
  cfg.network.unbond_delay_blocks = 0;
  const auto from = key_from_byte(31);
  const auto to = key_from_byte(32);
  OutPoint op{};
  op.txid.fill(0x97);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  auto parent = build_parent_state_with_utxo(cfg, 62, op, prev);

  const auto genesis_exit = [&](std::uint8_t b, std::uint64_t unbond_height) {
    const auto pub = key_from_byte(b).public_key;
    consensus::ValidatorInfo info;
    info.status = consensus::ValidatorStatus::EXITING;
    info.joined_height = 0;
    info.has_bond = true;
    info.bonded_amount = consensus::genesis_validator_bond_amount();
    info.bond_outpoint = OutPoint{zero_hash(), 0};
    info.operator_id = pub;
    info.unbond_height = unbond_height;
    parent.validators.upsert(pub, info);
    return pub;
  };
  const auto matured = genesis_exit(0x61, 1);   // height 1 >= 1 + 0
  const auto pending = genesis_exit(0x62, 2);   // height 1 < 2 + 0
  parent.state_commitment = consensus::consensus_state_commitment(cfg, parent);

  const auto record = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'900)}, cfg);
  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {record}, &out, &err));
  ASSERT_TRUE(!out.validators.get(matured)->has_bond);
  ASSERT_TRUE(out.validators.get(pending)->has_bond);
}

TEST(test_frontier_replay_rejects_wrong_next_state_commitment) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(31);
  const auto to = key_from_byte(32);

  OutPoint op{};
  op.txid.fill(0x96);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 62, op, prev);
  const auto record = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'900)});

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {record}, &out, &err));
  // The signed value is the post-state part of the full commitment.
  ASSERT_EQ(consensus::consensus_post_state_commitment(cfg, out), record.transition.next_state_commitment);
  ASSERT_EQ(consensus::consensus_state_commitment_from_post_state(out, record.transition.next_state_commitment),
            out.state_commitment);

  auto tampered = record;
  tampered.transition.next_state_commitment[0] ^= 0x01;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {tampered}, &out, &err));
  ASSERT_TRUE(err.rfind("frontier-next-state-commitment-mismatch", 0) == 0);

  // The proposer helper recomputes the right value from a record carrying any commitment.
  Hash32 derived{};
  ASSERT_TRUE(consensus::derive_frontier_next_state_commitment(cfg, parent, tampered, &derived, &err));
  ASSERT_EQ(derived, record.transition.next_state_commitment);
}

TEST(test_consensus_state_commitment_intentionally_ignores_finalized_identity_kind) {
  const auto cfg = test_cfg();
  const auto owner = key_from_byte(33);

  OutPoint op{};
  op.txid.fill(0xa1);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(owner.public_key, 10'000);
  auto state = build_parent_state_with_utxo(cfg, 0, op, prev);

  Hash32 shared_id{};
  shared_id.fill(0x5a);
  state.finalized_height = 3;
  state.finalized_identity = consensus::FinalizedIdentity::genesis(shared_id);
  const auto block_commitment = consensus::consensus_state_commitment(cfg, state);

  state.finalized_identity = consensus::FinalizedIdentity::transition(shared_id);
  const auto transition_commitment = consensus::consensus_state_commitment(cfg, state);

  ASSERT_EQ(block_commitment, transition_commitment);
}

TEST(test_frontier_storage_replay_reproduces_identical_state_on_restart) {
  const auto cfg = test_cfg();
  const auto from_a = key_from_byte(17);
  const auto from_b = key_from_byte(18);
  const auto to = key_from_byte(19);

  OutPoint op_a{};
  op_a.txid.fill(0x71);
  op_a.index = 0;
  OutPoint op_b{};
  op_b.txid.fill(0x72);
  op_b.index = 0;
  const auto prev_a = p2pkh_out_for_pub(from_a.public_key, 10'000);
  const auto prev_b = p2pkh_out_for_pub(from_b.public_key, 10'000);
  auto parent = build_parent_state_with_utxo(cfg, 30, op_a, prev_a);
  parent.utxos[op_b] = UtxoEntry{prev_b};
  parent.state_commitment = consensus::consensus_state_commitment(cfg, parent);

  const std::string path = unique_test_base("/tmp/finalis_test_frontier_storage_replay_db");
  std::filesystem::remove_all(path);
  storage::DB db;
  ASSERT_TRUE(db.open(path));

  const Bytes record_a = raw_signed_spend(op_a, prev_a, from_a, to.public_key, 9'900);
  const Bytes record_b = raw_signed_spend(op_b, prev_b, from_b, to.public_key, 9'850);
  const auto chain_record = make_frontier_record(parent, {record_a, record_b});
  persist_lane_state_seed(db, parent);
  persist_lane_records(db, chain_record);
  persist_frontier_record_with_certificate(cfg, parent, db, 1, chain_record);
  ASSERT_TRUE(db.set_finalized_frontier_height(1));

  consensus::CanonicalDerivedState from_chain;
  consensus::CanonicalDerivedState from_storage;
  std::string chain_err;
  std::string storage_err;
  ASSERT_TRUE(consensus::derive_canonical_state_from_frontier_chain(cfg, parent, {chain_record}, &from_chain, &chain_err));
  if (!consensus::derive_canonical_state_from_frontier_storage(cfg, parent, db, &from_storage, &storage_err)) {
    throw std::runtime_error("derive_canonical_state_from_frontier_storage failed: " + storage_err);
  }
  ASSERT_EQ(from_storage.finalized_frontier, from_chain.finalized_frontier);
  ASSERT_EQ(from_storage.state_commitment, from_chain.state_commitment);
  ASSERT_EQ(consensus::frontier_utxo_state_root(from_storage.utxos), consensus::frontier_utxo_state_root(from_chain.utxos));
}

TEST(test_frontier_storage_replay_is_consistent_across_two_nodes_with_same_artifacts) {
  const auto cfg = test_cfg();
  const auto from_a = key_from_byte(31);
  const auto from_b = key_from_byte(32);
  const auto to = key_from_byte(33);

  OutPoint op_a{};
  op_a.txid.fill(0xA1);
  op_a.index = 0;
  OutPoint op_b{};
  op_b.txid.fill(0xA2);
  op_b.index = 0;
  const auto prev_a = p2pkh_out_for_pub(from_a.public_key, 10'000);
  const auto prev_b = p2pkh_out_for_pub(from_b.public_key, 12'000);
  auto parent = build_parent_state_with_utxo(cfg, 70, op_a, prev_a);
  parent.utxos[op_b] = UtxoEntry{prev_b};
  parent.state_commitment = consensus::consensus_state_commitment(cfg, parent);

  const Bytes record_a = raw_signed_spend(op_a, prev_a, from_a, to.public_key, 9'900);
  const Bytes record_b = raw_signed_spend(op_b, prev_b, from_b, to.public_key, 11'750);
  const auto frontier_record = make_frontier_record(parent, {record_a, record_b});

  const std::string path_a = unique_test_base("/tmp/finalis_test_frontier_storage_node_a");
  const std::string path_b = unique_test_base("/tmp/finalis_test_frontier_storage_node_b");
  std::filesystem::remove_all(path_a);
  std::filesystem::remove_all(path_b);

  storage::DB db_a;
  storage::DB db_b;
  ASSERT_TRUE(db_a.open(path_a));
  ASSERT_TRUE(db_b.open(path_b));

  for (storage::DB* db : {&db_a, &db_b}) {
    persist_lane_state_seed(*db, parent);
    persist_lane_records(*db, frontier_record);
    persist_frontier_record_with_certificate(cfg, parent, *db, 1, frontier_record);
    ASSERT_TRUE(db->set_finalized_frontier_height(1));
  }

  consensus::CanonicalDerivedState state_a;
  consensus::CanonicalDerivedState state_b;
  std::string err_a;
  std::string err_b;
  if (!consensus::derive_canonical_state_from_frontier_storage(cfg, parent, db_a, &state_a, &err_a)) {
    throw std::runtime_error("derive_canonical_state_from_frontier_storage db_a failed: " + err_a);
  }
  if (!consensus::derive_canonical_state_from_frontier_storage(cfg, parent, db_b, &state_b, &err_b)) {
    throw std::runtime_error("derive_canonical_state_from_frontier_storage db_b failed: " + err_b);
  }
  ASSERT_EQ(state_a.finalized_identity.kind, state_b.finalized_identity.kind);
  ASSERT_EQ(state_a.finalized_identity.id, state_b.finalized_identity.id);
  ASSERT_EQ(state_a.finalized_frontier, state_b.finalized_frontier);
  ASSERT_EQ(state_a.state_commitment, state_b.state_commitment);
  ASSERT_EQ(consensus::frontier_utxo_state_root(state_a.utxos), consensus::frontier_utxo_state_root(state_b.utxos));
}

TEST(test_frontier_replay_equivalence_across_two_nodes_with_shuffled_arrival_same_ordered_slice) {
  const auto cfg = test_cfg();
  const auto to = key_from_byte(33);

  std::vector<OutPoint> ops;
  std::vector<TxOut> prevs;
  std::vector<crypto::KeyPair> spenders;
  ops.reserve(8);
  prevs.reserve(8);
  spenders.reserve(8);
  for (std::uint8_t i = 0; i < 8; ++i) {
    OutPoint op{};
    op.txid.fill(static_cast<std::uint8_t>(0xB0 + i));
    op.index = 0;
    ops.push_back(op);
    spenders.push_back(key_from_byte(static_cast<std::uint8_t>(40 + i)));
    prevs.push_back(p2pkh_out_for_pub(spenders.back().public_key, 12'000 + static_cast<std::uint64_t>(i) * 100));
  }

  auto parent = build_parent_state_with_utxo(cfg, 80, ops[0], prevs[0]);
  for (std::size_t i = 1; i < ops.size(); ++i) {
    parent.utxos[ops[i]] = UtxoEntry{prevs[i]};
  }
  parent.state_commitment = consensus::consensus_state_commitment(cfg, parent);

  std::vector<Bytes> ordered_records;
  ordered_records.reserve(ops.size());
  for (std::size_t i = 0; i < ops.size(); ++i) {
    ordered_records.push_back(raw_signed_spend(ops[i], prevs[i], spenders[i], to.public_key,
                                               11'700 + static_cast<std::uint64_t>(i) * 100));
  }
  const auto frontier_record = make_frontier_record(parent, ordered_records);

  std::size_t non_empty_lanes = 0;
  std::size_t max_lane_depth = 0;
  for (const auto& lane_records : frontier_record.lane_records) {
    if (!lane_records.empty()) {
      ++non_empty_lanes;
      max_lane_depth = std::max(max_lane_depth, lane_records.size());
    }
  }
  ASSERT_TRUE(non_empty_lanes >= 2u);

  const std::string path_a = unique_test_base("/tmp/finalis_test_frontier_replay_arrival_a");
  const std::string path_b = unique_test_base("/tmp/finalis_test_frontier_replay_arrival_b");
  std::filesystem::remove_all(path_a);
  std::filesystem::remove_all(path_b);

  storage::DB db_a;
  storage::DB db_b;
  ASSERT_TRUE(db_a.open(path_a));
  ASSERT_TRUE(db_b.open(path_b));

  persist_lane_state_seed(db_a, parent);
  persist_lane_state_seed(db_b, parent);

  // Node A: canonical lane-major persistence.
  persist_lane_records(db_a, frontier_record);

  // Node B: shuffled cross-lane arrival while preserving in-lane sequence order.
  for (std::size_t i = 0; i < max_lane_depth; ++i) {
    for (std::size_t lane = 0; lane < finalis::INGRESS_LANE_COUNT; ++lane) {
      if (i >= frontier_record.lane_records[lane].size()) continue;
      const auto& ingress = frontier_record.lane_records[lane][i];
      ASSERT_TRUE(db_b.put_ingress_bytes(ingress.certificate.txid, ingress.tx_bytes));
      ASSERT_TRUE(db_b.put_ingress_certificate(static_cast<std::uint32_t>(lane), ingress.certificate.seq,
                                               ingress.certificate.serialize()));
      LaneState state;
      state.epoch = ingress.certificate.epoch;
      state.lane = ingress.certificate.lane;
      state.max_seq = ingress.certificate.seq;
      state.lane_root = consensus::compute_lane_root_append(ingress.certificate.prev_lane_root, ingress.certificate.tx_hash);
      ASSERT_TRUE(db_b.put_lane_state(state.lane, state));
    }
  }

  persist_frontier_record_with_certificate(cfg, parent, db_a, 1, frontier_record);
  persist_frontier_record_with_certificate(cfg, parent, db_b, 1, frontier_record);
  ASSERT_TRUE(db_a.set_finalized_frontier_height(1));
  ASSERT_TRUE(db_b.set_finalized_frontier_height(1));

  consensus::CanonicalDerivedState state_a;
  consensus::CanonicalDerivedState state_b;
  std::string err_a;
  std::string err_b;
  if (!consensus::derive_canonical_state_from_frontier_storage(cfg, parent, db_a, &state_a, &err_a)) {
    throw std::runtime_error("derive_canonical_state_from_frontier_storage db_a failed: " + err_a);
  }
  if (!consensus::derive_canonical_state_from_frontier_storage(cfg, parent, db_b, &state_b, &err_b)) {
    throw std::runtime_error("derive_canonical_state_from_frontier_storage db_b failed: " + err_b);
  }

  ASSERT_EQ(state_a.finalized_identity.kind, state_b.finalized_identity.kind);
  ASSERT_EQ(state_a.finalized_identity.id, state_b.finalized_identity.id);
  ASSERT_EQ(state_a.finalized_frontier, state_b.finalized_frontier);
  ASSERT_EQ(state_a.state_commitment, state_b.state_commitment);
  ASSERT_EQ(consensus::frontier_utxo_state_root(state_a.utxos), consensus::frontier_utxo_state_root(state_b.utxos));
}

TEST(test_frontier_storage_replay_fails_closed_when_ingress_record_is_missing) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(20);
  const auto to = key_from_byte(21);

  OutPoint op{};
  op.txid.fill(0x81);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 40, op, prev);

  const std::string path = unique_test_base("/tmp/finalis_test_frontier_storage_missing_ingress_db");
  std::filesystem::remove_all(path);
  storage::DB db;
  ASSERT_TRUE(db.open(path));

  const Bytes record = raw_signed_spend(op, prev, from, to.public_key, 9'900);
  const auto chain_record = make_frontier_record(parent, {record});
  persist_lane_state_seed(db, parent);
  persist_frontier_record(db, 1, chain_record);
  ASSERT_TRUE(db.set_finalized_frontier_height(1));

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_storage(cfg, parent, db, &out, &err));
}

TEST(test_finality_rejects_quorum_below_threshold_exact_boundary) {
  const auto cfg = test_cfg();
  const auto v0 = key_from_byte(90);
  const auto v1 = key_from_byte(91);
  const auto v2 = key_from_byte(92);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators = {v0.public_key, v1.public_key, v2.public_key};
  genesis.initial_validator_bls_keys = {test::test_bls_pubkey(v0), test::test_bls_pubkey(v1), test::test_bls_pubkey(v2)};

  consensus::CanonicalDerivedState parent;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &parent, &err));

  const auto chain_record = make_frontier_record(parent, {});

  const std::string path = unique_test_base("/tmp/finalis_test_finality_quorum_boundary");
  std::filesystem::remove_all(path);
  storage::DB db;
  ASSERT_TRUE(db.open(path));
  persist_frontier_record(db, 1, chain_record);
  ASSERT_TRUE(db.set_finalized_frontier_height(1));

  const auto committee =
      consensus::canonical_committee_for_height_round(cfg, parent, chain_record.transition.height, chain_record.transition.round);
  ASSERT_TRUE(committee.size() >= 3);
  const auto quorum = consensus::quorum_threshold(committee.size());
  ASSERT_TRUE(quorum >= 2);

  const auto msg = vote_signing_message(consensus_chain_domain(cfg.network, cfg.chain_id), chain_record.transition.height,
                                        chain_record.transition.round,
                                        chain_record.transition.transition_id());
  auto sig = crypto::ed25519_sign(msg, v0.private_key);
  ASSERT_TRUE(sig.has_value());

  FinalityCertificate cert;
  cert.height = chain_record.transition.height;
  cert.round = chain_record.transition.round;
  cert.frontier_transition_id = chain_record.transition.transition_id();
  cert.quorum_threshold = static_cast<std::uint32_t>(quorum);
  cert.committee_members = committee;
  cert.signatures = {FinalitySig{v0.public_key, *sig}};
  ASSERT_TRUE(db.put_finality_certificate(cert));

  consensus::CanonicalDerivedState out;
  std::string derive_err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_storage(cfg, parent, db, &out, &derive_err));
  ASSERT_TRUE(derive_err.find("certificate-insufficient-valid-signatures") != std::string::npos);
}

TEST(test_frontier_storage_replay_fails_closed_when_lane_tip_is_too_low) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(34);
  const auto to = key_from_byte(35);

  OutPoint op{};
  op.txid.fill(0x83);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 40, op, prev);

  const std::string path = unique_test_base("/tmp/finalis_test_frontier_storage_low_ingress_tip_db");
  std::filesystem::remove_all(path);
  storage::DB db;
  ASSERT_TRUE(db.open(path));

  const Bytes record = raw_signed_spend(op, prev, from, to.public_key, 9'900);
  const auto chain_record = make_frontier_record(parent, {record});
  persist_lane_state_seed(db, parent);
  auto lane = std::find_if(chain_record.lane_records.begin(), chain_record.lane_records.end(),
                           [](const auto& records) { return !records.empty(); });
  ASSERT_TRUE(lane != chain_record.lane_records.end());
  const auto lane_index = static_cast<std::uint32_t>(std::distance(chain_record.lane_records.begin(), lane));
  LaneState low_tip;
  low_tip.epoch = 0;
  low_tip.lane = lane_index;
  low_tip.max_seq = chain_record.transition.next_vector.lane_max_seq[lane_index] - 1;
  low_tip.lane_root = parent.finalized_lane_roots[lane_index];
  ASSERT_TRUE(db.put_lane_state(lane_index, low_tip));
  persist_frontier_record(db, 1, chain_record);
  ASSERT_TRUE(db.set_finalized_frontier_height(1));

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_storage(cfg, parent, db, &out, &err));
}

TEST(test_frontier_storage_replay_fails_closed_when_ingress_records_are_reordered) {
  const auto cfg = test_cfg();
  const auto from_a = key_from_byte(36);
  const auto from_b = key_from_byte(37);
  const auto to = key_from_byte(38);

  OutPoint op_a{};
  op_a.txid.fill(0x84);
  op_a.index = 0;
  OutPoint op_b{};
  op_b.txid.fill(0x85);
  op_b.index = 0;
  const auto prev_a = p2pkh_out_for_pub(from_a.public_key, 10'000);
  const auto prev_b = p2pkh_out_for_pub(from_b.public_key, 12'000);
  auto parent = build_parent_state_with_utxo(cfg, 50, op_a, prev_a);
  parent.utxos[op_b] = UtxoEntry{prev_b};
  parent.state_commitment = consensus::consensus_state_commitment(cfg, parent);

  const Bytes record_a = raw_signed_spend(op_a, prev_a, from_a, to.public_key, 9'900);
  const Bytes record_b = raw_signed_spend(op_b, prev_b, from_b, to.public_key, 11'700);
  const auto chain_record = make_frontier_record(parent, {record_a, record_b});

  const std::string path = unique_test_base("/tmp/finalis_test_frontier_storage_reordered_ingress_db");
  std::filesystem::remove_all(path);
  storage::DB db;
  ASSERT_TRUE(db.open(path));
  persist_lane_state_seed(db, parent);
  auto tampered = chain_record.lane_records;
  bool rewrote = false;
  for (auto& lane_records : tampered) {
    if (!lane_records.empty()) {
      lane_records[0].certificate.prev_lane_root[0] ^= 0x01;
      ASSERT_TRUE(db.put_ingress_bytes(lane_records[0].certificate.txid, lane_records[0].tx_bytes));
      ASSERT_TRUE(db.put_ingress_certificate(lane_records[0].certificate.lane, lane_records[0].certificate.seq,
                                             lane_records[0].certificate.serialize()));
      rewrote = true;
      break;
    }
  }
  ASSERT_TRUE(rewrote);
  persist_frontier_record(db, 1, chain_record);
  ASSERT_TRUE(db.set_finalized_frontier_height(1));

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_storage(cfg, parent, db, &out, &err));
}

TEST(test_frontier_storage_replay_fails_closed_when_ingress_record_is_corrupted) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(39);
  const auto to = key_from_byte(40);

  OutPoint op{};
  op.txid.fill(0x86);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 60, op, prev);

  const Bytes record = raw_signed_spend(op, prev, from, to.public_key, 9'900);
  const auto chain_record = make_frontier_record(parent, {record});

  const std::string path = unique_test_base("/tmp/finalis_test_frontier_storage_corrupt_ingress_db");
  std::filesystem::remove_all(path);
  storage::DB db;
  ASSERT_TRUE(db.open(path));
  persist_lane_state_seed(db, parent);
  bool corrupted = false;
  for (const auto& lane : chain_record.lane_records) {
    if (!lane.empty()) {
      Bytes corrupt = lane[0].tx_bytes;
      corrupt[0] ^= 0x01;
      ASSERT_TRUE(db.put_ingress_bytes(lane[0].certificate.txid, corrupt));
      ASSERT_TRUE(db.put_ingress_certificate(lane[0].certificate.lane, lane[0].certificate.seq,
                                             lane[0].certificate.serialize()));
      corrupted = true;
      break;
    }
  }
  ASSERT_TRUE(corrupted);
  persist_frontier_record(db, 1, chain_record);
  ASSERT_TRUE(db.set_finalized_frontier_height(1));

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_storage(cfg, parent, db, &out, &err));
}

TEST(test_frontier_storage_replay_rejects_tampered_transition_bytes) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(22);
  const auto to = key_from_byte(23);

  OutPoint op{};
  op.txid.fill(0x82);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 50, op, prev);

  const std::string path = unique_test_base("/tmp/finalis_test_frontier_storage_tampered_transition_db");
  std::filesystem::remove_all(path);
  storage::DB db;
  ASSERT_TRUE(db.open(path));

  const Bytes record = raw_signed_spend(op, prev, from, to.public_key, 9'900);
  auto chain_record = make_frontier_record(parent, {record});
  persist_lane_state_seed(db, parent);
  persist_lane_records(db, chain_record);
  auto tampered_transition = chain_record.transition;
  tampered_transition.next_state_root[0] ^= 0x01;
  ASSERT_TRUE(db.put_frontier_transition(chain_record.transition.transition_id(), tampered_transition.serialize()));
  ASSERT_TRUE(db.map_height_to_frontier_transition(1, chain_record.transition.transition_id()));
  ASSERT_TRUE(db.set_finalized_frontier_height(1));

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_storage(cfg, parent, db, &out, &err));
}

TEST(test_frontier_storage_replay_rejects_tampered_quorum_threshold_metadata) {
  auto cfg = test_cfg();
  cfg.max_committee = 3;

  const auto signer = key_from_byte(90);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators = {signer.public_key};
  genesis.initial_validator_bls_keys = {test::test_bls_pubkey(signer)};

  consensus::CanonicalDerivedState parent;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &parent, &err));

  const auto chain_record = make_frontier_record(parent, {}, cfg);

  const std::string path = unique_test_base("/tmp/finalis_test_frontier_storage_tampered_quorum_db");
  std::filesystem::remove_all(path);
  storage::DB db;
  ASSERT_TRUE(db.open(path));

  auto tampered_transition = chain_record.transition;
  tampered_transition.quorum_threshold += 1;
  ASSERT_TRUE(db.put_frontier_transition(chain_record.transition.transition_id(), tampered_transition.serialize()));
  ASSERT_TRUE(db.map_height_to_frontier_transition(1, chain_record.transition.transition_id()));
  ASSERT_TRUE(db.set_finalized_frontier_height(1));

  FinalityCertificate cert;
  cert.height = chain_record.transition.height;
  cert.round = chain_record.transition.round;
  cert.frontier_transition_id = chain_record.transition.transition_id();
  cert.quorum_threshold = chain_record.transition.quorum_threshold;
  cert.committee_members = {signer.public_key};
  auto sig = crypto::ed25519_sign(
      vote_signing_message(consensus_chain_domain(cfg.network, cfg.chain_id), chain_record.transition.height,
                           chain_record.transition.round, chain_record.transition.transition_id()),
      signer.private_key);
  ASSERT_TRUE(sig.has_value());
  cert.signatures = {FinalitySig{signer.public_key, *sig}};
  ASSERT_TRUE(db.put_finality_certificate(cert));

  consensus::CanonicalDerivedState out;
  std::string derive_err;
  ASSERT_TRUE(!consensus::derive_canonical_state_from_frontier_storage(cfg, parent, db, &out, &derive_err));
  ASSERT_TRUE(!derive_err.empty());
}

TEST(test_live_validator_membership_state_mid_epoch_is_only_committee_eligible_after_next_epoch_checkpoint) {
  const auto cfg = live_activation_cfg();
  const auto bootstrap = key_from_byte(90);
  const auto joiner = key_from_byte(91);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(bootstrap.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(bootstrap));

  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));

  state.finalized_height = 2;
  state.validators.set_rules(
      consensus::ValidatorRules{.min_bond = live_adaptive_test_bond(),
                                .warmup_blocks = 1,
                                .cooldown_blocks = cfg.validator_cooldown_blocks});
  ASSERT_TRUE(state.validators.register_bond(joiner.public_key, OutPoint{Hash32{}, 7}, 2, live_adaptive_test_bond(), &err,
                                             joiner.public_key));
  // Enough availability-eligible operators that the epoch-5 checkpoint is NORMAL (availability-gated).
  (void)add_active_operators(&state, 0xC0, live_normal_min_eligible());
  state.validators.advance_height(3);
  ASSERT_TRUE(state.validators.is_active_for_height(joiner.public_key, 3));

  const auto committee_h3 = consensus::canonical_committee_for_height_round(cfg, state, 3, 0);
  ASSERT_TRUE(std::find(committee_h3.begin(), committee_h3.end(), joiner.public_key) == committee_h3.end());
  const auto committee_h4 = consensus::canonical_committee_for_height_round(cfg, state, 4, 0);
  ASSERT_TRUE(std::find(committee_h4.begin(), committee_h4.end(), joiner.public_key) == committee_h4.end());

  state.committee_epoch_randomness_cache[5] = state.finalized_randomness;
  storage::FinalizedCommitteeCheckpoint checkpoint;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 5, &checkpoint, &err));
  ASSERT_EQ(checkpoint.derivation_mode, storage::FinalizedCommitteeDerivationMode::NORMAL);
  state.finalized_committee_checkpoints[5] = checkpoint;

  const auto committee_h5 = consensus::canonical_committee_for_height_round(cfg, state, 5, 0);
  ASSERT_TRUE(std::find(committee_h5.begin(), committee_h5.end(), joiner.public_key) == committee_h5.end());
}

TEST(test_live_validator_membership_state_on_epoch_edge_has_single_canonical_activation_boundary) {
  const auto cfg = live_activation_cfg();
  const auto bootstrap = key_from_byte(93);
  const auto joiner = key_from_byte(94);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(bootstrap.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(bootstrap));

  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));

  state.finalized_height = 4;
  state.validators.set_rules(
      consensus::ValidatorRules{.min_bond = live_adaptive_test_bond(),
                                .warmup_blocks = 1,
                                .cooldown_blocks = cfg.validator_cooldown_blocks});
  ASSERT_TRUE(state.validators.register_bond(joiner.public_key, OutPoint{Hash32{}, 8}, 4, live_adaptive_test_bond(), &err,
                                             joiner.public_key));
  (void)add_active_operators(&state, 0xC0, live_normal_min_eligible());
  state.validators.advance_height(5);
  ASSERT_TRUE(state.validators.is_active_for_height(joiner.public_key, 5));

  state.committee_epoch_randomness_cache[5] = state.finalized_randomness;
  storage::FinalizedCommitteeCheckpoint checkpoint_a;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 5, &checkpoint_a, &err));
  ASSERT_EQ(checkpoint_a.derivation_mode, storage::FinalizedCommitteeDerivationMode::NORMAL);
  ASSERT_TRUE(std::find(checkpoint_a.ordered_members.begin(), checkpoint_a.ordered_members.end(), joiner.public_key) ==
              checkpoint_a.ordered_members.end());

  consensus::CanonicalDerivedState replayed = state;
  storage::FinalizedCommitteeCheckpoint checkpoint_b;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, replayed, 5, &checkpoint_b, &err));
  ASSERT_EQ(checkpoint_a.ordered_members, checkpoint_b.ordered_members);
  ASSERT_EQ(checkpoint_a.ordered_operator_ids, checkpoint_b.ordered_operator_ids);
  ASSERT_EQ(checkpoint_a.ordered_final_weights, checkpoint_b.ordered_final_weights);
}

TEST(test_frontier_lane_prefix_rejects_stale_ingress_epoch_with_context) {
  auto cfg = test_cfg();
  cfg.network.committee_epoch_blocks = 4;

  const auto from = key_from_byte(110);
  const auto to = key_from_byte(111);
  OutPoint op{};
  op.txid.fill(0xA1);
  op.index = 0;
  auto parent_state = build_parent_state_with_utxo(cfg, 0, op, p2pkh_out_for_pub(from.public_key, 10'000));
  parent_state.finalized_height = 4;

  const auto raw = raw_signed_spend(op, p2pkh_out_for_pub(from.public_key, 10'000), from, to.public_key, 9'800);
  FrontierVector next_vector;
  auto lane_records = make_lane_records(parent_state, {raw}, &next_vector);

  SpecialValidationContext ctx;
  ctx.network = &cfg.network;
  ctx.current_height = 5;

  consensus::FrontierExecutionResult result;
  std::string err;
  ASSERT_TRUE(!consensus::execute_frontier_lane_prefix(parent_state.utxos, parent_state.confidential_pool_value, parent_state.finalized_frontier_vector,
                                                       next_vector, lane_records, parent_state.finalized_lane_roots,
                                                       &ctx, &result, &err));
  ASSERT_TRUE(err.find("frontier-certified-ingress-epoch-mismatch") != std::string::npos);
}

// C1: a certificate is valid only in its own certifier term. In the second term of an epoch a
// certificate naming the epoch start (the pre-C1 rule) is stale; one naming the term start is valid.
TEST(test_frontier_lane_prefix_requires_the_certifier_term_of_the_block) {
  auto cfg = test_cfg();
  cfg.network.committee_epoch_blocks = 8;
  cfg.network.ingress_certifier_term_blocks = 4;

  const auto from = key_from_byte(112);
  const auto to = key_from_byte(113);
  OutPoint op{};
  op.txid.fill(0xA2);
  op.index = 0;
  auto parent_state = build_parent_state_with_utxo(cfg, 0, op, p2pkh_out_for_pub(from.public_key, 10'000));
  parent_state.finalized_height = 5;  // block 6: epoch 1..8, term 5..8

  const auto raw = raw_signed_spend(op, p2pkh_out_for_pub(from.public_key, 10'000), from, to.public_key, 9'800);
  SpecialValidationContext ctx;
  ctx.network = &cfg.network;
  ctx.current_height = 6;
  ASSERT_EQ(consensus::ingress_certifier_term_start(6, 8, 4), 5u);

  const auto run = [&](std::uint64_t cert_epoch, std::string* err) {
    FrontierVector next_vector;
    auto lane_records = make_lane_records(parent_state, {raw}, &next_vector);
    for (auto& records : lane_records) {
      for (auto& record : records) {
        record.certificate.epoch = cert_epoch;
        const auto signing_hash = record.certificate.signing_hash();
        const auto signer = key_from_byte(90);
        record.certificate.sigs = {FinalitySig{
            signer.public_key, *crypto::ed25519_sign(Bytes(signing_hash.begin(), signing_hash.end()), signer.private_key)}};
      }
    }
    consensus::FrontierExecutionResult result;
    return consensus::execute_frontier_lane_prefix(parent_state.utxos, parent_state.confidential_pool_value,
                                                   parent_state.finalized_frontier_vector, next_vector, lane_records,
                                                   parent_state.finalized_lane_roots, &ctx, &result, err);
  };
  std::string err;
  ASSERT_TRUE(!run(1, &err));
  ASSERT_TRUE(err.find("frontier-certified-ingress-epoch-mismatch") != std::string::npos);
  err.clear();
  if (!run(5, &err)) throw std::runtime_error("term-start certificate rejected: " + err);
}

// Replay of pre-C1 history (testnet-3 through h=4800): below ingress_certifier_terms_activation_height
// a term is the whole epoch, so a block there carries epoch-start certificates; from the activation
// height on, term-start ones. Without this, a node syncing from genesis rejected block 37.
TEST(test_frontier_lane_prefix_uses_whole_epoch_terms_below_the_terms_activation_height) {
  auto cfg = test_cfg();
  cfg.network.committee_epoch_blocks = 8;
  cfg.network.ingress_certifier_term_blocks = 4;
  cfg.network.ingress_certifier_terms_activation_height = 9;  // epochs 1..8 old rule, 9.. terms

  const auto from = key_from_byte(118);
  const auto to = key_from_byte(119);
  OutPoint op{};
  op.txid.fill(0xA3);
  op.index = 0;
  const auto run = [&](std::uint64_t height, std::uint64_t cert_epoch, std::string* err) {
    auto parent_state = build_parent_state_with_utxo(cfg, 0, op, p2pkh_out_for_pub(from.public_key, 10'000));
    parent_state.finalized_height = height - 1;
    const auto raw = raw_signed_spend(op, p2pkh_out_for_pub(from.public_key, 10'000), from, to.public_key, 9'800);
    SpecialValidationContext ctx;
    ctx.network = &cfg.network;
    ctx.current_height = height;
    FrontierVector next_vector;
    auto lane_records = make_lane_records(parent_state, {raw}, &next_vector);
    for (auto& records : lane_records) {
      for (auto& record : records) {
        record.certificate.epoch = cert_epoch;
        const auto signing_hash = record.certificate.signing_hash();
        const auto signer = key_from_byte(90);
        record.certificate.sigs = {FinalitySig{
            signer.public_key, *crypto::ed25519_sign(Bytes(signing_hash.begin(), signing_hash.end()), signer.private_key)}};
      }
    }
    consensus::FrontierExecutionResult result;
    return consensus::execute_frontier_lane_prefix(parent_state.utxos, parent_state.confidential_pool_value,
                                                   parent_state.finalized_frontier_vector, next_vector, lane_records,
                                                   parent_state.finalized_lane_roots, &ctx, &result, err);
  };
  ASSERT_EQ(ingress_certifier_term_blocks_at(cfg.network, 8), 8u);
  ASSERT_EQ(ingress_certifier_term_blocks_at(cfg.network, 9), 4u);
  std::string err;
  // Height 6, before activation: the epoch start (1) is the term, the 4-block term start (5) is not.
  if (!run(6, 1, &err)) throw std::runtime_error("pre-activation epoch-start certificate rejected: " + err);
  err.clear();
  ASSERT_TRUE(!run(6, 5, &err));
  ASSERT_TRUE(err.find("frontier-certified-ingress-epoch-mismatch") != std::string::npos);
  // Height 14, after activation: term 13..16, not the epoch start 9.
  err.clear();
  if (!run(14, 13, &err)) throw std::runtime_error("post-activation term-start certificate rejected: " + err);
  err.clear();
  ASSERT_TRUE(!run(14, 9, &err));
  ASSERT_TRUE(err.find("frontier-certified-ingress-epoch-mismatch") != std::string::npos);
  // Mainnet and fresh networks: terms from genesis; testnet-3 switched at its flag day.
  ASSERT_EQ(mainnet_network().ingress_certifier_terms_activation_height, 0u);
  ASSERT_EQ(testnet_network().ingress_certifier_terms_activation_height, 4801u);
}

TEST(test_verify_ingress_certificate_accepts_valid_signatures_when_committee_context_is_empty) {
  const auto signer = key_from_byte(115);
  const auto from = key_from_byte(116);
  const auto to = key_from_byte(117);

  OutPoint op{};
  op.txid.fill(0xC1);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto raw = raw_signed_spend(op, prev, from, to.public_key, 9'900);
  const auto tx = parse_any_tx(raw);
  ASSERT_TRUE(tx.has_value());

  IngressCertificate cert;
  cert.epoch = 1;
  cert.lane = consensus::assign_ingress_lane(*tx);
  cert.seq = 1;
  cert.txid = txid_any(*tx);
  cert.tx_hash = crypto::sha256d(raw);
  cert.prev_lane_root = zero_hash();
  const auto signing_hash = cert.signing_hash();
  const auto msg = Bytes(signing_hash.begin(), signing_hash.end());
  auto sig = crypto::ed25519_sign(msg, signer.private_key);
  ASSERT_TRUE(sig.has_value());
  cert.sigs = {FinalitySig{signer.public_key, *sig}};

  std::string err;
  ASSERT_TRUE(consensus::verify_ingress_certificate(cert, {}, &err));
  ASSERT_TRUE(err.empty());
}

TEST(test_frontier_apply_updates_validator_state_for_txv2_onboarding_output) {
  auto cfg = live_activation_cfg();

  const auto from = key_from_byte(0xA2);
  const auto validator = key_from_byte(0xA3);
  const auto payout = key_from_byte(0xA4);

  OutPoint op{};
  op.txid.fill(0xB1);
  op.index = 0;
  auto parent_state = build_parent_state_with_utxo(cfg, 0, op, p2pkh_out_for_pub(from.public_key, 10'000));

  const auto pop = crypto::ed25519_sign(onboarding_registration_pop_message(validator.public_key, payout.public_key, test::test_bls_pubkey(validator)),
                                        validator.private_key);
  ASSERT_TRUE(pop.has_value());

  std::vector<TxOutV2> outputs;
  outputs.push_back(TxOutV2{.kind = TxOutputKind::Transparent,
                            .body = TransparentTxOutV2{0,
                                                       onboarding_registration_script(validator,
                                                                                      payout.public_key, *pop)}});
  outputs.push_back(TxOutV2{.kind = TxOutputKind::Transparent,
                            .body = TransparentTxOutV2{9'500, p2pkh_script_for_pub(payout.public_key)}});
  const auto raw = raw_signed_spend_v2_with_outputs(op, from, outputs, 500);

  SpecialValidationContext vctx;
  vctx.network = &cfg.network;
  vctx.chain_id = &cfg.chain_id;
  vctx.current_height = 1;
  vctx.confidential_policy = &cfg.confidential_policy;

  const auto record = make_frontier_record(parent_state, {raw}, cfg, 0, {}, &vctx);

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(consensus::apply_frontier_record(cfg, parent_state, record, &out, &err));
  const auto info = out.validators.get(validator.public_key);
  ASSERT_TRUE(info.has_value());
  ASSERT_EQ(info->status, consensus::ValidatorStatus::ONBOARDING);
}

TEST(test_frontier_apply_rejects_nondeterministic_transition_metadata) {
  const auto cfg = test_cfg();
  const auto from = key_from_byte(0xA5);
  const auto to = key_from_byte(0xA6);

  OutPoint op{};
  op.txid.fill(0xB2);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 0, op, prev);

  auto record = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'900)});
  record.transition.quorum_threshold += 1;

  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::apply_frontier_record(cfg, parent, record, &out, &err));
  ASSERT_TRUE(err == "frontier-quorum-threshold-mismatch" || err == "legacy-frontier-quorum-threshold-mismatch");
}

// Transition timestamps strictly increase; the applied state carries the tip's timestamp.
TEST(test_frontier_apply_requires_increasing_timestamp) {
  const auto cfg = old_timestamp_rule_cfg();
  const auto from = key_from_byte(0xA5);
  const auto to = key_from_byte(0xA6);

  OutPoint op{};
  op.txid.fill(0xB3);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  auto parent = build_parent_state_with_utxo(cfg, 0, op, prev);
  parent.finalized_timestamp = 1'000;

  auto record = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'900)}, cfg);
  ASSERT_EQ(record.transition.timestamp, 1'001u);  // populate raises it to parent + 1
  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(consensus::apply_frontier_record(cfg, parent, record, &out, &err));
  ASSERT_EQ(out.finalized_timestamp, 1'001u);

  for (const std::uint64_t ts : {std::uint64_t{0}, std::uint64_t{1'000}}) {
    auto stale = record;
    stale.transition.timestamp = ts;
    ASSERT_TRUE(!consensus::apply_frontier_record(cfg, parent, stale, &out, &err));
    ASSERT_EQ(err, "frontier-timestamp-not-increasing");
  }
}

// B1: a block's timestamp must be at least one block interval after its parent's. Checks timestamps,
// not arrival times: the 60 s drift bound still lets a leader run up to 60 s ahead.
TEST(test_frontier_apply_requires_the_block_interval) {
  const auto cfg = test_cfg();
  const std::uint64_t interval_s = cfg.network.min_block_interval_ms / 1'000;
  ASSERT_EQ(interval_s, 180u);
  const auto from = key_from_byte(0xA5);
  const auto to = key_from_byte(0xA6);

  OutPoint op{};
  op.txid.fill(0xB4);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  auto parent = build_parent_state_with_utxo(cfg, 0, op, prev);
  parent.finalized_timestamp = 1'000;

  auto record = make_frontier_record(parent, {raw_signed_spend(op, prev, from, to.public_key, 9'900)});
  consensus::CanonicalDerivedState out;
  std::string err;
  record.transition.timestamp = parent.finalized_timestamp + interval_s;
  ASSERT_TRUE(consensus::apply_frontier_record(cfg, parent, record, &out, &err));
  record.transition.timestamp = parent.finalized_timestamp + interval_s - 1;
  ASSERT_TRUE(!consensus::apply_frontier_record(cfg, parent, record, &out, &err));
}

// A parent at t=1000 and a record on it: with a payment (lane-record validation path) or empty (the
// path without lane records).
struct IntervalFixture {
  consensus::CanonicalDerivationConfig cfg;
  consensus::CanonicalDerivedState parent;
  std::vector<Bytes> payment;
};

IntervalFixture interval_fixture(const consensus::CanonicalDerivationConfig& cfg) {
  const auto from = key_from_byte(0xA5);
  const auto to = key_from_byte(0xA6);
  OutPoint op{};
  op.txid.fill(0xB5);
  op.index = 0;
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  IntervalFixture fx{cfg, build_parent_state_with_utxo(cfg, 0, op, prev), {}};
  fx.parent.finalized_timestamp = 1'000;
  fx.payment = {raw_signed_spend(op, prev, from, to.public_key, 9'900)};
  return fx;
}

// Both validation paths must accept parent + gap, reject anything earlier, and agree with the builder.
void check_min_gap(const consensus::CanonicalDerivationConfig& cfg, const consensus::CanonicalDerivedState& parent,
                   const std::vector<Bytes>& payment, std::uint64_t gap) {
  const std::uint64_t parent_ts = parent.finalized_timestamp;
  for (const auto& records : {std::vector<Bytes>{}, payment}) {
    const auto built = make_frontier_record(parent, records, cfg);
    ASSERT_EQ(built.transition.timestamp, parent_ts + gap);
    consensus::CanonicalDerivedState out;
    std::string err;
    for (const std::uint64_t ts : {parent_ts + gap, parent_ts + gap + 1}) {
      auto record = built;
      record.transition.timestamp = ts;
      if (!consensus::apply_frontier_record(cfg, parent, record, &out, &err)) throw std::runtime_error(err);
      ASSERT_EQ(out.finalized_timestamp, ts);
    }
    for (const std::uint64_t ts : {parent_ts + gap - 1, parent_ts, parent_ts - 1, std::uint64_t{0}}) {
      auto record = built;
      record.transition.timestamp = ts;
      err.clear();
      ASSERT_TRUE(!consensus::apply_frontier_record(cfg, parent, record, &out, &err));
      ASSERT_EQ(err, "frontier-timestamp-not-increasing");
    }
  }
}

TEST(test_block_interval_rule_applies_in_both_validation_paths) {
  auto cfg = test_cfg();
  cfg.network.block_interval_activation_height = 0;
  const auto fx = interval_fixture(cfg);
  check_min_gap(fx.cfg, fx.parent, fx.payment, 180);
}

// Mainnet has the rule from genesis, the first block included, and signals nothing. Testnet-3 keeps the
// old rule for its history (D10) and starts the rule only by its signaled upgrade, which this binary
// signals for.
TEST(test_block_interval_rule_is_on_for_mainnet_and_signaled_on_testnet) {
  const auto& main = mainnet_network();
  ASSERT_EQ(main.block_interval_activation_height, 0u);
  for (const std::uint64_t h : {std::uint64_t{0}, std::uint64_t{1}, std::uint64_t{1'000'000}}) {
    consensus::CanonicalDerivedState tip;
    tip.finalized_height = h;
    ASSERT_TRUE(consensus::block_interval_rule_active(main, tip));
    ASSERT_EQ(consensus::min_child_timestamp_gap(main, tip), 180u);
  }
  ASSERT_TRUE(consensus::known_upgrades(main).empty());

  const auto& test = testnet_network();
  ASSERT_EQ(test.block_interval_activation_height, std::numeric_limits<std::uint64_t>::max());
  consensus::CanonicalDerivedState tip;
  tip.finalized_height = 1'000'000;
  ASSERT_TRUE(!consensus::block_interval_rule_active(test, tip));
  ASSERT_EQ(consensus::min_child_timestamp_gap(test, tip), 1u);
  const auto known = consensus::known_upgrades(test);
  ASSERT_EQ(known.size(), 2u);  // B1, then L4 (liveness-min-heights)
  ASSERT_TRUE(known[0].id == consensus::block_interval_upgrade_id(test));
  ASSERT_EQ(known[0].name, std::string("block-interval"));
  ASSERT_EQ(known[0].signal_start, 0u);

  const auto on = interval_fixture(test_cfg());
  check_min_gap(on.cfg, on.parent, on.payment, 180);
  const auto old = interval_fixture(old_timestamp_rule_cfg());
  check_min_gap(old.cfg, old.parent, old.payment, 1);
}

TEST(test_block_interval_rule_rounds_down_and_keeps_the_old_rule_at_one_second) {
  for (const auto& [ms, gap] : std::vector<std::pair<std::uint32_t, std::uint64_t>>{
           {0, 1}, {100, 1}, {1'000, 1}, {1'999, 1}, {2'000, 2}, {5'500, 5}, {180'000, 180}}) {
    auto cfg = test_cfg();
    cfg.network.min_block_interval_ms = ms;
    cfg.network.block_interval_activation_height = 0;
    ASSERT_EQ(block_interval_seconds(cfg.network), gap);
    const auto fx = interval_fixture(cfg);
    check_min_gap(fx.cfg, fx.parent, fx.payment, gap);
  }
}

// Last block under the old rule, then the first under the new one, with the parent dated 60 s ahead.
TEST(test_block_interval_rule_starts_at_its_configured_height) {
  auto cfg = test_cfg();
  cfg.network.block_interval_activation_height = 2;
  const auto fx = interval_fixture(cfg);
  check_min_gap(fx.cfg, fx.parent, fx.payment, 1);
  auto last_old = make_frontier_record(fx.parent, {}, cfg);
  last_old.transition.timestamp = fx.parent.finalized_timestamp + 60;
  consensus::CanonicalDerivedState next;
  std::string err;
  ASSERT_TRUE(consensus::apply_frontier_record(cfg, fx.parent, last_old, &next, &err));
  ASSERT_EQ(next.finalized_timestamp, 1'060u);
  check_min_gap(cfg, next, fx.payment, 180);
}

// Signaled activation: only a locked-in record for this interval's id counts, from its activation height.
TEST(test_block_interval_rule_starts_by_signaled_activation) {
  const auto cfg = old_timestamp_rule_cfg();  // no configured height, as on testnet-3
  auto fx = interval_fixture(cfg);
  consensus::UpgradeRecord rec;
  rec.first_signal_height = 1;
  for (const auto& [pub, info] : fx.parent.validators.all()) {
    rec.signalers.insert(consensus::canonical_operator_id(pub, info));
  }
  const auto gap_with = [&](const Hash32& id, consensus::UpgradeState state, std::uint64_t activation) {
    auto parent = fx.parent;
    rec.state = state;
    rec.activation_height = activation;
    parent.upgrade_records = {{id, rec}};
    parent.state_commitment = consensus::consensus_state_commitment(cfg, parent);
    const auto gap = consensus::min_child_timestamp_gap(cfg.network, parent);
    check_min_gap(cfg, parent, fx.payment, gap);
    return gap;
  };
  using consensus::UpgradeState;
  const auto id = consensus::block_interval_upgrade_id(cfg.network);
  ASSERT_EQ(gap_with(id, UpgradeState::Signaling, 0), 1u);  // too little support
  ASSERT_EQ(gap_with(id, UpgradeState::LockedIn, 2), 1u);   // last old block
  ASSERT_EQ(gap_with(id, UpgradeState::LockedIn, 1), 180u);  // first new block
  ASSERT_EQ(gap_with(id, UpgradeState::Active, 1), 180u);
  auto other = cfg.network;
  other.min_block_interval_ms = 5'000;
  ASSERT_TRUE(consensus::block_interval_upgrade_id(other) != id);
  ASSERT_EQ(gap_with(consensus::block_interval_upgrade_id(other), UpgradeState::Active, 1), 1u);
}

// Block clock model (BLOCK_INTERVAL_PLAN §2), in seconds. An honest leader waits 180 s from the last
// finalization, then for its clock check, and its block takes 8 s to finalize. A dishonest one proposes as
// soon as a voter would accept its block, dated as early as the rule allows, as late as voters accept, or
// either at random. Clocks of honest leaders and voters are off by up to clock_error. The rule is the
// real child_timestamp_valid; the model leaves out network delay and failed rounds.
enum class ModelDating { Early, Late, Mixed };

struct IntervalModelRun {
  std::vector<std::int64_t> real;  // finalization time per height
  std::vector<std::int64_t> ts;
};

IntervalModelRun run_interval_model(bool rule, ModelDating dating, std::int64_t clock_error, bool pauses, unsigned seed,
                                    std::size_t blocks) {
  auto net = mainnet_network();
  net.block_interval_activation_height = rule ? 0 : std::numeric_limits<std::uint64_t>::max();
  std::mt19937 rng(seed);
  consensus::CanonicalDerivedState parent;
  const std::int64_t start = 1'000'000;
  parent.finalized_timestamp = static_cast<std::uint64_t>(start);
  IntervalModelRun out{{start}, {start}};
  std::int64_t now = start;
  for (std::size_t h = 1; h <= blocks; ++h) {
    if (pauses && h % 1'000 == 0) now += 5'760;
    const auto parent_ts = static_cast<std::int64_t>(parent.finalized_timestamp);
    const auto earliest = parent_ts + static_cast<std::int64_t>(consensus::min_child_timestamp_gap(net, parent));
    const std::int64_t voter_ahead = consensus::kMaxTransitionTimestampDriftS + clock_error;
    std::int64_t ts = earliest;
    if (rng() % 3 == 0) {
      now = std::max(now + 1, earliest - voter_ahead);
      if (dating == ModelDating::Late || (dating == ModelDating::Mixed && rng() % 2 == 0)) {
        ts = std::max(earliest, now + voter_ahead);
      }
    } else {
      const auto off = static_cast<std::int64_t>(rng() % static_cast<unsigned>(2 * clock_error + 1)) - clock_error;
      now += 180;
      if (rule) now = std::max(now, earliest - static_cast<std::int64_t>(consensus::kMaxProposalTimestampLeadS) - off);
      ts = std::max(earliest, now + off);
      now += 8;
    }
    if (!consensus::child_timestamp_valid(net, parent, static_cast<std::uint64_t>(ts))) {
      throw std::runtime_error("model built an invalid block");
    }
    parent.finalized_height = h;
    parent.finalized_timestamp = static_cast<std::uint64_t>(ts);
    out.real.push_back(now);
    out.ts.push_back(ts);
  }
  return out;
}

// With 1/3 of the leader turns dishonest: the tip never gets more than 60 s plus clock error ahead of real
// time, and any N blocks take at least N x 180 s less that and less the starting block's own lag. The
// control (no rule) must show the defect, or the model proves nothing.
TEST(test_block_interval_model_bounds_how_fast_blocks_can_come) {
  constexpr std::size_t kBlocks = 20'000;
  for (const unsigned seed : {1u, 2u, 3u, 4u, 5u}) {
    const auto old_rule = run_interval_model(false, ModelDating::Early, 0, false, seed, kBlocks);
    const auto old_avg = (old_rule.real.back() - old_rule.real.front()) / static_cast<std::int64_t>(kBlocks);
    ASSERT_TRUE(old_avg < 135);

    for (const auto dating : {ModelDating::Early, ModelDating::Late, ModelDating::Mixed}) {
      for (const std::int64_t clock_error : {std::int64_t{0}, std::int64_t{10}, std::int64_t{25}}) {
        for (const bool pauses : {false, true}) {
          const auto run = run_interval_model(true, dating, clock_error, pauses, seed, kBlocks);
          const std::int64_t ahead = consensus::kMaxTransitionTimestampDriftS + clock_error;
          for (std::size_t i = 0; i < run.real.size(); ++i) {
            ASSERT_TRUE(run.ts[i] <= run.real[i] + ahead);
            const auto n = static_cast<std::int64_t>(i);
            ASSERT_TRUE(run.real[i] - run.real[0] >= n * 180 - ahead);  // since genesis
            for (const std::size_t window : {std::size_t{1}, std::size_t{10}, std::size_t{100}, std::size_t{3'360}}) {
              if (i + window >= run.real.size()) continue;
              ASSERT_TRUE(run.real[i + window] - run.real[i] >=
                          static_cast<std::int64_t>(window) * 180 - ahead - (run.real[i] - run.ts[i]));
            }
          }
          // It also keeps going: late dating costs time, but a bounded amount per block.
          ASSERT_TRUE((run.real.back() - run.real.front()) / static_cast<std::int64_t>(kBlocks) < 260);
        }
      }
    }
  }
}

TEST(test_checkpoint_derivation_ignores_below_difficulty_ticket_hashes) {
  auto cfg = live_activation_cfg();
  cfg.max_committee = 5;

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  const auto v0 = key_from_byte(101);
  const auto v1 = key_from_byte(102);
  const auto v2 = key_from_byte(103);
  const auto v3 = key_from_byte(104);
  const auto v4 = key_from_byte(105);
  genesis.initial_validators = {v0.public_key, v1.public_key, v2.public_key, v3.public_key, v4.public_key};
  genesis.initial_validator_bls_keys = {test::test_bls_pubkey(v0), test::test_bls_pubkey(v1), test::test_bls_pubkey(v2), test::test_bls_pubkey(v3), test::test_bls_pubkey(v4)};

  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));
  state.finalized_height = 4;
  state.finalized_committee_checkpoints[1].ticket_difficulty_bits = 12;

  bool found_nonqualifying_selected_member = false;
  for (std::uint8_t seed_b = 1; seed_b < 64 && !found_nonqualifying_selected_member; ++seed_b) {
    Hash32 epoch_randomness{};
    epoch_randomness.fill(seed_b);
    state.committee_epoch_randomness_cache[5] = epoch_randomness;

    storage::FinalizedCommitteeCheckpoint checkpoint;
    ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 5, &checkpoint, &err));
    ASSERT_EQ(checkpoint.ticket_difficulty_bits, 12u);

    for (std::size_t i = 0; i < checkpoint.ordered_members.size(); ++i) {
      const auto operator_id = i < checkpoint.ordered_operator_ids.size() ? checkpoint.ordered_operator_ids[i]
                                                                          : checkpoint.ordered_members[i];
      const auto ticket = consensus::best_epoch_ticket_for_operator_id(5, checkpoint.epoch_seed, operator_id, 5,
                                                                       consensus::EPOCH_TICKET_MAX_NONCE);
      ASSERT_TRUE(ticket.has_value());
      if (consensus::epoch_ticket_meets_difficulty(*ticket, checkpoint.ticket_difficulty_bits)) continue;

      ASSERT_EQ(checkpoint.ordered_ticket_bonus_bps[i], 0u);
      ASSERT_EQ(checkpoint.ordered_ticket_hashes[i], Hash32{});
      ASSERT_EQ(checkpoint.ordered_ticket_nonces[i], 0u);
      found_nonqualifying_selected_member = true;
      break;
    }
  }

  ASSERT_TRUE(found_nonqualifying_selected_member);
}

TEST(test_adaptive_committee_target_tracks_qualified_depth_staircase) {
  // Spec §5: initial_target = 16 regardless of depth; 24 is only reached through the expand streak.
  for (std::uint64_t d : {1u, 2u, 3u, 7u, 16u, 23u, 24u, 30u, 100u}) {
    const auto params = consensus::derive_adaptive_checkpoint_parameters(std::nullopt, d);
    ASSERT_EQ(params.target_committee_size, 16u);
  }
}

TEST(test_adaptive_committee_target_expand_and_contract_hysteresis_match_spec) {
  auto next = [](const consensus::AdaptiveCheckpointParameters& prev, std::uint64_t depth) {
    return consensus::derive_adaptive_checkpoint_parameters(
        checkpoint_with_adaptive(storage::FinalizedCommitteeDerivationMode::NORMAL, prev), depth);
  };
  // Expand 16 -> 24: qualified_depth >= 30 for 4 consecutive epochs; 29 does not count.
  auto p = consensus::derive_adaptive_checkpoint_parameters(std::nullopt, 29);
  ASSERT_EQ(p.target_committee_size, 16u);
  ASSERT_EQ(p.target_expand_streak, 0u);
  for (std::uint32_t i = 1; i <= 3; ++i) {
    p = next(p, 30);
    ASSERT_EQ(p.target_committee_size, 16u);
    ASSERT_EQ(p.target_expand_streak, i);
  }
  // A non-qualifying epoch resets the streak.
  p = next(p, 29);
  ASSERT_EQ(p.target_expand_streak, 0u);
  for (int i = 0; i < 3; ++i) p = next(p, 31);
  ASSERT_EQ(p.target_committee_size, 16u);
  p = next(p, 31);
  ASSERT_EQ(p.target_committee_size, 24u);
  ASSERT_EQ(p.min_eligible_operators, 27u);

  // Contract 24 -> 16: qualified_depth <= 22 for 6 consecutive epochs; 23 does not count.
  p = next(p, 23);
  ASSERT_EQ(p.target_committee_size, 24u);
  ASSERT_EQ(p.target_contract_streak, 0u);
  for (std::uint32_t i = 1; i <= 5; ++i) {
    p = next(p, 22);
    ASSERT_EQ(p.target_committee_size, 24u);
    ASSERT_EQ(p.target_contract_streak, i);
  }
  p = next(p, 22);
  ASSERT_EQ(p.target_committee_size, 16u);
  ASSERT_EQ(p.min_eligible_operators, 19u);
}

// Issue #19: the voting committee does not keep growing with the operator count. It starts at 16
// and expands once to 24 (spec §5); 40, 80, 160, 400 or 1000 qualified operators still give 24.
// Each phase holds an operator count for 20 epochs, far beyond every expand streak.
TEST(adapted_validators_full_test_16_to_128) {
  struct Phase {
    std::uint64_t operators;
    std::uint64_t expected_target;
  };
  const std::vector<Phase> phases = {{16, 16}, {40, 24}, {80, 24}, {160, 24}, {400, 24}, {1000, 24}};
  std::optional<consensus::AdaptiveCheckpointParameters> p;
  for (const auto& ph : phases) {
    for (int epoch = 0; epoch < 20; ++epoch) {
      p = p.has_value() ? consensus::derive_adaptive_checkpoint_parameters(
                              checkpoint_with_adaptive(storage::FinalizedCommitteeDerivationMode::NORMAL, *p),
                              ph.operators)
                        : consensus::derive_adaptive_checkpoint_parameters(std::nullopt, ph.operators);
      ASSERT_TRUE(p->target_committee_size == 16u || p->target_committee_size == 24u);
    }
    ASSERT_EQ(p->target_committee_size, ph.expected_target);
    ASSERT_EQ(consensus::quorum_threshold(p->target_committee_size), ph.expected_target == 16u ? 11u : 17u);
  }
}

TEST(test_adaptive_committee_target_is_stateless_for_same_qualified_depth) {
  const auto baseline = consensus::derive_adaptive_checkpoint_parameters(std::nullopt, 22);
  auto previous = checkpoint_with_adaptive(storage::FinalizedCommitteeDerivationMode::NORMAL, baseline);
  for (std::size_t i = 0; i < 5; ++i) {
    const auto next = consensus::derive_adaptive_checkpoint_parameters(previous, 22);
    ASSERT_EQ(next.target_committee_size, baseline.target_committee_size);
    ASSERT_EQ(next.min_eligible_operators, baseline.min_eligible_operators);
    ASSERT_EQ(next.target_expand_streak, 0u);
    ASSERT_EQ(next.target_contract_streak, 0u);
    previous = checkpoint_with_adaptive(storage::FinalizedCommitteeDerivationMode::NORMAL, next);
  }
}

TEST(test_adaptive_committee_target_reacts_immediately_to_depth_changes) {
  const auto first = consensus::derive_adaptive_checkpoint_parameters(std::nullopt, 3);
  ASSERT_EQ(first.target_committee_size, 16u);
  auto previous = checkpoint_with_adaptive(storage::FinalizedCommitteeDerivationMode::NORMAL, first);
  const auto second = consensus::derive_adaptive_checkpoint_parameters(previous, 7);
  ASSERT_EQ(second.target_committee_size, 16u);
  previous = checkpoint_with_adaptive(storage::FinalizedCommitteeDerivationMode::NORMAL, second);
  const auto third = consensus::derive_adaptive_checkpoint_parameters(previous, 2);
  ASSERT_EQ(third.target_committee_size, 16u);
  ASSERT_EQ(third.target_expand_streak, 0u);
  ASSERT_EQ(third.target_contract_streak, 0u);
}

TEST(test_adaptive_min_eligible_and_min_bond_rules_are_deterministic) {
  // Spec §5: availability_min_eligible_operators = committee_size + 3.
  ASSERT_EQ(consensus::derive_adaptive_min_eligible(16), 19u);
  ASSERT_EQ(consensus::derive_adaptive_min_eligible(24), 27u);
  // Spec §8: FALLBACK -> NORMAL at min + 2.
  ASSERT_EQ(consensus::fallback_recovery_threshold(19), 21u);
  ASSERT_EQ(consensus::fallback_recovery_threshold(27), 29u);
  ASSERT_EQ(consensus::derive_adaptive_min_bond(16, 1), 150ULL * consensus::BASE_UNITS_PER_COIN);
  ASSERT_EQ(consensus::derive_adaptive_min_bond(3, 3), 150ULL * consensus::BASE_UNITS_PER_COIN);
  ASSERT_EQ(consensus::derive_adaptive_min_bond(24, 24), 150ULL * consensus::BASE_UNITS_PER_COIN);
  ASSERT_EQ(consensus::derive_adaptive_min_bond(24, 400), 150ULL * consensus::BASE_UNITS_PER_COIN);
}

TEST(test_qualified_depth_counts_only_lifecycle_bond_and_availability_qualified_operators) {
  auto cfg = live_activation_cfg();
  auto availability_cfg = consensus::availability_config_with_min_bond(cfg.availability, live_adaptive_test_bond());
  consensus::ValidatorRegistry validators;
  validators.set_rules(
      consensus::ValidatorRules{.min_bond = live_adaptive_test_bond(), .warmup_blocks = 0, .cooldown_blocks = 0});
  const auto active = key_from_byte(0xA0);
  const auto warmup = key_from_byte(0xA1);
  const auto inactive = key_from_byte(0xA2);
  std::string err;
  ASSERT_TRUE(validators.register_bond(active.public_key, OutPoint{Hash32{1}, 0}, 0, live_adaptive_test_bond(), &err,
                                       active.public_key));
  ASSERT_TRUE(validators.register_bond(warmup.public_key, OutPoint{Hash32{2}, 0}, 0, live_adaptive_test_bond(), &err,
                                       warmup.public_key));
  ASSERT_TRUE(validators.register_bond(inactive.public_key, OutPoint{Hash32{3}, 0}, 5, live_adaptive_test_bond(), &err,
                                       inactive.public_key));
  validators.advance_height(1);

  availability::AvailabilityPersistentState availability_state;
  availability_state.operators = {
      availability::AvailabilityOperatorState{
          .operator_pubkey = active.public_key,
          .bond = live_adaptive_test_bond(),
          .status = availability::AvailabilityOperatorStatus::ACTIVE,
          .successful_audits = 1,
          .warmup_epochs = 1,
          .retained_prefix_count = 1,
      },
      availability::AvailabilityOperatorState{
          .operator_pubkey = warmup.public_key,
          .bond = live_adaptive_test_bond(),
          .status = availability::AvailabilityOperatorStatus::WARMUP,
      },
      availability::AvailabilityOperatorState{
          .operator_pubkey = inactive.public_key,
          .bond = live_adaptive_test_bond(),
          .status = availability::AvailabilityOperatorStatus::ACTIVE,
          .successful_audits = 1,
          .warmup_epochs = 1,
          .retained_prefix_count = 1,
      },
  };
  ASSERT_EQ(consensus::qualified_depth_at_checkpoint(validators, 1, live_adaptive_test_bond(), availability_state,
                                                     availability_cfg),
            1u);
}

TEST(test_adaptive_checkpoint_metadata_is_replay_equivalent) {
  auto cfg = live_activation_cfg();
  const auto bootstrap = key_from_byte(0xB0);
  const auto second = key_from_byte(0xB1);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(bootstrap.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(bootstrap));

  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));
  state.validators.set_rules(
      consensus::ValidatorRules{.min_bond = live_adaptive_test_bond(), .warmup_blocks = 0, .cooldown_blocks = 0});
  ASSERT_TRUE(state.validators.register_bond(second.public_key, OutPoint{Hash32{6}, 0}, 0, live_adaptive_test_bond(), &err,
                                             second.public_key));
  state.validators.advance_height(1);
  state.committee_epoch_randomness_cache[5] = state.finalized_randomness;
  state.availability_state.operators = {
      availability::AvailabilityOperatorState{
          .operator_pubkey = bootstrap.public_key,
          .bond = live_adaptive_test_bond(),
          .status = availability::AvailabilityOperatorStatus::ACTIVE,
          .successful_audits = 1,
          .warmup_epochs = 1,
          .retained_prefix_count = 1,
      },
      availability::AvailabilityOperatorState{
          .operator_pubkey = second.public_key,
          .bond = live_adaptive_test_bond(),
          .status = availability::AvailabilityOperatorStatus::ACTIVE,
          .successful_audits = 1,
          .warmup_epochs = 1,
          .retained_prefix_count = 1,
      },
  };

  storage::FinalizedCommitteeCheckpoint checkpoint_a;
  storage::FinalizedCommitteeCheckpoint checkpoint_b;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 5, &checkpoint_a, &err));
  auto replayed = state;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, replayed, 5, &checkpoint_b, &err));
  ASSERT_EQ(checkpoint_a.adaptive_target_committee_size, checkpoint_b.adaptive_target_committee_size);
  ASSERT_EQ(checkpoint_a.adaptive_min_eligible, checkpoint_b.adaptive_min_eligible);
  ASSERT_EQ(checkpoint_a.adaptive_min_bond, checkpoint_b.adaptive_min_bond);
  ASSERT_EQ(checkpoint_a.qualified_depth, checkpoint_b.qualified_depth);
  ASSERT_EQ(checkpoint_a.target_expand_streak, checkpoint_b.target_expand_streak);
  ASSERT_EQ(checkpoint_a.target_contract_streak, checkpoint_b.target_contract_streak);
}

// The parent's time signature (consensus::verify_prev_time_signature): exactly the threshold of the
// parent committee's keys on time_signature_message(parent height), canonical indices, and nothing
// for the genesis parent.
TEST(test_prev_time_signature_rule) {
  const auto cfg = test_cfg();
  std::vector<crypto::KeyPair> keys;
  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  for (std::uint8_t i = 0; i < 4; ++i) {
    keys.push_back(key_from_byte(static_cast<std::uint8_t>(110 + i)));
    genesis.initial_validators.push_back(keys.back().public_key);
    genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(keys.back()));
  }
  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));

  // Genesis parent: no signers, zero aggregate.
  ASSERT_TRUE(consensus::verify_prev_time_signature(cfg, state, TimeSignatureAggregate{}, &err));
  TimeSignatureAggregate stray;
  stray.signer_indices = {0};
  ASSERT_TRUE(!consensus::verify_prev_time_signature(cfg, state, stray, &err));

  // Parent height 1, committee of 4 from the epoch-1 checkpoint: threshold 3.
  state.finalized_height = 1;
  const auto committee_keys = consensus::time_signature_committee_keys(cfg, state, 1);
  ASSERT_TRUE(committee_keys.has_value());
  ASSERT_EQ(consensus::time_signature_threshold(committee_keys->size()), 3u);
  ASSERT_TRUE(!test::test_prev_time_signature(cfg, state, {keys[0], keys[1]}).has_value());  // 2 < 3
  const auto good = test::test_prev_time_signature(cfg, state, keys);
  ASSERT_TRUE(good.has_value());
  ASSERT_EQ(good->signer_indices.size(), 3u);
  ASSERT_TRUE(consensus::verify_prev_time_signature(cfg, state, *good, &err));

  auto tampered = *good;
  tampered.aggregate[10] ^= 1;
  ASSERT_TRUE(!consensus::verify_prev_time_signature(cfg, state, tampered, &err));
  auto too_few = *good;
  too_few.signer_indices.pop_back();
  ASSERT_TRUE(!consensus::verify_prev_time_signature(cfg, state, too_few, &err));
  ASSERT_EQ(err, std::string("frontier-time-signature-below-threshold"));
  auto unsorted = *good;
  std::swap(unsorted.signer_indices[0], unsorted.signer_indices[1]);
  ASSERT_TRUE(!consensus::verify_prev_time_signature(cfg, state, unsorted, &err));
  ASSERT_EQ(err, std::string("frontier-time-signature-signers-not-canonical"));
  auto out_of_range = *good;
  out_of_range.signer_indices.back() = 4;
  ASSERT_TRUE(!consensus::verify_prev_time_signature(cfg, state, out_of_range, &err));
  auto wrong_signers = *good;  // the same aggregate claimed for a different signer set
  wrong_signers.signer_indices = {0, 1, 3};
  if (wrong_signers.signer_indices != good->signer_indices) {
    ASSERT_TRUE(!consensus::verify_prev_time_signature(cfg, state, wrong_signers, &err));
  }
  // A signature on another height does not count for this one.
  state.finalized_height = 2;
  ASSERT_TRUE(!consensus::verify_prev_time_signature(cfg, state, *good, &err));
  ASSERT_TRUE(consensus::verify_prev_time_signature(cfg, state, *test::test_prev_time_signature(cfg, state, keys), &err));
  // The aggregate is exactly the SWE witness a TxTimed locked to that height needs.
  const auto msg = time_signature_message(consensus_chain_domain(cfg.network, cfg.chain_id), 1);
  std::vector<crypto::BlsPublicKey> signers;
  for (const auto i : good->signer_indices) signers.push_back((*committee_keys)[i]);
  ASSERT_TRUE(crypto::mcfly_aggregate_verify(signers, msg, crypto::kBlsTimeSignatureDst, good->aggregate));
}

// Each checkpoint carries its members' BLS time-signature keys in member order: the genesis
// checkpoint from the genesis entries, later ones from the registrations, whatever the selection.
TEST(test_committee_checkpoints_carry_member_bls_keys_in_member_order) {
  const auto cfg = live_activation_cfg();
  const auto bootstrap = key_from_byte(91);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(bootstrap.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(bootstrap));

  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));
  const auto& genesis_checkpoint = state.finalized_committee_checkpoints.at(1);
  ASSERT_TRUE(genesis_checkpoint.ordered_members == std::vector<PubKey32>{bootstrap.public_key});
  ASSERT_TRUE(genesis_checkpoint.ordered_bls_keys == std::vector<crypto::BlsPublicKey>{test::test_bls_pubkey(bootstrap)});

  std::map<PubKey32, crypto::BlsPublicKey> keys{{bootstrap.public_key, test::test_bls_pubkey(bootstrap)}};
  for (std::size_t i = 0; i < live_normal_min_eligible() + 2; ++i) {
    const auto seed = static_cast<std::uint8_t>(0xC0 + i);
    const auto kp = key_from_byte(seed);
    OutPoint bond{};
    bond.txid.fill(seed);
    bond.txid[0] = 0xEE;
    const auto bls = test::test_bls_pubkey(kp);
    ASSERT_TRUE(state.validators.register_bond(kp.public_key, bond, 0, live_adaptive_test_bond(), &err, kp.public_key, bls));
    state.availability_state.operators.push_back(active_availability_operator(kp.public_key));
    keys[kp.public_key] = bls;
  }
  state.validators.advance_height(1);

  storage::FinalizedCommitteeCheckpoint checkpoint;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 5, &checkpoint, &err));
  ASSERT_TRUE(checkpoint.ordered_members.size() > 1);
  ASSERT_EQ(checkpoint.ordered_bls_keys.size(), checkpoint.ordered_members.size());
  std::vector<crypto::BlsPublicKey> expected;
  for (const auto& member : checkpoint.ordered_members) expected.push_back(keys.at(member));
  ASSERT_TRUE(checkpoint.ordered_bls_keys == expected);
  ASSERT_TRUE(consensus::validate_next_epoch_checkpoint_from_state(cfg, state, 5, checkpoint, &err));

  // A checkpoint whose keys disagree with the registry is not the canonical one.
  auto swapped = checkpoint;
  std::swap(swapped.ordered_bls_keys[0], swapped.ordered_bls_keys[1]);
  ASSERT_TRUE(!consensus::validate_next_epoch_checkpoint_from_state(cfg, state, 5, swapped, &err));
  ASSERT_TRUE(consensus::committee_bls_key_root(swapped.ordered_bls_keys) !=
              consensus::committee_bls_key_root(checkpoint.ordered_bls_keys));
}

TEST(test_live_bporeligibility_filters_future_committee_checkpoint_membership) {
  const auto cfg = live_activation_cfg();
  const auto bootstrap = key_from_byte(96);
  const auto warmup = key_from_byte(97);
  const auto probation = key_from_byte(98);
  const auto ejected = key_from_byte(99);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(bootstrap.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(bootstrap));

  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));

  state.validators.set_rules(consensus::ValidatorRules{.min_bond = 1, .warmup_blocks = 0, .cooldown_blocks = 0});
  ASSERT_TRUE(state.validators.register_bond(warmup.public_key, OutPoint{Hash32{1}, 0}, 0, 100, &err, warmup.public_key));
  ASSERT_TRUE(state.validators.register_bond(probation.public_key, OutPoint{Hash32{2}, 0}, 0, 100, &err, probation.public_key));
  ASSERT_TRUE(state.validators.register_bond(ejected.public_key, OutPoint{Hash32{3}, 0}, 0, 100, &err, ejected.public_key));
  state.validators.advance_height(1);
  state.committee_epoch_randomness_cache[5] = state.finalized_randomness;

  state.availability_state.operators = {
      availability::AvailabilityOperatorState{
          .operator_pubkey = bootstrap.public_key,
          .bond = live_adaptive_test_bond(),
          .status = availability::AvailabilityOperatorStatus::ACTIVE,
          .successful_audits = 1,
          .warmup_epochs = 1,
          .retained_prefix_count = 1,
      },
      availability::AvailabilityOperatorState{
          .operator_pubkey = warmup.public_key,
          .bond = 100,
          .status = availability::AvailabilityOperatorStatus::WARMUP,
      },
      availability::AvailabilityOperatorState{
          .operator_pubkey = probation.public_key,
          .bond = 100,
          .status = availability::AvailabilityOperatorStatus::PROBATION,
      },
      availability::AvailabilityOperatorState{
          .operator_pubkey = ejected.public_key,
          .bond = 100,
          .status = availability::AvailabilityOperatorStatus::EJECTED,
      },
  };
  const auto healthy = add_active_operators(&state, 0xC0, live_normal_min_eligible());
  std::set<PubKey32> eligible{bootstrap.public_key};
  for (const auto& kp : healthy) eligible.insert(kp.public_key);

  storage::FinalizedCommitteeCheckpoint checkpoint;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 5, &checkpoint, &err));
  ASSERT_EQ(checkpoint.ordered_members.size(), cfg.max_committee);
  for (const auto& member : checkpoint.ordered_members) ASSERT_TRUE(eligible.count(member) == 1);
  ASSERT_TRUE(std::find(checkpoint.ordered_members.begin(), checkpoint.ordered_members.end(), warmup.public_key) ==
              checkpoint.ordered_members.end());
  ASSERT_TRUE(std::find(checkpoint.ordered_members.begin(), checkpoint.ordered_members.end(), probation.public_key) ==
              checkpoint.ordered_members.end());
  ASSERT_TRUE(std::find(checkpoint.ordered_members.begin(), checkpoint.ordered_members.end(), ejected.public_key) ==
              checkpoint.ordered_members.end());
  ASSERT_EQ(checkpoint.ordered_operator_ids.size(), cfg.max_committee);
  ASSERT_EQ(checkpoint.derivation_mode, storage::FinalizedCommitteeDerivationMode::NORMAL);
  ASSERT_EQ(checkpoint.fallback_reason, storage::FinalizedCommitteeFallbackReason::NONE);
  ASSERT_EQ(checkpoint.availability_eligible_operator_count, static_cast<std::uint64_t>(eligible.size()));
  ASSERT_EQ(checkpoint.availability_min_eligible_operators, live_normal_min_eligible());
}

TEST(test_live_bpoar_checkpoint_fallback_mode_is_deterministic_and_explicit) {
  auto cfg = live_activation_cfg();
  cfg.availability_min_eligible_operators = 2;
  const auto bootstrap = key_from_byte(100);
  const auto warmup = key_from_byte(101);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(bootstrap.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(bootstrap));

  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));

  state.validators.set_rules(
      consensus::ValidatorRules{.min_bond = live_adaptive_test_bond(), .warmup_blocks = 0, .cooldown_blocks = 0});
  ASSERT_TRUE(state.validators.register_bond(warmup.public_key, OutPoint{Hash32{4}, 0}, 0, live_adaptive_test_bond(), &err,
                                             warmup.public_key));
  state.validators.advance_height(1);
  state.committee_epoch_randomness_cache[5] = state.finalized_randomness;
  state.availability_state.operators = {
      availability::AvailabilityOperatorState{
          .operator_pubkey = bootstrap.public_key,
          .bond = live_adaptive_test_bond(),
          .status = availability::AvailabilityOperatorStatus::ACTIVE,
          .successful_audits = 1,
          .warmup_epochs = 1,
          .retained_prefix_count = 1,
      },
      availability::AvailabilityOperatorState{
          .operator_pubkey = warmup.public_key,
          .bond = live_adaptive_test_bond(),
          .status = availability::AvailabilityOperatorStatus::WARMUP,
      },
  };

  storage::FinalizedCommitteeCheckpoint checkpoint_a;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 5, &checkpoint_a, &err));
  storage::FinalizedCommitteeCheckpoint checkpoint_b;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 5, &checkpoint_b, &err));

  // One eligible operator is below the live minimum: FALLBACK, with the reason recorded.
  ASSERT_EQ(checkpoint_a.derivation_mode, storage::FinalizedCommitteeDerivationMode::FALLBACK);
  ASSERT_EQ(checkpoint_a.fallback_reason, storage::FinalizedCommitteeFallbackReason::INSUFFICIENT_ELIGIBLE_OPERATORS);
  ASSERT_EQ(checkpoint_a.availability_eligible_operator_count, 1u);
  ASSERT_EQ(checkpoint_a.availability_min_eligible_operators, live_normal_min_eligible());
  ASSERT_EQ(checkpoint_a.derivation_mode, checkpoint_b.derivation_mode);
  ASSERT_EQ(checkpoint_a.ordered_members, checkpoint_b.ordered_members);
  ASSERT_EQ(checkpoint_a.fallback_reason, checkpoint_b.fallback_reason);
  // Spec §6.3: FALLBACK drops the availability gate, so the bonded WARMUP operator is a member and
  // the committee is not shrunk to the eligible count (786f59d).
  ASSERT_EQ(checkpoint_a.ordered_members.size(), 2u);
  ASSERT_TRUE(std::find(checkpoint_a.ordered_members.begin(), checkpoint_a.ordered_members.end(), warmup.public_key) !=
              checkpoint_a.ordered_members.end());
}

TEST(test_live_bpoar_checkpoint_fallback_hysteresis_is_sticky_until_recovery_threshold) {
  auto cfg = live_activation_cfg();
  const auto bootstrap = key_from_byte(110);
  std::vector<crypto::KeyPair> operators;
  operators.push_back(bootstrap);
  const auto min_required = live_normal_min_eligible();
  // Spec §8: FALLBACK -> NORMAL needs min + 2 eligible operators (min, min + 1 stay sticky).
  const std::uint64_t recovery_threshold = consensus::fallback_recovery_threshold(min_required);
  ASSERT_EQ(recovery_threshold, min_required + 2);
  for (std::uint8_t seed = 111; operators.size() < static_cast<std::size_t>(recovery_threshold); ++seed) {
    operators.push_back(key_from_byte(seed));
  }

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(bootstrap.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(bootstrap));

  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));
  state.validators.set_rules(
      consensus::ValidatorRules{.min_bond = live_adaptive_test_bond(), .warmup_blocks = 0, .cooldown_blocks = 0});
  for (std::size_t i = 1; i < operators.size(); ++i) {
    ASSERT_TRUE(state.validators.register_bond(operators[i].public_key, OutPoint{Hash32{static_cast<std::uint8_t>(8 + i)}, 0}, 0,
                                               live_adaptive_test_bond(), &err, operators[i].public_key));
  }
  state.validators.advance_height(1);
  state.committee_epoch_randomness_cache[5] = state.finalized_randomness;
  state.finalized_committee_checkpoints[1].epoch_start_height = 1;
  state.finalized_committee_checkpoints[1].derivation_mode = storage::FinalizedCommitteeDerivationMode::FALLBACK;

  state.availability_state.operators.clear();
  for (std::size_t i = 0; i < static_cast<std::size_t>(min_required); ++i) {
    state.availability_state.operators.push_back(availability::AvailabilityOperatorState{
        .operator_pubkey = operators[i].public_key,
        .bond = live_adaptive_test_bond(),
        .status = availability::AvailabilityOperatorStatus::ACTIVE,
        .successful_audits = 1,
        .warmup_epochs = 1,
        .retained_prefix_count = 1,
    });
  }

  storage::FinalizedCommitteeCheckpoint sticky_checkpoint;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 5, &sticky_checkpoint, &err));
  ASSERT_EQ(sticky_checkpoint.derivation_mode, storage::FinalizedCommitteeDerivationMode::FALLBACK);
  ASSERT_EQ(sticky_checkpoint.fallback_reason, storage::FinalizedCommitteeFallbackReason::HYSTERESIS_RECOVERY_PENDING);
  ASSERT_EQ(sticky_checkpoint.availability_eligible_operator_count, min_required);

  state.finalized_committee_checkpoints[5] = sticky_checkpoint;
  for (std::size_t i = static_cast<std::size_t>(min_required); i < operators.size(); ++i) {
    state.availability_state.operators.push_back(active_availability_operator(operators[i].public_key));
  }
  std::sort(state.availability_state.operators.begin(), state.availability_state.operators.end(),
            [](const availability::AvailabilityOperatorState& a, const availability::AvailabilityOperatorState& b) {
              return a.operator_pubkey < b.operator_pubkey;
            });

  storage::FinalizedCommitteeCheckpoint recovered_checkpoint;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 9, &recovered_checkpoint, &err));
  ASSERT_EQ(recovered_checkpoint.derivation_mode, storage::FinalizedCommitteeDerivationMode::NORMAL);
  ASSERT_EQ(recovered_checkpoint.fallback_reason, storage::FinalizedCommitteeFallbackReason::NONE);
  ASSERT_EQ(recovered_checkpoint.availability_eligible_operator_count, recovery_threshold);
  ASSERT_EQ(recovered_checkpoint.availability_min_eligible_operators, min_required);
}

TEST(test_live_bpoar_checkpoint_cross_node_determinism_uses_canonical_operator_ordering) {
  auto cfg = live_activation_cfg();
  cfg.availability_min_eligible_operators = 1;
  const auto bootstrap = key_from_byte(120);
  const auto operator_a = key_from_byte(121);
  const auto operator_b = key_from_byte(122);

  auto build_state = [&](bool reverse_availability_order) {
    consensus::CanonicalGenesisState genesis;
    genesis.genesis_artifact_id = zero_hash();
    genesis.initial_validators.push_back(bootstrap.public_key);
    genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(bootstrap));

    consensus::CanonicalDerivedState state;
    std::string local_err;
    if (!consensus::build_genesis_canonical_state(cfg, genesis, &state, &local_err)) {
      throw std::runtime_error("build_genesis_canonical_state failed: " + local_err);
    }
    state.validators.set_rules(
        consensus::ValidatorRules{.min_bond = live_adaptive_test_bond(), .warmup_blocks = 0, .cooldown_blocks = 0});
    if (!state.validators.register_bond(operator_a.public_key, OutPoint{Hash32{10}, 0}, 0, live_adaptive_test_bond(), &local_err,
                                        operator_a.public_key)) {
      throw std::runtime_error("register_bond operator_a failed: " + local_err);
    }
    if (!state.validators.register_bond(operator_b.public_key, OutPoint{Hash32{11}, 0}, 0, live_adaptive_test_bond(), &local_err,
                                        operator_b.public_key)) {
      throw std::runtime_error("register_bond operator_b failed: " + local_err);
    }
    state.validators.advance_height(1);
    state.committee_epoch_randomness_cache[5] = state.finalized_randomness;
    state.availability_state.operators = {
        availability::AvailabilityOperatorState{
            .operator_pubkey = operator_a.public_key,
            .bond = live_adaptive_test_bond(),
            .status = availability::AvailabilityOperatorStatus::ACTIVE,
            .successful_audits = 1,
            .warmup_epochs = 1,
            .retained_prefix_count = 1,
        },
        availability::AvailabilityOperatorState{
            .operator_pubkey = bootstrap.public_key,
            .bond = live_adaptive_test_bond(),
            .status = availability::AvailabilityOperatorStatus::ACTIVE,
            .successful_audits = 1,
            .warmup_epochs = 1,
            .retained_prefix_count = 1,
        },
        availability::AvailabilityOperatorState{
            .operator_pubkey = operator_b.public_key,
            .bond = live_adaptive_test_bond(),
            .status = availability::AvailabilityOperatorStatus::ACTIVE,
            .successful_audits = 1,
            .warmup_epochs = 1,
            .retained_prefix_count = 1,
        },
    };
    (void)add_active_operators(&state, 0xC0, live_normal_min_eligible());
    if (reverse_availability_order) {
      std::reverse(state.availability_state.operators.begin(), state.availability_state.operators.end());
    }
    return state;
  };

  auto state_a = build_state(false);
  auto state_b = build_state(true);
  std::string err_a;
  std::string err_b;
  storage::FinalizedCommitteeCheckpoint checkpoint_a;
  storage::FinalizedCommitteeCheckpoint checkpoint_b;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state_a, 5, &checkpoint_a, &err_a));
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state_b, 5, &checkpoint_b, &err_b));
  ASSERT_EQ(checkpoint_a.derivation_mode, storage::FinalizedCommitteeDerivationMode::NORMAL);
  ASSERT_EQ(checkpoint_a.fallback_reason, storage::FinalizedCommitteeFallbackReason::NONE);
  ASSERT_EQ(checkpoint_a.ordered_members, checkpoint_b.ordered_members);
  ASSERT_EQ(checkpoint_a.ordered_operator_ids, checkpoint_b.ordered_operator_ids);
  ASSERT_EQ(checkpoint_a.ordered_base_weights, checkpoint_b.ordered_base_weights);
  ASSERT_EQ(checkpoint_a.ordered_ticket_bonus_bps, checkpoint_b.ordered_ticket_bonus_bps);
  ASSERT_EQ(checkpoint_a.ordered_ticket_hashes, checkpoint_b.ordered_ticket_hashes);
  ASSERT_EQ(checkpoint_a.ordered_ticket_nonces, checkpoint_b.ordered_ticket_nonces);

  const auto base_a = unique_test_base("/tmp/finalis_checkpoint_bytes_a");
  const auto base_b = unique_test_base("/tmp/finalis_checkpoint_bytes_b");
  storage::DB db_a;
  storage::DB db_b;
  ASSERT_TRUE(db_a.open(base_a));
  ASSERT_TRUE(db_b.open(base_b));
  ASSERT_TRUE(db_a.put_finalized_committee_checkpoint(checkpoint_a));
  ASSERT_TRUE(db_b.put_finalized_committee_checkpoint(checkpoint_b));
  const auto raw_a = db_a.scan_prefix("CE:");
  const auto raw_b = db_b.scan_prefix("CE:");
  ASSERT_EQ(raw_a.size(), 1u);
  ASSERT_EQ(raw_b.size(), 1u);
  ASSERT_EQ(raw_a.begin()->second, raw_b.begin()->second);
}

TEST(test_checkpoint_mode_reason_table_matches_normative_spec) {
  // Spec §5: allowed_targets = {16, 24}, initial_target = 16; never sized down to qualified depth.
  ASSERT_EQ(consensus::derive_adaptive_checkpoint_parameters(std::nullopt, 0).target_committee_size, 16u);
  ASSERT_EQ(consensus::derive_adaptive_checkpoint_parameters(std::nullopt, 1).target_committee_size, 16u);
  ASSERT_EQ(consensus::derive_adaptive_checkpoint_parameters(std::nullopt, 4).target_committee_size, 16u);
  ASSERT_EQ(consensus::derive_adaptive_checkpoint_parameters(std::nullopt, 23).target_committee_size, 16u);
  ASSERT_EQ(consensus::derive_adaptive_checkpoint_parameters(std::nullopt, 24).target_committee_size, 16u);
  ASSERT_EQ(consensus::derive_adaptive_checkpoint_parameters(std::nullopt, 30).target_committee_size, 16u);
  ASSERT_EQ(consensus::derive_adaptive_min_eligible(16), 19u);
  ASSERT_EQ(consensus::derive_adaptive_min_eligible(24), 27u);
}

TEST(test_genesis_checkpoint_metadata_matches_later_checkpoint_semantics) {
  auto cfg = live_activation_cfg();
  const auto bootstrap = key_from_byte(140);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(bootstrap.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(bootstrap));

  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));
  auto it = state.finalized_committee_checkpoints.find(1);
  ASSERT_TRUE(it != state.finalized_committee_checkpoints.end());
  ASSERT_EQ(it->second.derivation_mode, storage::FinalizedCommitteeDerivationMode::NORMAL);
  ASSERT_EQ(it->second.fallback_reason, storage::FinalizedCommitteeFallbackReason::NONE);
  ASSERT_EQ(it->second.availability_min_eligible_operators, 1u);
  ASSERT_EQ(it->second.availability_eligible_operator_count, 1u);
  ASSERT_EQ(it->second.adaptive_target_committee_size, 1u);
  ASSERT_EQ(it->second.adaptive_min_eligible, 1u);
  ASSERT_EQ(it->second.adaptive_min_bond, consensus::genesis_validator_bond_amount());
}

TEST(test_bootstrap_availability_grace_does_not_relax_post_genesis_joiner_requirements) {
  auto cfg = live_activation_cfg();
  const auto bootstrap = key_from_byte(141);
  const auto joiner = key_from_byte(142);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(bootstrap.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(bootstrap));

  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));

  state.validators.set_rules(
      consensus::ValidatorRules{.min_bond = consensus::genesis_validator_bond_amount(), .warmup_blocks = 0, .cooldown_blocks = 0});
  ASSERT_TRUE(state.validators.register_bond(joiner.public_key, OutPoint{Hash32{9}, 0}, 1,
                                             consensus::genesis_validator_bond_amount(), &err, joiner.public_key));
  state.validators.advance_height(1);
  state.committee_epoch_randomness_cache[5] = state.finalized_randomness;

  storage::FinalizedCommitteeCheckpoint checkpoint;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 5, &checkpoint, &err));
  // Grace ends once a second operator is active: the live target/minimum apply (not the
  // bootstrap 1/1), and the joiner without availability history is not counted eligible.
  ASSERT_EQ(checkpoint.adaptive_target_committee_size, 16u);
  ASSERT_EQ(checkpoint.availability_min_eligible_operators, live_normal_min_eligible());
  ASSERT_EQ(checkpoint.availability_eligible_operator_count, 1u);
  ASSERT_EQ(checkpoint.derivation_mode, storage::FinalizedCommitteeDerivationMode::FALLBACK);
  ASSERT_EQ(checkpoint.fallback_reason, storage::FinalizedCommitteeFallbackReason::INSUFFICIENT_ELIGIBLE_OPERATORS);
}

TEST(test_bootstrap_handoff_complete_is_purely_derived_from_finalized_state) {
  auto cfg = live_activation_cfg();
  const auto bootstrap = key_from_byte(143);
  const auto joiner = key_from_byte(144);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(bootstrap.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(bootstrap));

  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));
  ASSERT_TRUE(!consensus::bootstrap_handoff_complete(state));

  state.finalized_height = 1;
  ASSERT_TRUE(!consensus::bootstrap_handoff_complete(state));

  state.validators.set_rules(consensus::ValidatorRules{.min_bond = consensus::genesis_validator_bond_amount(),
                                                       .warmup_blocks = 0,
                                                       .cooldown_blocks = 0});
  ASSERT_TRUE(state.validators.register_bond(joiner.public_key, OutPoint{Hash32{7}, 0}, 1,
                                             consensus::genesis_validator_bond_amount(), &err, joiner.public_key));
  state.validators.advance_height(state.finalized_height + 1);
  ASSERT_TRUE(consensus::bootstrap_handoff_complete(state));
}

TEST(test_checkpoint_ticket_pow_fallback_member_uses_best_ticket_hash_and_nonce) {
  storage::FinalizedCommitteeCheckpoint checkpoint;
  const auto a = key_from_byte(145).public_key;
  const auto b = key_from_byte(146).public_key;
  const auto c = key_from_byte(147).public_key;
  checkpoint.ordered_members = {a, b, c};

  Hash32 ha{};
  ha.fill(0x40);
  Hash32 hb{};
  hb.fill(0x10);
  Hash32 hc{};
  hc.fill(0x10);
  checkpoint.ordered_ticket_hashes = {ha, hb, hc};
  checkpoint.ordered_ticket_nonces = {9, 7, 11};

  const auto fallback = consensus::checkpoint_ticket_pow_fallback_member(checkpoint);
  ASSERT_TRUE(fallback.has_value());
  ASSERT_EQ(*fallback, b);
}

TEST(test_ticket_pow_fallback_begins_after_normal_proposer_rounds_are_exhausted) {
  auto cfg = live_activation_cfg();
  const auto a = key_from_byte(148).public_key;
  const auto b = key_from_byte(149).public_key;
  const auto c = key_from_byte(150).public_key;

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators = {a, b, c};

  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));

  auto checkpoint = state.finalized_committee_checkpoints.at(1);
  checkpoint.ordered_members = {a, b, c};
  Hash32 ha{};
  ha.fill(0x30);
  Hash32 hb{};
  hb.fill(0x20);
  Hash32 hc{};
  hc.fill(0x10);
  checkpoint.ordered_ticket_hashes = {ha, hb, hc};
  checkpoint.ordered_ticket_nonces = {4, 3, 2};
  state.finalized_committee_checkpoints[1] = checkpoint;

  const auto round0 = consensus::canonical_committee_for_height_round(cfg, state, 1, 0);
  ASSERT_EQ(round0, checkpoint.ordered_members);

  const auto round1 = consensus::canonical_committee_for_height_round(cfg, state, 1, 1);
  ASSERT_EQ(round1, checkpoint.ordered_members);

  const auto round2 = consensus::canonical_committee_for_height_round(cfg, state, 1, 2);
  ASSERT_EQ(round2, checkpoint.ordered_members);

  const auto round3 = consensus::canonical_committee_for_height_round(cfg, state, 1, 3);
  ASSERT_EQ(round3, checkpoint.ordered_members);

  const auto round4 = consensus::canonical_committee_for_height_round(cfg, state, 1, 4);
  ASSERT_EQ(round4, checkpoint.ordered_members);

  ASSERT_TRUE(!consensus::checkpoint_ticket_pow_fallback_member_for_round(checkpoint, 0).has_value());
  ASSERT_TRUE(!consensus::checkpoint_ticket_pow_fallback_member_for_round(checkpoint, 1).has_value());
  ASSERT_TRUE(!consensus::checkpoint_ticket_pow_fallback_member_for_round(checkpoint, 2).has_value());
  const auto leader3 = consensus::checkpoint_ticket_pow_fallback_member_for_round(checkpoint, 3);
  ASSERT_TRUE(leader3.has_value());
  ASSERT_EQ(*leader3, c);
  const auto leader4 = consensus::checkpoint_ticket_pow_fallback_member_for_round(checkpoint, 4);
  ASSERT_TRUE(leader4.has_value());
  ASSERT_EQ(*leader4, b);
  // Keeps rotating in ticket order instead of settling on the worst-ranked member.
  ASSERT_EQ(*consensus::checkpoint_ticket_pow_fallback_member_for_round(checkpoint, 5), a);
  ASSERT_EQ(*consensus::checkpoint_ticket_pow_fallback_member_for_round(checkpoint, 6), c);
  ASSERT_EQ(*consensus::checkpoint_ticket_pow_fallback_member_for_round(checkpoint, 1000), b);  // rank (1000 - 3) % 3
}

TEST(test_live_validator_exit_mid_epoch_is_removed_only_at_next_epoch_checkpoint) {
  const auto cfg = live_activation_cfg();
  const auto bootstrap = key_from_byte(102);
  const auto exiting = key_from_byte(103);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(bootstrap.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(bootstrap));

  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));

  state.finalized_height = 2;
  state.validators.set_rules(
      consensus::ValidatorRules{.min_bond = live_adaptive_test_bond(),
                                .warmup_blocks = 0,
                                .cooldown_blocks = cfg.validator_cooldown_blocks});
  ASSERT_TRUE(state.validators.register_bond(exiting.public_key, OutPoint{Hash32{}, 9}, 0, live_adaptive_test_bond(), &err,
                                             exiting.public_key));
  state.validators.advance_height(3);
  ASSERT_TRUE(state.validators.request_unbond(exiting.public_key, 2));
  state.validators.advance_height(3);

  const auto committee_h3 = consensus::canonical_committee_for_height_round(cfg, state, 3, 0);
  ASSERT_TRUE(std::find(committee_h3.begin(), committee_h3.end(), exiting.public_key) == committee_h3.end());
  state.committee_epoch_randomness_cache[5] = state.finalized_randomness;
  storage::FinalizedCommitteeCheckpoint checkpoint;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 5, &checkpoint, &err));
  ASSERT_TRUE(std::find(checkpoint.ordered_members.begin(), checkpoint.ordered_members.end(), exiting.public_key) ==
              checkpoint.ordered_members.end());
}

TEST(test_emergency_fallback_committee_recovers_from_prior_committees) {
  consensus::ValidatorRegistry validators;
  validators.set_rules(consensus::ValidatorRules{.min_bond = 1, .warmup_blocks = 0, .cooldown_blocks = 0});
  std::vector<PubKey32> keys;
  for (std::uint8_t seed = 0xD0; seed < 0xD7; ++seed) {
    const auto kp = key_from_byte(seed);
    OutPoint bond{};
    bond.txid.fill(seed);
    std::string err;
    ASSERT_TRUE(validators.register_bond(kp.public_key, bond, 0, 100, &err, kp.public_key));
    keys.push_back(kp.public_key);
  }
  validators.ban(keys[1], 1);                        // banned members are never recovered
  ASSERT_TRUE(validators.request_unbond(keys[2], 1));  // EXITING: never recovered
  auto suspended = *validators.get(keys[3]);           // SUSPENDED: still recovered
  suspended.status = consensus::ValidatorStatus::SUSPENDED;
  validators.upsert(keys[3], suspended);

  // Epoch length 4: epoch 13 looks back at 9 (newest) then 5; epoch 1 is outside the window.
  std::map<std::uint64_t, storage::FinalizedCommitteeCheckpoint> checkpoints;
  checkpoints[1].ordered_members = {keys[6]};
  checkpoints[5].ordered_members = {keys[4], keys[5], keys[0]};
  checkpoints[9].ordered_members = {keys[0], keys[1], keys[2], keys[3]};

  auto members = consensus::emergency_fallback_committee_members(validators, checkpoints, 13, 4);
  // Newest epoch first, skipping banned, exiting and duplicate members, capped at 4.
  std::vector<PubKey32> expected{keys[0], keys[3], keys[4], keys[5]};
  std::sort(expected.begin(), expected.end());
  ASSERT_EQ(members, expected);

  storage::FinalizedCommitteeCheckpoint checkpoint;
  checkpoint.epoch_start_height = 13;
  ASSERT_TRUE(consensus::apply_emergency_fallback_committee(validators, checkpoints, 4, &checkpoint));
  ASSERT_EQ(checkpoint.ordered_members, expected);
  ASSERT_EQ(checkpoint.derivation_mode, storage::FinalizedCommitteeDerivationMode::FALLBACK);
  ASSERT_EQ(checkpoint.fallback_reason, storage::FinalizedCommitteeFallbackReason::EMERGENCY_PRIOR_COMMITTEE);
  ASSERT_EQ(checkpoint.ordered_operator_ids.size(), expected.size());
  ASSERT_EQ(checkpoint.ordered_final_weights.size(), expected.size());

  // No prior committee to recover from: fail closed instead of returning an empty committee.
  storage::FinalizedCommitteeCheckpoint first;
  first.epoch_start_height = 1;
  ASSERT_TRUE(!consensus::apply_emergency_fallback_committee(validators, checkpoints, 4, &first));
  ASSERT_TRUE(first.ordered_members.empty());
}

// ---------------------------------------------------------------------------------------------
// Confidential turnstile (consensus rule): CanonicalDerivedState::confidential_pool_value P is
// committed, and a TxV2 that would take P below zero is rejected.
// ---------------------------------------------------------------------------------------------
namespace {

struct TestShieldedCoin {
  OutPoint op;
  std::uint64_t amount{0};
  crypto::Blind32 spend_secret;
  crypto::Blind32 value_blind;
  crypto::Commitment33 commitment;
  PubKey33 one_time_pubkey{};
};

crypto::Blind32 test_scalar(std::uint8_t tag, std::uint8_t seed) {
  return crypto::Blind32{crypto::sha256(Bytes{'t', 'u', 'r', 'n', tag, seed})};
}

SpecialValidationContext txv2_vctx(const consensus::CanonicalDerivationConfig& cfg,
                                   const consensus::CanonicalDerivedState& parent) {
  SpecialValidationContext ctx;
  ctx.network = &cfg.network;
  ctx.chain_id = &cfg.chain_id;
  ctx.current_height = parent.finalized_height + 1;
  ctx.confidential_policy = &cfg.confidential_policy;
  return ctx;
}

// Shields `conf_value` of a P2PKH UTXO (input = change + conf_value + fee); fills `coin`.
Bytes make_shield(const OutPoint& op, const TxOut& prev, const crypto::KeyPair& owner, std::uint64_t conf_value,
                  std::uint64_t change_value, std::uint64_t fee, std::uint8_t seed, TestShieldedCoin* coin) {
  coin->amount = conf_value;
  coin->spend_secret = test_scalar('s', seed);
  coin->value_blind = test_scalar('b', seed);
  const auto one_time = crypto::secp256k1_pubkey_from_scalar(coin->spend_secret.bytes);
  const auto ephemeral = crypto::secp256k1_pubkey_from_scalar(test_scalar('e', seed).bytes);
  if (!one_time || !ephemeral) throw std::runtime_error("shield key derivation failed");
  coin->one_time_pubkey = *one_time;
  std::string err;
  const auto out = wallet::build_confidential_output(
      wallet::ConfidentialRecipient{.one_time_pubkey = *one_time, .ephemeral_pubkey = *ephemeral, .scan_tag = {}, .memo = {}},
      crypto::ConfidentialOutputSecrets{.amount = conf_value, .value_blind = coin->value_blind}, test_scalar('n', seed).bytes,
      &err);
  if (!out) throw std::runtime_error("shield output: " + err);
  coin->commitment = out->value_commitment;
  std::optional<TransparentTxOutV2> change;
  if (change_value > 0) change = TransparentTxOutV2{change_value, prev.script_pubkey};
  const auto tx = wallet::build_txv2_transparent_to_confidential(replay_chain_domain(), op, prev, owner.private_key, prev.value, change, *out,
                                                                 coin->value_blind, conf_value, fee, &err);
  if (!tx) throw std::runtime_error("shield tx: " + err);
  coin->op = OutPoint{tx->txid(), change_value > 0 ? 1u : 0u};
  return tx->serialize();
}

// Spends a whole confidential coin to a transparent output (amount = value_out + fee).
Bytes make_unshield(const TestShieldedCoin& coin, const PubKey32& to_pub, std::uint64_t fee, std::uint8_t seed) {
  std::string err;
  const auto tx = wallet::build_txv2_confidential_to_transparent(replay_chain_domain(), 
      wallet::ConfidentialOwnedCoin{.outpoint = coin.op,
                                    .amount = coin.amount,
                                    .spend_secret = coin.spend_secret,
                                    .value_blind = coin.value_blind,
                                    .value_commitment = coin.commitment,
                                    .one_time_pubkey = coin.one_time_pubkey},
      TransparentTxOutV2{coin.amount - fee, p2pkh_script_for_pub(to_pub)}, fee, test_scalar('a', seed).bytes,
      test_scalar('x', seed).bytes, &err);
  if (!tx) throw std::runtime_error("unshield tx: " + err);
  return tx->serialize();
}

// A confidential UTXO that never passed through the turnstile: what a broken range proof would mint.
TestShieldedCoin inject_unaccounted_coin(const consensus::CanonicalDerivationConfig& cfg,
                                         consensus::CanonicalDerivedState* state, std::uint64_t amount, std::uint8_t seed) {
  TestShieldedCoin coin;
  coin.amount = amount;
  coin.spend_secret = test_scalar('S', seed);
  coin.value_blind = test_scalar('B', seed);
  coin.commitment = *crypto::confidential_amount_commitment(amount, coin.value_blind);
  coin.one_time_pubkey = *crypto::secp256k1_pubkey_from_scalar(coin.spend_secret.bytes);
  coin.op.txid = crypto::sha256(Bytes{'i', 'n', 'j', seed});
  coin.op.index = 0;
  UtxoEntryV2 entry;
  entry.kind = UtxoOutputKind::Confidential;
  entry.body = UtxoConfidentialData{.value_commitment = coin.commitment,
                                    .one_time_pubkey = coin.one_time_pubkey,
                                    .ephemeral_pubkey = *crypto::secp256k1_pubkey_from_scalar(test_scalar('E', seed).bytes),
                                    .scan_tag = {},
                                    .memo = {}};
  state->utxos[coin.op] = entry;
  state->state_commitment = consensus::consensus_state_commitment(cfg, *state);
  return coin;
}

consensus::FrontierExecutionResult execute_v2(const consensus::CanonicalDerivationConfig& cfg,
                                              const consensus::CanonicalDerivedState& parent,
                                              const std::vector<Bytes>& ordered) {
  const auto vctx = txv2_vctx(cfg, parent);
  consensus::FrontierExecutionResult result;
  std::string err;
  if (!consensus::execute_frontier_slice(parent.utxos, parent.confidential_pool_value, parent.finalized_frontier, ordered,
                                         &vctx, &result, &err)) {
    throw std::runtime_error("execute_frontier_slice: " + err);
  }
  return result;
}

consensus::CanonicalDerivedState apply_v2_or_throw(const consensus::CanonicalDerivationConfig& cfg,
                                                   const consensus::CanonicalDerivedState& parent,
                                                   const std::vector<Bytes>& ordered,
                                                   consensus::CanonicalFrontierRecord* record_out = nullptr) {
  const auto vctx = txv2_vctx(cfg, parent);
  const auto record = make_frontier_record(parent, ordered, cfg, 0, {}, &vctx);
  consensus::CanonicalDerivedState out;
  std::string err;
  if (!consensus::apply_frontier_record(cfg, parent, record, &out, &err)) {
    throw std::runtime_error("apply_frontier_record: " + err);
  }
  if (record_out) *record_out = record;
  return out;
}

struct TurnstileFixture {
  consensus::CanonicalDerivationConfig cfg = test_cfg();
  crypto::KeyPair owner = key_from_byte(0xB1);
  OutPoint funding_op{};
  TxOut funding;
  consensus::CanonicalDerivedState genesis;

  TurnstileFixture() {
    funding_op.txid.fill(0xB2);
    funding = p2pkh_out_for_pub(owner.public_key, 10'000);
    genesis = build_parent_state_with_utxo(cfg, 0, funding_op, funding);
  }
};

}  // namespace

TEST(test_turnstile_accepts_valid_block) {
  if (!crypto::confidential_backend_status().confidential_outputs_supported) return;
  TurnstileFixture f;
  ASSERT_EQ(f.genesis.confidential_pool_value, 0u);
  TestShieldedCoin coin;
  const auto shield = make_shield(f.funding_op, f.funding, f.owner, 9'000, 0, 1'000, 1, &coin);
  const auto next = apply_v2_or_throw(f.cfg, f.genesis, {shield});
  ASSERT_EQ(next.confidential_pool_value, 9'000u);
  ASSERT_TRUE(next.utxos.find(coin.op) != next.utxos.end());
  ASSERT_TRUE(next.confidential_supply.known);
  ASSERT_EQ(next.confidential_supply.pool_value, 9'000);
  const auto audit = consensus::audit_confidential_supply(next.utxos, next.confidential_supply, next.confidential_pool_value);
  if (audit.status != consensus::ConfidentialSupplyAuditStatus::Ok) throw std::runtime_error(audit.detail);
}

TEST(test_turnstile_rejects_negative_pool_block) {
  if (!crypto::confidential_backend_status().confidential_outputs_supported) return;
  TurnstileFixture f;
  auto parent = f.genesis;  // P = 0
  const auto inflated = inject_unaccounted_coin(f.cfg, &parent, 5'000, 2);
  const auto unshield = make_unshield(inflated, key_from_byte(0xB3).public_key, 500, 2);

  const auto exec = execute_v2(f.cfg, parent, {unshield});
  ASSERT_EQ(exec.decisions.size(), 1u);
  ASSERT_TRUE(!exec.decisions[0].accepted);
  ASSERT_TRUE(exec.decisions[0].reject_reason == FrontierRejectReason::CONFIDENTIAL_TURNSTILE_NEGATIVE);
  ASSERT_EQ(exec.next_confidential_pool_value, 0u);

  // The honest block (tx rejected) applies; P and the inflated coin are untouched.
  const auto next = apply_v2_or_throw(f.cfg, parent, {unshield});
  ASSERT_EQ(next.confidential_pool_value, 0u);
  ASSERT_TRUE(next.utxos.find(inflated.op) != next.utxos.end());

  // A block whose proposer accepted the tx (as if P were 5,000) is rejected outright by validators.
  auto lying_parent = parent;
  lying_parent.confidential_pool_value = 5'000;
  const auto lying_vctx = txv2_vctx(f.cfg, lying_parent);
  const auto lying_record = make_frontier_record(lying_parent, {unshield}, f.cfg, 0, {}, &lying_vctx);
  consensus::CanonicalDerivedState out;
  std::string err;
  ASSERT_TRUE(!consensus::apply_frontier_record(f.cfg, parent, lying_record, &out, &err));
  ASSERT_TRUE(!err.empty());
}

TEST(test_turnstile_rejects_at_zero) {
  if (!crypto::confidential_backend_status().confidential_outputs_supported) return;
  TurnstileFixture f;
  auto parent = f.genesis;  // P = 0
  const auto inflated = inject_unaccounted_coin(f.cfg, &parent, 1, 3);
  const auto unshield = make_unshield(inflated, key_from_byte(0xB4).public_key, 1, 3);  // even 1 unit out
  TestShieldedCoin coin;
  const auto shield = make_shield(f.funding_op, f.funding, f.owner, 9'000, 0, 1'000, 3, &coin);
  // Unshield first (P = 0, rejected), then shield (accepted): order within the slice is consensus.
  const auto exec = execute_v2(f.cfg, parent, {unshield, shield});
  ASSERT_EQ(exec.decisions.size(), 2u);
  ASSERT_TRUE(exec.decisions[0].reject_reason == FrontierRejectReason::CONFIDENTIAL_TURNSTILE_NEGATIVE);
  ASSERT_TRUE(exec.decisions[1].accepted);
  ASSERT_EQ(exec.next_confidential_pool_value, 9'000u);
}

TEST(test_turnstile_across_multiple_blocks) {
  if (!crypto::confidential_backend_status().confidential_outputs_supported) return;
  TurnstileFixture f;
  // Block 1: shield 5,000 (change 4,000, fee 1,000) -> P = 5,000.
  TestShieldedCoin coin1;
  const auto shield1 = make_shield(f.funding_op, f.funding, f.owner, 5'000, 4'000, 1'000, 4, &coin1);
  const auto s1 = apply_v2_or_throw(f.cfg, f.genesis, {shield1});
  ASSERT_EQ(s1.confidential_pool_value, 5'000u);
  // Block 2: shield 3,000 of the 4,000 change (fee 1,000) -> P = 8,000.
  const auto shield1_tx = TxV2::parse(shield1);
  ASSERT_TRUE(shield1_tx.has_value());
  const OutPoint change_op{shield1_tx->txid(), 0};
  const TxOut change{4'000, f.funding.script_pubkey};
  TestShieldedCoin coin2;
  const auto shield2 = make_shield(change_op, change, f.owner, 3'000, 0, 1'000, 5, &coin2);
  const auto s2 = apply_v2_or_throw(f.cfg, s1, {shield2});
  ASSERT_EQ(s2.confidential_pool_value, 8'000u);
  // Block 3: unshield coin1 (4,500 out + 500 fee) -> P = 3,000.
  const auto s3 = apply_v2_or_throw(f.cfg, s2, {make_unshield(coin1, key_from_byte(0xB5).public_key, 500, 6)});
  ASSERT_EQ(s3.confidential_pool_value, 3'000u);
  // Block 4: an unaccounted 6,000 coin cannot be cashed out against P = 3,000.
  auto parent4 = s3;
  const auto inflated = inject_unaccounted_coin(f.cfg, &parent4, 6'000, 7);
  const auto unshield_inflated = make_unshield(inflated, key_from_byte(0xB6).public_key, 500, 7);
  const auto exec4 = execute_v2(f.cfg, parent4, {unshield_inflated});
  ASSERT_TRUE(exec4.decisions[0].reject_reason == FrontierRejectReason::CONFIDENTIAL_TURNSTILE_NEGATIVE);
  const auto s4 = apply_v2_or_throw(f.cfg, parent4, {unshield_inflated});
  ASSERT_EQ(s4.confidential_pool_value, 3'000u);
  // Block 5: the legitimate coin2 (3,000) still unshields, taking P exactly to 0.
  const auto s5 = apply_v2_or_throw(f.cfg, s4, {make_unshield(coin2, key_from_byte(0xB7).public_key, 500, 8)});
  ASSERT_EQ(s5.confidential_pool_value, 0u);
}

TEST(test_turnstile_state_commitment_includes_p) {
  TurnstileFixture f;
  auto other = f.genesis;
  other.confidential_pool_value = 1;
  ASSERT_TRUE(consensus::consensus_state_commitment(f.cfg, f.genesis) !=
              consensus::consensus_state_commitment(f.cfg, other));
}

TEST(test_turnstile_restart_preserves_p) {
  if (!crypto::confidential_backend_status().confidential_outputs_supported) return;
  TurnstileFixture f;
  TestShieldedCoin coin;
  const auto shield = make_shield(f.funding_op, f.funding, f.owner, 7'000, 2'000, 1'000, 9, &coin);
  consensus::CanonicalFrontierRecord r1;
  const auto s1 = apply_v2_or_throw(f.cfg, f.genesis, {shield}, &r1);
  ASSERT_EQ(s1.confidential_pool_value, 7'000u);

  // Restart = replay of the finalized chain from genesis (the default startup path).
  consensus::CanonicalDerivedState replayed;
  std::string err;
  ASSERT_TRUE(consensus::derive_canonical_state_from_frontier_chain(f.cfg, f.genesis, {r1}, &replayed, &err));
  ASSERT_EQ(replayed.confidential_pool_value, 7'000u);
  ASSERT_EQ(replayed.state_commitment, s1.state_commitment);

  // Persisted copy (written with the canonical cache rows, read by fast-start and the startup check).
  const auto dir = unique_test_base("/tmp/finalis_turnstile_restart");
  {
    storage::DB db;
    ASSERT_TRUE(db.open(dir));
    storage::DB::Batch batch(db);
    batch.put_confidential_pool_value(s1.confidential_pool_value);
    ASSERT_TRUE(db.write_batch(batch));
  }
  storage::DB db;
  ASSERT_TRUE(db.open(dir));
  ASSERT_TRUE(db.get_confidential_pool_value().has_value());
  ASSERT_EQ(*db.get_confidential_pool_value(), 7'000u);
}

// --- TxTimed: inclusion, escrow, settlement (consensus/frontier_execution.hpp) ---

namespace {

struct TimedFixture {
  consensus::CanonicalDerivationConfig cfg = test_cfg();
  crypto::KeyPair user = key_from_byte(171);
  crypto::KeyPair recipient = key_from_byte(172);
  OutPoint fee_op{};
  TxOut fee_out;
  OutPoint body_op{};
  TxOut body_out;
  consensus::CanonicalDerivedState parent;
};

// Genesis with the fixture validator (key 90) and two coins of `user`: one pays the envelope's fee
// input, the other is what the sealed body spends.
TimedFixture make_timed_fixture() {
  TimedFixture fx;
  fx.fee_op.txid.fill(0xA1);
  fx.fee_out = p2pkh_out_for_pub(fx.user.public_key, 50'000'000);
  fx.body_op.txid.fill(0xA2);
  fx.body_out = p2pkh_out_for_pub(fx.user.public_key, 3'000'000);
  fx.parent = build_parent_state_with_utxo(fx.cfg, 0, fx.fee_op, fx.fee_out);
  fx.parent.utxos[fx.body_op] = UtxoEntryV2{fx.body_out};
  fx.parent.state_commitment = consensus::consensus_state_commitment(fx.cfg, fx.parent);
  return fx;
}

Tx timed_body_spend(const TimedFixture& fx, const OutPoint& op, const TxOut& prev) {
  auto tx = build_signed_p2pkh_tx_single_input(timed_body_chain_domain(replay_chain_domain()), op, prev, fx.user.private_key,
                                               {p2pkh_out_for_pub(fx.recipient.public_key, prev.value - 500)});
  if (!tx.has_value()) throw std::runtime_error("body build failed");
  return *tx;
}

consensus::TimedEscrowState no_escrows;

// Encrypted to the committee of the inclusion epoch (that of state's next height), as consensus requires.
constexpr std::uint64_t kBond = consensus::kTxTimedMinForfeitBond;

// The prepaid fee defaults to what a client pays (consensus::timed_lock_terms over the envelope bound).
std::optional<TxTimed> build_timed(const TimedFixture& fx, const consensus::CanonicalDerivedState& state,
                                   std::uint64_t unlock, const TimedBody& body, std::uint64_t bond = kBond,
                                   std::uint8_t seed = 1, std::optional<std::uint64_t> prepaid = std::nullopt) {
  const auto epoch = consensus::committee_epoch_start(state.finalized_height + 1, fx.cfg.network.committee_epoch_blocks);
  auto keys = consensus::time_signature_committee_keys(fx.cfg, state, epoch);
  if (!keys.has_value()) return std::nullopt;
  if (!prepaid.has_value()) {
    const auto bound = timed_envelope_bytes_bound(keys->size(), serialize_timed_body(body).size());
    const auto terms =
        consensus::timed_lock_terms(state.finalized_height + 1, unlock, fx.cfg.network.committee_epoch_blocks, bound);
    // A client refuses a passed unlock height; the size fee still lets tests build one.
    prepaid = terms.has_value() ? terms->prepaid_fee : consensus::timed_min_prepaid_fee(bound);
  }
  const std::uint64_t prepaid_fee = *prepaid;
  TimedTxParams p;
  p.fee_outpoint = fx.fee_op;
  p.fee_prev_out = fx.fee_out;
  p.prepaid_fee = prepaid_fee;
  p.forfeit_bond = bond;
  p.bond_refund_script = p2pkh_out_for_pub(fx.user.public_key, 0).script_pubkey;
  p.fee_change = p2pkh_out_for_pub(fx.user.public_key, fx.fee_out.value - prepaid_fee - bond);
  p.unlock_height = unlock;
  p.committee_epoch = epoch;
  p.committee_root = consensus::committee_bls_key_root(*keys);
  p.committee_keys = *keys;
  p.threshold = static_cast<std::uint32_t>(consensus::time_signature_threshold(keys->size()));
  Hash32 s{};
  s.fill(seed);
  std::string err;
  return build_signed_timed_tx(replay_chain_domain(), p, body, fx.user.private_key, s, &err);
}

bool has_utxo(const consensus::CanonicalDerivedState& s, const OutPoint& op) { return s.utxos.contains(op); }

}  // namespace

// Included at h with unlock height h: the fee input is spent into prepaid fee, change and an escrowed
// bond; block h + 1 opens the body with h's time signature first, applies it and refunds the bond.
TEST(test_timed_tx_is_escrowed_then_settled_with_the_parent_time_signature) {
  auto fx = make_timed_fixture();
  const auto body = timed_body_spend(fx, fx.body_op, fx.body_out);
  const auto timed = build_timed(fx, fx.parent, 1, AnyTx{body});
  ASSERT_TRUE(timed.has_value());
  const auto timed_txid = timed->txid();

  const auto record1 = make_frontier_record(fx.parent, {timed->serialize()}, fx.cfg);
  ASSERT_EQ(record1.transition.settlement.current_fees, timed->prepaid_fee);  // the prepaid fee only
  consensus::CanonicalDerivedState s1;
  std::string err;
  ASSERT_TRUE(consensus::apply_frontier_record(fx.cfg, fx.parent, record1, &s1, &err));
  ASSERT_EQ(s1.timed_escrows.size(), 1u);
  ASSERT_TRUE(s1.timed_escrows.begin()->second.txid() == timed_txid);
  ASSERT_TRUE(!has_utxo(s1, fx.fee_op));
  ASSERT_TRUE(has_utxo(s1, consensus::timed_change_outpoint(timed_txid)));
  ASSERT_TRUE(has_utxo(s1, fx.body_op));  // the body is still sealed
  ASSERT_TRUE(s1.state_commitment != fx.parent.state_commitment);
  ASSERT_TRUE(consensus::timed_escrow_commitment_root(s1.timed_escrows) !=
              consensus::timed_escrow_commitment_root(no_escrows));

  const auto record2 = make_frontier_record(s1, {}, fx.cfg);
  consensus::CanonicalDerivedState s2;
  ASSERT_TRUE(consensus::apply_frontier_record(fx.cfg, s1, record2, &s2, &err));
  ASSERT_TRUE(s2.timed_escrows.empty());
  ASSERT_TRUE(!has_utxo(s2, fx.body_op));
  ASSERT_TRUE(has_utxo(s2, OutPoint{body.txid(), 0}));
  const auto refund = s2.utxos.find(consensus::timed_refund_outpoint(timed_txid));
  ASSERT_TRUE(refund != s2.utxos.end());
  ASSERT_EQ(transparent_txout_from_utxo_entry(refund->second)->value, kBond);
  ASSERT_EQ(record2.transition.settlement.current_fees, 500u);  // the body's own fee
}

// A reveal body publishes its data in the settlement and refunds the bond; it moves nothing else.
TEST(test_timed_reveal_body_publishes_its_data_and_refunds_the_bond) {
  auto fx = make_timed_fixture();
  const Bytes data{'a', 'u', 'c', 't', 'i', 'o', 'n', ' ', '7', ':', ' ', '5', '0', '0'};
  const auto timed = build_timed(fx, fx.parent, 1, TimedReveal{data});
  ASSERT_TRUE(timed.has_value());
  const auto s1 = apply_frontier_or_throw(fx.cfg, fx.parent, {timed->serialize()});
  ASSERT_EQ(s1.timed_escrows.size(), 1u);
  const auto record2 = make_frontier_record(s1, {}, fx.cfg);
  consensus::CanonicalDerivedState s2;
  std::string err;
  ASSERT_TRUE(consensus::apply_frontier_record(fx.cfg, s1, record2, &s2, &err));
  ASSERT_TRUE(s2.timed_escrows.empty());
  ASSERT_EQ(s2.last_timed_settlements.size(), 1u);
  const auto& settled = s2.last_timed_settlements[0];
  ASSERT_TRUE(settled.body_applied && settled.revealed_data == data);
  ASSERT_TRUE(!settled.body_txid.has_value() && !settled.applied_body.has_value());
  ASSERT_TRUE(has_utxo(s2, consensus::timed_refund_outpoint(timed->txid())));
  ASSERT_TRUE(has_utxo(s2, fx.body_op));
  ASSERT_EQ(record2.transition.settlement.current_fees, 0u);
  ASSERT_EQ(s2.utxos.size(), s1.utxos.size() + 1);  // the refund only
}

// A data output has zero value and never enters the UTXO set; a sealed transfer may carry one (a
// bid paid with the money itself, tagged with its auction).
TEST(test_data_outputs_carry_no_value_and_are_never_spendable) {
  auto fx = make_timed_fixture();
  const auto tag = *data_output_script_pubkey(Bytes{'a', 'u', 'c', 't', 'i', 'o', 'n', ' ', '7'});
  // Signed under the chain domain as a plain record, under timed_body_chain_domain as a sealed body.
  const auto pay_with_data = [&](std::uint64_t data_value, bool sealed = false) {
    auto tx = build_signed_p2pkh_tx_single_input(
        sealed ? timed_body_chain_domain(replay_chain_domain()) : replay_chain_domain(), fx.body_op, fx.body_out,
        fx.user.private_key,
        {p2pkh_out_for_pub(fx.recipient.public_key, fx.body_out.value - 500 - data_value), TxOut{data_value, tag}});
    if (!tx.has_value()) throw std::runtime_error("data tx build failed");
    return *tx;
  };
  const auto tx = pay_with_data(0);
  const auto s1 = apply_frontier_or_throw(fx.cfg, fx.parent, {tx.serialize()});
  ASSERT_TRUE(!has_utxo(s1, fx.body_op));
  ASSERT_TRUE(has_utxo(s1, OutPoint{tx.txid(), 0}));
  ASSERT_TRUE(!has_utxo(s1, OutPoint{tx.txid(), 1}));
  const auto valued = apply_frontier_or_throw(fx.cfg, fx.parent, {pay_with_data(1).serialize()});
  ASSERT_TRUE(has_utxo(valued, fx.body_op));  // rejected

  const auto sealed = pay_with_data(0, true);
  const auto timed = build_timed(fx, fx.parent, 1, AnyTx{sealed});
  ASSERT_TRUE(timed.has_value());
  const auto s2 = apply_frontier_or_throw(fx.cfg, apply_frontier_or_throw(fx.cfg, fx.parent, {timed->serialize()}), {});
  ASSERT_EQ(s2.last_timed_settlements.size(), 1u);
  ASSERT_TRUE(s2.last_timed_settlements[0].body_applied);
  ASSERT_TRUE(has_utxo(s2, OutPoint{sealed.txid(), 0}) && !has_utxo(s2, OutPoint{sealed.txid(), 1}));
}

// A body that opens but cannot apply forfeits the bond as a fee of the settling block; nothing else moves.
TEST(test_timed_tx_invalid_body_forfeits_the_bond) {
  auto fx = make_timed_fixture();
  OutPoint missing{};
  missing.txid.fill(0xEE);
  const auto body = timed_body_spend(fx, missing, fx.body_out);
  const auto timed = build_timed(fx, fx.parent, 1, AnyTx{body});
  ASSERT_TRUE(timed.has_value());
  const auto s1 = apply_frontier_or_throw(fx.cfg, fx.parent, {timed->serialize()});
  const auto record2 = make_frontier_record(s1, {}, fx.cfg);
  consensus::CanonicalDerivedState s2;
  std::string err;
  ASSERT_TRUE(consensus::apply_frontier_record(fx.cfg, s1, record2, &s2, &err));
  ASSERT_TRUE(s2.timed_escrows.empty());
  ASSERT_TRUE(!has_utxo(s2, consensus::timed_refund_outpoint(timed->txid())));
  ASSERT_TRUE(has_utxo(s2, fx.body_op));
  ASSERT_EQ(record2.transition.settlement.current_fees, kBond);
}

// U1: a wallet that reuses a coin it already spent (a server that is behind still lists it) can seal it
// in a time lock. The envelope is valid, because its body cannot be read, so it is included; the body
// then fails with "missing utxo" and the bond is lost. The first payment is unaffected.
TEST(test_timed_tx_sealed_over_an_already_spent_coin_forfeits_the_bond) {
  auto fx = make_timed_fixture();
  const auto payment = raw_signed_spend(fx.body_op, fx.body_out, fx.user, fx.user.public_key, fx.body_out.value - 100);
  const OutPoint paid{Tx::parse(payment)->txid(), 0};
  const auto s1 = apply_frontier_or_throw(fx.cfg, fx.parent, {payment});
  ASSERT_TRUE(!has_utxo(s1, fx.body_op) && has_utxo(s1, paid));

  const auto timed = build_timed(fx, s1, 2, AnyTx{timed_body_spend(fx, fx.body_op, fx.body_out)});
  ASSERT_TRUE(timed.has_value());
  const auto s2 = apply_frontier_or_throw(fx.cfg, s1, {timed->serialize()});
  ASSERT_EQ(s2.timed_escrows.size(), 1u);
  ASSERT_TRUE(!has_utxo(s2, fx.fee_op));

  const auto record3 = make_frontier_record(s2, {}, fx.cfg);
  consensus::CanonicalDerivedState s3;
  std::string err;
  ASSERT_TRUE(consensus::apply_frontier_record(fx.cfg, s2, record3, &s3, &err));
  ASSERT_EQ(s3.last_timed_settlements.size(), 1u);
  ASSERT_TRUE(!s3.last_timed_settlements[0].body_applied);
  ASSERT_EQ(s3.last_timed_settlements[0].body_reject_reason, std::string("missing utxo"));
  ASSERT_TRUE(s3.timed_escrows.empty() && !has_utxo(s3, consensus::timed_refund_outpoint(timed->txid())));
  ASSERT_EQ(record3.transition.settlement.current_fees, kBond);
  ASSERT_TRUE(has_utxo(s3, paid));
}

// Settlement runs before the settling block's records: a record spending the body's input (here a
// competing spend by the same owner) conflicts with the already-applied body and is rejected.
TEST(test_timed_settlement_precedes_records_of_the_settling_block) {
  auto fx = make_timed_fixture();
  const auto body = timed_body_spend(fx, fx.body_op, fx.body_out);
  const auto timed = build_timed(fx, fx.parent, 1, AnyTx{body});
  ASSERT_TRUE(timed.has_value());
  const auto s1 = apply_frontier_or_throw(fx.cfg, fx.parent, {timed->serialize()});
  const auto front_run = raw_signed_spend(fx.body_op, fx.body_out, fx.user, fx.user.public_key, fx.body_out.value - 100);
  const auto record2 = make_frontier_record(s1, {front_run}, fx.cfg);
  consensus::CanonicalDerivedState s2;
  std::string err;
  ASSERT_TRUE(consensus::apply_frontier_record(fx.cfg, s1, record2, &s2, &err));
  ASSERT_TRUE(has_utxo(s2, OutPoint{body.txid(), 0}));
  ASSERT_TRUE(has_utxo(s2, consensus::timed_refund_outpoint(timed->txid())));
  ASSERT_TRUE(!has_utxo(s2, OutPoint{Tx::parse(front_run)->txid(), 0}));
}

// Inclusion rules: the inclusion epoch's committee and root, the minimum bond, a valid fee signature,
// and never after the unlock height (its key may already be public).
TEST(test_timed_tx_inclusion_rules) {
  auto fx = make_timed_fixture();
  const auto body = timed_body_spend(fx, fx.body_op, fx.body_out);
  const auto rejected_at = [&](const consensus::CanonicalDerivedState& state, const TxTimed& tx) {
    const auto next = apply_frontier_or_throw(fx.cfg, state, {tx.serialize()});
    return next.timed_escrows.empty() && has_utxo(next, fx.fee_op);
  };
  const auto epoch_end = fx.cfg.network.committee_epoch_blocks;  // epoch 1 is [1, epoch_blocks]
  ASSERT_TRUE(!rejected_at(fx.parent, *build_timed(fx, fx.parent, epoch_end, AnyTx{body})));

  auto next_epoch = *build_timed(fx, fx.parent, 1, AnyTx{body});
  next_epoch.committee_epoch = epoch_end + 1;  // names a committee other than the inclusion epoch's
  ASSERT_TRUE(rejected_at(fx.parent, next_epoch));
  auto wrong_root = *build_timed(fx, fx.parent, 1, AnyTx{body});
  wrong_root.committee_root[0] ^= 1;
  ASSERT_TRUE(rejected_at(fx.parent, wrong_root));
  ASSERT_TRUE(rejected_at(fx.parent, *build_timed(fx, fx.parent, 1, AnyTx{body}, consensus::kTxTimedMinForfeitBond - 1)));
  auto bad_sig = *build_timed(fx, fx.parent, 1, AnyTx{body});
  bad_sig.fee_input.script_sig[5] ^= 1;
  ASSERT_TRUE(rejected_at(fx.parent, bad_sig));
  auto bad_proof = *build_timed(fx, fx.parent, 1, AnyTx{body});
  bad_proof.swe_proof[40] ^= 1;
  ASSERT_TRUE(rejected_at(fx.parent, bad_proof));

  // At height 2 an envelope locked to height 1 is late.
  const auto s1 = apply_frontier_or_throw(fx.cfg, fx.parent, {});
  ASSERT_TRUE(rejected_at(s1, *build_timed(fx, s1, 1, AnyTx{body})));
  ASSERT_TRUE(!rejected_at(s1, *build_timed(fx, s1, 2, AnyTx{body})));
}

// Per-block and per-unlock-height caps bound the SWE work of one block.
TEST(test_timed_tx_caps) {
  ASSERT_TRUE(consensus::kMaxTimedTxPerBlock <= consensus::kMaxTimedEscrowsPerUnlockHeight);
  auto fx = make_timed_fixture();
  std::vector<Bytes> records;
  std::vector<std::pair<OutPoint, TxOut>> coins;
  for (std::uint8_t i = 0; i < consensus::kMaxTimedTxPerBlock + 1; ++i) {
    OutPoint op{};
    op.txid.fill(static_cast<std::uint8_t>(0xB0 + i));
    fx.parent.utxos[op] = UtxoEntryV2{fx.fee_out};
    coins.push_back({op, fx.fee_out});
  }
  fx.parent.state_commitment = consensus::consensus_state_commitment(fx.cfg, fx.parent);
  const auto body = timed_body_spend(fx, fx.body_op, fx.body_out);
  for (const auto& [op, out] : coins) {
    auto f = fx;
    f.fee_op = op;
    records.push_back(build_timed(f, fx.parent, 3, AnyTx{body}, kBond, op.txid[0])->serialize());
  }
  const auto s1 = apply_frontier_or_throw(fx.cfg, fx.parent, records);
  ASSERT_EQ(s1.timed_escrows.size(), consensus::kMaxTimedTxPerBlock);
}

// Escrows persist as one "TE:" row each (node_internal), read back into the same keyed state; a full
// rewrite of a state without escrows removes the rows.
TEST(test_timed_escrows_persist_and_reload) {
  auto fx = make_timed_fixture();
  const auto body = timed_body_spend(fx, fx.body_op, fx.body_out);
  const auto s1 = apply_frontier_or_throw(fx.cfg, fx.parent, {build_timed(fx, fx.parent, 2, AnyTx{body})->serialize()});
  ASSERT_EQ(s1.timed_escrows.size(), 1u);
  const std::string path = unique_test_base("/tmp/finalis_test_timed_escrow_rows");
  std::filesystem::remove_all(path);
  storage::DB db;
  ASSERT_TRUE(db.open(path));
  ASSERT_TRUE(node::detail::persist_canonical_cache_rows(db, s1));
  const auto loaded = node::detail::load_timed_escrows(db);
  ASSERT_EQ(loaded.size(), 1u);
  ASSERT_TRUE(loaded.begin()->first == s1.timed_escrows.begin()->first);
  ASSERT_TRUE(loaded.begin()->second.serialize() == s1.timed_escrows.begin()->second.serialize());
  ASSERT_TRUE(consensus::timed_escrow_commitment_root(loaded) == consensus::timed_escrow_commitment_root(s1.timed_escrows));
  ASSERT_TRUE(node::detail::persist_canonical_cache_rows(db, fx.parent));
  ASSERT_TRUE(node::detail::load_timed_escrows(db).empty());
}

// --- Long time locks: unlock beyond the inclusion epoch, opened by the named committee ---

namespace {

constexpr std::uint64_t kLongUnlockPastEpoch = 3;

struct LongLockFixture {
  TimedFixture fx = make_timed_fixture();
  Tx body;
  TxTimed timed;
  std::uint64_t unlock{0};
  consensus::CanonicalDerivedState included;  // after the inclusion block (height 1)
};

LongLockFixture make_long_lock_fixture() {
  LongLockFixture f;
  f.body = timed_body_spend(f.fx, f.fx.body_op, f.fx.body_out);
  f.unlock = f.fx.cfg.network.committee_epoch_blocks + kLongUnlockPastEpoch;
  const auto timed = build_timed(f.fx, f.fx.parent, f.unlock, AnyTx{f.body});
  if (!timed.has_value()) throw std::runtime_error("long lock build failed");
  f.timed = *timed;
  f.included = apply_frontier_or_throw(f.fx.cfg, f.fx.parent, {f.timed.serialize()});
  return f;
}

consensus::CanonicalDerivedState advance_to(const consensus::CanonicalDerivationConfig& cfg,
                                            consensus::CanonicalDerivedState state, std::uint64_t height) {
  while (state.finalized_height < height) state = apply_frontier_or_throw(cfg, state, {});
  return state;
}

LongTimeSignature long_opening(const LongLockFixture& f, const consensus::CanonicalDerivedState& state) {
  const auto sig = test::test_time_signature_by(f.fx.cfg, state.timed_key_sets.at(f.timed.committee_root), f.unlock,
                                                {key_from_byte(90)});
  if (!sig.has_value()) throw std::runtime_error("long opening below threshold");
  return LongTimeSignature{f.unlock, f.timed.committee_root, *sig};
}

// Executes the next (empty) block on `parent` with `entries`; the error, empty if it executed.
std::string execute_with_openings(const consensus::CanonicalDerivationConfig& cfg,
                                  const consensus::CanonicalDerivedState& parent,
                                  const std::vector<LongTimeSignature>& entries) {
  const auto height = parent.finalized_height + 1;
  const auto time_signature = test::test_prev_time_signature(cfg, parent, {key_from_byte(90)});
  const auto timed = consensus::timed_execution_context_for(cfg, parent, height, *time_signature, &entries);
  SpecialValidationContext ctx;
  ctx.network = &cfg.network;
  ctx.chain_id = &cfg.chain_id;
  consensus::FrontierExecutionResult result;
  std::string err;
  if (!consensus::execute_frontier_slice(parent.utxos, parent.confidential_pool_value, parent.finalized_frontier, {},
                                         &ctx, &result, &err, true, nullptr, &timed)) {
    return err.empty() ? "failed" : err;
  }
  return "";
}

}  // namespace

// Included at height 1 to unlock past its epoch: it names the inclusion epoch's committee, whose keys
// are kept with the escrow; unlock + 1 passes without an opening (no short-lock settlement); the
// block carrying the committee's aggregate on the unlock height settles it first, applies the body
// and refunds the bond, and the key set and the bond lien go with it.
TEST(test_long_timed_lock_settles_with_its_named_committee) {
  auto f = make_long_lock_fixture();
  const auto epoch_blocks = f.fx.cfg.network.committee_epoch_blocks;
  ASSERT_TRUE(consensus::timed_is_long_lock(f.timed, epoch_blocks));
  ASSERT_EQ(f.timed.committee_epoch, 1u);
  ASSERT_EQ(f.included.timed_escrows.size(), 1u);
  ASSERT_EQ(f.included.timed_key_sets.size(), 1u);
  ASSERT_TRUE(consensus::committee_bls_key_root(f.included.timed_key_sets.at(f.timed.committee_root)) ==
              f.timed.committee_root);
  const auto validator = key_from_byte(90).public_key;
  ASSERT_TRUE(consensus::timed_bond_lien(f.included, validator, 2, epoch_blocks));
  ASSERT_TRUE(!consensus::timed_bond_lien(f.included, validator, 1 + consensus::kTimedLongLienBlocks, epoch_blocks));
  ASSERT_TRUE(!consensus::timed_bond_lien(f.included, key_from_byte(91).public_key, 2, epoch_blocks));

  auto state = advance_to(f.fx.cfg, f.included, f.unlock + 1);
  ASSERT_EQ(state.timed_escrows.size(), 1u);
  ASSERT_TRUE(has_utxo(state, f.fx.body_op));

  const std::vector<LongTimeSignature> entries{long_opening(f, state)};
  const auto record = make_frontier_record(state, {}, f.fx.cfg, 0, {}, nullptr, &entries);
  ASSERT_TRUE(record.transition.long_time_signatures == entries);
  const auto parsed = FrontierTransition::parse(record.transition.serialize());
  ASSERT_TRUE(parsed.has_value() && parsed->long_time_signatures == entries);
  ASSERT_TRUE(parsed->transition_id() == record.transition.transition_id());
  consensus::CanonicalDerivedState settled;
  std::string err;
  ASSERT_TRUE(consensus::apply_frontier_record(f.fx.cfg, state, record, &settled, &err));
  ASSERT_TRUE(settled.timed_escrows.empty());
  ASSERT_TRUE(settled.timed_key_sets.empty());
  ASSERT_EQ(settled.last_timed_settlements.size(), 1u);
  ASSERT_TRUE(settled.last_timed_settlements[0].body_applied);
  ASSERT_TRUE(!settled.last_timed_settlements[0].expired);
  ASSERT_TRUE(has_utxo(settled, OutPoint{f.body.txid(), 0}));
  ASSERT_TRUE(has_utxo(settled, consensus::timed_refund_outpoint(f.timed.txid())));
  ASSERT_TRUE(!consensus::timed_bond_lien(settled, validator, settled.finalized_height + 1, epoch_blocks));
}

// LIVENESS: settlement decryptions run before execution, outside the node lock, and execution then
// finds them memoized. A hit must return exactly what the computation returns (D2): the post-state is
// the same with a cold memo and a prewarmed one, a prewarmed block decrypts nothing itself, and any
// changed input (here the aggregate) is a different entry.
TEST(test_prewarmed_timed_openings_give_the_same_state_without_decrypting_again) {
  auto fx = make_timed_fixture();
  const auto body = timed_body_spend(fx, fx.body_op, fx.body_out);
  const auto timed = build_timed(fx, fx.parent, 1, AnyTx{body});
  ASSERT_TRUE(timed.has_value());
  const auto s1 = apply_frontier_or_throw(fx.cfg, fx.parent, {timed->serialize()});
  const auto record2 = make_frontier_record(s1, {}, fx.cfg);
  std::string err;

  consensus::clear_timed_memo_for_test();
  consensus::CanonicalDerivedState cold;
  ASSERT_TRUE(consensus::apply_frontier_record(fx.cfg, s1, record2, &cold, &err));
  ASSERT_EQ(consensus::timed_memo_stats().opening_computed, 1u);
  ASSERT_EQ(consensus::timed_memo_stats().opening_hits, 0u);
  ASSERT_EQ(cold.last_timed_settlements.size(), 1u);
  ASSERT_TRUE(cold.last_timed_settlements[0].body_applied);

  consensus::clear_timed_memo_for_test();
  const auto ctx = consensus::timed_execution_context_for(fx.cfg, s1, 2, record2.transition.prev_time_signature,
                                                          &record2.transition.long_time_signatures);
  const auto jobs = consensus::timed_opening_jobs(ctx);
  ASSERT_EQ(jobs.size(), 1u);
  ASSERT_TRUE(jobs[0].tx.txid() == timed->txid());
  for (const auto& job : jobs) consensus::run_timed_opening_job(job);
  for (const auto& job : jobs) consensus::run_timed_opening_job(job);  // already there: nothing more
  ASSERT_EQ(consensus::timed_memo_stats().opening_computed, 1u);
  consensus::CanonicalDerivedState warm;
  ASSERT_TRUE(consensus::apply_frontier_record(fx.cfg, s1, record2, &warm, &err));
  ASSERT_EQ(consensus::timed_memo_stats().opening_computed, 1u);  // execution decrypted nothing
  ASSERT_EQ(consensus::timed_memo_stats().opening_hits, 1u);
  ASSERT_TRUE(warm.state_commitment == cold.state_commitment);
  ASSERT_TRUE(warm.last_timed_settlements[0].body_applied);
  ASSERT_TRUE(warm.last_timed_settlements[0].body_txid == cold.last_timed_settlements[0].body_txid);

  // Another aggregate is another entry: computed (and fails to open), never served for the real one.
  auto other = jobs[0];
  other.signature.aggregate[5] ^= 0x01;
  consensus::run_timed_opening_job(other);
  ASSERT_EQ(consensus::timed_memo_stats().opening_computed, 2u);
  consensus::CanonicalDerivedState again;
  ASSERT_TRUE(consensus::apply_frontier_record(fx.cfg, s1, record2, &again, &err));
  ASSERT_TRUE(again.state_commitment == cold.state_commitment);
  ASSERT_EQ(consensus::timed_memo_stats().opening_hits, 2u);
}

// The long locks a block's long_time_signatures open are jobs too, with the key set they name.
TEST(test_timed_opening_jobs_include_long_locks_opened_by_the_block) {
  auto f = make_long_lock_fixture();
  auto state = advance_to(f.fx.cfg, f.included, f.unlock + 1);
  const std::vector<LongTimeSignature> entries{long_opening(f, state)};
  const auto record = make_frontier_record(state, {}, f.fx.cfg, 0, {}, nullptr, &entries);
  const auto ctx = consensus::timed_execution_context_for(f.fx.cfg, state, state.finalized_height + 1,
                                                          record.transition.prev_time_signature,
                                                          &record.transition.long_time_signatures);
  const auto jobs = consensus::timed_opening_jobs(ctx);
  ASSERT_EQ(jobs.size(), 1u);
  ASSERT_TRUE(jobs[0].tx.txid() == f.timed.txid());
  ASSERT_TRUE(jobs[0].keys == state.timed_key_sets.at(f.timed.committee_root));
  ASSERT_TRUE(jobs[0].signature == entries[0].signature);

  consensus::clear_timed_memo_for_test();
  for (const auto& job : jobs) consensus::run_timed_opening_job(job);
  consensus::CanonicalDerivedState settled;
  std::string err;
  ASSERT_TRUE(consensus::apply_frontier_record(f.fx.cfg, state, record, &settled, &err));
  ASSERT_EQ(consensus::timed_memo_stats().opening_computed, 1u);
  ASSERT_EQ(consensus::timed_memo_stats().opening_hits, 1u);
  ASSERT_TRUE(settled.last_timed_settlements[0].body_applied);
}

// A passing well-formedness proof is checked once; a failing one is never remembered.
TEST(test_timed_proof_memo_remembers_only_a_passing_proof) {
  auto fx = make_timed_fixture();
  const auto timed = build_timed(fx, fx.parent, 1, TimedReveal{Bytes{'x'}});
  ASSERT_TRUE(timed.has_value());
  const auto epoch = consensus::committee_epoch_start(1, fx.cfg.network.committee_epoch_blocks);
  const auto keys = consensus::time_signature_committee_keys(fx.cfg, fx.parent, epoch);
  ASSERT_TRUE(keys.has_value());
  consensus::clear_timed_memo_for_test();
  ASSERT_TRUE(consensus::verify_timed_swe_proof(*timed, *keys, replay_chain_domain()));
  ASSERT_TRUE(consensus::verify_timed_swe_proof(*timed, *keys, replay_chain_domain()));
  ASSERT_EQ(consensus::timed_memo_stats().proof_computed, 1u);
  ASSERT_EQ(consensus::timed_memo_stats().proof_hits, 1u);
  auto bad = *timed;
  bad.swe_proof[bad.swe_proof.size() / 2] ^= 0x01;
  ASSERT_TRUE(!consensus::verify_timed_swe_proof(bad, *keys, replay_chain_domain()));
  ASSERT_TRUE(!consensus::verify_timed_swe_proof(bad, *keys, replay_chain_domain()));
  ASSERT_EQ(consensus::timed_memo_stats().proof_computed, 3u);
  ASSERT_EQ(consensus::timed_memo_stats().proof_hits, 1u);
  // Another chain domain is another entry.
  Hash32 other_domain = replay_chain_domain();
  other_domain[0] ^= 0x01;
  ASSERT_TRUE(!consensus::verify_timed_swe_proof(*timed, *keys, other_domain));
  ASSERT_EQ(consensus::timed_memo_stats().proof_hits, 1u);
}

// An opening must be canonical, for a final unlock height, name a stored key set with a waiting
// escrow, and carry a threshold aggregate that verifies; anything else makes the block invalid.
TEST(test_long_time_signature_rules) {
  auto f = make_long_lock_fixture();
  const auto& cfg = f.fx.cfg;
  const auto before = advance_to(cfg, f.included, f.unlock - 1);  // next block is the unlock height
  const auto due = advance_to(cfg, before, f.unlock);
  const auto valid = long_opening(f, due);
  ASSERT_EQ(execute_with_openings(cfg, due, {valid}), "");
  ASSERT_EQ(execute_with_openings(cfg, before, {valid}), "frontier-long-time-signature-height-out-of-window");
  ASSERT_EQ(execute_with_openings(cfg, due, {valid, valid}), "frontier-long-time-signatures-not-canonical");
  auto unknown = valid;
  unknown.committee_root[0] ^= 1;
  ASSERT_EQ(execute_with_openings(cfg, due, {unknown}), "frontier-long-time-signature-unknown-key-set");
  auto other_height = valid;
  other_height.unlock_height -= 1;
  ASSERT_EQ(execute_with_openings(cfg, due, {other_height}), "frontier-long-time-signature-nothing-to-settle");
  auto no_signers = valid;
  no_signers.signature.signer_indices.clear();
  ASSERT_EQ(execute_with_openings(cfg, due, {no_signers}), "frontier-long-time-signature-below-threshold");
  auto bad_index = valid;
  bad_index.signature.signer_indices = {7};
  ASSERT_EQ(execute_with_openings(cfg, due, {bad_index}), "frontier-long-time-signature-signers-not-canonical");
  auto wrong_message = valid;
  wrong_message.signature = *test::test_time_signature_by(cfg, due.timed_key_sets.at(f.timed.committee_root),
                                                          f.unlock + 1, {key_from_byte(90)});
  ASSERT_EQ(execute_with_openings(cfg, due, {wrong_message}), "frontier-long-time-signature-invalid");
}

// Nobody opens it: the escrow waits through the grace period, then the block after refunds the bond
// without running the body (the sealed body's coin stays unspent).
TEST(test_long_timed_lock_expires_with_a_refund) {
  auto f = make_long_lock_fixture();
  const auto last_chance = advance_to(f.fx.cfg, f.included, f.unlock + consensus::kTimedLongGraceBlocks);
  ASSERT_EQ(last_chance.timed_escrows.size(), 1u);
  const auto expired = advance_to(f.fx.cfg, last_chance, f.unlock + consensus::kTimedLongGraceBlocks + 1);
  ASSERT_TRUE(expired.timed_escrows.empty());
  ASSERT_TRUE(expired.timed_key_sets.empty());
  ASSERT_EQ(expired.last_timed_settlements.size(), 1u);
  ASSERT_TRUE(expired.last_timed_settlements[0].expired);
  ASSERT_TRUE(!expired.last_timed_settlements[0].body_applied);
  const auto refund = expired.utxos.find(consensus::timed_refund_outpoint(f.timed.txid()));
  ASSERT_TRUE(refund != expired.utxos.end());
  ASSERT_EQ(transparent_txout_from_utxo_entry(refund->second)->value, kBond);
  ASSERT_TRUE(has_utxo(expired, f.fx.body_op));
}

// Once the unlock height is final its time signature can open the body before any block carries the
// opening. The sealed transfer is signed under timed_body_chain_domain, so replayed as a plain record
// it is rejected: its coin stays for the settlement, which applies it and refunds the bond. A body
// signed under the chain domain never applies at settlement (the bond is forfeited).
TEST(test_revealed_long_lock_body_is_no_standalone_transaction) {
  auto f = make_long_lock_fixture();
  const auto& cfg = f.fx.cfg;
  const auto due = advance_to(cfg, f.included, f.unlock + 1);
  const auto replayed = apply_frontier_or_throw(cfg, due, {f.body.serialize()});
  ASSERT_TRUE(has_utxo(replayed, f.fx.body_op));
  ASSERT_TRUE(!has_utxo(replayed, OutPoint{f.body.txid(), 0}));

  const std::vector<LongTimeSignature> entries{long_opening(f, replayed)};
  const auto record = make_frontier_record(replayed, {}, cfg, 0, {}, nullptr, &entries);
  consensus::CanonicalDerivedState settled;
  std::string err;
  ASSERT_TRUE(consensus::apply_frontier_record(cfg, replayed, record, &settled, &err));
  ASSERT_EQ(settled.last_timed_settlements.size(), 1u);
  ASSERT_TRUE(settled.last_timed_settlements[0].body_applied);
  ASSERT_TRUE(has_utxo(settled, OutPoint{f.body.txid(), 0}));
  ASSERT_TRUE(has_utxo(settled, consensus::timed_refund_outpoint(f.timed.txid())));

  auto g = make_long_lock_fixture();
  const auto chain_signed = build_signed_p2pkh_tx_single_input(
      replay_chain_domain(), g.fx.body_op, g.fx.body_out, g.fx.user.private_key,
      {p2pkh_out_for_pub(g.fx.recipient.public_key, g.fx.body_out.value - 500)});
  ASSERT_TRUE(chain_signed.has_value());
  const auto timed = build_timed(g.fx, g.fx.parent, g.unlock, AnyTx{*chain_signed});
  ASSERT_TRUE(timed.has_value());
  g.timed = *timed;
  const auto included = apply_frontier_or_throw(cfg, g.fx.parent, {g.timed.serialize()});
  const auto g_due = advance_to(cfg, included, g.unlock + 1);
  const std::vector<LongTimeSignature> g_entries{long_opening(g, g_due)};
  const auto g_record = make_frontier_record(g_due, {}, cfg, 0, {}, nullptr, &g_entries);
  ASSERT_TRUE(consensus::apply_frontier_record(cfg, g_due, g_record, &settled, &err));
  ASSERT_EQ(settled.last_timed_settlements.size(), 1u);
  ASSERT_TRUE(!settled.last_timed_settlements[0].body_applied);
  ASSERT_TRUE(has_utxo(settled, g.fx.body_op));
  ASSERT_TRUE(!has_utxo(settled, consensus::timed_refund_outpoint(g.timed.txid())));
}

// A long lock pays kTxTimedLongFeePerEpoch per epoch past its inclusion epoch and seals at most
// kTxTimedMaxLongBodyCiphertextBytes; short locks keep the plain rules.
TEST(test_long_timed_lock_inclusion_rules) {
  auto fx = make_timed_fixture();
  const auto epoch_blocks = fx.cfg.network.committee_epoch_blocks;
  ASSERT_EQ(*consensus::timed_long_lock_min_fee(1, epoch_blocks, epoch_blocks), 0u);
  ASSERT_EQ(*consensus::timed_long_lock_min_fee(1, epoch_blocks + 1, epoch_blocks), consensus::kTxTimedLongFeePerEpoch);
  ASSERT_EQ(*consensus::timed_long_lock_min_fee(1, 2 * epoch_blocks, epoch_blocks), consensus::kTxTimedLongFeePerEpoch);
  ASSERT_EQ(*consensus::timed_long_lock_min_fee(1, 2 * epoch_blocks + 1, epoch_blocks),
            2 * consensus::kTxTimedLongFeePerEpoch);
  ASSERT_TRUE(!consensus::timed_long_lock_min_fee(1, std::numeric_limits<std::uint64_t>::max(), 1).has_value());

  const auto body = timed_body_spend(fx, fx.body_op, fx.body_out);
  const auto accepted_at = [&](const TxTimed& tx) {
    return !apply_frontier_or_throw(fx.cfg, fx.parent, {tx.serialize()}).timed_escrows.empty();
  };
  const auto unlock = 3 * epoch_blocks;
  // The exact floor: the envelope's size fee plus the per-epoch fee (the size does not depend on the fee).
  const auto sized = *build_timed(fx, fx.parent, unlock, AnyTx{body});
  const auto fee = consensus::timed_min_prepaid_fee(sized.serialize().size()) +
                   *consensus::timed_long_lock_min_fee(1, unlock, epoch_blocks);
  ASSERT_TRUE(sized.prepaid_fee >= fee);
  ASSERT_TRUE(accepted_at(*build_timed(fx, fx.parent, unlock, AnyTx{body}, kBond, 1, fee)));
  ASSERT_TRUE(!accepted_at(*build_timed(fx, fx.parent, unlock, AnyTx{body}, kBond, 1, fee - 1)));
  // A short lock pays the size fee alone.
  const auto short_sized = *build_timed(fx, fx.parent, epoch_blocks, AnyTx{body});
  const auto short_fee = consensus::timed_min_prepaid_fee(short_sized.serialize().size());
  ASSERT_TRUE(accepted_at(*build_timed(fx, fx.parent, epoch_blocks, AnyTx{body}, kBond, 1, short_fee)));
  ASSERT_TRUE(!accepted_at(*build_timed(fx, fx.parent, epoch_blocks, AnyTx{body}, kBond, 1, short_fee - 1)));

  std::vector<TxOut> outs;
  for (int i = 0; i < 40; ++i) outs.push_back(p2pkh_out_for_pub(fx.recipient.public_key, 1'000));
  const auto large = build_signed_p2pkh_tx_single_input(timed_body_chain_domain(replay_chain_domain()), fx.body_op, fx.body_out,
                                                        fx.user.private_key, outs);
  ASSERT_TRUE(large.has_value() && large->serialize().size() > 1024);
  ASSERT_TRUE(!accepted_at(*build_timed(fx, fx.parent, unlock, AnyTx{*large})));
  ASSERT_TRUE(accepted_at(*build_timed(fx, fx.parent, epoch_blocks, AnyTx{*large})));
}

// Long-term archiving: a reveal at the full long-lock body size is admitted, and its named committee's
// opening publishes the data.
TEST(test_long_timed_lock_reveals_data) {
  auto fx = make_timed_fixture();
  const auto epoch_blocks = fx.cfg.network.committee_epoch_blocks;
  const auto unlock = epoch_blocks + kLongUnlockPastEpoch;
  const Bytes data(kTimedRevealMaxDataBytes, 0x6b);
  const auto timed = build_timed(fx, fx.parent, unlock, TimedReveal{data});
  ASSERT_TRUE(timed.has_value() && timed->body_ciphertext.size() == consensus::kTxTimedMaxLongBodyCiphertextBytes);
  auto state = advance_to(fx.cfg, apply_frontier_or_throw(fx.cfg, fx.parent, {timed->serialize()}), unlock + 1);
  ASSERT_EQ(state.timed_escrows.size(), 1u);
  const auto sig = test::test_time_signature_by(fx.cfg, state.timed_key_sets.at(timed->committee_root), unlock,
                                                {key_from_byte(90)});
  ASSERT_TRUE(sig.has_value());
  const std::vector<LongTimeSignature> entries{LongTimeSignature{unlock, timed->committee_root, *sig}};
  const auto record = make_frontier_record(state, {}, fx.cfg, 0, {}, nullptr, &entries);
  consensus::CanonicalDerivedState settled;
  std::string err;
  ASSERT_TRUE(consensus::apply_frontier_record(fx.cfg, state, record, &settled, &err));
  ASSERT_EQ(settled.last_timed_settlements.size(), 1u);
  ASSERT_TRUE(settled.last_timed_settlements[0].revealed_data == data);
  ASSERT_TRUE(has_utxo(settled, consensus::timed_refund_outpoint(timed->txid())));
}

// Client terms: a lock within the next block's epoch is short at the base fee; past it, long, with the
// per-epoch fee, an inclusion deadline at the epoch's end, a margin before it, and the lien warning.
TEST(test_timed_lock_terms) {
  constexpr std::uint64_t epoch = 32;
  ASSERT_EQ(consensus::timed_min_prepaid_fee(1), consensus::kTxTimedMinPrepaidFee + consensus::kTxTimedPrepaidFeePerKiB);
  ASSERT_EQ(consensus::timed_min_prepaid_fee(2048), consensus::kTxTimedMinPrepaidFee + 2 * consensus::kTxTimedPrepaidFeePerKiB);
  ASSERT_EQ(consensus::timed_min_prepaid_fee(2049), consensus::kTxTimedMinPrepaidFee + 3 * consensus::kTxTimedPrepaidFeePerKiB);
  constexpr std::size_t bytes = 9'000;  // 9 KiB started
  const auto size_fee = consensus::timed_min_prepaid_fee(bytes);
  const auto short_lock = consensus::timed_lock_terms(33, 40, epoch, bytes);
  ASSERT_TRUE(short_lock.has_value() && !short_lock->long_lock && short_lock->prepaid_fee == size_fee);
  ASSERT_EQ(short_lock->committee_epoch, 33u);
  ASSERT_EQ(short_lock->last_inclusion_height, 40u);
  const auto long_lock = consensus::timed_lock_terms(33, 64 + 33, epoch, bytes);
  ASSERT_TRUE(long_lock.has_value() && long_lock->long_lock && !long_lock->beyond_lien);
  ASSERT_EQ(long_lock->prepaid_fee, size_fee + 2 * consensus::kTxTimedLongFeePerEpoch);
  ASSERT_EQ(long_lock->committee_epoch, 33u);
  ASSERT_EQ(long_lock->last_inclusion_height, 64u);
  ASSERT_TRUE(consensus::timed_lock_terms(62, 200, epoch, bytes).has_value());
  std::string err;
  ASSERT_TRUE(!consensus::timed_lock_terms(63, 200, epoch, bytes, &err).has_value() && !err.empty());
  ASSERT_TRUE(consensus::timed_lock_terms(63, 64, epoch, bytes).has_value());  // short: no margin needed
  ASSERT_TRUE(!consensus::timed_lock_terms(33, 32, epoch, bytes).has_value());
  ASSERT_TRUE(consensus::timed_lock_terms(33, 33 + consensus::kTimedLongLienBlocks + 1, epoch, bytes)->beyond_lien);

  // The client bound covers a real envelope (four keys, a one-input transfer and a full reveal).
  auto fx = make_timed_fixture();
  const auto body = timed_body_spend(fx, fx.body_op, fx.body_out);
  const auto keys = consensus::time_signature_committee_keys(fx.cfg, fx.parent, 1);
  for (const TimedBody& sealed : {TimedBody{AnyTx{body}}, TimedBody{TimedReveal{Bytes(kTimedRevealMaxDataBytes, 1)}}}) {
    const auto timed = build_timed(fx, fx.parent, 1, sealed);
    ASSERT_TRUE(timed.has_value());
    const auto bound = timed_envelope_bytes_bound(keys->size(), serialize_timed_body(sealed).size());
    ASSERT_TRUE(timed->serialize().size() <= bound && bound - timed->serialize().size() < 256);
  }

  std::vector<std::pair<OutPoint, TxOut>> coins;
  for (std::uint8_t i = 1; i <= 3; ++i) {
    OutPoint op{};
    op.txid.fill(i);
    coins.push_back({op, p2pkh_out_for_pub(key_from_byte(171).public_key, 1'000'000ull * i)});
  }
  const auto coin = select_timed_fee_coin(coins, 500'000, 1'000'000);
  ASSERT_TRUE(coin.has_value() && coin->second.value == 2'000'000);
  ASSERT_TRUE(!select_timed_fee_coin(coins, 3'000'000, 1).has_value());
}

// A reveal is stored as one "TR:" row: settling height and data.
TEST(test_timed_reveal_rows_round_trip) {
  const std::string path = unique_test_base("/tmp/finalis_test_timed_reveal_rows");
  std::filesystem::remove_all(path);
  storage::DB db;
  ASSERT_TRUE(db.open(path));
  Hash32 txid{};
  txid.fill(0x3e);
  ASSERT_TRUE(!db.get_timed_reveal(txid).has_value());
  storage::DB::Batch batch(db);
  batch.put_timed_reveal(txid, 42, Bytes{1, 2, 3});
  ASSERT_TRUE(db.write_batch(batch));
  const auto got = db.get_timed_reveal(txid);
  ASSERT_TRUE(got.has_value() && got->height == 42 && got->data == (Bytes{1, 2, 3}));
}

// Key sets persist as one "TK:" row each and load back only if the keys hash to the row's root.
TEST(test_long_lock_key_sets_persist_and_reload) {
  auto f = make_long_lock_fixture();
  const std::string path = unique_test_base("/tmp/finalis_test_timed_key_set_rows");
  std::filesystem::remove_all(path);
  storage::DB db;
  ASSERT_TRUE(db.open(path));
  ASSERT_TRUE(node::detail::persist_canonical_cache_rows(db, f.included));
  ASSERT_TRUE(node::detail::load_timed_key_sets(db) == f.included.timed_key_sets);
  Hash32 other{};
  other.fill(0x5A);
  ASSERT_TRUE(db.put(node::detail::timed_key_set_db_key(other),
                     node::detail::encode_timed_key_set(f.included.timed_key_sets.begin()->second)));
  ASSERT_TRUE(node::detail::load_timed_key_sets(db) == f.included.timed_key_sets);
  ASSERT_TRUE(node::detail::persist_canonical_cache_rows(db, f.fx.parent));
  ASSERT_TRUE(node::detail::load_timed_key_sets(db).empty());
}

// Signaled activation step 2b: a finalized SCUPGSIG from an active validator is recorded per operator,
// the state commitment covers the records, and replay reproduces them.
TEST(test_frontier_apply_records_upgrade_signal_and_commits_it) {
  auto cfg = test_cfg();
  const auto validator = key_from_byte(90);  // the genesis validator of build_parent_state_with_utxo
  const auto from = key_from_byte(91);
  OutPoint op{};
  op.txid.fill(0x9a);
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(cfg, 5, op, prev);
  ASSERT_TRUE(parent.upgrade_records.empty());

  Hash32 fp{};
  fp.fill(0x31);
  const consensus::UpgradeDef def{consensus::upgrade_id("replay-test-upgrade", fp), "replay-test-upgrade", 0};
  // Fee-free, input-less (SIGNALED_ACTIVATION §3.2).
  auto tx = build_upgrade_signal_tx(replay_chain_domain(), validator.public_key, validator.private_key, def.id,
                                    parent.finalized_height + 1);
  ASSERT_TRUE(tx.has_value());
  const std::vector<Bytes> ordered{tx->serialize()};
  // The block builder decides with the same admission replay applies (canonical build_validation_context).
  const auto apply_with = [&](const consensus::CanonicalDerivationConfig& c) {
    SpecialValidationContext vctx;
    vctx.network = &c.network;
    vctx.chain_id = &c.chain_id;
    vctx.current_height = parent.finalized_height + 1;
    vctx.upgrade_signal_admission = [&](const PubKey32& v, const Hash32& id) {
      return consensus::upgrade_signal_admission_error(parent.upgrade_records, parent.validators,
                                                       parent.finalized_height + 1, v, id);
    };
    const auto record = make_frontier_record(parent, ordered, c, 0, {}, &vctx);
    consensus::CanonicalDerivedState out;
    std::string err;
    if (!consensus::apply_frontier_record(c, parent, record, &out, &err)) {
      throw std::runtime_error("apply_frontier_record failed: " + err);
    }
    return out;
  };

  const auto with = apply_with(cfg);
  ASSERT_EQ(with.upgrade_records.size(), 1u);
  ASSERT_EQ(with.upgrade_records.at(def.id).first_signal_height, parent.finalized_height + 1);
  const auto& signalers = with.upgrade_records.at(def.id).signalers;
  const auto info = with.validators.get(validator.public_key);
  ASSERT_TRUE(info.has_value());
  ASSERT_TRUE(signalers.count(consensus::canonical_operator_id(validator.public_key, *info)) == 1);

  // The commitment covers the records.
  auto cleared = with;
  cleared.upgrade_records.clear();
  ASSERT_TRUE(consensus::consensus_post_state_commitment(cfg, with) !=
              consensus::consensus_post_state_commitment(cfg, cleared));

  // Deterministic replay.
  const auto again = apply_with(cfg);
  ASSERT_TRUE(again.upgrade_records == with.upgrade_records);
  ASSERT_EQ(again.state_commitment, with.state_commitment);
}

// Signaled activation step 3: lock-in is evaluated at each epoch end against committee(L+1). One
// genesis operator that signals in block 1 of epoch [1,4] locks the upgrade in at h=4 and it governs
// from the start of epoch L+2 (h=9). Replay reproduces the schedule and its commitment.
TEST(test_frontier_upgrade_locks_in_at_epoch_end_and_activates_two_epochs_later) {
  auto cfg = live_activation_cfg();  // 4-block epochs
  const auto validator = key_from_byte(90);
  const auto from = key_from_byte(91);
  OutPoint op{};
  op.txid.fill(0x9b);
  const auto prev = p2pkh_out_for_pub(from.public_key, 100'000);

  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(validator.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(validator));
  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));
  state.utxos[op] = UtxoEntry{prev};
  state.state_commitment = consensus::consensus_state_commitment(cfg, state);

  Hash32 fp{};
  fp.fill(0x32);
  const consensus::UpgradeDef def{consensus::upgrade_id("lock-in-test", fp), "lock-in-test", 0};

  const auto signal_tx =
      build_upgrade_signal_tx(replay_chain_domain(), validator.public_key, validator.private_key, def.id, 1);
  ASSERT_TRUE(signal_tx.has_value());

  std::map<std::uint64_t, std::vector<Bytes>> ordered_at;
  std::vector<consensus::CanonicalFrontierRecord> chain;
  std::vector<consensus::CanonicalDerivedState> states{state};
  OutPoint cur_op = op;
  TxOut cur_prev = prev;
  std::uint64_t value = cur_prev.value;
  for (std::uint64_t h = 1; h <= 9; ++h) {
    const auto& parent = states.back();
    std::vector<Bytes> ordered;
    if (h == 1) {
      ordered.push_back(signal_tx->serialize());
    } else {
      value -= 250;
      ordered.push_back(raw_signed_spend(cur_op, cur_prev, from, from.public_key, value));
      const auto parsed = Tx::parse(ordered.front());
      ASSERT_TRUE(parsed.has_value());
      cur_op = OutPoint{parsed->txid(), 0};
      cur_prev = parsed->outputs.at(0);
    }
    SpecialValidationContext vctx;
    vctx.network = &cfg.network;
    vctx.chain_id = &cfg.chain_id;
    vctx.current_height = h;
    vctx.upgrade_signal_admission = [&](const PubKey32& v, const Hash32& id) {
      return consensus::upgrade_signal_admission_error(parent.upgrade_records, parent.validators, h, v, id);
    };
    ordered_at[h] = ordered;
    chain.push_back(make_frontier_record(parent, ordered, cfg, 0, {}, &vctx));
    consensus::CanonicalDerivedState next;
    if (!consensus::apply_frontier_record(cfg, parent, chain.back(), &next, &err)) {
      throw std::runtime_error("apply h=" + std::to_string(h) + ": " + err);
    }
    states.push_back(std::move(next));
  }

  const auto rec_at = [&](std::uint64_t h) { return states.at(h).upgrade_records.at(def.id); };
  // States move only at epoch ends: DEFINED until h=4, where it goes straight to LOCKED_IN.
  ASSERT_TRUE(rec_at(1).state == consensus::UpgradeState::Defined);
  ASSERT_TRUE(rec_at(3).state == consensus::UpgradeState::Defined);
  ASSERT_TRUE(rec_at(4).state == consensus::UpgradeState::LockedIn);
  ASSERT_EQ(rec_at(4).lock_in_height, 4u);
  ASSERT_EQ(rec_at(4).activation_height, 9u);
  ASSERT_TRUE(rec_at(7).state == consensus::UpgradeState::LockedIn);
  ASSERT_TRUE(rec_at(8).state == consensus::UpgradeState::Active);
  ASSERT_TRUE(rec_at(9) == rec_at(8));
  ASSERT_TRUE(!consensus::canonical_upgrade_active(states.at(8), def.id, 8));
  ASSERT_TRUE(consensus::canonical_upgrade_active(states.at(8), def.id, 9));
  ASSERT_TRUE(consensus::canonical_upgrade_active(states.at(4), def.id, 9));
  // The transition is committed: the h=4 state differs from the same state still SIGNALING.
  auto signaling = states.at(4);
  signaling.upgrade_records = states.at(3).upgrade_records;
  ASSERT_TRUE(consensus::consensus_post_state_commitment(cfg, signaling) !=
              consensus::consensus_post_state_commitment(cfg, states.at(4)));

  consensus::CanonicalDerivedState replay = states.front();
  for (const auto& record : chain) {
    consensus::CanonicalDerivedState next;
    ASSERT_TRUE(consensus::apply_frontier_record(cfg, replay, record, &next, &err));
    replay = std::move(next);
  }
  ASSERT_TRUE(replay.upgrade_records == states.back().upgrade_records);
  ASSERT_EQ(replay.state_commitment, states.back().state_commitment);

  // decision 8a, end to end: the same h=8 block, applied where the locked-in record lost its support
  // (its signaler is no longer an operator), removes the record at the boundary before activation;
  // the upgrade never governs and the old rules continue.
  auto unsupported = states.at(7);
  PubKey32 gone{};
  gone.fill(0x7E);
  unsupported.upgrade_records.at(def.id).signalers = {gone};
  unsupported.state_commitment = consensus::consensus_state_commitment(cfg, unsupported);
  SpecialValidationContext vctx8;
  vctx8.network = &cfg.network;
  vctx8.chain_id = &cfg.chain_id;
  vctx8.current_height = 8;
  vctx8.upgrade_signal_admission = [&](const PubKey32& v, const Hash32& id) {
    return consensus::upgrade_signal_admission_error(unsupported.upgrade_records, unsupported.validators, 8, v, id);
  };
  const auto record8 = make_frontier_record(unsupported, ordered_at.at(8), cfg, 0, {}, &vctx8);
  consensus::CanonicalDerivedState cancelled;
  if (!consensus::apply_frontier_record(cfg, unsupported, record8, &cancelled, &err)) {
    throw std::runtime_error("apply cancelled h=8: " + err);
  }
  ASSERT_TRUE(cancelled.upgrade_records.count(def.id) == 0);
  ASSERT_TRUE(!consensus::canonical_upgrade_active(cancelled, def.id, 9));
}

// Signaled activation step 4 (§3.4, §3.4.1): from an upgrade's activation on, operators that have not
// signaled it are neither candidates nor counted as eligible. A late signal restores exactly the
// checkpoint an on-time signal would have given: no lasting penalty beyond the epochs missed, and
// availability state is untouched by the exclusion.
TEST(test_checkpoint_excludes_non_signalers_from_activation_and_late_signal_restores_eligibility) {
  const auto cfg = live_activation_cfg();
  const auto bootstrap = key_from_byte(90);
  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(bootstrap.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(bootstrap));
  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));
  state.finalized_height = 4;
  state.validators.set_rules(consensus::ValidatorRules{
      .min_bond = live_adaptive_test_bond(), .warmup_blocks = 1, .cooldown_blocks = cfg.validator_cooldown_blocks});
  const std::size_t late = 3;
  const auto ops = add_active_operators(&state, 0xC0, live_normal_min_eligible() + 1 + late);
  state.validators.advance_height(5);
  state.committee_epoch_randomness_cache[5] = state.finalized_randomness;
  const auto operator_of = [&](const PubKey32& pub) {
    return consensus::canonical_operator_id(pub, *state.validators.get(pub));
  };

  const auto derive = [&](const consensus::CanonicalDerivedState& s) {
    storage::FinalizedCommitteeCheckpoint cp;
    std::string e;
    if (!consensus::derive_next_epoch_checkpoint_from_state(cfg, s, 5, &cp, &e)) {
      throw std::runtime_error("derive: " + e);
    }
    return cp;
  };
  const auto baseline = derive(state);
  ASSERT_EQ(baseline.derivation_mode, storage::FinalizedCommitteeDerivationMode::NORMAL);

  Hash32 id{};
  id.fill(0x44);
  consensus::UpgradeRecord rec;
  rec.state = consensus::UpgradeState::Active;
  rec.lock_in_height = 0;
  rec.activation_height = 5;
  rec.signalers.insert(operator_of(bootstrap.public_key));
  std::set<PubKey32> laggards;
  for (std::size_t i = 0; i < ops.size(); ++i) {
    const auto op = operator_of(ops[i].public_key);
    if (i < ops.size() - late) {
      rec.signalers.insert(op);
    } else {
      laggards.insert(op);
    }
  }

  auto excluded = state;
  excluded.upgrade_records[id] = rec;
  const auto cp = derive(excluded);
  ASSERT_EQ(cp.derivation_mode, storage::FinalizedCommitteeDerivationMode::NORMAL);
  ASSERT_EQ(cp.availability_eligible_operator_count, baseline.availability_eligible_operator_count - late);
  ASSERT_TRUE(!cp.ordered_operator_ids.empty());
  for (const auto& op : cp.ordered_operator_ids) ASSERT_TRUE(laggards.count(op) == 0);
  ASSERT_TRUE(excluded.availability_state == state.availability_state);

  // Locked in but not yet active at 5: nobody is excluded.
  auto pending = excluded;
  pending.upgrade_records[id].state = consensus::UpgradeState::LockedIn;
  pending.upgrade_records[id].activation_height = 9;
  ASSERT_TRUE(consensus::canonical_checkpoints_equal(derive(pending), baseline));
  // A failed upgrade never restricts anyone.
  auto failed = excluded;
  failed.upgrade_records[id].state = consensus::UpgradeState::Failed;
  ASSERT_TRUE(consensus::canonical_checkpoints_equal(derive(failed), baseline));

  // The laggards upgrade and signal: the next derivation is the on-time one.
  auto upgraded = excluded;
  for (const auto& op : laggards) upgraded.upgrade_records[id].signalers.insert(op);
  ASSERT_TRUE(consensus::canonical_checkpoints_equal(derive(upgraded), baseline));
}

// §3.4.1: emergency prior-committee recovery skips members whose operator has not signaled an active
// upgrade, so an emergency after activation cannot rebuild the committee from pre-upgrade members.
TEST(test_emergency_fallback_committee_skips_non_signalers_after_activation) {
  consensus::ValidatorRegistry validators;
  validators.set_rules(consensus::ValidatorRules{.min_bond = 1, .warmup_blocks = 0, .cooldown_blocks = 0});
  std::vector<PubKey32> keys;
  for (std::uint8_t seed = 0xD0; seed < 0xD4; ++seed) {
    const auto kp = key_from_byte(seed);
    OutPoint bond{};
    bond.txid.fill(seed);
    std::string err;
    ASSERT_TRUE(validators.register_bond(kp.public_key, bond, 0, 100, &err, kp.public_key));
    keys.push_back(kp.public_key);
  }
  std::map<std::uint64_t, storage::FinalizedCommitteeCheckpoint> checkpoints;
  checkpoints[9].ordered_members = keys;

  Hash32 id{};
  id.fill(0x45);
  consensus::UpgradeRecord rec;
  rec.state = consensus::UpgradeState::Active;
  rec.activation_height = 13;
  for (std::size_t i = 0; i < 2; ++i) {
    rec.signalers.insert(consensus::canonical_operator_id(keys[i], *validators.get(keys[i])));
  }
  const consensus::UpgradeRecords records{{id, rec}};

  std::vector<PubKey32> signalers{keys[0], keys[1]};
  std::sort(signalers.begin(), signalers.end());
  auto all = keys;
  std::sort(all.begin(), all.end());
  ASSERT_EQ(consensus::emergency_fallback_committee_members(validators, checkpoints, 13, 4, &records), signalers);
  ASSERT_EQ(consensus::emergency_fallback_committee_members(validators, checkpoints, 13, 4), all);
  auto not_yet = records;
  not_yet[id].state = consensus::UpgradeState::LockedIn;
  not_yet[id].activation_height = 17;
  ASSERT_EQ(consensus::emergency_fallback_committee_members(validators, checkpoints, 13, 4, &not_yet), all);

  storage::FinalizedCommitteeCheckpoint checkpoint;
  checkpoint.epoch_start_height = 13;
  ASSERT_TRUE(consensus::apply_emergency_fallback_committee(validators, checkpoints, 4, &checkpoint, &records));
  ASSERT_EQ(checkpoint.ordered_members, signalers);
  // Nobody signaled: fail closed rather than recover pre-upgrade members.
  auto none = records;
  none[id].signalers.clear();
  storage::FinalizedCommitteeCheckpoint empty;
  empty.epoch_start_height = 13;
  ASSERT_TRUE(!consensus::apply_emergency_fallback_committee(validators, checkpoints, 4, &empty, &none));
}

// A1 (signaled activation, pre-release): two binaries, one that knows an upgrade and one that does not,
// must derive the same state from the same finalized block, or the first signal splits them long
// before activation (SIGNALED_ACTIVATION §3.5-3.6). The block is built by the binary that knows the
// upgrade and verified by one that does not.
TEST(test_upgrade_signal_for_unknown_upgrade_keeps_old_and_new_binaries_on_one_state) {
  // Derivation config no longer carries an upgrade table; old and new binaries share it, and only the
  // node-side policy differs (consensus::known_upgrades).
  const auto old_cfg = test_cfg();
  const auto new_cfg = test_cfg();
  const auto validator = key_from_byte(90);
  const auto from = key_from_byte(91);
  OutPoint op{};
  op.txid.fill(0x9c);
  const auto prev = p2pkh_out_for_pub(from.public_key, 10'000);
  const auto parent = build_parent_state_with_utxo(old_cfg, 5, op, prev);

  Hash32 fp{};
  fp.fill(0x33);
  const consensus::UpgradeDef def{consensus::upgrade_id("cross-binary", fp), "cross-binary", 0};
  auto tx = build_upgrade_signal_tx(replay_chain_domain(), validator.public_key, validator.private_key, def.id,
                                    parent.finalized_height + 1);
  ASSERT_TRUE(tx.has_value());
  SpecialValidationContext vctx;
  vctx.network = &new_cfg.network;
  vctx.chain_id = &new_cfg.chain_id;
  vctx.current_height = parent.finalized_height + 1;
  vctx.upgrade_signal_admission = [&](const PubKey32& v, const Hash32& id) {
    return consensus::upgrade_signal_admission_error(parent.upgrade_records, parent.validators,
                                                     parent.finalized_height + 1, v, id);
  };
  const auto record = make_frontier_record(parent, {tx->serialize()}, new_cfg, 0, {}, &vctx);

  consensus::CanonicalDerivedState new_state;
  std::string err;
  ASSERT_TRUE(consensus::apply_frontier_record(new_cfg, parent, record, &new_state, &err));
  consensus::CanonicalDerivedState old_state;
  const bool old_ok = consensus::apply_frontier_record(old_cfg, parent, record, &old_state, &err);
  if (!old_ok) throw std::runtime_error("old binary rejects the block: " + err);
  ASSERT_EQ(old_state.state_commitment, new_state.state_commitment);
}

// decision 8b (SIGNALED_ACTIVATION §3.4.2; formal/signaled_activation.tla NoExclusionHalt, all-exit
// config): after activation every signaler exits. No signaler is left to seat, so the derivation uses the
// rule without the upgrade filter, the same checkpoint the old rule derives, instead of failing closed
// for good. Deterministic: the result does not depend on whether the caller asks for the error.
TEST(test_activation_boundary_with_every_signaler_exited_derives_by_the_old_rule) {
  const auto cfg = live_activation_cfg();  // 4-block epochs
  const auto exiting = key_from_byte(90);  // genesis validator, a signaler that exits
  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(exiting.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(exiting));
  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));
  state.finalized_height = 8;
  state.validators.set_rules(consensus::ValidatorRules{.min_bond = BOND_AMOUNT, .warmup_blocks = 0, .cooldown_blocks = 100});
  const auto laggard = key_from_byte(0xD1);  // active, never signaled
  const auto s1 = key_from_byte(0xD2);       // signalers that exit too
  for (const auto* kp : {&laggard, &s1}) {
    OutPoint bond{};
    bond.txid.fill(kp->public_key[0]);
    ASSERT_TRUE(state.validators.register_bond(kp->public_key, bond, 0, BOND_AMOUNT, &err, kp->public_key));
  }
  ASSERT_TRUE(state.validators.request_unbond(exiting.public_key, 8));
  ASSERT_TRUE(state.validators.request_unbond(s1.public_key, 8));
  state.validators.advance_height(9);
  ASSERT_TRUE(state.validators.is_active_for_height(laggard.public_key, 9));
  state.finalized_committee_checkpoints[5].epoch_start_height = 5;
  state.finalized_committee_checkpoints[5].ordered_members = {exiting.public_key, s1.public_key};
  state.committee_epoch_randomness_cache[9] = state.finalized_randomness;

  const auto op_of = [&](const PubKey32& pub) { return consensus::canonical_operator_id(pub, *state.validators.get(pub)); };
  Hash32 id{};
  id.fill(0x47);
  consensus::UpgradeRecord rec;
  rec.state = consensus::UpgradeState::Active;
  rec.activation_height = 5;
  rec.signalers = {op_of(exiting.public_key), op_of(s1.public_key)};
  state.upgrade_records[id] = rec;

  storage::FinalizedCommitteeCheckpoint cp;
  const bool ok = consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 9, &cp, &err);
  if (!ok) throw std::runtime_error("derivation failed closed: " + err);
  ASSERT_TRUE(std::find(cp.ordered_members.begin(), cp.ordered_members.end(), laggard.public_key) !=
              cp.ordered_members.end());
  auto old_rules = state;
  old_rules.upgrade_records.clear();
  storage::FinalizedCommitteeCheckpoint old_cp;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, old_rules, 9, &old_cp, &err));
  ASSERT_TRUE(consensus::canonical_checkpoints_equal(cp, old_cp));
  storage::FinalizedCommitteeCheckpoint no_error_cp;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 9, &no_error_cp, nullptr));
  ASSERT_TRUE(consensus::canonical_checkpoints_equal(cp, no_error_cp));
  ASSERT_TRUE(consensus::validate_next_epoch_checkpoint_from_state(cfg, state, 9, cp, &err));

  // One signaler still bonded (suspended): a signaler is seated (the empty-active-set escape or A2), and
  // the last resort is not used.
  const auto s2 = key_from_byte(0xD3);
  OutPoint bond{};
  bond.txid.fill(s2.public_key[0]);
  ASSERT_TRUE(state.validators.register_bond(s2.public_key, bond, 0, BOND_AMOUNT, &err, s2.public_key));
  auto info = *state.validators.get(s2.public_key);
  info.status = consensus::ValidatorStatus::SUSPENDED;
  state.validators.upsert(s2.public_key, info);
  auto laggard_info = *state.validators.get(laggard.public_key);
  laggard_info.status = consensus::ValidatorStatus::SUSPENDED;
  state.validators.upsert(laggard.public_key, laggard_info);
  state.upgrade_records[id].signalers.insert(op_of(s2.public_key));
  storage::FinalizedCommitteeCheckpoint a2_cp;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 9, &a2_cp, &err));
  ASSERT_TRUE(!a2_cp.ordered_members.empty());
  for (const auto& m : a2_cp.ordered_members) ASSERT_TRUE(state.upgrade_records[id].signalers.count(op_of(m)) == 1);
}

// decision 8a (SIGNALED_ACTIVATION §3.3): at the epoch end before an activation, a locked-in upgrade whose
// signalers among the then-active operators fell below the operator threshold is removed, so it does not
// activate and the old rules continue. Only records activating at that boundary are checked.
TEST(test_locked_in_upgrade_without_support_at_its_activation_boundary_is_cancelled) {
  consensus::ValidatorRegistry validators;
  validators.set_rules(consensus::ValidatorRules{.min_bond = BOND_AMOUNT, .warmup_blocks = 0, .cooldown_blocks = 100});
  std::vector<crypto::KeyPair> ops;
  std::string err;
  for (std::uint8_t b : {0xE1, 0xE2, 0xE3}) {
    ops.push_back(key_from_byte(b));
    OutPoint bond{};
    bond.txid.fill(b);
    ASSERT_TRUE(validators.register_bond(ops.back().public_key, bond, 0, BOND_AMOUNT, &err, ops.back().public_key));
  }
  validators.advance_height(9);
  const auto op_of = [&](const crypto::KeyPair& kp) {
    return consensus::canonical_operator_id(kp.public_key, *validators.get(kp.public_key));
  };
  const auto locked = [&](std::uint64_t activation, std::set<PubKey32> signalers) {
    consensus::UpgradeRecord rec;
    rec.state = consensus::UpgradeState::LockedIn;
    rec.activation_height = activation;
    rec.signalers = std::move(signalers);
    return rec;
  };
  Hash32 kept{}, cancelled{}, later{}, active{};
  kept.fill(1);
  cancelled.fill(2);
  later.fill(3);
  active.fill(4);
  consensus::UpgradeRecords records;
  records[kept] = locked(9, {op_of(ops[0]), op_of(ops[1])});  // 2 of 3 = threshold
  records[cancelled] = locked(9, {op_of(ops[0])});             // 1 of 3
  records[later] = locked(13, {op_of(ops[0])});                // activates at a later boundary
  records[active] = locked(5, {op_of(ops[0])});
  records[active].state = consensus::UpgradeState::Active;
  consensus::cancel_unsupported_upgrade_activations(validators, 9, &records);
  ASSERT_TRUE(records.count(kept) == 1);
  ASSERT_TRUE(records.count(cancelled) == 0);
  ASSERT_TRUE(records.count(later) == 1);
  ASSERT_TRUE(records.count(active) == 1);

  // Support lost by exits: the signalers left, the active set shrank, and 1 of 2 is below the threshold.
  ASSERT_TRUE(validators.request_unbond(ops[1].public_key, 9));
  validators.advance_height(10);
  consensus::UpgradeRecords lost{{kept, locked(13, {op_of(ops[0]), op_of(ops[1])})}};
  consensus::cancel_unsupported_upgrade_activations(validators, 13, &lost);
  ASSERT_EQ(consensus::upgrade_operator_threshold(2), 2u);
  ASSERT_TRUE(lost.empty());
}

// A2 (signaled activation, pre-release; fixed; formal/signaled_activation.tla NoExclusionHalt): at an
// activation boundary where every signaler is suspended (not a candidate) and the signalers of the
// last 2 committees have exited, emergency recovery finds only non-signalers and skips them, so the
// derivation fails closed for good: no later signal can be included. The old rule would have recovered.
// Required: a committee of signalers that did not exit (suspended or not), not a fail-closed halt.
TEST(test_activation_boundary_recovers_suspended_signalers_instead_of_failing_closed) {
  const auto cfg = live_activation_cfg();  // 4-block epochs
  const auto exiting = key_from_byte(90);  // genesis validator, a signaler that exits
  consensus::CanonicalGenesisState genesis;
  genesis.genesis_artifact_id = zero_hash();
  genesis.initial_validators.push_back(exiting.public_key);
  genesis.initial_validator_bls_keys.push_back(test::test_bls_pubkey(exiting));
  consensus::CanonicalDerivedState state;
  std::string err;
  ASSERT_TRUE(consensus::build_genesis_canonical_state(cfg, genesis, &state, &err));
  state.finalized_height = 8;
  state.validators.set_rules(consensus::ValidatorRules{.min_bond = BOND_AMOUNT, .warmup_blocks = 0, .cooldown_blocks = 100});
  const auto laggard = key_from_byte(0xD1);  // active, never signaled
  const auto s1 = key_from_byte(0xD2);       // signalers, suspended
  const auto s2 = key_from_byte(0xD3);
  for (const auto* kp : {&laggard, &s1, &s2}) {
    OutPoint bond{};
    bond.txid.fill(kp->public_key[0]);
    ASSERT_TRUE(state.validators.register_bond(kp->public_key, bond, 0, BOND_AMOUNT, &err, kp->public_key));
  }
  for (const auto* kp : {&s1, &s2}) {
    auto info = *state.validators.get(kp->public_key);
    info.status = consensus::ValidatorStatus::SUSPENDED;
    state.validators.upsert(kp->public_key, info);
  }
  ASSERT_TRUE(state.validators.request_unbond(exiting.public_key, 8));
  state.validators.advance_height(9);
  ASSERT_TRUE(state.validators.is_active_for_height(laggard.public_key, 9));

  // The last 2 committees: the exiting signaler and the laggard.
  state.finalized_committee_checkpoints[5].epoch_start_height = 5;
  state.finalized_committee_checkpoints[5].ordered_members = {exiting.public_key, laggard.public_key};
  state.committee_epoch_randomness_cache[9] = state.finalized_randomness;

  const auto op_of = [&](const PubKey32& pub) { return consensus::canonical_operator_id(pub, *state.validators.get(pub)); };
  Hash32 id{};
  id.fill(0x46);
  consensus::UpgradeRecord rec;
  rec.state = consensus::UpgradeState::Active;
  rec.activation_height = 9;
  rec.signalers = {op_of(exiting.public_key), op_of(s1.public_key), op_of(s2.public_key)};
  state.upgrade_records[id] = rec;

  storage::FinalizedCommitteeCheckpoint cp;
  const bool ok = consensus::derive_next_epoch_checkpoint_from_state(cfg, state, 9, &cp, &err);
  if (!ok) throw std::runtime_error("derivation failed closed: " + err);
  ASSERT_TRUE(!cp.ordered_members.empty());
  for (const auto& m : cp.ordered_members) ASSERT_TRUE(rec.signalers.count(op_of(m)) == 1);
  // Without the upgrade the laggard is recovered: the old rule completes this derivation.
  auto old_rules = state;
  old_rules.upgrade_records.clear();
  storage::FinalizedCommitteeCheckpoint old_cp;
  ASSERT_TRUE(consensus::derive_next_epoch_checkpoint_from_state(cfg, old_rules, 9, &old_cp, &err));
}
