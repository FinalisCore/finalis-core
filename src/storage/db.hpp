// SPDX-License-Identifier: MIT

#pragma once

#include <atomic>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

#include "consensus/availability_retention.hpp"
#include "consensus/epoch_committee.hpp"
#include "consensus/epoch_tickets.hpp"
#include "consensus/upgrade_activation.hpp"
#include "consensus/validator_registry.hpp"
#include "utxo/validate.hpp"
#include "utxo/tx.hpp"

namespace finalis::storage {

struct TipState {
  std::uint64_t height{0};
  Hash32 hash{};
};

enum class SlashingRecordKind : std::uint8_t {
  VOTE_EQUIVOCATION = 1,
  PROPOSER_EQUIVOCATION = 2,
  ONCHAIN_SLASH = 3,
  PREVOTE_EQUIVOCATION = 4,
};

struct SlashingRecord {
  Hash32 record_id{};
  SlashingRecordKind kind{SlashingRecordKind::ONCHAIN_SLASH};
  PubKey32 validator_pubkey{};
  std::uint64_t height{0};
  std::uint32_t round{0};
  std::uint64_t observed_height{0};
  Hash32 object_a{};
  Hash32 object_b{};
  Hash32 txid{};
};

struct IngressEquivocationEvidence {
  Hash32 evidence_id{};
  std::uint64_t epoch{0};
  std::uint32_t lane{0};
  std::uint64_t seq{0};
  Hash32 first_cert_hash{};
  Hash32 second_cert_hash{};
  Hash32 first_txid{};
  Hash32 second_txid{};
  Hash32 first_tx_hash{};
  Hash32 second_tx_hash{};
};

enum class FinalizedCommitteeDerivationMode : std::uint8_t {
  NORMAL = 0,
  FALLBACK = 1,
};

enum class FinalizedCommitteeFallbackReason : std::uint8_t {
  NONE = 0,
  INSUFFICIENT_ELIGIBLE_OPERATORS = 1,
  HYSTERESIS_RECOVERY_PENDING = 2,
  // No candidate survived the normal/fallback filters; the committee was taken from recent
  // prior committees (consensus::emergency_fallback_committee_members). Operator-visible alarm.
  EMERGENCY_PRIOR_COMMITTEE = 3,
};

struct FinalizedCommitteeCheckpoint {
  std::uint64_t epoch_start_height{0};
  Hash32 epoch_seed{};
  std::uint8_t ticket_difficulty_bits{consensus::DEFAULT_TICKET_DIFFICULTY_BITS};
  FinalizedCommitteeDerivationMode derivation_mode{FinalizedCommitteeDerivationMode::NORMAL};
  FinalizedCommitteeFallbackReason fallback_reason{FinalizedCommitteeFallbackReason::NONE};
  std::uint64_t availability_eligible_operator_count{0};
  std::uint64_t availability_min_eligible_operators{0};
  std::uint64_t adaptive_target_committee_size{0};
  std::uint64_t adaptive_min_eligible{0};
  std::uint64_t adaptive_min_bond{0};
  std::uint64_t qualified_depth{0};
  std::uint32_t target_expand_streak{0};
  std::uint32_t target_contract_streak{0};
  std::vector<PubKey32> ordered_members;
  std::vector<PubKey32> ordered_operator_ids;
  std::vector<std::uint64_t> ordered_base_weights;
  std::vector<std::uint32_t> ordered_ticket_bonus_bps;
  std::vector<std::uint64_t> ordered_final_weights;
  std::vector<Hash32> ordered_ticket_hashes;
  std::vector<std::uint64_t> ordered_ticket_nonces;
  // Each member's BLS time-signature key (ValidatorInfo::bls_pubkey), parallel to ordered_members:
  // the key set V that time signatures of this epoch aggregate over and TxTimed encrypts to.
  std::vector<crypto::BlsPublicKey> ordered_bls_keys;
};

struct EpochRewardSettlementState {
  std::uint64_t epoch_start_height{0};
  std::uint64_t total_reward_units{0};
  std::uint64_t fee_pool_units{0};
  std::uint64_t reserve_accrual_units{0};
  std::uint64_t reserve_subsidy_units{0};
  std::uint64_t recycled_units{0};  // burned in this epoch's blocks; returns to the reserve at settlement
  bool settled{false};
  std::map<PubKey32, std::uint64_t> reward_score_units;
  std::map<PubKey32, std::uint64_t> expected_participation_units;
  std::map<PubKey32, std::uint64_t> observed_participation_units;
  std::map<PubKey32, std::uint64_t> onboarding_score_units;
};

struct EpochCommitteeFreezeMarker {
  std::uint64_t epoch{0};
  Hash32 challenge_anchor{};
  std::uint64_t member_count{0};
};

struct NodeRuntimeStatusSnapshot {
  bool chain_id_ok{true};
  bool db_open{true};
  std::uint64_t local_finalized_height{0};
  bool observed_network_height_known{false};
  std::uint64_t observed_network_finalized_height{0};
  std::size_t healthy_peer_count{0};
  std::size_t established_peer_count{0};
  std::size_t inbound_connected{0};
  std::size_t outbound_connected{0};
  std::size_t addrman_size{0};
  std::size_t outbound_target{0};
  bool advertised_endpoint_present{false};
  bool advertised_endpoint_likely_public{false};
  std::string advertised_endpoint;
  bool stun_enabled{false};
  bool stun_last_success{false};
  std::uint64_t stun_last_attempt_unix_ms{0};
  std::uint64_t stun_last_success_unix_ms{0};
  std::string stun_last_server;
  std::string stun_last_error_code;
  std::uint64_t stun_backoff_until_unix_ms{0};
  bool stun_endpoint_change_pending{false};
  std::uint32_t stun_endpoint_change_hits{0};
  std::uint32_t stun_endpoint_change_required_hits{0};
  std::string stun_endpoint_candidate;
  // See inbound_reachability_state (node_internal.hpp). Judged from peers that dialed in, so a
  // reachable node nobody has dialed yet also shows not_seen.
  std::string inbound_reachability;
  std::uint64_t public_inbound_connected{0};
  std::uint64_t last_public_inbound_unix_ms{0};
  // How the node got its announced endpoint and what the router said (finalis-cli reachability turns
  // these into advice, node/reachability_advice.hpp). Errors are the last failure codes, "" after success.
  bool listen_public{false};
  std::uint32_t p2p_port{0};
  std::string advertised_endpoint_source;  // config, pcp, nat-pmp, upnp, ipv6-pinhole, stun, or ""
  std::string router_mapping_protocol;     // pcp or nat-pmp, when the router mapped the port
  std::string router_mapping_endpoint;
  std::string router_mapping_error;
  std::string upnp_mapping_endpoint;
  std::string upnp_mapping_error;
  std::string ipv6_pinhole_endpoint;
  std::string ipv6_pinhole_error;
  // Serving wallets on the P2P port (node_endpoints.cpp): off, validator-not-announcing,
  // waiting-for-inbound, checking, check-failed, announced.
  std::string lightserver_announce_state;
  std::string lightserver_announced_url;
  // Heights at which the node abstains from signing because its consensus safety state was unreadable.
  std::vector<std::uint64_t> abstaining_heights;
  // Quorum diagnosis for the next height. halt_reason is empty while the chain finalizes, otherwise
  // "no_peers", "other_consensus_rules" (some missing signers run different consensus rules: upgrade
  // needed) or "missing_signers". missing_signers_other_rules is a subset of missing_signers.
  std::string consensus_state;
  std::uint64_t committee_size{0};
  std::uint64_t quorum_threshold{0};
  std::uint64_t observed_signers{0};
  std::string halt_reason;
  std::vector<PubKey32> missing_signers;
  std::vector<PubKey32> missing_signers_other_rules;
  std::uint64_t rejected_consensus_rules{0};
  // A locked-in signaled upgrade this binary does not implement (0: none), and its id.
  std::uint64_t upgrade_required_height{0};
  Hash32 upgrade_required_id{};
  std::uint64_t finalized_lag{0};
  bool peer_height_disagreement{false};
  bool next_height_committee_available{false};
  bool next_height_proposer_available{false};
  bool bootstrap_sync_incomplete{false};
  bool registration_ready_preflight{false};
  bool registration_ready{false};
  std::uint32_t readiness_stable_samples{0};
  std::string readiness_blockers_csv;
  std::string readiness_failure_codes_csv;
  std::uint64_t captured_at_unix_ms{0};
  std::uint64_t mempool_tx_count{0};
  std::uint64_t mempool_bytes{0};
  bool mempool_full{false};
  std::optional<std::uint64_t> min_fee_rate_to_enter_when_full_milliunits_per_byte;
  std::uint64_t rejected_full_not_good_enough{0};
  std::uint64_t evicted_for_better_incoming{0};
  std::uint64_t min_relay_fee{0};
  std::uint64_t availability_epoch{0};
  std::uint64_t availability_retained_prefix_count{0};
  std::uint64_t availability_tracked_operator_count{0};
  std::uint64_t availability_eligible_operator_count{0};
  bool availability_below_min_eligible{false};
  std::uint64_t adaptive_target_committee_size{0};
  std::uint64_t adaptive_min_eligible{0};
  std::uint64_t adaptive_min_bond{0};
  std::uint64_t qualified_depth{0};
  std::int64_t adaptive_slack{0};
  std::uint32_t target_expand_streak{0};
  std::uint32_t target_contract_streak{0};
  std::uint8_t availability_checkpoint_derivation_mode{
      static_cast<std::uint8_t>(FinalizedCommitteeDerivationMode::NORMAL)};
  std::uint8_t availability_checkpoint_fallback_reason{
      static_cast<std::uint8_t>(FinalizedCommitteeFallbackReason::NONE)};
  bool availability_fallback_sticky{false};
  std::uint32_t adaptive_fallback_rate_bps{0};
  std::uint32_t adaptive_sticky_fallback_rate_bps{0};
  std::uint32_t adaptive_fallback_window_epochs{0};
  bool adaptive_near_threshold_operation{false};
  bool adaptive_prolonged_expand_buildup{false};
  bool adaptive_prolonged_contract_buildup{false};
  bool adaptive_repeated_sticky_fallback{false};
  bool adaptive_depth_collapse_after_bond_increase{false};
  bool availability_state_rebuild_triggered{false};
  std::string availability_state_rebuild_reason;
  bool availability_local_operator_known{false};
  PubKey32 availability_local_operator_pubkey{};
  std::uint8_t availability_local_operator_status{
      static_cast<std::uint8_t>(availability::AvailabilityOperatorStatus::WARMUP)};
  std::int64_t availability_local_service_score{0};
  std::uint64_t availability_local_warmup_epochs{0};
  std::uint64_t availability_local_successful_audits{0};
  std::uint64_t availability_local_late_audits{0};
  std::uint64_t availability_local_missed_audits{0};
  std::uint64_t availability_local_invalid_audits{0};
  std::uint64_t availability_local_retained_prefix_count{0};
  std::int64_t availability_local_eligibility_score{0};
  std::uint32_t availability_local_seat_budget{0};

  bool operator==(const NodeRuntimeStatusSnapshot&) const = default;
};

struct AdaptiveEpochTelemetry {
  std::uint64_t epoch_start_height{0};
  std::uint64_t derivation_height{0};
  std::uint64_t qualified_depth{0};
  std::uint64_t adaptive_target_committee_size{0};
  std::uint64_t adaptive_min_eligible{0};
  std::uint64_t adaptive_min_bond{0};
  std::int64_t slack{0};
  std::uint32_t target_expand_streak{0};
  std::uint32_t target_contract_streak{0};
  FinalizedCommitteeDerivationMode derivation_mode{FinalizedCommitteeDerivationMode::NORMAL};
  FinalizedCommitteeFallbackReason fallback_reason{FinalizedCommitteeFallbackReason::NONE};
  bool fallback_sticky{false};
  std::uint64_t committee_size_selected{0};
  std::uint64_t eligible_operator_count{0};
};

struct AdaptiveTelemetrySummary {
  std::uint32_t window_epochs{0};
  std::uint32_t sample_count{0};
  std::uint32_t fallback_epochs{0};
  std::uint32_t sticky_fallback_epochs{0};
  std::uint32_t fallback_rate_bps{0};
  std::uint32_t sticky_fallback_rate_bps{0};
  bool near_threshold_operation{false};
  bool prolonged_expand_buildup{false};
  bool prolonged_contract_buildup{false};
  bool repeated_sticky_fallback{false};
  bool depth_collapse_after_bond_increase{false};
};

struct ConsensusStateCommitmentCache {
  std::uint64_t height{0};
  Hash32 hash{};
  Hash32 commitment{};
};

// How a timed envelope settled. body_txid is set when an opened transfer applied.
enum class TimedSettlementOutcome : std::uint8_t { Forfeited = 0, Applied = 1, Revealed = 2, Expired = 3 };
struct TimedSettlementRow {
  Hash32 timed_txid{};
  TimedSettlementOutcome outcome{TimedSettlementOutcome::Forfeited};
  std::optional<Hash32> body_txid;
};

// RocksDB's own text info log (LOG, LOG.old.*) in the DB directory: at most this many files of at
// most kRocksDbMaxInfoLogFileBytes each.
inline constexpr std::size_t kRocksDbKeepInfoLogFiles = 3;
inline constexpr std::size_t kRocksDbMaxInfoLogFileBytes = 4 * 1024 * 1024;

// On-disk format of this database. 2: the tx index stores the location of a finalized record instead
// of a copy of its bytes. No migration: an older database is refused and must be resynced.
inline constexpr std::uint32_t kStorageFormatVersion = 2;

class DB {
 public:
  DB();
  ~DB();

  DB(const DB&) = delete;
  DB& operator=(const DB&) = delete;
  DB(DB&&) noexcept = default;
  DB& operator=(DB&&) noexcept = default;

  // Accumulates Put/Delete ops for one atomic commit via DB::write_batch(),
  // instead of each op hitting the WAL as a separate synchronous call.
  //
  // Holds a non-owning reference to the owning DB so the handful of ops that
  // carry an invariant check (e.g. "don't let a finality certificate be
  // overwritten with a conflicting one") can read *committed* state before
  // staging their write, exactly as the single-op DB::put_X methods do today.
  // Nothing staged here touches storage until write_batch() runs.
  class Batch {
   public:
    explicit Batch(DB& owner);
    ~Batch();
    // Holds a DB& reference member, so it can't be reseated: no copy, no
    // move. Every caller constructs one Batch per commit and passes it
    // around by reference.
    Batch(const Batch&) = delete;
    Batch& operator=(const Batch&) = delete;
    Batch(Batch&&) = delete;
    Batch& operator=(Batch&&) = delete;

    // Generic staging primitives for call sites that already deal in raw
    // keys/values (set_tip, SMT leaves/roots, ad hoc runtime-state keys, ...).
    void put(const std::string& key, const Bytes& value);
    void erase(const std::string& key);

    // Checked: preserves the existing-value conflict check the single-op
    // method performs today. Returns false (without staging anything) if the
    // invariant is violated, matching the current fail-closed behavior.
    bool put_finality_certificate(const FinalityCertificate& cert);
    bool set_height_hash(std::uint64_t height, const Hash32& hash);
    bool put_ingress_record(std::uint64_t seq, const Bytes& record_bytes);
    bool put_frontier_transition(const Hash32& id, const Bytes& transition_bytes);
    bool map_height_to_frontier_transition(std::uint64_t height, const Hash32& id);
    bool set_finalized_frontier_height(std::uint64_t height);

    // Unchecked: thin wrappers reusing the same key/serialization helpers the
    // single-op methods use, so encoding can't drift between the two paths.
    void put_tx_index(const Hash32& txid, std::uint64_t height, std::uint32_t tx_index, const Bytes& tx_bytes);
    // The same index entry for a transaction whose bytes are the finalized record IR:<ingress_seq>: it
    // stores the location only, and get_tx_index reads the bytes from the record.
    void put_tx_index_record(const Hash32& txid, std::uint64_t height, std::uint32_t tx_index, std::uint64_t ingress_seq);
    // A transaction carried by the finalized slice at `height` but rejected by frontier execution.
    // It has no tx index entry: it moved no funds.
    void put_rejected_tx(const Hash32& txid, std::uint64_t height);
    // Height of the transition whose settlement (reward payout) outputs live under this synthetic txid.
    void put_settlement_txid(const Hash32& txid, std::uint64_t height);
    // A reveal body's data, published when the TxTimed `timed_txid` settled at `height`.
    void put_timed_reveal(const Hash32& timed_txid, std::uint64_t height, const Bytes& data);
    void put_timed_settlements(std::uint64_t height, const std::vector<TimedSettlementRow>& rows);
    void add_script_history(const Hash32& scripthash, std::uint64_t height, const Hash32& txid);
    void stage_finalized_ingress_tip(std::uint64_t seq);
    void set_tip(const TipState& tip);
    void put_utxo_v2(const OutPoint& op, const UtxoEntryV2& entry);
    void put_script_utxo(const Hash32& scripthash, const OutPoint& op, const TxOut& out, std::uint64_t height);
    void put_validator(const PubKey32& pub, const consensus::ValidatorInfo& info);
    void put_validator_join_request(const Hash32& request_txid, const ValidatorJoinRequest& req);
    void put_upgrade_record(const Hash32& upgrade_id, const consensus::UpgradeRecord& record);
    void put_epoch_reward_settlement(const EpochRewardSettlementState& state);
    void put_protocol_reserve_balance(std::uint64_t balance_units);
    void put_confidential_pool_value(std::uint64_t value_units);
    void put_base_fee_per_kib(std::uint64_t units);
    void put_finalized_committee_checkpoint(const FinalizedCommitteeCheckpoint& checkpoint);
    void put_node_runtime_status_snapshot(const NodeRuntimeStatusSnapshot& snapshot);
    void put_consensus_state_commitment_cache(const ConsensusStateCommitmentCache& cache);

    bool empty() const;

   private:
    DB& db_;
    struct Impl;
    std::unique_ptr<Impl> impl_;
    friend class DB;
  };

  // Commits every staged op in one atomic rocksdb::DB::Write() call (or
  // applies them to the in-memory fallback store once). Safe to call with an
  // empty batch (no-op, returns true).
  bool write_batch(Batch& batch, bool disable_wal = false);

  // Same as write_batch(), but fsyncs the WAL before returning. Use for state
  // that must survive power loss before a dependent message leaves the process
  // (e.g. a validator's vote lock, which must be durable before the vote is sent).
  // On failure, `error` (if non-null) gets the rocksdb::Status message.
  bool write_batch_durable(Batch& batch, std::string* error = nullptr);

  // Write fence: every later write and flush returns false without reaching the storage engine.
  // Set by fence_writes (node fail-stop) and by the DB itself on the first failed write or flush of
  // any kind: RocksDB 8.9 does not stop writes after an ENOSPC WAL failure (it auto-recovers), and
  // a later write can reach the failed WAL writer, which aborts an assertion-enabled build
  // (KNOWN_DEFECTS.md E1) and returns an error otherwise. So after one failure nothing more is
  // written in this process, whatever the error and whatever the caller. Never lifted; reopening is
  // a restart. Safe from any thread.
  void fence_writes(const std::string& reason = "fenced-by-caller");
  bool writes_fenced() const { return write_fence_->fenced.load(std::memory_order_acquire); }
  // The first failure (or fence_writes reason), "" while not fenced.
  std::string write_fence_reason() const;

  // On failure, if `error` is non-null it's populated with the underlying
  // rocksdb::Status's message (lock held by another process, IO error, disk
  // full, permission denied, corruption, ...) -- distinguishable detail that
  // a bare `false` return can't carry. Optional and defaulted so none of the
  // existing call sites across the codebase need to change.
  bool open(const std::string& path, std::string* error = nullptr);
  // The last open failed because the database is from another storage format: an operator must resync.
  bool needs_resync() const { return needs_resync_; }
  bool open_readonly(const std::string& path, std::string* error = nullptr);
  // Read-only follower of a DB another process has open for writing. Reads see the state as of
  // the last catch_up_with_primary(); `secondary_path` holds the follower's own info log.
  bool open_secondary(const std::string& path, const std::string& secondary_path, std::string* error = nullptr);
  bool catch_up_with_primary();
  bool flush();
  void close();

  bool put(const std::string& key, const Bytes& value);
  bool put_many(const std::vector<std::pair<std::string, Bytes>>& entries, bool disable_wal = false);
  bool set_bootstrap_ingest_mode(bool enabled);
  std::optional<Bytes> get(const std::string& key) const;
  bool erase(const std::string& key);
  std::map<std::string, Bytes> scan_prefix(const std::string& prefix) const;

  bool set_tip(const TipState& tip);
  std::optional<TipState> get_tip() const;

  // Certificates are indexed both by finalized height and finalized artifact hash.
  // The height index is the primary live lookup path for finalized certificates.
  bool put_finality_certificate(const FinalityCertificate& cert);
  std::optional<FinalityCertificate> get_finality_certificate_by_height(std::uint64_t height) const;
  // Serialized consensus::CommitteeHandoff (light-client proof of that epoch's committee).
  std::optional<Bytes> get_committee_handoff(std::uint64_t next_epoch_start) const;

  bool set_height_hash(std::uint64_t height, const Hash32& hash);
  std::optional<Hash32> get_height_hash(std::uint64_t height) const;

  bool put_utxo(const OutPoint& op, const TxOut& out);
  bool put_utxo_v2(const OutPoint& op, const UtxoEntryV2& entry);
  bool erase_utxo(const OutPoint& op);
  std::optional<TxOut> get_utxo(const OutPoint& op) const;
  std::optional<UtxoEntryV2> get_utxo_v2(const OutPoint& op) const;
  // Transparent outputs only; confidential outputs are skipped. Use load_utxos_v2() for anything that
  // validates or spends, or a TxV2 spending a confidential coin looks like a missing input.
  std::map<OutPoint, UtxoEntry> load_transparent_utxos() const;
  std::map<OutPoint, UtxoEntryV2> load_utxos_v2() const;

  bool put_validator(const PubKey32& pub, const consensus::ValidatorInfo& info);
  std::map<PubKey32, consensus::ValidatorInfo> load_validators() const;
  bool put_validator_join_request(const Hash32& request_txid, const ValidatorJoinRequest& req);
  std::map<Hash32, ValidatorJoinRequest> load_validator_join_requests() const;
  // UPG:<upgrade id hex> rows (signaled activation).
  consensus::UpgradeRecords load_upgrade_records() const;
  bool put_slashing_record(const SlashingRecord& rec);
  std::map<Hash32, SlashingRecord> load_slashing_records() const;
  bool put_ingress_equivocation_evidence(const IngressEquivocationEvidence& rec);
  std::optional<IngressEquivocationEvidence> get_ingress_equivocation_evidence(std::uint64_t epoch, std::uint32_t lane,
                                                                               std::uint64_t seq) const;
  std::map<Hash32, IngressEquivocationEvidence> load_ingress_equivocation_evidence() const;
  bool put_finalized_committee_checkpoint(const FinalizedCommitteeCheckpoint& checkpoint);
  std::optional<FinalizedCommitteeCheckpoint> get_finalized_committee_checkpoint(std::uint64_t epoch_start_height) const;
  std::map<std::uint64_t, FinalizedCommitteeCheckpoint> load_finalized_committee_checkpoints() const;
  bool put_epoch_reward_settlement(const EpochRewardSettlementState& state);
  std::optional<EpochRewardSettlementState> get_epoch_reward_settlement(std::uint64_t epoch_start_height) const;
  std::map<std::uint64_t, EpochRewardSettlementState> load_epoch_reward_settlements() const;
  bool put_protocol_reserve_balance(std::uint64_t balance_units);
  std::optional<std::uint64_t> get_protocol_reserve_balance() const;
  std::optional<std::uint64_t> get_confidential_pool_value() const;
  std::optional<std::uint64_t> get_base_fee_per_kib() const;
  bool put_epoch_ticket(const consensus::EpochTicket& ticket);
  std::vector<consensus::EpochTicket> load_epoch_tickets(std::uint64_t epoch) const;
  std::vector<std::uint64_t> load_epoch_ticket_epochs() const;
  bool put_best_epoch_ticket(const consensus::EpochBestTicket& ticket);
  std::map<PubKey32, consensus::EpochBestTicket> load_best_epoch_tickets(std::uint64_t epoch) const;
  bool clear_best_epoch_tickets(std::uint64_t epoch);
  bool put_epoch_committee_snapshot(const consensus::EpochCommitteeSnapshot& snapshot);
  std::optional<consensus::EpochCommitteeSnapshot> get_epoch_committee_snapshot(std::uint64_t epoch) const;
  std::map<std::uint64_t, consensus::EpochCommitteeSnapshot> load_epoch_committee_snapshots() const;
  bool put_epoch_committee_freeze_marker(const EpochCommitteeFreezeMarker& marker);
  std::optional<EpochCommitteeFreezeMarker> get_epoch_committee_freeze_marker(std::uint64_t epoch) const;
  std::map<std::uint64_t, EpochCommitteeFreezeMarker> load_epoch_committee_freeze_markers() const;
  bool put_node_runtime_status_snapshot(const NodeRuntimeStatusSnapshot& snapshot);
  std::optional<NodeRuntimeStatusSnapshot> get_node_runtime_status_snapshot() const;
  bool put_adaptive_epoch_telemetry(const AdaptiveEpochTelemetry& telemetry);
  std::optional<AdaptiveEpochTelemetry> get_adaptive_epoch_telemetry(std::uint64_t epoch_start_height) const;
  std::map<std::uint64_t, AdaptiveEpochTelemetry> load_adaptive_epoch_telemetry() const;
  bool put_availability_persistent_state(const availability::AvailabilityPersistentState& state);
  std::optional<availability::AvailabilityPersistentState> get_availability_persistent_state() const;
  bool put_consensus_state_commitment_cache(const ConsensusStateCommitmentCache& cache);
  std::optional<ConsensusStateCommitmentCache> get_consensus_state_commitment_cache() const;
  bool put_validator_onboarding_record(const PubKey32& pub, const Bytes& value);
  std::optional<Bytes> get_validator_onboarding_record(const PubKey32& pub) const;
  std::map<PubKey32, Bytes> load_validator_onboarding_records() const;
  bool erase_validator_onboarding_record(const PubKey32& pub);

  struct TxLocation {
    std::uint64_t height{0};
    std::uint32_t tx_index{0};
    Bytes tx_bytes;
  };
  bool put_tx_index(const Hash32& txid, std::uint64_t height, std::uint32_t tx_index, const Bytes& tx_bytes);
  std::optional<TxLocation> get_tx_index(const Hash32& txid) const;
  // Height of the finalized slice that carried and rejected `txid`, if any.
  std::optional<std::uint64_t> get_rejected_tx_height(const Hash32& txid) const;
  // Height of the transition that paid settlement outputs under `txid`, if any.
  std::optional<std::uint64_t> get_settlement_height(const Hash32& txid) const;
  struct TimedRevealLocation {
    std::uint64_t height{0};
    Bytes data;
  };
  // The data a TxTimed's reveal body published, and the height it settled at, if any.
  std::optional<TimedRevealLocation> get_timed_reveal(const Hash32& timed_txid) const;
  // A block's timed settlements, for readers only: not committed, not read by execution.
  std::vector<TimedSettlementRow> get_timed_settlements(std::uint64_t height) const;
  std::optional<std::uint64_t> get_timed_settlement_height(const Hash32& timed_txid) const;

  bool put_ingress_record(std::uint64_t seq, const Bytes& record_bytes);
  std::optional<Bytes> get_ingress_record(std::uint64_t seq) const;
  std::vector<Bytes> load_ingress_slice(std::uint64_t from_exclusive, std::uint64_t to_inclusive) const;
  bool ingress_slice_matches(std::uint64_t from_exclusive, const std::vector<Bytes>& ordered_records) const;
  bool set_finalized_ingress_tip(std::uint64_t seq);
  bool force_set_finalized_ingress_tip(std::uint64_t seq);
  std::optional<std::uint64_t> get_finalized_ingress_tip() const;
  bool put_ingress_certificate(std::uint32_t lane, std::uint64_t seq, const Bytes& cert_bytes);
  // One appended ingress record: its payload, certificate and the lane's new tip in a single atomic
  // write. Written separately, a crash between them leaves a certificate above the lane tip. The
  // certificate may already be stored (such an orphan, being repaired); it must then be identical.
  bool append_ingress_record_atomic(const Bytes& cert_bytes, const Bytes& tx_bytes, const LaneState& next_state);
  std::optional<Bytes> get_ingress_certificate(std::uint32_t lane, std::uint64_t seq) const;
  bool put_ingress_bytes(const Hash32& txid, const Bytes& tx_bytes);
  std::optional<Bytes> get_ingress_bytes(const Hash32& txid) const;
  bool put_lane_state(std::uint32_t lane, const LaneState& state);
  std::optional<LaneState> get_lane_state(std::uint32_t lane) const;
  // Drops the lane's unfinalized records above `keep_through_seq` (certificates and payloads) and
  // sets the lane state to `restored`. For records that can never be finalized (stale epoch).
  // Appends the dropped txids to `dropped_txids` when given.
  bool truncate_ingress_lane(std::uint32_t lane, std::uint64_t keep_through_seq, const LaneState& restored,
                             std::vector<Hash32>* dropped_txids = nullptr);
  std::vector<Bytes> load_ingress_lane_range(std::uint32_t lane, std::uint64_t from_seq, std::uint64_t to_seq) const;
  bool put_frontier_transition(const Hash32& id, const Bytes& transition_bytes);
  std::optional<Bytes> get_frontier_transition(const Hash32& id) const;
  bool set_finalized_frontier_height(std::uint64_t height);
  std::optional<std::uint64_t> get_finalized_frontier_height() const;
  bool map_height_to_frontier_transition(std::uint64_t height, const Hash32& id);
  std::optional<Hash32> get_frontier_transition_by_height(std::uint64_t height) const;

  struct ScriptUtxoEntry {
    OutPoint outpoint;
    std::uint64_t value{0};
    Bytes script_pubkey;
    std::uint64_t height{0};
  };
  bool put_script_utxo(const Hash32& scripthash, const OutPoint& op, const TxOut& out, std::uint64_t height);
  bool erase_script_utxo(const Hash32& scripthash, const OutPoint& op);
  std::vector<ScriptUtxoEntry> get_script_utxos(const Hash32& scripthash) const;

  struct ScriptHistoryEntry {
    Hash32 txid{};
    std::uint64_t height{0};
  };
  bool add_script_history(const Hash32& scripthash, std::uint64_t height, const Hash32& txid);
  std::vector<ScriptHistoryEntry> get_script_history(const Hash32& scripthash) const;

 private:
  // After an open: a database with chain data but no format record, or another format, is refused
  // (resync). A new database records the current format when `may_write`.
  bool check_storage_format(bool may_write, std::string* error);
  bool needs_resync_{false};

  std::string path_;
  bool readonly_{false};
  bool secondary_{false};
  // Heap-held so DB stays movable.
  struct WriteFence {
    std::atomic<bool> fenced{false};
    mutable std::mutex mu;
    std::string reason;  // under mu
  };
  std::unique_ptr<WriteFence> write_fence_ = std::make_unique<WriteFence>();
  // Fences writes with `reason` (if not fenced yet) and returns false, for `return fail_write(...)`.
  bool fail_write(const std::string& reason);

#ifdef SC_HAS_ROCKSDB
  class RocksImpl;
  std::unique_ptr<RocksImpl> rocks_;
#else
  std::map<std::string, Bytes> mem_;
  bool flush_file() const;
  bool load_file();
#endif
};

std::string key_height(std::uint64_t height);
std::string key_height_prefix();
std::string key_tip();
std::string key_upgrade_record(const Hash32& upgrade_id);
std::string key_upgrade_record_prefix();
std::string key_genesis_hash();
std::string key_storage_format();
std::string key_txidx(const Hash32& txid);
std::string key_genesis_artifact();
std::string key_genesis_json();
std::string key_root_index(const std::string& kind, std::uint64_t height);
std::string key_root_index_prefix();
std::string key_finality_certificate_height(std::uint64_t height);
std::string key_finality_certificate_height_prefix();
// consensus::CommitteeHandoff proving the checkpoint of the epoch starting at `next_epoch_start`.
std::string key_committee_handoff(std::uint64_t next_epoch_start);
std::string key_committee_handoff_prefix();
// Public lightserver endpoints the node learned (p2p/endpoints.hpp), and its own announcement; written
// by the node for its lightserver to serve. Not consensus state.
std::string key_lightserver_endpoint(const PubKey32& pubkey);
std::string key_lightserver_endpoint_prefix();
std::string key_own_lightserver_endpoint();
std::string key_ingress_record_prefix();
std::string key_finalized_ingress_tip();
std::string key_ingress_certificate_prefix();
std::string key_ingress_bytes_prefix();
std::string key_ingress_bytes(const Hash32& txid);
std::string key_frontier_transition(const Hash32& id);
std::string key_frontier_transition_prefix();
std::string key_finalized_frontier_height();
std::string key_frontier_height(std::uint64_t height);
std::string key_frontier_height_prefix();
std::string key_smt_leaf_prefix(const std::string& tree_id);
std::string key_smt_leaf(const std::string& tree_id, const Hash32& key);
std::string key_smt_root_prefix(const std::string& tree_id);
std::string key_smt_root(const std::string& tree_id, std::uint64_t height);
// Leaves of the UTXO commitment tree that changed at `height` (see encode_smt_delta), so readers can
// keep an in-memory tree current without rescanning every leaf.
std::string key_smt_delta(const std::string& tree_id, std::uint64_t height);
std::string key_script_utxo_prefix(const Hash32& scripthash);
std::string key_script_utxo(const Hash32& scripthash, const OutPoint& op);
std::string key_script_history_prefix(const Hash32& scripthash);
std::string key_script_history(const Hash32& scripthash, std::uint64_t height, const Hash32& txid);
std::string key_utxo_prefix();
std::string key_utxo(const OutPoint& op);
std::string key_validator_prefix();
std::string key_validator(const PubKey32& pub);
std::string key_txidx_prefix();
std::string key_timed_reveal_prefix();
std::string key_timed_settlements(std::uint64_t height);
std::string key_timed_settlement_height(const Hash32& timed_txid);
std::string key_lane_state_prefix();
std::string key_ingress_equivocation_prefix();
std::string key_node_runtime_status_snapshot();
std::string key_availability_persistent_state();
std::string key_consensus_state_commitment_cache();
std::string key_protocol_reserve_balance();
std::string key_confidential_pool_value();
std::string key_base_fee_per_kib();
std::string key_adaptive_epoch_telemetry_prefix();
std::string key_validator_onboarding(const PubKey32& pub);
AdaptiveTelemetrySummary summarize_adaptive_epoch_telemetry(
    const std::map<std::uint64_t, AdaptiveEpochTelemetry>& telemetry_by_epoch, std::size_t window_epochs = 16);

}  // namespace finalis::storage
