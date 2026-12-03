// SPDX-License-Identifier: MIT

// Helpers and constants shared by the src/node/ translation units. Internal to the node
// runtime: not part of the public node.hpp API. See docs/NODE_CPP_DECOMPOSITION.md.

#pragma once

#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "consensus/ingress.hpp"
#include "consensus/light_client.hpp"
#include "node.hpp"

namespace finalis::node::detail {

// A validator rejected for different consensus rules counts as "on other rules" for this long.
inline constexpr std::uint64_t kOtherRulesSeenWindowMs = 10ULL * 60ULL * 1000ULL;

// present: committee members whose vote for the next height/round was seen (self included).
QuorumDiagnosis diagnose_quorum(const std::string& state, std::size_t peers, const std::vector<PubKey32>& committee,
                                std::size_t quorum, const std::set<PubKey32>& present,
                                const std::map<PubKey32, std::uint64_t>& other_rules_seen_ms, std::uint64_t now_ms);
// One operator-readable line; empty when the chain is not blocked.
std::string quorum_blocked_log_line(std::uint64_t height, const QuorumDiagnosis& d);
// Waiting for quorum is the normal state between blocks. A wait is worth a log line only once the next
// block is overdue: more than the minimum block interval plus one round timeout since the last
// finalization.
bool quorum_wait_is_overdue(std::uint64_t now_ms, std::uint64_t last_finalized_progress_ms,
                            std::uint64_t min_block_interval_ms, std::uint64_t round_timeout_ms);
// Starts every submission refusal. It is no verdict on the transaction, which the node may already hold.
inline constexpr const char* kSubmissionRefusedPrefix = p2p::kSubmissionRefusedPrefix;
// What a node knows about itself when a wallet submits a transaction (SUBMIT_TX).
struct SubmissionState {
  bool upgrade_required{false};    // a required upgrade has stopped this node from signing the next height
  bool needs_peers{false};         // the next height's committee has another member
  std::size_t network_peers{0};    // established peers that are not lightservers
  std::uint64_t finalized_height{0};
  std::uint64_t finalized_timestamp{0};
  std::uint64_t now_unix{0};
  std::uint64_t max_tip_age_s{0};
};
// Why this node cannot put a submitted transaction on the chain, or empty. It uses only the node's own
// state: a peer's claim to run other rules is unproven, so it could switch off honest nodes.
std::string submission_refusal(const SubmissionState& state);
// Oldest tip a node may have and still take submissions: ten minutes or three block intervals.
std::uint64_t max_submission_tip_age_s(const NetworkConfig& network);
// Whether a leader whose wall clock reads `now_unix` may propose the child of `parent`, in any round
// (a timeout certificate lets it skip the block interval timer, never this).
bool proposal_clock_ready(const NetworkConfig& network, const consensus::CanonicalDerivedState& parent,
                          std::uint64_t now_unix);
// The lightserver child's network arguments: it must advertise this node's rules fingerprint, or the node
// refuses its relay connection.
std::vector<std::string> lightserver_network_args(const NetworkConfig& network);
// Records a locked-in upgrade this binary does not implement; from its activation height on it is the
// halt reason, whatever else the quorum shows (SIGNALED_ACTIVATION §3.6).
void apply_upgrade_required(std::uint64_t next_height, const Hash32& id, std::uint64_t activation_height,
                            QuorumDiagnosis* d);
// "UPGRADE REQUIRED ..." while d records one, logged every summary; empty otherwise.
std::string upgrade_required_log_line(std::uint64_t next_height, const QuorumDiagnosis& d);

// --- Constants ---
inline constexpr std::uint32_t kFixedValidationRulesVersion = consensus::kValidationRulesVersion;
inline constexpr std::size_t kMaxIngressRangeRequestRecords = 1024;
inline constexpr std::size_t kMaxIngressRangeResponseRecords = 1024;
inline constexpr std::size_t kMaxIngressRangeResponseBytes = 512 * 1024;
inline constexpr std::uint64_t kFinalizedTipFreshnessFloorMs = 15'000;
inline constexpr const char* kSmtTreeUtxo = "utxo";
inline constexpr const char* kSmtTreeValidators = "validators";
inline constexpr const char* kValidatorJoinWindowStartKey = "PVAL:JOIN_WINDOW_START";
inline constexpr const char* kValidatorJoinWindowCountKey = "PVAL:JOIN_WINDOW_COUNT";
inline constexpr const char* kValidatorLivenessWindowStartKey = "PVAL:LIVENESS_WINDOW_START";
inline constexpr const char* kFinalizedRandomnessKey = "PRAND:FINALIZED";
inline constexpr const char* kConsensusSafetyStatePrefix = "CSAFE:";
// Full FrontierProposal behind the local vote lock at a height, written in the same durable batch
// as the lock so a restarted node can still re-propose / re-vote its locked payload.
inline constexpr const char* kConsensusLockedProposalPrefix = "CSLP:";
// Confidential supply-audit ledger at the finalized tip (consensus::serialize_confidential_supply_ledger).
inline constexpr const char* kConfidentialSupplyLedgerKey = "CSUPPLY:LEDGER";
// Second copy of each CSAFE: row, written in the same atomic batch with a differently keyed
// checksum. Load falls back to it when the primary is unreadable.
inline constexpr const char* kConsensusSafetyMirrorPrefix = "CSAFE_MIRROR:";
// Raw bytes of a safety-state row that could not be read at startup. While present above the
// finalized height, the node abstains from signing anything at that height.
inline constexpr const char* kConsensusSafetyQuarantinePrefix = "CSAFE_QUARANTINE:";
// Highest height that ever had a safety-state row (u64le), raised in the batch of every row write. A
// height in (finalized, highwater] with no row at startup lost its vote history (both rows gone): the
// node abstains there instead of voting freely (G1).
inline constexpr const char* kConsensusSafetyHighwaterKey = "CSAFE_HIGHWATER";
// Marker stored as the quarantined bytes of a height whose rows were missing below the highwater.
inline constexpr const char* kConsensusSafetyMissingMarker = "CSAFE-MISSING";

// --- In-process local bus (disable_p2p mode); defined in node_internal.cpp ---
extern std::mutex g_local_bus_mu;
extern std::vector<Node*> g_local_bus_nodes;

struct StateRoots {
  Hash32 utxo_root{};
  Hash32 validators_root{};
};

// --- Trivial inline helpers ---
inline bool deferred_exit_fork_active(const NetworkConfig& network, std::uint64_t height) {
  return height >= network.deferred_exit_activation_height;
}

inline bool zero_outpoint(const OutPoint& op) { return op.txid == zero_hash() && op.index == 0; }

// --- Helpers (defined in node_internal.cpp) ---
std::string short_pub_hex(const PubKey32& pub);
std::string short_hash_hex(const Hash32& h);
const char* msg_type_name(std::uint16_t msg_type);
const char* availability_status_name(availability::AvailabilityOperatorStatus status);
const char* checkpoint_derivation_mode_name(storage::FinalizedCommitteeDerivationMode mode);
const char* checkpoint_fallback_reason_name(storage::FinalizedCommitteeFallbackReason reason);
std::size_t ingress_record_wire_size(const p2p::IngressRecordMsg& record);
std::size_t ingress_range_wire_size(const p2p::IngressRangeMsg& msg);
bool load_certified_ingress_record_from_db(const storage::DB& db, std::uint32_t lane, std::uint64_t seq,
                                           consensus::CertifiedIngressRecord* out, std::string* error);
std::vector<std::string> parse_endpoint_list(const std::string& raw);
bool is_local_only_bind(const std::string& host);
bool is_unroutable_ip_literal(const std::string& ip);
bool endpoint_fingerprint_safe(const std::string& endpoint);
bool advertised_endpoint_likely_public(const p2p::NetAddress& addr);
// The endpoint to announce: a router's IPv4 mapping (PCP/NAT-PMP, then UPnP) when it is a public
// address, else the PCP IPv6 pinhole when STUN found no endpoint, an IPv6 one, or one no peer reached
// (stun_not_seen_key), else the STUN endpoint.
std::optional<p2p::NetAddress> choose_advertised_endpoint(const std::optional<p2p::NetAddress>& router_mapping,
                                                          const std::optional<p2p::NetAddress>& upnp_mapping,
                                                          const std::optional<p2p::NetAddress>& stun,
                                                          const std::optional<p2p::NetAddress>& ipv6_pinhole,
                                                          const std::string& stun_not_seen_key);
// "none" (nothing announced), "reachable" (a public peer is connected in, or completed an inbound
// handshake since the endpoint was announced), "waiting" (announced less than grace_ms ago) or
// "not_seen" (announced at least grace_ms ago and no peer has dialed in since).
std::string inbound_reachability_state(bool endpoint_announced, std::uint64_t announced_since_ms,
                                       std::uint64_t last_public_inbound_ms, std::size_t public_inbound_connected,
                                       std::uint64_t now_ms, std::uint64_t grace_ms);
std::optional<std::pair<std::uint32_t, std::uint64_t>> parse_lane_seq_from_error(const std::string& error);
bool same_epoch_committee_snapshot(const consensus::EpochCommitteeSnapshot& a,
                                   const consensus::EpochCommitteeSnapshot& b);
std::string endpoint_to_ip(std::string endpoint);
std::string token_value(const std::string& s, const std::string& key);
std::string ascii_lower(std::string s);
std::string network_id_hex(const NetworkConfig& cfg);
using finalis::consensus_rules_fingerprint;  // common/chain_id.hpp
bool debug_economics_logs_enabled();
bool debug_finality_logs_enabled();
bool debug_liveness_logs_enabled();
consensus::ValidatorBestTicket checkpoint_best_ticket_for_member(
    const NetworkConfig& network, const consensus::ValidatorRegistry& validators,
    const storage::FinalizedCommitteeCheckpoint& checkpoint, std::size_t index);
std::vector<consensus::ValidatorBestTicket> checkpoint_winners(
    const NetworkConfig& network, const consensus::ValidatorRegistry& validators,
    const storage::FinalizedCommitteeCheckpoint& checkpoint);
std::vector<PubKey32> proposer_schedule_from_checkpoint(const NetworkConfig& network,
                                                        const consensus::ValidatorRegistry& validators,
                                                        const storage::FinalizedCommitteeCheckpoint& checkpoint,
                                                        std::uint64_t height);
bool finalized_checkpoint_matches_epoch_snapshot(const storage::FinalizedCommitteeCheckpoint& checkpoint,
                                                 const consensus::EpochCommitteeSnapshot& snapshot);
consensus::EpochCommitteeSnapshot epoch_committee_snapshot_from_checkpoint(
    const storage::FinalizedCommitteeCheckpoint& checkpoint);
bool same_validator_info(const consensus::ValidatorInfo& a, const consensus::ValidatorInfo& b);
bool same_validator_maps(const std::map<PubKey32, consensus::ValidatorInfo>& a,
                         const std::map<PubKey32, consensus::ValidatorInfo>& b);
bool maybe_reactivate_single_exiting_validator_for_startup_migration(
    const NetworkConfig& network, consensus::CanonicalDerivedState* state, PubKey32* reactivated_pubkey);
std::string validator_info_debug_string(const consensus::ValidatorInfo& info);
std::string validator_map_mismatch_reason(const std::map<PubKey32, consensus::ValidatorInfo>& a,
                                          const std::map<PubKey32, consensus::ValidatorInfo>& b);
bool same_join_request(const ValidatorJoinRequest& a, const ValidatorJoinRequest& b);
bool same_join_request_maps(const std::map<Hash32, ValidatorJoinRequest>& a,
                            const std::map<Hash32, ValidatorJoinRequest>& b);
bool same_epoch_reward_state(const storage::EpochRewardSettlementState& a, const storage::EpochRewardSettlementState& b);
bool same_epoch_reward_maps(const std::map<std::uint64_t, storage::EpochRewardSettlementState>& a,
                            const std::map<std::uint64_t, storage::EpochRewardSettlementState>& b);
bool same_finalized_checkpoint(const storage::FinalizedCommitteeCheckpoint& a,
                               const storage::FinalizedCommitteeCheckpoint& b);
bool same_finalized_checkpoint_maps(const std::map<std::uint64_t, storage::FinalizedCommitteeCheckpoint>& a,
                                    const std::map<std::uint64_t, storage::FinalizedCommitteeCheckpoint>& b);
consensus::FinalizedIdentity finalized_identity_for_runtime_tip(std::uint64_t height, const Hash32& id);
bool finalized_identity_valid_for_frontier_runtime(std::uint64_t finalized_height,
                                                   const consensus::FinalizedIdentity& identity);
FinalityCertificate make_finality_certificate(std::uint64_t height, std::uint32_t round, const Hash32& transition_id,
                                              std::size_t quorum_threshold, const std::vector<PubKey32>& committee,
                                              const std::vector<FinalitySig>& signatures);
bool persist_canonical_cache_rows(storage::DB& db, storage::DB::Batch& batch, const consensus::CanonicalDerivedState& state);
bool persist_canonical_cache_rows(storage::DB& db, const consensus::CanonicalDerivedState& state);
void stage_canonical_scalars(storage::DB::Batch& batch, const consensus::CanonicalDerivedState& state);
// TxTimed escrow rows: "TE:" + hex(u64le unlock | u64le inclusion height | u32le index) -> envelope.
std::string timed_escrow_db_key(const consensus::TimedEscrowKey& key);
consensus::TimedEscrowState load_timed_escrows(const storage::DB& db);
// Long-lock key set rows: "TK:" + hex(committee_root) -> varint n | n x 48-byte BLS key. A row whose
// keys do not hash to its root is skipped on load.
std::string timed_key_set_db_key(const Hash32& root);
Bytes encode_timed_key_set(const std::vector<crypto::BlsPublicKey>& keys);
consensus::TimedKeySets load_timed_key_sets(const storage::DB& db);
// Per-finalized-block persistence: stages only the rows that differ between consecutive states (the
// full rewrite above is for startup and repair).
// Per-height UTXO tree change rows kept for readers (lightserver) catching up their in-memory tree.
inline constexpr std::uint64_t kRetainedSmtDeltaHeights = 4096;
// Also stages the UTXO SMT leaf changes, the height's tree change row and the UTXO root rows (next_utxo_root: the transition's
// verified next_state_root).
bool persist_canonical_cache_delta(storage::DB::Batch& batch, const consensus::CanonicalDerivedState& prev,
                                   const consensus::CanonicalDerivedState& next, const Hash32& next_utxo_root);
void persist_validator_roots(storage::DB& db, storage::DB::Batch& batch, std::uint64_t height,
                             const consensus::ValidatorRegistry& validators, std::uint32_t validation_rules_version);
bool certificate_matches_checkpoint_committee(const FinalityCertificate& cert,
                                              const storage::FinalizedCommitteeCheckpoint& checkpoint);
// Inverse of serialize_consensus_safety_state: (locked id, locked round), the valid polka, and this
// node's prevotes by round.
bool parse_consensus_safety_state(const Bytes& b, std::optional<std::pair<Hash32, std::uint32_t>>* lock_state,
                                  std::optional<QuorumCertificate>* valid_polka,
                                  std::map<std::uint32_t, Hash32>* prevotes);
std::string key_consensus_locked_proposal(std::uint64_t height);
std::string key_consensus_safety_state(std::uint64_t height);
std::string key_consensus_safety_mirror(std::uint64_t height);
std::string key_consensus_safety_quarantine(std::uint64_t height);
std::uint64_t load_consensus_safety_highwater(const storage::DB& db);
// Wraps a serialized safety state as magic | version | inner | checksum. The checksum domain
// differs between primary and mirror so a copy stored under the wrong key fails verification.
Bytes seal_consensus_safety_row(const Bytes& inner, bool mirror);
// Returns the inner state bytes, or nullopt if magic/version/checksum do not verify. A primary
// row without the magic is a legacy (pre-checksum) row and is returned unchanged.
std::optional<Bytes> unseal_consensus_safety_row(const Bytes& row, bool mirror);
void sync_smt_tree(storage::DB& db, storage::DB::Batch& batch, const std::string& tree_id,
                   const std::vector<std::pair<Hash32, Bytes>>& leaves);
StateRoots persist_state_roots(storage::DB& db, storage::DB::Batch& batch, std::uint64_t height, const UtxoSetV2& utxos,
                               const consensus::ValidatorRegistry& validators, std::uint32_t validation_rules_version);
StateRoots persist_state_roots(storage::DB& db, std::uint64_t height, const UtxoSetV2& utxos,
                               const consensus::ValidatorRegistry& validators, std::uint32_t validation_rules_version);

// Whether a rate-limit drop of this message type scores the sending peer. Only messages a peer
// produces itself are scored: anything it may be relaying for others says nothing about the peer,
// and the bucket already makes the drop cheap. Scoring relays banned honest validators during a
// transaction burst, and banned validators cannot reach quorum.
bool rate_limit_drop_is_scored(std::uint16_t msg_type);
storage::TimedSettlementRow timed_settlement_row(const consensus::TimedSettlementRecord& record);

// The re-forward pass over `total` pending items: indices to handle now, starting at `*cursor` and
// wrapping, at most `max_items`. `*cursor` advances past them so the next pass starts where this
// one stopped. No item starves however many stay pending.
std::vector<std::size_t> next_reforward_window(std::size_t total, std::size_t max_items, std::size_t* cursor);

}  // namespace finalis::node::detail
