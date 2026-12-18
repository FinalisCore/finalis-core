// SPDX-License-Identifier: MIT

#pragma once

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <thread>
#include <type_traits>
#include <vector>

#include "consensus/ingress.hpp"
#include "consensus/availability_retention.hpp"
#include "consensus/finalized_committee.hpp"
#include "consensus/canonical_derivation.hpp"
#include "consensus/committee_schedule.hpp"
#include "consensus/epoch_committee.hpp"
#include "consensus/epoch_tickets.hpp"
#include "consensus/randomness.hpp"
#include "consensus/validator_registry.hpp"
#include "consensus/votes.hpp"
#include "crypto/ed25519.hpp"
#include "genesis/genesis.hpp"
#include "mempool/mempool.hpp"
#include "p2p/messages.hpp"
#include "p2p/addrman.hpp"
#include "p2p/dialback.hpp"
#include "p2p/endpoints.hpp"
#include "p2p/pcp.hpp"
#include "p2p/peer_manager.hpp"
#include "common/chain_id.hpp"
#include "common/network.hpp"
#include "common/paths.hpp"
#include "common/release_manifest.hpp"
#include "p2p/hardening.hpp"
#include "storage/db.hpp"
#include "utxo/validate.hpp"

namespace finalis::node {

enum class LightserverLaunchMode {
  Disabled,
  Explicit,
};

// Restartable, unlike 78 and SIGABRT, which RestartPreventExitStatus keeps down for an operator.
inline constexpr int kFreezeExitCode = 75;

struct NodeConfig {
  NetworkConfig network{mainnet_network()};
  // Oldest tip with which wallet submissions are still taken. 0: detail::max_submission_tip_age_s (tests
  // set it; there is no flag).
  std::uint64_t max_submission_tip_age_s{0};
  bool allow_unsafe_genesis_override{false};
  // --unsafe-discard-vote-lock-at-height: drop a quarantined (unreadable) consensus safety row at
  // exactly this height instead of abstaining there. Ignored unless such a row exists.
  std::optional<std::uint64_t> unsafe_discard_vote_lock_height;
  std::string validator_key_file;
  std::string validator_passphrase;
  bool allow_unencrypted_keystore{false};
  int node_id{0};
  std::string bind_ip{"127.0.0.1"};
  bool listen{true};
  bool public_mode{false};
  LightserverLaunchMode lightserver_mode{LightserverLaunchMode::Disabled};
  bool dns_seeds{true};
  std::size_t outbound_target{8};
  std::size_t max_inbound{64};
  std::uint16_t p2p_port{19440};
  std::string external_endpoint;
  std::vector<std::string> stun_servers{"stun.l.google.com:19302", "stun.cloudflare.com:3478"};
  std::uint32_t stun_refresh_interval_ms{120'000};
  std::uint32_t stun_timeout_ms{750};
  std::uint32_t stun_max_backoff_ms{900'000};
  std::uint32_t stun_hysteresis_samples{3};
  std::uint32_t stun_hysteresis_min_ms{30'000};
  // How long the announced endpoint may go without any peer dialing in before status says
  // inbound_reachability=not_seen.
  std::uint64_t inbound_reachability_grace_ms{30ULL * 60 * 1000};
  bool nat_pmp_enabled{true};
  std::uint32_t nat_pmp_timeout_ms{750};
  std::uint32_t nat_pmp_refresh_margin_ms{30'000};
  // PCP (RFC 6887), the router service NAT-PMP runs on (UDP 5351): an IPv4 port mapping (NAT-PMP when
  // the router answers only that) and an IPv6 firewall pinhole for p2p_port. Off when nat_pmp_enabled is.
  // The pinhole address is announced only without a usable IPv4 mapping and once no peer reached the
  // STUN IPv4 address (node_network.cpp, choose_advertised_endpoint).
  bool pcp_enabled{true};
  std::uint32_t pcp_lifetime_seconds{3600};
  // Tests: the PCP/NAT-PMP server to use instead of the default routers, its port, and the IPv6
  // source address for pinhole requests.
  std::string pcp_ipv4_server_for_test;
  std::string pcp_ipv6_server_for_test;
  std::string pcp_ipv6_client_for_test;
  std::uint16_t pcp_ipv4_server_port_for_test{0};
  std::uint16_t pcp_ipv6_server_port_for_test{0};
  bool upnp_igd_enabled{true};
  std::uint32_t upnp_igd_timeout_ms{1'500};
  std::uint32_t upnp_igd_refresh_margin_ms{30'000};
  std::uint32_t upnp_igd_lease_seconds{1200};
  std::string lightserver_bind{"127.0.0.1"};
  std::uint16_t lightserver_port{19444};
  // Admin socket of the spawned lightserver; empty disables it. Hosts running several give each its own.
  std::string lightserver_admin_socket{default_admin_socket_path("mainnet")};
  // Forwarded as the lightserver's --trusted-proxy (comma-separated IPv4 CIDRs); empty: none.
  std::string lightserver_trusted_proxy;
  // Forwarded as the lightserver's --client-ip-header; empty: its default (X-Real-IP).
  std::string lightserver_client_ip_header;
  // Announced to the network as this node's public lightserver (p2p/endpoints.hpp); empty: none.
  std::string public_lightserver_url;
  // Announce it even while this node is a registered validator (off by default; see node_endpoints.cpp).
  bool announce_endpoint_as_validator{false};
  // Serve the lightserver (when it runs) on the P2P port too: an HTTP request there is proxied to it.
  // Announced as http://<advertised endpoint>/rpc once peers are seen connecting in, unless
  // public_lightserver_url names another URL. --no-lightserver-on-p2p turns it off.
  bool lightserver_on_p2p{true};
  // Tests: false starts no lightserver child; the test serves lightserver_port itself.
  bool spawn_lightserver_child{true};
  std::vector<std::string> peers;
  std::vector<std::string> seeds;
  std::string db_path{"~/.finalis/mainnet"};
  std::string genesis_path;
  bool disable_p2p{false};
  // Notify-only update notice (docs/operations/UPDATER.md): the node re-reads the file that
  // finalis-update-check.timer writes and logs it when an update is out. Local file only; empty = off.
  std::string update_notice_path{kDefaultUpdateNoticePath};
  std::uint64_t update_notice_interval_ms{6ULL * 3600 * 1000};
  // Dial-back probes (p2p/dialback.hpp) and addrman normally take only public addresses. Tests on
  // 127.0.0.1 and ::1, or a private network, allow the rest.
  bool dialback_allow_unroutable{false};
  // Operator consent to run while the committee comes from the emergency prior-committee rule.
  bool acknowledge_emergency_fallback{false};
  // Restore the finalized state from the database when it matches the signed tip transition's
  // next_state_commitment; otherwise replay from genesis. --no-fast-start always replays.
  bool fast_start{true};
  bool reindex_on_start{true};
  // Signaled activation (SIGNALED_ACTIVATION §3.2): sign and submit a fee-free upgrade signal for each
  // upgrade this binary implements, from its signal_start on. --no-upgrade-signal turns it off.
  bool auto_upgrade_signal{true};
  std::uint64_t startup_frontier_repair_max_rollback{10'000};
  std::uint32_t startup_frontier_repair_adaptive_percent{5};
  std::uint64_t startup_frontier_repair_absolute_max_rollback{50'000};
  bool log_json{false};
  std::size_t max_committee{MAX_COMMITTEE};
  std::uint32_t handshake_timeout_ms{10'000};
  std::uint32_t frame_timeout_ms{3'000};
  std::uint32_t idle_timeout_ms{600'000};
  // Exit with kFreezeExitCode once the node lock or the event loop makes no progress for this long,
  // so the supervisor restarts it. 0 = off; --freeze-exit-seconds defaults to 300.
  std::uint32_t freeze_exit_seconds{0};
  std::size_t peer_queue_max_bytes{8 * 1024 * 1024};
  std::size_t peer_queue_max_msgs{2'000};
  std::uint64_t ban_seconds{600};
  int invalid_frame_ban_threshold{3};
  std::uint64_t invalid_frame_window_seconds{60};
  std::uint64_t min_relay_fee{0};
  bool min_relay_fee_explicit{false};
  bool hashcash_enabled{false};
  std::uint32_t hashcash_base_bits{18};
  std::uint32_t hashcash_max_bits{30};
  std::uint64_t hashcash_epoch_seconds{60};
  std::uint64_t hashcash_fee_exempt_min{1'000};
  std::size_t hashcash_pressure_tx_threshold{1'000};
  std::size_t hashcash_pressure_step_txs{500};
  std::uint32_t hashcash_pressure_bits_per_step{1};
  std::size_t hashcash_large_tx_bytes{2'048};
  std::uint32_t hashcash_large_tx_extra_bits{1};
  std::optional<std::uint64_t> validator_min_bond_override;
  std::optional<std::uint64_t> validator_bond_min_amount_override;
  std::optional<std::uint64_t> validator_bond_max_amount_override;
  std::optional<std::uint64_t> validator_warmup_blocks_override;
  std::optional<std::uint64_t> validator_cooldown_blocks_override;
  std::optional<std::uint64_t> validator_join_limit_window_blocks_override;
  std::optional<std::uint32_t> validator_join_limit_max_new_override;
  std::optional<std::uint64_t> liveness_window_blocks_override;
  std::optional<std::uint32_t> miss_rate_suspend_threshold_percent_override;
  std::optional<std::uint32_t> miss_rate_exit_threshold_percent_override;
  std::optional<std::uint64_t> suspend_duration_blocks_override;
  std::optional<std::uint64_t> deferred_exit_activation_height_override;
  double tx_rate_capacity{200.0};
  double tx_rate_refill{100.0};
  double propose_rate_capacity{20.0};
  double propose_rate_refill{10.0};
  double vote_rate_capacity{120.0};
  double vote_rate_refill{60.0};
  double block_rate_capacity{40.0};
  double block_rate_refill{20.0};
  double vote_verify_capacity{60.0};
  double vote_verify_refill{30.0};
  double tx_verify_capacity{200.0};
  double tx_verify_refill{100.0};
  availability::AvailabilityConfig availability{};
  std::uint64_t availability_min_eligible_operators{1};
};

// Why the next height is (not) finalizing, for operators. Diagnostic only.
struct QuorumDiagnosis {
  std::string state;
  std::size_t committee_size{0};
  std::size_t quorum{0};
  std::size_t observed{0};
  // Empty while finalizing; else "upgrade_required", "no_peers", "other_consensus_rules" or
  // "missing_signers".
  std::string halt_reason;
  std::vector<PubKey32> missing;              // committee members with no vote seen this round
  std::vector<PubKey32> missing_other_rules;  // subset recently rejected for different consensus rules
  // The earliest locked-in upgrade this binary does not implement (SIGNALED_ACTIVATION §3.6); height 0
  // when none. From its activation height on halt_reason is "upgrade_required".
  std::uint64_t upgrade_required_height{0};
  Hash32 upgrade_required_id{};
};

struct NodeStatus {
  std::string network_name;
  std::uint32_t protocol_version{0};
  std::string network_id_short;
  std::uint32_t magic{0};
  std::string genesis_hash;
  std::string genesis_source;
  bool chain_id_ok{true};
  std::string db_dir;
  std::uint64_t height{0};
  std::uint32_t round{0};
  Hash32 transition_hash{};
  std::string transition_hash_short;
  PubKey32 leader{};
  std::size_t votes_for_current{0};
  std::size_t peers{0};
  std::size_t established_peers{0};
  std::size_t mempool_size{0};
  std::size_t committee_size{0};
  std::size_t quorum_threshold{0};
  std::size_t addrman_size{0};
  std::size_t inbound_connected{0};
  std::size_t outbound_connected{0};
  std::size_t observed_signers{0};
  std::string consensus_state;
  std::string halt_reason;  // see storage::NodeRuntimeStatusSnapshot::halt_reason
  std::vector<PubKey32> missing_signers;
  std::vector<PubKey32> missing_signers_other_rules;
  std::uint64_t rejected_consensus_rules{0};
  std::uint64_t upgrade_required_height{0};  // see QuorumDiagnosis
  Hash32 upgrade_required_id{};
  std::string last_bootstrap_source;
  std::uint64_t rejected_network_id{0};
  std::uint64_t rejected_protocol_version{0};
  std::uint64_t rejected_pre_handshake{0};
  std::uint32_t consensus_version{1};
  std::uint64_t participation_eligible_signers{0};
  bool bootstrap_template_mode{false};
  std::string bootstrap_validator_pubkey;
  std::size_t pending_bootstrap_joiners{0};
  std::string consensus_model;
  std::size_t current_round_slot{0};
  std::size_t active_epoch_committee_size{0};
  std::string active_epoch_committee_members_short;
  std::size_t healthy_peer_count{0};
  bool observed_network_height_known{false};
  std::uint64_t observed_network_finalized_height{0};
  std::uint64_t finalized_lag{0};
  bool peer_height_disagreement{false};
  bool next_height_committee_available{false};
  bool next_height_proposer_available{false};
  bool registration_ready{false};
  std::uint32_t registration_readiness_stable_samples{0};
  std::string registration_readiness_blockers;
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
  std::uint32_t adaptive_fallback_rate_bps{0};
  std::uint32_t adaptive_sticky_fallback_rate_bps{0};
  std::uint32_t adaptive_fallback_window_epochs{0};
  bool adaptive_near_threshold_operation{false};
  bool adaptive_prolonged_expand_buildup{false};
  bool adaptive_prolonged_contract_buildup{false};
  bool adaptive_repeated_sticky_fallback{false};
  bool adaptive_depth_collapse_after_bond_increase{false};
  std::string availability_checkpoint_derivation_mode;
  std::string availability_checkpoint_fallback_reason;
  bool availability_fallback_sticky{false};
  bool availability_state_rebuild_triggered{false};
  std::string availability_state_rebuild_reason;
  bool availability_local_operator_known{false};
  std::string availability_local_operator_pubkey;
  std::string availability_local_operator_status;
  std::int64_t availability_local_service_score{0};
  std::uint64_t availability_local_warmup_epochs{0};
  std::uint64_t availability_local_successful_audits{0};
  std::uint64_t availability_local_late_audits{0};
  std::uint64_t availability_local_missed_audits{0};
  std::uint64_t availability_local_invalid_audits{0};
  std::uint64_t availability_local_retained_prefix_count{0};
  std::int64_t availability_local_eligibility_score{0};
  std::uint32_t availability_local_seat_budget{0};
};

class Node {
 public:
  explicit Node(NodeConfig cfg);
  ~Node() noexcept;

  bool init();
  // True when init() failed on a state that needs an operator decision (e.g. an unacknowledged
  // emergency fallback committee); retrying unchanged cannot succeed.
  bool init_requires_operator_action() const { return init_requires_operator_action_; }
  void start();
  void stop();
  // Fail-stop after a failed safety-critical write (see safety_storage_failed_): the node signs and
  // sends no consensus message any more, and the process should stop and restart from disk.
  // Also true as soon as any DB write failed (the DB fences itself, P5), before the event loop has
  // formally entered fail-stop for it.
  bool safety_storage_failed() const {
    return safety_storage_failed_.load(std::memory_order_acquire) || db_.writes_fenced();
  }

  NodeStatus status() const;

  // Test hooks.
  bool inject_vote_for_test(const Vote& vote);
  bool inject_timeout_vote_for_test(const TimeoutVote& vote);
  // A peer's time signature (TIME_SIGNATURE) as if received from the network.
  bool inject_time_signature_for_test(const p2p::TimeSignatureMsg& msg);
  // "accepted", "duplicate", "soft-reject" or "hard-reject" (a hard reject scores the sending peer
  // and marks the payload known-invalid in on_time_signature).
  std::string inject_time_signature_result_for_test(const p2p::TimeSignatureMsg& msg);
  std::string inject_network_vote_result_for_test(const Vote& vote);
  std::string inject_network_vote_diagnostic_for_test(const Vote& vote);
  std::string inject_network_propose_result_for_test(const p2p::ProposeMsg& msg);
  std::string inject_network_propose_diagnostic_for_test(const p2p::ProposeMsg& msg);
  bool inject_frontier_transition_for_test(const FrontierProposal& proposal, const FinalityCertificate& certificate);
  // The TRANSITION this node serves for a finalized height, and delivery of one as sync would.
  std::optional<p2p::TransitionMsg> finalized_transition_msg_for_test(std::uint64_t height) const;
  bool inject_transition_msg_for_test(const p2p::TransitionMsg& msg);
  bool inject_propose_msg_for_test(const p2p::ProposeMsg& msg);
  bool inject_ingress_tips_for_test(const p2p::IngressTipsMsg& msg, int peer_id = 1);
  bool inject_ingress_range_for_test(const p2p::IngressRangeMsg& msg, int peer_id = 1);
  std::string inject_ingress_range_result_for_test(const p2p::IngressRangeMsg& msg, int peer_id = 1);
  void set_requested_ingress_range_for_test(int peer_id, const p2p::GetIngressRangeMsg& msg);
  void mark_local_round_timed_out_for_test(std::uint64_t height, std::uint32_t round);
  std::size_t deferred_certified_vote_count_for_test() const;
  bool observe_frontier_proposal_for_test(const FrontierProposal& proposal);
  bool inject_frontier_block_for_test(const FrontierProposal& proposal, const std::vector<FinalitySig>& finality_signatures);
  bool inject_tx_for_test(const AnyTx& tx, bool relay);
  // Any ordered record (Tx, TxV2, TxTimed) through the node's intake, as a local submission.
  bool inject_record_for_test(const Bytes& raw, std::string* reason = nullptr);
  // As received from peer `peer_id` (network rate limits apply).
  bool inject_network_record_for_test(const Bytes& raw, int peer_id, std::string* reason = nullptr);
  bool pause_proposals_for_test(bool pause);
  // Once this returns, the event loop is not writing its periodic status or its own epoch ticket, and
  // starts neither until unpaused.
  void pause_background_writes_for_test(bool pause);
  bool proposals_paused_for_test() const { return pause_proposals_.load(); }
  // Drops every TIME_SIGNATURE this node would send (its own and relays) while set.
  void drop_time_signature_broadcasts_for_test(bool drop) { drop_time_signature_broadcasts_.store(drop); }
  // This node's wall clock runs `seconds` ahead (or behind, if negative).
  void set_clock_offset_for_test(std::int64_t seconds) { clock_offset_s_for_test_.store(seconds); }
  // A modified leader: proposes without waiting for the ticket window, the block interval or its clock.
  void ignore_proposal_waits_for_test(bool ignore) { ignore_proposal_waits_for_test_.store(ignore); }
  bool advance_round_for_test(std::uint64_t expected_height, std::uint32_t target_round);
  bool mempool_contains_for_test(const Hash32& txid) const;
  std::optional<TxOut> find_utxo_by_pubkey_hash_for_test(const std::array<std::uint8_t, 20>& pkh,
                                                         OutPoint* outpoint = nullptr) const;
  std::vector<std::pair<OutPoint, TxOut>> find_utxos_by_pubkey_hash_for_test(
      const std::array<std::uint8_t, 20>& pkh) const;
  bool has_utxo_for_test(const OutPoint& op, TxOut* out = nullptr) const;
  // Whether the certified-ingress copy (IB:) of `txid` is still stored, and the bytes every ingress
  // reader gets for it (that copy, or the finalized tx index).
  bool has_raw_ingress_bytes_for_test(const Hash32& txid) const;
  std::optional<Bytes> ingress_bytes_for_test(const Hash32& txid) const;
  // Size of the stored tx index value of `txid` (a location, not a copy, for a finalized record).
  std::optional<std::size_t> raw_tx_index_size_for_test(const Hash32& txid) const;
  // Chain domain this node signs consensus messages under (consensus_chain_domain). Throws before init().
  const Hash32& consensus_domain_for_test() const;
  std::string proposer_path_for_next_height_for_test() const;
  std::string committee_path_for_next_height_for_test() const;
  std::string vote_path_for_next_height_for_test() const;
  std::size_t quorum_threshold_for_next_height_for_test() const;
  std::vector<PubKey32> active_validators_for_next_height_for_test() const;
  std::vector<PubKey32> committee_for_next_height_for_test() const;
  std::vector<PubKey32> committee_for_height_round_for_test(std::uint64_t height, std::uint32_t round) const;
  std::optional<PubKey32> proposer_for_height_round_for_test(std::uint64_t height, std::uint32_t round) const;
  std::optional<QuorumCertificate> valid_polka_for_height_for_test(std::uint64_t height) const;
  std::optional<TimeoutCertificate> highest_tc_for_height_for_test(std::uint64_t height) const;
  std::optional<std::pair<Hash32, std::uint32_t>> local_vote_lock_for_test(std::uint64_t height) const;
  // Precommit signed by this node.
  bool local_vote_recorded_for_test(std::uint64_t height, std::uint32_t round, const Hash32& transition_id) const;
  // Precommit by `signer` for (height, round, transition) held in the vote tracker.
  bool vote_recorded_by_for_test(std::uint64_t height, std::uint32_t round, const Hash32& transition_id,
                                 const PubKey32& signer) const;
  std::vector<Vote> precommits_for_rebroadcast_for_test(std::uint64_t height) const;
  // {timeouts, prevotes, precommits} the stall rebroadcast would send at `height` now.
  std::array<std::size_t, 3> rebroadcast_sizes_for_test(std::uint64_t height) const;
  void reseed_local_votes_for_test(std::uint64_t height);
  // Validator-key signatures made so far, and how many of them were made after fail-stop began
  // (must stay 0).
  std::uint64_t consensus_signature_count_for_test() const;
  std::uint64_t signatures_after_fail_stop_for_test() const;
  // Drives the quorum-1 self-vote path of finalize_if_quorum.
  bool finalize_if_quorum_for_test(const Hash32& block_id, std::uint64_t height, std::uint32_t round);
  // True once a finalized frontier and its certificate were queued for broadcast (since start).
  bool finalized_broadcast_queued_for_test() const;
  std::string safety_storage_failure_for_test() const;
  // Enters fail-stop as a failed safety write would (for paths no write precedes, e.g. quorum-1).
  void enter_safety_fail_stop_for_test(const std::string& reason);
  bool local_prevote_recorded_for_test(std::uint64_t height, std::uint32_t round, const Hash32& transition_id) const;
  std::string inject_network_prevote_result_for_test(const Vote& vote);
  bool has_candidate_frontier_proposal_for_test(const Hash32& transition_id) const;
  bool timed_openings_prewarmed_for_test(const Hash32& transition_id) const;
  // The lane certifier this node routes to for a record at `height` (nullopt: it cannot tell yet).
  std::optional<PubKey32> designated_ingress_certifier_for_test(std::uint32_t lane, std::uint64_t height);
  // Times this node relayed a record to every validator because its certifier was unreachable.
  std::uint64_t ingress_relay_all_count_for_test() const;
  std::set<std::uint64_t> abstain_heights_for_test() const;
  // Signaled activation: replaces the in-memory UPG: records and, if given, this binary's upgrade table.
  void set_upgrade_state_for_test(const consensus::UpgradeRecords& records,
                                  std::optional<std::vector<consensus::UpgradeDef>> known);
  // Replaces only this binary's upgrade table (an operator installing a release); finalized records stay.
  void set_known_upgrades_for_test(std::vector<consensus::UpgradeDef> known);
  consensus::UpgradeRecords upgrade_records_for_test() const;
  bool abstaining_at_height_for_test(std::uint64_t height) const;
  QuorumDiagnosis quorum_diagnosis_for_test() const;
  consensus::ConfidentialSupplyAuditResult confidential_supply_audit_for_test();
  std::size_t timeout_vote_count_for_height_round_for_test(std::uint64_t height, std::uint32_t round) const;
  bool local_timeout_vote_reserved_for_test(std::uint64_t height, std::uint32_t round) const;
  bool local_is_committee_member_for_test(std::uint64_t height, std::uint32_t round) const;
  std::uint64_t round_age_ms_for_test() const;
  Hash32 epoch_ticket_challenge_anchor_for_test(std::uint64_t height) const;
  PubKey32 local_validator_pubkey_for_test() const;
  bool is_validator_for_test() const;
  // The `crh` value a peer's VERSION must carry to pass the handshake gate.
  std::string consensus_rules_fingerprint_for_test() const;
  std::optional<consensus::ValidatorInfo> validator_info_for_test(const PubKey32& pub) const;
  bool seed_bonded_validator_for_test(const PubKey32& pub, const OutPoint& bond_outpoint, std::uint64_t bond_amount);
  Hash32 canonical_state_commitment_for_test() const;
  // Last startup's fast-start outcome: "ok", "fallback:<reason>", or empty when not attempted.
  std::string fast_start_result_for_test() const;
  // Sizes of the canonical state's history maps: checkpoints, block metadata, reward states.
  std::array<std::size_t, 3> consensus_history_sizes_for_test() const;
  std::uint64_t canonical_state_height_for_test() const;
  std::uint16_t p2p_port_for_test() const;
  bool endpoint_is_obvious_self_for_test(const std::string& host, std::uint16_t port) const;
  bool self_endpoint_suppressed_for_test(const std::string& host, std::uint16_t port) const;
  std::optional<p2p::NetAddress> advertised_endpoint_for_test() const;
  // URL of this node's own lightserver announcement, and whether it is being gossiped.
  std::optional<std::pair<std::string, bool>> own_endpoint_for_test() const;
  // Loopback peers count as public for the inbound reachability check (tests run on 127.0.0.1).
  void set_loopback_inbound_counts_for_test(bool on);
  bool addrman_contains_for_test(const p2p::NetAddress& addr) const;
  std::string instance_id_for_test() const;
  std::string inbound_reachability_for_test();
  // The reachability fields of the runtime status (finalis-cli reachability), built now.
  storage::NodeRuntimeStatusSnapshot reachability_snapshot_for_test();
  std::optional<FrontierProposal> build_frontier_proposal_for_test(std::uint64_t height, std::uint32_t round);
  std::string last_test_hook_error_for_test() const;
  // Replaces the process exit, and holds the node lock as a freeze would.
  void set_freeze_handler_for_test(std::function<void(const std::string&)> handler);
  void hold_node_lock_for_test(std::uint32_t ms);
  std::uint64_t event_loop_ticks_for_test() const;
  std::optional<p2p::GetIngressRangeMsg> requested_ingress_range_for_test(int peer_id, std::uint32_t lane) const;
  // The node's live ingress lane tip, read through its own DB handle.
  std::optional<LaneState> lane_state_for_test(std::uint32_t lane) const;
  bool overwrite_runtime_next_height_checkpoint_for_test(const storage::FinalizedCommitteeCheckpoint& checkpoint);
  bool overwrite_runtime_frontier_cursor_for_test(std::uint64_t finalized_frontier);
  void set_peer_ip_for_test(int peer_id, const std::string& ip);
  void score_peer_for_test(int peer_id, p2p::MisbehaviorReason reason, const std::string& note);
  // Delivers a P2P lifecycle event as the p2p thread does (no lock held by the caller).
  void on_peer_event_for_test(int peer_id, p2p::PeerManager::PeerEventType type, const std::string& detail);
  void queue_overflow_while_locked_for_test(int peer_id);
  // The IP's status (connection-level faults and the strike ban) and one connection's status.
  p2p::PeerScoreStatus peer_score_status_for_test(const std::string& ip,
                                                  std::optional<std::uint64_t> now_unix = std::nullopt) const;
  p2p::PeerScoreStatus peer_connection_status_for_test(int peer_id,
                                                       std::optional<std::uint64_t> now_unix = std::nullopt) const;
  std::size_t peer_ip_strikes_for_test(const std::string& ip) const;
  // Established peers whose VERSION claimed this validator key (unauthenticated; tests only).
  std::vector<int> peer_ids_for_validator_for_test(const PubKey32& pub) const;
  bool should_mute_peer_for_test(int peer_id) const;
  void decay_peer_discipline_for_test(std::uint64_t now_unix);

  static std::vector<crypto::KeyPair> deterministic_test_keypairs();

 private:
  enum class ProposeHandlingResult { Accepted, SoftReject, HardReject };
  enum class VoteHandlingResult { Accepted, SoftReject, HardReject };
  enum class TimeoutVoteHandlingResult { Accepted, SoftReject, HardReject };
  enum class CertifiedIngressStatus { Ready, Missing, Invalid };

  // Result of pre-verifying a finality certificate's signatures against its
  // transition. Pure w.r.t. Node state (only cert+transition), so it is
  // computed before mu_ is locked and threaded into handle_frontier_block_locked
  // instead of that function re-running the crypto itself while holding mu_.
  struct CertificateCheck {
    bool ok{false};
    std::vector<FinalitySig> canonical_sigs;
    std::string error;
  };

  void event_loop();
  // P2P connection lifecycle events (registered with p2p_ in init()).
  void on_peer_event(int peer_id, p2p::PeerManager::PeerEventType type, const std::string& detail);
  void handle_message(int peer_id, std::uint16_t msg_type, const Bytes& payload);
  // Per-message handlers called by handle_message (after dedup and rate limiting; all but
  // on_version/on_verack also after the handshake gate).
  void on_version(int peer_id, const Bytes& payload);
  void on_verack(int peer_id, const Bytes& payload);
  void on_get_finalized_tip(int peer_id, const Bytes& payload);
  void on_finalized_tip(int peer_id, const Bytes& payload);
  void on_get_ingress_tips(int peer_id, const Bytes& payload);
  void on_ingress_tips(int peer_id, const Bytes& payload);
  void on_get_ingress_range(int peer_id, const Bytes& payload);
  void on_ingress_range(int peer_id, const Bytes& payload);
  void on_ingress_record(int peer_id, const Bytes& payload);
  void on_get_transition(int peer_id, const Bytes& payload);
  void on_get_transition_by_height(int peer_id, const Bytes& payload);
  void on_epoch_ticket(int peer_id, const Bytes& payload);
  void on_get_epoch_tickets(int peer_id, const Bytes& payload);
  void on_epoch_tickets(int peer_id, const Bytes& payload);
  void on_transition(int peer_id, const Bytes& payload, const Hash32& payload_id);
  void on_propose(int peer_id, const Bytes& payload, const Hash32& payload_id);
  void on_vote(int peer_id, const Bytes& payload, const Hash32& payload_id);
  void on_prevote(int peer_id, const Bytes& payload, const Hash32& payload_id);
  void on_timeout_vote(int peer_id, const Bytes& payload, const Hash32& payload_id);
  void on_time_signature(int peer_id, const Bytes& payload, const Hash32& payload_id);
  // reply: a SUBMIT_TX; answer the sender with TX_RESULT.
  void on_tx(int peer_id, const Bytes& payload, const Hash32& payload_id, bool reply = false);
  void on_getaddr(int peer_id, const Bytes& payload);
  void on_addr(int peer_id, const Bytes& payload);
  // Public lightserver discovery (node_endpoints.cpp).
  void on_get_endpoints(int peer_id, const Bytes& payload);
  void on_endpoints(int peer_id, const Bytes& payload);
  void maybe_request_endpoints(int peer_id);
  // Event loop: expire, re-announce this node's endpoint, pull from a random peer, persist.
  void maintain_endpoints();
  void persist_endpoints_locked();
  bool endpoints_allow_private() const { return cfg_.network.name != "mainnet"; }
  void on_ping(int peer_id, const Bytes& payload);
  void on_pong(int peer_id, const Bytes& payload);

  // send_version takes mu_ to read the bootstrap identity and endpoint, so callers must not hold it;
  // a caller holding mu_ builds the tags with version_tags_locked() and calls send_version_with_tags.
  void send_version(int peer_id);
  std::string version_tags_locked() const;
  // consensus_rules_fingerprint over the signaled upgrades active at finalized_height_ + 1 that this
  // binary implements (SIGNALED_ACTIVATION §3.5).
  std::string local_consensus_rules_fingerprint_locked() const;
  // The fingerprint this binary has at `next_height`, from the finalized upgrade records.
  std::string local_consensus_rules_fingerprint_at_locked(std::uint64_t next_height) const;
  // First height this binary cannot validate: an upgrade it does not implement is locked in (§3.6).
  std::optional<std::uint64_t> upgrade_required_from_height_locked() const;
  void send_version_with_tags(int peer_id, const std::string& tags);
  void maybe_send_verack(int peer_id);
  void send_ping(int peer_id);
  Hash32 epoch_ticket_challenge_anchor_locked(std::uint64_t height) const;
  std::uint64_t current_epoch_ticket_epoch_locked() const;
  bool epoch_committee_closed_locked(std::uint64_t epoch) const;
  bool epoch_committee_frozen_locked(std::uint64_t epoch) const;
  std::optional<std::uint64_t> epoch_committee_snapshot_epoch_for_height_locked(std::uint64_t height) const;
  std::optional<consensus::EpochCommitteeSnapshot> frozen_epoch_committee_snapshot_for_height_locked(std::uint64_t height) const;
  std::vector<PubKey32> epoch_bootstrap_committee_for_height_locked(std::uint64_t height) const;
  std::vector<PubKey32> epoch_committee_for_next_height_locked(std::uint64_t height, std::uint32_t round) const;
  std::optional<PubKey32> epoch_leader_for_next_height_locked(std::uint64_t height, std::uint32_t round) const;
  bool bootstrap_handoff_complete_locked() const;
  bool single_node_bootstrap_active_locked(std::uint64_t height) const;
  bool recover_single_validator_epoch_committee_locked(std::uint64_t epoch, const char* reason);
  bool ensure_required_epoch_committee_state_locked();
  bool ensure_required_epoch_committee_state_startup();
  storage::EpochCommitteeFreezeMarker make_epoch_committee_freeze_marker_locked(
      const consensus::EpochCommitteeSnapshot& snapshot) const;
  void rebuild_epoch_committee_state_locked(std::uint64_t epoch, const char* reason, bool log_summary);
  void maybe_finalize_epoch_committees_locked();
  // Submits this validator's fee-free upgrade signals to the mempool (cfg_.auto_upgrade_signal).
  void maybe_auto_signal_upgrades_locked();
  void maybe_request_epoch_ticket_reconciliation_locked(std::uint64_t now_ms);
  void request_epoch_tickets(int peer_id, std::uint64_t epoch, std::uint32_t max_tickets);
  std::optional<consensus::EpochTicket> mine_local_epoch_ticket_locked(std::uint64_t height) const;
  bool handle_epoch_ticket_locked(const consensus::EpochTicket& ticket, bool from_network, int from_peer_id,
                                  std::string* reject_reason = nullptr,
                                  bool allow_closed_epoch_reconcile = false);
  bool handle_epoch_ticket(const consensus::EpochTicket& ticket, bool from_network, int from_peer_id = 0,
                           bool allow_closed_epoch_reconcile = false);

  ProposeHandlingResult handle_propose_result(const p2p::ProposeMsg& msg, bool from_network, int from_peer_id = 0,
                                              std::string* reject_reason = nullptr);
  VoteHandlingResult handle_vote_result(const Vote& vote, bool from_network, int from_peer_id = 0,
                                        std::string* reject_reason = nullptr);
  TimeoutVoteHandlingResult handle_timeout_vote_result(const TimeoutVote& vote, bool from_network, int from_peer_id = 0);
  bool handle_propose(const p2p::ProposeMsg& msg, bool from_network);
  bool handle_vote(const Vote& vote, bool from_network, int from_peer_id = 0);
  VoteHandlingResult handle_prevote_result(const Vote& vote, bool from_network, int from_peer_id = 0,
                                           std::string* reject_reason = nullptr);
  bool handle_prevote(const Vote& vote, bool from_network, int from_peer_id = 0);
  bool handle_timeout_vote(const TimeoutVote& vote, bool from_network, int from_peer_id = 0);
  enum class TimeSignatureHandlingResult { Accepted, Duplicate, SoftReject, HardReject };
  TimeSignatureHandlingResult handle_time_signature_result(const p2p::TimeSignatureMsg& msg, bool from_network,
                                                           int from_peer_id = 0);
  bool handle_time_signature(const p2p::TimeSignatureMsg& msg, bool from_network, int from_peer_id = 0);
  // cert_check must be the result of precheck_finality_certificate(*certificate, proposal.transition),
  // computed by the caller BEFORE mu_ was locked (this function always runs with mu_ held). Passing
  // std::nullopt here when `certificate` has a value is a caller bug, not a valid "skip" state --
  // every call site must precheck first. See precheck_finality_certificate's comment for why this is safe.
  // `lane_certificates` are the ingress certificates a TRANSITION carries for the slice; a certified
  // block's missing ones are stored before it is applied (store_finalized_lane_certificates_locked).
  bool handle_frontier_block_locked(const FrontierProposal& proposal, const std::optional<FinalityCertificate>& certificate,
                                    const std::vector<IngressCertificate>& lane_certificates, int from_peer_id,
                                    bool from_network, const std::optional<CertificateCheck>& cert_check);
  bool maybe_buffer_sync_frontier_locked(const FrontierProposal& proposal,
                                         const std::optional<FinalityCertificate>& certificate,
                                         const std::vector<IngressCertificate>& lane_certificates, int from_peer_id,
                                         const std::optional<CertificateCheck>& cert_check);
  bool insert_buffered_sync_frontier_locked(const FrontierProposal& proposal, const FinalityCertificate& certificate,
                                            const std::vector<IngressCertificate>& lane_certificates,
                                            int from_peer_id, const std::optional<CertificateCheck>& cert_check);
  // The stored ingress certificates of a finalized transition's lane ranges (empty if any is missing).
  std::vector<IngressCertificate> load_finalized_lane_certificates(const FrontierTransition& transition) const;
  // Appends the certificates of a certified next-height transition that local storage lacks, replacing
  // a conflicting unfinalized lane suffix: the certified block decides the lane contents.
  bool store_finalized_lane_certificates_locked(const FrontierProposal& proposal,
                                                const std::vector<IngressCertificate>& lane_certificates,
                                                std::string* error);
  bool maybe_apply_buffered_sync_frontiers_locked(int preferred_peer_id);
  bool handle_tx(const AnyTx& tx, bool from_network, int from_peer_id = 0, std::string* reject_reason = nullptr);
  bool maybe_certify_locally_accepted_tx_locked(const AnyTx& tx, std::string* error = nullptr);
  // An ordered record (Tx, TxV2 or TxTimed) as raw bytes: the transport-independent intake.
  bool handle_record_bytes(const Bytes& raw, bool from_network, int from_peer_id = 0, std::string* reject_reason = nullptr);
  // TxTimed intake: consensus::check_timed_inclusion against the next height (the same rules the block
  // applies), a prepaid fee at least the relay floor, then the timed pool, certification and relay.
  bool handle_timed_tx(const TxTimed& tx, bool from_network, int from_peer_id = 0, std::string* reject_reason = nullptr);
  bool maybe_certify_record_locked(const Bytes& tx_bytes, const consensus::IngressRecordIdentity& identity,
                                   std::string* error = nullptr);
  // Drops envelopes whose fee input is gone (included or conflicted) or whose unlock height passed.
  void prune_timed_pool_locked();
  // The designated certifier certifies pooled envelopes that waited for their lane's timed record.
  void certify_waiting_timed_records_locked();
  bool handle_ingress_record_locked(int peer_id, const p2p::IngressRecordMsg& msg, bool* appended = nullptr,
                                    std::string* error = nullptr);
  bool finalize_if_quorum(const Hash32& transition_id, std::uint64_t height, std::uint32_t round);
  // Verifies a polka: a quorum of committee prevotes for (qc.height, qc.round, qc id).
  // skip_signature_crypto must stay false for any qc sourced from the network (a
  // ProposeMsg::pol) -- that is the ONLY authentication those signatures ever get. It may only be
  // set true by a caller whose qc.signatures came from prevotes_.signatures_for(...), where every
  // signature already passed crypto::ed25519_verify in handle_prevote_result.
  bool verify_polka_locked(const QuorumCertificate& qc, std::vector<FinalitySig>* filtered = nullptr,
                           std::string* error = nullptr, bool skip_signature_crypto = false) const;
  // Same contract as verify_polka_locked, for timeout_votes_/maybe_record_timeout_certificate_locked.
  bool verify_timeout_certificate_locked(const TimeoutCertificate& tc, std::vector<FinalitySig>* filtered = nullptr,
                                         std::string* error = nullptr, bool skip_signature_crypto = false) const;
  bool verify_finality_certificate_for_frontier_locked(const FinalityCertificate& cert, const FrontierTransition& transition,
                                                    std::vector<FinalitySig>* canonical_signatures = nullptr,
                                                    std::string* error = nullptr) const;
  // Pure wrapper around verify_finality_certificate_for_frontier_locked -- touches no Node
  // member state, so it is safe (and intended) to call before mu_ is locked. See the TRANSITION
  // case in handle_message for the hot-path use; every handle_frontier_block_locked call site
  // must call this first and pass the result in, regardless of whether it happens to be on the
  // network reader thread.
  CertificateCheck precheck_finality_certificate(const FinalityCertificate& cert,
                                                 const FrontierTransition& transition) const;
  // The valid value (Tendermint validValue/validRound): the highest-round polka seen at `height`.
  std::optional<QuorumCertificate> valid_polka_for_height_locked(std::uint64_t height) const;
  std::optional<TimeoutCertificate> highest_tc_for_height_locked(std::uint64_t height) const;
  // Called whenever prevotes for (height, round, transition_id) change. On a polka it records the
  // valid value and, in the current round, locks and returns this node's precommit to broadcast.
  std::optional<Vote> on_prevotes_changed_locked(const Hash32& transition_id, std::uint64_t height, std::uint32_t round);
  // A candidate body just became known. Polkas and precommit quorums for it that arrived first, in
  // any round from its own to the current one, take effect now (precommits queue for the flush).
  void on_candidate_body_locked(const FrontierTransition& transition);
  void maybe_record_timeout_certificate_locked(std::uint64_t height, std::uint32_t round);
  void maybe_catch_up_round_from_timeout_votes_locked(std::uint64_t height);
  // Prevote rule for a proposal of `transition_id` at `height` carrying a polka at `pol_round`:
  // allowed iff unlocked, locked on the same transition, or locked at a round <= pol_round.
  bool can_prevote_locked(std::uint64_t height, const Hash32& transition_id, std::optional<std::uint32_t> pol_round,
                          std::string* reason = nullptr) const;
  bool abstaining_at_height_locked(std::uint64_t height) const;
  // Audits canonical_state_'s confidential supply ledger; logs loudly on failure. Never blocks consensus.
  void run_confidential_supply_audit_locked(const char* trigger);
  // Locks on `proposal` at `round` after seeing its polka; durable before the precommit is sent.
  bool lock_on_polka_locked(std::uint64_t height, std::uint32_t round, const FrontierProposal& proposal);
  // SAFETY: lowest round this node may still prevote or precommit in at `height`: the highest round
  // it already voted in (durable prevotes, lock). Reconnect resets and restarts move current_round_
  // back to 0; voting below this floor would let a late polka produce a precommit at a round older
  // than a prevote already sent, which breaks the cross-round safety argument (found by TLC,
  // formal/two_phase_finality.tla).
  std::uint32_t local_vote_round_floor_locked(std::uint64_t height) const;
  // Votes at `height` for re-gossip while the height is stalled: this node's own timeout votes,
  // prevotes and the precommit its lock implies, for the latest few rounds (re-signed; Ed25519 is
  // deterministic, so these are the messages already sent), plus every prevote of its valid polka.
  struct LocalVoteRebroadcast {
    std::vector<TimeoutVote> timeouts;
    std::vector<Vote> prevotes;
    std::vector<Vote> precommits;
  };
  LocalVoteRebroadcast local_votes_for_rebroadcast_locked(std::uint64_t height) const;
  // Puts this node's own signed votes at `height` back into the trackers after they were cleared
  // (restart, reconnect reset): its recorded prevotes, and the precommit its lock implies.
  // Ed25519 is deterministic, so the re-signed votes are the ones already sent.
  void reseed_local_votes_locked(std::uint64_t height);
  // SAFETY (fail-stop): the only way consensus code signs with the validator key. Returns nullopt
  // once safety_storage_failed_ is set. Callers hold mu_, which orders every signature against
  // enter_safety_fail_stop_locked: a signature is either made before the failure (from state P1
  // keeps durable) or refused.
  std::optional<Sig64> sign_consensus_locked(const Bytes& msg) const;
  std::optional<VrfProof80> vrf_prove_consensus_locked(const Bytes& alpha) const;
  // BLS time signature with the seed-derived key; nullopt in fail-stop or if that key is not `registered`.
  std::optional<crypto::BlsSignature> bls_time_sign_consensus_locked(const Bytes& msg,
                                                                     const crypto::BlsPublicKey& registered) const;
  // Enters fail-stop after a failed safety-critical write: sets safety_storage_failed_ and fences
  // the DB before mu_ is released, logs CRITICAL once, and asks the event loop to stop. Idempotent.
  void enter_safety_fail_stop_locked(const std::string& operation, const std::string& reason);
  // Records a prevote this node signed; durable before the prevote is sent.
  bool record_local_prevote_locked(std::uint64_t height, std::uint32_t round, const Hash32& transition_id);
  // Participation record for the finalized tip, for the next transition's
  // prev_finality_signers: every verified vote seen for the tip (including
  // late ones) plus the persisted certificate, filtered against the canonical
  // parent committee so the result always passes consensus verification.
  // Parent participation the next proposer records: the parent's commit round and the precommits
  // observed for it.
  struct PrevFinalityRecord {
    std::uint32_t round{0};
    std::vector<FinalitySig> signers;
  };
  PrevFinalityRecord prev_finality_record_for_next_height_locked() const;
  // Time signatures (consensus::verify_prev_time_signature). This node signs the finalized tip once
  // it is a member of the tip's committee; the returned message is broadcast outside mu_. Never
  // signs a height that is not finalized here, and nothing once in fail-stop.
  std::optional<p2p::TimeSignatureMsg> maybe_sign_time_signature_locked();
  // The tip's aggregate for the next proposal, nullopt while fewer than the threshold are known.
  // The genesis parent needs none (an empty aggregate).
  std::optional<TimeSignatureAggregate> prev_time_signature_for_next_height_locked() const;
  // LIVENESS: the settlement decryptions of the next block, run without mu_ so execution under it
  // finds them memoized (consensus::timed_opening_jobs). For a proposal from the network: only once
  // its height, parent and leader signature check, once per transition. For this node's own build:
  // with the parent time signature it is about to carry. Both take mu_ themselves.
  void prewarm_proposal_timed_openings(const p2p::ProposeMsg& msg);
  void prewarm_local_timed_openings();
  // Count-only form of the above for the event loop (no aggregation): {known, threshold}.
  std::pair<std::size_t, std::size_t> time_signature_progress_for_next_height_locked() const;
  // Long locks (LongTimeSignature): the (unlock height, key set root) pairs a block at the next height
  // may open, each with the number of long escrows it settles.
  std::map<std::pair<std::uint64_t, Hash32>, std::size_t> pending_long_openings_locked() const;
  // Signs every pending opening whose key set holds this node's BLS key, committee member or not (a
  // final height only, so never slashable as early); returns the new messages to broadcast.
  std::vector<p2p::TimeSignatureMsg> maybe_sign_long_time_signatures_locked();
  // The openings the next proposal carries: each pending pair with a quorum of its key set, in
  // canonical order, within the per-block caps.
  std::vector<LongTimeSignature> long_time_signatures_for_next_height_locked() const;
  bool record_late_finalized_vote_locked(const Vote& vote);
  // One height's row of consensus safety state: the vote lock, the valid polka and the own prevotes.
  struct ConsensusSafetyState {
    std::optional<std::pair<Hash32, std::uint32_t>> lock;
    std::optional<QuorumCertificate> valid_polka;
    std::map<std::uint32_t, Hash32> prevotes;
  };
  // SAFETY: the in-memory maps hold only state a durable write has stored. A change is made on a copy
  // (consensus_safety_state_locked), written with persist_consensus_safety_state_locked and published
  // to the maps only if that write succeeded; the maps are never ahead of disk.
  ConsensusSafetyState consensus_safety_state_locked(std::uint64_t height) const;
  void stage_consensus_safety_state(std::uint64_t height, const ConsensusSafetyState& state, storage::DB::Batch& batch) const;
  // Durable write of one height's row; a failure enters fail-stop (`operation` names the caller).
  bool persist_consensus_safety_state_locked(std::uint64_t height, const ConsensusSafetyState& state,
                                             const char* operation);
  void clear_consensus_safety_state_locked(std::uint64_t height, storage::DB::Batch& batch);
  // The two halves of the above: the row erases, and the in-memory release (after the batch is durable).
  void stage_consensus_safety_clear(std::uint64_t height, storage::DB::Batch& batch) const;
  void forget_consensus_safety_state_locked(std::uint64_t height);
  void clear_consensus_safety_state_locked(std::uint64_t height);
  std::vector<FinalitySig> canonicalize_finality_signatures_locked(const std::vector<FinalitySig>& signatures,
                                                                   std::size_t quorum) const;
  // commit_round: the round of the precommits in finality_signatures (>= the transition's own
  // round when the transition was re-proposed as the valid value).
  bool apply_finalized_frontier_effects_locked(const consensus::CanonicalFrontierRecord& record,
                                               std::uint32_t commit_round,
                                               std::vector<FinalitySig> finality_signatures,
                                               bool clear_requested_sync = false,
                                               const std::vector<PubKey32>* effective_committee = nullptr,
                                               std::string* error = nullptr);

  std::optional<FrontierProposal> build_frontier_transition_locked(std::uint64_t height, std::uint32_t round);
  bool refresh_runtime_from_frontier_storage_locked(const char* reason, std::string* error = nullptr);
  bool canonical_genesis_state_locked(consensus::CanonicalDerivedState* out, std::string* error) const;
  // Writes the committee handoffs (light-client proofs) a database finalized without, by replaying it.
  void backfill_committee_handoffs_locked();
  void broadcast_epoch_ticket(const consensus::EpochTicket& ticket);
  void broadcast_propose(const p2p::ProposeMsg& msg);
  void broadcast_vote(const Vote& vote);
  void broadcast_prevote(const Vote& vote);
  void broadcast_timeout_vote(const TimeoutVote& vote);
  void broadcast_time_signature(const p2p::TimeSignatureMsg& msg);
  void broadcast_finalized_frontier(const FrontierProposal& proposal, const FinalityCertificate& certificate);
  void broadcast_tx(const AnyTx& tx, int skip_peer_id = 0);
  void broadcast_record_bytes(const Bytes& tx_bytes, int skip_peer_id = 0);
  void broadcast_ingress_record(const IngressCertificate& cert, const Bytes& tx_bytes, int skip_peer_id = 0);
  // LIVENESS: a transaction is forwarded to its lane's designated certifier once, on admission, and
  // silently not at all if that peer is unreachable then. Re-forwards (or certifies, when this node
  // is now the certifier) mempool transactions that are still uncertified.
  void reforward_uncertified_mempool_txs_locked();
  // LIVENESS: a record certified in certifier term E but not finalized before E ends can never be
  // finalized (certificates must match the current term), and every later record of its lane chains on
  // it, so the lane is wedged and every proposal that reaches it fails. Truncates such lanes back to the
  // finalized cursor; the dropped transactions stay in mempools and are re-certified in the new
  // term by reforward_uncertified_mempool_txs_locked.
  void drop_stale_unfinalized_ingress_locked();
  void maybe_forward_tx_to_designated_certifier_locked(const AnyTx& tx, int skip_peer_id = 0,
                                                      bool relay_if_unreachable = true);
  // relay_if_unreachable=false (reforward passes): if the certifier is not a direct peer, relay through the
  // other validators only once per term and record, not on every pass.
  void maybe_forward_record_to_designated_certifier_locked(const Bytes& tx_bytes, std::uint32_t lane, int skip_peer_id = 0,
                                                          bool relay_if_unreachable = true);

  bool persist_finalized_frontier_record(const consensus::CanonicalFrontierRecord& record, const UtxoSetV2& prev_utxos,
                                         const std::set<Hash32>& accepted_txids,
                                         const std::vector<consensus::TimedSettlementRecord>& timed_settlements,
                                         storage::DB::Batch& batch, std::string* error = nullptr);
  void hydrate_runtime_from_canonical_state_locked(const consensus::CanonicalDerivedState& state);
  // Same, taking ownership: saves copying the state (its UTXO set) once per finalized block.
  void hydrate_runtime_from_canonical_state_locked(consensus::CanonicalDerivedState&& state);
  // Every runtime field hydrate_runtime_from_canonical_state_locked sets (keep the two in sync).
  // Finalization moves them aside while it stages the new state, and moves them back if the durable
  // write fails, so the live finalized state is exactly the previous one (KNOWN_DEFECTS.md D7).
  struct CanonicalRuntimeFields {
    std::optional<consensus::CanonicalDerivedState> canonical_state;
    std::uint64_t finalized_height{0};
    consensus::FinalizedIdentity finalized_identity{};
    UtxoSetV2 utxos;
    consensus::ValidatorRegistry validators;
    std::map<Hash32, ValidatorJoinRequest> validator_join_requests;
    Hash32 finalized_randomness{};
    std::map<std::uint64_t, Hash32> committee_epoch_randomness_cache;
    std::uint64_t protocol_reserve_balance_units{0};
    std::map<std::uint64_t, storage::EpochRewardSettlementState> epoch_reward_states;
    std::map<std::uint64_t, storage::FinalizedCommitteeCheckpoint> finalized_committee_checkpoints;
    std::uint64_t validator_join_window_start_height{0};
    std::uint32_t validator_join_count_in_window{0};
    std::uint64_t validator_liveness_window_start_height{0};
    std::size_t last_participation_eligible_signers{0};
    availability::AvailabilityPersistentState availability_state;
  };
  CanonicalRuntimeFields take_canonical_runtime_locked();
  void restore_canonical_runtime_locked(CanonicalRuntimeFields&& fields);
  // Committed turnstile P the mempool pre-checks TxV2 admission against (nullopt: no canonical state yet).
  std::optional<std::uint64_t> mempool_confidential_pool_value_locked() const {
    if (!canonical_state_) return std::nullopt;
    return canonical_state_->confidential_pool_value;
  }
  consensus::CanonicalDerivationConfig canonical_derivation_config_locked() const;
  bool verify_and_persist_consensus_state_commitment_locked(const consensus::CanonicalDerivedState& state,
                                                       storage::DB::Batch& batch, bool recompute = true);
  bool verify_and_persist_consensus_state_commitment_locked(const consensus::CanonicalDerivedState& state);
  bool init_local_validator_key();
  // bls: the validator's time-signature key and proof; for the local validator derived from its
  // seed when absent. A remote validator without a verifying one is not bound.
  bool bootstrap_template_bind_validator(const PubKey32& pub, bool local_validator,
                                         const std::optional<genesis::ValidatorBls>& bls = std::nullopt);
  bool maybe_adopt_bootstrap_validator_from_peer(int peer_id, const PubKey32& pub, std::uint64_t peer_height,
                                                 const char* source,
                                                 const std::optional<genesis::ValidatorBls>& bls = std::nullopt);
  // The bound bootstrap validator's BLS key and proof, from the stored (effective) genesis.
  std::optional<genesis::ValidatorBls> bootstrap_validator_bls_locked() const;
  void maybe_self_bootstrap_template(std::uint64_t now_ms);
  bool bootstrap_sync_incomplete_locked(int peer_id) const;
  bool check_and_record_proposer_equivocation_locked(const FrontierTransition& transition);
  bool validate_frontier_proposal_locked(const FrontierProposal& proposal, std::string* error = nullptr) const;
  // Vote precondition: the local certified-ingress store holds every record of the proposal's lane
  // ranges, the certificates validate, and their round-robin merge is exactly the proposal's slice.
  // It also applies the slice once per transition and requires the signed next_state_commitment.
  CertifiedIngressStatus certified_ingress_status_for_vote_locked(const FrontierProposal& proposal,
                                                                  std::string* detail) const;
  void request_missing_proposal_ingress_locked(const FrontierTransition& transition, int preferred_peer_id);
  // Re-handles deferred proposals whose lane ranges are now fully held locally. Call without mu_.
  void retry_deferred_certified_votes();
  Hash32 committee_epoch_randomness_for_height_locked(std::uint64_t height) const;
  std::optional<storage::FinalizedCommitteeCheckpoint> finalized_committee_checkpoint_for_height_locked(
      std::uint64_t height) const;
  std::uint8_t ticket_difficulty_bits_for_epoch_locked(std::uint64_t epoch_start_height,
                                                       std::size_t active_validator_count) const;
  std::optional<std::uint64_t> settlement_epoch_for_block_height_locked(std::uint64_t height) const;
  std::map<PubKey32, std::uint64_t> compute_onboarding_score_units_for_epoch_locked(std::uint64_t epoch_start_height) const;
  bool ensure_settlement_onboarding_scores_loaded_locked(std::uint64_t height);
  std::size_t pending_join_request_count_locked() const;
  bool init_mainnet_genesis();
  bool load_state();
  bool is_committee_member_for(const PubKey32& pub, std::uint64_t height, std::uint32_t round) const;
  std::vector<PubKey32> committee_for_height_round(std::uint64_t height, std::uint32_t round) const;
  std::optional<PubKey32> leader_for_height_round(std::uint64_t height, std::uint32_t round) const;
  void load_persisted_peers();
  void persist_peers() const;
  void persist_peers(const std::vector<p2p::PeerInfo>& peers) const;
  void load_addrman();
  void persist_addrman() const;
  void load_validators_addrman();
  void persist_validators_addrman(const std::vector<p2p::PeerInfo>& peers) const;
  bool load_availability_state_locked();
  void persist_availability_state_locked(storage::DB::Batch& batch);
  bool persist_availability_state_locked();
  void rebuild_availability_retained_prefixes_from_finalized_frontier_locked();
  bool finalize_availability_restore_locked(const char* source);
  bool validate_availability_state_locked(const char* source) const;
  void advance_availability_epoch_locked(std::uint64_t epoch);
  void refresh_availability_operator_state_locked(bool advance_epoch);
  std::optional<PubKey32> local_operator_pubkey_locked() const;
  bool seed_preflight_ok(const std::string& host, std::uint16_t port);
  bool endpoint_matches_local_listener(const std::string& host, std::uint16_t port,
                                       std::vector<std::string>* resolved_endpoints = nullptr) const;
  void try_connect_bootstrap_peers();
  // A dial can block for the whole handshake timeout, so the event loop must not make it.
  void request_outbound_dial();
  std::vector<std::string> resolve_dns_seeds_once() const;
  void maybe_request_getaddr(int peer_id);
  void request_ingress_tips(int peer_id);
  void send_ingress_tips(int peer_id);
  void request_finalized_tip(int peer_id);
  void send_finalized_tip(int peer_id);
  // Must be called WITHOUT mu_ held.
  void flush_pending_finalized_broadcasts();
  struct FinalizedBroadcastFlushGuard {
    Node* node;
    ~FinalizedBroadcastFlushGuard() { node->flush_pending_finalized_broadcasts(); }
  };
  bool peer_is_fresh_for_epoch_reconcile_locked(int peer_id, std::uint64_t* peer_height = nullptr,
                                                std::uint64_t* max_peer_height = nullptr) const;
  std::vector<PubKey32> ingress_committee_locked(std::uint64_t epoch) const;
  // First height of the ingress certifier term holding `height` (consensus::ingress_certifier_term_start).
  std::uint64_t ingress_term_start(std::uint64_t height) const;
  // The certifier of `lane` for a record at `height` (normally finalized_height_ + 1): drawn from the term's
  // committee members that signed one of the last ingress_certifier_liveness_blocks finalized parents.
  // nullopt if this node lacks those finalized transitions: it then neither certifies nor guesses.
  std::optional<PubKey32> designated_ingress_certifier_locked(std::uint32_t lane, std::uint64_t height);
  std::array<std::uint64_t, INGRESS_LANE_COUNT> local_ingress_lane_tips_locked() const;
  bool handle_ingress_tips_locked(int peer_id, const p2p::IngressTipsMsg& msg);
  bool handle_ingress_range_locked(int peer_id, const p2p::IngressRangeMsg& msg, std::string* error = nullptr);
  // True while (peer_id, lane) has an unexpired outstanding range request; erases an expired one.
  bool ingress_range_request_outstanding_locked(int peer_id, std::uint32_t lane);
  bool send_ingress_range_request_locked(int peer_id, const p2p::GetIngressRangeMsg& req);
  bool maybe_request_forward_sync_block_locked(int preferred_peer_id = 0);
  bool maybe_request_candidate_transition_locked(int peer_id, const Hash32& transition_id);
  bool next_height_requires_repair_locked(std::string* reason = nullptr) const;
  bool maybe_repair_next_height_locked(std::uint64_t now_ms, std::string* reason = nullptr);
  bool has_peer_endpoint(const std::string& host, std::uint16_t port) const;
  bool should_mute_peer_locked(int peer_id) const;
  std::size_t peer_count() const;
  std::size_t established_peer_count() const;
  // Why a wallet's submission cannot reach the chain from here, or empty (detail::submission_refusal).
  std::string submission_refusal_locked() const;
  std::size_t outbound_peer_count() const;
  std::string peer_ip_for_locked(int peer_id) const;
  bool is_bootstrap_peer_ip(const std::string& ip) const;
  bool suppress_self_endpoint_locked(const std::string& endpoint);
  bool is_self_endpoint_suppressed_locked(const std::string& endpoint) const;
  std::optional<p2p::NetAddress> addrman_address_for_peer(const p2p::PeerInfo& info) const;
  std::optional<p2p::NetAddress> advertised_endpoint_locked() const;
  std::optional<p2p::NetAddress> current_advertised_endpoint() const;
  bool inbound_ip_counts_for_reachability(const std::string& ip) const;
  // Updates the tracker and logs state changes; fills the snapshot's inbound_* fields.
  void update_inbound_reachability_locked(storage::NodeRuntimeStatusSnapshot* snapshot);
  void maybe_refresh_nat_pmp_external_endpoint(std::uint64_t now_ms);
  void refresh_ipv4_port_mapping(std::uint64_t now_ms);
  void fill_reachability_advice_fields_locked(storage::NodeRuntimeStatusSnapshot* snapshot) const;
  void refresh_ipv6_pinhole(std::uint64_t now_ms);
  void maybe_refresh_upnp_igd_external_endpoint(std::uint64_t now_ms);
  void maybe_refresh_stun_external_endpoint(std::uint64_t now_ms);
  // Dial-back verification of announced endpoints (p2p/dialback.hpp): closes finished probes,
  // expires stuck ones and starts the probe thread when probes are due.
  void maybe_run_dialback(std::uint64_t now_ms);
  void handle_dialback_outcome_locked(const p2p::DialbackTracker::Outcome& outcome);
  void maybe_log_update_notice(std::uint64_t now_ms);
  storage::NodeRuntimeStatusSnapshot build_runtime_status_snapshot_locked(std::uint64_t now_ms);
  void score_peer_locked(int peer_id, p2p::MisbehaviorReason reason, const std::string& note);
  void score_peer(int peer_id, p2p::MisbehaviorReason reason, const std::string& note);
  // Ban check for code that does not hold mu_ (connect, accept filter, dialing); discipline_ is guarded by mu_.
  bool ip_banned(const std::string& ip) const;
  bool should_mute_peer(int peer_id) const;
  void prune_caches_locked(std::uint64_t height, std::uint32_t round);
  bool check_rate_limit_locked(int peer_id, std::uint16_t msg_type);
  bool check_sync_transition_rate_limit_locked(int peer_id);
  std::string consensus_state_locked(std::uint64_t now_ms, std::size_t* observed_signers = nullptr,
                                     std::size_t* quorum_threshold = nullptr) const;
  QuorumDiagnosis quorum_diagnosis_locked(std::uint64_t now_ms) const;
  std::size_t active_operator_count_for_height_locked(std::uint64_t height) const;
  std::uint64_t effective_validator_min_bond_for_height(std::uint64_t height) const;
  std::uint64_t effective_validator_bond_max_for_height(std::uint64_t height) const;
  std::uint64_t effective_min_relay_fee_for_height(std::uint64_t height) const;
  SpecialValidationContext special_validation_context_locked(std::uint64_t height) const;
  bool start_lightserver_child();
  void stop_lightserver_child();
  bool reap_lightserver_child(bool verbose);
  bool preflight_lightserver_bind(std::string* err) const;
  std::optional<std::string> detect_possible_public_ip() const;
  std::string lightserver_mode_name() const;
  std::string lightserver_binary_path(bool* sibling_found = nullptr) const;
  bool lightserver_is_public() const;
  // Where the P2P-port proxy reaches the lightserver (an IPv4 literal); nullopt: it cannot.
  std::optional<std::string> lightserver_proxy_upstream() const;
  bool lightserver_on_p2p_active() const;
  // http://<advertised endpoint>/rpc once inbound reachability is proven for that endpoint.
  std::optional<std::string> auto_lightserver_url_locked() const;
  void arm_round0_deadline_locked(std::uint64_t now_ms);

  std::uint64_t now_unix() const;
  std::uint64_t now_ms() const;
  void log_line(const std::string& s) const;
  // Per-message P2P/consensus chatter (recv/send, soft rejects, tip exchange): written only with
  // FINALIS_LOG_TRACE=1, so default logs carry events, not traffic.
  void log_trace(const std::string& s) const;
  // disable_p2p mode only: the other in-process nodes on the local bus (snapshot, excludes this).
  std::vector<Node*> local_bus_peers() const;
  // Calls fn(peer) for each local-bus peer; no-op unless running_. If fn returns bool,
  // returning true stops the iteration.
  void for_each_local_bus_peer(auto&& fn) {
    if (!running_) return;
    for (Node* peer : local_bus_peers()) {
      if constexpr (std::is_same_v<decltype(fn(peer)), bool>) {
        if (fn(peer)) return;
      } else {
        fn(peer);
      }
    }
  }
  void spawn_local_bus_task(std::function<void()> fn);
  void join_local_bus_tasks();

  NodeConfig cfg_;
  storage::DB db_;
  mutable std::mutex mu_;

  std::uint64_t finalized_height_{0};
  consensus::FinalizedIdentity finalized_identity_{};
  Hash32 finalized_randomness_{};
  std::map<std::uint64_t, Hash32> committee_epoch_randomness_cache_;
  std::uint64_t protocol_reserve_balance_units_{0};
  mutable std::map<std::uint64_t, storage::FinalizedCommitteeCheckpoint> finalized_committee_checkpoints_;
  // Result of validate_next_epoch_checkpoint_from_state, which re-derives the whole checkpoint
  // (including per-operator ticket nonce search). Keyed on everything it reads, so a finalize,
  // state change, or resync misses the cache rather than needing explicit invalidation.
  struct NextEpochCheckpointValidation {
    std::uint64_t epoch_start{0};
    std::uint64_t finalized_height{0};
    Hash32 state_commitment{};
    storage::FinalizedCommitteeCheckpoint checkpoint;
    bool valid{false};
    std::string error;
  };
  mutable std::optional<NextEpochCheckpointValidation> next_epoch_checkpoint_validation_cache_;
  mutable std::map<std::uint64_t, storage::EpochRewardSettlementState> epoch_reward_states_;
  std::string last_test_hook_error_;
  bool init_requires_operator_action_{false};
  std::uint32_t current_round_{0};
  std::uint64_t round_started_ms_{0};
  std::uint64_t round0_deadline_ms_{0};
  bool reconnect_round_reset_pending_{false};
  bool repair_mode_{false};
  std::uint64_t repair_target_height_{0};
  std::string repair_reason_;
  std::uint64_t repair_started_ms_{0};
  std::uint64_t last_repair_log_ms_{0};

  consensus::ValidatorRegistry validators_;
  ConfidentialPolicy confidential_policy_{};
  UtxoSetV2 utxos_;
  mempool::Mempool mempool_;
  consensus::VoteTracker votes_;      // precommits
  consensus::VoteTracker prevotes_;
  consensus::TimeoutVoteTracker timeout_votes_;
  p2p::ConnectionDiscipline discipline_{30, 100, 600};  // guarded by mu_; per connection; IP ban after repeated strikes
  p2p::VoteVerifyCache vote_verify_cache_{20'000};
  p2p::VoteVerifyCache invalid_vote_verify_cache_{20'000};
  p2p::VoteVerifyCache prevote_verify_cache_{20'000};
  p2p::VoteVerifyCache invalid_prevote_verify_cache_{20'000};
  p2p::RecentHashCache invalid_message_payloads_{16'384};
  p2p::RecentHashCache accepted_propose_payloads_{4'096};
  p2p::RecentHashCache accepted_block_payloads_{4'096};
  p2p::RecentHashCache accepted_tx_payloads_{16'384};
  std::map<int, std::map<std::uint16_t, p2p::TokenBucket>> msg_rate_buckets_;
  std::map<int, p2p::TokenBucket> vote_verify_buckets_;
  std::map<int, p2p::TokenBucket> tx_verify_buckets_;
  // Node-wide budget of TxTimed SWE proof checks from the network (per second; a block holds at most
  // kMaxTimedTxPerBlock of them).
  p2p::TokenBucket timed_verify_bucket_{16.0, 4.0};
  // Outbound GET_TRANSITION_BY_HEIGHT budget per sync peer (see kSyncRequestBurst).
  std::map<int, p2p::TokenBucket> sync_request_out_buckets_;
  std::map<Hash32, std::size_t> candidate_block_sizes_;
  std::map<Hash32, ValidatorJoinRequest> validator_join_requests_;
  std::map<Hash32, std::uint64_t> requested_sync_artifacts_;
  std::map<std::uint64_t, std::uint64_t> requested_sync_heights_;
  std::map<std::pair<std::uint64_t, int>, std::uint64_t> requested_sync_height_peers_;
  std::map<int, std::string> peer_ip_cache_;
  std::map<int, bool> peer_inbound_cache_;
  std::map<int, std::uint64_t> peer_keepalive_ms_;
  std::map<int, std::uint64_t> peer_last_finalized_tip_request_ms_;
  std::map<int, std::uint64_t> peer_last_ingress_tips_sent_ms_;
  std::map<int, std::uint64_t> peer_last_ingress_tips_request_ms_;
  std::map<int, std::uint64_t> peer_tx_relay_backoff_until_ms_;
  std::map<std::uint64_t, std::size_t> sync_height_rr_cursor_;
  // Log/request throttles keyed by peer-supplied values (IPs, epochs, heights): cleared when they reach
  // this size so a peer cannot grow them without bound. Clearing only loses throttle state.
  static constexpr std::size_t kMaxThrottleEntries = 4096;
  template <typename Map>
  static void bound_throttle_map(Map& map) {
    if (map.size() >= kMaxThrottleEntries) map.clear();
  }
  std::map<std::string, std::uint64_t> invalid_frame_log_ms_;
  std::map<std::string, std::uint64_t> addr_drop_log_ms_;
  std::uint64_t rejected_network_id_{0};
  std::uint64_t rejected_protocol_version_{0};
  std::uint64_t rejected_pre_handshake_{0};
  std::uint64_t rejected_consensus_rules_{0};
  // Validator pubkeys (as claimed in VERSION) last rejected for a different consensus-rules fingerprint,
  // with the time seen. Diagnostic only: feeds halt_reason, never consensus.
  std::map<PubKey32, std::uint64_t> other_rules_validators_seen_ms_;
  std::uint64_t validator_min_bond_{BOND_AMOUNT};
  std::uint64_t validator_bond_min_amount_{BOND_AMOUNT};
  std::uint64_t validator_bond_max_amount_{BOND_AMOUNT};
  std::uint64_t validator_warmup_blocks_{WARMUP_BLOCKS};
  std::uint64_t validator_cooldown_blocks_{0};
  std::uint64_t validator_join_limit_window_blocks_{0};
  std::uint32_t validator_join_limit_max_new_{0};
  std::uint64_t validator_join_window_start_height_{0};
  std::uint32_t validator_join_count_in_window_{0};
  std::uint64_t validator_liveness_window_blocks_{10'000};
  std::uint64_t validator_liveness_window_start_height_{0};
  std::uint32_t validator_miss_rate_suspend_threshold_percent_{30};
  std::uint32_t validator_miss_rate_exit_threshold_percent_{60};
  std::uint64_t validator_suspend_duration_blocks_{1'000};
  std::size_t last_participation_eligible_signers_{0};
  struct BufferedSyncFrontier {
    FrontierProposal proposal;
    std::optional<FinalityCertificate> certificate;
    std::vector<IngressCertificate> lane_certificates;
    int from_peer_id{0};
    std::size_t bytes{0};
  };
  // SECURITY: future-height certificates can only be checked for self-consistency until the
  // committee for that height is known, so the buffer is bounded (height window, per-height
  // candidates, total bytes) and keeps one candidate per peer instead of first-writer-wins.
  static constexpr std::uint64_t kMaxBufferedSyncAhead = 256;
  static constexpr std::size_t kMaxBufferedSyncCandidatesPerHeight = 4;
  static constexpr std::size_t kMaxBufferedSyncBytes = 256 * 1024 * 1024;
  std::map<Hash32, FrontierProposal> candidate_frontier_proposals_;
  // Proposals this node would vote for but cannot yet: some certified ingress records are missing
  // locally. Keyed by transition id; value is the proposal message and the peer it came from.
  static constexpr std::size_t kMaxDeferredCertifiedVotes = 16;
  std::map<Hash32, std::pair<p2p::ProposeMsg, int>> deferred_certified_votes_;
  // Transitions whose next_state_commitment this node recomputed and matched, with their height. A
  // transition names its parent, so a match stays valid; entries at finalized heights are dropped.
  mutable std::map<Hash32, std::uint64_t> post_state_verified_transitions_;
  std::map<Hash32, std::uint64_t> prewarmed_timed_transitions_;  // transition id -> height
  // The state produced by the most recently verified transition, reused when that transition
  // finalizes on the same parent instead of executing it a second time.
  struct VerifiedNextState {
    Hash32 parent_id{};
    Hash32 transition_id{};
    consensus::CanonicalDerivedState state;
    std::set<Hash32> accepted_txids;
  };
  mutable std::optional<VerifiedNextState> verified_next_state_;
  std::string fast_start_result_;
  std::map<std::uint64_t, std::vector<BufferedSyncFrontier>> buffered_sync_frontiers_;
  std::size_t buffered_sync_bytes_{0};
  // Valid value per height: the highest-round polka (prevote quorum). Its proposal is kept in
  // candidate_frontier_proposals_ and persisted under kConsensusLockedProposalPrefix.
  std::map<std::uint64_t, QuorumCertificate> valid_polka_by_height_;
  std::map<std::uint64_t, TimeoutCertificate> highest_tc_by_height_;
  // (locked transition id, locked round), set on a polka in the current round before precommitting.
  std::map<std::uint64_t, std::pair<Hash32, std::uint32_t>> local_vote_locks_;
  // Prevotes this node signed, per (height, round). Durable: a restart must not prevote twice.
  std::map<std::pair<std::uint64_t, std::uint32_t>, Hash32> local_prevotes_;
  // Heights whose persisted safety state was unreadable at startup (see kConsensusSafetyQuarantinePrefix).
  // SAFETY: nothing is signed or proposed at these heights until they finalize.
  std::set<std::uint64_t> abstain_heights_;
  // Test override of consensus::known_upgrades (set_upgrade_state_for_test).
  std::optional<std::vector<consensus::UpgradeDef>> known_upgrades_for_test_;
  std::vector<consensus::UpgradeDef> known_upgrades_locked() const;
  struct FinalizedTipVotes {
    std::uint64_t height{0};
    std::uint32_t round{0};
    Hash32 transition_id{};
    std::set<PubKey32> committee;
    std::map<PubKey32, Sig64> sigs;
  };
  FinalizedTipVotes finalized_tip_votes_;
  std::set<PubKey32> locally_observed_equivocators_;
  std::map<std::tuple<std::uint64_t, std::uint32_t, PubKey32>, Hash32> observed_proposals_;
  std::map<std::pair<std::uint64_t, std::uint32_t>, bool> proposed_in_round_;
  std::set<std::pair<std::uint64_t, std::uint32_t>> local_vote_reservations_;
  std::set<std::pair<std::uint64_t, std::uint32_t>> local_timeout_vote_reservations_;
  // Rounds this node has signed a timeout vote for. It never votes in such a round afterwards
  // (a late vote can complete a QC after the round was abandoned). Unlike the reservations above,
  // round resets do not clear it; only finalization of the height does.
  std::set<std::pair<std::uint64_t, std::uint32_t>> local_timed_out_rounds_;
  std::map<std::tuple<std::uint64_t, std::uint32_t, PubKey32, Sig64>, std::uint64_t> seen_timeout_vote_messages_ms_;
  std::map<std::tuple<std::uint64_t, std::uint32_t, PubKey32, std::string>, std::uint32_t>
      timeout_vote_soft_reject_log_counts_;
  std::set<std::pair<std::uint64_t, std::uint32_t>> logged_committee_rounds_;
  std::map<std::uint64_t, consensus::EpochBestTicket> local_epoch_tickets_;
  // The event loop asks for the local ticket every tick; its nonce search depends only on these inputs.
  struct LocalTicketSearch {
    std::uint64_t epoch{0};
    Hash32 anchor{};
    PubKey32 participant{};
    std::optional<consensus::EpochBestTicket> best;
  };
  mutable std::optional<LocalTicketSearch> local_ticket_search_;
  std::optional<consensus::CanonicalDerivedState> canonical_state_;
  consensus::ConfidentialSupplyAuditResult last_confidential_supply_audit_;
  std::uint64_t last_open_epoch_ticket_epoch_{0};
  std::map<std::pair<int, std::uint64_t>, std::uint64_t> epoch_ticket_request_ms_;
  std::uint64_t epoch_reconcile_peer_cursor_{0};
  std::map<std::tuple<int, std::uint64_t, std::string>, std::pair<std::uint64_t, std::uint32_t>>
      epoch_ticket_reject_log_state_;
  std::map<std::pair<int, std::uint64_t>, std::pair<std::uint64_t, std::uint32_t>> epoch_reconcile_reject_log_state_;
  std::map<std::uint64_t, std::pair<std::uint64_t, std::uint32_t>> epoch_reconcile_closed_rebuild_log_state_;
  std::set<std::pair<std::uint32_t, std::uint64_t>> quarantined_ingress_records_;
#ifdef _WIN32
  std::map<std::uint64_t, std::uint64_t> windows_settlement_epoch_reconcile_ms_;
#endif
  availability::AvailabilityPersistentState availability_state_;
  bool availability_state_rebuild_triggered_{false};
  std::string availability_state_rebuild_reason_;

  crypto::KeyPair local_key_;
  bool is_validator_{false};
  // Verified time signatures by height and committee index (finalized tip and one height either side).
  std::map<std::uint64_t, std::map<std::uint32_t, crypto::BlsSignature>> time_signatures_;
  std::uint64_t local_time_signature_height_{0};  // highest height this node has signed
  // Verified signatures for pending long-lock openings, by (unlock height, key set root) and key index.
  std::map<std::pair<std::uint64_t, Hash32>, std::map<std::uint32_t, crypto::BlsSignature>> long_time_signatures_;
  // This node's signatures for pending openings, by height, re-sent every round timeout.
  std::map<std::uint64_t, p2p::TimeSignatureMsg> local_long_time_signatures_;
  std::uint64_t last_long_time_signature_broadcast_ms_{0};
  // Admitted TxTimed envelopes awaiting a block (the mempool holds AnyTx only).
  std::map<Hash32, TxTimed> timed_pool_;
  static constexpr std::size_t kMaxTimedPoolEntries = 256;
  // This node's signature on the tip, re-sent every round timeout until the next height finalizes
  // (a lost message must not leave the next proposer short of the threshold).
  std::optional<p2p::TimeSignatureMsg> local_time_signature_;
  std::uint64_t last_time_signature_broadcast_ms_{0};
  std::uint64_t last_time_signature_wait_log_ms_{0};

  std::atomic<bool> running_{false};
  // SAFETY (fail-stop): set when a write of consensus safety state (vote lock, prevote record,
  // valid polka) or of a finalization failed, directly by that path; and by the event loop for any
  // other failed DB write (the DB fences itself, so safety_storage_failed() is already true). Never
  // cleared in this process. Written only under mu_, before mu_ is released. Read under mu_ by every
  // signing site (sign_consensus_locked) and without mu_ by the send helpers (broadcast_*), the
  // event loop and stop(). A message that passes the send check was signed before the flag was set
  // (or the DB fenced), i.e. from durable state.
  std::atomic<bool> safety_storage_failed_{false};
  std::string safety_storage_failure_;  // "operation: reason" of the first failure; under mu_
  // Validator-key signatures made by sign_consensus_locked / vrf_prove_consensus_locked, and the count
  // when fail-stop began; tests check that the two stay equal. Both under mu_.
  mutable std::uint64_t consensus_signatures_{0};
  std::uint64_t consensus_signatures_at_fail_stop_{0};
  std::thread loop_thread_;
  std::thread freeze_watchdog_thread_;
  std::thread outbound_dial_thread_;
  std::atomic<bool> outbound_dial_active_{false};
  std::atomic<bool> outbound_dial_stop_{false};
  std::atomic<std::uint64_t> event_loop_ticks_{0};
  std::function<void(const std::string&)> freeze_handler_;
  void freeze_watchdog_loop();
  mutable std::mutex local_bus_tasks_mu_;
  std::vector<std::thread> local_bus_tasks_;
  p2p::PeerManager p2p_;

  std::atomic<bool> pause_proposals_{false};
  std::atomic<bool> drop_time_signature_broadcasts_{false};
  // Throttle for log_line's explicit flush (see its definition) -- mutable
  // since log_line is const, atomic since it's read/written from every
  // thread that logs, with no mu_ protection over just this timestamp.
  mutable std::atomic<std::uint64_t> last_log_flush_ms_{0};
  std::uint64_t last_seed_attempt_ms_{0};
  std::uint64_t last_addrman_save_ms_{0};
  std::uint64_t next_update_notice_check_ms_{0};
  std::uint64_t last_summary_log_ms_{0};
  std::uint64_t last_liveness_log_ms_{0};
  std::uint64_t last_tc_no_qc_log_ms_{0};
  std::uint64_t last_round0_no_quorum_log_ms_{0};
  std::uint64_t tc_no_qc_height_{0};
  std::uint32_t tc_no_qc_last_round_{0};
  std::uint32_t tc_no_qc_round_streak_{0};
  std::uint64_t last_finalized_progress_ms_{0};
  std::uint64_t last_consensus_rebroadcast_ms_{0};
  std::uint64_t last_tx_reforward_ms_{0};
  std::size_t tx_reforward_cursor_{0};
  // Per-term certifier choice, computed once per term from finalized transitions.
  struct IngressCertifierTerm {
    std::uint64_t term_start{0};
    std::vector<PubKey32> committee;
    std::set<PubKey32> live;
  };
  std::optional<IngressCertifierTerm> ingress_certifier_term_;
  // Records relayed to every validator because their certifier was unreachable: txid -> term start.
  std::map<Hash32, std::uint64_t> ingress_relayed_all_term_;
  std::uint64_t ingress_relay_all_count_{0};
#ifdef FINALIS_CHAOS_BYZANTINE
  // CHAOS TEST BUILDS ONLY (scripts/chaos_devnet.py --byzantine): this validator prevotes and
  // precommits every proposal it sees, ignoring every safety rule, and equivocates as leader.
  bool chaos_byzantine_{false};
  std::uint64_t chaos_equivocation_nonce_{0};
  // CHAOS TEST BUILDS ONLY (scripts/chaos_devnet.py --upgrade): FINALIS_CHAOS_KNOWN_UPGRADE=<name> gives
  // this binary one upgrade, id upgrade_id(name, sha256(name)), as a release implementing it would.
  std::optional<consensus::UpgradeDef> chaos_known_upgrade_;
#endif
  std::uint64_t last_finalized_tip_poll_ms_{0};
  std::size_t finalized_tip_poll_cursor_{0};
  std::uint64_t last_missing_next_cert_stall_log_ms_{0};
  std::uint32_t registration_ready_streak_{0};
  std::uint64_t last_runtime_status_persist_ms_{0};
  // Last snapshot written to the DB, and when: unchanged snapshots are rewritten only to stay fresh.
  std::optional<storage::NodeRuntimeStatusSnapshot> last_persisted_runtime_status_;
  std::uint64_t last_runtime_status_write_ms_{0};
  bool pause_background_writes_{false};  // tests only, guarded by mu_
  std::atomic<std::int64_t> clock_offset_s_for_test_{0};
  std::atomic<bool> ignore_proposal_waits_for_test_{false};
  std::uint64_t last_validators_addrman_persist_height_{0};
  std::optional<p2p::NetAddress> stun_external_endpoint_;
  std::optional<p2p::NetAddress> stun_candidate_endpoint_;
  std::uint32_t stun_candidate_hits_{0};
  std::uint64_t stun_candidate_since_ms_{0};
  bool stun_endpoint_change_pending_{false};
  std::uint64_t stun_backoff_until_ms_{0};
  struct StunServerBackoffState {
    std::uint32_t fail_count{0};
    std::uint64_t next_allowed_ms{0};
    std::uint64_t last_attempt_ms{0};
    std::string last_error_code;
  };
  std::map<std::string, StunServerBackoffState> stun_server_backoff_;
  std::string stun_last_server_;
  std::string stun_last_error_code_;
  bool stun_last_success_{false};
  std::uint64_t stun_last_attempt_ms_{0};
  std::uint64_t stun_last_success_ms_{0};
  // Wall-clock copies of the steady-clock STUN times above, for the runtime status snapshot.
  std::uint64_t stun_last_attempt_unix_ms_{0};
  std::uint64_t stun_last_success_unix_ms_{0};
  std::uint64_t stun_backoff_until_unix_ms_{0};
  // Inbound reachability of the announced endpoint, judged only from peers that dialed in (no
  // dial-back request). Steady-clock times, except the _unix_ one reported in status.
  std::string inbound_reach_endpoint_;
  std::uint64_t inbound_reach_since_ms_{0};
  std::uint64_t last_public_inbound_ms_{0};
  std::uint64_t last_public_inbound_unix_ms_{0};
  std::string inbound_reachability_logged_;
  bool loopback_inbound_counts_for_test_{false};
  // Dial-back (p2p/dialback.hpp). instance_id_ is random per process and sent as VERSION tag
  // "instance": a probe of an announced endpoint verifies it when the node there shows the same id.
  const std::string instance_id_{p2p::make_dialback_instance_id()};
  p2p::DialbackTracker dialback_;
  std::map<int, std::uint64_t> dialback_close_at_ms_;  // probe connections, closed shortly after VERSION
  std::thread dialback_thread_;
  std::atomic<bool> dialback_active_{false};
  std::optional<p2p::NetAddress> nat_pmp_external_endpoint_;
  bool nat_pmp_last_success_{false};
  std::string nat_pmp_last_error_code_;
  std::uint64_t nat_pmp_last_attempt_ms_{0};
  std::uint64_t nat_pmp_last_success_ms_{0};
  std::uint64_t nat_pmp_mapping_expires_ms_{0};
  std::uint64_t nat_pmp_next_refresh_ms_{0};
  std::uint32_t nat_pmp_consecutive_failures_{0};
  // PCP/NAT-PMP requests wait on the router, so they run here, not on the event loop.
  std::thread port_mapping_thread_;
  std::atomic<bool> port_mapping_active_{false};
  bool pcp_ipv4_nat_pmp_only_{false};  // the router answered PCP in NAT-PMP format
  std::string ipv4_mapping_protocol_;  // pcp or nat-pmp: what made nat_pmp_external_endpoint_
  std::string pcp_ipv6_last_error_;
  std::string lightserver_announce_state_{"off"};  // see NodeRuntimeStatusSnapshot
  p2p::pcp::Nonce pcp_ipv4_nonce_{};
  std::optional<p2p::NetAddress> pcp_ipv6_endpoint_;
  std::string pcp_ipv6_client_ip_;  // the address the pinhole is for; another one is a new mapping
  p2p::pcp::Nonce pcp_ipv6_nonce_{};
  std::uint64_t pcp_ipv6_expires_ms_{0};
  std::uint64_t pcp_ipv6_next_refresh_ms_{0};
  std::uint32_t pcp_ipv6_consecutive_failures_{0};
  // The STUN IPv4 endpoint that stayed not_seen: while STUN reports it, the pinhole is announced instead.
  std::string stun_not_seen_key_;
  std::optional<p2p::NetAddress> upnp_igd_external_endpoint_;
  bool upnp_igd_last_success_{false};
  std::string upnp_igd_last_error_code_;
  std::uint64_t upnp_igd_last_attempt_ms_{0};
  std::uint64_t upnp_igd_last_success_ms_{0};
  std::uint64_t upnp_igd_mapping_expires_ms_{0};
  std::uint64_t upnp_igd_next_refresh_ms_{0};
  std::uint32_t upnp_igd_consecutive_failures_{0};
  std::vector<std::string> bootstrap_peers_;
  std::vector<std::string> validators_bootstrap_peers_;
  std::vector<std::string> dns_seed_peers_;
  std::set<std::string> preflight_checked_seeds_;
  std::set<std::string> self_peer_endpoints_;
  std::uint64_t last_peer_discipline_decay_unix_{0};
  p2p::AddrMan addrman_{10'000};
  ChainId chain_id_{};
  Hash32 consensus_domain_{};  // consensus_chain_domain(cfg_.network, chain_id_), signed into every vote
  std::optional<Hash32> expected_genesis_hash_;
  std::string genesis_source_hint_{"embedded"};
  std::set<int> getaddr_requested_peers_;
  p2p::EndpointTable endpoints_;
  std::optional<crypto::KeyPair> endpoint_key_;
  std::optional<p2p::EndpointAnnouncement> own_endpoint_;
  bool own_endpoint_verified_{false};  // its URL was seen to reach this node's lightserver
  std::atomic<int> endpoint_self_check_{0};
  std::string endpoint_self_check_detail_;
  std::thread endpoint_self_check_thread_;
  std::uint64_t next_endpoint_self_check_ms_{0};
  std::set<int> endpoints_requested_peers_;
  std::mt19937_64 endpoint_rng_{std::random_device{}()};
  std::uint64_t last_endpoint_pull_ms_{0};
  std::uint64_t last_endpoint_persist_ms_{0};
  bool endpoints_dirty_{false};
  std::string last_bootstrap_source_{"none"};
  std::string mining_log_path_;
  bool bootstrap_template_mode_{false};
  std::optional<PubKey32> bootstrap_validator_pubkey_;
  mutable std::uint64_t last_logged_bootstrap_committee_height_{0};
  mutable std::uint64_t last_logged_bootstrap_committee_epoch_{0};
  mutable std::uint64_t last_logged_missing_bootstrap_committee_height_{0};
  std::uint64_t startup_ms_{0};
  std::map<int, PubKey32> peer_validator_pubkeys_;
  std::set<int> lightserver_peers_;  // by their VERSION: relays of wallet submissions, not the network
  std::map<int, p2p::FinalizedTipMsg> peer_finalized_tips_;
  std::map<int, std::uint64_t> peer_finalized_tip_seen_ms_;
  std::map<std::pair<int, std::uint64_t>, std::uint64_t> get_transition_by_height_last_req_ms_;
  std::map<int, std::uint64_t> get_transition_by_height_last_progress_height_;
  std::map<int, std::uint64_t> get_transition_by_height_last_progress_ms_;
  std::map<std::string, std::pair<std::uint64_t, std::uint64_t>> send_frontier_by_height_log_state_;
  std::map<int, p2p::IngressTipsMsg> peer_ingress_tips_;
  std::map<std::pair<int, std::uint32_t>, p2p::GetIngressRangeMsg> requested_ingress_ranges_;
  // Send time of each requested_ingress_ranges_ entry. A peer that lacks a range never answers, so
  // entries older than kIngressRangeRequestTimeoutMs are dropped instead of blocking (peer, lane).
  std::map<std::pair<int, std::uint32_t>, std::uint64_t> requested_ingress_range_sent_ms_;
  std::optional<FrontierProposal> last_broadcast_finalized_frontier_;
  std::optional<FinalityCertificate> last_broadcast_finality_certificate_;
  // Finalization broadcasts queued under mu_ and sent by
  // flush_pending_finalized_broadcasts() after mu_ is released: a socket send
  // can block, and a failed send re-enters the peer-event callback, which locks mu_.
  std::vector<std::pair<FrontierProposal, FinalityCertificate>> pending_finalized_broadcasts_;
  // This node's precommits produced under mu_ on paths that cannot send; flushed with the above.
  std::vector<Vote> pending_local_precommits_;
  bool pending_finalized_tip_broadcast_{false};
  bool restart_debug_{false};
  mutable std::mutex lightserver_mu_;
  int lightserver_pid_{-1};
  std::string lightserver_exec_path_;
};

std::optional<NodeConfig> parse_args(int argc, char** argv);

}  // namespace finalis::node
