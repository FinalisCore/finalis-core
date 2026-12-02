// SPDX-License-Identifier: MIT

#include "onboarding/validator_onboarding.hpp"

#include <ctime>
#include <filesystem>
#include <limits>
#include <map>
#include <memory>
#include <mutex>

#include "common/address.hpp"
#include "common/chain_id.hpp"
#include "codec/bytes.hpp"
#include "consensus/canonical_derivation.hpp"
#include "consensus/monetary.hpp"
#include "consensus/randomness.hpp"
#include "crypto/hash.hpp"
#include "common/keystore.hpp"
#include "lightserver/client.hpp"
#include "onboarding/join_sends.hpp"
#include "wallet/send_flow.hpp"
#include "utxo/confidential_tx.hpp"
#include "utxo/signing.hpp"
#include "utxo/validate.hpp"

namespace finalis::onboarding {
namespace {

using consensus::ValidatorStatus;

constexpr std::uint64_t kOnboardingFinalizationTimeoutMs = 20 * 60 * 1000;
constexpr std::uint64_t kOnboardingResendMs = 30 * 1000;  // after an answer without a verdict

std::mutex g_onboarding_lock_index_mu;
std::map<std::string, std::shared_ptr<std::mutex>> g_onboarding_locks;

std::uint64_t now_unix_ms() {
  return static_cast<std::uint64_t>(std::time(nullptr)) * 1000ULL;
}

std::string hex_pubkey(const PubKey32& pub) {
  return hex_encode(Bytes(pub.begin(), pub.end()));
}

std::shared_ptr<std::mutex> onboarding_lock_for_pubkey(const PubKey32& pub) {
  const auto key = hex_pubkey(pub);
  std::lock_guard<std::mutex> guard(g_onboarding_lock_index_mu);
  auto& slot = g_onboarding_locks[key];
  if (!slot) slot = std::make_shared<std::mutex>();
  return slot;
}

std::string make_onboarding_id(const PubKey32& pub) {
  const auto hash = crypto::sha256(Bytes(pub.begin(), pub.end()));
  return hex_encode(Bytes(hash.begin(), hash.begin() + 12));
}

bool readiness_snapshot_is_fresh(const storage::NodeRuntimeStatusSnapshot& snapshot, std::uint64_t now_ms) {
  if (snapshot.captured_at_unix_ms == 0 || snapshot.captured_at_unix_ms > now_ms) return false;
  return (now_ms - snapshot.captured_at_unix_ms) <= kOnboardingReadinessFreshnessMs;
}

bool readiness_snapshot_allows_registration(const storage::NodeRuntimeStatusSnapshot& snapshot, std::uint64_t now_ms,
                                            std::string* reason) {
  if (!snapshot.registration_ready) {
    if (reason) {
      *reason = snapshot.readiness_blockers_csv.empty() ? "registration readiness false" : snapshot.readiness_blockers_csv;
    }
    return false;
  }
  // FIX: A stale readiness snapshot cannot authorize a new bond registration.
  if (!readiness_snapshot_is_fresh(snapshot, now_ms)) {
    if (reason) *reason = "stale_runtime_snapshot";
    return false;
  }
  return true;
}

ValidatorOnboardingBroadcastOutcome onboarding_broadcast_outcome_from_lightserver(lightserver::BroadcastOutcome outcome) {
  switch (outcome) {
    case lightserver::BroadcastOutcome::Sent:
      return ValidatorOnboardingBroadcastOutcome::SENT;
    case lightserver::BroadcastOutcome::Rejected:
      return ValidatorOnboardingBroadcastOutcome::REJECTED;
    case lightserver::BroadcastOutcome::Ambiguous:
      return ValidatorOnboardingBroadcastOutcome::AMBIGUOUS;
  }
  return ValidatorOnboardingBroadcastOutcome::NONE;
}

bool broadcast_outcome_is_post_broadcast(ValidatorOnboardingBroadcastOutcome outcome) {
  return outcome == ValidatorOnboardingBroadcastOutcome::SENT ||
         outcome == ValidatorOnboardingBroadcastOutcome::REJECTED ||
         outcome == ValidatorOnboardingBroadcastOutcome::AMBIGUOUS;
}

Bytes serialize_runtime_snapshot(const storage::NodeRuntimeStatusSnapshot& snapshot) {
  codec::ByteWriter w;
  w.u8(snapshot.chain_id_ok ? 1 : 0);
  w.u8(snapshot.db_open ? 1 : 0);
  w.u64le(snapshot.local_finalized_height);
  w.u8(snapshot.observed_network_height_known ? 1 : 0);
  w.u64le(snapshot.observed_network_finalized_height);
  w.u64le(static_cast<std::uint64_t>(snapshot.healthy_peer_count));
  w.u64le(static_cast<std::uint64_t>(snapshot.established_peer_count));
  w.u64le(snapshot.finalized_lag);
  w.u8(snapshot.peer_height_disagreement ? 1 : 0);
  w.u8(snapshot.next_height_committee_available ? 1 : 0);
  w.u8(snapshot.next_height_proposer_available ? 1 : 0);
  w.u8(snapshot.bootstrap_sync_incomplete ? 1 : 0);
  w.u8(snapshot.registration_ready_preflight ? 1 : 0);
  w.u8(snapshot.registration_ready ? 1 : 0);
  w.u32le(snapshot.readiness_stable_samples);
  w.varbytes(Bytes(snapshot.readiness_blockers_csv.begin(), snapshot.readiness_blockers_csv.end()));
  w.u64le(snapshot.captured_at_unix_ms);
  return w.take();
}

std::optional<storage::NodeRuntimeStatusSnapshot> parse_runtime_snapshot(const Bytes& bytes) {
  storage::NodeRuntimeStatusSnapshot snapshot;
  if (!codec::parse_exact(bytes, [&](codec::ByteReader& r) {
        auto chain_ok = r.u8();
        auto db_open = r.u8();
        auto local_height = r.u64le();
        auto observed_known = r.u8();
        auto observed_height = r.u64le();
        auto healthy_peers = r.u64le();
        auto established_peers = r.u64le();
        auto lag = r.u64le();
        auto disagreement = r.u8();
        auto committee_available = r.u8();
        auto proposer_available = r.u8();
        auto bootstrap_incomplete = r.u8();
        auto ready_preflight = r.u8();
        auto ready = r.u8();
        auto stable_samples = r.u32le();
        auto blockers = r.varbytes();
        auto captured_at = r.u64le();
        if (!chain_ok || !db_open || !local_height || !observed_known || !observed_height || !healthy_peers ||
            !established_peers || !lag || !disagreement || !committee_available || !proposer_available ||
            !bootstrap_incomplete || !ready_preflight || !ready || !stable_samples || !blockers || !captured_at) {
          return false;
        }
        snapshot.chain_id_ok = (*chain_ok != 0);
        snapshot.db_open = (*db_open != 0);
        snapshot.local_finalized_height = *local_height;
        snapshot.observed_network_height_known = (*observed_known != 0);
        snapshot.observed_network_finalized_height = *observed_height;
        snapshot.healthy_peer_count = static_cast<std::size_t>(*healthy_peers);
        snapshot.established_peer_count = static_cast<std::size_t>(*established_peers);
        snapshot.finalized_lag = *lag;
        snapshot.peer_height_disagreement = (*disagreement != 0);
        snapshot.next_height_committee_available = (*committee_available != 0);
        snapshot.next_height_proposer_available = (*proposer_available != 0);
        snapshot.bootstrap_sync_incomplete = (*bootstrap_incomplete != 0);
        snapshot.registration_ready_preflight = (*ready_preflight != 0);
        snapshot.registration_ready = (*ready != 0);
        snapshot.readiness_stable_samples = *stable_samples;
        snapshot.readiness_blockers_csv = std::string(blockers->begin(), blockers->end());
        snapshot.captured_at_unix_ms = *captured_at;
        return true;
      })) {
    return std::nullopt;
  }
  return snapshot;
}

std::optional<keystore::ValidatorKey> load_key(const ValidatorOnboardingOptions& options, std::string* err) {
  keystore::ValidatorKey key;
  if (!keystore::load_validator_keystore(options.key_file, options.passphrase, &key, err)) return std::nullopt;
  return key;
}

bool open_db(const std::string& path, storage::DB* db, std::string* err) {
  if (!db->open(path)) {
    storage::DB readonly_probe;
    if (readonly_probe.open_readonly(path)) {
      readonly_probe.close();
      if (err) *err = "node database is locked by the running finalis-node process";
    } else {
      if (err) *err = "failed to open db";
    }
    return false;
  }
  return true;
}

bool open_db_readonly(const std::string& path, storage::DB* db, std::string* err) {
  if (!db->open_readonly(path)) {
    if (err) *err = "failed to open db";
    return false;
  }
  return true;
}

std::string validator_status_name(const std::optional<consensus::ValidatorInfo>& info) {
  if (!info.has_value()) return "NOT_REGISTERED";
  switch (info->status) {
    case ValidatorStatus::ONBOARDING:
      return "ONBOARDING";
    case ValidatorStatus::PENDING:
      return "PENDING";
    case ValidatorStatus::ACTIVE:
      return "ACTIVE";
    case ValidatorStatus::EXITING:
      return "EXITING";
    case ValidatorStatus::BANNED:
      return "BANNED";
    case ValidatorStatus::SUSPENDED:
      return "SUSPENDED";
  }
  return "UNKNOWN";
}

std::optional<ValidatorJoinRequest> find_join_request_for_pubkey(const std::map<Hash32, ValidatorJoinRequest>& requests,
                                                                 const PubKey32& pub) {
  for (const auto& [_, req] : requests) {
    if (req.validator_pubkey == pub) return req;
  }
  return std::nullopt;
}

bool state_holds_reservation(ValidatorOnboardingState state) {
  return state == ValidatorOnboardingState::SELECTING_UTXOS || state == ValidatorOnboardingState::BUILDING_JOIN_TX ||
         state == ValidatorOnboardingState::BROADCASTING_JOIN_TX ||
         state == ValidatorOnboardingState::WAITING_FOR_FINALIZATION ||
         state == ValidatorOnboardingState::PENDING_ACTIVATION;
}

bool state_is_live_attempt(ValidatorOnboardingState state) {
  return !validator_onboarding_state_terminal(state);
}

void set_error(ValidatorOnboardingRecord* record, const std::string& code, const std::string& message) {
  record->last_error_code = code;
  record->last_error_message = message;
  record->updated_at_unix_ms = now_unix_ms();
}

bool checked_add_u64(std::uint64_t a, std::uint64_t b, std::uint64_t* out) {
  if (a > std::numeric_limits<std::uint64_t>::max() - b) return false;
  *out = a + b;
  return true;
}

std::uint64_t rejoin_eligible_height(const consensus::ValidatorInfo& info, std::uint64_t cooldown_blocks) {
  if (info.last_exit_height == 0 || cooldown_blocks == 0) return info.last_exit_height;
  if (info.last_exit_height > std::numeric_limits<std::uint64_t>::max() - cooldown_blocks) {
    return std::numeric_limits<std::uint64_t>::max();
  }
  return info.last_exit_height + cooldown_blocks;
}

bool apply_rejoin_policy_error(ValidatorOnboardingRecord* record, const std::string& registry_error,
                               const std::optional<consensus::ValidatorInfo>& info, std::uint64_t cooldown_blocks) {
  if (registry_error != "validator_rejoin_exit_not_completed" && registry_error != "validator_rejoin_cooldown" &&
      registry_error != "validator_bond_outpoint_invalid") {
    return false;
  }
  if (registry_error == "validator_bond_outpoint_invalid") {
    set_error(record, "validator_bond_outpoint_invalid",
              "validator state invalid: bonded validator has non-genesis zero bond outpoint; requires state repair");
    record->rejoin_blocked_reason = registry_error;
    return true;
  }
  if (info.has_value()) record->rejoin_eligible_height = rejoin_eligible_height(*info, cooldown_blocks);
  if (registry_error == "validator_rejoin_exit_not_completed") {
    set_error(record, "validator_rejoin_exit_not_completed",
              "rejoin blocked: validator is EXITING and bonded; complete unbond withdrawal first");
  } else {
    set_error(record, "validator_rejoin_cooldown",
              "rejoin blocked: cooldown not elapsed; earliest is last_exit_height + cooldown_blocks");
  }
  record->rejoin_blocked_reason = registry_error;
  return true;
}

bool persist_record(storage::DB& db, const ValidatorOnboardingRecord& record, std::string* err) {
  if (!db.put_validator_onboarding_record(record.validator_pubkey, ValidatorOnboardingService::serialize_record(record))) {
    if (err) *err = "failed to persist onboarding record";
    return false;
  }
  return true;
}

consensus::ValidatorRegistry validator_registry_for_onboarding(const NetworkConfig& network,
                                                              const std::map<PubKey32, consensus::ValidatorInfo>& validators,
                                                              std::uint64_t height) {
  consensus::ValidatorRegistry registry;
  registry.set_rules(consensus::ValidatorRules{
      .min_bond = consensus::validator_min_bond_units(network, height, validators.size()),
      .warmup_blocks = network.validator_warmup_blocks,
      .cooldown_blocks = network.validator_cooldown_blocks,
  });
  for (const auto& [pub, info] : validators) registry.upsert(pub, info);
  return registry;
}

// Must equal the floor the node mempool/proposer and replay enforce; adaptive_min_bond is the
// committee-eligibility floor (see eligibility_bond_amount_for_onboarding), not the registration floor.
std::uint64_t registration_bond_amount_for_onboarding(const NetworkConfig& network, storage::DB& db,
                                                      std::uint64_t planning_height) {
  const auto registry = validator_registry_for_onboarding(network, db.load_validators(), planning_height);
  return consensus::effective_validator_min_bond_for_height(network, network.validator_min_bond,
                                                            network.validator_bond_min_amount, registry, planning_height);
}

std::uint64_t eligibility_bond_amount_for_onboarding(const NetworkConfig& network, storage::DB& db,
                                                     std::uint64_t planning_height, std::uint64_t registration_bond_amount) {
  const auto epoch_start = consensus::committee_epoch_start(std::max<std::uint64_t>(1, planning_height), network.committee_epoch_blocks);
  if (auto checkpoint = db.get_finalized_committee_checkpoint(epoch_start); checkpoint.has_value() &&
      checkpoint->adaptive_min_bond != 0) {
    return std::max<std::uint64_t>(registration_bond_amount, checkpoint->adaptive_min_bond);
  }
  return registration_bond_amount;
}

// True when the built join tx's admission PoW no longer validates at the local finalized tip. It was
// valid when built, so its epoch has left {current, previous}: the tx can never be included, and the
// node mempool drops it (Mempool::prune_expired_admission_pow), freeing its inputs for a rebuild.
// Lightserver reports only "tx_invalid" on rejection, so expiry is detected locally.

// Sends the record back to BUILDING_JOIN_TX with its reserved inputs so a fresh PoW is mined at the tip.
void reset_join_tx_for_pow_rebuild(ValidatorOnboardingRecord* record) {
  record->tx_bytes.clear();
  record->txid_hex.clear();
  record->broadcast_attempted_at_unix_ms = 0;
  record->broadcast_outcome = ValidatorOnboardingBroadcastOutcome::NONE;
  record->broadcast_result = "admission pow epoch expired; rebuilding join transaction";
  record->last_error_code.clear();
  record->last_error_message.clear();
  record->state = ValidatorOnboardingState::BUILDING_JOIN_TX;
}

std::set<OutPoint> reserved_outpoints_except(const storage::DB& db, const PubKey32& owner_pubkey) {
  return ValidatorOnboardingService::reserved_outpoints(db, owner_pubkey);
}

}  // namespace

bool join_tx_admission_pow_expired(const NetworkConfig& network, storage::DB& db, const Bytes& tx_bytes) {
  if (!validator_join_admission_pow_enabled(network) || tx_bytes.empty()) return false;
  const auto parsed = parse_any_tx(tx_bytes);
  const auto tip = db.get_tip();
  if (!parsed.has_value() || !tip.has_value() || !std::holds_alternative<Tx>(*parsed)) return false;
  const auto& tx = std::get<Tx>(*parsed);
  const auto chain_id = ChainId::from_config_and_db(network, db);
  SpecialValidationContext ctx{
      .network = &network,
      .chain_id = &chain_id,
      .current_height = tip->height + 1,
      .finalized_hash_at_height = [&db](std::uint64_t anchor_height) -> std::optional<Hash32> {
        if (anchor_height == 0) return zero_hash();
        return db.get_height_hash(anchor_height);
      },
  };
  std::vector<OutPoint> inputs;
  for (const auto& in : tx.inputs) inputs.push_back(OutPoint{in.prev_txid, in.prev_index});
  for (const auto& out : tx.outputs) {
    ValidatorJoinRequestScriptData join_req{};
    if (!parse_validator_join_request_script(out.script_pubkey, &join_req)) continue;
    for (const auto& bond : tx.outputs) {
      PubKey32 reg_pub{};
      if (!is_validator_register_script(bond.script_pubkey, &reg_pub) || reg_pub != join_req.validator_pubkey) continue;
      return !validate_admission_pow(join_req, inputs, bond.value, ctx, nullptr);
    }
  }
  return false;
}

std::string join_send_recipient(const PubKey32& validator_pubkey) {
  return "validator-join:" + hex_encode(Bytes(validator_pubkey.begin(), validator_pubkey.end()));
}

const wallet::PendingSend* pending_join(const wallet::PendingSends& sends, const PubKey32& validator_pubkey) {
  const auto recipient = join_send_recipient(validator_pubkey);
  const wallet::PendingSend* newest = nullptr;
  for (const auto& p : sends.pending()) {
    if (p.recipient == recipient) newest = &p;
  }
  return newest;
}

wallet::CoinEvidenceMap node_coin_evidence(const storage::DB& db, const std::vector<wallet::PendingCoin>& coins) {
  wallet::CoinEvidenceMap out;
  const auto tip = db.get_tip();  // before the coins, so the evidence never claims a newer height
  if (!tip.has_value()) return out;
  for (const auto& c : coins) {
    const bool unspent = db.get(storage::key_utxo(c.outpoint)).has_value();
    if (!unspent && c.leaf.empty()) continue;  // a confidential coin is stored elsewhere
    out[c.outpoint] = wallet::CoinEvidence{unspent ? wallet::UtxoProofStatus::Unspent : wallet::UtxoProofStatus::Spent,
                                           tip->height};
  }
  return out;
}

wallet::PendingSend join_pending_send(const Tx& tx, const std::vector<std::pair<OutPoint, TxOut>>& prevs,
                                      const PubKey32& validator_pubkey, std::uint64_t tip_height) {
  wallet::PendingSend send;
  send.txid = tx.txid();
  send.raw = tx.serialize();
  for (const auto& [op, out] : prevs) {
    send.inputs.push_back({op, wallet::transparent_utxo_leaf(out.value, out.script_pubkey)});
  }
  send.min_proof_height = tip_height;
  send.created_unix_ms = now_unix_ms();
  send.recipient = join_send_recipient(validator_pubkey);
  return send;
}

std::string validator_onboarding_state_name(ValidatorOnboardingState state) {
  switch (state) {
    case ValidatorOnboardingState::IDLE:
      return "idle";
    case ValidatorOnboardingState::CHECKING_PREREQS:
      return "checking_prereqs";
    case ValidatorOnboardingState::WAITING_FOR_SYNC:
      return "waiting_for_sync";
    case ValidatorOnboardingState::WAITING_FOR_FUNDS:
      return "waiting_for_funds";
    case ValidatorOnboardingState::SELECTING_UTXOS:
      return "selecting_utxos";
    case ValidatorOnboardingState::BUILDING_JOIN_TX:
      return "building_join_tx";
    case ValidatorOnboardingState::BROADCASTING_JOIN_TX:
      return "broadcasting_join_tx";
    case ValidatorOnboardingState::WAITING_FOR_FINALIZATION:
      return "waiting_for_finalization";
    case ValidatorOnboardingState::PENDING_ACTIVATION:
      return "pending_activation";
    case ValidatorOnboardingState::ACTIVE:
      return "active";
    case ValidatorOnboardingState::FAILED:
      return "failed";
    case ValidatorOnboardingState::CANCELLED:
      return "cancelled";
  }
  return "unknown";
}

bool validator_onboarding_state_terminal(ValidatorOnboardingState state) {
  return state == ValidatorOnboardingState::ACTIVE || state == ValidatorOnboardingState::FAILED ||
         state == ValidatorOnboardingState::CANCELLED;
}

bool validator_onboarding_state_pre_broadcast(ValidatorOnboardingState state) {
  return state == ValidatorOnboardingState::IDLE || state == ValidatorOnboardingState::CHECKING_PREREQS ||
         state == ValidatorOnboardingState::WAITING_FOR_SYNC || state == ValidatorOnboardingState::WAITING_FOR_FUNDS ||
         state == ValidatorOnboardingState::SELECTING_UTXOS || state == ValidatorOnboardingState::BUILDING_JOIN_TX;
}

std::optional<std::string> infer_node_db_path_from_wallet_file(const std::string& wallet_file) {
  std::filesystem::path p(wallet_file);
  if (p.parent_path().filename() != "keystore") return std::nullopt;
  auto db_path = p.parent_path().parent_path();
  if (db_path.empty()) return std::nullopt;
  return db_path.string();
}

Bytes ValidatorOnboardingService::serialize_record(const ValidatorOnboardingRecord& record) {
  codec::ByteWriter w;
  w.varbytes(Bytes(record.onboarding_id.begin(), record.onboarding_id.end()));
  w.bytes_fixed(record.validator_pubkey);
  w.varbytes(Bytes(record.wallet_address.begin(), record.wallet_address.end()));
  w.varbytes(Bytes(record.wallet_pubkey_hex.begin(), record.wallet_pubkey_hex.end()));
  w.u8(static_cast<std::uint8_t>(record.state));
  w.u64le(record.requested_at_unix_ms);
  w.u64le(record.updated_at_unix_ms);
  w.u8(record.wait_for_sync ? 1 : 0);
  w.u8(record.tracking_detached ? 1 : 0);
  w.u64le(record.fee);
  w.u64le(record.bond_amount);
  w.u64le(record.required_amount);
  w.u64le(record.last_spendable_balance);
  w.u64le(record.last_deficit);
  w.varbytes(serialize_runtime_snapshot(record.readiness));
  w.varint(record.selected_inputs.size());
  for (const auto& input : record.selected_inputs) {
    w.bytes_fixed(input.outpoint.txid);
    w.u32le(input.outpoint.index);
    w.u64le(input.amount);
  }
  w.u8(record.selected_inputs_reserved ? 1 : 0);
  w.varbytes(Bytes(record.txid_hex.begin(), record.txid_hex.end()));
  w.varbytes(record.tx_bytes);
  w.u64le(record.broadcast_attempted_at_unix_ms);
  w.u8(static_cast<std::uint8_t>(record.broadcast_outcome));
  w.varbytes(Bytes(record.broadcast_result.begin(), record.broadcast_result.end()));
  w.varbytes(Bytes(record.rpc_endpoint.begin(), record.rpc_endpoint.end()));
  w.u64le(record.finalized_height);
  w.varbytes(Bytes(record.validator_status.begin(), record.validator_status.end()));
  w.u64le(record.activation_height);
  w.varbytes(Bytes(record.last_error_code.begin(), record.last_error_code.end()));
  w.varbytes(Bytes(record.last_error_message.begin(), record.last_error_message.end()));
  return w.take();
}

std::optional<ValidatorOnboardingRecord> ValidatorOnboardingService::parse_record(const Bytes& bytes) {
  ValidatorOnboardingRecord record;
  if (!codec::parse_exact(bytes, [&](codec::ByteReader& r) {
        auto onboarding_id = r.varbytes();
        auto validator_pubkey = r.bytes_fixed<32>();
        auto wallet_address = r.varbytes();
        auto wallet_pubkey_hex = r.varbytes();
        auto state = r.u8();
        auto requested_at = r.u64le();
        auto updated_at = r.u64le();
        auto wait_for_sync = r.u8();
        auto tracking_detached = r.u8();
        auto fee = r.u64le();
        auto bond_amount = r.u64le();
        auto required_amount = r.u64le();
        auto last_spendable_balance = r.u64le();
        auto last_deficit = r.u64le();
        auto readiness_bytes = r.varbytes();
        auto selected_count = r.varint();
        if (!onboarding_id || !validator_pubkey || !wallet_address || !wallet_pubkey_hex || !state || !requested_at ||
            !updated_at || !wait_for_sync || !tracking_detached || !fee || !bond_amount || !required_amount ||
            !last_spendable_balance || !last_deficit || !readiness_bytes || !selected_count) {
          return false;
        }
        auto readiness = parse_runtime_snapshot(*readiness_bytes);
        if (!readiness.has_value()) return false;
        record.onboarding_id = std::string(onboarding_id->begin(), onboarding_id->end());
        record.validator_pubkey = *validator_pubkey;
        record.wallet_address = std::string(wallet_address->begin(), wallet_address->end());
        record.wallet_pubkey_hex = std::string(wallet_pubkey_hex->begin(), wallet_pubkey_hex->end());
        record.state = static_cast<ValidatorOnboardingState>(*state);
        record.requested_at_unix_ms = *requested_at;
        record.updated_at_unix_ms = *updated_at;
        record.wait_for_sync = (*wait_for_sync != 0);
        record.tracking_detached = (*tracking_detached != 0);
        record.fee = *fee;
        record.bond_amount = *bond_amount;
        record.required_amount = *required_amount;
        record.last_spendable_balance = *last_spendable_balance;
        record.last_deficit = *last_deficit;
        record.readiness = *readiness;
        record.selected_inputs.clear();
        for (std::uint64_t i = 0; i < *selected_count; ++i) {
          auto txid = r.bytes_fixed<32>();
          auto index = r.u32le();
          auto amount = r.u64le();
          if (!txid || !index || !amount) return false;
          record.selected_inputs.push_back(ReservedInput{OutPoint{*txid, *index}, *amount});
        }
        auto selected_reserved = r.u8();
        auto txid_hex = r.varbytes();
        auto tx_bytes = r.varbytes();
        auto broadcast_attempted = r.u64le();
        auto broadcast_outcome = r.u8();
        auto broadcast_result = r.varbytes();
        auto rpc_endpoint = r.varbytes();
        auto finalized_height = r.u64le();
        auto validator_status = r.varbytes();
        auto activation_height = r.u64le();
        auto last_error_code = r.varbytes();
        auto last_error_message = r.varbytes();
        if (!selected_reserved || !txid_hex || !tx_bytes || !broadcast_attempted || !broadcast_outcome ||
            !broadcast_result || !rpc_endpoint || !finalized_height || !validator_status || !activation_height ||
            !last_error_code || !last_error_message) {
          return false;
        }
        record.selected_inputs_reserved = (*selected_reserved != 0);
        record.txid_hex = std::string(txid_hex->begin(), txid_hex->end());
        record.tx_bytes = *tx_bytes;
        record.broadcast_attempted_at_unix_ms = *broadcast_attempted;
        switch (*broadcast_outcome) {
          case 0:
            record.broadcast_outcome = ValidatorOnboardingBroadcastOutcome::NONE;
            break;
          case 1:
            record.broadcast_outcome = ValidatorOnboardingBroadcastOutcome::SENT;
            break;
          case 2:
            record.broadcast_outcome = ValidatorOnboardingBroadcastOutcome::REJECTED;
            break;
          case 3:
            record.broadcast_outcome = ValidatorOnboardingBroadcastOutcome::AMBIGUOUS;
            break;
          default:
            return false;
        }
        record.broadcast_result = std::string(broadcast_result->begin(), broadcast_result->end());
        record.rpc_endpoint = std::string(rpc_endpoint->begin(), rpc_endpoint->end());
        record.finalized_height = *finalized_height;
        record.validator_status = std::string(validator_status->begin(), validator_status->end());
        record.activation_height = *activation_height;
        record.last_error_code = std::string(last_error_code->begin(), last_error_code->end());
        record.last_error_message = std::string(last_error_message->begin(), last_error_message->end());
        return true;
      })) {
    return std::nullopt;
  }
  return record;
}

std::set<OutPoint> ValidatorOnboardingService::reserved_outpoints(const storage::DB& db, const PubKey32& owner_pubkey) {
  std::set<OutPoint> out;
  for (const auto& [pub, blob] : db.load_validator_onboarding_records()) {
    if (pub == owner_pubkey) continue;
    auto parsed = parse_record(blob);
    if (!parsed.has_value()) continue;
    if (!state_is_live_attempt(parsed->state)) continue;
    if (!parsed->selected_inputs_reserved || !state_holds_reservation(parsed->state)) continue;
    for (const auto& input : parsed->selected_inputs) out.insert(input.outpoint);
  }
  return out;
}

std::optional<ValidatorOnboardingRecord> ValidatorOnboardingService::status(const ValidatorOnboardingOptions& options,
                                                                            std::string* err) const {
  auto key = load_key(options, err);
  if (!key) return std::nullopt;
  auto onboarding_mu = onboarding_lock_for_pubkey(key->pubkey);
  std::lock_guard<std::mutex> guard(*onboarding_mu);
  storage::DB db;
  if (!open_db_readonly(options.db_path, &db, err)) return std::nullopt;
  auto existing = db.get_validator_onboarding_record(key->pubkey);
  const auto tip = db.get_tip();
  const std::uint64_t planning_height = tip ? (tip->height + 1) : 0;
  const std::uint64_t bond_amount = registration_bond_amount_for_onboarding(options.network, db, planning_height);
  const std::uint64_t eligibility_bond_amount =
      eligibility_bond_amount_for_onboarding(options.network, db, planning_height, bond_amount);
  std::uint64_t required_amount = 0;
  if (!checked_add_u64(bond_amount, options.fee, &required_amount)) {
    if (err) *err = "fee_overflow";
    return std::nullopt;
  }
  if (!existing.has_value()) {
    ValidatorOnboardingRecord record;
    record.onboarding_id = make_onboarding_id(key->pubkey);
    record.validator_pubkey = key->pubkey;
    record.wallet_address = key->address;
    record.wallet_pubkey_hex = hex_pubkey(key->pubkey);
    record.state = ValidatorOnboardingState::IDLE;
    record.fee = options.fee;
    record.bond_amount = bond_amount;
    record.eligibility_bond_amount = eligibility_bond_amount;
    record.required_amount = required_amount;
    record.wait_for_sync = options.wait_for_sync;
    return record;
  }
  return parse_record(*existing);
}

std::optional<ValidatorOnboardingRecord> ValidatorOnboardingService::start_or_resume(
    const ValidatorOnboardingOptions& options, std::string* err) const {
  auto key = load_key(options, err);
  if (!key) return std::nullopt;
  auto onboarding_mu = onboarding_lock_for_pubkey(key->pubkey);
  std::lock_guard<std::mutex> guard(*onboarding_mu);
  storage::DB db;
  if (!open_db(options.db_path, &db, err)) return std::nullopt;
  ValidatorOnboardingRecord record;
  const auto tip = db.get_tip();
  const std::uint64_t planning_height = tip ? (tip->height + 1) : 0;
  const std::uint64_t bond_amount = registration_bond_amount_for_onboarding(options.network, db, planning_height);
  const std::uint64_t eligibility_bond_amount =
      eligibility_bond_amount_for_onboarding(options.network, db, planning_height, bond_amount);
  std::uint64_t required_amount = 0;
  if (!checked_add_u64(bond_amount, options.fee, &required_amount)) {
    if (err) *err = "fee_overflow";
    return std::nullopt;
  }
  if (auto existing = db.get_validator_onboarding_record(key->pubkey); existing.has_value()) {
    auto parsed = parse_record(*existing);
    if (!parsed.has_value()) {
      if (err) *err = "failed to parse stored onboarding record";
      return std::nullopt;
    }
    record = *parsed;
  } else {
    record.onboarding_id = make_onboarding_id(key->pubkey);
    record.validator_pubkey = key->pubkey;
    record.wallet_address = key->address;
    record.wallet_pubkey_hex = hex_pubkey(key->pubkey);
    record.state = ValidatorOnboardingState::CHECKING_PREREQS;
    record.requested_at_unix_ms = now_unix_ms();
    record.updated_at_unix_ms = record.requested_at_unix_ms;
    record.fee = options.fee;
    record.bond_amount = bond_amount;
    record.eligibility_bond_amount = eligibility_bond_amount;
    record.required_amount = required_amount;
    record.wait_for_sync = options.wait_for_sync;
  }
  return advance(options, db, record, err);
}

std::optional<ValidatorOnboardingRecord> ValidatorOnboardingService::poll(const ValidatorOnboardingOptions& options,
                                                                          std::string* err) const {
  auto key = load_key(options, err);
  if (!key) return std::nullopt;
  auto onboarding_mu = onboarding_lock_for_pubkey(key->pubkey);
  std::lock_guard<std::mutex> guard(*onboarding_mu);
  storage::DB db;
  if (!open_db(options.db_path, &db, err)) return std::nullopt;
  auto existing = db.get_validator_onboarding_record(key->pubkey);
  if (!existing.has_value()) return status(options, err);
  auto parsed = parse_record(*existing);
  if (!parsed.has_value()) {
    if (err) *err = "failed to parse stored onboarding record";
    return std::nullopt;
  }
  return advance(options, db, *parsed, err);
}

bool ValidatorOnboardingService::cancel(const ValidatorOnboardingOptions& options, std::string* err) const {
  auto key = load_key(options, err);
  if (!key) return false;
  auto onboarding_mu = onboarding_lock_for_pubkey(key->pubkey);
  std::lock_guard<std::mutex> guard(*onboarding_mu);
  storage::DB db;
  if (!open_db(options.db_path, &db, err)) return false;
  auto existing = db.get_validator_onboarding_record(key->pubkey);
  if (!existing.has_value()) {
    if (err) *err = "no onboarding record";
    return false;
  }
  auto parsed = parse_record(*existing);
  if (!parsed.has_value()) {
    if (err) *err = "failed to parse stored onboarding record";
    return false;
  }
  auto record = *parsed;
  const bool pre_broadcast_cancel =
      validator_onboarding_state_pre_broadcast(record.state) ||
      (record.state == ValidatorOnboardingState::BROADCASTING_JOIN_TX && record.broadcast_attempted_at_unix_ms == 0);
  if (pre_broadcast_cancel) {
    record.state = ValidatorOnboardingState::CANCELLED;
    record.selected_inputs.clear();
    record.selected_inputs_reserved = false;
    record.tx_bytes.clear();
    record.txid_hex.clear();
    record.updated_at_unix_ms = now_unix_ms();
    return persist_record(db, record, err);
  }
  record.tracking_detached = true;
  record.updated_at_unix_ms = now_unix_ms();
  return persist_record(db, record, err);
}

std::optional<ValidatorOnboardingRecord> ValidatorOnboardingService::advance(const ValidatorOnboardingOptions& options,
                                                                             storage::DB& db,
                                                                             ValidatorOnboardingRecord record,
                                                                             std::string* err) const {
  auto key = load_key(options, err);
  if (!key) return std::nullopt;

  const auto own_pkh = crypto::h160(Bytes(key->pubkey.begin(), key->pubkey.end()));
  std::string build_err;
  for (int step = 0; step < 16; ++step) {
    record.updated_at_unix_ms = now_unix_ms();
    record.fee = options.fee;
    const auto tip = db.get_tip();
    const std::uint64_t planning_height = tip ? (tip->height + 1) : 0;
    const std::uint64_t bond_amount = registration_bond_amount_for_onboarding(options.network, db, planning_height);
    record.bond_amount = bond_amount;
    record.eligibility_bond_amount =
        eligibility_bond_amount_for_onboarding(options.network, db, planning_height, bond_amount);
    if (!checked_add_u64(bond_amount, options.fee, &record.required_amount)) {
      record.state = ValidatorOnboardingState::FAILED;
      set_error(&record, "fee_overflow", "bond_amount + fee overflow");
      (void)persist_record(db, record, err);
      return record;
    }
    record.wait_for_sync = options.wait_for_sync;

    const auto validators = db.load_validators();
    const auto join_requests = db.load_validator_join_requests();
    record.rejoin_eligible_height = 0;
    record.rejoin_blocked_reason.clear();
    const auto info_it = validators.find(key->pubkey);
    const std::optional<consensus::ValidatorInfo> validator_info =
        (info_it == validators.end()) ? std::nullopt : std::optional<consensus::ValidatorInfo>(info_it->second);
    record.validator_status = validator_status_name(validator_info);
    if (validator_info.has_value() && validator_info->status == ValidatorStatus::ACTIVE) {
      record.state = ValidatorOnboardingState::ACTIVE;
      record.activation_height = validator_info->joined_height;
      record.finalized_height = db.get_tip().has_value() ? db.get_tip()->height : 0;
      record.selected_inputs_reserved = false;
      record.last_error_code.clear();
      record.last_error_message.clear();
      (void)persist_record(db, record, err);
      return record;
    }
    if (validator_info.has_value() && validator_info->status == ValidatorStatus::PENDING) {
      record.state = ValidatorOnboardingState::PENDING_ACTIVATION;
      record.activation_height = validator_info->joined_height + options.network.validator_warmup_blocks;
      record.finalized_height = db.get_tip().has_value() ? db.get_tip()->height : 0;
      record.selected_inputs_reserved = false;
      (void)persist_record(db, record, err);
      return record;
    }

    switch (record.state) {
      case ValidatorOnboardingState::IDLE:
        record.state = ValidatorOnboardingState::CHECKING_PREREQS;
        continue;

      case ValidatorOnboardingState::CHECKING_PREREQS: {
        std::string readiness_err;
        auto readiness = db.get_node_runtime_status_snapshot();
        if (!readiness.has_value()) {
          record.readiness = {};
          record.state = options.wait_for_sync ? ValidatorOnboardingState::WAITING_FOR_SYNC
                                               : ValidatorOnboardingState::FAILED;
          set_error(&record, "node_not_ready", "runtime readiness snapshot unavailable");
          if (record.state == ValidatorOnboardingState::WAITING_FOR_SYNC) {
            record.last_error_code.clear();
            record.last_error_message.clear();
          }
          (void)persist_record(db, record, err);
          return record;
        }
        record.readiness = *readiness;
        if (!readiness_snapshot_allows_registration(*readiness, record.updated_at_unix_ms, &readiness_err)) {
          if (options.wait_for_sync) {
            record.state = ValidatorOnboardingState::WAITING_FOR_SYNC;
            record.last_error_code.clear();
            record.last_error_message.clear();
            record.broadcast_result.clear();
            (void)persist_record(db, record, err);
            return record;
          }
          record.state = ValidatorOnboardingState::FAILED;
          set_error(&record, "node_not_ready", readiness_err);
          (void)persist_record(db, record, err);
          return record;
        }
        const auto reserved = reserved_outpoints_except(db, key->pubkey);
        const auto spendable = wallet::spendable_p2pkh_utxos_for_pubkey_hash(db, own_pkh, &reserved);
        record.last_spendable_balance = 0;
        for (const auto& utxo : spendable) {
          if (!checked_add_u64(record.last_spendable_balance, utxo.prevout.value, &record.last_spendable_balance)) {
            record.state = ValidatorOnboardingState::FAILED;
            set_error(&record, "spendable_balance_overflow", "spendable balance overflow");
            (void)persist_record(db, record, err);
            return record;
          }
        }
        record.last_deficit =
            record.last_spendable_balance >= record.required_amount ? 0 : record.required_amount - record.last_spendable_balance;
        if (record.last_spendable_balance < record.required_amount) {
          record.state = ValidatorOnboardingState::WAITING_FOR_FUNDS;
          record.last_error_code.clear();
          record.last_error_message.clear();
          (void)persist_record(db, record, err);
          return record;
        }
        {
          consensus::ValidatorRegistry registry;
          registry.set_rules(consensus::ValidatorRules{
              .min_bond = consensus::validator_min_bond_units(options.network, planning_height, validators.size()),
              .warmup_blocks = options.network.validator_warmup_blocks,
              .cooldown_blocks = options.network.validator_cooldown_blocks,
          });
          for (const auto& [pub, info] : validators) registry.upsert(pub, info);
          std::string gate_err;
          if (!registry.can_register_bond(key->pubkey, planning_height, record.bond_amount, &gate_err)) {
            if (apply_rejoin_policy_error(&record, gate_err, validator_info, options.network.validator_cooldown_blocks)) {
              record.state = ValidatorOnboardingState::FAILED;
              (void)persist_record(db, record, err);
              return record;
            }
          }
        }
        record.state = ValidatorOnboardingState::SELECTING_UTXOS;
        continue;
      }

      case ValidatorOnboardingState::WAITING_FOR_SYNC: {
        std::string readiness_err;
        auto readiness = db.get_node_runtime_status_snapshot();
        if (!readiness.has_value()) {
          record.readiness = {};
          (void)persist_record(db, record, err);
          return record;
        }
        record.readiness = *readiness;
        if (readiness_snapshot_allows_registration(*readiness, record.updated_at_unix_ms, &readiness_err)) {
          record.state = ValidatorOnboardingState::CHECKING_PREREQS;
          continue;
        }
        (void)persist_record(db, record, err);
        return record;
      }

      case ValidatorOnboardingState::WAITING_FOR_FUNDS:
        record.state = ValidatorOnboardingState::CHECKING_PREREQS;
        continue;

      case ValidatorOnboardingState::SELECTING_UTXOS: {
        auto reserved = reserved_outpoints_except(db, key->pubkey);
        {
          std::string sends_err;
          auto sends = wallet::PendingSendsFile::open(wallet::pending_sends_path(options.key_file), &sends_err);
          if (sends != nullptr) {
            (void)sends->sends.apply(node_coin_evidence(db, sends->sends.coins_to_prove()));
            if (!sends->save(&sends_err)) sends.reset();
          }
          if (sends == nullptr) {
            // Not a failed attempt: nothing was built, and the next call tries again.
            set_error(&record, "sends_record_unavailable", sends_err);
            (void)persist_record(db, record, err);
            return record;
          }
          if (const auto* join = pending_join(sends->sends, key->pubkey); join != nullptr) {
            // SAFETY: a join is already out (sent by the lightserver, or before a crash). Take that one over;
            // never build another that does not conflict with it.
            record.selected_inputs.clear();
            for (const auto& c : join->inputs) {
              const auto raw = db.get_utxo(c.outpoint);
              record.selected_inputs.push_back(ReservedInput{c.outpoint, raw.has_value() ? raw->value : 0});
            }
            record.selected_inputs_reserved = true;
            record.tx_bytes = join->raw;
            record.txid_hex = hex_encode32(join->txid);
            record.broadcast_attempted_at_unix_ms = 0;
            record.broadcast_outcome = ValidatorOnboardingBroadcastOutcome::NONE;
            record.state = ValidatorOnboardingState::BROADCASTING_JOIN_TX;
            continue;
          }
          reserved.merge(sends->sends.unavailable());
        }
        const auto spendable = wallet::spendable_p2pkh_utxos_for_pubkey_hash(db, own_pkh, &reserved);
        auto selection = wallet::select_deterministic_utxos(spendable, record.required_amount, &build_err);
        if (!selection.has_value()) {
          record.state = ValidatorOnboardingState::FAILED;
          set_error(&record, "selection_failed", build_err);
          (void)persist_record(db, record, err);
          return record;
        }
        record.selected_inputs.clear();
        for (const auto& utxo : selection->selected) {
          record.selected_inputs.push_back(ReservedInput{utxo.outpoint, utxo.prevout.value});
        }
        record.selected_inputs_reserved = true;
        record.state = ValidatorOnboardingState::BUILDING_JOIN_TX;
        continue;
      }

      case ValidatorOnboardingState::BUILDING_JOIN_TX: {
        if (record.selected_inputs.empty()) {
          record.state = ValidatorOnboardingState::FAILED;
          set_error(&record, "selection_failed", "no reserved inputs available");
          (void)persist_record(db, record, err);
          return record;
        }
        std::vector<std::pair<OutPoint, TxOut>> prevs;
        prevs.reserve(record.selected_inputs.size());
        for (const auto& input : record.selected_inputs) {
          if (!db.get(storage::key_utxo(input.outpoint)).has_value()) {
            record.state = ValidatorOnboardingState::FAILED;
            set_error(&record, "reserved_input_unavailable", "reserved input spent before build");
            record.selected_inputs_reserved = false;
            (void)persist_record(db, record, err);
            return record;
          }
          prevs.push_back({input.outpoint, TxOut{input.amount, address::p2pkh_script_pubkey(own_pkh)}});
        }
        auto own_address = address::decode(key->address);
        if (!own_address.has_value()) {
          record.state = ValidatorOnboardingState::FAILED;
          set_error(&record, "build_failed", "invalid wallet address");
          record.selected_inputs_reserved = false;
          (void)persist_record(db, record, err);
          return record;
        }
        const auto chain_id = ChainId::from_config_and_db(options.network, db);
        ValidatorJoinAdmissionPowBuildContext pow_ctx{
            .network = &options.network,
            .chain_id = &chain_id,
            .current_height = planning_height == 0 ? 1 : planning_height,
            .finalized_hash_at_height = [&db](std::uint64_t anchor_height) -> std::optional<Hash32> {
              if (anchor_height == 0) return zero_hash();
              return db.get_height_hash(anchor_height);
            },
        };
        auto tx = build_validator_join_request_tx(
            consensus_chain_domain(options.network, chain_id), prevs, Bytes(key->privkey.begin(), key->privkey.end()), key->pubkey,
            Bytes(key->privkey.begin(), key->privkey.end()), key->pubkey, record.bond_amount, record.fee,
            address::p2pkh_script_pubkey(own_address->pubkey_hash), &build_err, &pow_ctx);
        if (!tx.has_value()) {
          record.state = ValidatorOnboardingState::FAILED;
          set_error(&record, "build_failed", build_err);
          record.selected_inputs_reserved = false;
          (void)persist_record(db, record, err);
          return record;
        }
        record.tx_bytes = tx->serialize();
        record.txid_hex = hex_encode32(tx->txid());
        record.broadcast_outcome = ValidatorOnboardingBroadcastOutcome::NONE;
        record.broadcast_result.clear();
        record.state = ValidatorOnboardingState::BROADCASTING_JOIN_TX;
        continue;
      }

      case ValidatorOnboardingState::BROADCASTING_JOIN_TX: {
        if (record.broadcast_attempted_at_unix_ms == 0) {
          if (record.tx_bytes.empty()) {
            record.state = ValidatorOnboardingState::FAILED;
            set_error(&record, "broadcast_failed", "missing built transaction bytes");
            record.selected_inputs_reserved = false;
            (void)persist_record(db, record, err);
            return record;
          }
          if (join_tx_admission_pow_expired(options.network, db, record.tx_bytes)) {
            reset_join_tx_for_pow_rebuild(&record);
            continue;
          }
          const auto join_tx = parse_any_tx(record.tx_bytes);
          std::string sends_err;
          auto sends = wallet::PendingSendsFile::open(wallet::pending_sends_path(options.key_file), &sends_err);
          if (sends == nullptr || !join_tx.has_value() || !std::holds_alternative<Tx>(*join_tx)) {
            set_error(&record, "sends_record_unavailable", sends == nullptr ? sends_err : "invalid join transaction");
            (void)persist_record(db, record, err);
            return record;  // nothing was sent; the next call tries again
          }
          const auto broadcast = [&](const Bytes& raw) {
            std::string rpc_err;
            return std::vector{lightserver::rpc_broadcast_tx(options.rpc_url, raw, &rpc_err)};
          };
          const Hash32 join_txid = txid_any(*join_tx);
          wallet::SendReport report;
          if (sends->sends.find(join_txid) != nullptr) {
            report = wallet::resend_pending(sends.get(), join_txid, broadcast);
          } else {
            std::vector<std::pair<OutPoint, TxOut>> prevs;
            for (const auto& input : record.selected_inputs) {
              prevs.push_back({input.outpoint, TxOut{input.amount, address::p2pkh_script_pubkey(own_pkh)}});
            }
            // A rebuild after its proof of work expired replaces the older join, with the same coins.
            std::optional<Hash32> replaces;
            if (const auto* older = pending_join(sends->sends, key->pubkey); older != nullptr) replaces = older->txid;
            report = wallet::record_and_send(
                sends.get(), join_pending_send(std::get<Tx>(*join_tx), prevs, key->pubkey, tip ? tip->height : 0), replaces,
                broadcast);
          }
          if (!report.attempted) {
            set_error(&record, "not_sent", report.error);
            (void)persist_record(db, record, err);
            return record;
          }
          record.broadcast_attempted_at_unix_ms = now_unix_ms();
          record.broadcast_result = report.answer.error;
          record.rpc_endpoint = options.rpc_url;
          record.txid_hex = hex_encode32(join_txid);
          // Still recorded: an earlier attempt may have arrived, whatever this answer was.
          record.broadcast_outcome =
              report.pending && report.outcome == lightserver::BroadcastOutcome::Rejected
                  ? ValidatorOnboardingBroadcastOutcome::AMBIGUOUS
                  : onboarding_broadcast_outcome_from_lightserver(report.outcome);
          if (report.outcome == lightserver::BroadcastOutcome::Rejected &&
              join_tx_admission_pow_expired(options.network, db, record.tx_bytes)) {
            reset_join_tx_for_pow_rebuild(&record);
            continue;
          }
          if (!report.pending) {
            record.state = ValidatorOnboardingState::FAILED;
            set_error(&record, "tx_rejected", report.answer.error.empty() ? "broadcast rejected" : report.answer.error);
            (void)persist_record(db, record, err);
            return record;
          }
        }
        if (!broadcast_outcome_is_post_broadcast(record.broadcast_outcome)) {
          record.state = ValidatorOnboardingState::FAILED;
          set_error(&record, "broadcast_failed", "missing post-broadcast outcome");
          (void)persist_record(db, record, err);
          return record;
        }
        record.state = ValidatorOnboardingState::WAITING_FOR_FINALIZATION;
        (void)persist_record(db, record, err);
        return record;
      }

      case ValidatorOnboardingState::WAITING_FOR_FINALIZATION: {
        if (!find_join_request_for_pubkey(join_requests, key->pubkey).has_value() &&
            join_tx_admission_pow_expired(options.network, db, record.tx_bytes)) {
          reset_join_tx_for_pow_rebuild(&record);
          continue;
        }
        const std::uint64_t waited_ms =
            record.broadcast_attempted_at_unix_ms != 0 && record.updated_at_unix_ms > record.broadcast_attempted_at_unix_ms
                ? record.updated_at_unix_ms - record.broadcast_attempted_at_unix_ms
                : 0;
        const bool unknown = record.broadcast_outcome == ValidatorOnboardingBroadcastOutcome::AMBIGUOUS;
        if (!record.tx_bytes.empty() &&
            waited_ms > (unknown ? kOnboardingResendMs : kOnboardingFinalizationTimeoutMs) &&
            !find_join_request_for_pubkey(join_requests, key->pubkey).has_value()) {
          // It can still be finalized, so time never turns it into a failure: send the same bytes again.
          record.broadcast_attempted_at_unix_ms = 0;
          record.state = ValidatorOnboardingState::BROADCASTING_JOIN_TX;
          continue;
        }
        if (waited_ms > kOnboardingFinalizationTimeoutMs && record.tx_bytes.empty()) {
          record.state = ValidatorOnboardingState::FAILED;
          set_error(&record, "tx_finalization_timeout",
                    "join transaction not finalized within timeout; retry_class=after_state_change; retryable=yes");
          (void)persist_record(db, record, err);
          return record;
        }
        if (!record.txid_hex.empty()) {
          auto txid = hex_decode(record.txid_hex);
          if (txid.has_value() && txid->size() == 32) {
            Hash32 tx_hash{};
            std::copy(txid->begin(), txid->end(), tx_hash.begin());
            if (auto loc = db.get_tx_index(tx_hash); loc.has_value()) record.finalized_height = loc->height;
          }
        }
        if (find_join_request_for_pubkey(join_requests, key->pubkey).has_value()) {
          record.state = ValidatorOnboardingState::PENDING_ACTIVATION;
          (void)persist_record(db, record, err);
          return record;
        }
        (void)persist_record(db, record, err);
        return record;
      }

      case ValidatorOnboardingState::PENDING_ACTIVATION:
        (void)persist_record(db, record, err);
        return record;

      case ValidatorOnboardingState::ACTIVE:
      case ValidatorOnboardingState::FAILED:
      case ValidatorOnboardingState::CANCELLED:
        (void)persist_record(db, record, err);
        return record;
    }
  }

  record.state = ValidatorOnboardingState::FAILED;
  set_error(&record, "internal_error", "state machine iteration limit reached");
  (void)persist_record(db, record, err);
  return record;
}

}  // namespace finalis::onboarding
