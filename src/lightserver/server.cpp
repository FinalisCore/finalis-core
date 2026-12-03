// SPDX-License-Identifier: MIT

#include "lightserver/server.hpp"
#include "lightserver/client.hpp"

#include "p2p/endpoints.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <ctime>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <limits>
#include <map>
#include <regex>
#include <set>
#include <sstream>

#include "common/address.hpp"
#include "consensus/ingress.hpp"
#include "codec/bytes.hpp"
#include "common/wide_arith.hpp"
#include "common/minijson.hpp"
#include "common/paths.hpp"
#include "common/socket_compat.hpp"
#include "common/version.hpp"
#include "consensus/canonical_derivation.hpp"
#include "consensus/epoch_tickets.hpp"
#include "consensus/finalized_committee.hpp"
#include "consensus/frontier_execution.hpp"
#include "consensus/light_client.hpp"
#include "consensus/randomness.hpp"
#include "consensus/state_commitment.hpp"
#include "consensus/validator_registry.hpp"
#include "crypto/hash.hpp"
#include "crypto/smt.hpp"
#include "genesis/genesis.hpp"
#include "common/keystore.hpp"
#include "onboarding/validator_onboarding.hpp"
#include "mempool/mempool.hpp"
#include "p2p/framing.hpp"
#include "p2p/messages.hpp"
#include "utxo/confidential_tx.hpp"
#include "utxo/validate.hpp"
#include "utxo/signing.hpp"
#include "onboarding/join_sends.hpp"
#include "wallet/send_flow.hpp"
#include "wallet/utxo_selection.hpp"

#ifndef _WIN32
#include <sys/stat.h>
#include <sys/un.h>
#endif

namespace finalis::lightserver {
namespace {

// The outputs `tx` spends, from the finalized UTXO table. Transaction validation looks up only its own
// inputs, so loading the whole set per request (an unauthenticated RPC) is never needed.
UtxoSetV2 spent_utxos_for(const storage::DB& db, const AnyTx& tx) {
  UtxoSetV2 out;
  std::visit(
      [&](const auto& value) {
        for (const auto& in : value.inputs) {
          const OutPoint op{in.prev_txid, in.prev_index};
          if (auto entry = db.get_utxo_v2(op); entry.has_value()) out.emplace(op, *entry);
        }
      },
      tx);
  return out;
}

constexpr std::size_t kMaxHttpHeaderBytes = 16 * 1024;
constexpr std::size_t kMaxRpcBodyBytes = 256 * 1024;
constexpr std::uint32_t kHttpRequestDeadlineMs = 10'000;
constexpr std::uint64_t kDefaultPageLimit = 200;
constexpr std::uint64_t kMaxPageLimit = 1000;
// Keys per get_confidential_history_page call: a wallet's derived request keys (next index + gap).
constexpr std::size_t kMaxConfidentialHistoryKeys = 1024;
constexpr std::uint32_t kRelayValidationRulesVersion = 7;

std::string server_hrp_for_network(const NetworkConfig& network);

std::string network_id_hex(const NetworkConfig& cfg) {
  return hex_encode(Bytes(cfg.network_id.begin(), cfg.network_id.end()));
}

// Height-aware like the node's (SIGNALED_ACTIVATION §3.5): the upgrades active at the next height that
// this binary implements.
std::string relay_consensus_rules_fingerprint(const NetworkConfig& cfg, const ChainId& chain_id, std::uint32_t cv,
                                              std::uint64_t next_height, const std::vector<Hash32>& active_upgrades) {
  return consensus_rules_fingerprint(cfg, chain_id, cv, next_height, active_upgrades);
}

std::string relay_software_version_fingerprint(const NetworkConfig& cfg, const ChainId& chain_id, std::uint32_t cv,
                                               std::uint64_t next_height, const std::vector<Hash32>& active_upgrades) {
  std::ostringstream oss;
  oss << finalis::lightserver_software_version()
      << ";genesis=" << chain_id.genesis_hash_hex << ";network_id=" << network_id_hex(cfg) << ";cv=" << cv
      << ";crh=" << relay_consensus_rules_fingerprint(cfg, chain_id, cv, next_height, active_upgrades);
  return oss.str();
}

std::optional<std::string> p2pkh_script_to_address(const Bytes& script_pubkey, const std::string& hrp) {
  if (script_pubkey.size() == 25 && script_pubkey[0] == 0x76 && script_pubkey[1] == 0xa9 && script_pubkey[2] == 0x14 &&
      script_pubkey[23] == 0x88 && script_pubkey[24] == 0xac) {
    std::array<std::uint8_t, 20> pkh{};
    std::copy(script_pubkey.begin() + 3, script_pubkey.begin() + 23, pkh.begin());
    return address::encode_p2pkh(hrp, pkh);
  }
  return std::nullopt;
}

// The transparent side of a finalized transaction as a Tx, for history and UTXO views that match
// scripts: every input keeps its outpoint, every output keeps its index, and a confidential output
// becomes an empty placeholder (value 0, empty script) that matches no address.
Tx transparent_projection(const AnyTx& any) {
  if (const auto* v1 = std::get_if<Tx>(&any)) return *v1;
  const auto& v2 = std::get<TxV2>(any);
  Tx out;
  out.version = v2.version;
  for (const auto& in : v2.inputs) out.inputs.push_back(TxIn{in.prev_txid, in.prev_index, {}, 0xFFFFFFFF});
  for (const auto& o : v2.outputs) {
    if (o.kind == TxOutputKind::Transparent) {
      const auto& t = std::get<TransparentTxOutV2>(o.body);
      out.outputs.push_back(TxOut{t.value, t.script_pubkey});
    } else {
      out.outputs.push_back(TxOut{0, {}});
    }
  }
  return out;
}

// A settlement (reward payout) as a Tx with no inputs: OutPoint{txid, i} pays outputs[i].
std::optional<Tx> settlement_projection(const storage::DB& db, const Hash32& txid, std::uint64_t* height) {
  const auto settlement_height = db.get_settlement_height(txid);
  if (!settlement_height.has_value()) return std::nullopt;
  const auto transition_id = db.get_frontier_transition_by_height(*settlement_height);
  if (!transition_id.has_value()) return std::nullopt;
  const auto transition_bytes = db.get_frontier_transition(*transition_id);
  if (!transition_bytes.has_value()) return std::nullopt;
  const auto transition = FrontierTransition::parse(*transition_bytes);
  if (!transition.has_value() || consensus::frontier_settlement_txid(*transition) != txid) return std::nullopt;
  Tx out;
  out.version = 1;
  for (const auto& [pub, units] : transition->settlement.outputs) {
    const auto pkh = crypto::h160(Bytes(pub.begin(), pub.end()));
    out.outputs.push_back(TxOut{units, address::p2pkh_script_pubkey(pkh)});
  }
  if (height) *height = *settlement_height;
  return out;
}

// The transparent view of a finalized transaction, or of a settlement when `txid` names one.
// What an envelope moves at inclusion. The bond and the sealed transfer are settled later.
Tx timed_projection(const TxTimed& timed) {
  Tx out;
  out.version = timed.version;
  out.inputs.push_back(TxIn{timed.fee_input.prev_txid, timed.fee_input.prev_index, {}, 0xFFFFFFFF});
  if (timed.fee_change.has_value()) out.outputs.push_back(*timed.fee_change);
  return out;
}

std::optional<Tx> load_finalized_tx(const storage::DB& db, const Hash32& txid, std::uint64_t* height = nullptr,
                                    bool* is_settlement = nullptr) {
  if (is_settlement) *is_settlement = false;
  if (auto loc = db.get_tx_index(txid); loc.has_value()) {
    if (height) *height = loc->height;
    if (const auto timed = TxTimed::parse(loc->tx_bytes); timed.has_value()) return timed_projection(*timed);
    auto tx = parse_any_tx(loc->tx_bytes);
    if (!tx.has_value()) return std::nullopt;
    return transparent_projection(*tx);
  }
  auto settlement = settlement_projection(db, txid, height);
  if (settlement.has_value() && is_settlement) *is_settlement = true;
  return settlement;
}

// TxV2 carries its fee explicitly; inputs minus outputs of its projection would count hidden value.
// An envelope's fee is prepaid, and the rest of its input is the escrowed bond.
std::optional<std::uint64_t> explicit_tx_fee(const Bytes& tx_bytes) {
  if (const auto timed = TxTimed::parse(tx_bytes); timed.has_value()) return timed->prepaid_fee;
  const auto tx = parse_any_tx(tx_bytes);
  if (!tx.has_value() || !std::holds_alternative<TxV2>(*tx)) return std::nullopt;
  return std::get<TxV2>(*tx).fee;
}

std::vector<storage::DB::ScriptUtxoEntry> reconciled_script_utxos(const storage::DB& db, const Hash32& scripthash) {
  const auto indexed_entries = db.get_script_utxos(scripthash);
  const auto history = db.get_script_history(scripthash);
  std::vector<storage::DB::ScriptUtxoEntry> verified;
  verified.reserve(indexed_entries.size());
  bool needs_canonical_fallback = indexed_entries.empty() || history.empty();
  for (const auto& entry : indexed_entries) {
    const auto canonical = db.get_utxo(entry.outpoint);
    if (!canonical.has_value()) {
      needs_canonical_fallback = true;
      continue;
    }
    if (canonical->value != entry.value || canonical->script_pubkey != entry.script_pubkey) {
      needs_canonical_fallback = true;
      continue;
    }
    storage::DB::ScriptUtxoEntry merged = entry;
    if (auto loc = db.get_tx_index(entry.outpoint.txid); loc.has_value()) merged.height = loc->height;
    verified.push_back(std::move(merged));
  }
  if (!needs_canonical_fallback) return verified;

  // The coin set alone decides what exists: replaying history would miss spends it cannot parse,
  // such as a timed envelope's fee input.
  std::map<OutPoint, std::uint64_t> indexed_heights;
  for (const auto& entry : indexed_entries) indexed_heights.emplace(entry.outpoint, entry.height);
  std::vector<storage::DB::ScriptUtxoEntry> out;
  for (const auto& [op, entry] : db.load_transparent_utxos()) {
    if (!script_indexed_under(entry.out.script_pubkey, scripthash)) continue;
    storage::DB::ScriptUtxoEntry merged;
    merged.outpoint = op;
    merged.value = entry.out.value;
    merged.script_pubkey = entry.out.script_pubkey;
    if (auto loc = db.get_tx_index(op.txid); loc.has_value()) {
      merged.height = loc->height;
    } else if (auto it = indexed_heights.find(op); it != indexed_heights.end()) {
      // Settlement credits have no tx index, so only the script-utxo index knows their finalization height.
      merged.height = it->second;
    }
    out.push_back(std::move(merged));
  }
  std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
    if (a.height != b.height) return a.height < b.height;
    return std::tie(a.outpoint.txid, a.outpoint.index) < std::tie(b.outpoint.txid, b.outpoint.index);
  });
  return out;
}

struct UtxoCursor {
  std::uint64_t height{0};
  Hash32 txid{};
  std::uint32_t vout{0};
};

struct ScriptHistoryCursor {
  std::uint64_t height{0};
  Hash32 txid{};
};

std::optional<Hash32> parse_hex32(const std::string& s);

std::optional<UtxoCursor> field_utxo_cursor(const minijson::Value* obj, std::string* err = nullptr) {
  if (!obj || obj->is_null()) return std::nullopt;
  const auto* height_value = obj->get("height");
  const auto* txid_value = obj->get("txid");
  const auto* vout_value = obj->get("vout");
  const auto height = (height_value && height_value->is_number()) ? height_value->as_u64() : std::optional<std::uint64_t>{};
  const auto txid_hex = (txid_value && txid_value->is_string()) ? txid_value->as_string() : std::optional<std::string>{};
  const auto vout = (vout_value && vout_value->is_number()) ? vout_value->as_u64() : std::optional<std::uint64_t>{};
  if (!height && !txid_hex && !vout) return std::nullopt;
  if (!height || !txid_hex || !vout) {
    if (err) *err = "start_after requires height, txid, and vout";
    return std::nullopt;
  }
  auto txid = parse_hex32(*txid_hex);
  if (!txid.has_value()) {
    if (err) *err = "bad start_after.txid";
    return std::nullopt;
  }
  if (*vout > std::numeric_limits<std::uint32_t>::max()) {
    if (err) *err = "bad start_after.vout";
    return std::nullopt;
  }
  return UtxoCursor{*height, *txid, static_cast<std::uint32_t>(*vout)};
}

std::string paged_utxos_json(const std::vector<storage::DB::ScriptUtxoEntry>& utxos, std::uint64_t limit,
                             const std::optional<UtxoCursor>& start_after) {
  std::vector<storage::DB::ScriptUtxoEntry> filtered;
  filtered.reserve(utxos.size());
  for (const auto& entry : utxos) {
    if (start_after.has_value()) {
      if (entry.height < start_after->height) continue;
      if (entry.height == start_after->height) {
        const auto entry_key = std::tie(entry.outpoint.txid, entry.outpoint.index);
        const auto cursor_key = std::tie(start_after->txid, start_after->vout);
        if (entry_key <= cursor_key) continue;
      }
    }
    filtered.push_back(entry);
  }

  const std::size_t page_size = static_cast<std::size_t>(limit);
  const bool has_more = filtered.size() > page_size;
  const std::size_t emit = std::min(filtered.size(), page_size);

  std::ostringstream oss;
  oss << "{\"items\":[";
  for (std::size_t i = 0; i < emit; ++i) {
    if (i) oss << ",";
    const auto& u = filtered[i];
    oss << "{\"txid\":\"" << hex_encode32(u.outpoint.txid) << "\",\"vout\":" << u.outpoint.index
        << ",\"value\":" << u.value << ",\"height\":" << u.height
        << ",\"script_pubkey_hex\":\"" << hex_encode(u.script_pubkey) << "\"}";
  }
  oss << "],\"has_more\":" << (has_more ? "true" : "false")
      << ",\"ordering\":\"height_asc_txid_asc_vout_asc\",\"next_start_after\":";
  if (has_more && emit > 0) {
    const auto& last = filtered[emit - 1];
    oss << "{\"height\":" << last.height << ",\"txid\":\"" << hex_encode32(last.outpoint.txid)
        << "\",\"vout\":" << last.outpoint.index << "}";
  } else {
    oss << "null";
  }
  oss << "}";
  return oss.str();
}

std::string paged_history_json(const std::vector<storage::DB::ScriptHistoryEntry>& history, std::uint64_t limit,
                               std::uint64_t from_height, const std::optional<ScriptHistoryCursor>& start_after) {
  std::vector<storage::DB::ScriptHistoryEntry> filtered;
  filtered.reserve(history.size());
  for (const auto& entry : history) {
    if (entry.height < from_height) continue;
    if (start_after.has_value()) {
      if (entry.height < start_after->height) continue;
      if (entry.height == start_after->height && entry.txid <= start_after->txid) continue;
    }
    filtered.push_back(entry);
  }

  const std::size_t page_size = static_cast<std::size_t>(limit);
  const bool has_more = filtered.size() > page_size;
  const std::size_t emit = std::min(filtered.size(), page_size);

  std::ostringstream oss;
  oss << "{\"items\":[";
  for (std::size_t i = 0; i < emit; ++i) {
    if (i) oss << ",";
    oss << "{\"txid\":\"" << hex_encode32(filtered[i].txid) << "\",\"height\":" << filtered[i].height << "}";
  }
  oss << "],\"has_more\":" << (has_more ? "true" : "false")
      << ",\"ordering\":\"height_asc_txid_asc\",\"next_start_after\":";
  if (has_more && emit > 0) {
    const auto& last = filtered[emit - 1];
    oss << "{\"height\":" << last.height << ",\"txid\":\"" << hex_encode32(last.txid) << "\"}";
  } else {
    oss << "null";
  }
  oss << "}";
  return oss.str();
}

struct DetailedHistoryRow {
  Hash32 txid{};
  std::uint64_t height{0};
  std::string direction;
  std::int64_t net_amount{0};
  std::string detail;
};

struct TxSummaryRow {
  std::string txid;
  std::uint64_t height{0};
  bool credit_safe{true};
  std::uint64_t finalized_depth{0};
  std::uint64_t total_out{0};
  std::optional<std::uint64_t> fee;
  std::size_t input_count{0};
  std::size_t output_count{0};
  std::optional<std::string> primary_sender;
  std::optional<std::string> primary_recipient;
  std::size_t recipient_count{0};
  std::vector<std::string> recipients;
  std::string flow_kind{"multi-party"};
  std::string flow_summary{"Multi-input or multi-recipient finalized transaction"};
};

std::optional<Bytes> canonical_transition_bytes_by_height(const storage::DB& db, std::uint64_t height,
                                                          Hash32* transition_hash_out);

std::vector<Hash32> canonical_transition_txids(const storage::DB& db, std::uint64_t height) {
  auto transition_bytes = canonical_transition_bytes_by_height(db, height, nullptr);
  if (!transition_bytes.has_value()) return {};
  auto transition = FrontierTransition::parse(*transition_bytes);
  if (!transition.has_value()) return {};
  std::vector<Hash32> txids;
  if (transition->next_frontier < transition->prev_frontier) return txids;
  txids.reserve(static_cast<std::size_t>(transition->next_frontier - transition->prev_frontier));
  // Settlement ran before the block's records, so the transfers it applied come first.
  for (const auto& row : db.get_timed_settlements(height)) {
    if (row.body_txid.has_value()) txids.push_back(*row.body_txid);
  }
  for (std::uint64_t seq = transition->prev_frontier + 1; seq <= transition->next_frontier; ++seq) {
    auto tx_bytes = db.get_ingress_record(seq);
    if (!tx_bytes.has_value()) continue;
    if (const auto identity = consensus::ingress_record_identity(*tx_bytes); identity.has_value()) {
      txids.push_back(identity->txid);
    }
  }
  return txids;
}

// The address a coin pays: a height lock names its beneficiary rather than a P2PKH script.
std::optional<std::string> payee_address(const Bytes& script_pubkey, const std::string& hrp) {
  if (const auto lock = parse_height_lock_script(script_pubkey); lock.has_value()) {
    return address::encode_p2pkh(hrp, lock->beneficiary_pkh);
  }
  return p2pkh_script_to_address(script_pubkey, hrp);
}

std::vector<TxSummaryRow> build_tx_summary_rows(const storage::DB& db, const NetworkConfig& network,
                                                const std::vector<Hash32>& txids) {
  std::vector<TxSummaryRow> out;
  out.reserve(txids.size());
  std::map<Hash32, std::optional<Tx>> tx_cache;
  const auto load_tx = [&](const Hash32& txid) -> std::optional<Tx> {
    auto it = tx_cache.find(txid);
    if (it != tx_cache.end()) return it->second;
    std::optional<Tx> parsed = load_finalized_tx(db, txid);
    tx_cache.emplace(txid, parsed);
    return parsed;
  };

  const auto hrp = server_hrp_for_network(network);
  const auto tip = db.get_tip();
  for (const auto& txid : txids) {
    std::uint64_t tx_height = 0;
    bool is_settlement = false;
    auto tx = load_finalized_tx(db, txid, &tx_height, &is_settlement);
    if (!tx.has_value()) continue;

    TxSummaryRow row;
    row.txid = hex_encode32(txid);
    row.height = tx_height;
    row.input_count = tx->inputs.size();
    row.output_count = tx->outputs.size();
    if (tip.has_value() && tip->height >= tx_height) row.finalized_depth = tip->height - tx_height + 1;

    std::uint64_t total_in = 0;
    bool fee_known = true;
    std::set<std::string> input_addresses;
    std::set<std::string> output_addresses;
    std::vector<std::string> input_order;
    std::vector<std::string> output_order;

    for (const auto& input : tx->inputs) {
      const auto prev_tx = load_tx(input.prev_txid);
      if (!prev_tx.has_value() || static_cast<std::size_t>(input.prev_index) >= prev_tx->outputs.size()) {
        fee_known = false;
        continue;
      }
      const auto& prev_out = prev_tx->outputs[static_cast<std::size_t>(input.prev_index)];
      total_in += prev_out.value;
      if (auto addr = payee_address(prev_out.script_pubkey, hrp); addr.has_value() && !addr->empty()) {
        if (input_addresses.insert(*addr).second) input_order.push_back(*addr);
      }
    }

    for (const auto& output : tx->outputs) {
      row.total_out += output.value;
      if (auto addr = payee_address(output.script_pubkey, hrp); addr.has_value() && !addr->empty()) {
        if (output_addresses.insert(*addr).second) output_order.push_back(*addr);
        row.recipients.push_back(*addr);
      }
    }
    if (is_settlement) {
      row.fee = 0;
    } else if (auto v2_fee = explicit_tx_fee(db.get_tx_index(txid)->tx_bytes); v2_fee.has_value()) {
      row.fee = v2_fee;
    } else if (fee_known && total_in >= row.total_out) {
      row.fee = total_in - row.total_out;
    }

    // Primary sender/recipient follow transaction order; the recipient skips change back to a sender.
    if (!input_order.empty()) row.primary_sender = input_order.front();
    for (const auto& address : output_order) {
      if (input_addresses.count(address) == 0) {
        row.primary_recipient = address;
        break;
      }
    }
    if (!row.primary_recipient.has_value() && !output_order.empty()) row.primary_recipient = output_order.front();
    row.recipient_count = output_addresses.size();

    const bool same_party = !input_addresses.empty() && !output_addresses.empty() && input_addresses == output_addresses;
    const bool single_sender = input_addresses.size() == 1;
    const bool single_recipient = output_addresses.size() == 1;
    const bool has_change_like_overlap =
        !input_addresses.empty() && !output_addresses.empty() &&
        std::any_of(output_addresses.begin(), output_addresses.end(),
                    [&](const std::string& address) { return input_addresses.count(address) != 0; });

    const auto tx_loc = is_settlement ? std::nullopt : db.get_tx_index(txid);
    const auto any_tx = tx_loc.has_value() ? parse_any_tx(tx_loc->tx_bytes) : std::nullopt;
    const auto* tx_v2 = any_tx.has_value() ? std::get_if<TxV2>(&*any_tx) : nullptr;
    const bool hidden_in = tx_v2 && std::any_of(tx_v2->inputs.begin(), tx_v2->inputs.end(), [](const auto& in) {
      return in.kind != TxInputKind::Transparent;
    });
    const bool hidden_out = tx_v2 && std::any_of(tx_v2->outputs.begin(), tx_v2->outputs.end(), [](const auto& out) {
      return out.kind != TxOutputKind::Transparent;
    });

    if (is_settlement) {
      row.flow_kind = "reward";
      row.flow_summary = "Protocol reward payout";
    } else if (tx_loc.has_value() && TxTimed::parse(tx_loc->tx_bytes).has_value()) {
      row.flow_kind = "timed-envelope";
      row.flow_summary = "Sealed transfer or data, opened at its unlock height";
      row.primary_recipient.reset();  // its only visible output is the sender's change
    } else if (hidden_in && hidden_out) {
      row.flow_kind = "confidential";
      row.flow_summary = "Amounts and recipients hidden";
    } else if (hidden_out) {
      row.flow_kind = "shield";
      row.flow_summary = "Transparent coins moved into a hidden amount";
      row.primary_recipient.reset();  // its only visible output is the sender's change
    } else if (hidden_in) {
      row.flow_kind = "unshield";
      row.flow_summary = "Hidden coins moved into transparent outputs";
    } else if (is_upgrade_signal_tx(*tx)) {
      row.flow_kind = "upgrade-signal";
      row.flow_summary = "Validator upgrade-readiness signal (no value moved)";
    } else if (tx->inputs.empty()) {
      row.flow_kind = "issuance";
      row.flow_summary = tx->outputs.size() <= 1 ? "Protocol or settlement issuance" : "Protocol or settlement issuance fanout";
    } else if (same_party) {
      row.flow_kind = "self-transfer";
      row.flow_summary = "Inputs and outputs resolve to the same finalized address set";
    } else if (single_sender && single_recipient && !has_change_like_overlap) {
      row.flow_kind = "direct-transfer";
      row.flow_summary = "Single-sender finalized transfer";
    } else if (single_sender && has_change_like_overlap && output_addresses.size() == 2) {
      row.flow_kind = "transfer-with-change";
      row.flow_summary = "Likely payment with one external recipient and one change output";
    } else if (input_addresses.size() > 1 && single_recipient) {
      row.flow_kind = "consolidation";
      row.flow_summary = "Many finalized inputs converging to one recipient";
    } else if (single_sender && output_addresses.size() > 2) {
      row.flow_kind = "fanout";
      row.flow_summary = "One sender distributing finalized outputs to multiple recipients";
    }

    out.push_back(std::move(row));
  }
  return out;
}

std::vector<TxSummaryRow> build_recent_tx_summary_rows(const storage::DB& db, const NetworkConfig& network,
                                                       std::size_t max_items, std::uint64_t depth_window) {
  std::vector<TxSummaryRow> out;
  if (max_items == 0) return out;
  const auto tip = db.get_tip();
  if (!tip.has_value()) return out;
  const std::uint64_t start_height = tip->height > depth_window ? tip->height - depth_window : 0;
  std::vector<Hash32> txids;
  txids.reserve(max_items);
  for (std::uint64_t h = tip->height + 1; h-- > start_height && txids.size() < max_items;) {
    const auto transition_txids = canonical_transition_txids(db, h);
    for (const auto& txid : transition_txids) {
      if (txids.size() >= max_items) break;
      txids.push_back(txid);
    }
    if (h == 0) break;
  }
  return build_tx_summary_rows(db, network, txids);
}

std::string tx_summaries_json(const std::vector<TxSummaryRow>& rows) {
  std::ostringstream oss;
  oss << "{\"items\":[";
  for (std::size_t i = 0; i < rows.size(); ++i) {
    if (i) oss << ",";
    const auto& row = rows[i];
    oss << "{\"txid\":\"" << row.txid << "\",\"height\":" << row.height
        << ",\"status_label\":\"FINALIZED" << (row.credit_safe ? " (CREDIT SAFE)" : "") << "\""
        << ",\"credit_safe\":" << (row.credit_safe ? "true" : "false")
        << ",\"finalized_depth\":" << row.finalized_depth
        << ",\"finalized_out\":" << row.total_out
        << ",\"total_out\":" << row.total_out
        << ",\"fee\":";
    if (row.fee.has_value()) oss << *row.fee; else oss << "null";
    oss << ",\"input_count\":" << row.input_count
        << ",\"output_count\":" << row.output_count
        << ",\"primary_sender\":";
    if (row.primary_sender.has_value()) oss << "\"" << minijson::escape(*row.primary_sender) << "\""; else oss << "null";
    oss << ",\"primary_recipient\":";
    if (row.primary_recipient.has_value()) oss << "\"" << minijson::escape(*row.primary_recipient) << "\""; else oss << "null";
    oss << ",\"recipient_count\":" << row.recipient_count
        << ",\"recipients\":[";
    for (std::size_t j = 0; j < row.recipients.size(); ++j) {
      if (j) oss << ",";
      oss << "\"" << minijson::escape(row.recipients[j]) << "\"";
    }
    oss << "]"
        << ",\"flow_kind\":\"" << minijson::escape(row.flow_kind) << "\""
        << ",\"flow_summary\":\"" << minijson::escape(row.flow_summary) << "\"}";
  }
  oss << "]}";
  return oss.str();
}

std::optional<storage::TimedSettlementRow> timed_settlement_row_for(const storage::DB& db, const Hash32& timed_txid) {
  const auto height = db.get_timed_settlement_height(timed_txid);
  if (!height.has_value()) return std::nullopt;
  for (const auto& row : db.get_timed_settlements(*height)) {
    if (row.timed_txid == timed_txid) return row;
  }
  return std::nullopt;
}

std::vector<DetailedHistoryRow> detailed_history_rows(const storage::DB& db, const Hash32& scripthash,
                                                      const std::vector<storage::DB::ScriptHistoryEntry>& page_items) {
  std::vector<DetailedHistoryRow> out;
  out.reserve(page_items.size());
  std::map<Hash32, std::optional<Tx>> tx_cache;

  const auto load_tx = [&](const Hash32& txid) -> std::optional<Tx> {
    auto it = tx_cache.find(txid);
    if (it != tx_cache.end()) return it->second;
    std::optional<Tx> parsed = load_finalized_tx(db, txid);
    tx_cache.emplace(txid, parsed);
    return parsed;
  };

  for (const auto& item : page_items) {
    DetailedHistoryRow row;
    row.txid = item.txid;
    row.height = item.height;

    // An envelope's second entry is its settlement: only the bond can move then.
    if (const auto loc = db.get_tx_index(item.txid); loc.has_value() && loc->height != item.height) {
      if (const auto timed = TxTimed::parse(loc->tx_bytes); timed.has_value()) {
        const auto settlement = timed_settlement_row_for(db, item.txid);
        if (!settlement.has_value()) {
          row.direction = "related";
          row.detail = "Time-lock settled, outcome not recorded by this node";
        } else if (settlement->outcome == storage::TimedSettlementOutcome::Forfeited) {
          row.direction = "related";
          row.detail = "Time-lock bond forfeited";
        } else {
          row.direction = "received";
          row.net_amount = static_cast<std::int64_t>(timed->forfeit_bond);
          row.detail = "Time-lock bond returned";
        }
        out.push_back(std::move(row));
        continue;
      }
    }

    const auto tx = load_tx(item.txid);
    if (!tx.has_value()) {
      row.direction = "related";
      row.detail = "Finalized history entry exists but transaction details could not be expanded";
      out.push_back(std::move(row));
      continue;
    }

    std::uint64_t credited = 0;
    for (const auto& output : tx->outputs) {
      if (script_indexed_under(output.script_pubkey, scripthash)) credited += output.value;
    }

    std::uint64_t debited = 0;
    for (const auto& input : tx->inputs) {
      const auto prev_tx = load_tx(input.prev_txid);
      if (!prev_tx.has_value()) continue;
      if (static_cast<std::size_t>(input.prev_index) >= prev_tx->outputs.size()) continue;
      const auto& prev_out = prev_tx->outputs[static_cast<std::size_t>(input.prev_index)];
      if (script_indexed_under(prev_out.script_pubkey, scripthash)) debited += prev_out.value;
    }

    if (debited == 0 && credited > 0) {
      row.direction = "received";
      row.net_amount = static_cast<std::int64_t>(credited);
      row.detail = tx->inputs.empty() && db.get_settlement_height(item.txid).has_value() ? "Protocol reward"
                                                                                        : "Finalized credit to this address";
    } else if (debited > 0 && credited == 0) {
      row.direction = "sent";
      row.net_amount = -static_cast<std::int64_t>(debited);
      row.detail = "Finalized spend from this address with no decoded return output";
    } else if (debited > 0 && credited > 0) {
      // Any output to another script (a confidential one included) means value left: a send with change.
      const bool pays_elsewhere = std::any_of(tx->outputs.begin(), tx->outputs.end(), [&](const TxOut& output) {
        return !script_indexed_under(output.script_pubkey, scripthash);
      });
      row.net_amount = static_cast<std::int64_t>(credited) - static_cast<std::int64_t>(debited);
      if (pays_elsewhere) {
        row.direction = "sent";
        row.detail = "Spend from this address with change returned to it";
      } else {
        row.direction = "self-transfer";
        row.detail = "All outputs return to this address";
      }
    } else {
      row.direction = "related";
      row.detail = "Address is present in finalized history but could not be classified precisely";
    }
    out.push_back(std::move(row));
  }
  return out;
}

std::string paged_detailed_history_json(const storage::DB& db, const Hash32& scripthash,
                                        const std::vector<storage::DB::ScriptHistoryEntry>& history, std::uint64_t limit,
                                        const std::optional<ScriptHistoryCursor>& start_after) {
  std::vector<storage::DB::ScriptHistoryEntry> filtered;
  filtered.reserve(history.size());
  for (const auto& entry : history) {
    if (start_after.has_value()) {
      if (entry.height < start_after->height) continue;
      if (entry.height == start_after->height && !(start_after->txid < entry.txid)) continue;
    }
    filtered.push_back(entry);
  }

  const std::size_t actual_limit = static_cast<std::size_t>(limit);
  const bool has_more = filtered.size() > actual_limit;
  if (has_more) filtered.resize(actual_limit);
  const auto rows = detailed_history_rows(db, scripthash, filtered);

  std::ostringstream oss;
  oss << "{\"items\":[";
  for (std::size_t i = 0; i < rows.size(); ++i) {
    if (i) oss << ",";
    const auto& row = rows[i];
    oss << "{\"txid\":\"" << hex_encode32(row.txid) << "\",\"height\":" << row.height
        << ",\"direction\":\"" << minijson::escape(row.direction) << "\",\"net_amount\":" << row.net_amount
        << ",\"detail\":\"" << minijson::escape(row.detail) << "\"}";
  }
  oss << "],\"has_more\":" << (has_more ? "true" : "false")
      << ",\"ordering\":\"height_asc_txid_asc\"";
  if (has_more && !filtered.empty()) {
    const auto& last = filtered.back();
    oss << ",\"next_start_after\":{\"height\":" << last.height << ",\"txid\":\"" << hex_encode32(last.txid) << "\"}";
  } else {
    oss << ",\"next_start_after\":null";
  }
  oss << "}";
  return oss.str();
}

std::optional<Hash32> parse_hex32(const std::string& s) {
  auto b = hex_decode(s);
  if (!b.has_value() || b->size() != 32) return std::nullopt;
  Hash32 out{};
  std::copy(b->begin(), b->end(), out.begin());
  return out;
}

std::optional<PubKey32> parse_pubkey32(const std::string& s) {
  auto b = hex_decode(s);
  if (!b.has_value() || b->size() != 32) return std::nullopt;
  PubKey32 out{};
  std::copy(b->begin(), b->end(), out.begin());
  return out;
}

enum class TicketPowEpochHealth : std::uint8_t {
  Healthy = 1,
  Unhealthy = 2,
  Mixed = 3,
};

struct TicketPowStatusView {
  std::uint8_t difficulty{consensus::DEFAULT_TICKET_DIFFICULTY_BITS};
  std::uint8_t difficulty_min{consensus::MIN_BOUNDED_TICKET_DIFFICULTY_BITS};
  std::uint8_t difficulty_max{consensus::MAX_BOUNDED_TICKET_DIFFICULTY_BITS};
  TicketPowEpochHealth epoch_health{TicketPowEpochHealth::Mixed};
  std::size_t streak_up{0};
  std::size_t streak_down{0};
  std::uint64_t nonce_search_limit{consensus::EPOCH_TICKET_MAX_NONCE + 1};
  std::uint32_t bonus_cap_bps{2500};
};

struct CommitteeOperatorStatusView {
  PubKey32 operator_id{};
  PubKey32 representative_pubkey{};
  std::optional<std::uint64_t> base_weight;
  std::optional<std::uint32_t> ticket_bonus_bps;
  std::optional<std::uint64_t> final_weight;
  std::optional<Hash32> ticket_hash;
  std::optional<std::uint64_t> ticket_nonce;
};

std::string ticket_pow_epoch_health_name(TicketPowEpochHealth health) {
  switch (health) {
    case TicketPowEpochHealth::Healthy:
      return "healthy";
    case TicketPowEpochHealth::Unhealthy:
      return "unhealthy";
    case TicketPowEpochHealth::Mixed:
      return "mixed";
  }
  return "mixed";
}

std::optional<consensus::ValidatorRegistry> validator_registry_from_db(const storage::DB& db) {
  consensus::ValidatorRegistry vr;
  bool any = false;
  for (const auto& [pub, info] : db.load_validators()) {
    vr.upsert(pub, info);
    any = true;
  }
  if (!any) return std::nullopt;
  return vr;
}

struct EpochSignalSnapshot {
  std::uint32_t average_round_x1000{0};
  std::uint32_t average_participation_bps{10'000};
  TicketPowEpochHealth health{TicketPowEpochHealth::Mixed};
};

EpochSignalSnapshot compute_epoch_signal_snapshot(const storage::DB& db, std::uint64_t epoch_start, std::uint64_t epoch_end_inclusive) {
  EpochSignalSnapshot out;
  if (epoch_end_inclusive < epoch_start) return out;
  std::uint64_t blocks = 0;
  std::uint64_t total_round_x1000 = 0;
  std::uint64_t total_participation_bps = 0;
  for (std::uint64_t h = epoch_start; h <= epoch_end_inclusive; ++h) {
    auto cert = db.get_finality_certificate_by_height(h);
    if (!cert.has_value()) continue;
    ++blocks;
    total_round_x1000 += static_cast<std::uint64_t>(cert->round) * 1000ULL;
    total_participation_bps +=
        consensus::quorum_relative_participation_bps(cert->signatures.size(), cert->quorum_threshold);
  }
  if (blocks == 0) return out;
  out.average_round_x1000 = static_cast<std::uint32_t>(total_round_x1000 / blocks);
  out.average_participation_bps = static_cast<std::uint32_t>(total_participation_bps / blocks);
  if (out.average_round_x1000 <= 1'250 && out.average_participation_bps >= 9'500) {
    out.health = TicketPowEpochHealth::Healthy;
  } else if (out.average_round_x1000 >= 2'500 && out.average_participation_bps < 8'500) {
    out.health = TicketPowEpochHealth::Unhealthy;
  } else {
    out.health = TicketPowEpochHealth::Mixed;
  }
  return out;
}

TicketPowStatusView compute_ticket_pow_status_view(const storage::DB& db, const NetworkConfig& network,
                                                   std::uint64_t finalized_height) {
  TicketPowStatusView out;
  const auto epoch_start = consensus::committee_epoch_start(finalized_height, network.committee_epoch_blocks);
  const auto& econ = active_economics_policy(network, epoch_start);
  out.bonus_cap_bps = econ.ticket_bonus_cap_bps;
  out.difficulty_min = consensus::MIN_BOUNDED_TICKET_DIFFICULTY_BITS;
  out.difficulty_max = consensus::MAX_BOUNDED_TICKET_DIFFICULTY_BITS;
  if (auto checkpoint = db.get_finalized_committee_checkpoint(epoch_start); checkpoint.has_value()) {
    out.difficulty = checkpoint->ticket_difficulty_bits;
  }

  auto signal = compute_epoch_signal_snapshot(db, epoch_start, finalized_height);
  out.epoch_health = signal.health;
  const auto vr = validator_registry_from_db(db);
  const std::size_t active_validator_count = vr.has_value() ? vr->active_sorted(epoch_start).size() : 0;
  if (active_validator_count <= network.max_committee) return out;

  std::size_t streak_up = 0;
  std::size_t streak_down = 0;
  constexpr std::size_t kWindowEpochs = 6;
  std::size_t inspected_epochs = 0;
  std::uint64_t cursor = epoch_start + network.committee_epoch_blocks;
  while (cursor > 1 && inspected_epochs < kWindowEpochs) {
    const auto this_epoch_start = cursor - network.committee_epoch_blocks;
    const auto this_epoch_end = std::min<std::uint64_t>(finalized_height, cursor - 1);
    if (this_epoch_end < this_epoch_start) break;
    const auto epoch_signal = compute_epoch_signal_snapshot(db, this_epoch_start, this_epoch_end);
    if (epoch_signal.health == TicketPowEpochHealth::Healthy && streak_down == 0) {
      ++streak_up;
    } else if (epoch_signal.health == TicketPowEpochHealth::Unhealthy && streak_up == 0) {
      ++streak_down;
    } else {
      break;
    }
    ++inspected_epochs;
    if (this_epoch_start <= 1 || this_epoch_start <= network.committee_epoch_blocks) break;
    cursor = this_epoch_start;
  }
  out.streak_up = streak_up;
  out.streak_down = streak_down;
  return out;
}

std::string ticket_pow_status_json(const TicketPowStatusView& status) {
  std::ostringstream oss;
  oss << "{\"difficulty\":" << static_cast<std::uint32_t>(status.difficulty)
      << ",\"difficulty_min\":" << static_cast<std::uint32_t>(status.difficulty_min)
      << ",\"difficulty_max\":" << static_cast<std::uint32_t>(status.difficulty_max)
      << ",\"epoch_health\":\"" << ticket_pow_epoch_health_name(status.epoch_health) << "\""
      << ",\"streak_up\":" << status.streak_up
      << ",\"streak_down\":" << status.streak_down
      << ",\"nonce_search_limit\":" << status.nonce_search_limit
      << ",\"bonus_cap_bps\":" << status.bonus_cap_bps
      << "}";
  return oss.str();
}

std::string timed_settlement_fields_json(const storage::TimedSettlementRow& row, std::uint64_t height) {
  const char* outcome = "forfeited";
  if (row.outcome == storage::TimedSettlementOutcome::Applied) outcome = "applied";
  if (row.outcome == storage::TimedSettlementOutcome::Revealed) outcome = "revealed";
  if (row.outcome == storage::TimedSettlementOutcome::Expired) outcome = "expired";
  std::ostringstream oss;
  oss << "\"settlement_height\":" << height << ",\"outcome\":\"" << outcome << "\",\"body_txid\":";
  if (row.body_txid.has_value()) oss << "\"" << hex_encode32(*row.body_txid) << "\""; else oss << "null";
  return oss.str();
}

std::string decoded_tx_output_json(const TxOut& out, const NetworkConfig& network) {
  std::ostringstream oss;
  oss << "{\"amount\":" << out.value
      << ",\"script_hex\":\"" << hex_encode(out.script_pubkey) << "\"";
  if (auto addr = p2pkh_script_to_address(out.script_pubkey, server_hrp_for_network(network)); addr.has_value()) {
    oss << ",\"address\":\"" << minijson::escape(*addr) << "\"";
  } else {
    oss << ",\"address\":null";
  }
  OnboardingRegistrationScriptData onboarding{};
  if (parse_onboarding_registration_script(out.script_pubkey, &onboarding)) {
    oss << ",\"decoded_kind\":\"onboarding_registration\""
        << ",\"validator_pubkey_hex\":\""
        << hex_encode(Bytes(onboarding.validator_pubkey.begin(), onboarding.validator_pubkey.end()))
        << "\",\"payout_pubkey_hex\":\""
        << hex_encode(Bytes(onboarding.payout_pubkey.begin(), onboarding.payout_pubkey.end()))
        << "\",\"has_admission_pow\":" << (onboarding.has_admission_pow ? "true" : "false")
        << ",\"admission_pow_epoch\":";
    if (onboarding.has_admission_pow) oss << onboarding.admission_pow_epoch;
    else oss << "null";
    oss << ",\"admission_pow_nonce\":";
    if (onboarding.has_admission_pow) oss << onboarding.admission_pow_nonce;
    else oss << "null";
  } else {
    oss << ",\"decoded_kind\":null";
  }
  oss << "}";
  return oss.str();
}

std::optional<std::uint64_t> onboarding_score_units_for_pubkey(const storage::DB& db, const PubKey32& pub,
                                                               std::uint64_t epoch_start_height) {
  auto state = db.get_epoch_reward_settlement(epoch_start_height);
  if (!state.has_value()) return std::nullopt;
  auto it = state->onboarding_score_units.find(pub);
  if (it == state->onboarding_score_units.end()) return std::nullopt;
  return it->second;
}

std::string onboarding_visibility_json(const NetworkConfig& network, const storage::DB& db,
                                       const onboarding::ValidatorOnboardingRecord& record,
                                       std::optional<std::uint64_t> finalized_height) {
  std::ostringstream oss;
  oss << "\"onboarding_reward_pool_bps\":" << consensus::ONBOARDING_REWARD_BPS
      << ",\"onboarding_admission_pow_difficulty_bits\":" << network.onboarding_admission_pow_difficulty_bits
      << ",\"validator_join_admission_pow_difficulty_bits\":" << network.validator_join_admission_pow_difficulty_bits;
  const auto epoch_start =
      finalized_height.has_value() ? consensus::committee_epoch_start(*finalized_height, network.committee_epoch_blocks) : 0;
  oss << ",\"onboarding_reward_epoch_start\":";
  if (finalized_height.has_value()) oss << epoch_start;
  else oss << "null";
  const bool eligible =
      finalized_height.has_value() && onboarding_score_units_for_pubkey(db, record.validator_pubkey, epoch_start).has_value();
  oss << ",\"onboarding_reward_eligible\":" << (eligible ? "true" : "false")
      << ",\"onboarding_reward_score_units\":";
  if (eligible && finalized_height.has_value()) {
    if (auto score = onboarding_score_units_for_pubkey(db, record.validator_pubkey, epoch_start); score.has_value()) oss << *score;
    else oss << "null";
  } else {
    oss << "null";
  }
  return oss.str();
}

std::string finality_certificate_json(const FinalityCertificate& cert) {
  std::ostringstream oss;
  oss << "{\"height\":" << cert.height << ",\"round\":" << cert.round << ",\"transition_hash\":\""
      << hex_encode32(cert.frontier_transition_id) << "\",\"quorum_threshold\":" << cert.quorum_threshold << ",\"committee\":[";
  for (size_t i = 0; i < cert.committee_members.size(); ++i) {
    if (i) oss << ",";
    oss << "\"" << hex_encode(Bytes(cert.committee_members[i].begin(), cert.committee_members[i].end())) << "\"";
  }
  oss << "],\"signatures\":[";
  for (size_t i = 0; i < cert.signatures.size(); ++i) {
    if (i) oss << ",";
    const auto& s = cert.signatures[i];
    oss << "{\"pubkey_hex\":\"" << hex_encode(Bytes(s.validator_pubkey.begin(), s.validator_pubkey.end()))
        << "\",\"sig_hex\":\"" << hex_encode(Bytes(s.signature.begin(), s.signature.end())) << "\"}";
  }
  oss << "]}";
  return oss.str();
}

std::optional<Bytes> canonical_transition_bytes_by_hash(const storage::DB& db, const Hash32& hash) {
  return db.get_frontier_transition(hash);
}

std::optional<Bytes> canonical_transition_bytes_by_height(const storage::DB& db, std::uint64_t height,
                                                          Hash32* transition_hash_out = nullptr) {
  auto transition_hash = db.get_height_hash(height);
  if (!transition_hash.has_value()) return std::nullopt;
  if (transition_hash_out) *transition_hash_out = *transition_hash;
  return canonical_transition_bytes_by_hash(db, *transition_hash);
}

std::string ingress_record_json(std::uint64_t seq, const std::optional<Bytes>& record) {
  std::ostringstream oss;
  oss << "{\"seq\":" << seq << ",\"present\":" << (record.has_value() ? "true" : "false");
  if (!record.has_value()) {
    oss << "}";
    return oss.str();
  }
  const auto record_hash = crypto::sha256d(*record);
  oss << ",\"hash\":\"" << hex_encode32(record_hash) << "\"";
  if (const auto identity = consensus::ingress_record_identity(*record); identity.has_value()) {
    oss << ",\"txid\":\"" << hex_encode32(identity->txid) << "\"";
    if (identity->timed) {
      oss << ",\"tx_version\":3";
    } else if (const auto tx = parse_any_tx(*record); tx.has_value() && std::holds_alternative<TxV2>(*tx)) {
      oss << ",\"tx_version\":2";
    } else {
      oss << ",\"tx_version\":1";
    }
  }
  oss << "}";
  return oss.str();
}

std::string ingress_lane_tip_json(const storage::DB& db, std::uint32_t lane) {
  std::ostringstream oss;
  oss << "{\"lane\":" << lane;
  auto state = db.get_lane_state(lane);
  if (!state.has_value()) {
    oss << ",\"present\":false,\"tip_seq\":0}";
    return oss.str();
  }
  oss << ",\"present\":true,\"tip_seq\":" << state->max_seq << ",\"epoch\":" << state->epoch
      << ",\"lane_root\":\"" << hex_encode32(state->lane_root) << "\"}";
  return oss.str();
}

std::string ingress_lane_record_json(const storage::DB& db, std::uint32_t lane, std::uint64_t seq) {
  std::ostringstream oss;
  oss << "{\"lane\":" << lane << ",\"seq\":" << seq;
  auto cert_bytes = db.get_ingress_certificate(lane, seq);
  if (!cert_bytes.has_value()) {
    oss << ",\"present\":false}";
    return oss.str();
  }
  auto cert = IngressCertificate::parse(*cert_bytes);
  if (!cert.has_value()) {
    oss << ",\"present\":false,\"failure\":\"invalid-certificate\"}";
    return oss.str();
  }
  auto tx_bytes = db.get_ingress_bytes(cert->txid);
  oss << ",\"present\":true,\"txid\":\"" << hex_encode32(cert->txid) << "\",\"tx_hash\":\"" << hex_encode32(cert->tx_hash)
      << "\",\"cert_hash\":\"" << hex_encode32(cert->signing_hash()) << "\",\"signer_count\":" << cert->sigs.size()
      << ",\"bytes_present\":" << (tx_bytes.has_value() ? "true" : "false");
  if (tx_bytes.has_value()) {
    oss << ",\"bytes_hash\":\"" << hex_encode32(crypto::sha256d(*tx_bytes)) << "\"";
  }
  oss << "}";
  return oss.str();
}

bool verify_exact_ingress_slice(const storage::DB& db, std::uint64_t start_seq, std::uint64_t end_seq,
                                std::vector<Bytes>* ordered_records, std::string* mismatch_detail) {
  if (ordered_records) ordered_records->clear();
  if (start_seq == 0 || end_seq < start_seq) {
    if (mismatch_detail) *mismatch_detail = "invalid-range";
    return false;
  }
  std::vector<Bytes> collected;
  if (end_seq >= start_seq) collected.reserve(static_cast<std::size_t>((end_seq - start_seq) + 1));
  for (std::uint64_t seq = start_seq; seq <= end_seq; ++seq) {
    auto record = db.get_ingress_record(seq);
    if (!record.has_value()) {
      if (mismatch_detail) *mismatch_detail = "missing-seq-" + std::to_string(seq);
      return false;
    }
    collected.push_back(*record);
  }
  if (!db.ingress_slice_matches(start_seq - 1, collected)) {
    if (mismatch_detail) *mismatch_detail = "persisted-slice-mismatch";
    return false;
  }
  if (ordered_records) *ordered_records = std::move(collected);
  return true;
}

const minijson::Value* params_object(const minijson::Value& root) {
  const auto* params = root.get("params");
  if (!params || !params->is_object()) return nullptr;
  return params;
}

std::optional<std::uint64_t> field_u64(const minijson::Value* obj, const char* key) {
  if (!obj) return std::nullopt;
  const auto* value = obj->get(key);
  if (!value) return std::nullopt;
  return value->as_u64();
}

std::optional<std::string> field_string(const minijson::Value* obj, const char* key) {
  if (!obj) return std::nullopt;
  const auto* value = obj->get(key);
  if (!value) return std::nullopt;
  return value->as_string();
}

std::optional<bool> field_bool(const minijson::Value* obj, const char* key) {
  if (!obj) return std::nullopt;
  const auto* value = obj->get(key);
  if (!value) return std::nullopt;
  return value->as_bool();
}

const minijson::Value* field_object(const minijson::Value* obj, const char* key) {
  if (!obj) return nullptr;
  const auto* value = obj->get(key);
  if (!value || !value->is_object()) return nullptr;
  return value;
}

std::string tx_status_json(const Hash32& txid, const std::optional<storage::DB::TxLocation>& loc,
                           const std::optional<storage::TipState>& tip, const storage::DB& db) {
  std::ostringstream oss;
  oss << "{\"txid\":\"" << hex_encode32(txid) << "\"";
  if (!loc.has_value()) {
    if (auto rejected_height = db.get_rejected_tx_height(txid); rejected_height.has_value()) {
      // Carried by a finalized slice but rejected by execution: final, and it moved no funds.
      oss << ",\"status\":\"rejected\",\"finalized\":false,\"rejected_height\":" << *rejected_height
          << ",\"finalized_depth\":0,\"credit_safe\":false}";
    } else if (db.get_ingress_bytes(txid).has_value()) {
      oss << ",\"status\":\"certified_ingress\",\"finalized\":false,\"finalized_depth\":0,\"credit_safe\":false}";
    } else {
      oss << ",\"status\":\"not_found\",\"finalized\":false,\"finalized_depth\":0,\"credit_safe\":false}";
    }
    return oss.str();
  }

  auto transition_hash = db.get_height_hash(loc->height);
  const std::uint64_t finalized_depth =
      (tip.has_value() && tip->height >= loc->height) ? (tip->height - loc->height + 1) : 0;
  oss << ",\"status\":\"finalized\",\"finalized\":true,\"height\":" << loc->height << ",\"finalized_depth\":"
      << finalized_depth << ",\"credit_safe\":true";
  if (transition_hash.has_value()) {
    oss << ",\"transition_hash\":\"" << hex_encode32(*transition_hash) << "\"";
  }
  oss << "}";
  return oss.str();
}

// Heights where the node refuses to sign (unreadable consensus safety state); see Node::load_state.
std::string abstaining_heights_json(const std::vector<std::uint64_t>& heights) {
  std::string out = "[";
  for (std::size_t i = 0; i < heights.size(); ++i) {
    if (i != 0) out += ",";
    out += std::to_string(heights[i]);
  }
  return out + "]";
}

std::string readiness_json(const storage::NodeRuntimeStatusSnapshot& snapshot) {
  std::ostringstream oss;
  oss << "{\"chain_id_ok\":" << (snapshot.chain_id_ok ? "true" : "false")
      << ",\"db_open\":" << (snapshot.db_open ? "true" : "false")
      << ",\"local_finalized_height\":" << snapshot.local_finalized_height
      << ",\"observed_network_height_known\":" << (snapshot.observed_network_height_known ? "true" : "false")
      << ",\"observed_network_finalized_height\":" << snapshot.observed_network_finalized_height
      << ",\"healthy_peer_count\":" << snapshot.healthy_peer_count
      << ",\"established_peer_count\":" << snapshot.established_peer_count
      << ",\"inbound_connected\":" << snapshot.inbound_connected
      << ",\"outbound_connected\":" << snapshot.outbound_connected
      << ",\"addrman_size\":" << snapshot.addrman_size
      << ",\"outbound_target\":" << snapshot.outbound_target
      << ",\"advertised_endpoint_present\":" << (snapshot.advertised_endpoint_present ? "true" : "false")
      << ",\"advertised_endpoint_likely_public\":" << (snapshot.advertised_endpoint_likely_public ? "true" : "false")
      << ",\"advertised_endpoint\":\"" << minijson::escape(snapshot.advertised_endpoint) << "\""
      << ",\"stun_enabled\":" << (snapshot.stun_enabled ? "true" : "false")
      << ",\"stun_last_success\":" << (snapshot.stun_last_success ? "true" : "false")
      << ",\"stun_last_attempt_unix_ms\":" << snapshot.stun_last_attempt_unix_ms
      << ",\"stun_last_success_unix_ms\":" << snapshot.stun_last_success_unix_ms
      << ",\"stun_last_server\":\"" << minijson::escape(snapshot.stun_last_server) << "\""
      << ",\"stun_last_error_code\":\"" << minijson::escape(snapshot.stun_last_error_code) << "\""
      << ",\"stun_backoff_until_unix_ms\":" << snapshot.stun_backoff_until_unix_ms
      << ",\"stun_endpoint_change_pending\":" << (snapshot.stun_endpoint_change_pending ? "true" : "false")
      << ",\"stun_endpoint_change_hits\":" << snapshot.stun_endpoint_change_hits
      << ",\"stun_endpoint_change_required_hits\":" << snapshot.stun_endpoint_change_required_hits
      << ",\"stun_endpoint_candidate\":\"" << minijson::escape(snapshot.stun_endpoint_candidate) << "\""
      << ",\"inbound_reachability\":\"" << minijson::escape(snapshot.inbound_reachability) << "\""
      << ",\"public_inbound_connected\":" << snapshot.public_inbound_connected
      << ",\"last_public_inbound_unix_ms\":" << snapshot.last_public_inbound_unix_ms
      << ",\"abstaining_heights\":" << abstaining_heights_json(snapshot.abstaining_heights)
      << ",\"finalized_lag\":" << snapshot.finalized_lag
      << ",\"peer_height_disagreement\":" << (snapshot.peer_height_disagreement ? "true" : "false")
      << ",\"next_height_committee_available\":" << (snapshot.next_height_committee_available ? "true" : "false")
      << ",\"next_height_proposer_available\":" << (snapshot.next_height_proposer_available ? "true" : "false")
      << ",\"bootstrap_sync_incomplete\":" << (snapshot.bootstrap_sync_incomplete ? "true" : "false")
      << ",\"registration_ready_preflight\":" << (snapshot.registration_ready_preflight ? "true" : "false")
      << ",\"registration_ready\":" << (snapshot.registration_ready ? "true" : "false")
      << ",\"readiness_stable_samples\":" << snapshot.readiness_stable_samples
      << ",\"readiness_blockers_csv\":\"" << minijson::escape(snapshot.readiness_blockers_csv) << "\""
      << ",\"readiness_failure_codes_csv\":\"" << minijson::escape(snapshot.readiness_failure_codes_csv) << "\""
      << ",\"captured_at_unix_ms\":" << snapshot.captured_at_unix_ms << "}";
  return oss.str();
}

std::string broadcast_result_json(bool accepted, const std::string& txid_hex, const std::string& status,
                                  const std::string& message, const std::optional<std::string>& error_code,
                                  const std::optional<std::string>& error_message, bool retryable,
                                  const std::string& retry_class, bool mempool_full,
                                  const std::optional<std::uint64_t>& min_fee_rate_to_enter_when_full_milliunits_per_byte) {
  std::ostringstream oss;
  oss << "{\"ok\":true,\"accepted\":" << (accepted ? "true" : "false") << ",\"status\":\"" << minijson::escape(status)
      << "\",\"finalized\":false";
  if (!txid_hex.empty()) oss << ",\"txid\":\"" << minijson::escape(txid_hex) << "\"";
  if (!message.empty()) oss << ",\"message\":\"" << minijson::escape(message) << "\"";
  if (error_code.has_value()) {
    oss << ",\"error_code\":\"" << minijson::escape(*error_code) << "\"";
    if (const auto hint = broadcast_error_hint(*error_code); !hint.empty()) {
      oss << ",\"hint\":\"" << minijson::escape(hint) << "\"";
    }
  }
  if (error_message.has_value()) {
    oss << ",\"error_message\":\"" << minijson::escape(*error_message) << "\"";
    oss << ",\"error\":\"" << minijson::escape(*error_message) << "\"";
  }
  oss << ",\"retryable\":" << (retryable ? "true" : "false");
  oss << ",\"retry_class\":\"" << minijson::escape(retry_class) << "\"";
  oss << ",\"mempool_full\":" << (mempool_full ? "true" : "false");
  if (min_fee_rate_to_enter_when_full_milliunits_per_byte.has_value()) {
    oss << ",\"min_fee_rate_to_enter_when_full\":" << *min_fee_rate_to_enter_when_full_milliunits_per_byte;
    oss << ",\"min_fee_rate_to_enter_when_full_milliunits_per_byte\":"
        << *min_fee_rate_to_enter_when_full_milliunits_per_byte;
  } else {
    oss << ",\"min_fee_rate_to_enter_when_full\":null";
    oss << ",\"min_fee_rate_to_enter_when_full_milliunits_per_byte\":null";
  }
  oss << "}";
  return oss.str();
}

std::string validation_error_code(const std::string& err) {
  if (err == "missing utxo" || err == "input depends on unconfirmed or missing utxo") {
    return "tx_missing_or_unconfirmed_input";
  }
  return "tx_invalid";
}

std::string validation_error_message(const std::string& err) {
  if (err == "missing utxo" || err == "input depends on unconfirmed or missing utxo") {
    return "Transaction input is missing from finalized state or depends on an unconfirmed input.";
  }
  return "Transaction rejected.";
}

// The node's mempool reject reason (TX_RESULT) as a broadcast error code.
std::string node_reject_error_code(const std::string& reason) {
  // Temporary node-side refusals: the tx itself may be valid, so the client retries later.
  if (reason == "verify rate limited" || reason == "node not running" || reason == "timed verify rate limited" ||
      reason == "timed pool full" || reason == "no canonical state") {
    return "relay_unavailable";
  }
  if (reason.rfind(p2p::kSubmissionRefusedPrefix, 0) == 0) return "relay_unavailable";
  if (reason == "double spend in mempool") return "tx_conflict_in_mempool";
  if (reason == "fee below min relay fee") return "tx_fee_below_min_relay";
  if (reason == mempool::kMempoolFullNotGoodEnough) return "mempool_full_not_good_enough";
  return validation_error_code(reason);
}

std::string retry_class_for_error_code(const std::string& error_code) {
  if (error_code == "tx_invalid" || error_code == "tx_duplicate" || error_code == "tx_conflict_in_mempool") return "none";
  if (error_code == "tx_missing_or_unconfirmed_input") return "after_state_change";
  if (error_code == "tx_fee_below_min_relay" || error_code == "mempool_full_not_good_enough") return "after_fee_bump";
  if (error_code == "relay_unavailable") return "transport";
  if (error_code == "internal_error") return "later";
  return "none";
}

bool fee_rate_below_threshold(std::uint64_t fee, std::size_t size_bytes, std::uint64_t threshold_milliunits_per_byte) {
  return wide::compare_mul_u64(fee, 1000ULL, threshold_milliunits_per_byte, static_cast<std::uint64_t>(size_bytes)) < 0;
}

std::string onboarding_record_json(const onboarding::ValidatorOnboardingRecord& record) {
  const auto broadcast_outcome_name = [&]() -> const char* {
    switch (record.broadcast_outcome) {
      case onboarding::ValidatorOnboardingBroadcastOutcome::NONE:
        return "none";
      case onboarding::ValidatorOnboardingBroadcastOutcome::SENT:
        return "sent";
      case onboarding::ValidatorOnboardingBroadcastOutcome::REJECTED:
        return "rejected";
      case onboarding::ValidatorOnboardingBroadcastOutcome::AMBIGUOUS:
        return "ambiguous";
    }
    return "unknown";
  }();
  std::ostringstream oss;
  oss << "{\"validator_pubkey_hex\":\""
      << hex_encode(Bytes(record.validator_pubkey.begin(), record.validator_pubkey.end()))
      << "\",\"onboarding_id\":\"" << minijson::escape(record.onboarding_id)
      << "\",\"wallet_address\":\"" << minijson::escape(record.wallet_address)
      << "\",\"wallet_pubkey_hex\":\"" << minijson::escape(record.wallet_pubkey_hex)
      << "\",\"state\":\"" << onboarding::validator_onboarding_state_name(record.state)
      << "\",\"wait_for_sync\":" << (record.wait_for_sync ? "true" : "false")
      << ",\"fee\":" << record.fee
      << ",\"bond_amount\":" << record.bond_amount
      << ",\"eligibility_bond_amount\":" << record.eligibility_bond_amount
      << ",\"required_amount\":" << record.required_amount
      << ",\"last_spendable_balance\":" << record.last_spendable_balance
      << ",\"last_deficit\":" << record.last_deficit
      << ",\"readiness_captured_at_unix_ms\":" << record.readiness.captured_at_unix_ms
      << ",\"selected_input_count\":" << record.selected_inputs.size()
      << ",\"selected_inputs_reserved\":" << (record.selected_inputs_reserved ? "true" : "false")
      << ",\"txid_hex\":\"" << minijson::escape(record.txid_hex)
      << "\",\"broadcast_outcome\":\"" << broadcast_outcome_name
      << "\",\"rpc_endpoint\":\"" << minijson::escape(record.rpc_endpoint)
      << "\",\"finalized_height\":" << record.finalized_height
      << ",\"validator_status\":\"" << minijson::escape(record.validator_status)
      << "\",\"activation_height\":" << record.activation_height
      << ",\"rejoin_eligible_height\":" << record.rejoin_eligible_height
      << ",\"rejoin_blocked_reason\":\"" << minijson::escape(record.rejoin_blocked_reason)
      << "\",\"last_error_code\":\"" << minijson::escape(record.last_error_code)
      << "\",\"last_error_message\":\"" << minijson::escape(record.last_error_message)
      << "\",\"readiness\":" << readiness_json(record.readiness) << "}";
  return oss.str();
}

std::string onboarding_record_json_for_rpc(const NetworkConfig& network, const storage::DB& db,
                                           const onboarding::ValidatorOnboardingRecord& record) {
  auto base = onboarding_record_json(record);
  if (base.size() < 2 || base.back() != '}') return base;
  base.pop_back();
  base += ",";
  base += onboarding_visibility_json(network, db, record, record.finalized_height == 0
                                                           ? std::optional<std::uint64_t>{}
                                                           : std::optional<std::uint64_t>(record.finalized_height));
  base += "}";
  return base;
}

// SECURITY: keystore unlock is reachable only on the admin Unix socket (owner-only, peer uid
// checked), never on TCP. It still must not act as a confused deputy: key files are confined to
// <db_path>/keystore and, on mainnet, must be passphrase-encrypted (knowing the passphrase is the
// authorization). Other networks accept the unencrypted key the node creates for itself
// (node_validator_ops.cpp): there the owner-only socket is the authorization, as it already is for
// every process that can read that key file.
// The former process-global 1s failure throttle is gone: any client could use it to lock the
// operator out; public-surface abuse is handled by per-IP token buckets instead.
std::optional<keystore::ValidatorKey> load_validator_key_for_rpc(const NetworkConfig& network, const std::string& db_path,
                                                                 const std::string& key_file, const std::string& passphrase,
                                                                 std::string* err) {
  auto fail = [&](const std::string& msg) -> std::optional<keystore::ValidatorKey> {
    if (err) *err = msg;
    return std::nullopt;
  };

  std::error_code ec;
  const auto allowed_dir = std::filesystem::weakly_canonical(std::filesystem::path(expand_user_home(db_path)) / "keystore", ec);
  if (ec) return fail("invalid key_file");
  const auto requested = std::filesystem::path(expand_user_home(key_file));
  if (std::filesystem::is_symlink(requested, ec)) return fail("invalid key_file");
  const auto resolved = std::filesystem::weakly_canonical(requested, ec);
  if (ec) return fail("invalid key_file");
  const auto rel = resolved.lexically_relative(allowed_dir);
  if (rel.empty() || rel.is_absolute() || *rel.begin() == "..") return fail("key_file must be inside the node keystore directory");
  if (!std::filesystem::is_regular_file(resolved, ec)) return fail("invalid key_file");
  if (network.name == "mainnet" && (passphrase.empty() || !keystore::keystore_is_encrypted(resolved.string()))) {
    return fail("rpc requires a passphrase-encrypted keystore");
  }

  keystore::ValidatorKey key;
  std::string load_err;
  if (!keystore::load_validator_keystore(resolved.string(), passphrase, &key, &load_err)) return fail(load_err);
  return key;
}

std::string validator_status_name_for_rpc(const std::optional<consensus::ValidatorInfo>& info) {
  if (!info.has_value()) return "NOT_REGISTERED";
  switch (info->status) {
    case consensus::ValidatorStatus::ONBOARDING:
      return "ONBOARDING";
    case consensus::ValidatorStatus::PENDING:
      return "PENDING";
    case consensus::ValidatorStatus::ACTIVE:
      return "ACTIVE";
    case consensus::ValidatorStatus::EXITING:
      return "EXITING";
    case consensus::ValidatorStatus::BANNED:
      return "BANNED";
    case consensus::ValidatorStatus::SUSPENDED:
      return "SUSPENDED";
  }
  return "UNKNOWN";
}

std::size_t active_operator_count_for_onboarding(const NetworkConfig& network,
                                                 const std::map<PubKey32, consensus::ValidatorInfo>& validators,
                                                 std::uint64_t height) {
  consensus::ValidatorRegistry registry;
  registry.set_rules(consensus::ValidatorRules{
      .min_bond = consensus::validator_min_bond_units(network, height, validators.size()),
      .warmup_blocks = network.validator_warmup_blocks,
      .cooldown_blocks = network.validator_cooldown_blocks,
  });
  for (const auto& [pub, info] : validators) registry.upsert(pub, info);
  std::set<PubKey32> operators;
  for (const auto& pub : registry.active_sorted(height)) {
    auto it = validators.find(pub);
    if (it == validators.end()) continue;
    operators.insert(consensus::canonical_operator_id(pub, it->second));
  }
  return operators.size();
}

std::uint64_t registration_bond_amount_for_onboarding(const NetworkConfig& network, storage::DB& db,
                                                      std::uint64_t planning_height) {
  const auto validators = db.load_validators();
  const auto active_operator_count = active_operator_count_for_onboarding(network, validators, planning_height);
  return std::max<std::uint64_t>(network.validator_bond_min_amount,
                                 consensus::validator_min_bond_units(network, planning_height, active_operator_count));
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

bool readiness_snapshot_is_fresh_for_rpc(const storage::NodeRuntimeStatusSnapshot& snapshot, std::uint64_t now_ms) {
  if (snapshot.captured_at_unix_ms == 0 || snapshot.captured_at_unix_ms > now_ms) return false;
  return (now_ms - snapshot.captured_at_unix_ms) <= onboarding::kOnboardingReadinessFreshnessMs;
}

bool checked_add_u64(std::uint64_t a, std::uint64_t b, std::uint64_t* out) {
  if (a > std::numeric_limits<std::uint64_t>::max() - b) return false;
  *out = a + b;
  return true;
}

bool readiness_snapshot_allows_registration_for_rpc(const storage::NodeRuntimeStatusSnapshot& snapshot, std::uint64_t now_ms,
                                                    std::string* reason) {
  if (!snapshot.registration_ready) {
    if (reason) *reason = snapshot.readiness_blockers_csv.empty() ? "registration readiness false"
                                                                  : snapshot.readiness_blockers_csv;
    return false;
  }
  // Freshness is advisory once readiness itself is green. This prevents
  // long-lived false negatives when snapshot persistence lags but readiness
  // remains satisfied.
  if (!readiness_snapshot_is_fresh_for_rpc(snapshot, now_ms)) {
    if (reason) *reason = "stale_runtime_snapshot";
  }
  return true;
}

std::optional<onboarding::ValidatorOnboardingRecord> onboarding_status_from_readonly_db(
    const NetworkConfig& network, storage::DB& db, const keystore::ValidatorKey& key, std::uint64_t fee, bool wait_for_sync,
    const std::string& tracked_txid_hex, std::string* err) {
  onboarding::ValidatorOnboardingRecord record;
  record.onboarding_id = "rpc";
  record.validator_pubkey = key.pubkey;
  record.wallet_address = key.address;
  record.wallet_pubkey_hex = hex_encode(Bytes(key.pubkey.begin(), key.pubkey.end()));
  record.state = onboarding::ValidatorOnboardingState::IDLE;
  record.fee = fee;
  const auto tip = db.get_tip();
  const std::uint64_t planning_height = tip ? (tip->height + 1) : 0;
  record.bond_amount = registration_bond_amount_for_onboarding(network, db, planning_height);
  record.eligibility_bond_amount = eligibility_bond_amount_for_onboarding(network, db, planning_height, record.bond_amount);
  if (!checked_add_u64(record.bond_amount, fee, &record.required_amount)) {
    if (err) *err = "fee_overflow";
    return std::nullopt;
  }
  record.wait_for_sync = wait_for_sync;

  auto readiness = db.get_node_runtime_status_snapshot();
  if (readiness.has_value()) record.readiness = *readiness;

  const auto validators = db.load_validators();
  const auto join_requests = db.load_validator_join_requests();
  if (auto it = validators.find(key.pubkey); it != validators.end()) {
    record.validator_status = validator_status_name_for_rpc(std::optional<consensus::ValidatorInfo>(it->second));
    if (it->second.status == consensus::ValidatorStatus::ACTIVE) {
      record.state = onboarding::ValidatorOnboardingState::ACTIVE;
      record.broadcast_outcome = onboarding::ValidatorOnboardingBroadcastOutcome::SENT;
      record.activation_height = it->second.joined_height;
      record.finalized_height = tip ? tip->height : 0;
      return record;
    }
    if (it->second.status == consensus::ValidatorStatus::PENDING) {
      record.state = onboarding::ValidatorOnboardingState::PENDING_ACTIVATION;
      record.broadcast_outcome = onboarding::ValidatorOnboardingBroadcastOutcome::SENT;
      record.activation_height = it->second.joined_height + network.validator_warmup_blocks;
      record.finalized_height = tip ? tip->height : 0;
      return record;
    }
  } else {
    record.validator_status = "NOT_REGISTERED";
  }

  auto apply_rejoin_policy_error = [&](const std::string& policy_err,
                                       const std::optional<consensus::ValidatorInfo>& info) -> bool {
    if (policy_err != "validator_rejoin_exit_not_completed" && policy_err != "validator_rejoin_cooldown" &&
        policy_err != "validator_bond_outpoint_invalid") {
      return false;
    }
    if (policy_err == "validator_bond_outpoint_invalid") {
      record.rejoin_blocked_reason = policy_err;
      record.state = onboarding::ValidatorOnboardingState::FAILED;
      record.last_error_code = policy_err;
      record.last_error_message =
          "validator state invalid: bonded validator has non-genesis zero bond outpoint; requires state repair";
      return true;
    }
    if (info.has_value()) {
      if (info->last_exit_height > 0 && network.validator_cooldown_blocks > 0 &&
          info->last_exit_height <= std::numeric_limits<std::uint64_t>::max() - network.validator_cooldown_blocks) {
        record.rejoin_eligible_height = info->last_exit_height + network.validator_cooldown_blocks;
      } else {
        record.rejoin_eligible_height = info->last_exit_height;
      }
    }
    record.rejoin_blocked_reason = policy_err;
    record.state = onboarding::ValidatorOnboardingState::FAILED;
    record.last_error_code = policy_err;
    record.last_error_message =
        (policy_err == "validator_rejoin_exit_not_completed")
            ? "rejoin blocked: validator is EXITING and bonded; complete unbond withdrawal first"
            : "rejoin blocked: cooldown not elapsed; earliest is last_exit_height + cooldown_blocks";
    return true;
  };

  const auto own_pkh = crypto::h160(Bytes(key.pubkey.begin(), key.pubkey.end()));
  const auto spendable = wallet::spendable_p2pkh_utxos_for_pubkey_hash(db, own_pkh, nullptr);
  for (const auto& utxo : spendable) {
    if (!checked_add_u64(record.last_spendable_balance, utxo.prevout.value, &record.last_spendable_balance)) {
      if (err) *err = "spendable_balance_overflow";
      return std::nullopt;
    }
  }
  record.last_deficit = record.last_spendable_balance >= record.required_amount ? 0
                        : record.required_amount - record.last_spendable_balance;

  bool join_request_present = false;
  for (const auto& [_, req] : join_requests) {
    if (req.validator_pubkey == key.pubkey) {
      join_request_present = true;
      break;
    }
  }
  if (join_request_present) {
    record.state = onboarding::ValidatorOnboardingState::PENDING_ACTIVATION;
    record.broadcast_outcome = onboarding::ValidatorOnboardingBroadcastOutcome::SENT;
    record.finalized_height = tip ? tip->height : 0;
    return record;
  }

  if (!tracked_txid_hex.empty()) {
    record.txid_hex = tracked_txid_hex;
    record.broadcast_outcome = onboarding::ValidatorOnboardingBroadcastOutcome::SENT;
    auto txid = parse_hex32(tracked_txid_hex);
    if (!txid) {
      if (err) *err = "bad txid";
      return std::nullopt;
    }
    if (auto loc = db.get_tx_index(*txid); loc.has_value()) record.finalized_height = loc->height;
    record.state = onboarding::ValidatorOnboardingState::WAITING_FOR_FINALIZATION;
    return record;
  }

  std::string readiness_err;
  if (!readiness.has_value()) {
    record.state = wait_for_sync ? onboarding::ValidatorOnboardingState::WAITING_FOR_SYNC
                                 : onboarding::ValidatorOnboardingState::FAILED;
    record.last_error_code = "node_not_ready";
    record.last_error_message = "runtime readiness snapshot unavailable";
    record.readiness.readiness_failure_codes_csv = "runtime_snapshot_unavailable";
    return record;
  }
  if (!readiness_snapshot_allows_registration_for_rpc(*readiness, static_cast<std::uint64_t>(::time(nullptr)) * 1000ULL,
                                                      &readiness_err)) {
    record.state = wait_for_sync ? onboarding::ValidatorOnboardingState::WAITING_FOR_SYNC
                                 : onboarding::ValidatorOnboardingState::FAILED;
    record.readiness.readiness_failure_codes_csv = readiness_err;
    if (!wait_for_sync) {
      record.last_error_code = "node_not_ready";
      record.last_error_message = readiness_err;
    }
    return record;
  }
  if (record.last_spendable_balance < record.required_amount) {
    record.state = onboarding::ValidatorOnboardingState::WAITING_FOR_FUNDS;
    return record;
  }
  {
    consensus::ValidatorRegistry registry;
    registry.set_rules(consensus::ValidatorRules{
        .min_bond = consensus::validator_min_bond_units(network, planning_height, validators.size()),
        .warmup_blocks = network.validator_warmup_blocks,
        .cooldown_blocks = network.validator_cooldown_blocks,
    });
    for (const auto& [pub, info] : validators) registry.upsert(pub, info);
    std::string gate_err;
    if (!registry.can_register_bond(key.pubkey, planning_height, record.bond_amount, &gate_err)) {
      std::optional<consensus::ValidatorInfo> info;
      if (auto it = validators.find(key.pubkey); it != validators.end()) info = it->second;
      if (apply_rejoin_policy_error(gate_err, info)) return record;
    }
  }
  record.state = onboarding::ValidatorOnboardingState::CHECKING_PREREQS;
  return record;
}

std::string network_hint_for_hrp(const std::string& hrp) {
  if (hrp == "sc") return "mainnet";
  if (hrp == "tsc") return "test_or_dev";
  return "unknown";
}

std::string server_hrp_for_network(const NetworkConfig& network) {
  return network.name == "mainnet" ? "sc" : "tsc";
}

// SECURITY: bounded parsing + a whole-request deadline. The accept loop is single-threaded, so a
// per-recv timeout alone lets one client trickle bytes and hold the server indefinitely.
bool parse_content_length(const std::string& headers, std::size_t* out) {
  *out = 0;
  std::regex cl_re("(^|\r\n)Content-Length:[ \t]*([0-9]{1,10})[ \t]*(\r\n|$)", std::regex_constants::icase);
  std::smatch m;
  if (std::regex_search(headers, m, cl_re)) {
    const auto v = std::stoull(m[2].str());  // <= 10 digits: cannot overflow
    if (v > kMaxRpcBodyBytes) return false;
    *out = static_cast<std::size_t>(v);
    return true;
  }
  // Present but malformed (non-numeric, too many digits) is rejected rather than treated as 0.
  std::regex any_cl("(^|\r\n)Content-Length:", std::regex_constants::icase);
  return !std::regex_search(headers, any_cl);
}

bool recv_before_deadline(net::SocketHandle fd, std::array<char, 4096>* buf, std::string* req,
                          std::chrono::steady_clock::time_point deadline) {
  const auto now = std::chrono::steady_clock::now();
  if (now >= deadline) return false;
  const auto remain = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
  if (!net::wait_readable(fd, static_cast<std::uint32_t>(std::max<long long>(1, remain)))) return false;
  ssize_t n = ::recv(fd, buf->data(), static_cast<int>(buf->size()), 0);
  if (n <= 0) return false;
  req->append(buf->data(), static_cast<size_t>(n));
  return true;
}

bool read_http_request(net::SocketHandle fd, std::string* out_req) {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kHttpRequestDeadlineMs);
  std::string req;
  std::array<char, 4096> buf{};
  while (req.find("\r\n\r\n") == std::string::npos) {
    if (!recv_before_deadline(fd, &buf, &req, deadline)) return false;
    if (req.size() > kMaxHttpHeaderBytes) return false;
  }

  const auto hdr_end = req.find("\r\n\r\n");
  const std::string headers = req.substr(0, hdr_end);
  size_t content_len = 0;
  if (!parse_content_length(headers, &content_len)) return false;
  while (req.size() < hdr_end + 4 + content_len) {
    if (!recv_before_deadline(fd, &buf, &req, deadline)) return false;
  }
  *out_req = req;
  return true;
}

std::string http_response_json(const std::string& body, int status = 200, std::uint32_t retry_after_seconds = 0) {
  const char* status_text = "Bad Request";
  if (status == 200) status_text = "OK";
  if (status == 429) status_text = "Too Many Requests";
  if (status == 503) status_text = "Service Unavailable";
  std::ostringstream oss;
  oss << "HTTP/1.1 " << status << " " << status_text << "\r\n"
      << "Content-Type: application/json\r\n"
      << "Content-Length: " << body.size() << "\r\n";
  if (retry_after_seconds != 0) oss << "Retry-After: " << retry_after_seconds << "\r\n";
  oss << "Connection: close\r\n\r\n" << body;
  return oss.str();
}

void send_http_error(net::SocketHandle fd, int status, int rpc_code, const std::string& message,
                     std::uint32_t retry_after_seconds = 0) {
  const std::string body = R"({"jsonrpc":"2.0","id":null,"error":{"code":)" + std::to_string(rpc_code) +
                           R"(,"message":")" + message + R"("}})";
  const auto resp = http_response_json(body, status, retry_after_seconds);
  (void)p2p::write_all(fd, reinterpret_cast<const std::uint8_t*>(resp.data()), resp.size());
}

std::uint64_t steady_now_ms() {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
}

}  // namespace

Server::Server(Config cfg) : cfg_(std::move(cfg)) {}
Server::~Server() { stop(); }

bool Server::init() {
  cfg_.db_path = expand_user_home(cfg_.db_path);
  if (cfg_.secondary_path.empty()) cfg_.secondary_path = (std::filesystem::path(cfg_.db_path) / "lightserver-secondary").string();
  if (!db_.open_secondary(cfg_.db_path, cfg_.secondary_path)) return false;
  chain_id_ = ChainId::from_config_and_db(cfg_.network, db_);
  if (cfg_.max_committee == 0) cfg_.max_committee = cfg_.network.max_committee;
  if (cfg_.tx_relay_port == 0) cfg_.tx_relay_port = cfg_.network.p2p_default_port;
  started_at_unix_ = static_cast<std::uint64_t>(::time(nullptr));
  return true;
}

bool Server::start() {
  if (!net::ensure_sockets()) return false;
  listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
  if (!net::valid_socket(listen_fd_)) return false;
  (void)net::set_reuseaddr(listen_fd_);

  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(cfg_.port);
  if (inet_pton(AF_INET, cfg_.bind_ip.c_str(), &addr.sin_addr) != 1) return false;
  if (bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return false;
  sockaddr_in bound{};
  socklen_t blen = sizeof(bound);
  if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
    bound_port_ = ntohs(bound.sin_port);
  } else {
    bound_port_ = cfg_.port;
  }
  cfg_.port = bound_port_;
  if (listen(listen_fd_, 64) != 0) return false;
  // Admin surface is optional: without it the public surface still runs, minus admin methods.
  if (!start_admin_socket() && !cfg_.admin_socket_path.empty()) {
    std::cerr << "[lightserver] admin socket unavailable at " << cfg_.admin_socket_path
              << "; admin RPC (validator onboarding / keystore unlock) disabled\n";
  }
  running_ = true;
  std::size_t workers = cfg_.worker_threads;
  if (workers == 0) {
    workers = std::clamp<std::size_t>(std::thread::hardware_concurrency(), 4, 8);
  }
  workers_.reserve(workers);
  for (std::size_t i = 0; i < workers; ++i) workers_.emplace_back([this]() { worker_loop(); });
  // The fds are copied here: stop() resets the members without a lock, and a thread reading them as it
  // starts raced that write (TSan, test_lightserver_survives_overflowing_content_length).
  const auto listen_fd = listen_fd_;
  accept_thread_ = std::thread([this, listen_fd]() { accept_loop(listen_fd, RpcSurface::Public); });
  if (net::valid_socket(admin_fd_)) {
    const auto admin_fd = admin_fd_;
    admin_accept_thread_ = std::thread([this, admin_fd]() { accept_loop(admin_fd, RpcSurface::Admin); });
  }
  return true;
}

bool Server::start_admin_socket() {
#ifdef _WIN32
  return false;
#else
  const auto& path = cfg_.admin_socket_path;
  if (path.empty()) return false;
  sockaddr_un addr{};
  if (path.size() >= sizeof(addr.sun_path)) return false;
  std::error_code ec;
  const auto parent = std::filesystem::path(path).parent_path();
  if (!parent.empty() && !std::filesystem::exists(parent, ec)) {
    if (!std::filesystem::create_directories(parent, ec) || ec) return false;
    std::filesystem::permissions(parent, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace, ec);
  }
  struct stat st {};
  if (::lstat(path.c_str(), &st) == 0) {
    // Never unlink anything but a stale socket; a live one belongs to another server.
    if (!S_ISSOCK(st.st_mode)) return false;
    const int probe = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (probe < 0) return false;
    sockaddr_un probe_addr{};
    probe_addr.sun_family = AF_UNIX;
    std::memcpy(probe_addr.sun_path, path.c_str(), path.size() + 1);
    const bool live = ::connect(probe, reinterpret_cast<sockaddr*>(&probe_addr), sizeof(probe_addr)) == 0;
    ::close(probe);
    if (live) return false;
    if (::unlink(path.c_str()) != 0) return false;
  }
  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) return false;
  addr.sun_family = AF_UNIX;
  std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return false;
  }
  // Owner-only. The parent directory (systemd RuntimeDirectory, or created 0700 above) closes the
  // window between bind and chmod; the per-connection peer uid check below is the backstop.
  if (::chmod(path.c_str(), 0600) != 0 || ::listen(fd, 16) != 0) {
    ::close(fd);
    ::unlink(path.c_str());
    return false;
  }
  admin_fd_ = fd;
  admin_socket_bound_path_ = path;
  return true;
#endif
}

void Server::stop() {
  if (!running_.exchange(false)) return;
  if (net::valid_socket(listen_fd_)) {
    net::shutdown_socket(listen_fd_);
    net::close_socket(listen_fd_);
    listen_fd_ = net::kInvalidSocket;
    bound_port_ = 0;
  }
  if (net::valid_socket(admin_fd_)) {
    net::shutdown_socket(admin_fd_);
    net::close_socket(admin_fd_);
    admin_fd_ = net::kInvalidSocket;
  }
  if (accept_thread_.joinable()) accept_thread_.join();
  if (admin_accept_thread_.joinable()) admin_accept_thread_.join();
  { std::lock_guard<std::mutex> lock(queue_mu_); }  // a worker between predicate check and wait sees the stop
  queue_cv_.notify_all();
  for (auto& worker : workers_) {
    if (worker.joinable()) worker.join();
  }
  workers_.clear();
  {
    std::lock_guard<std::mutex> lock(queue_mu_);
    for (const auto& job : queue_) net::close_socket(job.fd);
    queue_.clear();
  }
#ifndef _WIN32
  if (!admin_socket_bound_path_.empty()) {
    ::unlink(admin_socket_bound_path_.c_str());
    admin_socket_bound_path_.clear();
  }
#endif
}

std::string Server::handle_rpc_for_test(const std::string& body) { return handle_rpc_body(body, RpcSurface::Public); }
std::string Server::handle_admin_rpc_for_test(const std::string& body) {
  return handle_rpc_body(body, RpcSurface::Admin);
}

void Server::accept_loop(net::SocketHandle listen_fd, RpcSurface surface) {
  while (running_) {
    sockaddr_storage addr{};
    socklen_t len = sizeof(addr);
    auto fd = accept(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len);
    if (!net::valid_socket(fd)) {
      if (!running_) break;
      continue;
    }
    Job job;
    job.fd = fd;
    job.surface = surface;
    if (surface == RpcSurface::Public && addr.ss_family == AF_INET) {
      char ip[INET_ADDRSTRLEN] = {};
      const auto* in = reinterpret_cast<const sockaddr_in*>(&addr);
      if (::inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip)) != nullptr) job.peer_ip = ip;
    }
#if defined(__linux__)
    if (surface == RpcSurface::Admin) {
      ucred cred{};
      socklen_t cred_len = sizeof(cred);
      const bool trusted = ::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) == 0 &&
                           (cred.uid == ::geteuid() || cred.uid == 0);
      if (!trusted) {
        net::close_socket(fd);
        continue;
      }
    }
#endif
    bool queued = false;
    {
      std::lock_guard<std::mutex> lock(queue_mu_);
      if (queue_.size() < std::max<std::size_t>(1, cfg_.max_queued_connections)) {
        queue_.push_back(job);
        queued = true;
      }
    }
    if (queued) {
      queue_cv_.notify_one();
      continue;
    }
    // Overloaded: answer immediately on the accept thread, with a short write timeout.
    (void)net::set_socket_timeouts(fd, 1'000);
    send_http_error(fd, 503, -32005, "server busy", 1);
    net::shutdown_socket(fd);
    net::close_socket(fd);
  }
}

void Server::worker_loop() {
  for (;;) {
    Job job;
    {
      std::unique_lock<std::mutex> lock(queue_mu_);
      queue_cv_.wait(lock, [&] { return !running_ || !queue_.empty(); });
      if (!running_) return;
      job = queue_.front();
      queue_.pop_front();
    }
    (void)net::set_socket_timeouts(job.fd, 15'000);
    // SECURITY: an exception escaping a worker would std::terminate the whole lightserver.
    try {
      handle_client(job);
    } catch (const std::exception& e) {
      std::cerr << "[lightserver] request failed: " << e.what() << "\n";
    } catch (...) {
      std::cerr << "[lightserver] request failed: unknown exception\n";
    }
    net::shutdown_socket(job.fd);
    net::close_socket(job.fd);
  }
}

void Server::handle_client(const Job& job) {
  const auto fd = job.fd;
  std::string req;
  if (!read_http_request(fd, &req)) return;
  const auto first_line_end = req.find("\r\n");
  if (first_line_end == std::string::npos) return;
  const auto hdr_end = req.find("\r\n\r\n");
  if (hdr_end == std::string::npos) return;
  const bool rpc_endpoint = req.compare(0, 10, "POST /rpc ") == 0;
  const std::string body = req.substr(hdr_end + 4);
  // Every public request is charged, including malformed ones, before any further work.
  const auto forwarded_ip =
      net::forwarded_client_ip(job.peer_ip, cfg_.trusted_proxies, net::http_header_value(req, cfg_.client_ip_header));
  const std::string client_ip = forwarded_ip.value_or(job.peer_ip);
  const bool loopback_exempt =
      !forwarded_ip.has_value() && cfg_.exempt_loopback_from_rate_limits && job.peer_ip.rfind("127.", 0) == 0;
  if (job.surface == RpcSurface::Public && !loopback_exempt) {
    std::optional<std::string> method;
    if (rpc_endpoint) {
      if (auto root = minijson::parse(body); root.has_value() && root->is_object()) {
        if (const auto* m = root->get("method")) method = m->as_string();
      }
    }
    const auto cls = (method.has_value() && *method == "broadcast_tx") ? RateLimiter::Class::BroadcastTx
                                                                         : RateLimiter::Class::Read;
    const auto decision = rate_limiter_.check(net::rate_limit_key(client_ip), cls, steady_now_ms());
    if (!decision.allowed) {
      send_http_error(fd, 429, -32029, "rate limited", decision.retry_after_seconds);
      return;
    }
  }
  if (!rpc_endpoint) {
    send_http_error(fd, 400, -32600, "invalid endpoint");
    return;
  }
  const std::string out = handle_rpc_body(body, job.surface);
  const auto resp = http_response_json(out, 200);
  (void)p2p::write_all(fd, reinterpret_cast<const std::uint8_t*>(resp.data()), resp.size());
}

bool is_admin_rpc_method(const std::string& method) {
  return method == "validator_onboarding_status" || method == "validator_onboarding_start";
}

bool RateLimiter::take(Bucket* bucket, double per_minute, std::uint64_t now_ms, std::uint32_t* retry_after_seconds) {
  const double refill_per_ms = per_minute / 60'000.0;
  if (!bucket->initialized) {
    bucket->tokens = per_minute;
    bucket->updated_ms = now_ms;
    bucket->initialized = true;
  } else if (now_ms > bucket->updated_ms) {
    bucket->tokens = std::min(per_minute, bucket->tokens + static_cast<double>(now_ms - bucket->updated_ms) * refill_per_ms);
    bucket->updated_ms = now_ms;
  }
  if (bucket->tokens >= 1.0) {
    bucket->tokens -= 1.0;
    return true;
  }
  const double wait_ms = (1.0 - bucket->tokens) / refill_per_ms;
  *retry_after_seconds = std::max<std::uint32_t>(1, static_cast<std::uint32_t>((wait_ms + 999.0) / 1000.0));
  return false;
}

void RateLimiter::prune_locked(std::uint64_t now_ms) {
  constexpr std::uint64_t kIdleMs = 2 * 60'000;  // both buckets are full again after a minute idle
  for (auto it = per_ip_.begin(); it != per_ip_.end();) {
    if (now_ms > it->second.last_seen_ms + kIdleMs) {
      it = per_ip_.erase(it);
    } else {
      ++it;
    }
  }
}

RateLimiter::Decision RateLimiter::check(const std::string& ip, Class cls, std::uint64_t now_ms) {
  constexpr std::size_t kMaxTrackedIps = 65'536;
  Decision out;
  std::lock_guard<std::mutex> lock(mu_);
  auto it = per_ip_.find(ip);
  if (it == per_ip_.end()) {
    if (per_ip_.size() >= kMaxTrackedIps) prune_locked(now_ms);
    if (per_ip_.size() >= kMaxTrackedIps) {
      // Fail closed rather than grow without bound.
      out.allowed = false;
      out.retry_after_seconds = 60;
      return out;
    }
    it = per_ip_.emplace(ip, IpState{}).first;
  }
  auto& state = it->second;
  state.last_seen_ms = now_ms;
  auto& bucket = cls == Class::BroadcastTx ? state.broadcast : state.read;
  const double per_ip_rate =
      cls == Class::BroadcastTx ? kBroadcastTxPerMinutePerIp : kPublicReadRequestsPerMinutePerIp;
  // Per-IP first so one abusive client cannot drain the global budget it is already denied.
  if (!take(&bucket, per_ip_rate, now_ms, &out.retry_after_seconds) ||
      !take(&global_, kGlobalRequestsPerMinute, now_ms, &out.retry_after_seconds)) {
    out.allowed = false;
  }
  return out;
}

std::string Server::make_error(const std::string& id_token, int code, const std::string& msg) const {
  std::ostringstream oss;
  oss << "{\"jsonrpc\":\"2.0\",\"id\":" << id_token << ",\"error\":{\"code\":" << code << ",\"message\":\""
      << minijson::escape(msg) << "\"}}";
  return oss.str();
}

std::string Server::make_result(const std::string& id_token, const std::string& result_json) const {
  std::ostringstream oss;
  oss << "{\"jsonrpc\":\"2.0\",\"id\":" << id_token << ",\"result\":" << result_json << "}";
  return oss.str();
}

std::optional<std::vector<PubKey32>> Server::committee_for_height(std::uint64_t height) {
  auto tip = db_.get_tip();
  if (!tip.has_value()) return std::nullopt;
  if (height == 0 || height > tip->height + 1) return std::nullopt;
  if (height == tip->height + 1) return std::nullopt;

  if (auto cert = db_.get_finality_certificate_by_height(height); cert.has_value() && !cert->committee_members.empty()) {
    return cert->committee_members;
  }
  return std::nullopt;
}

std::optional<crypto::SmtProof> Server::utxo_proof_at(std::uint64_t height, const Hash32& expected_root,
                                                      const Hash32& key) {
  std::lock_guard<std::mutex> lk(utxo_tree_mu_);
  const auto rebuild = [&]() {
    std::vector<std::pair<Hash32, Hash32>> leaves;
    const std::string prefix = storage::key_smt_leaf_prefix("utxo");
    for (const auto& [k, v] : db_.scan_prefix(prefix)) {
      if (v.empty()) continue;
      const auto kb = hex_decode(k.substr(prefix.size()));
      if (!kb.has_value() || kb->size() != 32) continue;
      Hash32 leaf_key{};
      std::copy(kb->begin(), kb->end(), leaf_key.begin());
      leaves.push_back({leaf_key, crypto::SparseMerkleTree::leaf_hash(leaf_key, v)});
    }
    utxo_tree_ = crypto::PersistentSmt::from_leaf_hashes(std::move(leaves));
    utxo_tree_height_ = height;
  };
  // Catch up from the per-height change rows; any gap (or a reorg-free restart) falls back to a rebuild.
  bool caught_up = utxo_tree_.has_value() && utxo_tree_height_ <= height;
  if (caught_up) {
    auto tree = *utxo_tree_;
    for (std::uint64_t h = utxo_tree_height_ + 1; h <= height && caught_up; ++h) {
      const auto raw = db_.get(storage::key_smt_delta("utxo", h));
      const auto changes = raw.has_value() ? crypto::decode_smt_delta(*raw) : std::nullopt;
      if (!changes.has_value()) {
        caught_up = false;
        break;
      }
      tree = tree.updated(*changes);
    }
    if (caught_up) {
      utxo_tree_ = std::move(tree);
      utxo_tree_height_ = height;
    }
  }
  if (!caught_up || utxo_tree_->root() != expected_root) rebuild();  // caught_up: utxo_tree_ is set
  if (!utxo_tree_.has_value() || utxo_tree_->root() != expected_root) {
    return std::nullopt;  // leaves and root row disagree (mid-write)
  }
  return utxo_tree_->proof(key);
}

TxRelayResult Server::relay_tx_to_peer(const Bytes& tx_bytes) {
  if (cfg_.tx_relay_override) return cfg_.tx_relay_override(tx_bytes);
  auto unavailable = [](std::string detail) {
    return TxRelayResult{TxRelayResult::Outcome::Unavailable, std::move(detail)};
  };
  // A Tx / TxV2, or a TxTimed (its own record kind: broadcast_tx relays it unchecked to the node).
  Hash32 txid{};
  if (const auto parsed = parse_any_tx(tx_bytes); parsed.has_value()) {
    txid = txid_any(*parsed);
  } else if (const auto timed = TxTimed::parse(tx_bytes); timed.has_value()) {
    txid = timed->txid();
  } else {
    return TxRelayResult{TxRelayResult::Outcome::Rejected, "tx parse failed"};
  }
  // The node answers from its event loop, which can be busy for seconds while it applies a block (a
  // 1-vCPU testnet validator answered the handshake 3 s late, 2026-11-07). Handshake, verdict and
  // drain together stay under the 15 s a lightserver client waits for the whole request.
  constexpr std::uint32_t kRelayHandshakeTimeoutMs = 6000;  // VERSION and VERACK together
  constexpr std::uint32_t kRelayVerdictTimeoutMs = 7000;
  constexpr std::uint32_t kRelayDrainTimeoutMs = 1000;
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  if (getaddrinfo(cfg_.tx_relay_host.c_str(), std::to_string(cfg_.tx_relay_port).c_str(), &hints, &res) != 0) {
    return unavailable("getaddrinfo failed");
  }
  net::SocketHandle fd = net::kInvalidSocket;
  for (addrinfo* it = res; it != nullptr; it = it->ai_next) {
    fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
    if (!net::valid_socket(fd)) continue;
    if (connect(fd, it->ai_addr, it->ai_addrlen) == 0) break;
    net::close_socket(fd);
    fd = net::kInvalidSocket;
  }
  freeaddrinfo(res);
  if (!net::valid_socket(fd)) {
    return unavailable("connect relay peer failed");
  }

  auto tip = db_.get_tip();
  p2p::VersionMsg v;
  v.proto_version = static_cast<std::uint32_t>(cfg_.network.protocol_version);
  v.network_id = cfg_.network.network_id;
  v.feature_flags = cfg_.network.feature_flags;
  v.start_height = tip ? tip->height : 0;
  v.start_hash = tip ? tip->hash : zero_hash();
  v.timestamp = static_cast<std::uint64_t>(::time(nullptr));
  v.nonce = 424242;
  const std::uint64_t next_height = tip ? tip->height + 1 : 1;
  const auto active_upgrades = consensus::implemented_active_upgrades(
      db_.load_upgrade_records(), consensus::known_upgrades(cfg_.network), next_height);
  v.node_software_version = relay_software_version_fingerprint(cfg_.network, chain_id_, kRelayValidationRulesVersion,
                                                               next_height, active_upgrades);
  if (!p2p::write_frame_fd(fd, p2p::Frame{p2p::MsgType::VERSION, p2p::ser_version(v)}, cfg_.network.magic,
                          cfg_.network.protocol_version)) {
    net::close_socket(fd);
    return unavailable("send VERSION failed");
  }

  bool saw_version = false;
  bool saw_verack = false;
  const auto handshake_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kRelayHandshakeTimeoutMs);
  while (!saw_version || !saw_verack) {
    const auto now = std::chrono::steady_clock::now();
    const auto left_ms =
        now >= handshake_deadline
            ? 1u
            : static_cast<std::uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(handshake_deadline - now).count()) + 1;
    p2p::FrameReadError read_err = p2p::FrameReadError::NONE;
    auto frame = now >= handshake_deadline
                     ? std::nullopt
                     : p2p::read_frame_fd_timed(fd, cfg_.network.max_payload_len, cfg_.network.magic,
                                                cfg_.network.protocol_version, left_ms, left_ms, &read_err);
    if (!frame.has_value() && read_err == p2p::FrameReadError::NONE) read_err = p2p::FrameReadError::TIMEOUT_HEADER;
    if (!frame.has_value()) {
      net::close_socket(fd);
      return unavailable("relay handshake failed: " + p2p::frame_read_error_string(read_err));
    }
    if (frame->msg_type == p2p::MsgType::VERSION) {
      saw_version = true;
      if (!p2p::write_frame_fd(fd, p2p::Frame{p2p::MsgType::VERACK, {}}, cfg_.network.magic,
                               cfg_.network.protocol_version)) {
        net::close_socket(fd);
        return unavailable("send VERACK failed");
      }
      continue;
    }
    if (frame->msg_type == p2p::MsgType::VERACK) {
      saw_verack = true;
      continue;
    }
  }

  if (!p2p::write_frame_fd(fd, p2p::Frame{p2p::MsgType::SUBMIT_TX, p2p::ser_tx(p2p::TxMsg{tx_bytes})},
                           cfg_.network.magic, cfg_.network.protocol_version)) {
    net::close_socket(fd);
    return unavailable("send SUBMIT_TX failed");
  }

  // Wait for the node's TX_RESULT, skipping its post-VERACK traffic. Keep the write side open:
  // on our EOF the node discards its send queue, verdict included.
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kRelayVerdictTimeoutMs);
  std::optional<TxRelayResult> verdict;
  while (!verdict.has_value()) {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) break;
    const auto left_ms =
        static_cast<std::uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()) + 1;
    p2p::FrameReadError read_err = p2p::FrameReadError::NONE;
    auto frame = p2p::read_frame_fd_timed(fd, cfg_.network.max_payload_len, cfg_.network.magic,
                                          cfg_.network.protocol_version, left_ms, left_ms, &read_err);
    if (!frame.has_value()) break;
    if (frame->msg_type != p2p::MsgType::TX_RESULT) continue;
    auto result = p2p::de_tx_result(frame->payload);
    if (!result.has_value()) break;
    if (result->txid != txid && !(result->txid == zero_hash() && !result->accepted)) continue;
    verdict = result->accepted ? TxRelayResult{TxRelayResult::Outcome::Accepted, ""}
                               : TxRelayResult{TxRelayResult::Outcome::Rejected, result->reason};
  }
  // Close gracefully: half-close and drain until the node closes. Closing with unread node traffic
  // sends RST, which the node logs as a broken frame.
  (void)net::shutdown_socket_write(fd);
  const auto drain_deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kRelayDrainTimeoutMs);
  while (std::chrono::steady_clock::now() < drain_deadline) {
    p2p::FrameReadError read_err = p2p::FrameReadError::NONE;
    if (!p2p::read_frame_fd_timed(fd, cfg_.network.max_payload_len, cfg_.network.magic, cfg_.network.protocol_version,
                                  kRelayDrainTimeoutMs, kRelayDrainTimeoutMs, &read_err)) {
      break;
    }
  }
  net::close_socket(fd);
  if (!verdict.has_value()) return unavailable("relay unconfirmed: no verdict from node");
  return *verdict;
}

std::string Server::handle_rpc_body(const std::string& body, RpcSurface surface) {
  if (body.size() > kMaxRpcBodyBytes) return make_error("null", -32600, "request too large");
  auto root = minijson::parse(body);
  if (!root.has_value() || !root->is_object()) return make_error("null", -32600, "invalid json");
  const auto* method_value = root->get("method");
  const auto method = method_value ? method_value->as_string() : std::nullopt;
  const auto* id_value = root->get("id");
  const std::string id = id_value ? minijson::stringify(*id_value) : "null";
  if (!method.has_value()) return make_error(id, -32600, "missing method");
  // Admin methods do not exist on the public (TCP) surface.
  if (surface != RpcSurface::Admin && is_admin_rpc_method(*method)) return make_error(id, -32601, "method not found");
  const minijson::Value* params = params_object(*root);
  // Follow the node's writes, then hold the view steady for the rest of this request.
  {
    std::unique_lock<std::shared_mutex> catch_up(view_mu_);
    (void)db_.catch_up_with_primary();
  }
  std::shared_lock<std::shared_mutex> view_lock(view_mu_);
  const storage::DB* view = &db_;
  if (*method == "get_tip") {
    auto tip = view->get_tip();
    if (!tip.has_value()) return make_error(id, -32000, "tip unavailable");
    std::ostringstream oss;
    oss << "{\"height\":" << tip->height << ",\"transition_hash\":\"" << hex_encode32(tip->hash)
        << "\",\"hash\":\"" << hex_encode32(tip->hash) << "\"}";
    return make_result(id, oss.str());
  }

  if (*method == "get_status") {
    auto tip = view->get_tip();
    if (!tip.has_value()) return make_error(id, -32000, "tip unavailable");
    const std::uint64_t now = static_cast<std::uint64_t>(::time(nullptr));
    const auto runtime = view->get_node_runtime_status_snapshot();
    const auto adaptive_telemetry = view->load_adaptive_epoch_telemetry();
    const auto adaptive_summary = storage::summarize_adaptive_epoch_telemetry(adaptive_telemetry);
    const auto ticket_pow = compute_ticket_pow_status_view(*view, cfg_.network, tip->height);
    std::size_t latest_committee_size = 0;
    std::size_t latest_quorum_threshold = 0;
    if (auto cert = view->get_finality_certificate_by_height(tip->height); cert.has_value()) {
      latest_committee_size = cert->committee_members.size();
      latest_quorum_threshold = cert->quorum_threshold;
    }
    const auto validators = view->load_validators();
    std::optional<PubKey32> local_registry_pubkey;
    if (runtime.has_value() && runtime->availability_local_operator_known) {
      local_registry_pubkey = runtime->availability_local_operator_pubkey;
    }
    std::ostringstream oss;
    // The key this server's node announces it under (p2p/endpoints.hpp): a client keeps a discovered
    // endpoint only when the server behind its URL reports the announced key here.
    std::string endpoint_pubkey;
    if (const auto own = view->get(storage::key_own_lightserver_endpoint())) {
      if (const auto a = p2p::de_endpoint_announcement(*own)) endpoint_pubkey = hex_encode(Bytes(a->pubkey.begin(), a->pubkey.end()));
    }
    // The base fee the next block requires (units per started KiB of a transaction).
    const auto base_fee = view->get_base_fee_per_kib().value_or(consensus::BASE_FEE_MIN_PER_KIB);
    oss << "{\"network_name\":\"" << cfg_.network.name << "\",\"endpoint_pubkey\":\"" << endpoint_pubkey
        << "\",\"base_fee_per_kib\":" << base_fee << ",\"protocol_version\":"
        << cfg_.network.protocol_version << ",\"feature_flags\":" << cfg_.network.feature_flags
        << ",\"network_id\":\"" << chain_id_.network_id_hex << "\",\"magic\":" << chain_id_.magic
        << ",\"genesis_hash\":\"" << chain_id_.genesis_hash_hex << "\",\"genesis_source\":\""
        << chain_id_.genesis_source << "\",\"chain_id_ok\":" << (chain_id_.chain_id_ok ? "true" : "false")
        << ",\"tip\":{\"height\":" << tip->height << ",\"transition_hash\":\"" << hex_encode32(tip->hash)
        << "\"},\"finalized_tip\":{\"height\":" << tip->height << ",\"transition_hash\":\"" << hex_encode32(tip->hash)
        << "\"},\"finalized_height\":" << tip->height << ",\"finalized_transition_hash\":\"" << hex_encode32(tip->hash)
        << "\",\"peers\":";
    if (runtime.has_value()) oss << runtime->established_peer_count;
    else oss << "null";
    oss << ",\"healthy_peer_count\":";
    if (runtime.has_value()) oss << runtime->healthy_peer_count;
    else oss << "null";
    oss << ",\"established_peer_count\":";
    if (runtime.has_value()) oss << runtime->established_peer_count;
    else oss << "null";
    oss << ",\"inbound_connected\":";
    if (runtime.has_value()) oss << runtime->inbound_connected;
    else oss << "null";
    oss << ",\"outbound_connected\":";
    if (runtime.has_value()) oss << runtime->outbound_connected;
    else oss << "null";
    oss << ",\"addrman_size\":";
    if (runtime.has_value()) oss << runtime->addrman_size;
    else oss << "null";
    oss << ",\"outbound_target\":";
    if (runtime.has_value()) oss << runtime->outbound_target;
    else oss << "null";
    oss << ",\"advertised_endpoint_present\":";
    if (runtime.has_value()) oss << (runtime->advertised_endpoint_present ? "true" : "false");
    else oss << "null";
    oss << ",\"advertised_endpoint_likely_public\":";
    if (runtime.has_value()) oss << (runtime->advertised_endpoint_likely_public ? "true" : "false");
    else oss << "null";
    oss << ",\"advertised_endpoint\":";
    if (runtime.has_value()) oss << "\"" << minijson::escape(runtime->advertised_endpoint) << "\"";
    else oss << "null";
    oss << ",\"stun_enabled\":";
    if (runtime.has_value()) oss << (runtime->stun_enabled ? "true" : "false");
    else oss << "null";
    oss << ",\"stun_last_success\":";
    if (runtime.has_value()) oss << (runtime->stun_last_success ? "true" : "false");
    else oss << "null";
    oss << ",\"stun_last_attempt_unix_ms\":";
    if (runtime.has_value()) oss << runtime->stun_last_attempt_unix_ms;
    else oss << "null";
    oss << ",\"stun_last_success_unix_ms\":";
    if (runtime.has_value()) oss << runtime->stun_last_success_unix_ms;
    else oss << "null";
    oss << ",\"stun_last_server\":";
    if (runtime.has_value()) oss << "\"" << minijson::escape(runtime->stun_last_server) << "\"";
    else oss << "null";
    oss << ",\"stun_last_error_code\":";
    if (runtime.has_value()) oss << "\"" << minijson::escape(runtime->stun_last_error_code) << "\"";
    else oss << "null";
    oss << ",\"stun_backoff_until_unix_ms\":";
    if (runtime.has_value()) oss << runtime->stun_backoff_until_unix_ms;
    else oss << "null";
    oss << ",\"stun_endpoint_change_pending\":";
    if (runtime.has_value()) oss << (runtime->stun_endpoint_change_pending ? "true" : "false");
    else oss << "null";
    oss << ",\"stun_endpoint_change_hits\":";
    if (runtime.has_value()) oss << runtime->stun_endpoint_change_hits;
    else oss << "null";
    oss << ",\"stun_endpoint_change_required_hits\":";
    if (runtime.has_value()) oss << runtime->stun_endpoint_change_required_hits;
    else oss << "null";
    oss << ",\"stun_endpoint_candidate\":";
    if (runtime.has_value()) oss << "\"" << minijson::escape(runtime->stun_endpoint_candidate) << "\"";
    else oss << "null";
    oss << ",\"inbound_reachability\":";
    if (runtime.has_value()) oss << "\"" << minijson::escape(runtime->inbound_reachability) << "\"";
    else oss << "null";
    oss << ",\"public_inbound_connected\":";
    if (runtime.has_value()) oss << runtime->public_inbound_connected;
    else oss << "null";
    oss << ",\"last_public_inbound_unix_ms\":";
    if (runtime.has_value()) oss << runtime->last_public_inbound_unix_ms;
    else oss << "null";
    oss << ",\"abstaining_heights\":";
    if (runtime.has_value()) oss << abstaining_heights_json(runtime->abstaining_heights);
    else oss << "null";
    oss << ",\"protocol_reserve_balance\":";
    if (auto reserve = view->get_protocol_reserve_balance(); reserve.has_value()) oss << *reserve;
    else oss << "null";
    oss << ",\"mempool_size\":";
    if (runtime.has_value()) oss << runtime->mempool_tx_count;
    else oss << "null";
    oss << ",\"mempool\":{";
    oss << "\"tx_count\":";
    if (runtime.has_value()) oss << runtime->mempool_tx_count;
    else oss << "null";
    oss << ",\"bytes\":";
    if (runtime.has_value()) oss << runtime->mempool_bytes;
    else oss << "null";
    oss << ",\"full\":";
    if (runtime.has_value()) oss << (runtime->mempool_full ? "true" : "false");
    else oss << "null";
    oss << ",\"min_fee_rate_to_enter_when_full\":";
    if (runtime.has_value() && runtime->min_fee_rate_to_enter_when_full_milliunits_per_byte.has_value()) {
      oss << *runtime->min_fee_rate_to_enter_when_full_milliunits_per_byte;
    } else {
      oss << "null";
    }
    oss << ",\"min_fee_rate_to_enter_when_full_milliunits_per_byte\":";
    if (runtime.has_value() && runtime->min_fee_rate_to_enter_when_full_milliunits_per_byte.has_value()) {
      oss << *runtime->min_fee_rate_to_enter_when_full_milliunits_per_byte;
    } else {
      oss << "null";
    }
    oss << ",\"rejected_full_not_good_enough\":";
    if (runtime.has_value()) oss << runtime->rejected_full_not_good_enough;
    else oss << "null";
    oss << ",\"evicted_for_better_incoming\":";
    if (runtime.has_value()) oss << runtime->evicted_for_better_incoming;
    else oss << "null";
    oss << ",\"min_relay_fee\":";
    if (runtime.has_value()) oss << runtime->min_relay_fee;
    else oss << "null";
    oss << "},\"availability\":{";
    oss << "\"epoch\":";
    if (runtime.has_value()) oss << runtime->availability_epoch;
    else oss << "null";
    oss << ",\"retained_prefix_count\":";
    if (runtime.has_value()) oss << runtime->availability_retained_prefix_count;
    else oss << "null";
    oss << ",\"tracked_operator_count\":";
    if (runtime.has_value()) oss << runtime->availability_tracked_operator_count;
    else oss << "null";
    oss << ",\"eligible_operator_count\":";
    if (runtime.has_value()) oss << runtime->availability_eligible_operator_count;
    else oss << "null";
    oss << ",\"below_min_eligible\":";
    if (runtime.has_value()) oss << (runtime->availability_below_min_eligible ? "true" : "false");
    else oss << "null";
    oss << ",\"checkpoint_derivation_mode\":";
    if (runtime.has_value()) {
      switch (static_cast<storage::FinalizedCommitteeDerivationMode>(runtime->availability_checkpoint_derivation_mode)) {
        case storage::FinalizedCommitteeDerivationMode::NORMAL:
          oss << "\"normal\"";
          break;
        case storage::FinalizedCommitteeDerivationMode::FALLBACK:
          oss << "\"fallback\"";
          break;
        default:
          oss << "\"unknown\"";
          break;
      }
    } else {
      oss << "null";
    }
    oss << ",\"checkpoint_fallback_reason\":";
    if (runtime.has_value()) {
      switch (static_cast<storage::FinalizedCommitteeFallbackReason>(runtime->availability_checkpoint_fallback_reason)) {
        case storage::FinalizedCommitteeFallbackReason::NONE:
          oss << "\"none\"";
          break;
        case storage::FinalizedCommitteeFallbackReason::INSUFFICIENT_ELIGIBLE_OPERATORS:
          oss << "\"insufficient_eligible_operators\"";
          break;
        case storage::FinalizedCommitteeFallbackReason::HYSTERESIS_RECOVERY_PENDING:
          oss << "\"hysteresis_recovery_pending\"";
          break;
        case storage::FinalizedCommitteeFallbackReason::EMERGENCY_PRIOR_COMMITTEE:
          oss << "\"emergency_prior_committee\"";
          break;
        default:
          oss << "\"unknown\"";
          break;
      }
    } else {
      oss << "null";
    }
    oss << ",\"fallback_sticky\":";
    if (runtime.has_value()) oss << (runtime->availability_fallback_sticky ? "true" : "false");
    else oss << "null";
    oss << ",\"adaptive_regime\":{";
    oss << "\"qualified_depth\":";
    if (runtime.has_value()) oss << runtime->qualified_depth;
    else oss << "null";
    oss << ",\"adaptive_target_committee_size\":";
    if (runtime.has_value()) oss << runtime->adaptive_target_committee_size;
    else oss << "null";
    oss << ",\"adaptive_min_eligible\":";
    if (runtime.has_value()) oss << runtime->adaptive_min_eligible;
    else oss << "null";
    oss << ",\"adaptive_min_bond\":";
    if (runtime.has_value()) oss << runtime->adaptive_min_bond;
    else oss << "null";
    oss << ",\"slack\":";
    if (runtime.has_value()) oss << runtime->adaptive_slack;
    else oss << "null";
    oss << ",\"target_expand_streak\":";
    if (runtime.has_value()) oss << runtime->target_expand_streak;
    else oss << "null";
    oss << ",\"target_contract_streak\":";
    if (runtime.has_value()) oss << runtime->target_contract_streak;
    else oss << "null";
    oss << ",\"fallback_rate_bps\":";
    if (runtime.has_value()) oss << runtime->adaptive_fallback_rate_bps;
    else oss << "null";
    oss << ",\"sticky_fallback_rate_bps\":";
    if (runtime.has_value()) oss << runtime->adaptive_sticky_fallback_rate_bps;
    else oss << "null";
    oss << ",\"fallback_rate_window_epochs\":";
    if (runtime.has_value()) oss << runtime->adaptive_fallback_window_epochs;
    else oss << "null";
    oss << ",\"near_threshold_operation\":";
    if (runtime.has_value()) oss << (runtime->adaptive_near_threshold_operation ? "true" : "false");
    else oss << "null";
    oss << ",\"prolonged_expand_buildup\":";
    if (runtime.has_value()) oss << (runtime->adaptive_prolonged_expand_buildup ? "true" : "false");
    else oss << "null";
    oss << ",\"prolonged_contract_buildup\":";
    if (runtime.has_value()) oss << (runtime->adaptive_prolonged_contract_buildup ? "true" : "false");
    else oss << "null";
    oss << ",\"repeated_sticky_fallback\":";
    if (runtime.has_value()) oss << (runtime->adaptive_repeated_sticky_fallback ? "true" : "false");
    else oss << "null";
    oss << ",\"depth_collapse_after_bond_increase\":";
    if (runtime.has_value()) oss << (runtime->adaptive_depth_collapse_after_bond_increase ? "true" : "false");
    else oss << "null";
    oss << "}";
    oss << ",\"state_rebuild_triggered\":";
    if (runtime.has_value()) oss << (runtime->availability_state_rebuild_triggered ? "true" : "false");
    else oss << "null";
    oss << ",\"state_rebuild_reason\":";
    if (runtime.has_value()) {
      oss << "\"" << minijson::escape(runtime->availability_state_rebuild_reason) << "\"";
    } else {
      oss << "null";
    }
    oss << ",\"local_operator\":{";
    oss << "\"known\":";
    if (runtime.has_value()) oss << (runtime->availability_local_operator_known ? "true" : "false");
    else oss << "null";
    oss << ",\"pubkey\":\"";
    if (runtime.has_value() && runtime->availability_local_operator_known) {
      oss << hex_encode(Bytes(runtime->availability_local_operator_pubkey.begin(),
                              runtime->availability_local_operator_pubkey.end()));
    }
    oss << "\",\"status\":\"";
    if (runtime.has_value() && runtime->availability_local_operator_known) {
      switch (static_cast<availability::AvailabilityOperatorStatus>(runtime->availability_local_operator_status)) {
        case availability::AvailabilityOperatorStatus::WARMUP:
          oss << "WARMUP";
          break;
        case availability::AvailabilityOperatorStatus::ACTIVE:
          oss << "ACTIVE";
          break;
        case availability::AvailabilityOperatorStatus::PROBATION:
          oss << "PROBATION";
          break;
        case availability::AvailabilityOperatorStatus::EJECTED:
          oss << "EJECTED";
          break;
      }
    }
    oss << "\",\"service_score\":";
    if (runtime.has_value() && runtime->availability_local_operator_known) oss << runtime->availability_local_service_score;
    else oss << "null";
    oss << ",\"warmup_epochs\":";
    if (runtime.has_value() && runtime->availability_local_operator_known) oss << runtime->availability_local_warmup_epochs;
    else oss << "null";
    oss << ",\"successful_audits\":";
    if (runtime.has_value() && runtime->availability_local_operator_known) {
      oss << runtime->availability_local_successful_audits;
    } else {
      oss << "null";
    }
    oss << ",\"late_audits\":";
    if (runtime.has_value() && runtime->availability_local_operator_known) oss << runtime->availability_local_late_audits;
    else oss << "null";
    oss << ",\"missed_audits\":";
    if (runtime.has_value() && runtime->availability_local_operator_known) oss << runtime->availability_local_missed_audits;
    else oss << "null";
    oss << ",\"invalid_audits\":";
    if (runtime.has_value() && runtime->availability_local_operator_known) oss << runtime->availability_local_invalid_audits;
    else oss << "null";
    oss << ",\"retained_prefix_count\":";
    if (runtime.has_value() && runtime->availability_local_operator_known) {
      oss << runtime->availability_local_retained_prefix_count;
    } else {
      oss << "null";
    }
    oss << ",\"eligibility_score\":";
    if (runtime.has_value() && runtime->availability_local_operator_known) oss << runtime->availability_local_eligibility_score;
    else oss << "null";
    oss << ",\"seat_budget\":";
    if (runtime.has_value() && runtime->availability_local_operator_known) oss << runtime->availability_local_seat_budget;
    else oss << "null";
    oss << ",\"validator_registry_status\":";
    if (local_registry_pubkey.has_value()) {
      auto it = validators.find(*local_registry_pubkey);
      if (it != validators.end()) {
        oss << "\"" << minijson::escape(validator_status_name_for_rpc(std::optional<consensus::ValidatorInfo>(it->second))) << "\"";
      } else {
        oss << "\"NOT_REGISTERED\"";
      }
    } else {
      oss << "null";
    }
    oss << ",\"onboarding_reward_eligible\":";
    if (local_registry_pubkey.has_value()) {
      const auto epoch_start = consensus::committee_epoch_start(tip->height, cfg_.network.committee_epoch_blocks);
      oss << (onboarding_score_units_for_pubkey(*view, *local_registry_pubkey, epoch_start).has_value() ? "true" : "false");
    } else {
      oss << "null";
    }
    oss << ",\"onboarding_reward_score_units\":";
    if (local_registry_pubkey.has_value()) {
      const auto epoch_start = consensus::committee_epoch_start(tip->height, cfg_.network.committee_epoch_blocks);
      if (auto score = onboarding_score_units_for_pubkey(*view, *local_registry_pubkey, epoch_start); score.has_value()) oss << *score;
      else oss << "null";
    } else {
      oss << "null";
    }
    oss << "}},\"uptime_s\":" << (now - started_at_unix_)
        << ",\"version\":\"" << finalis::core_software_version() << "\""
        << ",\"binary\":\"finalis-lightserver\""
        << ",\"binary_version\":\"" << finalis::lightserver_software_version() << "\""
        << ",\"release\":\"" << finalis::kReleaseVersion << "\""
        << ",\"wallet_api_version\":\"" << finalis::kWalletApiVersion << "\""
        << ",\"consensus_model\":\"finalized-checkpoint-operator-committee-bft\""
        << ",\"onboarding\":{\"reward_pool_bps\":" << consensus::ONBOARDING_REWARD_BPS
        << ",\"admission_pow_difficulty_bits\":" << cfg_.network.onboarding_admission_pow_difficulty_bits
        << ",\"validator_join_admission_pow_difficulty_bits\":" << cfg_.network.validator_join_admission_pow_difficulty_bits
        << "}"
        << ",\"ticket_pow\":" << ticket_pow_status_json(ticket_pow)
        << ",\"latest_finality_committee_size\":" << latest_committee_size
        << ",\"latest_finality_quorum_threshold\":" << latest_quorum_threshold;
    // Why the next height is (not) finalizing. halt_reason null while finalizing.
    oss << ",\"quorum\":";
    if (!runtime.has_value()) {
      oss << "null";
    } else {
      const auto pubs_json = [](const std::vector<PubKey32>& pubs) {
        std::ostringstream o;
        o << "[";
        for (std::size_t i = 0; i < pubs.size(); ++i) o << (i ? "," : "") << "\"" << hex_encode32(pubs[i]) << "\"";
        o << "]";
        return o.str();
      };
      oss << "{\"consensus_state\":\"" << minijson::escape(runtime->consensus_state) << "\""
          << ",\"committee_size\":" << runtime->committee_size << ",\"quorum_threshold\":" << runtime->quorum_threshold
          << ",\"observed_signers\":" << runtime->observed_signers << ",\"halt_reason\":";
      if (runtime->halt_reason.empty()) oss << "null";
      else oss << "\"" << minijson::escape(runtime->halt_reason) << "\"";
      oss << ",\"missing_signers\":" << pubs_json(runtime->missing_signers)
          << ",\"missing_signers_other_rules\":" << pubs_json(runtime->missing_signers_other_rules)
          << ",\"rejected_consensus_rules\":" << runtime->rejected_consensus_rules << ",\"upgrade_required\":";
      if (runtime->upgrade_required_height == 0) {
        oss << "null";
      } else {
        oss << "{\"id\":\"" << hex_encode32(runtime->upgrade_required_id)
            << "\",\"activation_height\":" << runtime->upgrade_required_height << "}";
      }
      oss << "}";
    }
    oss << ",\"sync\":{\"mode\":\"finalized_only\",\"snapshot_present\":"
        << (runtime.has_value() ? "true" : "false")
        << ",\"local_finalized_height\":" << tip->height
        << ",\"observed_network_height_known\":";
    if (runtime.has_value()) oss << (runtime->observed_network_height_known ? "true" : "false");
    else oss << "null";
    oss << ",\"observed_network_finalized_height\":";
    if (runtime.has_value() && runtime->observed_network_height_known) oss << runtime->observed_network_finalized_height;
    else oss << "null";
    oss << ",\"finalized_lag\":";
    if (runtime.has_value()) oss << runtime->finalized_lag;
    else oss << "null";
    oss << ",\"bootstrap_sync_incomplete\":";
    if (runtime.has_value()) oss << (runtime->bootstrap_sync_incomplete ? "true" : "false");
    else oss << "null";
    oss << ",\"peer_height_disagreement\":";
    if (runtime.has_value()) oss << (runtime->peer_height_disagreement ? "true" : "false");
    else oss << "null";
    oss << ",\"next_height_committee_available\":";
    if (runtime.has_value()) oss << (runtime->next_height_committee_available ? "true" : "false");
    else oss << "null";
    oss << ",\"next_height_proposer_available\":";
    if (runtime.has_value()) oss << (runtime->next_height_proposer_available ? "true" : "false");
    else oss << "null";
    oss << "},\"adaptive_telemetry_summary\":{"
        << "\"window_epochs\":" << adaptive_summary.window_epochs
        << ",\"sample_count\":" << adaptive_summary.sample_count
        << ",\"fallback_epochs\":" << adaptive_summary.fallback_epochs
        << ",\"sticky_fallback_epochs\":" << adaptive_summary.sticky_fallback_epochs
        << ",\"fallback_rate_bps\":" << adaptive_summary.fallback_rate_bps
        << ",\"sticky_fallback_rate_bps\":" << adaptive_summary.sticky_fallback_rate_bps
        << ",\"near_threshold_operation\":" << (adaptive_summary.near_threshold_operation ? "true" : "false")
        << ",\"prolonged_expand_buildup\":" << (adaptive_summary.prolonged_expand_buildup ? "true" : "false")
        << ",\"prolonged_contract_buildup\":" << (adaptive_summary.prolonged_contract_buildup ? "true" : "false")
        << ",\"repeated_sticky_fallback\":" << (adaptive_summary.repeated_sticky_fallback ? "true" : "false")
        << ",\"depth_collapse_after_bond_increase\":"
        << (adaptive_summary.depth_collapse_after_bond_increase ? "true" : "false") << "}}";
    return make_result(id, oss.str());
  }

  if (*method == "get_adaptive_telemetry") {
    const auto limit = field_u64(params, "limit").value_or(16);
    const auto telemetry = view->load_adaptive_epoch_telemetry();
    const auto summary =
        storage::summarize_adaptive_epoch_telemetry(telemetry, static_cast<std::size_t>(std::max<std::uint64_t>(1, limit)));
    std::vector<const storage::AdaptiveEpochTelemetry*> ordered;
    ordered.reserve(telemetry.size());
    for (const auto& [_, snapshot] : telemetry) ordered.push_back(&snapshot);
    const std::size_t count = ordered.size();
    const std::size_t begin = count > limit ? (count - static_cast<std::size_t>(limit)) : 0;
    std::ostringstream oss;
    oss << "{\"window_epochs\":" << summary.window_epochs << ",\"summary\":{"
        << "\"sample_count\":" << summary.sample_count
        << ",\"fallback_epochs\":" << summary.fallback_epochs
        << ",\"sticky_fallback_epochs\":" << summary.sticky_fallback_epochs
        << ",\"fallback_rate_bps\":" << summary.fallback_rate_bps
        << ",\"sticky_fallback_rate_bps\":" << summary.sticky_fallback_rate_bps
        << ",\"near_threshold_operation\":" << (summary.near_threshold_operation ? "true" : "false")
        << ",\"prolonged_expand_buildup\":" << (summary.prolonged_expand_buildup ? "true" : "false")
        << ",\"prolonged_contract_buildup\":" << (summary.prolonged_contract_buildup ? "true" : "false")
        << ",\"repeated_sticky_fallback\":" << (summary.repeated_sticky_fallback ? "true" : "false")
        << ",\"depth_collapse_after_bond_increase\":"
        << (summary.depth_collapse_after_bond_increase ? "true" : "false") << "},\"snapshots\":[";
    for (std::size_t i = begin; i < count; ++i) {
      const auto& entry = *ordered[i];
      if (i != begin) oss << ",";
      oss << "{\"epoch_start_height\":" << entry.epoch_start_height
          << ",\"derivation_height\":" << entry.derivation_height
          << ",\"qualified_depth\":" << entry.qualified_depth
          << ",\"adaptive_target_committee_size\":" << entry.adaptive_target_committee_size
          << ",\"adaptive_min_eligible\":" << entry.adaptive_min_eligible
          << ",\"adaptive_min_bond\":" << entry.adaptive_min_bond
          << ",\"slack\":" << entry.slack
          << ",\"target_expand_streak\":" << entry.target_expand_streak
          << ",\"target_contract_streak\":" << entry.target_contract_streak
          << ",\"checkpoint_derivation_mode\":\""
          << (entry.derivation_mode == storage::FinalizedCommitteeDerivationMode::NORMAL ? "normal" : "fallback") << "\""
          << ",\"checkpoint_fallback_reason\":\"";
      switch (entry.fallback_reason) {
        case storage::FinalizedCommitteeFallbackReason::NONE:
          oss << "none";
          break;
        case storage::FinalizedCommitteeFallbackReason::INSUFFICIENT_ELIGIBLE_OPERATORS:
          oss << "insufficient_eligible_operators";
          break;
        case storage::FinalizedCommitteeFallbackReason::HYSTERESIS_RECOVERY_PENDING:
          oss << "hysteresis_recovery_pending";
          break;
        case storage::FinalizedCommitteeFallbackReason::EMERGENCY_PRIOR_COMMITTEE:
          oss << "emergency_prior_committee";
          break;
        default:
          oss << "unknown";
          break;
      }
      oss << "\",\"fallback_sticky\":" << (entry.fallback_sticky ? "true" : "false")
          << ",\"committee_size_selected\":" << entry.committee_size_selected
          << ",\"eligible_operator_count\":" << entry.eligible_operator_count << "}";
    }
    oss << "]}";
    return make_result(id, oss.str());
  }

  if (*method == "get_transition") {
    auto hash_hex = field_string(params, "hash");
    if (!hash_hex) return make_error(id, -32602, "missing hash");
    auto h = parse_hex32(*hash_hex);
    if (!h) return make_error(id, -32602, "bad hash");
    auto bytes = canonical_transition_bytes_by_hash(*view, *h);
    if (!bytes.has_value()) return make_error(id, -32001, "not found");
    return make_result(id,
                       std::string("{\"transition_hash\":\"") + hex_encode32(*h) + "\",\"hash\":\"" + hex_encode32(*h) +
                           "\",\"transition_hex\":\"" + hex_encode(*bytes) + "\"}");
  }

  if (*method == "get_transition_by_height") {
    auto height = field_u64(params, "height");
    if (!height) return make_error(id, -32602, "missing height");
    Hash32 transition_hash{};
    auto bytes = canonical_transition_bytes_by_height(*view, *height, &transition_hash);
    if (!bytes.has_value()) return make_error(id, -32001, "not found");
    std::ostringstream oss;
    oss << "{\"height\":" << *height << ",\"transition_hash\":\"" << hex_encode32(transition_hash)
        << "\",\"hash\":\"" << hex_encode32(transition_hash) << "\",\"transition_hex\":\"" << hex_encode(*bytes) << "\"}";
    return make_result(id, oss.str());
  }

  if (*method == "get_ingress_tip") {
    const auto ingress_tip = db_.get_finalized_ingress_tip().value_or(0);
    std::ostringstream oss;
    oss << "{\"ingress_tip\":" << ingress_tip << "}";
    return make_result(id, oss.str());
  }

  if (*method == "get_ingress_lane_tip") {
    auto lane = field_u64(params, "lane");
    if (!lane || *lane >= INGRESS_LANE_COUNT) return make_error(id, -32602, "missing/invalid lane");
    return make_result(id, ingress_lane_tip_json(db_, static_cast<std::uint32_t>(*lane)));
  }

  if (*method == "get_ingress_record") {
    auto lane = field_u64(params, "lane");
    auto seq = field_u64(params, "seq");
    if (lane.has_value()) {
      if (!seq || *lane >= INGRESS_LANE_COUNT) return make_error(id, -32602, "missing/invalid lane,seq");
      return make_result(id, ingress_lane_record_json(db_, static_cast<std::uint32_t>(*lane), *seq));
    }
    if (!seq) return make_error(id, -32602, "missing seq");
    return make_result(id, ingress_record_json(*seq, db_.get_ingress_record(*seq)));
  }

  if (*method == "get_ingress_range") {
    auto lane = field_u64(params, "lane");
    if (lane.has_value()) {
      auto from = field_u64(params, "from_seq");
      auto to = field_u64(params, "to_seq");
      if (!from || !to || *lane >= INGRESS_LANE_COUNT || *to < *from || *from == 0) {
        return make_error(id, -32602, "missing/invalid lane,from_seq,to_seq");
      }
      std::ostringstream oss;
      oss << "{\"lane\":" << *lane << ",\"from_seq\":" << *from << ",\"to_seq\":" << *to << ",\"records\":[";
      bool first = true;
      bool complete = true;
      for (std::uint64_t seq = *from; seq <= *to; ++seq) {
        auto cert = db_.get_ingress_certificate(static_cast<std::uint32_t>(*lane), seq);
        if (!cert.has_value()) complete = false;
        if (!first) oss << ",";
        first = false;
        oss << ingress_lane_record_json(db_, static_cast<std::uint32_t>(*lane), seq);
      }
      oss << "],\"complete\":" << (complete ? "true" : "false") << "}";
      return make_result(id, oss.str());
    }
    auto start = field_u64(params, "start");
    auto end = field_u64(params, "end");
    if (!start || !end || *end < *start) return make_error(id, -32602, "missing/invalid start,end");
    std::ostringstream oss;
    bool complete = true;
    std::vector<Bytes> present_records;
    const auto expected_count = (*end - *start) + 1;
    present_records.reserve(static_cast<std::size_t>(expected_count));
    oss << "{\"start\":" << *start << ",\"end\":" << *end << ",\"records\":[";
    bool first = true;
    for (std::uint64_t seq = *start; seq <= *end; ++seq) {
      auto record = db_.get_ingress_record(seq);
      if (!record.has_value()) {
        complete = false;
      } else {
        present_records.push_back(*record);
      }
      if (!first) oss << ",";
      first = false;
      oss << ingress_record_json(seq, record);
    }
    oss << "],\"complete\":" << (complete ? "true" : "false");
    if (complete) {
      const auto commitment =
          consensus::frontier_ordered_slice_commitment(present_records);
      oss << ",\"slice_commitment\":\"" << hex_encode32(commitment) << "\"";
    }
    oss << "}";
    return make_result(id, oss.str());
  }

  if (*method == "verify_ingress_slice") {
    auto lane = field_u64(params, "lane");
    if (lane.has_value()) {
      auto from = field_u64(params, "from_seq");
      auto to = field_u64(params, "to_seq");
      if (!from || !to || *lane >= INGRESS_LANE_COUNT || *to < *from || *from == 0) {
        return make_error(id, -32602, "missing/invalid lane,from_seq,to_seq");
      }
      bool ok = true;
      std::string failure;
      std::optional<Hash32> expected_prev_root;
      if (*from > 1) {
        auto prev_cert_bytes = db_.get_ingress_certificate(static_cast<std::uint32_t>(*lane), *from - 1);
        if (!prev_cert_bytes.has_value()) {
          ok = false;
          failure = "missing-prev-seq-" + std::to_string(*from - 1);
        } else {
          auto prev_cert = IngressCertificate::parse(*prev_cert_bytes);
          if (!prev_cert.has_value()) {
            ok = false;
            failure = "invalid-prev-cert";
          } else {
            auto prev_bytes = db_.get_ingress_bytes(prev_cert->txid);
            if (!prev_bytes.has_value()) {
              ok = false;
              failure = "missing-prev-bytes";
            } else {
              expected_prev_root = consensus::compute_lane_root_append(prev_cert->prev_lane_root, prev_cert->tx_hash);
            }
          }
        }
      }
      std::ostringstream oss;
      oss << "{\"lane\":" << *lane << ",\"from_seq\":" << *from << ",\"to_seq\":" << *to
          << ",\"verified\":" << (ok ? "true" : "false") << ",\"records\":[";
      bool first = true;
      Hash32 running_root = expected_prev_root.value_or(zero_hash());
      for (std::uint64_t seq = *from; seq <= *to; ++seq) {
        if (!first) oss << ",";
        first = false;
        oss << ingress_lane_record_json(db_, static_cast<std::uint32_t>(*lane), seq);
        if (!ok) continue;
        auto cert_bytes = db_.get_ingress_certificate(static_cast<std::uint32_t>(*lane), seq);
        if (!cert_bytes.has_value()) {
          ok = false;
          failure = "missing-seq-" + std::to_string(seq);
          continue;
        }
        auto cert = IngressCertificate::parse(*cert_bytes);
        if (!cert.has_value()) {
          ok = false;
          failure = "invalid-cert-seq-" + std::to_string(seq);
          continue;
        }
        if (cert->lane != *lane || cert->seq != seq) {
          ok = false;
          failure = "lane-seq-mismatch-" + std::to_string(seq);
          continue;
        }
        if (cert->prev_lane_root != running_root) {
          ok = false;
          failure = "prev-root-mismatch-" + std::to_string(seq);
          continue;
        }
        auto tx_bytes = db_.get_ingress_bytes(cert->txid);
        if (!tx_bytes.has_value()) {
          ok = false;
          failure = "missing-bytes-" + std::to_string(seq);
          continue;
        }
        running_root = consensus::compute_lane_root_append(running_root, cert->tx_hash);
      }
      oss << "]";
      if (!ok) oss << ",\"failure\":\"" << minijson::escape(failure) << "\"";
      oss << "}";
      return make_result(id, oss.str());
    }
    auto start = field_u64(params, "start");
    auto end = field_u64(params, "end");
    if (!start || !end || *end < *start || *start == 0) return make_error(id, -32602, "missing/invalid start,end");
    std::vector<Bytes> ordered_records;
    std::string mismatch_detail;
    const bool ok = verify_exact_ingress_slice(db_, *start, *end, &ordered_records, &mismatch_detail);
    std::ostringstream oss;
    oss << "{\"start\":" << *start << ",\"end\":" << *end << ",\"verified\":" << (ok ? "true" : "false")
        << ",\"continuous\":" << (ok ? "true" : "false")
        << ",\"ordered\":" << (ok ? "true" : "false")
        << ",\"complete\":" << (ok ? "true" : "false") << ",\"records\":[";
    bool first = true;
    for (std::uint64_t seq = *start; seq <= *end; ++seq) {
      if (!first) oss << ",";
      first = false;
      oss << ingress_record_json(seq, db_.get_ingress_record(seq));
    }
    oss << "]";
    if (ok) {
      const auto commitment = consensus::frontier_ordered_slice_commitment(ordered_records);
      oss << ",\"slice_commitment\":\"" << hex_encode32(commitment) << "\"";
    } else {
      oss << ",\"failure\":\"" << minijson::escape(mismatch_detail) << "\"";
    }
    oss << "}";
    return make_result(id, oss.str());
  }

  if (*method == "get_finality_certificate") {
    std::optional<FinalityCertificate> cert;
    if (auto height = field_u64(params, "height"); height.has_value()) {
      cert = db_.get_finality_certificate_by_height(*height);
      if (cert.has_value() && cert->committee_members.empty()) {
        if (auto committee = committee_for_height(cert->height); committee.has_value()) {
          cert->committee_members = *committee;
          cert->quorum_threshold = static_cast<std::uint32_t>(consensus::quorum_threshold(committee->size()));
        }
      }
    } else if (auto hash_hex = field_string(params, "hash"); hash_hex.has_value()) {
      auto h = parse_hex32(*hash_hex);
      if (!h) return make_error(id, -32602, "bad hash");
      if (auto transition_bytes = db_.get_frontier_transition(*h); transition_bytes.has_value()) {
        auto transition = FrontierTransition::parse(*transition_bytes);
        if (!transition.has_value()) return make_error(id, -32003, "stored transition corrupt");
        cert = db_.get_finality_certificate_by_height(transition->height);
        if (cert.has_value() && cert->frontier_transition_id != *h) cert.reset();
      }
      if (cert.has_value() && cert->committee_members.empty()) {
        if (auto committee = committee_for_height(cert->height); committee.has_value()) {
          cert->committee_members = *committee;
          cert->quorum_threshold = static_cast<std::uint32_t>(consensus::quorum_threshold(committee->size()));
        }
      }
    } else {
      auto tip = db_.get_tip();
      if (!tip.has_value()) return make_error(id, -32602, "tip unavailable");
      cert = db_.get_finality_certificate_by_height(tip->height);
      if (cert.has_value() && cert->committee_members.empty()) {
        if (auto committee = committee_for_height(cert->height); committee.has_value()) {
          cert->committee_members = *committee;
          cert->quorum_threshold = static_cast<std::uint32_t>(consensus::quorum_threshold(committee->size()));
        }
      }
    }

    if (!cert.has_value()) return make_error(id, -32001, "not found");
    return make_result(id, finality_certificate_json(*cert));
  }

  // Settlement (reward payout) outputs live under a synthetic txid that get_tx does not know.
  if (*method == "get_settlement") {
    auto txid_hex = field_string(params, "txid");
    if (!txid_hex) return make_error(id, -32602, "missing txid");
    auto txid = parse_hex32(*txid_hex);
    if (!txid) return make_error(id, -32602, "bad txid");
    std::uint64_t height = 0;
    const auto settlement = settlement_projection(*view, *txid, &height);
    if (!settlement.has_value()) return make_error(id, -32001, "not found");
    const auto transition_id = view->get_frontier_transition_by_height(height);
    std::ostringstream oss;
    oss << "{\"txid\":\"" << hex_encode32(*txid) << "\",\"height\":" << height << ",\"transition_hash\":";
    if (transition_id.has_value()) oss << "\"" << hex_encode32(*transition_id) << "\""; else oss << "null";
    oss << ",\"decoded_outputs\":[";
    for (std::size_t i = 0; i < settlement->outputs.size(); ++i) {
      if (i) oss << ",";
      oss << decoded_tx_output_json(settlement->outputs[i], cfg_.network);
    }
    oss << "]}";
    return make_result(id, oss.str());
  }

  if (*method == "get_tx") {
    auto txid_hex = field_string(params, "txid");
    if (!txid_hex) return make_error(id, -32602, "missing txid");
    auto txid = parse_hex32(*txid_hex);
    if (!txid) return make_error(id, -32602, "bad txid");
    auto loc = view->get_tx_index(*txid);
    if (!loc.has_value()) return make_error(id, -32001, "not found");
    std::ostringstream oss;
    oss << "{\"height\":" << loc->height << ",\"tx_hex\":\"" << hex_encode(loc->tx_bytes) << "\"";
    if (const auto timed = TxTimed::parse(loc->tx_bytes); timed.has_value()) {
      oss << ",\"tx_version\":3,\"fee\":" << timed->prepaid_fee << ",\"decoded_outputs\":[";
      if (timed->fee_change.has_value()) oss << decoded_tx_output_json(*timed->fee_change, cfg_.network);
      oss << "],\"timed\":{\"unlock_height\":" << timed->unlock_height << ",\"forfeit_bond\":" << timed->forfeit_bond;
      const auto settled_height = view->get_timed_settlement_height(*txid);
      if (const auto row = timed_settlement_row_for(*view, *txid); row.has_value() && settled_height.has_value()) {
        oss << ",\"settled\":true," << timed_settlement_fields_json(*row, *settled_height);
      } else {
        oss << ",\"settled\":false";
      }
      oss << "}}";
      return make_result(id, oss.str());
    }
    const auto parsed = parse_any_tx(loc->tx_bytes);
    if (parsed.has_value() && std::holds_alternative<Tx>(*parsed)) {
      const auto& tx = std::get<Tx>(*parsed);
      oss << ",\"decoded_outputs\":[";
      for (std::size_t i = 0; i < tx.outputs.size(); ++i) {
        if (i) oss << ",";
        oss << decoded_tx_output_json(tx.outputs[i], cfg_.network);
      }
      oss << "]";
    } else if (parsed.has_value() && std::holds_alternative<TxV2>(*parsed)) {
      // Transparent outputs decode as for Tx. Confidential outputs pay a one-time key with a hidden
      // amount: report them as such, never as an amount or address.
      const auto& tx = std::get<TxV2>(*parsed);
      oss << ",\"tx_version\":2,\"fee\":" << tx.fee << ",\"decoded_outputs\":[";
      for (std::size_t i = 0; i < tx.outputs.size(); ++i) {
        if (i) oss << ",";
        if (tx.outputs[i].kind == TxOutputKind::Transparent) {
          const auto& out = std::get<TransparentTxOutV2>(tx.outputs[i].body);
          oss << decoded_tx_output_json(TxOut{out.value, out.script_pubkey}, cfg_.network);
        } else {
          oss << "{\"amount\":null,\"script_hex\":null,\"address\":null,\"decoded_kind\":\"confidential\"}";
        }
      }
      oss << "]";
    }
    oss << "}";
    return make_result(id, oss.str());
  }

  if (*method == "get_tx_status") {
    auto txid_hex = field_string(params, "txid");
    if (!txid_hex) return make_error(id, -32602, "missing txid");
    auto txid = parse_hex32(*txid_hex);
    if (!txid) return make_error(id, -32602, "bad txid");
    auto tip = view->get_tip();
    auto loc = view->get_tx_index(*txid);
    return make_result(id, tx_status_json(*txid, loc, tip, *view));
  }

  // How the block's timed envelopes settled (DB "TSH:" rows), written from this version on.
  if (*method == "get_timed_settlements") {
    auto height = field_u64(params, "height");
    if (!height) return make_error(id, -32602, "missing height");
    std::ostringstream oss;
    oss << "{\"height\":" << *height << ",\"items\":[";
    bool first = true;
    for (const auto& row : view->get_timed_settlements(*height)) {
      if (!first) oss << ",";
      first = false;
      oss << "{\"txid\":\"" << hex_encode32(row.timed_txid) << "\"," << timed_settlement_fields_json(row, *height) << "}";
    }
    oss << "]}";
    return make_result(id, oss.str());
  }

  // The data a TxTimed's reveal body published when it settled (DB "TR:" rows); revealed=false while
  // it is sealed, unknown, or not a reveal.
  if (*method == "get_timed_reveal") {
    auto txid_hex = field_string(params, "txid");
    if (!txid_hex) return make_error(id, -32602, "missing txid");
    auto txid = parse_hex32(*txid_hex);
    if (!txid) return make_error(id, -32602, "bad txid");
    const auto reveal = view->get_timed_reveal(*txid);
    std::ostringstream oss;
    oss << "{\"txid\":\"" << hex_encode32(*txid) << "\",\"revealed\":" << (reveal ? "true" : "false");
    if (reveal) oss << ",\"height\":" << reveal->height << ",\"data_hex\":\"" << hex_encode(reveal->data) << "\"";
    oss << "}";
    return make_result(id, oss.str());
  }

  if (*method == "get_tx_summaries") {
    const auto* txids_value = params ? params->get("txids") : nullptr;
    if (!txids_value || !txids_value->is_array()) return make_error(id, -32602, "missing txids");
    std::vector<Hash32> txids;
    txids.reserve(txids_value->array_value.size());
    for (const auto& item : txids_value->array_value) {
      if (!item.is_string()) return make_error(id, -32602, "bad txids");
      auto parsed = parse_hex32(item.string_value);
      if (!parsed.has_value()) return make_error(id, -32602, "bad txids");
      txids.push_back(*parsed);
    }
    return make_result(id, tx_summaries_json(build_tx_summary_rows(*view, cfg_.network, txids)));
  }

  if (*method == "get_recent_tx_summaries") {
    const std::uint64_t limit = field_u64(params, "limit").value_or(8);
    // Clamped: on a quiet chain the scan walks the whole window.
    const std::uint64_t depth_window = std::min<std::uint64_t>(field_u64(params, "depth_window").value_or(32), 4096);
    if (limit == 0) return make_result(id, "{\"items\":[]}");
    return make_result(id, tx_summaries_json(build_recent_tx_summary_rows(
                               *view, cfg_.network, static_cast<std::size_t>(limit), depth_window)));
  }

  if (*method == "validator_onboarding_status") {
    auto key_file = field_string(params, "key_file");
    if (!key_file) return make_error(id, -32602, "missing key_file");
    const std::string passphrase = field_string(params, "passphrase").value_or("");
    const std::uint64_t fee = field_u64(params, "fee").value_or(10'000);
    const bool wait_for_sync = field_bool(params, "wait_for_sync").value_or(true);
    const std::string tracked_txid_hex = field_string(params, "txid_hex").value_or("");
    std::string err;
    auto key = load_validator_key_for_rpc(cfg_.network, cfg_.db_path, *key_file, passphrase, &err);
    if (!key.has_value()) return make_result(id, std::string("{\"state\":\"failed\",\"last_error_message\":\"") + minijson::escape(err) + "\"}");
    storage::DB& live_db = db_;
    auto record =
        onboarding_status_from_readonly_db(cfg_.network, live_db, *key, fee, wait_for_sync, tracked_txid_hex, &err);
    if (!record.has_value()) return make_result(id, std::string("{\"state\":\"failed\",\"last_error_message\":\"") + minijson::escape(err) + "\"}");
    return make_result(id, onboarding_record_json_for_rpc(cfg_.network, db_, *record));
  }

  if (*method == "validator_onboarding_start") {
    auto key_file = field_string(params, "key_file");
    if (!key_file) return make_error(id, -32602, "missing key_file");
    const std::string passphrase = field_string(params, "passphrase").value_or("");
    const std::uint64_t fee = field_u64(params, "fee").value_or(10'000);
    const bool wait_for_sync = field_bool(params, "wait_for_sync").value_or(true);
    std::string err;
    auto key = load_validator_key_for_rpc(cfg_.network, cfg_.db_path, *key_file, passphrase, &err);
    if (!key.has_value()) return make_result(id, std::string("{\"state\":\"failed\",\"last_error_message\":\"") + minijson::escape(err) + "\"}");
    storage::DB& live_db = db_;
    auto record = onboarding_status_from_readonly_db(cfg_.network, live_db, *key, fee, wait_for_sync, "", &err);
    if (!record.has_value()) return make_result(id, std::string("{\"state\":\"failed\",\"last_error_message\":\"") + minijson::escape(err) + "\"}");
    const bool stale_only_wait_for_sync =
        !wait_for_sync &&
        record->state == onboarding::ValidatorOnboardingState::FAILED &&
        record->last_error_code == "node_not_ready" &&
        record->last_error_message == "stale_runtime_snapshot";
    if (record->state != onboarding::ValidatorOnboardingState::CHECKING_PREREQS && !stale_only_wait_for_sync) {
      return make_result(id, onboarding_record_json_for_rpc(cfg_.network, db_, *record));
    }
    auto map_rejoin_policy_error = [&](const std::string& text, onboarding::ValidatorOnboardingRecord* rec) {
      if (!rec) return;
      if (text.find("validator_rejoin_exit_not_completed") != std::string::npos) {
        rec->last_error_code = "validator_rejoin_exit_not_completed";
      } else if (text.find("validator_rejoin_cooldown") != std::string::npos) {
        rec->last_error_code = "validator_rejoin_cooldown";
      } else if (text.find("validator_bond_outpoint_invalid") != std::string::npos) {
        rec->last_error_code = "validator_bond_outpoint_invalid";
      }
    };

    const auto own_pkh = crypto::h160(Bytes(key->pubkey.begin(), key->pubkey.end()));
    const auto fail_start = [&](const char* code, const std::string& message) {
      record->state = onboarding::ValidatorOnboardingState::FAILED;
      record->last_error_code = code;
      record->last_error_message = message;
      return make_result(id, onboarding_record_json_for_rpc(cfg_.network, db_, *record));
    };
    // SAFETY: every join is saved before it is sent, in the record that the wallets and the local
    // onboarding service share. While one can still be finalized, only its own bytes are sent again.
    auto sends = wallet::PendingSendsFile::open(wallet::pending_sends_path(*key_file), &err);
    if (sends == nullptr) return fail_start("sends_record_unavailable", err);
    const auto sends_tip = live_db.get_tip();
    (void)sends->sends.apply(onboarding::node_coin_evidence(live_db, sends->sends.coins_to_prove()));
    if (!sends->save(&err)) return fail_start("sends_record_unavailable", err);
    const auto relay_broadcast = [&](const Bytes& raw) {
      const auto relay = relay_tx_to_peer(raw);
      lightserver::BroadcastResult answer;
      answer.error = relay.detail;
      if (relay.outcome == TxRelayResult::Outcome::Accepted) {
        answer.outcome = BroadcastOutcome::Sent;
      } else {
        const bool verdict = relay.outcome == TxRelayResult::Outcome::Rejected &&
                             node_reject_error_code(relay.detail) != "relay_unavailable";
        answer.error_code = verdict ? "tx_rejected" : "relay_unavailable";
        answer.outcome = verdict ? BroadcastOutcome::Rejected : BroadcastOutcome::Ambiguous;
      }
      return std::vector{answer};
    };
    const auto finish_start = [&](const wallet::SendReport& report, const Hash32& join_txid) {
      record->txid_hex = hex_encode32(join_txid);
      if (!report.attempted) return fail_start("not_sent", report.error);
      if (!report.pending) {
        record->state = onboarding::ValidatorOnboardingState::FAILED;
        record->last_error_code = "tx_rejected";
        record->last_error_message = report.answer.error;
        map_rejoin_policy_error(report.answer.error, &*record);
        return make_result(id, onboarding_record_json_for_rpc(cfg_.network, db_, *record));
      }
      record->state = onboarding::ValidatorOnboardingState::WAITING_FOR_FINALIZATION;
      record->broadcast_outcome = report.outcome == BroadcastOutcome::Sent
                                      ? onboarding::ValidatorOnboardingBroadcastOutcome::SENT
                                      : onboarding::ValidatorOnboardingBroadcastOutcome::AMBIGUOUS;
      record->broadcast_result = report.answer.error;
      record->rpc_endpoint = "lightserver";
      record->last_error_code.clear();
      record->last_error_message.clear();
      return make_result(id, onboarding_record_json_for_rpc(cfg_.network, db_, *record));
    };

    std::vector<std::pair<OutPoint, TxOut>> prevs;
    std::optional<Hash32> replaces;
    if (const auto* join = onboarding::pending_join(sends->sends, key->pubkey); join != nullptr) {
      if (!onboarding::join_tx_admission_pow_expired(cfg_.network, live_db, join->raw)) {
        const Hash32 join_txid = join->txid;
        for (const auto& c : join->inputs) record->selected_inputs.push_back(onboarding::ReservedInput{c.outpoint, 0});
        record->selected_inputs_reserved = true;
        return finish_start(wallet::resend_pending(sends.get(), join_txid, relay_broadcast), join_txid);
      }
      // No later block can include it. Its replacement still uses the same coins.
      replaces = join->txid;
      for (const auto& c : join->inputs) {
        const auto out = live_db.get_utxo(c.outpoint);
        if (!out.has_value()) return fail_start("reserved_input_unavailable", "a coin of the earlier join is spent");
        prevs.push_back({c.outpoint, *out});
      }
    } else {
      const auto unavailable = sends->sends.unavailable();
      const auto spendable = wallet::spendable_p2pkh_utxos_for_pubkey_hash(live_db, own_pkh, &unavailable);
      const auto selection = wallet::select_deterministic_utxos(spendable, record->required_amount, &err);
      if (!selection.has_value()) return fail_start("selection_failed", err);
      for (const auto& utxo : selection->selected) prevs.push_back({utxo.outpoint, utxo.prevout});
    }
    for (const auto& [op, out] : prevs) record->selected_inputs.push_back(onboarding::ReservedInput{op, out.value});
    record->selected_inputs_reserved = true;
    auto own_address = address::decode(key->address);
    if (!own_address.has_value()) {
      record->state = onboarding::ValidatorOnboardingState::FAILED;
      record->last_error_code = "build_failed";
      record->last_error_message = "invalid wallet address";
      return make_result(id, onboarding_record_json_for_rpc(cfg_.network, db_, *record));
    }
    auto tip = live_db.get_tip();
    const std::uint64_t current_height = tip ? (tip->height + 1) : 1;
    ValidatorJoinAdmissionPowBuildContext pow_ctx{
        .network = &cfg_.network,
        .chain_id = &chain_id_,
        .current_height = current_height,
        .finalized_hash_at_height = [&live_db](std::uint64_t anchor_height) -> std::optional<Hash32> {
          if (anchor_height == 0) return zero_hash();
          return live_db.get_height_hash(anchor_height);
        },
    };
    auto tx = build_validator_join_request_tx(
        consensus_chain_domain(cfg_.network, chain_id_), prevs, Bytes(key->privkey.begin(), key->privkey.end()), key->pubkey,
        Bytes(key->privkey.begin(), key->privkey.end()), key->pubkey, record->bond_amount, record->fee,
        address::p2pkh_script_pubkey(own_address->pubkey_hash), &err, &pow_ctx);
    if (!tx.has_value()) {
      record->state = onboarding::ValidatorOnboardingState::FAILED;
      record->last_error_code = "build_failed";
      record->last_error_message = err;
      return make_result(id, onboarding_record_json_for_rpc(cfg_.network, db_, *record));
    }
    const Bytes tx_bytes = tx->serialize();
    const Hash32 txid = tx->txid();
    const auto utxos = spent_utxos_for(live_db, AnyTx{*tx});  // confidential outputs included
    const auto validators = live_db.load_validators();
    consensus::ValidatorRegistry vr;
    for (const auto& [pub, info] : validators) vr.upsert(pub, info);
    const auto min_bond_amount = record->bond_amount;
    const auto max_bond_amount = std::max<std::uint64_t>(cfg_.network.validator_bond_max_amount, min_bond_amount);
    ConfidentialPolicy confidential_policy{};
    SpecialValidationContext ctx{
        .network = &cfg_.network,
        .chain_id = &chain_id_,
        .validators = &vr,
        .current_height = current_height,
        .enforce_variable_bond_range = true,
        .min_bond_amount = min_bond_amount,
        .max_bond_amount = max_bond_amount,
        .is_committee_member =
            [this](const PubKey32& pk, std::uint64_t h, std::uint32_t /*round*/) {
              auto committee = committee_for_height(h);
              if (!committee.has_value()) return false;
              return std::find(committee->begin(), committee->end(), pk) != committee->end();
            },
        .finalized_hash_at_height = [&live_db](std::uint64_t anchor_height) -> std::optional<Hash32> {
          if (anchor_height == 0) return zero_hash();
          return live_db.get_height_hash(anchor_height);
        },
        .confidential_policy = &confidential_policy,
    };
    auto vrx = validate_any_tx(AnyTx{*tx}, 1, utxos, &ctx);  // NOLINT(bugprone-unchecked-optional-access): checked above
    if (!vrx.ok) {
      record->state = onboarding::ValidatorOnboardingState::FAILED;
      record->last_error_code = "tx_rejected";
      record->last_error_message = vrx.error;
      map_rejoin_policy_error(vrx.error, &*record);
      record->txid_hex = hex_encode32(txid);
      return make_result(id, onboarding_record_json_for_rpc(cfg_.network, db_, *record));
    }
    // NOLINTNEXTLINE(bugprone-unchecked-optional-access): checked above
    auto join_send = onboarding::join_pending_send(*tx, prevs, key->pubkey, sends_tip ? sends_tip->height : 0);
    return finish_start(wallet::record_and_send(sends.get(), std::move(join_send), replaces, relay_broadcast), txid);
  }

  if (*method == "validate_address") {
    auto addr = field_string(params, "address");
    if (!addr) return make_error(id, -32602, "missing address");
    const auto validated = address::validate(*addr);
    const std::string server_hrp = server_hrp_for_network(cfg_.network);
    std::ostringstream oss;
    oss << "{\"valid\":" << (validated.valid ? "true" : "false")
        << ",\"server_network_hrp\":\"" << server_hrp << "\"";
    // validate() sets decoded and normalized_address exactly when valid.
    if (!validated.valid || !validated.decoded.has_value() || !validated.normalized_address.has_value()) {
      oss << ",\"normalized_address\":null,\"network_hint\":null,\"server_network_match\":null"
          << ",\"addr_type\":null,\"pubkey_hash_hex\":null,\"script_pubkey_hex\":null,\"scripthash_hex\":null"
          << ",\"error\":\"" << minijson::escape(validated.error) << "\"}";
      return make_result(id, oss.str());
    }

    const auto& decoded = *validated.decoded;
    const auto script_pubkey = address::p2pkh_script_pubkey(decoded.pubkey_hash);
    const auto scripthash = crypto::sha256(script_pubkey);
    oss << ",\"normalized_address\":\"" << minijson::escape(*validated.normalized_address)
        << "\",\"hrp\":\"" << decoded.hrp
        << "\",\"network_hint\":\"" << network_hint_for_hrp(decoded.hrp)
        << "\",\"server_network_match\":" << (decoded.hrp == server_hrp ? "true" : "false")
        << ",\"addr_type\":\"p2pkh\""
        << ",\"pubkey_hash_hex\":\"" << hex_encode(Bytes(decoded.pubkey_hash.begin(), decoded.pubkey_hash.end()))
        << "\",\"script_pubkey_hex\":\"" << hex_encode(script_pubkey)
        << "\",\"scripthash_hex\":\"" << hex_encode32(scripthash)
        << "\",\"error\":null}";
    return make_result(id, oss.str());
  }

  if (*method == "get_utxos") {
    auto sh_hex = field_string(params, "scripthash_hex");
    if (!sh_hex) return make_error(id, -32602, "missing scripthash_hex");
    auto sh = parse_hex32(*sh_hex);
    if (!sh) return make_error(id, -32602, "bad scripthash");
    const auto utxos = reconciled_script_utxos(*view, *sh);
    const auto limit = field_u64(params, "limit");
    std::string cursor_err;
    const auto start_after = field_utxo_cursor(field_object(params, "start_after"), &cursor_err);
    if (!cursor_err.empty()) return make_error(id, -32602, cursor_err);
    if (limit.has_value() || start_after.has_value()) {
      const auto page_limit = limit.value_or(kDefaultPageLimit);
      if (page_limit == 0 || page_limit > kMaxPageLimit) return make_error(id, -32602, "bad limit");
      return make_result(id, paged_utxos_json(utxos, page_limit, start_after));
    }
    std::ostringstream oss;
    oss << "[";
    for (size_t i = 0; i < utxos.size(); ++i) {
      if (i) oss << ",";
      const auto& u = utxos[i];
      oss << "{\"txid\":\"" << hex_encode32(u.outpoint.txid) << "\",\"vout\":" << u.outpoint.index
          << ",\"value\":" << u.value << ",\"height\":" << u.height
          << ",\"script_pubkey_hex\":\"" << hex_encode(u.script_pubkey) << "\"}";
    }
    oss << "]";
    return make_result(id, oss.str());
  }

  if (*method == "get_history") {
    auto sh_hex = field_string(params, "scripthash_hex");
    if (!sh_hex) return make_error(id, -32602, "missing scripthash_hex");
    auto sh = parse_hex32(*sh_hex);
    if (!sh) return make_error(id, -32602, "bad scripthash");
    auto history = view->get_script_history(*sh);
    const auto limit = field_u64(params, "limit");
    const auto from_height = field_u64(params, "from_height").value_or(0);
    const auto start_after_obj = field_object(params, "start_after");
    auto start_after_height = field_u64(start_after_obj, "height");
    auto start_after_txid_hex = field_string(start_after_obj, "txid");
    std::optional<ScriptHistoryCursor> start_after;
    if (start_after_txid_hex.has_value()) {
      auto start_after_txid = parse_hex32(*start_after_txid_hex);
      if (!start_after_txid.has_value()) return make_error(id, -32602, "bad start_after.txid");
      if (!start_after_height.has_value()) return make_error(id, -32602, "start_after requires height and txid");
      start_after = ScriptHistoryCursor{*start_after_height, *start_after_txid};
    } else if (start_after_height.has_value()) {
      return make_error(id, -32602, "start_after requires height and txid");
    }
    if (limit.has_value() || start_after.has_value() || from_height != 0) {
      const auto page_limit = limit.value_or(kDefaultPageLimit);
      if (page_limit == 0 || page_limit > kMaxPageLimit) return make_error(id, -32602, "bad limit");
      return make_result(id, paged_history_json(history, page_limit, from_height, start_after));
    }
    std::ostringstream oss;
    oss << "[";
    for (size_t i = 0; i < history.size(); ++i) {
      if (i) oss << ",";
      oss << "{\"txid\":\"" << hex_encode32(history[i].txid) << "\",\"height\":" << history[i].height << "}";
    }
    oss << "]";
    return make_result(id, oss.str());
  }

  if (*method == "get_history_page") {
    auto sh_hex = field_string(params, "scripthash_hex");
    if (!sh_hex) return make_error(id, -32602, "missing scripthash_hex");
    auto sh = parse_hex32(*sh_hex);
    if (!sh) return make_error(id, -32602, "bad scripthash");
    const auto limit = field_u64(params, "limit").value_or(kDefaultPageLimit);
    if (limit == 0 || limit > kMaxPageLimit) return make_error(id, -32602, "bad limit");
    const auto from_height = field_u64(params, "from_height").value_or(0);
    const auto start_after_obj = field_object(params, "start_after");
    auto start_after_height = field_u64(start_after_obj, "height");
    auto start_after_txid_hex = field_string(start_after_obj, "txid");
    std::optional<Hash32> start_after_txid;
    if (start_after_txid_hex.has_value()) {
      start_after_txid = parse_hex32(*start_after_txid_hex);
      if (!start_after_txid.has_value()) return make_error(id, -32602, "bad start_after.txid");
    }
    if (start_after_height.has_value() != start_after_txid.has_value()) {
      return make_error(id, -32602, "start_after requires height and txid");
    }

    const auto history = view->get_script_history(*sh);
    std::optional<ScriptHistoryCursor> start_after;
    if (start_after_height.has_value() && start_after_txid.has_value()) {
      start_after = ScriptHistoryCursor{*start_after_height, *start_after_txid};
    }
    return make_result(id, paged_history_json(history, limit, from_height, start_after));
  }

  // History of several confidential one-time keys (confidential_history_key), merged and deduplicated,
  // paged like get_history_page.
  if (*method == "get_confidential_history_page") {
    const auto* keys_value = params ? params->get("history_keys_hex") : nullptr;
    if (!keys_value || !keys_value->is_array() || keys_value->array_value.empty()) {
      return make_error(id, -32602, "missing history_keys_hex");
    }
    if (keys_value->array_value.size() > kMaxConfidentialHistoryKeys) return make_error(id, -32602, "too many history keys");
    std::set<Hash32> keys;
    for (const auto& item : keys_value->array_value) {
      if (!item.is_string()) return make_error(id, -32602, "bad history_keys_hex");
      auto key = parse_hex32(item.string_value);
      if (!key.has_value()) return make_error(id, -32602, "bad history_keys_hex");
      keys.insert(*key);
    }
    const auto limit = field_u64(params, "limit").value_or(kDefaultPageLimit);
    if (limit == 0 || limit > kMaxPageLimit) return make_error(id, -32602, "bad limit");
    const auto from_height = field_u64(params, "from_height").value_or(0);
    const auto start_after_obj = field_object(params, "start_after");
    auto start_after_height = field_u64(start_after_obj, "height");
    auto start_after_txid_hex = field_string(start_after_obj, "txid");
    std::optional<Hash32> start_after_txid;
    if (start_after_txid_hex.has_value()) {
      start_after_txid = parse_hex32(*start_after_txid_hex);
      if (!start_after_txid.has_value()) return make_error(id, -32602, "bad start_after.txid");
    }
    if (start_after_height.has_value() != start_after_txid.has_value()) {
      return make_error(id, -32602, "start_after requires height and txid");
    }

    std::vector<storage::DB::ScriptHistoryEntry> history;
    for (const auto& key : keys) {
      auto entries = view->get_script_history(key);
      history.insert(history.end(), entries.begin(), entries.end());
    }
    std::sort(history.begin(), history.end(), [](const auto& a, const auto& b) {
      if (a.height != b.height) return a.height < b.height;
      return a.txid < b.txid;
    });
    history.erase(std::unique(history.begin(), history.end(),
                              [](const auto& a, const auto& b) { return a.height == b.height && a.txid == b.txid; }),
                  history.end());
    std::optional<ScriptHistoryCursor> start_after;
    if (start_after_height.has_value() && start_after_txid.has_value()) {
      start_after = ScriptHistoryCursor{*start_after_height, *start_after_txid};  // NOLINT(bugprone-unchecked-optional-access): checked on the line above
    }
    return make_result(id, paged_history_json(history, limit, from_height, start_after));
  }

  if (*method == "get_history_page_detailed") {
    auto sh_hex = field_string(params, "scripthash_hex");
    if (!sh_hex) return make_error(id, -32602, "missing scripthash_hex");
    auto sh = parse_hex32(*sh_hex);
    if (!sh) return make_error(id, -32602, "bad scripthash");
    const auto limit = field_u64(params, "limit").value_or(kDefaultPageLimit);
    if (limit == 0 || limit > kMaxPageLimit) return make_error(id, -32602, "bad limit");
    const auto start_after_obj = field_object(params, "start_after");
    auto start_after_height = field_u64(start_after_obj, "height");
    auto start_after_txid_hex = field_string(start_after_obj, "txid");
    std::optional<Hash32> start_after_txid;
    if (start_after_txid_hex.has_value()) {
      start_after_txid = parse_hex32(*start_after_txid_hex);
      if (!start_after_txid.has_value()) return make_error(id, -32602, "bad start_after.txid");
    }
    if (start_after_height.has_value() != start_after_txid.has_value()) {
      return make_error(id, -32602, "start_after requires height and txid");
    }

    const auto history = view->get_script_history(*sh);
    std::optional<ScriptHistoryCursor> start_after;
    if (start_after_height.has_value() && start_after_txid.has_value()) {
      start_after = ScriptHistoryCursor{*start_after_height, *start_after_txid};
    }
    return make_result(id, paged_detailed_history_json(*view, *sh, history, limit, start_after));
  }

  if (*method == "get_upgrades") {
    // Signaled activation (SIGNALED_ACTIVATION §3.2-3.3): the UPG: records at the finalized tip.
    const auto tip = view->get_tip();
    const std::uint64_t next_height = tip ? tip->height + 1 : 1;
    const auto records = view->load_upgrade_records();
    const auto known = consensus::known_upgrades(cfg_.network);
    // Same rule as lock-in (consensus::upgrade_lock_in_inputs), at the next height.
    consensus::ValidatorRegistry registry;
    for (const auto& [pub, info] : view->load_validators()) registry.upsert(pub, info);
    std::set<PubKey32> active_operators;
    for (const auto& [pub, info] : registry.all()) {
      if (registry.is_active_for_height(pub, next_height)) active_operators.insert(consensus::canonical_operator_id(pub, info));
    }
    const auto state_name = [](consensus::UpgradeState s) {
      switch (s) {
        case consensus::UpgradeState::Defined: return "defined";
        case consensus::UpgradeState::Signaling: return "signaling";
        case consensus::UpgradeState::LockedIn: return "locked_in";
        case consensus::UpgradeState::Active: return "active";
        case consensus::UpgradeState::Failed: return "failed";
      }
      return "unknown";
    };
    std::ostringstream oss;
    oss << "{\"next_height\":" << next_height << ",\"active_operators\":" << active_operators.size()
        << ",\"operator_threshold\":" << consensus::upgrade_operator_threshold(active_operators.size())
        << ",\"window_blocks\":" << cfg_.network.upgrade_signal_window_blocks
        << ",\"max_open_signals_per_operator\":" << consensus::kMaxOpenUpgradeSignalsPerOperator << ",\"upgrades\":[";
    bool first = true;
    for (const auto& [uid, rec] : records) {
      std::size_t signalers = 0;
      for (const auto& op : rec.signalers) signalers += active_operators.count(op);
      const bool is_known =
          std::any_of(known.begin(), known.end(), [&](const consensus::UpgradeDef& d) { return d.id == uid; });
      oss << (first ? "" : ",") << "{\"id\":\"" << hex_encode32(uid) << "\",\"state\":\"" << state_name(rec.state)
          << "\",\"first_signal_height\":" << rec.first_signal_height
          << ",\"window_end_height\":" << rec.first_signal_height + cfg_.network.upgrade_signal_window_blocks
          << ",\"lock_in_height\":" << rec.lock_in_height << ",\"activation_height\":" << rec.activation_height
          << ",\"signalers\":" << signalers << ",\"known_by_server\":" << (is_known ? "true" : "false") << "}";
      first = false;
    }
    oss << "]}";
    return make_result(id, oss.str());
  }

  if (*method == "get_committee") {
    auto h = field_u64(params, "height");
    if (!h) return make_error(id, -32602, "missing height");
    const bool verbose = field_bool(params, "verbose").value_or(false);
    const auto epoch_start = consensus::committee_epoch_start(*h, cfg_.network.committee_epoch_blocks);
    const auto checkpoint = view->get_finalized_committee_checkpoint(epoch_start);
    std::optional<std::vector<PubKey32>> committee;
    if (checkpoint.has_value() && !checkpoint->ordered_members.empty()) {
      committee = checkpoint->ordered_members;
    } else {
      committee = committee_for_height(*h);
    }
    if (!committee.has_value()) return make_error(id, -32001, "height unavailable");
    if (!verbose) {
      std::ostringstream oss;
      oss << "[";
      for (size_t i = 0; i < committee->size(); ++i) {
        if (i) oss << ",";
        oss << "\"" << hex_encode(Bytes((*committee)[i].begin(), (*committee)[i].end())) << "\"";
      }
      oss << "]";
      return make_result(id, oss.str());
    }

    const auto& econ = active_economics_policy(cfg_.network, epoch_start);
    const auto ticket_pow = compute_ticket_pow_status_view(*view, cfg_.network, *h);
    const auto validators = view->load_validators();
    std::ostringstream oss;
    oss << "{\"height\":" << *h << ",\"epoch_start_height\":" << epoch_start
        << ",\"checkpoint_derivation_mode\":";
    if (checkpoint.has_value()) {
      oss << "\"" << (checkpoint->derivation_mode == storage::FinalizedCommitteeDerivationMode::NORMAL ? "normal" : "fallback")
          << "\"";
    } else {
      oss << "null";
    }
    oss << ",\"availability_eligible_operator_count\":";
    if (checkpoint.has_value()) oss << checkpoint->availability_eligible_operator_count;
    else oss << "null";
    oss << ",\"availability_min_eligible_operators\":";
    if (checkpoint.has_value()) oss << checkpoint->availability_min_eligible_operators;
    else oss << "null";
    oss << ",\"adaptive_target_committee_size\":";
    if (checkpoint.has_value()) oss << checkpoint->adaptive_target_committee_size;
    else oss << "null";
    oss << ",\"adaptive_min_eligible\":";
    if (checkpoint.has_value()) oss << checkpoint->adaptive_min_eligible;
    else oss << "null";
    oss << ",\"adaptive_min_bond\":";
    if (checkpoint.has_value()) oss << checkpoint->adaptive_min_bond;
    else oss << "null";
    oss << ",\"qualified_depth\":";
    if (checkpoint.has_value()) oss << checkpoint->qualified_depth;
    else oss << "null";
    oss << ",\"slack\":";
    if (checkpoint.has_value()) {
      oss << (static_cast<std::int64_t>(checkpoint->qualified_depth) -
              static_cast<std::int64_t>(checkpoint->adaptive_min_eligible));
    } else {
      oss << "null";
    }
    oss << ",\"target_expand_streak\":";
    if (checkpoint.has_value()) oss << checkpoint->target_expand_streak;
    else oss << "null";
    oss << ",\"target_contract_streak\":";
    if (checkpoint.has_value()) oss << checkpoint->target_contract_streak;
    else oss << "null";
    oss << ",\"checkpoint_fallback_reason\":";
    if (checkpoint.has_value()) {
      switch (checkpoint->fallback_reason) {
        case storage::FinalizedCommitteeFallbackReason::NONE:
          oss << "\"none\"";
          break;
        case storage::FinalizedCommitteeFallbackReason::INSUFFICIENT_ELIGIBLE_OPERATORS:
          oss << "\"insufficient_eligible_operators\"";
          break;
        case storage::FinalizedCommitteeFallbackReason::HYSTERESIS_RECOVERY_PENDING:
          oss << "\"hysteresis_recovery_pending\"";
          break;
        case storage::FinalizedCommitteeFallbackReason::EMERGENCY_PRIOR_COMMITTEE:
          oss << "\"emergency_prior_committee\"";
          break;
        default:
          oss << "\"unknown\"";
          break;
      }
    } else {
      oss << "null";
    }
    oss << ",\"fallback_sticky\":";
    if (checkpoint.has_value()) {
      oss << (checkpoint->fallback_reason == storage::FinalizedCommitteeFallbackReason::HYSTERESIS_RECOVERY_PENDING
                  ? "true"
                  : "false");
    } else {
      oss << "null";
    }
    oss << ",\"committee_bls_key_root\":";
    if (checkpoint.has_value() && checkpoint->ordered_bls_keys.size() == checkpoint->ordered_members.size()) {
      const auto root = consensus::committee_bls_key_root(checkpoint->ordered_bls_keys);
      oss << "\"" << hex_encode(Bytes(root.begin(), root.end())) << "\"";
    } else {
      oss << "null";
    }
    oss
        << ",\"ticket_pow\":" << ticket_pow_status_json(ticket_pow)
        << ",\"members\":[";
    for (size_t i = 0; i < committee->size(); ++i) {
      if (i) oss << ",";
      const auto& representative_pubkey = (*committee)[i];
      std::optional<PubKey32> operator_id;
      std::optional<std::uint64_t> base_weight;
      std::optional<std::uint32_t> ticket_bonus_bps;
      std::optional<std::uint64_t> final_weight;
      std::optional<Hash32> ticket_hash;
      std::optional<std::uint64_t> ticket_nonce;
      std::optional<crypto::BlsPublicKey> bls_pubkey;
      if (checkpoint.has_value()) {
        if (i < checkpoint->ordered_operator_ids.size()) operator_id = checkpoint->ordered_operator_ids[i];
        if (i < checkpoint->ordered_base_weights.size()) base_weight = checkpoint->ordered_base_weights[i];
        if (i < checkpoint->ordered_ticket_bonus_bps.size()) ticket_bonus_bps = checkpoint->ordered_ticket_bonus_bps[i];
        if (i < checkpoint->ordered_final_weights.size()) final_weight = checkpoint->ordered_final_weights[i];
        if (i < checkpoint->ordered_ticket_hashes.size()) ticket_hash = checkpoint->ordered_ticket_hashes[i];
        if (i < checkpoint->ordered_ticket_nonces.size()) ticket_nonce = checkpoint->ordered_ticket_nonces[i];
        if (i < checkpoint->ordered_bls_keys.size()) bls_pubkey = checkpoint->ordered_bls_keys[i];
      }
      if (!operator_id.has_value()) {
        auto it = validators.find(representative_pubkey);
        if (it != validators.end()) {
          operator_id = it->second.operator_id == PubKey32{} ? representative_pubkey : it->second.operator_id;
        }
      }
      if (!ticket_bonus_bps.has_value() && ticket_hash.has_value()) {
        consensus::EpochTicket ticket;
        ticket.work_hash = *ticket_hash;
        ticket_bonus_bps = consensus::ticket_pow_bonus_bps(ticket, ticket_pow.difficulty, econ.ticket_bonus_cap_bps);
      }
      oss << "{\"operator_id\":";
      if (operator_id.has_value()) oss << "\"" << hex_encode(Bytes(operator_id->begin(), operator_id->end())) << "\"";
      else oss << "null";
      oss << ",\"representative_pubkey\":\""
          << hex_encode(Bytes(representative_pubkey.begin(), representative_pubkey.end())) << "\""
          << ",\"base_weight\":";
      if (base_weight.has_value()) oss << *base_weight;
      else oss << "null";
      oss << ",\"ticket_bonus_bps\":";
      if (ticket_bonus_bps.has_value()) oss << *ticket_bonus_bps;
      else oss << "null";
      oss << ",\"final_weight\":";
      if (final_weight.has_value()) oss << *final_weight;
      else oss << "null";
      oss << ",\"ticket_hash\":";
      if (ticket_hash.has_value()) oss << "\"" << hex_encode(Bytes(ticket_hash->begin(), ticket_hash->end())) << "\"";
      else oss << "null";
      oss << ",\"ticket_nonce\":";
      if (ticket_nonce.has_value()) oss << *ticket_nonce;
      else oss << "null";
      oss << ",\"bls_pubkey\":";
      if (bls_pubkey.has_value()) oss << "\"" << hex_encode(Bytes(bls_pubkey->begin(), bls_pubkey->end())) << "\"";
      else oss << "null";
      oss << "}";
    }
    oss << "],\"finalized_only\":true}";
    return make_result(id, oss.str());
  }

  if (*method == "get_roots") {
    auto h = field_u64(params, "height");
    if (!h) return make_error(id, -32602, "missing height");
    auto ur = db_.get(storage::key_root_index("UTXO", *h));
    auto vr = db_.get(storage::key_root_index("VAL", *h));
    if (!ur.has_value() || ur->size() != 32 || !vr.has_value() || vr->size() != 32) {
      return make_error(id, -32001, "roots unavailable");
    }
    Hash32 u{};
    Hash32 v{};
    std::copy(ur->begin(), ur->end(), u.begin());
    std::copy(vr->begin(), vr->end(), v.begin());
    std::ostringstream oss;
    oss << "{\"height\":" << *h << ",\"utxo_root\":\"" << hex_encode32(u) << "\",\"validators_root\":\"" << hex_encode32(v)
        << "\"}";
    return make_result(id, oss.str());
  }

  if (*method == "get_utxo_proof") {
    auto txid_hex = field_string(params, "txid");
    auto vout = field_u64(params, "vout");
    if (!txid_hex || !vout) return make_error(id, -32602, "missing txid/vout");
    auto txid = parse_hex32(*txid_hex);
    if (!txid) return make_error(id, -32602, "bad txid");
    auto tip = db_.get_tip();
    if (!tip.has_value()) return make_error(id, -32000, "tip unavailable");
    std::uint64_t h = tip->height;
    if (auto hopt = field_u64(params, "height"); hopt.has_value()) {
      h = *hopt;
      if (h != tip->height) return make_error(id, -32602, "proofs only supported at finalized tip");
    }

    const OutPoint op{*txid, static_cast<std::uint32_t>(*vout)};
    const Hash32 key = consensus::utxo_commitment_key(op);
    crypto::SparseMerkleTree tree(db_, "utxo");
    const auto value = tree.get_value(key);
    auto ur = db_.get(storage::key_root_index("UTXO", h));
    if (!ur.has_value() || ur->size() != 32) return make_error(id, -32001, "utxo_root unavailable");
    Hash32 root{};
    std::copy(ur->begin(), ur->end(), root.begin());
    const auto proof_opt = utxo_proof_at(h, root, key);
    if (!proof_opt.has_value()) return make_error(id, -32001, "utxo proof unavailable");
    const auto& proof = *proof_opt;

    std::ostringstream oss;
    oss << "{\"proof_format\":\"smt_v0\",\"height\":" << h << ",\"key_hex\":\"" << hex_encode32(key)
        << "\",\"root_hex\":\"" << hex_encode32(root) << "\",\"utxo_root\":\"" << hex_encode32(root) << "\",";
    if (value.has_value()) oss << "\"value_hex\":\"" << hex_encode(*value) << "\",";
    else oss << "\"value_hex\":null,";
    oss << "\"siblings_hex\":[";
    for (size_t i = 0; i < proof.siblings.size(); ++i) {
      if (i) oss << ",";
      oss << "\"" << hex_encode32(proof.siblings[i]) << "\"";
    }
    oss << "],\"siblings\":[";
    for (size_t i = 0; i < proof.siblings.size(); ++i) {
      if (i) oss << ",";
      oss << "\"" << hex_encode32(proof.siblings[i]) << "\"";
    }
    oss << "]}";
    return make_result(id, oss.str());
  }

  // Light-client proofs (consensus/light_client.hpp): each handoff proves the next epoch's committee
  // from the previous one's, starting after `from_epoch_start`, so a client walks them in order.
  // Public lightservers this node learned from the network, as signed announcements: clients verify
  // each signature and that the server at the URL reports the announced endpoint_pubkey.
  if (*method == "get_lightserver_endpoints") {
    std::ostringstream oss;
    oss << "{\"endpoints\":[";
    std::size_t count = 0;
    for (const auto& [_, bytes] : db_.scan_prefix(storage::key_lightserver_endpoint_prefix())) {
      const auto a = p2p::de_endpoint_announcement(bytes);
      if (!a || !p2p::valid_endpoint_url(a->url, true)) continue;
      if (count++) oss << ",";
      oss << "{\"pubkey\":\"" << hex_encode(Bytes(a->pubkey.begin(), a->pubkey.end())) << "\",\"url\":\"" << a->url
          << "\",\"issued_unix\":" << a->issued_unix << ",\"signature\":\""
          << hex_encode(Bytes(a->signature.begin(), a->signature.end())) << "\"}";
      if (count >= p2p::kEndpointTableCapacity) break;
    }
    oss << "]}";
    return make_result(id, oss.str());
  }

  if (*method == "get_committee_handoffs") {
    const auto from = field_u64(params, "from_epoch_start");
    if (!from || *from == 0) return make_error(id, -32602, "missing from_epoch_start");
    const std::uint64_t epoch_blocks = std::max<std::uint64_t>(1, cfg_.network.committee_epoch_blocks);
    if (consensus::committee_epoch_start(*from, epoch_blocks) != *from) {
      return make_error(id, -32602, "from_epoch_start is not an epoch start");
    }
    const std::uint64_t limit = std::clamp<std::uint64_t>(field_u64(params, "limit").value_or(32), 1, 64);
    std::ostringstream oss;
    oss << "{\"epoch_blocks\":" << epoch_blocks << ",\"handoffs\":[";
    std::uint64_t count = 0;
    for (std::uint64_t next = *from + epoch_blocks; count < limit; next += epoch_blocks, ++count) {
      const auto bytes = db_.get_committee_handoff(next);
      if (!bytes.has_value()) break;
      if (count) oss << ",";
      oss << "{\"next_epoch_start\":" << next << ",\"handoff_hex\":\"" << hex_encode(*bytes) << "\"}";
    }
    oss << "]}";
    return make_result(id, oss.str());
  }

  // UTXO membership proofs at one finalized height, with that height's transition and certificate,
  // so a light client can check them against the signed next_state_root in a single round trip.
  if (*method == "get_utxo_proofs") {
    const auto* outpoints_value = params ? params->get("outpoints") : nullptr;
    if (!outpoints_value || !outpoints_value->is_array()) return make_error(id, -32602, "missing outpoints");
    if (outpoints_value->array_value.size() > 256) return make_error(id, -32602, "too many outpoints");
    std::vector<OutPoint> outpoints;
    for (const auto& item : outpoints_value->array_value) {
      const auto txid = parse_hex32(field_string(&item, "txid").value_or(""));
      const auto vout = field_u64(&item, "vout");
      if (!txid || !vout || *vout > std::numeric_limits<std::uint32_t>::max()) {
        return make_error(id, -32602, "bad outpoint");
      }
      outpoints.push_back(OutPoint{*txid, static_cast<std::uint32_t>(*vout)});
    }
    const auto tip = db_.get_tip();
    if (!tip.has_value() || tip->height == 0) return make_error(id, -32000, "tip unavailable");
    const auto transition_id = db_.get_frontier_transition_by_height(tip->height);
    const auto transition_bytes = transition_id ? db_.get_frontier_transition(*transition_id) : std::nullopt;
    const auto transition = transition_bytes ? FrontierTransition::parse(*transition_bytes) : std::nullopt;
    const auto cert = db_.get_finality_certificate_by_height(tip->height);
    if (!transition_bytes || !transition || !cert) return make_error(id, -32001, "tip proof unavailable");
    const std::uint64_t tip_height = tip->height;
    const auto ur = db_.get(storage::key_root_index("UTXO", tip_height));
    if (!ur.has_value() || ur->size() != 32) return make_error(id, -32001, "utxo_root unavailable");
    Hash32 root{};
    std::copy(ur->begin(), ur->end(), root.begin());
    if (root != transition->next_state_root) return make_error(id, -32003, "utxo_root does not match the tip");
    crypto::SparseMerkleTree tree(db_, "utxo");
    std::ostringstream oss;
    oss << "{\"height\":" << tip_height << ",\"transition_hex\":\"" << hex_encode(*transition_bytes)
        << "\",\"certificate_hex\":\"" << hex_encode(cert->serialize()) << "\",\"proofs\":[";
    for (std::size_t i = 0; i < outpoints.size(); ++i) {
      const Hash32 key = consensus::utxo_commitment_key(outpoints[i]);
      const auto proof = utxo_proof_at(tip_height, root, key);
      if (!proof.has_value()) return make_error(id, -32001, "utxo proof unavailable");
      const auto value = tree.get_value(key);
      // The leaf rows can be newer than the tip read above; never hand out a proof that does not verify.
      if (!crypto::SparseMerkleTree::verify_proof(root, key, value, *proof)) {
        return make_error(id, -32005, "state advanced during the request; retry");
      }
      if (i) oss << ",";
      oss << "{\"txid\":\"" << hex_encode32(outpoints[i].txid) << "\",\"vout\":" << outpoints[i].index
          << ",\"value_hex\":" << (value ? "\"" + hex_encode(*value) + "\"" : std::string("null"))
          << ",\"proof_hex\":\"" << hex_encode(crypto::SparseMerkleTree::encode_compact_proof(*proof)) << "\"}";
    }
    oss << "]}";
    return make_result(id, oss.str());
  }

  if (*method == "get_validator_proof") {
    auto pub_hex = field_string(params, "pubkey_hex");
    if (!pub_hex) return make_error(id, -32602, "missing pubkey_hex");
    auto pub = parse_pubkey32(*pub_hex);
    if (!pub) return make_error(id, -32602, "bad pubkey");
    auto tip = db_.get_tip();
    if (!tip.has_value()) return make_error(id, -32000, "tip unavailable");
    std::uint64_t h = tip->height;
    if (auto hopt = field_u64(params, "height"); hopt.has_value()) {
      h = *hopt;
      if (h != tip->height) return make_error(id, -32602, "proofs only supported at finalized tip");
    }

    const Hash32 key = consensus::validator_commitment_key(*pub);
    crypto::SparseMerkleTree tree(db_, "validators");
    const auto value = tree.get_value(key);
    const auto proof = tree.get_proof(key);
    auto vr = db_.get(storage::key_root_index("VAL", h));
    if (!vr.has_value() || vr->size() != 32) return make_error(id, -32001, "validators_root unavailable");
    Hash32 root{};
    std::copy(vr->begin(), vr->end(), root.begin());

    std::ostringstream oss;
    oss << "{\"proof_format\":\"smt_v0\",\"height\":" << h << ",\"key_hex\":\"" << hex_encode32(key)
        << "\",\"root_hex\":\"" << hex_encode32(root) << "\",\"validators_root\":\"" << hex_encode32(root) << "\",";
    if (value.has_value()) oss << "\"value_hex\":\"" << hex_encode(*value) << "\",";
    else oss << "\"value_hex\":null,";
    oss << "\"siblings_hex\":[";
    for (size_t i = 0; i < proof.siblings.size(); ++i) {
      if (i) oss << ",";
      oss << "\"" << hex_encode32(proof.siblings[i]) << "\"";
    }
    oss << "],\"siblings\":[";
    for (size_t i = 0; i < proof.siblings.size(); ++i) {
      if (i) oss << ",";
      oss << "\"" << hex_encode32(proof.siblings[i]) << "\"";
    }
    oss << "]}";
    return make_result(id, oss.str());
  }

  if (*method == "broadcast_tx") {
    auto tx_hex = field_string(params, "tx_hex");
    if (!tx_hex) return make_error(id, -32602, "missing tx_hex");
    auto tx_bytes = hex_decode(*tx_hex);
    if (!tx_bytes) {
      return make_result(id, broadcast_result_json(false, "", "rejected", "", std::string("tx_invalid"),
                                                   std::string("bad tx hex"), false, "none", false, std::nullopt));
    }
    auto tx = parse_any_tx(*tx_bytes);
    if (!tx.has_value()) {
      // A TxTimed: its admission needs the committee keys and the SWE proof check, which the node's
      // timed intake (consensus::check_timed_inclusion) does; relay it and report the node's verdict.
      if (const auto timed = TxTimed::parse(*tx_bytes); timed.has_value()) {
        const std::string timed_txid_hex = hex_encode32(timed->txid());
        if (view->get_tx_index(timed->txid()).has_value()) {
          return make_result(id, broadcast_result_json(false, timed_txid_hex, "rejected", "", std::string("tx_duplicate"),
                                                       std::string("This transaction is already finalized."), false,
                                                       "none", false, std::nullopt));
        }
        const auto relay = relay_tx_to_peer(*tx_bytes);
        if (relay.outcome != TxRelayResult::Outcome::Accepted) {
          const std::string code = relay.outcome == TxRelayResult::Outcome::Unavailable
                                       ? std::string("relay_unavailable")
                                       : node_reject_error_code(relay.detail);
          return make_result(id, broadcast_result_json(false, timed_txid_hex, "rejected", "", code, relay.detail,
                                                       retry_class_for_error_code(code) != "none",
                                                       retry_class_for_error_code(code), false, std::nullopt));
        }
        return make_result(id, broadcast_result_json(true, timed_txid_hex, "accepted_for_relay", "accepted_for_relay",
                                                     std::nullopt, std::nullopt, false, "none", false, std::nullopt));
      }
      return make_result(id, broadcast_result_json(false, "", "rejected", "", std::string("tx_invalid"),
                                                   std::string("tx parse failed"), false, "none", false, std::nullopt));
    }
    const Hash32 txid = txid_any(*tx);
    const std::string txid_hex = hex_encode32(txid);
    if (view->get_tx_index(txid).has_value()) {
      return make_result(id, broadcast_result_json(
                                 false, txid_hex, "rejected", "", std::string("tx_duplicate"),
                                 std::string("This transaction is already finalized or was previously submitted."),
                                 false, "none", false, std::nullopt));
    }
    const auto utxos = spent_utxos_for(*view, *tx);  // confidential outputs included
    const auto validators = view->load_validators();
    consensus::ValidatorRegistry vr;
    for (const auto& [pub, info] : validators) vr.upsert(pub, info);
    auto tip = view->get_tip();
    const auto runtime = view->get_node_runtime_status_snapshot();
    const std::uint64_t next_height = tip ? (tip->height + 1) : 1;
    const auto epoch_start_for_broadcast =
        consensus::committee_epoch_start(std::max<std::uint64_t>(1, next_height), cfg_.network.committee_epoch_blocks);
    std::uint64_t broadcast_min_bond = cfg_.network.validator_bond_min_amount;
    if (auto cp = view->get_finalized_committee_checkpoint(epoch_start_for_broadcast);
        cp.has_value() && cp->adaptive_min_bond != 0) {
      broadcast_min_bond = cp->adaptive_min_bond;
    }
    const std::uint64_t broadcast_max_bond =
        std::max<std::uint64_t>(cfg_.network.validator_bond_max_amount, broadcast_min_bond);
    const auto upgrade_records = view->load_upgrade_records();
    ConfidentialPolicy confidential_policy{};
    SpecialValidationContext ctx{
        .network = &cfg_.network,
        .chain_id = &chain_id_,
        .validators = &vr,
        .current_height = next_height,
        .enforce_variable_bond_range = true,
        .min_bond_amount = broadcast_min_bond,
        .max_bond_amount = broadcast_max_bond,
        .is_committee_member =
            [this](const PubKey32& pk, std::uint64_t h, std::uint32_t /*round*/) {
              auto committee = committee_for_height(h);
              if (!committee.has_value()) return false;
              return std::find(committee->begin(), committee->end(), pk) != committee->end();
            },
        .finalized_hash_at_height = [view](std::uint64_t anchor_height) -> std::optional<Hash32> {
          if (anchor_height == 0) return zero_hash();
          return view->get_height_hash(anchor_height);
        },
        .confidential_policy = &confidential_policy,
        .upgrade_signal_admission =
            [&, next_height](const PubKey32& validator, const Hash32& upgrade_id) {
              return consensus::upgrade_signal_admission_error(upgrade_records, vr, next_height, validator, upgrade_id);
            },
    };
    auto vrx = validate_any_tx(*tx, 1, utxos, &ctx);
    if (!vrx.ok) {
      const auto code = validation_error_code(vrx.error);
      const bool retryable = code == "tx_missing_or_unconfirmed_input";
      return make_result(id, broadcast_result_json(false, txid_hex, "rejected", "", code,
                                                   validation_error_message(vrx.error), retryable,
                                                   retry_class_for_error_code(code), false, std::nullopt));
    }
    const bool upgrade_signal = is_upgrade_signal_tx(*tx);  // fee-free by design (SIGNALED_ACTIVATION §3.2)
    if (!upgrade_signal && runtime.has_value() && runtime->min_relay_fee != 0 && vrx.cost.fee < runtime->min_relay_fee) {
      return make_result(id, broadcast_result_json(false, txid_hex, "rejected", "",
                                                   std::string("tx_fee_below_min_relay"),
                                                   std::string("Transaction fee is below the current minimum relay fee."),
                                                   true, retry_class_for_error_code("tx_fee_below_min_relay"),
                                                   false, std::nullopt));
    }
    if (!upgrade_signal && runtime.has_value() && runtime->mempool_full &&
        runtime->min_fee_rate_to_enter_when_full_milliunits_per_byte.has_value() &&
        fee_rate_below_threshold(vrx.cost.fee, tx_bytes->size(),
                                 *runtime->min_fee_rate_to_enter_when_full_milliunits_per_byte)) {
      return make_result(id, broadcast_result_json(
                                 false, txid_hex, "rejected", "", std::string("mempool_full_not_good_enough"),
                                 std::string("Network is busy. Transaction fee rate is too low for current mempool pressure."),
                                 true, retry_class_for_error_code("mempool_full_not_good_enough"), true,
                                 runtime->min_fee_rate_to_enter_when_full_milliunits_per_byte));
    }
    if (const auto relay = relay_tx_to_peer(*tx_bytes); relay.outcome != TxRelayResult::Outcome::Accepted) {
      // Rejected: the node's mempool refused it (its state can differ from this view, e.g. while
      // it syncs). Unavailable: no verdict, so the transaction may or may not be in the mempool.
      const std::string code = relay.outcome == TxRelayResult::Outcome::Unavailable
                                   ? std::string("relay_unavailable")
                                   : node_reject_error_code(relay.detail);
      return make_result(id, broadcast_result_json(false, txid_hex, "rejected", "", code, relay.detail,
                                                   retry_class_for_error_code(code) != "none",
                                                   retry_class_for_error_code(code), false,
                                                   runtime.has_value() ? runtime->min_fee_rate_to_enter_when_full_milliunits_per_byte
                                                                       : std::nullopt));
    }
    return make_result(id, broadcast_result_json(true, txid_hex, "accepted_for_relay", "accepted_for_relay",
                                                 std::nullopt, std::nullopt, false, "none", false,
                                                 runtime.has_value() ? runtime->min_fee_rate_to_enter_when_full_milliunits_per_byte
                                                                     : std::nullopt));
  }

  return make_error(id, -32601, "method not found");
}

std::optional<Config> parse_args(int argc, char** argv) {
  Config cfg;
  // --testnet picks the network before anything defaults from it (ports, data directory).
  const bool testnet = std::any_of(argv + 1, argv + argc, [](const char* a) { return std::string_view(a) == "--testnet"; });
  cfg.network = testnet ? testnet_network() : mainnet_network();
  cfg.db_path = default_db_dir_for_network(cfg.network.name);
  cfg.port = cfg.network.lightserver_default_port;
  cfg.tx_relay_port = cfg.network.p2p_default_port;
  cfg.admin_socket_path = default_admin_socket_path(cfg.network.name);
  cfg.max_committee = cfg.network.max_committee;
  bool db_explicit = false;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    auto next = [&]() -> std::optional<std::string> {
      if (i + 1 >= argc) return std::nullopt;
      return std::string(argv[++i]);
    };
    if (a == "--db") {
      auto v = next();
      if (!v) return std::nullopt;
      cfg.db_path = *v;
      db_explicit = true;
    } else if (a == "--bind") {
      auto v = next();
      if (!v) return std::nullopt;
      cfg.bind_ip = *v;
    } else if (a == "--port") {
      auto v = next();
      if (!v) return std::nullopt;
      cfg.port = static_cast<std::uint16_t>(std::stoul(*v));
    } else if (a == "--relay-host") {
      auto v = next();
      if (!v) return std::nullopt;
      cfg.tx_relay_host = *v;
    } else if (a == "--relay-port") {
      auto v = next();
      if (!v) return std::nullopt;
      cfg.tx_relay_port = static_cast<std::uint16_t>(std::stoul(*v));
    } else if (a == "--mainnet") {
      std::cerr << "--mainnet is the default; remove this flag\n";
      return std::nullopt;
    } else if (a == "--testnet") {
      // Handled before the loop.
    } else if (a == "--min-block-interval-ms") {
      // A local devnet's interval, passed by its node: the relay must show the node's rules fingerprint.
      auto v = next();
      if (!v) return std::nullopt;
      cfg.network.min_block_interval_ms = static_cast<std::uint32_t>(std::stoul(*v));
    } else if (a == "--max-committee") {
      auto v = next();
      if (!v) return std::nullopt;
      cfg.max_committee = static_cast<std::size_t>(std::stoull(*v));
    } else if (a == "--admin-socket") {
      auto v = next();
      if (!v || v->empty()) return std::nullopt;
      cfg.admin_socket_path = *v;
    } else if (a == "--no-admin-socket") {
      cfg.admin_socket_path.clear();
    } else if (a == "--rate-limit-loopback") {
      cfg.exempt_loopback_from_rate_limits = false;
    } else if (a == "--trusted-proxy") {
      auto v = next();
      if (!v) return std::nullopt;
      auto parsed = net::parse_ipv4_cidr_list(*v);
      if (!parsed.has_value()) return std::nullopt;
      cfg.trusted_proxies = std::move(*parsed);
    } else if (a == "--client-ip-header") {
      auto v = next();
      if (!v || !net::is_http_header_name(*v)) return std::nullopt;
      cfg.client_ip_header = *v;
    } else {
      return std::nullopt;
    }
  }
  if (!db_explicit) cfg.db_path = default_db_dir_for_network(cfg.network.name);
  return cfg;
}

}  // namespace finalis::lightserver
