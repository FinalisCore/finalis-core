// SPDX-License-Identifier: MIT

#include "mempool/mempool.hpp"

#include <algorithm>
#include <ctime>
#include <limits>

#include "codec/bytes.hpp"
#include "common/wide_arith.hpp"
#include "consensus/confidential_supply.hpp"
#include "utxo/validate.hpp"

namespace finalis::mempool {

namespace {

bool outpoint_exists(const UtxoView& view, const OutPoint& op) {
  return view.find(op) != view.end();
}

std::vector<OutPoint> input_outpoints(const AnyTx& tx) {
  return std::visit(
      [](const auto& value) {
        std::vector<OutPoint> out;
        out.reserve(value.inputs.size());
        for (const auto& in : value.inputs) out.push_back(OutPoint{in.prev_txid, in.prev_index});
        return out;
      },
      tx);
}

// (value, script) of every transparent output; v2 transparent outputs can carry special scripts too.
std::vector<std::pair<std::uint64_t, const Bytes*>> transparent_outputs(const AnyTx& tx) {
  std::vector<std::pair<std::uint64_t, const Bytes*>> out;
  if (const auto* v1 = std::get_if<Tx>(&tx)) {
    for (const auto& o : v1->outputs) out.push_back({o.value, &o.script_pubkey});
  } else {
    for (const auto& o : std::get<TxV2>(tx).outputs) {
      if (const auto* t = std::get_if<TransparentTxOutV2>(&o.body)) out.push_back({t->value, &t->script_pubkey});
    }
  }
  return out;
}

// Same admission PoW checks validate_any_tx applies at execution, so a tx dropped here is exactly one
// no block could include any more.
bool admission_pow_invalid(const AnyTx& tx, const SpecialValidationContext& ctx) {
  const auto outputs = transparent_outputs(tx);
  for (const auto& [value, script] : outputs) {
    OnboardingRegistrationScriptData onboarding_req{};
    if (parse_onboarding_registration_script(*script, &onboarding_req) &&
        !validate_onboarding_admission_pow(onboarding_req, ctx, nullptr)) {
      return true;
    }
    ValidatorJoinRequestScriptData join_req{};
    if (!parse_validator_join_request_script(*script, &join_req)) continue;
    for (const auto& [bond_value, bond_script] : outputs) {
      PubKey32 reg_pub{};
      if (!is_validator_register_script(*bond_script, &reg_pub) || reg_pub != join_req.validator_pubkey) continue;
      if (!validate_admission_pow(join_req, input_outpoints(tx), bond_value, ctx, nullptr)) return true;
      break;
    }
  }
  return false;
}

std::uint64_t effective_score_weight(const TxValidationCost& cost) {
  const auto base = std::max<std::uint64_t>(1, static_cast<std::uint64_t>(cost.serialized_size));
  return base + (cost.confidential_verify_weight * 4);
}

int compare_fee_rate(std::uint64_t fee_a, std::size_t size_a, std::uint64_t fee_b, std::size_t size_b) {
  return wide::compare_mul_u64(fee_a, static_cast<std::uint64_t>(size_b), fee_b, static_cast<std::uint64_t>(size_a));
}

int compare_entry_score(const MempoolEntry& a, const MempoolEntry& b) {
  if (const int fee_rate_cmp = compare_fee_rate(a.fee, a.score_weight, b.fee, b.score_weight); fee_rate_cmp != 0) {
    return fee_rate_cmp;
  }
  if (a.fee != b.fee) return a.fee > b.fee ? 1 : -1;
  if (a.txid < b.txid) return 1;
  if (a.txid > b.txid) return -1;
  return 0;
}

bool meets_full_replacement_margin(const MempoolEntry& incoming, const MempoolEntry& worst, std::uint32_t margin_bps) {
  return wide::compare_mul3_u64(incoming.fee, 10'000ULL, worst.score_weight,
                                worst.fee, 10'000ULL + static_cast<std::uint64_t>(margin_bps),
                                incoming.score_weight) >= 0;
}

// Shared across the fast pre-filter and the real eviction-comparison checks
// further down accept_tx -- both reject for the same underlying reason
// (incoming tx isn't good enough to justify evicting the pool's worst entry),
// so they must report it identically rather than risk drifting apart.

// Same bounds execute_frontier_slice applies to the turnstile.
bool pool_value_admits(std::uint64_t pool_value, wide::I128 delta) {
  return wide::fits_u64(wide::add(wide::i128_from_u64(pool_value), delta));
}

// Crypto-free fee estimate, used ONLY to decide whether accept_tx's expensive
// validate_any_tx() call is worth paying for when the pool is at capacity.
// Never a substitute for real validation -- std::nullopt means "can't tell
// cheaply," and the caller MUST fall through to validate_any_tx in that case,
// never treat nullopt as fee=0.
std::optional<std::uint64_t> fast_estimate_fee(const AnyTx& tx, const UtxoView& view) {
  return std::visit(
      [&](const auto& value) -> std::optional<std::uint64_t> {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, TxV2>) {
          return value.fee;  // plaintext field, no crypto involved
        } else {
          // Mirrors validate_tx's in_sum/out_sum arithmetic but skips every
          // script/signature check. Any ambiguity (missing utxo, confidential-
          // kind mismatch, overflow, in < out) bails to nullopt -- those cases
          // fail real validation anyway, so there's nothing to optimistically
          // assume here.
          std::uint64_t out_sum = 0;
          for (const auto& out : value.outputs) {
            if (out_sum > std::numeric_limits<std::uint64_t>::max() - out.value) return std::nullopt;
            out_sum += out.value;
          }
          std::uint64_t in_sum = 0;
          for (const auto& in : value.inputs) {
            const auto it = view.find(OutPoint{in.prev_txid, in.prev_index});
            if (it == view.end() || it->second.kind != UtxoOutputKind::Transparent) return std::nullopt;
            const auto& prev_out = std::get<UtxoTransparentData>(it->second.body).out;
            if (in_sum > std::numeric_limits<std::uint64_t>::max() - prev_out.value) return std::nullopt;
            in_sum += prev_out.value;
          }
          if (in_sum < out_sum) return std::nullopt;
          return in_sum - out_sum;
        }
      },
      tx);
}

}  // namespace

bool Mempool::EvictionKeyLess::operator()(const EvictionKey& a, const EvictionKey& b) const {
  if (const int fee_rate_cmp = compare_fee_rate(a.fee, a.score_weight, b.fee, b.score_weight); fee_rate_cmp != 0) {
    return fee_rate_cmp < 0;
  }
  if (a.fee != b.fee) return a.fee < b.fee;
  return a.txid > b.txid;
}

void Mempool::erase_entry(std::map<Hash32, TxMeta>::iterator it) {
  for (const auto& op : it->second.spent) {
    auto sit = spent_outpoints_.find(op);
    if (sit != spent_outpoints_.end() && sit->second == it->first) {
      spent_outpoints_.erase(sit);
    }
  }
  eviction_index_.erase(it->second.eviction_key);
  total_bytes_ -= it->second.entry.size_bytes;
  by_txid_.erase(it);
}

std::optional<Mempool::EvictionKey> Mempool::worst_entry_key() const {
  if (eviction_index_.empty()) return std::nullopt;
  return eviction_index_.begin()->first;
}

bool Mempool::accept_tx(const AnyTx& tx, const UtxoView& view, std::string* err, std::uint64_t min_fee,
                        std::uint64_t* accepted_fee) {
  const Bytes raw = serialize_any_tx(tx);
  if (raw.size() > kMaxTxBytes) {
    if (err) *err = "tx too large";
    return false;
  }

  const Hash32 txid = txid_any(tx);
  if (by_txid_.find(txid) != by_txid_.end()) {
    if (err) *err = "tx already exists";
    return false;
  }

  // v0: no unconfirmed parents. Every input must reference confirmed UTXO view.
  const auto spent_inputs = input_outpoints(tx);
  for (const auto& op : spent_inputs) {
    if (!outpoint_exists(view, op)) {
      if (err) *err = "input depends on unconfirmed or missing utxo";
      return false;
    }
    if (spent_outpoints_.find(op) != spent_outpoints_.end()) {
      if (err) *err = "double spend in mempool";
      return false;
    }
  }

  // Cheap capacity/fee-rate pre-filter, before paying for crypto verification.
  // Weight floor: raw.size() alone, ignoring confidential_verify_weight
  // (unknowable before validation). Real weight is always >= this, so this
  // fee-rate estimate can only be an OVERestimate of the true rate, never an
  // underestimate. That makes this a necessary-condition check, not a guess:
  // if the optimistic rate can't even beat worst_key under EvictionKeyLess,
  // the real (stricter, margin-inclusive) check further down this function
  // cannot possibly pass either -- so rejecting here can never reject a tx
  // that would truly have qualified; it only skips crypto work on ones that
  // were going to be rejected anyway.
  const bool pre_full_by_count = by_txid_.size() >= kMaxTxCount;
  const bool pre_full_by_bytes = total_bytes_ + raw.size() > kMaxPoolBytes;
  if (pre_full_by_count || pre_full_by_bytes) {
    if (const auto worst_key = worst_entry_key(); worst_key.has_value()) {
      if (const auto fast_fee = fast_estimate_fee(tx, view); fast_fee.has_value()) {
        const EvictionKey fast_key{*fast_fee, std::max<std::uint64_t>(1, raw.size()), txid};
        if (!EvictionKeyLess{}(*worst_key, fast_key)) {
          ++rejected_full_not_good_enough_;
          if (err) *err = kMempoolFullNotGoodEnough;
          return false;
        }
      }
    }
  }

  const auto vr = validate_any_tx(tx, 1, view, ctx_ ? &*ctx_ : nullptr);
  if (!vr.ok) {
    if (err) *err = "tx invalid: " + vr.error;
    return false;
  }
  // A fee-free upgrade signal (SIGNALED_ACTIVATION §3.2) is exempt from the relay fee and hashcash: only an
  // active validator key can make a valid one, at most one per (validator, upgrade) is pending, and it
  // leaves the pool at its expiry.
  const bool upgrade_signal = is_upgrade_signal_tx(tx);
  if (upgrade_signal) {
    UpgradeSignalScriptData incoming{};
    (void)parse_upgrade_signal_script(std::get<Tx>(tx).outputs[0].script_pubkey, &incoming);
    for (const auto& [other_txid, meta] : by_txid_) {
      if (!is_upgrade_signal_tx(meta.entry.tx)) continue;
      UpgradeSignalScriptData pending{};
      (void)parse_upgrade_signal_script(std::get<Tx>(meta.entry.tx).outputs[0].script_pubkey, &pending);
      if (pending.validator_pubkey == incoming.validator_pubkey && pending.upgrade_id == incoming.upgrade_id) {
        if (err) *err = "upgrade signal already pending";
        return false;
      }
    }
  } else if (vr.cost.fee < min_fee) {
    if (err) *err = "fee below min relay fee";
    return false;
  }

  // Turnstile pre-check: arithmetic on public values only, against the current committed P.
  std::optional<wide::I128> pool_delta;
  if (const auto* v2 = std::get_if<TxV2>(&tx)) {
    wide::I128 delta;
    if (!consensus::txv2_confidential_pool_delta(*v2, view, &delta) ||
        (confidential_pool_value_.has_value() && !pool_value_admits(*confidential_pool_value_, delta))) {
      if (err) *err = kMempoolConfidentialTurnstile;
      return false;
    }
    pool_delta = delta;
  }

  if (std::holds_alternative<Tx>(tx) && !upgrade_signal) {
    const auto& v1 = std::get<Tx>(tx);
    const auto required_bits = policy::required_hashcash_bits(hashcash_cfg_, v1, vr.cost.fee, by_txid_.size());
    if (required_bits != 0) {
      if (!v1.hashcash.has_value()) {
        if (err) *err = "hashcash stamp required";
        return false;
      }
      // CLEANSLATE: A hashcash timestamp is validated against finalized chain
      // time; accepting it before such a timestamp exists is non-deterministic.
      if (last_finalized_timestamp_ == 0) {
        if (err) *err = "no_finalized_timestamp_yet";
        return false;
      }
      if (!policy::verify_hashcash_stamp(v1, network_, *v1.hashcash, hashcash_cfg_, required_bits,
                                         last_finalized_timestamp_, err)) {
        return false;
      }
    } else if (v1.hashcash.has_value()) {
      if (last_finalized_timestamp_ == 0) {
        if (err) *err = "no_finalized_timestamp_yet";
        return false;
      }
      if (!policy::verify_hashcash_stamp(v1, network_, *v1.hashcash, hashcash_cfg_, 0,
                                         last_finalized_timestamp_, err)) {
        return false;
      }
    }
  }

  TxMeta meta;
  meta.entry = MempoolEntry{tx, txid, vr.cost.fee, raw.size(), effective_score_weight(vr.cost),
                            vr.cost.confidential_verify_weight};
  meta.eviction_key = EvictionKey{meta.entry.fee, meta.entry.score_weight, meta.entry.txid};
  meta.spent = spent_inputs;
  meta.confidential_pool_delta = pool_delta;
  for (const auto& op : meta.spent) spent_outpoints_[op] = txid;

  const bool full_by_count = by_txid_.size() >= kMaxTxCount;
  const bool full_by_bytes = total_bytes_ + raw.size() > kMaxPoolBytes;
  if (full_by_count || full_by_bytes) {
    const auto worst_key = worst_entry_key();
    if (!worst_key.has_value()) {
      if (err) *err = full_by_count ? "mempool count limit reached" : "mempool bytes limit reached";
      for (const auto& op : meta.spent) spent_outpoints_.erase(op);
      return false;
    }
    auto worst_index_it = eviction_index_.find(*worst_key);
    if (worst_index_it == eviction_index_.end()) {
      if (err) *err = "mempool eviction index corrupted";
      for (const auto& op : meta.spent) spent_outpoints_.erase(op);
      return false;
    }
    auto worst_it = by_txid_.find(worst_index_it->second);
    if (worst_it == by_txid_.end()) {
      if (err) *err = "mempool entry missing for eviction key";
      for (const auto& op : meta.spent) spent_outpoints_.erase(op);
      return false;
    }
    if (!meets_full_replacement_margin(meta.entry, worst_it->second.entry, full_replacement_margin_bps_)) {
      ++rejected_full_not_good_enough_;
      if (err) *err = kMempoolFullNotGoodEnough;
      for (const auto& op : meta.spent) spent_outpoints_.erase(op);
      return false;
    }
    if (compare_entry_score(meta.entry, worst_it->second.entry) <= 0) {
      ++rejected_full_not_good_enough_;
      if (err) *err = kMempoolFullNotGoodEnough;
      for (const auto& op : meta.spent) spent_outpoints_.erase(op);
      return false;
    }
    if (total_bytes_ - worst_it->second.entry.size_bytes + raw.size() > kMaxPoolBytes) {
      if (err) *err = "mempool bytes limit reached";
      for (const auto& op : meta.spent) spent_outpoints_.erase(op);
      return false;
    }
    erase_entry(worst_it);
    ++evicted_for_better_incoming_;
  }

  total_bytes_ += raw.size();
  by_txid_[txid] = std::move(meta);
  eviction_index_[by_txid_[txid].eviction_key] = txid;
  if (accepted_fee) *accepted_fee = vr.cost.fee;
  return true;
}

void Mempool::on_finalized_block_timestamp(std::uint64_t ts) {
  // CLEANSLATE: Mempool policy derives time solely from finalized chain state.
  last_finalized_timestamp_ = ts;
}

void Mempool::remove_confirmed(const std::vector<Hash32>& txids) {
  std::set<Hash32> to_remove(txids.begin(), txids.end());

  for (auto it = by_txid_.begin(); it != by_txid_.end();) {
    bool remove = to_remove.find(it->first) != to_remove.end();
    if (!remove) {
      ++it;
      continue;
    }
    auto erase_it = it++;
    erase_entry(erase_it);
  }
}

std::size_t Mempool::set_confidential_pool_value(std::optional<std::uint64_t> pool_value) {
  if (pool_value == confidential_pool_value_) return 0;
  confidential_pool_value_ = pool_value;
  if (!pool_value.has_value()) return 0;
  std::size_t dropped = 0;
  for (auto it = by_txid_.begin(); it != by_txid_.end();) {
    const auto& delta = it->second.confidential_pool_delta;
    if (!delta.has_value() || pool_value_admits(*pool_value, *delta)) {
      ++it;
      continue;
    }
    auto erase_it = it++;
    erase_entry(erase_it);
    ++dropped;
  }
  return dropped;
}

void Mempool::set_validation_context(SpecialValidationContext ctx) {
  const bool height_advanced = !ctx_.has_value() || ctx.current_height > ctx_->current_height;
  ctx_ = std::move(ctx);
  if (height_advanced) {
    (void)prune_expired_admission_pow();
    (void)prune_stale_upgrade_signals();
  }
}

std::size_t Mempool::prune_stale_upgrade_signals() {
  if (!ctx_.has_value()) return 0;
  std::size_t dropped = 0;
  for (auto it = by_txid_.begin(); it != by_txid_.end();) {
    // Expired, or no longer admissible (already recorded, operator no longer active): it can never be included.
    if (!is_upgrade_signal_tx(it->second.entry.tx) || validate_any_tx(it->second.entry.tx, 1, UtxoView{}, &*ctx_).ok) {
      ++it;
      continue;
    }
    auto erase_it = it++;
    erase_entry(erase_it);
    ++dropped;
  }
  return dropped;
}

std::size_t Mempool::prune_expired_admission_pow() {
  if (!ctx_.has_value()) return 0;
  std::size_t dropped = 0;
  for (auto it = by_txid_.begin(); it != by_txid_.end();) {
    if (!admission_pow_invalid(it->second.entry.tx, *ctx_)) {
      ++it;
      continue;
    }
    auto erase_it = it++;
    erase_entry(erase_it);
    ++dropped;
  }
  return dropped;
}

void Mempool::prune_against_utxo(const UtxoView& view) {
  for (auto it = by_txid_.begin(); it != by_txid_.end();) {
    bool ok = true;
    for (const auto& op : input_outpoints(it->second.entry.tx)) {
      if (!outpoint_exists(view, op)) {
        ok = false;
        break;
      }
    }
    if (ok) {
      ++it;
      continue;
    }
    auto erase_it = it++;
    erase_entry(erase_it);
  }
}

std::size_t Mempool::size() const { return by_txid_.size(); }

std::size_t Mempool::total_bytes() const { return total_bytes_; }

bool Mempool::spends(const OutPoint& op) const { return spent_outpoints_.contains(op); }

bool Mempool::contains(const Hash32& txid) const { return by_txid_.find(txid) != by_txid_.end(); }

std::vector<MempoolEntry> Mempool::entries(std::size_t max) const {
  std::vector<MempoolEntry> out;
  out.reserve(std::min(max, by_txid_.size()));
  for (const auto& [_, meta] : by_txid_) {
    if (out.size() >= max) break;
    out.push_back(meta.entry);
  }
  return out;
}

MempoolPolicyStats Mempool::policy_stats() const {
  MempoolPolicyStats out;
  out.rejected_full_not_good_enough = rejected_full_not_good_enough_;
  out.evicted_for_better_incoming = evicted_for_better_incoming_;
  const bool full = by_txid_.size() >= kMaxTxCount || total_bytes_ >= kMaxPoolBytes;
  if (!full || by_txid_.empty()) return out;
  const auto worst_key = worst_entry_key();
  if (!worst_key.has_value() || worst_key->score_weight == 0) return out;
  out.min_fee_rate_to_enter_when_full =
      (static_cast<double>(worst_key->fee) * static_cast<double>(10'000 + full_replacement_margin_bps_)) /
      (static_cast<double>(10'000) * static_cast<double>(worst_key->score_weight));
  return out;
}

}  // namespace finalis::mempool
