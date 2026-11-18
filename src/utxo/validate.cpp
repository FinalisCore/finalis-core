// SPDX-License-Identifier: MIT

#include "utxo/validate.hpp"

#include <algorithm>
#include <set>
#include <type_traits>

#include "codec/bytes.hpp"
#include "common/chain_id.hpp"
#include "consensus/monetary.hpp"
#include "consensus/randomness.hpp"
#include "crypto/ed25519.hpp"
#include "crypto/hash.hpp"
#include "common/address.hpp"

namespace finalis {

namespace {

std::optional<Vote> read_vote_fixed(codec::ByteReader& r) {
  Vote v;
  auto h = r.u64le();
  auto round = r.u32le();
  auto bid = r.bytes_fixed<32>();
  auto pub = r.bytes_fixed<32>();
  auto sig = r.bytes_fixed<64>();
  if (!h || !round || !bid || !pub || !sig) return std::nullopt;
  v.height = *h;
  v.round = *round;
  v.frontier_transition_id = *bid;
  v.validator_pubkey = *pub;
  v.signature = *sig;
  return v;
}

Bytes chain_id_bytes(const ChainId& chain_id) {
  codec::ByteWriter w;
  w.bytes(Bytes{'F', 'I', 'N', 'A', 'L', 'I', 'S', '_', 'C', 'H', 'A', 'I', 'N', '_', 'I', 'D', '_', 'V', '1'});
  w.varbytes(Bytes(chain_id.network_name.begin(), chain_id.network_name.end()));
  w.u32le(chain_id.magic);
  w.varbytes(Bytes(chain_id.network_id_hex.begin(), chain_id.network_id_hex.end()));
  w.u32le(chain_id.protocol_version);
  w.varbytes(Bytes(chain_id.genesis_hash_hex.begin(), chain_id.genesis_hash_hex.end()));
  return w.take();
}

std::vector<OutPoint> tx_input_outpoints(const Tx& tx) {
  std::vector<OutPoint> out;
  out.reserve(tx.inputs.size());
  for (const auto& in : tx.inputs) out.push_back(OutPoint{in.prev_txid, in.prev_index});
  return out;
}

std::vector<OutPoint> txv2_input_outpoints(const TxV2& tx) {
  std::vector<OutPoint> out;
  out.reserve(tx.inputs.size());
  for (const auto& in : tx.inputs) out.push_back(OutPoint{in.prev_txid, in.prev_index});
  return out;
}

// The transparent outputs `tx` spends: validate_tx only looks up its own inputs, so this is
// equivalent to converting the whole set, without copying it per transaction.
UtxoSet legacy_transparent_view(const UtxoSetV2& utxos, const Tx& tx) {
  UtxoSet out;
  for (const auto& in : tx.inputs) {
    const OutPoint op{in.prev_txid, in.prev_index};
    const auto it = utxos.find(op);
    if (it == utxos.end() || it->second.kind != UtxoOutputKind::Transparent) continue;
    out.emplace(op, UtxoEntry{std::get<UtxoTransparentData>(it->second.body).out});
  }
  return out;
}

bool consume_verify_budget(std::size_t* remaining, std::size_t cost, std::string* err) {
  if (!remaining) return true;
  if (*remaining < cost) {
    if (err) *err = "tx verify budget exceeded";
    return false;
  }
  *remaining -= cost;
  return true;
}

struct ScriptAnnotatedOutput {
  std::uint32_t index{0};
  std::uint64_t value{0};
  Bytes script_pubkey;
};

bool validate_special_script_semantics(const std::vector<ScriptAnnotatedOutput>& outputs,
                                       const std::vector<OutPoint>& inputs,
                                       const SpecialValidationContext* ctx,
                                       std::size_t* verify_budget_remaining,
                                       std::string* error) {
  for (const auto& out : outputs) {
    if (!is_supported_base_layer_output_script(out.script_pubkey)) {
      if (error) *error = "unsupported script_pubkey";
      return false;
    }

    if (is_data_output_script(out.script_pubkey) && out.value != 0) {
      if (error) *error = "SCDATA01 output must have zero value";
      return false;
    }

    UpgradeSignalScriptData upgrade_signal{};
    if (parse_upgrade_signal_script(out.script_pubkey, &upgrade_signal)) {
      if (out.value != 0) {
        if (error) *error = "SCUPGSIG output must have zero value";
        return false;
      }
      if (ctx && ctx->timed_body) {
        if (error) *error = "SCUPGSIG not allowed in a timed body";
        return false;
      }
      if (!ctx || !ctx->network || !ctx->chain_id) {
        if (error) *error = "SCUPGSIG needs the chain domain";
        return false;
      }
      if (ctx->current_height < ctx->network->upgrade_signal_activation_height) {
        if (error) *error = "SCUPGSIG not active on this network yet";
        return false;
      }
      if (!inputs.empty() || outputs.size() != 1) {
        if (error) *error = "SCUPGSIG must be the only output of a tx without inputs";
        return false;
      }
      if (upgrade_signal.expiry_height < ctx->current_height) {
        if (error) *error = "upgrade signal expired";
        return false;
      }
      if (upgrade_signal.expiry_height - ctx->current_height > ctx->network->committee_epoch_blocks) {
        if (error) *error = "upgrade signal expiry too far ahead";
        return false;
      }
      std::string budget_error;
      if (!consume_verify_budget(verify_budget_remaining, 1, &budget_error)) {
        if (error) *error = budget_error;
        return false;
      }
      const auto domain = consensus_chain_domain(*ctx->network, *ctx->chain_id);
      if (!crypto::ed25519_verify(upgrade_signal_message(domain, upgrade_signal.upgrade_id, upgrade_signal.validator_pubkey,
                                                         upgrade_signal.expiry_height),
                                  upgrade_signal.sig, upgrade_signal.validator_pubkey)) {
        if (error) *error = "upgrade signal signature invalid";
        return false;
      }
      if (!ctx->upgrade_signal_admission) {
        if (error) *error = "upgrade signals not accepted here";
        return false;
      }
      if (const auto why = ctx->upgrade_signal_admission(upgrade_signal.validator_pubkey, upgrade_signal.upgrade_id);
          !why.empty()) {
        if (error) *error = "upgrade signal rejected: " + why;
        return false;
      }
      continue;
    }

    OnboardingRegistrationScriptData onboarding_req{};
    if (parse_onboarding_registration_script(out.script_pubkey, &onboarding_req)) {
      if (out.value != 0) {
        if (error) *error = "SCONBREG output must have zero value";
        return false;
      }
      std::string budget_error;
      if (!consume_verify_budget(verify_budget_remaining, 1 + kBlsPopVerifyCost, &budget_error)) {
        if (error) *error = budget_error;
        return false;
      }
      if (!crypto::ed25519_verify(onboarding_registration_pop_message(onboarding_req.validator_pubkey,
                                                                      onboarding_req.payout_pubkey,
                                                                      onboarding_req.bls_pubkey),
                                  onboarding_req.pop, onboarding_req.validator_pubkey)) {
        if (error) *error = "onboarding registration proof invalid";
        return false;
      }
      if (!crypto::bls_pop_verify(onboarding_req.bls_pubkey, onboarding_req.bls_pop)) {
        if (error) *error = "onboarding registration bls proof invalid";
        return false;
      }
      if (ctx && ctx->validators && ctx->validators->bls_key_owner(onboarding_req.bls_pubkey).has_value()) {
        if (error) *error = "bls key already registered";
        return false;
      }
      if (ctx && ctx->validators) {
        auto existing = ctx->validators->get(onboarding_req.validator_pubkey);
        if (existing.has_value()) {
          if (error) {
            *error = existing->status == consensus::ValidatorStatus::BANNED ? "validator banned"
                                                                             : "validator already registered";
          }
          return false;
        }
      }
      if (ctx && ctx->network && onboarding_admission_pow_enabled(*ctx->network) && !onboarding_req.has_admission_pow) {
        if (error) *error = "missing onboarding admission pow";
        return false;
      }
    }

    PubKey32 pub{};
    if (is_validator_register_script(out.script_pubkey, &pub)) {
      (void)pub;
      if (ctx && ctx->enforce_variable_bond_range) {
        const std::uint64_t min_bond_amount = ctx->min_bond_amount;
        const std::uint64_t max_bond_amount = std::max<std::uint64_t>(ctx->max_bond_amount, min_bond_amount);
        if (out.value < min_bond_amount || out.value > max_bond_amount) {
          if (error) *error = "SCVALREG output out of v7 bond range";
          return false;
        }
      } else if (out.value != BOND_AMOUNT) {
        if (error) *error = "SCVALREG output must equal BOND_AMOUNT";
        return false;
      }
    }

    ValidatorJoinRequestScriptData join_req{};
    if (parse_validator_join_request_script(out.script_pubkey, &join_req)) {
      if (out.value != 0) {
        if (error) *error = "SCVALJRQ output must have zero value";
        return false;
      }
      std::string budget_error;
      if (!consume_verify_budget(verify_budget_remaining, 1 + kBlsPopVerifyCost, &budget_error)) {
        if (error) *error = budget_error;
        return false;
      }
      if (!crypto::ed25519_verify(
              validator_join_request_pop_message(join_req.validator_pubkey, join_req.payout_pubkey, join_req.bls_pubkey),
              join_req.pop, join_req.validator_pubkey)) {
        if (error) *error = "validator join request proof invalid";
        return false;
      }
      if (!crypto::bls_pop_verify(join_req.bls_pubkey, join_req.bls_pop)) {
        if (error) *error = "validator join request bls proof invalid";
        return false;
      }
      if (ctx && ctx->validators) {
        const auto owner = ctx->validators->bls_key_owner(join_req.bls_pubkey);
        if (owner.has_value() && *owner != join_req.validator_pubkey) {
          if (error) *error = "bls key already registered";
          return false;
        }
      }
      if (ctx && ctx->network && validator_join_admission_pow_enabled(*ctx->network) && !join_req.has_admission_pow) {
        if (error) *error = "missing admission pow";
        return false;
      }
    }
  }

  std::set<PubKey32> reg_outputs;
  std::set<PubKey32> onboarding_outputs;
  std::set<PubKey32> join_req_outputs;
  std::size_t reg_output_count = 0;
  std::size_t join_req_output_count = 0;
  for (const auto& out : outputs) {
    PubKey32 pub{};
    if (is_validator_register_script(out.script_pubkey, &pub)) {
      reg_outputs.insert(pub);
      ++reg_output_count;
    }
    if (is_onboarding_registration_script(out.script_pubkey, &pub, nullptr, nullptr)) onboarding_outputs.insert(pub);
    if (is_validator_join_request_script(out.script_pubkey, &pub, nullptr, nullptr)) {
      join_req_outputs.insert(pub);
      ++join_req_output_count;
    }
  }
  if (reg_output_count > 1 || join_req_output_count > 1) {
    if (error) *error = "multiple validator join outputs not allowed";
    return false;
  }
  if (onboarding_outputs.size() > 1) {
    if (error) *error = "multiple SCONBREG outputs not allowed";
    return false;
  }
  std::size_t upgrade_signal_outputs = 0;
  for (const auto& out : outputs) upgrade_signal_outputs += parse_upgrade_signal_script(out.script_pubkey, nullptr) ? 1 : 0;
  if (upgrade_signal_outputs > 1) {
    if (error) *error = "multiple SCUPGSIG outputs not allowed";
    return false;
  }
  if (!onboarding_outputs.empty() && (!reg_outputs.empty() || !join_req_outputs.empty())) {
    if (error) *error = "SCONBREG may not appear with validator join outputs";
    return false;
  }
  for (const auto& pub : join_req_outputs) {
    if (reg_outputs.find(pub) == reg_outputs.end()) {
      if (error) *error = "join request missing matching SCVALREG output";
      return false;
    }
  }
  for (const auto& pub : reg_outputs) {
    if (join_req_outputs.find(pub) == join_req_outputs.end()) {
      if (error) *error = "SCVALREG output missing matching SCVALJRQ output";
      return false;
    }
  }

  if (ctx && ctx->network && onboarding_admission_pow_enabled(*ctx->network)) {
    for (const auto& out : outputs) {
      OnboardingRegistrationScriptData onboarding_req{};
      if (!parse_onboarding_registration_script(out.script_pubkey, &onboarding_req)) continue;
      std::string pow_error;
      if (!validate_onboarding_admission_pow(onboarding_req, *ctx, &pow_error)) {
        if (error) *error = pow_error.empty() ? "onboarding admission pow invalid" : pow_error;
        return false;
      }
    }
  }
  if (ctx && ctx->network && validator_join_admission_pow_enabled(*ctx->network)) {
    for (const auto& out : outputs) {
      ValidatorJoinRequestScriptData join_req{};
      if (!parse_validator_join_request_script(out.script_pubkey, &join_req)) continue;
      const auto bond_it = std::find_if(outputs.begin(), outputs.end(), [&](const ScriptAnnotatedOutput& candidate) {
        PubKey32 reg_pub{};
        return is_validator_register_script(candidate.script_pubkey, &reg_pub) && reg_pub == join_req.validator_pubkey;
      });
      if (bond_it == outputs.end()) {
        if (error) *error = "join request missing matching SCVALREG output";
        return false;
      }
      std::string pow_error;
      if (!validate_admission_pow(join_req, inputs, bond_it->value, *ctx, &pow_error)) {
        if (error) *error = pow_error.empty() ? "validator join request admission pow invalid" : pow_error;
        return false;
      }
    }
  }

  return true;
}

}  // namespace

UtxoSetV2 upgrade_utxo_set_v2(const UtxoSet& utxos) {
  UtxoSetV2 out;
  for (const auto& [op, entry] : utxos) {
    out.emplace(op, UtxoEntryV2{entry.out});
  }
  return out;
}

bool is_p2pkh_script_pubkey(const Bytes& script_pubkey, std::array<std::uint8_t, 20>* out_hash) {
  if (script_pubkey.size() != 25) return false;
  if (script_pubkey[0] != 0x76 || script_pubkey[1] != 0xA9 || script_pubkey[2] != 0x14 ||
      script_pubkey[23] != 0x88 || script_pubkey[24] != 0xAC) {
    return false;
  }
  if (out_hash) {
    std::copy(script_pubkey.begin() + 3, script_pubkey.begin() + 23, out_hash->begin());
  }
  return true;
}

bool is_p2pkh_script_sig(const Bytes& script_sig, Sig64* out_sig, PubKey32* out_pub) {
  if (script_sig.size() != 98) return false;
  if (script_sig[0] != 0x40 || script_sig[65] != 0x20) return false;
  if (out_sig) std::copy(script_sig.begin() + 1, script_sig.begin() + 65, out_sig->begin());
  if (out_pub) std::copy(script_sig.begin() + 66, script_sig.end(), out_pub->begin());
  return true;
}

namespace {
constexpr char kHeightLockPrefix[] = "SCHLOCK1";
constexpr char kInheritanceLockPrefix[] = "SCHLOCK2";
constexpr char kDataOutputPrefix[] = "SCDATA01";

bool has_prefix(const Bytes& script, const char* prefix) {
  return script.size() >= 8 && std::equal(prefix, prefix + 8, script.begin());
}

std::uint64_t read_u64le(const Bytes& b, std::size_t off) {
  std::uint64_t v = 0;
  for (std::size_t i = 0; i < 8; ++i) v |= static_cast<std::uint64_t>(b[off + i]) << (8 * i);
  return v;
}

void append_u64le(Bytes* b, std::uint64_t v) {
  for (std::size_t i = 0; i < 8; ++i) b->push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}
}  // namespace

std::optional<HeightLockScript> parse_height_lock_script(const Bytes& script_pubkey) {
  HeightLockScript out;
  if (script_pubkey.size() == kHeightLockScriptBytes && has_prefix(script_pubkey, kHeightLockPrefix)) {
    out.unlock_height = read_u64le(script_pubkey, 8);
    std::copy(script_pubkey.begin() + 16, script_pubkey.begin() + 36, out.beneficiary_pkh.begin());
  } else if (script_pubkey.size() == kInheritanceLockScriptBytes && has_prefix(script_pubkey, kInheritanceLockPrefix)) {
    out.unlock_height = read_u64le(script_pubkey, 8);
    std::array<std::uint8_t, 20> owner{};
    std::copy(script_pubkey.begin() + 16, script_pubkey.begin() + 36, owner.begin());
    std::copy(script_pubkey.begin() + 36, script_pubkey.begin() + 56, out.beneficiary_pkh.begin());
    out.owner_pkh = owner;
  } else {
    return std::nullopt;
  }
  if (out.unlock_height == 0) return std::nullopt;  // a lock to height 0 is just P2PKH
  return out;
}

Bytes height_lock_script_pubkey(std::uint64_t unlock_height, const std::array<std::uint8_t, 20>& pkh) {
  Bytes out(kHeightLockPrefix, kHeightLockPrefix + 8);
  append_u64le(&out, unlock_height);
  out.insert(out.end(), pkh.begin(), pkh.end());
  return out;
}

Bytes inheritance_lock_script_pubkey(std::uint64_t unlock_height, const std::array<std::uint8_t, 20>& owner_pkh,
                                     const std::array<std::uint8_t, 20>& heir_pkh) {
  Bytes out(kInheritanceLockPrefix, kInheritanceLockPrefix + 8);
  append_u64le(&out, unlock_height);
  out.insert(out.end(), owner_pkh.begin(), owner_pkh.end());
  out.insert(out.end(), heir_pkh.begin(), heir_pkh.end());
  return out;
}

bool is_data_output_script(const Bytes& script_pubkey, Bytes* out_data) {
  if (script_pubkey.size() <= 8 || script_pubkey.size() > 8 + kDataOutputMaxBytes) return false;
  if (!has_prefix(script_pubkey, kDataOutputPrefix)) return false;
  if (out_data) out_data->assign(script_pubkey.begin() + 8, script_pubkey.end());
  return true;
}

std::optional<Bytes> data_output_script_pubkey(const Bytes& data) {
  if (data.empty() || data.size() > kDataOutputMaxBytes) return std::nullopt;
  Bytes out(kDataOutputPrefix, kDataOutputPrefix + 8);
  out.insert(out.end(), data.begin(), data.end());
  return out;
}

bool script_spendable_by(const Bytes& script_pubkey, const std::array<std::uint8_t, 20>& pkh, std::uint64_t height) {
  std::array<std::uint8_t, 20> p2pkh{};
  if (is_p2pkh_script_pubkey(script_pubkey, &p2pkh)) return p2pkh == pkh;
  const auto lock = parse_height_lock_script(script_pubkey);
  if (!lock.has_value()) return false;
  if (lock->owner_pkh.has_value() && *lock->owner_pkh == pkh) return true;
  return lock->beneficiary_pkh == pkh && height >= lock->unlock_height;
}

static_assert(kDataOutputTopicBytes > 0 && kDataOutputTopicBytes <= kDataOutputMaxBytes,
              "a topic prefix is itself a valid data output");

std::vector<Hash32> script_index_hashes(const Bytes& script_pubkey) {
  std::vector<Hash32> out{crypto::sha256(script_pubkey)};
  if (const auto lock = parse_height_lock_script(script_pubkey); lock.has_value()) {
    out.push_back(crypto::sha256(address::p2pkh_script_pubkey(lock->beneficiary_pkh)));
    if (lock->owner_pkh.has_value()) out.push_back(crypto::sha256(address::p2pkh_script_pubkey(*lock->owner_pkh)));
  }
  if (Bytes data; is_data_output_script(script_pubkey, &data) && data.size() > kDataOutputTopicBytes) {
    data.resize(kDataOutputTopicBytes);
    if (const auto topic = data_output_script_pubkey(data); topic.has_value()) out.push_back(crypto::sha256(*topic));
  }
  return out;
}

bool script_indexed_under(const Bytes& script_pubkey, const Hash32& scripthash) {
  for (const auto& h : script_index_hashes(script_pubkey)) {
    if (h == scripthash) return true;
  }
  return false;
}

bool is_supported_base_layer_output_script(const Bytes& script_pubkey) {
  return is_p2pkh_script_pubkey(script_pubkey, nullptr) || parse_height_lock_script(script_pubkey).has_value() || is_validator_register_script(script_pubkey, nullptr) ||
         is_validator_unbond_script(script_pubkey, nullptr) ||
         is_onboarding_registration_script(script_pubkey, nullptr, nullptr, nullptr) ||
         is_validator_join_request_script(script_pubkey, nullptr, nullptr, nullptr) ||
         is_burn_script(script_pubkey, nullptr) || is_data_output_script(script_pubkey) ||
         parse_upgrade_signal_script(script_pubkey, nullptr);
}

Hash32 spent_outputs_hash(const std::vector<TxOut>& spent) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'S', 'P', 'E', 'N', 'T', '-', 'V', '1'});
  w.varint(spent.size());
  for (const auto& out : spent) {
    w.u64le(out.value);
    w.varbytes(out.script_pubkey);
  }
  return crypto::sha256d(w.data());
}

std::optional<TxSighashParts> tx_sighash_parts(const Tx& tx, const std::vector<TxOut>& spent) {
  if (spent.size() != tx.inputs.size()) return std::nullopt;
  Tx signing = tx;
  for (auto& in : signing.inputs) {
    in.script_sig.clear();
  }
  return TxSighashParts{crypto::sha256d(signing.serialize_without_hashcash()), spent_outputs_hash(spent)};
}

TxSighashParts tx_sighash_parts_v2(const TxV2& tx) {
  TxV2 signing = tx;
  for (auto& in : signing.inputs) {
    if (in.kind == TxInputKind::Transparent) {
      std::get<TransparentInputWitnessV2>(in.witness).script_sig.clear();
    } else {
      std::get<ConfidentialInputWitnessV2>(in.witness).spend_sig.fill(0);
    }
  }
  return TxSighashParts{crypto::sha256d(signing.serialize()), Hash32{}};
}

Bytes signing_message_for_input(const Hash32& chain_domain, const TxSighashParts& parts, std::uint32_t input_index) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'S', 'I', 'G', '-', 'V', '4'});
  w.bytes_fixed(chain_domain);
  w.u32le(input_index);
  w.bytes_fixed(parts.tx_hash);
  w.bytes_fixed(parts.spent_hash);
  const Hash32 msg = crypto::sha256d(w.data());
  return Bytes(msg.begin(), msg.end());
}

Bytes unbond_message_for_input(const Hash32& chain_domain, const TxSighashParts& parts, std::uint32_t input_index) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'U', 'N', 'B', 'O', 'N', 'D', '-', 'V', '2'});
  w.bytes_fixed(chain_domain);
  w.bytes_fixed(parts.tx_hash);
  w.u32le(input_index);
  w.bytes_fixed(parts.spent_hash);
  const Hash32 msg = crypto::sha256d(w.data());
  return Bytes(msg.begin(), msg.end());
}

Bytes signing_message_for_input_v2(const Hash32& chain_domain, const TxSighashParts& parts, std::uint32_t input_index) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'S', 'I', 'G', '-', 'V', '3'});
  w.bytes_fixed(chain_domain);
  w.u32le(input_index);
  w.bytes_fixed(parts.tx_hash);
  const Hash32 msg = crypto::sha256d(w.data());
  return Bytes(msg.begin(), msg.end());
}

std::optional<Bytes> signing_message_for_input(const Hash32& chain_domain, const Tx& tx, std::uint32_t input_index,
                                               const std::vector<TxOut>& spent) {
  if (input_index >= tx.inputs.size()) return std::nullopt;
  const auto parts = tx_sighash_parts(tx, spent);
  if (!parts.has_value()) return std::nullopt;
  return signing_message_for_input(chain_domain, *parts, input_index);
}

std::optional<Bytes> unbond_message_for_input(const Hash32& chain_domain, const Tx& tx, std::uint32_t input_index,
                                              const std::vector<TxOut>& spent) {
  if (input_index >= tx.inputs.size()) return std::nullopt;
  const auto parts = tx_sighash_parts(tx, spent);
  if (!parts.has_value()) return std::nullopt;
  return unbond_message_for_input(chain_domain, *parts, input_index);
}

std::optional<Bytes> signing_message_for_input_v2(const Hash32& chain_domain, const TxV2& tx,
                                                  std::uint32_t input_index) {
  if (input_index >= tx.inputs.size()) return std::nullopt;
  return signing_message_for_input_v2(chain_domain, tx_sighash_parts_v2(tx), input_index);
}

std::optional<Hash32> balance_proof_message_v2(const Hash32& chain_domain, const TxV2& tx) {
  TxV2 signing = tx;
  for (auto& in : signing.inputs) {
    if (in.kind == TxInputKind::Transparent) {
      std::get<TransparentInputWitnessV2>(in.witness).script_sig.clear();
    } else {
      std::get<ConfidentialInputWitnessV2>(in.witness).spend_sig.fill(0);
    }
  }
  signing.balance_proof.excess_sig.fill(0);
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'B', 'A', 'L', '-', 'V', '3'});
  w.bytes_fixed(chain_domain);
  w.bytes(signing.serialize());
  return crypto::sha256d(w.data());
}

Bytes onboarding_registration_pop_message(const PubKey32& validator_pubkey, const PubKey32& payout_pubkey,
                                          const crypto::BlsPublicKey& bls_pubkey) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'O', 'N', 'B', 'O', 'A', 'R', 'D', '-', 'V', '2'});
  w.bytes_fixed(validator_pubkey);
  w.bytes_fixed(payout_pubkey);
  w.bytes_fixed(bls_pubkey);
  const Hash32 msg = crypto::sha256d(w.data());
  return Bytes(msg.begin(), msg.end());
}

Bytes upgrade_signal_message(const Hash32& chain_domain, const Hash32& upgrade_id, const PubKey32& validator_pubkey,
                             std::uint64_t expiry_height) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'U', 'P', 'G', 'R', 'A', 'D', 'E', '-', 'S', 'I', 'G', '-', 'V', '1'});
  w.bytes_fixed(chain_domain);
  w.bytes_fixed(upgrade_id);
  w.bytes_fixed(validator_pubkey);
  w.u64le(expiry_height);
  const Hash32 msg = crypto::sha256d(w.data());
  return Bytes(msg.begin(), msg.end());
}

bool is_upgrade_signal_tx(const Tx& tx) {
  return tx.version == 1 && tx.inputs.empty() && tx.outputs.size() == 1 &&
         parse_upgrade_signal_script(tx.outputs[0].script_pubkey, nullptr);
}

bool is_upgrade_signal_tx(const AnyTx& tx) {
  const auto* v1 = std::get_if<Tx>(&tx);
  return v1 && is_upgrade_signal_tx(*v1);
}

Bytes validator_join_request_pop_message(const PubKey32& validator_pubkey, const PubKey32& payout_pubkey,
                                         const crypto::BlsPublicKey& bls_pubkey) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'V', 'A', 'L', 'J', 'O', 'I', 'N', 'R', 'E', 'Q', '-', 'V', '2'});
  w.bytes_fixed(validator_pubkey);
  w.bytes_fixed(payout_pubkey);
  w.bytes_fixed(bls_pubkey);
  const Hash32 msg = crypto::sha256d(w.data());
  return Bytes(msg.begin(), msg.end());
}

Hash32 admission_pow_chain_id_hash(const ChainId& chain_id) {
  return crypto::sha256d(chain_id_bytes(chain_id));
}

Hash32 onboarding_registration_commitment(const PubKey32& validator_pubkey, const PubKey32& payout_pubkey) {
  codec::ByteWriter w;
  w.bytes(Bytes{'F', 'I', 'N', 'A', 'L', 'I', 'S', '_', 'O', 'N', 'B', 'O', 'A', 'R', 'D', '_', 'C', 'O', 'M', 'M',
                'I', 'T', '_', 'V', '1'});
  w.bytes_fixed(validator_pubkey);
  w.bytes_fixed(payout_pubkey);
  return crypto::sha256d(w.data());
}

Hash32 join_request_input_commitment(const std::vector<OutPoint>& inputs) {
  codec::ByteWriter w;
  w.bytes(
      Bytes{'F', 'I', 'N', 'A', 'L', 'I', 'S', '_', 'J', 'O', 'I', 'N', '_', 'I', 'N', 'P', 'U', 'T', 'S', '_', 'V', '1'});
  w.varint(inputs.size());
  for (const auto& input : inputs) {
    w.bytes_fixed(input.txid);
    w.u32le(input.index);
  }
  return crypto::sha256d(w.data());
}

Hash32 bond_commitment_for_join_request(const PubKey32& operator_id, const PubKey32& payout_pubkey,
                                        std::uint64_t bond_amount, const std::vector<OutPoint>& inputs) {
  codec::ByteWriter w;
  w.bytes(
      Bytes{'F', 'I', 'N', 'A', 'L', 'I', 'S', '_', 'B', 'O', 'N', 'D', '_', 'C', 'O', 'M', 'M', 'I', 'T', '_', 'V', '1'});
  w.bytes_fixed(operator_id);
  w.bytes_fixed(payout_pubkey);
  w.u64le(bond_amount);
  w.bytes_fixed(join_request_input_commitment(inputs));
  return crypto::sha256d(w.data());
}

std::uint64_t admission_pow_epoch_for_height(std::uint64_t height, std::uint64_t epoch_blocks) {
  return consensus::committee_epoch_start(height, epoch_blocks);
}

std::optional<Hash32> admission_pow_epoch_anchor_hash(
    std::uint64_t admission_pow_epoch, std::uint64_t epoch_blocks,
    const std::function<std::optional<Hash32>(std::uint64_t)>& finalized_hash_at_height) {
  if (admission_pow_epoch == 0 || epoch_blocks == 0) return std::nullopt;
  if (consensus::committee_epoch_start(admission_pow_epoch, epoch_blocks) != admission_pow_epoch) return std::nullopt;
  if (admission_pow_epoch <= 1) return zero_hash();
  if (!finalized_hash_at_height) return std::nullopt;
  return finalized_hash_at_height(admission_pow_epoch - 1);
}

Hash32 admission_pow_challenge(const Hash32& chain_id_hash, std::uint64_t admission_pow_epoch,
                               const Hash32& finalized_epoch_anchor_hash, const PubKey32& operator_id,
                               const Hash32& bond_commitment) {
  codec::ByteWriter w;
  w.bytes(
      Bytes{'F', 'I', 'N', 'A', 'L', 'I', 'S', '_', 'A', 'D', 'M', 'I', 'S', 'S', 'I', 'O', 'N', '_', 'P', 'O', 'W', '_',
            'V', '1'});
  w.bytes_fixed(chain_id_hash);
  w.u64le(admission_pow_epoch);
  w.bytes_fixed(finalized_epoch_anchor_hash);
  w.bytes_fixed(operator_id);
  w.bytes_fixed(bond_commitment);
  return crypto::sha256d(w.data());
}

Hash32 admission_pow_work_hash(const Hash32& challenge, std::uint64_t nonce) {
  codec::ByteWriter w;
  w.bytes_fixed(challenge);
  w.u64le(nonce);
  return crypto::sha256d(w.data());
}

std::uint32_t leading_zero_bits(const Hash32& hash) {
  std::uint32_t count = 0;
  for (std::uint8_t b : hash) {
    if (b == 0) {
      count += 8;
      continue;
    }
    for (int bit = 7; bit >= 0; --bit) {
      if (((b >> bit) & 1U) == 0U) {
        ++count;
      } else {
        return count;
      }
    }
  }
  return count;
}

bool validate_admission_pow(const ValidatorJoinRequestScriptData& req, const std::vector<OutPoint>& inputs,
                            std::uint64_t bond_amount, const SpecialValidationContext& ctx, std::string* err) {
  // Admission PoW is join-admission friction only. It must not influence
  // committee weight, proposer schedule, finality, or reward weighting.
  if (!ctx.network || !validator_join_admission_pow_enabled(*ctx.network)) return true;
  if (!ctx.chain_id) {
    if (err) *err = "missing chain id context for admission pow";
    return false;
  }
  if (!req.has_admission_pow) {
    if (err) *err = "missing admission pow";
    return false;
  }
  const auto current_epoch = admission_pow_epoch_for_height(ctx.current_height, ctx.network->committee_epoch_blocks);
  const auto previous_epoch =
      current_epoch > ctx.network->committee_epoch_blocks ? current_epoch - ctx.network->committee_epoch_blocks : 0;
  if (req.admission_pow_epoch != current_epoch && req.admission_pow_epoch != previous_epoch) {
    if (err) *err = "admission pow epoch expired";
    return false;
  }
  const auto anchor = admission_pow_epoch_anchor_hash(req.admission_pow_epoch, ctx.network->committee_epoch_blocks,
                                                      ctx.finalized_hash_at_height);
  if (!anchor.has_value()) {
    if (err) *err = "missing finalized epoch anchor for admission pow";
    return false;
  }
  const auto operator_id = consensus::canonical_operator_id_from_join_request(req.payout_pubkey);
  const auto bond_commitment = bond_commitment_for_join_request(operator_id, req.payout_pubkey, bond_amount, inputs);
  const auto challenge =
      admission_pow_challenge(admission_pow_chain_id_hash(*ctx.chain_id), req.admission_pow_epoch, *anchor, operator_id,
                              bond_commitment);
  const auto work_hash = admission_pow_work_hash(challenge, req.admission_pow_nonce);
  if (leading_zero_bits(work_hash) < ctx.network->validator_join_admission_pow_difficulty_bits) {
    if (err) *err = "admission pow difficulty not met";
    return false;
  }
  return true;
}

bool validate_onboarding_admission_pow(const OnboardingRegistrationScriptData& req, const SpecialValidationContext& ctx,
                                       std::string* err) {
  if (!ctx.network || !onboarding_admission_pow_enabled(*ctx.network)) return true;
  if (!ctx.chain_id) {
    if (err) *err = "missing chain id context for admission pow";
    return false;
  }
  if (!req.has_admission_pow) {
    if (err) *err = "missing onboarding admission pow";
    return false;
  }
  const auto current_epoch = admission_pow_epoch_for_height(ctx.current_height, ctx.network->committee_epoch_blocks);
  const auto previous_epoch =
      current_epoch > ctx.network->committee_epoch_blocks ? current_epoch - ctx.network->committee_epoch_blocks : 0;
  if (req.admission_pow_epoch != current_epoch && req.admission_pow_epoch != previous_epoch) {
    if (err) *err = "onboarding admission pow epoch expired";
    return false;
  }
  const auto anchor = admission_pow_epoch_anchor_hash(req.admission_pow_epoch, ctx.network->committee_epoch_blocks,
                                                      ctx.finalized_hash_at_height);
  if (!anchor.has_value()) {
    if (err) *err = "missing finalized epoch anchor for onboarding admission pow";
    return false;
  }
  const auto challenge =
      admission_pow_challenge(admission_pow_chain_id_hash(*ctx.chain_id), req.admission_pow_epoch, *anchor,
                              req.validator_pubkey, onboarding_registration_commitment(req.validator_pubkey, req.payout_pubkey));
  const auto work_hash = admission_pow_work_hash(challenge, req.admission_pow_nonce);
  if (leading_zero_bits(work_hash) < ctx.network->onboarding_admission_pow_difficulty_bits) {
    if (err) *err = "onboarding admission pow difficulty not met";
    return false;
  }
  return true;
}

Hash32 chain_domain_from_ids(const std::array<std::uint8_t, 16>& network_id, const Hash32& genesis_hash) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'C', 'H', 'A', 'I', 'N', '-', 'D', 'O', 'M', 'A', 'I', 'N', '-', 'V', '1'});
  w.bytes_fixed(network_id);
  w.bytes_fixed(genesis_hash);
  return crypto::sha256d(w.data());
}

Hash32 consensus_chain_domain(const NetworkConfig& network, const ChainId& chain_id) {
  Hash32 genesis_hash{};
  if (const auto gh = hex_decode(chain_id.genesis_hash_hex); gh && gh->size() == 32) {
    std::copy(gh->begin(), gh->end(), genesis_hash.begin());
  }
  return chain_domain_from_ids(network.network_id, genesis_hash);
}

std::optional<Hash32> chain_domain_from_hex(const std::string& network_id_hex, const std::string& genesis_hash_hex) {
  const auto nid = hex_decode(network_id_hex);
  const auto gh = hex_decode(genesis_hash_hex);
  if (!nid || nid->size() != 16 || !gh || gh->size() != 32) return std::nullopt;
  std::array<std::uint8_t, 16> network_id{};
  Hash32 genesis_hash{};
  std::copy(nid->begin(), nid->end(), network_id.begin());
  std::copy(gh->begin(), gh->end(), genesis_hash.begin());
  return chain_domain_from_ids(network_id, genesis_hash);
}

std::optional<Hash32> tx_chain_domain(const SpecialValidationContext* ctx) {
  if (!ctx || !ctx->network || !ctx->chain_id) return std::nullopt;
  const auto domain = consensus_chain_domain(*ctx->network, *ctx->chain_id);
  return ctx->timed_body ? timed_body_chain_domain(domain) : domain;
}

Hash32 timed_body_chain_domain(const Hash32& chain_domain) {
  Bytes in{'F', 'I', 'N', 'A', 'L', 'I', 'S', '-', 'T', 'I', 'M', 'E', 'D', '-', 'B', 'O', 'D', 'Y', '-', 'V', '1'};
  in.insert(in.end(), chain_domain.begin(), chain_domain.end());
  return crypto::sha256d(in);
}

Bytes vote_signing_message(const Hash32& chain_domain, std::uint64_t height, std::uint32_t round,
                           const Hash32& transition_id) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'V', 'O', 'T', 'E', '-', 'V', '1'});
  w.bytes_fixed(chain_domain);
  w.u64le(height);
  w.u32le(round);
  w.bytes_fixed(transition_id);
  const Hash32 msg = crypto::sha256d(w.data());
  return Bytes(msg.begin(), msg.end());
}

Bytes prevote_signing_message(const Hash32& chain_domain, std::uint64_t height, std::uint32_t round,
                              const Hash32& transition_id) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'P', 'R', 'E', 'V', 'O', 'T', 'E', '-', 'V', '1'});
  w.bytes_fixed(chain_domain);
  w.u64le(height);
  w.u32le(round);
  w.bytes_fixed(transition_id);
  const Hash32 msg = crypto::sha256d(w.data());
  return Bytes(msg.begin(), msg.end());
}

Bytes propose_signing_message(const Hash32& chain_domain, std::uint64_t height, std::uint32_t round,
                              const Hash32& transition_id, std::optional<std::uint32_t> pol_round) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'P', 'R', 'O', 'P', 'O', 'S', 'E', '-', 'V', '1'});
  w.bytes_fixed(chain_domain);
  w.u64le(height);
  w.u32le(round);
  w.bytes_fixed(transition_id);
  w.u8(pol_round.has_value() ? 1 : 0);
  w.u32le(pol_round.value_or(0));
  const Hash32 msg = crypto::sha256d(w.data());
  return Bytes(msg.begin(), msg.end());
}

Bytes time_signature_message(const Hash32& chain_domain, std::uint64_t height) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'T', 'I', 'M', 'E', 'S', 'I', 'G', '-', 'V', '1'});
  w.bytes_fixed(chain_domain);
  w.u64le(height);
  const Hash32 msg = crypto::sha256d(w.data());
  return Bytes(msg.begin(), msg.end());
}

Bytes signing_message_for_timed_fee_input(const Hash32& chain_domain, const TxTimed& tx) {
  TxTimed signing = tx;
  signing.fee_input.script_sig.clear();
  const Hash32 txh = crypto::sha256d(signing.serialize());
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'T', 'I', 'M', 'E', 'D', '-', 'S', 'I', 'G', '-', 'V', '1'});
  w.bytes_fixed(chain_domain);
  w.bytes_fixed(txh);
  const Hash32 msg = crypto::sha256d(w.data());
  return Bytes(msg.begin(), msg.end());
}

Bytes timeout_vote_signing_message(const Hash32& chain_domain, std::uint64_t height, std::uint32_t round) {
  codec::ByteWriter w;
  w.bytes(Bytes{'S', 'C', '-', 'T', 'I', 'M', 'E', 'O', 'U', 'T', '-', 'V', '1'});
  w.bytes_fixed(chain_domain);
  w.u64le(height);
  w.u32le(round);
  const Hash32 msg = crypto::sha256d(w.data());
  return Bytes(msg.begin(), msg.end());
}

namespace {

// Both votes of slash evidence are in one signing domain: an honest validator may prevote one
// transition and precommit another in the same round, so mixed pairs prove nothing.
Bytes slash_vote_signing_message(const Hash32& chain_domain, SlashVoteKind kind, const Vote& v) {
  return kind == SlashVoteKind::Prevote
             ? prevote_signing_message(chain_domain, v.height, v.round, v.frontier_transition_id)
             : vote_signing_message(chain_domain, v.height, v.round, v.frontier_transition_id);
}

}  // namespace

bool parse_slash_script_sig(const Bytes& script_sig, SlashEvidence* out) {
  static const Bytes marker{'S', 'C', 'S', 'L', 'A', 'S', 'H'};
  if (script_sig.size() < marker.size()) return false;
  if (!std::equal(marker.begin(), marker.end(), script_sig.begin())) return false;

  Bytes tail(script_sig.begin() + static_cast<long>(marker.size()), script_sig.end());
  Bytes blob;
  if (!codec::parse_exact(tail, [&](codec::ByteReader& r) {
        auto b = r.varbytes();
        if (!b) return false;
        blob = *b;
        return true;
      })) {
    return false;
  }

  SlashVoteKind kind{};
  Vote a;
  Vote b;
  if (!codec::parse_exact(blob, [&](codec::ByteReader& r) {
        auto k = r.u8();
        if (!k || *k > static_cast<std::uint8_t>(SlashVoteKind::Prevote)) return false;
        kind = static_cast<SlashVoteKind>(*k);
        auto v1 = read_vote_fixed(r);
        auto v2 = read_vote_fixed(r);
        if (!v1 || !v2) return false;
        a = *v1;
        b = *v2;
        return true;
      })) {
    return false;
  }

  if (out) {
    out->kind = kind;
    out->a = a;
    out->b = b;
    out->raw_blob = blob;
  }
  return true;
}

bool parse_early_time_signature_script_sig(const Bytes& script_sig, EarlyTimeSignatureEvidence* out) {
  static const Bytes marker{'S', 'C', 'T', 'S', 'L', 'A', 'S', 'H'};
  if (script_sig.size() < marker.size()) return false;
  if (!std::equal(marker.begin(), marker.end(), script_sig.begin())) return false;
  Bytes tail(script_sig.begin() + static_cast<long>(marker.size()), script_sig.end());
  Bytes blob;
  if (!codec::parse_exact(tail, [&](codec::ByteReader& r) {
        auto b = r.varbytes();
        if (!b) return false;
        blob = *b;
        return true;
      })) {
    return false;
  }
  EarlyTimeSignatureEvidence ev;
  if (!codec::parse_exact(blob, [&](codec::ByteReader& r) {
        auto h = r.u64le();
        auto sig = r.bytes_fixed<crypto::kBlsSignatureBytes>();
        if (!h || !sig) return false;
        ev.height = *h;
        ev.signature = *sig;
        return true;
      })) {
    return false;
  }
  ev.raw_blob = std::move(blob);
  if (out) *out = std::move(ev);
  return true;
}

bool is_slash_script_sig(const Bytes& script_sig) {
  return parse_slash_script_sig(script_sig, nullptr) || parse_early_time_signature_script_sig(script_sig, nullptr);
}

namespace {

// The checks of an early-time-signature slash of the bond (or unbond output) of `owner`: a single
// SCBURN output committing to the evidence, a height not yet final at ctx->current_height, and a
// signature that verifies under the owner's registered BLS key. Empty on success, else the error.
std::string check_early_time_signature_slash(const Tx& tx, const EarlyTimeSignatureEvidence& evidence,
                                             const PubKey32& owner, const SpecialValidationContext& ctx,
                                             const Hash32& chain_domain, std::size_t* verify_budget_remaining) {
  if (tx.outputs.size() != 1) return "slash tx must have exactly one output";
  Hash32 burn_hash{};
  if (!is_burn_script(tx.outputs[0].script_pubkey, &burn_hash)) return "slash output must be SCBURN";
  if (burn_hash != crypto::sha256d(evidence.raw_blob)) return "slash evidence hash mismatch";
  if (evidence.height < ctx.current_height) return "time signature evidence height already final";
  const auto info = ctx.validators->get(owner);
  if (!info.has_value() || info->bls_pubkey == crypto::BlsPublicKey{}) return "time signature evidence key not registered";
  std::string budget_error;
  if (!consume_verify_budget(verify_budget_remaining, kBlsPopVerifyCost, &budget_error)) return budget_error;
  if (!crypto::bls_verify(info->bls_pubkey, time_signature_message(chain_domain, evidence.height),
                          crypto::kBlsTimeSignatureDst, evidence.signature)) {
    return "invalid time signature evidence";
  }
  return "";
}

}  // namespace

TxValidationResult validate_tx(const Tx& tx, size_t tx_index_in_block, const UtxoSet& utxos,
                               const SpecialValidationContext* ctx) {
  const auto chain_domain = tx_chain_domain(ctx);
  if (!chain_domain) return {false, "tx validation requires chain identity", 0};
  if (tx.version != 1) return {false, "unsupported tx version", 0};
  if (tx.lock_time != 0) return {false, "lock_time must be 0 in v0", 0};
  if (tx.inputs.empty() && tx_index_in_block != 0 && is_upgrade_signal_tx(tx)) {
    // Fee-free upgrade signal (SIGNALED_ACTIVATION §3.2): nothing is spent, so only the SCUPGSIG checks apply.
    if (tx.hashcash.has_value()) return {false, "upgrade signal tx carries a hashcash stamp", 0};
    std::size_t budget = kMaxTxEd25519Verifies;
    std::string script_error;
    const std::vector<ScriptAnnotatedOutput> signal_outputs{
        ScriptAnnotatedOutput{0, tx.outputs[0].value, tx.outputs[0].script_pubkey}};
    if (!validate_special_script_semantics(signal_outputs, {}, ctx, &budget, &script_error)) {
      return {false, script_error, 0};
    }
    return {true, "", 0};
  }
  if (tx.inputs.empty() || tx.outputs.empty()) return {false, "tx inputs/outputs empty", 0};
  if (tx.inputs.size() > kMaxTxInputs) return {false, "tx has too many inputs", 0};

  std::size_t verify_budget_remaining = kMaxTxEd25519Verifies;

  if (tx_index_in_block == 0) {
    if (tx.inputs.size() != 1) return {false, "coinbase must have one input", 0};
    const auto& in = tx.inputs[0];
    if (in.prev_txid != zero_hash()) return {false, "coinbase prev_txid invalid", 0};
    if (in.prev_index != 0xFFFFFFFF) return {false, "coinbase prev_index invalid", 0};
    if (in.sequence != 0xFFFFFFFF) return {false, "coinbase sequence invalid", 0};
    if (in.script_sig.size() > 100) return {false, "coinbase script_sig > 100", 0};
    return {true, "", 0};
  }

  std::vector<ScriptAnnotatedOutput> scripted_outputs;
  scripted_outputs.reserve(tx.outputs.size());
  for (std::uint32_t out_i = 0; out_i < tx.outputs.size(); ++out_i) {
    scripted_outputs.push_back(ScriptAnnotatedOutput{out_i, tx.outputs[out_i].value, tx.outputs[out_i].script_pubkey});
  }
  std::string script_error;
  if (!validate_special_script_semantics(scripted_outputs, tx_input_outpoints(tx), ctx, &verify_budget_remaining,
                                         &script_error)) {
    return {false, script_error, 0};
  }

  std::uint64_t in_sum = 0;
  std::uint64_t out_sum = 0;
  std::set<OutPoint> seen_inputs;
  // Total value of slashed bond/unbond inputs; the single SCBURN output must carry exactly this.
  std::uint64_t slashed_sum = 0;
  bool has_slash_input = false;
  for (const auto& out : tx.outputs) {
    // Prevent uint64_t overflow when accumulating output values
    if (out_sum > std::numeric_limits<std::uint64_t>::max() - out.value) {
      return {false, "output sum overflow", 0};
    }
    out_sum += out.value;
  }

  // Every signature covers the transaction and all spent outputs; both are hashed once, at the first
  // signature checked (per input, validation was quadratic in the input count).
  std::optional<TxSighashParts> sighash;
  const auto sighash_parts = [&]() -> const TxSighashParts* {
    if (!sighash.has_value()) {
      std::vector<TxOut> all;
      all.reserve(tx.inputs.size());
      for (const auto& input : tx.inputs) {
        const auto found = utxos.find(OutPoint{input.prev_txid, input.prev_index});
        if (found == utxos.end()) return nullptr;
        all.push_back(found->second.out);
      }
      sighash = tx_sighash_parts(tx, all);
      if (!sighash.has_value()) return nullptr;
    }
    return &*sighash;
  };

  for (std::uint32_t i = 0; i < tx.inputs.size(); ++i) {
    const auto& in = tx.inputs[i];
    if (in.sequence != 0xFFFFFFFF) return {false, "sequence must be FFFFFFFF", 0};
    OutPoint op{in.prev_txid, in.prev_index};
    if (!seen_inputs.insert(op).second) return {false, "duplicate input outpoint", 0};
    auto it = utxos.find(op);
    if (it == utxos.end()) return {false, "missing utxo", 0};

    const TxOut& prev_out = it->second.out;

    std::array<std::uint8_t, 20> pkh{};
    if (is_p2pkh_script_pubkey(prev_out.script_pubkey, &pkh)) {
      Sig64 sig{};
      PubKey32 pub{};
      if (!is_p2pkh_script_sig(in.script_sig, &sig, &pub)) return {false, "bad script_sig", 0};
      const auto derived = crypto::h160(Bytes(pub.begin(), pub.end()));
      if (!std::equal(derived.begin(), derived.end(), pkh.begin())) {
        return {false, "pubkey hash mismatch", 0};
      }

      const auto* parts = sighash_parts();
      if (parts == nullptr) return {false, "missing utxo", 0};
      const auto msg = signing_message_for_input(*chain_domain, *parts, i);
      std::string budget_error;
      if (!consume_verify_budget(&verify_budget_remaining, 1, &budget_error)) return {false, budget_error, 0};
      if (!crypto::ed25519_verify(msg, sig, pub)) return {false, "signature invalid", 0};
      if (in_sum > std::numeric_limits<std::uint64_t>::max() - prev_out.value) {
        return {false, "input sum overflow", 0};
      }
      in_sum += prev_out.value;
      continue;
    }

    if (const auto lock = parse_height_lock_script(prev_out.script_pubkey); lock.has_value()) {
      // The spending block's height decides; without it (no context) the input cannot be judged.
      if (!ctx) return {false, "height-locked input needs a block height", 0};
      Sig64 sig{};
      PubKey32 pub{};
      if (!is_p2pkh_script_sig(in.script_sig, &sig, &pub)) return {false, "bad script_sig", 0};
      const auto derived = crypto::h160(Bytes(pub.begin(), pub.end()));
      std::array<std::uint8_t, 20> spender{};
      std::copy(derived.begin(), derived.end(), spender.begin());
      if (!script_spendable_by(prev_out.script_pubkey, spender, ctx->current_height)) {
        const bool is_beneficiary = spender == lock->beneficiary_pkh;
        return {false, is_beneficiary ? "height lock not reached" : "pubkey hash mismatch", 0};
      }
      const auto* parts = sighash_parts();
      if (parts == nullptr) return {false, "missing utxo", 0};
      const auto msg = signing_message_for_input(*chain_domain, *parts, i);
      std::string budget_error;
      if (!consume_verify_budget(&verify_budget_remaining, 1, &budget_error)) return {false, budget_error, 0};
      if (!crypto::ed25519_verify(msg, sig, pub)) return {false, "signature invalid", 0};
      if (in_sum > std::numeric_limits<std::uint64_t>::max() - prev_out.value) {
        return {false, "input sum overflow", 0};
      }
      in_sum += prev_out.value;
      continue;
    }

    PubKey32 bond_pub{};
    if (is_validator_register_script(prev_out.script_pubkey, &bond_pub)) {
      if (!ctx || !ctx->validators) return {false, "bond spend requires validator context", 0};

      SlashEvidence evidence;
      EarlyTimeSignatureEvidence early;
      if (parse_early_time_signature_script_sig(in.script_sig, &early)) {
        const auto slash_error =
            check_early_time_signature_slash(tx, early, bond_pub, *ctx, *chain_domain, &verify_budget_remaining);
        if (!slash_error.empty()) return {false, slash_error, 0};
        has_slash_input = true;
        slashed_sum += prev_out.value;  // bounded by the guarded in_sum below
      } else if (parse_slash_script_sig(in.script_sig, &evidence)) {
        if (tx.outputs.size() != 1) return {false, "slash tx must have exactly one output", 0};
        Hash32 burn_hash{};
        if (!is_burn_script(tx.outputs[0].script_pubkey, &burn_hash)) return {false, "slash output must be SCBURN", 0};
        const Hash32 evh = crypto::sha256d(evidence.raw_blob);
        if (burn_hash != evh) return {false, "slash evidence hash mismatch", 0};

        if (evidence.a.height != evidence.b.height || evidence.a.round != evidence.b.round) {
          return {false, "invalid equivocation evidence height/round", 0};
        }
        if (evidence.a.frontier_transition_id == evidence.b.frontier_transition_id) {
          return {false, "invalid equivocation evidence transition_id", 0};
        }
        if (evidence.a.validator_pubkey != evidence.b.validator_pubkey) return {false, "evidence pubkey mismatch", 0};
        if (evidence.a.validator_pubkey != bond_pub) return {false, "evidence pubkey must match bond", 0};

        const auto a_msg = slash_vote_signing_message(*chain_domain, evidence.kind, evidence.a);
        const auto b_msg = slash_vote_signing_message(*chain_domain, evidence.kind, evidence.b);
        std::string budget_error;
        if (!consume_verify_budget(&verify_budget_remaining, 2, &budget_error)) return {false, budget_error, 0};
        if (!crypto::ed25519_verify(a_msg, evidence.a.signature, evidence.a.validator_pubkey)) {
          return {false, "invalid evidence signature a", 0};
        }
        if (!crypto::ed25519_verify(b_msg, evidence.b.signature, evidence.b.validator_pubkey)) {
          return {false, "invalid evidence signature b", 0};
        }
        if (!ctx->is_committee_member) return {false, "slash spend requires committee context", 0};
        if (!ctx->is_committee_member(evidence.a.validator_pubkey, evidence.a.height, evidence.a.round)) {
          return {false, "slash evidence validator not in committee", 0};
        }
        has_slash_input = true;
        slashed_sum += prev_out.value;  // bounded by the guarded in_sum below
      } else {
        // UNBOND path
        if (tx.outputs.size() != 1) return {false, "unbond tx must have exactly one output", 0};
        auto info = ctx->validators->get(bond_pub);
        if (!info.has_value()) return {false, "unknown validator for bond output", 0};
        if (info->status == consensus::ValidatorStatus::BANNED) {
          return {false, "banned validator bond must be slashed, not unbonded", 0};
        }
        PubKey32 out_pub{};
        if (!is_validator_unbond_script(tx.outputs[0].script_pubkey, &out_pub)) {
          return {false, "unbond tx must output SCVALUNB", 0};
        }
        if (out_pub != bond_pub) return {false, "unbond pubkey mismatch", 0};

        Sig64 sig{};
        PubKey32 pub{};
        if (!is_p2pkh_script_sig(in.script_sig, &sig, &pub)) return {false, "bad unbond auth script_sig", 0};
        if (pub != bond_pub) return {false, "unbond auth pubkey mismatch", 0};
        const auto* parts = sighash_parts();
        if (parts == nullptr) return {false, "missing utxo", 0};
        const auto msg = unbond_message_for_input(*chain_domain, *parts, i);
        std::string budget_error;
        if (!consume_verify_budget(&verify_budget_remaining, 1, &budget_error)) return {false, budget_error, 0};
        if (!crypto::ed25519_verify(msg, sig, pub)) return {false, "unbond signature invalid", 0};
      }
      if (in_sum > std::numeric_limits<std::uint64_t>::max() - prev_out.value) {
        return {false, "input sum overflow", 0};
      }
      in_sum += prev_out.value;
      continue;
    }

    PubKey32 unbond_pub{};
    if (is_validator_unbond_script(prev_out.script_pubkey, &unbond_pub)) {
      if (!ctx || !ctx->validators) return {false, "unbond spend requires validator context", 0};
      auto info = ctx->validators->get(unbond_pub);
      if (!info.has_value()) return {false, "unknown validator for unbond output", 0};
      SlashEvidence evidence;
      EarlyTimeSignatureEvidence early;
      if (parse_early_time_signature_script_sig(in.script_sig, &early)) {
        const auto slash_error =
            check_early_time_signature_slash(tx, early, unbond_pub, *ctx, *chain_domain, &verify_budget_remaining);
        if (!slash_error.empty()) return {false, slash_error, 0};
        has_slash_input = true;
        slashed_sum += prev_out.value;  // bounded by the guarded in_sum below
        if (in_sum > std::numeric_limits<std::uint64_t>::max() - prev_out.value) {
          return {false, "input sum overflow", 0};
        }
        in_sum += prev_out.value;
        continue;
      }
      if (parse_slash_script_sig(in.script_sig, &evidence)) {
        if (tx.outputs.size() != 1) return {false, "slash tx must have exactly one output", 0};
        Hash32 burn_hash{};
        if (!is_burn_script(tx.outputs[0].script_pubkey, &burn_hash)) return {false, "slash output must be SCBURN", 0};
        const Hash32 evh = crypto::sha256d(evidence.raw_blob);
        if (burn_hash != evh) return {false, "slash evidence hash mismatch", 0};
        if (evidence.a.height != evidence.b.height || evidence.a.round != evidence.b.round) {
          return {false, "invalid equivocation evidence height/round", 0};
        }
        if (evidence.a.frontier_transition_id == evidence.b.frontier_transition_id) {
          return {false, "invalid equivocation evidence transition_id", 0};
        }
        if (evidence.a.validator_pubkey != evidence.b.validator_pubkey) return {false, "evidence pubkey mismatch", 0};
        if (evidence.a.validator_pubkey != unbond_pub) return {false, "evidence pubkey must match unbond output", 0};
        const auto a_msg = slash_vote_signing_message(*chain_domain, evidence.kind, evidence.a);
        const auto b_msg = slash_vote_signing_message(*chain_domain, evidence.kind, evidence.b);
        std::string budget_error;
        if (!consume_verify_budget(&verify_budget_remaining, 2, &budget_error)) return {false, budget_error, 0};
        if (!crypto::ed25519_verify(a_msg, evidence.a.signature, evidence.a.validator_pubkey)) {
          return {false, "invalid evidence signature a", 0};
        }
        if (!crypto::ed25519_verify(b_msg, evidence.b.signature, evidence.b.validator_pubkey)) {
          return {false, "invalid evidence signature b", 0};
        }
        if (!ctx->is_committee_member) return {false, "slash spend requires committee context", 0};
        if (!ctx->is_committee_member(evidence.a.validator_pubkey, evidence.a.height, evidence.a.round)) {
          return {false, "slash evidence validator not in committee", 0};
        }
        has_slash_input = true;
        slashed_sum += prev_out.value;  // bounded by the guarded in_sum below
        if (in_sum > std::numeric_limits<std::uint64_t>::max() - prev_out.value) {
          return {false, "input sum overflow", 0};
        }
        in_sum += prev_out.value;
        continue;
      }
      if (!ctx->validators->can_withdraw_bond(unbond_pub, ctx->current_height, ctx->unbond_delay_blocks)) {
        return {false, "unbond delay not reached", 0};
      }
      if (ctx->timed_bond_lien && ctx->timed_bond_lien(unbond_pub, ctx->current_height)) {
        return {false, "bond held by a pending long time lock", 0};
      }

      Sig64 sig{};
      PubKey32 pub{};
      if (!is_p2pkh_script_sig(in.script_sig, &sig, &pub)) return {false, "bad unbond-spend script_sig", 0};
      if (pub != unbond_pub) return {false, "unbond-spend pubkey mismatch", 0};
      const auto* parts = sighash_parts();
      if (parts == nullptr) return {false, "missing utxo", 0};
      const auto msg = signing_message_for_input(*chain_domain, *parts, i);
      std::string budget_error;
      if (!consume_verify_budget(&verify_budget_remaining, 1, &budget_error)) return {false, budget_error, 0};
      if (!crypto::ed25519_verify(msg, sig, pub)) return {false, "unbond-spend signature invalid", 0};

      for (const auto& o : tx.outputs) {
        if (!is_p2pkh_script_pubkey(o.script_pubkey, nullptr)) {
          return {false, "unbond output spend must go to P2PKH", 0};
        }
      }
      if (in_sum > std::numeric_limits<std::uint64_t>::max() - prev_out.value) {
        return {false, "input sum overflow", 0};
      }
      in_sum += prev_out.value;
      continue;
    }

    return {false, "unsupported prev script_pubkey", 0};
  }

  // Slash branches enforce exactly one SCBURN output; it must burn every slashed unit.
  if (has_slash_input && tx.outputs[0].value != slashed_sum) {
    return {false, "slash burn value mismatch", 0};
  }

  if (in_sum < out_sum) return {false, "negative fee", 0};
  std::uint64_t fee = in_sum - out_sum;
  // Validate max_fee policy for V1 transactions (consistent with V2)
  if (ctx && ctx->confidential_policy && fee > ctx->confidential_policy->max_fee) {
    return {false, "fee too large", 0};
  }
  return {true, "", fee};
}

AnyTxValidationResult validate_tx_v2(const TxV2& tx, size_t tx_index_in_block, const UtxoSetV2& utxos,
                                     const SpecialValidationContext* ctx) {
  AnyTxValidationResult out;
  out.cost.serialized_size = tx.serialize().size();
  std::size_t verify_budget_remaining = kMaxTxEd25519Verifies;

  if (!ctx || !ctx->confidential_policy) {
    out.error = "missing confidential policy context";
    return out;
  }
  const auto chain_domain = tx_chain_domain(ctx);
  if (!chain_domain) {
    out.error = "tx validation requires chain identity";
    return out;
  }
  const auto& policy = *ctx->confidential_policy;
  if (tx.version != static_cast<std::uint32_t>(TxVersionKind::CONFIDENTIAL_V2)) {
    out.error = "unsupported tx version";
    return out;
  }
  if (tx_index_in_block == 0) {
    out.error = "confidential coinbase not supported";
    return out;
  }
  if (tx.lock_time != 0) {
    out.error = "lock_time must be 0 in v2";
    return out;
  }
  if (tx.inputs.empty() || tx.outputs.empty()) {
    out.error = "tx inputs/outputs empty";
    return out;
  }
  if (tx.inputs.size() > policy.max_inputs_per_tx) {
    out.error = "tx has too many inputs";
    return out;
  }
  if (tx.outputs.size() > policy.max_outputs_per_tx) {
    out.error = "tx has too many outputs";
    return out;
  }
  if (tx.fee > policy.max_fee) {
    out.error = "fee too large";
    return out;
  }

  std::size_t confidential_input_count = 0;
  std::size_t confidential_output_count = 0;
  std::size_t total_range_proof_bytes = 0;
  const bool zero_excess_pubkey =
      std::all_of(tx.balance_proof.excess_pubkey.begin(), tx.balance_proof.excess_pubkey.end(),
                  [](std::uint8_t b) { return b == 0; });
  const bool zero_excess_sig =
      std::all_of(tx.balance_proof.excess_sig.begin(), tx.balance_proof.excess_sig.end(),
                  [](std::uint8_t b) { return b == 0; });
  std::vector<crypto::Commitment33> proof_commitments;
  std::vector<crypto::ProofBytes> proofs;
  std::uint64_t in_sum = 0;
  std::uint64_t out_sum = 0;
  std::set<OutPoint> seen_inputs;
  std::set<PubKey33> seen_confidential_spend_ids;
  std::vector<crypto::Commitment33> input_commitments;
  std::vector<crypto::Commitment33> non_excess_output_commitments;
  std::vector<ScriptAnnotatedOutput> scripted_outputs;

  if (!crypto::commitment_is_identity(tx.balance_proof.excess_commitment) &&
      !crypto::commitment_is_canonical(tx.balance_proof.excess_commitment)) {
    out.error = "invalid excess commitment";
    return out;
  }

  // The transaction hash every input signs, computed once at the first signature checked.
  std::optional<TxSighashParts> sighash;
  const auto sighash_parts = [&]() -> const TxSighashParts& {
    if (!sighash.has_value()) sighash = tx_sighash_parts_v2(tx);
    return *sighash;
  };

  for (std::size_t input_index = 0; input_index < tx.inputs.size(); ++input_index) {
    const auto& input = tx.inputs[input_index];
    const OutPoint op{input.prev_txid, input.prev_index};
    if (!seen_inputs.insert(op).second) {
      out.error = "duplicate input outpoint";
      return out;
    }
    auto it = utxos.find(op);
    if (it == utxos.end()) {
      out.error = "missing utxo";
      return out;
    }
    if (input.kind == TxInputKind::Confidential) {
      // SECURITY: reject before doing per-input signature work, not after the loop.
      if (++confidential_input_count > policy.max_confidential_inputs_per_tx) {
        out.error = "too many confidential inputs";
        return out;
      }
      if (!crypto::confidential_backend_status().excess_authorization_available) {
        out.error = "confidential inputs unsupported by zkp backend";
        return out;
      }
      if (input.sequence != 0xFFFFFFFF) {
        out.error = "sequence must be FFFFFFFF";
        return out;
      }
      if (it->second.kind != UtxoOutputKind::Confidential) {
        out.error = "confidential input cannot spend transparent utxo";
        return out;
      }
      const auto& prev_out = std::get<UtxoConfidentialData>(it->second.body);
      const auto& witness = std::get<ConfidentialInputWitnessV2>(input.witness);
      if (!crypto::compressed_pubkey33_is_canonical(witness.one_time_pubkey)) {
        out.error = "invalid confidential input one_time_pubkey";
        return out;
      }
      if (!seen_confidential_spend_ids.insert(witness.one_time_pubkey).second) {
        out.error = "duplicate confidential spend id";
        return out;
      }
      if (witness.one_time_pubkey != prev_out.one_time_pubkey) {
        out.error = "confidential input one_time_pubkey mismatch";
        return out;
      }
      const auto msg =
          signing_message_for_input_v2(*chain_domain, sighash_parts(), static_cast<std::uint32_t>(input_index));
      Hash32 msg32{};
      std::copy(msg.begin(), msg.end(), msg32.begin());
      if (!consume_verify_budget(&verify_budget_remaining, 1, &out.error)) return out;
      if (!crypto::verify_schnorr_authorization(msg32, witness.one_time_pubkey, witness.spend_sig)) {
        out.error = "confidential input authorization invalid";
        return out;
      }
      input_commitments.push_back(prev_out.value_commitment);
      continue;
    }
    if (it->second.kind != UtxoOutputKind::Transparent) {
      out.error = "transparent input cannot spend confidential utxo";
      return out;
    }
    const auto& prev_out = std::get<UtxoTransparentData>(it->second.body).out;
    if (input.sequence != 0xFFFFFFFF) {
      out.error = "sequence must be FFFFFFFF";
      return out;
    }
    std::array<std::uint8_t, 20> pkh{};
    if (!is_p2pkh_script_pubkey(prev_out.script_pubkey, &pkh)) {
      out.error = "v2 transparent inputs currently support P2PKH only";
      return out;
    }
    const auto& witness = std::get<TransparentInputWitnessV2>(input.witness);
    Sig64 sig{};
    PubKey32 pub{};
    if (!is_p2pkh_script_sig(witness.script_sig, &sig, &pub)) {
      out.error = "bad script_sig";
      return out;
    }
    const auto derived = crypto::h160(Bytes(pub.begin(), pub.end()));
    if (!std::equal(derived.begin(), derived.end(), pkh.begin())) {
      out.error = "pubkey hash mismatch";
      return out;
    }
    const auto msg =
        signing_message_for_input_v2(*chain_domain, sighash_parts(), static_cast<std::uint32_t>(input_index));
    if (!consume_verify_budget(&verify_budget_remaining, 1, &out.error)) return out;
    if (!crypto::ed25519_verify(msg, sig, pub)) {
      out.error = "signature invalid";
      return out;
    }
    if (in_sum > std::numeric_limits<std::uint64_t>::max() - prev_out.value) {
      out.error = "input sum overflow";
      return out;
    }
    in_sum += prev_out.value;
    input_commitments.push_back(crypto::transparent_amount_commitment(prev_out.value));
  }

  for (const auto& output : tx.outputs) {
    if (output.kind == TxOutputKind::Transparent) {
      const auto& transparent = std::get<TransparentTxOutV2>(output.body);
      // Prevent uint64_t overflow when accumulating transparent output values
      if (out_sum > std::numeric_limits<std::uint64_t>::max() - transparent.value) {
        out.error = "output sum overflow";
        return out;
      }
      out_sum += transparent.value;
      scripted_outputs.push_back(ScriptAnnotatedOutput{static_cast<std::uint32_t>(scripted_outputs.size()),
                                                       transparent.value, transparent.script_pubkey});
      non_excess_output_commitments.push_back(crypto::transparent_amount_commitment(transparent.value));
      continue;
    }
    if (++confidential_output_count > policy.max_confidential_outputs_per_tx) {
      out.error = "too many confidential outputs";
      return out;
    }
    if (!crypto::confidential_backend_status().confidential_outputs_supported) {
      out.error = "confidential outputs unsupported by zkp backend";
      return out;
    }
    const auto& confidential = std::get<ConfidentialTxOutV2>(output.body);
    if (!crypto::commitment_is_canonical(confidential.value_commitment)) {
      out.error = "invalid confidential value commitment";
      return out;
    }
    if (!crypto::compressed_pubkey33_is_canonical(confidential.one_time_pubkey)) {
      out.error = "invalid confidential one_time_pubkey";
      return out;
    }
    if (!crypto::compressed_pubkey33_is_canonical(confidential.ephemeral_pubkey)) {
      out.error = "invalid confidential ephemeral_pubkey";
      return out;
    }
    if (confidential.memo.size() > policy.max_memo_bytes) {
      out.error = "confidential memo too large";
      return out;
    }
    if (confidential.range_proof.bytes.empty()) {
      out.error = "missing confidential range proof";
      return out;
    }
    if (confidential.range_proof.bytes.size() > policy.max_range_proof_bytes) {
      out.error = "confidential range proof too large";
      return out;
    }
    // Header-only, so it runs before any proof verification.
    if (!crypto::range_proof_has_canonical_shape(confidential.range_proof)) {
      out.error = "range-proof-shape-invalid";
      return out;
    }
    total_range_proof_bytes += confidential.range_proof.bytes.size();
    proof_commitments.push_back(confidential.value_commitment);
    proofs.push_back(confidential.range_proof);
    non_excess_output_commitments.push_back(confidential.value_commitment);
  }

  if (confidential_input_count > policy.max_confidential_inputs_per_tx) {
    out.error = "too many confidential inputs";
    return out;
  }
  if (confidential_output_count > policy.max_confidential_outputs_per_tx) {
    out.error = "too many confidential outputs";
    return out;
  }
  if (total_range_proof_bytes > policy.max_total_proof_bytes_per_tx) {
    out.error = "too many proof bytes";
    return out;
  }
  if (!validate_special_script_semantics(scripted_outputs, txv2_input_outpoints(tx), ctx, &verify_budget_remaining,
                                         &out.error)) {
    return out;
  }
  // Fee validation:
  // 1. Pure transparent: transparent inputs must EXACTLY match transparent outputs + fee
  // 2. Transparent inputs with confidential outputs: transparent inputs must cover transparent outputs + fee;
  //    the remainder funds the confidential outputs (verified by commitment tally)
  // 3. Confidential inputs exist: commitment tally handles the full balance; no transparent-side constraint needed
  if (confidential_input_count == 0 && confidential_output_count == 0) {
    // Case 1: Pure transparent - strict fee check
    if (in_sum < out_sum || in_sum - out_sum != tx.fee) {
      out.error = "fee mismatch";
      return out;
    }
  } else if (confidential_input_count == 0) {
    // Case 2: Transparent inputs with confidential outputs
    // Transparent inputs must cover transparent outputs + fee; rest funds confidential outputs
    if (in_sum < tx.fee || in_sum - tx.fee < out_sum) {
      out.error = "fee mismatch: transparent inputs cannot cover hidden output value";
      return out;
    }
  }
  // Case 3: Confidential inputs exist - commitment tally handles the full balance

  non_excess_output_commitments.push_back(crypto::transparent_amount_commitment(tx.fee));

  std::vector<crypto::Commitment33> negative_commitments = non_excess_output_commitments;
  negative_commitments.push_back(tx.balance_proof.excess_commitment);
  if (!crypto::verify_commitment_tally(input_commitments, negative_commitments)) {
    out.error = "commitment balance mismatch";
    return out;
  }

  if (crypto::commitment_is_identity(tx.balance_proof.excess_commitment)) {
    if (!zero_excess_pubkey || !zero_excess_sig) {
      out.error = "identity excess must not carry authorization";
      return out;
    }
  } else {
    if (!crypto::confidential_backend_status().excess_authorization_available) {
      out.error = "excess authorization unsupported by zkp backend";
      return out;
    }
    if (!crypto::xonly_pubkey32_is_canonical(tx.balance_proof.excess_pubkey)) {
      out.error = "invalid excess pubkey";
      return out;
    }
    const auto msg = balance_proof_message_v2(*chain_domain, tx);
    if (!msg.has_value()) {
      out.error = "balance proof sighash failed";
      return out;
    }
    if (!crypto::verify_excess_authorization(*msg, tx.balance_proof.excess_commitment,
                                             tx.balance_proof.excess_pubkey, tx.balance_proof.excess_sig)) {
      out.error = "excess authorization invalid";
      return out;
    }
  }

  // DoS ordering: range-proof verification is by far the most expensive check, so it runs last, after
  // the cheap shape checks, fee checks, commitment tally and excess signature have all passed.
  if (!proof_commitments.empty() && !crypto::verify_output_range_proofs_batch(proof_commitments, proofs)) {
    out.error = "range proof invalid";
    return out;
  }

  out.ok = true;
  out.cost.fee = tx.fee;
  // Same weight the block-level cap charges (execute_frontier_slice), so mempool scoring and
  // block packing agree with consensus.
  out.cost.confidential_verify_weight = txv2_confidential_verify_weight(tx);
  return out;
}

std::uint64_t txv2_confidential_verify_weight(const TxV2& tx) {
  std::uint64_t weight = 0;
  for (const auto& input : tx.inputs) {
    if (input.kind == TxInputKind::Confidential) weight += kConfidentialSignatureVerifyWeight;
  }
  for (const auto& output : tx.outputs) {
    if (output.kind != TxOutputKind::Confidential) continue;
    weight += std::get<ConfidentialTxOutV2>(output.body).range_proof.bytes.size() + kConfidentialOutputVerifyWeight;
  }
  if (!crypto::commitment_is_identity(tx.balance_proof.excess_commitment)) weight += kConfidentialSignatureVerifyWeight;
  if (weight != 0) weight += kConfidentialTxBaseVerifyWeight;
  return weight;
}

std::uint64_t any_tx_confidential_verify_weight(const AnyTx& tx) {
  if (const auto* v2 = std::get_if<TxV2>(&tx)) return txv2_confidential_verify_weight(*v2);
  return 0;
}

namespace {
bool tx_has_burn_output(const AnyTx& tx) {
  if (const auto* v1 = std::get_if<Tx>(&tx)) {
    for (const auto& out : v1->outputs) {
      if (is_burn_script(out.script_pubkey, nullptr)) return true;
    }
    return false;
  }
  for (const auto& out : std::get<TxV2>(tx).outputs) {
    if (out.kind == TxOutputKind::Transparent &&
        is_burn_script(std::get<TransparentTxOutV2>(out.body).script_pubkey, nullptr)) {
      return true;
    }
  }
  return false;
}
}  // namespace

AnyTxValidationResult validate_any_tx(const AnyTx& tx, size_t tx_index_in_block, const UtxoSetV2& utxos,
                                      const SpecialValidationContext* ctx) {
  auto result = validate_any_tx_without_base_fee(tx, tx_index_in_block, utxos, ctx);
  // Exempt: a timed body (its fee was prepaid) and a slash (its burn output must carry the whole
  // slashed bond, so it cannot pay a fee, and congestion must not stop punishment).
  if (result.ok && ctx && ctx->base_fee_per_kib > 0 && !ctx->timed_body && !tx_has_burn_output(tx)) {
    const auto required = consensus::required_base_fee_units(ctx->base_fee_per_kib, result.cost.serialized_size);
    if (result.cost.fee < required) {
      result.ok = false;
      result.error = "fee below base fee (needs " + std::to_string(required) + ")";
    }
  }
  return result;
}

AnyTxValidationResult validate_any_tx_without_base_fee(const AnyTx& tx, size_t tx_index_in_block, const UtxoSetV2& utxos,
                                                       const SpecialValidationContext* ctx) {
  return std::visit(
      [&](const auto& value) -> AnyTxValidationResult {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, Tx>) {
          const auto vr = validate_tx(value, tx_index_in_block, legacy_transparent_view(utxos, value), ctx);
          return AnyTxValidationResult{
              .ok = vr.ok,
              .error = vr.error,
              .cost = TxValidationCost{.fee = vr.fee, .confidential_verify_weight = 0, .serialized_size = value.serialize().size()},
          };
        } else {
          return validate_tx_v2(value, tx_index_in_block, utxos, ctx);
        }
      },
      tx);
}

void apply_any_tx_to_utxo(const AnyTx& tx, UtxoSetV2& utxos) {
  std::visit(
      [&](const auto& value) {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, Tx>) {
          for (const auto& in : value.inputs) {
            utxos.erase(OutPoint{in.prev_txid, in.prev_index});
          }
          const Hash32 txid = value.txid();
          for (std::uint32_t out_i = 0; out_i < value.outputs.size(); ++out_i) {
            // Data, burn and upgrade-signal outputs are never spendable; burned value goes to the reserve.
            if (is_data_output_script(value.outputs[out_i].script_pubkey) ||
                is_burn_script(value.outputs[out_i].script_pubkey, nullptr) ||
                parse_upgrade_signal_script(value.outputs[out_i].script_pubkey, nullptr)) {
              continue;
            }
            utxos[OutPoint{txid, out_i}] = UtxoEntryV2{value.outputs[out_i]};
          }
        } else {
          for (const auto& in : value.inputs) {
            utxos.erase(OutPoint{in.prev_txid, in.prev_index});
          }
          const Hash32 txid = value.txid();
          for (std::uint32_t out_i = 0; out_i < value.outputs.size(); ++out_i) {
            const auto& out = value.outputs[out_i];
            if (out.kind == TxOutputKind::Transparent) {
              const auto& transparent = std::get<TransparentTxOutV2>(out.body);
              if (is_data_output_script(transparent.script_pubkey) || is_burn_script(transparent.script_pubkey, nullptr)) {
                continue;  // never spendable
              }
              utxos[OutPoint{txid, out_i}] = UtxoEntryV2{TxOut{transparent.value, transparent.script_pubkey}};
            } else {
              const auto& confidential = std::get<ConfidentialTxOutV2>(out.body);
              UtxoEntryV2 entry;
              entry.kind = UtxoOutputKind::Confidential;
              entry.body = UtxoConfidentialData{
                  .value_commitment = confidential.value_commitment,
                  .one_time_pubkey = confidential.one_time_pubkey,
                  .ephemeral_pubkey = confidential.ephemeral_pubkey,
                  .scan_tag = confidential.scan_tag,
                  .memo = confidential.memo,
              };
              utxos[OutPoint{txid, out_i}] = std::move(entry);
            }
          }
        }
      },
      tx);
}

}  // namespace finalis
