// SPDX-License-Identifier: MIT

#include "genesis/genesis.hpp"

#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <set>
#include <sstream>

#include "codec/bytes.hpp"
#include "crypto/hash.hpp"
#include "utxo/tx.hpp"

namespace finalis::genesis {
namespace {

constexpr char kPrefix[] = "SCGENV1";

std::optional<std::string> find_string(const std::string& json, const std::string& key) {
  try {
    const auto parsed = nlohmann::json::parse(json);
    if (!parsed.is_object() || !parsed.contains(key) || !parsed.at(key).is_string()) return std::nullopt;
    return parsed.at(key).get<std::string>();
  } catch (const nlohmann::json::exception&) { return std::nullopt; }
}

std::optional<std::uint64_t> find_u64(const std::string& json, const std::string& key) {
  try {
    const auto parsed = nlohmann::json::parse(json);
    if (!parsed.is_object() || !parsed.contains(key) || !parsed.at(key).is_number_unsigned()) return std::nullopt;
    return parsed.at(key).get<std::uint64_t>();
  } catch (const nlohmann::json::exception&) { return std::nullopt; }
}

std::optional<std::vector<std::string>> find_string_array(const std::string& json, const std::string& key) {
  try {
    const auto parsed = nlohmann::json::parse(json);
    if (!parsed.is_object() || !parsed.contains(key) || !parsed.at(key).is_array()) return std::nullopt;
    return parsed.at(key).get<std::vector<std::string>>();
  } catch (const nlohmann::json::exception&) { return std::nullopt; }
}

bool parse_pubkey_hex(const std::string& s, PubKey32* out) {
  auto b = hex_decode(s);
  if (!b.has_value() || b->size() != 32) return false;
  std::copy(b->begin(), b->end(), out->begin());
  return true;
}

std::string quote(const std::string& s) {
  std::string out;
  out.reserve(s.size() + 2);
  for (char c : s) {
    if (c == '\\' || c == '"') out.push_back('\\');
    out.push_back(c);
  }
  return out;
}

bool has_suffix(const std::string& s, const std::string& suff) {
  if (s.size() < suff.size()) return false;
  return std::equal(suff.rbegin(), suff.rend(), s.rbegin(), [](char a, char b) {
    return std::tolower(static_cast<unsigned char>(a)) == std::tolower(static_cast<unsigned char>(b));
  });
}

}  // namespace

std::optional<Document> parse_json(const std::string& json_text, std::string* err) {
  Document d;

  nlohmann::json parsed;
  try {
    // FIX: Parse the complete document structurally; regex cannot safely handle
    // escaped strings, nested objects, or arbitrary whitespace in genesis data.
    parsed = nlohmann::json::parse(json_text);
  } catch (const nlohmann::json::exception&) {
    if (err) *err = "invalid genesis.json";
    return std::nullopt;
  }
  if (!parsed.is_object() || !parsed.contains("initial_committee_params") ||
      !parsed.at("initial_committee_params").is_object()) {
    if (err) *err = "missing required genesis.json fields";
    return std::nullopt;
  }
  const auto committee_params_json = parsed.at("initial_committee_params").dump();

  auto version = find_u64(json_text, "version");
  auto network_name = find_string(json_text, "network_name");
  auto protocol_version = find_u64(json_text, "protocol_version");
  auto network_id_hex = find_string(json_text, "network_id_hex");
  auto magic = find_u64(json_text, "magic");
  auto genesis_time_unix = find_u64(json_text, "genesis_time_unix");
  auto initial_height = find_u64(json_text, "initial_height");
  auto validators = find_string_array(json_text, "initial_validators");
  auto initial_active_set_size = find_u64(json_text, "initial_active_set_size");
  auto min_committee = find_u64(committee_params_json, "min_committee");
  auto max_committee = find_u64(committee_params_json, "max_committee");
  auto sizing_rule = find_string(committee_params_json, "sizing_rule");
  auto c = find_u64(committee_params_json, "C");
  auto monetary_params_ref = find_string(json_text, "monetary_params_ref");

  if (!version || !network_name || !protocol_version || !network_id_hex || !magic || !genesis_time_unix ||
      !initial_height || !validators || !initial_active_set_size || !min_committee || !max_committee || !sizing_rule ||
      !c || !monetary_params_ref) {
    if (err) *err = "missing required genesis.json fields";
    return std::nullopt;
  }

  auto nid = hex_decode(*network_id_hex);
  if (!nid.has_value() || nid->size() != 16) {
    if (err) *err = "network_id_hex must be 16 bytes hex";
    return std::nullopt;
  }

  d.version = static_cast<std::uint32_t>(*version);
  d.network_name = *network_name;
  d.protocol_version = static_cast<std::uint32_t>(*protocol_version);
  std::copy(nid->begin(), nid->end(), d.network_id.begin());
  d.magic = static_cast<std::uint32_t>(*magic);
  d.genesis_time_unix = *genesis_time_unix;
  d.initial_height = *initial_height;
  d.initial_active_set_size = static_cast<std::uint32_t>(*initial_active_set_size);
  d.initial_committee_params.min_committee = static_cast<std::uint32_t>(*min_committee);
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(*max_committee);
  d.initial_committee_params.sizing_rule = *sizing_rule;
  d.initial_committee_params.c = static_cast<std::uint32_t>(*c);
  d.monetary_params_ref = *monetary_params_ref;

  d.initial_validators.clear();
  for (const auto& s : *validators) {
    PubKey32 pk{};
    if (!parse_pubkey_hex(s, &pk)) {
      if (err) *err = "invalid validator pubkey hex";
      return std::nullopt;
    }
    d.initial_validators.push_back(pk);
  }
  // Parallel arrays; absent means none (validate_document requires one per validator).
  const auto bls_keys = find_string_array(json_text, "initial_validator_bls_pubkeys");
  const auto bls_pops = find_string_array(json_text, "initial_validator_bls_pops");
  d.initial_validator_bls.clear();
  if (bls_keys.has_value() != bls_pops.has_value() || (bls_keys && bls_keys->size() != bls_pops->size())) {
    if (err) *err = "initial_validator_bls_pubkeys / _pops mismatch";
    return std::nullopt;
  }
  const std::vector<std::string> no_strings;
  const auto& bls_key_hex = bls_keys.has_value() ? *bls_keys : no_strings;
  const auto& bls_pop_hex = bls_pops.has_value() ? *bls_pops : no_strings;  // same size: checked above
  for (std::size_t i = 0; i < bls_key_hex.size(); ++i) {
    const auto k = hex_decode(bls_key_hex[i]);
    const auto p = hex_decode(bls_pop_hex[i]);
    if (!k || k->size() != crypto::kBlsPublicKeyBytes || !p || p->size() != crypto::kBlsSignatureBytes) {
      if (err) *err = "invalid validator bls hex";
      return std::nullopt;
    }
    ValidatorBls v;
    std::copy(k->begin(), k->end(), v.pubkey.begin());
    std::copy(p->begin(), p->end(), v.pop.begin());
    d.initial_validator_bls.push_back(v);
  }

  auto seeds = find_string_array(json_text, "seeds");
  if (seeds.has_value()) d.seeds = *seeds;
  auto note = find_string(json_text, "note");
  if (note.has_value()) d.note = *note;

  return d;
}

std::vector<crypto::BlsPublicKey> bls_keys_for(const Document& doc, const std::vector<PubKey32>& validators) {
  std::vector<crypto::BlsPublicKey> out;
  if (doc.initial_validator_bls.size() != doc.initial_validators.size()) return out;
  for (const auto& pub : validators) {
    const auto it = std::find(doc.initial_validators.begin(), doc.initial_validators.end(), pub);
    if (it == doc.initial_validators.end()) return {};
    out.push_back(doc.initial_validator_bls[static_cast<std::size_t>(it - doc.initial_validators.begin())].pubkey);
  }
  return out;
}

std::string to_json(const Document& d) {
  std::ostringstream oss;
  oss << "{\n";
  oss << "  \"version\": " << d.version << ",\n";
  oss << "  \"network_name\": \"" << quote(d.network_name) << "\",\n";
  oss << "  \"protocol_version\": " << d.protocol_version << ",\n";
  oss << "  \"network_id_hex\": \"" << hex_encode(Bytes(d.network_id.begin(), d.network_id.end())) << "\",\n";
  oss << "  \"magic\": " << d.magic << ",\n";
  oss << "  \"genesis_time_unix\": " << d.genesis_time_unix << ",\n";
  oss << "  \"initial_height\": " << d.initial_height << ",\n";
  oss << "  \"initial_validators\": [\n";
  for (std::size_t i = 0; i < d.initial_validators.size(); ++i) {
    oss << "    \"" << hex_encode(Bytes(d.initial_validators[i].begin(), d.initial_validators[i].end())) << "\"";
    if (i + 1 != d.initial_validators.size()) oss << ",";
    oss << "\n";
  }
  oss << "  ],\n";
  for (const bool pops : {false, true}) {
    oss << (pops ? "  \"initial_validator_bls_pops\": [\n" : "  \"initial_validator_bls_pubkeys\": [\n");
    for (std::size_t i = 0; i < d.initial_validator_bls.size(); ++i) {
      const auto& v = d.initial_validator_bls[i];
      oss << "    \"" << (pops ? hex_encode(Bytes(v.pop.begin(), v.pop.end())) : hex_encode(Bytes(v.pubkey.begin(), v.pubkey.end())))
          << "\"";
      if (i + 1 != d.initial_validator_bls.size()) oss << ",";
      oss << "\n";
    }
    oss << "  ],\n";
  }
  oss << "  \"initial_active_set_size\": " << d.initial_active_set_size << ",\n";
  oss << "  \"initial_committee_params\": {\n";
  oss << "    \"min_committee\": " << d.initial_committee_params.min_committee << ",\n";
  oss << "    \"max_committee\": " << d.initial_committee_params.max_committee << ",\n";
  oss << "    \"sizing_rule\": \"" << quote(d.initial_committee_params.sizing_rule) << "\",\n";
  oss << "    \"C\": " << d.initial_committee_params.c << "\n";
  oss << "  },\n";
  oss << "  \"monetary_params_ref\": \"" << quote(d.monetary_params_ref) << "\",\n";
  oss << "  \"seeds\": [";
  for (std::size_t i = 0; i < d.seeds.size(); ++i) {
    if (i) oss << ", ";
    oss << "\"" << quote(d.seeds[i]) << "\"";
  }
  oss << "],\n";
  oss << "  \"note\": \"" << quote(d.note) << "\"\n";
  oss << "}\n";
  return oss.str();
}

Bytes encode_bin(const Document& d) {
  codec::ByteWriter w;
  w.bytes(Bytes(kPrefix, kPrefix + 7));
  w.u32le(d.version);
  w.varbytes(Bytes(d.network_name.begin(), d.network_name.end()));
  w.u32le(d.protocol_version);
  w.bytes_fixed(d.network_id);
  w.u32le(d.magic);
  w.u64le(d.genesis_time_unix);
  w.u64le(d.initial_height);
  w.varint(d.initial_validators.size());
  for (const auto& pk : d.initial_validators) w.bytes_fixed(pk);
  w.varint(d.initial_validator_bls.size());
  for (const auto& v : d.initial_validator_bls) {
    w.bytes_fixed(v.pubkey);
    w.bytes_fixed(v.pop);
  }
  w.u32le(d.initial_active_set_size);
  w.u32le(d.initial_committee_params.min_committee);
  w.u32le(d.initial_committee_params.max_committee);
  w.varbytes(Bytes(d.initial_committee_params.sizing_rule.begin(), d.initial_committee_params.sizing_rule.end()));
  w.u32le(d.initial_committee_params.c);
  w.varbytes(Bytes(d.monetary_params_ref.begin(), d.monetary_params_ref.end()));
  w.varint(d.seeds.size());
  for (const auto& s : d.seeds) w.varbytes(Bytes(s.begin(), s.end()));
  w.varbytes(Bytes(d.note.begin(), d.note.end()));
  return w.take();
}

std::optional<Document> decode_bin(const Bytes& bin, std::string* err) {
  Document d;
  if (!codec::parse_exact(bin, [&](codec::ByteReader& r) {
        auto prefix = r.bytes(7);
        if (!prefix) return false;
        if (!std::equal(prefix->begin(), prefix->end(), kPrefix)) return false;

        auto version = r.u32le();
        auto network_name = r.varbytes();
        auto protocol_version = r.u32le();
        auto network_id = r.bytes_fixed<16>();
        auto magic = r.u32le();
        auto genesis_time_unix = r.u64le();
        auto initial_height = r.u64le();
        auto nvals = r.varint();
        if (!version || !network_name || !protocol_version || !network_id || !magic || !genesis_time_unix ||
            !initial_height || !nvals) {
          return false;
        }

        d.version = *version;
        d.network_name.assign(network_name->begin(), network_name->end());
        d.protocol_version = *protocol_version;
        d.network_id = *network_id;
        d.magic = *magic;
        d.genesis_time_unix = *genesis_time_unix;
        d.initial_height = *initial_height;

        d.initial_validators.clear();
        d.initial_validators.reserve(std::min<std::uint64_t>(*nvals, r.remaining()));
        for (std::uint64_t i = 0; i < *nvals; ++i) {
          auto pk = r.bytes_fixed<32>();
          if (!pk) return false;
          d.initial_validators.push_back(*pk);
        }
        auto nbls = r.varint();
        if (!nbls) return false;
        d.initial_validator_bls.clear();
        d.initial_validator_bls.reserve(std::min<std::uint64_t>(*nbls, r.remaining()));
        for (std::uint64_t i = 0; i < *nbls; ++i) {
          auto k = r.bytes_fixed<crypto::kBlsPublicKeyBytes>();
          auto p = r.bytes_fixed<crypto::kBlsSignatureBytes>();
          if (!k || !p) return false;
          d.initial_validator_bls.push_back(ValidatorBls{*k, *p});
        }

        auto active = r.u32le();
        auto minc = r.u32le();
        auto maxc = r.u32le();
        auto rule = r.varbytes();
        auto c = r.u32le();
        auto monetary = r.varbytes();
        auto seed_count = r.varint();
        if (!active || !minc || !maxc || !rule || !c || !monetary || !seed_count) return false;

        d.initial_active_set_size = *active;
        d.initial_committee_params.min_committee = *minc;
        d.initial_committee_params.max_committee = *maxc;
        d.initial_committee_params.sizing_rule.assign(rule->begin(), rule->end());
        d.initial_committee_params.c = *c;
        d.monetary_params_ref.assign(monetary->begin(), monetary->end());

        d.seeds.clear();
        d.seeds.reserve(std::min<std::uint64_t>(*seed_count, r.remaining()));
        for (std::uint64_t i = 0; i < *seed_count; ++i) {
          auto s = r.varbytes();
          if (!s) return false;
          d.seeds.emplace_back(s->begin(), s->end());
        }
        auto note = r.varbytes();
        if (!note) return false;
        d.note.assign(note->begin(), note->end());
        return true;
      })) {
    if (err) *err = "invalid genesis binary";
    return std::nullopt;
  }
  return d;
}

Hash32 hash_bin(const Bytes& bin) { return crypto::sha256d(bin); }
Hash32 hash_doc(const Document& doc) { return hash_bin(encode_bin(doc)); }

Hash32 block_id(const Document& doc) {
  const Hash32 ghash = hash_doc(doc);
  Bytes pre{'S', 'C', '-', 'G', 'E', 'N', 'E', 'S', 'I', 'S', '-', 'H', 'D', 'R', '-', 'V', '1'};
  pre.insert(pre.end(), ghash.begin(), ghash.end());

  BlockHeader h;
  h.prev_finalized_hash = zero_hash();
  h.height = 0;
  h.timestamp = doc.genesis_time_unix;
  h.merkle_root = crypto::sha256d(pre);
  auto vals = doc.initial_validators;
  std::sort(vals.begin(), vals.end());
  h.leader_pubkey = vals.empty() ? PubKey32{} : vals.front();
  h.round = 0;
  return h.block_id();
}

bool validate_document(const Document& doc, const NetworkConfig& cfg, std::string* err, std::size_t min_validators) {
  if (doc.version != kGenesisVersion) {
    if (err) *err = "unsupported genesis version";
    return false;
  }
  if (doc.network_name != cfg.name) {
    if (err) *err = "network_name mismatch";
    return false;
  }
  if (doc.protocol_version != cfg.protocol_version) {
    if (err) *err = "protocol_version mismatch";
    return false;
  }
  if (doc.network_id != cfg.network_id) {
    if (err) *err = "network_id mismatch";
    return false;
  }
  if (doc.magic != cfg.magic) {
    if (err) *err = "magic mismatch";
    return false;
  }
  if (doc.initial_height != 0) {
    if (err) *err = "initial_height must be 0";
    return false;
  }
  if (doc.initial_validators.size() < min_validators) {
    if (err) *err = "insufficient initial validators";
    return false;
  }
  if (doc.initial_active_set_size != doc.initial_validators.size()) {
    if (err) *err = "initial_active_set_size must equal validators.size";
    return false;
  }
  std::set<PubKey32> uniq(doc.initial_validators.begin(), doc.initial_validators.end());
  if (uniq.size() != doc.initial_validators.size()) {
    if (err) *err = "duplicate initial validators";
    return false;
  }
  // Every initial validator has a time-signature key with a proof of possession, keys unique.
  if (doc.initial_validator_bls.size() != doc.initial_validators.size()) {
    if (err) *err = "initial_validator_bls must have one entry per validator";
    return false;
  }
  std::set<crypto::BlsPublicKey> bls_uniq;
  for (const auto& v : doc.initial_validator_bls) {
    if (!crypto::bls_pop_verify(v.pubkey, v.pop)) {
      if (err) *err = "invalid initial validator bls proof";
      return false;
    }
    if (!bls_uniq.insert(v.pubkey).second) {
      if (err) *err = "duplicate initial validator bls key";
      return false;
    }
  }
  if (doc.initial_committee_params.max_committee == 0 ||
      doc.initial_committee_params.max_committee > cfg.max_committee) {
    if (err) *err = "invalid max_committee";
    return false;
  }
  if (doc.initial_committee_params.min_committee < 1 ||
      doc.initial_committee_params.min_committee > doc.initial_committee_params.max_committee) {
    if (err) *err = "invalid min_committee";
    return false;
  }
  return true;
}

std::optional<Document> load_from_path(const std::string& path, std::string* err) {
  std::ifstream in(path, std::ios::binary);
  if (!in.good()) {
    if (err) *err = "failed to open " + path;
    return std::nullopt;
  }
  std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  if (has_suffix(path, ".json")) return parse_json(raw, err);

  Bytes b(raw.begin(), raw.end());
  return decode_bin(b, err);
}

std::optional<Bytes> load_bin_from_path(const std::string& path, std::string* err) {
  std::ifstream in(path, std::ios::binary);
  if (!in.good()) {
    if (err) *err = "failed to open " + path;
    return std::nullopt;
  }
  std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  return Bytes(raw.begin(), raw.end());
}

bool write_bin_to_path(const std::string& path, const Bytes& bin, std::string* err) {
  std::filesystem::create_directories(std::filesystem::path(path).parent_path());
  std::ofstream out(path, std::ios::binary | std::ios::trunc);
  if (!out.good()) {
    if (err) *err = "failed to open output " + path;
    return false;
  }
  out.write(reinterpret_cast<const char*>(bin.data()), static_cast<std::streamsize>(bin.size()));
  if (!out.good()) {
    if (err) *err = "failed writing " + path;
    return false;
  }
  return true;
}

}  // namespace finalis::genesis
