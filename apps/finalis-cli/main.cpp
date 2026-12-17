// SPDX-License-Identifier: MIT

#include <openssl/evp.h>

#include <array>
#include <chrono>
#include <thread>
#include <ctime>
#include <deque>
#include <regex>
#include <stdexcept>
#include <fstream>
#include <iostream>
#include <cstdlib>
#include <iomanip>
#include <sstream>
#include <optional>
#include <set>
#include <string>
#include <algorithm>
#include <cctype>
#include <vector>
#include <filesystem>
#include <cstdio>
#ifdef _WIN32
#include <conio.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

#include "common/address.hpp"
#include "common/chain_id.hpp"
#include "common/minijson.hpp"
#include "common/network.hpp"
#include "common/paths.hpp"
#include "common/release_manifest.hpp"
#include "common/signed_message.hpp"
#include "common/socket_compat.hpp"
#include "common/wide_arith.hpp"
#include "common/version.hpp"
#include "consensus/confidential_supply.hpp"
#include "consensus/monetary.hpp"
#include "consensus/epoch_committee.hpp"
#include "consensus/epoch_tickets.hpp"
#include "consensus/randomness.hpp"
#include "crypto/ed25519.hpp"
#include "crypto/hash.hpp"
#include "crypto/secure_memory.hpp"
#include "genesis/embedded.hpp"
#include "genesis/genesis.hpp"
#include "common/keystore.hpp"
#include "lightserver/client.hpp"
#include "node/reachability_advice.hpp"
#include "onboarding/validator_onboarding.hpp"
#include "p2p/framing.hpp"
#include "p2p/messages.hpp"
#include "consensus/policy_hashcash.hpp"
#include "storage/db.hpp"
#include "storage/snapshot.hpp"
#include "utxo/signing.hpp"
#include "wallet/amount.hpp"
#include "wallet/light_verifier.hpp"
#include "wallet/utxo_selection.hpp"
#include "wallet/pending_sends.hpp"
#include "wallet/send_flow.hpp"
#include "wallet/verified_balance.hpp"

namespace {

// The network every command works on: mainnet, or testnet with --testnet anywhere on the command line.
const finalis::NetworkConfig* g_cli_network = &finalis::mainnet_network();

const finalis::NetworkConfig& cli_network() { return *g_cli_network; }

// The selected network's embedded genesis hash; zero when this build embeds none.
finalis::Hash32 embedded_genesis_hash_or_zero() {
  const auto embedded = finalis::genesis::embedded_genesis_for(cli_network().name);
  return embedded.has_value() ? embedded->hash : finalis::zero_hash();
}

// Chain domain an offline-built transaction is signed under (validate.hpp): the selected network
// and the genesis hash from --genesis-hash, else the network's embedded genesis.
std::optional<finalis::Hash32> offline_chain_domain(const std::string& genesis_hash_hex) {
  finalis::Hash32 genesis_hash = embedded_genesis_hash_or_zero();
  if (!genesis_hash_hex.empty()) {
    const auto parsed = finalis::hex_decode(genesis_hash_hex);
    if (!parsed || parsed->size() != 32) {
      std::cerr << "--genesis-hash must be 32-byte hex\n";
      return std::nullopt;
    }
    std::copy(parsed->begin(), parsed->end(), genesis_hash.begin());
  }
  if (genesis_hash == finalis::zero_hash()) {
    std::cerr << "no embedded " << cli_network().name << " genesis in this build: pass --genesis-hash <hex>\n";
    return std::nullopt;
  }
  return finalis::chain_domain_from_ids(cli_network().network_id, genesis_hash);
}

// Chain domain of the chain a lightserver serves; refuses a server on another network than the
// selected one.
std::optional<finalis::Hash32> rpc_chain_domain(const std::string& rpc_url, std::string* err) {
  const auto status = finalis::lightserver::rpc_get_status(rpc_url, err);
  if (!status.has_value()) {
    if (err) *err = finalis::lightserver::explain_rpc_error(rpc_url, *err);
    return std::nullopt;
  }
  const auto& net = cli_network();
  if (status->chain.network_id_hex != finalis::hex_encode(finalis::Bytes(net.network_id.begin(), net.network_id.end()))) {
    if (err) *err = "rpc endpoint serves network " + status->chain.network_name + ", not " + net.name;
    return std::nullopt;
  }
  const auto domain = finalis::chain_domain_from_hex(status->chain.network_id_hex, status->chain.genesis_hash_hex);
  if (!domain.has_value() && err) *err = "rpc endpoint reported a malformed chain identity";
  return domain;
}

// An address of the selected network; refuses one of the other network (sc1 vs tsc1).
std::optional<finalis::address::DecodedAddress> decode_network_address(const std::string& addr, const std::string& flag) {
  auto decoded = finalis::address::decode(addr);
  if (!decoded.has_value()) {
    std::cerr << "invalid " << flag << " address\n";
    return std::nullopt;
  }
  const auto hrp = finalis::keystore::hrp_for_network(cli_network().name);
  if (decoded->hrp != hrp) {
    std::cerr << flag << " is a " << decoded->hrp << "1 address; " << cli_network().name << " uses " << hrp << "1\n";
    return std::nullopt;
  }
  return decoded;
}

// --rpc overrides this; FINALIS_RPC sets it once for every command.
std::string default_rpc_url() {
  return finalis::lightserver::default_rpc_url(std::getenv("FINALIS_RPC"), cli_network().lightserver_default_port);
}

// A refused broadcast: machine fields first (scripts parse them), then advice for people.
// Any outcome but Sent. Ambiguous is not a refusal: the node may hold the transaction.
void print_broadcast_rejection(const finalis::lightserver::BroadcastResult& result) {
  const bool unknown = result.outcome == finalis::lightserver::BroadcastOutcome::Ambiguous;
  std::cout << (unknown ? "accepted=unknown\n" : "accepted=no\n");
  if (!result.error_code.empty()) std::cout << "error_code=" << result.error_code << "\n";
  if (!result.error_message.empty()) std::cout << "error_message=" << result.error_message << "\n";
  else if (!result.error.empty()) std::cout << "error_message=" << result.error << "\n";
  std::cout << "retryable=" << (result.retryable ? "yes" : "no") << "\n";
  std::cout << "retry_class=" << result.retry_class << "\n";
  if (!result.hint.empty()) std::cout << "hint=" << result.hint << "\n";
}

std::string short_pub_hex(const finalis::PubKey32& pub) {
  return finalis::hex_encode(finalis::Bytes(pub.begin(), pub.begin() + 4));
}

std::string short_hash_hex(const finalis::Hash32& hash) {
  return finalis::hex_encode(finalis::Bytes(hash.begin(), hash.begin() + 6));
}

const char* epoch_ticket_origin_name(finalis::consensus::EpochTicketOrigin origin) {
  switch (origin) {
    case finalis::consensus::EpochTicketOrigin::LOCAL:
      return "LOCAL";
    case finalis::consensus::EpochTicketOrigin::NETWORK:
      return "NETWORK";
    default:
      return "UNKNOWN";
  }
}

bool do_handshake_v0(finalis::net::SocketHandle fd) {
  finalis::p2p::VersionMsg v;
  v.timestamp = static_cast<std::uint64_t>(std::time(nullptr));
  v.nonce = 0xC011CAFE;
  v.start_height = 0;
  v.start_hash = finalis::zero_hash();

  if (!finalis::p2p::write_frame_fd(fd, finalis::p2p::Frame{finalis::p2p::MsgType::VERSION, finalis::p2p::ser_version(v)})) {
    return false;
  }

  bool got_version = false;
  bool got_verack = false;
  bool sent_verack = false;

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
  while (std::chrono::steady_clock::now() < deadline && (!got_version || !got_verack)) {
    auto f = finalis::p2p::read_frame_fd(fd);
    if (!f.has_value()) return false;
    if (f->msg_type == finalis::p2p::MsgType::VERSION) {
      auto pv = finalis::p2p::de_version(f->payload);
      if (!pv.has_value()) return false;
      got_version = true;
      if (!sent_verack) {
        if (!finalis::p2p::write_frame_fd(fd, finalis::p2p::Frame{finalis::p2p::MsgType::VERACK, {}})) {
          return false;
        }
        sent_verack = true;
      }
    } else if (f->msg_type == finalis::p2p::MsgType::VERACK) {
      got_verack = true;
    }
  }

  return got_version && got_verack;
}

std::optional<std::array<std::uint8_t, 32>> decode_hex32(const std::string& hex) {
  auto b = finalis::hex_decode(hex);
  if (!b.has_value() || b->size() != 32) return std::nullopt;
  std::array<std::uint8_t, 32> out{};
  std::copy(b->begin(), b->end(), out.begin());
  return out;
}

std::optional<std::array<std::uint8_t, 64>> decode_hex64(const std::string& hex) {
  auto b = finalis::hex_decode(hex);
  if (!b.has_value() || b->size() != 64) return std::nullopt;
  std::array<std::uint8_t, 64> out{};
  std::copy(b->begin(), b->end(), out.begin());
  return out;
}

std::optional<std::string> http_post_json(const std::string& url, const std::string& body,
                                          const std::string& bearer_token, std::string* err);
std::optional<std::string> http_post_json(const std::string& url, const std::string& body, std::string* err);
using HttpHeaders = std::vector<std::pair<std::string, std::string>>;
std::optional<std::string> http_post_json_with_headers(const std::string& url, const std::string& body,
                                                       const HttpHeaders& headers, std::string* err);

// The shared lightserver client: http:// and https:// (system trust store, or FINALIS_CA_FILE), a
// bounded response.
std::optional<std::string> http_post_json_with_headers(const std::string& url, const std::string& body,
                                                       const HttpHeaders& headers, std::string* err) {
  return finalis::lightserver::http_post_json_raw(url, body, headers, err);
}

std::optional<std::string> http_post_json(const std::string& url, const std::string& body,
                                          const std::string& bearer_token, std::string* err) {
  HttpHeaders headers;
  if (!bearer_token.empty()) headers.push_back({"Authorization", "Bearer " + bearer_token});
  return http_post_json_with_headers(url, body, headers, err);
}

std::optional<std::string> http_post_json(const std::string& url, const std::string& body, std::string* err) {
  return http_post_json(url, body, "", err);
}

std::optional<std::string> find_json_string(const std::string& json, const std::string& key) {
  std::regex re("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"");
  std::smatch m;
  if (!std::regex_search(json, m, re)) return std::nullopt;
  return m[1].str();
}

std::optional<std::string> rpc_http_post(const std::string& url, const std::string& request, std::string* err) {
  const bool scheme_ok = url.rfind("http://", 0) == 0 || url.rfind("https://", 0) == 0;
  if (!scheme_ok || url.size() < 4 || url.compare(url.size() - 4, 4, "/rpc") != 0) {
    if (err) *err = "url must be http(s)://host[:port]/rpc";
    return std::nullopt;
  }
  auto body = http_post_json(url, request, err);
  // A JSON-RPC error object: report the server's message instead of leaving callers to misparse it.
  if (body.has_value() && std::regex_search(*body, std::regex("\"error\"\\s*:\\s*\\{"))) {
    if (err) *err = "rpc error: " + find_json_string(*body, "message").value_or("unknown");
    return std::nullopt;
  }
  return body;
}

std::optional<std::uint64_t> find_json_u64(const std::string& json, const std::string& key) {
  std::regex re("\"" + key + "\"\\s*:\\s*([0-9]+)");
  std::smatch m;
  if (!std::regex_search(json, m, re)) return std::nullopt;
  return static_cast<std::uint64_t>(std::stoull(m[1].str()));
}

struct RpcStatusView {
  finalis::ChainId chain;
  std::uint64_t tip_height{0};
  std::string transition_hash;
  std::string version;
  std::string binary;
  std::string binary_version;
  std::string release;
  std::string wallet_api_version;
};

std::optional<RpcStatusView> parse_get_status_result(const std::string& body, std::string* err) {
  if (body.find("\"error\"") != std::string::npos) {
    if (err) *err = "rpc returned error";
    return std::nullopt;
  }
  RpcStatusView out;
  auto network_name = find_json_string(body, "network_name");
  auto network_id = find_json_string(body, "network_id");
  auto genesis_hash = find_json_string(body, "genesis_hash");
  auto genesis_source = find_json_string(body, "genesis_source");
  auto proto = find_json_u64(body, "protocol_version");
  auto magic = find_json_u64(body, "magic");
  auto tip_height = find_json_u64(body, "height");
  auto transition_hash = find_json_string(body, "transition_hash");
  auto version = find_json_string(body, "version");
  auto binary = find_json_string(body, "binary");
  auto binary_version = find_json_string(body, "binary_version");
  auto release = find_json_string(body, "release");
  auto wallet_api_version = find_json_string(body, "wallet_api_version");
  if (!network_name || !network_id || !genesis_hash || !genesis_source || !proto || !magic || !tip_height ||
      !transition_hash) {
    if (err) *err = "missing status fields";
    return std::nullopt;
  }
  out.chain.network_name = *network_name;
  out.chain.network_id_hex = *network_id;
  out.chain.genesis_hash_hex = *genesis_hash;
  out.chain.genesis_source = *genesis_source;
  out.chain.protocol_version = static_cast<std::uint32_t>(*proto);
  out.chain.magic = static_cast<std::uint32_t>(*magic);
  out.tip_height = *tip_height;
  out.transition_hash = *transition_hash;
  if (version) out.version = *version;
  if (binary) out.binary = *binary;
  if (binary_version) out.binary_version = *binary_version;
  if (release) out.release = *release;
  if (wallet_api_version) out.wallet_api_version = *wallet_api_version;
  return out;
}

std::string expand_user(const std::string& path) {
  return finalis::expand_user_home(path);
}

std::vector<std::string> read_lines(const std::string& path) {
  std::ifstream in(path);
  std::vector<std::string> out;
  std::string line;
  while (std::getline(in, line)) out.push_back(line);
  return out;
}

std::vector<std::string> tail_lines(const std::string& path, std::size_t count) {
  auto lines = read_lines(path);
  if (lines.size() <= count) return lines;
  return std::vector<std::string>(lines.end() - static_cast<std::ptrdiff_t>(count), lines.end());
}

std::string trim_copy(std::string s) {
  while (!s.empty() && (s.back() == '\n' || s.back() == '\r' || s.back() == ' ' || s.back() == '\t')) s.pop_back();
  std::size_t start = 0;
  while (start < s.size() && (s[start] == ' ' || s[start] == '\t')) ++start;
  return s.substr(start);
}

std::string slashing_kind_name(finalis::storage::SlashingRecordKind kind) {
  switch (kind) {
    case finalis::storage::SlashingRecordKind::VOTE_EQUIVOCATION:
      return "vote-equivocation";
    case finalis::storage::SlashingRecordKind::PROPOSER_EQUIVOCATION:
      return "proposer-equivocation";
    case finalis::storage::SlashingRecordKind::ONCHAIN_SLASH:
      return "onchain-slash";
    case finalis::storage::SlashingRecordKind::PREVOTE_EQUIVOCATION:
      return "prevote-equivocation";
  }
  return "unknown";
}

std::string validator_status_name(finalis::consensus::ValidatorStatus status) {
  switch (status) {
    case finalis::consensus::ValidatorStatus::ONBOARDING:
      return "ONBOARDING";
    case finalis::consensus::ValidatorStatus::PENDING:
      return "PENDING";
    case finalis::consensus::ValidatorStatus::ACTIVE:
      return "ACTIVE";
    case finalis::consensus::ValidatorStatus::EXITING:
      return "EXITING";
    case finalis::consensus::ValidatorStatus::BANNED:
      return "BANNED";
    case finalis::consensus::ValidatorStatus::SUSPENDED:
      return "SUSPENDED";
  }
  return "UNKNOWN";
}

std::string validator_onboarding_broadcast_outcome_name(
    finalis::onboarding::ValidatorOnboardingBroadcastOutcome outcome) {
  switch (outcome) {
    case finalis::onboarding::ValidatorOnboardingBroadcastOutcome::NONE:
      return "none";
    case finalis::onboarding::ValidatorOnboardingBroadcastOutcome::SENT:
      return "sent";
    case finalis::onboarding::ValidatorOnboardingBroadcastOutcome::REJECTED:
      return "rejected";
    case finalis::onboarding::ValidatorOnboardingBroadcastOutcome::AMBIGUOUS:
      return "ambiguous";
  }
  return "unknown";
}

void print_onboarding_record(const finalis::onboarding::ValidatorOnboardingRecord& record, bool as_json,
                             const std::string& status_source = "") {
  const auto& net = cli_network();
  const std::uint64_t activation_epoch_start =
      record.activation_height == 0 ? 0
                                    : finalis::consensus::committee_epoch_start(
                                          std::max<std::uint64_t>(1, record.activation_height), net.committee_epoch_blocks);
  const std::uint64_t warmup_blocks_remaining =
      record.activation_height == 0
          ? 0
          : (record.activation_height > (record.finalized_height + 1) ? record.activation_height - (record.finalized_height + 1)
                                                                       : 0);
  if (as_json) {
    std::cout << "{"
              << "\"onboarding_id\":\"" << record.onboarding_id << "\","
              << "\"state\":\"" << finalis::onboarding::validator_onboarding_state_name(record.state) << "\","
              << "\"validator_pubkey\":\""
              << finalis::hex_encode(finalis::Bytes(record.validator_pubkey.begin(), record.validator_pubkey.end())) << "\","
              << "\"wallet_address\":\"" << record.wallet_address << "\","
              << "\"wait_for_sync\":" << (record.wait_for_sync ? "true" : "false") << ","
              << "\"fee\":" << record.fee << ","
              << "\"bond_amount\":" << record.bond_amount << ","
              << "\"eligibility_bond_amount\":" << record.eligibility_bond_amount << ","
              << "\"required_amount\":" << record.required_amount << ","
              << "\"last_spendable_balance\":" << record.last_spendable_balance << ","
              << "\"last_deficit\":" << record.last_deficit << ","
              << "\"registration_ready\":" << (record.readiness.registration_ready ? "true" : "false") << ","
              << "\"readiness_blockers\":\"" << record.readiness.readiness_blockers_csv << "\","
              << "\"readiness_failure_codes\":\"" << record.readiness.readiness_failure_codes_csv << "\","
              << "\"readiness_captured_at_unix_ms\":" << record.readiness.captured_at_unix_ms << ","
              << "\"txid\":\"" << record.txid_hex << "\","
              << "\"broadcast_outcome\":\"" << validator_onboarding_broadcast_outcome_name(record.broadcast_outcome)
              << "\","
              << "\"validator_status\":\"" << record.validator_status << "\","
              << "\"finalized_height\":" << record.finalized_height << ","
              << "\"activation_height\":" << record.activation_height << ","
              << "\"expected_activation_height\":" << record.activation_height << ","
              << "\"warmup_blocks_remaining\":" << warmup_blocks_remaining << ","
              << "\"activation_epoch_start\":" << activation_epoch_start << ","
              << "\"expected_activation_epoch_start\":" << activation_epoch_start << ","
              << "\"last_error_code\":\"" << finalis::minijson::escape(record.last_error_code) << "\","
              << "\"last_error_message\":\"" << finalis::minijson::escape(record.last_error_message) << "\""
              << (status_source.empty() ? "" : (",\"status_source\":\"" + finalis::minijson::escape(status_source) + "\""))
              << "}\n";
    return;
  }
  std::cout << "onboarding_id=" << record.onboarding_id << "\n";
  std::cout << "state=" << finalis::onboarding::validator_onboarding_state_name(record.state) << "\n";
  std::cout << "validator_pubkey="
            << finalis::hex_encode(finalis::Bytes(record.validator_pubkey.begin(), record.validator_pubkey.end())) << "\n";
  std::cout << "wallet_address=" << record.wallet_address << "\n";
  std::cout << "wait_for_sync=" << (record.wait_for_sync ? "yes" : "no") << "\n";
  std::cout << "fee=" << record.fee << "\n";
  std::cout << "bond_amount=" << record.bond_amount << "\n";
  std::cout << "eligibility_bond_amount=" << record.eligibility_bond_amount << "\n";
  std::cout << "required_amount=" << record.required_amount << "\n";
  std::cout << "last_spendable_balance=" << record.last_spendable_balance << "\n";
  std::cout << "last_deficit=" << record.last_deficit << "\n";
  std::cout << "registration_ready=" << (record.readiness.registration_ready ? "yes" : "no") << "\n";
  std::cout << "readiness_stable_samples=" << record.readiness.readiness_stable_samples << "\n";
  std::cout << "readiness_blockers=" << record.readiness.readiness_blockers_csv << "\n";
  std::cout << "readiness_failure_codes=" << record.readiness.readiness_failure_codes_csv << "\n";
  std::cout << "readiness_captured_at_unix_ms=" << record.readiness.captured_at_unix_ms << "\n";
  std::cout << "healthy_peer_count=" << record.readiness.healthy_peer_count << "\n";
  std::cout << "inbound_connected=" << record.readiness.inbound_connected << "\n";
  std::cout << "outbound_connected=" << record.readiness.outbound_connected << "\n";
  std::cout << "addrman_size=" << record.readiness.addrman_size << "\n";
  std::cout << "outbound_target=" << record.readiness.outbound_target << "\n";
  std::cout << "observed_network_height_known=" << (record.readiness.observed_network_height_known ? "yes" : "no")
            << "\n";
  std::cout << "observed_network_finalized_height=" << record.readiness.observed_network_finalized_height << "\n";
  std::cout << "finalized_lag=" << record.readiness.finalized_lag << "\n";
  std::cout << "selected_inputs=" << record.selected_inputs.size() << "\n";
  if (!record.txid_hex.empty()) std::cout << "txid=" << record.txid_hex << "\n";
  std::cout << "broadcast_outcome=" << validator_onboarding_broadcast_outcome_name(record.broadcast_outcome) << "\n";
  if (!record.rpc_endpoint.empty()) std::cout << "rpc_endpoint=" << record.rpc_endpoint << "\n";
  std::cout << "validator_status=" << record.validator_status << "\n";
  if (record.finalized_height != 0) std::cout << "finalized_height=" << record.finalized_height << "\n";
  if (record.activation_height != 0) std::cout << "activation_height=" << record.activation_height << "\n";
  std::cout << "expected_activation_height=" << record.activation_height << "\n";
  std::cout << "warmup_blocks_remaining=" << warmup_blocks_remaining << "\n";
  std::cout << "activation_epoch_start=" << activation_epoch_start << "\n";
  std::cout << "expected_activation_epoch_start=" << activation_epoch_start << "\n";
  if (!status_source.empty()) std::cout << "status_source=" << status_source << "\n";
  std::cout << "last_error_code=" << record.last_error_code << "\n";
  std::cout << "last_error_message=" << record.last_error_message << "\n";
  if (const auto hint = finalis::lightserver::broadcast_error_hint(record.last_error_code); !hint.empty()) {
    std::cout << "last_error_hint=" << hint << "\n";
  }
}

std::string local_tracked_onboarding_txid(const finalis::onboarding::ValidatorOnboardingOptions& options) {
  finalis::onboarding::ValidatorOnboardingService service;
  std::string err;
  auto record = service.status(options, &err);
  if (!record.has_value()) return {};
  if (record->tracking_detached || record->txid_hex.empty()) return {};
  if (record->state != finalis::onboarding::ValidatorOnboardingState::WAITING_FOR_FINALIZATION &&
      record->state != finalis::onboarding::ValidatorOnboardingState::PENDING_ACTIVATION) {
    return {};
  }
  return record->txid_hex;
}

std::optional<finalis::onboarding::ValidatorOnboardingRecord> rpc_onboarding_status_with_local_tracking(
    const std::string& rpc_url, const finalis::onboarding::ValidatorOnboardingOptions& options, std::string* err) {
  const std::string tracked_txid = local_tracked_onboarding_txid(options);
  return finalis::lightserver::rpc_validator_onboarding_status(rpc_url, options, tracked_txid, err);
}

bool db_lock_error(const std::string& err) {
  return err.find("database is locked") != std::string::npos || err.find("locked by the running finalis-node process") != std::string::npos;
}

std::string format_outpoint(const finalis::OutPoint& op) {
  return finalis::hex_encode32(op.txid) + ":" + std::to_string(op.index);
}

const char* availability_status_name_for_cli(finalis::availability::AvailabilityOperatorStatus status) {
  switch (status) {
    case finalis::availability::AvailabilityOperatorStatus::WARMUP:
      return "WARMUP";
    case finalis::availability::AvailabilityOperatorStatus::ACTIVE:
      return "ACTIVE";
    case finalis::availability::AvailabilityOperatorStatus::PROBATION:
      return "PROBATION";
    case finalis::availability::AvailabilityOperatorStatus::EJECTED:
      return "EJECTED";
  }
  return "UNKNOWN";
}

struct SpendableView {
  std::uint64_t total{0};
  std::uint64_t largest{0};
  std::size_t count{0};
  std::optional<finalis::OutPoint> largest_outpoint;
};


std::vector<std::pair<finalis::OutPoint, finalis::TxOut>> spendable_utxos_for_pubkey_hash(
    const finalis::storage::DB& db, const std::array<std::uint8_t, 20>& pkh) {
  std::vector<std::pair<finalis::OutPoint, finalis::TxOut>> out;
  const auto spendable = finalis::wallet::spendable_p2pkh_utxos_for_pubkey_hash(db, pkh, nullptr);
  out.reserve(spendable.size());
  for (const auto& utxo : spendable) out.push_back({utxo.outpoint, utxo.prevout});
  std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
    if (a.second.value != b.second.value) return a.second.value > b.second.value;
    if (a.first.txid != b.first.txid) return a.first.txid < b.first.txid;
    return a.first.index < b.first.index;
  });
  return out;
}

std::optional<std::array<std::uint8_t, 20>> decode_wallet_pubkey_hash(const std::string& address, std::string* err) {
  auto decoded = finalis::address::decode(address);
  if (!decoded.has_value()) {
    if (err) *err = "invalid wallet address in keystore";
    return std::nullopt;
  }
  return decoded->pubkey_hash;
}

std::vector<std::pair<finalis::OutPoint, finalis::TxOut>> spendable_utxos_for_wallet_address(
    const finalis::storage::DB& db, const std::string& address, std::string* err) {
  auto pkh = decode_wallet_pubkey_hash(address, err);
  if (!pkh.has_value()) return {};
  std::vector<std::pair<finalis::OutPoint, finalis::TxOut>> out;
  const auto utxos = spendable_utxos_for_pubkey_hash(db, *pkh);
  out.reserve(utxos.size());
  for (const auto& [op, txout] : utxos) out.push_back({op, txout});
  return out;
}

std::vector<std::pair<finalis::OutPoint, finalis::TxOut>> positive_value_utxos(
    const std::vector<std::pair<finalis::OutPoint, finalis::TxOut>>& utxos) {
  std::vector<std::pair<finalis::OutPoint, finalis::TxOut>> out;
  out.reserve(utxos.size());
  for (const auto& entry : utxos) {
    if (entry.second.value == 0) continue;
    out.push_back(entry);
  }
  return out;
}

SpendableView spendable_for_pubkey_hash(const finalis::storage::DB& db, const std::array<std::uint8_t, 20>& pkh) {
  SpendableView out;
  const auto utxos = spendable_utxos_for_pubkey_hash(db, pkh);
  for (const auto& [op, txout] : utxos) {
    if (txout.value == 0) continue;
    out.total += txout.value;
    ++out.count;
    if (txout.value > out.largest) {
      out.largest = txout.value;
      out.largest_outpoint = op;
    }
  }
  return out;
}

std::optional<SpendableView> spendable_for_wallet_address(const finalis::storage::DB& db, const std::string& address, std::string* err) {
  auto pkh = decode_wallet_pubkey_hash(address, err);
  if (!pkh.has_value()) return std::nullopt;
  return spendable_for_pubkey_hash(db, *pkh);
}

std::optional<std::uint64_t> settlement_epoch_start_for_height(const finalis::NetworkConfig& net, std::uint64_t height) {
  const auto epoch_blocks = std::max<std::uint64_t>(1, net.committee_epoch_blocks);
  const auto epoch_start = finalis::consensus::committee_epoch_start(height, epoch_blocks);
  if (height != epoch_start || epoch_start <= 1 || epoch_start <= epoch_blocks) return std::nullopt;
  return epoch_start - epoch_blocks;
}

std::optional<finalis::ValidatorJoinRequest> find_join_request_for_pubkey(
    const std::map<finalis::Hash32, finalis::ValidatorJoinRequest>& reqs, const finalis::PubKey32& pub) {
  for (const auto& [_, req] : reqs) {
    if (req.validator_pubkey == pub) return req;
  }
  return std::nullopt;
}

finalis::consensus::ValidatorRegistry build_registry_for_cli(
    const finalis::NetworkConfig& net, const std::map<finalis::PubKey32, finalis::consensus::ValidatorInfo>& validators,
    std::uint64_t height) {
  finalis::consensus::ValidatorRegistry registry;
  registry.set_rules(finalis::consensus::ValidatorRules{
      .min_bond = finalis::consensus::validator_min_bond_units(net, height, validators.size()),
      .warmup_blocks = net.validator_warmup_blocks,
      .cooldown_blocks = net.validator_cooldown_blocks,
  });
  for (const auto& [pub, info] : validators) registry.upsert(pub, info);
  return registry;
}

std::size_t active_operator_count_for_cli(
    const finalis::consensus::ValidatorRegistry& registry,
    const std::map<finalis::PubKey32, finalis::consensus::ValidatorInfo>& validators, std::uint64_t height) {
  std::set<finalis::PubKey32> operators;
  for (const auto& [pub, info] : validators) {
    if (!registry.is_active_for_height(pub, height)) continue;
    operators.insert(info.operator_id == finalis::PubKey32{} ? pub : info.operator_id);
  }
  return operators.size();
}

std::vector<std::string> run_command_lines(const std::string& cmd) {
  std::vector<std::string> out;
#ifdef _WIN32
  FILE* fp = ::_popen(cmd.c_str(), "r");
#else
  FILE* fp = ::popen(cmd.c_str(), "r");
#endif
  if (!fp) return out;
  char buf[4096];
  while (std::fgets(buf, sizeof(buf), fp)) out.push_back(trim_copy(buf));
#ifdef _WIN32
  (void)::_pclose(fp);
#else
  (void)::pclose(fp);
#endif
  return out;
}

bool contains_any(const std::string& s, const std::vector<std::string>& needles) {
  for (const auto& n : needles) {
    if (s.find(n) != std::string::npos) return true;
  }
  return false;
}

// accepted=yes means a node's mempool took the transaction, not that it is paid.
void print_submitted_not_final(const finalis::Hash32& txid) {
  std::cout << "finalized=no\n";
  std::cout << "note=submitted, not final: not paid until get_tx_status " << finalis::hex_encode32(txid)
            << " reports finalized\n";
}

void print_section(const std::string& title) {
  std::cout << "\n== " << title << " ==\n";
}

std::string default_db_path() {
#ifdef _WIN32
  if (const char* appdata = std::getenv("APPDATA")) {
    const std::string root(appdata);
    if (!root.empty()) return (std::filesystem::path(root) / ".finalis" / cli_network().name).string();
  }
#endif
  return expand_user("~/.finalis/" + cli_network().name);
}

std::string default_validator_key_path() {
  return (std::filesystem::path(default_db_path()) / "keystore" / "validator.json").string();
}

// --allow-unverified: spend or report coins a lightserver lists even when validator signatures could
// not prove them (stripped in run_cli like --testnet).
bool g_allow_unverified = false;

std::string light_verifier_state_path() {
  return (std::filesystem::path(default_db_path()) / "cli-light-verifier.bin").string();
}

// The coins a lightserver lists for `scripthash`, kept only when validator signatures prove each one
// unspent exactly as listed. Transparent signatures do not commit to input values, so a coin listed
// with too small a value would otherwise silently become fee. Trust starts at the embedded genesis;
// proven checkpoints are cached next to the node data so later calls do not walk from genesis.
// Prints coins_verified=yes|no|no_coins; coins_verified_height only after a proof was checked. nullopt: no list, or a proof failed and --allow-unverified is not set.
std::optional<std::vector<finalis::lightserver::UtxoView>> proven_rpc_utxos(const std::string& rpc_url,
                                                                             const finalis::Hash32& scripthash,
                                                                             std::string* err) {
  auto listed = finalis::lightserver::rpc_get_utxos(rpc_url, scripthash, err);
  if (!listed.has_value()) {
    if (err) *err = finalis::lightserver::explain_rpc_error(rpc_url, *err);
    return std::nullopt;
  }
  std::string verr;
  auto verifier = finalis::wallet::LightVerifier::for_network(cli_network(), &verr);
  if (!verifier.has_value()) {
    // No genesis to start from (a network that has not launched): nothing can be proven.
    std::cout << "coins_verified=no\n";
    std::cerr << "warning: coins not verified: " << verr << "\n";
    return listed;
  }
  const auto state_path = light_verifier_state_path();
  if (std::ifstream in(state_path, std::ios::binary); in) {
    const finalis::Bytes saved((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    (void)verifier->load(saved);
  }
  finalis::wallet::EndpointClaims claims;
  claims.endpoint = rpc_url;
  if (const auto status = finalis::lightserver::rpc_get_status(rpc_url, &verr)) claims.tip_height = status->tip_height;
  for (const auto& u : *listed) {
    claims.utxos.push_back(finalis::wallet::ClaimedUtxo{finalis::OutPoint{u.txid, u.vout}, u.value, u.script_pubkey, u.height});
  }
  const auto balance = finalis::wallet::verify_claimed_balance(&*verifier, {claims}, {}, {rpc_url});
  {
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(state_path).parent_path(), ec);
    const auto saved = verifier->save();
    std::ofstream out(state_path, std::ios::binary | std::ios::trunc);
    if (out) out.write(reinterpret_cast<const char*>(saved.data()), static_cast<std::streamsize>(saved.size()));
  }
  for (const auto& [endpoint, what] : balance.misbehaving) {
    std::cerr << "warning: " << endpoint << " failed verification: " << what << "\n";
  }
  if (balance.nothing_to_prove) {
    // Nothing to spend and nothing to trust: no proof was requested, so no height is claimed.
    std::cout << "coins_verified=no_coins\n";
    return listed;
  }
  if (!balance.verified) {
    std::cout << "coins_verified=no\n";
    if (!g_allow_unverified) {
      if (err) *err = "coins could not be proven against validator signatures (" + balance.detail +
                      "); pass --allow-unverified to trust the server";
      return std::nullopt;
    }
    std::cerr << "warning: coins not verified (" << balance.detail << "); trusting the server (--allow-unverified)\n";
    return listed;
  }
  std::cout << "coins_verified=yes\n";
  std::cout << "coins_verified_height=" << balance.height << "\n";
  std::vector<finalis::lightserver::UtxoView> proven;
  proven.reserve(balance.utxos.size());
  for (const auto& c : balance.utxos) {
    proven.push_back(finalis::lightserver::UtxoView{c.outpoint.txid, c.outpoint.index, c.value, c.height, c.script_pubkey});
  }
  return proven;
}

using CoinList = std::vector<std::pair<finalis::OutPoint, finalis::TxOut>>;

// The record of this key's sends, next to the key file, so every command that spends with the key shares
// it. nullptr (after saying why) if it cannot be used: without it a payment could be made twice.
std::unique_ptr<finalis::wallet::PendingSendsFile> open_pending_sends(const std::string& key_file) {
  std::string err;
  auto file = finalis::wallet::PendingSendsFile::open(finalis::wallet::pending_sends_path(key_file), &err);
  if (file == nullptr) std::cerr << "nothing was sent: " << err << "\n";
  return file;
}

// The wallet's coins as `rpc_url` lists them, after applying what can be proven about the pending sends.
struct WalletCoins {
  std::vector<finalis::lightserver::UtxoView> all;
  std::vector<finalis::lightserver::UtxoView> usable;  // without reserved and already spent ones
  std::uint64_t min_proof_height{0};                   // for a transaction built from these coins
};

std::optional<WalletCoins> load_wallet_coins(finalis::wallet::PendingSendsFile* sends, const std::string& rpc_url,
                                             const finalis::Hash32& scripthash, std::string* err) {
  const auto before = finalis::lightserver::rpc_get_status(rpc_url, err);
  if (!before.has_value()) return std::nullopt;
  auto listed = proven_rpc_utxos(rpc_url, scripthash, err);
  if (!listed.has_value()) return std::nullopt;
  const auto after = finalis::lightserver::rpc_get_status(rpc_url, err);
  if (!after.has_value()) return std::nullopt;

  if (const auto coins = sends->sends.coins_to_prove(); !coins.empty()) {
    finalis::wallet::CoinEvidenceMap evidence;
    std::string verr;
    if (auto verifier = finalis::wallet::LightVerifier::for_network(cli_network(), &verr); verifier.has_value()) {
      if (std::ifstream in(light_verifier_state_path(), std::ios::binary); in) {
        (void)verifier->load(finalis::Bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>()));
      }
      evidence = finalis::wallet::prove_coins(&*verifier, rpc_url, coins, &verr);
    } else {
      std::set<finalis::OutPoint> have;
      for (const auto& u : *listed) have.insert(finalis::OutPoint{u.txid, u.vout});
      evidence = finalis::wallet::listed_evidence(coins, have, before->tip_height);
    }
    (void)sends->sends.apply(evidence);
    if (!sends->save(err)) return std::nullopt;
  }

  WalletCoins out;
  out.min_proof_height = std::max(before->tip_height, after->tip_height);
  const auto unavailable = sends->sends.unavailable();
  for (const auto& u : *listed) {
    if (!unavailable.contains(finalis::OutPoint{u.txid, u.vout})) out.usable.push_back(u);
  }
  out.all = std::move(*listed);
  return out;
}

std::vector<finalis::wallet::PendingCoin> pending_coins(const CoinList& coins) {
  std::vector<finalis::wallet::PendingCoin> out;
  out.reserve(coins.size());
  for (const auto& [op, prev] : coins) {
    out.push_back({op, finalis::wallet::transparent_utxo_leaf(prev.value, prev.script_pubkey)});
  }
  return out;
}

finalis::wallet::PendingSend pending_send(const finalis::Hash32& txid, finalis::Bytes raw, const CoinList& coins,
                                          std::uint64_t min_proof_height) {
  finalis::wallet::PendingSend p;
  p.txid = txid;
  p.raw = std::move(raw);
  p.inputs = pending_coins(coins);
  p.min_proof_height = min_proof_height;
  p.created_unix_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                                     std::chrono::system_clock::now().time_since_epoch())
                                                     .count());
  return p;
}

// False (after explaining) if the same payment is unfinished and --new-payment was not given. No `amount`
// (--max): any unfinished payment to this address counts, since a repeat would send a different amount.
bool allow_payment(const finalis::wallet::PendingSends& sends, const std::string& to,
                   std::optional<std::uint64_t> amount, bool new_payment) {
  const finalis::wallet::PendingSend* same = amount.has_value() ? sends.same_payment(to, *amount) : nullptr;
  if (!amount.has_value()) {
    for (const auto& p : sends.pending()) {
      if (p.recipient == to) same = &p;
    }
  }
  if (same == nullptr || new_payment) return true;
  std::cerr << "nothing was sent: " << (amount.has_value() ? "a payment of this amount" : "a payment")
            << " to this address is unfinished and may still go through\n"
            << "pending_txid=" << finalis::hex_encode32(same->txid) << "\n"
            << "to send that same payment again: resend_pending --txid " << finalis::hex_encode32(same->txid) << "\n"
            << "to try to cancel it: cancel_pending --txid " << finalis::hex_encode32(same->txid) << "\n"
            << "only to pay a second time on purpose: add --new-payment\n";
  return false;
}

finalis::wallet::Broadcaster broadcast_to(const std::string& rpc_url) {
  return [rpc_url](const finalis::Bytes& raw) {
    std::string err;
    return std::vector{finalis::lightserver::rpc_broadcast_tx(rpc_url, raw, &err)};
  };
}

// Prints the result of a send; returns the exit code.
int finish_send(const finalis::wallet::SendReport& report, const finalis::Hash32& txid) {
  if (!report.attempted) {
    std::cout << "accepted=no\n";
    std::cerr << (report.error.find("nothing was sent") == 0 ? "" : "nothing was sent: ") << report.error << "\n";
    return 1;
  }
  if (!report.error.empty()) std::cerr << "warning: " << report.error << "\n";
  const bool sent = report.outcome == finalis::lightserver::BroadcastOutcome::Sent;
  if (sent) {
    std::cout << "accepted=yes\nstatus=accepted_for_relay\n";
  } else {
    print_broadcast_rejection(report.answer);
  }
  if (report.pending) {
    std::cout << "pending=yes\n";
    print_submitted_not_final(txid);
    if (!sent) {
      std::cout << "next=resend_pending --txid " << finalis::hex_encode32(txid)
                << " sends the same transaction again; do not make a new payment\n";
    }
  }
  return sent ? 0 : 1;
}

std::string platform_default_db_path_note() {
#ifdef _WIN32
  return "Windows default --db: %APPDATA%\\.finalis\\" + cli_network().name;
#else
  return "Linux default --db: ~/.finalis/" + cli_network().name;
#endif
}

std::string lowercase_ascii(std::string s) {
  std::transform(s.begin(), s.end(), s.begin(),
                 [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
  return s;
}

bool is_dangerous_root_path(const std::filesystem::path& p) {
  std::error_code ec;
  const auto norm = std::filesystem::weakly_canonical(p, ec);
  if (ec) return false;
  if (norm.empty()) return true;
  if (norm == norm.root_path()) return true;
  return false;
}

int run_repair_state_command(const std::string& db_path, bool force, bool dry_run) {
  const auto target = std::filesystem::path(expand_user(db_path));
  if (target.empty()) {
    std::cerr << "repair_state: invalid --db path\n";
    return 1;
  }
  if (is_dangerous_root_path(target)) {
    std::cerr << "repair_state: refusing to operate on root path: " << target.string() << "\n";
    return 1;
  }

  std::error_code ec;
  if (!std::filesystem::exists(target, ec)) {
    std::cout << "repair_state_target=" << target.string() << "\n";
    std::cout << "repair_state_changed=no (db path missing)\n";
    return 0;
  }
  if (!std::filesystem::is_directory(target, ec)) {
    std::cerr << "repair_state: --db is not a directory: " << target.string() << "\n";
    return 1;
  }

  const std::set<std::string> preserve = {"keystore", "logs"};
  std::vector<std::filesystem::path> erase_entries;
  for (const auto& entry : std::filesystem::directory_iterator(target, ec)) {
    if (ec) break;
    const auto name = lowercase_ascii(entry.path().filename().string());
    if (preserve.find(name) != preserve.end()) continue;
    erase_entries.push_back(entry.path());
  }
  if (ec) {
    std::cerr << "repair_state: unable to enumerate db dir: " << ec.message() << "\n";
    return 1;
  }

  std::cout << "repair_state_target=" << target.string() << "\n";
  std::cout << "repair_state_preserve=keystore,logs\n";
  std::cout << "repair_state_delete_entries=" << erase_entries.size() << "\n";
  for (const auto& p : erase_entries) {
    std::cout << "delete " << p.filename().string() << "\n";
  }

  if (dry_run) {
    std::cout << "repair_state_dry_run=yes\n";
    return 0;
  }
  if (!force) {
    std::cerr
        << "repair_state: destructive command refused without --force.\n"
        << "Use: finalis-cli repair_state --db <dir> --force\n";
    return 2;
  }

  // Deleting files under a running node corrupts its state; RocksDB's lock tells whether one holds the DB.
  if (std::filesystem::exists(target / "LOCK", ec)) {
    finalis::storage::DB probe;
    std::string open_err;
    if (!probe.open(target.string(), &open_err) && open_err.find("lock") != std::string::npos) {
      std::cerr << "repair_state: the database is in use (stop finalis-node first): " << open_err << "\n";
      return 1;
    }
  }

  for (const auto& p : erase_entries) {
    std::filesystem::remove_all(p, ec);
    if (ec) {
      std::cerr << "repair_state: failed removing " << p.string() << ": " << ec.message() << "\n";
      return 1;
    }
  }

  std::filesystem::create_directories(target / "keystore", ec);
  if (ec) {
    std::cerr << "repair_state: failed ensuring keystore dir: " << ec.message() << "\n";
    return 1;
  }
  std::filesystem::create_directories(target / "logs", ec);
  if (ec) {
    std::cerr << "repair_state: failed ensuring logs dir: " << ec.message() << "\n";
    return 1;
  }

  std::cout << "repair_state_applied=yes\n";
  return 0;
}

std::vector<std::string> tail_file_lines(const std::filesystem::path& path, std::size_t max_lines) {
  std::vector<std::string> out;
  if (max_lines == 0) return out;
  std::ifstream in(path);
  if (!in.good()) return out;
  std::deque<std::string> ring;
  std::string line;
  while (std::getline(in, line)) {
    ring.push_back(line);
    if (ring.size() > max_lines) ring.pop_front();
  }
  out.assign(ring.begin(), ring.end());
  return out;
}

int run_sync_doctor_command(const std::string& db_path, std::size_t tail_lines, bool as_json) {
  const auto resolved = std::filesystem::path(expand_user(db_path));
  finalis::storage::DB db;
  if (!db.open_readonly(resolved.string()) && !db.open(resolved.string())) {
    std::cerr << "sync_doctor: failed to open db: " << resolved.string() << "\n";
    return 1;
  }

  const auto tip = db.get_tip();
  const auto runtime = db.get_node_runtime_status_snapshot();
  const std::uint64_t local_height = tip.has_value() ? tip->height : 0;
  const std::uint64_t next_height = local_height + 1;
  const bool next_height_transition_present = db.get_height_hash(next_height).has_value();
  const bool next_height_certificate_present = db.get_finality_certificate_by_height(next_height).has_value();

  std::uint64_t future_missing_cert_count = 0;
  for (std::uint64_t h = next_height + 1; h <= next_height + 64; ++h) {
    if (!db.get_height_hash(h).has_value()) break;
    if (!db.get_finality_certificate_by_height(h).has_value()) ++future_missing_cert_count;
  }

  const auto log_path_primary = resolved / "logs" / "node.log";
  const auto log_path_fallback = resolved / "node.log";
  const auto log_path = std::filesystem::exists(log_path_primary) ? log_path_primary : log_path_fallback;
  const auto lines = tail_file_lines(log_path, tail_lines);

  std::size_t stall_missing_next_cert = 0;
  std::size_t stall_uncertified_transition = 0;
  std::size_t stall_cert_verification_failed = 0;
  std::size_t request_sync_next_height = 0;
  std::size_t recv_finalized_tip = 0;
  std::size_t served_transition_missing_certificate = 0;
  std::size_t served_transition_certificate_mismatch = 0;
  for (const auto& line : lines) {
    if (line.find("sync-stall reason=missing-certificate-for-next-height") != std::string::npos) {
      ++stall_missing_next_cert;
    }
    if (line.find("sync-stall reason=peer-served-uncertified-transition") != std::string::npos) {
      ++stall_uncertified_transition;
    }
    if (line.find("sync-stall reason=certificate-verification-failed") != std::string::npos) {
      ++stall_cert_verification_failed;
    }
    if (line.find("request-sync-next-height") != std::string::npos) ++request_sync_next_height;
    if (line.find("recv FINALIZED_TIP") != std::string::npos) ++recv_finalized_tip;
    if (line.find("send-frontier") != std::string::npos &&
        line.find("status=missing-certificate") != std::string::npos) {
      ++served_transition_missing_certificate;
    }
    if (line.find("send-frontier") != std::string::npos &&
        line.find("status=certificate-mismatch") != std::string::npos) {
      ++served_transition_certificate_mismatch;
    }
  }

  std::vector<std::string> findings;
  if (!runtime.has_value()) findings.push_back("runtime_snapshot_missing");
  if (runtime.has_value() && runtime->bootstrap_sync_incomplete) findings.push_back("bootstrap_sync_incomplete");
  if (runtime.has_value() && runtime->healthy_peer_count == 0) findings.push_back("no_healthy_peers");
  if (!next_height_transition_present && !next_height_certificate_present) findings.push_back("next_height_data_missing");
  if (future_missing_cert_count > 0) findings.push_back("future_heights_missing_certificates");
  if (stall_uncertified_transition > 0) findings.push_back("peer_served_uncertified_transition");
  if (stall_missing_next_cert > 0) findings.push_back("stalled_on_missing_next_height_certificate");
  if (stall_cert_verification_failed > 0) findings.push_back("certificate_verification_failures");
  if (served_transition_missing_certificate > 0) findings.push_back("served_transition_missing_certificate");
  if (served_transition_certificate_mismatch > 0) findings.push_back("served_transition_certificate_mismatch");

  if (as_json) {
    std::ostringstream j;
    j << "{";
    j << "\"db\":\"" << finalis::minijson::escape(resolved.string()) << "\"";
    j << ",\"local_height\":" << local_height;
    j << ",\"next_height\":" << next_height;
    j << ",\"next_height_transition_present\":" << (next_height_transition_present ? "true" : "false");
    j << ",\"next_height_certificate_present\":" << (next_height_certificate_present ? "true" : "false");
    j << ",\"future_missing_certificate_count\":" << future_missing_cert_count;
    j << ",\"runtime_snapshot_present\":" << (runtime.has_value() ? "true" : "false");
    if (runtime.has_value()) {
      j << ",\"healthy_peer_count\":" << runtime->healthy_peer_count;
      j << ",\"established_peer_count\":" << runtime->established_peer_count;
      j << ",\"inbound_connected\":" << runtime->inbound_connected;
      j << ",\"outbound_connected\":" << runtime->outbound_connected;
      j << ",\"addrman_size\":" << runtime->addrman_size;
      j << ",\"outbound_target\":" << runtime->outbound_target;
      j << ",\"advertised_endpoint_present\":" << (runtime->advertised_endpoint_present ? "true" : "false");
      j << ",\"advertised_endpoint_likely_public\":" << (runtime->advertised_endpoint_likely_public ? "true" : "false");
      j << ",\"advertised_endpoint\":\"" << finalis::minijson::escape(runtime->advertised_endpoint) << "\"";
      j << ",\"stun_enabled\":" << (runtime->stun_enabled ? "true" : "false");
      j << ",\"stun_last_success\":" << (runtime->stun_last_success ? "true" : "false");
      j << ",\"stun_last_attempt_unix_ms\":" << runtime->stun_last_attempt_unix_ms;
      j << ",\"stun_last_success_unix_ms\":" << runtime->stun_last_success_unix_ms;
      j << ",\"stun_last_server\":\"" << finalis::minijson::escape(runtime->stun_last_server) << "\"";
      j << ",\"stun_last_error_code\":\"" << finalis::minijson::escape(runtime->stun_last_error_code) << "\"";
      j << ",\"stun_backoff_until_unix_ms\":" << runtime->stun_backoff_until_unix_ms;
      j << ",\"stun_endpoint_change_pending\":" << (runtime->stun_endpoint_change_pending ? "true" : "false");
      j << ",\"stun_endpoint_change_hits\":" << runtime->stun_endpoint_change_hits;
      j << ",\"stun_endpoint_change_required_hits\":" << runtime->stun_endpoint_change_required_hits;
      j << ",\"stun_endpoint_candidate\":\"" << finalis::minijson::escape(runtime->stun_endpoint_candidate) << "\"";
      j << ",\"inbound_reachability\":\"" << finalis::minijson::escape(runtime->inbound_reachability) << "\"";
      j << ",\"public_inbound_connected\":" << runtime->public_inbound_connected;
      j << ",\"last_public_inbound_unix_ms\":" << runtime->last_public_inbound_unix_ms;
      j << ",\"observed_network_height_known\":" << (runtime->observed_network_height_known ? "true" : "false");
      j << ",\"observed_network_finalized_height\":" << runtime->observed_network_finalized_height;
      j << ",\"finalized_lag\":" << runtime->finalized_lag;
      j << ",\"bootstrap_sync_incomplete\":" << (runtime->bootstrap_sync_incomplete ? "true" : "false");
      j << ",\"readiness_failure_codes_csv\":\"" << finalis::minijson::escape(runtime->readiness_failure_codes_csv) << "\"";
    }
    j << ",\"log_tail_path\":\"" << finalis::minijson::escape(log_path.string()) << "\"";
    j << ",\"log_tail_size\":" << lines.size();
    j << ",\"log_counters\":{";
    j << "\"missing_next_cert\":" << stall_missing_next_cert;
    j << ",\"uncertified_transition\":" << stall_uncertified_transition;
    j << ",\"certificate_verification_failed\":" << stall_cert_verification_failed;
    j << ",\"request_sync_next_height\":" << request_sync_next_height;
    j << ",\"recv_finalized_tip\":" << recv_finalized_tip;
    j << ",\"served_transition_missing_certificate\":" << served_transition_missing_certificate;
    j << ",\"served_transition_certificate_mismatch\":" << served_transition_certificate_mismatch;
    j << "}";
    j << ",\"findings\":[";
    for (std::size_t i = 0; i < findings.size(); ++i) {
      if (i != 0) j << ",";
      j << "\"" << finalis::minijson::escape(findings[i]) << "\"";
    }
    j << "]";
    j << "}\n";
    std::cout << j.str();
    return findings.empty() ? 0 : 2;
  }

  std::cout << "sync_doctor_db=" << resolved.string() << "\n";
  std::cout << "local_height=" << local_height << "\n";
  std::cout << "next_height=" << next_height << "\n";
  std::cout << "next_height_transition_present=" << (next_height_transition_present ? "yes" : "no") << "\n";
  std::cout << "next_height_certificate_present=" << (next_height_certificate_present ? "yes" : "no") << "\n";
  std::cout << "future_missing_certificate_count=" << future_missing_cert_count << "\n";
  if (runtime.has_value()) {
    std::cout << "healthy_peer_count=" << runtime->healthy_peer_count << "\n";
    std::cout << "established_peer_count=" << runtime->established_peer_count << "\n";
    std::cout << "inbound_connected=" << runtime->inbound_connected << "\n";
    std::cout << "outbound_connected=" << runtime->outbound_connected << "\n";
    std::cout << "addrman_size=" << runtime->addrman_size << "\n";
    std::cout << "outbound_target=" << runtime->outbound_target << "\n";
    std::cout << "advertised_endpoint_present=" << (runtime->advertised_endpoint_present ? "yes" : "no") << "\n";
    std::cout << "advertised_endpoint_likely_public=" << (runtime->advertised_endpoint_likely_public ? "yes" : "no")
              << "\n";
    std::cout << "advertised_endpoint=" << runtime->advertised_endpoint << "\n";
    std::cout << "stun_enabled=" << (runtime->stun_enabled ? "yes" : "no") << "\n";
    std::cout << "stun_last_success=" << (runtime->stun_last_success ? "yes" : "no") << "\n";
    std::cout << "stun_last_attempt_unix_ms=" << runtime->stun_last_attempt_unix_ms << "\n";
    std::cout << "stun_last_success_unix_ms=" << runtime->stun_last_success_unix_ms << "\n";
    std::cout << "stun_last_server=" << runtime->stun_last_server << "\n";
    std::cout << "stun_last_error_code=" << runtime->stun_last_error_code << "\n";
    std::cout << "stun_backoff_until_unix_ms=" << runtime->stun_backoff_until_unix_ms << "\n";
    std::cout << "stun_endpoint_change_pending=" << (runtime->stun_endpoint_change_pending ? "yes" : "no") << "\n";
    std::cout << "stun_endpoint_change_hits=" << runtime->stun_endpoint_change_hits << "\n";
    std::cout << "stun_endpoint_change_required_hits=" << runtime->stun_endpoint_change_required_hits << "\n";
    std::cout << "stun_endpoint_candidate=" << runtime->stun_endpoint_candidate << "\n";
    std::cout << "inbound_reachability=" << runtime->inbound_reachability << "\n";
    std::cout << "public_inbound_connected=" << runtime->public_inbound_connected << "\n";
    std::cout << "last_public_inbound_unix_ms=" << runtime->last_public_inbound_unix_ms << "\n";
    std::cout << "observed_network_height_known=" << (runtime->observed_network_height_known ? "yes" : "no") << "\n";
    std::cout << "observed_network_finalized_height=" << runtime->observed_network_finalized_height << "\n";
    std::cout << "finalized_lag=" << runtime->finalized_lag << "\n";
    std::cout << "bootstrap_sync_incomplete=" << (runtime->bootstrap_sync_incomplete ? "yes" : "no") << "\n";
    std::cout << "readiness_failure_codes_csv=" << runtime->readiness_failure_codes_csv << "\n";
  } else {
    std::cout << "runtime_snapshot_present=no\n";
  }
  std::cout << "log_tail_path=" << log_path.string() << "\n";
  std::cout << "log_tail_size=" << lines.size() << "\n";
  std::cout << "log_missing_next_cert=" << stall_missing_next_cert << "\n";
  std::cout << "log_uncertified_transition=" << stall_uncertified_transition << "\n";
  std::cout << "log_certificate_verification_failed=" << stall_cert_verification_failed << "\n";
  std::cout << "log_request_sync_next_height=" << request_sync_next_height << "\n";
  std::cout << "log_recv_finalized_tip=" << recv_finalized_tip << "\n";
  std::cout << "log_served_transition_missing_certificate=" << served_transition_missing_certificate << "\n";
  std::cout << "log_served_transition_certificate_mismatch=" << served_transition_certificate_mismatch << "\n";
  std::cout << "findings=";
  if (findings.empty()) {
    std::cout << "none\n";
  } else {
    for (std::size_t i = 0; i < findings.size(); ++i) {
      if (i != 0) std::cout << ",";
      std::cout << findings[i];
    }
    std::cout << "\n";
  }
  return findings.empty() ? 0 : 2;
}

int run_fast_sync_command(const std::string& db_path, const std::string& snapshot_path, bool force, bool dry_run,
                          const finalis::Hash32& expected_genesis_hash) {
  if (snapshot_path.empty()) {
    std::cerr << "fast_sync requires --snapshot <file>\n";
    return 1;
  }
  const auto resolved_db = std::filesystem::path(expand_user(db_path));
  const auto resolved_snapshot = std::filesystem::path(expand_user(snapshot_path));
  if (!std::filesystem::exists(resolved_snapshot)) {
    std::cerr << "fast_sync: snapshot file does not exist: " << resolved_snapshot.string() << "\n";
    return 1;
  }
  if (!std::filesystem::is_regular_file(resolved_snapshot)) {
    std::cerr << "fast_sync: snapshot path is not a file: " << resolved_snapshot.string() << "\n";
    return 1;
  }

  const std::set<std::string> preserve = {"keystore", "logs"};
  std::error_code ec;
  bool has_chain_state = false;
  if (std::filesystem::exists(resolved_db, ec) && std::filesystem::is_directory(resolved_db, ec)) {
    for (const auto& entry : std::filesystem::directory_iterator(resolved_db, ec)) {
      if (ec) break;
      const auto name = lowercase_ascii(entry.path().filename().string());
      if (preserve.find(name) != preserve.end()) continue;
      has_chain_state = true;
      break;
    }
  }

  // Validate and genesis-bind the bundle before --force clears any existing chain state.
  {
    std::string inspect_err;
    if (!finalis::storage::inspect_snapshot_bundle(resolved_snapshot.string(), expected_genesis_hash, nullptr,
                                                   &inspect_err)) {
      std::cerr << "error: " << inspect_err << "\n";
      return 1;
    }
  }

  std::cout << "fast_sync_db=" << resolved_db.string() << "\n";
  std::cout << "fast_sync_snapshot=" << resolved_snapshot.string() << "\n";
  std::cout << "fast_sync_existing_chain_state=" << (has_chain_state ? "yes" : "no") << "\n";

  if (dry_run) {
    std::cout << "fast_sync_dry_run=yes\n";
    if (has_chain_state && !force) {
      std::cout << "fast_sync_would_fail_without_force=yes\n";
    }
    return 0;
  }

  if (has_chain_state) {
    if (!force) {
      std::cerr << "fast_sync: existing chain state detected in " << resolved_db.string() << "\n"
                << "Use --force to clear chain state while preserving keystore/logs.\n";
      return 2;
    }
    const int repair_rc = run_repair_state_command(resolved_db.string(), true, false);
    if (repair_rc != 0) return repair_rc;
  } else {
    std::filesystem::create_directories(resolved_db / "keystore", ec);
    if (ec) {
      std::cerr << "fast_sync: failed ensuring keystore dir: " << ec.message() << "\n";
      return 1;
    }
    std::filesystem::create_directories(resolved_db / "logs", ec);
    if (ec) {
      std::cerr << "fast_sync: failed ensuring logs dir: " << ec.message() << "\n";
      return 1;
    }
  }

  finalis::storage::DB db;
  if (!db.open(resolved_db.string())) {
    std::cerr << "fast_sync: failed to open db: " << resolved_db.string() << "\n";
    return 1;
  }

  finalis::storage::SnapshotManifest manifest;
  std::string err;
  if (!finalis::storage::import_snapshot_bundle(db, resolved_snapshot.string(), expected_genesis_hash, &manifest,
                                                &err)) {
    std::cerr << "error: fast_sync failed: " << err << "\n";
    return 1;
  }

  std::cout << "fast_sync_applied=yes\n";
  std::cout << "finalized_height=" << manifest.finalized_height << "\n";
  std::cout << "finalized_transition_hash=" << finalis::hex_encode32(manifest.finalized_hash) << "\n";
  std::cout << "entry_count=" << manifest.entry_count << "\n";
  return 0;
}

std::vector<std::string> split_csv_nonempty(const std::string& csv) {
  std::vector<std::string> out;
  std::string cur;
  for (char ch : csv) {
    if (ch == ',') {
      const auto token = trim_copy(cur);
      if (!token.empty()) out.push_back(token);
      cur.clear();
      continue;
    }
    cur.push_back(ch);
  }
  const auto token = trim_copy(cur);
  if (!token.empty()) out.push_back(token);
  return out;
}

std::string join_csv(const std::vector<std::string>& items) {
  std::ostringstream oss;
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i) oss << ",";
    oss << items[i];
  }
  return oss.str();
}

// The last `finalis-updater check` result (finalis-update-check.timer), if this machine has one.
std::optional<finalis::UpdateNotice> read_update_notice(const std::string& path) {
  std::ifstream in(path);
  if (!in) return std::nullopt;
  std::ostringstream ss;
  ss << in.rdbuf();
  const auto n = finalis::parse_update_notice(ss.str());
  if (!n) return std::nullopt;
  return finalis::update_notice_for_running_version(*n, finalis::kReleaseVersion);
}

std::uint64_t unix_now_seconds() {
  return static_cast<std::uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
}

// Whether other nodes can connect in, why not, and what to do (node/reachability_advice.hpp), from the
// node's runtime status in its database. Exit 0 reachable, 2 waiting, 3 not reachable, 1 no status.
int run_reachability_command(const std::string& db_path, bool as_json) {
  const auto resolved = std::filesystem::path(expand_user(db_path));
  finalis::storage::DB db;
  if (!db.open_readonly(resolved.string())) {
    std::cerr << "reachability: cannot open " << resolved.string() << " (is the node set up there? --db <dir>)\n";
    return 1;
  }
  const auto runtime = db.get_node_runtime_status_snapshot();
  if (!runtime.has_value()) {
    std::cerr << "reachability: no status in " << resolved.string() << " yet; start the node and try again in a minute\n";
    return 1;
  }
  const auto advice = finalis::node::reachability_advice(*runtime);
  const std::uint64_t age_s =
      runtime->captured_at_unix_ms == 0 ? 0 : (unix_now_seconds() * 1000 - std::min<std::uint64_t>(runtime->captured_at_unix_ms, unix_now_seconds() * 1000)) / 1000;
  const bool stale = age_s > 120;
  if (as_json) {
    std::ostringstream j;
    j << "{\"verdict\":\"" << finalis::minijson::escape(advice.verdict) << "\",\"summary\":\""
      << finalis::minijson::escape(advice.summary) << "\",\"steps\":[";
    for (std::size_t i = 0; i < advice.steps.size(); ++i) {
      j << (i ? "," : "") << "\"" << finalis::minijson::escape(advice.steps[i]) << "\"";
    }
    j << "],\"wallets\":\"" << finalis::minijson::escape(advice.wallets) << "\",\"advertised_endpoint\":\""
      << finalis::minijson::escape(runtime->advertised_endpoint) << "\",\"advertised_endpoint_source\":\""
      << finalis::minijson::escape(runtime->advertised_endpoint_source) << "\",\"inbound_reachability\":\""
      << finalis::minijson::escape(runtime->inbound_reachability) << "\",\"public_inbound_connected\":"
      << runtime->public_inbound_connected << ",\"router_mapping_protocol\":\""
      << finalis::minijson::escape(runtime->router_mapping_protocol) << "\",\"router_mapping_endpoint\":\""
      << finalis::minijson::escape(runtime->router_mapping_endpoint) << "\",\"router_mapping_error\":\""
      << finalis::minijson::escape(runtime->router_mapping_error) << "\",\"upnp_mapping_endpoint\":\""
      << finalis::minijson::escape(runtime->upnp_mapping_endpoint) << "\",\"upnp_mapping_error\":\""
      << finalis::minijson::escape(runtime->upnp_mapping_error) << "\",\"ipv6_pinhole_endpoint\":\""
      << finalis::minijson::escape(runtime->ipv6_pinhole_endpoint) << "\",\"ipv6_pinhole_error\":\""
      << finalis::minijson::escape(runtime->ipv6_pinhole_error) << "\",\"lightserver_announce_state\":\""
      << finalis::minijson::escape(runtime->lightserver_announce_state) << "\",\"lightserver_announced_url\":\""
      << finalis::minijson::escape(runtime->lightserver_announced_url) << "\",\"status_age_seconds\":" << age_s
      << ",\"status_stale\":" << (stale ? "true" : "false") << "}";
    std::cout << j.str() << "\n";
    return advice.exit_code;
  }
  if (stale) {
    std::cout << "Note: this status is " << age_s / 60 << " minutes old. Is the node running?\n\n";
  }
  std::cout << advice.summary << "\n";
  if (!advice.steps.empty()) {
    std::cout << "\nWhat to do:\n";
    for (std::size_t i = 0; i < advice.steps.size(); ++i) std::cout << "  " << (i + 1) << ". " << advice.steps[i] << "\n";
  }
  if (!advice.wallets.empty()) std::cout << "\nWallets: " << advice.wallets << "\n";
  return advice.exit_code;
}

bool append_unique_code(std::vector<std::string>* out, const std::string& code) {
  if (!out || code.empty()) return false;
  if (std::find(out->begin(), out->end(), code) != out->end()) return false;
  out->push_back(code);
  return true;
}

int run_validator_doctor_command(const std::string& db_path, const std::string& key_file, const std::string& passphrase,
                                 const std::string& rpc_url, bool as_json) {
  const auto resolved_db = std::filesystem::path(expand_user(db_path));
  const auto resolved_key = std::filesystem::path(expand_user(key_file));

  finalis::storage::DB db;
  if (!db.open_readonly(resolved_db.string()) && !db.open(resolved_db.string())) {
    std::cerr << "validator_doctor: failed to open db: " << resolved_db.string() << "\n";
    return 1;
  }

  const auto tip = db.get_tip();
  const auto runtime = db.get_node_runtime_status_snapshot();
  std::vector<std::string> critical_codes;
  std::vector<std::string> warning_codes;
  std::vector<std::string> info_codes;

  const std::set<std::string> runtime_critical = {
      "chain_id_mismatch",
      "no_healthy_peers",
      "bootstrap_sync_incomplete",
      "next_height_committee_unavailable",
      "next_height_proposer_unavailable",
  };
  if (!runtime.has_value()) {
    append_unique_code(&critical_codes, "runtime_snapshot_missing");
  } else {
    for (const auto& code : split_csv_nonempty(runtime->readiness_failure_codes_csv)) {
      if (runtime_critical.find(code) != runtime_critical.end()) {
        append_unique_code(&critical_codes, code);
      } else {
        append_unique_code(&warning_codes, code);
      }
    }
    if (runtime->finalized_lag > 32) append_unique_code(&critical_codes, "finalized_lag_critical");
    else if (runtime->finalized_lag > 8) append_unique_code(&warning_codes, "finalized_lag_high");
    if (!runtime->advertised_endpoint_present) append_unique_code(&warning_codes, "no_advertised_endpoint");
    if (runtime->advertised_endpoint_present && !runtime->advertised_endpoint_likely_public) {
      append_unique_code(&warning_codes, "advertised_endpoint_not_public");
    }
    if (runtime->stun_enabled && !runtime->stun_last_success) {
      append_unique_code(&warning_codes, "stun_discovery_failed");
    }
    if (runtime->stun_endpoint_change_pending) {
      append_unique_code(&warning_codes, "stun_endpoint_change_pending");
    }
    if (runtime->inbound_reachability == "not_seen") append_unique_code(&warning_codes, "inbound_not_seen");
    if (runtime->availability_local_operator_known) {
      if (runtime->availability_local_invalid_audits > 0) append_unique_code(&warning_codes, "operator_invalid_audits_nonzero");
      if (runtime->availability_local_missed_audits > runtime->availability_local_successful_audits) {
        append_unique_code(&warning_codes, "operator_missed_audits_exceed_successes");
      }
    } else {
      append_unique_code(&info_codes, "operator_identity_not_observed");
    }
  }

  bool local_validator_key_loaded = false;
  bool local_validator_registered = false;
  std::string local_validator_status = "UNKNOWN";
  if (std::filesystem::exists(resolved_key)) {
    finalis::keystore::ValidatorKey vk;
    std::string key_err;
    if (finalis::keystore::load_validator_keystore(resolved_key.string(), passphrase, &vk, &key_err)) {
      local_validator_key_loaded = true;
      const auto validators = db.load_validators();
      const auto it = validators.find(vk.pubkey);
      if (it != validators.end()) {
        local_validator_registered = true;
        local_validator_status = validator_status_name(it->second.status);
        if (it->second.status == finalis::consensus::ValidatorStatus::BANNED) {
          append_unique_code(&critical_codes, "local_validator_banned");
        } else if (it->second.status == finalis::consensus::ValidatorStatus::SUSPENDED) {
          append_unique_code(&warning_codes, "local_validator_suspended");
        } else if (it->second.status == finalis::consensus::ValidatorStatus::EXITING) {
          append_unique_code(&warning_codes, "local_validator_exiting");
        } else if (it->second.status == finalis::consensus::ValidatorStatus::PENDING ||
                   it->second.status == finalis::consensus::ValidatorStatus::ONBOARDING) {
          append_unique_code(&warning_codes, "local_validator_not_active");
        }
      } else {
        append_unique_code(&warning_codes, "local_validator_not_registered");
      }
    } else {
      append_unique_code(&warning_codes, "local_validator_key_load_failed");
    }
  } else {
    append_unique_code(&warning_codes, "local_validator_key_missing");
  }

  std::optional<finalis::onboarding::ValidatorOnboardingRecord> onboarding;
  std::string onboarding_err;
  finalis::onboarding::ValidatorOnboardingService onboarding_service;
  finalis::onboarding::ValidatorOnboardingOptions onboarding_options{
      .db_path = resolved_db.string(),
      .key_file = resolved_key.string(),
      .passphrase = passphrase,
      .rpc_url = rpc_url.empty() ? default_rpc_url() : rpc_url,
      .fee = 10'000,
      .wait_for_sync = true,
  };
  onboarding = onboarding_service.status(onboarding_options, &onboarding_err);
  std::string onboarding_state = "none";
  std::string onboarding_last_error_code;
  if (onboarding.has_value()) {
    onboarding_state = finalis::onboarding::validator_onboarding_state_name(onboarding->state);
    onboarding_last_error_code = onboarding->last_error_code;
    if (!onboarding->last_error_code.empty()) {
      const std::string prefixed = "onboarding_" + onboarding->last_error_code;
      if (onboarding->state == finalis::onboarding::ValidatorOnboardingState::FAILED) {
        append_unique_code(&critical_codes, prefixed);
      } else {
        append_unique_code(&warning_codes, prefixed);
      }
    }
    if (onboarding->state == finalis::onboarding::ValidatorOnboardingState::WAITING_FOR_SYNC) {
      append_unique_code(&warning_codes, "onboarding_waiting_for_sync");
    } else if (onboarding->state == finalis::onboarding::ValidatorOnboardingState::WAITING_FOR_FUNDS) {
      append_unique_code(&warning_codes, "onboarding_waiting_for_funds");
    } else if (onboarding->state == finalis::onboarding::ValidatorOnboardingState::WAITING_FOR_FINALIZATION) {
      append_unique_code(&warning_codes, "onboarding_waiting_for_finalization");
    } else if (onboarding->state == finalis::onboarding::ValidatorOnboardingState::FAILED) {
      append_unique_code(&critical_codes, "onboarding_failed");
    }
  }

  // Notify only (docs/operations/UPDATER.md): the operator updates by hand.
  const auto update_notice = read_update_notice(finalis::kDefaultUpdateNoticePath);
  const std::string update_line =
      update_notice ? finalis::update_notice_line(*update_notice, unix_now_seconds())
                    : "finalis-update: no check result (install finalis-update-check.timer, see docs/operations/UPDATER.md)";
  if (update_notice && update_notice->status == "update-available") append_unique_code(&warning_codes, "update_available");
  if (update_notice && update_notice->status == "untrusted") append_unique_code(&warning_codes, "untrusted_release_published");
  const std::string overall = !critical_codes.empty() ? "critical" : (!warning_codes.empty() ? "warning" : "ok");
  const int exit_code = !critical_codes.empty() ? 3 : (!warning_codes.empty() ? 2 : 0);

  if (as_json) {
    std::ostringstream j;
    j << "{";
    j << "\"db\":\"" << finalis::minijson::escape(resolved_db.string()) << "\"";
    j << ",\"key_file\":\"" << finalis::minijson::escape(resolved_key.string()) << "\"";
    j << ",\"runtime_snapshot_present\":" << (runtime.has_value() ? "true" : "false");
    j << ",\"local_height\":" << (tip.has_value() ? tip->height : 0);
    if (runtime.has_value()) {
      j << ",\"healthy_peer_count\":" << runtime->healthy_peer_count;
      j << ",\"established_peer_count\":" << runtime->established_peer_count;
      j << ",\"inbound_connected\":" << runtime->inbound_connected;
      j << ",\"outbound_connected\":" << runtime->outbound_connected;
      j << ",\"addrman_size\":" << runtime->addrman_size;
      j << ",\"outbound_target\":" << runtime->outbound_target;
      j << ",\"advertised_endpoint_present\":" << (runtime->advertised_endpoint_present ? "true" : "false");
      j << ",\"advertised_endpoint_likely_public\":" << (runtime->advertised_endpoint_likely_public ? "true" : "false");
      j << ",\"advertised_endpoint\":\"" << finalis::minijson::escape(runtime->advertised_endpoint) << "\"";
      j << ",\"stun_enabled\":" << (runtime->stun_enabled ? "true" : "false");
      j << ",\"stun_last_success\":" << (runtime->stun_last_success ? "true" : "false");
      j << ",\"stun_last_attempt_unix_ms\":" << runtime->stun_last_attempt_unix_ms;
      j << ",\"stun_last_success_unix_ms\":" << runtime->stun_last_success_unix_ms;
      j << ",\"stun_last_server\":\"" << finalis::minijson::escape(runtime->stun_last_server) << "\"";
      j << ",\"stun_last_error_code\":\"" << finalis::minijson::escape(runtime->stun_last_error_code) << "\"";
      j << ",\"stun_backoff_until_unix_ms\":" << runtime->stun_backoff_until_unix_ms;
      j << ",\"stun_endpoint_change_pending\":" << (runtime->stun_endpoint_change_pending ? "true" : "false");
      j << ",\"stun_endpoint_change_hits\":" << runtime->stun_endpoint_change_hits;
      j << ",\"stun_endpoint_change_required_hits\":" << runtime->stun_endpoint_change_required_hits;
      j << ",\"stun_endpoint_candidate\":\"" << finalis::minijson::escape(runtime->stun_endpoint_candidate) << "\"";
      j << ",\"inbound_reachability\":\"" << finalis::minijson::escape(runtime->inbound_reachability) << "\"";
      j << ",\"public_inbound_connected\":" << runtime->public_inbound_connected;
      j << ",\"last_public_inbound_unix_ms\":" << runtime->last_public_inbound_unix_ms;
      j << ",\"finalized_lag\":" << runtime->finalized_lag;
      j << ",\"bootstrap_sync_incomplete\":" << (runtime->bootstrap_sync_incomplete ? "true" : "false");
      j << ",\"registration_ready\":" << (runtime->registration_ready ? "true" : "false");
      j << ",\"readiness_failure_codes_csv\":\"" << finalis::minijson::escape(runtime->readiness_failure_codes_csv) << "\"";
    }
    j << ",\"update_status\":\"" << finalis::minijson::escape(update_notice ? update_notice->status : "not-checked") << "\"";
    j << ",\"update_notice\":\"" << finalis::minijson::escape(update_line) << "\"";
    j << ",\"local_validator_key_loaded\":" << (local_validator_key_loaded ? "true" : "false");
    j << ",\"local_validator_registered\":" << (local_validator_registered ? "true" : "false");
    j << ",\"local_validator_status\":\"" << finalis::minijson::escape(local_validator_status) << "\"";
    j << ",\"onboarding_state\":\"" << finalis::minijson::escape(onboarding_state) << "\"";
    j << ",\"onboarding_last_error_code\":\"" << finalis::minijson::escape(onboarding_last_error_code) << "\"";
    j << ",\"overall\":\"" << overall << "\"";
    j << ",\"exit_code\":" << exit_code;
    auto emit_codes = [&](const char* key, const std::vector<std::string>& codes) {
      j << ",\"" << key << "\":[";
      for (std::size_t i = 0; i < codes.size(); ++i) {
        if (i) j << ",";
        j << "\"" << finalis::minijson::escape(codes[i]) << "\"";
      }
      j << "]";
    };
    emit_codes("critical_codes", critical_codes);
    emit_codes("warning_codes", warning_codes);
    emit_codes("info_codes", info_codes);
    j << "}\n";
    std::cout << j.str();
    return exit_code;
  }

  std::cout << "validator_doctor_db=" << resolved_db.string() << "\n";
  std::cout << "validator_doctor_key_file=" << resolved_key.string() << "\n";
  std::cout << "runtime_snapshot_present=" << (runtime.has_value() ? "yes" : "no") << "\n";
  std::cout << "local_height=" << (tip.has_value() ? tip->height : 0) << "\n";
  if (runtime.has_value()) {
    std::cout << "healthy_peer_count=" << runtime->healthy_peer_count << "\n";
    std::cout << "established_peer_count=" << runtime->established_peer_count << "\n";
    std::cout << "inbound_connected=" << runtime->inbound_connected << "\n";
    std::cout << "outbound_connected=" << runtime->outbound_connected << "\n";
    std::cout << "addrman_size=" << runtime->addrman_size << "\n";
    std::cout << "outbound_target=" << runtime->outbound_target << "\n";
    std::cout << "advertised_endpoint_present=" << (runtime->advertised_endpoint_present ? "yes" : "no") << "\n";
    std::cout << "advertised_endpoint_likely_public=" << (runtime->advertised_endpoint_likely_public ? "yes" : "no")
              << "\n";
    std::cout << "advertised_endpoint=" << runtime->advertised_endpoint << "\n";
    std::cout << "stun_enabled=" << (runtime->stun_enabled ? "yes" : "no") << "\n";
    std::cout << "stun_last_success=" << (runtime->stun_last_success ? "yes" : "no") << "\n";
    std::cout << "stun_last_attempt_unix_ms=" << runtime->stun_last_attempt_unix_ms << "\n";
    std::cout << "stun_last_success_unix_ms=" << runtime->stun_last_success_unix_ms << "\n";
    std::cout << "stun_last_server=" << runtime->stun_last_server << "\n";
    std::cout << "stun_last_error_code=" << runtime->stun_last_error_code << "\n";
    std::cout << "stun_backoff_until_unix_ms=" << runtime->stun_backoff_until_unix_ms << "\n";
    std::cout << "stun_endpoint_change_pending=" << (runtime->stun_endpoint_change_pending ? "yes" : "no") << "\n";
    std::cout << "stun_endpoint_change_hits=" << runtime->stun_endpoint_change_hits << "\n";
    std::cout << "stun_endpoint_change_required_hits=" << runtime->stun_endpoint_change_required_hits << "\n";
    std::cout << "stun_endpoint_candidate=" << runtime->stun_endpoint_candidate << "\n";
    std::cout << "inbound_reachability=" << runtime->inbound_reachability << "\n";
    std::cout << "public_inbound_connected=" << runtime->public_inbound_connected << "\n";
    std::cout << "last_public_inbound_unix_ms=" << runtime->last_public_inbound_unix_ms << "\n";
    std::cout << "finalized_lag=" << runtime->finalized_lag << "\n";
    std::cout << "bootstrap_sync_incomplete=" << (runtime->bootstrap_sync_incomplete ? "yes" : "no") << "\n";
    std::cout << "registration_ready=" << (runtime->registration_ready ? "yes" : "no") << "\n";
    std::cout << "readiness_failure_codes_csv=" << runtime->readiness_failure_codes_csv << "\n";
  }
  std::cout << "update_status=" << (update_notice ? update_notice->status : "not-checked") << "\n";
  std::cout << "update_notice=" << update_line << "\n";
  std::cout << "local_validator_key_loaded=" << (local_validator_key_loaded ? "yes" : "no") << "\n";
  std::cout << "local_validator_registered=" << (local_validator_registered ? "yes" : "no") << "\n";
  std::cout << "local_validator_status=" << local_validator_status << "\n";
  std::cout << "onboarding_state=" << onboarding_state << "\n";
  std::cout << "onboarding_last_error_code=" << onboarding_last_error_code << "\n";
  std::cout << "critical_codes=" << (critical_codes.empty() ? "none" : join_csv(critical_codes)) << "\n";
  std::cout << "warning_codes=" << (warning_codes.empty() ? "none" : join_csv(warning_codes)) << "\n";
  std::cout << "info_codes=" << (info_codes.empty() ? "none" : join_csv(info_codes)) << "\n";
  std::cout << "overall=" << overall << "\n";
  return exit_code;
}

void print_user_cli_help(std::ostream& os) {
  const std::string net = cli_network().name;
  os << "finalis-cli user/validator commands:\n"
     << "  " << platform_default_db_path_note() << "\n"
     << "  Cross-platform defaults: Linux ~/.finalis/" << net << " | Windows %APPDATA%\\.finalis\\" << net << "\n"
     << "  finalis-cli help [user|dev|all]\n"
     << "  Anywhere --pass <pass> is accepted: --pass-env <VAR> | --pass-file <path> | --pass-prompt\n"
     << "    (--pass shows in ps and shell history; these do not)\n"
     << "  send, lock_send, timed_send and balance spend/count only coins proven against validator signatures;\n"
     << "    --allow-unverified trusts the lightserver when no proof can be had\n"
     << "  --rpc <url> defaults to $FINALIS_RPC, else http://127.0.0.1:" << cli_network().lightserver_default_port << "/rpc\n"
     << "  finalis-cli --version\n"
     << "  finalis-cli getWallet [--file ~/.finalis/" << net << "/keystore/validator.json] [--pass <pass>]\n"
     << "  finalis-cli discover_endpoints [--rpc <url>] [--no-probe]  # public lightservers announced on the network; verified = signed and the server reports the announced key\n"
     << "  finalis-cli balance [--rpc <url>] [--address <addr> | --file <keystore> [--pass <pass>]] [--allow-unverified]  # proven against validator signatures\n"
     << "  finalis-cli getBalance [--db ~/.finalis/" << net << "] [--file ~/.finalis/" << net << "/keystore/validator.json] [--pass <pass>]  # local node DB, no lightserver\n"
     << "  finalis-cli getUTXO [--db ~/.finalis/" << net << "] [--file ~/.finalis/" << net << "/keystore/validator.json] [--pass <pass>]\n"
     << "  finalis-cli lock_send --to <addr> (--amount <coins> | --amount-units <u64>) (--unlock-height <h> | --lock-blocks <n>) [--inheritance] [--new-payment] [--fee <u64>] [--rpc <url>] [--file <keystore>] [--pass <pass>]  # spendable by <addr> only from <h>; --inheritance: you keep spending it, <addr> is the heir from <h>\n"
     << "  finalis-cli timed_send (--to <addr> (--amount <coins> | --amount-units <u64>) | --data-text <text> | --data-hex <hex>) [--unlock-height <h> | --delay <blocks>] [--bond <u64>] [--prepaid-fee <u64>] [--new-payment] [--fee <u64>] [--rpc <url>] [--file <keystore>] [--pass <pass>]  # sealed until <h> is final; past the current epoch: a long lock\n"
     << "  finalis-cli get_timed_reveal --txid <timed txid> [--rpc <url>]  # the data a reveal published\n"
     << "  finalis-cli pending_sends [--rpc <url>] [--file <keystore>] [--pass <pass>]  # sends that may still be finalized (kept in <keystore>.sends)\n"
     << "  finalis-cli resend_pending --txid <hex> [--rpc <url>] [--file <keystore>] [--pass <pass>]  # the same signed transaction again: it is paid at most once\n"
     << "  finalis-cli cancel_pending --txid <hex> [--forfeit-bond] [--fee <u64>] [--rpc <url>] [--file <keystore>] [--pass <pass>]  # spends its coins back to you; done only once that is final\n"
     << "  finalis-cli send --to <addr> (--amount <coins> | --amount-units <u64> | --max) [--new-payment] [--fee <u64>] [--rpc <url>] [--db ~/.finalis/" << net << "] [--file ~/.finalis/" << net << "/keystore/validator.json] [--pass <pass>]\n"
     << "  finalis-cli onboarding-register [--db ~/.finalis/" << net << "] [--file ~/.finalis/" << net << "/keystore/validator.json] [--validator-file <path>] [--rpc <url>] [--pass <pass>] [--fee <u64>]\n"
     << "  finalis-cli upgrade-status [--rpc <url>]\n"
     << "  finalis-cli reachability [--db ~/.finalis/" << net << "] [--json]  # can other nodes connect in, and what to do if not (exit 0 reachable, 2 waiting, 3 not reachable)\n"
     << "  finalis-cli update-status [--state-file " << finalis::kDefaultUpdateNoticePath << "]  # is a newer signed release out? (notify only; exit 10 = update available)\n"
     << "  finalis-cli release-keygen --out <file> --pass-prompt\n"
     << "  finalis-cli release-manifest --version X.Y.Z --network <name> [--rules-fingerprint <fp>] [--upgrade-id <hex32>]... --out manifest.txt <artifact files...>\n"
     << "  finalis-cli release-sign --manifest manifest.txt --key <release key file> [--sigs manifest.sig] --pass-prompt\n"
     << "  finalis-cli sign-message --file statement.txt --key <validator keystore> [--sigs statement.sig] --pass-prompt  # adds this key's signature (STEWARDS.md)\n"
     << "  finalis-cli verify-message --file statement.txt [--sigs statement.sig]  # every signature must verify; prints the signer keys\n"
     << "  finalis-cli upgrade-signal --upgrade-id <hex32> [--db ~/.finalis/" << net << "] [--file ~/.finalis/" << net << "/keystore/validator.json] [--rpc <url>] [--pass <pass>]   (fee-free; the node signals by itself unless --no-upgrade-signal)\n"
     << "  finalis-cli validator_status [--db ~/.finalis/" << net << "] [--file ~/.finalis/" << net << "/keystore/validator.json] [--pass <pass>]\n"
     << "  finalis-cli economics_explain [--db ~/.finalis/" << net << "] [--file ~/.finalis/" << net << "/keystore/validator.json] [--pass <pass> | --validator <pubkey hex>]  # the reward formula with your numbers\n"
     << "  finalis-cli economics_status [--db ~/.finalis/" << net << "] [--file ~/.finalis/" << net << "/keystore/validator.json] [--pass <pass>] [--height <n>] [--settlement-epoch-start <n>] [--json]\n"
     << "  finalis-cli validator-register [--db ~/.finalis/" << net << "] [--file ~/.finalis/" << net << "/keystore/validator.json] [--rpc <url>] [--admin-rpc unix://<socket>] [--pass <pass>] [--fee <u64>] [--timeout-seconds <n>] [--json] [--no-watch] [--no-wait-for-sync] [--rpc-only]\n"
     << "  finalis-cli validator-register-status [--db ~/.finalis/" << net << "] [--file ~/.finalis/" << net << "/keystore/validator.json] [--rpc <url>] [--admin-rpc unix://<socket>] [--pass <pass>] [--json] [--rpc-only]\n"
     << "  finalis-cli validator-register-cancel [--db ~/.finalis/" << net << "] [--file ~/.finalis/" << net << "/keystore/validator.json] [--rpc <url>] [--admin-rpc unix://<socket>] [--pass <pass>] [--rpc-only]  # cancel attempt before broadcast; detach local tracking after broadcast\n"
     << "  finalis-cli wallet_create --out <path> [--pass <pass>] [--network " << net << "] [--seed-hex <32b-hex>]\n"
     << "  finalis-cli wallet_import --out <path> --privkey <hex32> [--pass <pass>] [--network " << net << "]\n"
     << "  finalis-cli wallet_address --file <path> [--pass <pass>]\n"
     << "  finalis-cli wallet_export --file <path> [--pass <pass>]\n"
     << "  finalis-cli address_from_pubkey --hrp <sc> --pubkey <hex32>\n"
     << "  finalis-cli build_p2pkh_tx --prev-txid <hex32> --prev-index <u32> --prev-value <u64> --from-privkey <hex32> --to-address <addr> --amount <u64> --fee <u64> [--change-address <addr>] [--genesis-hash <hex32>]\n"
     << "  finalis-cli build_p2pkh_multi_tx --prev-txid <hex32> --prev-index <u32> --prev-value <u64> [--prev-txid ...] --from-privkey <hex32> --to-address <addr> --amount <u64> --fee <u64> [--change-address <addr>] [--genesis-hash <hex32>]\n"
     << "\nStart a node from a snapshot instead of block 0: fast_sync / snapshot_export in `finalis-cli help dev`,\n"
     << "  guide in docs/operations/FAST_SYNC.md\n"
     << "Use `finalis-cli help dev` for protocol/admin commands.\n";
}

void print_dev_cli_help(std::ostream& os) {
  const std::string net = cli_network().name;
  const std::string port = std::to_string(cli_network().lightserver_default_port);
  os << "finalis-cli developer/protocol commands:\n"
     << "  " << platform_default_db_path_note() << "\n"
     << "  Cross-platform defaults: Linux ~/.finalis/" << net << " | Windows %APPDATA%\\.finalis\\" << net << "\n"
     << "  finalis-cli tip --db <dir>\n"
     << "  finalis-cli reindex [--db <dir>] [--file <path>]  # clear consensus cache so startup can rebuild\n"
     << "  finalis-cli repair_state [--db <dir>] [--force] [--dry-run]  # wipe local chain state, preserve keystore/logs\n"
     << "  finalis-cli full_reindex [--db <dir>] [--force] [--dry-run]  # alias of repair_state\n"
     << "  finalis-cli sync_doctor [--db <dir>] [--tail <n>] [--json]  # diagnose stalled sync and certificate gaps\n"
     << "  finalis-cli validator_doctor [--db <dir>] [--file <path>] [--pass <pass>] [--rpc <url>] [--json]\n"
     << "  finalis-cli operator_doctor [--db <dir>] [--file <path>] [--pass <pass>] [--rpc <url>] [--json]  # alias\n"
     << "  finalis-cli fast_sync [--db <dir>] --snapshot <snapshot.bin> [--force] [--dry-run] [--expected-genesis-hash <hex32>]  # node stopped; keeps keystore/logs\n"
     << "  finalis-cli --print-logs [--db <dir>] [--service <name>] [--tail <n>]\n"
     << "  finalis-cli print_logs [--db <dir>] [--service <name>] [--tail <n>]\n"
     << "  finalis-cli snapshot_export [--db <dir>] --out <snapshot.bin>  # read-only; the node may keep running\n"
     << "  finalis-cli snapshot_import --db <dir> --in <snapshot.bin> [--expected-genesis-hash <hex32>]  # default: " << net << " genesis\n"
     << "  finalis-cli create_keypair [--seed-hex <32b-hex>] [--hrp " << finalis::keystore::hrp_for_network(net) << "]\n"
     << "  finalis-cli confidential_supply_audit [--db <dir>]   (exit 0=ok 2=unavailable 3=FAILED)\n"
     << "  finalis-cli hashcash_stamp_tx --tx-hex <hex> [--bits <n>] [--network " << net << "] [--epoch-seconds <n>] [--now <unix>] [--max-nonce <n>]\n"
     << "  finalis-cli create_unbond_tx --bond-txid <hex32> --bond-index <u32> --bond-value <u64> --validator-pubkey <hex32> --validator-privkey <hex32> [--fee <u64>] [--genesis-hash <hex32>]\n"
     << "  finalis-cli create_slash_tx --bond-txid <hex32> --bond-index <u32> --bond-value <u64> --a-height <u64> --a-round <u32> --a-transition <hex32> --a-pub <hex32> --a-sig <hex64> --b-height <u64> --b-round <u32> --b-transition <hex32> --b-pub <hex32> --b-sig <hex64> [--fee <u64>] [--kind precommit|prevote]\n"
     << "  finalis-cli create_time_slash_tx --bond-txid <hex32> --bond-index <u32> --bond-value <u64> --height <u64> --sig <hex96>\n"
     << "  finalis-cli slash_records [--db <dir>] [--tail <n>]\n"
     << "  finalis-cli epoch_tickets [--db <dir>] --epoch <n>\n"
     << "  finalis-cli epoch_best [--db <dir>] --epoch <n>\n"
     << "  finalis-cli epoch_committee [--db <dir>] --epoch <n>\n"
     << "  finalis-cli epoch_state [--db <dir>] --epoch <n>\n"
     << "  finalis-cli validator_bls --file <path> [--pass <pass>]   (genesis BLS key + proof)\n"
     << "  finalis-cli genesis_build --in <genesis.json> --out <genesis.bin>\n"
     << "  finalis-cli genesis_hash --in <genesis.bin>\n"
     << "  finalis-cli genesis_verify --json <genesis.json> --bin <genesis.bin>\n"
     << "  finalis-cli genesis_print_embedded\n"
     << "  finalis-cli rpc_status --url http://host:port/rpc\n"
     << "  finalis-cli rpc_transition --url http://host:port/rpc (--height <n> | --hash <hex32>)\n"
     << "  finalis-cli show_ingress_tip --url http://host:port/rpc\n"
     << "  finalis-cli show_ingress_record --url http://host:port/rpc --seq <n>\n"
     << "  finalis-cli show_ingress_range --url http://host:port/rpc --start <n> --end <n>\n"
     << "  finalis-cli verify_ingress_slice --url http://host:port/rpc --start <n> --end <n>\n"
     << "  finalis-cli ingress_lane_tip --url http://host:port/rpc --lane <n>\n"
     << "  finalis-cli ingress_record --url http://host:port/rpc --lane <n> --seq <n>\n"
     << "  finalis-cli ingress_range --url http://host:port/rpc --lane <n> --from <n> --to <n>\n"
     << "  finalis-cli ingress_verify_range --url http://host:port/rpc --lane <n> --from <n> --to <n>\n"
     << "  finalis-cli rpc_compare --urls http://a:" << port << "/rpc,http://b:" << port << "/rpc\n"
     << "  finalis-cli broadcast_tx [--url http://host:port/rpc | --host <ip> --port <p>] --tx-hex <hex>\n";
}

// One line from the terminal with echo off; nullopt at EOF. Read from stdin when it is not a terminal.
std::optional<std::string> read_hidden_line(const std::string& prompt) {
  std::cerr << prompt << std::flush;
  std::string line;
#ifdef _WIN32
  for (int c = _getch(); c != '\r' && c != '\n'; c = _getch()) {
    if (c == 3 || c == EOF) return std::nullopt;
    if (c == '\b') {
      if (!line.empty()) line.pop_back();
    } else {
      line.push_back(static_cast<char>(c));
    }
  }
#else
  termios old{};
  const bool tty = ::isatty(STDIN_FILENO) == 1 && ::tcgetattr(STDIN_FILENO, &old) == 0;
  if (tty) {
    termios quiet = old;
    quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
    (void)::tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet);
  }
  const bool got = static_cast<bool>(std::getline(std::cin, line));
  if (tty) (void)::tcsetattr(STDIN_FILENO, TCSAFLUSH, &old);
  if (!got) {
    std::cerr << "\n";
    return std::nullopt;
  }
#endif
  std::cerr << "\n";
  if (!line.empty() && line.back() == '\r') line.pop_back();
  return line;
}

// --pass puts the passphrase in `ps` and shell history. --pass-env <VAR>, --pass-file <path> (first
// line) and --pass-prompt (asked with echo off; twice for wallet_create/wallet_import) are rewritten
// into --pass <value> here, so every command's own parser keeps handling --pass alone.
bool resolve_passphrase_args(std::vector<std::string>& args) {
  const bool creates =
      args.size() >= 2 && (args[1] == "wallet_create" || args[1] == "wallet_import" || args[1] == "release-keygen");
  for (std::size_t i = 1; i < args.size(); ++i) {
    const std::string a = args[i];
    if (a == "--pass") {
      ++i;  // a literal passphrase, even one spelled like an option
      continue;
    }
    if (a != "--pass-env" && a != "--pass-file" && a != "--pass-prompt") continue;
    std::string value;
    std::size_t consumed = 1;
    if (a == "--pass-prompt") {
      const auto first = read_hidden_line("passphrase: ");
      if (!first) {
        std::cerr << "error: --pass-prompt: no passphrase entered\n";
        return false;
      }
      if (creates) {
        const auto again = read_hidden_line("repeat passphrase: ");
        if (!again || *again != *first) {
          std::cerr << "error: --pass-prompt: the passphrases do not match\n";
          return false;
        }
      }
      value = *first;
    } else {
      if (i + 1 >= args.size()) {
        std::cerr << "error: " << a << " needs a value\n";
        return false;
      }
      consumed = 2;
      if (a == "--pass-env") {
        const char* v = std::getenv(args[i + 1].c_str());
        if (v == nullptr) {
          std::cerr << "error: --pass-env: environment variable " << args[i + 1] << " is not set\n";
          return false;
        }
        value = v;
      } else {
        std::ifstream in(expand_user(args[i + 1]), std::ios::binary);
        if (!in) {
          std::cerr << "error: --pass-file: cannot read " << args[i + 1] << "\n";
          return false;
        }
        std::getline(in, value);
        if (!value.empty() && value.back() == '\r') value.pop_back();
      }
    }
    if (value.empty()) {
      std::cerr << "error: " << a << ": the passphrase is empty\n";
      return false;
    }
    args[i] = "--pass";
    if (consumed == 2) {
      args[i + 1] = value;
    } else {
      args.insert(args.begin() + static_cast<std::ptrdiff_t>(i) + 1, value);
    }
    ++i;
  }
  return true;
}

void print_cli_help(std::ostream& os, const std::string& mode) {
  if (mode == "dev") {
    print_dev_cli_help(os);
    return;
  }
  if (mode == "all") {
    print_user_cli_help(os);
    os << "\n";
    print_dev_cli_help(os);
    return;
  }
  print_user_cli_help(os);
}

}  // namespace

int run_cli(int argc, char** argv) {
  // --testnet applies to every command; drop it so no command's own parser sees it.
  std::vector<char*> args(argv, argv + argc);
  const auto testnet_flag = [](const char* a) { return std::string_view(a) == "--testnet"; };
  if (std::find_if(args.begin() + 1, args.end(), testnet_flag) != args.end()) {
    g_cli_network = &finalis::testnet_network();
    args.erase(std::remove_if(args.begin() + 1, args.end(), testnet_flag), args.end());
  }
  const auto unverified_flag = [](const char* a) { return std::string_view(a) == "--allow-unverified"; };
  if (std::find_if(args.begin() + 1, args.end(), unverified_flag) != args.end()) {
    g_allow_unverified = true;
    args.erase(std::remove_if(args.begin() + 1, args.end(), unverified_flag), args.end());
  }
  static std::vector<std::string> owned;
  owned.assign(args.begin(), args.end());
  if (!resolve_passphrase_args(owned)) return 1;
  args.clear();
  for (auto& a : owned) args.push_back(a.data());
  argc = static_cast<int>(args.size());
  args.push_back(nullptr);
  argv = args.data();

  if (argc >= 2) {
    const std::string arg1 = argv[1];
    if (arg1 == "--version" || arg1 == "version") {
      std::cout << finalis::cli_software_version() << "\n";
      return 0;
    }
  }

  if (argc < 2) {
    print_cli_help(std::cerr, "user");
    return 1;
  }

  std::string cmd = argv[1];
  if (cmd == "help" || cmd == "--help") {
    std::string mode = "user";
    if (argc >= 3) mode = argv[2];
    print_cli_help(std::cout, mode);
    return 0;
  }
  if (cmd == "--print-logs" || cmd == "print_logs") {
    std::string db_path = default_db_path();
    std::string service_name = "finalis";
    std::size_t tail = 20;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--service" && i + 1 < argc) service_name = argv[++i];
      else if (a == "--tail" && i + 1 < argc) tail = static_cast<std::size_t>(std::stoull(argv[++i]));
    }

    db_path = expand_user(db_path);
    const auto db_dir = std::filesystem::path(db_path);
    const auto mining_log = (db_dir / "MiningLOG").string();
    const auto peers_path = (db_dir / "peers.dat").string();
    const auto addrman_path = (db_dir / "addrman.dat").string();
    const auto validators_addrman_path = (db_dir / "validators-addrman.dat").string();
    const auto key_path = (db_dir / "keystore" / "validator.json").string();

    finalis::storage::DB db;
    const bool opened = db.open_readonly(db_path) || db.open(db_path);

    print_section("Node");
    std::cout << "db=" << db_path << "\n";
    std::cout << "service=" << service_name << "\n";
    std::cout << "opened_db=" << (opened ? "yes" : "no") << "\n";

    if (opened) {
      const auto tip = db.get_tip();
      if (tip) {
        std::cout << "height=" << tip->height << "\n";
        std::cout << "transition_hash=" << finalis::hex_encode32(tip->hash) << "\n";
        const auto cert = db.get_finality_certificate_by_height(tip->height);
        if (cert) {
          std::cout << "finality_quorum=" << cert->quorum_threshold << "\n";
          std::cout << "finality_signatures=" << cert->signatures.size() << "\n";
          std::cout << "committee_members=" << cert->committee_members.size() << "\n";
        }
        const auto net = cli_network();
        const auto epoch_start =
            finalis::consensus::committee_epoch_start(tip->height + 1, net.committee_epoch_blocks);
        const auto checkpoint = db.get_finalized_committee_checkpoint(epoch_start);
        if (checkpoint) {
          std::cout << "committee_epoch_start=" << checkpoint->epoch_start_height << "\n";
          std::cout << "committee_epoch_seed=" << finalis::hex_encode32(checkpoint->epoch_seed) << "\n";
          std::cout << "committee_epoch_ordered_members=" << checkpoint->ordered_members.size() << "\n";
          std::ostringstream members;
          for (std::size_t i = 0; i < checkpoint->ordered_members.size(); ++i) {
            if (i) members << ",";
            members << short_pub_hex(checkpoint->ordered_members[i]);
          }
          std::cout << "committee_epoch_members_short=" << members.str() << "\n";
        }
      } else {
        std::cout << "height=unknown\n";
      }

      const auto validators = db.load_validators();
      std::size_t active = 0;
      std::size_t pending = 0;
      std::size_t exiting = 0;
      std::size_t suspended = 0;
      std::size_t banned = 0;
      for (const auto& [_, info] : validators) {
        switch (info.status) {
          case finalis::consensus::ValidatorStatus::ACTIVE: ++active; break;
          case finalis::consensus::ValidatorStatus::PENDING: ++pending; break;
          case finalis::consensus::ValidatorStatus::EXITING: ++exiting; break;
          case finalis::consensus::ValidatorStatus::SUSPENDED: ++suspended; break;
          case finalis::consensus::ValidatorStatus::BANNED: ++banned; break;
        }
      }
      std::cout << "validators_total=" << validators.size() << "\n";
      std::cout << "validators_active=" << active << "\n";
      std::cout << "validators_pending=" << pending << "\n";
      std::cout << "validators_exiting=" << exiting << "\n";
      std::cout << "validators_suspended=" << suspended << "\n";
      std::cout << "validators_banned=" << banned << "\n";
    }

    std::string kerr;
    finalis::keystore::ValidatorKey vk;
    if (finalis::keystore::keystore_exists(key_path) &&
        finalis::keystore::load_validator_keystore(key_path, "", &vk, &kerr)) {
      std::cout << "local_validator_pubkey=" << finalis::hex_encode(finalis::Bytes(vk.pubkey.begin(), vk.pubkey.end()))
                << "\n";
      std::cout << "local_validator_address=" << vk.address << "\n";
    }

    print_section("Peers");
    if (std::filesystem::exists(peers_path)) {
      const auto peers = tail_lines(peers_path, tail);
      std::cout << "persisted_peers=" << peers.size() << "\n";
      for (const auto& line : peers) std::cout << line << "\n";
    } else {
      std::cout << "persisted_peers=0\n";
    }
    if (std::filesystem::exists(addrman_path)) {
      const auto addrman = tail_lines(addrman_path, tail);
      std::cout << "addrman_entries=" << addrman.size() << "\n";
      for (const auto& line : addrman) std::cout << line << "\n";
    } else {
      std::cout << "addrman_entries=0\n";
    }
    std::cout << "validators_addrman_path=" << validators_addrman_path << "\n";
    if (std::filesystem::exists(validators_addrman_path)) {
      std::size_t validators_addrman_total = 0;
      for (const auto& line : read_lines(validators_addrman_path)) {
        const auto trimmed = trim_copy(line);
        if (trimmed.empty() || trimmed[0] == '#') continue;
        ++validators_addrman_total;
      }
      const auto validators_addrman_tail = tail_lines(validators_addrman_path, tail);
      std::cout << "validators_addrman_entries_total=" << validators_addrman_total << "\n";
      std::cout << "validators_addrman_entries_tail=" << validators_addrman_tail.size() << "\n";
      for (const auto& line : validators_addrman_tail) std::cout << line << "\n";
    } else {
      std::cout << "validators_addrman_entries_total=0\n";
      std::cout << "validators_addrman_entries_tail=0\n";
    }

    print_section("Mining");
    if (std::filesystem::exists(mining_log)) {
      const auto mining = tail_lines(mining_log, tail);
      std::cout << "mined_blocks_logged=" << mining.size() << "\n";
      for (const auto& line : mining) std::cout << line << "\n";
    } else {
      std::cout << "MiningLOG not found\n";
    }

    print_section("Security");
    const std::string journal_cmd =
        "journalctl -u " + service_name + " -n " + std::to_string(tail * 10) + " --no-pager -l -q 2>/dev/null";
    const auto journal_lines = run_command_lines(journal_cmd);
    std::size_t served_transition_missing_certificate = 0;
    std::size_t served_transition_certificate_mismatch = 0;
    for (const auto& line : journal_lines) {
      if (line.find("send-frontier") != std::string::npos &&
          line.find("status=missing-certificate") != std::string::npos) {
        ++served_transition_missing_certificate;
      }
      if (line.find("send-frontier") != std::string::npos &&
          line.find("status=certificate-mismatch") != std::string::npos) {
        ++served_transition_certificate_mismatch;
      }
    }
    std::cout << "served_transition_missing_certificate=" << served_transition_missing_certificate << "\n";
    std::cout << "served_transition_certificate_mismatch=" << served_transition_certificate_mismatch << "\n";
    const std::vector<std::string> security_needles = {
        "peer-banned", "peer-soft-muted", "reject-version", "drop-addr", "pre-handshake", "timeout",
        "adopted bootstrap validator", "bootstrap single-node genesis", "pending_joiners"};
    std::size_t emitted = 0;
    for (const auto& line : journal_lines) {
      if (!contains_any(line, security_needles)) continue;
      std::cout << line << "\n";
      ++emitted;
      if (emitted >= tail) break;
    }
    if (emitted == 0) {
      std::cout << "no recent security/runtime events found via journalctl\n";
    }

    print_section("Slashing");
    if (opened) {
      auto records = db.load_slashing_records();
      std::cout << "slashing_records=" << records.size() << "\n";
      std::vector<finalis::storage::SlashingRecord> ordered;
      ordered.reserve(records.size());
      for (const auto& [_, rec] : records) ordered.push_back(rec);
      std::sort(ordered.begin(), ordered.end(), [](const auto& a, const auto& b) {
        if (a.observed_height != b.observed_height) return a.observed_height > b.observed_height;
        return a.record_id > b.record_id;
      });
      const std::size_t limit = std::min<std::size_t>(tail, ordered.size());
      for (std::size_t i = 0; i < limit; ++i) {
        const auto& rec = ordered[i];
        std::cout << slashing_kind_name(rec.kind)
                  << " validator=" << finalis::hex_encode(finalis::Bytes(rec.validator_pubkey.begin(), rec.validator_pubkey.end()))
                  << " height=" << rec.height
                  << " round=" << rec.round
                  << " observed_height=" << rec.observed_height
                  << " a=" << finalis::hex_encode32(rec.object_a)
                  << " b=" << finalis::hex_encode32(rec.object_b);
        if (rec.txid != finalis::zero_hash()) {
          std::cout << " txid=" << finalis::hex_encode32(rec.txid);
        }
        std::cout << "\n";
      }
    } else {
      std::cout << "slashing_records=unknown\n";
    }
    return 0;
  }

  if (cmd == "confidential_supply_audit") {
    std::string db_path = default_db_path();
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
    }
    db_path = expand_user(db_path);
    finalis::storage::DB db;
    if (!db.open_readonly(db_path) && !db.open(db_path)) {
      std::cerr << "confidential_supply_audit: failed to open db: " << db_path << "\n";
      return 1;
    }
    const auto raw = db.get("CSUPPLY:LEDGER");
    std::uint64_t ledger_height = 0;
    const auto ledger =
        raw.has_value() ? finalis::consensus::parse_confidential_supply_ledger(*raw, &ledger_height) : std::nullopt;
    const auto tip = db.get_tip();
    if (!ledger.has_value()) {
      std::cout << "status=unavailable detail=no-persisted-ledger\n";
      return 2;
    }
    if (!tip.has_value() || tip->height != ledger_height) {
      std::cout << "status=unavailable detail=ledger-height-mismatch ledger_height=" << ledger_height
                << " tip_height=" << (tip.has_value() ? tip->height : 0) << "\n";
      return 2;
    }
    const auto committed_pool = db.get_confidential_pool_value().value_or(0);
    const auto result = finalis::consensus::audit_confidential_supply(db.load_utxos_v2(), *ledger, committed_pool);
    std::cout << "status=" << finalis::consensus::confidential_supply_audit_status_name(result.status)
              << " height=" << ledger_height << " pool_value=" << result.pool_value
              << " confidential_utxos=" << result.confidential_utxo_count << " txv2_count=" << ledger->txv2_count;
    if (!result.detail.empty()) std::cout << " detail=" << result.detail;
    std::cout << "\n";
    if (result.status == finalis::consensus::ConfidentialSupplyAuditStatus::Ok) return 0;
    return result.status == finalis::consensus::ConfidentialSupplyAuditStatus::Failed ? 3 : 2;
  }

  if (cmd == "--reindex" || cmd == "reindex") {
    std::string db_path = default_db_path();
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--file" && i + 1 < argc) (void)argv[++i];
    }
    db_path = expand_user(db_path);
    finalis::storage::DB db;
    if (!db.open(db_path)) {
      std::cerr << "failed to open db\n";
      return 1;
    }
    const bool erased = db.erase(finalis::storage::key_consensus_state_commitment_cache());
    std::cout << "reindex_erased=" << (erased ? "yes" : "no") << "\n";
    return 0;
  }

  if (cmd == "repair_state" || cmd == "--repair_state" || cmd == "full_reindex" || cmd == "--full_reindex") {
    std::string db_path = default_db_path();
    bool force = false;
    bool dry_run = false;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--force" || a == "-y") force = true;
      else if (a == "--dry-run") dry_run = true;
    }
    return run_repair_state_command(db_path, force, dry_run);
  }

  if (cmd == "sync_doctor") {
    std::string db_path = default_db_path();
    std::size_t tail = 400;
    bool as_json = false;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--tail" && i + 1 < argc) tail = static_cast<std::size_t>(std::stoull(argv[++i]));
      else if (a == "--json") as_json = true;
    }
    return run_sync_doctor_command(db_path, tail, as_json);
  }

  if (cmd == "reachability") {
    std::string db_path = default_db_path();
    bool as_json = false;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--json") as_json = true;
    }
    return run_reachability_command(db_path, as_json);
  }

  if (cmd == "validator_doctor" || cmd == "operator_doctor") {
    std::string db_path = default_db_path();
    std::string key_file = default_validator_key_path();
    std::string passphrase;
    std::string rpc_url = default_rpc_url();
    bool as_json = false;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--file" && i + 1 < argc) key_file = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
      else if (a == "--rpc" && i + 1 < argc) rpc_url = argv[++i];
      else if (a == "--json") as_json = true;
    }
    return run_validator_doctor_command(db_path, key_file, passphrase, rpc_url, as_json);
  }

  if (cmd == "slash_records") {
    std::string db_path = default_db_path();
    std::size_t tail = 20;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--tail" && i + 1 < argc) tail = static_cast<std::size_t>(std::stoull(argv[++i]));
    }
    finalis::storage::DB db;
    if (!db.open_readonly(db_path) && !db.open(db_path)) {
      std::cerr << "failed to open db\n";
      return 1;
    }
    auto records = db.load_slashing_records();
    std::vector<finalis::storage::SlashingRecord> ordered;
    ordered.reserve(records.size());
    for (const auto& [_, rec] : records) ordered.push_back(rec);
    std::sort(ordered.begin(), ordered.end(), [](const auto& a, const auto& b) {
      if (a.observed_height != b.observed_height) return a.observed_height > b.observed_height;
      return a.record_id > b.record_id;
    });
    std::cout << "slashing_records=" << ordered.size() << "\n";
    const std::size_t limit = std::min<std::size_t>(tail, ordered.size());
    for (std::size_t i = 0; i < limit; ++i) {
      const auto& rec = ordered[i];
      std::cout << slashing_kind_name(rec.kind)
                << " validator=" << finalis::hex_encode(finalis::Bytes(rec.validator_pubkey.begin(), rec.validator_pubkey.end()))
                << " height=" << rec.height
                << " round=" << rec.round
                << " observed_height=" << rec.observed_height
                << " a=" << finalis::hex_encode32(rec.object_a)
                << " b=" << finalis::hex_encode32(rec.object_b);
      if (rec.txid != finalis::zero_hash()) {
        std::cout << " txid=" << finalis::hex_encode32(rec.txid);
      }
      std::cout << "\n";
    }
    return 0;
  }

  if (cmd == "epoch_tickets" || cmd == "epoch_best" || cmd == "epoch_committee" || cmd == "epoch_state") {
    std::string db_path = default_db_path();
    std::optional<std::uint64_t> epoch;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--epoch" && i + 1 < argc) epoch = static_cast<std::uint64_t>(std::stoull(argv[++i]));
    }
    if (!epoch.has_value()) {
      std::cerr << cmd << " requires --epoch\n";
      return 1;
    }

    finalis::storage::DB db;
    if (!db.open_readonly(db_path) && !db.open(db_path)) {
      std::cerr << "failed to open db\n";
      return 1;
    }

    const bool cmd_epoch_tickets = (cmd == "epoch_tickets");
    const bool cmd_epoch_best = (cmd == "epoch_best");
    const bool cmd_epoch_state = (cmd == "epoch_state");

    if (cmd_epoch_tickets) {
      const auto tickets = db.load_epoch_tickets(*epoch);
      std::cout << "epoch=" << *epoch << "\n";
      std::cout << "tickets=" << tickets.size() << "\n";
      for (const auto& ticket : tickets) {
        std::cout << "pubkey=" << finalis::hex_encode(finalis::Bytes(ticket.participant_pubkey.begin(), ticket.participant_pubkey.end()))
                  << " origin=" << epoch_ticket_origin_name(ticket.origin)
                  << " nonce=" << ticket.nonce
                  << " source_height=" << ticket.source_height
                  << " anchor=" << finalis::hex_encode32(ticket.challenge_anchor)
                  << " work=" << finalis::hex_encode32(ticket.work_hash)
                  << " work_short=" << short_hash_hex(ticket.work_hash) << "\n";
      }
      return 0;
    }

    if (cmd_epoch_best) {
      const auto best = db.load_best_epoch_tickets(*epoch);
      std::cout << "epoch=" << *epoch << "\n";
      std::cout << "best_tickets=" << best.size() << "\n";
      for (const auto& [pub, ticket] : best) {
        std::cout << "pubkey=" << finalis::hex_encode(finalis::Bytes(pub.begin(), pub.end()))
                  << " origin=" << epoch_ticket_origin_name(ticket.origin)
                  << " nonce=" << ticket.nonce
                  << " source_height=" << ticket.source_height
                  << " anchor=" << finalis::hex_encode32(ticket.challenge_anchor)
                  << " work=" << finalis::hex_encode32(ticket.work_hash)
                  << " work_short=" << short_hash_hex(ticket.work_hash) << "\n";
      }
      return 0;
    }

    if (cmd_epoch_state) {
      const auto tickets = db.load_epoch_tickets(*epoch);
      const auto best = db.load_best_epoch_tickets(*epoch);
      const auto snapshot = db.get_epoch_committee_snapshot(*epoch);
      std::uint64_t current_epoch = 0;
      bool closed = false;
      if (auto tip = db.get_tip(); tip.has_value()) {
        const auto net = cli_network();
        current_epoch = finalis::consensus::committee_epoch_start(tip->height + 1, net.committee_epoch_blocks);
        closed = (*epoch < current_epoch);
      }
      std::cout << "epoch=" << *epoch << "\n";
      std::cout << "current_epoch=" << current_epoch << "\n";
      std::cout << "closed=" << (closed ? "yes" : "no") << "\n";
      std::cout << "tickets=" << tickets.size() << "\n";
      std::cout << "best_tickets=" << best.size() << "\n";
      std::cout << "snapshot_present=" << (snapshot.has_value() ? "yes" : "no") << "\n";
      if (snapshot.has_value()) {
        std::cout << "challenge_anchor=" << finalis::hex_encode32(snapshot->challenge_anchor) << "\n";
        std::cout << "committee=" << snapshot->ordered_members.size() << "\n";
      }
      return 0;
    }

    auto snapshot = db.get_epoch_committee_snapshot(*epoch);
    if (!snapshot.has_value()) {
      const auto best = db.load_best_epoch_tickets(*epoch);
      if (!best.empty()) {
        finalis::Hash32 anchor = best.begin()->second.challenge_anchor;
        const auto net = cli_network();
        snapshot = finalis::consensus::derive_epoch_committee_snapshot(*epoch, anchor, best, finalis::MAX_COMMITTEE,
                                                                       nullptr, false);
      }
    }
    if (!snapshot.has_value()) {
      std::cout << "epoch=" << *epoch << "\n";
      std::cout << "committee=0\n";
      return 0;
    }

    std::cout << "epoch=" << snapshot->epoch << "\n";
    std::cout << "challenge_anchor=" << finalis::hex_encode32(snapshot->challenge_anchor) << "\n";
    if (auto tip = db.get_tip(); tip.has_value()) {
      const auto net = cli_network();
      const auto current_epoch = finalis::consensus::committee_epoch_start(tip->height + 1, net.committee_epoch_blocks);
      std::cout << "closed=" << (snapshot->epoch < current_epoch ? "yes" : "no") << "\n";
    }
    std::cout << "committee=" << snapshot->ordered_members.size() << "\n";
    for (std::size_t i = 0; i < snapshot->selected_winners.size(); ++i) {
      const auto& winner = snapshot->selected_winners[i];
      std::cout << "slot=" << i
                << " pubkey=" << finalis::hex_encode(finalis::Bytes(winner.participant_pubkey.begin(), winner.participant_pubkey.end()))
                << " nonce=" << winner.nonce
                << " source_height=" << winner.source_height
                << " work=" << finalis::hex_encode32(winner.work_hash)
                << " work_short=" << short_hash_hex(winner.work_hash) << "\n";
    }
    return 0;
  }

  if (cmd == "tip") {
    std::string db_path = default_db_path();
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
    }

    finalis::storage::DB db;
    if (!db.open_readonly(db_path) && !db.open(db_path)) {
      std::cerr << "failed to open db\n";
      return 1;
    }
    auto tip = db.get_tip();
    if (!tip) {
      std::cout << "no tip\n";
      return 0;
    }
    std::cout << "height=" << tip->height << " hash=" << finalis::hex_encode32(tip->hash) << "\n";
    return 0;
  }

  if (cmd == "snapshot_export") {
    std::string db_path = default_db_path();
    std::string out_path;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--out" && i + 1 < argc) out_path = argv[++i];
    }
    if (out_path.empty()) {
      std::cerr << "snapshot_export requires --out\n";
      return 1;
    }
    const auto resolved_db = std::filesystem::path(expand_user(db_path));
    const auto resolved_out = std::filesystem::path(expand_user(out_path));
    if (std::filesystem::exists(resolved_out) && !std::filesystem::is_regular_file(resolved_out)) {
      std::cerr << "snapshot_export: --out must be a file path: " << resolved_out.string() << "\n";
      return 1;
    }
    finalis::storage::DB db;
    if (!db.open_readonly(resolved_db.string())) {
      std::cerr << "snapshot_export: failed to open db readonly: " << resolved_db.string() << "\n";
      return 1;
    }
    finalis::storage::SnapshotManifest manifest;
    std::string err;
    if (!finalis::storage::export_snapshot_bundle(db, resolved_out.string(), &manifest, &err)) {
      std::cerr << "snapshot_export failed: " << err << "\n";
      return 1;
    }
    std::cout << "db=" << resolved_db.string() << "\n";
    std::cout << "snapshot=" << resolved_out.string() << "\n";
    std::cout << "finalized_height=" << manifest.finalized_height << "\n";
    std::cout << "finalized_transition_hash=" << finalis::hex_encode32(manifest.finalized_hash) << "\n";
    std::cout << "utxo_root=" << finalis::hex_encode32(manifest.utxo_root) << "\n";
    std::cout << "validators_root=" << finalis::hex_encode32(manifest.validators_root) << "\n";
    std::cout << "entry_count=" << manifest.entry_count << "\n";
    return 0;
  }

  if (cmd == "snapshot_import") {
    std::string db_path = default_db_path();
    std::string in_path;
    finalis::Hash32 expected_genesis = embedded_genesis_hash_or_zero();
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--in" && i + 1 < argc) in_path = argv[++i];
      else if (a == "--expected-genesis-hash" && i + 1 < argc) {
        auto h = decode_hex32(argv[++i]);
        if (!h.has_value()) {
          std::cerr << "error: --expected-genesis-hash must be 32-byte hex\n";
          return 1;
        }
        expected_genesis = *h;
      }
    }
    if (in_path.empty()) {
      std::cerr << "snapshot_import requires --in\n";
      return 1;
    }
    finalis::storage::DB db;
    if (!db.open(db_path)) {
      std::cerr << "failed to open db\n";
      return 1;
    }
    finalis::storage::SnapshotManifest manifest;
    std::string err;
    if (expected_genesis == finalis::zero_hash()) {
      std::cerr << "no embedded " << cli_network().name << " genesis; pass --expected-genesis-hash\n";
      return 1;
    }
    if (!finalis::storage::import_snapshot_bundle(db, in_path, expected_genesis, &manifest, &err)) {
      std::cerr << "error: snapshot_import failed: " << err << "\n";
      return 1;
    }
    std::cout << "db=" << db_path << "\n";
    std::cout << "finalized_height=" << manifest.finalized_height << "\n";
    std::cout << "finalized_transition_hash=" << finalis::hex_encode32(manifest.finalized_hash) << "\n";
    std::cout << "entry_count=" << manifest.entry_count << "\n";
    return 0;
  }

  if (cmd == "fast_sync") {
    std::string db_path = default_db_path();
    std::string snapshot_path;
    bool force = false;
    bool dry_run = false;
    finalis::Hash32 expected_genesis = embedded_genesis_hash_or_zero();
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if ((a == "--snapshot" || a == "--in") && i + 1 < argc) snapshot_path = argv[++i];
      else if (a == "--force" || a == "-y") force = true;
      else if (a == "--dry-run") dry_run = true;
      else if (a == "--expected-genesis-hash" && i + 1 < argc) {
        auto h = decode_hex32(argv[++i]);
        if (!h.has_value()) {
          std::cerr << "error: --expected-genesis-hash must be 32-byte hex\n";
          return 1;
        }
        expected_genesis = *h;
      }
    }
    if (expected_genesis == finalis::zero_hash()) {
      std::cerr << "no embedded " << cli_network().name << " genesis; pass --expected-genesis-hash\n";
      return 1;
    }
    return run_fast_sync_command(db_path, snapshot_path, force, dry_run, expected_genesis);
  }

  if (cmd == "genesis_build") {
    std::string in_path;
    std::string out_path;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--in" && i + 1 < argc) in_path = argv[++i];
      else if (a == "--out" && i + 1 < argc) out_path = argv[++i];
    }
    if (in_path.empty() || out_path.empty()) {
      std::cerr << "genesis_build requires --in and --out\n";
      return 1;
    }
    std::string err;
    auto doc = finalis::genesis::load_from_path(in_path, &err);
    if (!doc) {
      std::cerr << "failed to load genesis json: " << err << "\n";
      return 1;
    }
    if (!finalis::genesis::validate_document(*doc, finalis::network_by_name(doc->network_name), &err, 0)) {
      std::cerr << "genesis validation failed: " << err << "\n";
      return 1;
    }
    const auto bin = finalis::genesis::encode_bin(*doc);
    if (!finalis::genesis::write_bin_to_path(out_path, bin, &err)) {
      std::cerr << "failed to write genesis bin: " << err << "\n";
      return 1;
    }
    const auto ghash = finalis::genesis::hash_bin(bin);
    const auto gbid = finalis::genesis::block_id(*doc);
    std::cout << "network_id=" << finalis::hex_encode(finalis::Bytes(doc->network_id.begin(), doc->network_id.end())) << "\n";
    std::cout << "magic=" << doc->magic << "\n";
    std::cout << "validator_count=" << doc->initial_validators.size() << "\n";
    std::cout << "genesis_hash=" << finalis::hex_encode32(ghash) << "\n";
    std::cout << "genesis_transition_id=" << finalis::hex_encode32(gbid) << "\n";
    return 0;
  }

  if (cmd == "genesis_hash") {
    std::string in_path;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--in" && i + 1 < argc) in_path = argv[++i];
    }
    if (in_path.empty()) {
      std::cerr << "genesis_hash requires --in\n";
      return 1;
    }
    std::string err;
    auto bin = finalis::genesis::load_bin_from_path(in_path, &err);
    if (!bin) {
      std::cerr << "failed to load genesis bin: " << err << "\n";
      return 1;
    }
    auto doc = finalis::genesis::decode_bin(*bin, &err);
    if (!doc) {
      std::cerr << "failed to decode genesis bin: " << err << "\n";
      return 1;
    }
    const auto ghash = finalis::genesis::hash_bin(*bin);
    const auto gbid = finalis::genesis::block_id(*doc);
    std::cout << "network_id=" << finalis::hex_encode(finalis::Bytes(doc->network_id.begin(), doc->network_id.end())) << "\n";
    std::cout << "magic=" << doc->magic << "\n";
    std::cout << "validator_count=" << doc->initial_validators.size() << "\n";
    std::cout << "genesis_hash=" << finalis::hex_encode32(ghash) << "\n";
    std::cout << "genesis_transition_id=" << finalis::hex_encode32(gbid) << "\n";
    return 0;
  }

  if (cmd == "genesis_verify") {
    std::string json_path;
    std::string bin_path;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--json" && i + 1 < argc) json_path = argv[++i];
      else if (a == "--bin" && i + 1 < argc) bin_path = argv[++i];
    }
    if (json_path.empty() || bin_path.empty()) {
      std::cerr << "genesis_verify requires --json and --bin\n";
      return 1;
    }
    std::string err;
    auto doc = finalis::genesis::load_from_path(json_path, &err);
    if (!doc) {
      std::cerr << "failed to load genesis json: " << err << "\n";
      return 1;
    }
    if (!finalis::genesis::validate_document(*doc, finalis::network_by_name(doc->network_name), &err, 0)) {
      std::cerr << "genesis validation failed: " << err << "\n";
      return 1;
    }
    auto existing = finalis::genesis::load_bin_from_path(bin_path, &err);
    if (!existing) {
      std::cerr << "failed to read genesis bin: " << err << "\n";
      return 1;
    }
    const auto rebuilt = finalis::genesis::encode_bin(*doc);
    if (*existing != rebuilt) {
      std::cerr << "genesis verify failed: binary mismatch\n";
      return 1;
    }
    const auto ghash = finalis::genesis::hash_bin(rebuilt);
    const auto gbid = finalis::genesis::block_id(*doc);
    std::cout << "verified=1\n";
    std::cout << "genesis_hash=" << finalis::hex_encode32(ghash) << "\n";
    std::cout << "genesis_transition_id=" << finalis::hex_encode32(gbid) << "\n";
    return 0;
  }

  if (cmd == "genesis_print_embedded") {
    const std::string& name = cli_network().name;
    const auto embedded = finalis::genesis::embedded_genesis_for(name);
    if (!embedded.has_value()) {
      std::cout << "embedded_" << name << "_genesis=none\n";
      return 0;
    }
    std::cout << "embedded_" << name << "_genesis_len=" << embedded->len << "\n";
    std::cout << "embedded_" << name << "_genesis_hash=" << finalis::hex_encode32(embedded->hash) << "\n";
    return 0;
  }

  if (cmd == "rpc_status") {
    std::string url;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--url" && i + 1 < argc) url = argv[++i];
    }
    if (url.empty()) {
      std::cerr << "rpc_status requires --url\n";
      return 1;
    }
    std::string err;
    auto body = rpc_http_post(url, R"({"jsonrpc":"2.0","id":1,"method":"get_status","params":{}})", &err);
    if (!body.has_value()) {
      std::cerr << "rpc_status failed: " << err << "\n";
      return 1;
    }
    auto status = parse_get_status_result(*body, &err);
    if (!status.has_value()) {
      std::cerr << "rpc_status parse failed: " << err << "\n";
      return 1;
    }
    std::cout << "url=" << url << "\n";
    std::cout << "network_name=" << status->chain.network_name << "\n";
    std::cout << "network_id=" << status->chain.network_id_hex << "\n";
    std::cout << "protocol_version=" << status->chain.protocol_version << "\n";
    std::cout << "magic=" << status->chain.magic << "\n";
    std::cout << "genesis_hash=" << status->chain.genesis_hash_hex << "\n";
    std::cout << "genesis_source=" << status->chain.genesis_source << "\n";
    if (!status->version.empty()) std::cout << "status_version=" << status->version << "\n";
    if (!status->binary.empty()) std::cout << "binary=" << status->binary << "\n";
    if (!status->binary_version.empty()) std::cout << "binary_version=" << status->binary_version << "\n";
    if (!status->release.empty()) std::cout << "release=" << status->release << "\n";
    if (!status->wallet_api_version.empty()) std::cout << "wallet_api_version=" << status->wallet_api_version << "\n";
    std::cout << "tip_height=" << status->tip_height << "\n";
    std::cout << "transition_hash=" << status->transition_hash << "\n";
    return 0;
  }

  if (cmd == "rpc_transition") {
    std::string url;
    std::string hash_hex;
    std::string height_text;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--url" && i + 1 < argc) url = argv[++i];
      else if (a == "--hash" && i + 1 < argc) hash_hex = argv[++i];
      else if (a == "--height" && i + 1 < argc) height_text = argv[++i];
    }
    if (url.empty() || (hash_hex.empty() == height_text.empty())) {
      std::cerr << "rpc_transition requires --url and exactly one of --height/--hash\n";
      return 1;
    }
    std::string method;
    std::string params;
    if (!height_text.empty()) {
      method = "get_transition_by_height";
      params = std::string("{\"height\":") + height_text + "}";
    } else {
      method = "get_transition";
      params = std::string("{\"hash\":\"") + hash_hex + "\"}";
    }
    std::string err;
    auto body = rpc_http_post(
        url, std::string("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"") + method + "\",\"params\":" + params + "}", &err);
    if (!body.has_value()) {
      std::cerr << "rpc_transition failed: " << err << "\n";
      return 1;
    }
    auto transition_hash = find_json_string(*body, "transition_hash");
    auto transition_hex = find_json_string(*body, "transition_hex");
    if (!transition_hash || !transition_hex) {
      std::cerr << "rpc_transition parse failed: missing transition fields\n";
      return 1;
    }
    auto decoded = finalis::hex_decode(*transition_hex);
    if (!decoded.has_value()) {
      std::cerr << "rpc_transition parse failed: bad transition hex\n";
      return 1;
    }
    auto transition = finalis::FrontierTransition::parse(*decoded);
    if (!transition.has_value()) {
      std::cerr << "rpc_transition parse failed: transition parse failed\n";
      return 1;
    }
    std::cout << "transition_hash=" << *transition_hash << "\n";
    std::cout << "height=" << transition->height << "\n";
    std::cout << "round=" << transition->round << "\n";
    std::cout << "prev_frontier=" << transition->prev_frontier << "\n";
    std::cout << "next_frontier=" << transition->next_frontier << "\n";
    std::cout << "ingress_range=(" << (transition->prev_frontier + 1) << "," << transition->next_frontier << "]\n";
    std::cout << "prev_finalized_hash=" << finalis::hex_encode32(transition->prev_finalized_hash) << "\n";
    std::cout << "next_state_root=" << finalis::hex_encode32(transition->next_state_root) << "\n";
    std::cout << "decisions_commitment=" << finalis::hex_encode32(transition->decisions_commitment) << "\n";
    std::cout << "settlement_commitment=" << finalis::hex_encode32(transition->settlement_commitment) << "\n";
    std::cout << "settlement_total=" << transition->settlement.total << "\n";
    std::cout << "settlement_current_fees=" << transition->settlement.current_fees << "\n";
    std::cout << "settled_epoch_rewards=" << transition->settlement.settled_epoch_rewards << "\n";
    return 0;
  }

  if (cmd == "show_ingress_tip") {
    std::string url;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--url" && i + 1 < argc) url = argv[++i];
    }
    if (url.empty()) {
      std::cerr << "show_ingress_tip requires --url\n";
      return 1;
    }
    std::string err;
    auto body = rpc_http_post(url, R"({"jsonrpc":"2.0","id":1,"method":"get_ingress_tip","params":{}})", &err);
    if (!body.has_value()) {
      std::cerr << "show_ingress_tip failed: " << err << "\n";
      return 1;
    }
    auto tip = find_json_u64(*body, "ingress_tip");
    if (!tip.has_value()) {
      std::cerr << "show_ingress_tip parse failed: missing ingress_tip\n";
      return 1;
    }
    std::cout << "ingress_tip=" << *tip << "\n";
    return 0;
  }

  if (cmd == "ingress_lane_tip") {
    std::string url;
    std::string lane_text;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--url" && i + 1 < argc) url = argv[++i];
      else if (a == "--lane" && i + 1 < argc) lane_text = argv[++i];
    }
    if (url.empty() || lane_text.empty()) {
      std::cerr << "ingress_lane_tip requires --url and --lane\n";
      return 1;
    }
    std::string err;
    auto body = rpc_http_post(
        url, std::string("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"get_ingress_lane_tip\",\"params\":{\"lane\":") +
                 lane_text + "}}",
        &err);
    if (!body.has_value()) {
      std::cerr << "ingress_lane_tip failed: " << err << "\n";
      return 1;
    }
    auto lane = find_json_u64(*body, "lane");
    auto tip_seq = find_json_u64(*body, "tip_seq");
    if (!lane.has_value() || !tip_seq.has_value()) {
      std::cerr << "ingress_lane_tip parse failed: missing lane/tip_seq\n";
      return 1;
    }
    const bool present = body->find("\"present\":true") != std::string::npos;
    std::cout << "lane=" << *lane << "\n";
    std::cout << "present=" << (present ? "true" : "false") << "\n";
    std::cout << "tip_seq=" << *tip_seq << "\n";
    if (auto epoch = find_json_u64(*body, "epoch"); epoch.has_value()) std::cout << "epoch=" << *epoch << "\n";
    if (auto lane_root = find_json_string(*body, "lane_root"); lane_root.has_value()) {
      std::cout << "lane_root=" << *lane_root << "\n";
    }
    return 0;
  }

  if (cmd == "show_ingress_record") {
    std::string url;
    std::string seq_text;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--url" && i + 1 < argc) url = argv[++i];
      else if (a == "--seq" && i + 1 < argc) seq_text = argv[++i];
    }
    if (url.empty() || seq_text.empty()) {
      std::cerr << "show_ingress_record requires --url and --seq\n";
      return 1;
    }
    std::string err;
    auto body = rpc_http_post(
        url, std::string("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"get_ingress_record\",\"params\":{\"seq\":") +
                 seq_text + "}}",
        &err);
    if (!body.has_value()) {
      std::cerr << "show_ingress_record failed: " << err << "\n";
      return 1;
    }
    const auto seq = find_json_u64(*body, "seq");
    const auto txid = find_json_string(*body, "txid");
    const auto hash = find_json_string(*body, "hash");
    if (!seq.has_value()) {
      std::cerr << "show_ingress_record parse failed: missing seq\n";
      return 1;
    }
    const bool is_present = body->find("\"present\":true") != std::string::npos;
    std::cout << "seq=" << *seq << "\n";
    std::cout << "present=" << (is_present ? "true" : "false") << "\n";
    if (txid.has_value()) std::cout << "txid=" << *txid << "\n";
    if (hash.has_value()) std::cout << "hash=" << *hash << "\n";
    return 0;
  }

  if (cmd == "ingress_record") {
    std::string url;
    std::string lane_text;
    std::string seq_text;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--url" && i + 1 < argc) url = argv[++i];
      else if (a == "--lane" && i + 1 < argc) lane_text = argv[++i];
      else if (a == "--seq" && i + 1 < argc) seq_text = argv[++i];
    }
    if (url.empty() || lane_text.empty() || seq_text.empty()) {
      std::cerr << "ingress_record requires --url --lane --seq\n";
      return 1;
    }
    std::string err;
    auto body = rpc_http_post(
        url, std::string("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"get_ingress_record\",\"params\":{\"lane\":") +
                 lane_text + ",\"seq\":" + seq_text + "}}",
        &err);
    if (!body.has_value()) {
      std::cerr << "ingress_record failed: " << err << "\n";
      return 1;
    }
    auto lane = find_json_u64(*body, "lane");
    auto seq = find_json_u64(*body, "seq");
    if (!lane.has_value() || !seq.has_value()) {
      std::cerr << "ingress_record parse failed: missing lane/seq\n";
      return 1;
    }
    const bool present = body->find("\"present\":true") != std::string::npos;
    std::cout << "lane=" << *lane << "\n";
    std::cout << "seq=" << *seq << "\n";
    std::cout << "present=" << (present ? "true" : "false") << "\n";
    if (auto txid = find_json_string(*body, "txid"); txid.has_value()) std::cout << "txid=" << *txid << "\n";
    if (auto tx_hash = find_json_string(*body, "tx_hash"); tx_hash.has_value()) std::cout << "tx_hash=" << *tx_hash << "\n";
    if (auto cert_hash = find_json_string(*body, "cert_hash"); cert_hash.has_value()) {
      std::cout << "cert_hash=" << *cert_hash << "\n";
    }
    if (auto signer_count = find_json_u64(*body, "signer_count"); signer_count.has_value()) {
      std::cout << "signer_count=" << *signer_count << "\n";
    }
    const bool bytes_present = body->find("\"bytes_present\":true") != std::string::npos;
    if (present) std::cout << "bytes_present=" << (bytes_present ? "true" : "false") << "\n";
    return 0;
  }

  if (cmd == "show_ingress_range" || cmd == "verify_ingress_slice") {
    std::string url;
    std::string start_text;
    std::string end_text;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--url" && i + 1 < argc) url = argv[++i];
      else if (a == "--start" && i + 1 < argc) start_text = argv[++i];
      else if (a == "--end" && i + 1 < argc) end_text = argv[++i];
    }
    if (url.empty() || start_text.empty() || end_text.empty()) {
      std::cerr << cmd << " requires --url --start --end\n";
      return 1;
    }
    const std::string method = (cmd == "show_ingress_range") ? "get_ingress_range" : "verify_ingress_slice";
    std::string err;
    auto body = rpc_http_post(
        url, std::string("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"") + method +
                 "\",\"params\":{\"start\":" + start_text + ",\"end\":" + end_text + "}}",
        &err);
    if (!body.has_value()) {
      std::cerr << cmd << " failed: " << err << "\n";
      return 1;
    }
    auto start = find_json_u64(*body, "start");
    auto end = find_json_u64(*body, "end");
    if (!start.has_value() || !end.has_value()) {
      std::cerr << cmd << " parse failed: missing start/end\n";
      return 1;
    }
    std::cout << "start=" << *start << "\n";
    std::cout << "end=" << *end << "\n";
    if (cmd == "show_ingress_range") {
      const bool complete = body->find("\"complete\":true") != std::string::npos;
      std::cout << "complete=" << (complete ? "true" : "false") << "\n";
    } else {
      const bool verified = body->find("\"verified\":true") != std::string::npos;
      std::cout << "verified=" << (verified ? "true" : "false") << "\n";
      auto failure = find_json_string(*body, "failure");
      if (failure.has_value()) std::cout << "failure=" << *failure << "\n";
    }
    auto commitment = find_json_string(*body, "slice_commitment");
    if (commitment.has_value()) std::cout << "slice_commitment=" << *commitment << "\n";
    std::regex record_re(
        R"INGRESS(\{"seq":([0-9]+),"present":(true|false)(?:,"hash":"([0-9a-f]+)")?(?:,"txid":"([0-9a-f]+)")?\})INGRESS");
    for (std::sregex_iterator it(body->begin(), body->end(), record_re), end_it; it != end_it; ++it) {
      std::cout << "record seq=" << (*it)[1].str() << " present=" << (*it)[2].str();
      if ((*it)[4].matched) std::cout << " txid=" << (*it)[4].str();
      if ((*it)[3].matched) std::cout << " hash=" << (*it)[3].str();
      std::cout << "\n";
    }
    return 0;
  }

  if (cmd == "ingress_range" || cmd == "ingress_verify_range") {
    std::string url;
    std::string lane_text;
    std::string from_text;
    std::string to_text;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--url" && i + 1 < argc) url = argv[++i];
      else if (a == "--lane" && i + 1 < argc) lane_text = argv[++i];
      else if (a == "--from" && i + 1 < argc) from_text = argv[++i];
      else if (a == "--to" && i + 1 < argc) to_text = argv[++i];
    }
    if (url.empty() || lane_text.empty() || from_text.empty() || to_text.empty()) {
      std::cerr << cmd << " requires --url --lane --from --to\n";
      return 1;
    }
    const std::string method = (cmd == "ingress_range") ? "get_ingress_range" : "verify_ingress_slice";
    std::string err;
    auto body = rpc_http_post(
        url, std::string("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"") + method +
                 "\",\"params\":{\"lane\":" + lane_text + ",\"from_seq\":" + from_text + ",\"to_seq\":" + to_text + "}}",
        &err);
    if (!body.has_value()) {
      std::cerr << cmd << " failed: " << err << "\n";
      return 1;
    }
    auto lane = find_json_u64(*body, "lane");
    if (!lane.has_value()) {
      std::cerr << cmd << " parse failed: missing lane\n";
      return 1;
    }
    std::cout << "lane=" << *lane << "\n";
    std::cout << "from_seq=" << from_text << "\n";
    std::cout << "to_seq=" << to_text << "\n";
    if (cmd == "ingress_range") {
      const bool complete = body->find("\"complete\":true") != std::string::npos;
      std::cout << "complete=" << (complete ? "true" : "false") << "\n";
    } else {
      const bool verified = body->find("\"verified\":true") != std::string::npos;
      std::cout << "verified=" << (verified ? "true" : "false") << "\n";
      if (auto failure = find_json_string(*body, "failure"); failure.has_value()) std::cout << "failure=" << *failure << "\n";
    }
    std::regex record_re(
        R"INGRESS(\{"lane":[0-9]+,"seq":([0-9]+),"present":(true|false)(?:,"txid":"([0-9a-f]+)")?(?:,"tx_hash":"([0-9a-f]+)")?.*?\})INGRESS");
    for (std::sregex_iterator it(body->begin(), body->end(), record_re), end_it; it != end_it; ++it) {
      std::cout << "record seq=" << (*it)[1].str() << " present=" << (*it)[2].str();
      if ((*it)[3].matched) std::cout << " txid=" << (*it)[3].str();
      if ((*it)[4].matched) std::cout << " tx_hash=" << (*it)[4].str();
      std::cout << "\n";
    }
    return 0;
  }

  if (cmd == "rpc_compare") {
    std::string urls_csv;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--urls" && i + 1 < argc) urls_csv = argv[++i];
    }
    if (urls_csv.empty()) {
      std::cerr << "rpc_compare requires --urls\n";
      return 1;
    }
    std::vector<std::string> urls;
    {
      std::stringstream ss(urls_csv);
      std::string item;
      while (std::getline(ss, item, ',')) {
        if (!item.empty()) urls.push_back(item);
      }
    }
    if (urls.size() < 2) {
      std::cerr << "rpc_compare requires at least 2 urls\n";
      return 1;
    }

    std::vector<RpcStatusView> statuses;
    statuses.reserve(urls.size());
    bool had_error = false;

    std::cout << "url\tnetwork_id\tgenesis_hash\tproto\tmagic\theight\ttip\n";
    for (const auto& url : urls) {
      std::string err;
      auto body = rpc_http_post(url, R"({"jsonrpc":"2.0","id":1,"method":"get_status","params":{}})", &err);
      if (!body.has_value()) {
        std::cout << url << "\tERR\tERR\tERR\tERR\tERR\t" << err << "\n";
        had_error = true;
        continue;
      }
      auto st = parse_get_status_result(*body, &err);
      if (!st.has_value()) {
        std::cout << url << "\tERR\tERR\tERR\tERR\tERR\t" << err << "\n";
        had_error = true;
        continue;
      }
      statuses.push_back(*st);
      std::cout << url << "\t" << st->chain.network_id_hex.substr(0, 8) << "...\t" << st->chain.genesis_hash_hex.substr(0, 8)
                << "...\t" << st->chain.protocol_version << "\t" << st->chain.magic << "\t" << st->tip_height << "\t"
                << st->transition_hash.substr(0, 8) << "...\n";
    }

    if (had_error || statuses.size() < 2) return 2;

    bool mismatch = false;
    const auto& ref = statuses.front().chain;
    for (std::size_t i = 1; i < statuses.size(); ++i) {
      const auto mm = finalis::compare_chain_identity(ref, statuses[i].chain);
      if (!mm.match) {
        mismatch = true;
        std::cout << "MISMATCH[" << i << "]:";
        if (mm.network_id_differs) std::cout << " network_id";
        if (mm.genesis_hash_differs) std::cout << " genesis_hash";
        if (mm.protocol_version_differs) std::cout << " protocol_version";
        if (mm.magic_differs) std::cout << " magic";
        std::cout << "\n";
      }
    }
    if (mismatch) return 2;
    std::cout << "all chain identities match\n";
    return 0;
  }

  if (cmd == "create_keypair") {
    std::string seed_hex;
    std::string hrp = finalis::keystore::hrp_for_network(cli_network().name);
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--seed-hex" && i + 1 < argc) seed_hex = argv[++i];
      if (a == "--hrp" && i + 1 < argc) hrp = argv[++i];
    }

    std::array<std::uint8_t, 32> seed{};
    if (!seed_hex.empty()) {
      auto s = decode_hex32(seed_hex);
      if (!s.has_value()) {
        std::cerr << "--seed-hex must be 32 bytes hex\n";
        return 1;
      }
      seed = *s;
    } else {
      if (!finalis::crypto::secure_random_bytes(seed.data(), seed.size())) {
        std::cerr << "secure RNG unavailable\n";
        return 1;
      }
    }

    auto kp = finalis::crypto::keypair_from_seed32(seed);
    if (!kp.has_value()) {
      std::cerr << "failed to create keypair\n";
      return 1;
    }
    auto pkh = finalis::crypto::h160(finalis::Bytes(kp->public_key.begin(), kp->public_key.end()));
    auto addr = finalis::address::encode_p2pkh(hrp, pkh);

    std::cout << "privkey_hex=" << finalis::hex_encode(finalis::Bytes(seed.begin(), seed.end())) << "\n";
    std::cout << "pubkey_hex=" << finalis::hex_encode(finalis::Bytes(kp->public_key.begin(), kp->public_key.end())) << "\n";
    if (addr.has_value()) std::cout << "address=" << *addr << "\n";
    return 0;
  }

  if (cmd == "wallet_create") {
    std::string out_path;
    std::string passphrase;
    std::string network_name = cli_network().name;
    std::string seed_hex;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--out" && i + 1 < argc) out_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
      else if (a == "--network" && i + 1 < argc) network_name = argv[++i];
      else if (a == "--seed-hex" && i + 1 < argc) seed_hex = argv[++i];
    }
    if (out_path.empty()) {
      std::cerr << "--out is required\n";
      return 1;
    }
    if (network_name != "mainnet" && network_name != "testnet") {
      std::cerr << "--network must be mainnet or testnet\n";
      return 1;
    }
    std::optional<std::array<std::uint8_t, 32>> seed_override;
    if (!seed_hex.empty()) {
      seed_override = decode_hex32(seed_hex);
      if (!seed_override) {
        std::cerr << "--seed-hex must be 32-byte hex\n";
        return 1;
      }
    }
    // Overwriting a keystore destroys the key it held (and the funds or validator seat behind it).
    std::error_code exists_ec;
    if (std::filesystem::exists(out_path, exists_ec)) {
      std::cerr << "wallet_create failed: " << out_path << " already exists; refusing to overwrite a keystore\n";
      return 1;
    }
    finalis::keystore::ValidatorKey vk;
    std::string err;
    if (!finalis::keystore::create_validator_keystore(out_path, passphrase, network_name,
                                                        finalis::keystore::hrp_for_network(network_name),
                                                        seed_override, &vk, &err)) {
      std::cerr << "wallet_create failed: " << err << "\n";
      return 1;
    }
    if (passphrase.empty()) std::cerr << "warning: no --pass given; the private key is stored unencrypted\n";
    std::cout << "file=" << out_path << "\n";
    std::cout << "network=" << vk.network_name << "\n";
    std::cout << "pubkey_hex=" << finalis::hex_encode(finalis::Bytes(vk.pubkey.begin(), vk.pubkey.end())) << "\n";
    std::cout << "address=" << vk.address << "\n";
    return 0;
  }

  if (cmd == "wallet_address") {
    std::string file_path;
    std::string passphrase;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
    }
    if (file_path.empty()) {
      std::cerr << "--file is required\n";
      return 1;
    }
    finalis::keystore::ValidatorKey vk;
    std::string err;
    if (!finalis::keystore::load_validator_keystore(file_path, passphrase, &vk, &err)) {
      std::cerr << "wallet_address failed: " << err << "\n";
      return 1;
    }
    std::cout << vk.address << "\n";
    return 0;
  }

  if (cmd == "validator_bls") {
    // A genesis validator's BLS time-signature key and proof of possession (derived from the
    // keystore's Ed25519 seed). Public output only: paste it into the genesis inputs.
    std::string file_path;
    std::string passphrase;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
    }
    if (file_path.empty()) {
      std::cerr << "--file is required\n";
      return 1;
    }
    finalis::keystore::ValidatorKey vk;
    std::string err;
    if (!finalis::keystore::load_validator_keystore(file_path, passphrase, &vk, &err)) {
      std::cerr << "validator_bls failed: " << err << "\n";
      return 1;
    }
    finalis::Bytes seed(vk.privkey.begin(), vk.privkey.end());
    const auto reg = finalis::validator_bls_registration(seed);
    finalis::crypto::secure_wipe(seed);
    if (!reg) {
      std::cerr << "validator_bls failed: key derivation\n";
      return 1;
    }
    std::cout << "validator_pubkey=" << finalis::hex_encode(finalis::Bytes(vk.pubkey.begin(), vk.pubkey.end())) << "\n";
    std::cout << "bls_pubkey=" << finalis::hex_encode(finalis::Bytes(reg->pubkey.begin(), reg->pubkey.end())) << "\n";
    std::cout << "bls_pop=" << finalis::hex_encode(finalis::Bytes(reg->pop.begin(), reg->pop.end())) << "\n";
    return 0;
  }

  if (cmd == "wallet_export") {
    std::string file_path;
    std::string passphrase;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
    }
    if (file_path.empty()) {
      std::cerr << "--file is required\n";
      return 1;
    }
    finalis::keystore::ValidatorKey vk;
    std::string err;
    if (!finalis::keystore::load_validator_keystore(file_path, passphrase, &vk, &err)) {
      std::cerr << "wallet_export failed: " << err << "\n";
      return 1;
    }
    std::cout << "network=" << vk.network_name << "\n";
    std::cout << "privkey_hex=" << finalis::hex_encode(finalis::Bytes(vk.privkey.begin(), vk.privkey.end())) << "\n";
    std::cout << "pubkey_hex=" << finalis::hex_encode(finalis::Bytes(vk.pubkey.begin(), vk.pubkey.end())) << "\n";
    std::cout << "address=" << vk.address << "\n";
    return 0;
  }

  if (cmd == "getWallet") {
    std::string file_path;
    std::string passphrase;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
    }
    if (file_path.empty()) file_path = default_validator_key_path();
    finalis::keystore::ValidatorKey vk;
    std::string err;
    if (!finalis::keystore::load_validator_keystore(file_path, passphrase, &vk, &err)) {
      std::cerr << "getWallet failed: " << err << "\n";
      return 1;
    }
    std::cout << "file=" << file_path << "\n";
    std::cout << "network=" << vk.network_name << "\n";
    std::cout << "pubkey_hex=" << finalis::hex_encode(finalis::Bytes(vk.pubkey.begin(), vk.pubkey.end())) << "\n";
    std::cout << "address=" << vk.address << "\n";
    return 0;
  }

  if (cmd == "validator_status") {
    std::string db_path = default_db_path();
    std::string file_path = default_validator_key_path();
    std::string passphrase;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
    }
    db_path = expand_user(db_path);
    file_path = expand_user(file_path);
    finalis::storage::DB db;
    if (!db.open_readonly(db_path) && !db.open(db_path)) {
      std::cerr << "failed to open db\n";
      return 1;
    }
    finalis::keystore::ValidatorKey vk;
    std::string err;
    if (!finalis::keystore::load_validator_keystore(file_path, passphrase, &vk, &err)) {
      std::cerr << "validator_status failed to load key: " << err << "\n";
      return 1;
    }

    const auto tip = db.get_tip();
    const auto validators = db.load_validators();
    const auto reqs = db.load_validator_join_requests();
    std::string spendable_err;
    const auto spendable = spendable_for_wallet_address(db, vk.address, &spendable_err);
    if (!spendable.has_value()) {
      std::cerr << "validator_status failed to resolve wallet address: " << spendable_err << "\n";
      return 1;
    }
    const auto it = validators.find(vk.pubkey);
    const auto join_req = find_join_request_for_pubkey(reqs, vk.pubkey);
    const auto& net = cli_network();
    const std::uint64_t finalized_height = tip ? tip->height : 0;
    const auto runtime = db.get_node_runtime_status_snapshot();

    std::cout << "db=" << db_path << "\n";
    std::cout << "utxo_source=rpc_get_utxos\n";
    std::cout << "key_file=" << file_path << "\n";
    std::cout << "finalized_height=" << finalized_height << "\n";
    std::cout << "validator_pubkey=" << finalis::hex_encode(finalis::Bytes(vk.pubkey.begin(), vk.pubkey.end())) << "\n";
    std::cout << "validator_address=" << vk.address << "\n";
    if (it == validators.end()) {
      std::cout << "validator_registered=no\n";
      std::cout << "validator_status=NOT_REGISTERED\n";
    } else {
      const auto& info = it->second;
      std::cout << "validator_registered=yes\n";
      std::cout << "validator_status=" << validator_status_name(info.status) << "\n";
      std::cout << "bonded_amount=" << info.bonded_amount << "\n";
      std::cout << "has_bond=" << (info.has_bond ? "yes" : "no") << "\n";
      if (info.has_bond) std::cout << "bond_outpoint=" << format_outpoint(info.bond_outpoint) << "\n";
      std::cout << "joined_height=" << info.joined_height << "\n";
      std::cout << "last_join_height=" << info.last_join_height << "\n";
      std::cout << "last_exit_height=" << info.last_exit_height << "\n";
      std::cout << "penalty_strikes=" << info.penalty_strikes << "\n";
      if (info.status == finalis::consensus::ValidatorStatus::PENDING) {
        const std::uint64_t activation_height = info.joined_height + net.validator_warmup_blocks;
        const std::uint64_t remaining = activation_height > (finalized_height + 1) ? activation_height - (finalized_height + 1) : 0;
        std::cout << "activation_height=" << activation_height << "\n";
        std::cout << "warmup_blocks_remaining=" << remaining << "\n";
      }
      if (info.status == finalis::consensus::ValidatorStatus::SUSPENDED) {
        std::cout << "suspended_until_height=" << info.suspended_until_height << "\n";
      }
      if (info.status == finalis::consensus::ValidatorStatus::EXITING) {
        const std::uint64_t withdraw_height = info.unbond_height + net.unbond_delay_blocks;
        const std::uint64_t remaining = withdraw_height > (finalized_height + 1) ? withdraw_height - (finalized_height + 1) : 0;
        std::cout << "unbond_height=" << info.unbond_height << "\n";
        std::cout << "withdraw_height=" << withdraw_height << "\n";
        std::cout << "unbond_blocks_remaining=" << remaining << "\n";
      }
    }
    if (join_req.has_value()) {
      std::cout << "join_request_present=yes\n";
      std::cout << "join_request_txid=" << finalis::hex_encode32(join_req->request_txid) << "\n";
      std::cout << "join_request_bond_outpoint=" << format_outpoint(join_req->bond_outpoint) << "\n";
      std::cout << "join_request_bond_amount=" << join_req->bond_amount << "\n";
      std::cout << "join_request_requested_height=" << join_req->requested_height << "\n";
    } else {
      std::cout << "join_request_present=no\n";
    }
    if (runtime.has_value() && runtime->availability_local_operator_known) {
      std::cout << "local_operator_known=yes\n";
      std::cout << "local_operator_status="
                << availability_status_name_for_cli(static_cast<finalis::availability::AvailabilityOperatorStatus>(
                       runtime->availability_local_operator_status))
                << "\n";
      std::cout << "local_operator_warmup_epochs=" << runtime->availability_local_warmup_epochs << "\n";
      std::cout << "local_operator_service_score=" << runtime->availability_local_service_score << "\n";
    } else {
      std::cout << "local_operator_known=no\n";
    }
    std::cout << "spendable_utxos=" << spendable->count << "\n";
    std::cout << "spendable_balance=" << spendable->total << "\n";
    std::cout << "largest_spendable_utxo=" << spendable->largest << "\n";
    if (spendable->largest_outpoint.has_value()) {
      std::cout << "largest_spendable_outpoint=" << format_outpoint(*spendable->largest_outpoint) << "\n";
    }
    return 0;
  }

  if (cmd == "discover_endpoints") {
    std::string rpc_url = default_rpc_url();
    std::string genesis_hash_hex;
    bool probe = true;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--rpc" && i + 1 < argc) rpc_url = argv[++i];
      else if (a == "--genesis-hash" && i + 1 < argc) genesis_hash_hex = argv[++i];
      else if (a == "--no-probe") probe = false;
    }
    // The chain is ours (embedded genesis), not the queried server's word for it.
    const auto chain_domain = offline_chain_domain(genesis_hash_hex);
    if (!chain_domain) return 1;
    std::string err;
    const auto listed = finalis::lightserver::rpc_get_lightserver_endpoints(rpc_url, &err);
    if (!listed) {
      std::cerr << "discover_endpoints failed: " << err << "\n";
      return 1;
    }
    const bool allow_private = cli_network().name != "mainnet";
    const auto now = static_cast<std::uint64_t>(std::time(nullptr));
    std::size_t usable = 0;
    for (const auto& a : *listed) {
      std::string why;
      const bool ok = probe ? finalis::lightserver::probe_announced_endpoint(a, *chain_domain, allow_private, now, &why)
                            : finalis::p2p::verify_endpoint_announcement(*chain_domain, a, now, allow_private);
      if (!ok && why.empty()) why = "bad announcement";
      if (ok) ++usable;
      std::cout << "endpoint=" << a.url << " pubkey=" << finalis::hex_encode(finalis::Bytes(a.pubkey.begin(), a.pubkey.end()))
                << " issued_unix=" << a.issued_unix << " status=" << (ok ? (probe ? "verified" : "signed") : why) << "\n";
    }
    std::cout << "endpoints=" << listed->size() << "\n";
    std::cout << "usable=" << usable << "\n";
    return 0;
  }

  if (cmd == "balance") {
    std::string rpc_url = default_rpc_url();
    std::string address;
    std::string file_path;
    std::string passphrase;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--rpc" && i + 1 < argc) rpc_url = argv[++i];
      else if (a == "--address" && i + 1 < argc) address = argv[++i];
      else if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
    }
    std::string err;
    if (address.empty()) {
      finalis::keystore::ValidatorKey vk;
      const std::string path = expand_user(file_path.empty() ? default_validator_key_path() : file_path);
      if (!finalis::keystore::load_validator_keystore(path, passphrase, &vk, &err)) {
        std::cerr << "balance failed to load key: " << err << "\n";
        return 1;
      }
      address = vk.address;
    }
    const auto decoded = decode_network_address(address, "--address");
    if (!decoded.has_value()) return 1;
    if (!rpc_chain_domain(rpc_url, &err).has_value()) {
      std::cerr << "balance failed: " << err << "\n";
      return 1;
    }
    const auto scripthash =
        finalis::crypto::sha256(finalis::address::p2pkh_script_pubkey(decoded->pubkey_hash));
    std::cout << "address=" << address << "\n";
    auto utxos = proven_rpc_utxos(rpc_url, scripthash, &err);
    if (!utxos.has_value()) {
      std::cerr << "balance failed: " << err << "\n";
      return 1;
    }
    std::uint64_t total = 0;
    for (const auto& u : *utxos) total += u.value;
    std::cout << "balance=" << total << "\n";
    std::cout << "utxos=" << utxos->size() << "\n";
    return 0;
  }

  if (cmd == "getBalance") {
    std::string db_path = default_db_path();
    std::string file_path = default_validator_key_path();
    std::string passphrase;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
    }
    db_path = expand_user(db_path);
    file_path = expand_user(file_path);
    finalis::storage::DB db;
    if (!db.open_readonly(db_path) && !db.open(db_path)) {
      std::cerr << "failed to open db\n";
      return 1;
    }
    finalis::keystore::ValidatorKey vk;
    std::string err;
    if (!finalis::keystore::load_validator_keystore(file_path, passphrase, &vk, &err)) {
      std::cerr << "getBalance failed to load key: " << err << "\n";
      return 1;
    }
    std::string spendable_err;
    const auto spendable = spendable_for_wallet_address(db, vk.address, &spendable_err);
    if (!spendable.has_value()) {
      std::cerr << "getBalance failed to resolve wallet address: " << spendable_err << "\n";
      return 1;
    }
    std::cout << "db=" << db_path << "\n";
    std::cout << "key_file=" << file_path << "\n";
    std::cout << "address=" << vk.address << "\n";
    std::cout << "balance=" << spendable->total << "\n";
    std::cout << "spendable_utxos=" << spendable->count << "\n";
    return 0;
  }

  if (cmd == "economics_explain") {
    // The reward formula in words, with this validator's numbers, for the last settled epoch.
    std::string db_path = default_db_path();
    std::string validator_hex;
    std::string file_path = default_validator_key_path();
    std::string passphrase;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
      else if (a == "--validator" && i + 1 < argc) validator_hex = argv[++i];
    }
    db_path = expand_user(db_path);
    file_path = expand_user(file_path);
    finalis::storage::DB db;
    if (!db.open_readonly(db_path) && !db.open(db_path)) {
      std::cerr << "economics_explain: failed to open db " << db_path << "\n";
      return 1;
    }
    // Rewards are public chain data: any validator can be explained by pubkey, no key needed.
    finalis::keystore::ValidatorKey vk;
    std::string err;
    if (!validator_hex.empty()) {
      const auto pub = decode_hex32(validator_hex);
      if (!pub.has_value()) {
        std::cerr << "economics_explain: --validator must be a 32-byte hex pubkey\n";
        return 1;
      }
      std::copy(pub->begin(), pub->end(), vk.pubkey.begin());
      vk.address = "pubkey " + finalis::hex_encode(finalis::Bytes(vk.pubkey.begin(), vk.pubkey.begin() + 4));
    } else if (!finalis::keystore::load_validator_keystore(file_path, passphrase, &vk, &err)) {
      std::cerr << "economics_explain: failed to load validator key " << file_path << ": " << err
                << " (or pass --validator <pubkey hex>)\n";
      return 1;
    }
    namespace mc = finalis::consensus;
    const auto fls = [](std::uint64_t units) {
      std::ostringstream o;
      o << units / mc::BASE_UNITS_PER_COIN << "." << std::setw(4) << std::setfill('0')
        << (units % mc::BASE_UNITS_PER_COIN) / (mc::BASE_UNITS_PER_COIN / 10'000) << " FLS";
      return o.str();
    };
    const auto pct = [](std::uint64_t num, std::uint64_t den) {
      std::ostringstream o;
      o << std::fixed << std::setprecision(2) << (den == 0 ? 0.0 : 100.0 * static_cast<double>(num) / static_cast<double>(den))
        << "%";
      return o.str();
    };
    const auto& net = cli_network();
    const auto tip = db.get_tip();
    const std::uint64_t finalized_height = tip ? tip->height : 0;
    const std::uint64_t h = finalized_height + 1;
    const auto validators = db.load_validators();
    auto registry = build_registry_for_cli(net, validators, h);
    const auto active_operators = active_operator_count_for_cli(registry, validators, h);
    const auto& econ = finalis::active_economics_policy(net, h);
    const auto me = validators.find(vk.pubkey);
    if (me == validators.end()) {
      std::cout << "Validator " << vk.address << " is not registered on this chain (height " << finalized_height
                << "), so it earns nothing yet.\n";
      return 0;
    }
    const auto bond = me->second.bonded_amount;
    const auto max_eff = mc::validator_max_effective_bond_units(net, h, active_operators);
    const auto capped = mc::capped_effective_bond_units(net, h, active_operators, bond);
    const auto weight = mc::reward_weight(net, h, active_operators, bond);

    std::cout << "Validator " << vk.address << " at height " << finalized_height << " (" << active_operators
              << " active operators)\n\n";
    std::cout << "1. Weight\n"
              << "   weight = floor(sqrt(min(bond, max effective bond)))\n"
              << "          = floor(sqrt(min(" << fls(bond) << ", " << fls(max_eff) << ")))  [in base units]\n"
              << "          = " << weight << "\n";
    if (capped < bond) {
      std::cout << "   Your bond is above the cap: bond beyond " << fls(max_eff) << " adds no weight.\n";
    }
    std::cout << "   Each block your validator is in the committee adds `weight` to its score; proposing a block\n"
              << "   adds `weight` once more. Weight grows with the square root of the bond: 4x the bond, 2x the weight.\n\n";

    // The last epoch already paid out: it was settled at the start of the epoch holding the tip.
    const auto settle_start =
        settlement_epoch_start_for_height(net, finalis::consensus::committee_epoch_start(
                                                   std::max<std::uint64_t>(1, finalized_height), net.committee_epoch_blocks));
    std::optional<finalis::storage::EpochRewardSettlementState> state;
    std::optional<finalis::FrontierTransition> settle_tx;
    if (settle_start.has_value()) {
      state = db.get_epoch_reward_settlement(*settle_start);
      const auto settle_height = *settle_start + std::max<std::uint64_t>(1, net.committee_epoch_blocks);
      if (settle_height <= finalized_height) {
        if (auto id = db.get_frontier_transition_by_height(settle_height); id.has_value()) {
          if (auto bytes = db.get_frontier_transition(*id); bytes.has_value()) settle_tx = finalis::FrontierTransition::parse(*bytes);
        }
      }
    }
    if (!state.has_value() || !settle_tx.has_value()) {
      std::cout << "No settled epoch yet to explain: rewards are paid at the first block of the next epoch.\n";
      return 0;
    }
    const auto& st = settle_tx->settlement;
    const auto& es = *state;
    // As settlement does (canonical_derivation.cpp checkpoint_onboarding_scores): the onboarding slice
    // goes in equal parts to the committee checkpoint at the settlement boundary (else the epoch's own).
    std::set<finalis::PubKey32> onboarding_members;
    {
      auto cp = db.get_finalized_committee_checkpoint(*settle_start + std::max<std::uint64_t>(1, net.committee_epoch_blocks));
      if (!cp.has_value()) cp = db.get_finalized_committee_checkpoint(*settle_start);
      if (cp.has_value()) onboarding_members.insert(cp->ordered_members.begin(), cp->ordered_members.end());
    }
    const auto onboarding = onboarding_members.empty() ? 0 : mc::onboarding_reward_units(st.settled_epoch_rewards);
    std::uint64_t my_onboarding = 0;
    if (onboarding_members.count(vk.pubkey) != 0) {
      my_onboarding = onboarding / onboarding_members.size();
      if (vk.pubkey == *onboarding_members.rbegin()) my_onboarding += onboarding % onboarding_members.size();
    }
    mc::SettlementShareInputs in;
    in.pool_units = st.settled_epoch_rewards - onboarding + st.settled_epoch_fees + st.reserve_subsidy_units;
    in.score_units = es.reward_score_units;
    in.expected_participation_units = es.expected_participation_units;
    in.observed_participation_units = es.observed_participation_units;
    in.participation_threshold_bps = econ.participation_threshold_bps;
    const auto get = [](const std::map<finalis::PubKey32, std::uint64_t>& m, const finalis::PubKey32& k) {
      const auto it = m.find(k);
      return it == m.end() ? 0ULL : it->second;
    };
    const auto my_score = get(es.reward_score_units, vk.pubkey);
    std::uint64_t total_score = 0;
    for (const auto& [_, sc] : es.reward_score_units) total_score += sc;
    const auto expected = get(es.expected_participation_units, vk.pubkey);
    const auto observed = get(es.observed_participation_units, vk.pubkey);
    const auto part_bps = mc::settlement_participation_bps(expected, observed);
    const auto threshold = econ.participation_threshold_bps;

    std::cout << "2. Epoch " << *settle_start << " (paid at height " << settle_tx->height << ")\n"
              << "   pool = validator emission " << fls(st.settled_epoch_rewards - onboarding);
    if (onboarding != 0) std::cout << " (after " << fls(onboarding) << " for onboarding)";
    std::cout << "\n        + validators' half of the fees " << fls(st.settled_epoch_fees) << "\n"
              << "        + reserve subsidy " << fls(st.reserve_subsidy_units) << "\n"
              << "        = " << fls(in.pool_units) << "\n"
              << "   your score " << my_score << " of " << total_score << " (" << pct(my_score, total_score) << ")\n"
              << "   participation: you signed " << observed << " of " << expected << " blocks you were expected to sign = "
              << pct(part_bps, 10'000) << "\n";
    if (part_bps >= threshold) {
      std::cout << "   at or above " << pct(threshold, 10'000) << ": no reduction\n";
    } else {
      std::cout << "   below " << pct(threshold, 10'000) << ": score x " << pct(part_bps, 10'000) << " / "
                << pct(threshold, 10'000) << " = x" << std::fixed << std::setprecision(3)
                << static_cast<double>(part_bps) / static_cast<double>(threshold) << "\n";
    }
    const auto share = mc::settlement_share_units(in, vk.pubkey);
    std::uint64_t paid = 0;
    for (const auto& [pub, units] : st.outputs) {
      if (pub == vk.pubkey) paid += units;
    }
    std::cout << "   your share = pool x your adjusted score / all adjusted scores = " << fls(share) << "\n";
    if (onboarding != 0) {
      std::cout << "   onboarding slice: " << fls(onboarding) << " in equal parts to the " << onboarding_members.size()
                << " members of the next committee: " << (my_onboarding != 0 ? "you get " + fls(my_onboarding) : "you are not one")
                << "\n";
    }
    std::cout << "   expected total " << fls(share + my_onboarding) << ", paid on chain " << fls(paid) << "\n";
    if (paid != share + my_onboarding) {
      // The settlement gives each pool's rounding remainder to the last scored key.
      std::cout << "   (the difference is a rounding remainder)\n";
    }

    std::cout << "\n3. What if (same epoch, everyone else unchanged; your share, without the onboarding slice)\n";
    const auto print_if = [&](const std::string& label, const mc::SettlementShareWhatIf& w) {
      const auto v = mc::settlement_share_units(in, vk.pubkey, w);
      std::cout << "   " << label << ": " << fls(v) << " (" << (v >= share ? "+" : "-") << fls(v >= share ? v - share : share - v)
                << ")\n";
    };
    const auto scaled_weight = [&](std::uint64_t new_bond) {
      return mc::reward_weight(net, h, active_operators, new_bond);
    };
    for (const auto& [label, nb] : std::vector<std::pair<std::string, std::uint64_t>>{
             {"bond x2", bond * 2}, {"bond x4", bond * 4}, {"bond at the cap", std::max(bond, max_eff)}}) {
      if (weight == 0) break;
      print_if(label + " (weight " + std::to_string(scaled_weight(nb)) + ")",
               mc::SettlementShareWhatIf{scaled_weight(nb), weight, std::nullopt});
    }
    for (const std::uint32_t bps : {10'000U, threshold, threshold / 2}) {
      print_if("participation " + pct(bps, 10'000), mc::SettlementShareWhatIf{1, 1, bps});
    }
    std::cout << "\nPayouts follow the bond only as its square root, up to the cap; missing more than "
              << pct(10'000 - threshold, 10'000) << " of your\nsigning duties scales your score down in proportion.\n";
    return 0;
  }

  if (cmd == "economics_status") {
    std::string db_path = default_db_path();
    std::string file_path = default_validator_key_path();
    std::string passphrase;
    bool as_json = false;
    std::optional<std::uint64_t> inspect_height;
    std::optional<std::uint64_t> inspect_settlement_epoch_start;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
      else if (a == "--json") as_json = true;
      else if (a == "--height" && i + 1 < argc) inspect_height = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      else if (a == "--settlement-epoch-start" && i + 1 < argc) {
        inspect_settlement_epoch_start = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      }
    }
    db_path = expand_user(db_path);
    file_path = expand_user(file_path);

    finalis::storage::DB db;
    if (!db.open_readonly(db_path) && !db.open(db_path)) {
      std::cerr << "failed to open db\n";
      return 1;
    }

    const auto& net = cli_network();
    const auto tip = db.get_tip();
    const auto validators = db.load_validators();
    const std::uint64_t finalized_height = tip ? tip->height : 0;
    if (inspect_height.has_value() && *inspect_height > finalized_height) {
      std::cerr << "--height exceeds finalized tip\n";
      return 1;
    }
    const std::uint64_t inspected_finalized_height = inspect_height.value_or(finalized_height);
    const std::uint64_t economics_height = inspected_finalized_height + 1;
    auto registry = build_registry_for_cli(net, validators, economics_height);
    const auto active_validators = registry.active_sorted(economics_height);
    const auto active_operator_count = active_operator_count_for_cli(registry, validators, economics_height);
    const auto& econ = finalis::active_economics_policy(net, economics_height);
    const auto min_bond = finalis::consensus::validator_min_bond_units(net, economics_height, active_operator_count);
    const auto max_effective_bond =
        finalis::consensus::validator_max_effective_bond_units(net, economics_height, active_operator_count);
    const auto current_epoch_start = finalis::consensus::committee_epoch_start(
        std::max<std::uint64_t>(1, inspected_finalized_height), net.committee_epoch_blocks);
    const auto current_epoch_state = db.get_epoch_reward_settlement(current_epoch_start);
    const auto settlement_epoch_start =
        inspect_settlement_epoch_start.has_value() ? inspect_settlement_epoch_start : settlement_epoch_start_for_height(net, economics_height);
    const auto settlement_epoch_state =
        settlement_epoch_start.has_value() ? db.get_epoch_reward_settlement(*settlement_epoch_start) : std::nullopt;
    const auto last_finalized_settlement_epoch_start = settlement_epoch_start;
    const auto last_finalized_settlement_epoch_state = settlement_epoch_state;

    if (!as_json) {
      std::cout << "db=" << db_path << "\n";
      std::cout << "finalized_height=" << finalized_height << "\n";
      std::cout << "inspected_finalized_height=" << inspected_finalized_height << "\n";
      std::cout << "economics_height=" << economics_height << "\n";
      std::cout << "ticket_policy=bounded_operator_search\n";
      std::cout << "economics_activation_height=" << econ.activation_height << "\n";
      std::cout << "target_validators=" << econ.target_validators << "\n";
      std::cout << "base_min_bond=" << econ.base_min_bond << "\n";
      std::cout << "min_bond_floor=" << econ.min_bond_floor << "\n";
      std::cout << "min_bond_ceiling=" << econ.min_bond_ceiling << "\n";
      std::cout << "max_effective_bond_multiple=" << econ.max_effective_bond_multiple << "\n";
      std::cout << "active_validators=" << active_validators.size() << "\n";
      std::cout << "active_operators=" << active_operator_count << "\n";
      std::cout << "min_bond=" << min_bond << "\n";
      std::cout << "max_effective_bond=" << max_effective_bond << "\n";
      std::cout << "participation_threshold_bps=" << econ.participation_threshold_bps << "\n";
      std::cout << "ticket_bonus_cap_bps=" << econ.ticket_bonus_cap_bps << "\n";
      std::cout << "current_epoch_start=" << current_epoch_start << "\n";
      if (settlement_epoch_start.has_value()) {
        std::cout << "settlement_epoch_start=" << *settlement_epoch_start << "\n";
      } else {
        std::cout << "settlement_epoch_start=none\n";
      }
    }

    finalis::keystore::ValidatorKey vk;
    std::string err;
    const bool have_local_validator = finalis::keystore::keystore_exists(file_path) &&
                                      finalis::keystore::load_validator_keystore(file_path, passphrase, &vk, &err);
    if (!have_local_validator) {
      if (as_json) {
        std::cout << "{"
                  << "\"db\":\"" << finalis::minijson::escape(db_path) << "\","
                  << "\"finalized_height\":" << finalized_height << ","
                  << "\"inspected_finalized_height\":" << inspected_finalized_height << ","
                  << "\"economics_height\":" << economics_height << ","
                  << "\"current_epoch_start\":" << current_epoch_start << ","
                  << "\"settlement_epoch_start\":"
                  << (settlement_epoch_start.has_value() ? std::to_string(*settlement_epoch_start) : "null") << ","
                  << "\"local_validator_present\":false"
                  << "}\n";
      }
      return 0;
    }

    const auto it = validators.find(vk.pubkey);
    const auto actual_bond = it != validators.end() ? it->second.bonded_amount : 0;
    const auto capped_bond =
        it != validators.end()
            ? finalis::consensus::capped_effective_bond_units(net, economics_height, active_operator_count, actual_bond)
            : 0;
    const auto effective_weight =
        it != validators.end()
            ? finalis::consensus::effective_weight(net, economics_height, active_operator_count, actual_bond)
            : 0;
    const auto reward_weight =
        it != validators.end()
            ? finalis::consensus::reward_weight(net, economics_height, active_operator_count, actual_bond)
            : 0;
    const auto current_expected = current_epoch_state && current_epoch_state->expected_participation_units.count(vk.pubkey)
                                      ? current_epoch_state->expected_participation_units.at(vk.pubkey)
                                      : 0;
    const auto current_observed = current_epoch_state && current_epoch_state->observed_participation_units.count(vk.pubkey)
                                      ? current_epoch_state->observed_participation_units.at(vk.pubkey)
                                      : 0;
    const auto current_participation_bps =
        current_expected == 0
            ? 10'000U
            : static_cast<std::uint32_t>(finalis::wide::mul_div_u64(std::min(current_observed, current_expected),
                                                                    10'000ULL, current_expected));
    const auto settlement_expected =
        settlement_epoch_state && settlement_epoch_state->expected_participation_units.count(vk.pubkey)
            ? settlement_epoch_state->expected_participation_units.at(vk.pubkey)
            : 0;
    const auto settlement_observed =
        settlement_epoch_state && settlement_epoch_state->observed_participation_units.count(vk.pubkey)
            ? settlement_epoch_state->observed_participation_units.at(vk.pubkey)
            : 0;
    const auto settlement_reward_score =
        settlement_epoch_state && settlement_epoch_state->reward_score_units.count(vk.pubkey)
            ? settlement_epoch_state->reward_score_units.at(vk.pubkey)
            : 0;
    const auto settlement_participation_bps =
        settlement_expected == 0
            ? 10'000U
            : static_cast<std::uint32_t>(finalis::wide::mul_div_u64(std::min(settlement_observed, settlement_expected),
                                                                    10'000ULL, settlement_expected));
    std::uint64_t settlement_reward_score_total = 0;
    if (settlement_epoch_state.has_value()) {
      for (const auto& [_, score] : settlement_epoch_state->reward_score_units) settlement_reward_score_total += score;
    }

    std::uint64_t local_theoretical_reward_units = 0;
    if (settlement_epoch_state.has_value() && settlement_reward_score_total != 0 && settlement_reward_score != 0) {
      local_theoretical_reward_units = finalis::wide::mul_div_u64(settlement_epoch_state->total_reward_units,
                                                                  settlement_reward_score,
                                                                  settlement_reward_score_total);
    }

    bool finalized_settlement_block_present = false;
    std::uint64_t finalized_settlement_height = 0;
    std::uint64_t finalized_settlement_fees_units = 0;
    std::uint64_t local_actual_reward_units = 0;
    bool payout_utxo_found = false;
    finalis::OutPoint payout_outpoint{};
    finalis::PubKey32 payout_leader_pubkey{};
    std::string settlement_reason = "no_settlement_due_at_current_height";

    const auto local_reward_pkh = finalis::crypto::h160(finalis::Bytes(vk.pubkey.begin(), vk.pubkey.end()));
    const auto local_reward_spk = finalis::address::p2pkh_script_pubkey(local_reward_pkh);

    if (last_finalized_settlement_epoch_start.has_value()) {
      finalized_settlement_height = *last_finalized_settlement_epoch_start + std::max<std::uint64_t>(1, net.committee_epoch_blocks);
      if (finalized_settlement_height > finalized_height) {
        finalized_settlement_height = 0;
      }
      auto transition_id = finalized_settlement_height != 0 ? db.get_frontier_transition_by_height(finalized_settlement_height)
                                                            : std::nullopt;
      auto transition_bytes = transition_id.has_value() ? db.get_frontier_transition(*transition_id) : std::nullopt;
      auto transition = transition_bytes.has_value() ? finalis::FrontierTransition::parse(*transition_bytes) : std::nullopt;
      if (transition.has_value()) {
        finalized_settlement_block_present = true;
        payout_leader_pubkey = transition->leader_pubkey;
        finalized_settlement_fees_units = transition->settlement.settled_epoch_fees;

        if (last_finalized_settlement_epoch_state.has_value()) {
          const auto payout = finalis::consensus::compute_epoch_settlement_payout(
              last_finalized_settlement_epoch_state->total_reward_units, finalized_settlement_fees_units,
              transition->settlement.reserve_subsidy_units, transition->leader_pubkey,
              last_finalized_settlement_epoch_state->reward_score_units,
              last_finalized_settlement_epoch_state->onboarding_score_units);
          for (const auto& [pub, units] : payout.outputs) {
            if (pub != vk.pubkey) continue;
            local_actual_reward_units = units;
            break;
          }
        }

        for (const auto& [pub, units] : transition->settlement.outputs) {
          if (pub != vk.pubkey) continue;
          payout_utxo_found = true;
          if (units > local_actual_reward_units) local_actual_reward_units = units;
          break;
        }
      }

      if (!last_finalized_settlement_epoch_state.has_value()) {
        settlement_reason = "settlement_epoch_state_missing";
      } else if (!finalized_settlement_block_present) {
        settlement_reason = "finalized_settlement_block_missing";
      } else if (last_finalized_settlement_epoch_state->total_reward_units == 0) {
        settlement_reason = "zero_settlement_reward_units";
      } else {
        std::uint64_t last_settlement_reward_score = 0;
        for (const auto& [pub, score] : last_finalized_settlement_epoch_state->reward_score_units) {
          if (pub == vk.pubkey) last_settlement_reward_score = score;
        }
        if (last_settlement_reward_score == 0) {
          settlement_reason = "zero_reward_score";
        } else if (local_actual_reward_units == 0 && !payout_utxo_found) {
          settlement_reason = "no_matching_payout_output";
        } else {
          settlement_reason = "payout_utxo_present";
        }
      }
    }

    if (as_json) {
      std::cout << "{"
                << "\"db\":\"" << finalis::minijson::escape(db_path) << "\","
                << "\"finalized_height\":" << finalized_height << ","
                << "\"inspected_finalized_height\":" << inspected_finalized_height << ","
                << "\"economics_height\":" << economics_height << ","
                << "\"ticket_policy\":\"bounded_operator_search\","
                << "\"economics_activation_height\":" << econ.activation_height << ","
                << "\"target_validators\":" << econ.target_validators << ","
                << "\"base_min_bond\":" << econ.base_min_bond << ","
                << "\"min_bond_floor\":" << econ.min_bond_floor << ","
                << "\"min_bond_ceiling\":" << econ.min_bond_ceiling << ","
                << "\"max_effective_bond_multiple\":" << econ.max_effective_bond_multiple << ","
                << "\"active_validators\":" << active_validators.size() << ","
                << "\"active_operators\":" << active_operator_count << ","
                << "\"min_bond\":" << min_bond << ","
                << "\"max_effective_bond\":" << max_effective_bond << ","
                << "\"participation_threshold_bps\":" << econ.participation_threshold_bps << ","
                << "\"ticket_bonus_cap_bps\":" << econ.ticket_bonus_cap_bps << ","
                << "\"current_epoch_start\":" << current_epoch_start << ","
                << "\"settlement_epoch_start\":"
                << (settlement_epoch_start.has_value() ? std::to_string(*settlement_epoch_start) : "null") << ","
                << "\"last_finalized_settlement_epoch_start\":"
                << (last_finalized_settlement_epoch_start.has_value() ? std::to_string(*last_finalized_settlement_epoch_start) : "null")
                << ","
                << "\"local_validator_present\":true,"
                << "\"local_validator_pubkey\":\"" << finalis::hex_encode(finalis::Bytes(vk.pubkey.begin(), vk.pubkey.end())) << "\","
                << "\"local_validator_address\":\"" << finalis::minijson::escape(vk.address) << "\","
                << "\"local_validator_registered\":" << (it != validators.end() ? "true" : "false");
      if (it != validators.end()) {
        std::cout << ",\"local_validator_status\":\"" << validator_status_name(it->second.status) << "\""
                  << ",\"local_validator_actual_bond\":" << actual_bond
                  << ",\"local_validator_capped_effective_bond\":" << capped_bond
                  << ",\"local_validator_effective_weight\":" << effective_weight
                  << ",\"local_validator_reward_weight\":" << reward_weight
                  << ",\"local_validator_current_expected_participation\":" << current_expected
                  << ",\"local_validator_current_observed_participation\":" << current_observed
                  << ",\"local_validator_current_participation_bps\":" << current_participation_bps
                  << ",\"local_validator_settlement_expected_participation\":" << settlement_expected
                  << ",\"local_validator_settlement_observed_participation\":" << settlement_observed
                  << ",\"local_validator_settlement_participation_bps\":" << settlement_participation_bps
                  << ",\"local_validator_settlement_reward_score\":" << settlement_reward_score
                  << ",\"settlement_epoch_reward_score_total\":" << settlement_reward_score_total
                  << ",\"local_validator_settlement_theoretical_reward_units\":" << local_theoretical_reward_units
                  << ",\"local_validator_settlement_actual_reward_units\":" << local_actual_reward_units
                  << ",\"finalized_settlement_block_present\":" << (finalized_settlement_block_present ? "true" : "false")
                  << ",\"finalized_settlement_height\":" << finalized_settlement_height
                  << ",\"finalized_settlement_fees_units\":" << finalized_settlement_fees_units
                  << ",\"payout_utxo_found\":" << (payout_utxo_found ? "true" : "false");
        if (payout_utxo_found) {
          std::cout << ",\"payout_outpoint\":\"" << finalis::hex_encode32(payout_outpoint.txid) << ":" << payout_outpoint.index << "\"";
        } else {
          std::cout << ",\"payout_outpoint\":null";
        }
        if (settlement_epoch_state.has_value()) {
          std::cout << ",\"settlement_epoch_total_reward_units\":" << settlement_epoch_state->total_reward_units
                    << ",\"settlement_epoch_settled\":" << (settlement_epoch_state->settled ? "true" : "false");
        } else {
          std::cout << ",\"settlement_epoch_total_reward_units\":null"
                    << ",\"settlement_epoch_settled\":null";
        }
        std::cout << ",\"local_validator_settlement_reason\":\"" << finalis::minijson::escape(settlement_reason) << "\"";
      }
      std::cout << "}\n";
      return 0;
    }

    std::cout << "local_validator_pubkey="
              << finalis::hex_encode(finalis::Bytes(vk.pubkey.begin(), vk.pubkey.end())) << "\n";
    std::cout << "local_validator_address=" << vk.address << "\n";
    if (it == validators.end()) {
      std::cout << "local_validator_registered=no\n";
      return 0;
    }

    std::cout << "local_validator_registered=yes\n";
    std::cout << "local_validator_status=" << validator_status_name(it->second.status) << "\n";
    std::cout << "local_validator_actual_bond=" << actual_bond << "\n";
    std::cout << "local_validator_capped_effective_bond=" << capped_bond << "\n";
    std::cout << "local_validator_effective_weight=" << effective_weight << "\n";
    std::cout << "local_validator_reward_weight=" << reward_weight << "\n";
    std::cout << "local_validator_current_expected_participation=" << current_expected << "\n";
    std::cout << "local_validator_current_observed_participation=" << current_observed << "\n";
    std::cout << "local_validator_current_participation_bps=" << current_participation_bps << "\n";
    std::cout << "local_validator_settlement_expected_participation=" << settlement_expected << "\n";
    std::cout << "local_validator_settlement_observed_participation=" << settlement_observed << "\n";
    std::cout << "local_validator_settlement_participation_bps=" << settlement_participation_bps << "\n";
    std::cout << "local_validator_settlement_reward_score=" << settlement_reward_score << "\n";
    std::cout << "settlement_epoch_reward_score_total=" << settlement_reward_score_total << "\n";
    std::cout << "local_validator_settlement_theoretical_reward_units=" << local_theoretical_reward_units << "\n";
    std::cout << "local_validator_settlement_actual_reward_units=" << local_actual_reward_units << "\n";
    std::cout << "finalized_settlement_block_present=" << (finalized_settlement_block_present ? "yes" : "no") << "\n";
    std::cout << "finalized_settlement_height=" << finalized_settlement_height << "\n";
    std::cout << "finalized_settlement_fees_units=" << finalized_settlement_fees_units << "\n";
    std::cout << "payout_utxo_found=" << (payout_utxo_found ? "yes" : "no") << "\n";
    if (payout_utxo_found) {
      std::cout << "payout_outpoint=" << format_outpoint(payout_outpoint) << "\n";
    }
    if (settlement_epoch_state.has_value()) {
      std::cout << "settlement_epoch_total_reward_units=" << settlement_epoch_state->total_reward_units << "\n";
      std::cout << "settlement_epoch_settled=" << (settlement_epoch_state->settled ? "yes" : "no") << "\n";
    }
    std::cout << "local_validator_settlement_reason=" << settlement_reason << "\n";
    return 0;
  }

  if (cmd == "validator-register" || cmd == "validator-register-status" || cmd == "validator-register-cancel") {
    std::string db_path = default_db_path();
    std::string file_path = default_validator_key_path();
    std::string passphrase;
    std::string rpc_url = default_rpc_url();
    // Onboarding status/start are admin RPCs, served only on the lightserver admin Unix socket.
    std::string admin_rpc_url = finalis::lightserver::default_admin_rpc_url(cli_network().name);
    std::uint64_t fee = 10'000;
    bool wait_for_sync = true;
    bool watch = true;
    bool as_json = false;
    bool rpc_only = false;
    std::uint64_t timeout_seconds = 600;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
      else if (a == "--rpc" && i + 1 < argc) rpc_url = argv[++i];
      else if (a == "--admin-rpc" && i + 1 < argc) admin_rpc_url = argv[++i];
      else if (a == "--fee" && i + 1 < argc) fee = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      else if (a == "--wait-for-sync") wait_for_sync = true;
      else if (a == "--no-wait-for-sync") wait_for_sync = false;
      else if (a == "--watch") watch = true;
      else if (a == "--no-watch") watch = false;
      else if (a == "--json") as_json = true;
      else if (a == "--rpc-only") rpc_only = true;
      else if (a == "--timeout-seconds" && i + 1 < argc) timeout_seconds = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      else if (a == "--resume") {
      }
    }
    db_path = expand_user(db_path);
    file_path = expand_user(file_path);
    finalis::onboarding::ValidatorOnboardingOptions options{
        .db_path = db_path,
        .key_file = file_path,
        .passphrase = passphrase,
        .rpc_url = rpc_url,
        .network = cli_network(),
        .fee = fee,
        .wait_for_sync = wait_for_sync,
    };
    finalis::onboarding::ValidatorOnboardingService service;
    std::string err;
    if (cmd == "validator-register-status") {
      std::string status_source = "rpc";
      auto record = rpc_onboarding_status_with_local_tracking(admin_rpc_url, options, &err);
      if (!record) {
        if (rpc_only) {
          std::cerr << "validator-register-status failed: rpc status failed: " << err << "\n";
          return 1;
        }
        std::string local_err;
        record = service.status(options, &local_err);
        if (!record) {
          std::cerr << "validator-register-status failed: "
                    << (err.empty() ? local_err : ("rpc status failed: " + err + "; local status failed: " + local_err)) << "\n";
          return 1;
        }
        status_source = "local_fallback";
      }
      print_onboarding_record(*record, as_json, status_source);
      return 0;
    }
    if (cmd == "validator-register-cancel") {
      if (!service.cancel(options, &err)) {
        if (db_lock_error(err)) {
          std::string status_err;
          std::optional<finalis::onboarding::ValidatorOnboardingRecord> local_status;
          if (!rpc_only) local_status = service.status(options, &status_err);
          if (local_status) {
            print_onboarding_record(*local_status, as_json, "local_fallback");
            const bool pre_broadcast_cancel =
                finalis::onboarding::validator_onboarding_state_pre_broadcast(local_status->state) ||
                (local_status->state == finalis::onboarding::ValidatorOnboardingState::BROADCASTING_JOIN_TX &&
                 local_status->broadcast_outcome == finalis::onboarding::ValidatorOnboardingBroadcastOutcome::NONE);
            if (pre_broadcast_cancel) {
              std::cerr
                  << "validator-register-cancel requires exclusive local DB access to release reserved inputs or cancel the pre-broadcast attempt. "
                  << "Stop finalis-node and rerun this command.\n";
            } else {
              std::cerr
                  << "validator-register-cancel could not detach local tracking while finalis-node owns the DB. "
                  << "The join attempt is already post-broadcast or on-chain tracked; use validator-register-status to monitor it, or stop finalis-node and rerun this command if you explicitly want to detach local tracking.\n";
            }
            return 1;
          }
          auto rpc_status = rpc_onboarding_status_with_local_tracking(admin_rpc_url, options, &status_err);
          if (rpc_status) {
            print_onboarding_record(*rpc_status, as_json, "rpc");
            std::cerr
                << "validator-register-cancel could not detach local tracking while finalis-node owns the DB. "
                << "Stop finalis-node and rerun this command if you need to detach the local record.\n";
            return 1;
          }
        }
        if (rpc_only && !err.empty()) {
          std::cerr << "validator-register-cancel failed (rpc-only): " << err << "\n";
          return 1;
        }
        std::cerr << "validator-register-cancel failed: " << err << "\n";
        return 1;
      }
      auto record = service.status(options, &err);
      if (!record) {
        std::cerr << "validator-register-cancel status failed: " << err << "\n";
        return 1;
      }
      print_onboarding_record(*record, as_json, "local_fallback");
      if (record->state == finalis::onboarding::ValidatorOnboardingState::CANCELLED) {
        std::cerr << "validator-register-cancel: pre-broadcast attempt cancelled.\n";
      } else if (record->tracking_detached) {
        std::cerr << "validator-register-cancel: local tracking detached for a post-broadcast attempt.\n";
      }
      return 0;
    }

    bool using_rpc = true;
    auto record = finalis::lightserver::rpc_validator_onboarding_start(admin_rpc_url, options, &err);
    if (!record) {
      if (rpc_only) {
        std::cerr << "validator-register failed: rpc start failed: " << err << "\n";
        return 1;
      }
      std::string local_err;
      record = service.start_or_resume(options, &local_err);
      using_rpc = false;
      if (!record) {
        std::cerr << "validator-register failed: "
                  << (err.empty() ? local_err : ("rpc start failed: " + err + "; local start failed: " + local_err)) << "\n";
        return 1;
      }
    }
    print_onboarding_record(*record, as_json, using_rpc ? "rpc" : "local_fallback");
    if (!watch || finalis::onboarding::validator_onboarding_state_terminal(record->state)) return 0;

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_seconds);
    std::string last_state = finalis::onboarding::validator_onboarding_state_name(record->state);
    std::string tracked_txid = record->txid_hex;
    while (std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(std::chrono::seconds(1));
      std::optional<finalis::onboarding::ValidatorOnboardingRecord> updated;
      if (using_rpc) {
        updated = finalis::lightserver::rpc_validator_onboarding_status(admin_rpc_url, options, tracked_txid, &err);
      } else {
        updated = service.poll(options, &err);
      }
      if (!updated) {
        std::cerr << "validator-register watch failed: " << err << "\n";
        return 1;
      }
      const auto current_state = finalis::onboarding::validator_onboarding_state_name(updated->state);
      const bool changed = current_state != last_state || updated->txid_hex != record->txid_hex ||
                           updated->validator_status != record->validator_status ||
                           updated->last_error_code != record->last_error_code ||
                           updated->readiness.registration_ready != record->readiness.registration_ready ||
                           updated->last_spendable_balance != record->last_spendable_balance;
      if (changed) {
        print_onboarding_record(*updated, as_json, using_rpc ? "rpc" : "local_fallback");
        last_state = current_state;
      }
      if (!updated->txid_hex.empty()) tracked_txid = updated->txid_hex;
      record = updated;
      if (finalis::onboarding::validator_onboarding_state_terminal(updated->state)) return 0;
      if (updated->state == finalis::onboarding::ValidatorOnboardingState::WAITING_FOR_FUNDS ||
          updated->state == finalis::onboarding::ValidatorOnboardingState::WAITING_FOR_SYNC ||
          updated->state == finalis::onboarding::ValidatorOnboardingState::WAITING_FOR_FINALIZATION ||
          updated->state == finalis::onboarding::ValidatorOnboardingState::PENDING_ACTIVATION) {
        continue;
      }
    }
    return 0;
  }

  if (cmd == "getUTXO") {
    std::string db_path = default_db_path();
    std::string file_path = default_validator_key_path();
    std::string passphrase;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
    }
    db_path = expand_user(db_path);
    file_path = expand_user(file_path);
    finalis::storage::DB db;
    if (!db.open_readonly(db_path) && !db.open(db_path)) {
      std::cerr << "failed to open db\n";
      return 1;
    }
    finalis::keystore::ValidatorKey vk;
    std::string err;
    if (!finalis::keystore::load_validator_keystore(file_path, passphrase, &vk, &err)) {
      std::cerr << "getUTXO failed to load key: " << err << "\n";
      return 1;
    }
    std::string spendable_err;
    const auto utxos = positive_value_utxos(spendable_utxos_for_wallet_address(db, vk.address, &spendable_err));
    if (!spendable_err.empty()) {
      std::cerr << "getUTXO failed to resolve wallet address: " << spendable_err << "\n";
      return 1;
    }
    std::uint64_t total = 0;
    std::cout << "db=" << db_path << "\n";
    std::cout << "key_file=" << file_path << "\n";
    std::cout << "address=" << vk.address << "\n";
    std::cout << "utxo_count=" << utxos.size() << "\n";
    for (std::size_t i = 0; i < utxos.size(); ++i) {
      total += utxos[i].second.value;
      std::cout << "utxo[" << i << "].outpoint=" << format_outpoint(utxos[i].first) << "\n";
      std::cout << "utxo[" << i << "].value=" << utxos[i].second.value << "\n";
    }
    std::cout << "balance=" << total << "\n";
    return 0;
  }

  if (cmd == "send") {
    std::string db_path = default_db_path();
    std::string file_path = default_validator_key_path();
    std::string passphrase;
    std::string rpc_url = default_rpc_url();
    std::string to_addr;
    std::string amount_text;
    std::uint64_t amount_units = 0;
    std::uint64_t fee = finalis::DEFAULT_WALLET_SEND_FEE_UNITS;
    bool amount_units_set = false;
    bool send_max = false;
    bool new_payment = false;

    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--new-payment") new_payment = true;
      else if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
      else if (a == "--rpc" && i + 1 < argc) rpc_url = argv[++i];
      else if (a == "--to" && i + 1 < argc) to_addr = argv[++i];
      else if (a == "--amount" && i + 1 < argc) amount_text = argv[++i];
      else if (a == "--amount-units" && i + 1 < argc) {
        amount_units = static_cast<std::uint64_t>(std::stoull(argv[++i]));
        amount_units_set = true;
      } else if (a == "--fee" && i + 1 < argc) {
        fee = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      } else if (a == "--max") {
        send_max = true;
      }
    }

    if (to_addr.empty()) {
      std::cerr << "--to is required\n";
      return 1;
    }
    if (!decode_network_address(to_addr, "--to").has_value()) return 1;
    const int amount_modes = (!amount_text.empty() ? 1 : 0) + (amount_units_set ? 1 : 0) + (send_max ? 1 : 0);
    if (amount_modes != 1) {
      std::cerr << "choose exactly one of --amount, --amount-units, or --max\n";
      return 1;
    }
    if (!amount_text.empty()) {
      auto parsed = finalis::wallet::parse_coin_amount(amount_text);
      if (!parsed.has_value()) {
        std::cerr << "invalid --amount (use whole coins or up to 8 decimals, at most the 7,000,000 FLS supply)\n";
        return 1;
      }
      amount_units = *parsed;
    }
    if (!send_max && amount_units == 0) {
      std::cerr << "amount must be positive\n";
      return 1;
    }

    db_path = expand_user(db_path);
    file_path = expand_user(file_path);
    finalis::keystore::ValidatorKey vk;
    std::string err;
    if (!finalis::keystore::load_validator_keystore(file_path, passphrase, &vk, &err)) {
      std::cerr << "send failed to load key: " << err << "\n";
      return 1;
    }

    auto own_decoded = finalis::address::decode(vk.address);
    if (!own_decoded.has_value()) {
      std::cerr << "send failed: invalid wallet address\n";
      return 1;
    }

    auto validated = finalis::lightserver::rpc_validate_address(rpc_url, vk.address, &err);
    if (!validated.has_value()) {
      std::cerr << "send failed to validate wallet address: " << finalis::lightserver::explain_rpc_error(rpc_url, err) << "\n";
      return 1;
    }
    if (!validated->valid) {
      std::cerr << "send failed: wallet address invalid for rpc endpoint";
      if (!validated->error.empty()) std::cerr << " (" << validated->error << ")";
      std::cerr << "\n";
      return 1;
    }
    if (!validated->server_network_match || !validated->has_scripthash) {
      std::cerr << "send failed: wallet address network does not match rpc endpoint\n";
      return 1;
    }

    const auto sends = open_pending_sends(file_path);
    if (sends == nullptr) return 1;
    const auto wallet_coins = load_wallet_coins(sends.get(), rpc_url, validated->scripthash, &err);
    if (!wallet_coins.has_value()) {
      std::cerr << "send failed to load finalized rpc utxos: " << err << "\n";
      return 1;
    }
    if (!allow_payment(sends->sends, to_addr, send_max ? std::nullopt : std::optional(amount_units), new_payment)) return 1;

    // Height-locked coins count only once the next block may spend them.
    std::uint64_t spend_height = 0;
    std::uint64_t base_fee_per_kib = 1;
    if (const auto tip_status = finalis::lightserver::rpc_get_status(rpc_url, &err); tip_status.has_value()) {
      spend_height = tip_status->tip_height + 1;
      base_fee_per_kib = tip_status->base_fee_per_kib;
    }
    std::array<std::uint8_t, 20> own_pkh{};
    std::copy(own_decoded->pubkey_hash.begin(), own_decoded->pubkey_hash.end(), own_pkh.begin());
    std::vector<std::pair<finalis::OutPoint, finalis::TxOut>> available_prevs;
    available_prevs.reserve(wallet_coins->usable.size());
    for (const auto& utxo : wallet_coins->usable) {
      if (utxo.value == 0) continue;
      if (!finalis::script_spendable_by(utxo.script_pubkey, own_pkh, spend_height)) continue;
      available_prevs.push_back({finalis::OutPoint{utxo.txid, utxo.vout}, finalis::TxOut{utxo.value, utxo.script_pubkey}});
    }
    std::sort(available_prevs.begin(), available_prevs.end(), [](const auto& a, const auto& b) {
      if (a.second.value != b.second.value) return a.second.value > b.second.value;
      if (a.first.txid != b.first.txid) return a.first.txid < b.first.txid;
      return a.first.index < b.first.index;
    });

    if (available_prevs.empty()) {
      std::cerr << "send failed: no spendable finalized inputs are currently available on rpc endpoint";
      if (!sends->sends.pending().empty()) {
        std::cerr << " (" << sends->sends.pending().size() << " unfinished send(s) hold coins; see pending_sends)";
      }
      std::cerr << "\n";
      return 1;
    }

    auto decoded_to = finalis::address::decode(to_addr);
    if (!decoded_to.has_value()) {
      std::cerr << "send failed: invalid recipient address\n";
      return 1;
    }

    std::uint64_t total_available = 0;
    for (const auto& [_, prevout] : available_prevs) total_available += prevout.value;
    if (send_max) {
      if (total_available <= fee) {
        std::cerr << "send failed: available finalized balance is too small to cover fee\n";
        return 1;
      }
      amount_units = total_available - fee;
    }

    const auto chain_domain = rpc_chain_domain(rpc_url, &err);
    if (!chain_domain.has_value()) {
      std::cerr << "send failed to load chain identity: " << err << "\n";
      return 1;
    }
    // The fee is at least the chain's base fee for the transaction's size: plan, build, and if the
    // signed transaction needs more, plan again with that fee (its size barely changes).
    std::optional<finalis::WalletSendPlan> plan;
    std::optional<finalis::Tx> tx;
    for (int attempt = 0; attempt < 3; ++attempt) {
      if (send_max) {
        if (total_available <= fee) {
          std::cerr << "send failed: available finalized balance is too small to cover fee\n";
          return 1;
        }
        amount_units = total_available - fee;
      }
      plan = finalis::plan_wallet_p2pkh_send(
          available_prevs, finalis::address::p2pkh_script_pubkey(decoded_to->pubkey_hash),
          finalis::address::p2pkh_script_pubkey(own_decoded->pubkey_hash), amount_units, fee,
          finalis::DEFAULT_WALLET_DUST_THRESHOLD_UNITS, &err);
      if (!plan.has_value()) {
        std::cerr << "send planning failed: " << err << "\n";
        return 1;
      }
      tx = finalis::build_signed_p2pkh_tx_multi_input(
          *chain_domain, plan->selected_prevs, finalis::Bytes(vk.privkey.begin(), vk.privkey.end()), plan->outputs, &err);
      if (!tx.has_value()) {
        std::cerr << "send build failed: " << err << "\n";
        return 1;
      }
      const auto required = finalis::consensus::required_base_fee_units(base_fee_per_kib, tx->serialize().size());
      if (plan->applied_fee_units >= required) break;
      fee = required;
    }

    auto record = pending_send(tx->txid(), tx->serialize(), plan->selected_prevs, wallet_coins->min_proof_height);
    record.recipient = to_addr;
    record.amount = amount_units;
    const auto report = finalis::wallet::record_and_send(sends.get(), std::move(record), std::nullopt, broadcast_to(rpc_url));
    std::cout << "db=" << db_path << "\n";
    std::cout << "key_file=" << file_path << "\n";
    std::cout << "address=" << vk.address << "\n";
    std::cout << "recipient=" << to_addr << "\n";
    std::cout << "amount=" << amount_units << "\n";
    std::cout << "fee=" << plan->applied_fee_units << "\n";
    std::cout << "change=" << plan->change_units << "\n";
    std::cout << "inputs_selected=" << plan->selected_prevs.size() << "\n";
    for (const auto& [op, _] : plan->selected_prevs) {
      std::cout << "input=" << finalis::hex_encode32(op.txid) << ":" << op.index << "\n";
    }
    std::cout << "rpc_url=" << rpc_url << "\n";
    std::cout << "txid=" << finalis::hex_encode32(tx->txid()) << "\n";
    return finish_send(report, tx->txid());
  }

  // Sends that may still be finalized: list them, send one again unchanged, or try to cancel one.
  if (cmd == "pending_sends" || cmd == "resend_pending" || cmd == "cancel_pending") {
    std::string file_path = default_validator_key_path();
    std::string passphrase;
    std::string rpc_url = default_rpc_url();
    std::string txid_hex;
    std::uint64_t fee = finalis::DEFAULT_WALLET_SEND_FEE_UNITS;
    bool forfeit_bond = false;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
      else if (a == "--rpc" && i + 1 < argc) rpc_url = argv[++i];
      else if (a == "--txid" && i + 1 < argc) txid_hex = argv[++i];
      else if (a == "--fee" && i + 1 < argc) fee = std::stoull(argv[++i]);
      else if (a == "--forfeit-bond") forfeit_bond = true;
    }
    finalis::Hash32 txid{};
    if (cmd != "pending_sends") {
      const auto raw = finalis::hex_decode(txid_hex);
      if (!raw.has_value() || raw->size() != txid.size()) {
        std::cerr << "--txid <64 hex characters> is required (see pending_sends)\n";
        return 1;
      }
      std::copy(raw->begin(), raw->end(), txid.begin());
    }
    file_path = expand_user(file_path);
    finalis::keystore::ValidatorKey vk;
    std::string err;
    if (!finalis::keystore::load_validator_keystore(file_path, passphrase, &vk, &err)) {
      std::cerr << cmd << " failed to load key: " << err << "\n";
      return 1;
    }
    const auto sends = open_pending_sends(file_path);
    if (sends == nullptr) return 1;

    if (cmd == "resend_pending") {
      const auto report = finalis::wallet::resend_pending(sends.get(), txid, broadcast_to(rpc_url));
      std::cout << "txid=" << finalis::hex_encode32(txid) << "\n";
      return finish_send(report, txid);
    }

    auto validated = finalis::lightserver::rpc_validate_address(rpc_url, vk.address, &err);
    std::optional<WalletCoins> wallet_coins;
    if (validated.has_value() && validated->valid && validated->has_scripthash) {
      wallet_coins = load_wallet_coins(sends.get(), rpc_url, validated->scripthash, &err);
    }
    if (cmd == "pending_sends") {
      if (!wallet_coins.has_value()) std::cerr << "warning: not checked against the chain: " << err << "\n";
      std::cout << "pending=" << sends->sends.pending().size() << "\n";
      for (const auto& p : sends->sends.pending()) {
        std::cout << "pending_txid=" << finalis::hex_encode32(p.txid) << " amount=" << p.amount
                  << " recipient=" << (p.recipient.empty() ? "-" : p.recipient)
                  << " kind=" << (p.unlock_height != 0 ? "time_lock" : "payment");
        if (p.unlock_height != 0) {
          std::cout << " unlock_height=" << p.unlock_height << " included_or_replaced=" << (p.inputs_done ? "yes" : "no");
        }
        std::cout << "\n";
      }
      return 0;
    }

    // cancel_pending: spends the send's own coins back to this wallet. At most one of the two can be
    // finalized, and both stay recorded until one is.
    const auto* target = sends->sends.find(txid);
    if (target == nullptr) {
      std::cerr << "cancel_pending: this transaction is not pending (it may be finished)\n";
      return 1;
    }
    const auto own = finalis::address::decode(vk.address);
    if (!wallet_coins.has_value() || !own.has_value()) {
      std::cerr << "cancel_pending failed to load the wallet's coins: " << err << "\n";
      return 1;
    }
    if (target->unlock_height != 0 && target->inputs_done && !forfeit_bond) {
      std::cerr << "cancel_pending: this time lock is in a block (or its fee coin was spent elsewhere). Cancelling it "
                   "now loses its bond; add --forfeit-bond to do that\n";
      return 1;
    }
    std::set<finalis::OutPoint> wanted;
    if (!target->inputs_done) {
      for (const auto& c : target->inputs) wanted.insert(c.outpoint);
    }
    if (!target->body_done) {
      for (const auto& c : target->body_inputs) wanted.insert(c.outpoint);
    }
    CoinList coins;
    std::uint64_t total = 0;
    for (const auto& u : wallet_coins->all) {
      if (!wanted.contains(finalis::OutPoint{u.txid, u.vout})) continue;
      coins.push_back({finalis::OutPoint{u.txid, u.vout}, finalis::TxOut{u.value, u.script_pubkey}});
      total += u.value;
    }
    if (coins.size() != wanted.size()) {
      std::cerr << "cancel_pending: the server does not list all of its coins; it may just have been finalized\n";
      return 1;
    }
    const auto chain_domain = rpc_chain_domain(rpc_url, &err);
    const auto status = finalis::lightserver::rpc_get_status(rpc_url, &err);
    if (!chain_domain.has_value() || !status.has_value()) {
      std::cerr << "cancel_pending failed to load the chain identity: " << err << "\n";
      return 1;
    }
    std::optional<finalis::Tx> tx;
    for (int attempt = 0; attempt < 3; ++attempt) {
      if (total <= fee) {
        std::cerr << "cancel_pending: its coins do not cover the fee\n";
        return 1;
      }
      tx = finalis::build_signed_p2pkh_tx_multi_input(
          *chain_domain, coins, finalis::Bytes(vk.privkey.begin(), vk.privkey.end()),
          {finalis::TxOut{total - fee, finalis::address::p2pkh_script_pubkey(own->pubkey_hash)}}, &err);
      if (!tx.has_value()) {
        std::cerr << "cancel_pending build failed: " << err << "\n";
        return 1;
      }
      const auto required = finalis::consensus::required_base_fee_units(status->base_fee_per_kib, tx->serialize().size());
      if (fee >= required) break;
      fee = required;
    }
    const auto report = finalis::wallet::record_and_send(
        sends.get(), pending_send(tx->txid(), tx->serialize(), coins, wallet_coins->min_proof_height), txid,
        broadcast_to(rpc_url));
    std::cout << "cancels=" << finalis::hex_encode32(txid) << "\n";
    std::cout << "fee=" << fee << "\n";
    std::cout << "txid=" << finalis::hex_encode32(tx->txid()) << "\n";
    std::cout << "note=not cancelled until this transaction is final; until then either one can be finalized\n";
    return finish_send(report, tx->txid());
  }

  if (cmd == "lock_send") {
    // A height-locked payment: an output the recipient can spend only from --unlock-height (or after
    // --lock-blocks more blocks). With --inheritance the sender keeps spending it at any time and the
    // recipient (the heir) may spend it from that height on.
    std::string file_path = default_validator_key_path();
    std::string passphrase;
    std::string rpc_url = default_rpc_url();
    std::string to_addr;
    std::string amount_text;
    std::uint64_t amount_units = 0;
    std::uint64_t fee = finalis::DEFAULT_WALLET_SEND_FEE_UNITS;
    std::optional<std::uint64_t> unlock_height;
    std::optional<std::uint64_t> lock_blocks;
    bool inheritance = false;
    bool new_payment = false;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--new-payment") new_payment = true;
      else if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
      else if (a == "--rpc" && i + 1 < argc) rpc_url = argv[++i];
      else if (a == "--to" && i + 1 < argc) to_addr = argv[++i];
      else if (a == "--amount" && i + 1 < argc) amount_text = argv[++i];
      else if (a == "--amount-units" && i + 1 < argc) amount_units = std::stoull(argv[++i]);
      else if (a == "--fee" && i + 1 < argc) fee = std::stoull(argv[++i]);
      else if (a == "--unlock-height" && i + 1 < argc) unlock_height = std::stoull(argv[++i]);
      else if (a == "--lock-blocks" && i + 1 < argc) lock_blocks = std::stoull(argv[++i]);
      else if (a == "--inheritance") inheritance = true;
    }
    if (to_addr.empty() || !decode_network_address(to_addr, "--to").has_value()) {
      std::cerr << "--to <address> is required (the recipient, or the heir with --inheritance)\n";
      return 1;
    }
    if (unlock_height.has_value() == lock_blocks.has_value()) {
      std::cerr << "choose exactly one of --unlock-height or --lock-blocks\n";
      return 1;
    }
    if (!amount_text.empty()) {
      auto parsed = finalis::wallet::parse_coin_amount(amount_text);
      if (!parsed.has_value()) {
        std::cerr << "invalid --amount\n";
        return 1;
      }
      amount_units = *parsed;
    }
    if (amount_units == 0) {
      std::cerr << "--amount or --amount-units is required\n";
      return 1;
    }
    file_path = expand_user(file_path);
    finalis::keystore::ValidatorKey vk;
    std::string err;
    if (!finalis::keystore::load_validator_keystore(file_path, passphrase, &vk, &err)) {
      std::cerr << "lock_send failed to load key: " << err << "\n";
      return 1;
    }
    const auto own = finalis::address::decode(vk.address);
    const auto to = finalis::address::decode(to_addr);
    if (!own.has_value() || !to.has_value()) {
      std::cerr << "lock_send failed: invalid address\n";
      return 1;
    }
    const auto status = finalis::lightserver::rpc_get_status(rpc_url, &err);
    if (!status.has_value()) {
      std::cerr << "lock_send failed to load rpc status: " << err << "\n";
      return 1;
    }
    const std::uint64_t next_height = status->tip_height + 1;
    const std::uint64_t unlock = unlock_height.value_or(next_height + lock_blocks.value_or(0));
    if (unlock <= next_height) {
      std::cerr << "lock_send failed: the unlock height must be after the next block (" << next_height << ")\n";
      return 1;
    }
    std::array<std::uint8_t, 20> own_pkh{};
    std::array<std::uint8_t, 20> to_pkh{};
    std::copy(own->pubkey_hash.begin(), own->pubkey_hash.end(), own_pkh.begin());
    std::copy(to->pubkey_hash.begin(), to->pubkey_hash.end(), to_pkh.begin());
    const auto lock_script = inheritance ? finalis::inheritance_lock_script_pubkey(unlock, own_pkh, to_pkh)
                                         : finalis::height_lock_script_pubkey(unlock, to_pkh);
    auto validated = finalis::lightserver::rpc_validate_address(rpc_url, vk.address, &err);
    if (!validated.has_value() || !validated->valid || !validated->has_scripthash) {
      std::cerr << "lock_send failed to validate wallet address: " << finalis::lightserver::explain_rpc_error(rpc_url, err) << "\n";
      return 1;
    }
    const auto sends = open_pending_sends(file_path);
    if (sends == nullptr) return 1;
    const auto wallet_coins = load_wallet_coins(sends.get(), rpc_url, validated->scripthash, &err);
    if (!wallet_coins.has_value()) {
      std::cerr << "lock_send failed to load utxos: " << err << "\n";
      return 1;
    }
    if (!allow_payment(sends->sends, to_addr, amount_units, new_payment)) return 1;
    std::vector<std::pair<finalis::OutPoint, finalis::TxOut>> coins;
    for (const auto& u : wallet_coins->usable) {
      if (u.value > 0 && finalis::script_spendable_by(u.script_pubkey, own_pkh, next_height)) {
        coins.push_back({finalis::OutPoint{u.txid, u.vout}, finalis::TxOut{u.value, u.script_pubkey}});
      }
    }
    auto plan = finalis::plan_wallet_p2pkh_send(coins, lock_script, finalis::address::p2pkh_script_pubkey(own->pubkey_hash),
                                                amount_units, fee, finalis::DEFAULT_WALLET_DUST_THRESHOLD_UNITS, &err);
    if (!plan.has_value()) {
      std::cerr << "lock_send planning failed: " << err << "\n";
      return 1;
    }
    const auto chain_domain = rpc_chain_domain(rpc_url, &err);
    if (!chain_domain.has_value()) {
      std::cerr << "lock_send failed to load chain identity: " << err << "\n";
      return 1;
    }
    auto tx = finalis::build_signed_p2pkh_tx_multi_input(*chain_domain, plan->selected_prevs,
                                                         finalis::Bytes(vk.privkey.begin(), vk.privkey.end()),
                                                         plan->outputs, &err);
    if (!tx.has_value()) {
      std::cerr << "lock_send build failed: " << err << "\n";
      return 1;
    }
    auto record = pending_send(tx->txid(), tx->serialize(), plan->selected_prevs, wallet_coins->min_proof_height);
    record.recipient = to_addr;
    record.amount = amount_units;
    const auto report = finalis::wallet::record_and_send(sends.get(), std::move(record), std::nullopt, broadcast_to(rpc_url));
    std::cout << "address=" << vk.address << "\n";
    std::cout << (inheritance ? "heir=" : "recipient=") << to_addr << "\n";
    std::cout << "form=" << (inheritance ? "inheritance" : "locked") << "\n";
    std::cout << "amount=" << amount_units << "\n";
    std::cout << "unlock_height=" << unlock << "\n";
    std::cout << "fee=" << plan->applied_fee_units << "\n";
    std::cout << "txid=" << finalis::hex_encode32(tx->txid()) << "\n";
    std::cout << "locked_output=" << finalis::hex_encode32(tx->txid()) << ":0\n";
    return finish_send(report, tx->txid());
  }

  if (cmd == "timed_send") {
    // A time-locked transfer (TxTimed): the transfer is sealed now and opens, and applies, in block
    // unlock_height + 1, once the committee has time-signed unlock_height. Two coins: one pays the
    // envelope (prepaid fee + forfeit bond, the rest back as change), the others fund the sealed transfer.
    // With --data-text / --data-hex the body is a reveal instead: up to 1016 bytes published at unlock
    // (get_timed_reveal), one coin only. An unlock past the current epoch is a long lock: the current
    // committee is named and opens it, for a per-epoch fee.
    std::string file_path = default_validator_key_path();
    std::string passphrase;
    std::string rpc_url = default_rpc_url();
    std::string to_addr;
    std::string amount_text;
    std::uint64_t amount_units = 0;
    std::uint64_t fee = finalis::DEFAULT_WALLET_SEND_FEE_UNITS;
    std::uint64_t prepaid_fee = finalis::DEFAULT_WALLET_SEND_FEE_UNITS;
    std::uint64_t bond = finalis::consensus::kTxTimedMinForfeitBond;
    std::optional<std::uint64_t> unlock_height;
    std::uint64_t delay = 2;
    bool delay_given = false;
    std::optional<finalis::Bytes> reveal_data;
    bool new_payment = false;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--new-payment") new_payment = true;
      else if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
      else if (a == "--rpc" && i + 1 < argc) rpc_url = argv[++i];
      else if (a == "--to" && i + 1 < argc) to_addr = argv[++i];
      else if (a == "--amount" && i + 1 < argc) amount_text = argv[++i];
      else if (a == "--amount-units" && i + 1 < argc) amount_units = std::stoull(argv[++i]);
      else if (a == "--fee" && i + 1 < argc) fee = std::stoull(argv[++i]);
      else if (a == "--prepaid-fee" && i + 1 < argc) prepaid_fee = std::stoull(argv[++i]);
      else if (a == "--bond" && i + 1 < argc) bond = std::stoull(argv[++i]);
      else if (a == "--unlock-height" && i + 1 < argc) unlock_height = std::stoull(argv[++i]);
      else if (a == "--delay" && i + 1 < argc) {
        delay = std::stoull(argv[++i]);
        delay_given = true;
      } else if (a == "--data-text" && i + 1 < argc) {
        const std::string text = argv[++i];
        reveal_data = finalis::Bytes(text.begin(), text.end());
      } else if (a == "--data-hex" && i + 1 < argc) {
        reveal_data = finalis::hex_decode(argv[++i]);
        if (!reveal_data.has_value()) {
          std::cerr << "invalid --data-hex\n";
          return 1;
        }
      }
    }
    const bool reveal = reveal_data.has_value();
    if (reveal && (reveal_data->empty() || reveal_data->size() > finalis::kTimedRevealMaxDataBytes)) {
      std::cerr << "--data must be 1.." << finalis::kTimedRevealMaxDataBytes << " bytes\n";
      return 1;
    }
    if (!reveal && (to_addr.empty() || !decode_network_address(to_addr, "--to").has_value())) {
      std::cerr << "--to <address> is required (or --data-text / --data-hex)\n";
      return 1;
    }
    if (!amount_text.empty()) {
      auto parsed = finalis::wallet::parse_coin_amount(amount_text);
      if (!parsed.has_value()) {
        std::cerr << "invalid --amount\n";
        return 1;
      }
      amount_units = *parsed;
    }
    if (!reveal && amount_units == 0) {
      std::cerr << "--amount or --amount-units is required\n";
      return 1;
    }
    file_path = expand_user(file_path);
    finalis::keystore::ValidatorKey vk;
    std::string err;
    if (!finalis::keystore::load_validator_keystore(file_path, passphrase, &vk, &err)) {
      std::cerr << "timed_send failed to load key: " << err << "\n";
      return 1;
    }
    const auto own = finalis::address::decode(vk.address);
    const auto to = reveal ? own : finalis::address::decode(to_addr);
    if (!own.has_value() || !to.has_value()) {
      std::cerr << "timed_send failed: invalid address\n";
      return 1;
    }
    const auto own_script = finalis::address::p2pkh_script_pubkey(own->pubkey_hash);
    const auto status = finalis::lightserver::rpc_get_status(rpc_url, &err);
    if (!status.has_value()) {
      std::cerr << "timed_send failed to load rpc status: " << err << "\n";
      return 1;
    }
    // The envelope names the next block's epoch committee; an unlock past that epoch is a long lock.
    const std::uint64_t next_height = status->tip_height + 1;
    const std::uint64_t epoch_blocks = std::max<std::uint64_t>(1, cli_network().committee_epoch_blocks);
    const std::uint64_t horizon = finalis::consensus::committee_epoch_start(next_height, epoch_blocks) + epoch_blocks - 1;
    const std::uint64_t unlock =
        unlock_height.value_or(delay_given ? next_height + delay : std::min(horizon, next_height + delay));
    const auto committee = finalis::lightserver::rpc_get_committee_bls_keys(rpc_url, next_height, &err);
    if (!committee.has_value()) {
      std::cerr << "timed_send failed to load committee keys: " << err << "\n";
      return 1;
    }
    if (finalis::consensus::committee_bls_key_root(committee->keys) != committee->root) {
      std::cerr << "timed_send failed: committee key root mismatch\n";
      return 1;
    }
    // The prepaid fee is priced on an envelope bound for a body of `body_bytes` (at least --prepaid-fee).
    const std::uint64_t min_prepaid_fee = prepaid_fee;
    const auto prepaid_for = [&](std::size_t body_bytes) -> std::optional<std::uint64_t> {
      const auto t = finalis::consensus::timed_lock_terms(
          next_height, unlock, epoch_blocks, finalis::timed_envelope_bytes_bound(committee->keys.size(), body_bytes));
      if (!t.has_value()) return std::nullopt;
      return std::max(min_prepaid_fee, t->prepaid_fee);
    };
    const std::size_t reveal_bytes = reveal ? finalis::kTimedRevealTagBytes + reveal_data->size() : 0;
    const auto terms = finalis::consensus::timed_lock_terms(
        next_height, unlock, epoch_blocks, finalis::timed_envelope_bytes_bound(committee->keys.size(), reveal_bytes), &err);
    if (!terms.has_value()) {
      std::cerr << "timed_send failed: " << err << "\n";
      return 1;
    }
    prepaid_fee = std::max(min_prepaid_fee, terms->prepaid_fee);
    if (terms->beyond_lien) {
      std::cerr << "warning: unlock is more than " << finalis::consensus::kTimedLongLienBlocks
                << " blocks away; the named validators' bonds are held only that long, after which opening "
                   "relies on them signing voluntarily (else the bond is refunded and the body stays sealed)\n";
    }

    auto validated = finalis::lightserver::rpc_validate_address(rpc_url, vk.address, &err);
    if (!validated.has_value() || !validated->valid || !validated->has_scripthash) {
      std::cerr << "timed_send failed to validate wallet address: " << finalis::lightserver::explain_rpc_error(rpc_url, err) << "\n";
      return 1;
    }
    const auto sends = open_pending_sends(file_path);
    if (sends == nullptr) return 1;
    const auto wallet_coins = load_wallet_coins(sends.get(), rpc_url, validated->scripthash, &err);
    if (!wallet_coins.has_value()) {
      std::cerr << "timed_send failed to load utxos: " << err << "\n";
      return 1;
    }
    if (!reveal && !allow_payment(sends->sends, to_addr, amount_units, new_payment)) return 1;
    std::vector<std::pair<finalis::OutPoint, finalis::TxOut>> coins;
    for (const auto& u : wallet_coins->usable) {
      std::array<std::uint8_t, 20> own_pkh{};
      std::copy(own->pubkey_hash.begin(), own->pubkey_hash.end(), own_pkh.begin());
      // Plain coins only: a height-locked coin is not P2PKH, which a TxTimed fee input must be.
      if (u.value > 0 && finalis::is_p2pkh_script_pubkey(u.script_pubkey) &&
          finalis::script_spendable_by(u.script_pubkey, own_pkh, next_height)) {
        coins.push_back({finalis::OutPoint{u.txid, u.vout}, finalis::TxOut{u.value, u.script_pubkey}});
      }
    }
    std::optional<finalis::TimedSendPlan> timed_plan;
    if (reveal) {
      const auto coin = finalis::select_timed_fee_coin(coins, prepaid_fee, bond, &err);
      if (coin.has_value()) timed_plan = finalis::TimedSendPlan{*coin, {}, coin->second.value - prepaid_fee - bond};
    } else {
      timed_plan = finalis::plan_timed_p2pkh_send_priced(coins, finalis::address::p2pkh_script_pubkey(to->pubkey_hash),
                                                         own_script, amount_units, fee, bond, prepaid_for, &prepaid_fee,
                                                         &err);
    }
    if (!timed_plan.has_value()) {
      std::cerr << "timed_send planning failed: " << err << "\n";
      return 1;
    }
    const auto& fee_coin = timed_plan->fee_coin;
    const auto* plan = &timed_plan->body;
    const auto chain_domain = rpc_chain_domain(rpc_url, &err);
    if (!chain_domain.has_value()) {
      std::cerr << "timed_send failed to load chain identity: " << err << "\n";
      return 1;
    }
    const finalis::Bytes privkey(vk.privkey.begin(), vk.privkey.end());
    std::optional<finalis::Tx> body;
    if (!reveal) {
      body = finalis::build_signed_p2pkh_tx_multi_input(finalis::timed_body_chain_domain(*chain_domain), plan->selected_prevs, privkey, plan->outputs, &err);
      if (!body.has_value()) {
        std::cerr << "timed_send body build failed: " << err << "\n";
        return 1;
      }
    }
    finalis::TimedTxParams params;
    params.fee_outpoint = fee_coin.first;
    params.fee_prev_out = fee_coin.second;
    params.prepaid_fee = prepaid_fee;
    params.forfeit_bond = bond;
    params.bond_refund_script = own_script;
    if (timed_plan->fee_change_units > 0) params.fee_change = finalis::TxOut{timed_plan->fee_change_units, own_script};
    params.unlock_height = unlock;
    params.committee_epoch = terms->committee_epoch;
    params.committee_root = committee->root;
    params.committee_keys = committee->keys;
    params.threshold = static_cast<std::uint32_t>(finalis::consensus::quorum_threshold(committee->keys.size()));
    finalis::Hash32 seed{};
    if (!finalis::crypto::secure_random_bytes(seed.data(), seed.size())) {
      std::cerr << "timed_send failed: no randomness\n";
      return 1;
    }
    const finalis::TimedBody sealed = reveal ? finalis::TimedBody{finalis::TimedReveal{*reveal_data}}
                                             : finalis::TimedBody{finalis::AnyTx{*body}};
    auto timed = finalis::build_signed_timed_tx(*chain_domain, params, sealed, privkey, seed, &err);
    finalis::crypto::secure_wipe(seed);
    if (!timed.has_value()) {
      std::cerr << "timed_send build failed: " << err << "\n";
      return 1;
    }
    if (terms->long_lock && timed->body_ciphertext.size() > finalis::consensus::kTxTimedMaxLongBodyCiphertextBytes) {
      std::cerr << "timed_send failed: a long lock's sealed body is at most 1 KiB (this one is "
                << timed->body_ciphertext.size() - finalis::kTxTimedBodyTagBytes << " bytes); use fewer inputs\n";
      return 1;
    }
    auto record = pending_send(timed->txid(), timed->serialize(), {fee_coin}, wallet_coins->min_proof_height);
    record.body_inputs = pending_coins(plan->selected_prevs);
    record.unlock_height = unlock;
    if (!reveal) {
      record.recipient = to_addr;
      record.amount = amount_units;
    }
    const auto report = finalis::wallet::record_and_send(sends.get(), std::move(record), std::nullopt, broadcast_to(rpc_url));
    std::cout << "address=" << vk.address << "\n";
    if (reveal) {
      std::cout << "reveal_bytes=" << reveal_data->size() << "\n";
    } else {
      std::cout << "recipient=" << to_addr << "\n";
      std::cout << "amount=" << amount_units << "\n";
    }
    std::cout << "unlock_height=" << unlock << "\n";
    std::cout << "lock=" << (terms->long_lock ? "long" : "short") << "\n";
    std::cout << "include_by_height=" << terms->last_inclusion_height << "\n";
    std::cout << "opens_in_block=" << unlock + 1 << "\n";
    std::cout << "prepaid_fee=" << prepaid_fee << "\n";
    std::cout << "forfeit_bond=" << bond << "\n";
    std::cout << "timed_txid=" << finalis::hex_encode32(timed->txid()) << "\n";
    std::cout << "fee_input=" << finalis::hex_encode32(fee_coin.first.txid) << ":" << fee_coin.first.index << "\n";
    if (!reveal) {
      std::cout << "body_fee=" << plan->applied_fee_units << "\n";
      std::cout << "body_txid=" << finalis::hex_encode32(body->txid()) << "\n";
    }
    // cancel_pending spends these (and the fee coin) back to this wallet; once the envelope is in a block
    // that forfeits the bond.
    for (const auto& [op, _] : plan->selected_prevs) {
      std::cout << "body_input=" << finalis::hex_encode32(op.txid) << ":" << op.index << "\n";
    }
    std::cout << "envelope_bytes=" << timed->serialize().size() << "\n";
    return finish_send(report, timed->txid());
  }

  // The data a timed send's reveal body published (timed_send --data-*), once it has opened.
  if (cmd == "get_timed_reveal") {
    std::string rpc_url = default_rpc_url();
    std::string txid_hex;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--rpc" && i + 1 < argc) rpc_url = argv[++i];
      else if (a == "--txid" && i + 1 < argc) txid_hex = argv[++i];
    }
    const auto txid = decode_hex32(txid_hex);
    if (!txid) {
      std::cerr << "--txid <timed txid hex32> is required\n";
      return 1;
    }
    std::string err;
    const auto reveal = finalis::lightserver::rpc_get_timed_reveal(rpc_url, *txid, &err);
    if (!reveal) {
      std::cerr << "get_timed_reveal failed: " << err << "\n";
      return 1;
    }
    std::cout << "revealed=" << (reveal->revealed ? "yes" : "no") << "\n";
    if (reveal->revealed) {
      std::cout << "height=" << reveal->height << "\n";
      std::cout << "data_hex=" << finalis::hex_encode(reveal->data) << "\n";
    }
    return 0;
  }

  // Signaled activation (docs/spec/SIGNALED_ACTIVATION.md): the UPG: records, and a manual readiness
  // signal for an upgrade (the node's binary signals the upgrades it implements on its own once step 6 lands).
  if (cmd == "update-status") {
    std::string path = finalis::kDefaultUpdateNoticePath;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--state-file" && i + 1 < argc) path = argv[++i];
    }
    const auto notice = read_update_notice(path);
    if (!notice.has_value()) {
      std::cout << "update_status=not-checked\n"
                << "finalis-update: no check result in " << path
                << " (install finalis-update-check.timer, or run: finalis-updater check --network "
                << cli_network().name << ")\n";
      return 1;
    }
    std::cout << "update_status=" << notice->status << "\n";
    if (!notice->available.empty()) std::cout << "available=" << notice->available << "\n";
    std::cout << "current=" << notice->current << "\n";
    std::cout << "checked_unix=" << notice->checked_unix << "\n";
    std::cout << finalis::update_notice_line(*notice, unix_now_seconds()) << "\n";
    return notice->status == "update-available" ? 10 : 0;
  }

  if (cmd == "upgrade-status") {
    std::string rpc_url = default_rpc_url();
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--rpc" && i + 1 < argc) rpc_url = argv[++i];
    }
    std::string err;
    const auto view = finalis::lightserver::rpc_get_upgrades(rpc_url, &err);
    if (!view.has_value()) {
      std::cerr << "upgrade-status failed: " << (err.empty() ? "rpc unavailable" : err) << "\n";
      return 1;
    }
    std::cout << "next_height=" << view->next_height << "\n";
    std::cout << "active_operators=" << view->active_operators << "\n";
    std::cout << "operator_threshold=" << view->operator_threshold << "\n";
    std::cout << "window_blocks=" << view->window_blocks << "\n";
    std::cout << "upgrades=" << view->upgrades.size() << "\n";
    for (const auto& u : view->upgrades) {
      std::cout << "upgrade id=" << finalis::hex_encode32(u.id) << " state=" << u.state << " signalers=" << u.signalers
                << "/" << view->operator_threshold << " first_signal=" << u.first_signal_height;
      if (u.state == "locked_in" || u.state == "active") {
        std::cout << " locked_in_at=" << u.lock_in_height << " activates_at=" << u.activation_height;
      } else {
        std::cout << " window_end=" << u.window_end_height;
      }
      std::cout << " known_by_server=" << (u.known_by_server ? "yes" : "no") << "\n";
    }
    return 0;
  }

  // Release signing (docs/operations/UPDATER.md): the maintainer's Ed25519 release key, kept offline in
  // an encrypted keystore; finalis-updater trusts a release signed by its policy's threshold of keys.
  if (cmd == "release-keygen") {
    std::string out_path, passphrase;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--out" && i + 1 < argc) out_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
    }
    if (out_path.empty() || passphrase.empty()) {
      std::cerr << "release-keygen requires --out <file> and a passphrase (--pass-prompt)\n";
      return 1;
    }
    out_path = expand_user(out_path);
    if (std::filesystem::exists(out_path)) {
      std::cerr << "release-keygen: " << out_path << " exists; not overwriting\n";
      return 1;
    }
    finalis::keystore::ValidatorKey key;
    std::string err;
    if (!finalis::keystore::create_validator_keystore(out_path, passphrase, "mainnet", "sc", std::nullopt, &key, &err)) {
      std::cerr << "release-keygen failed: " << err << "\n";
      return 1;
    }
    std::cout << "release_key_file=" << out_path << "\n";
    std::cout << "release_pubkey=" << finalis::hex_encode32(key.pubkey) << "\n";
    std::cout << "trust_policy_line=key " << finalis::hex_encode32(key.pubkey) << " <label>\n";
    return 0;
  }

  if (cmd == "release-manifest") {
    finalis::ReleaseManifest m;
    std::string out_path;
    std::vector<std::string> files;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--version" && i + 1 < argc) m.version = argv[++i];
      else if (a == "--network" && i + 1 < argc) m.network = argv[++i];
      else if (a == "--rules-fingerprint" && i + 1 < argc) m.rules_fingerprint = argv[++i];
      else if (a == "--upgrade-id" && i + 1 < argc) {
        const auto id = decode_hex32(argv[++i]);
        if (!id) {
          std::cerr << "release-manifest: --upgrade-id needs 32-byte hex\n";
          return 1;
        }
        finalis::Hash32 h{};
        std::copy(id->begin(), id->end(), h.begin());
        m.upgrades.push_back(h);
      } else if (a == "--out" && i + 1 < argc) out_path = argv[++i];
      else files.push_back(a);
    }
    for (const auto& f : files) {
      std::ifstream in(f, std::ios::binary);
      if (!in) {
        std::cerr << "release-manifest: cannot read " << f << "\n";
        return 1;
      }
      finalis::Bytes data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
      m.artifacts.push_back(
          finalis::ReleaseArtifact{std::filesystem::path(f).filename().string(), finalis::crypto::sha256(data)});
    }
    std::string err;
    if (out_path.empty() || !finalis::canonicalize_release_manifest(&m, &err)) {
      std::cerr << "release-manifest: " << (out_path.empty() ? std::string("--out <file> required") : err)
                << "\nusage: finalis-cli release-manifest --version X.Y.Z --network <name> [--rules-fingerprint <fp>]"
                   " [--upgrade-id <hex32>]... --out manifest.txt <artifact files...>\n";
      return 1;
    }
    std::ofstream out(expand_user(out_path), std::ios::binary | std::ios::trunc);
    out << finalis::serialize_release_manifest(m);
    if (!out) {
      std::cerr << "release-manifest: cannot write " << out_path << "\n";
      return 1;
    }
    std::cout << "manifest=" << out_path << "\nartifacts=" << m.artifacts.size() << "\n";
    return 0;
  }

  if (cmd == "release-sign") {
    std::string manifest_path, key_path, passphrase, sigs_path;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--manifest" && i + 1 < argc) manifest_path = argv[++i];
      else if (a == "--key" && i + 1 < argc) key_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
      else if (a == "--sigs" && i + 1 < argc) sigs_path = argv[++i];
    }
    if (manifest_path.empty() || key_path.empty()) {
      std::cerr << "usage: finalis-cli release-sign --manifest manifest.txt --key release-key.json [--sigs manifest.sig]"
                   " --pass-prompt\n";
      return 1;
    }
    if (sigs_path.empty()) sigs_path = manifest_path.substr(0, manifest_path.rfind('.')) + ".sig";
    std::ifstream in(expand_user(manifest_path), std::ios::binary);
    const std::string manifest_text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::string err;
    if (!finalis::parse_release_manifest(manifest_text, &err)) {
      std::cerr << "release-sign: manifest invalid: " << err << "\n";
      return 1;
    }
    finalis::keystore::ValidatorKey key;
    if (!finalis::keystore::load_validator_keystore(expand_user(key_path), passphrase, &key, &err)) {
      std::cerr << "release-sign: cannot load key: " << err << "\n";
      return 1;
    }
    const auto sig = finalis::crypto::ed25519_sign(finalis::release_signing_message(manifest_text),
                                                   finalis::Bytes(key.privkey.begin(), key.privkey.end()));
    if (!sig) {
      std::cerr << "release-sign: signing failed\n";
      return 1;
    }
    // Append: co-signers add their lines to the same file; an earlier line of this key is replaced.
    std::vector<finalis::ReleaseSignature> sigs;
    if (std::ifstream prev(expand_user(sigs_path), std::ios::binary); prev) {
      const std::string prev_text((std::istreambuf_iterator<char>(prev)), std::istreambuf_iterator<char>());
      if (!prev_text.empty()) {
        const auto parsed = finalis::parse_release_signatures(prev_text, &err);
        if (!parsed) {
          std::cerr << "release-sign: existing " << sigs_path << " invalid: " << err << "\n";
          return 1;
        }
        for (const auto& s : *parsed) {
          if (s.pubkey != key.pubkey) sigs.push_back(s);
        }
      }
    }
    sigs.push_back(finalis::ReleaseSignature{key.pubkey, *sig});
    std::ofstream out(expand_user(sigs_path), std::ios::binary | std::ios::trunc);
    out << finalis::serialize_release_signatures(sigs);
    if (!out) {
      std::cerr << "release-sign: cannot write " << sigs_path << "\n";
      return 1;
    }
    std::cout << "signatures=" << sigs_path << "\nsigners=" << sigs.size() << "\nsigned_by="
              << finalis::hex_encode32(key.pubkey) << "\n";
    return 0;
  }

  if (cmd == "sign-message" || cmd == "verify-message") {
    const bool sign = cmd == "sign-message";
    std::string file_path, key_path, passphrase, sigs_path;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--key" && i + 1 < argc) key_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
      else if (a == "--sigs" && i + 1 < argc) sigs_path = argv[++i];
    }
    if (file_path.empty() || (sign && key_path.empty())) {
      std::cerr << "usage: finalis-cli sign-message --file statement.txt --key <validator keystore> [--sigs statement.sig]"
                   " --pass-prompt\n       finalis-cli verify-message --file statement.txt [--sigs statement.sig]\n";
      return 1;
    }
    file_path = expand_user(file_path);
    sigs_path = sigs_path.empty() ? std::filesystem::path(file_path).replace_extension(".sig").string()
                                  : expand_user(sigs_path);
    if (sigs_path == file_path) {
      std::cerr << cmd << ": the statement and its signatures need different files (--sigs)\n";
      return 1;
    }
    std::ifstream in(file_path, std::ios::binary);
    if (!in) {
      std::cerr << cmd << ": cannot read " << file_path << "\n";
      return 1;
    }
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::string prev_text;
    if (std::ifstream prev(sigs_path, std::ios::binary); prev) {
      prev_text.assign((std::istreambuf_iterator<char>(prev)), std::istreambuf_iterator<char>());
    }
    std::string err;
    if (!sign) {
      const auto signers = finalis::verify_signed_message(text, prev_text, &err);
      if (!signers) {
        std::cout << "valid=no\nerror=" << err << "\n";
        return 1;
      }
      std::cout << "valid=yes\nstatement_sha256=" << finalis::hex_encode32(finalis::crypto::sha256(
                                                         finalis::Bytes(text.begin(), text.end())))
                << "\n";
      for (const auto& pk : *signers) std::cout << "signer=" << finalis::hex_encode32(pk) << "\n";
      return 0;
    }
    finalis::keystore::ValidatorKey key;
    if (!finalis::keystore::load_validator_keystore(expand_user(key_path), passphrase, &key, &err)) {
      std::cerr << "sign-message: cannot load key: " << err << "\n";
      return 1;
    }
    const auto sig = finalis::crypto::ed25519_sign(finalis::signed_message_digest(text),
                                                   finalis::Bytes(key.privkey.begin(), key.privkey.end()));
    if (!sig) {
      std::cerr << "sign-message: signing failed\n";
      return 1;
    }
    // One person may run several validators: each key adds its line; an earlier line of this key is replaced.
    std::vector<finalis::ReleaseSignature> sigs;
    if (!prev_text.empty()) {
      const auto parsed = finalis::parse_release_signatures(prev_text, &err);
      if (!parsed) {
        std::cerr << "sign-message: existing " << sigs_path << " invalid: " << err << "\n";
        return 1;
      }
      for (const auto& s : *parsed) {
        if (s.pubkey != key.pubkey) sigs.push_back(s);
      }
    }
    sigs.push_back(finalis::ReleaseSignature{key.pubkey, *sig});
    std::ofstream out(sigs_path, std::ios::binary | std::ios::trunc);
    out << finalis::serialize_release_signatures(sigs);
    if (!out) {
      std::cerr << "sign-message: cannot write " << sigs_path << "\n";
      return 1;
    }
    std::cout << "signatures=" << sigs_path << "\nsigners=" << sigs.size() << "\nsigned_by="
              << finalis::hex_encode32(key.pubkey) << "\n";
    return 0;
  }

  if (cmd == "upgrade-signal") {
    std::string db_path = default_db_path();
    std::string file_path = default_validator_key_path();
    std::string passphrase;
    std::string rpc_url = default_rpc_url();
    std::string upgrade_hex;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if ((a == "--file" || a == "--validator-file") && i + 1 < argc) file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
      else if (a == "--rpc" && i + 1 < argc) rpc_url = argv[++i];
      else if (a == "--upgrade-id" && i + 1 < argc) upgrade_hex = argv[++i];
    }
    const auto upgrade_bytes = decode_hex32(upgrade_hex);
    if (!upgrade_bytes) {
      std::cerr << "upgrade-signal requires --upgrade-id <32-byte hex> (see upgrade-status)\n";
      return 1;
    }
    finalis::Hash32 upgrade_id{};
    std::copy(upgrade_bytes->begin(), upgrade_bytes->end(), upgrade_id.begin());
    db_path = expand_user(db_path);
    file_path = expand_user(file_path);

    finalis::storage::DB db;
    if (!db.open_readonly(db_path) && !db.open(db_path)) {
      std::cerr << "failed to open db\n";
      return 1;
    }
    finalis::keystore::ValidatorKey validator_key;
    std::string err;
    if (!finalis::keystore::load_validator_keystore(file_path, passphrase, &validator_key, &err)) {
      std::cerr << "upgrade-signal failed to load validator key: " << err << "\n";
      return 1;
    }
    const auto& network = finalis::network_by_name(validator_key.network_name);
    const auto chain_id = finalis::ChainId::from_config_and_db(network, db);
    const auto status = finalis::lightserver::rpc_get_status(rpc_url, &err);
    if (!status.has_value()) {
      std::cerr << "upgrade-signal failed to read the finalized height: " << err << "\n";
      return 1;
    }
    // Fee-free and input-less (SIGNALED_ACTIVATION §3.2); valid for about one epoch from the finalized tip.
    const std::uint64_t expiry_height = status->tip_height + network.committee_epoch_blocks;
    auto tx = finalis::build_upgrade_signal_tx(finalis::consensus_chain_domain(network, chain_id), validator_key.pubkey,
                                               finalis::Bytes(validator_key.privkey.begin(), validator_key.privkey.end()),
                                               upgrade_id, expiry_height, &err);
    if (!tx.has_value()) {
      std::cerr << "upgrade-signal build failed: " << err << "\n";
      return 1;
    }
    auto result = finalis::lightserver::rpc_broadcast_tx(rpc_url, tx->serialize(), &err);
    std::cout << "upgrade_id=" << finalis::hex_encode32(upgrade_id) << "\n";
    std::cout << "validator_address=" << validator_key.address << "\n";
    std::cout << "expiry_height=" << expiry_height << "\n";
    std::cout << "txid=" << finalis::hex_encode32(tx->txid()) << "\n";
    if (result.outcome != finalis::lightserver::BroadcastOutcome::Sent) {
      print_broadcast_rejection(result);
      return 1;
    }
    std::cout << "accepted=yes\n";
    std::cout << "status=accepted_for_relay\n";
    print_submitted_not_final(tx->txid());
    return 0;
  }

  if (cmd == "onboarding-register") {
    std::string db_path = default_db_path();
    std::string file_path = default_validator_key_path();
    std::string validator_file_path;
    std::string passphrase;
    std::string rpc_url = default_rpc_url();
    std::uint64_t fee = finalis::DEFAULT_WALLET_SEND_FEE_UNITS;

    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--db" && i + 1 < argc) db_path = argv[++i];
      else if (a == "--file" && i + 1 < argc) file_path = argv[++i];
      else if (a == "--validator-file" && i + 1 < argc) validator_file_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
      else if (a == "--rpc" && i + 1 < argc) rpc_url = argv[++i];
      else if (a == "--fee" && i + 1 < argc) fee = static_cast<std::uint64_t>(std::stoull(argv[++i]));
    }

    db_path = expand_user(db_path);
    file_path = expand_user(file_path);
    if (validator_file_path.empty()) validator_file_path = file_path;
    validator_file_path = expand_user(validator_file_path);

    finalis::storage::DB db;
    if (!db.open_readonly(db_path) && !db.open(db_path)) {
      std::cerr << "failed to open db\n";
      return 1;
    }

    finalis::keystore::ValidatorKey funding_key;
    std::string err;
    if (!finalis::keystore::load_validator_keystore(file_path, passphrase, &funding_key, &err)) {
      std::cerr << "onboarding-register failed to load funding key: " << err << "\n";
      return 1;
    }

    finalis::keystore::ValidatorKey validator_key;
    if (!finalis::keystore::load_validator_keystore(validator_file_path, passphrase, &validator_key, &err)) {
      std::cerr << "onboarding-register failed to load validator key: " << err << "\n";
      return 1;
    }
    if (funding_key.network_name != validator_key.network_name) {
      std::cerr << "onboarding-register failed: funding wallet targets " << funding_key.network_name
                << " but validator key targets " << validator_key.network_name << "\n";
      return 1;
    }
    const auto& network = finalis::network_by_name(funding_key.network_name);
    const auto chain_id = finalis::ChainId::from_config_and_db(network, db);
    std::string status_err;
    const auto status = finalis::lightserver::rpc_get_status(rpc_url, &status_err);
    if (!status.has_value()) {
      std::cerr << "onboarding-register failed to load rpc status: "
                << (status_err.empty() ? "rpc status unavailable" : status_err) << "\n";
      return 1;
    }
    finalis::ValidatorJoinAdmissionPowBuildContext pow_ctx{
        .network = &network,
        .chain_id = &chain_id,
        .current_height = status->tip_height + 1,
        .finalized_hash_at_height = [&db](std::uint64_t anchor_height) -> std::optional<finalis::Hash32> {
          return db.get_height_hash(anchor_height);
        },
    };

    std::string utxo_err;
    const auto available_prevs =
        positive_value_utxos(spendable_utxos_for_wallet_address(db, funding_key.address, &utxo_err));
    if (!utxo_err.empty()) {
      std::cerr << "onboarding-register failed to resolve funding wallet address: " << utxo_err << "\n";
      return 1;
    }
    if (available_prevs.empty()) {
      std::cerr << "onboarding-register failed: no spendable finalized inputs are currently available\n";
      return 1;
    }

    const auto sends = open_pending_sends(file_path);
    if (sends == nullptr) return 1;
    auto validated = finalis::lightserver::rpc_validate_address(rpc_url, funding_key.address, &err);
    std::optional<WalletCoins> wallet_coins;
    if (validated.has_value() && validated->valid && validated->has_scripthash) {
      wallet_coins = load_wallet_coins(sends.get(), rpc_url, validated->scripthash, &err);
    }
    if (!wallet_coins.has_value()) {
      std::cerr << "onboarding-register failed to check unfinished sends: " << err << "\n";
      return 1;
    }
    // The coins come from this node's database, which can be ahead of the server.
    if (const auto tip = db.get_tip(); tip.has_value()) {
      wallet_coins->min_proof_height = std::max(wallet_coins->min_proof_height, tip->height);
    }
    const auto unavailable = sends->sends.unavailable();

    const auto ordered_prevs = finalis::deterministic_largest_first_prevs(available_prevs);
    std::vector<std::pair<finalis::OutPoint, finalis::TxOut>> selected_prevs;
    std::uint64_t selected_units = 0;
    for (const auto& prev : ordered_prevs) {
      if (unavailable.contains(prev.first)) continue;
      selected_prevs.push_back(prev);
      selected_units += prev.second.value;
      if (selected_units >= fee) break;
    }
    if (selected_units < fee) {
      std::cerr << "onboarding-register failed: available finalized balance is too small to cover fee\n";
      return 1;
    }

    auto own_decoded = finalis::address::decode(funding_key.address);
    if (!own_decoded.has_value()) {
      std::cerr << "onboarding-register failed: invalid funding wallet address\n";
      return 1;
    }

    auto tx = finalis::build_onboarding_registration_tx(
        finalis::consensus_chain_domain(network, chain_id), selected_prevs, finalis::Bytes(funding_key.privkey.begin(), funding_key.privkey.end()),
        validator_key.pubkey, finalis::Bytes(validator_key.privkey.begin(), validator_key.privkey.end()),
        funding_key.pubkey, fee, finalis::address::p2pkh_script_pubkey(own_decoded->pubkey_hash), &err, &pow_ctx);
    if (!tx.has_value()) {
      std::cerr << "onboarding-register build failed: " << err << "\n";
      return 1;
    }

    const std::uint64_t change_units = selected_units - fee;
    const auto report = finalis::wallet::record_and_send(
        sends.get(), pending_send(tx->txid(), tx->serialize(), selected_prevs, wallet_coins->min_proof_height),
        std::nullopt, broadcast_to(rpc_url));
    std::cout << "db=" << db_path << "\n";
    std::cout << "funding_key_file=" << file_path << "\n";
    std::cout << "validator_key_file=" << validator_file_path << "\n";
    std::cout << "funding_address=" << funding_key.address << "\n";
    std::cout << "validator_address=" << validator_key.address << "\n";
    std::cout << "payout_address=" << funding_key.address << "\n";
    std::cout << "fee=" << fee << "\n";
    std::cout << "change=" << change_units << "\n";
    std::cout << "inputs_selected=" << selected_prevs.size() << "\n";
    std::cout << "rpc_url=" << rpc_url << "\n";
    std::cout << "txid=" << finalis::hex_encode32(tx->txid()) << "\n";

    return finish_send(report, tx->txid());
  }

  if (cmd == "wallet_import") {
    std::string out_path;
    std::string passphrase;
    std::string network_name = cli_network().name;
    std::string privkey_hex;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--out" && i + 1 < argc) out_path = argv[++i];
      else if (a == "--pass" && i + 1 < argc) passphrase = argv[++i];
      else if (a == "--network" && i + 1 < argc) network_name = argv[++i];
      else if (a == "--privkey" && i + 1 < argc) privkey_hex = argv[++i];
    }
    auto priv = decode_hex32(privkey_hex);
    if (out_path.empty() || !priv) {
      std::cerr << "--out and --privkey(32-byte hex) are required\n";
      return 1;
    }
    if (network_name != "mainnet" && network_name != "testnet") {
      std::cerr << "--network must be mainnet or testnet\n";
      return 1;
    }
    // Overwriting a keystore destroys the key it held (and the funds or validator seat behind it).
    std::error_code exists_ec;
    if (std::filesystem::exists(out_path, exists_ec)) {
      std::cerr << "wallet_import failed: " << out_path << " already exists; refusing to overwrite a keystore\n";
      return 1;
    }
    finalis::keystore::ValidatorKey vk;
    std::string err;
    const std::optional<std::array<std::uint8_t, 32>> seed_override = priv;
    if (!finalis::keystore::create_validator_keystore(out_path, passphrase, network_name,
                                                        finalis::keystore::hrp_for_network(network_name),
                                                        seed_override, &vk, &err)) {
      std::cerr << "wallet_import failed: " << err << "\n";
      return 1;
    }
    if (passphrase.empty()) std::cerr << "warning: no --pass given; the private key is stored unencrypted\n";
    std::cout << "file=" << out_path << "\n";
    std::cout << "network=" << vk.network_name << "\n";
    std::cout << "pubkey_hex=" << finalis::hex_encode(finalis::Bytes(vk.pubkey.begin(), vk.pubkey.end())) << "\n";
    std::cout << "address=" << vk.address << "\n";
    return 0;
  }

  if (cmd == "address_from_pubkey" || cmd == "addr") {
    std::string hrp = finalis::keystore::hrp_for_network(cli_network().name);
    std::string pub_hex;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--hrp" && i + 1 < argc) hrp = argv[++i];
      if (a == "--pubkey" && i + 1 < argc) pub_hex = argv[++i];
    }
    if (pub_hex.empty()) {
      std::cerr << "--pubkey is required\n";
      return 1;
    }

    auto b = finalis::hex_decode(pub_hex);
    if (!b || b->size() != 32) {
      std::cerr << "pubkey must be 32 bytes hex\n";
      return 1;
    }
    auto pkh = finalis::crypto::h160(*b);
    auto addr = finalis::address::encode_p2pkh(hrp, pkh);
    if (!addr) {
      std::cerr << "address encoding failed\n";
      return 1;
    }
    std::cout << *addr << "\n";
    return 0;
  }

  if (cmd == "build_p2pkh_tx") {
    std::string prev_txid_hex;
    std::uint32_t prev_index = 0;
    std::uint64_t prev_value = 0;
    std::string from_priv_hex;
    std::string to_addr;
    std::string change_addr;
    std::uint64_t amount = 0;
    std::uint64_t fee = 0;

    std::string genesis_hash_hex;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--genesis-hash" && i + 1 < argc) genesis_hash_hex = argv[++i];
      else if (a == "--prev-txid" && i + 1 < argc) prev_txid_hex = argv[++i];
      else if (a == "--prev-index" && i + 1 < argc) prev_index = static_cast<std::uint32_t>(std::stoul(argv[++i]));
      else if (a == "--prev-value" && i + 1 < argc) prev_value = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      else if (a == "--from-privkey" && i + 1 < argc) from_priv_hex = argv[++i];
      else if (a == "--to-address" && i + 1 < argc) to_addr = argv[++i];
      else if (a == "--change-address" && i + 1 < argc) change_addr = argv[++i];
      else if (a == "--amount" && i + 1 < argc) amount = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      else if (a == "--fee" && i + 1 < argc) fee = static_cast<std::uint64_t>(std::stoull(argv[++i]));
    }

    auto prev_txid = decode_hex32(prev_txid_hex);
    auto priv = decode_hex32(from_priv_hex);
    auto to = decode_network_address(to_addr, "--to-address");
    if (!prev_txid.has_value() || !priv.has_value() || !to.has_value()) {
      std::cerr << "invalid required args\n";
      return 1;
    }
    if (amount > prev_value || fee > prev_value - amount) {
      std::cerr << "insufficient prev output value\n";
      return 1;
    }

    finalis::OutPoint op{*prev_txid, prev_index};

    auto kp = finalis::crypto::keypair_from_seed32(*priv);
    if (!kp.has_value()) {
      std::cerr << "invalid private key\n";
      return 1;
    }
    auto from_pkh = finalis::crypto::h160(finalis::Bytes(kp->public_key.begin(), kp->public_key.end()));
    finalis::TxOut prev_out{prev_value, finalis::address::p2pkh_script_pubkey(from_pkh)};

    std::vector<finalis::TxOut> outputs;
    outputs.push_back(finalis::TxOut{amount, finalis::address::p2pkh_script_pubkey(to->pubkey_hash)});

    const std::uint64_t change = prev_value - amount - fee;
    if (change > 0) {
      if (!change_addr.empty()) {
        auto ch = decode_network_address(change_addr, "--change-address");
        if (!ch.has_value()) return 1;
        outputs.push_back(finalis::TxOut{change, finalis::address::p2pkh_script_pubkey(ch->pubkey_hash)});
      } else {
        outputs.push_back(finalis::TxOut{change, finalis::address::p2pkh_script_pubkey(from_pkh)});
      }
    }

    std::string err;
    const auto chain_domain = offline_chain_domain(genesis_hash_hex);
    if (!chain_domain.has_value()) return 1;
    auto tx = finalis::build_signed_p2pkh_tx_single_input(*chain_domain, op, prev_out, finalis::Bytes(priv->begin(), priv->end()), outputs, &err);
    if (!tx.has_value()) {
      std::cerr << "build tx failed: " << err << "\n";
      return 1;
    }

    std::cout << "txid=" << finalis::hex_encode32(tx->txid()) << "\n";
    std::cout << "tx_hex=" << finalis::hex_encode(tx->serialize()) << "\n";
    return 0;
  }

  if (cmd == "build_p2pkh_multi_tx") {
    std::vector<std::string> prev_txid_hexes;
    std::vector<std::uint32_t> prev_indexes;
    std::vector<std::uint64_t> prev_values;
    std::string from_priv_hex;
    std::string to_addr;
    std::string change_addr;
    std::uint64_t amount = 0;
    std::uint64_t fee = 0;

    std::string genesis_hash_hex;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--genesis-hash" && i + 1 < argc) genesis_hash_hex = argv[++i];
      else if (a == "--prev-txid" && i + 1 < argc) prev_txid_hexes.push_back(argv[++i]);
      else if (a == "--prev-index" && i + 1 < argc) prev_indexes.push_back(static_cast<std::uint32_t>(std::stoul(argv[++i])));
      else if (a == "--prev-value" && i + 1 < argc) prev_values.push_back(static_cast<std::uint64_t>(std::stoull(argv[++i])));
      else if (a == "--from-privkey" && i + 1 < argc) from_priv_hex = argv[++i];
      else if (a == "--to-address" && i + 1 < argc) to_addr = argv[++i];
      else if (a == "--change-address" && i + 1 < argc) change_addr = argv[++i];
      else if (a == "--amount" && i + 1 < argc) amount = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      else if (a == "--fee" && i + 1 < argc) fee = static_cast<std::uint64_t>(std::stoull(argv[++i]));
    }

    if (prev_txid_hexes.empty() || prev_txid_hexes.size() != prev_indexes.size() || prev_txid_hexes.size() != prev_values.size()) {
      std::cerr << "prev inputs must provide matching --prev-txid/--prev-index/--prev-value groups\n";
      return 1;
    }
    auto priv = decode_hex32(from_priv_hex);
    auto to = decode_network_address(to_addr, "--to-address");
    if (!priv.has_value() || !to.has_value()) {
      std::cerr << "invalid required args\n";
      return 1;
    }

    auto kp = finalis::crypto::keypair_from_seed32(*priv);
    if (!kp.has_value()) {
      std::cerr << "invalid private key\n";
      return 1;
    }
    auto from_pkh = finalis::crypto::h160(finalis::Bytes(kp->public_key.begin(), kp->public_key.end()));

    std::vector<std::pair<finalis::OutPoint, finalis::TxOut>> prevs;
    std::uint64_t total_prev_value = 0;
    prevs.reserve(prev_txid_hexes.size());
    for (size_t i = 0; i < prev_txid_hexes.size(); ++i) {
      auto prev_txid = decode_hex32(prev_txid_hexes[i]);
      if (!prev_txid.has_value()) {
        std::cerr << "invalid --prev-txid\n";
        return 1;
      }
      prevs.push_back({
          finalis::OutPoint{*prev_txid, prev_indexes[i]},
          finalis::TxOut{prev_values[i], finalis::address::p2pkh_script_pubkey(from_pkh)},
      });
      if (prev_values[i] > UINT64_MAX - total_prev_value) {
        std::cerr << "prev output values overflow\n";
        return 1;
      }
      total_prev_value += prev_values[i];
    }
    if (amount > total_prev_value || fee > total_prev_value - amount) {
      std::cerr << "insufficient prev output value\n";
      return 1;
    }

    std::vector<finalis::TxOut> outputs;
    outputs.push_back(finalis::TxOut{amount, finalis::address::p2pkh_script_pubkey(to->pubkey_hash)});
    const std::uint64_t change = total_prev_value - amount - fee;
    if (change > 0) {
      if (!change_addr.empty()) {
        auto ch = decode_network_address(change_addr, "--change-address");
        if (!ch.has_value()) return 1;
        outputs.push_back(finalis::TxOut{change, finalis::address::p2pkh_script_pubkey(ch->pubkey_hash)});
      } else {
        outputs.push_back(finalis::TxOut{change, finalis::address::p2pkh_script_pubkey(from_pkh)});
      }
    }

    std::string err;
    const auto chain_domain = offline_chain_domain(genesis_hash_hex);
    if (!chain_domain.has_value()) return 1;
    auto tx = finalis::build_signed_p2pkh_tx_multi_input(*chain_domain, prevs, finalis::Bytes(priv->begin(), priv->end()), outputs, &err);
    if (!tx.has_value()) {
      std::cerr << "build tx failed: " << err << "\n";
      return 1;
    }

    std::cout << "txid=" << finalis::hex_encode32(tx->txid()) << "\n";
    std::cout << "tx_hex=" << finalis::hex_encode(tx->serialize()) << "\n";
    return 0;
  }

  if (cmd == "hashcash_stamp_tx") {
    std::string tx_hex;
    std::string network_name = cli_network().name;
    std::uint32_t bits = 18;
    std::uint64_t epoch_seconds = 60;
    std::uint64_t now_unix = static_cast<std::uint64_t>(std::time(nullptr));
    std::uint64_t max_nonce = 0;
    for (int i = 2; i < argc; ++i) {
      const std::string a = argv[i];
      if (a == "--tx-hex" && i + 1 < argc) tx_hex = argv[++i];
      else if (a == "--bits" && i + 1 < argc) bits = static_cast<std::uint32_t>(std::stoul(argv[++i]));
      else if (a == "--network" && i + 1 < argc) network_name = argv[++i];
      else if (a == "--epoch-seconds" && i + 1 < argc) epoch_seconds = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      else if (a == "--now" && i + 1 < argc) now_unix = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      else if (a == "--max-nonce" && i + 1 < argc) max_nonce = static_cast<std::uint64_t>(std::stoull(argv[++i]));
    }
    if (tx_hex.empty()) {
      std::cerr << "hashcash_stamp_tx requires --tx-hex\n";
      return 1;
    }
    if (network_name != "mainnet" && network_name != "testnet") {
      std::cerr << "--network must be mainnet or testnet\n";
      return 1;
    }
    auto raw = finalis::hex_decode(tx_hex);
    if (!raw.has_value()) {
      std::cerr << "invalid tx hex\n";
      return 1;
    }
    auto tx = finalis::Tx::parse(*raw);
    if (!tx.has_value()) {
      std::cerr << "invalid tx bytes\n";
      return 1;
    }
    finalis::policy::HashcashConfig cfg;
    cfg.enabled = true;
    cfg.base_bits = bits;
    cfg.max_bits = bits;
    cfg.epoch_seconds = std::max<std::uint64_t>(1, epoch_seconds);
    std::string err;
    if (!finalis::policy::apply_hashcash_stamp(&*tx, finalis::network_by_name(network_name), cfg, bits, now_unix, max_nonce, &err)) {
      std::cerr << "hashcash stamping failed: " << err << "\n";
      return 1;
    }
    std::cout << "bits=" << bits << "\n";
    std::cout << "epoch_bucket=" << tx->hashcash->epoch_bucket << "\n";
    std::cout << "nonce=" << tx->hashcash->nonce << "\n";
    std::cout << "txid=" << finalis::hex_encode32(tx->txid()) << "\n";
    std::cout << "tx_hex=" << finalis::hex_encode(tx->serialize()) << "\n";
    return 0;
  }

  if (cmd == "create_unbond_tx") {
    std::string bond_txid_hex;
    std::uint32_t bond_index = 0;
    std::uint64_t bond_value = finalis::BOND_AMOUNT;
    std::string validator_pub_hex;
    std::string validator_priv_hex;
    std::uint64_t fee = 0;
    std::string genesis_hash_hex;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--genesis-hash" && i + 1 < argc) genesis_hash_hex = argv[++i];
      else if (a == "--bond-txid" && i + 1 < argc) bond_txid_hex = argv[++i];
      else if (a == "--bond-index" && i + 1 < argc) bond_index = static_cast<std::uint32_t>(std::stoul(argv[++i]));
      else if (a == "--bond-value" && i + 1 < argc) bond_value = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      else if (a == "--validator-pubkey" && i + 1 < argc) validator_pub_hex = argv[++i];
      else if (a == "--validator-privkey" && i + 1 < argc) validator_priv_hex = argv[++i];
      else if (a == "--fee" && i + 1 < argc) fee = static_cast<std::uint64_t>(std::stoull(argv[++i]));
    }
    auto bond_txid = decode_hex32(bond_txid_hex);
    auto pub = decode_hex32(validator_pub_hex);
    auto priv = decode_hex32(validator_priv_hex);
    if (!bond_txid || !pub || !priv) {
      std::cerr << "invalid args\n";
      return 1;
    }

    finalis::OutPoint op{*bond_txid, bond_index};
    std::string err;
    const auto chain_domain = offline_chain_domain(genesis_hash_hex);
    if (!chain_domain.has_value()) return 1;
    auto tx = finalis::build_unbond_tx(*chain_domain, op, *pub, bond_value, fee, finalis::Bytes(priv->begin(), priv->end()), &err);
    if (!tx) {
      std::cerr << "create unbond tx failed: " << err << "\n";
      return 1;
    }
    std::cout << "txid=" << finalis::hex_encode32(tx->txid()) << "\n";
    std::cout << "tx_hex=" << finalis::hex_encode(tx->serialize()) << "\n";
    return 0;
  }

  // A validator's time signature on a height that was not final yet: burns its bond (or unbond output).
  if (cmd == "create_time_slash_tx") {
    std::string bond_txid_hex;
    std::string sig_hex;
    std::uint32_t bond_index = 0;
    std::uint64_t bond_value = 0;
    std::uint64_t height = 0;
    for (int i = 2; i < argc; ++i) {
      std::string k = argv[i];
      if (k == "--bond-txid" && i + 1 < argc) bond_txid_hex = argv[++i];
      else if (k == "--bond-index" && i + 1 < argc) bond_index = static_cast<std::uint32_t>(std::stoul(argv[++i]));
      else if (k == "--bond-value" && i + 1 < argc) bond_value = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      else if (k == "--height" && i + 1 < argc) height = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      else if (k == "--sig" && i + 1 < argc) sig_hex = argv[++i];
    }
    const auto bond_txid = decode_hex32(bond_txid_hex);
    const auto sig_bytes = finalis::hex_decode(sig_hex);
    if (!bond_txid || !sig_bytes || sig_bytes->size() != finalis::crypto::kBlsSignatureBytes || bond_value == 0) {
      std::cerr << "invalid time slash args\n";
      return 1;
    }
    finalis::crypto::BlsSignature sig{};
    std::copy(sig_bytes->begin(), sig_bytes->end(), sig.begin());
    const auto tx = finalis::build_early_time_signature_slash_tx(finalis::OutPoint{*bond_txid, bond_index}, bond_value,
                                                                 height, sig);
    std::cout << "txid=" << finalis::hex_encode32(tx.txid()) << "\n";
    std::cout << "tx_hex=" << finalis::hex_encode(tx.serialize()) << "\n";
    return 0;
  }

  if (cmd == "create_slash_tx") {
    std::string bond_txid_hex;
    std::uint32_t bond_index = 0;
    std::uint64_t bond_value = finalis::BOND_AMOUNT;
    finalis::Vote a, b;
    std::string a_transition_hex, a_pub_hex, a_sig_hex, b_transition_hex, b_pub_hex, b_sig_hex;
    std::uint64_t fee = 0;
    auto kind = finalis::SlashVoteKind::Precommit;

    for (int i = 2; i < argc; ++i) {
      std::string k = argv[i];
      if (k == "--bond-txid" && i + 1 < argc) bond_txid_hex = argv[++i];
      else if (k == "--kind" && i + 1 < argc) {
        const std::string v = argv[++i];
        if (v == "prevote") kind = finalis::SlashVoteKind::Prevote;
        else if (v != "precommit") {
          std::cerr << "--kind must be precommit or prevote\n";
          return 1;
        }
      }
      else if (k == "--bond-index" && i + 1 < argc) bond_index = static_cast<std::uint32_t>(std::stoul(argv[++i]));
      else if (k == "--bond-value" && i + 1 < argc) bond_value = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      else if (k == "--a-height" && i + 1 < argc) a.height = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      else if (k == "--a-round" && i + 1 < argc) a.round = static_cast<std::uint32_t>(std::stoul(argv[++i]));
      else if ((k == "--a-transition" || k == "--a-block") && i + 1 < argc) a_transition_hex = argv[++i];
      else if (k == "--a-pub" && i + 1 < argc) a_pub_hex = argv[++i];
      else if (k == "--a-sig" && i + 1 < argc) a_sig_hex = argv[++i];
      else if (k == "--b-height" && i + 1 < argc) b.height = static_cast<std::uint64_t>(std::stoull(argv[++i]));
      else if (k == "--b-round" && i + 1 < argc) b.round = static_cast<std::uint32_t>(std::stoul(argv[++i]));
      else if ((k == "--b-transition" || k == "--b-block") && i + 1 < argc) b_transition_hex = argv[++i];
      else if (k == "--b-pub" && i + 1 < argc) b_pub_hex = argv[++i];
      else if (k == "--b-sig" && i + 1 < argc) b_sig_hex = argv[++i];
      else if (k == "--fee" && i + 1 < argc) fee = static_cast<std::uint64_t>(std::stoull(argv[++i]));
    }

    auto bond_txid = decode_hex32(bond_txid_hex);
    auto a_transition = decode_hex32(a_transition_hex);
    auto a_pub = decode_hex32(a_pub_hex);
    auto a_sig = decode_hex64(a_sig_hex);
    auto b_transition = decode_hex32(b_transition_hex);
    auto b_pub = decode_hex32(b_pub_hex);
    auto b_sig = decode_hex64(b_sig_hex);
    if (!bond_txid || !a_transition || !a_pub || !a_sig || !b_transition || !b_pub || !b_sig) {
      std::cerr << "invalid slash args\n";
      return 1;
    }
    a.block_id = *a_transition;
    a.validator_pubkey = *a_pub;
    a.signature = *a_sig;
    b.block_id = *b_transition;
    b.validator_pubkey = *b_pub;
    b.signature = *b_sig;

    finalis::OutPoint op{*bond_txid, bond_index};
    std::string err;
    auto tx = finalis::build_slash_tx(op, bond_value, a, b, fee, &err, kind);
    if (!tx) {
      std::cerr << "create slash tx failed: " << err << "\n";
      return 1;
    }
    std::cout << "txid=" << finalis::hex_encode32(tx->txid()) << "\n";
    std::cout << "tx_hex=" << finalis::hex_encode(tx->serialize()) << "\n";
    return 0;
  }

  if (cmd == "broadcast_tx") {
    std::string rpc_url;
    std::string host = "127.0.0.1";
    std::uint16_t port = cli_network().lightserver_default_port;
    std::string tx_hex;
    for (int i = 2; i < argc; ++i) {
      std::string a = argv[i];
      if (a == "--url" && i + 1 < argc) rpc_url = argv[++i];
      else if (a == "--host" && i + 1 < argc) host = argv[++i];
      else if (a == "--port" && i + 1 < argc) port = static_cast<std::uint16_t>(std::stoi(argv[++i]));
      else if (a == "--tx-hex" && i + 1 < argc) tx_hex = argv[++i];
    }
    if (tx_hex.empty()) {
      std::cerr << "--tx-hex is required\n";
      return 1;
    }

    auto raw = finalis::hex_decode(tx_hex);
    if (!raw.has_value() || !finalis::Tx::parse(*raw).has_value()) {
      std::cerr << "invalid tx hex\n";
      return 1;
    }
    if (rpc_url.empty()) rpc_url = "http://" + host + ":" + std::to_string(port) + "/rpc";

    std::string err;
    const auto result = finalis::lightserver::rpc_broadcast_tx(rpc_url, *raw, &err);
    std::cout << "rpc_url=" << rpc_url << "\n";
    std::cout << "accepted="
              << (result.outcome == finalis::lightserver::BroadcastOutcome::Sent        ? "yes"
                  : result.outcome == finalis::lightserver::BroadcastOutcome::Ambiguous ? "unknown"
                                                                                        : "no")
              << "\n";
    if (!result.txid_hex.empty()) std::cout << "txid=" << result.txid_hex << "\n";
    if (!result.message.empty()) std::cout << "message=" << result.message << "\n";
    if (!result.error_code.empty()) std::cout << "error_code=" << result.error_code << "\n";
    if (!result.error_message.empty()) std::cout << "error_message=" << result.error_message << "\n";
    else if (!result.error.empty()) std::cout << "error=" << result.error << "\n";
    std::cout << "retryable=" << (result.retryable ? "yes" : "no") << "\n";
    std::cout << "retry_class=" << result.retry_class << "\n";
    if (!result.hint.empty()) std::cout << "hint=" << result.hint << "\n";
    if (result.min_fee_rate_to_enter_when_full.has_value()) {
      std::cout << "min_fee_rate_to_enter_when_full=" << *result.min_fee_rate_to_enter_when_full << "\n";
    }
    if (result.outcome == finalis::lightserver::BroadcastOutcome::Sent) {
      if (auto tx = finalis::Tx::parse(*raw); tx.has_value()) print_submitted_not_final(tx->txid());
    }
    if (!err.empty()) std::cout << "rpc_error=" << err << "\n";
    return result.outcome == finalis::lightserver::BroadcastOutcome::Sent ? 0 : 1;
  }

  std::cerr << "unknown command\n";
  return 1;
}

int main(int argc, char** argv) {
  // Option values are parsed with std::stoul/std::stoull; a malformed one is a usage error, not a crash.
  try {
    return run_cli(argc, argv);
  } catch (const std::invalid_argument&) {
    std::cerr << "error: an option that takes a number got a non-numeric value\n";
  } catch (const std::out_of_range&) {
    std::cerr << "error: a numeric option value is out of range\n";
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
  } catch (...) {
    std::cerr << "error: unexpected exception\n";
  }
  return 1;
}
