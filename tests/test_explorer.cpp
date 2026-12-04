// SPDX-License-Identifier: MIT

#include "support/test_chain_domain.hpp"
#include "test_framework.hpp"
#include "support/test_paths.hpp"

#ifndef _WIN32
#include <unistd.h>
#else
#include <process.h>
#define getpid _getpid
#endif

#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <optional>
#include <sstream>
#include <string>

#include "common/address.hpp"
#include "crypto/hash.hpp"
#include "node/node.hpp"
#include "utxo/signing.hpp"
#include "utxo/tx.hpp"
#include "wallet/confidential_builder.hpp"

#define main finalis_explorer_program_main
#include "../apps/finalis-explorer/main.cpp"
#undef main

using namespace finalis;

namespace {

std::filesystem::path unique_test_cache_path(const char* stem) {
  const auto name = finalis::test::unique_test_base(stem) + ".json";
  return std::filesystem::temp_directory_path() / name;
}

std::string make_http_get(const std::string& path) {
  return "GET " + path + " HTTP/1.1\r\nHost: explorer.test\r\nConnection: close\r\n\r\n";
}

std::string make_http_request(const std::string& method, const std::string& path,
                              const std::vector<std::pair<std::string, std::string>>& headers = {},
                              const std::string& body = {}) {
  std::ostringstream oss;
  oss << method << " " << path << " HTTP/1.1\r\nHost: explorer.test\r\nConnection: close\r\n";
  for (const auto& [k, v] : headers) oss << k << ": " << v << "\r\n";
  if (!body.empty()) oss << "Content-Length: " << body.size() << "\r\n";
  oss << "\r\n" << body;
  return oss.str();
}

// A request signed with cfg's single partner key, as a partner would send it with partner auth on.
std::string make_signed_partner_request(const Config& cfg, const std::string& method, const std::string& target,
                                        std::vector<std::pair<std::string, std::string>> headers = {},
                                        const std::string& body = {}) {
  static int nonce_counter = 0;
  const std::string path = target.substr(0, target.find('?'));
  const std::string ts = std::to_string(static_cast<std::uint64_t>(std::time(nullptr)));
  const std::string nonce = "signed-" + std::to_string(++nonce_counter);
  const auto sig =
      hmac_sha256_hex(cfg.partner_api_secret, method + "\n" + path + "\n" + ts + "\n" + nonce + "\n" + sha256_hex_text(body));
  headers.push_back({"X-Finalis-Api-Key", cfg.partner_api_key});
  headers.push_back({"X-Finalis-Timestamp", ts});
  headers.push_back({"X-Finalis-Nonce", nonce});
  headers.push_back({"X-Finalis-Signature", sig.value_or("")});
  return make_http_request(method, target, headers, body);
}

std::string read_file_text(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return {};
  std::ostringstream oss;
  oss << in.rdbuf();
  return oss.str();
}

std::string lowercase_copy(std::string s) {
  for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  return s;
}

std::optional<std::string> response_header(const Response& resp, const std::string& key) {
  const auto wanted = lowercase_copy(key);
  for (const auto& [k, v] : resp.headers) {
    if (lowercase_copy(k) == wanted) return v;
  }
  return std::nullopt;
}

void assert_json_error_envelope(const Response& resp, int expected_status, const std::string& expected_code) {
  ASSERT_EQ(resp.status, expected_status);
  auto parsed = finalis::minijson::parse(resp.body);
  ASSERT_TRUE(parsed.has_value() && parsed->is_object());
  const auto* error = parsed->get("error");
  ASSERT_TRUE(error && error->is_object());
  const auto code = object_string(error, "code");
  const auto message = object_string(error, "message");
  ASSERT_TRUE(code.has_value());
  ASSERT_TRUE(message.has_value());
  ASSERT_EQ(*code, expected_code);
  ASSERT_TRUE(!message->empty());
}

std::string rpc_result(const std::string& result_json) {
  return std::string("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":") + result_json + "}";
}

std::string rpc_error(int code, const std::string& message) {
  return std::string("{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":") + std::to_string(code) +
         ",\"message\":\"" + message + "\"}}";
}

std::string make_address(std::uint8_t seed) {
  std::array<std::uint8_t, 20> pkh{};
  for (std::size_t i = 0; i < pkh.size(); ++i) pkh[i] = static_cast<std::uint8_t>(seed + i);
  const auto addr = address::encode_p2pkh("sc", pkh);
  ASSERT_TRUE(addr.has_value());
  return *addr;
}

Hash32 scripthash_for_address(const std::string& addr) {
  const auto decoded = address::decode(addr);
  ASSERT_TRUE(decoded.has_value());
  return crypto::sha256(address::p2pkh_script_pubkey(decoded->pubkey_hash));
}

Tx make_test_tx(const std::string& addr) {
  const auto decoded = address::decode(addr);
  ASSERT_TRUE(decoded.has_value());
  Tx tx;
  tx.version = 1;
  tx.inputs.push_back(TxIn{zero_hash(), 0xFFFFFFFFu, Bytes{0x01, 0x02, 0x03}, 0xFFFFFFFFu});
  tx.outputs.push_back(TxOut{123456789u, address::p2pkh_script_pubkey(decoded->pubkey_hash)});
  tx.lock_time = 0;
  return tx;
}

FrontierTransition make_test_transition(std::uint64_t height) {
  FrontierTransition transition;
  transition.prev_finalized_hash = zero_hash();
  transition.height = height;
  transition.round = 0;
  transition.leader_pubkey.fill(0x11);
  transition.prev_frontier = 0;
  transition.next_frontier = 1;
  transition.prev_state_root.fill(0x22);
  transition.next_state_root.fill(0x33);
  transition.ordered_slice_commitment.fill(0x44);
  transition.decisions_commitment.fill(0x55);
  transition.quorum_threshold = 1;
  Sig64 prev_sig{};
  prev_sig.fill(0x66);
  transition.prev_finality_signers.push_back(FinalitySig{transition.leader_pubkey, prev_sig});
  return transition;
}

class ScopedRpcHook {
 public:
  using Handler = std::function<std::string(const std::string&)>;

  explicit ScopedRpcHook(Handler handler) : prev_(g_http_post_json_raw) {
    clear_runtime_caches();
    g_http_post_json_raw = [handler = std::move(handler)](const std::string&, const std::string& body, std::string*) {
      return std::optional<std::string>(handler(body));
    };
  }

  ~ScopedRpcHook() {
    g_http_post_json_raw = prev_;
    clear_runtime_caches();
  }

 private:
  HttpPostJsonRawFn prev_;
};

class ScopedUtxoHook {
 public:
  using Handler =
      std::function<std::optional<std::vector<finalis::lightserver::UtxoView>>(const Hash32&, std::string*)>;

  explicit ScopedUtxoHook(Handler handler) : prev_(g_rpc_get_utxos) {
    clear_runtime_caches();
    g_rpc_get_utxos = [handler = std::move(handler)](const std::string&, const Hash32& scripthash, std::string* err) {
      return handler(scripthash, err);
    };
  }

  ~ScopedUtxoHook() {
    g_rpc_get_utxos = prev_;
    clear_runtime_caches();
  }

 private:
  RpcGetUtxosFn prev_;
};

struct ExplorerFixture {
  std::string known_address = make_address(0x10);
  std::string empty_address = make_address(0x40);
  Hash32 known_scripthash = scripthash_for_address(known_address);
  Hash32 empty_scripthash = scripthash_for_address(empty_address);
  Tx tx = make_test_tx(known_address);
  FrontierTransition transition = make_test_transition(7);
  std::string txid = hex_encode32(tx.txid());
  std::string transition_hash = hex_encode32(transition.transition_id());
  std::string known_scripthash_hex = hex_encode32(known_scripthash);
  std::string empty_scripthash_hex = hex_encode32(empty_scripthash);
  std::string unknown_txid = std::string(63, '0') + "1";
  std::string unknown_transition_hash = std::string(63, 'a') + "b";
};

Config test_config() {
  Config cfg;
  cfg.rpc_url = "http://test.invalid/rpc";
  return cfg;
}

std::string default_rpc_handler(const ExplorerFixture& fx, const std::string& body) {
  if (body.find("\"method\":\"get_status\"") != std::string::npos) {
    return rpc_result(std::string("{\"network_name\":\"mainnet\",\"finalized_height\":10,\"finalized_transition_hash\":\"") +
                      fx.transition_hash + "\",\"version\":\"fake-lightserver\",\"protocol_reserve_balance\":4200000000,"
                      "\"availability\":{\"epoch\":9,"
                      "\"retained_prefix_count\":5,\"tracked_operator_count\":28,\"eligible_operator_count\":26,"
                      "\"below_min_eligible\":true,\"checkpoint_derivation_mode\":\"fallback\","
                      "\"checkpoint_fallback_reason\":\"hysteresis_recovery_pending\",\"fallback_sticky\":true,"
                      "\"adaptive_regime\":{\"qualified_depth\":26,\"adaptive_target_committee_size\":24,"
                      "\"adaptive_min_eligible\":27,\"adaptive_min_bond\":15000000000,\"slack\":-1,"
                      "\"target_expand_streak\":3,\"target_contract_streak\":0,\"fallback_rate_bps\":2500,"
                      "\"sticky_fallback_rate_bps\":1250,\"fallback_rate_window_epochs\":8,"
                      "\"near_threshold_operation\":true,\"prolonged_expand_buildup\":true,"
                      "\"prolonged_contract_buildup\":false,\"repeated_sticky_fallback\":true,"
                      "\"depth_collapse_after_bond_increase\":false},"
                      "\"adaptive_telemetry_summary\":{\"window_epochs\":8,\"sample_count\":8,"
                      "\"fallback_epochs\":2,\"sticky_fallback_epochs\":1},"
                      "\"local_operator\":{\"known\":true,"
                      "\"pubkey\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
                      "\"status\":\"ACTIVE\",\"seat_budget\":1}},\"ticket_pow\":{\"difficulty\":10,"
                      "\"difficulty_min\":8,\"difficulty_max\":12,\"epoch_health\":\"healthy\","
                      "\"streak_up\":1,\"streak_down\":0,\"nonce_search_limit\":4096,\"bonus_cap_bps\":1000}}");
  }
  if (body.find("\"method\":\"get_committee\"") != std::string::npos) {
    return rpc_result(std::string("{\"height\":10,\"epoch_start_height\":1,")
                      + "\"checkpoint_derivation_mode\":\"fallback\",\"checkpoint_fallback_reason\":\"hysteresis_recovery_pending\","
                        "\"fallback_sticky\":true,\"availability_eligible_operator_count\":26,"
                        "\"availability_min_eligible_operators\":27,\"adaptive_target_committee_size\":24,"
                        "\"adaptive_min_eligible\":27,\"adaptive_min_bond\":15000000000,\"qualified_depth\":26,"
                        "\"slack\":-1,\"target_expand_streak\":3,\"target_contract_streak\":0,"
                      + "\"ticket_pow\":{\"difficulty\":10,\"difficulty_min\":8,"
                        "\"difficulty_max\":12,\"epoch_health\":\"healthy\",\"streak_up\":1,\"streak_down\":0,"
                        "\"nonce_search_limit\":4096,\"bonus_cap_bps\":1000},"
                        "\"members\":[{\"operator_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
                        "\"representative_pubkey\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\","
                        "\"base_weight\":100,\"ticket_bonus_bps\":1000,\"final_weight\":1010000,"
                        "\"ticket_hash\":\"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\","
                        "\"ticket_nonce\":12}]}");
  }
  if (body.find("\"method\":\"get_tx_status\"") != std::string::npos) {
    if (body.find(fx.txid) != std::string::npos) {
      return rpc_result(std::string("{\"status\":\"finalized\",\"finalized\":true,\"height\":7,\"finalized_depth\":4,") +
                        "\"credit_safe\":true,\"transition_hash\":\"" + fx.transition_hash + "\"}");
    }
    return rpc_result(R"({"status":"not_found","finalized":false,"credit_safe":false})");
  }
  if (body.find("\"method\":\"get_tx\"") != std::string::npos) {
    if (body.find(fx.txid) != std::string::npos) {
      return rpc_result(std::string("{\"tx_hex\":\"") + hex_encode(fx.tx.serialize()) + "\"}");
    }
    return rpc_error(-32001, "tx not found");
  }
  if (body.find("\"method\":\"get_transition_by_height\"") != std::string::npos) {
    if (body.find("\"height\":7") != std::string::npos) {
      return rpc_result(std::string("{\"height\":7,\"hash\":\"") + fx.transition_hash + "\",\"transition_hash\":\"" +
                        fx.transition_hash + "\",\"transition_hex\":\"" + hex_encode(fx.transition.serialize()) + "\"}");
    }
    return rpc_error(-32001, "transition not found");
  }
  if (body.find("\"method\":\"get_transition\"") != std::string::npos) {
    if (body.find(fx.transition_hash) != std::string::npos) {
      return rpc_result(std::string("{\"hash\":\"") + fx.transition_hash + "\",\"transition_hash\":\"" + fx.transition_hash +
                        "\",\"transition_hex\":\"" + hex_encode(fx.transition.serialize()) + "\"}");
    }
    return rpc_error(-32001, "transition not found");
  }
  if (body.find("\"method\":\"get_ingress_record\"") != std::string::npos) {
    if (body.find("\"seq\":1") != std::string::npos) {
      return rpc_result(std::string("{\"seq\":1,\"present\":true,\"txid\":\"") + fx.txid +
                        "\",\"tx_hash\":\"" + fx.txid + "\",\"bytes_present\":true}");
    }
    return rpc_result("{\"seq\":999,\"present\":false}");
  }
  if (body.find("\"method\":\"get_utxos\"") != std::string::npos) {
    if (body.find(fx.known_scripthash_hex) != std::string::npos) {
      return rpc_result(std::string("[{\"txid\":\"") + fx.txid + "\",\"vout\":0,\"value\":123456789,\"height\":7}]");
    }
    return rpc_result("[]");
  }
  if (body.find("\"method\":\"get_history_page\"") != std::string::npos) {
    if (body.find(fx.known_scripthash_hex) != std::string::npos) {
      return rpc_result(std::string("{\"items\":[{\"txid\":\"") + fx.txid + "\",\"height\":7}],\"has_more\":false,"
                        "\"next_start_after\":{\"height\":99,\"txid\":\"" + fx.txid + "\"}}");
    }
    return rpc_result("{\"items\":[],\"has_more\":false,\"next_start_after\":{\"height\":99,\"txid\":\"deadbeef\"}}");
  }
  if (body.find("\"method\":\"get_recent_tx_summaries\"") != std::string::npos) {
    return rpc_result(std::string("{\"items\":[{\"txid\":\"") + fx.txid +
                      "\",\"height\":7,\"status_label\":\"FINALIZED (CREDIT SAFE)\",\"credit_safe\":true,"
                      "\"finalized_depth\":4,\"finalized_out\":123456789,\"total_out\":123456789,\"fee\":0,"
                      "\"input_count\":1,\"output_count\":1,\"primary_sender\":null,"
                      "\"primary_recipient\":\"" + fx.known_address +
                      "\",\"recipient_count\":1,\"recipients\":[\"" + fx.known_address +
                      "\"],\"flow_kind\":\"issuance\",\"flow_summary\":\"Protocol or settlement issuance\"}]}");
  }
  return rpc_error(-32601, "unknown method");
}

std::string future_policy_rpc_handler(const ExplorerFixture& fx, const std::string& body) {
  if (body.find("\"method\":\"get_status\"") != std::string::npos) {
    return rpc_result(std::string("{\"network_name\":\"mainnet\",\"finalized_height\":240001,\"finalized_transition_hash\":\"") +
                      fx.transition_hash + "\",\"version\":\"fake-lightserver\",\"protocol_reserve_balance\":8400000000,"
                      "\"availability\":{\"epoch\":7500,"
                      "\"retained_prefix_count\":7,\"tracked_operator_count\":31,\"eligible_operator_count\":30,"
                      "\"below_min_eligible\":false,\"checkpoint_derivation_mode\":\"normal\","
                      "\"checkpoint_fallback_reason\":\"none\",\"fallback_sticky\":false,"
                      "\"adaptive_regime\":{\"qualified_depth\":30,\"adaptive_target_committee_size\":24,"
                      "\"adaptive_min_eligible\":27,\"adaptive_min_bond\":15000000000,\"slack\":3,"
                      "\"target_expand_streak\":4,\"target_contract_streak\":0,\"fallback_rate_bps\":0,"
                      "\"sticky_fallback_rate_bps\":0,\"fallback_rate_window_epochs\":8,"
                      "\"near_threshold_operation\":false,\"prolonged_expand_buildup\":false,"
                      "\"prolonged_contract_buildup\":false,\"repeated_sticky_fallback\":false,"
                      "\"depth_collapse_after_bond_increase\":false},"
                      "\"adaptive_telemetry_summary\":{\"window_epochs\":8,\"sample_count\":8,"
                      "\"fallback_epochs\":0,\"sticky_fallback_epochs\":0},"
                      "\"local_operator\":{\"known\":true,"
                      "\"pubkey\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
                      "\"status\":\"ACTIVE\",\"seat_budget\":1}},\"ticket_pow\":{\"difficulty\":10,"
                      "\"difficulty_min\":8,\"difficulty_max\":12,\"epoch_health\":\"healthy\","
                      "\"streak_up\":2,\"streak_down\":0,\"nonce_search_limit\":4096,\"bonus_cap_bps\":500}}");
  }
  if (body.find("\"method\":\"get_committee\"") != std::string::npos) {
    return rpc_result(std::string("{\"height\":240001,\"epoch_start_height\":240001,")
                      + "\"checkpoint_derivation_mode\":\"normal\",\"checkpoint_fallback_reason\":\"none\","
                        "\"fallback_sticky\":false,\"availability_eligible_operator_count\":30,"
                        "\"availability_min_eligible_operators\":27,\"adaptive_target_committee_size\":24,"
                        "\"adaptive_min_eligible\":27,\"adaptive_min_bond\":15000000000,\"qualified_depth\":30,"
                        "\"slack\":3,\"target_expand_streak\":4,\"target_contract_streak\":0,"
                      + "\"ticket_pow\":{\"difficulty\":10,\"difficulty_min\":8,"
                        "\"difficulty_max\":12,\"epoch_health\":\"healthy\",\"streak_up\":2,\"streak_down\":0,"
                        "\"nonce_search_limit\":4096,\"bonus_cap_bps\":500},"
                        "\"members\":[{\"operator_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
                        "\"representative_pubkey\":\"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\","
                        "\"base_weight\":100,\"ticket_bonus_bps\":500,\"final_weight\":1005000,"
                        "\"ticket_hash\":\"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\","
                        "\"ticket_nonce\":12}]}");
  }
  return default_rpc_handler(fx, body);
}

std::string no_recent_tx_rpc_handler(const ExplorerFixture& fx, const std::string& body) {
  if (body.find("\"method\":\"get_status\"") != std::string::npos) {
    return rpc_result(std::string("{\"network_name\":\"mainnet\",\"finalized_height\":10,\"finalized_transition_hash\":\"") +
                      fx.transition_hash + "\",\"version\":\"fake-lightserver\",\"protocol_reserve_balance\":4200000000,"
                      "\"ticket_pow\":{\"difficulty\":10,"
                      "\"difficulty_min\":8,\"difficulty_max\":12,\"epoch_health\":\"healthy\","
                      "\"streak_up\":1,\"streak_down\":0,\"nonce_search_limit\":4096,\"bonus_cap_bps\":1000}}");
  }
  if (body.find("\"method\":\"get_transition_by_height\"") != std::string::npos) {
    return rpc_error(-32001, "transition not found");
  }
  if (body.find("\"method\":\"get_recent_tx_summaries\"") != std::string::npos) {
    return rpc_result("{\"items\":[]}");
  }
  return default_rpc_handler(fx, body);
}

std::string empty_committee_rpc_handler(const ExplorerFixture& fx, const std::string& body) {
  if (body.find("\"method\":\"get_committee\"") != std::string::npos) {
    return rpc_result(std::string("{\"height\":10,\"epoch_start_height\":1,")
                      + "\"ticket_pow\":{\"difficulty\":10,\"difficulty_min\":8,"
                        "\"difficulty_max\":12,\"epoch_health\":\"healthy\",\"streak_up\":1,\"streak_down\":0,"
                        "\"nonce_search_limit\":4096,\"bonus_cap_bps\":1000},"
                        "\"members\":[]}");
  }
  return default_rpc_handler(fx, body);
}

TEST(test_explorer_api_status_and_tx_contract) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  const Config cfg = test_config();

  const auto status = handle_request(cfg, make_http_get("/api/status"));
  ASSERT_EQ(status.status, 200);
  ASSERT_TRUE(status.body.find("\"finalized_only\":true") != std::string::npos);
  ASSERT_TRUE(status.body.find("\"committee_snapshot\"") != std::string::npos);
  ASSERT_TRUE(status.body.find("\"finalized_height\":10") != std::string::npos);
  ASSERT_TRUE(status.body.find("\"finalized_transition_hash\":\"" + fx.transition_hash + "\"") != std::string::npos);
  ASSERT_TRUE(status.body.find("\"protocol_reserve_balance\":4200000000") != std::string::npos);
  ASSERT_TRUE(status.body.find("\"snapshot_refreshed_unix_ms\":") != std::string::npos);

  const auto tx_ok = handle_request(cfg, make_http_get("/api/tx/" + fx.txid));
  ASSERT_EQ(tx_ok.status, 200);
  ASSERT_TRUE(tx_ok.body.find("\"txid\":\"" + fx.txid + "\"") != std::string::npos);
  ASSERT_TRUE(tx_ok.body.find("\"finalized\":true") != std::string::npos);
  ASSERT_TRUE(tx_ok.body.find("\"credit_safe\":true") != std::string::npos);
  ASSERT_TRUE(tx_ok.body.find("\"height\":7") != std::string::npos);
  ASSERT_TRUE(tx_ok.body.find("\"transition_hash\":\"" + fx.transition_hash + "\"") != std::string::npos);
  ASSERT_TRUE(tx_ok.body.find("\"input_count\":1") != std::string::npos);
  ASSERT_TRUE(tx_ok.body.find("\"output_count\":1") != std::string::npos);
  ASSERT_TRUE(tx_ok.body.find("\"decoded_output_count\":1") != std::string::npos);
  ASSERT_TRUE(tx_ok.body.find("\"data_source\":\"rpc_live_finalized\"") != std::string::npos);
  ASSERT_TRUE(tx_ok.body.find("\"finalized_only\":true") != std::string::npos);

  const auto tx_bad = handle_request(cfg, make_http_get("/api/tx/not-a-txid"));
  ASSERT_EQ(tx_bad.status, 400);
  ASSERT_TRUE(tx_bad.body.find("\"code\":\"invalid_txid\"") != std::string::npos);

  const auto tx_missing = handle_request(cfg, make_http_get("/api/tx/" + fx.unknown_txid));
  ASSERT_EQ(tx_missing.status, 404);
  ASSERT_TRUE(tx_missing.body.find("\"code\":\"not_found\"") != std::string::npos);
}

TEST(test_explorer_tx_page_makes_credit_decision_explicit) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  const Config cfg = test_config();

  const auto tx_page = handle_request(cfg, make_http_get("/tx/" + fx.txid));
  ASSERT_EQ(tx_page.status, 200);
  ASSERT_TRUE(tx_page.body.find("FINALIZED") != std::string::npos);
  ASSERT_TRUE(tx_page.body.find("CREDIT SAFE") != std::string::npos);
  ASSERT_TRUE(tx_page.body.find("Safe to credit") != std::string::npos);
  ASSERT_TRUE(tx_page.body.find("FINALIZED (CREDIT SAFE)") != std::string::npos);
  ASSERT_TRUE(tx_page.body.find("Credit Safe</div><div>YES") != std::string::npos);
  ASSERT_TRUE(tx_page.body.find("<div>Data Source</div><div>fresh finalized RPC</div>") != std::string::npos);
  ASSERT_TRUE(tx_page.body.find("Explorer data source:") == std::string::npos);
  ASSERT_TRUE(tx_page.body.find("confirm") == std::string::npos);
}

TEST(test_explorer_shows_submitted_not_final_and_rejected_transactions) {
  ExplorerFixture fx;
  std::string pending_txid;
  std::string rejected_txid;
  for (int i = 0; i < 32; ++i) {
    pending_txid += "e1";
    rejected_txid += "f2";
  }
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"get_tx_status\"") != std::string::npos) {
      if (body.find(pending_txid) != std::string::npos) {
        return rpc_result(R"({"status":"certified_ingress","finalized":false,"finalized_depth":0,"credit_safe":false})");
      }
      if (body.find(rejected_txid) != std::string::npos) {
        return rpc_result(R"({"status":"rejected","finalized":false,"rejected_height":9,"finalized_depth":0,"credit_safe":false})");
      }
    }
    return default_rpc_handler(fx, body);
  });
  const Config cfg = test_config();

  const auto pending_api = handle_request(cfg, make_http_get("/api/tx/" + pending_txid));
  ASSERT_EQ(pending_api.status, 404);
  ASSERT_TRUE(pending_api.body.find("\"code\":\"not_final\"") != std::string::npos);
  const auto pending_page = handle_request(cfg, make_http_get("/tx/" + pending_txid));
  ASSERT_TRUE(pending_page.body.find("Submitted, not final") != std::string::npos);
  ASSERT_TRUE(pending_page.body.find("do not treat it as paid") != std::string::npos);

  const auto rejected_page = handle_request(cfg, make_http_get("/tx/" + rejected_txid));
  ASSERT_TRUE(rejected_page.body.find("Rejected (final)") != std::string::npos);
  ASSERT_TRUE(rejected_page.body.find("at height 9") != std::string::npos);
  ASSERT_TRUE(rejected_page.body.find("moved no funds") != std::string::npos);

  const auto unknown_page = handle_request(cfg, make_http_get("/tx/" + fx.unknown_txid));
  ASSERT_TRUE(unknown_page.body.find("Not found in finalized state") != std::string::npos);

  // Search sends a known but unfinalized txid to its tx page instead of "not found".
  const auto search = handle_request(cfg, make_http_get("/api/search?q=" + pending_txid));
  ASSERT_EQ(search.status, 200);
  ASSERT_TRUE(search.body.find("/tx/" + pending_txid) != std::string::npos);

  const std::string batch_body =
      std::string("{\"txids\":[\"") + pending_txid + "\",\"" + rejected_txid + "\",\"" + fx.unknown_txid + "\"]}";
  const auto batch = handle_request(cfg, make_http_request("POST", "/api/v1/transactions/status:batch", {}, batch_body));
  ASSERT_EQ(batch.status, 200);
  ASSERT_TRUE(batch.body.find("\"txid\":\"" + pending_txid + "\",\"status\":\"not_final\"") != std::string::npos);
  ASSERT_TRUE(batch.body.find("\"txid\":\"" + rejected_txid + "\",\"status\":\"rejected\"") != std::string::npos);
  ASSERT_TRUE(batch.body.find("\"txid\":\"" + fx.unknown_txid + "\",\"status\":\"not_found\"") != std::string::npos);
}

TEST(test_explorer_api_v1_alias_and_batch_status_contract) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  Config cfg = test_config();

  const auto status = handle_request(cfg, make_http_get("/api/v1/status"));
  ASSERT_EQ(status.status, 200);
  ASSERT_TRUE(status.body.find("\"api_version\":\"v1\"") != std::string::npos);
  ASSERT_TRUE(status.body.find("\"finalized_only\":true") != std::string::npos);

  const std::string batch_body = std::string("{\"txids\":[\"") + fx.txid + "\"]}";
  const auto batch = handle_request(cfg, make_http_request("POST", "/api/v1/transactions/status:batch", {}, batch_body));
  ASSERT_EQ(batch.status, 200);
  ASSERT_TRUE(batch.body.find("\"api_version\":\"v1\"") != std::string::npos);
  ASSERT_TRUE(batch.body.find("\"txid\":\"" + fx.txid + "\"") != std::string::npos);
  ASSERT_TRUE(batch.body.find("\"finalized\":true") != std::string::npos);
}

TEST(test_explorer_api_contract_headers_for_v1_and_legacy_routes) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  const Config cfg = test_config();

  const auto v1_status = handle_request(cfg, make_http_get("/api/v1/status"));
  ASSERT_EQ(v1_status.status, 200);
  ASSERT_TRUE(response_header(v1_status, "X-Finalis-Api-Version").has_value());
  ASSERT_EQ(*response_header(v1_status, "X-Finalis-Api-Version"), "v1");
  ASSERT_TRUE(!response_header(v1_status, "Deprecation").has_value());

  const auto legacy_status = handle_request(cfg, make_http_get("/api/status"));
  ASSERT_EQ(legacy_status.status, 200);
  ASSERT_TRUE(response_header(legacy_status, "X-Finalis-Api-Version").has_value());
  ASSERT_EQ(*response_header(legacy_status, "X-Finalis-Api-Version"), "legacy");
  ASSERT_TRUE(response_header(legacy_status, "Deprecation").has_value());
  ASSERT_EQ(*response_header(legacy_status, "Deprecation"), "true");
  ASSERT_TRUE(response_header(legacy_status, "Sunset").has_value());
  ASSERT_EQ(*response_header(legacy_status, "Sunset"), "Wed, 31 Dec 2026 23:59:59 GMT");
  ASSERT_TRUE(response_header(legacy_status, "Link").has_value());
  ASSERT_EQ(*response_header(legacy_status, "Link"), "</api/v1/status>; rel=\"successor-version\"");

  ASSERT_EQ(response_header(v1_status, "Access-Control-Allow-Origin").value_or(""), "*");
  ASSERT_EQ(response_header(legacy_status, "Access-Control-Allow-Origin").value_or(""), "*");
  const auto page = handle_request(cfg, make_http_get("/"));
  ASSERT_TRUE(!response_header(page, "Access-Control-Allow-Origin").has_value());
}

TEST(test_explorer_api_v1_method_policy_and_error_envelope_conformance) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  const Config cfg = test_config();

  const auto wrong_method_status = handle_request(cfg, make_http_request("POST", "/api/v1/status"));
  assert_json_error_envelope(wrong_method_status, 405, "method_not_allowed");
  ASSERT_TRUE(response_header(wrong_method_status, "X-Finalis-Api-Version").has_value());
  ASSERT_EQ(*response_header(wrong_method_status, "X-Finalis-Api-Version"), "v1");

  const auto wrong_method_batch = handle_request(cfg, make_http_get("/api/v1/transactions/status:batch"));
  assert_json_error_envelope(wrong_method_batch, 405, "method_not_allowed");
  ASSERT_TRUE(response_header(wrong_method_batch, "X-Finalis-Api-Version").has_value());
  ASSERT_EQ(*response_header(wrong_method_batch, "X-Finalis-Api-Version"), "v1");

  const auto invalid_body_batch = handle_request(cfg, make_http_request("POST", "/api/v1/transactions/status:batch", {}, "[]"));
  assert_json_error_envelope(invalid_body_batch, 400, "invalid_body");
  ASSERT_TRUE(response_header(invalid_body_batch, "X-Finalis-Api-Version").has_value());
  ASSERT_EQ(*response_header(invalid_body_batch, "X-Finalis-Api-Version"), "v1");

  const auto missing_txids = handle_request(cfg, make_http_request("POST", "/api/v1/transactions/status:batch", {}, "{}"));
  assert_json_error_envelope(missing_txids, 400, "invalid_txids");
  ASSERT_TRUE(response_header(missing_txids, "X-Finalis-Api-Version").has_value());
  ASSERT_EQ(*response_header(missing_txids, "X-Finalis-Api-Version"), "v1");
}

TEST(test_explorer_partner_auth_and_idempotent_withdrawal_contract) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"broadcast_tx\"") != std::string::npos) {
      return rpc_result(std::string("{\"ok\":true,\"accepted\":true,\"status\":\"accepted_for_relay\",\"finalized\":false,")
                        + "\"txid\":\"" + fx.txid + "\",\"message\":\"accepted_for_relay\",\"retryable\":false,\"retry_class\":\"none\"}");
    }
    return default_rpc_handler(fx, body);
  });
  Config cfg = test_config();
  cfg.partner_auth_required = true;
  cfg.partner_api_key = "partner-key";
  cfg.partner_api_secret = "partner-secret";

  const std::string body = std::string("{\"client_withdrawal_id\":\"w1\",\"tx_hex\":\"") + finalis::hex_encode(fx.tx.serialize()) + "\"}";

  const auto missing_auth = handle_request(cfg, make_http_request("POST", "/api/v1/withdrawals", {{"Idempotency-Key", "idem-1"}}, body));
  ASSERT_EQ(missing_auth.status, 401);
  ASSERT_TRUE(missing_auth.body.find("\"code\":\"auth_missing\"") != std::string::npos);

  const std::string ts = std::to_string(static_cast<std::uint64_t>(std::time(nullptr)));
  const std::string nonce = "n1";
  const std::string canonical = std::string("POST\n/api/v1/withdrawals\n") + ts + "\n" + nonce + "\n" + sha256_hex_text(body);
  const auto sig = hmac_sha256_hex(cfg.partner_api_secret, canonical);
  ASSERT_TRUE(sig.has_value());
  const std::vector<std::pair<std::string, std::string>> headers{
      {"Idempotency-Key", "idem-1"},
      {"X-Finalis-Api-Key", cfg.partner_api_key},
      {"X-Finalis-Timestamp", ts},
      {"X-Finalis-Nonce", nonce},
      {"X-Finalis-Signature", *sig},
  };

  const auto created = handle_request(cfg, make_http_request("POST", "/api/v1/withdrawals", headers, body));
  ASSERT_TRUE(created.status == 201 || created.status == 200 || created.status == 202);
  ASSERT_TRUE(created.body.find("\"client_withdrawal_id\":\"w1\"") != std::string::npos);
  ASSERT_TRUE(created.body.find("\"idempotency\":{") != std::string::npos);
  ASSERT_TRUE(created.body.find("\"status\":\"created\"") != std::string::npos);
  ASSERT_TRUE(created.body.find("\"request_hash\":\"" + sha256_hex_text(body) + "\"") != std::string::npos);
  ASSERT_TRUE(created.body.find("\"api_version\":\"v1\"") != std::string::npos);

  const std::string nonce2 = "n2";
  const std::string canonical2 = std::string("POST\n/api/v1/withdrawals\n") + ts + "\n" + nonce2 + "\n" + sha256_hex_text(body);
  const auto sig2 = hmac_sha256_hex(cfg.partner_api_secret, canonical2);
  ASSERT_TRUE(sig2.has_value());
  const std::vector<std::pair<std::string, std::string>> headers2{
      {"Idempotency-Key", "idem-1"},
      {"X-Finalis-Api-Key", cfg.partner_api_key},
      {"X-Finalis-Timestamp", ts},
      {"X-Finalis-Nonce", nonce2},
      {"X-Finalis-Signature", *sig2},
  };
  const auto replayed = handle_request(cfg, make_http_request("POST", "/api/v1/withdrawals", headers2, body));
  ASSERT_EQ(replayed.status, 200);
  ASSERT_TRUE(replayed.body.find("\"client_withdrawal_id\":\"w1\"") != std::string::npos);
  ASSERT_TRUE(replayed.body.find("\"status\":\"replayed\"") != std::string::npos);
  ASSERT_TRUE(replayed.body.find("\"request_hash\":\"" + sha256_hex_text(body) + "\"") != std::string::npos);
}

TEST(test_explorer_partner_auth_audit_log_records_failure_and_success) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"broadcast_tx\"") != std::string::npos) {
      return rpc_result(std::string("{\"ok\":true,\"accepted\":true,\"status\":\"accepted_for_relay\",\"finalized\":false,")
                        + "\"txid\":\"" + fx.txid + "\",\"message\":\"accepted_for_relay\",\"retryable\":false,\"retry_class\":\"none\"}");
    }
    return default_rpc_handler(fx, body);
  });
  Config cfg = test_config();
  cfg.partner_auth_required = true;
  cfg.partner_api_key = "partner-key-audit";
  cfg.partner_api_secret = "partner-secret-audit";
  const auto audit_path = unique_test_cache_path("finalis-partner-auth-audit");
  cfg.partner_auth_audit_log_path = audit_path.string();

  const std::string body =
      std::string("{\"client_withdrawal_id\":\"w-audit\",\"tx_hex\":\"") + finalis::hex_encode(fx.tx.serialize()) + "\"}";

  const auto missing_auth =
      handle_request(cfg, make_http_request("POST", "/api/v1/withdrawals", {{"Idempotency-Key", "idem-audit-1"}}, body));
  ASSERT_EQ(missing_auth.status, 401);
  ASSERT_TRUE(missing_auth.body.find("\"code\":\"auth_missing\"") != std::string::npos);

  const std::string ts = std::to_string(static_cast<std::uint64_t>(std::time(nullptr)));
  const std::string nonce = "audit-n1";
  const std::string canonical = std::string("POST\n/api/v1/withdrawals\n") + ts + "\n" + nonce + "\n" + sha256_hex_text(body);
  const auto sig = hmac_sha256_hex(cfg.partner_api_secret, canonical);
  ASSERT_TRUE(sig.has_value());
  const std::vector<std::pair<std::string, std::string>> headers{
      {"Idempotency-Key", "idem-audit-1"},
      {"X-Finalis-Api-Key", cfg.partner_api_key},
      {"X-Finalis-Timestamp", ts},
      {"X-Finalis-Nonce", nonce},
      {"X-Finalis-Signature", *sig},
  };
  const auto ok = handle_request(cfg, make_http_request("POST", "/api/v1/withdrawals", headers, body));
  ASSERT_TRUE(ok.status == 200 || ok.status == 201 || ok.status == 202);

  const auto log_text = read_file_text(audit_path);
  ASSERT_TRUE(!log_text.empty());
  ASSERT_TRUE(log_text.find("\"event\":\"partner_auth\"") != std::string::npos);
  ASSERT_TRUE(log_text.find("\"code\":\"auth_missing\"") != std::string::npos);
  ASSERT_TRUE(log_text.find("\"success\":false") != std::string::npos);
  ASSERT_TRUE(log_text.find("\"code\":\"ok\"") != std::string::npos);
  ASSERT_TRUE(log_text.find("\"success\":true") != std::string::npos);
  ASSERT_TRUE(log_text.find("\"path\":\"/api/v1/withdrawals\"") != std::string::npos);
  ASSERT_TRUE(log_text.find("\"method\":\"POST\"") != std::string::npos);

  std::error_code ec;
  std::filesystem::remove(audit_path, ec);
}

TEST(test_explorer_partner_auth_audit_read_api_contract) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"broadcast_tx\"") != std::string::npos) {
      return rpc_result(std::string("{\"ok\":true,\"accepted\":true,\"status\":\"accepted_for_relay\",\"finalized\":false,")
                        + "\"txid\":\"" + fx.txid + "\",\"message\":\"accepted_for_relay\",\"retryable\":false,\"retry_class\":\"none\"}");
    }
    return default_rpc_handler(fx, body);
  });
  Config cfg = test_config();
  cfg.partner_auth_required = true;
  cfg.partner_api_key = "partner-key-audit-api";
  cfg.partner_api_secret = "partner-secret-audit-api";
  const auto audit_path = unique_test_cache_path("finalis-partner-auth-audit-api");
  cfg.partner_auth_audit_log_path = audit_path.string();

  const std::string body =
      std::string("{\"client_withdrawal_id\":\"w-audit-api\",\"tx_hex\":\"") + finalis::hex_encode(fx.tx.serialize()) + "\"}";
  const std::string ts = std::to_string(static_cast<std::uint64_t>(std::time(nullptr)));

  const std::vector<std::pair<std::string, std::string>> bad_headers{
      {"Idempotency-Key", "idem-audit-api-1"},
      {"X-Finalis-Api-Key", cfg.partner_api_key},
      {"X-Finalis-Timestamp", ts},
      {"X-Finalis-Nonce", "audit-api-n1"},
      {"X-Finalis-Signature", "00"},
  };
  const auto denied = handle_request(cfg, make_http_request("POST", "/api/v1/withdrawals", bad_headers, body));
  ASSERT_EQ(denied.status, 403);
  ASSERT_TRUE(denied.body.find("\"code\":\"auth_bad_signature\"") != std::string::npos);

  const std::string canonical_ok =
      std::string("POST\n/api/v1/withdrawals\n") + ts + "\naudit-api-n2\n" + sha256_hex_text(body);
  const auto sig_ok = hmac_sha256_hex(cfg.partner_api_secret, canonical_ok);
  ASSERT_TRUE(sig_ok.has_value());
  const std::vector<std::pair<std::string, std::string>> ok_headers{
      {"Idempotency-Key", "idem-audit-api-1"},
      {"X-Finalis-Api-Key", cfg.partner_api_key},
      {"X-Finalis-Timestamp", ts},
      {"X-Finalis-Nonce", "audit-api-n2"},
      {"X-Finalis-Signature", *sig_ok},
  };
  const auto accepted = handle_request(cfg, make_http_request("POST", "/api/v1/withdrawals", ok_headers, body));
  ASSERT_TRUE(accepted.status == 200 || accepted.status == 201 || accepted.status == 202);

  const std::string canonical_audit =
      std::string("GET\n/api/v1/audit/auth\n") + ts + "\naudit-api-n3\n" + sha256_hex_text("");
  const auto sig_audit = hmac_sha256_hex(cfg.partner_api_secret, canonical_audit);
  ASSERT_TRUE(sig_audit.has_value());
  const std::vector<std::pair<std::string, std::string>> audit_headers{
      {"X-Finalis-Api-Key", cfg.partner_api_key},
      {"X-Finalis-Timestamp", ts},
      {"X-Finalis-Nonce", "audit-api-n3"},
      {"X-Finalis-Signature", *sig_audit},
  };
  const auto audit_denied_only = handle_request(cfg, make_http_request("GET", "/api/v1/audit/auth?limit=10", audit_headers));
  ASSERT_EQ(audit_denied_only.status, 200);
  ASSERT_TRUE(audit_denied_only.body.find("\"api_version\":\"v1\"") != std::string::npos);
  ASSERT_TRUE(audit_denied_only.body.find("\"code\":\"auth_bad_signature\"") != std::string::npos);
  ASSERT_TRUE(audit_denied_only.body.find("\"code\":\"ok\"") == std::string::npos);

  const std::string canonical_audit_all =
      std::string("GET\n/api/v1/audit/auth\n") + ts + "\naudit-api-n4\n" + sha256_hex_text("");
  const auto sig_audit_all = hmac_sha256_hex(cfg.partner_api_secret, canonical_audit_all);
  ASSERT_TRUE(sig_audit_all.has_value());
  const std::vector<std::pair<std::string, std::string>> audit_headers_all{
      {"X-Finalis-Api-Key", cfg.partner_api_key},
      {"X-Finalis-Timestamp", ts},
      {"X-Finalis-Nonce", "audit-api-n4"},
      {"X-Finalis-Signature", *sig_audit_all},
  };
  const auto audit_with_success =
      handle_request(cfg, make_http_request("GET", "/api/v1/audit/auth?limit=10&include_success=1", audit_headers_all));
  ASSERT_EQ(audit_with_success.status, 200);
  ASSERT_TRUE(audit_with_success.body.find("\"code\":\"ok\"") != std::string::npos);

  const std::string canonical_bad_limit =
      std::string("GET\n/api/v1/audit/auth\n") + ts + "\naudit-api-n5\n" + sha256_hex_text("");
  const auto sig_bad_limit = hmac_sha256_hex(cfg.partner_api_secret, canonical_bad_limit);
  ASSERT_TRUE(sig_bad_limit.has_value());
  const std::vector<std::pair<std::string, std::string>> bad_limit_headers{
      {"X-Finalis-Api-Key", cfg.partner_api_key},
      {"X-Finalis-Timestamp", ts},
      {"X-Finalis-Nonce", "audit-api-n5"},
      {"X-Finalis-Signature", *sig_bad_limit},
  };
  const auto bad_limit =
      handle_request(cfg, make_http_request("GET", "/api/v1/audit/auth?limit=oops", bad_limit_headers));
  ASSERT_EQ(bad_limit.status, 400);
  ASSERT_TRUE(bad_limit.body.find("\"code\":\"invalid_limit\"") != std::string::npos);

  std::error_code ec;
  std::filesystem::remove(audit_path, ec);
}

TEST(test_explorer_partner_idempotency_conflict_and_ttl_reuse_contract) {
  ExplorerFixture fx;
  int broadcast_calls = 0;
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"broadcast_tx\"") != std::string::npos) {
      ++broadcast_calls;
      return rpc_result(std::string("{\"ok\":true,\"accepted\":true,\"status\":\"accepted_for_relay\",\"finalized\":false,")
                        + "\"txid\":\"" + fx.txid + "\",\"message\":\"accepted_for_relay\",\"retryable\":false,\"retry_class\":\"none\"}");
    }
    return default_rpc_handler(fx, body);
  });

  Config cfg = test_config();
  cfg.partner_auth_required = true;
  cfg.partner_api_key = "partner-key";
  cfg.partner_api_secret = "partner-secret";
  cfg.partner_idempotency_ttl_seconds = 1;
  const auto cache_path = unique_test_cache_path("finalis-idem-ttl-cache");
  cfg.cache_path = cache_path.string();

  const std::string body_a =
      std::string("{\"client_withdrawal_id\":\"idem-a\",\"tx_hex\":\"") + finalis::hex_encode(fx.tx.serialize()) + "\"}";
  Tx tx_b = fx.tx;
  tx_b.outputs[0].value += 1234;
  const std::string body_b =
      std::string("{\"client_withdrawal_id\":\"idem-b\",\"tx_hex\":\"") + finalis::hex_encode(tx_b.serialize()) + "\"}";

  const auto first = handle_request(cfg, make_signed_partner_request(cfg, "POST", "/api/v1/withdrawals", {{"Idempotency-Key", "idem-ttl-1"}}, body_a));
  ASSERT_TRUE(first.status == 200 || first.status == 201 || first.status == 202);
  ASSERT_TRUE(first.body.find("\"status\":\"created\"") != std::string::npos);
  ASSERT_EQ(broadcast_calls, 1);

  const auto conflict = handle_request(cfg, make_signed_partner_request(cfg, "POST", "/api/v1/withdrawals", {{"Idempotency-Key", "idem-ttl-1"}}, body_b));
  ASSERT_EQ(conflict.status, 409);
  ASSERT_TRUE(conflict.body.find("\"idempotency_conflict\"") != std::string::npos);
  ASSERT_EQ(broadcast_calls, 1);

  std::this_thread::sleep_for(std::chrono::milliseconds(1200));
  clear_runtime_caches();
  load_persisted_explorer_snapshot(cfg);

  const auto reused = handle_request(cfg, make_signed_partner_request(cfg, "POST", "/api/v1/withdrawals", {{"Idempotency-Key", "idem-ttl-1"}}, body_b));
  ASSERT_TRUE(reused.status == 200 || reused.status == 201 || reused.status == 202);
  ASSERT_TRUE(reused.body.find("\"status\":\"created\"") != std::string::npos);
  ASSERT_TRUE(reused.body.find("\"request_hash\":\"" + sha256_hex_text(body_b) + "\"") != std::string::npos);
  ASSERT_EQ(broadcast_calls, 2);

  std::error_code ec;
  std::filesystem::remove(cache_path, ec);
}

TEST(test_explorer_partner_writes_disabled_without_auth) {
  ExplorerFixture fx;
  int broadcast_calls = 0;
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"broadcast_tx\"") != std::string::npos) ++broadcast_calls;
    return default_rpc_handler(fx, body);
  });
  Config cfg = test_config();
  cfg.partner_auth_required = false;

  const std::string body = std::string("{\"client_withdrawal_id\":\"w-anon\",\"tx_hex\":\"") + finalis::hex_encode(fx.tx.serialize()) + "\"}";
  const auto withdrawal = handle_request(cfg, make_http_request("POST", "/api/v1/withdrawals", {{"Idempotency-Key", "anon-1"}}, body));
  ASSERT_EQ(withdrawal.status, 403);
  ASSERT_TRUE(withdrawal.body.find("\"code\":\"partner_api_disabled\"") != std::string::npos);
  ASSERT_EQ(broadcast_calls, 0);

  const auto dlq = handle_request(cfg, make_http_get("/api/v1/webhooks/dlq"));
  ASSERT_EQ(dlq.status, 403);
  const auto replay = handle_request(cfg, make_http_request("POST", "/api/v1/webhooks/dlq/replay", {}, "{\"sequence\":1}"));
  ASSERT_EQ(replay.status, 403);

  const auto status = handle_request(cfg, make_http_get("/api/v1/status"));
  ASSERT_EQ(status.status, 200);
  const auto recent = handle_request(cfg, make_http_get("/api/v1/recent-tx"));
  ASSERT_EQ(recent.status, 200);
}

TEST(test_explorer_partner_events_finalized_feed_contract) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"broadcast_tx\"") != std::string::npos) {
      return rpc_result(std::string("{\"ok\":true,\"accepted\":true,\"status\":\"accepted_for_relay\",\"finalized\":false,")
                        + "\"txid\":\"" + fx.txid + "\",\"message\":\"accepted_for_relay\",\"retryable\":false,\"retry_class\":\"none\"}");
    }
    return default_rpc_handler(fx, body);
  });
  Config cfg = test_config();
  cfg.partner_auth_required = true;
  cfg.partner_api_key = "partner-key";
  cfg.partner_api_secret = "partner-secret";

  const std::string body = std::string("{\"client_withdrawal_id\":\"w2\",\"tx_hex\":\"") + finalis::hex_encode(fx.tx.serialize()) + "\"}";
  const auto created = handle_request(cfg, make_signed_partner_request(cfg, "POST", "/api/v1/withdrawals", {{"Idempotency-Key", "idem-2"}}, body));
  ASSERT_TRUE(created.status == 201 || created.status == 200 || created.status == 202);

  const auto fetched = handle_request(cfg, make_signed_partner_request(cfg, "GET", "/api/v1/withdrawals/w2"));
  ASSERT_EQ(fetched.status, 200);
  ASSERT_TRUE(fetched.body.find("\"state\":\"finalized\"") != std::string::npos);

  const auto events = handle_request(cfg, make_signed_partner_request(cfg, "GET", "/api/v1/events/finalized?from_sequence=1"));
  ASSERT_EQ(events.status, 200);
  ASSERT_TRUE(events.body.find("\"items\":[") != std::string::npos);
  ASSERT_TRUE(events.body.find("\"state\":\"finalized\"") != std::string::npos);
  ASSERT_TRUE(events.body.find("\"api_version\":\"v1\"") != std::string::npos);
}

TEST(test_explorer_partner_registry_supports_next_secret_rotation) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"broadcast_tx\"") != std::string::npos) {
      return rpc_result(std::string("{\"ok\":true,\"accepted\":true,\"status\":\"accepted_for_relay\",\"finalized\":false,")
                        + "\"txid\":\"" + fx.txid + "\",\"message\":\"accepted_for_relay\",\"retryable\":false,\"retry_class\":\"none\"}");
    }
    return default_rpc_handler(fx, body);
  });
  Config cfg = test_config();
  cfg.partner_auth_required = true;

  const auto registry_path = unique_test_cache_path("finalis-partner-registry");
  {
    std::ofstream out(registry_path);
    out << "{"
           "\"partners\":[{"
           "\"partner_id\":\"p1\","
           "\"api_key\":\"k1\","
           "\"active_secret\":\"old-secret\","
           "\"next_secret\":\"new-secret\","
           "\"enabled\":true"
           "}]"
           "}";
  }
  cfg.partner_registry_path = registry_path.string();
  std::string reg_err;
  ASSERT_TRUE(load_partner_registry(cfg, &reg_err));

  const std::string body = std::string("{\"client_withdrawal_id\":\"r1\",\"tx_hex\":\"") + finalis::hex_encode(fx.tx.serialize()) + "\"}";
  const std::string ts = std::to_string(static_cast<std::uint64_t>(std::time(nullptr)));
  const std::string nonce = "rot-n1";
  const std::string canonical = std::string("POST\n/api/v1/withdrawals\n") + ts + "\n" + nonce + "\n" + sha256_hex_text(body);
  const auto sig = hmac_sha256_hex("new-secret", canonical);
  ASSERT_TRUE(sig.has_value());
  const std::vector<std::pair<std::string, std::string>> headers{
      {"Idempotency-Key", "rid-1"},
      {"X-Finalis-Api-Key", "k1"},
      {"X-Finalis-Timestamp", ts},
      {"X-Finalis-Nonce", nonce},
      {"X-Finalis-Signature", *sig},
  };
  const auto resp = handle_request(cfg, make_http_request("POST", "/api/v1/withdrawals", headers, body));
  ASSERT_TRUE(resp.status == 200 || resp.status == 201 || resp.status == 202);
  ASSERT_TRUE(resp.body.find("\"partner_id\":\"p1\"") != std::string::npos);

  std::error_code ec;
  std::filesystem::remove(registry_path, ec);
}

TEST(test_explorer_partner_webhook_retries_until_success) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"broadcast_tx\"") != std::string::npos) {
      return rpc_result(std::string("{\"ok\":true,\"accepted\":true,\"status\":\"accepted_for_relay\",\"finalized\":false,")
                        + "\"txid\":\"" + fx.txid + "\",\"message\":\"accepted_for_relay\",\"retryable\":false,\"retry_class\":\"none\"}");
    }
    return default_rpc_handler(fx, body);
  });
  Config cfg = test_config();
  cfg.partner_auth_required = true;
  cfg.partner_webhook_max_attempts = 3;
  cfg.partner_webhook_initial_backoff_ms = 10;
  cfg.partner_webhook_max_backoff_ms = 20;

  const auto registry_path = unique_test_cache_path("finalis-partner-webhook-registry");
  {
    std::ofstream out(registry_path);
    out << "{"
           "\"partners\":[{"
           "\"partner_id\":\"pwh\","
           "\"api_key\":\"kwh\","
           "\"active_secret\":\"awh\","
           "\"webhook_url\":\"http://webhook.invalid/partner\","
           "\"webhook_secret\":\"whsec\","
           "\"enabled\":true"
           "}]"
           "}";
  }
  cfg.partner_registry_path = registry_path.string();
  std::string reg_err;
  ASSERT_TRUE(load_partner_registry(cfg, &reg_err));

  std::atomic<int> webhook_calls{0};
  const auto prev_post = g_partner_webhook_post_json;
  g_partner_webhook_post_json = [&](const std::string&, const std::string&, std::string*) -> std::optional<std::string> {
    if (++webhook_calls == 1) return std::nullopt;
    return std::optional<std::string>("{}");
  };

  g_partner_webhook_stop.store(false);
  std::thread worker([cfg]() { partner_webhook_worker(cfg); });

  const std::string body = std::string("{\"client_withdrawal_id\":\"whr1\",\"tx_hex\":\"") + finalis::hex_encode(fx.tx.serialize()) + "\"}";
  const std::string ts = std::to_string(static_cast<std::uint64_t>(std::time(nullptr)));
  const std::string nonce = "wh-n1";
  const std::string canonical = std::string("POST\n/api/v1/withdrawals\n") + ts + "\n" + nonce + "\n" + sha256_hex_text(body);
  const auto sig = hmac_sha256_hex("awh", canonical);
  ASSERT_TRUE(sig.has_value());
  const std::vector<std::pair<std::string, std::string>> headers{
      {"Idempotency-Key", "wh-idem-1"},
      {"X-Finalis-Api-Key", "kwh"},
      {"X-Finalis-Timestamp", ts},
      {"X-Finalis-Nonce", nonce},
      {"X-Finalis-Signature", *sig},
  };
  const auto created = handle_request(cfg, make_http_request("POST", "/api/v1/withdrawals", headers, body));
  ASSERT_TRUE(created.status == 200 || created.status == 201 || created.status == 202);

  const std::string nonce2 = "wh-n2";
  const std::string canonical2 = std::string("GET\n/api/v1/withdrawals/whr1\n") + ts + "\n" + nonce2 + "\n" + sha256_hex_text("");
  const auto sig2 = hmac_sha256_hex("awh", canonical2);
  ASSERT_TRUE(sig2.has_value());
  const auto get_req = make_http_request(
      "GET", "/api/v1/withdrawals/whr1",
      {{"X-Finalis-Api-Key", "kwh"}, {"X-Finalis-Timestamp", ts}, {"X-Finalis-Nonce", nonce2}, {"X-Finalis-Signature", *sig2}}, "");
  const auto finalized = handle_request(cfg, get_req);
  ASSERT_EQ(finalized.status, 200);
  ASSERT_TRUE(finalized.body.find("\"state\":\"finalized\"") != std::string::npos);

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
  while (webhook_calls < 2 && std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  ASSERT_TRUE(webhook_calls >= 2);

  g_partner_webhook_stop.store(true);
  g_partner_webhook_cv.notify_all();
  worker.join();
  g_partner_webhook_post_json = prev_post;

  std::error_code ec;
  std::filesystem::remove(registry_path, ec);
}

TEST(test_explorer_partner_scope_mtls_and_allowlist_enforced) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"broadcast_tx\"") != std::string::npos) {
      return rpc_result(std::string("{\"ok\":true,\"accepted\":true,\"status\":\"accepted_for_relay\",\"finalized\":false,")
                        + "\"txid\":\"" + fx.txid + "\",\"message\":\"accepted_for_relay\",\"retryable\":false,\"retry_class\":\"none\"}");
    }
    return default_rpc_handler(fx, body);
  });

  Config cfg = test_config();
  cfg.partner_auth_required = true;
  cfg.partner_mtls_required = true;
  cfg.partner_allowed_ipv4_cidrs_raw = {"10.0.0.0/8"};
  cfg.trusted_proxies = *finalis::net::parse_ipv4_cidr_list("127.0.0.1/32");
  const auto registry_path = unique_test_cache_path("finalis-partner-scope-registry");
  {
    std::ofstream out(registry_path);
    out << "{"
           "\"partners\":[{"
           "\"partner_id\":\"psc\","
           "\"api_key\":\"ksc\","
           "\"active_secret\":\"ssc\","
           "\"scopes\":[\"read\"],"
           "\"enabled\":true"
           "}]"
           "}";
  }
  cfg.partner_registry_path = registry_path.string();
  std::string reg_err;
  ASSERT_TRUE(load_partner_registry(cfg, &reg_err));

  const std::string body = std::string("{\"client_withdrawal_id\":\"w-scope-1\",\"tx_hex\":\"") + finalis::hex_encode(fx.tx.serialize()) + "\"}";
  const std::string ts = std::to_string(static_cast<std::uint64_t>(std::time(nullptr)));
  const std::string nonce = "scope-n1";
  const std::string canonical = std::string("POST\n/api/v1/withdrawals\n") + ts + "\n" + nonce + "\n" + sha256_hex_text(body);
  const auto sig = hmac_sha256_hex("ssc", canonical);
  ASSERT_TRUE(sig.has_value());
  const auto missing_mtls = handle_request(
      cfg, make_http_request("POST", "/api/v1/withdrawals",
                             {{"Idempotency-Key", "idem-scope-1"},
                              {"X-Finalis-Api-Key", "ksc"},
                              {"X-Finalis-Timestamp", ts},
                              {"X-Finalis-Nonce", nonce},
                              {"X-Finalis-Signature", *sig}},
                             body));
  ASSERT_EQ(missing_mtls.status, 401);
  ASSERT_TRUE(missing_mtls.body.find("\"auth_mtls_required\"") != std::string::npos);

  const auto sig2 = hmac_sha256_hex("ssc", std::string("POST\n/api/v1/withdrawals\n") + ts + "\nscope-n2\n" + sha256_hex_text(body));
  ASSERT_TRUE(sig2.has_value());
  const auto ip_forbidden = handle_request(
      cfg, make_http_request("POST", "/api/v1/withdrawals",
                             {{"Idempotency-Key", "idem-scope-1"},
                              {"X-Finalis-Api-Key", "ksc"},
                              {"X-Finalis-Timestamp", ts},
                              {"X-Finalis-Nonce", "scope-n2"},
                              {"X-Finalis-Signature", *sig2},
                              {"X-Finalis-Mtls-Verified", "true"}},
                             body));
  ASSERT_EQ(ip_forbidden.status, 403);
  ASSERT_TRUE(ip_forbidden.body.find("\"auth_ip_forbidden\"") != std::string::npos);

  // A client that is not the proxy cannot vouch for its own certificate.
  const auto sig3 = hmac_sha256_hex("ssc", std::string("POST\n/api/v1/withdrawals\n") + ts + "\nscope-n3\n" + sha256_hex_text(body));
  ASSERT_TRUE(sig3.has_value());
  const auto forged_mtls = handle_request(
      cfg,
      make_http_request("POST", "/api/v1/withdrawals",
                        {{"Idempotency-Key", "idem-scope-1"},
                         {"X-Finalis-Api-Key", "ksc"},
                         {"X-Finalis-Timestamp", ts},
                         {"X-Finalis-Nonce", "scope-n3"},
                         {"X-Finalis-Signature", *sig3},
                         {"X-Finalis-Mtls-Verified", "true"},
                         {"X-Real-IP", "10.1.2.3"}},
                        body),
      "10.9.9.9");
  ASSERT_EQ(forged_mtls.status, 401);
  ASSERT_TRUE(forged_mtls.body.find("\"auth_mtls_required\"") != std::string::npos);

  // Through the proxy, the client it names is checked against the allowlist: 10.1.2.3 passes mTLS and
  // the IP check and is stopped only by its scope.
  const auto sig4 = hmac_sha256_hex("ssc", std::string("POST\n/api/v1/withdrawals\n") + ts + "\nscope-n4\n" + sha256_hex_text(body));
  ASSERT_TRUE(sig4.has_value());
  const auto via_proxy = handle_request(
      cfg,
      make_http_request("POST", "/api/v1/withdrawals",
                        {{"Idempotency-Key", "idem-scope-1"},
                         {"X-Finalis-Api-Key", "ksc"},
                         {"X-Finalis-Timestamp", ts},
                         {"X-Finalis-Nonce", "scope-n4"},
                         {"X-Finalis-Signature", *sig4},
                         {"X-Finalis-Mtls-Verified", "true"},
                         {"X-Real-IP", "10.1.2.3"}},
                        body),
      "127.0.0.1");
  ASSERT_EQ(via_proxy.status, 403);
  ASSERT_TRUE(via_proxy.body.find("\"auth_scope_denied\"") != std::string::npos);

  std::error_code ec;
  std::filesystem::remove(registry_path, ec);
}

TEST(test_explorer_anonymous_rate_limit_keys_on_proxy_reported_client) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  Config cfg = test_config();
  cfg.partner_rate_limit_per_minute = 2;
  cfg.trusted_proxies = *finalis::net::parse_ipv4_cidr_list("127.0.0.1/32");
  auto get_from = [&](const std::string& peer, const std::string& real_ip) {
    return handle_request(cfg, make_http_request("GET", "/api/v1/committee", {{"X-Real-IP", real_ip}}, ""), peer).status;
  };

  // Every client behind the proxy shares 127.0.0.1, but each gets its own window.
  ASSERT_TRUE(get_from("127.0.0.1", "198.51.100.21") != 429);
  ASSERT_TRUE(get_from("127.0.0.1", "198.51.100.21") != 429);
  ASSERT_EQ(get_from("127.0.0.1", "198.51.100.21"), 429);
  ASSERT_TRUE(get_from("127.0.0.1", "198.51.100.22") != 429);

  // Rotating addresses inside one IPv6 /64 does not buy a fresh window.
  ASSERT_TRUE(get_from("127.0.0.1", "2001:db8:5:6::1") != 429);
  ASSERT_TRUE(get_from("127.0.0.1", "2001:db8:5:6::2") != 429);
  ASSERT_EQ(get_from("127.0.0.1", "2001:db8:5:6:ffff::3"), 429);

  // A direct client cannot escape its window by naming someone else.
  ASSERT_TRUE(get_from("192.0.2.31", "198.51.100.40") != 429);
  ASSERT_TRUE(get_from("192.0.2.31", "198.51.100.41") != 429);
  ASSERT_EQ(get_from("192.0.2.31", "198.51.100.42"), 429);
}

TEST(test_explorer_client_ip_header_selects_the_proxy_header) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  Config cfg = test_config();
  cfg.partner_rate_limit_per_minute = 1;
  cfg.trusted_proxies = *finalis::net::parse_ipv4_cidr_list("127.0.0.1/32");
  std::vector<char*> argv;
  std::vector<std::string> args = {"finalis-explorer", "--trusted-proxy", "127.0.0.1/32", "--client-ip-header", "CF-Connecting-IP"};
  for (auto& s : args) argv.push_back(s.data());
  const auto parsed = parse_args(static_cast<int>(argv.size()), argv.data());
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->client_ip_header, "cf-connecting-ip");
  cfg.client_ip_header = parsed->client_ip_header;
  args[4] = "bad header";
  argv.clear();
  for (auto& s : args) argv.push_back(s.data());
  ASSERT_TRUE(!parse_args(static_cast<int>(argv.size()), argv.data()).has_value());

  auto get = [&](const std::string& cf_ip, const std::string& real_ip) {
    return handle_request(cfg, make_http_request("GET", "/api/v1/committee", {{"CF-Connecting-IP", cf_ip}, {"X-Real-IP", real_ip}}, ""),
                          "127.0.0.1")
        .status;
  };
  // The window follows CF-Connecting-IP; a client rotating its own X-Real-IP gains nothing.
  ASSERT_TRUE(get("198.51.100.71", "10.0.0.1") != 429);
  ASSERT_EQ(get("198.51.100.71", "10.0.0.2"), 429);
  ASSERT_TRUE(get("198.51.100.72", "10.0.0.2") != 429);
}

TEST(test_explorer_connection_cap_exempts_trusted_proxy) {
  Config cfg = test_config();
  cfg.trusted_proxies = *finalis::net::parse_ipv4_cidr_list("127.0.0.1/32");
  const std::size_t before = g_active_clients.load();
  for (std::size_t i = 0; i < kMaxConcurrentClientsPerIp; ++i) ASSERT_TRUE(try_admit_client(cfg, "198.51.100.60"));
  ASSERT_TRUE(!try_admit_client(cfg, "198.51.100.60"));
  // The proxy carries many clients' connections; only the global cap applies to it.
  const std::size_t proxy_conns = kMaxConcurrentClientsPerIp * 3;
  for (std::size_t i = 0; i < proxy_conns; ++i) ASSERT_TRUE(try_admit_client(cfg, "127.0.0.1"));
  for (std::size_t i = 0; i < proxy_conns; ++i) release_client("127.0.0.1");
  for (std::size_t i = 0; i < kMaxConcurrentClientsPerIp; ++i) release_client("198.51.100.60");
  ASSERT_EQ(g_active_clients.load(), before);
  {
    std::lock_guard<std::mutex> lk(g_active_by_ip_mu);
    ASSERT_TRUE(g_active_by_ip.count("127.0.0.1") == 0 && g_active_by_ip.count("198.51.100.60") == 0);
  }
  // Without --trusted-proxy, loopback is just another client.
  Config plain = test_config();
  for (std::size_t i = 0; i < kMaxConcurrentClientsPerIp; ++i) ASSERT_TRUE(try_admit_client(plain, "127.0.0.1"));
  ASSERT_TRUE(!try_admit_client(plain, "127.0.0.1"));
  for (std::size_t i = 0; i < kMaxConcurrentClientsPerIp; ++i) release_client("127.0.0.1");
}

TEST(test_explorer_partner_scope_matrix_enforced) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"broadcast_tx\"") != std::string::npos) {
      return rpc_result(std::string("{\"ok\":true,\"accepted\":true,\"status\":\"accepted_for_relay\",\"finalized\":false,")
                        + "\"txid\":\"" + fx.txid + "\",\"message\":\"accepted_for_relay\",\"retryable\":false,\"retry_class\":\"none\"}");
    }
    return default_rpc_handler(fx, body);
  });

  Config cfg = test_config();
  cfg.partner_auth_required = true;
  const auto registry_path = unique_test_cache_path("finalis-partner-scope-matrix-registry");
  {
    std::ofstream out(registry_path);
    out << "{"
           "\"partners\":[{"
           "\"partner_id\":\"pr\","
           "\"api_key\":\"kr\","
           "\"active_secret\":\"sr\","
           "\"scopes\":[\"read\"],"
           "\"enabled\":true"
           "}]"
           "}";
  }
  cfg.partner_registry_path = registry_path.string();
  std::string reg_err;
  ASSERT_TRUE(load_partner_registry(cfg, &reg_err));

  const std::string ts = std::to_string(static_cast<std::uint64_t>(std::time(nullptr)));
  const auto sign = [&](const std::string& method, const std::string& path, const std::string& nonce, const std::string& req_body) {
    const std::string canonical = method + "\n" + path + "\n" + ts + "\n" + nonce + "\n" + sha256_hex_text(req_body);
    return hmac_sha256_hex("sr", canonical);
  };

  const auto sig_read = sign("GET", "/api/v1/tx/" + fx.txid, "scope-matrix-n1", "");
  ASSERT_TRUE(sig_read.has_value());
  const auto read_ok = handle_request(
      cfg, make_http_request("GET", "/api/v1/tx/" + fx.txid,
                             {{"X-Finalis-Api-Key", "kr"},
                              {"X-Finalis-Timestamp", ts},
                              {"X-Finalis-Nonce", "scope-matrix-n1"},
                              {"X-Finalis-Signature", *sig_read}},
                             ""));
  ASSERT_EQ(read_ok.status, 200);

  const auto sig_events = sign("GET", "/api/v1/events/finalized", "scope-matrix-n2", "");
  ASSERT_TRUE(sig_events.has_value());
  const auto events_denied = handle_request(
      cfg, make_http_request("GET", "/api/v1/events/finalized?from_sequence=1",
                             {{"X-Finalis-Api-Key", "kr"},
                              {"X-Finalis-Timestamp", ts},
                              {"X-Finalis-Nonce", "scope-matrix-n2"},
                              {"X-Finalis-Signature", *sig_events}},
                             ""));
  ASSERT_EQ(events_denied.status, 403);
  ASSERT_TRUE(events_denied.body.find("\"auth_scope_denied\"") != std::string::npos);

  const auto sig_dlq = sign("GET", "/api/v1/webhooks/dlq", "scope-matrix-n3", "");
  ASSERT_TRUE(sig_dlq.has_value());
  const auto dlq_denied = handle_request(
      cfg, make_http_request("GET", "/api/v1/webhooks/dlq",
                             {{"X-Finalis-Api-Key", "kr"},
                              {"X-Finalis-Timestamp", ts},
                              {"X-Finalis-Nonce", "scope-matrix-n3"},
                              {"X-Finalis-Signature", *sig_dlq}},
                             ""));
  ASSERT_EQ(dlq_denied.status, 403);
  ASSERT_TRUE(dlq_denied.body.find("\"auth_scope_denied\"") != std::string::npos);

  const std::string withdrawal_body =
      std::string("{\"client_withdrawal_id\":\"w-scope-matrix-1\",\"tx_hex\":\"") + finalis::hex_encode(fx.tx.serialize()) + "\"}";
  const auto sig_withdraw = sign("POST", "/api/v1/withdrawals", "scope-matrix-n4", withdrawal_body);
  ASSERT_TRUE(sig_withdraw.has_value());
  const auto withdraw_denied = handle_request(
      cfg, make_http_request("POST", "/api/v1/withdrawals",
                             {{"Idempotency-Key", "idem-scope-matrix-1"},
                              {"X-Finalis-Api-Key", "kr"},
                              {"X-Finalis-Timestamp", ts},
                              {"X-Finalis-Nonce", "scope-matrix-n4"},
                              {"X-Finalis-Signature", *sig_withdraw}},
                             withdrawal_body));
  ASSERT_EQ(withdraw_denied.status, 403);
  ASSERT_TRUE(withdraw_denied.body.find("\"auth_scope_denied\"") != std::string::npos);

  std::error_code ec;
  std::filesystem::remove(registry_path, ec);
}

TEST(test_explorer_partner_allowlist_validation_rejects_invalid_cidrs) {
  Config cfg = test_config();
  cfg.partner_auth_required = true;
  cfg.partner_allowed_ipv4_cidrs_raw = {"not-a-cidr"};
  std::string err;
  ASSERT_TRUE(!load_partner_registry(cfg, &err));
  ASSERT_TRUE(err.find("global allowlist invalid IPv4 CIDR") != std::string::npos);

  cfg.partner_allowed_ipv4_cidrs_raw.clear();
  const auto registry_path = unique_test_cache_path("finalis-partner-invalid-cidr-registry");
  {
    std::ofstream out(registry_path);
    out << "{"
           "\"partners\":[{"
           "\"partner_id\":\"pbadcidr\","
           "\"api_key\":\"kbadcidr\","
           "\"active_secret\":\"sbadcidr\","
           "\"allowed_ipv4_cidrs\":[\"10.0.0.0/8\",\"bogus-cidr\"],"
           "\"enabled\":true"
           "}]"
           "}";
  }
  cfg.partner_registry_path = registry_path.string();
  err.clear();
  ASSERT_TRUE(!load_partner_registry(cfg, &err));
  ASSERT_TRUE(err.find("partner pbadcidr allowlist invalid IPv4 CIDR") != std::string::npos);

  std::error_code ec;
  std::filesystem::remove(registry_path, ec);
}

TEST(test_explorer_partner_webhook_dlq_and_replay_contract) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"broadcast_tx\"") != std::string::npos) {
      return rpc_result(std::string("{\"ok\":true,\"accepted\":true,\"status\":\"accepted_for_relay\",\"finalized\":false,")
                        + "\"txid\":\"" + fx.txid + "\",\"message\":\"accepted_for_relay\",\"retryable\":false,\"retry_class\":\"none\"}");
    }
    return default_rpc_handler(fx, body);
  });

  Config cfg = test_config();
  cfg.partner_auth_required = true;
  cfg.partner_webhook_max_attempts = 1;
  cfg.partner_webhook_initial_backoff_ms = 10;
  cfg.partner_webhook_max_backoff_ms = 20;

  const auto registry_path = unique_test_cache_path("finalis-partner-dlq-registry");
  {
    std::ofstream out(registry_path);
    out << "{"
           "\"partners\":[{"
           "\"partner_id\":\"pdlq\","
           "\"api_key\":\"kdlq\","
           "\"active_secret\":\"sdlq\","
           "\"scopes\":[\"read\",\"withdraw_submit\",\"events_read\",\"webhook_manage\"],"
           "\"webhook_url\":\"http://webhook.invalid/dlq\","
           "\"webhook_secret\":\"whdlq\","
           "\"enabled\":true"
           "}]"
           "}";
  }
  cfg.partner_registry_path = registry_path.string();
  std::string reg_err;
  ASSERT_TRUE(load_partner_registry(cfg, &reg_err));

  const auto prev_post = g_partner_webhook_post_json;
  g_partner_webhook_post_json = [&](const std::string&, const std::string&, std::string* err) -> std::optional<std::string> {
    if (err) *err = "forced_failure";
    return std::nullopt;
  };

  g_partner_webhook_stop.store(false);
  std::thread worker([cfg]() { partner_webhook_worker(cfg); });

  const std::string body = std::string("{\"client_withdrawal_id\":\"w-dlq-1\",\"tx_hex\":\"") + finalis::hex_encode(fx.tx.serialize()) + "\"}";
  const std::string ts = std::to_string(static_cast<std::uint64_t>(std::time(nullptr)));
  const auto sign = [&](const std::string& method, const std::string& path, const std::string& nonce, const std::string& req_body) {
    const std::string canonical = method + "\n" + path + "\n" + ts + "\n" + nonce + "\n" + sha256_hex_text(req_body);
    return hmac_sha256_hex("sdlq", canonical);
  };

  const auto sig_create = sign("POST", "/api/v1/withdrawals", "dlq-n1", body);
  ASSERT_TRUE(sig_create.has_value());
  const auto created = handle_request(
      cfg, make_http_request("POST", "/api/v1/withdrawals",
                             {{"Idempotency-Key", "idem-dlq-1"},
                              {"X-Finalis-Api-Key", "kdlq"},
                              {"X-Finalis-Timestamp", ts},
                              {"X-Finalis-Nonce", "dlq-n1"},
                              {"X-Finalis-Signature", *sig_create}},
                             body));
  ASSERT_TRUE(created.status == 200 || created.status == 201 || created.status == 202);

  const auto sig_get = sign("GET", "/api/v1/withdrawals/w-dlq-1", "dlq-n2", "");
  ASSERT_TRUE(sig_get.has_value());
  const auto finalized = handle_request(
      cfg, make_http_request("GET", "/api/v1/withdrawals/w-dlq-1",
                             {{"X-Finalis-Api-Key", "kdlq"},
                              {"X-Finalis-Timestamp", ts},
                              {"X-Finalis-Nonce", "dlq-n2"},
                              {"X-Finalis-Signature", *sig_get}},
                             ""));
  ASSERT_EQ(finalized.status, 200);
  ASSERT_TRUE(finalized.body.find("\"state\":\"finalized\"") != std::string::npos);

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
  while (std::chrono::steady_clock::now() < deadline) {
    {
      std::lock_guard<std::mutex> guard(g_partner_mu);
      if (!g_partner_webhook_dlq.empty()) break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }

  const auto sig_dlq = sign("GET", "/api/v1/webhooks/dlq", "dlq-n3", "");
  ASSERT_TRUE(sig_dlq.has_value());
  const auto dlq = handle_request(
      cfg, make_http_request("GET", "/api/v1/webhooks/dlq",
                             {{"X-Finalis-Api-Key", "kdlq"},
                              {"X-Finalis-Timestamp", ts},
                              {"X-Finalis-Nonce", "dlq-n3"},
                              {"X-Finalis-Signature", *sig_dlq}},
                             ""));
  ASSERT_EQ(dlq.status, 200);
  ASSERT_TRUE(dlq.body.find("\"sequence\":") != std::string::npos);

  const std::string replay_body = "{\"sequence\":2}";
  const auto sig_replay = sign("POST", "/api/v1/webhooks/dlq/replay", "dlq-n4", replay_body);
  ASSERT_TRUE(sig_replay.has_value());
  const auto replay = handle_request(
      cfg, make_http_request("POST", "/api/v1/webhooks/dlq/replay",
                             {{"X-Finalis-Api-Key", "kdlq"},
                              {"X-Finalis-Timestamp", ts},
                              {"X-Finalis-Nonce", "dlq-n4"},
                              {"X-Finalis-Signature", *sig_replay}},
                             replay_body));
  ASSERT_EQ(replay.status, 200);
  ASSERT_TRUE(replay.body.find("\"replayed\":true") != std::string::npos);

  g_partner_webhook_stop.store(true);
  g_partner_webhook_cv.notify_all();
  worker.join();
  g_partner_webhook_post_json = prev_post;

  std::error_code ec;
  std::filesystem::remove(registry_path, ec);
}

TEST(test_explorer_partner_state_persists_across_restart) {
  ExplorerFixture fx;
  int broadcast_calls = 0;
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"broadcast_tx\"") != std::string::npos) {
      ++broadcast_calls;
      return rpc_result(std::string("{\"ok\":true,\"accepted\":true,\"status\":\"accepted_for_relay\",\"finalized\":false,")
                        + "\"txid\":\"" + fx.txid + "\",\"message\":\"accepted_for_relay\",\"retryable\":false,\"retry_class\":\"none\"}");
    }
    return default_rpc_handler(fx, body);
  });

  Config cfg = test_config();
  cfg.partner_auth_required = true;
  const auto cache_path = unique_test_cache_path("finalis-partner-state-cache");
  const auto registry_path = unique_test_cache_path("finalis-partner-state-registry");
  cfg.cache_path = cache_path.string();
  cfg.partner_registry_path = registry_path.string();
  {
    std::ofstream out(registry_path);
    out << "{"
           "\"partners\":[{"
           "\"partner_id\":\"pdur\","
           "\"api_key\":\"kdur\","
           "\"active_secret\":\"sdur\","
           "\"webhook_url\":\"http://webhook.invalid/pdur\","
           "\"webhook_secret\":\"whdur\","
           "\"enabled\":true"
           "}]"
           "}";
  }
  std::string reg_err;
  ASSERT_TRUE(load_partner_registry(cfg, &reg_err));

  const std::string body = std::string("{\"client_withdrawal_id\":\"w-dur-1\",\"tx_hex\":\"") + finalis::hex_encode(fx.tx.serialize()) + "\"}";
  const std::string ts = std::to_string(static_cast<std::uint64_t>(std::time(nullptr)));
  const std::string nonce = "dur-n1";
  const std::string canonical = std::string("POST\n/api/v1/withdrawals\n") + ts + "\n" + nonce + "\n" + sha256_hex_text(body);
  const auto sig = hmac_sha256_hex("sdur", canonical);
  ASSERT_TRUE(sig.has_value());
  const auto created = handle_request(
      cfg, make_http_request("POST", "/api/v1/withdrawals",
                             {{"Idempotency-Key", "idem-dur-1"},
                              {"X-Finalis-Api-Key", "kdur"},
                              {"X-Finalis-Timestamp", ts},
                              {"X-Finalis-Nonce", nonce},
                              {"X-Finalis-Signature", *sig}},
                             body));
  ASSERT_TRUE(created.status == 200 || created.status == 201 || created.status == 202);
  ASSERT_EQ(broadcast_calls, 1);

  const std::string nonce2 = "dur-n2";
  const std::string canonical2 = std::string("GET\n/api/v1/withdrawals/w-dur-1\n") + ts + "\n" + nonce2 + "\n" + sha256_hex_text("");
  const auto sig2 = hmac_sha256_hex("sdur", canonical2);
  ASSERT_TRUE(sig2.has_value());
  const auto finalized = handle_request(
      cfg, make_http_request("GET", "/api/v1/withdrawals/w-dur-1",
                             {{"X-Finalis-Api-Key", "kdur"},
                              {"X-Finalis-Timestamp", ts},
                              {"X-Finalis-Nonce", nonce2},
                              {"X-Finalis-Signature", *sig2}},
                             ""));
  ASSERT_EQ(finalized.status, 200);
  ASSERT_TRUE(finalized.body.find("\"state\":\"finalized\"") != std::string::npos);

  clear_runtime_caches();
  ASSERT_TRUE(load_partner_registry(cfg, &reg_err));
  load_persisted_explorer_snapshot(cfg);

  const std::string ts3 = std::to_string(static_cast<std::uint64_t>(std::time(nullptr)));
  const std::string nonce3 = "dur-n3";
  const std::string canonical3 = std::string("POST\n/api/v1/withdrawals\n") + ts3 + "\n" + nonce3 + "\n" + sha256_hex_text(body);
  const auto sig3 = hmac_sha256_hex("sdur", canonical3);
  ASSERT_TRUE(sig3.has_value());
  const auto replay = handle_request(
      cfg, make_http_request("POST", "/api/v1/withdrawals",
                             {{"Idempotency-Key", "idem-dur-1"},
                              {"X-Finalis-Api-Key", "kdur"},
                              {"X-Finalis-Timestamp", ts3},
                              {"X-Finalis-Nonce", nonce3},
                              {"X-Finalis-Signature", *sig3}},
                             body));
  ASSERT_EQ(replay.status, 200);
  ASSERT_EQ(broadcast_calls, 1);
  ASSERT_TRUE(replay.body.find("\"state\":\"finalized\"") != std::string::npos);

  const std::string nonce4 = "dur-n4";
  const std::string canonical4 = std::string("GET\n/api/v1/events/finalized\n") + ts3 + "\n" + nonce4 + "\n" + sha256_hex_text("");
  const auto sig4 = hmac_sha256_hex("sdur", canonical4);
  ASSERT_TRUE(sig4.has_value());
  const auto events = handle_request(
      cfg, make_http_request("GET", "/api/v1/events/finalized?from_sequence=1",
                             {{"X-Finalis-Api-Key", "kdur"},
                              {"X-Finalis-Timestamp", ts3},
                              {"X-Finalis-Nonce", nonce4},
                              {"X-Finalis-Signature", *sig4}},
                             ""));
  ASSERT_EQ(events.status, 200);
  ASSERT_TRUE(events.body.find("\"object_id\":\"w-dur-1\"") != std::string::npos);
  ASSERT_TRUE(events.body.find("\"state\":\"finalized\"") != std::string::npos);

  {
    std::lock_guard<std::mutex> guard(g_partner_mu);
    ASSERT_TRUE(!g_partner_webhook_queue.empty());
    ASSERT_EQ(g_partner_webhook_queue.front().partner_id, "pdur");
  }

  std::error_code ec;
  std::filesystem::remove(cache_path, ec);
  std::filesystem::remove(registry_path, ec);
}

TEST(test_explorer_partner_state_gc_prunes_stale_entries_and_dedupes_queue) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"broadcast_tx\"") != std::string::npos) {
      return rpc_result(std::string("{\"ok\":true,\"accepted\":true,\"status\":\"accepted_for_relay\",\"finalized\":false,")
                        + "\"txid\":\"" + fx.txid + "\",\"message\":\"accepted_for_relay\",\"retryable\":false,\"retry_class\":\"none\"}");
    }
    return default_rpc_handler(fx, body);
  });

  Config cfg = test_config();
  cfg.partner_auth_required = true;
  cfg.partner_auth_max_skew_seconds = 1;
  cfg.partner_idempotency_ttl_seconds = 1;
  cfg.partner_events_ttl_seconds = 1;
  cfg.partner_webhook_queue_ttl_seconds = 1;
  const auto cache_path = unique_test_cache_path("finalis-partner-gc-cache");
  const auto registry_path = unique_test_cache_path("finalis-partner-gc-registry");
  cfg.cache_path = cache_path.string();
  cfg.partner_registry_path = registry_path.string();
  {
    std::ofstream out(registry_path);
    out << "{"
           "\"partners\":[{"
           "\"partner_id\":\"pgc\","
           "\"api_key\":\"kgc\","
           "\"active_secret\":\"sgc\","
           "\"webhook_url\":\"http://webhook.invalid/pgc\","
           "\"webhook_secret\":\"whgc\","
           "\"enabled\":true"
           "}]"
           "}";
  }
  std::string reg_err;
  ASSERT_TRUE(load_partner_registry(cfg, &reg_err));

  const std::string body = std::string("{\"client_withdrawal_id\":\"w-gc-1\",\"tx_hex\":\"") + finalis::hex_encode(fx.tx.serialize()) + "\"}";
  const std::string ts = std::to_string(static_cast<std::uint64_t>(std::time(nullptr)));
  const std::string nonce = "gc-n1";
  const std::string canonical = std::string("POST\n/api/v1/withdrawals\n") + ts + "\n" + nonce + "\n" + sha256_hex_text(body);
  const auto sig = hmac_sha256_hex("sgc", canonical);
  ASSERT_TRUE(sig.has_value());
  const auto created = handle_request(
      cfg, make_http_request("POST", "/api/v1/withdrawals",
                             {{"Idempotency-Key", "idem-gc-1"},
                              {"X-Finalis-Api-Key", "kgc"},
                              {"X-Finalis-Timestamp", ts},
                              {"X-Finalis-Nonce", nonce},
                              {"X-Finalis-Signature", *sig}},
                             body));
  ASSERT_TRUE(created.status == 200 || created.status == 201 || created.status == 202);

  const std::string nonce2 = "gc-n2";
  const std::string canonical2 = std::string("GET\n/api/v1/withdrawals/w-gc-1\n") + ts + "\n" + nonce2 + "\n" + sha256_hex_text("");
  const auto sig2 = hmac_sha256_hex("sgc", canonical2);
  ASSERT_TRUE(sig2.has_value());
  const auto finalized = handle_request(
      cfg, make_http_request("GET", "/api/v1/withdrawals/w-gc-1",
                             {{"X-Finalis-Api-Key", "kgc"},
                              {"X-Finalis-Timestamp", ts},
                              {"X-Finalis-Nonce", nonce2},
                              {"X-Finalis-Signature", *sig2}},
                             ""));
  ASSERT_EQ(finalized.status, 200);
  ASSERT_TRUE(finalized.body.find("\"state\":\"finalized\"") != std::string::npos);

  {
    std::lock_guard<std::mutex> guard(g_partner_mu);
    ASSERT_TRUE(!g_partner_events.empty());
    ASSERT_TRUE(!g_partner_webhook_queue.empty());
    const auto stale_ms = now_unix_ms() - 120000;
    for (auto& [_, ts_ms] : g_partner_idempotency_unix_ms) ts_ms = stale_ms;
    for (auto& evt : g_partner_events) evt.emitted_unix_ms = stale_ms;
    for (auto& q : g_partner_webhook_queue) {
      q.enqueued_unix_ms = stale_ms;
      q.next_attempt_unix_ms = stale_ms;
    }
    for (auto& [_, seen_sec] : g_seen_partner_nonce_unix_ms) seen_sec = (stale_ms / 1000) - 120;
    PartnerWebhookDelivery dup = g_partner_webhook_queue.front();
    dup.attempt += 1;
    g_partner_webhook_queue.push_back(dup);
  }

  persist_explorer_snapshot(cfg);

  {
    std::lock_guard<std::mutex> guard(g_partner_mu);
    ASSERT_TRUE(g_partner_idempotency_hash.empty());
    ASSERT_TRUE(g_partner_idempotency_client_id.empty());
    ASSERT_TRUE(g_partner_idempotency_unix_ms.empty());
    ASSERT_TRUE(g_partner_events.empty());
    ASSERT_TRUE(g_partner_webhook_queue.empty());
    ASSERT_TRUE(g_seen_partner_nonce_unix_ms.empty());
    ASSERT_TRUE(g_partner_next_sequence >= 1u);
  }

  std::error_code ec;
  std::filesystem::remove(cache_path, ec);
  std::filesystem::remove(registry_path, ec);
}

TEST(test_explorer_status_and_committee_surface_show_bounded_ticket_pow) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  const Config cfg = test_config();

  const auto status = handle_request(cfg, make_http_get("/api/status"));
  ASSERT_EQ(status.status, 200);
  ASSERT_TRUE(status.body.find("\"ticket_pow\"") != std::string::npos);
  ASSERT_TRUE(status.body.find("\"difficulty\":10") != std::string::npos);
  ASSERT_TRUE(status.body.find("\"operator_native\":") == std::string::npos);
  ASSERT_TRUE(status.body.find("\"economics_version\":") == std::string::npos);
  ASSERT_TRUE(status.body.find("\"adaptive_target_committee_size\":24") != std::string::npos);
  ASSERT_TRUE(status.body.find("\"qualified_depth\":26") != std::string::npos);
  ASSERT_TRUE(status.body.find("\"slack\":-1") != std::string::npos);
  ASSERT_TRUE(status.body.find("\"fallback_rate_bps\":2500") != std::string::npos);

  const auto committee = handle_request(cfg, make_http_get("/api/committee"));
  ASSERT_EQ(committee.status, 200);
  ASSERT_TRUE(committee.body.find("\"members\"") != std::string::npos);
  ASSERT_TRUE(committee.body.find("\"member_count\":1") != std::string::npos);
  ASSERT_TRUE(committee.body.find("\"resolved_operator_id\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"") !=
              std::string::npos);
  ASSERT_TRUE(committee.body.find("\"operator_id_source\":\"operator_id\"") != std::string::npos);
  ASSERT_TRUE(committee.body.find("\"base_weight\":100") != std::string::npos);
  ASSERT_TRUE(committee.body.find("\"ticket_bonus_bps\":1000") != std::string::npos);
  ASSERT_TRUE(committee.body.find("\"final_weight\":1010000") != std::string::npos);
  ASSERT_TRUE(committee.body.find("\"checkpoint_derivation_mode\":\"fallback\"") != std::string::npos);
  ASSERT_TRUE(committee.body.find("\"adaptive_min_eligible\":27") != std::string::npos);
  ASSERT_TRUE(committee.body.find("\"target_expand_streak\":3") != std::string::npos);

  const auto home = handle_request(cfg, make_http_get("/"));
  ASSERT_EQ(home.status, 200);
  ASSERT_TRUE(home.body.find("Operator View") != std::string::npos);
  ASSERT_TRUE(home.body.find("Operator-Native") == std::string::npos);
  ASSERT_TRUE(home.body.find("Open Committee View") != std::string::npos);
  ASSERT_TRUE(home.body.find("Protocol Reserve") != std::string::npos);
  ASSERT_TRUE(home.body.find("42.00000000 FLS") != std::string::npos);

  const auto committee_page = handle_request(cfg, make_http_get("/committee"));
  ASSERT_EQ(committee_page.status, 200);
  ASSERT_TRUE(committee_page.body.find("Selected Operators") != std::string::npos);
  ASSERT_TRUE(committee_page.body.find("ID Source") != std::string::npos);
  ASSERT_TRUE(committee_page.body.find("nonce 12") != std::string::npos);
  ASSERT_TRUE(committee_page.body.find("Checkpoint Mode") != std::string::npos);
  ASSERT_TRUE(committee_page.body.find("Qualified Operator Depth") != std::string::npos);
}

TEST(test_explorer_api_recent_tx_summary_contract) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  const Config cfg = test_config();

  const auto recent = handle_request(cfg, make_http_get("/api/recent-tx"));
  ASSERT_EQ(recent.status, 200);
  ASSERT_TRUE(recent.body.find("\"snapshot_kind\":\"recent_finalized_transactions\"") != std::string::npos);
  ASSERT_TRUE(recent.body.find("\"items\"") != std::string::npos);
  ASSERT_TRUE(recent.body.find("\"txid\":\"" + fx.txid + "\"") != std::string::npos);
  ASSERT_TRUE(recent.body.find("\"status_label\":\"FINALIZED (CREDIT SAFE)\"") != std::string::npos);
}

TEST(test_explorer_api_recent_tx_empty_state_contract) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return no_recent_tx_rpc_handler(fx, body); });
  const Config cfg = test_config();

  const auto recent = handle_request(cfg, make_http_get("/api/recent-tx"));
  ASSERT_EQ(recent.status, 200);
  ASSERT_TRUE(recent.body.find("\"snapshot_kind\":\"recent_finalized_transactions\"") != std::string::npos);
  ASSERT_TRUE(recent.body.find("\"items\":[]") != std::string::npos);
}

TEST(test_explorer_root_page_recent_tx_empty_state_is_explicit) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return no_recent_tx_rpc_handler(fx, body); });
  const Config cfg = test_config();

  const auto home = handle_request(cfg, make_http_get("/"));
  ASSERT_EQ(home.status, 200);
  ASSERT_TRUE(home.body.find("Finalized Transactions") != std::string::npos);
  ASSERT_TRUE(home.body.find("No transactions in the last 4096 transitions.") != std::string::npos);
}

TEST(test_explorer_root_page_committee_empty_state_is_explicit) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return empty_committee_rpc_handler(fx, body); });
  const Config cfg = test_config();

  const auto home = handle_request(cfg, make_http_get("/"));
  ASSERT_EQ(home.status, 200);
  ASSERT_TRUE(home.body.find("Operator View") != std::string::npos);
  ASSERT_TRUE(home.body.find("Open Committee View") != std::string::npos);

  const auto committee = handle_request(cfg, make_http_get("/committee"));
  ASSERT_EQ(committee.status, 200);
  ASSERT_TRUE(committee.body.find("No finalized committee members available.") != std::string::npos);
}

TEST(test_explorer_root_page_availability_enforcement_empty_state_is_explicit) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  const Config cfg = test_config();

  const auto home = handle_request(cfg, make_http_get("/"));
  ASSERT_EQ(home.status, 200);
  ASSERT_TRUE(home.body.find("Operator View") != std::string::npos);
  ASSERT_TRUE(home.body.find("Operator View: node status, committee and API") != std::string::npos);

  const auto committee = handle_request(cfg, make_http_get("/committee"));
  ASSERT_EQ(committee.status, 200);
  ASSERT_TRUE(committee.body.find("Checkpoint Mode") != std::string::npos);
  ASSERT_TRUE(committee.body.find("Adaptive Committee Target") != std::string::npos);
}

TEST(test_explorer_root_page_surfaces_summary_sections_consistently) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  const Config cfg = test_config();

  const auto home = handle_request(cfg, make_http_get("/"));
  ASSERT_EQ(home.status, 200);
  ASSERT_TRUE(home.body.find("Finalized Transactions") != std::string::npos);
  ASSERT_TRUE(home.body.find("Operator View") != std::string::npos);
  ASSERT_TRUE(home.body.find("Finality Committee") != std::string::npos);
  ASSERT_TRUE(home.body.find("Network ID") != std::string::npos);
  ASSERT_TRUE(home.body.find("Genesis Hash") != std::string::npos);
  ASSERT_TRUE(home.body.find("Wallet API") != std::string::npos);
  ASSERT_TRUE(home.body.find("Protocol Reserve") != std::string::npos);
  ASSERT_TRUE(home.body.find("42.00000000 FLS") != std::string::npos);
  ASSERT_TRUE(home.body.find("Reserved by protocol issuance for long-horizon monetary rules.") != std::string::npos);
  ASSERT_TRUE(home.body.find("Copy Status API Path") != std::string::npos);
}

TEST(test_explorer_status_surface_remains_truthful_for_single_live_ticket_policy) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return future_policy_rpc_handler(fx, body); });
  const Config cfg = test_config();

  const auto status = handle_request(cfg, make_http_get("/api/status"));
  ASSERT_EQ(status.status, 200);
  ASSERT_TRUE(status.body.find("\"economics_version\":") == std::string::npos);
  ASSERT_TRUE(status.body.find("\"operator_native\":") == std::string::npos);
  ASSERT_TRUE(status.body.find("\"bonus_cap_bps\":500") != std::string::npos);

  const auto home = handle_request(cfg, make_http_get("/"));
  ASSERT_EQ(home.status, 200);
  ASSERT_TRUE(home.body.find("Operator View") != std::string::npos);
  ASSERT_TRUE(home.body.find("Legacy adjustment policy") == std::string::npos);
}

TEST(test_explorer_api_transition_contract) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  const Config cfg = test_config();

  const auto by_height = handle_request(cfg, make_http_get("/api/transition/7"));
  ASSERT_EQ(by_height.status, 200);
  ASSERT_TRUE(by_height.body.find("\"height\":7") != std::string::npos);

  const auto missing_height = handle_request(cfg, make_http_get("/api/transition/999"));
  ASSERT_EQ(missing_height.status, 404);
  ASSERT_TRUE(missing_height.body.find("\"code\":\"not_found\"") != std::string::npos);

  const auto by_hash = handle_request(cfg, make_http_get("/api/transition/" + fx.transition_hash));
  ASSERT_EQ(by_hash.status, 200);
  ASSERT_TRUE(by_hash.body.find("\"hash\":\"" + fx.transition_hash + "\"") != std::string::npos);
  ASSERT_TRUE(by_hash.body.find("\"data_source\":\"") != std::string::npos);

  const auto malformed = handle_request(cfg, make_http_get("/api/transition/not-hex!"));
  ASSERT_EQ(malformed.status, 400);
  ASSERT_TRUE(malformed.body.find("\"code\":\"invalid_transition_id\"") != std::string::npos);

  const auto missing_hash = handle_request(cfg, make_http_get("/api/transition/" + fx.unknown_transition_hash));
  ASSERT_EQ(missing_hash.status, 404);
  ASSERT_TRUE(missing_hash.body.find("\"code\":\"not_found\"") != std::string::npos);

  const auto committee = handle_request(cfg, make_http_get("/api/committee"));
  ASSERT_EQ(committee.status, 200);
  ASSERT_TRUE(committee.body.find("\"snapshot_refreshed_unix_ms\":") != std::string::npos);

  const auto recent = handle_request(cfg, make_http_get("/api/recent-tx"));
  ASSERT_EQ(recent.status, 200);
  ASSERT_TRUE(recent.body.find("\"snapshot_refreshed_unix_ms\":") != std::string::npos);
}

TEST(test_explorer_api_address_contract_and_empty_state) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  ScopedUtxoHook utxo_hook([&](const Hash32& scripthash, std::string*) -> std::optional<std::vector<finalis::lightserver::UtxoView>> {
    if (scripthash == fx.known_scripthash) {
      finalis::lightserver::UtxoView utxo;
      utxo.txid = fx.tx.txid();
      utxo.vout = 0;
      utxo.value = 123456789u;
      utxo.height = 7;
      utxo.script_pubkey = fx.tx.outputs[0].script_pubkey;
      return std::vector<finalis::lightserver::UtxoView>{utxo};
    }
    return std::vector<finalis::lightserver::UtxoView>{};
  });
  const Config cfg = test_config();

  const auto known = handle_request(cfg, make_http_get("/api/address/" + fx.known_address));
  ASSERT_EQ(known.status, 200);
  ASSERT_TRUE(known.body.find("\"address\":\"" + fx.known_address + "\"") != std::string::npos);
  ASSERT_TRUE(known.body.find("\"found\":true") != std::string::npos);

  const auto empty = handle_request(cfg, make_http_get("/api/address/" + fx.empty_address));
  ASSERT_EQ(empty.status, 200);
  ASSERT_TRUE(empty.body.find("\"found\":false") != std::string::npos);
  ASSERT_TRUE(empty.body.find("\"utxos\":[]") != std::string::npos);
  ASSERT_TRUE(empty.body.find("\"items\":[]") != std::string::npos);
  ASSERT_TRUE(empty.body.find("\"has_more\":false") != std::string::npos);
  ASSERT_TRUE(empty.body.find("\"next_cursor\":null") != std::string::npos);

  const auto invalid = handle_request(cfg, make_http_get("/api/address/not-an-address"));
  ASSERT_EQ(invalid.status, 400);
  ASSERT_TRUE(invalid.body.find("\"code\":\"invalid_address\"") != std::string::npos);
}

TEST(test_explorer_address_page_lists_complete_history_newest_first) {
  ExplorerFixture fx;
  const std::string older_txid(64, '1');
  const std::string newer_txid(64, '2');
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"get_history_page_detailed\"") != std::string::npos) {
      return rpc_result(std::string("{\"items\":[") +
                        "{\"txid\":\"" + older_txid + "\",\"height\":5,\"direction\":\"received\",\"net_amount\":300,\"detail\":\"in\"}," +
                        "{\"txid\":\"" + newer_txid + "\",\"height\":9,\"direction\":\"sent\",\"net_amount\":-120,\"detail\":\"out\"}" +
                        "],\"has_more\":false,\"next_start_after\":null}");
    }
    return default_rpc_handler(fx, body);
  });
  ScopedUtxoHook utxo_hook([&](const Hash32&, std::string*) -> std::optional<std::vector<finalis::lightserver::UtxoView>> {
    return std::vector<finalis::lightserver::UtxoView>{};
  });
  const Config cfg = test_config();

  const auto page = handle_request(cfg, make_http_get("/address/" + fx.known_address));
  ASSERT_EQ(page.status, 200);
  const auto newer_at = page.body.find("/tx/" + newer_txid);
  const auto older_at = page.body.find("/tx/" + older_txid);
  ASSERT_TRUE(newer_at != std::string::npos && older_at != std::string::npos);
  ASSERT_TRUE(newer_at < older_at);
  ASSERT_TRUE(page.body.find("Newest first.") != std::string::npos);
  ASSERT_TRUE(page.body.find("all finalized history") != std::string::npos);
  ASSERT_TRUE(page.body.find("History Pages Loaded") == std::string::npos);
  ASSERT_TRUE(page.body.find("Visible Slice") == std::string::npos);
}

TEST(test_explorer_api_search_contract) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  ScopedUtxoHook utxo_hook([&](const Hash32& scripthash, std::string*) -> std::optional<std::vector<finalis::lightserver::UtxoView>> {
    if (scripthash == fx.known_scripthash) {
      finalis::lightserver::UtxoView utxo;
      utxo.txid = fx.tx.txid();
      utxo.vout = 0;
      utxo.value = 123456789u;
      utxo.height = 7;
      utxo.script_pubkey = fx.tx.outputs[0].script_pubkey;
      return std::vector<finalis::lightserver::UtxoView>{utxo};
    }
    return std::vector<finalis::lightserver::UtxoView>{};
  });
  const Config cfg = test_config();

  const auto numeric = handle_request(cfg, make_http_get("/api/search?q=7"));
  ASSERT_EQ(numeric.status, 200);
  ASSERT_TRUE(numeric.body.find("\"classification\":\"transition_height\"") != std::string::npos);
  ASSERT_TRUE(numeric.body.find("\"target\":\"/transition/7\"") != std::string::npos);

  const auto tx = handle_request(cfg, make_http_get("/api/search?q=" + fx.txid));
  ASSERT_EQ(tx.status, 200);
  ASSERT_TRUE(tx.body.find("\"classification\":\"txid\"") != std::string::npos);
  ASSERT_TRUE(tx.body.find("\"target\":\"/tx/" + fx.txid + "\"") != std::string::npos);

  const auto transition = handle_request(cfg, make_http_get("/api/search?q=" + fx.transition_hash));
  ASSERT_EQ(transition.status, 200);
  ASSERT_TRUE(transition.body.find("\"classification\":\"transition_hash\"") != std::string::npos);
  ASSERT_TRUE(transition.body.find("\"target\":\"/transition/" + fx.transition_hash + "\"") != std::string::npos);

  const auto unknown_hex = handle_request(cfg, make_http_get("/api/search?q=" + fx.unknown_transition_hash));
  ASSERT_EQ(unknown_hex.status, 200);
  ASSERT_TRUE(unknown_hex.body.find("\"classification\":\"not_found\"") != std::string::npos);
  ASSERT_TRUE(unknown_hex.body.find("\"found\":false") != std::string::npos);
  ASSERT_TRUE(unknown_hex.body.find("\"target\":null") != std::string::npos);

  const auto active_addr = handle_request(cfg, make_http_get("/api/search?q=" + fx.known_address));
  ASSERT_EQ(active_addr.status, 200);
  ASSERT_TRUE(active_addr.body.find("\"classification\":\"address\"") != std::string::npos);
  ASSERT_TRUE(active_addr.body.find("\"target\":\"/address/" + fx.known_address + "\"") != std::string::npos);

  const auto empty_addr = handle_request(cfg, make_http_get("/api/search?q=" + fx.empty_address));
  ASSERT_EQ(empty_addr.status, 200);
  ASSERT_TRUE(empty_addr.body.find("\"classification\":\"address\"") != std::string::npos);
  ASSERT_TRUE(empty_addr.body.find("\"found\":false") != std::string::npos);
  ASSERT_TRUE(empty_addr.body.find("\"target\":null") != std::string::npos);

  const auto invalid = handle_request(cfg, make_http_get("/api/search?q=hello"));
  ASSERT_EQ(invalid.status, 400);
  ASSERT_TRUE(invalid.body.find("\"code\":\"invalid_query\"") != std::string::npos);
}

TEST(test_explorer_redirect_sanitizes_location_header) {
  const auto resp = redirect_response("/tx/abc\r\nX-Evil: yes");
  const auto wire = http_response(resp);
  ASSERT_TRUE(wire.find("Location: /\r\n") != std::string::npos);
  ASSERT_TRUE(wire.find("X-Evil: yes") == std::string::npos);
}

TEST(test_explorer_address_pagination_contract) {
  ExplorerFixture fx;

  ScopedRpcHook last_page_hook([&](const std::string& body) {
    if (body.find("\"method\":\"get_status\"") != std::string::npos) {
      return rpc_result(std::string("{\"network_name\":\"mainnet\",\"finalized_height\":10,\"finalized_transition_hash\":\"") +
                        fx.transition_hash + "\",\"version\":\"fake-lightserver\"}");
    }
    if (body.find("\"method\":\"get_utxos\"") != std::string::npos) return rpc_result("[]");
    if (body.find("\"method\":\"get_history_page\"") != std::string::npos) {
      return rpc_result("{\"items\":[],\"has_more\":false,\"next_start_after\":{\"height\":123,\"txid\":\"abcd\"}}");
    }
    return rpc_error(-32601, "unknown method");
  });
  ScopedUtxoHook last_page_utxo_hook([&](const Hash32&, std::string*) -> std::optional<std::vector<finalis::lightserver::UtxoView>> {
    return std::vector<finalis::lightserver::UtxoView>{};
  });
  auto last_page = handle_request(test_config(), make_http_get("/api/address/" + fx.empty_address));
  ASSERT_EQ(last_page.status, 200);
  ASSERT_TRUE(last_page.body.find("\"has_more\":false") != std::string::npos);
  ASSERT_TRUE(last_page.body.find("\"next_cursor\":null") != std::string::npos);

  int page_calls = 0;
  ScopedRpcHook more_pages_hook([&](const std::string& body) {
    if (body.find("\"method\":\"get_status\"") != std::string::npos) {
      return rpc_result(std::string("{\"network_name\":\"mainnet\",\"finalized_height\":10,\"finalized_transition_hash\":\"") +
                        fx.transition_hash + "\",\"version\":\"fake-lightserver\"}");
    }
    if (body.find("\"method\":\"get_utxos\"") != std::string::npos) return rpc_result("[]");
    if (body.find("\"method\":\"get_history_page\"") != std::string::npos) {
      ++page_calls;
      return rpc_result(std::string("{\"items\":[{\"txid\":\"") + fx.txid + "\",\"height\":7}],\"has_more\":true,"
                        "\"next_start_after\":{\"height\":" + std::to_string(100 + page_calls) + ",\"txid\":\"" + fx.txid + "\"}}");
    }
    return rpc_error(-32601, "unknown method");
  });
  ScopedUtxoHook more_pages_utxo_hook([&](const Hash32&, std::string*) -> std::optional<std::vector<finalis::lightserver::UtxoView>> {
    return std::vector<finalis::lightserver::UtxoView>{};
  });
  auto paged = handle_request(test_config(), make_http_get("/api/address/" + fx.empty_address));
  ASSERT_EQ(paged.status, 200);
  ASSERT_TRUE(paged.body.find("\"has_more\":true") != std::string::npos);
  ASSERT_TRUE(paged.body.find("\"next_cursor\":\"") != std::string::npos);

  ScopedRpcHook malformed_cursor_hook([&](const std::string& body) {
    if (body.find("\"method\":\"get_status\"") != std::string::npos) {
      return rpc_result(std::string("{\"network_name\":\"mainnet\",\"finalized_height\":10,\"finalized_transition_hash\":\"") +
                        fx.transition_hash + "\",\"version\":\"fake-lightserver\"}");
    }
    if (body.find("\"method\":\"get_utxos\"") != std::string::npos) return rpc_result("[]");
    if (body.find("\"method\":\"get_history_page\"") != std::string::npos) {
      return rpc_result("{\"items\":[],\"has_more\":true}");
    }
    return rpc_error(-32601, "unknown method");
  });
  ScopedUtxoHook malformed_cursor_utxo_hook([&](const Hash32&, std::string*) -> std::optional<std::vector<finalis::lightserver::UtxoView>> {
    return std::vector<finalis::lightserver::UtxoView>{};
  });
  auto malformed = handle_request(test_config(), make_http_get("/api/address/" + fx.empty_address));
  ASSERT_EQ(malformed.status, 502);
  ASSERT_TRUE(malformed.body.find("\"code\":\"upstream_error\"") != std::string::npos);
}

TEST(test_explorer_upstream_failure_returns_consistent_json_error) {
  ScopedRpcHook hook([&](const std::string& body) -> std::string {
    if (body.find("\"method\":\"get_status\"") != std::string::npos) return "not-json";
    return rpc_error(-32601, "unknown method");
  });
  const auto resp = handle_request(test_config(), make_http_get("/api/status"));
  ASSERT_EQ(resp.status, 502);
  ASSERT_TRUE(resp.body.find("\"error\":{\"code\":\"upstream_error\"") != std::string::npos);
  ASSERT_TRUE(resp.body.find("\"message\":\"invalid rpc response\"") != std::string::npos);
}

TEST(test_explorer_healthz_reports_upstream_health) {
  ExplorerFixture fx;
  ScopedRpcHook ok_hook([&](const std::string& body) {
    if (body.find("\"method\":\"get_status\"") != std::string::npos) {
      return rpc_result(std::string("{\"network_name\":\"mainnet\",\"finalized_height\":10,\"finalized_transition_hash\":\"") +
                        fx.transition_hash + "\",\"version\":\"fake-lightserver\"}");
    }
    return rpc_error(-32601, "unknown method");
  });
  const auto ok = handle_request(test_config(), make_http_get("/healthz"));
  ASSERT_EQ(ok.status, 200);
  ASSERT_TRUE(ok.body.find("\"ok\":true") != std::string::npos);
  ASSERT_TRUE(ok.body.find("\"finalized_only\":true") != std::string::npos);
  ASSERT_TRUE(ok.body.find("\"upstream_ok\":true") != std::string::npos);

  ScopedRpcHook fail_hook([&](const std::string& body) -> std::string {
    if (body.find("\"method\":\"get_status\"") != std::string::npos) return "not-json";
    return rpc_error(-32601, "unknown method");
  });
  const auto failed = handle_request(test_config(), make_http_get("/healthz"));
  ASSERT_EQ(failed.status, 502);
  ASSERT_TRUE(failed.body.find("\"ok\":false") != std::string::npos);
  ASSERT_TRUE(failed.body.find("\"finalized_only\":true") != std::string::npos);
  ASSERT_TRUE(failed.body.find("\"upstream_ok\":false") != std::string::npos);
  ASSERT_TRUE(failed.body.find("\"error\":{\"code\":\"upstream_error\"") != std::string::npos);
}

TEST(test_explorer_hydrates_startup_cache_from_disk_without_live_rpc) {
  ExplorerFixture fx;
  Config cfg = test_config();
  const auto temp_path = unique_test_cache_path("finalis-explorer-cache-test");
  cfg.cache_path = temp_path.string();
  std::error_code ec;
  std::filesystem::remove(temp_path, ec);

  {
    ScopedRpcHook rpc([&](const std::string& body) { return default_rpc_handler(fx, body); });
    auto status = fetch_status_result(cfg);
    ASSERT_TRUE(status.value.has_value());
    auto committee = fetch_committee_result(cfg, status.value->finalized_height);
    ASSERT_TRUE(committee.value.has_value());
    const auto recent = fetch_recent_tx_results(cfg, kPersistedRecentLimit);
    ASSERT_TRUE(!recent.empty());
  }

  clear_runtime_caches();
  int rpc_calls = 0;
  {
    ScopedRpcHook rpc([&](const std::string&) {
      ++rpc_calls;
      return rpc_error(-32000, "rpc should not be used");
    });
    load_persisted_explorer_snapshot(cfg);
    auto status = fetch_status_result(cfg);
    ASSERT_TRUE(status.value.has_value());
    ASSERT_EQ(status.value->finalized_height, 10u);
    auto committee = fetch_committee_result(cfg, status.value->finalized_height);
    ASSERT_TRUE(committee.value.has_value());
    ASSERT_EQ(committee.value->members.size(), 1u);
    const auto recent = fetch_recent_tx_results(cfg, kPersistedRecentLimit);
    ASSERT_TRUE(!recent.empty());
    ASSERT_EQ(recent.front().txid, fx.txid);
    ASSERT_EQ(rpc_calls, 0);
  }

  std::filesystem::remove(temp_path, ec);
}

TEST(test_explorer_hydrates_tx_and_transition_index_from_disk_without_live_rpc) {
  ExplorerFixture fx;
  Config cfg = test_config();
  const auto temp_path = unique_test_cache_path("finalis-explorer-index-cache-test");
  cfg.cache_path = temp_path.string();
  std::error_code ec;
  std::filesystem::remove(temp_path, ec);

  {
    ScopedRpcHook rpc([&](const std::string& body) { return default_rpc_handler(fx, body); });
    auto tx = fetch_tx_result(cfg, fx.txid);
    ASSERT_TRUE(tx.value.has_value());
    auto transition = fetch_transition_result(cfg, fx.transition_hash);
    ASSERT_TRUE(transition.value.has_value());
    ASSERT_TRUE(transition.value->summary_cached);
  }

  clear_runtime_caches();
  int rpc_calls = 0;
  {
    ScopedRpcHook rpc([&](const std::string&) {
      ++rpc_calls;
      return rpc_error(-32000, "rpc should not be used");
    });
    load_persisted_explorer_snapshot(cfg);
    auto tx = fetch_tx_result(cfg, fx.txid);
    ASSERT_TRUE(tx.value.has_value());
    ASSERT_EQ(tx.value->txid, fx.txid);
    ASSERT_EQ(tx.value->data_source, "cache_finalized_snapshot");
    ASSERT_TRUE(tx.value->data_refreshed_unix_ms.has_value());
    auto transition = fetch_transition_result(cfg, fx.transition_hash);
    ASSERT_TRUE(transition.value.has_value());
    ASSERT_EQ(transition.value->hash, fx.transition_hash);
    ASSERT_TRUE(transition.value->summary_cached);
    ASSERT_EQ(transition.value->data_source, "cache_finalized_snapshot");
    ASSERT_TRUE(transition.value->data_refreshed_unix_ms.has_value());
    ASSERT_EQ(rpc_calls, 0);
  }

  std::filesystem::remove(temp_path, ec);
}

TEST(test_explorer_tx_and_transition_pages_surface_cached_data_source) {
  ExplorerFixture fx;
  Config cfg = test_config();
  const auto temp_path = unique_test_cache_path("finalis-explorer-provenance-cache-test");
  cfg.cache_path = temp_path.string();
  std::error_code ec;
  std::filesystem::remove(temp_path, ec);

  {
    ScopedRpcHook rpc([&](const std::string& body) { return default_rpc_handler(fx, body); });
    auto tx = fetch_tx_result(cfg, fx.txid);
    ASSERT_TRUE(tx.value.has_value());
    auto transition = fetch_transition_result(cfg, fx.transition_hash);
    ASSERT_TRUE(transition.value.has_value());
  }

  clear_runtime_caches();
  {
    ScopedRpcHook rpc([&](const std::string&) { return rpc_error(-32000, "rpc should not be used"); });
    load_persisted_explorer_snapshot(cfg);
    const auto tx_json = render_tx_json(*fetch_tx_result(cfg, fx.txid).value);
    ASSERT_TRUE(tx_json.find("\"data_refreshed_unix_ms\":") != std::string::npos);
    const auto tx_page = render_tx(cfg, fx.txid);
    ASSERT_TRUE(tx_page.find("<div>Data Source</div><div>cached finalized snapshot</div>") != std::string::npos);
    ASSERT_TRUE(tx_page.find("<div>Snapshot Refreshed</div><div>") != std::string::npos);
    const auto transition_json = render_transition_json(cfg, *fetch_transition_result(cfg, fx.transition_hash).value);
    ASSERT_TRUE(transition_json.find("\"data_refreshed_unix_ms\":") != std::string::npos);
    const auto transition_page = render_transition(cfg, fx.transition_hash);
    ASSERT_TRUE(transition_page.find("<div>Data Source</div><div>cached finalized snapshot</div>") != std::string::npos);
    ASSERT_TRUE(transition_page.find("<div>Snapshot Refreshed</div><div>") != std::string::npos);
  }

  std::filesystem::remove(temp_path, ec);
}

TEST(test_explorer_cached_pages_without_a_refresh_time_say_unknown) {
  // X3 (fixed 2026-11-16, tests/KNOWN_DEFECTS.md): a cached tx or transition from a snapshot without
  // stored_unix_ms has no refresh time, yet the page formatted *data_refreshed_unix_ms (an empty optional).
  ExplorerFixture fx;
  Config cfg = test_config();
  const auto temp_path = unique_test_cache_path("finalis-explorer-no-refresh-time-test");
  cfg.cache_path = temp_path.string();
  std::error_code ec;
  std::filesystem::remove(temp_path, ec);
  {
    ScopedRpcHook rpc([&](const std::string& body) { return default_rpc_handler(fx, body); });
    ASSERT_TRUE(fetch_tx_result(cfg, fx.txid).value.has_value());
    ASSERT_TRUE(fetch_transition_result(cfg, fx.transition_hash).value.has_value());
  }
  clear_runtime_caches();
  {
    ScopedRpcHook rpc([&](const std::string&) { return rpc_error(-32000, "rpc should not be used"); });
    load_persisted_explorer_snapshot(cfg);
    {
      std::lock_guard<std::mutex> guard(g_persisted_snapshot_mu);
      g_persisted_snapshot.stored_unix_ms = 0;  // a cache file without stored_unix_ms
      for (auto& entry : g_persisted_snapshot.tx_index) entry.object_value.erase("data_refreshed_unix_ms");
      for (auto& entry : g_persisted_snapshot.transition_index) entry.object_value.erase("data_refreshed_unix_ms");
    }
    const auto tx = fetch_tx_result(cfg, fx.txid);
    ASSERT_TRUE(tx.value.has_value());
    ASSERT_EQ(tx.value->data_source, std::string("cache_finalized_snapshot"));
    ASSERT_TRUE(!tx.value->data_refreshed_unix_ms.has_value());
    const auto tx_page = render_tx(cfg, fx.txid);
    ASSERT_TRUE(tx_page.find("<div>Snapshot Refreshed</div><div>unknown</div>") != std::string::npos);
    const auto transition_page = render_transition(cfg, fx.transition_hash);
    ASSERT_TRUE(transition_page.find("<div>Data Source</div><div>cached finalized snapshot</div>") != std::string::npos);
    ASSERT_TRUE(transition_page.find("<div>Snapshot Refreshed</div><div>unknown</div>") != std::string::npos);
  }
  std::filesystem::remove(temp_path, ec);
}

TEST(test_explorer_tx_page_and_json_surface_decoded_onboarding_registration_fields) {
  Config cfg = test_config();
  const auto funding = node::Node::deterministic_test_keypairs()[0];
  const auto validator = node::Node::deterministic_test_keypairs()[1];
  const auto payout = node::Node::deterministic_test_keypairs()[2];
  const auto payout_addr = make_address(0x33);
  const auto decoded = address::decode(payout_addr);
  ASSERT_TRUE(decoded.has_value());
  OutPoint prev{};
  prev.txid[31] = 0x71;
  prev.index = 0;
  const auto funding_pkh = crypto::h160(Bytes(funding.public_key.begin(), funding.public_key.end()));
  const TxOut prev_out{1'000'000, address::p2pkh_script_pubkey(funding_pkh)};
  auto tx = build_onboarding_registration_tx(finalis::test::test_chain_domain(), prev, prev_out, funding.private_key, validator.public_key, validator.private_key,
                                             payout.public_key, 1'000, prev_out.script_pubkey);
  ASSERT_TRUE(tx.has_value());
  FrontierTransition transition = make_test_transition(7);
  const auto txid = hex_encode32(tx->txid());
  const auto transition_hash = hex_encode32(transition.transition_id());

  ScopedRpcHook rpc([&](const std::string& body) {
    if (body.find("\"method\":\"get_status\"") != std::string::npos) {
      return rpc_result(std::string("{\"network_name\":\"mainnet\",\"finalized_height\":10,\"finalized_transition_hash\":\"") +
                        transition_hash + "\",\"version\":\"fake-lightserver\",\"protocol_reserve_balance\":4200000000,"
                        "\"availability\":{\"local_operator\":{\"known\":false,\"pubkey\":null,\"status\":null,\"seat_budget\":null,"
                        "\"validator_registry_status\":null,\"onboarding_reward_eligible\":null,"
                        "\"onboarding_reward_score_units\":null}},"
                        "\"onboarding\":{\"reward_pool_bps\":300,\"admission_pow_difficulty_bits\":20,"
                        "\"validator_join_admission_pow_difficulty_bits\":22},"
                        "\"ticket_pow\":{\"difficulty\":10,\"difficulty_min\":8,\"difficulty_max\":12,"
                        "\"epoch_health\":\"healthy\",\"streak_up\":1,\"streak_down\":0,"
                        "\"nonce_search_limit\":4096,\"bonus_cap_bps\":1000}}");
    }
    if (body.find("\"method\":\"get_tx_status\"") != std::string::npos) {
      return rpc_result(std::string("{\"status\":\"finalized\",\"finalized\":true,\"height\":7,\"finalized_depth\":4,") +
                        "\"credit_safe\":true,\"transition_hash\":\"" + transition_hash + "\"}");
    }
    if (body.find("\"method\":\"get_tx\"") != std::string::npos) {
      return rpc_result(std::string("{\"tx_hex\":\"") + hex_encode(tx->serialize()) +
                        "\",\"decoded_outputs\":[{\"amount\":0,\"address\":null,\"script_hex\":\"" +
                        hex_encode(tx->outputs[0].script_pubkey) +
                        "\",\"decoded_kind\":\"onboarding_registration\",\"validator_pubkey_hex\":\"" +
                        hex_encode(Bytes(validator.public_key.begin(), validator.public_key.end())) +
                        "\",\"payout_pubkey_hex\":\"" + hex_encode(Bytes(payout.public_key.begin(), payout.public_key.end())) +
                        "\",\"has_admission_pow\":false,\"admission_pow_epoch\":null,\"admission_pow_nonce\":null},"
                        "{\"amount\":999000,\"address\":\"" + payout_addr + "\",\"script_hex\":\"" +
                        hex_encode(tx->outputs[1].script_pubkey) +
                        "\",\"decoded_kind\":null,\"validator_pubkey_hex\":null,\"payout_pubkey_hex\":null,"
                        "\"has_admission_pow\":false,\"admission_pow_epoch\":null,\"admission_pow_nonce\":null}]}");
    }
    if (body.find("\"method\":\"get_transition_by_height\"") != std::string::npos || body.find("\"method\":\"get_transition\"") != std::string::npos) {
      return rpc_result(std::string("{\"height\":7,\"hash\":\"") + transition_hash + "\",\"transition_hash\":\"" + transition_hash +
                        "\",\"transition_hex\":\"" + hex_encode(transition.serialize()) + "\"}");
    }
    return rpc_error(-32601, "unknown method");
  });

  const auto tx_json = render_tx_json(*fetch_tx_result(cfg, txid).value);
  ASSERT_TRUE(tx_json.find("\"decoded_kind\":\"onboarding_registration\"") != std::string::npos);
  ASSERT_TRUE(tx_json.find("\"validator_pubkey_hex\":\"" + hex_encode(Bytes(validator.public_key.begin(), validator.public_key.end())) + "\"") !=
              std::string::npos);
  const auto tx_page = render_tx(cfg, txid);
  ASSERT_TRUE(tx_page.find("SCONBREG onboarding registration") != std::string::npos);
  ASSERT_TRUE(tx_page.find("admission PoW") == std::string::npos);
  ASSERT_TRUE(tx_page.find(short_hex(hex_encode(Bytes(validator.public_key.begin(), validator.public_key.end())))) != std::string::npos);
}

// Data outputs (SCDATA01) show their memo, and an upgrade signal (SCUPGSIG) shows the validator, the
// upgrade it votes for and its expiry, labeled as a signal rather than as issuance. The lightserver's
// decoded_outputs carry nulls for both: they must not erase what the explorer decoded itself.
TEST(test_explorer_tx_page_decodes_data_outputs_and_upgrade_signals) {
  Config cfg = test_config();
  const auto validator = node::Node::deterministic_test_keypairs()[1];
  const auto recipient = node::Node::deterministic_test_keypairs()[2];
  FrontierTransition transition = make_test_transition(7);
  const auto transition_hash = hex_encode32(transition.transition_id());

  Tx payment;
  TxIn in{};
  in.prev_txid[31] = 0x72;
  in.prev_index = 0;
  payment.inputs.push_back(in);
  payment.outputs.push_back(
      TxOut{100'000'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(recipient.public_key.begin(), recipient.public_key.end())))});
  const std::string memo = "wallet test <b>";
  payment.outputs.push_back(TxOut{0, *data_output_script_pubkey(Bytes(memo.begin(), memo.end()))});
  payment.outputs.push_back(TxOut{0, *data_output_script_pubkey(Bytes{0x00, 0xff, 0x10})});

  UpgradeSignalScriptData signal{};
  signal.validator_pubkey = validator.public_key;
  signal.upgrade_id = consensus::block_interval_upgrade_id(testnet_network());
  signal.expiry_height = 17'803;
  Tx signal_tx;
  signal_tx.outputs.push_back(TxOut{0, encode_upgrade_signal_script(signal)});

  const Tx* served = nullptr;
  ScopedRpcHook rpc([&](const std::string& body) {
    if (body.find("\"method\":\"get_status\"") != std::string::npos) {
      return rpc_result(std::string("{\"network_name\":\"testnet\",\"finalized_height\":10,\"finalized_transition_hash\":\"") +
                        transition_hash + "\",\"version\":\"fake-lightserver\"}");
    }
    if (body.find("\"method\":\"get_tx_status\"") != std::string::npos) {
      return rpc_result(std::string("{\"status\":\"finalized\",\"finalized\":true,\"height\":7,\"finalized_depth\":4,") +
                        "\"credit_safe\":true,\"transition_hash\":\"" + transition_hash + "\"}");
    }
    if (body.find("\"method\":\"get_tx\"") != std::string::npos) {
      std::string decoded = "[";
      for (std::size_t i = 0; i < served->outputs.size(); ++i) {
        if (i) decoded += ",";
        decoded += "{\"amount\":" + std::to_string(served->outputs[i].value) + ",\"address\":null,\"script_hex\":\"" +
                   hex_encode(served->outputs[i].script_pubkey) +
                   "\",\"decoded_kind\":null,\"validator_pubkey_hex\":null,\"payout_pubkey_hex\":null,"
                   "\"has_admission_pow\":false,\"admission_pow_epoch\":null,\"admission_pow_nonce\":null}";
      }
      decoded += "]";
      return rpc_result(std::string("{\"tx_hex\":\"") + hex_encode(served->serialize()) + "\",\"decoded_outputs\":" + decoded + "}");
    }
    if (body.find("\"method\":\"get_transition_by_height\"") != std::string::npos ||
        body.find("\"method\":\"get_transition\"") != std::string::npos) {
      return rpc_result(std::string("{\"height\":7,\"hash\":\"") + transition_hash + "\",\"transition_hash\":\"" + transition_hash +
                        "\",\"transition_hex\":\"" + hex_encode(transition.serialize()) + "\"}");
    }
    return rpc_error(-32601, "unknown method");
  });

  clear_runtime_caches();
  served = &payment;
  const auto payment_page = render_tx(cfg, hex_encode32(payment.txid()));
  ASSERT_TRUE(payment_page.find("<strong>memo</strong> <code>wallet test &lt;b&gt;</code>") != std::string::npos);
  ASSERT_TRUE(payment_page.find("<strong>data</strong> <code>00ff10</code>") != std::string::npos);
  ASSERT_TRUE(payment_page.find("SCDATA01 data output (not spendable)") != std::string::npos);
  ASSERT_TRUE(payment_page.find("not decoded by explorer") == std::string::npos);
  const auto payment_json = render_tx_json(*fetch_tx_result(cfg, hex_encode32(payment.txid())).value);
  ASSERT_TRUE(payment_json.find("\"decoded_kind\":\"data\"") != std::string::npos);

  clear_runtime_caches();
  served = &signal_tx;
  const auto signal_txid = hex_encode32(signal_tx.txid());
  const auto signal_page = render_tx(cfg, signal_txid);
  ASSERT_TRUE(signal_page.find("SCUPGSIG upgrade signal") != std::string::npos);
  ASSERT_TRUE(signal_page.find(short_hex(hex_encode(Bytes(validator.public_key.begin(), validator.public_key.end())))) !=
              std::string::npos);
  ASSERT_TRUE(signal_page.find("<strong>votes for</strong> block-interval") != std::string::npos);
  ASSERT_TRUE(signal_page.find("valid until block 17803") != std::string::npos);
  ASSERT_TRUE(signal_page.find("Validator upgrade-readiness signal") != std::string::npos);
  ASSERT_TRUE(signal_page.find("issuance") == std::string::npos);
  ASSERT_TRUE(signal_page.find("not decoded by explorer") == std::string::npos);
  const auto signal_json = render_tx_json(*fetch_tx_result(cfg, signal_txid).value);
  ASSERT_TRUE(signal_json.find("\"decoded_kind\":\"upgrade_signal\"") != std::string::npos);
  ASSERT_TRUE(signal_json.find("\"validator_pubkey_hex\":\"" +
                               hex_encode(Bytes(validator.public_key.begin(), validator.public_key.end())) + "\"") !=
              std::string::npos);
}

TEST(test_explorer_transition_navigation_and_latest_transitions) {
  ExplorerFixture fx;
  ScopedRpcHook rpc([&](const std::string& body) { return default_rpc_handler(fx, body); });
  const Config cfg = test_config();
  clear_runtime_caches();

  const auto page = handle_request(cfg, make_http_get("/transition/7"));
  ASSERT_EQ(page.status, 200);
  ASSERT_TRUE(page.body.find("href=\"/transition/6\"") != std::string::npos);
  ASSERT_TRUE(page.body.find("href=\"/transition/8\"") != std::string::npos);
  ASSERT_TRUE(page.body.find("href=\"/transition/" + hex_encode32(zero_hash()) + "\"") != std::string::npos);

  const auto home = handle_request(cfg, make_http_get("/"));
  ASSERT_EQ(home.status, 200);
  ASSERT_TRUE(home.body.find("Latest Transitions") != std::string::npos);
  ASSERT_TRUE(home.body.find("href=\"/transition/7\"") != std::string::npos);
}

TEST(test_explorer_transition_next_link_hidden_at_tip) {
  ExplorerFixture fx;
  fx.transition = make_test_transition(10);
  fx.transition_hash = hex_encode32(fx.transition.transition_id());
  ScopedRpcHook rpc([&](const std::string& body) { return default_rpc_handler(fx, body); });
  const Config cfg = test_config();
  clear_runtime_caches();

  const auto page = handle_request(cfg, make_http_get("/transition/" + fx.transition_hash));
  ASSERT_EQ(page.status, 200);
  ASSERT_TRUE(page.body.find("href=\"/transition/9\"") != std::string::npos);
  ASSERT_TRUE(page.body.find("href=\"/transition/11\"") == std::string::npos);
}

TEST(test_explorer_payment_with_change_names_external_recipient_and_counts_as_sent) {
  // The sender sorts first, so picking the alphabetically first output address would name the change.
  const std::string sender = "sc1aaaa";
  const std::string payee = "sc1zzzz";
  std::vector<TxInputResult> inputs(1);
  inputs[0].address = sender;
  inputs[0].amount = 1000;
  std::vector<TxOutputResult> outputs(2);
  outputs[0].address = sender;
  outputs[0].amount = 890;
  outputs[1].address = payee;
  outputs[1].amount = 100;

  const auto flow = classify_tx_flow(inputs, outputs);
  ASSERT_EQ(flow.kind, std::string("transfer-with-change"));
  ASSERT_EQ(*flow.primary_sender, sender);
  ASSERT_EQ(*flow.primary_recipient, payee);

  TxResult tx;
  tx.txid = std::string(64, 'a');
  tx.inputs = inputs;
  tx.outputs = outputs;
  const auto item = classify_address_history_item(sender, tx);
  ASSERT_EQ(item.direction, std::string("sent"));
  ASSERT_EQ(item.net_amount, static_cast<std::int64_t>(-110));

  TxResult self_tx = tx;
  self_tx.outputs.resize(1);
  ASSERT_EQ(classify_address_history_item(sender, self_tx).direction, std::string("self-transfer"));
}

TEST(test_explorer_resolves_reward_inputs_and_settlement_pages) {
  ExplorerFixture fx;
  // A validator (empty_address) spends its reward payout S:0 to known_address.
  const std::string settlement_txid(64, 'b');
  const auto validator = address::decode(fx.empty_address);
  ASSERT_TRUE(validator.has_value());
  const auto validator_spk = address::p2pkh_script_pubkey(validator->pubkey_hash);
  Hash32 settlement_hash{};
  settlement_hash.fill(0xbb);
  Tx spend;
  spend.version = 1;
  spend.inputs.push_back(TxIn{settlement_hash, 0, Bytes{}, 0xFFFFFFFFu});
  spend.outputs.push_back(TxOut{4000, address::p2pkh_script_pubkey(address::decode(fx.known_address)->pubkey_hash)});
  const std::string spend_txid = hex_encode32(spend.txid());

  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"get_settlement\"") != std::string::npos) {
      if (body.find(settlement_txid) == std::string::npos) return rpc_error(-32001, "not found");
      return rpc_result(std::string("{\"txid\":\"") + settlement_txid + "\",\"height\":5,\"transition_hash\":\"" +
                        fx.transition_hash + "\",\"decoded_outputs\":[{\"amount\":5000,\"script_hex\":\"" +
                        hex_encode(validator_spk) + "\",\"address\":\"" + fx.empty_address + "\",\"decoded_kind\":null}]}");
    }
    if (body.find(spend_txid) != std::string::npos) {
      if (body.find("\"method\":\"get_tx_status\"") != std::string::npos) {
        return rpc_result(R"({"status":"finalized","finalized":true,"height":8,"finalized_depth":3,"credit_safe":true})");
      }
      if (body.find("\"method\":\"get_tx\"") != std::string::npos) {
        return rpc_result(std::string("{\"tx_hex\":\"") + hex_encode(spend.serialize()) + "\"}");
      }
    }
    return default_rpc_handler(fx, body);
  });
  const Config cfg = test_config();

  const auto spend_tx = fetch_tx_result(cfg, spend_txid);
  ASSERT_TRUE(spend_tx.value.has_value());
  ASSERT_TRUE(spend_tx.value->inputs[0].reward);
  ASSERT_EQ(*spend_tx.value->inputs[0].address, fx.empty_address);
  ASSERT_EQ(*spend_tx.value->primary_sender, fx.empty_address);
  ASSERT_EQ(*spend_tx.value->fee, static_cast<std::uint64_t>(1000));
  ASSERT_EQ(spend_tx.value->flow_kind, std::string("direct-transfer"));

  const auto payout = handle_request(cfg, make_http_get("/tx/" + settlement_txid));
  ASSERT_EQ(payout.status, 200);
  ASSERT_TRUE(payout.body.find("Protocol reward payout") != std::string::npos);
  ASSERT_TRUE(payout.body.find("/address/" + fx.empty_address) != std::string::npos);
}

TEST(test_explorer_homepage_no_stale_banner_for_never_loaded_committee) {
  ExplorerFixture fx;
  ScopedRpcHook rpc([&](const std::string& body) { return default_rpc_handler(fx, body); });
  Config cfg = test_config();
  const auto temp_path = unique_test_cache_path("finalis-explorer-never-loaded-cache-test");
  cfg.cache_path = temp_path.string();
  std::error_code ec;
  std::filesystem::remove(temp_path, ec);
  clear_runtime_caches();

  const auto home = render_root(cfg);
  ASSERT_TRUE(persisted_committee_refreshed_unix_ms() == std::nullopt);
  ASSERT_TRUE(home.find("Snapshot Freshness Warning") == std::string::npos);
  std::filesystem::remove(temp_path, ec);
}

TEST(test_explorer_homepage_no_stale_banner_for_old_committee_snapshot) {
  // The homepage does not show the committee snapshot, and only the committee page refreshes it. An old
  // committee snapshot used to put the warning on every healthy homepage load.
  ExplorerFixture fx;
  ScopedRpcHook rpc([&](const std::string& body) { return default_rpc_handler(fx, body); });
  Config cfg = test_config();
  const auto temp_path = unique_test_cache_path("finalis-explorer-old-committee-cache-test");
  cfg.cache_path = temp_path.string();
  std::error_code ec;
  std::filesystem::remove(temp_path, ec);
  clear_runtime_caches();

  ASSERT_TRUE(fetch_committee_result(cfg, 10).value.has_value());
  {
    std::lock_guard<std::mutex> guard(g_persisted_snapshot_mu);
    g_persisted_snapshot.committee_refreshed_unix_ms = now_unix_ms() - 3600 * 1000;
  }
  const auto home = render_root(cfg);
  ASSERT_TRUE(home.find("Snapshot Freshness Warning") == std::string::npos);
  ASSERT_TRUE(home.find("<h1>Network Overview</h1>") != std::string::npos);
  std::filesystem::remove(temp_path, ec);
}

TEST(test_explorer_home_and_committee_surface_per_section_refresh_times) {
  ExplorerFixture fx;
  Config cfg = test_config();
  const auto temp_path = unique_test_cache_path("finalis-explorer-section-refresh-cache-test");
  cfg.cache_path = temp_path.string();
  std::error_code ec;
  std::filesystem::remove(temp_path, ec);

  {
    ScopedRpcHook rpc([&](const std::string& body) { return default_rpc_handler(fx, body); });
    ASSERT_TRUE(fetch_status_result(cfg).value.has_value());
    ASSERT_TRUE(fetch_committee_result(cfg, 10).value.has_value());
    (void)fetch_recent_tx_results(cfg, 8);
  }

  clear_runtime_caches();
  {
    ScopedRpcHook rpc([&](const std::string&) { return rpc_error(-32000, "rpc should not be used"); });
    load_persisted_explorer_snapshot(cfg);
    const auto home = render_root(cfg);
    ASSERT_TRUE(home.find("<div>Status Refreshed</div>") != std::string::npos);
    ASSERT_TRUE(home.find("Flow labels are inferred from inputs and outputs, not ownership proofs. Refreshed ") != std::string::npos);
    const auto committee = render_committee(cfg);
    ASSERT_TRUE(committee.find("Committee snapshot refreshed ") != std::string::npos);
  }

  std::filesystem::remove(temp_path, ec);
}

TEST(test_explorer_homepage_shows_stale_banner_when_cached_surfaces_fallback_after_rpc_failure) {
  ExplorerFixture fx;
  Config cfg = test_config();
  const auto temp_path = unique_test_cache_path("finalis-explorer-stale-banner-cache-test");
  cfg.cache_path = temp_path.string();
  std::error_code ec;
  std::filesystem::remove(temp_path, ec);

  {
    ScopedRpcHook rpc([&](const std::string& body) { return default_rpc_handler(fx, body); });
    ASSERT_TRUE(fetch_status_result(cfg).value.has_value());
    ASSERT_TRUE(fetch_committee_result(cfg, 10).value.has_value());
    (void)fetch_recent_tx_results(cfg, 8);
  }

  clear_runtime_caches();
  load_persisted_explorer_snapshot(cfg);
  {
    std::lock_guard<std::mutex> guard(g_status_cache_mu);
    g_status_cache.stored_at = std::chrono::steady_clock::now() - std::chrono::seconds(10);
  }
  {
    std::lock_guard<std::mutex> guard(g_recent_tx_cache_mu);
    g_recent_tx_cache.stored_at = std::chrono::steady_clock::now() - std::chrono::seconds(10);
  }
  {
    std::lock_guard<std::mutex> guard(g_committee_cache_mu);
    g_committee_cache.stored_at = std::chrono::steady_clock::now() - std::chrono::seconds(10);
  }

  {
    const auto prev = g_http_post_json_raw;
    g_http_post_json_raw = [&](const std::string&, const std::string&, std::string*) {
      return std::optional<std::string>(rpc_error(-32000, "upstream down"));
    };
    const auto home = render_root(cfg);
    ASSERT_TRUE(home.find("Snapshot Freshness Warning") != std::string::npos);
    ASSERT_TRUE(home.find("could not reach its node") != std::string::npos);
    ASSERT_TRUE(home.find("status error=") != std::string::npos);
    g_http_post_json_raw = prev;
  }

  std::filesystem::remove(temp_path, ec);
}

}  // namespace

namespace {

crypto::Blind32 explorer_blind(std::uint8_t b) {
  crypto::Blind32 out{};
  out.bytes.fill(b);
  return out;
}

PubKey33 explorer_point(std::uint8_t b) {
  Hash32 scalar{};
  scalar.fill(b);
  const auto pk = crypto::secp256k1_pubkey_from_scalar(scalar);
  ASSERT_TRUE(pk.has_value());
  return *pk;
}

}  // namespace

// TxV2 pages: transparent parts decode like a Tx, confidential parts show as hidden (never an amount
// or address), and the fee is the explicit TxV2 fee.
TEST(test_explorer_renders_txv2_with_hidden_confidential_parts) {
  ASSERT_TRUE(crypto::confidential_crypto_init());
  ExplorerFixture fx;
  const auto known = address::decode(fx.known_address);
  ASSERT_TRUE(known.has_value());
  const auto known_spk = address::p2pkh_script_pubkey(known->pubkey_hash);
  const auto owner = node::Node::deterministic_test_keypairs()[0];

  // Shield: spends the fixture tx output (123456789) into 100000000 transparent + 23446789 hidden + 10000 fee.
  constexpr std::uint64_t kShieldTransparent = 100'000'000ULL;
  constexpr std::uint64_t kShieldFee = 10'000ULL;
  const std::uint64_t kShieldHidden = fx.tx.outputs[0].value - kShieldTransparent - kShieldFee;
  std::string err;
  const auto conf_out = wallet::build_confidential_output(
      wallet::ConfidentialRecipient{.one_time_pubkey = explorer_point(0x61), .ephemeral_pubkey = explorer_point(0x62),
                                    .scan_tag = {}, .memo = {}},
      crypto::ConfidentialOutputSecrets{.amount = kShieldHidden, .value_blind = explorer_blind(0x63)},
      explorer_blind(0x64).bytes, &err);
  ASSERT_TRUE(conf_out.has_value());
  const auto shield = wallet::build_txv2_transparent_to_confidential(finalis::test::test_chain_domain(), 
      OutPoint{fx.tx.txid(), 0}, fx.tx.outputs[0], Bytes(owner.private_key.begin(), owner.private_key.end()),
      fx.tx.outputs[0].value, TransparentTxOutV2{kShieldTransparent, known_spk}, *conf_out, explorer_blind(0x63),
      kShieldHidden, kShieldFee, &err);
  if (!shield.has_value()) throw std::runtime_error("shield: " + err);

  // Unshield: spends a confidential coin (hidden 50000) to 45000 transparent + 5000 fee.
  const auto unshield_secret = explorer_blind(0x71);
  const auto unshield_commitment = crypto::confidential_amount_commitment(50'000, explorer_blind(0x72));
  ASSERT_TRUE(unshield_commitment.has_value());
  const auto unshield_one_time = crypto::secp256k1_pubkey_from_scalar(unshield_secret.bytes);
  ASSERT_TRUE(unshield_one_time.has_value());
  const wallet::ConfidentialOwnedCoin coin{
      .outpoint = OutPoint{shield->txid(), 1},
      .amount = 50'000,
      .spend_secret = unshield_secret,
      .value_blind = explorer_blind(0x72),
      .value_commitment = *unshield_commitment,
      .one_time_pubkey = *unshield_one_time,
  };
  const auto unshield = wallet::build_txv2_confidential_to_transparent(finalis::test::test_chain_domain(), 
      coin, TransparentTxOutV2{45'000, known_spk}, 5'000, explorer_blind(0x73).bytes, explorer_blind(0x74).bytes, &err);
  if (!unshield.has_value()) throw std::runtime_error("unshield: " + err);

  const std::string shield_txid = hex_encode32(shield->txid());
  const std::string unshield_txid = hex_encode32(unshield->txid());
  ScopedRpcHook hook([&](const std::string& body) {
    for (const auto* tx_any : {&*shield, &*unshield}) {
      const std::string id = hex_encode32(tx_any->txid());
      if (body.find(id) == std::string::npos) continue;
      if (body.find("\"method\":\"get_tx_status\"") != std::string::npos) {
        return rpc_result(std::string("{\"status\":\"finalized\",\"finalized\":true,\"height\":8,\"finalized_depth\":3,") +
                          "\"credit_safe\":true,\"transition_hash\":\"" + fx.transition_hash + "\"}");
      }
      if (body.find("\"method\":\"get_tx\"") != std::string::npos) {
        return rpc_result(std::string("{\"tx_hex\":\"") + hex_encode(tx_any->serialize()) + "\"}");
      }
    }
    return default_rpc_handler(fx, body);
  });
  const Config cfg = test_config();

  const auto shield_api = handle_request(cfg, make_http_get("/api/tx/" + shield_txid));
  ASSERT_EQ(shield_api.status, 200);
  ASSERT_TRUE(shield_api.body.find("\"amount\":" + std::to_string(kShieldTransparent)) != std::string::npos);
  ASSERT_TRUE(shield_api.body.find("\"amount\":null") != std::string::npos);
  ASSERT_TRUE(shield_api.body.find("\"decoded_kind\":\"confidential\"") != std::string::npos);
  ASSERT_TRUE(shield_api.body.find("\"fee\":" + std::to_string(kShieldFee)) != std::string::npos);
  ASSERT_TRUE(shield_api.body.find("\"amount\":" + std::to_string(kShieldHidden)) == std::string::npos);

  const auto unshield_api = handle_request(cfg, make_http_get("/api/tx/" + unshield_txid));
  ASSERT_EQ(unshield_api.status, 200);
  ASSERT_TRUE(unshield_api.body.find("\"confidential\":true") != std::string::npos);
  ASSERT_TRUE(unshield_api.body.find("\"amount\":45000") != std::string::npos);
  ASSERT_TRUE(unshield_api.body.find("\"fee\":5000") != std::string::npos);

  const auto shield_page = handle_request(cfg, make_http_get("/tx/" + shield_txid));
  ASSERT_EQ(shield_page.status, 200);
  ASSERT_TRUE(shield_page.body.find("Confidential output") != std::string::npos);
  ASSERT_TRUE(shield_page.body.find("one-time key (no address)") != std::string::npos);
  const auto unshield_page = handle_request(cfg, make_http_get("/tx/" + unshield_txid));
  ASSERT_EQ(unshield_page.status, 200);
  ASSERT_TRUE(unshield_page.body.find("confidential output (no address)") != std::string::npos);

  // A hidden amount is shown as hidden, never as the transparent remainder or as zero.
  ASSERT_TRUE(shield_api.body.find("\"flow\":{\"kind\":\"shield\"") != std::string::npos);
  ASSERT_TRUE(shield_api.body.find("\"primary_recipient\":null") != std::string::npos);
  ASSERT_TRUE(unshield_api.body.find("\"flow\":{\"kind\":\"unshield\"") != std::string::npos);
  ASSERT_TRUE(shield_page.body.find("<span class=\"label\">Amount</span><span class=\"value\">hidden") != std::string::npos);
}

namespace {

TxTimed explorer_timed_envelope(const ExplorerFixture& fx, const Bytes& refund_script) {
  TxTimed tx;
  tx.fee_input.prev_txid = fx.tx.txid();
  tx.fee_input.script_sig = Bytes(96, 0x22);
  tx.prepaid_fee = 110'000;
  tx.forfeit_bond = 10'000'000;
  tx.bond_refund_script = refund_script;
  tx.fee_change = TxOut{fx.tx.outputs[0].value - 10'110'000, refund_script};
  tx.unlock_height = 1390;
  tx.committee_epoch = 1377;
  tx.committee_root.fill(0x55);
  tx.swe_ciphertext = Bytes(500, 0x66);
  tx.swe_proof = Bytes(kTxTimedSweProofBytes, 0x77);
  tx.body_nonce.fill(0x88);
  tx.body_ciphertext = Bytes(200, 0x99);
  return tx;
}

std::string finalized_status_json(const ExplorerFixture& fx, std::uint64_t height) {
  return std::string("{\"status\":\"finalized\",\"finalized\":true,\"height\":") + std::to_string(height) +
         ",\"finalized_depth\":3,\"credit_safe\":true,\"transition_hash\":\"" + fx.transition_hash + "\"}";
}

}  // namespace

TEST(test_explorer_shows_timed_envelope_and_its_outcome) {
  ExplorerFixture fx;
  const auto known = address::decode(fx.known_address);
  ASSERT_TRUE(known.has_value());
  const auto envelope = explorer_timed_envelope(fx, address::p2pkh_script_pubkey(known->pubkey_hash));
  const std::string txid = hex_encode32(envelope.txid());
  std::string settlement = "\"settled\":false";
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find(txid) != std::string::npos) {
      if (body.find("\"method\":\"get_tx_status\"") != std::string::npos) return rpc_result(finalized_status_json(fx, 8));
      if (body.find("\"method\":\"get_tx\"") != std::string::npos) {
        return rpc_result(std::string("{\"tx_hex\":\"") + hex_encode(envelope.serialize()) +
                          "\",\"tx_version\":3,\"fee\":110000,\"timed\":{\"unlock_height\":1390,\"forfeit_bond\":10000000," +
                          settlement + "}}");
      }
    }
    return default_rpc_handler(fx, body);
  });
  const Config cfg = test_config();

  const auto pending = handle_request(cfg, make_http_get("/api/tx/" + txid));
  ASSERT_EQ(pending.status, 200);
  ASSERT_TRUE(pending.body.find("\"flow\":{\"kind\":\"timed-envelope\"") != std::string::npos);
  ASSERT_TRUE(pending.body.find("\"fee\":110000") != std::string::npos);
  ASSERT_TRUE(pending.body.find("\"primary_recipient\":null") != std::string::npos);
  ASSERT_TRUE(pending.body.find("\"unlock_height\":1390") != std::string::npos);
  ASSERT_TRUE(pending.body.find("\"outcome\":\"sealed\"") != std::string::npos);
  const auto pending_page = handle_request(cfg, make_http_get("/tx/" + txid));
  ASSERT_EQ(pending_page.status, 200);
  ASSERT_TRUE(pending_page.body.find("Time-locked envelope") != std::string::npos);
  ASSERT_TRUE(pending_page.body.find("Sealed until block 1390") != std::string::npos);

  // A sealed envelope's outcome is still to come: it must not be served from the snapshot once settled.
  settlement = "\"settled\":true,\"settlement_height\":1391,\"outcome\":\"forfeited\"";
  const auto forfeited = handle_request(cfg, make_http_get("/api/tx/" + txid));
  ASSERT_EQ(forfeited.status, 200);
  ASSERT_TRUE(forfeited.body.find("\"outcome\":\"forfeited\"") != std::string::npos);
  ASSERT_TRUE(forfeited.body.find("\"settlement_height\":1391") != std::string::npos);
  const auto forfeited_page = handle_request(cfg, make_http_get("/tx/" + txid));
  ASSERT_TRUE(forfeited_page.body.find("Bond forfeited") != std::string::npos);
}

TEST(test_explorer_shows_the_data_a_sealed_envelope_published) {
  ExplorerFixture fx;
  const auto known = address::decode(fx.known_address);
  ASSERT_TRUE(known.has_value());
  const auto text_envelope = explorer_timed_envelope(fx, address::p2pkh_script_pubkey(known->pubkey_hash));
  auto binary_envelope = text_envelope;
  binary_envelope.unlock_height = 1391;
  const std::string text_txid = hex_encode32(text_envelope.txid());
  const std::string binary_txid = hex_encode32(binary_envelope.txid());
  const std::string text = "bid <b>500</b> & more";
  const std::string text_hex = hex_encode(Bytes(text.begin(), text.end()));
  const std::string binary_hex = "00ff10";
  ScopedRpcHook hook([&](const std::string& body) {
    for (const TxTimed* e : {&text_envelope, static_cast<const TxTimed*>(&binary_envelope)}) {
      const std::string txid = hex_encode32(e->txid());
      if (body.find(txid) == std::string::npos) continue;
      const std::string data_hex = e == &text_envelope ? text_hex : binary_hex;
      if (body.find("\"method\":\"get_tx_status\"") != std::string::npos) return rpc_result(finalized_status_json(fx, 8));
      if (body.find("\"method\":\"get_timed_reveal\"") != std::string::npos) {
        return rpc_result("{\"txid\":\"" + txid + "\",\"revealed\":true,\"height\":1392,\"data_hex\":\"" + data_hex + "\"}");
      }
      if (body.find("\"method\":\"get_tx\"") != std::string::npos) {
        return rpc_result(std::string("{\"tx_hex\":\"") + hex_encode(e->serialize()) +
                          "\",\"tx_version\":3,\"fee\":110000,\"timed\":{\"unlock_height\":" +
                          std::to_string(e->unlock_height) +
                          ",\"forfeit_bond\":10000000,\"settled\":true,\"settlement_height\":1392,\"outcome\":\"revealed\"}}");
      }
    }
    return default_rpc_handler(fx, body);
  });
  const Config cfg = test_config();

  const auto api = handle_request(cfg, make_http_get("/api/tx/" + text_txid));
  ASSERT_EQ(api.status, 200);
  ASSERT_TRUE(api.body.find("\"revealed_data_hex\":\"" + text_hex + "\"") != std::string::npos);
  const auto page = handle_request(cfg, make_http_get("/tx/" + text_txid));
  ASSERT_EQ(page.status, 200);
  ASSERT_TRUE(page.body.find("Opened: data published, bond refunded") != std::string::npos);
  ASSERT_TRUE(page.body.find("Published data") != std::string::npos);
  ASSERT_TRUE(page.body.find("bid &lt;b&gt;500&lt;/b&gt; &amp; more") != std::string::npos);
  ASSERT_TRUE(page.body.find("<b>500</b>") == std::string::npos);

  const auto binary_page = handle_request(cfg, make_http_get("/tx/" + binary_txid));
  ASSERT_EQ(binary_page.status, 200);
  ASSERT_TRUE(binary_page.body.find("Published data (hex)") != std::string::npos);
  ASSERT_TRUE(binary_page.body.find(binary_hex) != std::string::npos);
}

TEST(test_explorer_decodes_height_locked_output) {
  ExplorerFixture fx;
  const auto known = address::decode(fx.known_address);
  const auto recipient = address::decode(fx.empty_address);
  ASSERT_TRUE(known.has_value() && recipient.has_value());
  Tx lock;
  lock.inputs.push_back(TxIn{fx.tx.txid(), 0, Bytes{}, 0xFFFFFFFF});
  lock.outputs.push_back(TxOut{100'000'000, height_lock_script_pubkey(1373, recipient->pubkey_hash)});
  lock.outputs.push_back(TxOut{23'446'789, address::p2pkh_script_pubkey(known->pubkey_hash)});
  const std::string txid = hex_encode32(lock.txid());
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find(txid) != std::string::npos) {
      if (body.find("\"method\":\"get_tx_status\"") != std::string::npos) return rpc_result(finalized_status_json(fx, 8));
      if (body.find("\"method\":\"get_tx\"") != std::string::npos) {
        return rpc_result(std::string("{\"tx_hex\":\"") + hex_encode(lock.serialize()) +
                          "\",\"decoded_outputs\":[{\"amount\":100000000,\"address\":null,\"decoded_kind\":null},"
                          "{\"amount\":23446789,\"address\":\"" + fx.known_address + "\",\"decoded_kind\":null}]}");
      }
    }
    return default_rpc_handler(fx, body);
  });
  const Config cfg = test_config();
  const auto api = handle_request(cfg, make_http_get("/api/tx/" + txid));
  ASSERT_EQ(api.status, 200);
  ASSERT_TRUE(api.body.find("\"decoded_kind\":\"height_lock\"") != std::string::npos);
  ASSERT_TRUE(api.body.find("\"unlock_height\":1373") != std::string::npos);
  ASSERT_TRUE(api.body.find("\"flow\":{\"kind\":\"transfer-with-change\"") != std::string::npos);
  ASSERT_TRUE(api.body.find("\"primary_recipient\":\"" + fx.empty_address + "\"") != std::string::npos);
  const auto page = handle_request(cfg, make_http_get("/tx/" + txid));
  ASSERT_TRUE(page.body.find("Height-locked until block 1373") != std::string::npos);
  // The headline amount is what was sent, not the sender's change.
  ASSERT_TRUE(page.body.find("<span class=\"label\">Amount</span><span class=\"value\">" + format_amount(100'000'000)) != std::string::npos);
}

TEST(test_explorer_transition_lists_timed_envelope_and_opened_body) {
  ExplorerFixture fx;
  FrontierTransition transition = make_test_transition(7);
  transition.prev_frontier = 0;
  transition.next_frontier = 1;
  const std::string transition_hash = hex_encode32(transition.transition_id());
  const std::string envelope_txid(64, 'c');
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"get_transition_by_height\"") != std::string::npos ||
        body.find("\"method\":\"get_transition\"") != std::string::npos) {
      return rpc_result(std::string("{\"height\":7,\"hash\":\"") + transition_hash + "\",\"transition_hash\":\"" +
                        transition_hash + "\",\"transition_hex\":\"" + hex_encode(transition.serialize()) + "\"}");
    }
    if (body.find("\"method\":\"get_ingress_record\"") != std::string::npos) {
      return rpc_result(std::string("{\"seq\":1,\"present\":true,\"txid\":\"") + envelope_txid + "\"}");
    }
    if (body.find("\"method\":\"get_timed_settlements\"") != std::string::npos) {
      return rpc_result(std::string("{\"height\":7,\"items\":[{\"txid\":\"") + std::string(64, 'd') +
                        "\",\"outcome\":\"applied\",\"body_txid\":\"" + fx.txid + "\"}]}");
    }
    return default_rpc_handler(fx, body);
  });
  const Config cfg = test_config();
  const auto api = handle_request(cfg, make_http_get("/api/transition/7"));
  ASSERT_EQ(api.status, 200);
  ASSERT_TRUE(api.body.find(envelope_txid) != std::string::npos);
  ASSERT_TRUE(api.body.find(fx.txid) != std::string::npos);
  ASSERT_TRUE(api.body.find("\"tx_count\":2") != std::string::npos);
}

namespace {

std::string summary_item_json(const std::string& txid, std::uint64_t height, const std::string& flow_kind,
                              std::uint64_t finalized_out) {
  return std::string("{\"txid\":\"") + txid + "\",\"height\":" + std::to_string(height) +
         ",\"status_label\":\"FINALIZED (CREDIT SAFE)\",\"credit_safe\":true,\"finalized_depth\":4,\"finalized_out\":" +
         std::to_string(finalized_out) + ",\"total_out\":" + std::to_string(finalized_out) +
         ",\"fee\":1000,\"input_count\":1,\"output_count\":1,\"primary_sender\":null,\"primary_recipient\":null,"
         "\"recipient_count\":0,\"recipients\":[],\"flow_kind\":\"" + flow_kind + "\",\"flow_summary\":\"test\"}";
}

std::string transition_with_records_json(const FrontierTransition& transition, std::uint64_t height) {
  const std::string hash = hex_encode32(transition.transition_id());
  return std::string("{\"height\":") + std::to_string(height) + ",\"hash\":\"" + hash + "\",\"transition_hash\":\"" + hash +
         "\",\"transition_hex\":\"" + hex_encode(transition.serialize()) + "\"}";
}

}  // namespace

TEST(test_explorer_home_list_keeps_sealed_and_hidden_amounts_out) {
  ExplorerFixture fx;
  const std::string envelope(64, 'a');
  const std::string shield(64, 'b');
  const std::string confidential(64, 'c');
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"get_recent_tx_summaries\"") != std::string::npos) {
      return rpc_result(std::string("{\"items\":[") + summary_item_json(envelope, 9, "timed-envelope", 79'678'000) + "," +
                        summary_item_json(shield, 8, "shield", 49'799'000) + "," +
                        summary_item_json(confidential, 7, "confidential", 0) + "]}");
    }
    return default_rpc_handler(fx, body);
  });
  const Config cfg = test_config();
  const auto page = handle_request(cfg, make_http_get("/"));
  ASSERT_EQ(page.status, 200);
  // Both numbers are the sender's change, not an amount anyone sent.
  ASSERT_TRUE(page.body.find(format_amount(79'678'000)) == std::string::npos);
  ASSERT_TRUE(page.body.find(format_amount(49'799'000)) == std::string::npos);
  ASSERT_TRUE(page.body.find("<span class=\"muted\">sealed</span>") != std::string::npos);
  ASSERT_TRUE(page.body.find("<span class=\"muted\">hidden</span>") != std::string::npos);
}

TEST(test_explorer_transition_amount_counts_public_transfers_only) {
  ExplorerFixture fx;
  const std::string envelope(64, 'c');
  const std::string confidential(64, 'e');
  const std::string transparent(64, 'd');

  FrontierTransition mixed = make_test_transition(31);
  mixed.prev_frontier = 0;
  mixed.next_frontier = 1;
  FrontierTransition all_hidden = make_test_transition(32);
  all_hidden.prev_frontier = 1;
  all_hidden.next_frontier = 2;

  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find("\"method\":\"get_transition_by_height\"") != std::string::npos ||
        body.find("\"method\":\"get_transition\"") != std::string::npos) {
      const bool is_mixed = body.find("31") != std::string::npos || body.find(hex_encode32(mixed.transition_id())) != std::string::npos;
      return rpc_result(is_mixed ? transition_with_records_json(mixed, 31) : transition_with_records_json(all_hidden, 32));
    }
    if (body.find("\"method\":\"get_ingress_record\"") != std::string::npos) {
      const bool first = body.find("\"seq\":1") != std::string::npos;
      return rpc_result(std::string("{\"present\":true,\"txid\":\"") + (first ? envelope : confidential) + "\"}");
    }
    if (body.find("\"method\":\"get_timed_settlements\"") != std::string::npos) {
      if (body.find("31") == std::string::npos) return rpc_result("{\"height\":32,\"items\":[]}");
      return rpc_result(std::string("{\"height\":31,\"items\":[{\"txid\":\"") + std::string(64, 'f') +
                        "\",\"outcome\":\"applied\",\"body_txid\":\"" + transparent + "\"}]}");
    }
    if (body.find("\"method\":\"get_tx_summaries\"") != std::string::npos) {
      return rpc_result(std::string("{\"items\":[") + summary_item_json(envelope, 31, "timed-envelope", 79'678'000) + "," +
                        summary_item_json(confidential, 32, "confidential", 0) + "," +
                        summary_item_json(transparent, 31, "direct-transfer", 50'000'000) + "]}");
    }
    return default_rpc_handler(fx, body);
  });
  const Config cfg = test_config();

  const auto mixed_page = handle_request(cfg, make_http_get("/transition/31"));
  ASSERT_EQ(mixed_page.status, 200);
  ASSERT_TRUE(mixed_page.body.find("<span class=\"label\">Amount</span><span class=\"value\">" + format_amount(50'000'000)) !=
              std::string::npos);
  ASSERT_TRUE(mixed_page.body.find("public outputs, 1 hidden") != std::string::npos);
  const auto mixed_api = handle_request(cfg, make_http_get("/api/transition/31"));
  ASSERT_TRUE(mixed_api.body.find("\"finalized_out\":50000000") != std::string::npos);
  ASSERT_TRUE(mixed_api.body.find("\"hidden_tx_count\":1") != std::string::npos);

  const auto hidden_page = handle_request(cfg, make_http_get("/transition/32"));
  ASSERT_EQ(hidden_page.status, 200);
  ASSERT_TRUE(hidden_page.body.find("<span class=\"label\">Amount</span><span class=\"value\">hidden") != std::string::npos);
  ASSERT_TRUE(hidden_page.body.find(format_amount(0)) == std::string::npos);
}

TEST(test_explorer_explains_an_inheritance_lock) {
  ExplorerFixture fx;
  const auto owner = address::decode(fx.known_address);
  const auto heir = address::decode(fx.empty_address);
  ASSERT_TRUE(owner.has_value() && heir.has_value());
  Tx lock;
  lock.inputs.push_back(TxIn{fx.tx.txid(), 0, Bytes{}, 0xFFFFFFFF});
  lock.outputs.push_back(TxOut{70'000'000, inheritance_lock_script_pubkey(1541, owner->pubkey_hash, heir->pubkey_hash)});
  const std::string txid = hex_encode32(lock.txid());
  ScopedRpcHook hook([&](const std::string& body) {
    if (body.find(txid) != std::string::npos) {
      if (body.find("\"method\":\"get_tx_status\"") != std::string::npos) return rpc_result(finalized_status_json(fx, 8));
      if (body.find("\"method\":\"get_tx\"") != std::string::npos) {
        return rpc_result(std::string("{\"tx_hex\":\"") + hex_encode(lock.serialize()) + "\"}");
      }
    }
    return default_rpc_handler(fx, body);
  });
  const Config cfg = test_config();
  const auto api = handle_request(cfg, make_http_get("/api/tx/" + txid));
  ASSERT_EQ(api.status, 200);
  ASSERT_TRUE(api.body.find("\"owner_address\":\"" + fx.known_address + "\"") != std::string::npos);
  ASSERT_TRUE(api.body.find("\"unlock_height\":1541") != std::string::npos);
  const auto page = handle_request(cfg, make_http_get("/tx/" + txid));
  ASSERT_TRUE(page.body.find("Inheritance lock") != std::string::npos);
  ASSERT_TRUE(page.body.find("Owner " + fx.known_address + " can spend at any height") != std::string::npos);
  ASSERT_TRUE(page.body.find("heir from block 1541") != std::string::npos);
  ASSERT_TRUE(page.body.find("Height-locked until block") == std::string::npos);

  // A cached result keeps the owner.
  const auto cached = handle_request(cfg, make_http_get("/api/tx/" + txid));
  ASSERT_TRUE(cached.body.find("\"owner_address\":\"" + fx.known_address + "\"") != std::string::npos);
}

TEST(test_explorer_stop_wakes_a_blocked_accept) {
  ASSERT_TRUE(finalis::net::ensure_sockets());
  const auto listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
  ASSERT_TRUE(finalis::net::valid_socket(listen_fd));
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  ASSERT_TRUE(::bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
  ASSERT_TRUE(::listen(listen_fd, 4) == 0);

  g_stop = 0;
  std::atomic<bool> returned{false};
  std::atomic<bool> accepted{false};
  std::thread accepting([&] {
    sockaddr_in client{};
    socklen_t len = sizeof(client);
    accepted = finalis::net::valid_socket(accept_until_stop(listen_fd, &client, &len));
    returned = true;
  });
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  ASSERT_TRUE(!returned.load());
  on_signal(SIGTERM);
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(5 * kAcceptPollMs);
  while (!returned.load() && std::chrono::steady_clock::now() < deadline) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  const bool stopped = returned.load();
  if (!stopped) g_stop = 1;
  accepting.join();
  g_stop = 0;
  finalis::net::close_socket(listen_fd);
  ASSERT_TRUE(stopped);
  ASSERT_TRUE(!accepted.load());
}

TEST(test_explorer_stop_waits_for_client_sessions) {
  ASSERT_TRUE(drain_client_sessions(0));
  const Config cfg = test_config();
  ASSERT_TRUE(try_admit_client(cfg, "203.0.113.9"));
  ASSERT_TRUE(!drain_client_sessions(30));
  std::thread session([] {
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    release_client("203.0.113.9");
  });
  const bool drained = drain_client_sessions(5'000);
  session.join();
  ASSERT_TRUE(drained);
}

TEST(test_explorer_ignores_results_cached_by_an_older_version) {
  ExplorerFixture fx;
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  const Config cfg = test_config();
  ASSERT_EQ(handle_request(cfg, make_http_get("/api/tx/" + fx.txid)).status, 200);
  {
    std::lock_guard<std::mutex> guard(g_persisted_snapshot_mu);
    ASSERT_TRUE(!g_persisted_snapshot.tx_index.empty());
    g_persisted_snapshot.tx_index.front().object_value.erase("view_version");
  }
  ASSERT_TRUE(!find_persisted_tx_result(fx.txid).has_value());
}

TEST(test_explorer_participant_count_counts_each_address_once) {
  // X1 (fixed 2026-11-04, tests/KNOWN_DEFECTS.md): participant_count added the input and output address
  // sets, so change back to the sender counts the sender twice (live: sealed envelope ad911c5a…,
  // one address, participant_count 2).
  TxInputResult in;
  in.prev_txid = std::string(64, 'a');
  in.address = "alice";
  in.amount = 100;
  TxOutputResult change;
  change.amount = 40;
  change.address = "alice";
  TxOutputResult pay;
  pay.amount = 50;
  pay.address = "bob";
  ASSERT_EQ(classify_tx_flow({in}, {change}).participant_count.value_or(0), 1u);
  ASSERT_EQ(classify_tx_flow({in}, {pay, change}).participant_count.value_or(0), 2u);
}

TEST(test_explorer_tx_reports_its_transition_timestamp) {
  // X2 (fixed 2026-11-04, tests/KNOWN_DEFECTS.md): /api/tx never set "timestamp" (only transitions did),
  // so every live transaction reported null and the tx page has no Time row (live: h=2191, h=2466).
  ExplorerFixture fx;
  fx.transition.timestamp = 1793726271;
  fx.transition_hash = hex_encode32(fx.transition.transition_id());
  ScopedRpcHook hook([&](const std::string& body) { return default_rpc_handler(fx, body); });
  const Config cfg = test_config();
  const auto tx_ok = handle_request(cfg, make_http_get("/api/tx/" + fx.txid));
  ASSERT_EQ(tx_ok.status, 200);
  ASSERT_TRUE(tx_ok.body.find("\"height\":7") != std::string::npos);
  ASSERT_TRUE(tx_ok.body.find("\"timestamp\":1793726271") != std::string::npos);
}
