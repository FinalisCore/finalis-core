// SPDX-License-Identifier: MIT

#include "support/test_chain_domain.hpp"
#include "test_framework.hpp"
#include "support/test_genesis.hpp"
#include "support/test_paths.hpp"

#ifndef _WIN32
#include <unistd.h>
#else
#include <process.h>
#define getpid _getpid
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <regex>
#include <set>
#include <thread>

#include "common/address.hpp"
#include "common/version.hpp"
#include "consensus/availability_retention.hpp"
#include "consensus/ingress.hpp"
#include "consensus/validator_registry.hpp"
#include "common/socket_compat.hpp"
#include "crypto/hash.hpp"
#include "genesis/genesis.hpp"
#include "common/keystore.hpp"
#include "common/minijson.hpp"
#include "lightserver/client.hpp"
#include "lightserver/server.hpp"
#include "mempool/mempool.hpp"
#include "node/node.hpp"
#include "p2p/framing.hpp"
#include "p2p/messages.hpp"
#include "storage/db.hpp"
#include "storage/snapshot.hpp"
#include "crypto/smt.hpp"
#include "utxo/signing.hpp"
#include "wallet/pending_sends.hpp"
#include "wallet/confidential_builder.hpp"
#include "wallet/utxo_selection.hpp"

using namespace finalis;

namespace {

// The chain domain a lightserver on the database at `db_path` validates transaction signatures under
// (its chain_id_).
Hash32 db_chain_domain(const std::string& db_path, const NetworkConfig& net = mainnet_network()) {
  storage::DB db;
  if (!db.open_readonly(db_path)) throw std::runtime_error("cannot open " + db_path);
  return consensus_chain_domain(net, ChainId::from_config_and_db(net, db));
}

constexpr auto kClusterFinalizationTimeout = std::chrono::seconds(120);

using finalis::test::unique_test_base;

std::array<std::uint8_t, 32> deterministic_seed_for_node_id(int node_id) {
  std::array<std::uint8_t, 32> seed{};
  const int i = node_id + 1;
  for (std::size_t j = 0; j < seed.size(); ++j) seed[j] = static_cast<std::uint8_t>(i * 19 + static_cast<int>(j));
  return seed;
}

bool write_mainnet_genesis_file(const std::string& path, std::size_t n_validators = 1) {
  const auto keys = node::Node::deterministic_test_keypairs();
  if (keys.size() < n_validators) return false;

  genesis::Document d;
  d.version = genesis::kGenesisVersion;
  d.network_name = "mainnet";
  d.protocol_version = mainnet_network().protocol_version;
  d.network_id = mainnet_network().network_id;
  d.magic = mainnet_network().magic;
  d.genesis_time_unix = 1735689600ULL;
  d.initial_height = 0;
  d.initial_active_set_size = static_cast<std::uint32_t>(n_validators);
  d.initial_committee_params.min_committee = static_cast<std::uint32_t>(n_validators);
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(mainnet_network().max_committee);
  d.initial_committee_params.sizing_rule = "min(MAX_COMMITTEE,ACTIVE_SIZE)";
  d.initial_committee_params.c = 2;
  d.monetary_params_ref = "README.md#monetary-policy-7m-hard-cap";
  d.seeds = mainnet_network().default_seeds;
  d.note = "lightserver-tests";
  d.initial_validators.clear();
  for (std::size_t i = 0; i < n_validators; ++i) d.initial_validators.push_back(keys[i].public_key);

  std::filesystem::create_directories(std::filesystem::path(path).parent_path());
  std::ofstream out(path, std::ios::trunc);
  if (!out.good()) return false;
  finalis::test::fill_test_genesis_bls(d);
  out << genesis::to_json(d);
  return out.good();
}

struct Cluster {
  std::vector<std::unique_ptr<node::Node>> nodes;
  Cluster() = default;
  Cluster(const Cluster&) = delete;
  Cluster& operator=(const Cluster&) = delete;
  Cluster(Cluster&&) = default;
  Cluster& operator=(Cluster&&) = default;
  ~Cluster() {
    for (auto& n : nodes) {
      if (n) n->stop();
    }
  }
};

// Ephemeral loopback ports for cluster P2P; released before use, so duplicates are rejected.
std::vector<std::uint16_t> reserve_loopback_ports(int count) {
  std::vector<std::uint16_t> ports;
  for (int attempt = 0; static_cast<int>(ports.size()) < count && attempt < count * 8; ++attempt) {
    if (!finalis::net::ensure_sockets()) break;
    auto fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (!finalis::net::valid_socket(fd)) break;
    (void)finalis::net::set_reuseaddr(fd);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(0);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    std::uint16_t port = 0;
    if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
      sockaddr_in bound{};
      socklen_t len = sizeof(bound);
      if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len) == 0) port = ntohs(bound.sin_port);
    }
    finalis::net::close_socket(fd);
    if (port != 0 && std::find(ports.begin(), ports.end(), port) == ports.end()) ports.push_back(port);
  }
  if (static_cast<int>(ports.size()) != count) throw std::runtime_error("reserve_loopback_ports failed");
  return ports;
}

Cluster make_cluster(const std::string& base, int node_count = 4) {
  std::error_code ec;
  std::filesystem::remove_all(base, ec);
  std::filesystem::create_directories(base);
  const std::string gpath = base + "/genesis.json";
  if (!write_mainnet_genesis_file(gpath, static_cast<std::size_t>(node_count))) {
    throw std::runtime_error("failed to write genesis");
  }

  Cluster c;
  c.nodes.reserve(static_cast<std::size_t>(node_count));
  // Validators must exchange proposals and votes over loopback P2P to reach quorum.
  const auto ports = reserve_loopback_ports(node_count);
  for (int i = 0; i < node_count; ++i) {
    node::NodeConfig cfg;
    cfg.allow_unencrypted_keystore = true;  // test fixture: no passphrase
    cfg.node_id = i;
    cfg.disable_p2p = false;
    cfg.listen = true;
    cfg.bind_ip = "127.0.0.1";
    cfg.dns_seeds = false;
    cfg.network.default_seeds.clear();  // keep test nodes off the public mainnet seeds
    for (int j = 0; j < i; ++j) cfg.peers.push_back("127.0.0.1:" + std::to_string(ports[static_cast<std::size_t>(j)]));
    // Match the accelerated timing used by the integration harness. These
    // tests are asserting finalized progression inside seconds, not mainnet's
    // multi-minute production cadence.
    cfg.network.min_block_interval_ms = 100;
    cfg.network.round_timeout_ms = 200;
    cfg.p2p_port = ports[static_cast<std::size_t>(i)];
    cfg.db_path = base + "/node" + std::to_string(i);
    cfg.max_committee = static_cast<std::size_t>(node_count);
    cfg.genesis_path = gpath;
    cfg.allow_unsafe_genesis_override = true;
    cfg.validator_key_file = cfg.db_path + "/keystore/validator.json";
    cfg.validator_passphrase = "test-pass";
    keystore::ValidatorKey created_key;
    std::string kerr;
    if (!keystore::create_validator_keystore(cfg.validator_key_file, cfg.validator_passphrase, "mainnet", "sc",
                                             deterministic_seed_for_node_id(i), &created_key, &kerr)) {
      throw std::runtime_error("failed to create validator keystore");
    }
    auto n = std::make_unique<node::Node>(cfg);
    if (!n->init()) throw std::runtime_error("cluster init failed");
    c.nodes.push_back(std::move(n));
  }
  for (auto& n : c.nodes) n->start();
  return c;
}

std::optional<std::string> json_string_field(const std::string& s, const std::string& key) {
  const std::regex re("\"" + key + "\"\\s*:\\s*\"([^\"]*)\"");
  std::smatch m;
  if (!std::regex_search(s, m, re) || m.size() < 2) return std::nullopt;
  return m[1].str();
}

std::vector<std::string> json_string_array_field(const std::string& s, const std::string& key) {
  std::vector<std::string> out;
  const std::regex outer_re("\"" + key + "\"\\s*:\\s*\\[(.*?)\\]");
  std::smatch outer;
  if (!std::regex_search(s, outer, outer_re) || outer.size() < 2) return out;
  const std::string body = outer[1].str();
  const std::regex item_re("\"([0-9a-fA-F]+)\"");
  for (std::sregex_iterator it(body.begin(), body.end(), item_re), end; it != end; ++it) {
    out.push_back((*it)[1].str());
  }
  return out;
}

bool wait_for(const std::function<bool()>& pred, std::chrono::milliseconds timeout) {
  const auto start = std::chrono::steady_clock::now();
  while (std::chrono::steady_clock::now() - start < timeout) {
    if (pred()) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
  }
  return pred();
}

std::optional<std::string> http_post_rpc(const std::string& host, std::uint16_t port, const std::string& body,
                                         const std::string& extra_headers = "") {
  if (!finalis::net::ensure_sockets()) return std::nullopt;
  addrinfo hints{};
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  if (::getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) return std::nullopt;
  auto fd = finalis::net::kInvalidSocket;
  for (addrinfo* it = res; it != nullptr; it = it->ai_next) {
    fd = ::socket(it->ai_family, it->ai_socktype, it->ai_protocol);
    if (!finalis::net::valid_socket(fd)) continue;
    (void)finalis::net::set_socket_timeouts(fd, 15'000);
    if (::connect(fd, it->ai_addr, it->ai_addrlen) == 0) break;
    finalis::net::close_socket(fd);
    fd = finalis::net::kInvalidSocket;
  }
  ::freeaddrinfo(res);
  if (!finalis::net::valid_socket(fd)) return std::nullopt;

  std::string req = "POST /rpc HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\nContent-Length: " +
                    std::to_string(body.size()) + "\r\nConnection: close\r\n" + extra_headers + "\r\n" + body;
  if (!p2p::write_all(fd, reinterpret_cast<const std::uint8_t*>(req.data()), req.size())) {
    finalis::net::close_socket(fd);
    return std::nullopt;
  }
  std::string resp;
  std::array<char, 4096> buf{};
  while (true) {
    const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
    if (n <= 0) break;
    resp.append(buf.data(), static_cast<size_t>(n));
  }
  finalis::net::close_socket(fd);
  const auto pos = resp.find("\r\n\r\n");
  if (pos == std::string::npos) return std::nullopt;
  return resp.substr(pos + 4);
}

}  // namespace

TEST(test_lightserver_parse_args_rejects_mainnet_flag) {
  std::vector<std::string> args = {"finalis-lightserver", "--mainnet"};
  std::vector<char*> argv;
  argv.reserve(args.size());
  for (auto& s : args) argv.push_back(s.data());
  ASSERT_TRUE(!lightserver::parse_args(static_cast<int>(argv.size()), argv.data()).has_value());
}

TEST(test_lightserver_indexing_after_finalization) {
  const std::string base = unique_test_base("/tmp/finalis_light_idx");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));

  genesis::Document d;
  d.version = genesis::kGenesisVersion;
  d.network_name = "mainnet";
  d.protocol_version = mainnet_network().protocol_version;
  d.network_id = mainnet_network().network_id;
  d.magic = mainnet_network().magic;
  d.genesis_time_unix = 1735689600ULL;
  d.initial_height = 0;
  d.initial_active_set_size = 1;
  d.initial_committee_params.min_committee = 1;
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(mainnet_network().max_committee);
  d.initial_committee_params.sizing_rule = "min(MAX_COMMITTEE,ACTIVE_SIZE)";
  d.initial_committee_params.c = 2;
  d.monetary_params_ref = "test";
  d.seeds = {};
  d.note = "lightserver-indexing-direct";
  d.initial_validators.push_back(node::Node::deterministic_test_keypairs()[0].public_key);
  finalis::test::fill_test_genesis_bls(d);
  const auto genesis_json = genesis::to_json(d);
  ASSERT_TRUE(db.put(storage::key_genesis_json(), Bytes(genesis_json.begin(), genesis_json.end())));

  Hash32 tip_hash{};
  tip_hash[31] = 0xA7;
  ASSERT_TRUE(db.set_tip(storage::TipState{7, tip_hash}));
  ASSERT_TRUE(db.set_height_hash(7, tip_hash));

  const auto keys = node::Node::deterministic_test_keypairs();
  ASSERT_TRUE(keys.size() >= 2);
  OutPoint spend_op{};
  spend_op.txid[31] = 0x11;
  spend_op.index = 0;
  const std::uint64_t fee = 1000;
  const TxOut spend_out{
      10'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[0].public_key.begin(), keys[0].public_key.end())))};
  const std::size_t sender_index = 0;
  const auto recipient_index = std::size_t{1};
  const auto recipient_pkh = crypto::h160(Bytes(keys[recipient_index].public_key.begin(), keys[recipient_index].public_key.end()));
  std::vector<TxOut> outs{TxOut{spend_out.value - fee, address::p2pkh_script_pubkey(recipient_pkh)}};
  auto tx = build_signed_p2pkh_tx_single_input(finalis::test::test_chain_domain(), spend_op, spend_out, keys[sender_index].private_key, outs);
  ASSERT_TRUE(tx.has_value());
  const Hash32 txid = tx->txid();
  ASSERT_TRUE(db.put_tx_index(txid, 7, 0, tx->serialize()));
  auto loc = db.get_tx_index(txid);
  ASSERT_TRUE(loc.has_value());
  ASSERT_TRUE(loc->tx_bytes == tx->serialize());

  const Hash32 sh = crypto::sha256(address::p2pkh_script_pubkey(recipient_pkh));
  ASSERT_TRUE(db.put_script_utxo(sh, OutPoint{txid, 0}, outs[0], 7));
  ASSERT_TRUE(db.add_script_history(sh, 7, txid));
  ASSERT_TRUE(db.flush());
  auto utxos = db.get_script_utxos(sh);
  ASSERT_TRUE(!utxos.empty());
  bool found = false;
  for (const auto& u : utxos) {
    if (u.outpoint.txid == txid && u.outpoint.index == 0) found = true;
  }
  ASSERT_TRUE(found);

}

TEST(test_finality_certificate_persisted_separately) {
  const std::string base = unique_test_base("/tmp/finalis_light_cert_db");
  auto cluster = make_cluster(base);
  auto& node = *cluster.nodes[0];
  ASSERT_TRUE(wait_for([&]() { return node.status().height >= 6; }, kClusterFinalizationTimeout));

  storage::DB db;
  ASSERT_TRUE(db.open_readonly(base + "/node0"));
  auto tip = db.get_tip();
  ASSERT_TRUE(tip.has_value());

  auto cert = db.get_finality_certificate_by_height(tip->height);
  ASSERT_TRUE(cert.has_value());
  ASSERT_EQ(cert->height, tip->height);
  ASSERT_EQ(cert->block_id, tip->hash);
  ASSERT_EQ(cert->quorum_threshold, consensus::quorum_threshold(cert->committee_members.size()));
  ASSERT_TRUE(cert->signatures.size() >= cert->quorum_threshold);

  std::set<PubKey32> committee(cert->committee_members.begin(), cert->committee_members.end());
  for (const auto& sig : cert->signatures) {
    ASSERT_TRUE(committee.find(sig.validator_pubkey) != committee.end());
  }
}

TEST(test_lightserver_basic_live_rpc_surface) {
  const std::string base = unique_test_base("/tmp/finalis_light_rpc");
  auto cluster = make_cluster(base);
  auto& nodes = cluster.nodes;
  auto& node = nodes[0];
  ASSERT_TRUE(wait_for([&]() {
    for (const auto& n : nodes) {
      if (n->status().height < 6) return false;
    }
    return true;
  }, kClusterFinalizationTimeout));
  const auto pinned_tip = nodes[0]->status();
  const auto blk_height = pinned_tip.height;
  const auto blk_hash = pinned_tip.transition_hash;

  lightserver::Config lcfg;
  lcfg.db_path = base + "/node0";
  lcfg.bind_ip = "127.0.0.1";
  lcfg.max_committee = 1;
  lcfg.tx_relay_host = "127.0.0.1";
  lcfg.tx_relay_port = 29999;  // expected to be unavailable in test env
  auto ls = std::make_unique<lightserver::Server>(lcfg);
  ASSERT_TRUE(ls->init());

  auto tip_resp = ls->handle_rpc_for_test(R"({"jsonrpc":"2.0","id":1,"method":"get_tip","params":{}})");
  ASSERT_TRUE(tip_resp.find("\"height\"") != std::string::npos);
  ASSERT_TRUE(tip_resp.find("\"hash\"") != std::string::npos);
  auto status_resp = ls->handle_rpc_for_test(R"({"jsonrpc":"2.0","id":11,"method":"get_status","params":{}})");
  ASSERT_TRUE(status_resp.find("\"uptime_s\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"version\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"network_name\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"network_id\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"magic\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"protocol_version\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"feature_flags\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"genesis_hash\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"genesis_source\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"finalized_tip\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"finalized_height\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"finalized_transition_hash\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"ticket_pow\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"nonce_search_limit\":4096") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"sync\"") != std::string::npos);

  auto committee_resp =
      ls->handle_rpc_for_test(R"({"jsonrpc":"2.0","id":3,"method":"get_committee","params":{"height":1}})");
  ASSERT_TRUE(committee_resp.find("result") != std::string::npos);
  auto committee_verbose_resp =
      ls->handle_rpc_for_test(R"({"jsonrpc":"2.0","id":31,"method":"get_committee","params":{"height":1,"verbose":true}})");
  ASSERT_TRUE(committee_verbose_resp.find("\"members\"") != std::string::npos);
  ASSERT_TRUE(committee_verbose_resp.find("\"ticket_pow\"") != std::string::npos);
  ASSERT_TRUE(committee_verbose_resp.find("\"representative_pubkey\"") != std::string::npos);

  const std::string blk_q = std::string(R"({"jsonrpc":"2.0","id":7,"method":"get_transition","params":{"hash":")") +
                            hex_encode32(blk_hash) + R"("}})";
  auto bresp = ls->handle_rpc_for_test(blk_q);
  ASSERT_TRUE(bresp.find("transition_hex") != std::string::npos);
  ASSERT_TRUE(bresp.find("\"transition_hash\":\"" + hex_encode32(blk_hash) + "\"") != std::string::npos);

  const std::string blk_by_height_q =
      std::string(R"({"jsonrpc":"2.0","id":71,"method":"get_transition_by_height","params":{"height":)") +
      std::to_string(blk_height) + "}}";
  const auto bresp2 = ls->handle_rpc_for_test(blk_by_height_q);
  ASSERT_TRUE(bresp2.find("\"hash\":\"" + hex_encode32(blk_hash) + "\"") != std::string::npos);
  ASSERT_TRUE(bresp2.find("\"transition_hash\":\"" + hex_encode32(blk_hash) + "\"") != std::string::npos);
  ASSERT_TRUE(bresp2.find("transition_hex") != std::string::npos);
}

TEST(test_lightserver_exposes_finality_certificate_endpoint) {
  const std::string base = unique_test_base("/tmp/finalis_light_cert_rpc");
  auto cluster = make_cluster(base);
  ASSERT_TRUE(wait_for([&]() { return cluster.nodes[0]->status().height >= 6; }, kClusterFinalizationTimeout));

  for (auto& n : cluster.nodes) {
    if (n) n->stop();
  }
  // Read the tip only after every node has stopped: the cluster keeps finalizing
  // until stop(), and the tip-default query below returns the DB tip.
  const auto tip = cluster.nodes[0]->status();
  cluster.nodes.clear();

  lightserver::Config lcfg;
  lcfg.db_path = base + "/node0";
  auto ls = std::make_unique<lightserver::Server>(lcfg);
  ASSERT_TRUE(ls->init());

  const std::string by_height_q =
      std::string(R"({"jsonrpc":"2.0","id":31,"method":"get_finality_certificate","params":{"height":)") +
      std::to_string(tip.height) + "}}";
  const auto by_height = ls->handle_rpc_for_test(by_height_q);
  ASSERT_TRUE(by_height.find("\"height\":" + std::to_string(tip.height)) != std::string::npos);
  ASSERT_TRUE(by_height.find("\"transition_hash\":\"" + hex_encode32(tip.transition_hash) + "\"") != std::string::npos);
  ASSERT_TRUE(by_height.find("\"quorum_threshold\":") != std::string::npos);
  ASSERT_TRUE(by_height.find("\"committee\":[") != std::string::npos);
  ASSERT_TRUE(by_height.find("\"signatures\":[") != std::string::npos);

  const std::string by_hash_q =
      std::string(R"({"jsonrpc":"2.0","id":32,"method":"get_finality_certificate","params":{"hash":")") +
      hex_encode32(tip.transition_hash) + R"("}})";
  const auto by_hash = ls->handle_rpc_for_test(by_hash_q);
  ASSERT_TRUE(by_hash.find("\"transition_hash\":\"" + hex_encode32(tip.transition_hash) + "\"") != std::string::npos);
  ASSERT_TRUE(by_hash.find("\"signatures\":[") != std::string::npos);

  const auto by_tip_default =
      ls->handle_rpc_for_test(R"({"jsonrpc":"2.0","id":33,"method":"get_finality_certificate","params":{}})");
  ASSERT_TRUE(by_tip_default.find("\"transition_hash\":\"" + hex_encode32(tip.transition_hash) + "\"") != std::string::npos);
}

TEST(test_lightserver_exposes_script_history_endpoint_direct) {
  const std::string base = unique_test_base("/tmp/finalis_light_history_direct");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));

  genesis::Document d;
  d.version = genesis::kGenesisVersion;
  d.network_name = "mainnet";
  d.protocol_version = mainnet_network().protocol_version;
  d.network_id = mainnet_network().network_id;
  d.magic = mainnet_network().magic;
  d.genesis_time_unix = 1735689600ULL;
  d.initial_height = 0;
  d.initial_active_set_size = 1;
  d.initial_committee_params.min_committee = 1;
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(mainnet_network().max_committee);
  d.initial_committee_params.sizing_rule = "min(MAX_COMMITTEE,ACTIVE_SIZE)";
  d.initial_committee_params.c = 2;
  d.monetary_params_ref = "test";
  d.seeds = {};
  d.note = "lightserver-history-direct";
  d.initial_validators.push_back(node::Node::deterministic_test_keypairs()[0].public_key);
  finalis::test::fill_test_genesis_bls(d);
  const auto genesis_json = genesis::to_json(d);
  ASSERT_TRUE(db.put(storage::key_genesis_json(), Bytes(genesis_json.begin(), genesis_json.end())));

  const auto kp = node::Node::deterministic_test_keypairs()[0];
  const auto pkh = crypto::h160(Bytes(kp.public_key.begin(), kp.public_key.end()));
  const Hash32 sh = crypto::sha256(address::p2pkh_script_pubkey(pkh));
  Hash32 txid{};
  txid[31] = 42;
  ASSERT_TRUE(db.add_script_history(sh, 7, txid));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  auto ls = std::make_unique<lightserver::Server>(lcfg);
  ASSERT_TRUE(ls->init());

  const std::string history_q = std::string(R"({"jsonrpc":"2.0","id":91,"method":"get_history","params":{"scripthash_hex":")") +
                                hex_encode32(sh) + R"("}})";
  const auto resp = ls->handle_rpc_for_test(history_q);
  ASSERT_TRUE(resp.find(hex_encode32(txid)) != std::string::npos);
  ASSERT_TRUE(resp.find("\"height\":7") != std::string::npos);
}

TEST(test_lightserver_get_tx_status_direct) {
  const std::string base = unique_test_base("/tmp/finalis_light_tx_status_direct");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0x99;
  Hash32 block_hash{};
  block_hash[31] = 0x55;
  Hash32 txid{};
  txid[31] = 0x22;
  ASSERT_TRUE(db.set_tip(storage::TipState{9, tip_hash}));
  ASSERT_TRUE(db.set_height_hash(5, block_hash));
  ASSERT_TRUE(db.put_tx_index(txid, 5, 0, Bytes{0x01, 0x02, 0x03}));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string q = std::string(R"({"jsonrpc":"2.0","id":101,"method":"get_tx_status","params":{"txid":")") +
                        hex_encode32(txid) + R"("}})";
  const auto resp = ls.handle_rpc_for_test(q);
  ASSERT_TRUE(resp.find("\"status\":\"finalized\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"finalized\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"credit_safe\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"height\":5") != std::string::npos);
  ASSERT_TRUE(resp.find("\"transition_hash\":\"" + hex_encode32(block_hash) + "\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"finalized_depth\":5") != std::string::npos);

  Hash32 missing{};
  missing[31] = 0x33;
  const std::string q_missing =
      std::string(R"({"jsonrpc":"2.0","id":102,"method":"get_tx_status","params":{"txid":")") + hex_encode32(missing) +
      R"("}})";
  const auto missing_resp = ls.handle_rpc_for_test(q_missing);
  ASSERT_TRUE(missing_resp.find("\"status\":\"not_found\"") != std::string::npos);
  ASSERT_TRUE(missing_resp.find("\"finalized\":false") != std::string::npos);
  ASSERT_TRUE(missing_resp.find("\"credit_safe\":false") != std::string::npos);
}

// get_timed_reveal: the data of a settled reveal body (a "TR:" row) by timed txid; revealed=false otherwise.
TEST(test_lightserver_get_timed_reveal_direct) {
  const std::string base = unique_test_base("/tmp/finalis_light_timed_reveal");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0x98;
  ASSERT_TRUE(db.set_tip(storage::TipState{9, tip_hash}));
  Hash32 txid{};
  txid[31] = 0x24;
  {
    storage::DB::Batch batch(db);
    batch.put_timed_reveal(txid, 7, Bytes{'b', 'i', 'd'});
    ASSERT_TRUE(db.write_batch(batch));
  }
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());
  const auto query = [&](const Hash32& id) {
    return ls.handle_rpc_for_test(std::string(R"({"jsonrpc":"2.0","id":103,"method":"get_timed_reveal","params":{"txid":")") +
                                  hex_encode32(id) + R"("}})");
  };
  const auto resp = query(txid);
  ASSERT_TRUE(resp.find("\"revealed\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"height\":7") != std::string::npos);
  ASSERT_TRUE(resp.find("\"data_hex\":\"626964\"") != std::string::npos);
  Hash32 sealed{};
  sealed[31] = 0x25;
  ASSERT_TRUE(query(sealed).find("\"revealed\":false") != std::string::npos);
}

// The node keeps writing while the lightserver runs: every RPC must read the node's latest finalized
// state, not what was on disk when the lightserver started.
TEST(test_lightserver_reads_state_written_after_init) {
  const std::string base = unique_test_base("/tmp/finalis_light_live_view");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  const auto put_height = [&](std::uint64_t h) {
    Hash32 transition{};
    transition[0] = static_cast<std::uint8_t>(h);
    Hash32 utxo_root{};
    utxo_root[1] = static_cast<std::uint8_t>(h);
    Hash32 val_root{};
    val_root[2] = static_cast<std::uint8_t>(h);
    FinalityCertificate cert;
    cert.height = h;
    cert.frontier_transition_id = transition;
    cert.quorum_threshold = 1;
    cert.committee_members = {node::Node::deterministic_test_keypairs()[0].public_key};
    ASSERT_TRUE(db.put_finality_certificate(cert));
    ASSERT_TRUE(db.put(storage::key_root_index("UTXO", h), Bytes(utxo_root.begin(), utxo_root.end())));
    ASSERT_TRUE(db.put(storage::key_root_index("VAL", h), Bytes(val_root.begin(), val_root.end())));
    ASSERT_TRUE(db.set_height_hash(h, transition));
    ASSERT_TRUE(db.set_tip(storage::TipState{h, transition}));
  };
  put_height(1);

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  // Written by the still-running node after the lightserver opened its view.
  put_height(2);
  Hash32 transition2{};
  transition2[0] = 2;
  Hash32 utxo_root2{};
  utxo_root2[1] = 2;

  const auto cert = ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":1,"method":"get_finality_certificate","params":{"height":2}})");
  ASSERT_TRUE(cert.find("\"transition_hash\":\"" + hex_encode32(transition2) + "\"") != std::string::npos);
  const auto tip_cert = ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":2,"method":"get_finality_certificate","params":{}})");
  ASSERT_TRUE(tip_cert.find("\"transition_hash\":\"" + hex_encode32(transition2) + "\"") != std::string::npos);
  const auto roots = ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":3,"method":"get_roots","params":{"height":2}})");
  ASSERT_TRUE(roots.find("\"utxo_root\":\"" + hex_encode32(utxo_root2) + "\"") != std::string::npos);
  const auto tip = ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":4,"method":"get_tip","params":{}})");
  ASSERT_TRUE(tip.find("\"height\":2") != std::string::npos);
  db.close();
}

TEST(test_lightserver_get_tx_decodes_onboarding_registration_output_and_pow_fields) {
  const std::string base = unique_test_base("/tmp/finalis_light_get_tx_onboarding_decode");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0x91;
  Hash32 block_hash{};
  block_hash[31] = 0x51;
  ASSERT_TRUE(db.set_tip(storage::TipState{9, tip_hash}));
  ASSERT_TRUE(db.set_height_hash(5, block_hash));

  const auto funding = node::Node::deterministic_test_keypairs()[0];
  const auto validator = node::Node::deterministic_test_keypairs()[1];
  const auto payout = node::Node::deterministic_test_keypairs()[2];
  OutPoint prev{};
  prev.txid[31] = 0x44;
  prev.index = 0;
  const auto funding_pkh = crypto::h160(Bytes(funding.public_key.begin(), funding.public_key.end()));
  const TxOut prev_out{1'000'000, address::p2pkh_script_pubkey(funding_pkh)};
  auto tx = build_onboarding_registration_tx(finalis::test::test_chain_domain(), prev, prev_out, funding.private_key, validator.public_key, validator.private_key,
                                             payout.public_key, 1'000, prev_out.script_pubkey);
  ASSERT_TRUE(tx.has_value());
  const Hash32 txid = tx->txid();
  ASSERT_TRUE(db.put_tx_index(txid, 5, 0, tx->serialize()));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string q = std::string(R"({"jsonrpc":"2.0","id":103,"method":"get_tx","params":{"txid":")") + hex_encode32(txid) + R"("}})";
  const auto resp = ls.handle_rpc_for_test(q);
  ASSERT_TRUE(resp.find("\"decoded_outputs\":[") != std::string::npos);
  ASSERT_TRUE(resp.find("\"decoded_kind\":\"onboarding_registration\"") != std::string::npos);
  ASSERT_TRUE(resp.find(std::string("\"validator_pubkey_hex\":\"") +
                        hex_encode(Bytes(validator.public_key.begin(), validator.public_key.end())) + "\"") != std::string::npos);
  ASSERT_TRUE(resp.find(std::string("\"payout_pubkey_hex\":\"") +
                        hex_encode(Bytes(payout.public_key.begin(), payout.public_key.end())) + "\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"has_admission_pow\":false") != std::string::npos);
}

TEST(test_lightserver_get_utxos_uses_canonical_utxo_set_even_with_incomplete_script_index) {
  const std::string base = unique_test_base("/tmp/finalis_light_utxos_canonical_only");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));

  genesis::Document d;
  d.version = genesis::kGenesisVersion;
  d.network_name = "mainnet";
  d.protocol_version = mainnet_network().protocol_version;
  d.network_id = mainnet_network().network_id;
  d.magic = mainnet_network().magic;
  d.genesis_time_unix = 1735689600ULL;
  d.initial_height = 0;
  d.initial_active_set_size = 1;
  d.initial_committee_params.min_committee = 1;
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(mainnet_network().max_committee);
  d.initial_committee_params.sizing_rule = "min(MAX_COMMITTEE,ACTIVE_SIZE)";
  d.initial_committee_params.c = 2;
  d.monetary_params_ref = "test";
  d.seeds = {};
  d.note = "lightserver-canonical-utxos";
  d.initial_validators.push_back(node::Node::deterministic_test_keypairs()[0].public_key);
  finalis::test::fill_test_genesis_bls(d);
  const auto genesis_json = genesis::to_json(d);
  ASSERT_TRUE(db.put(storage::key_genesis_json(), Bytes(genesis_json.begin(), genesis_json.end())));

  const auto kp = node::Node::deterministic_test_keypairs()[0];
  const auto pkh = crypto::h160(Bytes(kp.public_key.begin(), kp.public_key.end()));
  const auto script_pubkey = address::p2pkh_script_pubkey(pkh);
  const Hash32 sh = crypto::sha256(script_pubkey);

  OutPoint op1{};
  op1.txid[31] = 0x44;
  op1.index = 0;
  OutPoint op2{};
  op2.txid[31] = 0x55;
  op2.index = 1;
  ASSERT_TRUE(db.put_utxo(op1, TxOut{123456789, script_pubkey}));
  ASSERT_TRUE(db.put_utxo(op2, TxOut{222222222, script_pubkey}));
  ASSERT_TRUE(db.put_tx_index(op1.txid, 7, 0, Bytes{0x01}));
  ASSERT_TRUE(db.put_tx_index(op2.txid, 9, 0, Bytes{0x02}));
  ASSERT_TRUE(db.put_script_utxo(sh, op1, TxOut{123456789, script_pubkey}, 7));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string body = std::string(R"({"jsonrpc":"2.0","id":103,"method":"get_utxos","params":{"scripthash_hex":")") +
                           hex_encode32(sh) + R"("}})";
  const auto resp = ls.handle_rpc_for_test(body);
  const std::string expected =
      std::string(R"({"jsonrpc":"2.0","id":103,"result":[{"txid":")") + hex_encode32(op1.txid) +
      R"(","vout":0,"value":123456789,"height":7,"script_pubkey_hex":")" + hex_encode(script_pubkey) +
      R"("},{"txid":")" + hex_encode32(op2.txid) +
      R"(","vout":1,"value":222222222,"height":9,"script_pubkey_hex":")" + hex_encode(script_pubkey) +
      R"("}]})";
  ASSERT_EQ(resp, expected);
}

TEST(test_lightserver_get_utxos_ignores_stale_or_missing_script_index_entries) {
  const std::string base = unique_test_base("/tmp/finalis_light_utxos_stale_or_missing_su");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));

  genesis::Document d;
  d.version = genesis::kGenesisVersion;
  d.network_name = "mainnet";
  d.protocol_version = mainnet_network().protocol_version;
  d.network_id = mainnet_network().network_id;
  d.magic = mainnet_network().magic;
  d.genesis_time_unix = 1735689600ULL;
  d.initial_height = 0;
  d.initial_active_set_size = 1;
  d.initial_committee_params.min_committee = 1;
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(mainnet_network().max_committee);
  d.initial_committee_params.sizing_rule = "min(MAX_COMMITTEE,ACTIVE_SIZE)";
  d.initial_committee_params.c = 2;
  d.monetary_params_ref = "test";
  d.seeds = {};
  d.note = "lightserver-stale-or-missing-su";
  d.initial_validators.push_back(node::Node::deterministic_test_keypairs()[0].public_key);
  finalis::test::fill_test_genesis_bls(d);
  const auto genesis_json = genesis::to_json(d);
  ASSERT_TRUE(db.put(storage::key_genesis_json(), Bytes(genesis_json.begin(), genesis_json.end())));

  const auto kp = node::Node::deterministic_test_keypairs()[0];
  const auto pkh = crypto::h160(Bytes(kp.public_key.begin(), kp.public_key.end()));
  const auto script_pubkey = address::p2pkh_script_pubkey(pkh);
  const Hash32 sh = crypto::sha256(script_pubkey);

  OutPoint canonical_op{};
  canonical_op.txid[31] = 0x66;
  canonical_op.index = 0;
  ASSERT_TRUE(db.put_utxo(canonical_op, TxOut{777777777, script_pubkey}));
  ASSERT_TRUE(db.put_tx_index(canonical_op.txid, 12, 0, Bytes{0x03}));

  OutPoint stale_op{};
  stale_op.txid[31] = 0x77;
  stale_op.index = 2;
  ASSERT_TRUE(db.put_script_utxo(sh, stale_op, TxOut{999999999, script_pubkey}, 99));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string body = std::string(R"({"jsonrpc":"2.0","id":104,"method":"get_utxos","params":{"scripthash_hex":")") +
                           hex_encode32(sh) + R"("}})";
  const auto resp = ls.handle_rpc_for_test(body);
  ASSERT_TRUE(resp.find(hex_encode32(canonical_op.txid)) != std::string::npos);
  ASSERT_TRUE(resp.find("\"value\":777777777") != std::string::npos);
  ASSERT_TRUE(resp.find("\"height\":12") != std::string::npos);
  ASSERT_TRUE(resp.find(hex_encode32(stale_op.txid)) == std::string::npos);
}

// An address with tx history that also holds settlement (reward) credits: the credits have no tx
// index, so their height must come from the script-utxo index, not default to 0.
TEST(test_lightserver_get_utxos_keeps_settlement_credit_height_when_history_exists) {
  const std::string base = unique_test_base("/tmp/finalis_light_utxos_settlement_height");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));

  genesis::Document d;
  d.version = genesis::kGenesisVersion;
  d.network_name = "mainnet";
  d.protocol_version = mainnet_network().protocol_version;
  d.network_id = mainnet_network().network_id;
  d.magic = mainnet_network().magic;
  d.genesis_time_unix = 1735689600ULL;
  d.initial_height = 0;
  d.initial_active_set_size = 1;
  d.initial_committee_params.min_committee = 1;
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(mainnet_network().max_committee);
  d.initial_committee_params.sizing_rule = "min(MAX_COMMITTEE,ACTIVE_SIZE)";
  d.initial_committee_params.c = 2;
  d.monetary_params_ref = "test";
  d.seeds = {};
  d.note = "lightserver-settlement-height";
  d.initial_validators.push_back(node::Node::deterministic_test_keypairs()[0].public_key);
  finalis::test::fill_test_genesis_bls(d);
  const auto genesis_json = genesis::to_json(d);
  ASSERT_TRUE(db.put(storage::key_genesis_json(), Bytes(genesis_json.begin(), genesis_json.end())));

  const auto kp = node::Node::deterministic_test_keypairs()[0];
  const auto pkh = crypto::h160(Bytes(kp.public_key.begin(), kp.public_key.end()));
  const auto script_pubkey = address::p2pkh_script_pubkey(pkh);
  const Hash32 sh = crypto::sha256(script_pubkey);

  // Settlement credit finalized at height 33: canonical utxo + script index, no tx index.
  OutPoint reward_op{};
  reward_op.txid[31] = 0x33;
  reward_op.index = 0;
  ASSERT_TRUE(db.put_utxo(reward_op, TxOut{24711886570ULL, script_pubkey}));
  ASSERT_TRUE(db.put_script_utxo(sh, reward_op, TxOut{24711886570ULL, script_pubkey}, 33));

  // A spent settlement credit whose script-index row is still present forces the history fallback.
  OutPoint spent_reward_op{};
  spent_reward_op.txid[31] = 0x97;
  spent_reward_op.index = 0;
  ASSERT_TRUE(db.put_script_utxo(sh, spent_reward_op, TxOut{24711886570ULL, script_pubkey}, 97));

  // Ordinary history: a finalized receive at height 161.
  Tx receive_tx;
  receive_tx.inputs.push_back(TxIn{zero_hash(), 0, Bytes{}, 0xFFFFFFFF});
  receive_tx.outputs.push_back(TxOut{10000, script_pubkey});
  const Hash32 receive_txid = receive_tx.txid();
  const OutPoint receive_op{receive_txid, 0};
  ASSERT_TRUE(db.put_tx_index(receive_txid, 161, 0, receive_tx.serialize()));
  ASSERT_TRUE(db.add_script_history(sh, 161, receive_txid));
  ASSERT_TRUE(db.put_utxo(receive_op, TxOut{10000, script_pubkey}));
  ASSERT_TRUE(db.put_script_utxo(sh, receive_op, TxOut{10000, script_pubkey}, 161));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string body = std::string(R"({"jsonrpc":"2.0","id":105,"method":"get_utxos","params":{"scripthash_hex":")") +
                           hex_encode32(sh) + R"("}})";
  const auto resp = ls.handle_rpc_for_test(body);
  const std::string reward_json = std::string("{\"txid\":\"") + hex_encode32(reward_op.txid) +
                                  "\",\"vout\":0,\"value\":24711886570,\"height\":33,";
  ASSERT_TRUE(resp.find(reward_json) != std::string::npos);
  const std::string receive_json = std::string("{\"txid\":\"") + hex_encode32(receive_txid) +
                                   "\",\"vout\":0,\"value\":10000,\"height\":161,";
  ASSERT_TRUE(resp.find(receive_json) != std::string::npos);
  ASSERT_TRUE(resp.find(hex_encode32(spent_reward_op.txid)) == std::string::npos);
  ASSERT_TRUE(resp.find("\"height\":0") == std::string::npos);
}

TEST(test_wallet_spendable_utxos_reconcile_script_index_with_canonical_set) {
  const std::string base = unique_test_base("/tmp/finalis_wallet_spendable_reconcile");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));

  const auto kp = node::Node::deterministic_test_keypairs()[0];
  const auto pkh = crypto::h160(Bytes(kp.public_key.begin(), kp.public_key.end()));
  const auto script_pubkey = address::p2pkh_script_pubkey(pkh);
  const Hash32 sh = crypto::sha256(script_pubkey);

  OutPoint canonical_only{};
  canonical_only.txid[31] = 0x81;
  canonical_only.index = 0;
  ASSERT_TRUE(db.put_utxo(canonical_only, TxOut{123456789, script_pubkey}));

  OutPoint indexed_and_canonical{};
  indexed_and_canonical.txid[31] = 0x82;
  indexed_and_canonical.index = 1;
  ASSERT_TRUE(db.put_utxo(indexed_and_canonical, TxOut{222222222, script_pubkey}));
  ASSERT_TRUE(db.put_script_utxo(sh, indexed_and_canonical, TxOut{222222222, script_pubkey}, 12));

  OutPoint stale_indexed{};
  stale_indexed.txid[31] = 0x83;
  stale_indexed.index = 2;
  ASSERT_TRUE(db.put_script_utxo(sh, stale_indexed, TxOut{999999999, script_pubkey}, 99));
  ASSERT_TRUE(db.flush());

  const auto spendable = wallet::spendable_p2pkh_utxos_for_pubkey_hash(db, pkh, nullptr);
  ASSERT_EQ(spendable.size(), 2u);
  ASSERT_EQ(spendable[0].prevout.value, 222222222u);
  ASSERT_EQ(spendable[0].outpoint.txid, indexed_and_canonical.txid);
  ASSERT_EQ(spendable[0].outpoint.index, indexed_and_canonical.index);
  ASSERT_EQ(spendable[1].prevout.value, 123456789u);
  ASSERT_EQ(spendable[1].outpoint.txid, canonical_only.txid);
  ASSERT_EQ(spendable[1].outpoint.index, canonical_only.index);
}

TEST(test_wallet_spendable_utxos_history_fallback_filters_noncanonical_outputs) {
  const std::string base = unique_test_base("/tmp/finalis_wallet_spendable_history_fallback");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));

  const auto kp = node::Node::deterministic_test_keypairs()[0];
  const auto pkh = crypto::h160(Bytes(kp.public_key.begin(), kp.public_key.end()));
  const auto script_pubkey = address::p2pkh_script_pubkey(pkh);
  const Hash32 sh = crypto::sha256(script_pubkey);

  Tx receive_tx;
  receive_tx.inputs.push_back(TxIn{zero_hash(), 0, Bytes{}, 0xFFFFFFFF});
  receive_tx.outputs.push_back(TxOut{111111111, script_pubkey});
  const Hash32 receive_txid = receive_tx.txid();
  ASSERT_TRUE(db.put_tx_index(receive_txid, 10, 0, receive_tx.serialize()));
  ASSERT_TRUE(db.add_script_history(sh, 10, receive_txid));

  OutPoint stale_indexed{receive_txid, 0};
  ASSERT_TRUE(db.put_script_utxo(sh, stale_indexed, TxOut{111111111, script_pubkey}, 10));

  OutPoint canonical_live{};
  canonical_live.txid[31] = 0x91;
  canonical_live.index = 1;
  ASSERT_TRUE(db.put_utxo(canonical_live, TxOut{222222222, script_pubkey}));
  ASSERT_TRUE(db.flush());

  const auto spendable = wallet::spendable_p2pkh_utxos_for_pubkey_hash(db, pkh, nullptr);
  ASSERT_EQ(spendable.size(), 1u);
  ASSERT_EQ(spendable[0].outpoint.txid, canonical_live.txid);
  ASSERT_EQ(spendable[0].outpoint.index, canonical_live.index);
  ASSERT_EQ(spendable[0].prevout.value, 222222222u);
}

namespace {

bool put_utxo_listing_test_genesis(storage::DB& db) {
  genesis::Document d;
  d.version = genesis::kGenesisVersion;
  d.network_name = "mainnet";
  d.protocol_version = mainnet_network().protocol_version;
  d.network_id = mainnet_network().network_id;
  d.magic = mainnet_network().magic;
  d.genesis_time_unix = 1735689600ULL;
  d.initial_height = 0;
  d.initial_active_set_size = 1;
  d.initial_committee_params.min_committee = 1;
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(mainnet_network().max_committee);
  d.initial_committee_params.sizing_rule = "min(MAX_COMMITTEE,ACTIVE_SIZE)";
  d.initial_committee_params.c = 2;
  d.monetary_params_ref = "test";
  d.seeds = {};
  d.note = "lightserver-utxo-listing";
  d.initial_validators.push_back(node::Node::deterministic_test_keypairs()[0].public_key);
  finalis::test::fill_test_genesis_bls(d);
  const auto genesis_json = genesis::to_json(d);
  return db.put(storage::key_genesis_json(), Bytes(genesis_json.begin(), genesis_json.end()));
}

// The coin rows a finalized block leaves behind: a parent output spent by a timed envelope, whose
// bytes are not an AnyTx, and one live output stored as the node stores it (V2 row + script index).
struct UtxoListingFixture {
  Bytes script_pubkey;
  Hash32 scripthash{};
  Hash32 spent_txid{};
  OutPoint live{};
};

bool put_timed_spend_rows(storage::DB& db, UtxoListingFixture* f) {
  const auto kp = node::Node::deterministic_test_keypairs()[0];
  f->script_pubkey = address::p2pkh_script_pubkey(crypto::h160(Bytes(kp.public_key.begin(), kp.public_key.end())));
  f->scripthash = crypto::sha256(f->script_pubkey);

  Tx parent;
  parent.inputs.push_back(TxIn{zero_hash(), 0, Bytes{}, 0xFFFFFFFF});
  parent.outputs.push_back(TxOut{111111111, f->script_pubkey});
  f->spent_txid = parent.txid();
  Hash32 envelope_txid{};
  envelope_txid[31] = 0x92;
  f->live.txid[31] = 0x93;
  return db.put_tx_index(f->spent_txid, 10, 0, parent.serialize()) && db.add_script_history(f->scripthash, 10, f->spent_txid) &&
         db.put_tx_index(envelope_txid, 11, 0, Bytes{0x03, 0x00, 0x00, 0x00}) &&
         db.add_script_history(f->scripthash, 11, envelope_txid) &&
         db.put_utxo_v2(f->live, UtxoEntryV2{TxOut{222222222, f->script_pubkey}}) &&
         db.put_script_utxo(f->scripthash, f->live, TxOut{222222222, f->script_pubkey}, 11);
}

std::string get_utxos_for_test(lightserver::Server& ls, const Hash32& scripthash) {
  return ls.handle_rpc_for_test(std::string(R"({"jsonrpc":"2.0","id":105,"method":"get_utxos","params":{"scripthash_hex":")") +
                                hex_encode32(scripthash) + R"("}})");
}

}  // namespace

TEST(test_db_get_utxo_reads_node_written_rows) {
  const std::string base = unique_test_base("/tmp/finalis_db_get_utxo_v2_rows");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  storage::DB db;
  ASSERT_TRUE(db.open(base));

  OutPoint op{};
  op.txid[31] = 0x94;
  ASSERT_TRUE(db.put_utxo_v2(op, UtxoEntryV2{TxOut{333333333, Bytes{0x51}}}));
  const auto out = db.get_utxo(op);
  ASSERT_TRUE(out.has_value());
  ASSERT_EQ(out->value, 333333333u);
}

TEST(test_lightserver_get_utxos_omits_coin_spent_by_timed_envelope) {
  const std::string base = unique_test_base("/tmp/finalis_light_utxos_timed_spend");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  ASSERT_TRUE(put_utxo_listing_test_genesis(db));
  UtxoListingFixture f;
  ASSERT_TRUE(put_timed_spend_rows(db, &f));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());
  const auto resp = get_utxos_for_test(ls, f.scripthash);
  ASSERT_TRUE(resp.find(hex_encode32(f.live.txid)) != std::string::npos);
  ASSERT_TRUE(resp.find(hex_encode32(f.spent_txid)) == std::string::npos);
}

TEST(test_lightserver_get_utxos_fallback_lists_only_live_coins) {
  const std::string base = unique_test_base("/tmp/finalis_light_utxos_fallback_live_only");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  ASSERT_TRUE(put_utxo_listing_test_genesis(db));
  UtxoListingFixture f;
  ASSERT_TRUE(put_timed_spend_rows(db, &f));
  // A script-index row without a coin behind it sends the listing to its fallback.
  OutPoint stale{};
  stale.txid[31] = 0x95;
  ASSERT_TRUE(db.put_script_utxo(f.scripthash, stale, TxOut{444444444, f.script_pubkey}, 12));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());
  const auto resp = get_utxos_for_test(ls, f.scripthash);
  ASSERT_TRUE(resp.find(hex_encode32(f.live.txid)) != std::string::npos);
  ASSERT_TRUE(resp.find(hex_encode32(f.spent_txid)) == std::string::npos);
  ASSERT_TRUE(resp.find(hex_encode32(stale.txid)) == std::string::npos);
}

TEST(test_wallet_spendable_utxos_omit_coin_spent_by_timed_envelope) {
  const std::string base = unique_test_base("/tmp/finalis_wallet_spendable_timed_spend");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  UtxoListingFixture f;
  ASSERT_TRUE(put_timed_spend_rows(db, &f));
  OutPoint stale{};
  stale.txid[31] = 0x95;
  ASSERT_TRUE(db.put_script_utxo(f.scripthash, stale, TxOut{444444444, f.script_pubkey}, 12));
  ASSERT_TRUE(db.flush());

  const auto kp = node::Node::deterministic_test_keypairs()[0];
  const auto pkh = crypto::h160(Bytes(kp.public_key.begin(), kp.public_key.end()));
  const auto spendable = wallet::spendable_p2pkh_utxos_for_pubkey_hash(db, pkh, nullptr);
  ASSERT_EQ(spendable.size(), 1u);
  ASSERT_EQ(spendable[0].outpoint.txid, f.live.txid);
}

namespace {

TxTimed timed_envelope_for_listing(const Bytes& refund_script, std::uint8_t tag) {
  TxTimed tx;
  tx.fee_input.prev_txid.fill(tag);
  tx.fee_input.script_sig = Bytes(96, 0x22);
  tx.prepaid_fee = 110'000;
  tx.forfeit_bond = 10'000'000;
  tx.bond_refund_script = refund_script;
  tx.fee_change = TxOut{39'689'000, refund_script};
  tx.unlock_height = 1390;
  tx.committee_epoch = 1377;
  tx.committee_root.fill(0x55);
  tx.swe_ciphertext = Bytes(500, 0x66);
  tx.swe_proof = Bytes(kTxTimedSweProofBytes, 0x77);
  tx.body_nonce.fill(0x88);
  tx.body_ciphertext = Bytes(200, 0x99);
  return tx;
}

Bytes listing_test_script() {
  const auto kp = node::Node::deterministic_test_keypairs()[0];
  return address::p2pkh_script_pubkey(crypto::h160(Bytes(kp.public_key.begin(), kp.public_key.end())));
}

// One block: `record` is its only frontier record, and the tip.
bool put_block_with_record(storage::DB& db, std::uint64_t height, const Bytes& record) {
  FrontierTransition transition;
  transition.height = height;
  transition.prev_frontier = 0;
  transition.next_frontier = 1;
  transition.leader_pubkey = node::Node::deterministic_test_keypairs()[0].public_key;
  const auto transition_hash = transition.transition_id();
  return db.set_tip(storage::TipState{height, transition_hash}) && db.set_height_hash(height, transition_hash) &&
         db.put_frontier_transition(transition_hash, transition.serialize()) &&
         db.map_height_to_frontier_transition(height, transition_hash) && db.put_ingress_record(1, record);
}

std::string rpc_for_test(lightserver::Server& ls, const std::string& method, const std::string& params) {
  return ls.handle_rpc_for_test(std::string(R"({"jsonrpc":"2.0","id":106,"method":")") + method + R"(","params":)" + params +
                                "}");
}

}  // namespace

// A finalized upgrade signal has no inputs, like a settlement, but is listed as a signal, not issuance.
TEST(test_lightserver_recent_tx_lists_upgrade_signal_as_signal_not_issuance) {
  const std::string base = unique_test_base("/tmp/finalis_light_recent_upgrade_signal");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  ASSERT_TRUE(put_utxo_listing_test_genesis(db));
  const auto keys = node::Node::deterministic_test_keypairs();
  Hash32 upgrade{};
  upgrade.fill(0x6f);
  const auto signal = build_upgrade_signal_tx(db_chain_domain(base), keys[0].public_key, keys[0].private_key, upgrade, 9);
  ASSERT_TRUE(signal.has_value());
  ASSERT_TRUE(put_block_with_record(db, 3, signal->serialize()));
  ASSERT_TRUE(db.put_tx_index(signal->txid(), 3, 0, signal->serialize()));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());
  const auto recent = rpc_for_test(ls, "get_recent_tx_summaries", R"({"limit":8,"depth_window":8})");
  ASSERT_TRUE(recent.find(hex_encode32(signal->txid())) != std::string::npos);
  ASSERT_TRUE(recent.find("\"flow_kind\":\"upgrade-signal\"") != std::string::npos);
  ASSERT_TRUE(recent.find("\"flow_kind\":\"issuance\"") == std::string::npos);
}

TEST(test_lightserver_recent_tx_lists_timed_envelope_and_opened_body) {
  const std::string base = unique_test_base("/tmp/finalis_light_recent_timed");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  ASSERT_TRUE(put_utxo_listing_test_genesis(db));

  const auto script = listing_test_script();
  const auto envelope = timed_envelope_for_listing(script, 0xA1);
  ASSERT_TRUE(put_block_with_record(db, 3, envelope.serialize()));
  ASSERT_TRUE(db.put_tx_index(envelope.txid(), 3, 1, envelope.serialize()));

  // Another envelope settled in this block: its opened transfer is a transaction of the block.
  Tx body;
  body.inputs.push_back(TxIn{zero_hash(), 0, Bytes{}, 0xFFFFFFFF});
  body.outputs.push_back(TxOut{100'000'000, script});
  ASSERT_TRUE(db.put_tx_index(body.txid(), 3, 0, body.serialize()));
  Hash32 settled_envelope{};
  settled_envelope[31] = 0xA2;
  {
    storage::DB::Batch batch(db);
    batch.put_timed_settlements(3, {storage::TimedSettlementRow{settled_envelope, storage::TimedSettlementOutcome::Applied,
                                                                body.txid()}});
    ASSERT_TRUE(db.write_batch(batch));
  }
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());
  const auto recent = rpc_for_test(ls, "get_recent_tx_summaries", R"({"limit":8,"depth_window":8})");
  ASSERT_TRUE(recent.find(hex_encode32(envelope.txid())) != std::string::npos);
  ASSERT_TRUE(recent.find(hex_encode32(body.txid())) != std::string::npos);
  ASSERT_TRUE(recent.find("\"flow_kind\":\"timed-envelope\"") != std::string::npos);
  ASSERT_TRUE(recent.find("\"primary_recipient\":null") != std::string::npos);
  ASSERT_TRUE(recent.find("\"fee\":110000") != std::string::npos);

  const auto record = rpc_for_test(ls, "get_ingress_record", R"({"seq":1})");
  ASSERT_TRUE(record.find("\"txid\":\"" + hex_encode32(envelope.txid()) + "\"") != std::string::npos);

  const auto settlements = rpc_for_test(ls, "get_timed_settlements", R"({"height":3})");
  ASSERT_TRUE(settlements.find("\"outcome\":\"applied\"") != std::string::npos);
  ASSERT_TRUE(settlements.find("\"body_txid\":\"" + hex_encode32(body.txid()) + "\"") != std::string::npos);
}

TEST(test_lightserver_get_tx_reports_timed_settlement) {
  const std::string base = unique_test_base("/tmp/finalis_light_get_tx_timed");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  ASSERT_TRUE(put_utxo_listing_test_genesis(db));
  const auto envelope = timed_envelope_for_listing(listing_test_script(), 0xA3);
  ASSERT_TRUE(put_block_with_record(db, 3, envelope.serialize()));
  ASSERT_TRUE(db.put_tx_index(envelope.txid(), 3, 1, envelope.serialize()));
  ASSERT_TRUE(db.flush());
  db.close();

  const std::string params = std::string(R"({"txid":")") + hex_encode32(envelope.txid()) + R"("})";
  {
    lightserver::Config lcfg;
    lcfg.db_path = base;
    lightserver::Server ls(lcfg);
    ASSERT_TRUE(ls.init());
    const auto pending = rpc_for_test(ls, "get_tx", params);
    ASSERT_TRUE(pending.find("\"tx_version\":3") != std::string::npos);
    ASSERT_TRUE(pending.find("\"fee\":110000") != std::string::npos);
    ASSERT_TRUE(pending.find("\"unlock_height\":1390") != std::string::npos);
    ASSERT_TRUE(pending.find("\"settled\":false") != std::string::npos);
  }

  storage::DB reopened;
  ASSERT_TRUE(reopened.open(base));
  {
    storage::DB::Batch batch(reopened);
    batch.put_timed_settlements(1391, {storage::TimedSettlementRow{envelope.txid(), storage::TimedSettlementOutcome::Forfeited,
                                                                   std::nullopt}});
    ASSERT_TRUE(reopened.write_batch(batch));
  }
  ASSERT_TRUE(reopened.flush());
  reopened.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());
  const auto settled = rpc_for_test(ls, "get_tx", params);
  ASSERT_TRUE(settled.find("\"settled\":true") != std::string::npos);
  ASSERT_TRUE(settled.find("\"settlement_height\":1391") != std::string::npos);
  ASSERT_TRUE(settled.find("\"outcome\":\"forfeited\"") != std::string::npos);
}

TEST(test_lightserver_history_shows_what_a_timed_settlement_moved) {
  const std::string base = unique_test_base("/tmp/finalis_light_history_timed");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  ASSERT_TRUE(put_utxo_listing_test_genesis(db));

  const auto script = listing_test_script();
  const auto sh = crypto::sha256(script);
  const auto applied = timed_envelope_for_listing(script, 0xB1);
  const auto forfeited = timed_envelope_for_listing(script, 0xB2);
  const auto unrecorded = timed_envelope_for_listing(script, 0xB3);
  std::uint32_t index = 0;
  for (const auto* envelope : {&applied, &forfeited, &unrecorded}) {
    ASSERT_TRUE(db.put_tx_index(envelope->txid(), 3, index++, envelope->serialize()));
    ASSERT_TRUE(db.add_script_history(sh, 3, envelope->txid()));
    ASSERT_TRUE(db.add_script_history(sh, 1391, envelope->txid()));
  }
  {
    storage::DB::Batch batch(db);
    batch.put_timed_settlements(1391, {storage::TimedSettlementRow{applied.txid(), storage::TimedSettlementOutcome::Applied,
                                                                   std::nullopt},
                                       storage::TimedSettlementRow{forfeited.txid(), storage::TimedSettlementOutcome::Forfeited,
                                                                   std::nullopt}});
    ASSERT_TRUE(db.write_batch(batch));
  }
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());
  const auto resp = rpc_for_test(ls, "get_history_page_detailed",
                                 std::string(R"({"scripthash_hex":")") + hex_encode32(sh) + R"(","limit":10})");
  const auto row_of = [&](const Hash32& txid, std::uint64_t height) {
    const auto at = resp.find("\"txid\":\"" + hex_encode32(txid) + "\",\"height\":" + std::to_string(height));
    ASSERT_TRUE(at != std::string::npos);
    return resp.substr(at, resp.find('}', at) - at);
  };
  // Inclusion still moves only the prepaid fee, the bond and the change.
  ASSERT_TRUE(row_of(applied.txid(), 3).find("\"net_amount\":39689000") != std::string::npos);

  const auto bond_back = row_of(applied.txid(), 1391);
  ASSERT_TRUE(bond_back.find("\"direction\":\"received\"") != std::string::npos);
  ASSERT_TRUE(bond_back.find("\"net_amount\":10000000") != std::string::npos);
  ASSERT_TRUE(bond_back.find("\"detail\":\"Time-lock bond returned\"") != std::string::npos);

  const auto bond_lost = row_of(forfeited.txid(), 1391);
  ASSERT_TRUE(bond_lost.find("\"direction\":\"related\"") != std::string::npos);
  ASSERT_TRUE(bond_lost.find("\"net_amount\":0") != std::string::npos);
  ASSERT_TRUE(bond_lost.find("\"detail\":\"Time-lock bond forfeited\"") != std::string::npos);

  const auto unknown = row_of(unrecorded.txid(), 1391);
  ASSERT_TRUE(unknown.find("\"direction\":\"related\"") != std::string::npos);
  ASSERT_TRUE(unknown.find("\"net_amount\":0") != std::string::npos);
  ASSERT_TRUE(unknown.find("outcome not recorded by this node") != std::string::npos);
}

TEST(test_lightserver_summary_names_the_recipient_of_a_height_lock) {
  const std::string base = unique_test_base("/tmp/finalis_light_summary_height_lock");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  ASSERT_TRUE(put_utxo_listing_test_genesis(db));

  const auto sender_script = listing_test_script();
  Tx parent;
  parent.inputs.push_back(TxIn{zero_hash(), 0, Bytes{}, 0xFFFFFFFF});
  parent.outputs.push_back(TxOut{700'000'000, sender_script});
  ASSERT_TRUE(db.put_tx_index(parent.txid(), 2, 0, parent.serialize()));

  std::array<std::uint8_t, 20> heir{};
  heir.fill(0x6F);
  Tx lock;
  lock.inputs.push_back(TxIn{parent.txid(), 0, Bytes{}, 0xFFFFFFFF});
  lock.outputs.push_back(TxOut{100'000'000, height_lock_script_pubkey(1373, heir)});
  lock.outputs.push_back(TxOut{599'999'000, sender_script});
  ASSERT_TRUE(put_block_with_record(db, 3, lock.serialize()));
  ASSERT_TRUE(db.put_tx_index(lock.txid(), 3, 0, lock.serialize()));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());
  const auto recent = rpc_for_test(ls, "get_recent_tx_summaries", R"({"limit":8,"depth_window":8})");
  const auto recipient = address::encode_p2pkh("sc", heir);
  ASSERT_TRUE(recipient.has_value());
  ASSERT_TRUE(recent.find("\"primary_recipient\":\"" + *recipient + "\"") != std::string::npos);
  ASSERT_TRUE(recent.find("\"flow_kind\":\"self-transfer\"") == std::string::npos);
}

TEST(test_lightserver_get_transition_by_height_direct) {
  const std::string base = unique_test_base("/tmp/finalis_light_block_by_height");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  FrontierTransition transition;
  transition.height = 3;
  transition.round = 0;
  transition.leader_pubkey = node::Node::deterministic_test_keypairs()[0].public_key;
  transition.prev_finalized_hash[31] = 0x55;
  transition.prev_state_root[31] = 0x11;
  transition.next_state_root[31] = 0x22;
  const auto transition_hash = transition.transition_id();
  ASSERT_TRUE(db.set_tip(storage::TipState{3, transition_hash}));
  ASSERT_TRUE(db.set_height_hash(3, transition_hash));
  ASSERT_TRUE(db.put_frontier_transition(transition_hash, transition.serialize()));
  ASSERT_TRUE(db.map_height_to_frontier_transition(3, transition_hash));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const auto resp =
      ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":111,"method":"get_transition_by_height","params":{"height":3}})");
  ASSERT_TRUE(resp.find("\"height\":3") != std::string::npos);
  ASSERT_TRUE(resp.find("\"hash\":\"" + hex_encode32(transition_hash) + "\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"transition_hex\":\"" + hex_encode(transition.serialize()) + "\"") != std::string::npos);
}

TEST(test_lightserver_resolves_settlement_reward_payouts) {
  const std::string base = unique_test_base("/tmp/finalis_light_settlement");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  const auto keys = node::Node::deterministic_test_keypairs();
  const auto payee_pkh = crypto::h160(Bytes(keys[0].public_key.begin(), keys[0].public_key.end()));
  const auto payee_spk = address::p2pkh_script_pubkey(payee_pkh);
  const Hash32 payee_sh = crypto::sha256(payee_spk);

  FrontierTransition transition;
  transition.height = 3;
  transition.leader_pubkey = keys[0].public_key;
  transition.prev_finalized_hash[31] = 0x55;
  transition.settlement.outputs.push_back({keys[0].public_key, 5000});
  const auto transition_hash = transition.transition_id();
  const auto settlement_txid = consensus::frontier_settlement_txid(transition);

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  ASSERT_TRUE(db.set_tip(storage::TipState{3, transition_hash}));
  ASSERT_TRUE(db.put_frontier_transition(transition_hash, transition.serialize()));
  ASSERT_TRUE(db.map_height_to_frontier_transition(3, transition_hash));
  {
    storage::DB::Batch batch(db);
    batch.put_settlement_txid(settlement_txid, 3);
    batch.add_script_history(payee_sh, 3, settlement_txid);
    ASSERT_TRUE(db.write_batch(batch));
  }
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const auto settlement = ls.handle_rpc_for_test(
      std::string(R"({"jsonrpc":"2.0","id":1,"method":"get_settlement","params":{"txid":")") + hex_encode32(settlement_txid) + R"("}})");
  ASSERT_TRUE(settlement.find("\"height\":3") != std::string::npos);
  ASSERT_TRUE(settlement.find("\"transition_hash\":\"" + hex_encode32(transition_hash) + "\"") != std::string::npos);
  ASSERT_TRUE(settlement.find("\"amount\":5000") != std::string::npos);
  ASSERT_TRUE(settlement.find("\"script_hex\":\"" + hex_encode(payee_spk) + "\"") != std::string::npos);

  const auto unknown = ls.handle_rpc_for_test(
      std::string(R"({"jsonrpc":"2.0","id":2,"method":"get_settlement","params":{"txid":")") + std::string(64, 'a') + R"("}})");
  ASSERT_TRUE(unknown.find("\"code\":-32001") != std::string::npos);

  const auto history = ls.handle_rpc_for_test(
      std::string(R"({"jsonrpc":"2.0","id":3,"method":"get_history_page_detailed","params":{"scripthash_hex":")") +
      hex_encode32(payee_sh) + R"(","limit":10}})");
  ASSERT_TRUE(history.find("\"direction\":\"received\"") != std::string::npos);
  ASSERT_TRUE(history.find("\"net_amount\":5000") != std::string::npos);
  ASSERT_TRUE(history.find("\"detail\":\"Protocol reward\"") != std::string::npos);

  const auto summary = ls.handle_rpc_for_test(
      std::string(R"({"jsonrpc":"2.0","id":4,"method":"get_tx_summaries","params":{"txids":[")") + hex_encode32(settlement_txid) + R"("]}})");
  ASSERT_TRUE(summary.find("\"flow_kind\":\"reward\"") != std::string::npos);
  ASSERT_TRUE(summary.find("\"height\":3") != std::string::npos);
}

TEST(test_lightserver_exposes_persisted_ingress_visibility_endpoints) {
  const std::string base = unique_test_base("/tmp/finalis_light_ingress_visibility");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  const auto keys = node::Node::deterministic_test_keypairs();
  OutPoint op{};
  op.txid.fill(0x91);
  op.index = 0;
  TxOut prev{10'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[0].public_key.begin(), keys[0].public_key.end())))};
  auto tx = build_signed_p2pkh_tx_single_input(finalis::test::test_chain_domain(), 
      op, prev, keys[0].private_key,
      std::vector<TxOut>{TxOut{9'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[1].public_key.begin(), keys[1].public_key.end())))}} );
  ASSERT_TRUE(tx.has_value());
  const auto record = tx->serialize();

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  ASSERT_TRUE(db.put_ingress_record(11, record));
  ASSERT_TRUE(db.set_finalized_ingress_tip(11));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const auto tip_resp = ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":201,"method":"get_ingress_tip","params":{}})");
  ASSERT_TRUE(tip_resp.find("\"ingress_tip\":11") != std::string::npos);

  const auto record_resp =
      ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":202,"method":"get_ingress_record","params":{"seq":11}})");
  ASSERT_TRUE(record_resp.find("\"seq\":11") != std::string::npos);
  ASSERT_TRUE(record_resp.find("\"present\":true") != std::string::npos);
  ASSERT_TRUE(record_resp.find("\"txid\":\"" + hex_encode32(tx->txid()) + "\"") != std::string::npos);

  const auto missing_resp =
      ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":203,"method":"get_ingress_record","params":{"seq":12}})");
  ASSERT_TRUE(missing_resp.find("\"seq\":12") != std::string::npos);
  ASSERT_TRUE(missing_resp.find("\"present\":false") != std::string::npos);

  const auto range_resp =
      ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":204,"method":"get_ingress_range","params":{"start":11,"end":12}})");
  ASSERT_TRUE(range_resp.find("\"complete\":false") != std::string::npos);
  ASSERT_TRUE(range_resp.find("\"seq\":11") != std::string::npos);
  ASSERT_TRUE(range_resp.find("\"seq\":12") != std::string::npos);
}

TEST(test_lightserver_verify_ingress_slice_fails_closed_on_missing_or_corrupt_records) {
  const std::string base = unique_test_base("/tmp/finalis_light_ingress_verify");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  const auto keys = node::Node::deterministic_test_keypairs();
  OutPoint op{};
  op.txid.fill(0xA1);
  op.index = 0;
  TxOut prev{10'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[0].public_key.begin(), keys[0].public_key.end())))};
  auto tx_a = build_signed_p2pkh_tx_single_input(finalis::test::test_chain_domain(), 
      op, prev, keys[0].private_key,
      std::vector<TxOut>{TxOut{9'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[1].public_key.begin(), keys[1].public_key.end())))}} );
  ASSERT_TRUE(tx_a.has_value());
  auto corrupt = tx_a->serialize();
  corrupt.push_back(0xFF);

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  ASSERT_TRUE(db.put_ingress_record(21, tx_a->serialize()));
  ASSERT_TRUE(db.put_ingress_record(22, corrupt));
  ASSERT_TRUE(db.set_finalized_ingress_tip(22));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const auto verify_ok =
      ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":205,"method":"verify_ingress_slice","params":{"start":21,"end":21}})");
  ASSERT_TRUE(verify_ok.find("\"verified\":true") != std::string::npos);
  ASSERT_TRUE(verify_ok.find("\"slice_commitment\"") != std::string::npos);

  const auto verify_missing =
      ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":206,"method":"verify_ingress_slice","params":{"start":21,"end":23}})");
  ASSERT_TRUE(verify_missing.find("\"verified\":false") != std::string::npos);
  ASSERT_TRUE(verify_missing.find("missing-seq-23") != std::string::npos);

  const auto range_corrupt =
      ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":207,"method":"get_ingress_range","params":{"start":21,"end":22}})");
  ASSERT_TRUE(range_corrupt.find("\"complete\":true") != std::string::npos);
  ASSERT_TRUE(range_corrupt.find("\"seq\":22") != std::string::npos);
}

TEST(test_lightserver_exposes_lane_scoped_ingress_observability_endpoints) {
  const std::string base = unique_test_base("/tmp/finalis_light_ingress_lane_visibility");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  Tx tx;
  tx.version = 1;
  tx.outputs.push_back(TxOut{42, Bytes{'l', 'a', 'n', 'e'}});
  const auto tx_bytes = tx.serialize();
  const auto lane = consensus::assign_ingress_lane(tx);

  IngressCertificate cert;
  cert.epoch = 1;
  cert.lane = lane;
  cert.seq = 1;
  cert.txid = tx.txid();
  cert.tx_hash = crypto::sha256d(tx_bytes);
  cert.prev_lane_root = zero_hash();

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  ASSERT_TRUE(db.put_ingress_bytes(cert.txid, tx_bytes));
  ASSERT_TRUE(db.put_ingress_certificate(cert.lane, cert.seq, cert.serialize()));
  ASSERT_TRUE(db.put_lane_state(cert.lane, LaneState{cert.epoch, cert.lane, cert.seq,
                                                     consensus::compute_lane_root_append(zero_hash(), cert.tx_hash)}));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const auto tip_resp = ls.handle_rpc_for_test(std::string(
      "{\"jsonrpc\":\"2.0\",\"id\":301,\"method\":\"get_ingress_lane_tip\",\"params\":{\"lane\":") +
                                               std::to_string(lane) + "}}");
  ASSERT_TRUE(tip_resp.find("\"lane\":" + std::to_string(lane)) != std::string::npos);
  ASSERT_TRUE(tip_resp.find("\"tip_seq\":1") != std::string::npos);

  const auto record_resp = ls.handle_rpc_for_test(std::string(
      "{\"jsonrpc\":\"2.0\",\"id\":302,\"method\":\"get_ingress_record\",\"params\":{\"lane\":") +
                                                  std::to_string(lane) + ",\"seq\":1}}");
  ASSERT_TRUE(record_resp.find("\"present\":true") != std::string::npos);
  ASSERT_TRUE(record_resp.find("\"txid\":\"" + hex_encode32(cert.txid) + "\"") != std::string::npos);
  ASSERT_TRUE(record_resp.find("\"bytes_present\":true") != std::string::npos);

  const auto range_resp = ls.handle_rpc_for_test(std::string(
      "{\"jsonrpc\":\"2.0\",\"id\":303,\"method\":\"get_ingress_range\",\"params\":{\"lane\":") +
                                                 std::to_string(lane) + ",\"from_seq\":1,\"to_seq\":1}}");
  ASSERT_TRUE(range_resp.find("\"complete\":true") != std::string::npos);
  ASSERT_TRUE(range_resp.find("\"seq\":1") != std::string::npos);

  const auto verify_resp = ls.handle_rpc_for_test(std::string(
      "{\"jsonrpc\":\"2.0\",\"id\":304,\"method\":\"verify_ingress_slice\",\"params\":{\"lane\":") +
                                                  std::to_string(lane) + ",\"from_seq\":1,\"to_seq\":1}}");
  ASSERT_TRUE(verify_resp.find("\"verified\":true") != std::string::npos);
}

TEST(test_lightserver_get_status_exposes_runtime_sync_summary) {
  const std::string base = unique_test_base("/tmp/finalis_light_status_direct");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0x44;
  ASSERT_TRUE(db.set_tip(storage::TipState{12, tip_hash}));
  storage::NodeRuntimeStatusSnapshot snapshot;
  snapshot.chain_id_ok = true;
  snapshot.db_open = true;
  snapshot.local_finalized_height = 12;
  snapshot.observed_network_height_known = true;
  snapshot.observed_network_finalized_height = 15;
  snapshot.healthy_peer_count = 2;
  snapshot.established_peer_count = 3;
  snapshot.finalized_lag = 3;
  snapshot.peer_height_disagreement = false;
  snapshot.next_height_committee_available = true;
  snapshot.next_height_proposer_available = true;
  snapshot.bootstrap_sync_incomplete = true;
  snapshot.mempool_tx_count = 42;
  snapshot.mempool_bytes = 8192;
  snapshot.mempool_full = true;
  snapshot.min_fee_rate_to_enter_when_full_milliunits_per_byte = 1500;
  snapshot.rejected_full_not_good_enough = 7;
  snapshot.evicted_for_better_incoming = 3;
  snapshot.min_relay_fee = 1000;
  snapshot.availability_epoch = 9;
  snapshot.availability_retained_prefix_count = 5;
  snapshot.availability_tracked_operator_count = 2;
  snapshot.availability_eligible_operator_count = 1;
  snapshot.availability_below_min_eligible = true;
  snapshot.adaptive_target_committee_size = 24;
  snapshot.adaptive_min_eligible = 27;
  snapshot.adaptive_min_bond = 150ULL * consensus::BASE_UNITS_PER_COIN;
  snapshot.qualified_depth = 26;
  snapshot.adaptive_slack = -1;
  snapshot.target_expand_streak = 3;
  snapshot.target_contract_streak = 0;
  snapshot.availability_checkpoint_derivation_mode =
      static_cast<std::uint8_t>(storage::FinalizedCommitteeDerivationMode::FALLBACK);
  snapshot.availability_checkpoint_fallback_reason =
      static_cast<std::uint8_t>(storage::FinalizedCommitteeFallbackReason::HYSTERESIS_RECOVERY_PENDING);
  snapshot.availability_fallback_sticky = true;
  snapshot.adaptive_fallback_rate_bps = 2500;
  snapshot.adaptive_sticky_fallback_rate_bps = 1250;
  snapshot.adaptive_fallback_window_epochs = 8;
  snapshot.adaptive_near_threshold_operation = true;
  snapshot.adaptive_prolonged_expand_buildup = true;
  snapshot.adaptive_prolonged_contract_buildup = false;
  snapshot.adaptive_repeated_sticky_fallback = true;
  snapshot.adaptive_depth_collapse_after_bond_increase = false;
  snapshot.availability_state_rebuild_triggered = true;
  snapshot.availability_state_rebuild_reason = "invalid_persisted_state";
  snapshot.advertised_endpoint_present = true;
  snapshot.advertised_endpoint_likely_public = true;
  snapshot.advertised_endpoint = "198.51.100.8:19440";
  snapshot.stun_enabled = true;
  snapshot.stun_last_success = true;
  snapshot.stun_last_attempt_unix_ms = 1234567;
  snapshot.stun_last_success_unix_ms = 1234500;
  snapshot.stun_last_server = "stun.l.google.com:19302";
  snapshot.stun_last_error_code = "";
  snapshot.stun_backoff_until_unix_ms = 1234999;
  snapshot.stun_endpoint_change_pending = true;
  snapshot.stun_endpoint_change_hits = 2;
  snapshot.stun_endpoint_change_required_hits = 3;
  snapshot.stun_endpoint_candidate = "198.51.100.9:19440";
  snapshot.availability_local_operator_known = true;
  snapshot.availability_local_operator_pubkey.fill(0x21);
  snapshot.availability_local_operator_status =
      static_cast<std::uint8_t>(availability::AvailabilityOperatorStatus::WARMUP);
  snapshot.availability_local_service_score = 7;
  snapshot.availability_local_warmup_epochs = 3;
  snapshot.availability_local_successful_audits = 4;
  snapshot.availability_local_late_audits = 1;
  snapshot.availability_local_missed_audits = 2;
  snapshot.availability_local_invalid_audits = 0;
  snapshot.availability_local_retained_prefix_count = 5;
  snapshot.availability_local_eligibility_score = 13;
  snapshot.availability_local_seat_budget = 1;
  snapshot.consensus_state = "WAITING_FOR_QUORUM";
  snapshot.committee_size = 9;
  snapshot.quorum_threshold = 7;
  snapshot.observed_signers = 5;
  snapshot.halt_reason = "other_consensus_rules";
  snapshot.missing_signers.resize(2);
  snapshot.missing_signers[0].fill(0x41);
  snapshot.missing_signers[1].fill(0x42);
  snapshot.missing_signers_other_rules = {snapshot.missing_signers[1]};
  snapshot.rejected_consensus_rules = 4;
  ASSERT_TRUE(db.put_node_runtime_status_snapshot(snapshot));
  storage::AdaptiveEpochTelemetry telemetry;
  telemetry.epoch_start_height = 1;
  telemetry.derivation_height = 0;
  telemetry.qualified_depth = 26;
  telemetry.adaptive_target_committee_size = 24;
  telemetry.adaptive_min_eligible = 27;
  telemetry.adaptive_min_bond = 150ULL * consensus::BASE_UNITS_PER_COIN;
  telemetry.slack = -1;
  telemetry.target_expand_streak = 3;
  telemetry.target_contract_streak = 0;
  telemetry.derivation_mode = storage::FinalizedCommitteeDerivationMode::FALLBACK;
  telemetry.fallback_reason = storage::FinalizedCommitteeFallbackReason::HYSTERESIS_RECOVERY_PENDING;
  telemetry.fallback_sticky = true;
  telemetry.committee_size_selected = 16;
  telemetry.eligible_operator_count = 1;
  ASSERT_TRUE(db.put_adaptive_epoch_telemetry(telemetry));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const auto resp = ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":121,"method":"get_status","params":{}})");
  ASSERT_TRUE(resp.find("\"finalized_tip\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"finalized_height\":12") != std::string::npos);
  ASSERT_TRUE(resp.find("\"finalized_transition_hash\":\"" + hex_encode32(tip_hash) + "\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"healthy_peer_count\":2") != std::string::npos);
  ASSERT_TRUE(resp.find("\"established_peer_count\":3") != std::string::npos);
  ASSERT_TRUE(resp.find("\"binary\":\"finalis-lightserver\"") != std::string::npos);
  ASSERT_TRUE(resp.find(std::string("\"binary_version\":\"") + finalis::lightserver_software_version() + "\"") !=
              std::string::npos);
  ASSERT_TRUE(resp.find(std::string("\"release\":\"") + finalis::kReleaseVersion + "\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"wallet_api_version\":\"FINALIS_WALLET_API_V1\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"snapshot_present\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"observed_network_finalized_height\":15") != std::string::npos);
  ASSERT_TRUE(resp.find("\"finalized_lag\":3") != std::string::npos);
  ASSERT_TRUE(resp.find("\"quorum\":{\"consensus_state\":\"WAITING_FOR_QUORUM\",\"committee_size\":9,"
                        "\"quorum_threshold\":7,\"observed_signers\":5,\"halt_reason\":\"other_consensus_rules\","
                        "\"missing_signers\":[\"" + hex_encode32(snapshot.missing_signers[0]) + "\",\"" +
                        hex_encode32(snapshot.missing_signers[1]) + "\"],\"missing_signers_other_rules\":[\"" +
                        hex_encode32(snapshot.missing_signers[1]) + "\"],\"rejected_consensus_rules\":4,"
                        "\"upgrade_required\":null}") != std::string::npos);
  ASSERT_TRUE(resp.find("\"bootstrap_sync_incomplete\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"advertised_endpoint_present\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"advertised_endpoint_likely_public\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"advertised_endpoint\":\"198.51.100.8:19440\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"stun_enabled\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"stun_last_success\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"stun_last_server\":\"stun.l.google.com:19302\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"stun_backoff_until_unix_ms\":1234999") != std::string::npos);
  ASSERT_TRUE(resp.find("\"stun_endpoint_change_pending\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"stun_endpoint_change_hits\":2") != std::string::npos);
  ASSERT_TRUE(resp.find("\"stun_endpoint_change_required_hits\":3") != std::string::npos);
  ASSERT_TRUE(resp.find("\"stun_endpoint_candidate\":\"198.51.100.9:19440\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"mempool_size\":42") != std::string::npos);
  ASSERT_TRUE(resp.find("\"mempool\":{\"tx_count\":42") != std::string::npos);
  ASSERT_TRUE(resp.find("\"bytes\":8192") != std::string::npos);
  ASSERT_TRUE(resp.find("\"full\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"min_fee_rate_to_enter_when_full\":1500") != std::string::npos);
  ASSERT_TRUE(resp.find("\"rejected_full_not_good_enough\":7") != std::string::npos);
  ASSERT_TRUE(resp.find("\"evicted_for_better_incoming\":3") != std::string::npos);
  ASSERT_TRUE(resp.find("\"min_relay_fee\":1000") != std::string::npos);
  ASSERT_TRUE(resp.find("\"availability\":{\"epoch\":9") != std::string::npos);
  ASSERT_TRUE(resp.find("\"retained_prefix_count\":5") != std::string::npos);
  ASSERT_TRUE(resp.find("\"tracked_operator_count\":2") != std::string::npos);
  ASSERT_TRUE(resp.find("\"eligible_operator_count\":1") != std::string::npos);
  ASSERT_TRUE(resp.find("\"below_min_eligible\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"checkpoint_derivation_mode\":\"fallback\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"checkpoint_fallback_reason\":\"hysteresis_recovery_pending\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"fallback_sticky\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"adaptive_target_committee_size\":24") != std::string::npos);
  ASSERT_TRUE(resp.find("\"adaptive_min_eligible\":27") != std::string::npos);
  ASSERT_TRUE(resp.find("\"adaptive_min_bond\":15000000000") != std::string::npos);
  ASSERT_TRUE(resp.find("\"qualified_depth\":26") != std::string::npos);
  ASSERT_TRUE(resp.find("\"slack\":-1") != std::string::npos);
  ASSERT_TRUE(resp.find("\"target_expand_streak\":3") != std::string::npos);
  ASSERT_TRUE(resp.find("\"fallback_rate_bps\":2500") != std::string::npos);
  ASSERT_TRUE(resp.find("\"sticky_fallback_rate_bps\":1250") != std::string::npos);
  ASSERT_TRUE(resp.find("\"near_threshold_operation\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"repeated_sticky_fallback\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"state_rebuild_triggered\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"state_rebuild_reason\":\"invalid_persisted_state\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"status\":\"WARMUP\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"service_score\":7") != std::string::npos);
  ASSERT_TRUE(resp.find("\"seat_budget\":1") != std::string::npos);
}

TEST(test_lightserver_get_adaptive_telemetry_exposes_persisted_snapshots) {
  const std::string base = unique_test_base("/tmp/finalis_light_adaptive_telemetry");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0x71;
  ASSERT_TRUE(db.set_tip(storage::TipState{64, tip_hash}));
  storage::AdaptiveEpochTelemetry telemetry;
  telemetry.epoch_start_height = 48;
  telemetry.derivation_height = 47;
  telemetry.qualified_depth = 30;
  telemetry.adaptive_target_committee_size = 24;
  telemetry.adaptive_min_eligible = 27;
  telemetry.adaptive_min_bond = 150ULL * consensus::BASE_UNITS_PER_COIN;
  telemetry.slack = 3;
  telemetry.target_expand_streak = 4;
  telemetry.derivation_mode = storage::FinalizedCommitteeDerivationMode::NORMAL;
  telemetry.fallback_reason = storage::FinalizedCommitteeFallbackReason::NONE;
  telemetry.committee_size_selected = 24;
  telemetry.eligible_operator_count = 30;
  ASSERT_TRUE(db.put_adaptive_epoch_telemetry(telemetry));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const auto resp =
      ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":122,"method":"get_adaptive_telemetry","params":{"limit":4}})");
  ASSERT_TRUE(resp.find("\"window_epochs\":4") != std::string::npos);
  ASSERT_TRUE(resp.find("\"epoch_start_height\":48") != std::string::npos);
  ASSERT_TRUE(resp.find("\"qualified_depth\":30") != std::string::npos);
  ASSERT_TRUE(resp.find("\"adaptive_target_committee_size\":24") != std::string::npos);
  ASSERT_TRUE(resp.find("\"checkpoint_derivation_mode\":\"normal\"") != std::string::npos);
}

TEST(test_lightserver_broadcast_returns_structured_duplicate_code_for_finalized_tx) {
  const std::string base = unique_test_base("/tmp/finalis_light_broadcast_duplicate");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  const auto keys = node::Node::deterministic_test_keypairs();
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0x91;
  ASSERT_TRUE(db.set_tip(storage::TipState{5, tip_hash}));

  OutPoint op{};
  op.txid.fill(0x55);
  op.index = 0;
  TxOut prev{10'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[0].public_key.begin(), keys[0].public_key.end())))};
  ASSERT_TRUE(db.put_utxo(op, prev));
  auto tx = build_signed_p2pkh_tx_single_input(finalis::test::test_chain_domain(), 
      op, prev, keys[0].private_key,
      std::vector<TxOut>{TxOut{9'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[1].public_key.begin(), keys[1].public_key.end())))}} );
  ASSERT_TRUE(tx.has_value());
  ASSERT_TRUE(db.put_tx_index(tx->txid(), 4, 1, tx->serialize()));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string body = std::string(R"({"jsonrpc":"2.0","id":401,"method":"broadcast_tx","params":{"tx_hex":")") +
                           hex_encode(tx->serialize()) + R"("}})";
  const auto resp = ls.handle_rpc_for_test(body);
  ASSERT_TRUE(resp.find("\"accepted\":false") != std::string::npos);
  ASSERT_TRUE(resp.find("\"error_code\":\"tx_duplicate\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"hint\":\"already received or finalized; nothing to do\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"retryable\":false") != std::string::npos);
  ASSERT_TRUE(resp.find("\"retry_class\":\"none\"") != std::string::npos);
}

TEST(test_lightserver_broadcast_returns_structured_invalid_code) {
  const std::string base = unique_test_base("/tmp/finalis_light_broadcast_invalid");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0x92;
  ASSERT_TRUE(db.set_tip(storage::TipState{5, tip_hash}));
  ASSERT_TRUE(db.flush());
  db.close();

  Tx invalid;
  invalid.version = 1;
  invalid.lock_time = 0;
  invalid.inputs.push_back(TxIn{zero_hash(), 0, Bytes{}, 0xFFFFFFFF});

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string body = std::string(R"({"jsonrpc":"2.0","id":402,"method":"broadcast_tx","params":{"tx_hex":")") +
                           hex_encode(invalid.serialize()) + R"("}})";
  const auto resp = ls.handle_rpc_for_test(body);
  ASSERT_TRUE(resp.find("\"accepted\":false") != std::string::npos);
  ASSERT_TRUE(resp.find("\"error_code\":\"tx_invalid\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"retryable\":false") != std::string::npos);
  ASSERT_TRUE(resp.find("\"retry_class\":\"none\"") != std::string::npos);
}

TEST(test_lightserver_broadcast_returns_mempool_pressure_rejection_from_runtime_snapshot) {
  const std::string base = unique_test_base("/tmp/finalis_light_broadcast_pressure");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  const auto keys = node::Node::deterministic_test_keypairs();
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0x93;
  ASSERT_TRUE(db.set_tip(storage::TipState{8, tip_hash}));

  storage::NodeRuntimeStatusSnapshot snapshot;
  snapshot.chain_id_ok = true;
  snapshot.db_open = true;
  snapshot.local_finalized_height = 8;
  snapshot.mempool_tx_count = mempool::Mempool::kMaxTxCount;
  snapshot.mempool_bytes = 1024;
  snapshot.mempool_full = true;
  snapshot.min_fee_rate_to_enter_when_full_milliunits_per_byte = 10000;
  snapshot.min_relay_fee = 1000;
  ASSERT_TRUE(db.put_node_runtime_status_snapshot(snapshot));

  OutPoint op{};
  op.txid.fill(0x56);
  op.index = 0;
  TxOut prev{10'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[0].public_key.begin(), keys[0].public_key.end())))};
  ASSERT_TRUE(db.put_utxo(op, prev));
  ASSERT_TRUE(db.flush());
  db.close();

  auto tx = build_signed_p2pkh_tx_single_input(db_chain_domain(base), 
      op, prev, keys[0].private_key,
      std::vector<TxOut>{TxOut{9'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[1].public_key.begin(), keys[1].public_key.end())))}} );
  ASSERT_TRUE(tx.has_value());

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string body = std::string(R"({"jsonrpc":"2.0","id":403,"method":"broadcast_tx","params":{"tx_hex":")") +
                           hex_encode(tx->serialize()) + R"("}})";
  const auto resp = ls.handle_rpc_for_test(body);
  ASSERT_TRUE(resp.find("\"accepted\":false") != std::string::npos);
  ASSERT_TRUE(resp.find("\"error_code\":\"mempool_full_not_good_enough\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"retryable\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"retry_class\":\"after_fee_bump\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"mempool_full\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"min_fee_rate_to_enter_when_full\":10000") != std::string::npos);
}

TEST(test_lightserver_broadcast_returns_relay_unavailable_code_when_relay_path_fails) {
  const std::string base = unique_test_base("/tmp/finalis_light_broadcast_relay_unavailable");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  const auto keys = node::Node::deterministic_test_keypairs();
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0x95;
  ASSERT_TRUE(db.set_tip(storage::TipState{8, tip_hash}));

  OutPoint op{};
  op.txid.fill(0x58);
  op.index = 0;
  TxOut prev{10'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[0].public_key.begin(), keys[0].public_key.end())))};
  ASSERT_TRUE(db.put_utxo(op, prev));
  ASSERT_TRUE(db.flush());
  db.close();

  auto tx = build_signed_p2pkh_tx_single_input(db_chain_domain(base), 
      op, prev, keys[0].private_key,
      std::vector<TxOut>{TxOut{9'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[1].public_key.begin(), keys[1].public_key.end())))}} );
  ASSERT_TRUE(tx.has_value());

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lcfg.tx_relay_override = [](const Bytes&) {
    return lightserver::TxRelayResult{lightserver::TxRelayResult::Outcome::Unavailable, "connect relay peer failed"};
  };
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string body = std::string(R"({"jsonrpc":"2.0","id":404,"method":"broadcast_tx","params":{"tx_hex":")") +
                           hex_encode(tx->serialize()) + R"("}})";
  const auto resp = ls.handle_rpc_for_test(body);
  ASSERT_TRUE(resp.find("\"accepted\":false") != std::string::npos);
  ASSERT_TRUE(resp.find("\"error_code\":\"relay_unavailable\"") != std::string::npos);
  // Feedback 2026-11-10: the code stays, a plain-language hint comes with it.
  // U1: it must not say that the transaction is gone; only the same signed one may be sent again.
  ASSERT_TRUE(resp.find("\"hint\":\"no answer from the node") != std::string::npos);
  ASSERT_TRUE(resp.find("send only the same signed transaction again") != std::string::npos);
  ASSERT_TRUE(resp.find("\"retryable\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"retry_class\":\"transport\"") != std::string::npos);
}

TEST(test_lightserver_broadcast_reports_node_mempool_rejection) {
  // The lightserver's view accepts the spend, but the node's mempool does not (e.g. it is syncing
  // and has the input spent, or holds a conflicting spend). The node's verdict must reach the client.
  const std::string base = unique_test_base("/tmp/finalis_light_broadcast_node_reject");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  const auto keys = node::Node::deterministic_test_keypairs();
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0x96;
  ASSERT_TRUE(db.set_tip(storage::TipState{8, tip_hash}));

  OutPoint op{};
  op.txid.fill(0x59);
  op.index = 0;
  TxOut prev{10'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[0].public_key.begin(), keys[0].public_key.end())))};
  ASSERT_TRUE(db.put_utxo(op, prev));
  ASSERT_TRUE(db.flush());
  db.close();

  auto tx = build_signed_p2pkh_tx_single_input(db_chain_domain(base), 
      op, prev, keys[0].private_key,
      std::vector<TxOut>{TxOut{9'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[1].public_key.begin(), keys[1].public_key.end())))}} );
  ASSERT_TRUE(tx.has_value());
  const std::string body = std::string(R"({"jsonrpc":"2.0","id":405,"method":"broadcast_tx","params":{"tx_hex":")") +
                           hex_encode(tx->serialize()) + R"("}})";

  const std::vector<std::tuple<std::string, std::string, std::string>> cases = {
      {"input depends on unconfirmed or missing utxo", "tx_missing_or_unconfirmed_input", "after_state_change"},
      {"double spend in mempool", "tx_conflict_in_mempool", "none"},
      {"verify rate limited", "relay_unavailable", "transport"},
  };
  for (const auto& [reason, code, retry_class] : cases) {
    lightserver::Config lcfg;
    lcfg.db_path = base;
    lcfg.tx_relay_override = [reason = reason](const Bytes&) {
      return lightserver::TxRelayResult{lightserver::TxRelayResult::Outcome::Rejected, reason};
    };
    lightserver::Server ls(lcfg);
    ASSERT_TRUE(ls.init());
    const auto resp = ls.handle_rpc_for_test(body);
    ASSERT_TRUE(resp.find("\"accepted\":false") != std::string::npos);
    ASSERT_TRUE(resp.find("\"error_code\":\"" + code + "\"") != std::string::npos);
    ASSERT_TRUE(resp.find("\"retry_class\":\"" + retry_class + "\"") != std::string::npos);
  }
}

TEST(test_lightserver_broadcast_reports_transient_node_rejections_as_retryable) {
  // L1 (fixed 2026-11-04, tests/KNOWN_DEFECTS.md): the node refuses a record for a moment, not for good:
  // its node-wide time-locked proof budget is spent, its time-locked pool is full, or it has no
  // canonical state yet. The lightserver must report these as retryable, like "verify rate limited",
  // not tx_invalid / retry_class none, or a wallet drops a valid transaction (2026-11-03 load test:
  // 15 "timed verify rate limited" rejects).
  const std::string base = unique_test_base("/tmp/finalis_light_broadcast_node_transient_reject");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  const auto keys = node::Node::deterministic_test_keypairs();
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0x96;
  ASSERT_TRUE(db.set_tip(storage::TipState{8, tip_hash}));

  OutPoint op{};
  op.txid.fill(0x59);
  op.index = 0;
  TxOut prev{10'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[0].public_key.begin(), keys[0].public_key.end())))};
  ASSERT_TRUE(db.put_utxo(op, prev));
  ASSERT_TRUE(db.flush());
  db.close();

  auto tx = build_signed_p2pkh_tx_single_input(db_chain_domain(base), 
      op, prev, keys[0].private_key,
      std::vector<TxOut>{TxOut{9'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[1].public_key.begin(), keys[1].public_key.end())))}} );
  ASSERT_TRUE(tx.has_value());
  const std::string body = std::string(R"({"jsonrpc":"2.0","id":405,"method":"broadcast_tx","params":{"tx_hex":")") +
                           hex_encode(tx->serialize()) + R"("}})";

  for (const std::string reason : {"timed verify rate limited", "timed pool full", "no canonical state"}) {
    lightserver::Config lcfg;
    lcfg.db_path = base;
    lcfg.tx_relay_override = [reason](const Bytes&) {
      return lightserver::TxRelayResult{lightserver::TxRelayResult::Outcome::Rejected, reason};
    };
    lightserver::Server ls(lcfg);
    ASSERT_TRUE(ls.init());
    const auto resp = ls.handle_rpc_for_test(body);
    ASSERT_TRUE(resp.find("\"accepted\":false") != std::string::npos);
    ASSERT_TRUE(resp.find("\"error_code\":\"tx_invalid\"") == std::string::npos);
    ASSERT_TRUE(resp.find("\"retryable\":true") != std::string::npos);
    ASSERT_TRUE(resp.find("\"retry_class\":\"none\"") == std::string::npos);
  }
}

TEST(test_lightserver_broadcast_reports_timed_record_node_rejections_by_reason) {
  // A TxTimed takes broadcast_tx's own relay branch. That branch must map the node's reject reason
  // like the ordinary branch does: testnet-3 max-load test 2026-11-07 saw 3 timed records refused
  // with "timed verify rate limited" reported as tx_invalid / retry_class none, so wallets dropped them.
  const std::string base = unique_test_base("/tmp/finalis_light_broadcast_timed_node_reject");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0x96;
  ASSERT_TRUE(db.set_tip(storage::TipState{8, tip_hash}));
  ASSERT_TRUE(db.flush());
  db.close();

  const auto timed = timed_envelope_for_listing(listing_test_script(), 0x31);
  const Bytes timed_bytes = timed.serialize();
  ASSERT_TRUE(TxTimed::parse(timed_bytes).has_value());
  ASSERT_TRUE(!parse_any_tx(timed_bytes).has_value());
  const std::string body = std::string(R"({"jsonrpc":"2.0","id":406,"method":"broadcast_tx","params":{"tx_hex":")") +
                           hex_encode(timed_bytes) + R"("}})";

  const std::vector<std::tuple<std::string, std::string, std::string>> cases = {
      {"timed verify rate limited", "relay_unavailable", "transport"},
      {"timed pool full", "relay_unavailable", "transport"},
      {"no canonical state", "relay_unavailable", "transport"},
      {"double spend in mempool", "tx_conflict_in_mempool", "none"},
  };
  for (const auto& [reason, code, retry_class] : cases) {
    lightserver::Config lcfg;
    lcfg.db_path = base;
    lcfg.tx_relay_override = [reason = reason](const Bytes&) {
      return lightserver::TxRelayResult{lightserver::TxRelayResult::Outcome::Rejected, reason};
    };
    lightserver::Server ls(lcfg);
    ASSERT_TRUE(ls.init());
    const auto resp = ls.handle_rpc_for_test(body);
    if (resp.find("\"error_code\":\"" + code + "\"") == std::string::npos ||
        resp.find("\"retry_class\":\"" + retry_class + "\"") == std::string::npos) {
      throw std::runtime_error("reason '" + reason + "': " + resp);
    }
    ASSERT_TRUE(resp.find("\"accepted\":false") != std::string::npos);
    ASSERT_TRUE(resp.find("\"retryable\":" + std::string(retry_class == "none" ? "false" : "true")) != std::string::npos);
  }
}

TEST(test_lightserver_broadcast_returns_structured_success_when_relaying_to_live_node) {
  const std::string base = unique_test_base("/tmp/finalis_light_broadcast_success");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  const auto keys = node::Node::deterministic_test_keypairs();
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0x94;
  ASSERT_TRUE(db.set_tip(storage::TipState{8, tip_hash}));

  OutPoint op{};
  op.txid.fill(0x57);
  op.index = 0;
  TxOut prev{10'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[0].public_key.begin(), keys[0].public_key.end())))};
  ASSERT_TRUE(db.put_utxo(op, prev));
  ASSERT_TRUE(db.flush());
  db.close();

  auto tx = build_signed_p2pkh_tx_single_input(db_chain_domain(base), 
      op, prev, keys[0].private_key,
      std::vector<TxOut>{TxOut{9'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[1].public_key.begin(), keys[1].public_key.end())))}} );
  ASSERT_TRUE(tx.has_value());

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lcfg.tx_relay_override = [](const Bytes&) { return lightserver::TxRelayResult{lightserver::TxRelayResult::Outcome::Accepted, ""}; };
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string body = std::string(R"({"jsonrpc":"2.0","id":404,"method":"broadcast_tx","params":{"tx_hex":")") +
                           hex_encode(tx->serialize()) + R"("}})";
  const auto resp = ls.handle_rpc_for_test(body);
  ASSERT_TRUE(resp.find("\"accepted\":true") != std::string::npos);
  ASSERT_TRUE(resp.find("\"status\":\"accepted_for_relay\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"txid\":\"" + hex_encode32(tx->txid()) + "\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"message\":\"accepted_for_relay\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"retry_class\":\"none\"") != std::string::npos);
}

TEST(test_lightserver_verbose_committee_uses_checkpoint_operator_metadata_when_present) {
  const std::string base = unique_test_base("/tmp/finalis_light_checkpoint_committee_verbose");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));

  Hash32 tip_hash{};
  tip_hash[31] = 0x25;
  ASSERT_TRUE(db.set_tip(storage::TipState{1025, tip_hash}));

  storage::FinalizedCommitteeCheckpoint checkpoint;
  checkpoint.epoch_start_height = 1025;
  checkpoint.ticket_difficulty_bits = 10;
  checkpoint.derivation_mode = storage::FinalizedCommitteeDerivationMode::FALLBACK;
  checkpoint.fallback_reason = storage::FinalizedCommitteeFallbackReason::INSUFFICIENT_ELIGIBLE_OPERATORS;
  checkpoint.availability_eligible_operator_count = 1;
  checkpoint.availability_min_eligible_operators = 2;
  PubKey32 rep{};
  rep[31] = 0x01;
  PubKey32 op{};
  op[31] = 0x02;
  Hash32 ticket_hash{};
  ticket_hash[31] = 0x03;
  checkpoint.ordered_members.push_back(rep);
  checkpoint.ordered_operator_ids.push_back(op);
  checkpoint.ordered_base_weights.push_back(100);
  checkpoint.ordered_ticket_bonus_bps.push_back(1000);
  checkpoint.ordered_final_weights.push_back(1010000);
  checkpoint.ordered_ticket_hashes.push_back(ticket_hash);
  checkpoint.ordered_ticket_nonces.push_back(12);
  ASSERT_TRUE(db.put_finalized_committee_checkpoint(checkpoint));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config cfg;
  cfg.db_path = base;
  lightserver::Server ls(cfg);
  ASSERT_TRUE(ls.init());

  const auto resp =
      ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":160,"method":"get_committee","params":{"height":1025,"verbose":true}})");
  ASSERT_TRUE(resp.find("\"members\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"operator_id\":\"0000000000000000000000000000000000000000000000000000000000000002\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"representative_pubkey\":\"0000000000000000000000000000000000000000000000000000000000000001\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"checkpoint_derivation_mode\":\"fallback\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"checkpoint_fallback_reason\":\"insufficient_eligible_operators\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"fallback_sticky\":false") != std::string::npos);
  ASSERT_TRUE(resp.find("\"availability_eligible_operator_count\":1") != std::string::npos);
  ASSERT_TRUE(resp.find("\"availability_min_eligible_operators\":2") != std::string::npos);
  ASSERT_TRUE(resp.find("\"base_weight\":100") != std::string::npos);
  ASSERT_TRUE(resp.find("\"ticket_bonus_bps\":1000") != std::string::npos);
  ASSERT_TRUE(resp.find("\"final_weight\":1010000") != std::string::npos);
}

TEST(test_lightserver_validate_address_reports_network_and_error_reason) {
  const std::string base = unique_test_base("/tmp/finalis_light_validate_address");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  genesis::Document d;
  d.version = genesis::kGenesisVersion;
  d.network_name = "mainnet";
  d.protocol_version = mainnet_network().protocol_version;
  d.network_id = mainnet_network().network_id;
  d.magic = mainnet_network().magic;
  d.genesis_time_unix = 1735689600ULL;
  d.initial_height = 0;
  d.initial_active_set_size = 1;
  d.initial_committee_params.min_committee = 1;
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(mainnet_network().max_committee);
  d.initial_committee_params.sizing_rule = "min(MAX_COMMITTEE,ACTIVE_SIZE)";
  d.initial_committee_params.c = 2;
  d.monetary_params_ref = "test";
  d.seeds = {};
  d.note = "lightserver-validate-address";
  d.initial_validators.push_back(node::Node::deterministic_test_keypairs()[0].public_key);
  finalis::test::fill_test_genesis_bls(d);
  const auto genesis_json = genesis::to_json(d);
  ASSERT_TRUE(db.put(storage::key_genesis_json(), Bytes(genesis_json.begin(), genesis_json.end())));
  ASSERT_TRUE(db.flush());
  db.close();

  const auto kp = node::Node::deterministic_test_keypairs()[0];
  const auto pkh = crypto::h160(Bytes(kp.public_key.begin(), kp.public_key.end()));
  const auto mainnet_address = address::encode_p2pkh("sc", pkh);
  const auto testnet_address = address::encode_p2pkh("tsc", pkh);
  ASSERT_TRUE(mainnet_address.has_value());
  ASSERT_TRUE(testnet_address.has_value());

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string valid_q =
      std::string(R"({"jsonrpc":"2.0","id":126,"method":"validate_address","params":{"address":")") +
      *mainnet_address + R"("}})";
  const auto valid_resp = ls.handle_rpc_for_test(valid_q);
  ASSERT_TRUE(valid_resp.find("\"valid\":true") != std::string::npos);
  ASSERT_TRUE(valid_resp.find("\"normalized_address\":\"" + *mainnet_address + "\"") != std::string::npos);
  ASSERT_TRUE(valid_resp.find("\"network_hint\":\"mainnet\"") != std::string::npos);
  ASSERT_TRUE(valid_resp.find("\"server_network_hrp\":\"sc\"") != std::string::npos);
  ASSERT_TRUE(valid_resp.find("\"server_network_match\":true") != std::string::npos);
  ASSERT_TRUE(valid_resp.find("\"addr_type\":\"p2pkh\"") != std::string::npos);
  ASSERT_TRUE(valid_resp.find("\"scripthash_hex\":\"") != std::string::npos);

  const std::string wrong_network_q =
      std::string(R"({"jsonrpc":"2.0","id":127,"method":"validate_address","params":{"address":")") +
      *testnet_address + R"("}})";
  const auto wrong_network_resp = ls.handle_rpc_for_test(wrong_network_q);
  ASSERT_TRUE(wrong_network_resp.find("\"valid\":true") != std::string::npos);
  ASSERT_TRUE(wrong_network_resp.find("\"server_network_match\":false") != std::string::npos);
  ASSERT_TRUE(wrong_network_resp.find("\"network_hint\":\"test_or_dev\"") != std::string::npos);

  std::string bad_checksum = *mainnet_address;
  bad_checksum.back() = (bad_checksum.back() == 'a') ? 'b' : 'a';
  const std::string invalid_q =
      std::string(R"({"jsonrpc":"2.0","id":128,"method":"validate_address","params":{"address":")") +
      bad_checksum + R"("}})";
  const auto invalid_resp = ls.handle_rpc_for_test(invalid_q);
  ASSERT_TRUE(invalid_resp.find("\"valid\":false") != std::string::npos);
  ASSERT_TRUE(invalid_resp.find("\"error\":\"checksum mismatch\"") != std::string::npos);
  ASSERT_TRUE(invalid_resp.find("\"server_network_hrp\":\"sc\"") != std::string::npos);
}

TEST(test_lightserver_history_page_is_deterministic) {
  const std::string base = unique_test_base("/tmp/finalis_light_history_page");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  genesis::Document d;
  d.version = genesis::kGenesisVersion;
  d.network_name = "mainnet";
  d.protocol_version = mainnet_network().protocol_version;
  d.network_id = mainnet_network().network_id;
  d.magic = mainnet_network().magic;
  d.genesis_time_unix = 1735689600ULL;
  d.initial_height = 0;
  d.initial_active_set_size = 1;
  d.initial_committee_params.min_committee = 1;
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(mainnet_network().max_committee);
  d.initial_committee_params.sizing_rule = "min(MAX_COMMITTEE,ACTIVE_SIZE)";
  d.initial_committee_params.c = 2;
  d.monetary_params_ref = "test";
  d.seeds = {};
  d.note = "lightserver-history-page";
  d.initial_validators.push_back(node::Node::deterministic_test_keypairs()[0].public_key);
  finalis::test::fill_test_genesis_bls(d);
  const auto genesis_json = genesis::to_json(d);
  ASSERT_TRUE(db.put(storage::key_genesis_json(), Bytes(genesis_json.begin(), genesis_json.end())));

  const auto kp = node::Node::deterministic_test_keypairs()[0];
  const auto pkh = crypto::h160(Bytes(kp.public_key.begin(), kp.public_key.end()));
  const Hash32 sh = crypto::sha256(address::p2pkh_script_pubkey(pkh));
  Hash32 txid1{};
  Hash32 txid2{};
  Hash32 txid3{};
  txid1[31] = 0x01;
  txid2[31] = 0x02;
  txid3[31] = 0x03;
  ASSERT_TRUE(db.add_script_history(sh, 7, txid2));
  ASSERT_TRUE(db.add_script_history(sh, 7, txid1));
  ASSERT_TRUE(db.add_script_history(sh, 8, txid3));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string page1 =
      std::string(R"({"jsonrpc":"2.0","id":131,"method":"get_history_page","params":{"scripthash_hex":")") +
      hex_encode32(sh) + R"(","limit":2}})";
  const auto resp1 = ls.handle_rpc_for_test(page1);
  const auto txid1_hex = hex_encode32(txid1);
  const auto txid2_hex = hex_encode32(txid2);
  const auto txid3_hex = hex_encode32(txid3);
  ASSERT_TRUE(resp1.find("\"has_more\":true") != std::string::npos);
  ASSERT_TRUE(resp1.find("\"ordering\":\"height_asc_txid_asc\"") != std::string::npos);
  ASSERT_TRUE(resp1.find(txid1_hex) != std::string::npos);
  ASSERT_TRUE(resp1.find(txid2_hex) != std::string::npos);
  ASSERT_TRUE(resp1.find(txid3_hex) == std::string::npos);
  ASSERT_TRUE(resp1.find(txid1_hex) < resp1.find(txid2_hex));
  ASSERT_TRUE(resp1.find("\"next_start_after\":{\"height\":7,\"txid\":\"" + txid2_hex + "\"}") != std::string::npos);

  const std::string page2 =
      std::string(R"({"jsonrpc":"2.0","id":132,"method":"get_history_page","params":{"scripthash_hex":")") +
      hex_encode32(sh) + R"(","limit":2,"start_after":{"height":7,"txid":")" + txid2_hex + R"("}}})";
  const auto resp2 = ls.handle_rpc_for_test(page2);
  ASSERT_TRUE(resp2.find("\"has_more\":false") != std::string::npos);
  ASSERT_TRUE(resp2.find(txid1_hex) == std::string::npos);
  ASSERT_TRUE(resp2.find(txid2_hex) == std::string::npos);
  ASSERT_TRUE(resp2.find(txid3_hex) != std::string::npos);
}

TEST(test_lightserver_confidential_history_page_merges_keys) {
  const std::string base = unique_test_base("/tmp/finalis_light_conf_history_page");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  genesis::Document d;
  d.version = genesis::kGenesisVersion;
  d.network_name = "mainnet";
  d.protocol_version = mainnet_network().protocol_version;
  d.network_id = mainnet_network().network_id;
  d.magic = mainnet_network().magic;
  d.genesis_time_unix = 1735689600ULL;
  d.initial_height = 0;
  d.initial_active_set_size = 1;
  d.initial_committee_params.min_committee = 1;
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(mainnet_network().max_committee);
  d.initial_committee_params.sizing_rule = "min(MAX_COMMITTEE,ACTIVE_SIZE)";
  d.initial_committee_params.c = 2;
  d.monetary_params_ref = "test";
  d.seeds = {};
  d.note = "lightserver-conf-history-page";
  d.initial_validators.push_back(node::Node::deterministic_test_keypairs()[0].public_key);
  finalis::test::fill_test_genesis_bls(d);
  const auto genesis_json = genesis::to_json(d);
  ASSERT_TRUE(db.put(storage::key_genesis_json(), Bytes(genesis_json.begin(), genesis_json.end())));

  Hash32 key_a{};
  Hash32 key_b{};
  Hash32 key_other{};
  key_a.fill(0xA1);
  key_b.fill(0xB2);
  key_other.fill(0xC3);
  Hash32 txid1{};
  Hash32 txid2{};
  Hash32 txid3{};
  Hash32 txid4{};
  txid1[31] = 0x01;
  txid2[31] = 0x02;
  txid3[31] = 0x03;
  txid4[31] = 0x04;
  ASSERT_TRUE(db.add_script_history(key_a, 5, txid1));
  ASSERT_TRUE(db.add_script_history(key_b, 5, txid1));  // one tx touching both keys: listed once
  ASSERT_TRUE(db.add_script_history(key_b, 6, txid2));
  ASSERT_TRUE(db.add_script_history(key_a, 9, txid3));
  ASSERT_TRUE(db.add_script_history(key_other, 7, txid4));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const auto query = [&](const std::string& extra) {
    return ls.handle_rpc_for_test(
        std::string(R"({"jsonrpc":"2.0","id":141,"method":"get_confidential_history_page","params":{"history_keys_hex":[")") +
        hex_encode32(key_a) + R"(",")" + hex_encode32(key_b) + R"("])" + extra + "}}");
  };
  const auto txid1_hex = hex_encode32(txid1);
  const auto txid2_hex = hex_encode32(txid2);
  const auto txid3_hex = hex_encode32(txid3);
  const auto all = query("");
  ASSERT_TRUE(all.find("\"has_more\":false") != std::string::npos);
  ASSERT_TRUE(all.find(txid1_hex) != std::string::npos);
  ASSERT_TRUE(all.find(txid1_hex, all.find(txid1_hex) + 1) == std::string::npos);
  ASSERT_TRUE(all.find(txid1_hex) < all.find(txid2_hex));
  ASSERT_TRUE(all.find(txid2_hex) < all.find(txid3_hex));
  ASSERT_TRUE(all.find(hex_encode32(txid4)) == std::string::npos);

  const auto page1 = query(R"(,"limit":2)");
  ASSERT_TRUE(page1.find("\"has_more\":true") != std::string::npos);
  ASSERT_TRUE(page1.find(txid3_hex) == std::string::npos);
  ASSERT_TRUE(page1.find("\"next_start_after\":{\"height\":6,\"txid\":\"" + txid2_hex + "\"}") != std::string::npos);
  const auto page2 = query(R"(,"limit":2,"start_after":{"height":6,"txid":")" + txid2_hex + R"("})");
  ASSERT_TRUE(page2.find("\"has_more\":false") != std::string::npos);
  ASSERT_TRUE(page2.find(txid2_hex) == std::string::npos);
  ASSERT_TRUE(page2.find(txid3_hex) != std::string::npos);

  ASSERT_TRUE(ls.handle_rpc_for_test(
                    R"({"jsonrpc":"2.0","id":142,"method":"get_confidential_history_page","params":{"history_keys_hex":[]}})")
                  .find("missing history_keys_hex") != std::string::npos);
  std::string too_many = R"({"jsonrpc":"2.0","id":143,"method":"get_confidential_history_page","params":{"history_keys_hex":[)";
  for (int i = 0; i < 1025; ++i) too_many += std::string(i ? "," : "") + "\"" + hex_encode32(key_a) + "\"";
  too_many += "]}}";
  ASSERT_TRUE(ls.handle_rpc_for_test(too_many).find("too many history keys") != std::string::npos);
}

TEST(test_lightserver_get_utxos_supports_paged_response) {
  const std::string base = unique_test_base("/tmp/finalis_light_utxos_paged");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));

  genesis::Document d;
  d.version = genesis::kGenesisVersion;
  d.network_name = "mainnet";
  d.protocol_version = mainnet_network().protocol_version;
  d.network_id = mainnet_network().network_id;
  d.magic = mainnet_network().magic;
  d.genesis_time_unix = 1735689600ULL;
  d.initial_height = 0;
  d.initial_active_set_size = 1;
  d.initial_committee_params.min_committee = 1;
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(mainnet_network().max_committee);
  d.initial_committee_params.sizing_rule = "min(MAX_COMMITTEE,ACTIVE_SIZE)";
  d.initial_committee_params.c = 2;
  d.monetary_params_ref = "test";
  d.seeds = {};
  d.note = "lightserver-utxos-page";
  d.initial_validators.push_back(node::Node::deterministic_test_keypairs()[0].public_key);
  finalis::test::fill_test_genesis_bls(d);
  const auto genesis_json = genesis::to_json(d);
  ASSERT_TRUE(db.put(storage::key_genesis_json(), Bytes(genesis_json.begin(), genesis_json.end())));

  const auto kp = node::Node::deterministic_test_keypairs()[0];
  const auto pkh = crypto::h160(Bytes(kp.public_key.begin(), kp.public_key.end()));
  const auto script_pubkey = address::p2pkh_script_pubkey(pkh);
  const Hash32 sh = crypto::sha256(script_pubkey);

  OutPoint op1{};
  op1.txid[31] = 0x11;
  op1.index = 0;
  OutPoint op2{};
  op2.txid[31] = 0x22;
  op2.index = 1;
  OutPoint op3{};
  op3.txid[31] = 0x33;
  op3.index = 0;
  ASSERT_TRUE(db.put_utxo(op1, TxOut{11, script_pubkey}));
  ASSERT_TRUE(db.put_utxo(op2, TxOut{22, script_pubkey}));
  ASSERT_TRUE(db.put_utxo(op3, TxOut{33, script_pubkey}));
  ASSERT_TRUE(db.put_tx_index(op1.txid, 7, 0, Bytes{0x01}));
  ASSERT_TRUE(db.put_tx_index(op2.txid, 7, 0, Bytes{0x02}));
  ASSERT_TRUE(db.put_tx_index(op3.txid, 8, 0, Bytes{0x03}));
  ASSERT_TRUE(db.put_script_utxo(sh, op1, TxOut{11, script_pubkey}, 7));
  ASSERT_TRUE(db.put_script_utxo(sh, op2, TxOut{22, script_pubkey}, 7));
  ASSERT_TRUE(db.put_script_utxo(sh, op3, TxOut{33, script_pubkey}, 8));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string page1 =
      std::string(R"({"jsonrpc":"2.0","id":171,"method":"get_utxos","params":{"scripthash_hex":")") + hex_encode32(sh) +
      R"(","limit":2}})";
  const auto resp1 = ls.handle_rpc_for_test(page1);
  ASSERT_TRUE(resp1.find("\"has_more\":true") != std::string::npos);
  ASSERT_TRUE(resp1.find("\"ordering\":\"height_asc_txid_asc_vout_asc\"") != std::string::npos);
  ASSERT_TRUE(resp1.find(hex_encode32(op1.txid)) != std::string::npos);
  ASSERT_TRUE(resp1.find(hex_encode32(op2.txid)) != std::string::npos);
  ASSERT_TRUE(resp1.find(hex_encode32(op3.txid)) == std::string::npos);
  ASSERT_TRUE(resp1.find("\"next_start_after\":{\"height\":7,\"txid\":\"" + hex_encode32(op2.txid) + "\",\"vout\":1}") !=
              std::string::npos);

  const std::string page2 =
      std::string(R"({"jsonrpc":"2.0","id":172,"method":"get_utxos","params":{"scripthash_hex":")") + hex_encode32(sh) +
      R"(","limit":2,"start_after":{"height":7,"txid":")" + hex_encode32(op2.txid) + R"(","vout":1}}})";
  const auto resp2 = ls.handle_rpc_for_test(page2);
  ASSERT_TRUE(resp2.find("\"has_more\":false") != std::string::npos);
  ASSERT_TRUE(resp2.find(hex_encode32(op1.txid)) == std::string::npos);
  ASSERT_TRUE(resp2.find(hex_encode32(op2.txid)) == std::string::npos);
  ASSERT_TRUE(resp2.find(hex_encode32(op3.txid)) != std::string::npos);
}

TEST(test_lightserver_get_history_page_detailed_classifies_address_relative_flow) {
  const std::string base = unique_test_base("/tmp/finalis_light_history_page_detailed");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));

  genesis::Document d;
  d.version = genesis::kGenesisVersion;
  d.network_name = "mainnet";
  d.protocol_version = mainnet_network().protocol_version;
  d.network_id = mainnet_network().network_id;
  d.magic = mainnet_network().magic;
  d.genesis_time_unix = 1735689600ULL;
  d.initial_height = 0;
  d.initial_active_set_size = 1;
  d.initial_committee_params.min_committee = 1;
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(mainnet_network().max_committee);
  d.initial_committee_params.sizing_rule = "min(MAX_COMMITTEE,ACTIVE_SIZE)";
  d.initial_committee_params.c = 2;
  d.monetary_params_ref = "test";
  d.seeds = {};
  d.note = "lightserver-history-detailed";
  d.initial_validators.push_back(node::Node::deterministic_test_keypairs()[0].public_key);
  finalis::test::fill_test_genesis_bls(d);
  const auto genesis_json = genesis::to_json(d);
  ASSERT_TRUE(db.put(storage::key_genesis_json(), Bytes(genesis_json.begin(), genesis_json.end())));

  const auto sender_kp = node::Node::deterministic_test_keypairs()[0];
  const auto recipient_kp = node::Node::deterministic_test_keypairs()[1];
  const auto sender_pkh = crypto::h160(Bytes(sender_kp.public_key.begin(), sender_kp.public_key.end()));
  const auto recipient_pkh = crypto::h160(Bytes(recipient_kp.public_key.begin(), recipient_kp.public_key.end()));
  const auto sender_spk = address::p2pkh_script_pubkey(sender_pkh);
  const auto recipient_spk = address::p2pkh_script_pubkey(recipient_pkh);
  const Hash32 recipient_sh = crypto::sha256(recipient_spk);
  const Hash32 sender_sh = crypto::sha256(sender_spk);

  Tx prev;
  prev.version = 1;
  prev.outputs.push_back(TxOut{500, sender_spk});
  const auto prev_bytes = prev.serialize();
  const auto prev_txid = prev.txid();
  ASSERT_TRUE(db.put_tx_index(prev_txid, 7, 0, prev_bytes));

  Tx tx;
  tx.version = 1;
  tx.inputs.push_back(TxIn{prev_txid, 0, Bytes{}});
  tx.outputs.push_back(TxOut{200, recipient_spk});
  tx.outputs.push_back(TxOut{299, sender_spk});
  const auto tx_bytes = tx.serialize();
  const auto txid = tx.txid();
  ASSERT_TRUE(db.put_tx_index(txid, 8, 0, tx_bytes));
  ASSERT_TRUE(db.add_script_history(recipient_sh, 8, txid));
  ASSERT_TRUE(db.add_script_history(sender_sh, 8, txid));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  // The sender paid 200 elsewhere and got 299 change: a send of 201 net, not a self-transfer.
  const auto sender_resp = ls.handle_rpc_for_test(
      std::string(R"({"jsonrpc":"2.0","id":172,"method":"get_history_page_detailed","params":{"scripthash_hex":")") +
      hex_encode32(sender_sh) + R"(","limit":10}})");
  ASSERT_TRUE(sender_resp.find("\"direction\":\"sent\"") != std::string::npos);
  ASSERT_TRUE(sender_resp.find("\"net_amount\":-201") != std::string::npos);

  const std::string body =
      std::string(R"({"jsonrpc":"2.0","id":173,"method":"get_history_page_detailed","params":{"scripthash_hex":")") +
      hex_encode32(recipient_sh) + R"(","limit":10}})";
  const auto resp = ls.handle_rpc_for_test(body);
  ASSERT_TRUE(resp.find("\"direction\":\"received\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"net_amount\":200") != std::string::npos);
  ASSERT_TRUE(resp.find("\"detail\":\"Finalized credit to this address\"") != std::string::npos);
}

TEST(test_lightserver_get_tx_summaries_returns_batched_finalized_tx_view) {
  const std::string base = unique_test_base("/tmp/finalis_light_tx_summaries");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));

  genesis::Document d;
  d.version = genesis::kGenesisVersion;
  d.network_name = "mainnet";
  d.protocol_version = mainnet_network().protocol_version;
  d.network_id = mainnet_network().network_id;
  d.magic = mainnet_network().magic;
  d.genesis_time_unix = 1735689600ULL;
  d.initial_height = 0;
  d.initial_active_set_size = 1;
  d.initial_committee_params.min_committee = 1;
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(mainnet_network().max_committee);
  d.initial_committee_params.sizing_rule = "min(MAX_COMMITTEE,ACTIVE_SIZE)";
  d.initial_committee_params.c = 2;
  d.monetary_params_ref = "test";
  d.seeds = {};
  d.note = "lightserver-tx-summaries";
  d.initial_validators.push_back(node::Node::deterministic_test_keypairs()[0].public_key);
  finalis::test::fill_test_genesis_bls(d);
  const auto genesis_json = genesis::to_json(d);
  ASSERT_TRUE(db.put(storage::key_genesis_json(), Bytes(genesis_json.begin(), genesis_json.end())));

  const auto sender_kp = node::Node::deterministic_test_keypairs()[0];
  const auto recipient_kp = node::Node::deterministic_test_keypairs()[1];
  const auto sender_pkh = crypto::h160(Bytes(sender_kp.public_key.begin(), sender_kp.public_key.end()));
  const auto recipient_pkh = crypto::h160(Bytes(recipient_kp.public_key.begin(), recipient_kp.public_key.end()));
  const auto sender_spk = address::p2pkh_script_pubkey(sender_pkh);
  const auto recipient_spk = address::p2pkh_script_pubkey(recipient_pkh);

  Tx prev;
  prev.version = 1;
  prev.outputs.push_back(TxOut{500, sender_spk});
  const auto prev_bytes = prev.serialize();
  const auto prev_txid = prev.txid();
  ASSERT_TRUE(db.put_tx_index(prev_txid, 7, 0, prev_bytes));

  Tx tx;
  tx.version = 1;
  tx.inputs.push_back(TxIn{prev_txid, 0, Bytes{}});
  tx.outputs.push_back(TxOut{200, recipient_spk});
  tx.outputs.push_back(TxOut{299, sender_spk});
  const auto tx_bytes = tx.serialize();
  const auto txid = tx.txid();
  ASSERT_TRUE(db.put_tx_index(txid, 8, 0, tx_bytes));
  ASSERT_TRUE(db.set_tip(storage::TipState{8, txid}));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string body = std::string(R"({"jsonrpc":"2.0","id":174,"method":"get_tx_summaries","params":{"txids":[")") +
                           hex_encode32(txid) + R"("]}})";
  const auto resp = ls.handle_rpc_for_test(body);
  ASSERT_TRUE(resp.find("\"txid\":\"" + hex_encode32(txid) + "\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"finalized_out\":499") != std::string::npos);
  ASSERT_TRUE(resp.find("\"fee\":1") != std::string::npos);
  ASSERT_TRUE(resp.find("\"flow_kind\":\"transfer-with-change\"") != std::string::npos);
  const auto sender_addr = address::encode_p2pkh("sc", sender_pkh);
  const auto recipient_addr = address::encode_p2pkh("sc", recipient_pkh);
  ASSERT_TRUE(sender_addr.has_value() && recipient_addr.has_value());
  ASSERT_TRUE(resp.find("\"primary_sender\":\"" + *sender_addr + "\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"primary_recipient\":\"" + *recipient_addr + "\"") != std::string::npos);
}

TEST(test_lightserver_get_history_supports_paged_response) {
  const std::string base = unique_test_base("/tmp/finalis_light_history_paged");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  genesis::Document d;
  d.version = genesis::kGenesisVersion;
  d.network_name = "mainnet";
  d.protocol_version = mainnet_network().protocol_version;
  d.network_id = mainnet_network().network_id;
  d.magic = mainnet_network().magic;
  d.genesis_time_unix = 1735689600ULL;
  d.initial_height = 0;
  d.initial_active_set_size = 1;
  d.initial_committee_params.min_committee = 1;
  d.initial_committee_params.max_committee = static_cast<std::uint32_t>(mainnet_network().max_committee);
  d.initial_committee_params.sizing_rule = "min(MAX_COMMITTEE,ACTIVE_SIZE)";
  d.initial_committee_params.c = 2;
  d.monetary_params_ref = "test";
  d.seeds = {};
  d.note = "lightserver-history-page-support";
  d.initial_validators.push_back(node::Node::deterministic_test_keypairs()[0].public_key);
  finalis::test::fill_test_genesis_bls(d);
  const auto genesis_json = genesis::to_json(d);
  ASSERT_TRUE(db.put(storage::key_genesis_json(), Bytes(genesis_json.begin(), genesis_json.end())));

  const auto kp = node::Node::deterministic_test_keypairs()[0];
  const auto pkh = crypto::h160(Bytes(kp.public_key.begin(), kp.public_key.end()));
  const Hash32 sh = crypto::sha256(address::p2pkh_script_pubkey(pkh));
  Hash32 txid1{};
  Hash32 txid2{};
  Hash32 txid3{};
  txid1[31] = 0x01;
  txid2[31] = 0x02;
  txid3[31] = 0x03;
  ASSERT_TRUE(db.add_script_history(sh, 7, txid2));
  ASSERT_TRUE(db.add_script_history(sh, 7, txid1));
  ASSERT_TRUE(db.add_script_history(sh, 8, txid3));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  const std::string page1 =
      std::string(R"({"jsonrpc":"2.0","id":173,"method":"get_history","params":{"scripthash_hex":")") + hex_encode32(sh) +
      R"(","limit":2}})";
  const auto resp1 = ls.handle_rpc_for_test(page1);
  const auto txid1_hex = hex_encode32(txid1);
  const auto txid2_hex = hex_encode32(txid2);
  const auto txid3_hex = hex_encode32(txid3);
  ASSERT_TRUE(resp1.find("\"has_more\":true") != std::string::npos);
  ASSERT_TRUE(resp1.find(txid1_hex) != std::string::npos);
  ASSERT_TRUE(resp1.find(txid2_hex) != std::string::npos);
  ASSERT_TRUE(resp1.find(txid3_hex) == std::string::npos);

  const std::string page2 =
      std::string(R"({"jsonrpc":"2.0","id":174,"method":"get_history","params":{"scripthash_hex":")") + hex_encode32(sh) +
      R"(","limit":2,"start_after":{"height":7,"txid":")" + txid2_hex + R"("}}})";
  const auto resp2 = ls.handle_rpc_for_test(page2);
  ASSERT_TRUE(resp2.find("\"has_more\":false") != std::string::npos);
  ASSERT_TRUE(resp2.find(txid1_hex) == std::string::npos);
  ASSERT_TRUE(resp2.find(txid2_hex) == std::string::npos);
  ASSERT_TRUE(resp2.find(txid3_hex) != std::string::npos);
}

TEST(test_snapshot_export_import_bootstraps_imported_db) {
  const std::string base = unique_test_base("/tmp/finalis_light_snapshot");
  auto cluster = make_cluster(base);
  auto& node = *cluster.nodes[0];
  ASSERT_TRUE(wait_for([&]() { return node.status().height >= 6; }, kClusterFinalizationTimeout));

  for (auto& n : cluster.nodes) {
    if (n) n->stop();
  }
  cluster.nodes.clear();

  const std::string snapshot_path = base + "/finalized.snapshot";
  const std::string imported_db_path = base + "/imported-node";

  storage::SnapshotManifest exported;
  std::string err;
  storage::SnapshotManifest imported;
  {
    storage::DB src;
    ASSERT_TRUE(src.open_readonly(base + "/node0") || src.open(base + "/node0"));
    ASSERT_TRUE(storage::export_snapshot_bundle(src, snapshot_path, &exported, &err));
  }
  {
    storage::DB dst;
    ASSERT_TRUE(dst.open(imported_db_path));
    ASSERT_TRUE(storage::import_snapshot_bundle(dst, snapshot_path, exported.genesis_hash, &imported, &err));
  }
  ASSERT_EQ(imported.finalized_height, exported.finalized_height);
  ASSERT_EQ(imported.finalized_hash, exported.finalized_hash);
  ASSERT_EQ(imported.utxo_root, exported.utxo_root);
  ASSERT_EQ(imported.validators_root, exported.validators_root);

  node::NodeConfig cfg;
  cfg.allow_unencrypted_keystore = true;  // test fixture: no passphrase
  cfg.node_id = 9;
  cfg.disable_p2p = true;
  cfg.db_path = imported_db_path;
  cfg.max_committee = 4;
  cfg.genesis_path = base + "/genesis.json";
  cfg.allow_unsafe_genesis_override = true;
  cfg.validator_key_file = imported_db_path + "/keystore/validator.json";
  cfg.validator_passphrase = "test-pass";
  keystore::ValidatorKey created_key;
  std::string kerr;
  ASSERT_TRUE(keystore::create_validator_keystore(cfg.validator_key_file, cfg.validator_passphrase, "mainnet", "sc",
                                                  deterministic_seed_for_node_id(cfg.node_id), &created_key, &kerr));

  node::Node imported_node(cfg);
  ASSERT_TRUE(imported_node.init());
  const auto status = imported_node.status();
  ASSERT_EQ(status.height, exported.finalized_height);
  ASSERT_EQ(status.transition_hash, exported.finalized_hash);
  imported_node.stop();
}

TEST(test_lightserver_rejects_oversized_request_body_for_test_api) {
  const std::string base = unique_test_base("/tmp/finalis_light_oversized_body");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash.fill(0x42);
  ASSERT_TRUE(db.set_tip(storage::TipState{1, tip_hash}));
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());

  std::string body = R"({"jsonrpc":"2.0","id":1,"method":"get_status","pad":")";
  body.append(300 * 1024, 'x');
  body += "\"}";
  const auto resp = ls.handle_rpc_for_test(body);
  ASSERT_TRUE(resp.find("request too large") != std::string::npos);
}

TEST(test_lightserver_roots_endpoints_unavailable_away_from_finalized_tip) {
  const std::string base = unique_test_base("/tmp/finalis_light_v3_proofs");
  auto cluster = make_cluster(base, 4);
  auto& node = *cluster.nodes[0];

  lightserver::Config lcfg;
  lcfg.db_path = base + "/node0";
  lcfg.bind_ip = "127.0.0.1";
  lcfg.max_committee = 4;
  auto ls = std::make_unique<lightserver::Server>(lcfg);
  ASSERT_TRUE(ls->init());

  const auto tip = node.status();
  const std::uint64_t h = tip.height;

  const std::string roots_q =
      std::string(R"({"jsonrpc":"2.0","id":21,"method":"get_roots","params":{"height":)") + std::to_string(h) + "}}";
  const auto roots = ls->handle_rpc_for_test(roots_q);
  const bool roots_available = roots.find("utxo_root") != std::string::npos;
  const bool roots_unavailable = roots.find("roots unavailable") != std::string::npos;
  ASSERT_TRUE(roots_available || roots_unavailable);

  OutPoint op{};
  op.txid.fill(0x42);
  op.index = 0;

  const std::string up_q = std::string(R"({"jsonrpc":"2.0","id":22,"method":"get_utxo_proof","params":{"txid":")") +
                           hex_encode32(op.txid) + R"(","vout":)" + std::to_string(op.index) + R"(,"height":)" +
                           std::to_string(h) + "}}";
  const auto up = ls->handle_rpc_for_test(up_q);
  if (roots_available) {
    ASSERT_TRUE(up.find("proof_format") != std::string::npos);
  } else {
    const bool utxo_root_unavailable = up.find("utxo_root unavailable") != std::string::npos;
    const bool non_tip_height_rejected = up.find("proofs only supported at finalized tip") != std::string::npos;
    ASSERT_TRUE(utxo_root_unavailable || non_tip_height_rejected);
  }

  const std::string vp_q =
      [&]() {
        const auto keys = node::Node::deterministic_test_keypairs();
        return std::string(R"({"jsonrpc":"2.0","id":23,"method":"get_validator_proof","params":{"pubkey_hex":")") +
               hex_encode(Bytes(keys[0].public_key.begin(), keys[0].public_key.end())) + R"(","height":)" +
               std::to_string(h) + "}}";
      }();
  const auto vp = ls->handle_rpc_for_test(vp_q);
  if (roots_available) {
    ASSERT_TRUE(vp.find("proof_format") != std::string::npos);
  } else {
    const bool validators_root_unavailable = vp.find("validators_root unavailable") != std::string::npos;
    const bool non_tip_height_rejected = vp.find("proofs only supported at finalized tip") != std::string::npos;
    ASSERT_TRUE(validators_root_unavailable || non_tip_height_rejected);
  }
}

TEST(test_lightserver_validator_onboarding_rpc_start_and_status_support_live_registration) {
  const std::string base = unique_test_base("/tmp/finalis_light_onboarding_rpc");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  const auto seed = deterministic_seed_for_node_id(17);
  const std::string key_file = base + "/keystore/validator.json";
  const std::string passphrase = "test-pass";
  keystore::ValidatorKey validator_key;
  std::string key_err;
  ASSERT_TRUE(keystore::create_validator_keystore(key_file, passphrase, "mainnet", "sc", seed, &validator_key, &key_err));

  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0xA4;
  ASSERT_TRUE(db.set_tip(storage::TipState{25, tip_hash}));
  storage::NodeRuntimeStatusSnapshot snapshot;
  snapshot.chain_id_ok = true;
  snapshot.db_open = true;
  snapshot.local_finalized_height = 25;
  snapshot.observed_network_height_known = true;
  snapshot.observed_network_finalized_height = 25;
  snapshot.healthy_peer_count = 2;
  snapshot.established_peer_count = 2;
  snapshot.finalized_lag = 0;
  snapshot.next_height_committee_available = true;
  snapshot.next_height_proposer_available = true;
  snapshot.registration_ready_preflight = true;
  snapshot.readiness_stable_samples = 8;
  snapshot.registration_ready = true;
  snapshot.availability_local_operator_known = true;
  snapshot.availability_local_operator_pubkey = validator_key.pubkey;
  snapshot.captured_at_unix_ms = static_cast<std::uint64_t>(std::time(nullptr)) * 1000ULL;
  ASSERT_TRUE(db.put_node_runtime_status_snapshot(snapshot));

  lightserver::Config cfg;
  cfg.db_path = base;
  cfg.network.onboarding_admission_pow_difficulty_bits = 0;
  cfg.network.validator_join_admission_pow_difficulty_bits = 0;
  cfg.tx_relay_override = [](const Bytes&) { return lightserver::TxRelayResult{lightserver::TxRelayResult::Outcome::Accepted, ""}; };

  storage::EpochRewardSettlementState settlement;
  settlement.epoch_start_height =
      consensus::committee_epoch_start(snapshot.local_finalized_height, cfg.network.committee_epoch_blocks);
  settlement.onboarding_score_units[validator_key.pubkey] = 7;
  ASSERT_TRUE(db.put_epoch_reward_settlement(settlement));

  OutPoint op{};
  op.txid.fill(0x6A);
  op.index = 0;
  const auto own_pkh = crypto::h160(Bytes(validator_key.pubkey.begin(), validator_key.pubkey.end()));
  // Onboarding start now funds the min bond (4000 coins for one active validator) plus fee up front.
  const TxOut spendable{500'000'000'000, address::p2pkh_script_pubkey(own_pkh)};
  ASSERT_TRUE(db.put_utxo(op, spendable));
  ASSERT_TRUE(db.put_script_utxo(crypto::sha256(spendable.script_pubkey), op, spendable, 1));
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Server ls(cfg);
  ASSERT_TRUE(ls.init());

  const std::string start_body =
      std::string(R"({"jsonrpc":"2.0","id":501,"method":"validator_onboarding_start","params":{"key_file":")") + key_file +
      R"(","passphrase":")" + passphrase + R"(","fee":10000,"wait_for_sync":true}})";
  // Admin methods are absent from the public (TCP) surface.
  const auto public_start_resp = ls.handle_rpc_for_test(start_body);
  ASSERT_TRUE(public_start_resp.find("\"code\":-32601") != std::string::npos);
  const auto start_resp = ls.handle_admin_rpc_for_test(start_body);
  // finalis-cli parses this; it must be valid JSON, not just contain the expected fields.
  ASSERT_TRUE(minijson::parse(start_resp).has_value());
  ASSERT_TRUE(start_resp.find("\"state\":\"waiting_for_finalization\"") != std::string::npos);
  ASSERT_TRUE(start_resp.find("\"onboarding_id\":\"rpc\"") != std::string::npos);
  ASSERT_TRUE(start_resp.find("\"wait_for_sync\":true") != std::string::npos);
  ASSERT_TRUE(start_resp.find("\"broadcast_outcome\":\"sent\"") != std::string::npos);
  ASSERT_TRUE(start_resp.find("\"selected_input_count\":1") != std::string::npos);
  const auto tracked_txid = json_string_field(start_resp, "txid_hex");
  ASSERT_TRUE(tracked_txid.has_value());
  ASSERT_TRUE(!tracked_txid->empty());

  const std::string status_body =
      std::string(R"({"jsonrpc":"2.0","id":502,"method":"validator_onboarding_status","params":{"key_file":")") + key_file +
      R"(","passphrase":")" + passphrase + R"(","fee":10000,"wait_for_sync":true,"txid_hex":")" + *tracked_txid +
      R"("}})";
  ASSERT_TRUE(ls.handle_rpc_for_test(status_body).find("\"code\":-32601") != std::string::npos);
  const auto status_resp = ls.handle_admin_rpc_for_test(status_body);
  ASSERT_TRUE(minijson::parse(status_resp).has_value());
  ASSERT_TRUE(status_resp.find("\"state\":\"waiting_for_finalization\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find(std::string("\"txid_hex\":\"") + *tracked_txid + "\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"broadcast_outcome\":\"sent\"") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"onboarding_reward_pool_bps\":300") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"onboarding_admission_pow_difficulty_bits\":0") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"validator_join_admission_pow_difficulty_bits\":0") != std::string::npos);
  ASSERT_TRUE(status_resp.find("\"onboarding_reward_eligible\":false") != std::string::npos);

  const auto get_status_resp = ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":503,"method":"get_status","params":{}})");
  ASSERT_TRUE(get_status_resp.find("\"validator_registry_status\":\"NOT_REGISTERED\"") != std::string::npos);
  ASSERT_TRUE(get_status_resp.find("\"onboarding_reward_eligible\":true") != std::string::npos);
  ASSERT_TRUE(get_status_resp.find("\"onboarding_reward_score_units\":7") != std::string::npos);
}

namespace {

struct JoinFixture {
  std::string base;
  std::string key_file;
  std::string passphrase{"pass"};
  keystore::ValidatorKey key;
  std::vector<Bytes> relayed;
  lightserver::TxRelayResult answer{lightserver::TxRelayResult::Outcome::Unavailable, "relay unconfirmed: no verdict from node"};
  std::unique_ptr<lightserver::Server> server;

  void add_coin(std::uint8_t tag, std::uint64_t value) {
    storage::DB db;
    if (!db.open(base)) throw std::runtime_error("join fixture db");
    OutPoint op{};
    op.txid.fill(tag);
    const TxOut out{value, address::p2pkh_script_pubkey(crypto::h160(Bytes(key.pubkey.begin(), key.pubkey.end())))};
    if (!db.put_utxo(op, out) || !db.put_script_utxo(crypto::sha256(out.script_pubkey), op, out, 1) || !db.flush()) {
      throw std::runtime_error("join fixture coin");
    }
  }

  std::string start() {
    return server->handle_admin_rpc_for_test(
        std::string(R"({"jsonrpc":"2.0","id":1,"method":"validator_onboarding_start","params":{"key_file":")") + key_file +
        R"(","passphrase":")" + passphrase + R"(","fee":10000,"wait_for_sync":true}})");
  }
};

std::unique_ptr<JoinFixture> make_join_fixture(const std::string& name, std::uint32_t pow_bits = 0) {
  auto f = std::make_unique<JoinFixture>();
  f->base = unique_test_base("/tmp/finalis_light_join_" + name);
  std::filesystem::remove_all(f->base);
  std::filesystem::create_directories(f->base + "/keystore");
  f->key_file = f->base + "/keystore/validator.json";
  std::string err;
  if (!keystore::create_validator_keystore(f->key_file, f->passphrase, "mainnet", "sc", std::nullopt, &f->key, &err)) {
    throw std::runtime_error(err);
  }
  storage::DB db;
  if (!db.open(f->base)) throw std::runtime_error("join fixture db");
  Hash32 tip_hash{};
  tip_hash[31] = 0xA5;
  (void)db.set_tip(storage::TipState{25, tip_hash});
  storage::NodeRuntimeStatusSnapshot snapshot;
  snapshot.chain_id_ok = true;
  snapshot.db_open = true;
  snapshot.local_finalized_height = 25;
  snapshot.observed_network_height_known = true;
  snapshot.observed_network_finalized_height = 25;
  snapshot.healthy_peer_count = 2;
  snapshot.established_peer_count = 2;
  snapshot.next_height_committee_available = true;
  snapshot.next_height_proposer_available = true;
  snapshot.registration_ready_preflight = true;
  snapshot.readiness_stable_samples = 8;
  snapshot.registration_ready = true;
  snapshot.captured_at_unix_ms = static_cast<std::uint64_t>(std::time(nullptr)) * 1000ULL;
  (void)db.put_node_runtime_status_snapshot(snapshot);
  (void)db.flush();
  db.close();
  f->add_coin(0x6B, 500'000'000'000);
  lightserver::Config cfg;
  cfg.db_path = f->base;
  cfg.network.onboarding_admission_pow_difficulty_bits = 0;
  cfg.network.validator_join_admission_pow_difficulty_bits = pow_bits;
  auto* raw = f.get();
  cfg.tx_relay_override = [raw](const Bytes& bytes) {
    raw->relayed.push_back(bytes);
    return raw->answer;
  };
  f->server = std::make_unique<lightserver::Server>(cfg);
  if (!f->server->init()) throw std::runtime_error("join fixture server");
  return f;
}

}  // namespace

// U1: the node may hold a join it gave no verdict on. A second start must send that same join: a new one
// from the larger coin could be finalized too and lock a second bond.
TEST(test_join_without_a_verdict_is_sent_again_unchanged) {
  auto f = make_join_fixture("resend");
  const auto first = f->start();
  ASSERT_EQ(f->relayed.size(), 1u);
  if (first.find("\"state\":\"failed\"") != std::string::npos) throw std::runtime_error("unknown reported as failed: " + first);
  ASSERT_TRUE(first.find("\"broadcast_outcome\":\"ambiguous\"") != std::string::npos);

  f->add_coin(0x01, 900'000'000'000);
  f->answer = {lightserver::TxRelayResult::Outcome::Accepted, ""};
  const auto second = f->start();
  ASSERT_EQ(f->relayed.size(), 2u);
  if (f->relayed[0] != f->relayed[1]) throw std::runtime_error("a second, different join was sent: " + second);
  ASSERT_EQ(json_string_field(first, "txid_hex"), json_string_field(second, "txid_hex"));
  ASSERT_TRUE(second.find("\"state\":\"waiting_for_finalization\"") != std::string::npos);

  // A late rejection (e.g. from a node that is behind) does not clear it either.
  f->answer = {lightserver::TxRelayResult::Outcome::Rejected, "input depends on unconfirmed or missing utxo"};
  (void)f->start();
  ASSERT_EQ(f->relayed.size(), 3u);
  ASSERT_TRUE(f->relayed[2] == f->relayed[0]);
}

// U1: once its proof of work is too old for any later block, a join is rebuilt, but from the same coins.
// Both it and the old one stay recorded until a coin is spent, so no third join can avoid them.
TEST(test_join_rebuilt_after_its_proof_of_work_expires_uses_the_same_coins) {
  auto f = make_join_fixture("expired", 1);
  const auto first = f->start();
  ASSERT_EQ(f->relayed.size(), 1u);
  (void)f->start();
  ASSERT_EQ(f->relayed.size(), 2u);
  ASSERT_TRUE(f->relayed[1] == f->relayed[0]);  // not expired yet: the same bytes

  f->add_coin(0x01, 900'000'000'000);
  {
    storage::DB db;
    ASSERT_TRUE(db.open(f->base));
    Hash32 hash{};
    for (std::uint64_t h = 1; h <= 200; ++h) {
      hash[0] = static_cast<std::uint8_t>(h);
      ASSERT_TRUE(db.set_height_hash(h, hash));
    }
    ASSERT_TRUE(db.set_tip(storage::TipState{200, hash}));
    auto snapshot = db.get_node_runtime_status_snapshot();
    ASSERT_TRUE(snapshot.has_value());
    snapshot->local_finalized_height = 200;
    snapshot->observed_network_finalized_height = 200;
    snapshot->captured_at_unix_ms = static_cast<std::uint64_t>(std::time(nullptr)) * 1000ULL;
    ASSERT_TRUE(db.put_node_runtime_status_snapshot(*snapshot));
    ASSERT_TRUE(db.flush());
  }
  const auto rebuilt = f->start();
  if (f->relayed.size() != 3u) throw std::runtime_error("no rebuilt join: " + rebuilt);
  ASSERT_TRUE(f->relayed[2] != f->relayed[0]);
  const auto inputs = [](const Bytes& raw) {
    std::set<std::pair<Hash32, std::uint32_t>> out;
    const auto tx = Tx::parse(raw);
    if (!tx.has_value()) throw std::runtime_error("join does not parse");
    for (const auto& in : tx->inputs) out.insert({in.prev_txid, in.prev_index});
    return out;
  };
  ASSERT_TRUE(inputs(f->relayed[2]) == inputs(f->relayed[0]));

  // Unexpired again: the rebuilt one is now the join that is sent again.
  (void)f->start();
  ASSERT_EQ(f->relayed.size(), 4u);
  ASSERT_TRUE(f->relayed[3] == f->relayed[2]);
  std::string err;
  auto sends = wallet::PendingSendsFile::open(wallet::pending_sends_path(f->key_file), &err);
  ASSERT_TRUE(sends != nullptr);
  ASSERT_EQ(sends->sends.pending().size(), 2u);
}

// U1: finalis-cli uses the local onboarding service when the RPC gives no answer, for example when the reply
// to a join that was sent is lost.
TEST(test_local_onboarding_sends_the_join_the_lightserver_already_sent) {
  auto f = make_join_fixture("fallback");
  (void)f->start();
  ASSERT_EQ(f->relayed.size(), 1u);
  const auto sent = parse_any_tx(f->relayed[0]);
  ASSERT_TRUE(sent.has_value());
  f->server.reset();
  f->add_coin(0x01, 900'000'000'000);

  onboarding::ValidatorOnboardingOptions options;
  options.network = mainnet_network();
  options.network.onboarding_admission_pow_difficulty_bits = 0;
  options.network.validator_join_admission_pow_difficulty_bits = 0;
  options.key_file = f->key_file;
  options.passphrase = f->passphrase;
  options.db_path = f->base;
  options.rpc_url = "invalid-url";
  options.fee = 10'000;
  options.wait_for_sync = true;
  std::string err;
  const auto record = onboarding::ValidatorOnboardingService{}.start_or_resume(options, &err);
  ASSERT_TRUE(record.has_value());
  if (record->tx_bytes != f->relayed[0]) {
    throw std::runtime_error("the local service built a different join: state=" +
                             onboarding::validator_onboarding_state_name(record->state) + " " + record->last_error_code);
  }
  ASSERT_EQ(record->txid_hex, hex_encode32(txid_any(*sent)));
  ASSERT_EQ(record->state, onboarding::ValidatorOnboardingState::WAITING_FOR_FINALIZATION);
}

// The node creates an unencrypted validator key on testnet, so `finalis-cli --testnet
// validator-register` against the running node must accept it there. Mainnet still requires an
// encrypted key and its passphrase.
TEST(test_lightserver_onboarding_rpc_accepts_unencrypted_keystore_only_off_mainnet) {
  const std::string base = unique_test_base("/tmp/finalis_light_onboarding_plain_key");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  const std::string plain_key = base + "/keystore/validator.json";
  const std::string sealed_key = base + "/keystore/sealed.json";
  keystore::ValidatorKey vk;
  std::string key_err;
  ASSERT_TRUE(keystore::create_validator_keystore(plain_key, "", "testnet", "tsc", deterministic_seed_for_node_id(21),
                                                  &vk, &key_err));
  ASSERT_TRUE(keystore::create_validator_keystore(sealed_key, "pw", "testnet", "tsc", deterministic_seed_for_node_id(22),
                                                  &vk, &key_err));
  {
    storage::DB db;
    ASSERT_TRUE(db.open(base));
    Hash32 tip_hash{};
    tip_hash[31] = 0x21;
    ASSERT_TRUE(db.set_tip(storage::TipState{1, tip_hash}));
    ASSERT_TRUE(db.flush());
    db.close();
  }

  const auto status_body = [](const std::string& key_file, const std::string& pass) {
    return std::string(R"({"jsonrpc":"2.0","id":1,"method":"validator_onboarding_status","params":{"key_file":")") +
           key_file + R"(","passphrase":")" + pass + R"("}})";
  };
  const std::string refused = "rpc requires a passphrase-encrypted keystore";

  {
    lightserver::Config cfg;
    cfg.db_path = base;
    cfg.network = testnet_network();
    lightserver::Server ls(cfg);
    ASSERT_TRUE(ls.init());
    const auto plain = ls.handle_admin_rpc_for_test(status_body(plain_key, ""));
    ASSERT_TRUE(plain.find(refused) == std::string::npos);
    ASSERT_TRUE(plain.find("\"state\"") != std::string::npos);
    ASSERT_TRUE(minijson::parse(plain).has_value());
    // An encrypted key still needs its passphrase.
    ASSERT_TRUE(ls.handle_admin_rpc_for_test(status_body(sealed_key, "")).find("\"state\":\"failed\"") != std::string::npos);
    ASSERT_TRUE(ls.handle_admin_rpc_for_test(status_body(sealed_key, "pw")).find(refused) == std::string::npos);
  }
  {
    lightserver::Config cfg;
    cfg.db_path = base;
    cfg.network = mainnet_network();
    lightserver::Server ls(cfg);
    ASSERT_TRUE(ls.init());
    ASSERT_TRUE(ls.handle_admin_rpc_for_test(status_body(plain_key, "")).find(refused) != std::string::npos);
  }
}

TEST(test_lightserver_survives_overflowing_content_length) {
  const std::string base = unique_test_base("/tmp/finalis_light_overflow_cl");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  {
    storage::DB db;
    ASSERT_TRUE(db.open(base));
    Hash32 tip_hash{};
    tip_hash[31] = 0x42;
    ASSERT_TRUE(db.set_tip(storage::TipState{1, tip_hash}));
    ASSERT_TRUE(db.flush());
    db.close();
  }

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lcfg.bind_ip = "127.0.0.1";
  lcfg.port = 0;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());
  if (!ls.start()) return;  // no loopback listener in this environment
  const std::uint16_t port = ls.bound_port();

  // > u64 max: std::stoull used to throw out_of_range on the accept thread and std::terminate.
  for (const std::string cl : {"99999999999999999999999", "18446744073709551616", "12abc", "-1"}) {
    auto fd = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_TRUE(finalis::net::valid_socket(fd));
    (void)finalis::net::set_socket_timeouts(fd, 5'000);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    ASSERT_TRUE(::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
    ASSERT_TRUE(::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    const std::string req = "POST /rpc HTTP/1.1\r\nHost: x\r\nContent-Length: " + cl + "\r\n\r\n{}";
    (void)p2p::write_all(fd, reinterpret_cast<const std::uint8_t*>(req.data()), req.size());
    std::array<char, 256> buf{};
    (void)::recv(fd, buf.data(), buf.size(), 0);  // server closes without a response
    finalis::net::close_socket(fd);
  }

  const auto resp = http_post_rpc("127.0.0.1", port, R"({"jsonrpc":"2.0","id":1,"method":"get_tip","params":{}})");
  ASSERT_TRUE(resp.has_value());
  ASSERT_TRUE(resp->find("\"height\"") != std::string::npos);
  ls.stop();
}

TEST(test_lightserver_rate_limiter_per_ip_and_global_buckets) {
  lightserver::RateLimiter limiter;
  const std::uint64_t t0 = 1'000'000;
  for (std::uint32_t i = 0; i < lightserver::kBroadcastTxPerMinutePerIp; ++i) {
    ASSERT_TRUE(limiter.check("10.0.0.1", lightserver::RateLimiter::Class::BroadcastTx, t0).allowed);
  }
  const auto denied = limiter.check("10.0.0.1", lightserver::RateLimiter::Class::BroadcastTx, t0);
  ASSERT_TRUE(!denied.allowed);
  ASSERT_TRUE(denied.retry_after_seconds >= 1u && denied.retry_after_seconds <= 6u);
  // Separate classes and separate IPs have separate buckets.
  ASSERT_TRUE(limiter.check("10.0.0.1", lightserver::RateLimiter::Class::Read, t0).allowed);
  ASSERT_TRUE(limiter.check("10.0.0.2", lightserver::RateLimiter::Class::BroadcastTx, t0).allowed);
  // Refill: one broadcast token per 6s.
  ASSERT_TRUE(limiter.check("10.0.0.1", lightserver::RateLimiter::Class::BroadcastTx, t0 + 6'000).allowed);

  lightserver::RateLimiter read_limiter;
  for (std::uint32_t i = 0; i < lightserver::kPublicReadRequestsPerMinutePerIp; ++i) {
    ASSERT_TRUE(read_limiter.check("10.0.1.1", lightserver::RateLimiter::Class::Read, t0).allowed);
  }
  ASSERT_TRUE(!read_limiter.check("10.0.1.1", lightserver::RateLimiter::Class::Read, t0).allowed);

  // Global cap spans IPs.
  lightserver::RateLimiter global_limiter;
  std::uint32_t allowed = 0;
  for (std::uint32_t ip = 0; ip < 20; ++ip) {
    for (std::uint32_t i = 0; i < lightserver::kPublicReadRequestsPerMinutePerIp; ++i) {
      if (global_limiter.check("10.1.0." + std::to_string(ip), lightserver::RateLimiter::Class::Read, t0).allowed) ++allowed;
    }
  }
  ASSERT_EQ(allowed, lightserver::kGlobalRequestsPerMinute);
}

TEST(test_trusted_proxy_names_client_only_from_trusted_peers) {
  const auto trusted = finalis::net::parse_ipv4_cidr_list("127.0.0.1/32, 10.8.0.0/16");
  ASSERT_TRUE(trusted.has_value());
  ASSERT_EQ(trusted->size(), 2u);
  ASSERT_TRUE(!finalis::net::parse_ipv4_cidr_list("").has_value());
  ASSERT_TRUE(!finalis::net::parse_ipv4_cidr_list("127.0.0.1/33").has_value());
  ASSERT_TRUE(!finalis::net::parse_ipv4_cidr_list("127.0.0.1,bogus").has_value());
  ASSERT_TRUE(!finalis::net::parse_ipv4_cidr_list("127.0.0.1/").has_value());

  // Trusted peer: its X-Real-IP is the client, canonicalised; garbage names nobody.
  ASSERT_EQ(finalis::net::forwarded_client_ip("127.0.0.1", *trusted, std::string("203.0.113.9")).value_or(""), "203.0.113.9");
  ASSERT_EQ(finalis::net::forwarded_client_ip("10.8.3.4", *trusted, std::string("2001:DB8:0::1")).value_or(""), "2001:db8::1");
  ASSERT_TRUE(!finalis::net::forwarded_client_ip("127.0.0.1", *trusted, std::string("203.0.113.9, 10.0.0.1")).has_value());
  ASSERT_TRUE(!finalis::net::forwarded_client_ip("127.0.0.1", *trusted, std::nullopt).has_value());
  // Anyone else: the header is ignored.
  ASSERT_TRUE(!finalis::net::forwarded_client_ip("198.51.100.1", *trusted, std::string("203.0.113.9")).has_value());
  ASSERT_TRUE(!finalis::net::forwarded_client_ip("127.0.0.1", {}, std::string("203.0.113.9")).has_value());

  ASSERT_EQ(finalis::net::rate_limit_key("203.0.113.9"), "203.0.113.9");
  ASSERT_EQ(finalis::net::rate_limit_key("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), "2001:db8:1:2::/64");
  ASSERT_EQ(finalis::net::rate_limit_key("2001:db8:1:2::9"), "2001:db8:1:2::/64");

  const std::string req = "POST /rpc HTTP/1.1\r\nHost: x\r\nx-real-ip:  203.0.113.9 \r\n\r\nX-Real-IP: 1.2.3.4";
  ASSERT_EQ(finalis::net::http_header_value(req, "X-Real-IP").value_or(""), "203.0.113.9");  // body is not a header
  ASSERT_TRUE(!finalis::net::http_header_value("POST /rpc HTTP/1.1\r\nX-Real-IP: a\r\nX-Real-IP: b\r\n\r\n", "X-Real-IP").has_value());
  ASSERT_TRUE(!finalis::net::http_header_value("POST /rpc HTTP/1.1\r\nHost: x\r\n\r\n", "X-Real-IP").has_value());
}

TEST(test_lightserver_parse_args_trusted_proxy) {
  auto parse = [](std::vector<std::string> args) {
    args.insert(args.begin(), "finalis-lightserver");
    std::vector<char*> argv;
    for (auto& s : args) argv.push_back(s.data());
    return lightserver::parse_args(static_cast<int>(argv.size()), argv.data());
  };
  const auto ok = parse({"--trusted-proxy", "127.0.0.1/32"});
  ASSERT_TRUE(ok.has_value());
  ASSERT_EQ(ok->trusted_proxies.size(), 1u);
  ASSERT_TRUE(!parse({"--trusted-proxy", "not-a-cidr"}).has_value());
  ASSERT_TRUE(!parse({"--trusted-proxy"}).has_value());
  ASSERT_EQ(ok->client_ip_header, "X-Real-IP");
  const auto cf = parse({"--trusted-proxy", "127.0.0.1/32", "--client-ip-header", "CF-Connecting-IP"});
  ASSERT_TRUE(cf.has_value());
  ASSERT_EQ(cf->client_ip_header, "CF-Connecting-IP");
  ASSERT_TRUE(!parse({"--client-ip-header", "X Real IP"}).has_value());
  ASSERT_TRUE(!parse({"--client-ip-header", ""}).has_value());
  ASSERT_TRUE(!parse({"--client-ip-header", "X-Real-IP:"}).has_value());
  // Behind a Cloudflare tunnel the client's own X-Real-IP is passed through; only CF-Connecting-IP counts.
  const std::string req = "POST /rpc HTTP/1.1\r\nX-Real-IP: 1.2.3.4\r\ncf-connecting-ip: 203.0.113.7\r\n\r\n";
  ASSERT_EQ(finalis::net::forwarded_client_ip("127.0.0.1", cf->trusted_proxies,
                                              finalis::net::http_header_value(req, cf->client_ip_header))
                .value_or(""),
            "203.0.113.7");
}

// Behind a same-host proxy every connection is from 127.0.0.1. Forwarded requests must be limited per
// real client and lose the loopback exemption; direct local callers (the explorer) keep it.
TEST(test_lightserver_rate_limits_clients_behind_trusted_proxy) {
  const std::string base = unique_test_base("/tmp/finalis_light_trusted_proxy");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  {
    storage::DB db;
    ASSERT_TRUE(db.open(base));
    Hash32 tip_hash{};
    tip_hash[31] = 0x42;
    ASSERT_TRUE(db.set_tip(storage::TipState{1, tip_hash}));
    ASSERT_TRUE(db.flush());
    db.close();
  }

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lcfg.bind_ip = "127.0.0.1";
  lcfg.port = 0;
  lcfg.trusted_proxies = *finalis::net::parse_ipv4_cidr_list("127.0.0.1/32");
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());
  if (!ls.start()) return;  // no loopback listener in this environment
  const std::uint16_t port = ls.bound_port();
  const std::string body = R"({"jsonrpc":"2.0","id":1,"method":"get_tip","params":{}})";
  auto limited = [](const std::optional<std::string>& resp) {
    return resp.has_value() && resp->find("-32029") != std::string::npos;
  };

  // The bucket refills one token per 600 ms while the burst runs; a slow build (ASan) refills a
  // few, so allow a small number of extra requests before the limit must hit.
  constexpr std::uint32_t kRefillSlack = 10;
  auto limited_within_slack = [&](const std::string& header) {
    for (std::uint32_t i = 0; i <= kRefillSlack; ++i) {
      if (limited(http_post_rpc("127.0.0.1", port, body, header))) return true;
    }
    return false;
  };

  const std::string client_a = "X-Real-IP: 198.51.100.7\r\n";
  for (std::uint32_t i = 0; i < lightserver::kPublicReadRequestsPerMinutePerIp; ++i) {
    ASSERT_TRUE(!limited(http_post_rpc("127.0.0.1", port, body, client_a)));
  }
  ASSERT_TRUE(limited_within_slack(client_a));
  // Another client behind the proxy has its own bucket.
  ASSERT_TRUE(!limited(http_post_rpc("127.0.0.1", port, body, "X-Real-IP: 198.51.100.8\r\n")));
  // A forwarded loopback address is still a forwarded client: no exemption.
  const std::string fake_local = "X-Real-IP: 127.0.0.9\r\n";
  for (std::uint32_t i = 0; i < lightserver::kPublicReadRequestsPerMinutePerIp; ++i) {
    (void)http_post_rpc("127.0.0.1", port, body, fake_local);
  }
  ASSERT_TRUE(limited_within_slack(fake_local));
  // A direct local caller (no X-Real-IP) keeps the loopback exemption.
  const auto direct = http_post_rpc("127.0.0.1", port, body);
  ASSERT_TRUE(direct.has_value() && direct->find("\"height\"") != std::string::npos);
  ls.stop();
}

TEST(test_lightserver_admin_methods_only_on_admin_surface) {
  ASSERT_TRUE(lightserver::is_admin_rpc_method("validator_onboarding_start"));
  ASSERT_TRUE(lightserver::is_admin_rpc_method("validator_onboarding_status"));
  ASSERT_TRUE(!lightserver::is_admin_rpc_method("broadcast_tx"));
  ASSERT_TRUE(!lightserver::is_admin_rpc_method("get_tip"));
}

// broadcast_tx pre-validates against the finalized UTXO set; that set must include confidential
// outputs, or every spend of a confidential coin is rejected as a missing input.
TEST(test_lightserver_broadcast_accepts_txv2_spending_confidential_output) {
  ASSERT_TRUE(crypto::confidential_crypto_init());
  const std::string base = unique_test_base("/tmp/finalis_light_broadcast_confidential_spend");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);

  crypto::Blind32 spend_secret{};
  spend_secret.bytes.fill(0x72);
  crypto::Blind32 value_blind{};
  value_blind.bytes.fill(0x73);
  const auto one_time_pubkey = crypto::secp256k1_pubkey_from_scalar(spend_secret.bytes);
  const auto commitment = crypto::confidential_amount_commitment(10'000, value_blind);
  Hash32 ephemeral_scalar{};
  ephemeral_scalar.fill(0x77);
  const auto ephemeral_pubkey = crypto::secp256k1_pubkey_from_scalar(ephemeral_scalar);
  ASSERT_TRUE(one_time_pubkey.has_value() && commitment.has_value() && ephemeral_pubkey.has_value());

  OutPoint op{};
  op.txid.fill(0x74);
  op.index = 0;
  UtxoEntryV2 entry;
  entry.kind = UtxoOutputKind::Confidential;
  entry.body = UtxoConfidentialData{
      .value_commitment = *commitment,
      .one_time_pubkey = *one_time_pubkey,
      .ephemeral_pubkey = *ephemeral_pubkey,
      .scan_tag = crypto::ScanTag{0x78},
      .memo = {},
  };
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  Hash32 tip_hash{};
  tip_hash[31] = 0x95;
  ASSERT_TRUE(db.set_tip(storage::TipState{8, tip_hash}));
  ASSERT_TRUE(db.put_utxo_v2(op, entry));
  ASSERT_TRUE(db.flush());
  db.close();

  const auto keys = node::Node::deterministic_test_keypairs();
  const auto recipient_spk =
      address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[1].public_key.begin(), keys[1].public_key.end())));
  Hash32 nonce_a{};
  nonce_a.fill(0x75);
  Hash32 nonce_b{};
  nonce_b.fill(0x76);
  const wallet::ConfidentialOwnedCoin coin{
      .outpoint = op,
      .amount = 10'000,
      .spend_secret = spend_secret,
      .value_blind = value_blind,
      .value_commitment = *commitment,
      .one_time_pubkey = *one_time_pubkey,
  };
  std::string err;
  const auto tx = wallet::build_txv2_confidential_to_transparent(db_chain_domain(base), coin, TransparentTxOutV2{9'000, recipient_spk}, 1'000,
                                                                 nonce_a, nonce_b, &err);
  ASSERT_TRUE(tx.has_value());

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lcfg.tx_relay_override = [](const Bytes&) { return lightserver::TxRelayResult{lightserver::TxRelayResult::Outcome::Accepted, ""}; };
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());
  const std::string body = std::string(R"({"jsonrpc":"2.0","id":405,"method":"broadcast_tx","params":{"tx_hex":")") +
                           hex_encode(tx->serialize()) + R"("}})";
  const auto resp = ls.handle_rpc_for_test(body);
  if (resp.find("\"accepted\":true") == std::string::npos) throw std::runtime_error("broadcast rejected: " + resp);
  ASSERT_TRUE(resp.find("\"status\":\"accepted_for_relay\"") != std::string::npos);
}

#ifndef _WIN32
TEST(test_rpc_client_connect_error_names_target_and_reason) {
  // A failed admin-socket connect used to print only "connect failed": no socket path, no reason,
  // so an operator could not tell a wrong network/path from a stopped lightserver.
  const std::string base = unique_test_base("/tmp/finalis_client_connect_error");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  const std::string sock = base + "/missing.sock";
  std::string err;
  ASSERT_TRUE(!lightserver::http_post_json_raw("unix://" + sock, "{}", &err).has_value());
  ASSERT_TRUE(err.find("connect failed") != std::string::npos);
  ASSERT_TRUE(err.find(sock) != std::string::npos);
  ASSERT_TRUE(err.find(std::strerror(ENOENT)) != std::string::npos);
  std::filesystem::remove_all(base);
}
#endif

namespace {

// A stand-in node for broadcast_tx's relay: answers the handshake only after `handshake_delay_ms`
// (testnet 2026-11-07: the 1-vCPU .39 node sent VERACK 3.07 s after connect while it applied block
// 4158), then accepts the submitted transaction. answer=false: never answers at all. verdict=false: takes
// the transaction and closes without a TX_RESULT.
struct SlowRelayNode {
  net::SocketHandle listen_fd{net::kInvalidSocket};
  std::uint16_t port{0};
  std::thread th;
  std::atomic<bool> got_submit{false};

  SlowRelayNode(const NetworkConfig& net, std::uint32_t handshake_delay_ms, bool answer, bool verdict = true) {
    if (!net::ensure_sockets()) throw std::runtime_error("sockets");
    listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    (void)net::set_reuseaddr(listen_fd);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(0);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (::bind(listen_fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(listen_fd, 4) != 0) {
      throw std::runtime_error("listen");
    }
    sockaddr_in bound{};
    socklen_t len = sizeof(bound);
    ::getsockname(listen_fd, reinterpret_cast<sockaddr*>(&bound), &len);
    port = ntohs(bound.sin_port);
    th = std::thread([this, net, handshake_delay_ms, answer, verdict]() {
      const auto fd = ::accept(listen_fd, nullptr, nullptr);
      if (!net::valid_socket(fd)) return;
      std::this_thread::sleep_for(std::chrono::milliseconds(handshake_delay_ms));
      if (answer) {
        p2p::VersionMsg v;
        v.proto_version = static_cast<std::uint32_t>(net.protocol_version);
        v.network_id = net.network_id;
        v.feature_flags = net.feature_flags;
        v.node_software_version = "slow-relay-node";
        (void)p2p::write_frame_fd(fd, p2p::Frame{p2p::MsgType::VERSION, p2p::ser_version(v)}, net.magic, net.protocol_version);
        (void)p2p::write_frame_fd(fd, p2p::Frame{p2p::MsgType::VERACK, {}}, net.magic, net.protocol_version);
      }
      for (int i = 0; i < 8; ++i) {
        p2p::FrameReadError e = p2p::FrameReadError::NONE;
        auto f = p2p::read_frame_fd_timed(fd, net.max_payload_len, net.magic, net.protocol_version, 20'000, 20'000, &e);
        if (!f) break;
        if (f->msg_type != p2p::MsgType::SUBMIT_TX) continue;
        got_submit = true;
        if (!verdict) break;
        auto tx = p2p::de_tx(f->payload);
        p2p::TxResultMsg r;
        if (tx) {
          if (auto any = parse_any_tx(tx->tx_bytes)) r.txid = txid_any(*any);
        }
        r.accepted = true;
        (void)p2p::write_frame_fd(fd, p2p::Frame{p2p::MsgType::TX_RESULT, p2p::ser_tx_result(r)}, net.magic,
                                  net.protocol_version);
      }
      net::close_socket(fd);
    });
  }
  ~SlowRelayNode() {
    net::shutdown_socket(listen_fd);
    net::close_socket(listen_fd);
    if (th.joinable()) th.join();
  }
};

// A signed transfer the lightserver accepts for relay, and a server pointed at `relay_port`.
std::pair<std::unique_ptr<lightserver::Server>, std::string> relay_test_server(const std::string& base, std::uint16_t relay_port) {
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  const auto keys = node::Node::deterministic_test_keypairs();
  storage::DB db;
  if (!db.open(base)) throw std::runtime_error("db");
  Hash32 tip_hash{};
  tip_hash[31] = 0x96;
  (void)db.set_tip(storage::TipState{8, tip_hash});
  OutPoint op{};
  op.txid.fill(0x59);
  TxOut prev{10'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[0].public_key.begin(), keys[0].public_key.end())))};
  (void)db.put_utxo(op, prev);
  (void)db.flush();
  db.close();
  auto tx = build_signed_p2pkh_tx_single_input(
      db_chain_domain(base), op, prev, keys[0].private_key,
      std::vector<TxOut>{TxOut{9'000, address::p2pkh_script_pubkey(crypto::h160(Bytes(keys[1].public_key.begin(), keys[1].public_key.end())))}});
  if (!tx) throw std::runtime_error("tx");
  lightserver::Config lcfg;
  lcfg.db_path = base;
  lcfg.tx_relay_host = "127.0.0.1";
  lcfg.tx_relay_port = relay_port;
  auto ls = std::make_unique<lightserver::Server>(lcfg);
  if (!ls->init()) throw std::runtime_error("init");
  return {std::move(ls), std::string(R"({"jsonrpc":"2.0","id":7,"method":"broadcast_tx","params":{"tx_hex":")") +
                             hex_encode(tx->serialize()) + R"("}})"};
}

}  // namespace

// A node busy applying a block answers the relay handshake seconds late: the transaction must still
// be relayed, not refused as relay_unavailable (TIMEOUT_HEADER) as on testnet run 1.
TEST(test_lightserver_relay_waits_for_a_node_busy_for_seconds) {
  SlowRelayNode slow(mainnet_network(), 3000, true);
  auto [ls, body] = relay_test_server(unique_test_base("/tmp/finalis_light_relay_slow"), slow.port);
  const auto resp = ls->handle_rpc_for_test(body);
  ASSERT_TRUE(slow.got_submit.load());
  if (resp.find("\"accepted\":true") == std::string::npos) throw std::runtime_error("relay refused: " + resp);
}

// A node that never answers: the relay gives up in time for the client to get the verdict
// (lightserver::client waits 15 s per request), as a retryable relay_unavailable.
TEST(test_lightserver_relay_gives_up_before_the_client_does) {
  SlowRelayNode dead(mainnet_network(), 0, false);
  auto [ls, body] = relay_test_server(unique_test_base("/tmp/finalis_light_relay_dead"), dead.port);
  const auto t0 = std::chrono::steady_clock::now();
  const auto resp = ls->handle_rpc_for_test(body);
  const auto secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  ASSERT_TRUE(resp.find("\"error_code\":\"relay_unavailable\"") != std::string::npos);
  ASSERT_TRUE(resp.find("\"retryable\":true") != std::string::npos);
  if (secs >= 14.0) throw std::runtime_error("relay took " + std::to_string(secs) + " s");
}

// U1: the node took the transaction and its answer was lost, so it may hold it. The client must hear
// "unknown, send the same transaction again", never that nothing was accepted: a new payment from another
// coin could then pay twice.
TEST(test_broadcast_without_a_verdict_is_unknown_not_rejected) {
  SlowRelayNode silent(mainnet_network(), 0, true, false);
  auto [ls, body] = relay_test_server(unique_test_base("/tmp/finalis_light_relay_no_verdict"), silent.port);
  const auto resp = ls->handle_rpc_for_test(body);
  ASSERT_TRUE(silent.got_submit.load());
  ASSERT_TRUE(resp.find("\"accepted\":false") != std::string::npos);
  ASSERT_TRUE(resp.find("\"error_code\":\"relay_unavailable\"") != std::string::npos);
  if (resp.find("accepted nothing") != std::string::npos) throw std::runtime_error("claims nothing was accepted: " + resp);
  ASSERT_TRUE(resp.find("same signed transaction") != std::string::npos);
  const auto parsed = lightserver::parse_broadcast_response(resp, nullptr);
  ASSERT_TRUE(parsed.outcome == lightserver::BroadcastOutcome::Ambiguous);
  ASSERT_EQ(parsed.error_code, std::string("relay_unavailable"));
  ASSERT_TRUE(!parsed.error.empty());
}

// U1: every other rejection is the node's own verdict and stays a rejection.
TEST(test_broadcast_response_outcomes) {
  const auto outcome = [](const std::string& result) {
    return lightserver::parse_broadcast_response(R"({"jsonrpc":"2.0","id":5,"result":)" + result + "}", nullptr).outcome;
  };
  ASSERT_TRUE(outcome(R"({"accepted":true,"txid":"00"})") == lightserver::BroadcastOutcome::Sent);
  ASSERT_TRUE(outcome(R"({"accepted":false,"error_code":"tx_invalid"})") == lightserver::BroadcastOutcome::Rejected);
  ASSERT_TRUE(outcome(R"({"accepted":false,"error_code":"tx_fee_below_min_relay"})") ==
              lightserver::BroadcastOutcome::Rejected);
  ASSERT_TRUE(outcome(R"({"accepted":false,"error_code":"relay_unavailable"})") ==
              lightserver::BroadcastOutcome::Ambiguous);
  ASSERT_TRUE(outcome(R"({"accepted":false,"error_code":"internal_error"})") ==
              lightserver::BroadcastOutcome::Ambiguous);
  // No verdict at all: a malformed answer proves nothing.
  ASSERT_TRUE(outcome(R"({"error_code":"tx_invalid"})") == lightserver::BroadcastOutcome::Ambiguous);
  ASSERT_TRUE(lightserver::parse_broadcast_response("not json", nullptr).outcome ==
              lightserver::BroadcastOutcome::Ambiguous);
}

// Feedback 2026-11-10: a wrong default port read like a wallet failure; FINALIS_RPC sets the URL once.
TEST(test_cli_rpc_url_resolution_and_unreachable_lightserver_error) {
  ASSERT_EQ(lightserver::default_rpc_url(nullptr, 19544), std::string("http://127.0.0.1:19544/rpc"));
  ASSERT_EQ(lightserver::default_rpc_url("", 19544), std::string("http://127.0.0.1:19544/rpc"));
  ASSERT_EQ(lightserver::default_rpc_url("http://10.0.0.5:20544/rpc", 19544), std::string("http://10.0.0.5:20544/rpc"));

  // A real refused connect: nothing listens on port 1.
  const std::string url = "http://127.0.0.1:1/rpc";
  std::string err;
  ASSERT_TRUE(!lightserver::rpc_get_status(url, &err).has_value());
  const auto explained = lightserver::explain_rpc_error(url, err);
  ASSERT_TRUE(explained.find("lightserver not reachable at " + url) == 0);
  ASSERT_TRUE(explained.find(err) != std::string::npos);  // the machine detail is kept
  ASSERT_TRUE(explained.find("--rpc") != std::string::npos && explained.find("FINALIS_RPC") != std::string::npos);

  // Errors that are not about reaching the server pass through unchanged.
  ASSERT_EQ(lightserver::explain_rpc_error(url, "address invalid"), std::string("address invalid"));
}

// Feedback 2026-11-10: every broadcast error code a server sends has advice in plain words.
TEST(test_broadcast_error_codes_have_plain_language_hints) {
  for (const char* code : {"relay_unavailable", "tx_missing_or_unconfirmed_input", "tx_fee_below_min_relay",
                           "mempool_full_not_good_enough", "tx_conflict_in_mempool", "tx_duplicate", "tx_invalid",
                           "tx_rejected", "internal_error"}) {
    const auto hint = lightserver::broadcast_error_hint(code);
    ASSERT_TRUE(!hint.empty());
    ASSERT_TRUE(hint.find('"') == std::string::npos);
  }
  // U1: the node may hold it, so only the same signed transaction may be sent again.
  const auto unknown = lightserver::broadcast_error_hint("relay_unavailable");
  ASSERT_TRUE(unknown.find("accepted nothing") == std::string::npos);
  ASSERT_TRUE(unknown.find("same signed transaction") != std::string::npos);
  ASSERT_TRUE(lightserver::broadcast_error_hint("no_such_code").empty());
  ASSERT_TRUE(lightserver::broadcast_error_hint("").empty());
}

// Signaled activation: get_upgrades lists the UPG: records with the lock-in inputs, counting only
// signalers that are active operators now.
// SIGNALED_ACTIVATION §3.2: broadcast_tx passes a fee-free upgrade signal past the relay-fee and
// mempool-full checks (it fails only at the relay here, which has no node), and rejects an expired one.
TEST(test_lightserver_broadcast_accepts_fee_free_upgrade_signal_and_rejects_expired) {
  const std::string base = unique_test_base("/tmp/finalis_light_broadcast_upgrade_signal");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  const auto keys = node::Node::deterministic_test_keypairs();
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  ASSERT_TRUE(db.set_tip(storage::TipState{8, Hash32{}}));
  consensus::ValidatorInfo info;
  info.status = consensus::ValidatorStatus::ACTIVE;
  info.has_bond = true;
  info.bonded_amount = 150;
  ASSERT_TRUE(db.put_validator(keys[0].public_key, info));
  storage::NodeRuntimeStatusSnapshot snapshot;
  snapshot.chain_id_ok = true;
  snapshot.db_open = true;
  snapshot.local_finalized_height = 8;
  snapshot.mempool_tx_count = mempool::Mempool::kMaxTxCount;
  snapshot.mempool_full = true;
  snapshot.min_fee_rate_to_enter_when_full_milliunits_per_byte = 10000;
  snapshot.min_relay_fee = 1000;
  ASSERT_TRUE(db.put_node_runtime_status_snapshot(snapshot));
  ASSERT_TRUE(db.flush());
  db.close();

  Hash32 upgrade{};
  upgrade.fill(0x6e);
  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());
  const auto broadcast = [&](std::uint64_t expiry) {
    const auto tx = build_upgrade_signal_tx(db_chain_domain(base), keys[0].public_key, keys[0].private_key, upgrade, expiry);
    ASSERT_TRUE(tx.has_value());
    return ls.handle_rpc_for_test(std::string(R"({"jsonrpc":"2.0","id":9,"method":"broadcast_tx","params":{"tx_hex":")") +
                                  hex_encode(tx->serialize()) + R"("}})");
  };
  const auto ok = broadcast(12);
  ASSERT_TRUE(ok.find("\"error_code\":\"relay_unavailable\"") != std::string::npos);
  const auto expired = broadcast(8);  // next height is 9
  ASSERT_TRUE(expired.find("\"accepted\":false") != std::string::npos);
  ASSERT_TRUE(expired.find("relay_unavailable") == std::string::npos);
  ASSERT_TRUE(expired.find("\"error_code\":\"tx_invalid\"") != std::string::npos);
}

TEST(test_lightserver_get_upgrades_lists_records_and_thresholds) {
  const std::string base = unique_test_base("/tmp/finalis_light_get_upgrades");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  storage::DB db;
  ASSERT_TRUE(db.open(base));
  ASSERT_TRUE(db.set_tip(storage::TipState{40, Hash32{}}));
  std::vector<PubKey32> ops(4);
  for (std::size_t i = 0; i < ops.size(); ++i) {
    ops[i].fill(static_cast<std::uint8_t>(0x60 + i));
    consensus::ValidatorInfo info;
    info.status = consensus::ValidatorStatus::ACTIVE;
    info.has_bond = true;
    info.bonded_amount = 150;
    ASSERT_TRUE(db.put_validator(ops[i], info));
  }
  Hash32 id{};
  id.fill(0x5D);
  consensus::UpgradeRecord rec;
  rec.state = consensus::UpgradeState::Signaling;
  rec.first_signal_height = 33;
  PubKey32 gone{};
  gone.fill(0x7F);  // signaled, no longer an operator: not counted
  rec.signalers = {ops[0], ops[1], gone};
  {
    storage::DB::Batch batch(db);
    batch.put_upgrade_record(id, rec);
    ASSERT_TRUE(db.write_batch(batch));
  }
  ASSERT_TRUE(db.flush());
  db.close();

  lightserver::Config lcfg;
  lcfg.db_path = base;
  lightserver::Server ls(lcfg);
  ASSERT_TRUE(ls.init());
  const auto resp = ls.handle_rpc_for_test(R"({"jsonrpc":"2.0","id":7,"method":"get_upgrades","params":{}})");
  ASSERT_TRUE(resp.find("\"next_height\":41,\"active_operators\":4,\"operator_threshold\":3") != std::string::npos);
  ASSERT_TRUE(resp.find("\"max_open_signals_per_operator\":2") != std::string::npos);
  ASSERT_TRUE(resp.find("{\"id\":\"" + hex_encode32(id) + "\",\"state\":\"signaling\",\"first_signal_height\":33,") !=
              std::string::npos);
  ASSERT_TRUE(resp.find("\"signalers\":2,\"known_by_server\":false}") != std::string::npos);
}
