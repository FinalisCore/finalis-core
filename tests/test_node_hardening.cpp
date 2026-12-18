// SPDX-License-Identifier: MIT

#include "test_framework.hpp"
#include "support/test_genesis.hpp"
#include "support/test_paths.hpp"

#ifdef __linux__
#include <csignal>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
#endif
#include <atomic>
#include <chrono>
#include <ctime>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <set>
#include <string>
#include <thread>

#ifndef _WIN32
#include <unistd.h>
#else
#include <process.h>
#define getpid _getpid
#endif

#include "genesis/embedded.hpp"
#include "node/node.hpp"
#include "node/node_internal.hpp"
#include "lightserver/server.hpp"

using namespace finalis;

namespace {

using finalis::test::unique_test_base;

node::NodeConfig make_cfg(const std::string& db_path) {
  node::NodeConfig cfg;
  cfg.allow_unencrypted_keystore = true;  // test fixture: no passphrase
  cfg.disable_p2p = true;
  cfg.dns_seeds = false;
  cfg.db_path = db_path;
  cfg.genesis_path = db_path + ".genesis.json";
  (void)finalis::test::write_test_genesis_file(cfg.genesis_path);
  cfg.validator_passphrase = "test-pass";
  return cfg;
}

}  // namespace

// A database from before the current storage format cannot be fixed by restarting: init fails with
// the operator-action flag, which finalis-node turns into exit 78 so systemd stops restarting it.
TEST(test_node_init_on_old_format_database_requires_operator_action) {
  const std::string path = unique_test_base("/tmp/finalis_node_old_format_db");
  std::filesystem::remove_all(path);
  {
    storage::DB db;
    ASSERT_TRUE(db.open(path));
    ASSERT_TRUE(db.put(storage::key_genesis_hash(), Bytes(32, 0x22)));
    ASSERT_TRUE(db.erase(storage::key_storage_format()));
    db.close();
  }
  node::Node n(make_cfg(path));
  ASSERT_TRUE(!n.init());
  ASSERT_TRUE(n.init_requires_operator_action());
  std::filesystem::remove_all(path);
}

TEST(test_timed_settlement_row_keeps_outcome_and_only_a_real_body) {
  consensus::TimedSettlementRecord record;
  record.timed_txid.fill(0x11);

  // Forfeited: the opened body has a txid, but it moved nothing.
  Hash32 failed_body{};
  failed_body.fill(0x22);
  record.body_txid = failed_body;
  auto row = node::detail::timed_settlement_row(record);
  ASSERT_TRUE(row.timed_txid == record.timed_txid);
  ASSERT_TRUE(row.outcome == storage::TimedSettlementOutcome::Forfeited);
  ASSERT_TRUE(!row.body_txid.has_value());

  Tx body;
  body.outputs.push_back(TxOut{1, Bytes{0x51}});
  record.body_applied = true;
  record.applied_body = AnyTx{body};
  row = node::detail::timed_settlement_row(record);
  ASSERT_TRUE(row.outcome == storage::TimedSettlementOutcome::Applied);
  ASSERT_EQ(row.body_txid, std::optional<Hash32>(body.txid()));

  record.applied_body.reset();
  record.revealed_data = Bytes{0x01};
  ASSERT_TRUE(node::detail::timed_settlement_row(record).outcome == storage::TimedSettlementOutcome::Revealed);

  record.revealed_data.reset();
  record.body_applied = false;
  record.expired = true;
  ASSERT_TRUE(node::detail::timed_settlement_row(record).outcome == storage::TimedSettlementOutcome::Expired);
}

TEST(test_node_rate_limit_does_not_score_single_bootstrap_peer_during_sync) {
  auto cfg = make_cfg(unique_test_base("/tmp/finalis_test_node_rate_limit_bootstrap_guard"));
  cfg.seeds = {"192.0.2.30:19440"};
  node::Node n(cfg);
  ASSERT_TRUE(n.init());

  const std::string ip = "192.0.2.30";
  n.set_peer_ip_for_test(7, ip);
  for (int i = 0; i < 25; ++i) {
    n.score_peer_for_test(7, p2p::MisbehaviorReason::RATE_LIMIT, "msg-rate");
  }
  const auto st = n.peer_connection_status_for_test(7);
  ASSERT_EQ(st.score, 0);
  ASSERT_TRUE(!st.soft_muted);
  ASSERT_TRUE(!st.banned);

  n.score_peer_for_test(7, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-payload");
  const auto invalid_st = n.peer_connection_status_for_test(7);
  ASSERT_EQ(invalid_st.score, 15);
  ASSERT_TRUE(!invalid_st.banned);

  n.stop();
}

TEST(test_node_rate_limit_still_scores_non_bootstrap_peer) {
  auto cfg = make_cfg(unique_test_base("/tmp/finalis_test_node_rate_limit_non_bootstrap"));
  node::Node n(cfg);
  ASSERT_TRUE(n.init());

  const std::string ip = "203.0.113.55";
  n.set_peer_ip_for_test(9, ip);
  for (int i = 0; i < 20; ++i) {
    n.score_peer_for_test(9, p2p::MisbehaviorReason::RATE_LIMIT, "msg-rate");
  }
  const auto st = n.peer_connection_status_for_test(9);
  ASSERT_EQ(st.score, 100);
  ASSERT_TRUE(st.soft_muted);
  ASSERT_TRUE(st.banned);
  // The ban is the connection's; its IP has one strike and is not banned (issue #2).
  ASSERT_EQ(n.peer_ip_strikes_for_test(ip), 1U);
  ASSERT_TRUE(!n.peer_score_status_for_test(ip).banned);

  n.stop();
}

// Broadcasts send while holding the node lock, and PeerManager::send_to raises this event on the
// same thread. Scoring the peer here took that lock again and froze the validator for good.
TEST(test_node_freeze_watchdog_exits_when_the_lock_never_frees) {
  auto cfg = make_cfg(unique_test_base("/tmp/finalis_test_node_freeze_watchdog"));
  cfg.freeze_exit_seconds = 1;
  node::Node n(cfg);
  ASSERT_TRUE(n.init());
  std::atomic<int> reports{0};
  std::mutex detail_mu;
  std::string detail;
  n.set_freeze_handler_for_test([&](const std::string& d) {
    std::lock_guard<std::mutex> lk(detail_mu);
    detail = d;
    ++reports;
  });
  n.start();

  // A healthy node takes no action, however long it runs past the limit.
  std::this_thread::sleep_for(std::chrono::milliseconds(1'500));
  ASSERT_EQ(reports.load(), 0);
  // A hold shorter than the limit is not a freeze.
  n.hold_node_lock_for_test(500);
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  ASSERT_EQ(reports.load(), 0);

  n.hold_node_lock_for_test(1'500);
  std::this_thread::sleep_for(std::chrono::milliseconds(300));
  n.stop();
  ASSERT_EQ(reports.load(), 1);
  std::lock_guard<std::mutex> lk(detail_mu);
  ASSERT_TRUE(detail.find("lock_idle_s=1") != std::string::npos);
}

#ifdef __linux__
// The real exit needs a process of its own, and a fresh one: fork() here could copy a held lock.
TEST(test_node_freeze_watchdog_child) {
  const char* base = std::getenv("FINALIS_FREEZE_CHILD_BASE");
  if (base == nullptr) return;
  auto cfg = make_cfg(base);
  cfg.freeze_exit_seconds = 1;
  node::Node n(cfg);
  if (!n.init()) std::_Exit(1);
  n.start();
  n.hold_node_lock_for_test(30'000);
  std::_Exit(2);
}

TEST(test_node_freeze_watchdog_ends_the_process_with_the_restartable_code) {
  std::string base_env = "FINALIS_FREEZE_CHILD_BASE=" + unique_test_base("/tmp/finalis_test_node_freeze_exit");
  std::vector<std::string> env_storage{base_env, "FINALIS_TEST_QUIET_LOGS=1"};
  std::vector<char*> envp;
  for (auto& e : env_storage) envp.push_back(e.data());
  envp.push_back(nullptr);
  std::string self = "/proc/self/exe", arg0 = "finalis-tests", run = "--run", test = "test_node_freeze_watchdog_child";
  char* argv[] = {arg0.data(), run.data(), test.data(), nullptr};
  pid_t child = 0;
  ASSERT_TRUE(posix_spawn(&child, self.c_str(), nullptr, nullptr, argv, envp.data()) == 0);
  int status = 0;
  bool exited = false;
  for (int i = 0; i < 2'000 && !exited; ++i) {
    exited = waitpid(child, &status, WNOHANG) == child;
    if (!exited) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  if (!exited) {
    kill(child, SIGKILL);
    waitpid(child, &status, 0);
  }
  ASSERT_TRUE(exited);
  ASSERT_TRUE(WIFEXITED(status));
  ASSERT_EQ(WEXITSTATUS(status), node::kFreezeExitCode);
}
#endif

TEST(test_node_dialing_a_dead_address_does_not_block_the_event_loop) {
  auto cfg = make_cfg(unique_test_base("/tmp/finalis_test_node_dial_off_loop"));
  cfg.disable_p2p = false;
  cfg.listen = false;
  cfg.outbound_target = 8;
  cfg.handshake_timeout_ms = 2'500;
  cfg.peers = {"192.0.2.71:19440", "192.0.2.72:19440"};  // TEST-NET-1: nothing answers
  node::Node n(cfg);
  ASSERT_TRUE(n.init());
  n.start();
  const auto started = std::chrono::steady_clock::now();
  auto ticks = n.event_loop_ticks_for_test();
  auto last_tick = started;
  std::chrono::milliseconds longest{0};
  while (std::chrono::steady_clock::now() - started < std::chrono::milliseconds(7'000)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    const auto now = std::chrono::steady_clock::now();
    if (const auto t = n.event_loop_ticks_for_test(); t != ticks) {
      ticks = t;
      last_tick = now;
    }
    longest = std::max(longest, std::chrono::duration_cast<std::chrono::milliseconds>(now - last_tick));
  }
  n.stop();
  ASSERT_TRUE(longest < std::chrono::milliseconds(1'500));
}

TEST(test_node_freeze_exit_is_restartable_and_on_by_default) {
  // 78 and SIGABRT are in the units' RestartPreventExitStatus: they keep a node down on purpose.
  ASSERT_TRUE(node::kFreezeExitCode != 0 && node::kFreezeExitCode != 78);
  std::vector<std::string> args{"finalis-node"};
  std::vector<char*> argv;
  for (auto& a : args) argv.push_back(a.data());
  const auto cfg = node::parse_args(static_cast<int>(argv.size()), argv.data());
  ASSERT_TRUE(cfg.has_value());
  ASSERT_EQ(cfg->freeze_exit_seconds, 300U);
  ASSERT_EQ(node::NodeConfig{}.freeze_exit_seconds, 0U);
}

TEST(test_min_block_interval_flag_needs_an_unsafe_genesis_override) {
  const auto parse = [](std::vector<std::string> args) {
    args.insert(args.begin(), "finalis-node");
    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(a.data());
    return node::parse_args(static_cast<int>(argv.size()), argv.data());
  };
  const std::vector<std::string> flag{"--min-block-interval-ms", "100"};
  const std::vector<std::string> genesis{"--genesis", "devnet.bin"};
  const std::vector<std::string> unsafe{"--allow-unsafe-genesis-override"};
  const auto join = [](std::vector<std::vector<std::string>> parts) {
    std::vector<std::string> out;
    for (const auto& part : parts) out.insert(out.end(), part.begin(), part.end());
    return out;
  };
  for (const auto& net : std::vector<std::vector<std::string>>{{}, {"--testnet"}}) {
    ASSERT_TRUE(!parse(join({net, flag})).has_value());
    ASSERT_TRUE(!parse(join({net, genesis, flag})).has_value());
    ASSERT_TRUE(!parse(join({net, unsafe, flag})).has_value());
    // Local devnets (scripts/chaos_devnet.py), in any argument order.
    for (const auto& args : {join({net, genesis, unsafe, flag}), join({net, flag, unsafe, genesis})}) {
      const auto cfg = parse(args);
      ASSERT_TRUE(cfg.has_value());
      ASSERT_EQ(cfg->network.min_block_interval_ms, 100U);
    }
    const auto plain = parse(net);
    ASSERT_TRUE(plain.has_value());
    ASSERT_EQ(plain->network.min_block_interval_ms, 180'000U);
  }
}

TEST(test_public_genesis_refuses_another_block_interval) {
  const auto embedded = genesis::embedded_genesis_for("testnet");
  ASSERT_TRUE(embedded.has_value());
  const auto base = unique_test_base("/tmp/finalis_test_public_genesis_interval");
  std::filesystem::remove_all(base);
  std::filesystem::create_directories(base);
  const auto genesis_path = base + "/genesis.bin";
  {
    std::ofstream out(genesis_path, std::ios::binary);
    out.write(reinterpret_cast<const char*>(embedded->data), static_cast<std::streamsize>(embedded->len));
    ASSERT_TRUE(out.good());
  }
  int run = 0;
  const auto inits = [&](const std::string& path, std::uint32_t interval_ms) {
    auto cfg = make_cfg(base + "/db" + std::to_string(run++));
    cfg.network = testnet_network();
    cfg.genesis_path = path;
    cfg.allow_unsafe_genesis_override = !path.empty();
    cfg.network.min_block_interval_ms = interval_ms;
    node::Node n(cfg);
    const bool ok = n.init();
    n.stop();
    return ok;
  };
  // The canonical interval starts, from the embedded genesis or from the same genesis as a file.
  ASSERT_TRUE(inits("", 180'000));
  ASSERT_TRUE(inits(genesis_path, 180'000));
  ASSERT_TRUE(!inits("", 100));
  // Passing the public genesis as an "override" does not unlock the interval.
  ASSERT_TRUE(!inits(genesis_path, 100));
}

TEST(test_node_queue_overflow_while_locked_neither_deadlocks_nor_scores) {
  auto cfg = make_cfg(unique_test_base("/tmp/finalis_test_node_queue_overflow_locked"));
  node::Node n(cfg);
  ASSERT_TRUE(n.init());

  const std::string ip = "203.0.113.56";
  n.set_peer_ip_for_test(11, ip);
  std::atomic<bool> done{false};
  std::thread sender([&]() {
    for (int i = 0; i < 25; ++i) n.queue_overflow_while_locked_for_test(11);
    done.store(true);
  });
  for (int i = 0; i < 500 && !done.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
  if (!done.load()) {
    // The sender holds the lock n.stop() needs, so a clean failure is impossible.
    std::cerr << "deadlock: queue overflow event blocked on the node lock\n";
    std::_Exit(1);
  }
  sender.join();
  const auto st = n.peer_score_status_for_test(ip);
  ASSERT_EQ(st.score, 0);
  ASSERT_TRUE(!st.banned);

  n.stop();
}

TEST(test_rate_limit_drop_scores_only_what_a_peer_produces_itself) {
  using node::detail::rate_limit_drop_is_scored;
  // Relayed for others: a burst from anyone reaches an honest peer's neighbours through it.
  for (const std::uint16_t type :
       {p2p::MsgType::TX, p2p::MsgType::SUBMIT_TX, p2p::MsgType::INGRESS_RECORD, p2p::MsgType::VOTE,
        p2p::MsgType::PREVOTE, p2p::MsgType::TIMEOUT_VOTE, p2p::MsgType::TIME_SIGNATURE, p2p::MsgType::PROPOSE,
        p2p::MsgType::TRANSITION, p2p::MsgType::EPOCH_TICKET}) {
    ASSERT_TRUE(!rate_limit_drop_is_scored(type));
  }
  // Sync traffic stays unscored: requests are retried, replies follow our own request rate.
  for (const std::uint16_t type :
       {p2p::MsgType::GET_TRANSITION_BY_HEIGHT, p2p::MsgType::GET_TRANSITION, p2p::MsgType::GET_INGRESS_TIPS,
        p2p::MsgType::INGRESS_TIPS, p2p::MsgType::INGRESS_RANGE, p2p::MsgType::EPOCH_TICKETS}) {
    ASSERT_TRUE(!rate_limit_drop_is_scored(type));
  }
  for (const std::uint16_t type : {p2p::MsgType::PING, p2p::MsgType::PONG, p2p::MsgType::GETADDR, p2p::MsgType::ADDR,
                                   p2p::MsgType::GET_FINALIZED_TIP, p2p::MsgType::GET_ENDPOINTS}) {
    ASSERT_TRUE(rate_limit_drop_is_scored(type));
  }
}

TEST(test_reforward_window_is_bounded_and_reaches_every_item) {
  using node::detail::next_reforward_window;
  std::size_t cursor = 0;
  ASSERT_TRUE(next_reforward_window(0, 128, &cursor).empty());
  ASSERT_EQ(cursor, 0U);

  // The 259 stuck transactions of the live incident: no pass exceeds the cap, all get their turn.
  std::set<std::size_t> seen;
  for (int pass = 0; pass < 3; ++pass) {
    const auto window = next_reforward_window(259, 128, &cursor);
    ASSERT_TRUE(window.size() <= 128);
    seen.insert(window.begin(), window.end());
  }
  ASSERT_EQ(seen.size(), 259U);

  // The set shrinking under the cursor neither skips a pass nor reads out of range.
  cursor = 200;
  const auto after_shrink = next_reforward_window(10, 128, &cursor);
  ASSERT_EQ(after_shrink.size(), 10U);
  for (const auto index : after_shrink) ASSERT_TRUE(index < 10);
}

TEST(test_node_peer_discipline_decay_hook_reduces_score) {
  auto cfg = make_cfg(unique_test_base("/tmp/finalis_test_node_peer_decay"));
  node::Node n(cfg);
  ASSERT_TRUE(n.init());

  const std::string ip = "198.51.100.77";
  n.set_peer_ip_for_test(11, ip);
  n.score_peer_for_test(11, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-1");
  n.score_peer_for_test(11, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad-2");
  const auto before = n.peer_connection_status_for_test(11);
  ASSERT_TRUE(before.score >= 30);

  const auto future_unix = static_cast<std::uint64_t>(std::time(nullptr) + 120);
  n.decay_peer_discipline_for_test(future_unix);
  const auto after = n.peer_connection_status_for_test(11, future_unix);
  ASSERT_TRUE(after.score < before.score);

  n.stop();
}

// Feedback 2026-11-10: a halted node must say who is missing and whether an upgrade is the cause.
TEST(test_quorum_diagnosis_names_missing_signers_and_other_rules) {
  std::vector<PubKey32> committee(4);
  for (std::size_t i = 0; i < committee.size(); ++i) committee[i].fill(static_cast<std::uint8_t>(0x10 + i));
  const std::set<PubKey32> present{committee[0], committee[1]};
  const std::uint64_t now = 1'000'000'000;
  std::map<PubKey32, std::uint64_t> other_rules{{committee[2], now - 1000}};
  // Stale sighting (outside the window) must not count.
  other_rules[committee[3]] = now - node::detail::kOtherRulesSeenWindowMs - 1;

  auto d = node::detail::diagnose_quorum("WAITING_FOR_QUORUM", 3, committee, 3, present, other_rules, now);
  ASSERT_EQ(d.observed, 2u);
  ASSERT_EQ(d.quorum, 3u);
  ASSERT_EQ(d.missing.size(), 2u);
  ASSERT_EQ(d.missing_other_rules.size(), 1u);
  ASSERT_TRUE(d.missing_other_rules[0] == committee[2]);
  ASSERT_EQ(d.halt_reason, std::string("other_consensus_rules"));
  const auto line = node::detail::quorum_blocked_log_line(42, d);
  ASSERT_TRUE(line.find("quorum-blocked h=42 signers=2/3 committee=4 missing=2 other_rules=1") == 0);
  ASSERT_TRUE(line.find("missing_ids=12121212,13131313") != std::string::npos);
  ASSERT_TRUE(line.find("resumes once they upgrade") != std::string::npos);
  ASSERT_TRUE(line.find('"') == std::string::npos);  // safe inside JSON logs

  d = node::detail::diagnose_quorum("WAITING_FOR_QUORUM", 3, committee, 3, present, {}, now);
  ASSERT_EQ(d.halt_reason, std::string("missing_signers"));

  d = node::detail::diagnose_quorum("WAITING_FOR_QUORUM", 0, committee, 3, present, other_rules, now);
  ASSERT_EQ(d.halt_reason, std::string("no_peers"));

  d = node::detail::diagnose_quorum("FINALIZING", 3, committee, 3, present, other_rules, now);
  ASSERT_TRUE(d.halt_reason.empty());
  ASSERT_EQ(d.missing.size(), 2u);
  ASSERT_TRUE(node::detail::quorum_blocked_log_line(42, d).empty());
}

// Signaled activation §3.6: a locked-in upgrade this binary lacks is reported before its activation
// and is the halt reason from then on, whatever the quorum shows.
// quorum-blocked used to be logged on every status summary, about 4 times per healthy block (1,926
// lines a day on a testnet host). Only an overdue block is worth a line.
TEST(test_quorum_wait_logged_only_when_block_overdue) {
  constexpr std::uint64_t min_interval = 180'000;
  constexpr std::uint64_t round_timeout = 30'000;
  constexpr std::uint64_t last = 5'000'000;
  using node::detail::quorum_wait_is_overdue;
  ASSERT_TRUE(!quorum_wait_is_overdue(last + 1'000, last, min_interval, round_timeout));        // just finalized
  ASSERT_TRUE(!quorum_wait_is_overdue(last + min_interval, last, min_interval, round_timeout));  // normal wait
  ASSERT_TRUE(!quorum_wait_is_overdue(last + min_interval + round_timeout, last, min_interval, round_timeout));
  ASSERT_TRUE(quorum_wait_is_overdue(last + min_interval + round_timeout + 1, last, min_interval, round_timeout));
  ASSERT_TRUE(quorum_wait_is_overdue(last + 4 * 3'600'000ULL, last, min_interval, round_timeout));  // a real stall
  ASSERT_TRUE(!quorum_wait_is_overdue(last - 1, last, min_interval, round_timeout));  // clock behind: never
}

// U1: a node takes a wallet's transaction only while it can put it on the chain.
TEST(test_submission_refusal_covers_every_way_to_be_cut_off) {
  using node::detail::submission_refusal;
  node::detail::SubmissionState ok;
  ok.needs_peers = true;
  ok.network_peers = 1;
  ok.finalized_height = 100;
  ok.finalized_timestamp = 1'000'000;
  ok.now_unix = 1'000'600;
  ok.max_tip_age_s = 600;
  ASSERT_EQ(submission_refusal(ok), std::string());

  auto s = ok;
  s.upgrade_required = true;  // signaled upgrade, whatever else looks fine
  ASSERT_TRUE(submission_refusal(s).find("upgrade required") != std::string::npos);

  s = ok;
  s.network_peers = 0;  // only lightservers connected, or nobody
  ASSERT_TRUE(submission_refusal(s).find("no network connection") != std::string::npos);
  s.needs_peers = false;  // a lone validator finalizes by itself
  ASSERT_EQ(submission_refusal(s), std::string());

  s = ok;
  s.now_unix = 1'000'601;  // connected, but only to nodes as outdated as this one (or it is syncing)
  ASSERT_TRUE(submission_refusal(s).find("not following the chain") != std::string::npos);
  s.needs_peers = false;
  ASSERT_TRUE(!submission_refusal(s).empty());

  s = ok;
  s.finalized_timestamp = ok.now_unix + 60;  // a block dated ahead of this clock is fresh, not ancient
  ASSERT_EQ(submission_refusal(s), std::string());

  s = ok;
  s.finalized_height = 0;  // genesis may be long ago, and no coin exists yet
  s.finalized_timestamp = 1;
  ASSERT_EQ(submission_refusal(s), std::string());
}

TEST(test_max_submission_tip_age_allows_three_block_intervals) {
  NetworkConfig net = mainnet_network();
  net.min_block_interval_ms = 100;
  ASSERT_EQ(node::detail::max_submission_tip_age_s(net), 600u);
  net.min_block_interval_ms = 180'000;
  ASSERT_EQ(node::detail::max_submission_tip_age_s(net), 600u);
  net.min_block_interval_ms = 600'000;
  ASSERT_EQ(node::detail::max_submission_tip_age_s(net), 1'800u);
}

TEST(test_quorum_diagnosis_reports_upgrade_required) {
  std::vector<PubKey32> committee(3);
  for (std::size_t i = 0; i < committee.size(); ++i) committee[i].fill(static_cast<std::uint8_t>(0x20 + i));
  Hash32 id{};
  id.fill(0xAB);
  auto d = node::detail::diagnose_quorum("FINALIZING", 3, committee, 3, {}, {}, 1'000);
  ASSERT_TRUE(node::detail::upgrade_required_log_line(50, d).empty());

  node::detail::apply_upgrade_required(50, id, 64, &d);
  ASSERT_TRUE(d.halt_reason.empty());  // not active yet: keep finalizing
  const auto before = node::detail::upgrade_required_log_line(50, d);
  ASSERT_TRUE(before.find("UPGRADE REQUIRED name=" + hex_encode32(id) + " activates_at=64") == 0);
  ASSERT_TRUE(before.find("before height 64") != std::string::npos);

  d = node::detail::diagnose_quorum("WAITING_FOR_QUORUM", 0, committee, 3, {}, {}, 1'000);
  node::detail::apply_upgrade_required(64, id, 64, &d);
  ASSERT_EQ(d.halt_reason, std::string("upgrade_required"));  // over no_peers
  ASSERT_TRUE(node::detail::upgrade_required_log_line(64, d).find("active now") != std::string::npos);
  const auto blocked = node::detail::quorum_blocked_log_line(64, d);
  ASSERT_TRUE(blocked.find("reason=upgrade_required") != std::string::npos);
  ASSERT_TRUE(blocked.find("install a release") != std::string::npos);
  ASSERT_TRUE(blocked.find('"') == std::string::npos);
}

TEST(test_inbound_reachability_state_rules) {
  using node::detail::inbound_reachability_state;
  constexpr std::uint64_t grace = 1000;
  ASSERT_EQ(inbound_reachability_state(false, 0, 0, 5, 10'000, grace), std::string("none"));
  ASSERT_EQ(inbound_reachability_state(true, 5000, 0, 0, 5500, grace), std::string("waiting"));
  ASSERT_EQ(inbound_reachability_state(true, 5000, 0, 0, 6000, grace), std::string("not_seen"));
  ASSERT_EQ(inbound_reachability_state(true, 5000, 0, 1, 9000, grace), std::string("reachable"));
  ASSERT_EQ(inbound_reachability_state(true, 5000, 5200, 0, 9000, grace), std::string("reachable"));
  // Inbound seen before the endpoint changed proves only the old endpoint.
  ASSERT_EQ(inbound_reachability_state(true, 5000, 4900, 0, 9000, grace), std::string("not_seen"));
  ASSERT_EQ(inbound_reachability_state(true, 5000, 4900, 0, 5100, grace), std::string("waiting"));
}

// The node starts its lightserver with arguments only. The lightserver must end up with the node's rules
// fingerprint, which on mainnet covers the block interval (B1), or the node refuses its relay and no
// payment reaches the chain (seen on a 5 s devnet, 2026-12-03: 0 of 133 accepted).
TEST(test_lightserver_child_gets_the_nodes_rules_fingerprint) {
  ChainId chain;
  chain.genesis_hash_hex = std::string(64, 'e');
  auto devnet = mainnet_network();
  devnet.min_block_interval_ms = 5'000;
  auto test_devnet = testnet_network();
  test_devnet.min_block_interval_ms = 5'000;
  for (const auto& net : {mainnet_network(), testnet_network(), devnet, test_devnet}) {
    std::vector<std::string> args{"finalis-lightserver"};
    for (const auto& a : node::detail::lightserver_network_args(net)) args.push_back(a);
    std::vector<char*> argv;
    for (auto& a : args) argv.push_back(a.data());
    const auto cfg = lightserver::parse_args(static_cast<int>(argv.size()), argv.data());
    ASSERT_TRUE(cfg.has_value());
    ASSERT_EQ(cfg->network.name, net.name);
    for (const std::uint64_t h : {std::uint64_t{1}, std::uint64_t{100'000}}) {
      ASSERT_EQ(consensus_rules_fingerprint(cfg->network, chain, 7, h), consensus_rules_fingerprint(net, chain, 7, h));
    }
  }
  // A public network's standard interval adds no argument.
  ASSERT_TRUE(node::detail::lightserver_network_args(mainnet_network()).empty());
  ASSERT_EQ(node::detail::lightserver_network_args(testnet_network()), std::vector<std::string>{"--testnet"});
}

// B1 leader timing. Rule on (mainnet from genesis): at every height, a leader waits until parent +
// interval is at most kMaxProposalTimestampLeadS past its clock. Rule off (testnet-3 before its upgrade),
// or an interval of one second: only height 1 waits, up to the prevote drift bound.
TEST(test_proposal_clock_ready_follows_the_block_interval_rule) {
  using node::detail::proposal_clock_ready;
  consensus::CanonicalDerivedState parent;
  parent.finalized_timestamp = 10'000;
  const auto& on = mainnet_network();
  ASSERT_EQ(on.block_interval_activation_height, 0u);
  for (const std::uint64_t h : {std::uint64_t{0}, std::uint64_t{1}, std::uint64_t{500}}) {
    parent.finalized_height = h;
    ASSERT_TRUE(!proposal_clock_ready(on, parent, 10'149));  // 10'180 is 31 s ahead
    ASSERT_TRUE(proposal_clock_ready(on, parent, 10'150));
  }
  auto one_second = on;
  one_second.min_block_interval_ms = 1'999;
  for (const auto& net : {testnet_network(), one_second}) {
    parent.finalized_height = 0;
    ASSERT_TRUE(!proposal_clock_ready(net, parent, 9'940));
    ASSERT_TRUE(proposal_clock_ready(net, parent, 9'941));
    parent.finalized_height = 1;
    ASSERT_TRUE(proposal_clock_ready(net, parent, 0));
  }
  // The last old block's child is still ungated; the first new one's is gated.
  auto later = mainnet_network();
  later.block_interval_activation_height = 10;
  parent.finalized_height = 8;
  ASSERT_TRUE(proposal_clock_ready(later, parent, 0));
  parent.finalized_height = 9;
  ASSERT_TRUE(!proposal_clock_ready(later, parent, 10'149));
}

// The peer-ban list is written under the node lock (scoring) and was read without it when a peer
// connected, when the accept filter ran and when dialing: a concurrent std::map read and insert
// (TSan, CI 2026-12-18, tsan job on the v2.3.14 release MR). Run under TSan to see the race.
TEST(test_node_peer_connect_ban_check_does_not_race_peer_scoring) {
  auto cfg = make_cfg(unique_test_base("/tmp/finalis_test_node_ban_check_race"));
  node::Node n(cfg);
  ASSERT_TRUE(n.init());

  constexpr int kRounds = 300;
  std::atomic<bool> go{false};
  std::thread connects([&]() {
    while (!go.load()) std::this_thread::yield();
    for (int i = 0; i < kRounds; ++i) {
      n.on_peer_event_for_test(1000 + i, p2p::PeerManager::PeerEventType::CONNECTED,
                               "198.51.100." + std::to_string(i % 50) + ":19440");
    }
  });
  std::thread scoring([&]() {
    while (!go.load()) std::this_thread::yield();
    for (int i = 0; i < kRounds; ++i) {
      const int id = 5000 + i;
      n.set_peer_ip_for_test(id, "198.51.100." + std::to_string(i % 50));
      // Enough to ban the connection: each ban is a strike against its IP.
      for (int k = 0; k < 7; ++k) n.score_peer_for_test(id, p2p::MisbehaviorReason::INVALID_PAYLOAD, "bad");
    }
  });
  go.store(true);
  connects.join();
  scoring.join();

  // 300 banned connections over 50 IPs: 6 strikes each, every IP is banned.
  for (int i = 0; i < 50; ++i) {
    ASSERT_TRUE(n.peer_score_status_for_test("198.51.100." + std::to_string(i)).banned ||
                n.peer_ip_strikes_for_test("198.51.100." + std::to_string(i)) >= 3);
  }
  n.stop();
}
