// SPDX-License-Identifier: MIT

#include "test_framework.hpp"
#include "support/test_paths.hpp"

#include <atomic>
#include <chrono>
#include <filesystem>

#ifndef _WIN32
#include <unistd.h>
#else
#include <process.h>
#define getpid _getpid
#endif

#include "consensus/validator_registry.hpp"
#include "crypto/ed25519.hpp"
#include "p2p/hardening.hpp"
#include "storage/db.hpp"

using namespace finalis;

namespace {
using finalis::test::unique_test_base;
}  // namespace

TEST(test_token_bucket_refill_and_consume) {
  p2p::TokenBucket b(10.0, 5.0);
  ASSERT_TRUE(b.consume(8.0, 1000));
  ASSERT_TRUE(!b.consume(3.0, 1000));
  ASSERT_TRUE(b.consume(2.0, 1400));  // +2 tokens after 400ms
  ASSERT_TRUE(!b.consume(5.0, 1400));
  ASSERT_TRUE(b.consume(4.0, 2000));  // enough refill by now
}

TEST(test_peer_discipline_soft_mute_and_ban) {
  p2p::PeerDiscipline d(30, 100, 60);
  const std::string ip = "203.0.113.5";
  auto s1 = d.add_score(ip, p2p::MisbehaviorReason::INVALID_PAYLOAD, 100);
  ASSERT_TRUE(!s1.soft_muted);
  d.add_score(ip, p2p::MisbehaviorReason::INVALID_FRAME, 101);
  d.add_score(ip, p2p::MisbehaviorReason::INVALID_FRAME, 102);
  auto s2 = d.status(ip, 103);
  ASSERT_TRUE(!s2.soft_muted);  // first two invalid frames are strikes only
  d.add_score(ip, p2p::MisbehaviorReason::INVALID_FRAME, 103);  // threshold reached, accumulated score applied
  auto s3 = d.status(ip, 104);
  ASSERT_TRUE(s3.soft_muted);
  ASSERT_TRUE(s3.banned);
  ASSERT_TRUE(d.is_banned(ip, 120));
  ASSERT_TRUE(!d.is_banned(ip, 1000));
}

TEST(test_peer_discipline_handshake_timeouts_do_not_trigger_invalid_frame_ban_window) {
  p2p::PeerDiscipline d(30, 100, 60);
  const std::string ip = "203.0.113.9";
  for (std::uint64_t t = 100; t < 110; ++t) {
    d.add_score(ip, p2p::MisbehaviorReason::HANDSHAKE_TIMEOUT, t);
  }
  const auto status = d.status(ip, 110);
  ASSERT_TRUE(!status.soft_muted);
  ASSERT_TRUE(!status.banned);
  ASSERT_TRUE(status.score < 30);
}

// Issue #2: one node misbehaving must not mute or ban another node behind the same IP.
TEST(test_connection_discipline_bans_the_connection_not_its_neighbours) {
  p2p::ConnectionDiscipline d(30, 100, 600);
  const std::string ip = "203.0.113.20";
  for (int i = 0; i < 7; ++i) d.add_score(1, ip, p2p::MisbehaviorReason::INVALID_PAYLOAD, 100);  // 105 points
  ASSERT_TRUE(d.connection_status(1, 100).banned);
  ASSERT_TRUE(d.connection_status(1, 100).soft_muted);
  // The neighbour on the same IP: untouched, and the IP may still connect.
  ASSERT_EQ(d.connection_status(2, 100).score, 0);
  ASSERT_TRUE(!d.connection_status(2, 100).soft_muted);
  ASSERT_TRUE(!d.is_banned(ip, 100));
  ASSERT_EQ(d.strikes(ip, 100), 1U);
  // The banned connection's disconnect does not count a second strike.
  ASSERT_TRUE(!d.on_disconnect(1, ip, 101));
  ASSERT_EQ(d.strikes(ip, 101), 1U);
}

TEST(test_connection_discipline_bans_an_ip_after_repeated_strikes) {
  p2p::ConnectionDiscipline d(30, 100, 600);
  const std::string ip = "203.0.113.21";
  // Strike 1: banned connection. Strike 2: a muted connection that disconnects (reconnecting to reset
  // its score still counts). Strike 3 bans the IP.
  for (int i = 0; i < 7; ++i) d.add_score(1, ip, p2p::MisbehaviorReason::INVALID_PAYLOAD, 100);
  ASSERT_TRUE(!d.on_disconnect(1, ip, 100));
  for (int i = 0; i < 3; ++i) d.add_score(2, ip, p2p::MisbehaviorReason::INVALID_PAYLOAD, 200);  // 45: muted
  ASSERT_TRUE(d.connection_status(2, 200).soft_muted);
  ASSERT_TRUE(!d.connection_status(2, 200).banned);
  ASSERT_TRUE(!d.on_disconnect(2, ip, 201));
  ASSERT_EQ(d.strikes(ip, 201), 2U);
  ASSERT_TRUE(!d.is_banned(ip, 201));
  // A connection that closes unmuted is no strike.
  d.add_score(3, ip, p2p::MisbehaviorReason::INVALID_PAYLOAD, 300);
  ASSERT_TRUE(!d.on_disconnect(3, ip, 300));
  ASSERT_EQ(d.strikes(ip, 300), 2U);
  // The disconnect forgot connection 2: the same id starts clean.
  ASSERT_EQ(d.connection_status(2, 300).score, 0);

  p2p::ConnectionDiscipline::Result r;
  for (int i = 0; i < 7; ++i) r = d.add_score(4, ip, p2p::MisbehaviorReason::INVALID_PAYLOAD, 400);
  ASSERT_TRUE(r.ip_banned);
  ASSERT_TRUE(d.is_banned(ip, 400));
  ASSERT_TRUE(d.ip_status(ip, 400).banned);
  ASSERT_TRUE(d.is_banned(ip, 999));
  ASSERT_TRUE(!d.is_banned(ip, 1001));  // ban_seconds 600 from t=400
  // A connection from that IP that did nothing stays unmuted while the IP is banned.
  ASSERT_TRUE(!d.connection_status(5, 500).soft_muted);
  // Other IPs are unaffected.
  ASSERT_TRUE(!d.is_banned("203.0.113.22", 500));
}

TEST(test_connection_discipline_strikes_expire_after_the_window) {
  p2p::ConnectionDiscipline d(30, 100, 600);
  const std::string ip = "203.0.113.23";
  const std::uint64_t w = p2p::ConnectionDiscipline::kStrikeWindowSeconds;
  int conn = 1;
  auto strike = [&](std::uint64_t t) {
    p2p::ConnectionDiscipline::Result r;
    for (int i = 0; i < 7; ++i) r = d.add_score(conn, ip, p2p::MisbehaviorReason::INVALID_PAYLOAD, t);
    (void)d.on_disconnect(conn, ip, t);
    ++conn;
    return r;
  };
  strike(1000);
  strike(1000 + w / 2);
  const auto third = strike(1000 + w);  // the first strike has left the window
  ASSERT_TRUE(!third.ip_banned);
  ASSERT_EQ(d.strikes(ip, 1000 + w), 2U);
  const auto fourth = strike(1000 + w + 1);
  ASSERT_TRUE(fourth.ip_banned);
  ASSERT_TRUE(fourth.ip_newly_banned);
  // Decay drops strikes once they leave the window and the ban has ended.
  d.decay(1000 + 4 * w);
  ASSERT_EQ(d.strikes(ip, 1000 + 4 * w), 0U);
  ASSERT_TRUE(!d.is_banned(ip, 1000 + 4 * w));
}

TEST(test_connection_discipline_keeps_connection_level_faults_per_ip) {
  // Invalid frames end the connection before a node identifies itself, so they count per IP: three
  // within the window ban the IP, whichever connection each came from (as PeerDiscipline did).
  p2p::ConnectionDiscipline d(30, 100, 60);
  const std::string ip = "203.0.113.24";
  ASSERT_TRUE(!d.add_score(1, ip, p2p::MisbehaviorReason::INVALID_FRAME, 100).ip_banned);
  ASSERT_TRUE(!d.add_score(2, ip, p2p::MisbehaviorReason::INVALID_FRAME, 101).ip_banned);
  const auto r = d.add_score(3, ip, p2p::MisbehaviorReason::INVALID_FRAME, 102);
  ASSERT_TRUE(r.ip_banned);
  ASSERT_TRUE(r.ip_newly_banned);
  ASSERT_TRUE(r.connection.banned);
  ASSERT_TRUE(d.is_banned(ip, 110));
  ASSERT_TRUE(!d.is_banned(ip, 1000));
  // Handshake timeouts alone never get there.
  for (std::uint64_t t = 100; t < 110; ++t) d.add_score(4, "203.0.113.25", p2p::MisbehaviorReason::HANDSHAKE_TIMEOUT, t);
  ASSERT_TRUE(!d.is_banned("203.0.113.25", 110));
}

TEST(test_recent_hash_cache_bounded_and_deduplicated) {
  p2p::RecentHashCache c(2);
  Hash32 a{};
  Hash32 b{};
  Hash32 d{};
  a[0] = 1;
  b[0] = 2;
  d[0] = 3;
  c.insert(a);
  c.insert(a);
  c.insert(b);
  ASSERT_TRUE(c.contains(a));
  ASSERT_TRUE(c.contains(b));
  c.insert(d);
  ASSERT_TRUE(!c.contains(a));
  ASSERT_TRUE(c.contains(b));
  ASSERT_TRUE(c.contains(d));
}

TEST(test_operator_id_from_payout_pubkey_persists_through_registry_and_db) {
  auto validator = crypto::keypair_from_seed32(std::array<std::uint8_t, 32>{1});
  auto payout = crypto::keypair_from_seed32(std::array<std::uint8_t, 32>{2});
  ASSERT_TRUE(validator.has_value());
  ASSERT_TRUE(payout.has_value());

  consensus::ValidatorRegistry registry;
  std::string err;
  ASSERT_TRUE(registry.register_bond(validator->public_key, OutPoint{zero_hash(), 7}, 5, BOND_AMOUNT, &err, payout->public_key));
  const auto info = registry.get(validator->public_key);
  ASSERT_TRUE(info.has_value());
  ASSERT_EQ(info->operator_id, payout->public_key);

  const std::string path = unique_test_base("/tmp/finalis_test_operator_id_db");
  std::filesystem::create_directories(path);
  storage::DB db;
  ASSERT_TRUE(db.open(path));
  ASSERT_TRUE(db.put_validator(validator->public_key, *info));
  const auto loaded = db.load_validators();
  auto it = loaded.find(validator->public_key);
  ASSERT_TRUE(it != loaded.end());
  ASSERT_EQ(it->second.operator_id, payout->public_key);
  db.close();
}

// A database used after close() (e.g. by a thread still running at shutdown) reports failure instead
// of dereferencing the released handle.
TEST(test_db_access_after_close_fails_without_crashing) {
  const std::string dir = unique_test_base("/tmp/finalis_test_db_after_close");
  std::filesystem::remove_all(dir);
  storage::DB db;
  ASSERT_TRUE(db.open(dir));
  ASSERT_TRUE(db.put("k", Bytes{1, 2, 3}));
  ASSERT_TRUE(db.get("k").has_value());
  db.close();

  ASSERT_TRUE(!db.get("k").has_value());
  ASSERT_TRUE(!db.put("k", Bytes{4}));
  ASSERT_TRUE(!db.erase("k"));
  ASSERT_TRUE(db.scan_prefix("").empty());
  ASSERT_TRUE(!db.flush());
  storage::DB::Batch batch(db);
  batch.put("k2", Bytes{5});
  ASSERT_TRUE(!db.write_batch(batch));
}
