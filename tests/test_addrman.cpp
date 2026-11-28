// SPDX-License-Identifier: MIT

#include "test_framework.hpp"
#include "support/test_paths.hpp"

#include <filesystem>

#include "p2p/addrman.hpp"
#include "p2p/messages.hpp"

using namespace finalis;

TEST(test_addrman_add_select_and_limit) {
  p2p::AddrMan am(3);
  am.add_or_update({"10.0.0.1", 1001}, 100);
  am.add_or_update({"10.0.0.2", 1002}, 101);
  am.add_or_update({"10.0.0.3", 1003}, 102);
  am.mark_success({"10.0.0.2", 1002}, 110);
  am.mark_success({"10.0.0.3", 1003}, 111);
  am.add_or_update({"10.0.0.4", 1004}, 50);  // triggers deterministic eviction

  ASSERT_TRUE(am.size() <= 3);
  auto picks = am.select_candidates(3, 200);
  ASSERT_TRUE(!picks.empty());
}

TEST(test_addrman_save_load_roundtrip) {
  p2p::AddrMan am(10);
  am.add_or_update({"127.0.0.1", 18444}, 100);
  am.mark_attempt({"127.0.0.1", 18444}, 110);
  am.mark_success({"127.0.0.1", 18444}, 120);

  const std::string path = finalis::test::unique_test_base("/tmp/finalis-addrman-test") + ".dat";
  ASSERT_TRUE(am.save(path));

  p2p::AddrMan loaded(10);
  ASSERT_TRUE(loaded.load(path));
  ASSERT_TRUE(loaded.size() == 1);
  std::filesystem::remove(path);
}

TEST(test_addrman_explicit_port_filter_rejects_non_matching_port) {
  p2p::AddrMan am(10);
  p2p::AddrPolicy policy;
  policy.required_port = 19440;
  am.set_policy(policy);

  am.add_or_update({"104.28.157.140", 58855}, 100);
  am.mark_success({"104.28.157.140", 60226}, 101);
  am.mark_attempt({"104.28.157.140", 60226}, 102);

  ASSERT_EQ(am.size(), 0u);
}

TEST(test_addrman_explicit_port_filter_accepts_matching_port) {
  p2p::AddrMan am(10);
  p2p::AddrPolicy policy;
  policy.required_port = 19440;
  am.set_policy(policy);

  am.add_or_update({"138.197.113.69", 19440}, 100);
  am.mark_success({"138.197.113.69", 19440}, 110);

  ASSERT_EQ(am.size(), 1u);
  auto picks = am.select_candidates(10, 200);
  ASSERT_EQ(picks.size(), 1u);
  ASSERT_EQ(picks[0].port, 19440);
}

TEST(test_addrman_policy_filters_loaded_entries) {
  const std::string path = finalis::test::unique_test_base("/tmp/finalis-addrman-filter") + ".dat";
  {
    p2p::AddrMan am(10);
    am.add_or_update({"104.28.157.140", 58855}, 100);
    am.add_or_update({"138.197.113.69", 19440}, 101);
    ASSERT_TRUE(am.save(path));
  }

  p2p::AddrMan loaded(10);
  p2p::AddrPolicy policy;
  policy.required_port = 19440;
  loaded.set_policy(policy);
  ASSERT_TRUE(loaded.load(path));
  ASSERT_EQ(loaded.size(), 1u);
  auto picks = loaded.select_candidates(10, 200);
  ASSERT_EQ(picks.size(), 1u);
  ASSERT_EQ(picks[0].port, 19440);

  std::filesystem::remove(path);
}

TEST(test_addrman_accepts_nondefault_port_without_required_port_policy) {
  p2p::AddrMan am(10);
  p2p::AddrPolicy policy;
  policy.reject_unroutable = true;
  am.set_policy(policy);

  am.add_or_update({"138.197.113.69", 28001}, 100);
  am.mark_success({"138.197.113.69", 28001}, 110);

  ASSERT_EQ(am.size(), 1u);
  const auto picks = am.select_candidates(10, 200);
  ASSERT_EQ(picks.size(), 1u);
  ASSERT_EQ(picks[0].port, 28001);
}

// Issue #3: a GETADDR reply shares what this node knows, including an entry it dialed a moment ago
// (in dial backoff) and a dial-back verified one on another port; never one the policy rejects.
TEST(test_addrman_gossip_selection_ignores_dial_backoff_and_keeps_verified_ports) {
  p2p::AddrMan am;
  am.set_policy(p2p::AddrPolicy{19440, true});
  const p2p::NetAddress dialed{"198.51.100.1", 19440};
  const p2p::NetAddress verified{"198.51.100.2", 23456};
  const p2p::NetAddress other_port{"198.51.100.3", 23456};
  am.add_or_update(dialed, 100);
  am.mark_attempt(dialed, 200);
  am.mark_fail(dialed, 200, "x");
  am.add_verified(verified, 150);
  am.add_or_update(other_port, 100);  // not verified: rejected by the port rule
  ASSERT_TRUE(am.select_candidates(10, 201).size() == 1);  // the dialed entry is in backoff
  const auto gossip = am.select_for_gossip(10);
  ASSERT_EQ(gossip.size(), 2U);
  ASSERT_TRUE(gossip[0] == verified);  // most recently seen first
  ASSERT_TRUE(gossip[1] == dialed);
  ASSERT_EQ(am.select_for_gossip(1).size(), 1U);
}

TEST(test_addr_message_roundtrip_ipv4_ipv6) {
  p2p::AddrMsg m;
  p2p::AddrEntryMsg a4;
  a4.ip_version = 4;
  a4.ip = {};
  a4.ip[0] = 1;
  a4.ip[1] = 2;
  a4.ip[2] = 3;
  a4.ip[3] = 4;
  a4.port = 19440;
  a4.last_seen_unix = 123;
  m.entries.push_back(a4);

  p2p::AddrEntryMsg a6;
  a6.ip_version = 6;
  a6.ip = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
  a6.port = 19441;
  a6.last_seen_unix = 124;
  m.entries.push_back(a6);

  const Bytes b = p2p::ser_addr(m);
  auto d = p2p::de_addr(b);
  ASSERT_TRUE(d.has_value());
  ASSERT_EQ(d->entries.size(), 2);
  ASSERT_EQ(d->entries[0].ip_version, 4);
  ASSERT_EQ(d->entries[0].port, 19440);
  ASSERT_EQ(d->entries[1].ip_version, 6);
  ASSERT_EQ(d->entries[1].port, 19441);
}
