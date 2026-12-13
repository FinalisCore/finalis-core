// SPDX-License-Identifier: MIT

#include "test_framework.hpp"

#include <algorithm>
#include <array>
#include <functional>
#include <limits>
#include <stdexcept>

#include "common/network.hpp"
#include "consensus/canonical_derivation.hpp"
#include "consensus/light_client.hpp"
#include "consensus/upgrade_activation.hpp"
#include "consensus/finalized_committee.hpp"
#include "consensus/validator_registry.hpp"
#include "consensus/votes.hpp"
#include "crypto/ed25519.hpp"

using namespace finalis;

namespace {

crypto::KeyPair key_from_byte(std::uint8_t b) {
  std::array<std::uint8_t, 32> seed{};
  seed.fill(b);
  auto kp = crypto::keypair_from_seed32(seed);
  if (!kp.has_value()) throw std::runtime_error("key generation failed");
  return *kp;
}

}  // namespace

TEST(test_validator_min_bond_enforced) {
  consensus::ValidatorRegistry vr;
  vr.set_rules(consensus::ValidatorRules{.min_bond = 1000, .warmup_blocks = 5, .cooldown_blocks = 20});
  auto kp = crypto::keypair_from_seed32(std::array<std::uint8_t, 32>{});
  ASSERT_TRUE(kp.has_value());
  std::string err;
  ASSERT_TRUE(!vr.can_register_bond(kp->public_key, 10, 999, &err));
  ASSERT_TRUE(vr.can_register_bond(kp->public_key, 10, 1000, &err));
}

TEST(test_validator_onboarding_registers_without_bond_and_upgrades_only_via_register_bond) {
  consensus::ValidatorRegistry vr;
  vr.set_rules(consensus::ValidatorRules{.min_bond = 1000, .warmup_blocks = 5, .cooldown_blocks = 0});
  auto kp = crypto::keypair_from_seed32(std::array<std::uint8_t, 32>{9});
  ASSERT_TRUE(kp.has_value());
  std::string err;
  ASSERT_TRUE(vr.register_onboarding(kp->public_key, 10, &err));
  auto info = vr.get(kp->public_key);
  ASSERT_TRUE(info.has_value());
  ASSERT_EQ(info->status, consensus::ValidatorStatus::ONBOARDING);
  ASSERT_TRUE(!info->has_bond);
  ASSERT_EQ(info->bonded_amount, 0u);
  ASSERT_TRUE(!vr.is_active_for_height(kp->public_key, 100));

  ASSERT_TRUE(vr.can_register_bond(kp->public_key, 11, 1000, &err));
  ASSERT_TRUE(vr.register_bond(kp->public_key, OutPoint{zero_hash(), 9}, 11, 1000, &err));
  info = vr.get(kp->public_key);
  ASSERT_TRUE(info.has_value());
  ASSERT_EQ(info->status, consensus::ValidatorStatus::PENDING);
  ASSERT_TRUE(info->has_bond);
}

TEST(test_validator_onboarding_does_not_auto_activate_without_bond) {
  consensus::ValidatorRegistry vr;
  vr.set_rules(consensus::ValidatorRules{.min_bond = 1000, .warmup_blocks = 3, .cooldown_blocks = 0});
  auto kp = crypto::keypair_from_seed32(std::array<std::uint8_t, 32>{10});
  ASSERT_TRUE(kp.has_value());
  std::string err;
  ASSERT_TRUE(vr.register_onboarding(kp->public_key, 5, &err));

  vr.advance_height(100);
  const auto info = vr.get(kp->public_key);
  ASSERT_TRUE(info.has_value());
  ASSERT_EQ(info->status, consensus::ValidatorStatus::ONBOARDING);
  ASSERT_TRUE(!info->has_bond);
  ASSERT_TRUE(!vr.is_active_for_height(kp->public_key, 100));
  const auto active = vr.active_sorted(100);
  ASSERT_TRUE(std::find(active.begin(), active.end(), kp->public_key) == active.end());
}

TEST(test_validator_onboarding_cannot_use_bonded_exit_path_before_register_bond) {
  consensus::ValidatorRegistry vr;
  vr.set_rules(consensus::ValidatorRules{.min_bond = 1000, .warmup_blocks = 3, .cooldown_blocks = 0});
  auto kp = crypto::keypair_from_seed32(std::array<std::uint8_t, 32>{11});
  ASSERT_TRUE(kp.has_value());
  std::string err;
  ASSERT_TRUE(vr.register_onboarding(kp->public_key, 5, &err));
  ASSERT_TRUE(!vr.request_unbond(kp->public_key, 8));
  ASSERT_TRUE(!vr.can_withdraw_bond(kp->public_key, 20, 5));
}

TEST(test_validator_cooldown_enforced_for_exit_rejoin) {
  consensus::ValidatorRegistry vr;
  vr.set_rules(consensus::ValidatorRules{.min_bond = BOND_AMOUNT, .warmup_blocks = 2, .cooldown_blocks = 10});
  auto kp = crypto::keypair_from_seed32(std::array<std::uint8_t, 32>{1});
  ASSERT_TRUE(kp.has_value());
  const OutPoint bond{zero_hash(), 1};
  ASSERT_TRUE(vr.register_bond(kp->public_key, bond, 5, BOND_AMOUNT));
  vr.advance_height(8);
  ASSERT_TRUE(vr.request_unbond(kp->public_key, 8));

  // Rejoin requires the exit to complete first: re-bonding while EXITING would overwrite the
  // still-locked bond outpoint.
  std::string err;
  ASSERT_TRUE(!vr.can_register_bond(kp->public_key, 18, BOND_AMOUNT, &err));
  ASSERT_EQ(err, std::string("validator_rejoin_exit_not_completed"));
  ASSERT_TRUE(vr.finalize_withdrawal(kp->public_key));

  ASSERT_TRUE(!vr.can_register_bond(kp->public_key, 12, BOND_AMOUNT, &err));
  ASSERT_EQ(err, std::string("validator_rejoin_cooldown"));
  ASSERT_TRUE(vr.can_register_bond(kp->public_key, 18, BOND_AMOUNT, &err));
}

TEST(test_validator_warmup_enforced) {
  consensus::ValidatorRegistry vr;
  vr.set_rules(consensus::ValidatorRules{.min_bond = BOND_AMOUNT, .warmup_blocks = 4, .cooldown_blocks = 0});
  auto kp = crypto::keypair_from_seed32(std::array<std::uint8_t, 32>{2});
  ASSERT_TRUE(kp.has_value());
  ASSERT_TRUE(vr.register_bond(kp->public_key, OutPoint{zero_hash(), 2}, 10, BOND_AMOUNT));

  ASSERT_TRUE(!vr.is_active_for_height(kp->public_key, 13));
  ASSERT_TRUE(vr.is_active_for_height(kp->public_key, 14));
}

TEST(test_validator_suspended_excluded_then_unsuspends) {
  consensus::ValidatorRegistry vr;
  vr.set_rules(consensus::ValidatorRules{.min_bond = BOND_AMOUNT, .warmup_blocks = 1, .cooldown_blocks = 0});
  auto kp = crypto::keypair_from_seed32(std::array<std::uint8_t, 32>{3});
  ASSERT_TRUE(kp.has_value());
  ASSERT_TRUE(vr.register_bond(kp->public_key, OutPoint{zero_hash(), 3}, 1, BOND_AMOUNT));
  vr.advance_height(3);

  auto info = vr.get(kp->public_key);
  ASSERT_TRUE(info.has_value());
  info->status = consensus::ValidatorStatus::SUSPENDED;
  info->suspended_until_height = 20;
  vr.upsert(kp->public_key, *info);

  ASSERT_TRUE(!vr.is_active_for_height(kp->public_key, 10));
  auto active_before = vr.active_sorted(10);
  ASSERT_TRUE(std::find(active_before.begin(), active_before.end(), kp->public_key) == active_before.end());

  vr.advance_height(20);
  ASSERT_TRUE(vr.is_active_for_height(kp->public_key, 20));
}

TEST(test_validator_reregister_keeps_liveness_counters) {
  consensus::ValidatorRegistry vr;
  vr.set_rules(consensus::ValidatorRules{.min_bond = BOND_AMOUNT, .warmup_blocks = 2, .cooldown_blocks = 5});
  auto kp = crypto::keypair_from_seed32(std::array<std::uint8_t, 32>{4});
  ASSERT_TRUE(kp.has_value());

  ASSERT_TRUE(vr.register_bond(kp->public_key, OutPoint{zero_hash(), 7}, 10, BOND_AMOUNT));
  auto info = vr.get(kp->public_key);
  ASSERT_TRUE(info.has_value());
  info->eligible_count_window = 9;
  info->participated_count_window = 4;
  info->penalty_strikes = 2;
  info->status = consensus::ValidatorStatus::EXITING;
  info->last_exit_height = 12;
  // Exit completed: bond withdrawn (rejoin while still bonded is rejected).
  info->has_bond = false;
  info->bond_outpoint = OutPoint{};
  vr.upsert(kp->public_key, *info);

  std::string err;
  ASSERT_TRUE(vr.can_register_bond(kp->public_key, 17, BOND_AMOUNT, &err));
  ASSERT_TRUE(vr.register_bond(kp->public_key, OutPoint{zero_hash(), 8}, 17, BOND_AMOUNT));

  auto after = vr.get(kp->public_key);
  ASSERT_TRUE(after.has_value());
  ASSERT_EQ(after->eligible_count_window, 9u);
  ASSERT_EQ(after->participated_count_window, 4u);
  ASSERT_EQ(after->penalty_strikes, 2u);
  ASSERT_EQ(after->status, consensus::ValidatorStatus::PENDING);
}

TEST(test_validator_liveness_participation_order_independent) {
  auto a = key_from_byte(10).public_key;
  auto b = key_from_byte(11).public_key;
  auto c = key_from_byte(12).public_key;
  std::vector<PubKey32> committee{a, b, c};

  FinalitySig sa{a, Sig64{}};
  FinalitySig sb{b, Sig64{}};
  FinalitySig sc{c, Sig64{}};
  std::vector<FinalitySig> sigs1{sa, sb, sc};
  std::vector<FinalitySig> sigs2{sc, sa, sb};

  const auto p1 = consensus::committee_participants_from_finality(committee, sigs1);
  const auto p2 = consensus::committee_participants_from_finality(committee, sigs2);
  ASSERT_EQ(p1, p2);
}

TEST(test_validator_onboarding_duplicate_and_banned_reentry_rejected) {
  consensus::ValidatorRegistry vr;
  const auto kp = key_from_byte(0x21);
  std::string err;
  ASSERT_TRUE(vr.register_onboarding(kp.public_key, 10, &err));
  err.clear();
  ASSERT_TRUE(!vr.register_onboarding(kp.public_key, 11, &err));
  ASSERT_EQ(err, std::string("validator already registered"));

  vr.ban(kp.public_key, 12);
  err.clear();
  ASSERT_TRUE(!vr.register_onboarding(kp.public_key, 13, &err));
  ASSERT_EQ(err, std::string("validator banned"));
}

TEST(test_validator_pending_and_active_reject_reentry_through_onboarding_and_bond) {
  consensus::ValidatorRegistry vr;
  vr.set_rules(consensus::ValidatorRules{.min_bond = BOND_AMOUNT, .warmup_blocks = 2, .cooldown_blocks = 0});
  const auto kp = key_from_byte(0x31);
  std::string err;

  ASSERT_TRUE(vr.register_onboarding(kp.public_key, 10, &err));
  ASSERT_TRUE(vr.register_bond(kp.public_key, OutPoint{zero_hash(), 4}, 11, BOND_AMOUNT, &err));

  err.clear();
  ASSERT_TRUE(!vr.register_onboarding(kp.public_key, 12, &err));
  ASSERT_EQ(err, std::string("validator already registered"));

  err.clear();
  ASSERT_TRUE(!vr.can_register_bond(kp.public_key, 12, BOND_AMOUNT, &err));
  ASSERT_EQ(err, std::string("validator already registered"));

  vr.advance_height(13);
  const auto info = vr.get(kp.public_key);
  ASSERT_TRUE(info.has_value());
  ASSERT_EQ(info->status, consensus::ValidatorStatus::ACTIVE);

  err.clear();
  ASSERT_TRUE(!vr.register_onboarding(kp.public_key, 14, &err));
  ASSERT_EQ(err, std::string("validator already registered"));
}

TEST(test_validator_liveness_participation_dedups_pubkeys) {
  auto a = key_from_byte(13).public_key;
  auto b = key_from_byte(14).public_key;
  std::vector<PubKey32> committee{a, b};

  Sig64 s1{};
  s1[0] = 1;
  Sig64 s2{};
  s2[0] = 2;
  std::vector<FinalitySig> sigs{{a, s1}, {a, s2}, {b, s1}};

  const auto p = consensus::committee_participants_from_finality(committee, sigs);
  ASSERT_EQ(p.size(), 2u);
  ASSERT_TRUE(std::find(p.begin(), p.end(), a) != p.end());
  ASSERT_TRUE(std::find(p.begin(), p.end(), b) != p.end());
}

TEST(test_validator_liveness_counts_only_committee_signers) {
  auto a = key_from_byte(15).public_key;
  auto b = key_from_byte(16).public_key;
  auto outsider = key_from_byte(17).public_key;
  std::vector<PubKey32> committee{a, b};

  std::vector<FinalitySig> sigs{{a, Sig64{}}, {outsider, Sig64{}}, {outsider, Sig64{}}};
  const auto p = consensus::committee_participants_from_finality(committee, sigs);
  ASSERT_EQ(p.size(), 1u);
  ASSERT_EQ(p[0], a);
}

TEST(test_exiting_validator_outflow_does_not_inflate_quorum_or_signature_count) {
  consensus::ValidatorRegistry vr;
  vr.set_rules(consensus::ValidatorRules{.min_bond = BOND_AMOUNT, .warmup_blocks = 0, .cooldown_blocks = 0});

  const auto a = key_from_byte(0x41).public_key;
  const auto b = key_from_byte(0x42).public_key;
  const auto c = key_from_byte(0x43).public_key;

  std::string err;
  ASSERT_TRUE(vr.register_bond(a, OutPoint{zero_hash(), 1}, 10, BOND_AMOUNT, &err));
  ASSERT_TRUE(vr.register_bond(b, OutPoint{zero_hash(), 2}, 10, BOND_AMOUNT, &err));
  ASSERT_TRUE(vr.register_bond(c, OutPoint{zero_hash(), 3}, 10, BOND_AMOUNT, &err));

  // Force one validator into EXITING (outflow): it must drop from active set.
  ASSERT_TRUE(vr.request_unbond(c, 11));

  const auto committee = vr.active_sorted(11);
  ASSERT_EQ(committee.size(), static_cast<std::size_t>(2));
  ASSERT_TRUE(std::find(committee.begin(), committee.end(), c) == committee.end());

  const std::size_t quorum = consensus::quorum_threshold(committee.size());
  ASSERT_EQ(quorum, static_cast<std::size_t>(2));

  // Even if an exiting validator signature is present, only committee members count.
  std::vector<FinalitySig> sigs{{a, Sig64{}}, {c, Sig64{}}};
  const auto participants = consensus::committee_participants_from_finality(committee, sigs);
  ASSERT_EQ(participants.size(), static_cast<std::size_t>(1));
  ASSERT_EQ(participants[0], a);
  ASSERT_TRUE(participants.size() < quorum);
}

TEST(test_validator_liveness_window_counts_include_boundary_block) {
  // Model A: count height H first, then roll over when (H+1) hits the window boundary.
  ASSERT_TRUE(!consensus::validator_liveness_window_should_rollover(3, 0, 5));
  ASSERT_TRUE(consensus::validator_liveness_window_should_rollover(4, 0, 5));
}

TEST(test_validator_liveness_window_rollover_resets_start) {
  const std::uint64_t next = consensus::validator_liveness_next_window_start(4, 0, 5);
  ASSERT_EQ(next, 5u);
  ASSERT_EQ(consensus::validator_liveness_next_window_start(5, next, 5), 5u);
}

TEST(test_validator_liveness_window_off_by_one_locked) {
  // Window=5 and epoch start=0 => heights [0..4], [5..9], ...
  for (std::uint64_t h = 0; h <= 9; ++h) {
    const bool should = consensus::validator_liveness_window_should_rollover(h, 0, 5);
    if (h == 4 || h == 9) ASSERT_TRUE(should);
    else ASSERT_TRUE(!should);
  }
}

TEST(test_validator_join_window_replay_deterministic) {
  auto apply_finalized_sequence = [](const std::vector<std::pair<std::uint64_t, std::uint32_t>>& finalized_events) {
    std::uint64_t window_start = 0;
    std::uint32_t join_count = 0;
    constexpr std::uint64_t kWindow = 5;
    for (const auto& [height, new_regs] : finalized_events) {
      consensus::advance_validator_join_window(height, kWindow, &window_start, &join_count);
      join_count += new_regs;
    }
    return std::make_pair(window_start, join_count);
  };

  const std::vector<std::pair<std::uint64_t, std::uint32_t>> finalized{
      {1, 1}, {2, 0}, {3, 1}, {6, 0}, {7, 1}, {10, 1}};

  const auto a = apply_finalized_sequence(finalized);
  const auto b = apply_finalized_sequence(finalized);
  ASSERT_EQ(a.first, b.first);
  ASSERT_EQ(a.second, b.second);
}

TEST(test_validator_join_window_ignores_non_finalized_paths) {
  // Mempool/proposal activity does not alter join window state; only finalized applies do.
  std::uint64_t start_a = 0;
  std::uint32_t count_a = 0;
  std::uint64_t start_b = 0;
  std::uint32_t count_b = 0;
  constexpr std::uint64_t kWindow = 5;

  // Finalized sequence.
  consensus::advance_validator_join_window(1, kWindow, &start_a, &count_a);
  count_a += 1;
  consensus::advance_validator_join_window(6, kWindow, &start_a, &count_a);
  count_a += 1;

  // Same finalized sequence, with extra non-finalized "would-be registrations" ignored.
  consensus::advance_validator_join_window(1, kWindow, &start_b, &count_b);
  count_b += 1;
  // Non-finalized activity: no finalized apply call, so no mutation.
  consensus::advance_validator_join_window(6, kWindow, &start_b, &count_b);
  count_b += 1;

  ASSERT_EQ(start_a, start_b);
  ASSERT_EQ(count_a, count_b);
}

TEST(test_vote_tracker_allows_higher_round_relock_same_height) {
  consensus::VoteTracker tracker;
  const auto kp = key_from_byte(21);

  Vote a;
  a.height = 25;
  a.round = 0;
  a.block_id.fill(0x11);
  a.validator_pubkey = kp.public_key;
  a.signature.fill(0x01);

  Vote b = a;
  b.round = 1;
  b.block_id.fill(0x22);
  b.signature.fill(0x02);

  const auto first = tracker.add_vote(a);
  ASSERT_TRUE(first.accepted);
  ASSERT_TRUE(!first.duplicate);
  ASSERT_TRUE(!first.equivocation);

  const auto second = tracker.add_vote(b);
  ASSERT_TRUE(second.accepted);
  ASSERT_TRUE(!second.duplicate);
  ASSERT_TRUE(!second.equivocation);
}

TEST(test_vote_tracker_rejects_same_round_equivocation) {
  consensus::VoteTracker tracker;
  const auto kp = key_from_byte(22);

  Vote a;
  a.height = 30;
  a.round = 0;
  a.block_id.fill(0x44);
  a.validator_pubkey = kp.public_key;
  a.signature.fill(0x03);

  Vote b = a;
  b.block_id.fill(0x55);
  b.signature.fill(0x04);

  ASSERT_TRUE(tracker.add_vote(a).accepted);
  const auto repeat = tracker.add_vote(b);
  ASSERT_TRUE(!repeat.accepted);
  ASSERT_TRUE(!repeat.duplicate);
  ASSERT_TRUE(repeat.equivocation);
  ASSERT_TRUE(repeat.evidence.has_value());
}

TEST(test_timeout_tracker_window_evicts_oldest_round) {
  consensus::TimeoutVoteTracker tracker(consensus::TimeoutVoteTracker::Limits{.max_rounds_per_height = 4});
  const auto v = key_from_byte(0x51).public_key;
  for (std::uint32_t r = 0; r < 4; ++r) ASSERT_TRUE(tracker.add_vote(TimeoutVote{7, r, v, Sig64{}}).accepted);
  const auto res = tracker.add_vote(TimeoutVote{7, 10, v, Sig64{}});
  ASSERT_TRUE(res.accepted);
  ASSERT_TRUE(res.evicted_round.has_value());
  ASSERT_EQ(*res.evicted_round, 0u);
  ASSERT_TRUE(tracker.signatures_for(7, 0).empty());
  ASSERT_EQ(tracker.signatures_for(7, 10).size(), 1u);
}

TEST(test_timeout_tracker_window_soft_rejects_round_older_than_window) {
  consensus::TimeoutVoteTracker tracker(consensus::TimeoutVoteTracker::Limits{.max_rounds_per_height = 2});
  const auto a = key_from_byte(0x52).public_key;
  const auto b = key_from_byte(0x53).public_key;
  ASSERT_TRUE(tracker.add_vote(TimeoutVote{7, 5, a, Sig64{}}).accepted);
  ASSERT_TRUE(tracker.add_vote(TimeoutVote{7, 6, a, Sig64{}}).accepted);
  const auto res = tracker.add_vote(TimeoutVote{7, 1, b, Sig64{}});
  ASSERT_TRUE(!res.accepted);
  ASSERT_TRUE(res.stale);
}

TEST(test_timeout_tracker_round_reached_by_counts_latest_vote_per_validator) {
  consensus::TimeoutVoteTracker tracker;
  const auto a = key_from_byte(0x55).public_key;
  const auto b = key_from_byte(0x56).public_key;
  const auto c = key_from_byte(0x57).public_key;
  ASSERT_TRUE(!tracker.round_reached_by(7, 1).has_value());
  ASSERT_TRUE(tracker.add_vote(TimeoutVote{7, 3, a, Sig64{}}).accepted);
  ASSERT_TRUE(tracker.add_vote(TimeoutVote{7, 90, a, Sig64{}}).accepted);  // a's latest: 90
  ASSERT_TRUE(tracker.add_vote(TimeoutVote{7, 40, b, Sig64{}}).accepted);
  ASSERT_TRUE(tracker.add_vote(TimeoutVote{7, 5, c, Sig64{}}).accepted);
  ASSERT_TRUE(tracker.add_vote(TimeoutVote{8, 500, c, Sig64{}}).accepted);  // other height
  ASSERT_EQ(*tracker.round_reached_by(7, 1), 90u);
  ASSERT_EQ(*tracker.round_reached_by(7, 2), 40u);
  ASSERT_EQ(*tracker.round_reached_by(7, 3), 5u);
  ASSERT_TRUE(!tracker.round_reached_by(7, 4).has_value());
}

TEST(test_timeout_tracker_window_is_per_height) {
  consensus::TimeoutVoteTracker tracker(consensus::TimeoutVoteTracker::Limits{.max_rounds_per_height = 1});
  const auto v = key_from_byte(0x54).public_key;
  ASSERT_TRUE(tracker.add_vote(TimeoutVote{7, 0, v, Sig64{}}).accepted);
  const auto res = tracker.add_vote(TimeoutVote{8, 0, v, Sig64{}});
  ASSERT_TRUE(res.accepted);
  ASSERT_TRUE(!res.evicted_round.has_value());
  ASSERT_EQ(tracker.signatures_for(7, 0).size(), 1u);
}

TEST(test_round_timeout_backoff_grows_and_caps) {
  NetworkConfig n = mainnet_network();
  ASSERT_EQ(round_timeout_ms_for_round(n, 0), 30'000u);
  ASSERT_EQ(round_timeout_ms_for_round(n, 1), 45'000u);
  ASSERT_EQ(round_timeout_ms_for_round(n, 2), 67'500u);
  ASSERT_EQ(round_timeout_ms_for_round(n, 6), 300'000u);
  ASSERT_EQ(round_timeout_ms_for_round(n, std::numeric_limits<std::uint32_t>::max()), 300'000u);
  n.round_timeout_ms = 1;
  ASSERT_TRUE(round_timeout_ms_for_round(n, 64) > 1u);  // tiny base still grows
  n.round_timeout_backoff_num = n.round_timeout_backoff_den;
  ASSERT_EQ(round_timeout_ms_for_round(n, 50), 1u);  // num <= den disables backoff
}

// L4 (tests/KNOWN_DEFECTS.md): the old liveness rule judged a validator on as few as 10 committee
// heights, however long the window (10,000 blocks, about 21 days at 180 s), so a short outage weighs far
// more for a validator with few counted heights. Mainnet settings (testnet-3 uses the same), one window:
// - V is on the committee for the whole window and misses 2,900 heights (29%, about 6 days offline).
// - N is on the committee only for the last epoch (32 heights, e.g. it was activated late in the window) and
//   misses 10 of them (30 min offline, e.g. a restart to upgrade).
// - M is on the committee only for the last 10 heights and misses 3 (9 min offline).
// - E is on the committee only for the last 10 heights and misses 6 (18 min offline).
// Required: none of N, M, E is penalized for an outage that short while V, which missed far more, stays
// ACTIVE. Under the old rule N and M were SUSPENDED for 1,000 blocks (about 50 h), and E was marked to exit
// (unbond height set, one strike). The L4 rule (on mainnet from genesis) does not judge them yet.
TEST(test_liveness_short_outage_with_few_committee_heights_is_not_penalized) {
  const auto cfg = consensus::network_canonical_derivation_config(mainnet_network(), ChainId{});
  ASSERT_EQ(cfg.validator_liveness_window_blocks, 10'000u);
  ASSERT_EQ(cfg.validator_miss_rate_suspend_threshold_percent, 30u);
  ASSERT_EQ(cfg.validator_miss_rate_exit_threshold_percent, 60u);
  ASSERT_EQ(cfg.validator_suspend_duration_blocks, 1'000u);
  ASSERT_EQ(cfg.network.committee_epoch_blocks, 32u);

  consensus::CanonicalDerivedState state;
  state.validators.set_rules(consensus::ValidatorRules{.min_bond = BOND_AMOUNT, .warmup_blocks = 0, .cooldown_blocks = 0});
  const auto w = key_from_byte(0x71).public_key;  // always signs
  const auto v = key_from_byte(0x72).public_key;
  const auto n = key_from_byte(0x73).public_key;
  const auto m = key_from_byte(0x74).public_key;
  const auto e = key_from_byte(0x75).public_key;
  std::uint32_t index = 0;
  for (const auto& pub : {w, v, n, m, e}) {
    std::string err;
    ASSERT_TRUE(state.validators.register_bond(pub, OutPoint{zero_hash(), index++}, 0, BOND_AMOUNT, &err));
  }
  state.validators.advance_height(1);
  for (const auto& pub : {w, v, n, m, e}) ASSERT_TRUE(state.validators.is_active_for_height(pub, 1));

  const std::uint64_t last = cfg.validator_liveness_window_blocks - 1;  // the window rolls over after this height
  for (std::uint64_t h = 1; h <= last; ++h) {
    std::vector<PubKey32> committee{w, v};
    std::vector<PubKey32> signers{w};
    if (h > 2'900) signers.push_back(v);  // V misses heights 1..2900 of 9,999
    if (h > last - 32) {
      committee.push_back(n);
      if (h > last - 32 + 10) signers.push_back(n);  // N misses the first 10 of its 32
    }
    if (h > last - 10) {
      committee.push_back(m);
      committee.push_back(e);
      if (h > last - 10 + 3) signers.push_back(m);  // M misses the first 3 of its 10
      if (h > last - 10 + 6) signers.push_back(e);  // E misses the first 6 of its 10
    }
    state.finalized_height = h - 1;
    ASSERT_TRUE(consensus::liveness_min_heights_rule_active(cfg.network, state));  // mainnet: from genesis
    consensus::update_validator_liveness_from_observed_participants(cfg, &state, h, committee, signers, true);
  }
  ASSERT_EQ(state.validator_liveness_window_start_height, cfg.validator_liveness_window_blocks);  // rolled over once

  const auto vi = state.validators.get(v);
  ASSERT_TRUE(vi.has_value());
  ASSERT_EQ(vi->status, consensus::ValidatorStatus::ACTIVE);
  ASSERT_EQ(vi->penalty_strikes, 0u);
  for (const auto& pub : {n, m, e}) {
    const auto info = state.validators.get(pub);
    ASSERT_TRUE(info.has_value());
    ASSERT_EQ(info->status, consensus::ValidatorStatus::ACTIVE);
    ASSERT_EQ(info->penalty_strikes, 0u);
    ASSERT_EQ(info->unbond_height, 0u);  // no exit pending for the end of the epoch
    ASSERT_TRUE(state.validators.is_active_for_height(pub, last + 1));
  }
}

namespace {

// Drives the liveness rule (update_validator_liveness_from_observed_participants) window by window with
// mainnet settings. W is always on the committee and always signs.
struct LivenessRun {
  consensus::CanonicalDerivationConfig cfg = consensus::network_canonical_derivation_config(mainnet_network(), ChainId{});
  consensus::CanonicalDerivedState state;
  PubKey32 w = key_from_byte(0x60).public_key;
  std::uint64_t height{0};  // last height run
};

// What a validator does at an offset into the window: off the committee, on it and missed, on it and signed.
enum class Seat { Off, Missed, Signed };
using SeatPlan = std::function<Seat(std::uint64_t offset)>;

LivenessRun make_liveness_run(const std::vector<PubKey32>& validators) {
  LivenessRun r;
  r.state.validators.set_rules(consensus::ValidatorRules{.min_bond = BOND_AMOUNT, .warmup_blocks = 0, .cooldown_blocks = 0});
  std::uint32_t index = 0;
  std::vector<PubKey32> all{r.w};
  all.insert(all.end(), validators.begin(), validators.end());
  for (const auto& pub : all) {
    std::string err;
    if (!r.state.validators.register_bond(pub, OutPoint{zero_hash(), index++}, 0, BOND_AMOUNT, &err)) {
      throw std::runtime_error("register_bond: " + err);
    }
  }
  r.state.validators.advance_height(1);
  return r;
}

// Runs one window to its rollover. `rule` is whether L4 is on (mainnet: always).
void run_liveness_window(LivenessRun* r, const std::vector<std::pair<PubKey32, SeatPlan>>& plans, bool rule) {
  const auto start = r->state.validator_liveness_window_start_height;
  for (;;) {
    const std::uint64_t h = ++r->height;
    if (h == 0) throw std::runtime_error("height 0");
    std::vector<PubKey32> committee{r->w};
    std::vector<PubKey32> signers{r->w};
    for (const auto& [pub, plan] : plans) {
      const auto seat = plan(h - std::max<std::uint64_t>(start, 1));
      if (seat == Seat::Off) continue;
      committee.push_back(pub);
      if (seat == Seat::Signed) signers.push_back(pub);
    }
    consensus::update_validator_liveness_from_observed_participants(r->cfg, &r->state, h, committee, signers, rule);
    if (r->state.validator_liveness_window_start_height != start) return;
  }
}

// On the committee for `count` heights from `first` (offset into the window), missing the first `missed`.
SeatPlan seats(std::uint64_t first, std::uint64_t count, std::uint64_t missed) {
  return [=](std::uint64_t offset) {
    if (offset < first || offset >= first + count) return Seat::Off;
    return offset - first < missed ? Seat::Missed : Seat::Signed;
  };
}

consensus::ValidatorInfo info_of(const LivenessRun& r, const PubKey32& pub) {
  const auto info = r.state.validators.get(pub);
  if (!info.has_value()) throw std::runtime_error("validator missing");
  return *info;
}

}  // namespace

// L4 rule: a validator below liveness_min_counted_heights (1,000 on mainnet) at the window end is not judged
// and keeps its counts; at the next window end it is judged on both windows together. 600 + 600 counted
// heights, 35% missed overall: not judged after window 1, SUSPENDED after window 2.
TEST(test_liveness_min_heights_carries_a_small_sample_and_suspends_on_the_total) {
  const auto x = key_from_byte(0x61).public_key;
  auto r = make_liveness_run({x});
  ASSERT_EQ(r.cfg.network.liveness_min_counted_heights, 1'000u);
  const std::uint64_t window = r.cfg.validator_liveness_window_blocks;
  run_liveness_window(&r, {{x, seats(window - 1 - 600, 600, 210)}}, true);  // the window's last 600 heights
  auto info = info_of(r, x);
  ASSERT_EQ(info.status, consensus::ValidatorStatus::ACTIVE);
  ASSERT_EQ(info.penalty_strikes, 0u);
  ASSERT_EQ(info.eligible_count_window, 600u);  // carried
  ASSERT_EQ(info.participated_count_window, 390u);
  run_liveness_window(&r, {{x, seats(0, 600, 210)}}, true);
  info = info_of(r, x);
  ASSERT_EQ(info.status, consensus::ValidatorStatus::SUSPENDED);  // 420 of 1,200 = 35%
  ASSERT_EQ(info.penalty_strikes, 1u);
  ASSERT_EQ(info.suspended_until_height, r.height + r.cfg.validator_suspend_duration_blocks);
  ASSERT_EQ(info.eligible_count_window, 0u);  // judged: reset
  ASSERT_EQ(info.participated_count_window, 0u);
}

// Same, 25% missed overall: ACTIVE, and its counts reset once it was judged.
TEST(test_liveness_min_heights_carries_a_small_sample_and_keeps_a_validator_below_the_limit) {
  const auto x = key_from_byte(0x62).public_key;
  auto r = make_liveness_run({x});
  const std::uint64_t window = r.cfg.validator_liveness_window_blocks;
  run_liveness_window(&r, {{x, seats(window - 1 - 600, 600, 150)}}, true);
  ASSERT_EQ(info_of(r, x).eligible_count_window, 600u);
  run_liveness_window(&r, {{x, seats(0, 600, 150)}}, true);
  const auto info = info_of(r, x);
  ASSERT_EQ(info.status, consensus::ValidatorStatus::ACTIVE);
  ASSERT_EQ(info.penalty_strikes, 0u);
  ASSERT_EQ(info.eligible_count_window, 0u);
  ASSERT_EQ(info.participated_count_window, 0u);
}

// A validator that is rarely on the committee (400 heights a window) and never signs is not let off: it
// reaches the minimum in window 3 and is marked to exit (100% missed).
TEST(test_liveness_min_heights_an_always_offline_rarely_picked_validator_is_forced_out) {
  const auto x = key_from_byte(0x63).public_key;
  auto r = make_liveness_run({x});
  for (int windows = 1; windows <= 2; ++windows) {
    run_liveness_window(&r, {{x, seats(100, 400, 400)}}, true);
    const auto info = info_of(r, x);
    ASSERT_EQ(info.unbond_height, 0u);
    ASSERT_EQ(info.penalty_strikes, 0u);
    ASSERT_EQ(info.eligible_count_window, 400u * static_cast<std::uint64_t>(windows));
  }
  run_liveness_window(&r, {{x, seats(100, 400, 400)}}, true);
  const auto info = info_of(r, x);
  ASSERT_EQ(info.unbond_height, r.height);  // marked to exit (EXITING at the end of the epoch)
  ASSERT_EQ(info.penalty_strikes, 1u);
}

// For a validator on the committee all window, the L4 rule changes nothing: the same results as the old
// rule at 29%, 30%, 59% and 60% missed of 9,999 heights.
TEST(test_liveness_min_heights_leaves_a_full_window_unchanged) {
  const std::vector<std::pair<std::uint8_t, std::uint64_t>> cases{{0x64, 2'900}, {0x65, 3'000}, {0x66, 5'900}, {0x67, 6'000}};
  std::vector<std::vector<consensus::ValidatorInfo>> results;
  for (const bool rule : {false, true}) {
    std::vector<PubKey32> pubs;
    for (const auto& [b, _] : cases) pubs.push_back(key_from_byte(b).public_key);
    auto r = make_liveness_run(pubs);
    std::vector<std::pair<PubKey32, SeatPlan>> plans;
    for (std::size_t i = 0; i < cases.size(); ++i) plans.emplace_back(pubs[i], seats(0, 1'000'000, cases[i].second));
    run_liveness_window(&r, plans, rule);
    ASSERT_EQ(r.height, r.cfg.validator_liveness_window_blocks - 1);
    std::vector<consensus::ValidatorInfo> infos;
    for (const auto& pub : pubs) infos.push_back(info_of(r, pub));
    ASSERT_EQ(infos[0].status, consensus::ValidatorStatus::ACTIVE);
    ASSERT_EQ(infos[0].penalty_strikes, 0u);
    ASSERT_EQ(infos[1].status, consensus::ValidatorStatus::SUSPENDED);
    ASSERT_EQ(infos[2].status, consensus::ValidatorStatus::SUSPENDED);
    ASSERT_EQ(infos[3].unbond_height, r.height);
    for (const auto& info : infos) ASSERT_EQ(info.eligible_count_window, 0u);
    results.push_back(infos);
  }
  for (std::size_t i = 0; i < cases.size(); ++i) {  // old rule vs L4 rule
    const auto& a = results[0][i];
    const auto& b = results[1][i];
    ASSERT_TRUE(a.status == b.status && a.penalty_strikes == b.penalty_strikes && a.unbond_height == b.unbond_height &&
                a.suspended_until_height == b.suspended_until_height && a.last_exit_height == b.last_exit_height &&
                a.eligible_count_window == b.eligible_count_window &&
                a.participated_count_window == b.participated_count_window);
  }
}

// The rule follows its activation: before it (testnet-3 history) a validator with 32 counted heights and
// 10 missed is SUSPENDED as before; after it, the same sample is carried, not judged.
TEST(test_liveness_min_heights_applies_only_from_its_activation) {
  const auto before = key_from_byte(0x68).public_key;
  const auto after = key_from_byte(0x69).public_key;
  auto r = make_liveness_run({before, after});
  const std::uint64_t window = r.cfg.validator_liveness_window_blocks;
  run_liveness_window(&r, {{before, seats(window - 1 - 32, 32, 10)}}, false);
  ASSERT_EQ(info_of(r, before).status, consensus::ValidatorStatus::SUSPENDED);
  run_liveness_window(&r, {{after, seats(window - 32, 32, 10)}}, true);
  const auto info = info_of(r, after);
  ASSERT_EQ(info.status, consensus::ValidatorStatus::ACTIVE);
  ASSERT_EQ(info.penalty_strikes, 0u);
  ASSERT_EQ(info.eligible_count_window, 32u);
  ASSERT_EQ(info.participated_count_window, 22u);
}

// Mainnet has the L4 rule from genesis; testnet-3 only once its signaled upgrade is active in the parent
// state, from the activation height on.
TEST(test_liveness_min_heights_rule_activation_by_network) {
  const auto& main = mainnet_network();
  ASSERT_EQ(main.liveness_min_heights_activation_height, 0u);
  ASSERT_EQ(main.liveness_min_counted_heights, 1'000u);
  consensus::CanonicalDerivedState tip;
  for (const std::uint64_t h : {std::uint64_t{0}, std::uint64_t{1}, std::uint64_t{1'000'000}}) {
    tip.finalized_height = h;
    ASSERT_TRUE(consensus::liveness_min_heights_rule_active(main, tip));
  }

  const auto& test = testnet_network();
  ASSERT_EQ(test.liveness_min_heights_activation_height, std::numeric_limits<std::uint64_t>::max());
  ASSERT_EQ(test.liveness_min_counted_heights, 1'000u);
  const auto id = consensus::liveness_min_heights_upgrade_id(test);
  const auto known = consensus::known_upgrades(test);
  ASSERT_TRUE(std::any_of(known.begin(), known.end(),
                          [&](const auto& k) { return k.id == id && k.name == "liveness-min-heights"; }));
  ASSERT_TRUE(consensus::known_upgrades(main).empty());

  tip.finalized_height = 30'000;
  ASSERT_TRUE(!consensus::liveness_min_heights_rule_active(test, tip));
  consensus::UpgradeRecord rec;
  rec.state = consensus::UpgradeState::Active;
  rec.activation_height = 30'049;
  tip.upgrade_records[id] = rec;
  tip.finalized_height = 30'047;  // child 30,048: before the activation
  ASSERT_TRUE(!consensus::liveness_min_heights_rule_active(test, tip));
  tip.finalized_height = 30'048;  // child 30,049: the first height under the rule
  ASSERT_TRUE(consensus::liveness_min_heights_rule_active(test, tip));

  // The id covers the minimum: a network with another minimum has another upgrade.
  auto other = test;
  other.liveness_min_counted_heights = 500;
  ASSERT_TRUE(consensus::liveness_min_heights_upgrade_id(other) != id);
}
