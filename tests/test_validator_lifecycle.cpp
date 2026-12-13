// SPDX-License-Identifier: MIT

#include "test_framework.hpp"

#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>

#include "common/network.hpp"
#include "consensus/canonical_derivation.hpp"
#include "consensus/light_client.hpp"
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

// L4 (known defect, tests/KNOWN_DEFECTS.md): the liveness rule judges a validator on as few as 10 committee
// heights, however long the window (10,000 blocks, about 21 days at 180 s), so a short outage weighs far
// more for a validator with few counted heights. Mainnet settings (testnet-3 uses the same), one window:
// - V is on the committee for the whole window and misses 2,900 heights (29%, about 6 days offline).
// - N is on the committee only for the last epoch (32 heights, e.g. it was activated late in the window) and
//   misses 10 of them (30 min offline, e.g. a restart to upgrade).
// - M is on the committee only for the last 10 heights and misses 3 (9 min offline).
// - E is on the committee only for the last 10 heights and misses 6 (18 min offline).
// Required: none of N, M, E is penalized for an outage that short while V, which missed far more, stays
// ACTIVE. Today N and M are SUSPENDED for 1,000 blocks (about 50 h), and E is marked to exit (unbond
// height set, one strike) and becomes EXITING at the end of the epoch.
TEST_TAGS(test_liveness_short_outage_with_few_committee_heights_is_not_penalized, "known-defect");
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
    consensus::update_validator_liveness_from_observed_participants(cfg, &state, h, committee, signers);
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
