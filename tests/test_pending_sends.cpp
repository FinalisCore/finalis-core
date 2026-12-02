// SPDX-License-Identifier: MIT

#include "support/test_paths.hpp"
#include "test_framework.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>

#include "consensus/frontier_execution.hpp"
#include "wallet/pending_sends.hpp"
#include "wallet/send_flow.hpp"

using namespace finalis;
using namespace finalis::wallet;
using lightserver::BroadcastOutcome;

namespace {

OutPoint coin_at(std::uint8_t tag) {
  Hash32 txid{};
  txid.fill(tag);
  return OutPoint{txid, tag};
}

PendingCoin coin(std::uint8_t tag) { return PendingCoin{coin_at(tag), Bytes{tag, 1, 2}}; }

Hash32 id(std::uint8_t tag) {
  Hash32 h{};
  h.fill(tag);
  return h;
}

// Built on tip 100 from the given coins.
PendingSend payment(std::uint8_t txid, std::vector<PendingCoin> coins) {
  PendingSend p;
  p.txid = id(txid);
  p.raw = Bytes{txid, 9, 9};
  p.inputs = std::move(coins);
  p.min_proof_height = 100;
  p.created_unix_ms = 5;
  p.recipient = "alice";
  p.amount = 1'000;
  return p;
}

PendingSend time_lock(std::uint8_t txid, std::uint64_t unlock, std::uint8_t fee_coin, std::uint8_t body_coin) {
  auto p = payment(txid, {coin(fee_coin)});
  p.body_inputs = {coin(body_coin)};
  p.unlock_height = unlock;
  return p;
}

CoinEvidenceMap spent(std::uint8_t tag, std::uint64_t height) {
  return {{coin_at(tag), CoinEvidence{UtxoProofStatus::Spent, height}}};
}

CoinEvidenceMap unspent(std::uint8_t tag, std::uint64_t height) {
  return {{coin_at(tag), CoinEvidence{UtxoProofStatus::Unspent, height}}};
}

bool unavailable(const PendingSends& s, std::uint8_t tag) { return s.unavailable().contains(coin_at(tag)); }

std::string fresh_path(const std::string& name) {
  const std::filesystem::path dir = finalis::test::unique_test_base("/tmp/finalis_pending_sends_" + name);
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  return (dir / "key.json.sends").string();
}

}  // namespace

TEST(test_pending_send_is_kept_until_a_proof_finishes_it) {
  PendingSends s;
  ASSERT_TRUE(s.begin(payment(1, {coin(10), coin(11)}), std::nullopt, nullptr));
  s.note_result(id(1), BroadcastOutcome::Ambiguous);
  ASSERT_TRUE(unavailable(s, 10) && unavailable(s, 11));
  ASSERT_TRUE(s.apply({}).empty());                  // no proof (not_found, server down): nothing changes
  ASSERT_TRUE(s.apply(unspent(10, 5'000)).empty());  // however old it is, it can still be finalized
  ASSERT_TRUE(s.find(id(1)) != nullptr);
  ASSERT_EQ(s.coins_to_prove().size(), 2u);
}

// A server behind the height where the coin was created proves it absent there. That is not "spent".
TEST(test_pending_send_ignores_proofs_from_before_it_was_made) {
  PendingSends s;
  ASSERT_TRUE(s.begin(payment(1, {coin(10)}), std::nullopt, nullptr));
  s.note_result(id(1), BroadcastOutcome::Sent);
  ASSERT_TRUE(s.apply(spent(10, 99)).empty());
  ASSERT_TRUE(s.find(id(1)) != nullptr);
  ASSERT_EQ(s.apply(spent(10, 100)).size(), 1u);
  ASSERT_TRUE(s.pending().empty());
}

// U1: after a payment is final, a server that is behind still lists its coin. A time lock sealed over it
// would be forfeited and lose its bond.
TEST(test_spent_coins_stay_unavailable_after_the_payment_is_final) {
  PendingSends s;
  ASSERT_TRUE(s.begin(payment(1, {coin(10)}), std::nullopt, nullptr));
  s.note_result(id(1), BroadcastOutcome::Sent);
  ASSERT_EQ(s.apply(spent(10, 101)).size(), 1u);
  ASSERT_TRUE(unavailable(s, 10));
  std::string error;
  ASSERT_TRUE(!s.begin(time_lock(2, 150, 20, 10), std::nullopt, &error));
  ASSERT_EQ(error, std::string("a coin is already spent"));
  const auto again = PendingSends::parse(s.serialize());
  ASSERT_TRUE(again.has_value() && unavailable(*again, 10));
}

// Another transaction took one input: this one is dead, and its other input is free again.
TEST(test_a_conflicting_spend_finishes_a_pending_send) {
  PendingSends s;
  ASSERT_TRUE(s.begin(payment(1, {coin(10), coin(11)}), std::nullopt, nullptr));
  s.note_result(id(1), BroadcastOutcome::Sent);
  auto evidence = spent(10, 120);
  evidence.merge(unspent(11, 120));
  ASSERT_EQ(s.apply(evidence).size(), 1u);
  ASSERT_TRUE(unavailable(s, 10));
  ASSERT_TRUE(!unavailable(s, 11));
}

TEST(test_only_a_replacement_may_use_a_reserved_coin_and_both_stay_recorded) {
  PendingSends s;
  std::string error;
  ASSERT_TRUE(s.begin(payment(1, {coin(10)}), std::nullopt, nullptr));
  s.note_result(id(1), BroadcastOutcome::Ambiguous);
  ASSERT_TRUE(!s.begin(payment(2, {coin(10)}), std::nullopt, &error));
  ASSERT_TRUE(error.find("reserved") != std::string::npos);
  // "Replacing" it from another coin is the double payment itself.
  ASSERT_TRUE(!s.begin(payment(2, {coin(12)}), id(1), &error));
  ASSERT_TRUE(error.find("must spend a coin") != std::string::npos);
  ASSERT_TRUE(!s.begin(payment(2, {coin(10)}), id(9), &error));
  ASSERT_TRUE(s.begin(payment(2, {coin(10)}), id(1), &error));
  ASSERT_EQ(s.pending().size(), 2u);  // either may be finalized
  // A third send's coin is not fair game for a replacement of the first.
  ASSERT_TRUE(s.begin(payment(3, {coin(13)}), std::nullopt, nullptr));
  ASSERT_TRUE(!s.begin(payment(4, {coin(10), coin(13)}), id(1), &error));
  ASSERT_EQ(s.apply(spent(10, 130)).size(), 2u);
}

// A uses coin 10. B replaces it with 10 and 12. C, replacing B with 12 alone, would stop B but not A, so
// A and C could both be finalized: a replacement must conflict with every send the older one competes with.
TEST(test_a_chain_of_replacements_cannot_stop_conflicting_with_the_first_payment) {
  PendingSends s;
  std::string error;
  ASSERT_TRUE(s.begin(payment(1, {coin(10)}), std::nullopt, nullptr));
  s.note_result(id(1), BroadcastOutcome::Ambiguous);
  ASSERT_TRUE(s.begin(payment(2, {coin(10), coin(12)}), id(1), &error));
  s.note_result(id(2), BroadcastOutcome::Ambiguous);
  ASSERT_TRUE(!s.begin(payment(3, {coin(12)}), id(2), &error));
  ASSERT_TRUE(error.find("every") != std::string::npos);
  ASSERT_TRUE(s.begin(payment(3, {coin(10)}), id(2), &error));
  // Now nothing but a coin of all three will do, whichever one is named.
  ASSERT_TRUE(!s.begin(payment(4, {coin(12)}), id(2), &error));
  ASSERT_TRUE(!s.begin(payment(4, {coin(12)}), id(1), &error));
  ASSERT_EQ(s.apply(spent(10, 140)).size(), 3u);
}

TEST(test_a_rejection_removes_a_send_only_if_no_attempt_may_have_arrived) {
  PendingSends s;
  ASSERT_TRUE(s.begin(payment(1, {coin(10)}), std::nullopt, nullptr));
  s.note_result(id(1), BroadcastOutcome::Rejected);
  ASSERT_TRUE(s.pending().empty() && !unavailable(s, 10));

  for (const auto first : {BroadcastOutcome::Ambiguous, BroadcastOutcome::Sent}) {
    PendingSends t;
    ASSERT_TRUE(t.begin(payment(1, {coin(10)}), std::nullopt, nullptr));
    t.note_result(id(1), first);
    t.note_result(id(1), BroadcastOutcome::Rejected);  // e.g. a resend to a server that is behind
    ASSERT_TRUE(t.find(id(1)) != nullptr && unavailable(t, 10));
  }
}

TEST(test_several_servers_reject_a_send_only_together) {
  const auto S = BroadcastOutcome::Sent;
  const auto R = BroadcastOutcome::Rejected;
  const auto A = BroadcastOutcome::Ambiguous;
  ASSERT_TRUE(combine_broadcast_outcomes({}) == A);
  ASSERT_TRUE(combine_broadcast_outcomes({R, R}) == R);
  ASSERT_TRUE(combine_broadcast_outcomes({A, R}) == A);  // the first server may hold it
  ASSERT_TRUE(combine_broadcast_outcomes({R, A}) == A);
  ASSERT_TRUE(combine_broadcast_outcomes({A, R, S}) == S);
}

TEST(test_same_payment_is_found_while_it_is_unfinished) {
  PendingSends s;
  ASSERT_TRUE(s.begin(payment(1, {coin(10)}), std::nullopt, nullptr));
  ASSERT_TRUE(s.same_payment("alice", 1'000) != nullptr);
  ASSERT_TRUE(s.same_payment("alice", 1'001) == nullptr);
  ASSERT_TRUE(s.same_payment("bob", 1'000) == nullptr);
  ASSERT_TRUE(s.same_payment("", 1'000) == nullptr);
  ASSERT_EQ(s.apply(spent(10, 100)).size(), 1u);
  ASSERT_TRUE(s.same_payment("alice", 1'000) == nullptr);
}

TEST(test_time_lock_never_included_is_released_only_after_its_unlock_height) {
  PendingSends s;
  ASSERT_TRUE(s.begin(time_lock(1, 150, 20, 21), std::nullopt, nullptr));
  s.note_result(id(1), BroadcastOutcome::Ambiguous);
  ASSERT_TRUE(s.apply(unspent(20, 149)).empty());  // block 150 could still include it
  // The body coin alone says nothing about the envelope.
  ASSERT_TRUE(s.apply(unspent(21, 10'000)).empty());
  ASSERT_TRUE(unavailable(s, 20) && unavailable(s, 21));
  ASSERT_EQ(s.apply(unspent(20, 150)).size(), 1u);
  ASSERT_TRUE(!unavailable(s, 20) && !unavailable(s, 21));
}

TEST(test_included_time_lock_keeps_its_body_coins_until_it_settles) {
  const std::uint64_t settled = 150 + consensus::kTimedLongGraceBlocks + 1;
  PendingSends s;
  ASSERT_TRUE(s.begin(time_lock(1, 150, 20, 21), std::nullopt, nullptr));
  s.note_result(id(1), BroadcastOutcome::Sent);
  ASSERT_TRUE(s.apply(spent(20, 110)).empty());  // included
  ASSERT_TRUE(unavailable(s, 20) && unavailable(s, 21));
  const auto reloaded = PendingSends::parse(s.serialize());  // the progress survives a restart
  ASSERT_TRUE(reloaded.has_value());
  ASSERT_EQ(reloaded->coins_to_prove().size(), 1u);

  auto opened = *reloaded;
  ASSERT_TRUE(opened.apply(unspent(21, 151)).empty());  // a long lock can open later
  ASSERT_TRUE(opened.apply(unspent(21, settled - 1)).empty());
  ASSERT_EQ(opened.apply(spent(21, 300)).size(), 1u);
  ASSERT_TRUE(unavailable(opened, 21));

  auto never_opened = *reloaded;
  ASSERT_EQ(never_opened.apply(unspent(21, settled)).size(), 1u);
  ASSERT_TRUE(!unavailable(never_opened, 21));
  ASSERT_TRUE(unavailable(never_opened, 20));
}

// The body's coin went elsewhere, but the envelope can still be included and lose its bond: its fee coin
// stays reserved, so a cancellation can still spend it first.
TEST(test_time_lock_with_a_spent_body_coin_keeps_its_fee_coin) {
  PendingSends s;
  ASSERT_TRUE(s.begin(time_lock(1, 150, 20, 21), std::nullopt, nullptr));
  s.note_result(id(1), BroadcastOutcome::Sent);
  ASSERT_TRUE(s.apply(spent(21, 120)).empty());
  ASSERT_TRUE(s.find(id(1)) != nullptr && unavailable(s, 20));
  ASSERT_EQ(s.apply(spent(20, 121)).size(), 1u);
}

// The process died between saving and the answer: the send may have gone out.
TEST(test_a_send_read_back_from_disk_counts_as_possibly_sent) {
  const auto path = fresh_path("crash");
  std::string error;
  {
    auto f = PendingSendsFile::open(path, &error);
    ASSERT_TRUE(f != nullptr);
    ASSERT_TRUE(f->sends.begin(payment(1, {coin(10)}), std::nullopt, nullptr));
    ASSERT_TRUE(f->save(&error));
  }
  auto f = PendingSendsFile::open(path, &error);
  ASSERT_TRUE(f != nullptr);
  const auto* p = f->sends.find(id(1));
  ASSERT_TRUE(p != nullptr);
  ASSERT_TRUE(p->raw == payment(1, {}).raw);  // the exact bytes a retry must send
  ASSERT_EQ(p->recipient, std::string("alice"));
  ASSERT_EQ(p->min_proof_height, 100u);
  f->sends.note_result(id(1), BroadcastOutcome::Rejected);
  ASSERT_TRUE(f->sends.find(id(1)) != nullptr);
}

TEST(test_pending_sends_file_is_locked_and_fails_closed_when_damaged) {
  const auto path = fresh_path("damage");
  std::string error;
  {
    auto f = PendingSendsFile::open(path, &error);
    ASSERT_TRUE(f != nullptr);
    ASSERT_TRUE(PendingSendsFile::open(path, &error) == nullptr);  // two sends at once could use one coin twice
    ASSERT_TRUE(error.find("another send") != std::string::npos);
    ASSERT_TRUE(f->sends.begin(payment(1, {coin(10)}), std::nullopt, nullptr));
    ASSERT_TRUE(f->save(&error));
  }
  Bytes data;
  {
    std::ifstream in(path, std::ios::binary);
    data.assign((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  }
  ASSERT_TRUE(PendingSends::parse(data).has_value());
  for (std::size_t i = 0; i < data.size(); ++i) {
    auto bad = data;
    bad[i] ^= 0x01;
    ASSERT_TRUE(!PendingSends::parse(bad).has_value());
  }
  for (std::size_t n = 0; n < data.size(); ++n) {
    ASSERT_TRUE(!PendingSends::parse(Bytes(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(n))).has_value());
  }
  // An empty file is damage (a crash during a write), not "nothing pending".
  std::ofstream(path, std::ios::binary | std::ios::trunc).close();
  error.clear();
  ASSERT_TRUE(PendingSendsFile::open(path, &error) == nullptr);
  ASSERT_TRUE(error.find("damaged") != std::string::npos);
}

// A server's coin list never holds confidential coins (recorded without a leaf), so not being listed says
// nothing about them.
TEST(test_listed_evidence_says_nothing_about_confidential_coins) {
  const PendingCoin confidential{coin_at(30), {}};
  const auto evidence = listed_evidence({coin(10), coin(11), confidential}, {coin_at(11)}, 120);
  ASSERT_EQ(evidence.size(), 2u);
  ASSERT_TRUE(evidence.at(coin_at(10)).status == UtxoProofStatus::Spent && evidence.at(coin_at(10)).height == 120);
  ASSERT_TRUE(evidence.at(coin_at(11)).status == UtxoProofStatus::Unspent);
  PendingSends s;
  ASSERT_TRUE(s.begin(payment(1, {confidential}), std::nullopt, nullptr));
  ASSERT_TRUE(s.apply(evidence).empty());
  ASSERT_TRUE(unavailable(s, 30));
}

TEST(test_pending_sends_path_is_shared_by_every_way_to_name_the_key_file) {
  const auto path = fresh_path("path");
  const auto dir = std::filesystem::path(path).parent_path();
  std::ofstream(dir / "key.json").close();
  std::filesystem::create_directories(dir / "sub");
  const auto direct = pending_sends_path((dir / "key.json").string());
  ASSERT_EQ(direct, (std::filesystem::canonical(dir) / "key.json.sends").string());
  ASSERT_EQ(pending_sends_path((dir / "sub" / ".." / "key.json").string()), direct);
  std::filesystem::create_symlink(dir / "key.json", dir / "link.json");
  ASSERT_EQ(pending_sends_path((dir / "link.json").string()), direct);
}

#ifndef _WIN32
TEST(test_pending_sends_path_expands_home_like_the_key_loaders) {
  // The RPC join and the CLI load a "~/..." key from the home folder; its record must be beside it.
  const auto dir = std::filesystem::canonical(std::filesystem::path(fresh_path("home")).parent_path());
  std::ofstream(dir / "key.json").close();
  const char* home = std::getenv("HOME");
  const std::optional<std::string> old_home = home ? std::optional<std::string>(home) : std::nullopt;
  ::setenv("HOME", dir.c_str(), 1);
  const auto from_home = pending_sends_path("~/key.json");
  if (old_home) ::setenv("HOME", old_home->c_str(), 1);
  else ::unsetenv("HOME");
  ASSERT_EQ(from_home, (dir / "key.json.sends").string());
}
#endif

namespace {

lightserver::BroadcastResult answer(BroadcastOutcome outcome, const std::string& error = {}) {
  lightserver::BroadcastResult r;
  r.outcome = outcome;
  r.error = error;
  return r;
}

std::unique_ptr<PendingSendsFile> open_or_throw(const std::string& path) {
  std::string error;
  auto f = PendingSendsFile::open(path, &error);
  if (f == nullptr) throw std::runtime_error(error);
  return f;
}

}  // namespace

// The transaction must be on disk when its bytes leave: the process may die before the answer arrives.
TEST(test_send_is_on_disk_before_its_bytes_leave) {
  const auto path = fresh_path("order");
  auto f = open_or_throw(path);
  bool saved_first = false;
  const auto r = record_and_send(f.get(), payment(1, {coin(10)}), std::nullopt, [&](const Bytes& raw) {
    std::ifstream in(path, std::ios::binary);
    const Bytes data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    const auto on_disk = PendingSends::parse(data);
    const auto* p = on_disk ? on_disk->find(id(1)) : nullptr;
    saved_first = p != nullptr && p->raw == raw && on_disk->unavailable().contains(coin_at(10));
    return std::vector{answer(BroadcastOutcome::Sent)};
  });
  ASSERT_TRUE(saved_first);
  ASSERT_TRUE(r.attempted && r.pending && r.outcome == BroadcastOutcome::Sent && r.error.empty());
}

TEST(test_send_that_cannot_be_saved_is_never_broadcast) {
  const auto path = fresh_path("nosave");
  auto f = open_or_throw(path);
  std::filesystem::create_directories(path + ".tmp");  // save() cannot write its temporary file
  bool sent = false;
  const auto r = record_and_send(f.get(), payment(1, {coin(10)}), std::nullopt, [&](const Bytes&) {
    sent = true;
    return std::vector{answer(BroadcastOutcome::Sent)};
  });
  ASSERT_TRUE(!sent && !r.attempted && !r.pending);
  ASSERT_TRUE(r.error.find("nothing was sent") != std::string::npos);
  ASSERT_TRUE(!unavailable(f->sends, 10));  // its coins are not stuck either
}

// Server 1 may have taken it and its answer was lost; server 2, behind, refuses it. Dropping it here is
// the double payment: the next one would use other coins.
TEST(test_send_unknown_then_rejected_keeps_the_transaction_and_its_coins) {
  const auto path = fresh_path("failover");
  {
    auto f = open_or_throw(path);
    const auto r = record_and_send(f.get(), payment(1, {coin(10)}), std::nullopt, [](const Bytes&) {
      return std::vector{answer(BroadcastOutcome::Ambiguous, "no answer"), answer(BroadcastOutcome::Rejected, "missing utxo")};
    });
    ASSERT_TRUE(r.attempted && r.pending);
    ASSERT_TRUE(r.outcome == BroadcastOutcome::Ambiguous);
    ASSERT_EQ(r.answer.error, std::string("no answer"));
  }
  auto f = open_or_throw(path);
  ASSERT_TRUE(f->sends.find(id(1)) != nullptr && unavailable(f->sends, 10));
}

TEST(test_send_every_server_rejected_is_dropped_and_its_coins_are_free) {
  const auto path = fresh_path("rejected");
  {
    auto f = open_or_throw(path);
    const auto r = record_and_send(f.get(), payment(1, {coin(10)}), std::nullopt, [](const Bytes&) {
      return std::vector{answer(BroadcastOutcome::Rejected, "fee too low"), answer(BroadcastOutcome::Rejected, "fee too low")};
    });
    ASSERT_TRUE(r.attempted && !r.pending && r.outcome == BroadcastOutcome::Rejected);
    ASSERT_EQ(r.answer.error, std::string("fee too low"));
  }
  auto f = open_or_throw(path);
  ASSERT_TRUE(f->sends.pending().empty() && !unavailable(f->sends, 10));
}

// The answer came, but the disk failed. Memory and disk must agree that it may have been sent.
TEST(test_send_whose_result_cannot_be_saved_stays_pending) {
  const auto path = fresh_path("result");
  {
    auto f = open_or_throw(path);
    const auto r = record_and_send(f.get(), payment(1, {coin(10)}), std::nullopt, [&](const Bytes&) {
      std::filesystem::create_directories(path + ".tmp");
      return std::vector{answer(BroadcastOutcome::Rejected, "fee too low")};
    });
    ASSERT_TRUE(r.attempted && r.pending);
    ASSERT_TRUE(r.error.find("possibly sent") != std::string::npos);
    ASSERT_TRUE(unavailable(f->sends, 10));
    std::filesystem::remove(path + ".tmp");
  }
  auto f = open_or_throw(path);
  ASSERT_TRUE(f->sends.find(id(1)) != nullptr);
}

TEST(test_resend_uses_the_saved_bytes_and_a_rejection_does_not_drop_it) {
  const auto path = fresh_path("resend");
  auto f = open_or_throw(path);
  std::vector<Bytes> sent;
  const auto send = [&](BroadcastOutcome outcome) {
    return [&sent, outcome](const Bytes& raw) {
      sent.push_back(raw);
      return std::vector{answer(outcome)};
    };
  };
  (void)record_and_send(f.get(), payment(1, {coin(10)}), std::nullopt, send(BroadcastOutcome::Ambiguous));
  const auto r = resend_pending(f.get(), id(1), send(BroadcastOutcome::Rejected));
  ASSERT_TRUE(r.attempted && r.pending);
  ASSERT_EQ(sent.size(), 2u);
  ASSERT_TRUE(sent[0] == sent[1]);
  ASSERT_TRUE(!resend_pending(f.get(), id(7), send(BroadcastOutcome::Sent)).attempted);
  ASSERT_EQ(sent.size(), 2u);
}
