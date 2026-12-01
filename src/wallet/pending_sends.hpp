// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "lightserver/client.hpp"
#include "utxo/tx.hpp"
#include "wallet/light_verifier.hpp"

namespace finalis::wallet {

// Transactions that were, or may have been, sent and are not proven finished
// (docs/spec/TX_SUBMISSION.md, "What a wallet must do"). A server's not_found never finishes one.

struct PendingCoin {
  OutPoint outpoint;
  // Its UTXO-tree leaf (transparent_utxo_leaf). Empty for a confidential coin: a proof can then still show
  // it spent, but not unspent, and a coin list says nothing about it.
  Bytes leaf;
};

struct PendingSend {
  Hash32 txid{};  // a time lock: its envelope's
  Bytes raw;      // the exact signed bytes: the only thing a retry may send
  std::vector<PendingCoin> inputs;  // a time lock: its fee coin
  std::vector<PendingCoin> body_inputs;  // a time lock: the coins its sealed body spends
  std::uint64_t unlock_height{0};  // 0: not a time lock
  // Proofs below this height are ignored: the coins may not exist there yet, so "absent" is not "spent".
  // At least the height of every coin and the tip the transaction was built on.
  std::uint64_t min_proof_height{0};
  std::uint64_t created_unix_ms{0};
  std::string recipient;
  std::uint64_t amount{0};
  bool maybe_sent{false};    // some attempt had no verdict against it
  bool inputs_done{false};   // proven: `inputs` can no longer be spent by this transaction
  bool body_done{false};     // the same for `body_inputs`
};

// What validator signatures prove about one coin at one finalized height.
struct CoinEvidence {
  UtxoProofStatus status{UtxoProofStatus::Unspent};
  std::uint64_t height{0};
};
using CoinEvidenceMap = std::map<OutPoint, CoinEvidence>;

// Proves each coin against `rpc_url` in its own request, so each gets its own exact height: one
// verify_utxos call over many coins reports only the highest height of its pages, and a lock could then
// look expired on an older proof. Coins that cannot be proven, or whose contents differ, are left out,
// which keeps them reserved.
CoinEvidenceMap prove_coins(LightVerifier* verifier, const std::string& rpc_url, const std::vector<PendingCoin>& coins,
                            std::string* error);

// For networks with no genesis to verify against, where a wallet trusts its server's coin list anyway:
// what that full list says about each coin. `tip_height` must be read before the list, so the evidence
// never claims a newer height than the list has. Never use it where proofs are possible.
CoinEvidenceMap listed_evidence(const std::vector<PendingCoin>& coins, const std::set<OutPoint>& listed,
                                std::uint64_t tip_height);

// The result of one send over several servers: a verdict against it only if every attempt had one.
lightserver::BroadcastOutcome combine_broadcast_outcomes(const std::vector<lightserver::BroadcastOutcome>& attempts);

class PendingSends {
 public:
  const std::vector<PendingSend>& pending() const { return pending_; }
  const PendingSend* find(const Hash32& txid) const;
  // An unfinished send of the same amount to the same recipient: sending again may pay twice.
  const PendingSend* same_payment(const std::string& recipient, std::uint64_t amount) const;

  // Coins a new transaction must not use: reserved ones, and spent ones a server that is behind may
  // still list.
  std::set<OutPoint> unavailable() const;

  // Records a transaction; save it before the first broadcast. Refused if it uses a spent coin, or a
  // reserved one unless it `replaces` that send (a cancellation: the older send stays recorded, since
  // either can still be finalized).
  bool begin(PendingSend send, const std::optional<Hash32>& replaces, std::string* error);

  // The combined result of sending this transaction once. A verdict against it removes it only if no
  // earlier attempt may have been received.
  void note_result(const Hash32& txid, lightserver::BroadcastOutcome outcome);

  // Coins to prove, with their leaves.
  std::vector<PendingCoin> coins_to_prove() const;
  // Applies proofs and drops what is proven finished. Returns the txids dropped.
  std::vector<Hash32> apply(const CoinEvidenceMap& evidence);

  Bytes serialize() const;
  // nullopt: damaged or unknown. Callers must then refuse to send, not start empty. Every record read
  // back counts as possibly sent: the process may have died during its broadcast.
  static std::optional<PendingSends> parse(const Bytes& data);

 private:
  std::vector<PendingSend> pending_;
  std::set<OutPoint> spent_;
};

// The record that goes with a key file. Every path and link to that file gives the same one.
std::string pending_sends_path(const std::string& key_file);

// PendingSends in a file, locked against other processes for this object's lifetime.
class PendingSendsFile {
 public:
  // nullptr with *error if the file is damaged, unreadable or in use.
  static std::unique_ptr<PendingSendsFile> open(const std::string& path, std::string* error);
  ~PendingSendsFile();
  PendingSendsFile(const PendingSendsFile&) = delete;
  PendingSendsFile& operator=(const PendingSendsFile&) = delete;

  PendingSends sends;
  // Durable (synced) before it returns true.
  bool save(std::string* error) const;

 private:
  PendingSendsFile() = default;
  std::string path_;
#ifdef _WIN32
  void* lock_{nullptr};
#else
  int lock_fd_{-1};
#endif
};

}  // namespace finalis::wallet
