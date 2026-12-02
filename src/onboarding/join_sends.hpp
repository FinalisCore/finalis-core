// SPDX-License-Identifier: MIT

#pragma once

#include <string>
#include <utility>
#include <vector>

#include "common/network.hpp"
#include "storage/db.hpp"
#include "wallet/pending_sends.hpp"

namespace finalis::onboarding {

// A validator's joins are recorded in its key file's PendingSends (wallet/pending_sends.hpp), shared by the
// lightserver RPC, this service and the wallets. A second join that does not conflict with the first could
// be finalized too, and lock a second bond (docs/spec/TX_SUBMISSION.md).
std::string join_send_recipient(const PubKey32& validator_pubkey);
// The newest unfinished join of this validator, or nullptr.
const wallet::PendingSend* pending_join(const wallet::PendingSends& sends, const PubKey32& validator_pubkey);
// What this node's own finalized state says about the coins, at its tip.
wallet::CoinEvidenceMap node_coin_evidence(const storage::DB& db, const std::vector<wallet::PendingCoin>& coins);
wallet::PendingSend join_pending_send(const Tx& tx, const std::vector<std::pair<OutPoint, TxOut>>& prevs,
                                      const PubKey32& validator_pubkey, std::uint64_t tip_height);
// True once no later block can include this join (its admission proof of work is too old).
bool join_tx_admission_pow_expired(const NetworkConfig& network, storage::DB& db, const Bytes& tx_bytes);

}  // namespace finalis::onboarding
