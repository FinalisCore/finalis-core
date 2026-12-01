// SPDX-License-Identifier: MIT

#pragma once

#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "wallet/pending_sends.hpp"

namespace finalis::wallet {

// Sends the bytes to one server or several, in order, and returns every answer it got.
using Broadcaster = std::function<std::vector<lightserver::BroadcastResult>(const Bytes& raw)>;

struct SendReport {
  // False: nothing was sent (not recorded, or the record could not be saved).
  bool attempted{false};
  // All answers combined: Rejected only if every server gave a verdict against it.
  lightserver::BroadcastOutcome outcome{lightserver::BroadcastOutcome::Ambiguous};
  // The answer that explains the outcome.
  lightserver::BroadcastResult answer;
  // Still recorded, so it may still be finalized.
  bool pending{false};
  std::string error;  // why nothing was sent, or why the result could not be saved
};

// Records and saves the transaction, then sends it, then saves the result. Never sends a transaction
// that is not saved. If saving the result fails, the record stays, as one that may have been sent.
SendReport record_and_send(PendingSendsFile* file, PendingSend send, const std::optional<Hash32>& replaces,
                           const Broadcaster& broadcast);

// Sends a pending transaction's saved bytes again. Nothing is rebuilt or signed.
SendReport resend_pending(PendingSendsFile* file, const Hash32& txid, const Broadcaster& broadcast);

}  // namespace finalis::wallet
