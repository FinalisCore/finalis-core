// SPDX-License-Identifier: MIT

#include "wallet/send_flow.hpp"

#include <utility>

namespace finalis::wallet {
namespace {

SendReport send_recorded(PendingSendsFile* file, const Hash32& txid, const Bytes& raw, const Broadcaster& broadcast) {
  SendReport report;
  report.attempted = true;
  const auto answers = broadcast(raw);
  std::vector<lightserver::BroadcastOutcome> outcomes;
  outcomes.reserve(answers.size());
  for (const auto& a : answers) outcomes.push_back(a.outcome);
  report.outcome = combine_broadcast_outcomes(outcomes);
  for (const auto& a : answers) {
    if (a.outcome == report.outcome) report.answer = a;
  }
  report.answer.outcome = report.outcome;
  const auto before = file->sends;
  file->sends.note_result(txid, report.outcome);
  if (std::string error; !file->save(&error)) {
    // Keep in memory what is on disk: a record that may have been sent.
    file->sends = before;
    file->sends.note_result(txid, lightserver::BroadcastOutcome::Ambiguous);
    report.error = "the result could not be saved (" + error + "); the transaction stays recorded as possibly sent";
  }
  report.pending = file->sends.find(txid) != nullptr;
  return report;
}

}  // namespace

SendReport record_and_send(PendingSendsFile* file, PendingSend send, const std::optional<Hash32>& replaces,
                           const Broadcaster& broadcast) {
  SendReport report;
  const auto txid = send.txid;
  const Bytes raw = send.raw;
  const auto before = file->sends;
  if (!file->sends.begin(std::move(send), replaces, &report.error)) return report;
  if (std::string error; !file->save(&error)) {
    file->sends = before;
    report.error = "nothing was sent: the transaction could not be saved first (" + error + ")";
    return report;
  }
  return send_recorded(file, txid, raw, broadcast);
}

SendReport resend_pending(PendingSendsFile* file, const Hash32& txid, const Broadcaster& broadcast) {
  const auto* send = file->sends.find(txid);
  if (send == nullptr) {
    SendReport report;
    report.error = "this transaction is not pending";
    return report;
  }
  const Bytes raw = send->raw;
  return send_recorded(file, txid, raw, broadcast);
}

}  // namespace finalis::wallet
