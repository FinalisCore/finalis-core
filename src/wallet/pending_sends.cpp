// SPDX-License-Identifier: MIT

#include "wallet/pending_sends.hpp"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iterator>

#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <cerrno>
#endif

#include "codec/bytes.hpp"
#include "common/paths.hpp"
#include "consensus/frontier_execution.hpp"
#include "crypto/hash.hpp"

namespace finalis::wallet {
namespace {

constexpr std::uint32_t kFormat = 1;
constexpr std::uint64_t kMaxEntries = 1'000'000;

// Proven spent at a height where the coin already existed.
bool proven_spent(const CoinEvidenceMap& evidence, const PendingSend& send, const OutPoint& op) {
  const auto it = evidence.find(op);
  return it != evidence.end() && it->second.status == UtxoProofStatus::Spent &&
         it->second.height >= send.min_proof_height;
}

bool proven_unspent_from(const CoinEvidenceMap& evidence, const PendingSend& send, const OutPoint& op,
                         std::uint64_t height) {
  const auto it = evidence.find(op);
  return it != evidence.end() && it->second.status == UtxoProofStatus::Unspent &&
         it->second.height >= std::max(height, send.min_proof_height);
}

bool any_spent(const CoinEvidenceMap& evidence, const PendingSend& send, const std::vector<PendingCoin>& coins) {
  return std::any_of(coins.begin(), coins.end(),
                     [&](const PendingCoin& c) { return proven_spent(evidence, send, c.outpoint); });
}

void write_coins(codec::ByteWriter& w, const std::vector<PendingCoin>& coins) {
  w.u64le(coins.size());
  for (const auto& c : coins) {
    w.bytes_fixed(c.outpoint.txid);
    w.u32le(c.outpoint.index);
    w.varbytes(c.leaf);
  }
}

bool read_coins(codec::ByteReader& r, std::vector<PendingCoin>* out) {
  const auto n = r.u64le();
  if (!n || *n > kMaxEntries) return false;
  for (std::uint64_t i = 0; i < *n; ++i) {
    const auto txid = r.bytes_fixed<32>();
    const auto index = r.u32le();
    auto leaf = r.varbytes();
    if (!txid || !index || !leaf) return false;
    out->push_back(PendingCoin{OutPoint{*txid, *index}, std::move(*leaf)});
  }
  return true;
}

}  // namespace

CoinEvidenceMap prove_coins(LightVerifier* verifier, const std::string& rpc_url, const std::vector<PendingCoin>& coins,
                            std::string* error) {
  CoinEvidenceMap out;
  if (verifier == nullptr) return out;
  for (const auto& c : coins) {
    const auto proven = verifier->verify_utxos(rpc_url, {{c.outpoint, c.leaf}}, error);
    if (!proven.has_value() || proven->statuses.size() != 1) continue;
    if (proven->statuses.front() == UtxoProofStatus::Different) continue;
    out[c.outpoint] = CoinEvidence{proven->statuses.front(), proven->height};
  }
  return out;
}

CoinEvidenceMap listed_evidence(const std::vector<PendingCoin>& coins, const std::set<OutPoint>& listed,
                                std::uint64_t tip_height) {
  CoinEvidenceMap out;
  for (const auto& c : coins) {
    if (c.leaf.empty()) continue;  // SAFETY: confidential coins are never listed
    out[c.outpoint] =
        CoinEvidence{listed.contains(c.outpoint) ? UtxoProofStatus::Unspent : UtxoProofStatus::Spent, tip_height};
  }
  return out;
}

lightserver::BroadcastOutcome combine_broadcast_outcomes(const std::vector<lightserver::BroadcastOutcome>& attempts) {
  using lightserver::BroadcastOutcome;
  if (attempts.empty()) return BroadcastOutcome::Ambiguous;
  if (std::find(attempts.begin(), attempts.end(), BroadcastOutcome::Sent) != attempts.end()) {
    return BroadcastOutcome::Sent;
  }
  const bool all_rejected = std::all_of(attempts.begin(), attempts.end(),
                                        [](auto o) { return o == BroadcastOutcome::Rejected; });
  return all_rejected ? BroadcastOutcome::Rejected : BroadcastOutcome::Ambiguous;
}

const PendingSend* PendingSends::find(const Hash32& txid) const {
  const auto it = std::find_if(pending_.begin(), pending_.end(), [&](const auto& p) { return p.txid == txid; });
  return it == pending_.end() ? nullptr : &*it;
}

const PendingSend* PendingSends::same_payment(const std::string& recipient, std::uint64_t amount) const {
  const auto it = std::find_if(pending_.begin(), pending_.end(), [&](const auto& p) {
    return !recipient.empty() && p.recipient == recipient && p.amount == amount;
  });
  return it == pending_.end() ? nullptr : &*it;
}

std::set<OutPoint> PendingSends::unavailable() const {
  std::set<OutPoint> out = spent_;
  for (const auto& p : pending_) {
    if (!p.inputs_done) {
      for (const auto& c : p.inputs) out.insert(c.outpoint);
    }
    if (!p.body_done) {
      for (const auto& c : p.body_inputs) out.insert(c.outpoint);
    }
  }
  return out;
}

bool PendingSends::begin(PendingSend send, const std::optional<Hash32>& replaces, std::string* error) {
  const auto fail = [&](const char* why) {
    if (error) *error = why;
    return false;
  };
  if (send.raw.empty() || send.inputs.empty()) return fail("nothing to record");
  if (find(send.txid) != nullptr) return fail("this transaction is already pending");
  std::set<OutPoint> replaced;
  if (replaces.has_value()) {
    const auto* old = find(*replaces);
    if (old == nullptr) return fail("the replaced transaction is not pending");
    for (const auto& c : old->inputs) replaced.insert(c.outpoint);
    for (const auto& c : old->body_inputs) replaced.insert(c.outpoint);
  }
  const auto taken = unavailable();
  bool shares = false;
  for (const auto* coins : {&send.inputs, &send.body_inputs}) {
    for (const auto& c : *coins) {
      if (spent_.contains(c.outpoint)) return fail("a coin is already spent");
      if (replaced.contains(c.outpoint)) {
        shares = true;
      } else if (taken.contains(c.outpoint)) {
        return fail("a coin is reserved by another pending transaction");
      }
    }
  }
  if (replaces.has_value() && !shares) return fail("a replacement must spend a coin of the transaction it replaces");
  if (replaces.has_value()) {
    // SAFETY: also one of every send that competes with the replaced one. Otherwise a chain of
    // replacements ends in a payment that the first one does not conflict with, and both are finalized.
    std::set<OutPoint> used;
    for (const auto* coins : {&send.inputs, &send.body_inputs}) {
      for (const auto& c : *coins) used.insert(c.outpoint);
    }
    for (const auto& p : pending_) {
      bool competes = false;
      bool conflicts = false;
      for (const auto* coins : {&p.inputs, &p.body_inputs}) {
        for (const auto& c : *coins) {
          competes = competes || replaced.contains(c.outpoint);
          conflicts = conflicts || used.contains(c.outpoint);
        }
      }
      if (competes && !conflicts) return fail("a replacement must spend a coin of every transaction it competes with");
    }
  }
  send.inputs_done = false;
  send.body_done = send.body_inputs.empty();
  send.maybe_sent = false;
  pending_.push_back(std::move(send));
  return true;
}

void PendingSends::note_result(const Hash32& txid, lightserver::BroadcastOutcome outcome) {
  const auto it = std::find_if(pending_.begin(), pending_.end(), [&](const auto& p) { return p.txid == txid; });
  if (it == pending_.end()) return;
  if (outcome != lightserver::BroadcastOutcome::Rejected) {
    it->maybe_sent = true;
  } else if (!it->maybe_sent) {
    pending_.erase(it);
  }
}

std::vector<PendingCoin> PendingSends::coins_to_prove() const {
  std::map<OutPoint, PendingCoin> coins;
  for (const auto& p : pending_) {
    if (!p.inputs_done) {
      for (const auto& c : p.inputs) coins.emplace(c.outpoint, c);
    }
    if (!p.body_done) {
      for (const auto& c : p.body_inputs) coins.emplace(c.outpoint, c);
    }
  }
  std::vector<PendingCoin> out;
  out.reserve(coins.size());
  for (auto& [_, c] : coins) out.push_back(std::move(c));
  return out;
}

std::vector<Hash32> PendingSends::apply(const CoinEvidenceMap& evidence) {
  std::vector<Hash32> finished;
  for (auto& p : pending_) {
    for (const auto* coins : {&p.inputs, &p.body_inputs}) {
      for (const auto& c : *coins) {
        if (proven_spent(evidence, p, c.outpoint)) spent_.insert(c.outpoint);
      }
    }
    // Final, or an input is gone: this transaction cannot be included (again).
    if (!p.inputs_done && any_spent(evidence, p, p.inputs)) p.inputs_done = true;
    if (p.unlock_height != 0) {
      // The envelope's fee coin is unspent at or above the unlock height: too late to include it, so the
      // body can never run either.
      if (!p.inputs_done && proven_unspent_from(evidence, p, p.inputs.front().outpoint, p.unlock_height)) {
        p.inputs_done = true;
        p.body_done = true;
      }
      // The body ran or never can.
      if (any_spent(evidence, p, p.body_inputs)) p.body_done = true;
      // Every lock has settled by then, long ones included, and the body did not run.
      for (const auto& c : p.body_inputs) {
        if (p.inputs_done && proven_unspent_from(evidence, p, c.outpoint,
                                                 p.unlock_height + consensus::kTimedLongGraceBlocks + 1)) {
          p.body_done = true;
        }
      }
    }
    if (p.inputs_done && p.body_done) finished.push_back(p.txid);
  }
  std::erase_if(pending_, [](const auto& p) { return p.inputs_done && p.body_done; });
  return finished;
}

Bytes PendingSends::serialize() const {
  codec::ByteWriter w;
  w.u32le(kFormat);
  w.u64le(pending_.size());
  for (const auto& p : pending_) {
    w.bytes_fixed(p.txid);
    w.varbytes(p.raw);
    write_coins(w, p.inputs);
    write_coins(w, p.body_inputs);
    w.u64le(p.unlock_height);
    w.u64le(p.min_proof_height);
    w.u64le(p.created_unix_ms);
    w.varbytes(Bytes(p.recipient.begin(), p.recipient.end()));
    w.u64le(p.amount);
    w.u8(static_cast<std::uint8_t>((p.inputs_done ? 1 : 0) | (p.body_done ? 2 : 0)));
  }
  w.u64le(spent_.size());
  for (const auto& op : spent_) {
    w.bytes_fixed(op.txid);
    w.u32le(op.index);
  }
  Bytes out = w.take();
  const auto sum = crypto::sha256(out);
  out.insert(out.end(), sum.begin(), sum.end());
  return out;
}

std::optional<PendingSends> PendingSends::parse(const Bytes& data) {
  if (data.size() < 32) return std::nullopt;
  const Bytes body(data.begin(), data.end() - 32);
  const auto sum = crypto::sha256(body);
  if (!std::equal(sum.begin(), sum.end(), data.end() - 32)) return std::nullopt;
  codec::ByteReader r(body);
  const auto format = r.u32le();
  const auto n = r.u64le();
  if (!format || *format != kFormat || !n || *n > kMaxEntries) return std::nullopt;
  PendingSends out;
  for (std::uint64_t i = 0; i < *n; ++i) {
    PendingSend p;
    const auto txid = r.bytes_fixed<32>();
    auto raw = r.varbytes();
    if (!txid || !raw || !read_coins(r, &p.inputs) || !read_coins(r, &p.body_inputs)) return std::nullopt;
    const auto unlock = r.u64le();
    const auto min_proof = r.u64le();
    const auto created = r.u64le();
    const auto recipient = r.varbytes();
    const auto amount = r.u64le();
    const auto flags = r.u8();
    if (!unlock || !min_proof || !created || !recipient || !amount || !flags || p.inputs.empty()) return std::nullopt;
    p.txid = *txid;
    p.raw = std::move(*raw);
    p.unlock_height = *unlock;
    p.min_proof_height = *min_proof;
    p.created_unix_ms = *created;
    p.recipient.assign(recipient->begin(), recipient->end());
    p.amount = *amount;
    p.inputs_done = (*flags & 1) != 0;
    p.body_done = (*flags & 2) != 0;
    p.maybe_sent = true;
    out.pending_.push_back(std::move(p));
  }
  const auto spent = r.u64le();
  if (!spent || *spent > kMaxEntries) return std::nullopt;
  const std::uint64_t spent_count = *spent;
  for (std::uint64_t i = 0; i < spent_count; ++i) {
    const auto txid = r.bytes_fixed<32>();
    const auto index = r.u32le();
    if (!txid || !index) return std::nullopt;
    out.spent_.insert(OutPoint{*txid, *index});
  }
  if (!r.eof()) return std::nullopt;
  return out;
}

std::string pending_sends_path(const std::string& key_file) {
  std::error_code ec;
  const std::string expanded = expand_user_home(key_file);
  const auto path = std::filesystem::weakly_canonical(expanded, ec);
  return (ec ? std::filesystem::path(expanded) : path).string() + ".sends";
}

std::unique_ptr<PendingSendsFile> PendingSendsFile::open(const std::string& path, std::string* error) {
  const auto fail = [&](const std::string& why) {
    if (error) *error = why;
    return std::unique_ptr<PendingSendsFile>();
  };
  std::unique_ptr<PendingSendsFile> f(new PendingSendsFile());
  f->path_ = path;
  const std::string lock_path = path + ".lock";
#ifdef _WIN32
  HANDLE h = CreateFileW(std::filesystem::path(lock_path).c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) return fail("cannot lock " + lock_path + " (is another send running?)");
  f->lock_ = h;
#else
  f->lock_fd_ = ::open(lock_path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (f->lock_fd_ < 0) return fail("cannot open " + lock_path);
  if (::flock(f->lock_fd_, LOCK_EX | LOCK_NB) != 0) {
    return fail("cannot lock " + lock_path + " (is another send running?)");
  }
#endif
  std::error_code ec;
  const bool exists = std::filesystem::exists(path, ec);
  if (ec) return fail("cannot check " + path);
  if (!exists) return f;
  std::ifstream in(std::filesystem::path(path), std::ios::binary);
  if (!in) return fail("cannot read " + path);
  const Bytes data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  auto parsed = in.bad() ? std::nullopt : PendingSends::parse(data);
  if (!parsed.has_value()) {
    return fail(path + " is damaged. It lists payments that may still be finalized, so nothing is sent; restore it "
                       "from a backup");
  }
  f->sends = std::move(*parsed);
  return f;
}

PendingSendsFile::~PendingSendsFile() {
#ifdef _WIN32
  if (lock_ != nullptr) CloseHandle(static_cast<HANDLE>(lock_));
#else
  if (lock_fd_ >= 0) ::close(lock_fd_);  // releases the lock; the file stays, so no other process locks a new one
#endif
}

bool PendingSendsFile::save(std::string* error) const {
  const auto fail = [&](const std::string& why) {
    if (error) *error = why;
    return false;
  };
  const Bytes data = sends.serialize();
  const std::string tmp = path_ + ".tmp";
#ifdef _WIN32
  HANDLE h = CreateFileW(std::filesystem::path(tmp).c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                         FILE_ATTRIBUTE_NORMAL, nullptr);
  if (h == INVALID_HANDLE_VALUE) return fail("cannot write " + tmp);
  DWORD written = 0;
  const bool ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) != 0 &&
                  written == data.size() && FlushFileBuffers(h) != 0;
  CloseHandle(h);
  if (!ok) return fail("cannot write " + tmp);
  if (MoveFileExW(std::filesystem::path(tmp).c_str(), std::filesystem::path(path_).c_str(),
                  MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == 0) {
    return fail("cannot replace " + path_);
  }
#else
  const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
  if (fd < 0) return fail("cannot write " + tmp);
  std::size_t off = 0;
  while (off < data.size()) {
    const auto k = ::write(fd, data.data() + off, data.size() - off);
    if (k < 0 && errno == EINTR) continue;
    if (k <= 0) break;
    off += static_cast<std::size_t>(k);
  }
  const bool ok = off == data.size() && ::fsync(fd) == 0;
  ::close(fd);
  if (!ok) return fail("cannot write " + tmp);
  if (::rename(tmp.c_str(), path_.c_str()) != 0) return fail("cannot replace " + path_);
  // The rename itself must survive a power loss, or a sent payment could be forgotten.
  auto dir = std::filesystem::path(path_).parent_path();
  if (dir.empty()) dir = ".";
  const int dfd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (dfd < 0) return fail("cannot sync " + dir.string());
  const bool synced = ::fsync(dfd) == 0;
  ::close(dfd);
  if (!synced) return fail("cannot sync " + dir.string());
#endif
  return true;
}

}  // namespace finalis::wallet
