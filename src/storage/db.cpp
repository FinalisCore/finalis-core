// SPDX-License-Identifier: MIT

#include "storage/db.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <thread>

#include "codec/bytes.hpp"
#include "common/paths.hpp"
#include "crypto/hash.hpp"

#ifdef SC_HAS_ROCKSDB
#include <rocksdb/cache.h>
#include <rocksdb/convenience.h>
#include <rocksdb/db.h>
#include <rocksdb/env.h>
#include <rocksdb/rate_limiter.h>
#include <rocksdb/table.h>
#include <rocksdb/write_batch.h>
#include <rocksdb/write_buffer_manager.h>
#endif

namespace finalis::storage {

namespace {

std::uint64_t env_u64_or_default(const char* key, std::uint64_t def, std::uint64_t min_v, std::uint64_t max_v) {
  const char* raw = std::getenv(key);
  if (!raw || *raw == '\0') return def;
  try {
    std::uint64_t v = static_cast<std::uint64_t>(std::stoull(raw));
    if (v < min_v) v = min_v;
    if (v > max_v) v = max_v;
    return v;
  } catch (...) {
    return def;
  }
}

#ifdef SC_HAS_ROCKSDB
// RocksDB 11 dropped the DB** overloads of Open/OpenForReadOnly; older releases (Ubuntu 22.04/24.04)
// have only those. Use the unique_ptr overload where it exists. Templated so the requires-check is a
// substitution test rather than a hard error.
template <typename DBT>
rocksdb::Status open_rocksdb_impl(bool read_only, const rocksdb::Options& options, const std::string& path,
                                  std::unique_ptr<DBT>* out) {
  if constexpr (requires { DBT::Open(options, path, out); }) {
    return read_only ? DBT::OpenForReadOnly(options, path, out) : DBT::Open(options, path, out);
  } else {
    DBT* raw = nullptr;
    auto status = read_only ? DBT::OpenForReadOnly(options, path, &raw) : DBT::Open(options, path, &raw);
    if (status.ok()) out->reset(raw);
    return status;
  }
}

template <typename DBT>
rocksdb::Status open_rocksdb_secondary(const rocksdb::Options& options, const std::string& path,
                                       const std::string& secondary_path, std::unique_ptr<DBT>* out) {
  if constexpr (requires { DBT::OpenAsSecondary(options, path, secondary_path, out); }) {
    return DBT::OpenAsSecondary(options, path, secondary_path, out);
  } else {
    DBT* raw = nullptr;
    auto status = DBT::OpenAsSecondary(options, path, secondary_path, &raw);
    if (status.ok()) out->reset(raw);
    return status;
  }
}

rocksdb::Status open_rocksdb_rw(const rocksdb::Options& options, const std::string& path,
                                std::unique_ptr<rocksdb::DB>* out) {
  return open_rocksdb_impl(/*read_only=*/false, options, path, out);
}

// A read-only open shares the directory of the node that owns the DB. Without its own logger RocksDB
// renames that node's info LOG to LOG.old.* and starts a new one on every open.
class DiscardingRocksLogger final : public rocksdb::Logger {
 public:
  using rocksdb::Logger::Logv;
  void Logv(const char*, va_list) override {}
};

rocksdb::Status open_rocksdb_ro(const rocksdb::Options& options, const std::string& path,
                                std::unique_ptr<rocksdb::DB>* out) {
  return open_rocksdb_impl(/*read_only=*/true, options, path, out);
}

// Shared literal constants for the two places (build_rocksdb_options() and
// set_bootstrap_ingest_mode's reset_baseline()) that configure the L0 soft-throttle
// trigger points, so they can't drift apart the way the old hardcoded reset_baseline()
// literals did.
constexpr int kRocksDbLevel0SlowdownWritesTrigger = 12;
constexpr int kRocksDbLevel0StopWritesTrigger = 24;

// Shared by build_rocksdb_options() (normal open()/open_readonly() path) and
// set_bootstrap_ingest_mode's reset_baseline() (what "normal runtime" reverts to
// after a bootstrap-ingest burst ends). Computed once from the same inputs in both
// places so the two paths can never disagree -- nothing resets max_background_jobs
// back to a stale hardcoded value.
std::uint64_t rocksdb_target_parallelism() {
  const auto hw_threads = std::max<unsigned>(4u, std::thread::hardware_concurrency());
  return env_u64_or_default("FINALIS_DB_PARALLELISM", hw_threads, 4, 64);
}

// Same sharing rationale as rocksdb_target_parallelism(): build_rocksdb_options() and
// reset_baseline() must derive the memtable budget from the same source, or "normal
// runtime" after an ingest-mode cycle silently diverges from what open() established.
//
// Default 64 MB (16 MB write buffers, flush at ~32 MB). At the tip a node writes only a few
// MB per hour, so a large budget saves almost no disk work but holds the memtables (twice:
// the lightserver secondary replays the WAL into its own) for a day before the first flush.
// 256 MB pushed 1 GB hosts into thrashing. Raise it with the env var for bulk workloads.
std::uint64_t rocksdb_target_memtable_budget_mb() {
  return env_u64_or_default("FINALIS_DB_MEMTABLE_BUDGET_MB", 64, 64, 4096);
}

struct LevelStyleCfTuning {
  std::uint64_t write_buffer_size;
  std::uint64_t max_write_buffer_number;
  std::uint64_t min_write_buffer_number_to_merge;
  std::uint64_t level0_file_num_compaction_trigger;
  std::uint64_t target_file_size_base;
  std::uint64_t max_bytes_for_level_base;
};

// Mirrors the exact arithmetic rocksdb::ColumnFamilyOptions::OptimizeLevelStyleCompaction
// applies internally for a given memtable budget (write_buffer_size = budget/4,
// target_file_size_base = budget/8, max_bytes_for_level_base = budget,
// min_write_buffer_number_to_merge = 2, max_write_buffer_number = 6,
// level0_file_num_compaction_trigger = 2 -- see rocksdb/options.cc in librocksdb-dev).
// build_rocksdb_options() calls the native OptimizeLevelStyleCompaction() helper directly
// at DB-open time, which has access to the real Options-builder API. reset_baseline() only
// has RocksDB's string-keyed SetOptions() available on an already-open DB -- there's no
// "call OptimizeLevelStyleCompaction dynamically" entry point -- so it replicates the same
// formula here from the same memtable_budget_mb rather than hardcoding independent literals
// that would silently drift out of sync with what open() established.
LevelStyleCfTuning level_style_cf_tuning_for_budget(std::uint64_t memtable_budget_bytes) {
  LevelStyleCfTuning t;
  t.write_buffer_size = memtable_budget_bytes / 4;
  t.max_write_buffer_number = 6;
  t.min_write_buffer_number_to_merge = 2;
  t.level0_file_num_compaction_trigger = 2;
  t.target_file_size_base = memtable_budget_bytes / 8;
  t.max_bytes_for_level_base = memtable_budget_bytes;
  return t;
}

// Centralizes RocksDB tuning for both the read-write and read-only open paths, so
// compaction has enough background parallelism to keep up with sustained per-block
// write_batch() bursts, and if it ever does fall behind, degrades via a bounded
// delayed_write_rate instead of an unbounded slowdown escalating to a hard stop.
// See the db.cpp/db.hpp blueprint discussion for the write-stall mechanism this
// addresses: with only 2 background jobs and RocksDB's default
// level0_stop_writes_trigger, sustained block-finalization writes could make L0
// climb toward a hard write stop inside rocksdb::DB::Write() -- which DB::write_batch
// and DB::put call while mu_ is held in the node's finalization path.
rocksdb::Options build_rocksdb_options() {
  rocksdb::Options options;
  options.create_if_missing = true;

  // 1. Parallelism: split into Env::Priority::HIGH (flush) / LOW (compaction)
  // thread pools under the hood, scoped to this DB's Options rather than
  // reaching into the process-wide shared Env directly.
  const auto parallelism = rocksdb_target_parallelism();
  options.IncreaseParallelism(static_cast<int>(parallelism));
  options.max_background_jobs = static_cast<int>(parallelism);

  // 2. Coherent level-compaction tuning bundle, sized to a target memtable budget,
  // instead of ad hoc individual knobs that can drift out of a sane combination.
  const auto memtable_budget_mb = rocksdb_target_memtable_budget_mb();
  options.OptimizeLevelStyleCompaction(memtable_budget_mb * 1024ULL * 1024ULL);

  // 2b. Compress every level. The bundle above leaves levels 0 and 1 uncompressed, and at this level
  // base that is most of a young chain. A fast codec everywhere, the dense one at the bottom where data
  // settles. Only codecs this RocksDB build links: asking for a missing one makes Open fail.
  {
    const auto supported = rocksdb::GetSupportedCompressions();
    const auto has = [&](rocksdb::CompressionType t) {
      return std::find(supported.begin(), supported.end(), t) != supported.end();
    };
    const rocksdb::CompressionType fast = has(rocksdb::kLZ4Compression)      ? rocksdb::kLZ4Compression
                                          : has(rocksdb::kSnappyCompression) ? rocksdb::kSnappyCompression
                                                                             : rocksdb::kNoCompression;
    options.compression = fast;
    options.compression_per_level.assign(static_cast<std::size_t>(options.num_levels), fast);
    options.bottommost_compression = has(rocksdb::kZSTD) ? rocksdb::kZSTD : fast;
  }

  // 3. Explicit, bounded soft-throttle: slowdown triggers well before stop, and
  // delayed_write_rate is set so "slow" means a known rate, not an unbounded stall.
  options.level0_slowdown_writes_trigger = kRocksDbLevel0SlowdownWritesTrigger;
  options.level0_stop_writes_trigger = kRocksDbLevel0StopWritesTrigger;
  options.delayed_write_rate = static_cast<std::uint64_t>(
      env_u64_or_default("FINALIS_DB_DELAYED_WRITE_RATE_BYTES_S", 32ULL * 1024 * 1024, 1024 * 1024,
                          512ULL * 1024 * 1024));

  // 4. Cap background compaction+flush I/O so it can't fully saturate disk
  // bandwidth and starve the foreground WAL write that DB::write_batch/DB::put
  // depend on. Defaults are a starting point, not a measured value -- see the
  // blueprint discussion on why these deserve a real benchmark pass.
  const auto rate_limit_bytes_s = env_u64_or_default("FINALIS_DB_RATE_LIMITER_BYTES_S", 64ULL * 1024 * 1024,
                                                      8ULL * 1024 * 1024, 1024ULL * 1024 * 1024);
  options.rate_limiter.reset(rocksdb::NewGenericRateLimiter(static_cast<std::int64_t>(rate_limit_bytes_s)));

  // 5. Explicit total memtable memory cap, rather than relying only on
  // write_buffer_size * max_write_buffer_number.
  options.write_buffer_manager =
      std::make_shared<rocksdb::WriteBufferManager>(memtable_budget_mb * 1024ULL * 1024ULL);

  // 6. Minor: smaller SST metadata on the bottommost level (less to write during
  // its compactions) at the cost of slightly worse negative-lookup performance there.
  options.optimize_filters_for_hits = true;

  // 7. Bound RocksDB's own text info log. Each open rotates LOG to LOG.old.*, and RocksDB keeps up to
  // 1000 of them by default, so every restart left one behind for good.
  options.keep_log_file_num = kRocksDbKeepInfoLogFiles;
  options.max_log_file_size = kRocksDbMaxInfoLogFileBytes;

  return options;
}
#endif

Bytes serialize_tip(const TipState& tip) {
  codec::ByteWriter w;
  w.u64le(tip.height);
  w.bytes_fixed(tip.hash);
  return w.take();
}

std::optional<TipState> parse_tip(const Bytes& b) {
  TipState t;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto h = r.u64le();
        auto hash = r.bytes_fixed<32>();
        if (!h || !hash) return false;
        t.height = *h;
        t.hash = *hash;
        return true;
      })) {
    return std::nullopt;
  }
  return t;
}

Bytes serialize_outpoint(const OutPoint& op) {
  codec::ByteWriter w;
  w.bytes_fixed(op.txid);
  w.u32le(op.index);
  return w.take();
}

std::optional<OutPoint> parse_outpoint(const Bytes& b) {
  OutPoint op;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto tx = r.bytes_fixed<32>();
        auto idx = r.u32le();
        if (!tx || !idx) return false;
        op.txid = *tx;
        op.index = *idx;
        return true;
      })) {
    return std::nullopt;
  }
  return op;
}

Bytes serialize_txout(const TxOut& out) {
  codec::ByteWriter w;
  w.u64le(out.value);
  w.varbytes(out.script_pubkey);
  return w.take();
}

std::optional<TxOut> parse_txout(const Bytes& b) {
  TxOut out;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto v = r.u64le();
        auto s = r.varbytes();
        if (!v || !s) return false;
        out.value = *v;
        out.script_pubkey = *s;
        return true;
      })) {
    return std::nullopt;
  }
  return out;
}

Bytes serialize_validator(const consensus::ValidatorInfo& info) {
  codec::ByteWriter w;
  w.u8(static_cast<std::uint8_t>(info.status));
  w.u64le(info.joined_height);
  w.bytes_fixed(info.operator_id);
  w.u8(info.has_bond ? 1 : 0);
  w.bytes_fixed(info.bond_outpoint.txid);
  w.u32le(info.bond_outpoint.index);
  w.u64le(info.unbond_height);
  w.u64le(info.eligible_count_window);
  w.u64le(info.participated_count_window);
  w.u64le(info.liveness_window_start);
  w.u64le(info.suspended_until_height);
  w.u64le(info.last_join_height);
  w.u64le(info.last_exit_height);
  w.u32le(info.penalty_strikes);
  w.u64le(info.bonded_amount);
  w.bytes_fixed(info.bls_pubkey);
  return w.take();
}

std::optional<consensus::ValidatorInfo> parse_validator(const Bytes& b) {
  consensus::ValidatorInfo info;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto st = r.u8();
        auto h = r.u64le();
        if (!st || !h) return false;
        info.status = static_cast<consensus::ValidatorStatus>(*st);
        info.joined_height = *h;
        if (r.eof()) {
          // Older validator records omitted bond metadata; keep the default bonded state.
          info.bonded_amount = BOND_AMOUNT;
          info.has_bond = true;
          info.unbond_height = 0;
          return true;
        }
        // 137 / 185: the current layouts with operator_id, without / with the BLS key.
        if (r.remaining() == 137 || r.remaining() == 137 + crypto::kBlsPublicKeyBytes) {
          auto operator_id = r.bytes_fixed<32>();
          if (!operator_id) return false;
          info.operator_id = *operator_id;
        }
        auto has_bond = r.u8();
        auto txid = r.bytes_fixed<32>();
        auto idx = r.u32le();
        auto unbond = r.u64le();
        if (!has_bond || !txid || !idx || !unbond) return false;
        info.has_bond = (*has_bond != 0);
        info.bond_outpoint = OutPoint{*txid, *idx};
        info.unbond_height = *unbond;
        if (r.eof()) return true;
        auto eligible = r.u64le();
        auto participated = r.u64le();
        auto lstart = r.u64le();
        auto suspended = r.u64le();
        auto last_join = r.u64le();
        auto last_exit = r.u64le();
        auto strikes = r.u32le();
        if (!eligible || !participated || !lstart || !suspended || !last_join || !last_exit || !strikes) return false;
        info.eligible_count_window = *eligible;
        info.participated_count_window = *participated;
        info.liveness_window_start = *lstart;
        info.suspended_until_height = *suspended;
        info.last_join_height = *last_join;
        info.last_exit_height = *last_exit;
        info.penalty_strikes = *strikes;
        if (!r.eof()) {
          auto bonded = r.u64le();
          if (!bonded) return false;
          info.bonded_amount = *bonded;
          if (!r.eof()) {
            auto bls = r.bytes_fixed<crypto::kBlsPublicKeyBytes>();
            if (!bls || !r.eof()) return false;
            info.bls_pubkey = *bls;
          }
        } else {
          info.bonded_amount = BOND_AMOUNT;
        }
        return true;
      })) {
    return std::nullopt;
  }
  return info;
}

Bytes serialize_validator_join_request(const ValidatorJoinRequest& req) {
  codec::ByteWriter w;
  w.bytes_fixed(req.request_txid);
  w.bytes_fixed(req.validator_pubkey);
  w.bytes_fixed(req.payout_pubkey);
  w.bytes_fixed(req.bond_outpoint.txid);
  w.u32le(req.bond_outpoint.index);
  w.u64le(req.bond_amount);
  w.u64le(req.requested_height);
  w.u64le(req.approved_height);
  w.u8(static_cast<std::uint8_t>(req.status));
  w.bytes_fixed(req.bls_pubkey);
  return w.take();
}

std::optional<ValidatorJoinRequest> parse_validator_join_request(const Bytes& b) {
  ValidatorJoinRequest req;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto request_txid = r.bytes_fixed<32>();
        auto validator_pub = r.bytes_fixed<32>();
        auto payout_pub = r.bytes_fixed<32>();
        auto bond_txid = r.bytes_fixed<32>();
        auto bond_index = r.u32le();
        auto bond_amount = r.u64le();
        auto requested_height = r.u64le();
        auto approved_height = r.u64le();
        auto status = r.u8();
        if (!request_txid || !validator_pub || !payout_pub || !bond_txid || !bond_index || !bond_amount ||
            !requested_height || !approved_height || !status) {
          return false;
        }
        req.request_txid = *request_txid;
        req.validator_pubkey = *validator_pub;
        req.payout_pubkey = *payout_pub;
        req.bond_outpoint = OutPoint{*bond_txid, *bond_index};
        req.bond_amount = *bond_amount;
        req.requested_height = *requested_height;
        req.approved_height = *approved_height;
        req.status = static_cast<ValidatorJoinRequestStatus>(*status);
        if (!r.eof()) {
          auto bls = r.bytes_fixed<crypto::kBlsPublicKeyBytes>();
          if (!bls || !r.eof()) return false;
          req.bls_pubkey = *bls;
        }
        return true;
      })) {
    return std::nullopt;
  }
  return req;
}

Bytes serialize_slashing_record(const SlashingRecord& rec) {
  codec::ByteWriter w;
  w.bytes_fixed(rec.record_id);
  w.u8(static_cast<std::uint8_t>(rec.kind));
  w.bytes_fixed(rec.validator_pubkey);
  w.u64le(rec.height);
  w.u32le(rec.round);
  w.u64le(rec.observed_height);
  w.bytes_fixed(rec.object_a);
  w.bytes_fixed(rec.object_b);
  w.bytes_fixed(rec.txid);
  return w.take();
}

std::optional<SlashingRecord> parse_slashing_record(const Bytes& b) {
  SlashingRecord rec;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto rid = r.bytes_fixed<32>();
        auto kind = r.u8();
        auto pub = r.bytes_fixed<32>();
        auto height = r.u64le();
        auto round = r.u32le();
        auto observed = r.u64le();
        auto a = r.bytes_fixed<32>();
        auto c = r.bytes_fixed<32>();
        auto txid = r.bytes_fixed<32>();
        if (!rid || !kind || !pub || !height || !round || !observed || !a || !c || !txid) return false;
        rec.record_id = *rid;
        rec.kind = static_cast<SlashingRecordKind>(*kind);
        rec.validator_pubkey = *pub;
        rec.height = *height;
        rec.round = *round;
        rec.observed_height = *observed;
        rec.object_a = *a;
        rec.object_b = *c;
        rec.txid = *txid;
        return true;
      })) {
    return std::nullopt;
  }
  return rec;
}

Bytes serialize_ingress_equivocation_evidence(const IngressEquivocationEvidence& rec) {
  codec::ByteWriter w;
  w.bytes_fixed(rec.evidence_id);
  w.u64le(rec.epoch);
  w.u32le(rec.lane);
  w.u64le(rec.seq);
  w.bytes_fixed(rec.first_cert_hash);
  w.bytes_fixed(rec.second_cert_hash);
  w.bytes_fixed(rec.first_txid);
  w.bytes_fixed(rec.second_txid);
  w.bytes_fixed(rec.first_tx_hash);
  w.bytes_fixed(rec.second_tx_hash);
  return w.take();
}

std::optional<IngressEquivocationEvidence> parse_ingress_equivocation_evidence(const Bytes& b) {
  IngressEquivocationEvidence rec;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto evidence_id = r.bytes_fixed<32>();
        auto epoch = r.u64le();
        auto lane = r.u32le();
        auto seq = r.u64le();
        auto first_cert_hash = r.bytes_fixed<32>();
        auto second_cert_hash = r.bytes_fixed<32>();
        auto first_txid = r.bytes_fixed<32>();
        auto second_txid = r.bytes_fixed<32>();
        auto first_tx_hash = r.bytes_fixed<32>();
        auto second_tx_hash = r.bytes_fixed<32>();
        if (!evidence_id || !epoch || !lane || !seq || !first_cert_hash || !second_cert_hash || !first_txid ||
            !second_txid || !first_tx_hash || !second_tx_hash) {
          return false;
        }
        rec.evidence_id = *evidence_id;
        rec.epoch = *epoch;
        rec.lane = *lane;
        rec.seq = *seq;
        rec.first_cert_hash = *first_cert_hash;
        rec.second_cert_hash = *second_cert_hash;
        rec.first_txid = *first_txid;
        rec.second_txid = *second_txid;
        rec.first_tx_hash = *first_tx_hash;
        rec.second_tx_hash = *second_tx_hash;
        return true;
      })) {
    return std::nullopt;
  }
  return rec;
}

Bytes serialize_finalized_committee_checkpoint(const FinalizedCommitteeCheckpoint& checkpoint) {
  codec::ByteWriter w;
  w.u64le(checkpoint.epoch_start_height);
  w.bytes_fixed(checkpoint.epoch_seed);
  w.u8(checkpoint.ticket_difficulty_bits);
  w.varint(checkpoint.ordered_members.size());
  for (const auto& member : checkpoint.ordered_members) w.bytes_fixed(member);
  w.varint(checkpoint.ordered_ticket_hashes.size());
  for (const auto& hash : checkpoint.ordered_ticket_hashes) w.bytes_fixed(hash);
  w.varint(checkpoint.ordered_ticket_nonces.size());
  for (const auto nonce : checkpoint.ordered_ticket_nonces) w.u64le(nonce);
  w.varint(checkpoint.ordered_operator_ids.size());
  for (const auto& operator_id : checkpoint.ordered_operator_ids) w.bytes_fixed(operator_id);
  w.varint(checkpoint.ordered_base_weights.size());
  for (const auto base_weight : checkpoint.ordered_base_weights) w.u64le(base_weight);
  w.varint(checkpoint.ordered_ticket_bonus_bps.size());
  for (const auto ticket_bonus_bps : checkpoint.ordered_ticket_bonus_bps) w.u32le(ticket_bonus_bps);
  w.varint(checkpoint.ordered_final_weights.size());
  for (const auto final_weight : checkpoint.ordered_final_weights) w.u64le(final_weight);
  w.u8(static_cast<std::uint8_t>(checkpoint.derivation_mode));
  w.u8(static_cast<std::uint8_t>(checkpoint.fallback_reason));
  w.u64le(checkpoint.availability_eligible_operator_count);
  w.u64le(checkpoint.availability_min_eligible_operators);
  w.u64le(checkpoint.adaptive_target_committee_size);
  w.u64le(checkpoint.adaptive_min_eligible);
  w.u64le(checkpoint.adaptive_min_bond);
  w.u64le(checkpoint.qualified_depth);
  w.u32le(checkpoint.target_expand_streak);
  w.u32le(checkpoint.target_contract_streak);
  w.varint(checkpoint.ordered_bls_keys.size());
  for (const auto& key : checkpoint.ordered_bls_keys) w.bytes_fixed(key);
  return w.take();
}

std::optional<FinalizedCommitteeCheckpoint> parse_finalized_committee_checkpoint(const Bytes& b) {
  FinalizedCommitteeCheckpoint checkpoint;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto epoch_start = r.u64le();
        auto seed = r.bytes_fixed<32>();
        auto difficulty_bits = r.u8();
        auto count = r.varint();
        if (!epoch_start || !seed || !difficulty_bits || !count) return false;
        checkpoint.epoch_start_height = *epoch_start;
        checkpoint.epoch_seed = *seed;
        checkpoint.ticket_difficulty_bits = *difficulty_bits;
        checkpoint.ordered_members.clear();
        checkpoint.ordered_members.reserve(std::min<std::uint64_t>(*count, r.remaining()));
        for (std::uint64_t i = 0; i < *count; ++i) {
          auto member = r.bytes_fixed<32>();
          if (!member) return false;
          checkpoint.ordered_members.push_back(*member);
        }
        checkpoint.ordered_operator_ids.clear();
        checkpoint.ordered_base_weights.clear();
        checkpoint.ordered_ticket_bonus_bps.clear();
        checkpoint.ordered_final_weights.clear();
        checkpoint.ordered_ticket_hashes.clear();
        checkpoint.ordered_ticket_nonces.clear();
        if (!r.remaining()) return true;
        auto hash_count = r.varint();
        if (!hash_count) return false;
        checkpoint.ordered_ticket_hashes.reserve(std::min<std::uint64_t>(*hash_count, r.remaining()));
        for (std::uint64_t i = 0; i < *hash_count; ++i) {
          auto hash = r.bytes_fixed<32>();
          if (!hash) return false;
          checkpoint.ordered_ticket_hashes.push_back(*hash);
        }
        if (!r.remaining()) return true;
        auto nonce_count = r.varint();
        if (!nonce_count) return false;
        checkpoint.ordered_ticket_nonces.reserve(std::min<std::uint64_t>(*nonce_count, r.remaining()));
        for (std::uint64_t i = 0; i < *nonce_count; ++i) {
          auto nonce = r.u64le();
          if (!nonce) return false;
          checkpoint.ordered_ticket_nonces.push_back(*nonce);
        }
        if (!r.remaining()) return true;
        auto operator_count = r.varint();
        if (!operator_count) return false;
        checkpoint.ordered_operator_ids.reserve(std::min<std::uint64_t>(*operator_count, r.remaining()));
        for (std::uint64_t i = 0; i < *operator_count; ++i) {
          auto operator_id = r.bytes_fixed<32>();
          if (!operator_id) return false;
          checkpoint.ordered_operator_ids.push_back(*operator_id);
        }
        if (!r.remaining()) return true;
        auto base_weight_count = r.varint();
        if (!base_weight_count) return false;
        checkpoint.ordered_base_weights.reserve(std::min<std::uint64_t>(*base_weight_count, r.remaining()));
        for (std::uint64_t i = 0; i < *base_weight_count; ++i) {
          auto base_weight = r.u64le();
          if (!base_weight) return false;
          checkpoint.ordered_base_weights.push_back(*base_weight);
        }
        if (!r.remaining()) return true;
        auto ticket_bonus_count = r.varint();
        if (!ticket_bonus_count) return false;
        checkpoint.ordered_ticket_bonus_bps.reserve(std::min<std::uint64_t>(*ticket_bonus_count, r.remaining()));
        for (std::uint64_t i = 0; i < *ticket_bonus_count; ++i) {
          auto ticket_bonus = r.u32le();
          if (!ticket_bonus) return false;
          checkpoint.ordered_ticket_bonus_bps.push_back(*ticket_bonus);
        }
        if (!r.remaining()) return true;
        auto final_weight_count = r.varint();
        if (!final_weight_count) return false;
        checkpoint.ordered_final_weights.reserve(std::min<std::uint64_t>(*final_weight_count, r.remaining()));
        for (std::uint64_t i = 0; i < *final_weight_count; ++i) {
          auto final_weight = r.u64le();
          if (!final_weight) return false;
          checkpoint.ordered_final_weights.push_back(*final_weight);
        }
        if (!r.remaining()) return true;
        auto derivation_mode = r.u8();
        if (!derivation_mode) return false;
        if (*derivation_mode > static_cast<std::uint8_t>(FinalizedCommitteeDerivationMode::FALLBACK)) return false;
        checkpoint.derivation_mode = static_cast<FinalizedCommitteeDerivationMode>(*derivation_mode);
        if (!r.remaining()) return true;
        if (r.remaining() == 16) {
          auto eligible_count = r.u64le();
          auto min_eligible = r.u64le();
          if (!eligible_count || !min_eligible || !r.eof()) return false;
          checkpoint.availability_eligible_operator_count = *eligible_count;
          checkpoint.availability_min_eligible_operators = *min_eligible;
          if (checkpoint.derivation_mode == FinalizedCommitteeDerivationMode::FALLBACK &&
              checkpoint.availability_eligible_operator_count < checkpoint.availability_min_eligible_operators) {
            checkpoint.fallback_reason = FinalizedCommitteeFallbackReason::INSUFFICIENT_ELIGIBLE_OPERATORS;
          }
          return true;
        }
        auto fallback_reason = r.u8();
        auto eligible_count = r.u64le();
        auto min_eligible = r.u64le();
        if (!fallback_reason || !eligible_count || !min_eligible) return false;
        if (*fallback_reason > static_cast<std::uint8_t>(FinalizedCommitteeFallbackReason::EMERGENCY_PRIOR_COMMITTEE)) {
          return false;
        }
        checkpoint.fallback_reason = static_cast<FinalizedCommitteeFallbackReason>(*fallback_reason);
        checkpoint.availability_eligible_operator_count = *eligible_count;
        checkpoint.availability_min_eligible_operators = *min_eligible;
        if (!r.remaining()) return true;
        auto adaptive_target = r.u64le();
        auto adaptive_min_eligible = r.u64le();
        auto adaptive_min_bond = r.u64le();
        auto qualified_depth = r.u64le();
        auto expand_streak = r.u32le();
        auto contract_streak = r.u32le();
        auto bls_count = r.varint();
        if (!adaptive_target || !adaptive_min_eligible || !adaptive_min_bond || !qualified_depth || !expand_streak ||
            !contract_streak || !bls_count || *bls_count > r.remaining() / crypto::kBlsPublicKeyBytes) {
          return false;
        }
        checkpoint.ordered_bls_keys.clear();
        checkpoint.ordered_bls_keys.reserve(*bls_count);
        for (std::uint64_t i = 0; i < *bls_count; ++i) {
          auto key = r.bytes_fixed<crypto::kBlsPublicKeyBytes>();
          if (!key) return false;
          checkpoint.ordered_bls_keys.push_back(*key);
        }
        if (!r.eof()) return false;
        checkpoint.adaptive_target_committee_size = *adaptive_target;
        checkpoint.adaptive_min_eligible = *adaptive_min_eligible;
        checkpoint.adaptive_min_bond = *adaptive_min_bond;
        checkpoint.qualified_depth = *qualified_depth;
        checkpoint.target_expand_streak = *expand_streak;
        checkpoint.target_contract_streak = *contract_streak;
        return true;
      })) {
    return std::nullopt;
  }
  return checkpoint;
}

Bytes serialize_epoch_reward_settlement(const EpochRewardSettlementState& state) {
  codec::ByteWriter w;
  w.u64le(state.epoch_start_height);
  w.u64le(state.total_reward_units);
  w.u8(state.settled ? 1 : 0);
  w.varint(state.reward_score_units.size());
  for (const auto& [pub, score] : state.reward_score_units) {
    w.bytes_fixed(pub);
    w.u64le(score);
  }
  w.varint(state.expected_participation_units.size());
  for (const auto& [pub, units] : state.expected_participation_units) {
    w.bytes_fixed(pub);
    w.u64le(units);
  }
  w.varint(state.observed_participation_units.size());
  for (const auto& [pub, units] : state.observed_participation_units) {
    w.bytes_fixed(pub);
    w.u64le(units);
  }
  w.u64le(state.fee_pool_units);
  w.u64le(state.reserve_accrual_units);
  w.u64le(state.reserve_subsidy_units);
  w.varint(state.onboarding_score_units.size());
  for (const auto& [pub, score] : state.onboarding_score_units) {
    w.bytes_fixed(pub);
    w.u64le(score);
  }
  w.u64le(state.recycled_units);
  return w.take();
}

std::optional<EpochRewardSettlementState> parse_epoch_reward_settlement(const Bytes& b) {
  EpochRewardSettlementState state;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto epoch_start = r.u64le();
        auto total_reward = r.u64le();
        auto settled = r.u8();
        auto count = r.varint();
        if (!epoch_start || !total_reward || !settled || !count) return false;
        state.epoch_start_height = *epoch_start;
        state.total_reward_units = *total_reward;
        state.fee_pool_units = 0;
        state.settled = (*settled != 0);
        state.reserve_subsidy_units = 0;
        state.reserve_accrual_units = 0;
        state.reward_score_units.clear();
        for (std::uint64_t i = 0; i < *count; ++i) {
          auto pub = r.bytes_fixed<32>();
          auto score = r.u64le();
          if (!pub || !score) return false;
          state.reward_score_units[*pub] = *score;
        }
        state.expected_participation_units.clear();
        state.observed_participation_units.clear();
        state.onboarding_score_units.clear();
        if (!r.remaining()) return true;
        auto expected_count = r.varint();
        if (!expected_count) return false;
        for (std::uint64_t i = 0; i < *expected_count; ++i) {
          auto pub = r.bytes_fixed<32>();
          auto units = r.u64le();
          if (!pub || !units) return false;
          state.expected_participation_units[*pub] = *units;
        }
        if (!r.remaining()) return true;
        auto observed_count = r.varint();
        if (!observed_count) return false;
        for (std::uint64_t i = 0; i < *observed_count; ++i) {
          auto pub = r.bytes_fixed<32>();
          auto units = r.u64le();
          if (!pub || !units) return false;
          state.observed_participation_units[*pub] = *units;
        }
        if (!r.remaining()) return true;
        auto fee_pool = r.u64le();
        if (!fee_pool) return false;
        state.fee_pool_units = *fee_pool;
        if (!r.remaining()) return true;
        auto reserve_accrual = r.u64le();
        if (!reserve_accrual) return false;
        state.reserve_accrual_units = *reserve_accrual;
        if (!r.remaining()) return true;
        auto reserve_subsidy = r.u64le();
        if (!reserve_subsidy) return false;
        state.reserve_subsidy_units = *reserve_subsidy;
        if (!r.remaining()) return true;
        auto onboarding_count = r.varint();
        if (!onboarding_count) return false;
        for (std::uint64_t i = 0; i < *onboarding_count; ++i) {
          auto pub = r.bytes_fixed<32>();
          auto score = r.u64le();
          if (!pub || !score) return false;
          state.onboarding_score_units[*pub] = *score;
        }
        if (!r.remaining()) return true;
        auto recycled = r.u64le();
        if (!recycled || !r.eof()) return false;
        state.recycled_units = *recycled;
        return true;
      })) {
    return std::nullopt;
  }
  return state;
}

Bytes serialize_epoch_ticket(const consensus::EpochTicket& ticket) {
  codec::ByteWriter w;
  w.u64le(ticket.epoch);
  w.bytes_fixed(ticket.participant_pubkey);
  w.bytes_fixed(ticket.challenge_anchor);
  w.u64le(ticket.nonce);
  w.bytes_fixed(ticket.work_hash);
  w.u64le(ticket.source_height);
  w.u8(static_cast<std::uint8_t>(ticket.origin));
  return w.take();
}

std::optional<consensus::EpochTicket> parse_epoch_ticket(const Bytes& b) {
  consensus::EpochTicket ticket;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto epoch = r.u64le();
        auto pub = r.bytes_fixed<32>();
        auto anchor = r.bytes_fixed<32>();
        auto nonce = r.u64le();
        auto work = r.bytes_fixed<32>();
        auto source_height = r.u64le();
        if (!epoch || !pub || !anchor || !nonce || !work || !source_height) return false;
        ticket.epoch = *epoch;
        ticket.participant_pubkey = *pub;
        ticket.challenge_anchor = *anchor;
        ticket.nonce = *nonce;
        ticket.work_hash = *work;
        ticket.source_height = *source_height;
        if (!r.eof()) {
          auto origin = r.u8();
          if (!origin || !r.eof()) return false;
          ticket.origin = static_cast<consensus::EpochTicketOrigin>(*origin);
        } else {
          ticket.origin = consensus::EpochTicketOrigin::NETWORK;
        }
        return true;
      })) {
    return std::nullopt;
  }
  return ticket;
}

Bytes serialize_epoch_committee_snapshot(const consensus::EpochCommitteeSnapshot& snapshot) {
  codec::ByteWriter w;
  w.u64le(snapshot.epoch);
  w.bytes_fixed(snapshot.challenge_anchor);
  w.varint(snapshot.selected_winners.size());
  for (const auto& winner : snapshot.selected_winners) {
    w.bytes_fixed(winner.participant_pubkey);
    w.bytes_fixed(winner.work_hash);
    w.u64le(winner.nonce);
    w.u64le(winner.source_height);
  }
  w.varint(snapshot.ordered_members.size());
  for (const auto& member : snapshot.ordered_members) w.bytes_fixed(member);
  return w.take();
}

std::optional<consensus::EpochCommitteeSnapshot> parse_epoch_committee_snapshot(const Bytes& b) {
  consensus::EpochCommitteeSnapshot snapshot;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto epoch = r.u64le();
        auto anchor = r.bytes_fixed<32>();
        auto winner_count = r.varint();
        if (!epoch || !anchor || !winner_count) return false;
        snapshot.epoch = *epoch;
        snapshot.challenge_anchor = *anchor;
        snapshot.selected_winners.clear();
        snapshot.selected_winners.reserve(std::min<std::uint64_t>(*winner_count, r.remaining()));
        for (std::uint64_t i = 0; i < *winner_count; ++i) {
          auto pub = r.bytes_fixed<32>();
          auto work = r.bytes_fixed<32>();
          auto nonce = r.u64le();
          auto source_height = r.u64le();
          if (!pub || !work || !nonce || !source_height) return false;
          snapshot.selected_winners.push_back(consensus::EpochCommitteeMember{*pub, *work, *nonce, *source_height});
        }
        auto member_count = r.varint();
        if (!member_count) return false;
        snapshot.ordered_members.clear();
        snapshot.ordered_members.reserve(std::min<std::uint64_t>(*member_count, r.remaining()));
        for (std::uint64_t i = 0; i < *member_count; ++i) {
          auto member = r.bytes_fixed<32>();
          if (!member) return false;
          snapshot.ordered_members.push_back(*member);
        }
        return true;
      })) {
    return std::nullopt;
  }
  return snapshot;
}

Bytes serialize_epoch_committee_freeze_marker(const EpochCommitteeFreezeMarker& marker) {
  codec::ByteWriter w;
  w.u64le(marker.epoch);
  w.bytes_fixed(marker.challenge_anchor);
  w.u64le(marker.member_count);
  return w.take();
}

std::optional<EpochCommitteeFreezeMarker> parse_epoch_committee_freeze_marker(const Bytes& b) {
  EpochCommitteeFreezeMarker marker;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto epoch = r.u64le();
        auto anchor = r.bytes_fixed<32>();
        auto members = r.u64le();
        if (!epoch || !anchor || !members) return false;
        marker.epoch = *epoch;
        marker.challenge_anchor = *anchor;
        marker.member_count = *members;
        return true;
      })) {
    return std::nullopt;
  }
  return marker;
}

Bytes serialize_consensus_state_commitment_cache(const ConsensusStateCommitmentCache& cache) {
  codec::ByteWriter w;
  w.u64le(cache.height);
  w.bytes_fixed(cache.hash);
  w.bytes_fixed(cache.commitment);
  return w.take();
}

std::optional<ConsensusStateCommitmentCache> parse_consensus_state_commitment_cache(const Bytes& b) {
  ConsensusStateCommitmentCache cache;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto height = r.u64le();
        auto hash = r.bytes_fixed<32>();
        auto commitment = r.bytes_fixed<32>();
        if (!height || !hash || !commitment) return false;
        cache.height = *height;
        cache.hash = *hash;
        cache.commitment = *commitment;
        return true;
      })) {
    return std::nullopt;
  }
  return cache;
}

Bytes serialize_adaptive_epoch_telemetry(const AdaptiveEpochTelemetry& telemetry) {
  codec::ByteWriter w;
  w.u64le(telemetry.epoch_start_height);
  w.u64le(telemetry.derivation_height);
  w.u64le(telemetry.qualified_depth);
  w.u64le(telemetry.adaptive_target_committee_size);
  w.u64le(telemetry.adaptive_min_eligible);
  w.u64le(telemetry.adaptive_min_bond);
  w.u64le(static_cast<std::uint64_t>(telemetry.slack) ^ 0x8000000000000000ULL);
  w.u32le(telemetry.target_expand_streak);
  w.u32le(telemetry.target_contract_streak);
  w.u8(static_cast<std::uint8_t>(telemetry.derivation_mode));
  w.u8(static_cast<std::uint8_t>(telemetry.fallback_reason));
  w.u8(telemetry.fallback_sticky ? 1 : 0);
  w.u64le(telemetry.committee_size_selected);
  w.u64le(telemetry.eligible_operator_count);
  return w.take();
}

std::optional<AdaptiveEpochTelemetry> parse_adaptive_epoch_telemetry(const Bytes& b) {
  AdaptiveEpochTelemetry telemetry;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto epoch_start = r.u64le();
        auto derivation_height = r.u64le();
        auto qualified_depth = r.u64le();
        auto adaptive_target = r.u64le();
        auto adaptive_min_eligible = r.u64le();
        auto adaptive_min_bond = r.u64le();
        auto slack = r.u64le();
        auto expand_streak = r.u32le();
        auto contract_streak = r.u32le();
        auto derivation_mode = r.u8();
        auto fallback_reason = r.u8();
        auto fallback_sticky = r.u8();
        auto committee_size_selected = r.u64le();
        auto eligible_operator_count = r.u64le();
        if (!epoch_start || !derivation_height || !qualified_depth || !adaptive_target || !adaptive_min_eligible ||
            !adaptive_min_bond || !slack || !expand_streak || !contract_streak || !derivation_mode ||
            !fallback_reason || !fallback_sticky || !committee_size_selected || !eligible_operator_count) {
          return false;
        }
        telemetry.epoch_start_height = *epoch_start;
        telemetry.derivation_height = *derivation_height;
        telemetry.qualified_depth = *qualified_depth;
        telemetry.adaptive_target_committee_size = *adaptive_target;
        telemetry.adaptive_min_eligible = *adaptive_min_eligible;
        telemetry.adaptive_min_bond = *adaptive_min_bond;
        telemetry.slack = static_cast<std::int64_t>(*slack ^ 0x8000000000000000ULL);
        telemetry.target_expand_streak = *expand_streak;
        telemetry.target_contract_streak = *contract_streak;
        telemetry.derivation_mode = static_cast<FinalizedCommitteeDerivationMode>(*derivation_mode);
        telemetry.fallback_reason = static_cast<FinalizedCommitteeFallbackReason>(*fallback_reason);
        telemetry.fallback_sticky = (*fallback_sticky != 0);
        telemetry.committee_size_selected = *committee_size_selected;
        telemetry.eligible_operator_count = *eligible_operator_count;
        return true;
      })) {
    return std::nullopt;
  }
  return telemetry;
}

Bytes serialize_node_runtime_status_snapshot(const NodeRuntimeStatusSnapshot& snapshot) {
  codec::ByteWriter w;
  w.u8(snapshot.chain_id_ok ? 1 : 0);
  w.u8(snapshot.db_open ? 1 : 0);
  w.u64le(snapshot.local_finalized_height);
  w.u8(snapshot.observed_network_height_known ? 1 : 0);
  w.u64le(snapshot.observed_network_finalized_height);
  w.u64le(static_cast<std::uint64_t>(snapshot.healthy_peer_count));
  w.u64le(static_cast<std::uint64_t>(snapshot.established_peer_count));
  w.u64le(snapshot.finalized_lag);
  w.u8(snapshot.peer_height_disagreement ? 1 : 0);
  w.u8(snapshot.next_height_committee_available ? 1 : 0);
  w.u8(snapshot.next_height_proposer_available ? 1 : 0);
  w.u8(snapshot.bootstrap_sync_incomplete ? 1 : 0);
  w.u8(snapshot.registration_ready_preflight ? 1 : 0);
  w.u8(snapshot.registration_ready ? 1 : 0);
  w.u32le(snapshot.readiness_stable_samples);
  w.varbytes(Bytes(snapshot.readiness_blockers_csv.begin(), snapshot.readiness_blockers_csv.end()));
  w.u64le(snapshot.captured_at_unix_ms);
  w.u64le(snapshot.mempool_tx_count);
  w.u64le(snapshot.mempool_bytes);
  w.u8(snapshot.mempool_full ? 1 : 0);
  w.u8(snapshot.min_fee_rate_to_enter_when_full_milliunits_per_byte.has_value() ? 1 : 0);
  if (snapshot.min_fee_rate_to_enter_when_full_milliunits_per_byte.has_value()) {
    w.u64le(*snapshot.min_fee_rate_to_enter_when_full_milliunits_per_byte);
  }
  w.u64le(snapshot.rejected_full_not_good_enough);
  w.u64le(snapshot.evicted_for_better_incoming);
  w.u64le(snapshot.min_relay_fee);
  w.u64le(snapshot.availability_epoch);
  w.u64le(snapshot.availability_retained_prefix_count);
  w.u64le(snapshot.availability_tracked_operator_count);
  w.u64le(snapshot.availability_eligible_operator_count);
  w.u8(snapshot.availability_below_min_eligible ? 1 : 0);
  w.u8(snapshot.availability_local_operator_known ? 1 : 0);
  w.bytes_fixed(snapshot.availability_local_operator_pubkey);
  w.u8(snapshot.availability_local_operator_status);
  w.u64le(static_cast<std::uint64_t>(snapshot.availability_local_service_score) ^ 0x8000000000000000ULL);
  w.u64le(snapshot.availability_local_warmup_epochs);
  w.u64le(snapshot.availability_local_successful_audits);
  w.u64le(snapshot.availability_local_late_audits);
  w.u64le(snapshot.availability_local_missed_audits);
  w.u64le(snapshot.availability_local_invalid_audits);
  w.u64le(snapshot.availability_local_retained_prefix_count);
  w.u64le(static_cast<std::uint64_t>(snapshot.availability_local_eligibility_score) ^ 0x8000000000000000ULL);
  w.u32le(snapshot.availability_local_seat_budget);
  w.u8(snapshot.availability_checkpoint_derivation_mode);
  w.u8(snapshot.availability_checkpoint_fallback_reason);
  w.u8(snapshot.availability_fallback_sticky ? 1 : 0);
  w.u8(snapshot.availability_state_rebuild_triggered ? 1 : 0);
  w.varbytes(Bytes(snapshot.availability_state_rebuild_reason.begin(), snapshot.availability_state_rebuild_reason.end()));
  w.u64le(snapshot.adaptive_target_committee_size);
  w.u64le(snapshot.adaptive_min_eligible);
  w.u64le(snapshot.adaptive_min_bond);
  w.u64le(snapshot.qualified_depth);
  w.u64le(static_cast<std::uint64_t>(snapshot.adaptive_slack) ^ 0x8000000000000000ULL);
  w.u32le(snapshot.target_expand_streak);
  w.u32le(snapshot.target_contract_streak);
  w.u32le(snapshot.adaptive_fallback_rate_bps);
  w.u32le(snapshot.adaptive_sticky_fallback_rate_bps);
  w.u32le(snapshot.adaptive_fallback_window_epochs);
  w.u8(snapshot.adaptive_near_threshold_operation ? 1 : 0);
  w.u8(snapshot.adaptive_prolonged_expand_buildup ? 1 : 0);
  w.u8(snapshot.adaptive_prolonged_contract_buildup ? 1 : 0);
  w.u8(snapshot.adaptive_repeated_sticky_fallback ? 1 : 0);
  w.u8(snapshot.adaptive_depth_collapse_after_bond_increase ? 1 : 0);
  w.u64le(static_cast<std::uint64_t>(snapshot.inbound_connected));
  w.u64le(static_cast<std::uint64_t>(snapshot.outbound_connected));
  w.u64le(static_cast<std::uint64_t>(snapshot.addrman_size));
  w.u64le(static_cast<std::uint64_t>(snapshot.outbound_target));
  w.varbytes(Bytes(snapshot.readiness_failure_codes_csv.begin(), snapshot.readiness_failure_codes_csv.end()));
  w.u8(snapshot.advertised_endpoint_present ? 1 : 0);
  w.u8(snapshot.advertised_endpoint_likely_public ? 1 : 0);
  w.varbytes(Bytes(snapshot.advertised_endpoint.begin(), snapshot.advertised_endpoint.end()));
  w.u8(snapshot.stun_enabled ? 1 : 0);
  w.u8(snapshot.stun_last_success ? 1 : 0);
  w.u64le(snapshot.stun_last_attempt_unix_ms);
  w.u64le(snapshot.stun_last_success_unix_ms);
  w.varbytes(Bytes(snapshot.stun_last_server.begin(), snapshot.stun_last_server.end()));
  w.varbytes(Bytes(snapshot.stun_last_error_code.begin(), snapshot.stun_last_error_code.end()));
  w.u64le(snapshot.stun_backoff_until_unix_ms);
  w.u8(snapshot.stun_endpoint_change_pending ? 1 : 0);
  w.u32le(snapshot.stun_endpoint_change_hits);
  w.u32le(snapshot.stun_endpoint_change_required_hits);
  w.varbytes(Bytes(snapshot.stun_endpoint_candidate.begin(), snapshot.stun_endpoint_candidate.end()));
  w.varint(snapshot.abstaining_heights.size());
  for (const auto h : snapshot.abstaining_heights) w.u64le(h);
  w.varbytes(Bytes(snapshot.consensus_state.begin(), snapshot.consensus_state.end()));
  w.u64le(snapshot.committee_size);
  w.u64le(snapshot.quorum_threshold);
  w.u64le(snapshot.observed_signers);
  w.varbytes(Bytes(snapshot.halt_reason.begin(), snapshot.halt_reason.end()));
  w.varint(snapshot.missing_signers.size());
  for (const auto& pub : snapshot.missing_signers) w.bytes_fixed(pub);
  w.varint(snapshot.missing_signers_other_rules.size());
  for (const auto& pub : snapshot.missing_signers_other_rules) w.bytes_fixed(pub);
  w.u64le(snapshot.rejected_consensus_rules);
  w.u64le(snapshot.upgrade_required_height);
  w.bytes_fixed(snapshot.upgrade_required_id);
  w.varbytes(Bytes(snapshot.inbound_reachability.begin(), snapshot.inbound_reachability.end()));
  w.u64le(snapshot.public_inbound_connected);
  w.u64le(snapshot.last_public_inbound_unix_ms);
  w.u8(snapshot.listen_public ? 1 : 0);
  w.u32le(snapshot.p2p_port);
  for (const auto* str : {&snapshot.advertised_endpoint_source, &snapshot.router_mapping_protocol,
                          &snapshot.router_mapping_endpoint, &snapshot.router_mapping_error,
                          &snapshot.upnp_mapping_endpoint, &snapshot.upnp_mapping_error, &snapshot.ipv6_pinhole_endpoint,
                          &snapshot.ipv6_pinhole_error, &snapshot.lightserver_announce_state,
                          &snapshot.lightserver_announced_url}) {
    w.varbytes(Bytes(str->begin(), str->end()));
  }
  return w.take();
}

std::optional<NodeRuntimeStatusSnapshot> parse_node_runtime_status_snapshot(const Bytes& b) {
  NodeRuntimeStatusSnapshot snapshot;
  if (!codec::parse_exact(b, [&](codec::ByteReader& r) {
        auto chain_ok = r.u8();
        auto db_open = r.u8();
        auto local_height = r.u64le();
        auto observed_known = r.u8();
        auto observed_height = r.u64le();
        auto healthy_peers = r.u64le();
        auto established_peers = r.u64le();
        auto lag = r.u64le();
        auto disagreement = r.u8();
        auto committee_available = r.u8();
        auto proposer_available = r.u8();
        auto bootstrap_incomplete = r.u8();
        auto ready_preflight = r.u8();
        auto ready = r.u8();
        auto stable_samples = r.u32le();
        auto blockers = r.varbytes();
        auto captured_at = r.u64le();
        if (!chain_ok || !db_open || !local_height || !observed_known || !observed_height || !healthy_peers ||
            !established_peers || !lag || !disagreement || !committee_available || !proposer_available ||
            !bootstrap_incomplete || !ready_preflight || !ready || !stable_samples || !blockers || !captured_at) {
          return false;
        }
        snapshot.chain_id_ok = (*chain_ok != 0);
        snapshot.db_open = (*db_open != 0);
        snapshot.local_finalized_height = *local_height;
        snapshot.observed_network_height_known = (*observed_known != 0);
        snapshot.observed_network_finalized_height = *observed_height;
        snapshot.healthy_peer_count = static_cast<std::size_t>(*healthy_peers);
        snapshot.established_peer_count = static_cast<std::size_t>(*established_peers);
        snapshot.finalized_lag = *lag;
        snapshot.peer_height_disagreement = (*disagreement != 0);
        snapshot.next_height_committee_available = (*committee_available != 0);
        snapshot.next_height_proposer_available = (*proposer_available != 0);
        snapshot.bootstrap_sync_incomplete = (*bootstrap_incomplete != 0);
        snapshot.registration_ready_preflight = (*ready_preflight != 0);
        snapshot.registration_ready = (*ready != 0);
        snapshot.readiness_stable_samples = *stable_samples;
        snapshot.readiness_blockers_csv = std::string(blockers->begin(), blockers->end());
        snapshot.captured_at_unix_ms = *captured_at;
        if (r.eof()) return true;
        auto mempool_tx_count = r.u64le();
        auto mempool_bytes = r.u64le();
        auto mempool_full = r.u8();
        auto has_min_fee_rate = r.u8();
        if (!mempool_tx_count || !mempool_bytes || !mempool_full || !has_min_fee_rate) return false;
        snapshot.mempool_tx_count = *mempool_tx_count;
        snapshot.mempool_bytes = *mempool_bytes;
        snapshot.mempool_full = (*mempool_full != 0);
        if (*has_min_fee_rate != 0) {
          auto min_fee_rate = r.u64le();
          if (!min_fee_rate) return false;
          snapshot.min_fee_rate_to_enter_when_full_milliunits_per_byte = min_fee_rate;
        }
        auto rejected_full = r.u64le();
        auto evicted = r.u64le();
        auto min_relay_fee = r.u64le();
        if (!rejected_full || !evicted || !min_relay_fee) return false;
        snapshot.rejected_full_not_good_enough = *rejected_full;
        snapshot.evicted_for_better_incoming = *evicted;
        snapshot.min_relay_fee = *min_relay_fee;
        if (r.eof()) return true;
        auto availability_epoch = r.u64le();
        auto retained_prefixes = r.u64le();
        auto tracked_operators = r.u64le();
        auto eligible_operators = r.u64le();
        auto below_min = r.u8();
        auto local_known = r.u8();
        auto local_pub = r.bytes_fixed<32>();
        auto local_status = r.u8();
        auto local_score = r.u64le();
        auto local_warmup = r.u64le();
        auto local_successful = r.u64le();
        auto local_late = r.u64le();
        auto local_missed = r.u64le();
        auto local_invalid = r.u64le();
        auto local_retained = r.u64le();
        auto local_eligibility = r.u64le();
        auto local_seat_budget = r.u32le();
        if (!availability_epoch || !retained_prefixes || !tracked_operators || !eligible_operators || !below_min ||
            !local_known || !local_pub || !local_status || !local_score || !local_warmup || !local_successful ||
            !local_late || !local_missed || !local_invalid || !local_retained || !local_eligibility ||
            !local_seat_budget) {
          return false;
        }
        snapshot.availability_epoch = *availability_epoch;
        snapshot.availability_retained_prefix_count = *retained_prefixes;
        snapshot.availability_tracked_operator_count = *tracked_operators;
        snapshot.availability_eligible_operator_count = *eligible_operators;
        snapshot.availability_below_min_eligible = (*below_min != 0);
        if (r.eof()) return true;
        auto checkpoint_mode = r.u8();
        auto checkpoint_reason = r.u8();
        auto fallback_sticky = r.u8();
        if (!checkpoint_mode || !checkpoint_reason || !fallback_sticky) return false;
        snapshot.availability_checkpoint_derivation_mode = *checkpoint_mode;
        snapshot.availability_checkpoint_fallback_reason = *checkpoint_reason;
        snapshot.availability_fallback_sticky = (*fallback_sticky != 0);
        if (r.eof()) return true;
        auto rebuild_triggered = r.u8();
        auto rebuild_reason = r.varbytes();
        if (!rebuild_triggered || !rebuild_reason) return false;
        snapshot.availability_state_rebuild_triggered = (*rebuild_triggered != 0);
        snapshot.availability_state_rebuild_reason = std::string(rebuild_reason->begin(), rebuild_reason->end());
        if (r.eof()) return true;
        auto adaptive_target = r.u64le();
        auto adaptive_min_eligible = r.u64le();
        auto adaptive_min_bond = r.u64le();
        auto qualified_depth = r.u64le();
        auto adaptive_slack = r.u64le();
        auto expand_streak = r.u32le();
        auto contract_streak = r.u32le();
        auto fallback_rate_bps = r.u32le();
        auto sticky_fallback_rate_bps = r.u32le();
        auto fallback_window_epochs = r.u32le();
        auto near_threshold = r.u8();
        auto expand_buildup = r.u8();
        auto contract_buildup = r.u8();
        auto repeated_sticky = r.u8();
        auto depth_collapse = r.u8();
        if (!adaptive_target || !adaptive_min_eligible || !adaptive_min_bond || !qualified_depth || !adaptive_slack ||
            !expand_streak || !contract_streak || !fallback_rate_bps || !sticky_fallback_rate_bps ||
            !fallback_window_epochs || !near_threshold || !expand_buildup || !contract_buildup || !repeated_sticky ||
            !depth_collapse) {
          return false;
        }
        snapshot.adaptive_target_committee_size = *adaptive_target;
        snapshot.adaptive_min_eligible = *adaptive_min_eligible;
        snapshot.adaptive_min_bond = *adaptive_min_bond;
        snapshot.qualified_depth = *qualified_depth;
        snapshot.adaptive_slack = static_cast<std::int64_t>(*adaptive_slack ^ 0x8000000000000000ULL);
        snapshot.target_expand_streak = *expand_streak;
        snapshot.target_contract_streak = *contract_streak;
        snapshot.adaptive_fallback_rate_bps = *fallback_rate_bps;
        snapshot.adaptive_sticky_fallback_rate_bps = *sticky_fallback_rate_bps;
        snapshot.adaptive_fallback_window_epochs = *fallback_window_epochs;
        snapshot.adaptive_near_threshold_operation = (*near_threshold != 0);
        snapshot.adaptive_prolonged_expand_buildup = (*expand_buildup != 0);
        snapshot.adaptive_prolonged_contract_buildup = (*contract_buildup != 0);
        snapshot.adaptive_repeated_sticky_fallback = (*repeated_sticky != 0);
        snapshot.adaptive_depth_collapse_after_bond_increase = (*depth_collapse != 0);
        snapshot.availability_local_operator_known = (*local_known != 0);
        snapshot.availability_local_operator_pubkey = *local_pub;
        snapshot.availability_local_operator_status = *local_status;
        snapshot.availability_local_service_score =
            static_cast<std::int64_t>(*local_score ^ 0x8000000000000000ULL);
        snapshot.availability_local_warmup_epochs = *local_warmup;
        snapshot.availability_local_successful_audits = *local_successful;
        snapshot.availability_local_late_audits = *local_late;
        snapshot.availability_local_missed_audits = *local_missed;
        snapshot.availability_local_invalid_audits = *local_invalid;
        snapshot.availability_local_retained_prefix_count = *local_retained;
        snapshot.availability_local_eligibility_score =
            static_cast<std::int64_t>(*local_eligibility ^ 0x8000000000000000ULL);
        snapshot.availability_local_seat_budget = *local_seat_budget;
        if (r.eof()) return true;
        auto inbound_connected = r.u64le();
        auto outbound_connected = r.u64le();
        auto addrman_size = r.u64le();
        auto outbound_target = r.u64le();
        auto failure_codes = r.varbytes();
        if (!inbound_connected || !outbound_connected || !addrman_size || !outbound_target || !failure_codes) {
          return false;
        }
        snapshot.inbound_connected = static_cast<std::size_t>(*inbound_connected);
        snapshot.outbound_connected = static_cast<std::size_t>(*outbound_connected);
        snapshot.addrman_size = static_cast<std::size_t>(*addrman_size);
        snapshot.outbound_target = static_cast<std::size_t>(*outbound_target);
        snapshot.readiness_failure_codes_csv = std::string(failure_codes->begin(), failure_codes->end());
        if (r.eof()) return true;
        auto advertised_present = r.u8();
        auto advertised_likely_public = r.u8();
        auto advertised_endpoint = r.varbytes();
        if (!advertised_present || !advertised_likely_public || !advertised_endpoint) return false;
        snapshot.advertised_endpoint_present = (*advertised_present != 0);
        snapshot.advertised_endpoint_likely_public = (*advertised_likely_public != 0);
        snapshot.advertised_endpoint = std::string(advertised_endpoint->begin(), advertised_endpoint->end());
        if (r.eof()) return true;
        auto stun_enabled = r.u8();
        auto stun_last_success = r.u8();
        auto stun_last_attempt = r.u64le();
        auto stun_last_success_ms = r.u64le();
        auto stun_last_server = r.varbytes();
        auto stun_last_error = r.varbytes();
        if (!stun_enabled || !stun_last_success || !stun_last_attempt || !stun_last_success_ms || !stun_last_server ||
            !stun_last_error) {
          return false;
        }
        snapshot.stun_enabled = (*stun_enabled != 0);
        snapshot.stun_last_success = (*stun_last_success != 0);
        snapshot.stun_last_attempt_unix_ms = *stun_last_attempt;
        snapshot.stun_last_success_unix_ms = *stun_last_success_ms;
        snapshot.stun_last_server = std::string(stun_last_server->begin(), stun_last_server->end());
        snapshot.stun_last_error_code = std::string(stun_last_error->begin(), stun_last_error->end());
        if (r.eof()) return true;
        auto stun_backoff_until = r.u64le();
        auto stun_change_pending = r.u8();
        auto stun_change_hits = r.u32le();
        auto stun_change_required_hits = r.u32le();
        auto stun_candidate = r.varbytes();
        if (!stun_backoff_until || !stun_change_pending || !stun_change_hits || !stun_change_required_hits || !stun_candidate) {
          return false;
        }
        snapshot.stun_backoff_until_unix_ms = *stun_backoff_until;
        snapshot.stun_endpoint_change_pending = (*stun_change_pending != 0);
        snapshot.stun_endpoint_change_hits = *stun_change_hits;
        snapshot.stun_endpoint_change_required_hits = *stun_change_required_hits;
        snapshot.stun_endpoint_candidate = std::string(stun_candidate->begin(), stun_candidate->end());
        if (r.eof()) return true;
        auto abstain_count = r.varint();
        if (!abstain_count || *abstain_count > 1024) return false;
        for (std::uint64_t i = 0; i < *abstain_count; ++i) {
          auto h = r.u64le();
          if (!h) return false;
          snapshot.abstaining_heights.push_back(*h);
        }
        auto state = r.varbytes();
        auto committee_size = r.u64le();
        auto quorum = r.u64le();
        auto observed = r.u64le();
        auto halt_reason = r.varbytes();
        if (!state || !committee_size || !quorum || !observed || !halt_reason) return false;
        snapshot.consensus_state = std::string(state->begin(), state->end());
        snapshot.committee_size = *committee_size;
        snapshot.quorum_threshold = *quorum;
        snapshot.observed_signers = *observed;
        snapshot.halt_reason = std::string(halt_reason->begin(), halt_reason->end());
        for (auto* out : {&snapshot.missing_signers, &snapshot.missing_signers_other_rules}) {
          auto count = r.varint();
          if (!count || *count > 4096) return false;
          for (std::uint64_t i = 0; i < *count; ++i) {
            auto pub = r.bytes_fixed<32>();
            if (!pub) return false;
            out->push_back(*pub);
          }
        }
        auto rejected = r.u64le();
        if (!rejected) return false;
        snapshot.rejected_consensus_rules = *rejected;
        if (r.eof()) return true;
        auto required_height = r.u64le();
        auto required_id = r.bytes_fixed<32>();
        if (!required_height || !required_id) return false;
        snapshot.upgrade_required_height = *required_height;
        snapshot.upgrade_required_id = *required_id;
        if (r.eof()) return true;
        auto reachability = r.varbytes();
        auto public_inbound = r.u64le();
        auto last_public_inbound = r.u64le();
        if (!reachability || !public_inbound || !last_public_inbound) return false;
        snapshot.inbound_reachability = std::string(reachability->begin(), reachability->end());
        snapshot.public_inbound_connected = *public_inbound;
        snapshot.last_public_inbound_unix_ms = *last_public_inbound;
        if (r.eof()) return true;
        auto listen_public = r.u8();
        auto p2p_port = r.u32le();
        if (!listen_public || !p2p_port) return false;
        snapshot.listen_public = (*listen_public != 0);
        snapshot.p2p_port = *p2p_port;
        for (auto* str : {&snapshot.advertised_endpoint_source, &snapshot.router_mapping_protocol,
                          &snapshot.router_mapping_endpoint, &snapshot.router_mapping_error,
                          &snapshot.upnp_mapping_endpoint, &snapshot.upnp_mapping_error, &snapshot.ipv6_pinhole_endpoint,
                          &snapshot.ipv6_pinhole_error, &snapshot.lightserver_announce_state,
                          &snapshot.lightserver_announced_url}) {
          auto v = r.varbytes();
          if (!v || v->size() > 256) return false;
          str->assign(v->begin(), v->end());
        }
        return r.eof();
      })) {
    return std::nullopt;
  }
  return snapshot;
}

Bytes u64be_bytes(std::uint64_t v) {
  Bytes out(8);
  for (int i = 7; i >= 0; --i) {
    out[7 - i] = static_cast<std::uint8_t>((v >> (8 * i)) & 0xFF);
  }
  return out;
}

}  // namespace

std::string key_finality_certificate_height(std::uint64_t height) {
  codec::ByteWriter w;
  w.u64le(height);
  return "FC:H:" + hex_encode(w.data());
}
std::string key_tip() { return "T:"; }
std::string key_storage_format() { return "DBFORMAT"; }
std::string key_genesis_hash() { return "G:"; }
std::string key_genesis_artifact() { return "GB:"; }
std::string key_genesis_json() { return "G:J"; }
std::string key_root_index(const std::string& kind, std::uint64_t height) {
  codec::ByteWriter w;
  w.u64le(height);
  return "ROOT:" + kind + ":" + hex_encode(w.data());
}
std::string key_root_index_prefix() { return "ROOT:"; }
std::string key_finality_certificate_height_prefix() { return "FC:H:"; }
std::string key_committee_handoff(std::uint64_t next_epoch_start) {
  codec::ByteWriter w;
  w.u64le(next_epoch_start);
  return key_committee_handoff_prefix() + hex_encode(w.data());
}
std::string key_committee_handoff_prefix() { return "LCH:"; }
std::string key_lightserver_endpoint(const PubKey32& pubkey) {
  return key_lightserver_endpoint_prefix() + hex_encode(Bytes(pubkey.begin(), pubkey.end()));
}
std::string key_lightserver_endpoint_prefix() { return "LSEP:"; }
std::string key_own_lightserver_endpoint() { return "LSEPSELF"; }
std::string key_height(std::uint64_t height) {
  codec::ByteWriter w;
  w.u64le(height);
  return "H:" + hex_encode(w.data());
}
std::string key_height_prefix() { return "H:"; }
std::string key_utxo_prefix() { return "U:"; }
std::string key_utxo(const OutPoint& op) { return "U:" + hex_encode(serialize_outpoint(op)); }
std::string key_validator_prefix() { return "V:"; }
std::string key_validator(const PubKey32& pub) { return "V:" + hex_encode(Bytes(pub.begin(), pub.end())); }
std::string key_validator_join_request(const Hash32& request_txid) {
  return "VJR:" + hex_encode(Bytes(request_txid.begin(), request_txid.end()));
}
std::string key_upgrade_record_prefix() { return "UPG:"; }
std::string key_upgrade_record(const Hash32& upgrade_id) {
  return key_upgrade_record_prefix() + hex_encode(Bytes(upgrade_id.begin(), upgrade_id.end()));
}
std::string key_slashing_record(const Hash32& record_id) {
  return "SL:" + hex_encode(Bytes(record_id.begin(), record_id.end()));
}
std::string key_finalized_committee_checkpoint(std::uint64_t epoch_start_height) {
  codec::ByteWriter w;
  w.u64le(epoch_start_height);
  return "CE:" + hex_encode(w.data());
}

std::string key_epoch_reward_settlement(std::uint64_t epoch_start_height) {
  codec::ByteWriter w;
  w.u64le(epoch_start_height);
  return "ER:" + hex_encode(w.data());
}
std::string key_adaptive_epoch_telemetry(std::uint64_t epoch_start_height) {
  codec::ByteWriter w;
  w.u64le(epoch_start_height);
  return "AT:" + hex_encode(w.data());
}
std::string key_adaptive_epoch_telemetry_prefix() { return "AT:"; }
std::string key_epoch_prefix(std::uint64_t epoch) { return hex_encode(u64be_bytes(epoch)); }
std::string key_epoch_ticket_prefix(std::uint64_t epoch) { return "ET:" + key_epoch_prefix(epoch) + ":"; }
std::string key_epoch_ticket(const consensus::EpochTicket& ticket) {
  codec::ByteWriter w;
  w.u64le(ticket.nonce);
  return key_epoch_ticket_prefix(ticket.epoch) + hex_encode(Bytes(ticket.participant_pubkey.begin(), ticket.participant_pubkey.end())) +
         ":" + hex_encode(Bytes(ticket.work_hash.begin(), ticket.work_hash.end())) + ":" + hex_encode(w.data());
}
std::string key_best_epoch_ticket(std::uint64_t epoch, const PubKey32& pub) {
  return "EB:" + key_epoch_prefix(epoch) + ":" + hex_encode(Bytes(pub.begin(), pub.end()));
}
std::string key_epoch_committee_snapshot(std::uint64_t epoch) { return "EC:" + key_epoch_prefix(epoch); }
std::string key_epoch_committee_freeze_marker(std::uint64_t epoch) { return "ECF:" + key_epoch_prefix(epoch); }
std::string key_node_runtime_status_snapshot() { return "NRS"; }
std::string key_availability_persistent_state() { return "APS"; }
std::string key_consensus_state_commitment_cache() { return "CSC:TIP"; }
std::string key_protocol_reserve_balance() { return "PRB"; }
std::string key_confidential_pool_value() { return "CPOOL"; }
std::string key_base_fee_per_kib() { return "BASEFEE"; }
std::string key_validator_onboarding(const PubKey32& pub) { return "VO:" + hex_encode(Bytes(pub.begin(), pub.end())); }
std::string key_txidx_prefix() { return "X:"; }
std::string key_txidx(const Hash32& txid) { return "X:" + hex_encode(Bytes(txid.begin(), txid.end())); }
std::string key_rejected_tx(const Hash32& txid) { return "XR:" + hex_encode(Bytes(txid.begin(), txid.end())); }
std::string key_timed_reveal_prefix() { return "TR:"; }
std::string key_timed_settlements(std::uint64_t height) {
  codec::ByteWriter w;
  w.u64le(height);
  return "TSH:" + hex_encode(w.data());
}
std::string key_timed_settlement_height(const Hash32& timed_txid) {
  return "TSX:" + hex_encode(Bytes(timed_txid.begin(), timed_txid.end()));
}
std::string key_timed_reveal(const Hash32& txid) { return "TR:" + hex_encode(Bytes(txid.begin(), txid.end())); }
std::string key_settlement_txid(const Hash32& txid) { return "XS:" + hex_encode(Bytes(txid.begin(), txid.end())); }
std::string key_ingress_record_prefix() { return "IR:"; }
std::string key_ingress_record(std::uint64_t seq) { return "IR:" + hex_encode(u64be_bytes(seq)); }
std::string key_finalized_ingress_tip() { return "IFTIP"; }
std::string key_ingress_certificate_prefix() { return "IC:"; }
std::string key_ingress_certificate(std::uint32_t lane, std::uint64_t seq) {
  codec::ByteWriter w;
  w.u32le(lane);
  return "IC:" + hex_encode(w.data()) + ":" + hex_encode(u64be_bytes(seq));
}
std::string key_ingress_bytes_prefix() { return "IB:"; }
std::string key_ingress_bytes(const Hash32& txid) { return "IB:" + hex_encode(Bytes(txid.begin(), txid.end())); }
std::string key_lane_state_prefix() { return "ILS:"; }
std::string key_lane_state(std::uint32_t lane) {
  codec::ByteWriter w;
  w.u32le(lane);
  return "ILS:" + hex_encode(w.data());
}
std::string key_ingress_equivocation_prefix() { return "IE:"; }
std::string key_ingress_equivocation(std::uint64_t epoch, std::uint32_t lane, std::uint64_t seq) {
  codec::ByteWriter w;
  w.u64le(epoch);
  w.u32le(lane);
  w.u64le(seq);
  return "IE:" + hex_encode(w.data());
}
std::string key_frontier_transition_prefix() { return "FT:"; }
std::string key_frontier_transition(const Hash32& id) { return "FT:" + hex_encode(Bytes(id.begin(), id.end())); }
std::string key_finalized_frontier_height() { return "FFH"; }
std::string key_frontier_height_prefix() { return "FH:"; }
std::string key_frontier_height(std::uint64_t height) { return "FH:" + hex_encode(u64be_bytes(height)); }
std::string key_smt_leaf_prefix(const std::string& tree_id) { return "SMTL:" + tree_id + ":"; }
std::string key_smt_leaf(const std::string& tree_id, const Hash32& key) {
  return key_smt_leaf_prefix(tree_id) + hex_encode(Bytes(key.begin(), key.end()));
}
std::string key_smt_root_prefix(const std::string& tree_id) { return "SMTR:" + tree_id + ":"; }
std::string key_smt_root(const std::string& tree_id, std::uint64_t height) {
  codec::ByteWriter w;
  w.u64le(height);
  return key_smt_root_prefix(tree_id) + hex_encode(w.data());
}
std::string key_smt_delta(const std::string& tree_id, std::uint64_t height) {
  codec::ByteWriter w;
  w.u64le(height);
  return "SMTD:" + tree_id + ":" + hex_encode(w.data());
}
std::string key_script_utxo_prefix(const Hash32& scripthash) {
  return "SU:" + hex_encode(Bytes(scripthash.begin(), scripthash.end())) + ":";
}
std::string key_script_utxo(const Hash32& scripthash, const OutPoint& op) {
  return key_script_utxo_prefix(scripthash) + hex_encode(serialize_outpoint(op));
}
std::string key_script_history_prefix(const Hash32& scripthash) {
  return "SH:" + hex_encode(Bytes(scripthash.begin(), scripthash.end())) + ":";
}
std::string key_script_history(const Hash32& scripthash, std::uint64_t height, const Hash32& txid) {
  return key_script_history_prefix(scripthash) + hex_encode(u64be_bytes(height)) + ":" +
         hex_encode(Bytes(txid.begin(), txid.end()));
}

#ifdef SC_HAS_ROCKSDB
class DB::RocksImpl {
 public:
  std::unique_ptr<rocksdb::DB> db;
};
#endif

DB::DB() = default;
DB::~DB() = default;

void DB::fence_writes(const std::string& reason) {
  std::lock_guard<std::mutex> lk(write_fence_->mu);
  if (!write_fence_->fenced.load(std::memory_order_relaxed)) write_fence_->reason = reason;
  write_fence_->fenced.store(true, std::memory_order_release);
}

std::string DB::write_fence_reason() const {
  std::lock_guard<std::mutex> lk(write_fence_->mu);
  return write_fence_->reason;
}

namespace {
// The key's leading printable characters (its kind prefix), for a fence reason.
std::string key_tag(const std::string& key) {
  std::string out;
  for (char ch : key) {
    if (out.size() == 12 || ch < 0x21 || ch > 0x7e) break;
    out += ch;
  }
  return "[" + out + "]";
}
}  // namespace

bool DB::fail_write(const std::string& reason) {
  fence_writes(reason);
  return false;
}

// --- DB::Batch -------------------------------------------------------------
//
// Accumulates Put/Delete ops for one atomic DB::write_batch() commit. Every
// typed method here mirrors the single-op DB::put_X/set_X it stages for, and
// reuses the exact same key_*/serialize_* helpers (above, file-local) so the
// batched and non-batched encodings can never drift apart.

struct DB::Batch::Impl {
#ifdef SC_HAS_ROCKSDB
  rocksdb::WriteBatch wb;
#else
  // nullopt value == delete. Applied to mem_ in order by DB::write_batch().
  std::vector<std::pair<std::string, std::optional<Bytes>>> ops;
#endif
};

DB::Batch::Batch(DB& owner) : db_(owner), impl_(std::make_unique<Impl>()) {}
DB::Batch::~Batch() = default;

void DB::Batch::put(const std::string& key, const Bytes& value) {
#ifdef SC_HAS_ROCKSDB
  impl_->wb.Put(key, rocksdb::Slice(reinterpret_cast<const char*>(value.data()), value.size()));
#else
  impl_->ops.emplace_back(key, value);
#endif
}

void DB::Batch::erase(const std::string& key) {
#ifdef SC_HAS_ROCKSDB
  impl_->wb.Delete(key);
#else
  impl_->ops.emplace_back(key, std::nullopt);
#endif
}

bool DB::Batch::empty() const {
#ifdef SC_HAS_ROCKSDB
  return impl_->wb.Count() == 0;
#else
  return impl_->ops.empty();
#endif
}

bool DB::Batch::put_finality_certificate(const FinalityCertificate& cert) {
  if (auto existing = db_.get_finality_certificate_by_height(cert.height); existing.has_value()) {
    if (existing->frontier_transition_id != cert.frontier_transition_id || existing->serialize() != cert.serialize()) {
      std::cerr << "finalized-state-invariant-violation source=db-write-finality-certificate height=" << cert.height
                << " existing_hash=" << hex_encode(Bytes(existing->frontier_transition_id.begin(), existing->frontier_transition_id.end()))
                << " conflicting_hash=" << hex_encode(Bytes(cert.frontier_transition_id.begin(), cert.frontier_transition_id.end())) << "\n";
      return false;
    }
  }
  put(key_finality_certificate_height(cert.height), cert.serialize());
  return true;
}

bool DB::Batch::set_height_hash(std::uint64_t height, const Hash32& hash) {
  if (auto existing = db_.get_height_hash(height); existing.has_value() && *existing != hash) {
    std::cerr << "finalized-state-invariant-violation source=db-write-height-index height=" << height
              << " existing_hash=" << hex_encode(Bytes(existing->begin(), existing->end()))
              << " conflicting_hash=" << hex_encode(Bytes(hash.begin(), hash.end())) << "\n";
    return false;
  }
  put(key_height(height), Bytes(hash.begin(), hash.end()));
  return true;
}

bool DB::Batch::put_ingress_record(std::uint64_t seq, const Bytes& record_bytes) {
  const auto key = key_ingress_record(seq);
  if (auto existing = db_.get(key); existing.has_value() && *existing != record_bytes) {
    std::cerr << "finalized-state-invariant-violation source=db-write-ingress-record seq=" << seq << "\n";
    return false;
  }
  put(key, record_bytes);
  return true;
}

bool DB::Batch::put_frontier_transition(const Hash32& id, const Bytes& transition_bytes) {
  const auto key = key_frontier_transition(id);
  if (auto existing = db_.get(key); existing.has_value() && *existing != transition_bytes) {
    std::cerr << "finalized-state-invariant-violation source=db-write-frontier-transition id="
              << hex_encode(Bytes(id.begin(), id.end())) << "\n";
    return false;
  }
  put(key, transition_bytes);
  return true;
}

bool DB::Batch::map_height_to_frontier_transition(std::uint64_t height, const Hash32& id) {
  const auto key = key_frontier_height(height);
  const Bytes value(id.begin(), id.end());
  if (auto existing = db_.get(key); existing.has_value() && *existing != value) {
    std::cerr << "finalized-state-invariant-violation source=db-map-frontier-height height=" << height << "\n";
    return false;
  }
  put(key, value);
  return true;
}

bool DB::Batch::set_finalized_frontier_height(std::uint64_t height) {
  if (auto existing = db_.get_finalized_frontier_height(); existing.has_value() && *existing > height) {
    std::cerr << "finalized-state-invariant-violation source=db-set-finalized-frontier-height height=" << height
              << " existing=" << *existing << "\n";
    return false;
  }
  codec::ByteWriter w;
  w.u64le(height);
  put(key_finalized_frontier_height(), w.take());
  return true;
}

namespace {
// Tx index value: height, position, then where the bytes are.
constexpr std::uint8_t kTxIndexInlineBytes = 0;     // varbytes follow (timed-settlement bodies)
constexpr std::uint8_t kTxIndexFinalizedRecord = 1;  // u64 seq of IR:<seq> follows
}  // namespace

void DB::Batch::put_tx_index_record(const Hash32& txid, std::uint64_t height, std::uint32_t tx_index,
                                    std::uint64_t ingress_seq) {
  codec::ByteWriter w;
  w.u64le(height);
  w.u32le(tx_index);
  w.u8(kTxIndexFinalizedRecord);
  w.u64le(ingress_seq);
  put(key_txidx(txid), w.take());
  // The finalized record now holds the bytes; the certified-ingress copy is redundant.
  erase(key_ingress_bytes(txid));
}

void DB::Batch::put_tx_index(const Hash32& txid, std::uint64_t height, std::uint32_t tx_index, const Bytes& tx_bytes) {
  codec::ByteWriter w;
  w.u64le(height);
  w.u32le(tx_index);
  w.u8(kTxIndexInlineBytes);
  w.varbytes(tx_bytes);
  put(key_txidx(txid), w.take());
  // The index now holds the bytes; the certified-ingress copy is redundant (get_ingress_bytes).
  erase(key_ingress_bytes(txid));
}

void DB::Batch::put_rejected_tx(const Hash32& txid, std::uint64_t height) {
  codec::ByteWriter w;
  w.u64le(height);
  put(key_rejected_tx(txid), w.take());
}

void DB::Batch::put_timed_reveal(const Hash32& timed_txid, std::uint64_t height, const Bytes& data) {
  codec::ByteWriter w;
  w.u64le(height);
  w.varbytes(data);
  put(key_timed_reveal(timed_txid), w.take());
}

void DB::Batch::put_timed_settlements(std::uint64_t height, const std::vector<TimedSettlementRow>& rows) {
  if (rows.empty()) return;
  codec::ByteWriter w;
  w.varint(rows.size());
  for (const auto& row : rows) {
    w.bytes_fixed(row.timed_txid);
    w.u8(static_cast<std::uint8_t>(row.outcome));
    w.u8(row.body_txid.has_value() ? 1 : 0);
    if (row.body_txid.has_value()) w.bytes_fixed(*row.body_txid);
    codec::ByteWriter height_row;
    height_row.u64le(height);
    put(key_timed_settlement_height(row.timed_txid), height_row.take());
  }
  put(key_timed_settlements(height), w.take());
}

void DB::Batch::put_settlement_txid(const Hash32& txid, std::uint64_t height) {
  codec::ByteWriter w;
  w.u64le(height);
  put(key_settlement_txid(txid), w.take());
}

void DB::Batch::add_script_history(const Hash32& scripthash, std::uint64_t height, const Hash32& txid) {
  put(key_script_history(scripthash, height, txid), {});
}

void DB::Batch::stage_finalized_ingress_tip(std::uint64_t seq) {
  codec::ByteWriter w;
  w.u64le(seq);
  put(key_finalized_ingress_tip(), w.take());
}

void DB::Batch::set_tip(const TipState& tip) { put(key_tip(), serialize_tip(tip)); }

void DB::Batch::put_utxo_v2(const OutPoint& op, const UtxoEntryV2& entry) {
  put(key_utxo(op), serialize_utxo_entry_v2(entry));
}

void DB::Batch::put_script_utxo(const Hash32& scripthash, const OutPoint& op, const TxOut& out, std::uint64_t height) {
  codec::ByteWriter w;
  w.u64le(height);
  w.u64le(out.value);
  w.varbytes(out.script_pubkey);
  put(key_script_utxo(scripthash, op), w.take());
}

void DB::Batch::put_validator(const PubKey32& pub, const consensus::ValidatorInfo& info) {
  put(key_validator(pub), serialize_validator(info));
}

void DB::Batch::put_validator_join_request(const Hash32& request_txid, const ValidatorJoinRequest& req) {
  put(key_validator_join_request(request_txid), serialize_validator_join_request(req));
}

void DB::Batch::put_upgrade_record(const Hash32& upgrade_id, const consensus::UpgradeRecord& record) {
  put(key_upgrade_record(upgrade_id), consensus::serialize_upgrade_record(record));
}

void DB::Batch::put_epoch_reward_settlement(const EpochRewardSettlementState& state) {
  put(key_epoch_reward_settlement(state.epoch_start_height), serialize_epoch_reward_settlement(state));
}

void DB::Batch::put_protocol_reserve_balance(std::uint64_t balance_units) {
  codec::ByteWriter w;
  w.u64le(balance_units);
  put(key_protocol_reserve_balance(), w.take());
}

void DB::Batch::put_confidential_pool_value(std::uint64_t value_units) {
  codec::ByteWriter w;
  w.u64le(value_units);
  put(key_confidential_pool_value(), w.take());
}

void DB::Batch::put_base_fee_per_kib(std::uint64_t units) {
  codec::ByteWriter w;
  w.u64le(units);
  put(key_base_fee_per_kib(), w.take());
}

void DB::Batch::put_finalized_committee_checkpoint(const FinalizedCommitteeCheckpoint& checkpoint) {
  put(key_finalized_committee_checkpoint(checkpoint.epoch_start_height), serialize_finalized_committee_checkpoint(checkpoint));
}

void DB::Batch::put_node_runtime_status_snapshot(const NodeRuntimeStatusSnapshot& snapshot) {
  put(key_node_runtime_status_snapshot(), serialize_node_runtime_status_snapshot(snapshot));
}

void DB::Batch::put_consensus_state_commitment_cache(const ConsensusStateCommitmentCache& cache) {
  put(key_consensus_state_commitment_cache(), serialize_consensus_state_commitment_cache(cache));
}

bool DB::write_batch(Batch& batch, bool disable_wal) {
  if (readonly_ || writes_fenced()) return false;
  if (batch.empty()) return true;
#ifdef SC_HAS_ROCKSDB
  if (!rocks_ || !rocks_->db) return false;  // closed or never opened
  rocksdb::WriteOptions opts;
  opts.disableWAL = disable_wal;
  const auto s = rocks_->db->Write(opts, &batch.impl_->wb);
  return s.ok() || fail_write("write_batch: " + s.ToString());
#else
  for (auto& [k, v] : batch.impl_->ops) {
    if (v.has_value()) mem_[k] = *v; else mem_.erase(k);
  }
  return flush_file() || fail_write("write_batch: file-flush-failed");
#endif
}

bool DB::write_batch_durable(Batch& batch, std::string* error) {
  auto fail = [error](const std::string& why) {
    if (error) *error = why;
    return false;
  };
  if (readonly_) return fail("read-only");
  if (writes_fenced()) return fail("writes-fenced");
  if (batch.empty()) return true;
#ifdef SC_HAS_ROCKSDB
  if (!rocks_ || !rocks_->db) return fail("db-closed");  // closed or never opened
  rocksdb::WriteOptions opts;
  opts.sync = true;
  const auto s = rocks_->db->Write(opts, &batch.impl_->wb);
  if (s.ok()) return true;
  fence_writes("write_batch_durable: " + s.ToString());
  return fail(s.ToString());
#else
  for (auto& [k, v] : batch.impl_->ops) {
    if (v.has_value()) mem_[k] = *v; else mem_.erase(k);
  }
  if (flush_file()) return true;
  fence_writes("write_batch_durable: file-flush-failed");
  return fail("file-flush-failed");
#endif
}
// --- end DB::Batch ----------------------------------------------------------

bool DB::check_storage_format(bool may_write, std::string* error) {
  needs_resync_ = false;
  const auto fail = [&](const std::string& why) {
    needs_resync_ = true;
    if (error) {
      *error = "database " + path_ + ": " + why +
               ", so it needs a resync: stop the node, keep keystore/, peers.dat and addrman.dat, move the "
               "rest of the directory aside and start again (docs/operations/QUICK_START.md, section 8)";
    }
    close();
    return false;
  };
  if (const auto stored = get(key_storage_format()); stored.has_value()) {
    std::uint32_t version = 0;
    if (!codec::parse_exact(*stored, [&](codec::ByteReader& r) {
          auto v = r.u32le();
          if (!v) return false;
          version = *v;
          return true;
        })) {
      return fail("unreadable storage format record");
    }
    if (version > kStorageFormatVersion) {
      return fail("written by a newer release (storage format " + std::to_string(version) + ", this release reads " +
                  std::to_string(kStorageFormatVersion) + ")");
    }
    if (version < kStorageFormatVersion) {
      return fail("storage format " + std::to_string(version) + " is older than this release's " +
                  std::to_string(kStorageFormatVersion));
    }
    return true;
  }
  if (get(key_genesis_hash()).has_value() || get(key_tip()).has_value()) {
    return fail("written by a release before storage format " + std::to_string(kStorageFormatVersion));
  }
  if (!may_write) return true;  // empty: nothing to misread
  codec::ByteWriter w;
  w.u32le(kStorageFormatVersion);
  if (!put(key_storage_format(), w.take())) {
    if (error) *error = "database " + path_ + ": cannot record the storage format";
    close();
    return false;
  }
  return true;
}

bool DB::open(const std::string& path, std::string* error) {
  path_ = expand_user_home(path);
  (void)ensure_private_dir(path_);
  readonly_ = false;
#ifdef SC_HAS_ROCKSDB
  std::error_code ec;
  std::filesystem::create_directories(path_, ec);
  rocks_ = std::make_unique<RocksImpl>();
  rocksdb::Options options = build_rocksdb_options();
  options.create_if_missing = true;
  std::unique_ptr<rocksdb::DB> raw;
  auto s = open_rocksdb_rw(options, path_, &raw);
  if (!s.ok()) {
    if (error) *error = s.ToString();
    return false;
  }
  rocks_->db = std::move(raw);
  return check_storage_format(/*may_write=*/true, error);
#else
  std::error_code ec;
  std::filesystem::create_directories(path_, ec);
  if (!load_file()) {
    if (error) *error = "in-memory fallback store: load_file failed";
    return false;
  }
  return check_storage_format(/*may_write=*/true, error);
#endif
}

bool DB::open_readonly(const std::string& path, std::string* error) {
  path_ = expand_user_home(path);
  (void)ensure_private_dir(path_);
  readonly_ = true;
#ifdef SC_HAS_ROCKSDB
  std::error_code ec;
  std::filesystem::create_directories(path_, ec);
  rocks_ = std::make_unique<RocksImpl>();
  rocksdb::Options options = build_rocksdb_options();
  options.create_if_missing = false;
  options.info_log = std::make_shared<DiscardingRocksLogger>();
  std::unique_ptr<rocksdb::DB> raw;
  auto s = open_rocksdb_ro(options, path_, &raw);
  if (!s.ok()) {
    if (error) *error = s.ToString();
    return false;
  }
  rocks_->db = std::move(raw);
  return check_storage_format(/*may_write=*/false, error);
#else
  std::error_code ec;
  std::filesystem::create_directories(path_, ec);
  if (!load_file()) {
    if (error) *error = "in-memory fallback store: load_file failed";
    return false;
  }
  return check_storage_format(/*may_write=*/false, error);
#endif
}

bool DB::open_secondary(const std::string& path, const std::string& secondary_path, std::string* error) {
#ifdef SC_HAS_ROCKSDB
  path_ = expand_user_home(path);
  readonly_ = true;
  const std::string secondary = expand_user_home(secondary_path);
  std::error_code ec;
  std::filesystem::create_directories(secondary, ec);
  (void)ensure_private_dir(secondary);
  rocks_ = std::make_unique<RocksImpl>();
  rocksdb::Options options = build_rocksdb_options();
  options.create_if_missing = false;
  options.max_open_files = -1;  // required by secondary instances
  // The lightserver catches up before every request, and each catch-up that finds new writes logs
  // "Last sequence is N" at info level: the log grew with request count. Keep warnings and errors.
  options.info_log_level = rocksdb::InfoLogLevel::WARN_LEVEL;
  std::unique_ptr<rocksdb::DB> raw;
  auto s = open_rocksdb_secondary(options, path_, secondary, &raw);
  if (s.ok()) rocks_->db = std::move(raw);
  if (!s.ok()) {
    rocks_.reset();
    if (error) *error = s.ToString();
    return false;
  }
  secondary_ = true;
  return check_storage_format(/*may_write=*/false, error);
#else
  (void)secondary_path;
  return open_readonly(path, error);
#endif
}

bool DB::catch_up_with_primary() {
#ifdef SC_HAS_ROCKSDB
  if (!secondary_ || !rocks_ || !rocks_->db) return false;
  return rocks_->db->TryCatchUpWithPrimary().ok();
#else
  return load_file();
#endif
}

bool DB::put(const std::string& key, const Bytes& value) {
  if (readonly_ || writes_fenced()) return false;
#ifdef SC_HAS_ROCKSDB
  if (!rocks_ || !rocks_->db) return false;  // closed or never opened
  auto s = rocks_->db->Put(rocksdb::WriteOptions(), key, rocksdb::Slice(reinterpret_cast<const char*>(value.data()), value.size()));
  return s.ok() || fail_write("put" + key_tag(key) + ": " + s.ToString());
#else
  mem_[key] = value;
  return flush_file() || fail_write("put" + key_tag(key) + ": file-flush-failed");
#endif
}

bool DB::put_many(const std::vector<std::pair<std::string, Bytes>>& entries, bool disable_wal) {
  if (readonly_ || writes_fenced()) return false;
  if (entries.empty()) return true;
#ifdef SC_HAS_ROCKSDB
  if (!rocks_ || !rocks_->db) return false;  // closed or never opened
  rocksdb::WriteBatch batch;
  for (const auto& [key, value] : entries) {
    const auto status =
        batch.Put(key, rocksdb::Slice(reinterpret_cast<const char*>(value.data()), value.size()));
    if (!status.ok()) return false;
  }
  rocksdb::WriteOptions opts;
  opts.disableWAL = disable_wal;
  auto status = rocks_->db->Write(opts, &batch);
  return status.ok() || fail_write("put_many: " + status.ToString());
#else
  for (const auto& [key, value] : entries) mem_[key] = value;
  return flush_file() || fail_write("put_many: file-flush-failed");
#endif
}

bool DB::set_bootstrap_ingest_mode(bool enabled) {
#ifdef SC_HAS_ROCKSDB
  if (!rocks_ || !rocks_->db) return false;
  const auto reset_baseline = [this]() -> bool {
    // Everything here must reset to the same values build_rocksdb_options() established
    // when this DB was opened, not independent hardcoded literals -- otherwise every
    // bootstrap-ingest-mode cycle silently undoes the Step 3 compaction tuning the
    // moment ingest mode turns back off, which is exactly the "normal runtime" state
    // the node spends most of its life in. max_background_jobs/bytes_per_sync/
    // delayed_write_rate are DBOptions (DB-wide), set via SetDBOptions; the
    // level-style compaction bundle (write_buffer_size and friends) is
    // ColumnFamilyOptions, set via SetOptions on the default CF.
    const auto delayed_write_rate = env_u64_or_default("FINALIS_DB_DELAYED_WRITE_RATE_BYTES_S", 32ULL * 1024 * 1024,
                                                        1024 * 1024, 512ULL * 1024 * 1024);
    const auto db_opts = rocks_->db->SetDBOptions({
        {"max_background_jobs", std::to_string(rocksdb_target_parallelism())},
        {"bytes_per_sync", "0"},
        {"delayed_write_rate", std::to_string(delayed_write_rate)},
    });
    if (!db_opts.ok()) return false;
    const auto tuning = level_style_cf_tuning_for_budget(rocksdb_target_memtable_budget_mb() * 1024ULL * 1024ULL);
    const auto cf_opts = rocks_->db->SetOptions(
        rocks_->db->DefaultColumnFamily(),
        {{"write_buffer_size", std::to_string(tuning.write_buffer_size)},
         {"max_write_buffer_number", std::to_string(tuning.max_write_buffer_number)},
         {"min_write_buffer_number_to_merge", std::to_string(tuning.min_write_buffer_number_to_merge)},
         {"level0_file_num_compaction_trigger", std::to_string(tuning.level0_file_num_compaction_trigger)},
         {"target_file_size_base", std::to_string(tuning.target_file_size_base)},
         {"max_bytes_for_level_base", std::to_string(tuning.max_bytes_for_level_base)},
         {"level0_slowdown_writes_trigger", std::to_string(kRocksDbLevel0SlowdownWritesTrigger)},
         {"level0_stop_writes_trigger", std::to_string(kRocksDbLevel0StopWritesTrigger)}});
    return cf_opts.ok();
  };
  if (enabled) {
    const auto max_background_jobs =
        env_u64_or_default("FINALIS_INGEST_MAX_BACKGROUND_JOBS", 8, 2, 128);
    const auto bytes_per_sync =
        env_u64_or_default("FINALIS_INGEST_BYTES_PER_SYNC", 1048576, 0, 64ULL * 1024ULL * 1024ULL);
    const auto write_buffer_mb =
        env_u64_or_default("FINALIS_INGEST_WRITE_BUFFER_MB", 128, 32, 4096);
    const auto max_write_buffers =
        env_u64_or_default("FINALIS_INGEST_MAX_WRITE_BUFFERS", 6, 2, 64);
    const auto min_write_buffers_to_merge =
        env_u64_or_default("FINALIS_INGEST_MIN_WRITE_BUFFERS_TO_MERGE", 2, 1, 16);
    const auto l0_compaction_trigger =
        env_u64_or_default("FINALIS_INGEST_L0_COMPACTION_TRIGGER", 8, 2, 64);
    const auto target_file_size_mb =
        env_u64_or_default("FINALIS_INGEST_TARGET_FILE_SIZE_MB", 128, 32, 2048);

    const auto db_opts = rocks_->db->SetDBOptions({
        {"max_background_jobs", std::to_string(max_background_jobs)},
        {"bytes_per_sync", std::to_string(bytes_per_sync)},
    });
    if (!db_opts.ok()) {
      (void)reset_baseline();
      return false;
    }
    const auto cf_opts = rocks_->db->SetOptions(rocks_->db->DefaultColumnFamily(),
                                                {{"write_buffer_size", std::to_string(write_buffer_mb * 1024ULL * 1024ULL)},
                                                 {"max_write_buffer_number", std::to_string(max_write_buffers)},
                                                 {"min_write_buffer_number_to_merge", std::to_string(min_write_buffers_to_merge)},
                                                 {"level0_file_num_compaction_trigger", std::to_string(l0_compaction_trigger)},
                                                 {"target_file_size_base", std::to_string(target_file_size_mb * 1024ULL * 1024ULL)}});
    if (!cf_opts.ok()) {
      (void)reset_baseline();
      return false;
    }
    return true;
  }

  // Reset to conservative baseline for normal runtime.
  return reset_baseline();
#else
  (void)enabled;
  return true;
#endif
}

std::optional<Bytes> DB::get(const std::string& key) const {
#ifdef SC_HAS_ROCKSDB
  if (!rocks_ || !rocks_->db) return std::nullopt;  // closed or never opened
  std::string v;
  auto s = rocks_->db->Get(rocksdb::ReadOptions(), key, &v);
  // SECURITY: a corrupted record must not read as "missing" (e.g. an absent UTXO or checkpoint),
  // which would silently diverge derived state. Fail-stop; recovery is an operator decision.
  if (s.IsCorruption()) {
    std::cerr << "finalized-state-invariant-violation source=db-read-corruption status=" << s.ToString() << "\n";
    std::abort();
  }
  if (!s.ok()) return std::nullopt;
  return Bytes(v.begin(), v.end());
#else
  auto it = mem_.find(key);
  if (it == mem_.end()) return std::nullopt;
  return it->second;
#endif
}

bool DB::erase(const std::string& key) {
  if (readonly_ || writes_fenced()) return false;
#ifdef SC_HAS_ROCKSDB
  if (!rocks_ || !rocks_->db) return false;  // closed or never opened
  auto s = rocks_->db->Delete(rocksdb::WriteOptions(), key);
  return s.ok() || fail_write("erase: " + s.ToString());
#else
  mem_.erase(key);
  return flush_file() || fail_write("erase: file-flush-failed");
#endif
}

std::map<std::string, Bytes> DB::scan_prefix(const std::string& prefix) const {
  std::map<std::string, Bytes> out;
#ifdef SC_HAS_ROCKSDB
  if (!rocks_ || !rocks_->db) return {};  // closed or never opened
  std::unique_ptr<rocksdb::Iterator> it(rocks_->db->NewIterator(rocksdb::ReadOptions()));
  for (it->Seek(prefix); it->Valid(); it->Next()) {
    std::string k = it->key().ToString();
    if (k.rfind(prefix, 0) != 0) break;
    out[k] = Bytes(it->value().data(), it->value().data() + it->value().size());
  }
  // An iterator error ends Valid() early; a truncated scan must not pass as a complete one.
  if (const auto s = it->status(); s.IsCorruption()) {
    std::cerr << "finalized-state-invariant-violation source=db-scan-corruption status=" << s.ToString() << "\n";
    std::abort();
  }
#else
  for (const auto& [k, v] : mem_) {
    if (k.rfind(prefix, 0) == 0) out[k] = v;
  }
#endif
  return out;
}

bool DB::set_tip(const TipState& tip) { return put(key_tip(), serialize_tip(tip)); }

std::optional<TipState> DB::get_tip() const {
  auto b = get(key_tip());
  if (!b.has_value()) return std::nullopt;
  return parse_tip(*b);
}

bool DB::put_finality_certificate(const FinalityCertificate& cert) {
  if (auto existing = get_finality_certificate_by_height(cert.height); existing.has_value()) {
    if (existing->frontier_transition_id != cert.frontier_transition_id || existing->serialize() != cert.serialize()) {
      std::cerr << "finalized-state-invariant-violation source=db-write-finality-certificate height=" << cert.height
                << " existing_hash=" << hex_encode(Bytes(existing->frontier_transition_id.begin(), existing->frontier_transition_id.end()))
                << " conflicting_hash=" << hex_encode(Bytes(cert.frontier_transition_id.begin(), cert.frontier_transition_id.end())) << "\n";
      return false;
    }
  }
  const Bytes bytes = cert.serialize();
  return put(key_finality_certificate_height(cert.height), bytes);
}

std::optional<Bytes> DB::get_committee_handoff(std::uint64_t next_epoch_start) const {
  return get(key_committee_handoff(next_epoch_start));
}

std::optional<FinalityCertificate> DB::get_finality_certificate_by_height(std::uint64_t height) const {
  auto b = get(key_finality_certificate_height(height));
  if (!b.has_value()) return std::nullopt;
  return FinalityCertificate::parse(*b);
}

bool DB::set_height_hash(std::uint64_t height, const Hash32& hash) {
  if (auto existing = get_height_hash(height); existing.has_value() && *existing != hash) {
    std::cerr << "finalized-state-invariant-violation source=db-write-height-index height=" << height
              << " existing_hash=" << hex_encode(Bytes(existing->begin(), existing->end()))
              << " conflicting_hash=" << hex_encode(Bytes(hash.begin(), hash.end())) << "\n";
    return false;
  }
  return put(key_height(height), Bytes(hash.begin(), hash.end()));
}

std::optional<Hash32> DB::get_height_hash(std::uint64_t height) const {
  auto b = get(key_height(height));
  if (!b.has_value() || b->size() != 32) return std::nullopt;
  Hash32 h{};
  std::copy(b->begin(), b->end(), h.begin());
  return h;
}

bool DB::put_utxo(const OutPoint& op, const TxOut& out) { return put(key_utxo(op), serialize_txout(out)); }
bool DB::put_utxo_v2(const OutPoint& op, const UtxoEntryV2& entry) { return put(key_utxo(op), serialize_utxo_entry_v2(entry)); }
bool DB::erase_utxo(const OutPoint& op) {
  if (readonly_ || writes_fenced()) return false;
#ifdef SC_HAS_ROCKSDB
  if (!rocks_ || !rocks_->db) return false;  // closed or never opened
  auto s = rocks_->db->Delete(rocksdb::WriteOptions(), key_utxo(op));
  return s.ok() || fail_write("erase_utxo: " + s.ToString());
#else
  mem_.erase(key_utxo(op));
  return flush_file() || fail_write("erase_utxo: file-flush-failed");
#endif
}

std::optional<TxOut> DB::get_utxo(const OutPoint& op) const {
  const auto entry = get_utxo_v2(op);
  if (!entry.has_value()) return std::nullopt;
  return transparent_txout_from_utxo_entry(*entry);
}

std::optional<UtxoEntryV2> DB::get_utxo_v2(const OutPoint& op) const {
  auto raw = get(key_utxo(op));
  if (!raw.has_value()) return std::nullopt;
  if (auto parsed = parse_utxo_entry_v2(*raw); parsed.has_value()) return parsed;
  auto legacy = parse_txout(*raw);
  if (!legacy.has_value()) return std::nullopt;
  return UtxoEntryV2{*legacy};
}

std::map<OutPoint, UtxoEntry> DB::load_transparent_utxos() const {
  std::map<OutPoint, UtxoEntry> out;
  for (const auto& [k, v] : scan_prefix(key_utxo_prefix())) {
    auto op_hex = k.substr(2);
    auto op_b = hex_decode(op_hex);
    if (!op_b.has_value()) continue;
    auto op = parse_outpoint(*op_b);
    if (!op.has_value()) continue;
    if (auto entry_v2 = parse_utxo_entry_v2(v); entry_v2.has_value()) {
      const auto transparent = transparent_txout_from_utxo_entry(*entry_v2);
      if (!transparent.has_value()) continue;
      out[*op] = UtxoEntry{*transparent};
      continue;
    }
    auto txout = parse_txout(v);
    if (!txout.has_value()) continue;
    out[*op] = UtxoEntry{*txout};
  }
  return out;
}

std::map<OutPoint, UtxoEntryV2> DB::load_utxos_v2() const {
  std::map<OutPoint, UtxoEntryV2> out;
  for (const auto& [k, v] : scan_prefix(key_utxo_prefix())) {
    auto op_hex = k.substr(2);
    auto op_b = hex_decode(op_hex);
    if (!op_b.has_value()) continue;
    auto op = parse_outpoint(*op_b);
    if (!op.has_value()) continue;
    auto entry = parse_utxo_entry_v2(v);
    if (entry.has_value()) {
      out[*op] = *entry;
      continue;
    }
    auto txout = parse_txout(v);
    if (!txout.has_value()) continue;
    out[*op] = UtxoEntryV2{*txout};
  }
  return out;
}

bool DB::put_validator(const PubKey32& pub, const consensus::ValidatorInfo& info) {
  return put(key_validator(pub), serialize_validator(info));
}

std::map<PubKey32, consensus::ValidatorInfo> DB::load_validators() const {
  std::map<PubKey32, consensus::ValidatorInfo> out;
  for (const auto& [k, v] : scan_prefix(key_validator_prefix())) {
    auto hex = k.substr(2);
    auto b = hex_decode(hex);
    auto info = parse_validator(v);
    if (!b.has_value() || b->size() != 32 || !info.has_value()) continue;
    PubKey32 pub{};
    std::copy(b->begin(), b->end(), pub.begin());
    if (info->operator_id == PubKey32{}) info->operator_id = pub;
    out[pub] = *info;
  }
  return out;
}

bool DB::put_validator_join_request(const Hash32& request_txid, const ValidatorJoinRequest& req) {
  return put(key_validator_join_request(request_txid), serialize_validator_join_request(req));
}

std::map<Hash32, ValidatorJoinRequest> DB::load_validator_join_requests() const {
  std::map<Hash32, ValidatorJoinRequest> out;
  for (const auto& [k, v] : scan_prefix("VJR:")) {
    auto hex = k.substr(4);
    auto b = hex_decode(hex);
    auto req = parse_validator_join_request(v);
    if (!b.has_value() || b->size() != 32 || !req.has_value()) continue;
    Hash32 request_txid{};
    std::copy(b->begin(), b->end(), request_txid.begin());
    out[request_txid] = *req;
  }
  return out;
}

consensus::UpgradeRecords DB::load_upgrade_records() const {
  consensus::UpgradeRecords out;
  const auto prefix = key_upgrade_record_prefix();
  for (const auto& [k, v] : scan_prefix(prefix)) {
    auto b = hex_decode(k.substr(prefix.size()));
    auto rec = consensus::parse_upgrade_record(v);
    if (!b.has_value() || b->size() != 32 || !rec.has_value()) continue;  // fast start then fails its commitment check
    Hash32 id{};
    std::copy(b->begin(), b->end(), id.begin());
    out[id] = std::move(*rec);
  }
  return out;
}

bool DB::put_slashing_record(const SlashingRecord& rec) {
  return put(key_slashing_record(rec.record_id), serialize_slashing_record(rec));
}

std::map<Hash32, SlashingRecord> DB::load_slashing_records() const {
  std::map<Hash32, SlashingRecord> out;
  for (const auto& [k, v] : scan_prefix("SL:")) {
    auto rec = parse_slashing_record(v);
    if (!rec.has_value()) continue;
    out[rec->record_id] = *rec;
  }
  return out;
}

bool DB::put_ingress_equivocation_evidence(const IngressEquivocationEvidence& rec) {
  const auto key = key_ingress_equivocation(rec.epoch, rec.lane, rec.seq);
  const Bytes bytes = serialize_ingress_equivocation_evidence(rec);
  if (auto existing = get(key); existing.has_value()) {
    if (*existing != bytes) {
      std::cerr << "finalized-state-invariant-violation source=db-write-ingress-equivocation epoch=" << rec.epoch
                << " lane=" << rec.lane << " seq=" << rec.seq << " detail=conflicting-rewrite\n";
      return false;
    }
    return true;
  }
  return put(key, bytes);
}

std::optional<IngressEquivocationEvidence> DB::get_ingress_equivocation_evidence(std::uint64_t epoch, std::uint32_t lane,
                                                                                  std::uint64_t seq) const {
  auto b = get(key_ingress_equivocation(epoch, lane, seq));
  if (!b.has_value()) return std::nullopt;
  return parse_ingress_equivocation_evidence(*b);
}

std::map<Hash32, IngressEquivocationEvidence> DB::load_ingress_equivocation_evidence() const {
  std::map<Hash32, IngressEquivocationEvidence> out;
  for (const auto& [_, v] : scan_prefix(key_ingress_equivocation_prefix())) {
    auto rec = parse_ingress_equivocation_evidence(v);
    if (!rec.has_value()) continue;
    out[rec->evidence_id] = *rec;
  }
  return out;
}

bool DB::put_finalized_committee_checkpoint(const FinalizedCommitteeCheckpoint& checkpoint) {
  return put(key_finalized_committee_checkpoint(checkpoint.epoch_start_height),
             serialize_finalized_committee_checkpoint(checkpoint));
}

std::optional<FinalizedCommitteeCheckpoint> DB::get_finalized_committee_checkpoint(std::uint64_t epoch_start_height) const {
  auto b = get(key_finalized_committee_checkpoint(epoch_start_height));
  if (!b.has_value()) return std::nullopt;
  return parse_finalized_committee_checkpoint(*b);
}

std::map<std::uint64_t, FinalizedCommitteeCheckpoint> DB::load_finalized_committee_checkpoints() const {
  std::map<std::uint64_t, FinalizedCommitteeCheckpoint> out;
  for (const auto& [_, v] : scan_prefix("CE:")) {
    auto checkpoint = parse_finalized_committee_checkpoint(v);
    if (!checkpoint.has_value()) continue;
    out[checkpoint->epoch_start_height] = *checkpoint;
  }
  return out;
}

bool DB::put_epoch_reward_settlement(const EpochRewardSettlementState& state) {
  return put(key_epoch_reward_settlement(state.epoch_start_height), serialize_epoch_reward_settlement(state));
}

std::optional<EpochRewardSettlementState> DB::get_epoch_reward_settlement(std::uint64_t epoch_start_height) const {
  auto b = get(key_epoch_reward_settlement(epoch_start_height));
  if (!b.has_value()) return std::nullopt;
  return parse_epoch_reward_settlement(*b);
}

std::map<std::uint64_t, EpochRewardSettlementState> DB::load_epoch_reward_settlements() const {
  std::map<std::uint64_t, EpochRewardSettlementState> out;
  for (const auto& [_, v] : scan_prefix("ER:")) {
    auto state = parse_epoch_reward_settlement(v);
    if (!state.has_value()) continue;
    out[state->epoch_start_height] = *state;
  }
  return out;
}

bool DB::put_protocol_reserve_balance(std::uint64_t balance_units) {
  codec::ByteWriter w;
  w.u64le(balance_units);
  return put(key_protocol_reserve_balance(), w.take());
}

std::optional<std::uint64_t> DB::get_protocol_reserve_balance() const {
  auto b = get(key_protocol_reserve_balance());
  if (!b.has_value()) return std::nullopt;
  std::optional<std::uint64_t> out;
  if (!codec::parse_exact(*b, [&](codec::ByteReader& r) {
        auto value = r.u64le();
        if (!value || !r.eof()) return false;
        out = value;
        return true;
      })) {
    return std::nullopt;
  }
  return out;
}

std::optional<std::uint64_t> DB::get_base_fee_per_kib() const {
  auto b = get(key_base_fee_per_kib());
  if (!b.has_value()) return std::nullopt;
  std::optional<std::uint64_t> out;
  if (!codec::parse_exact(*b, [&](codec::ByteReader& r) {
        auto value = r.u64le();
        if (!value || !r.eof()) return false;
        out = value;
        return true;
      })) {
    return std::nullopt;
  }
  return out;
}

std::optional<std::uint64_t> DB::get_confidential_pool_value() const {
  auto b = get(key_confidential_pool_value());
  if (!b.has_value()) return std::nullopt;
  std::optional<std::uint64_t> out;
  if (!codec::parse_exact(*b, [&](codec::ByteReader& r) {
        auto value = r.u64le();
        if (!value || !r.eof()) return false;
        out = value;
        return true;
      })) {
    return std::nullopt;
  }
  return out;
}

bool DB::put_epoch_ticket(const consensus::EpochTicket& ticket) { return put(key_epoch_ticket(ticket), serialize_epoch_ticket(ticket)); }

std::vector<consensus::EpochTicket> DB::load_epoch_tickets(std::uint64_t epoch) const {
  std::vector<consensus::EpochTicket> out;
  for (const auto& [_, v] : scan_prefix(key_epoch_ticket_prefix(epoch))) {
    auto ticket = parse_epoch_ticket(v);
    if (!ticket.has_value()) continue;
    out.push_back(*ticket);
  }
  std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
    if (a.work_hash != b.work_hash) return a.work_hash < b.work_hash;
    if (a.participant_pubkey != b.participant_pubkey) return a.participant_pubkey < b.participant_pubkey;
    if (a.nonce != b.nonce) return a.nonce < b.nonce;
    return a.source_height < b.source_height;
  });
  return out;
}

std::vector<std::uint64_t> DB::load_epoch_ticket_epochs() const {
  std::vector<std::uint64_t> out;
  std::optional<std::uint64_t> last;
  for (const auto& [k, _] : scan_prefix("ET:")) {
    if (k.size() < 19) continue;
    const std::string epoch_hex = k.substr(3, 16);
    const auto b = hex_decode(epoch_hex);
    if (!b.has_value() || b->size() != 8) continue;
    const Bytes& epoch_bytes = *b;
    std::uint64_t epoch = 0;
    for (std::size_t i = 0; i < 8; ++i) epoch = (epoch << 8) | epoch_bytes[i];
    if (last.has_value() && *last == epoch) continue;
    out.push_back(epoch);
    last = epoch;
  }
  return out;
}

bool DB::put_best_epoch_ticket(const consensus::EpochBestTicket& ticket) {
  return put(key_best_epoch_ticket(ticket.epoch, ticket.participant_pubkey), serialize_epoch_ticket(ticket));
}

std::map<PubKey32, consensus::EpochBestTicket> DB::load_best_epoch_tickets(std::uint64_t epoch) const {
  std::map<PubKey32, consensus::EpochBestTicket> out;
  const std::string prefix = "EB:" + key_epoch_prefix(epoch) + ":";
  for (const auto& [_, v] : scan_prefix(prefix)) {
    auto ticket = parse_epoch_ticket(v);
    if (!ticket.has_value()) continue;
    out[ticket->participant_pubkey] = *ticket;
  }
  return out;
}

bool DB::clear_best_epoch_tickets(std::uint64_t epoch) {
  if (readonly_ || writes_fenced()) return false;
  const std::string prefix = "EB:" + key_epoch_prefix(epoch) + ":";
#ifdef SC_HAS_ROCKSDB
  if (!rocks_ || !rocks_->db) return false;  // closed or never opened
  std::vector<std::string> keys;
  for (const auto& [k, _] : scan_prefix(prefix)) keys.push_back(k);
  for (const auto& k : keys) {
    auto s = rocks_->db->Delete(rocksdb::WriteOptions(), k);
    if (!s.ok()) return fail_write("clear_best_epoch_tickets: " + s.ToString());
  }
  return true;
#else
  for (const auto& [k, _] : scan_prefix(prefix)) mem_.erase(k);
  return flush_file() || fail_write("clear_best_epoch_tickets: file-flush-failed");
#endif
}

bool DB::put_epoch_committee_snapshot(const consensus::EpochCommitteeSnapshot& snapshot) {
  return put(key_epoch_committee_snapshot(snapshot.epoch), serialize_epoch_committee_snapshot(snapshot));
}

std::optional<consensus::EpochCommitteeSnapshot> DB::get_epoch_committee_snapshot(std::uint64_t epoch) const {
  auto b = get(key_epoch_committee_snapshot(epoch));
  if (!b.has_value()) return std::nullopt;
  return parse_epoch_committee_snapshot(*b);
}

std::map<std::uint64_t, consensus::EpochCommitteeSnapshot> DB::load_epoch_committee_snapshots() const {
  std::map<std::uint64_t, consensus::EpochCommitteeSnapshot> out;
  for (const auto& [_, v] : scan_prefix("EC:")) {
    auto snapshot = parse_epoch_committee_snapshot(v);
    if (!snapshot.has_value()) continue;
    out[snapshot->epoch] = *snapshot;
  }
  return out;
}

bool DB::put_epoch_committee_freeze_marker(const EpochCommitteeFreezeMarker& marker) {
  return put(key_epoch_committee_freeze_marker(marker.epoch), serialize_epoch_committee_freeze_marker(marker));
}

std::optional<EpochCommitteeFreezeMarker> DB::get_epoch_committee_freeze_marker(std::uint64_t epoch) const {
  auto b = get(key_epoch_committee_freeze_marker(epoch));
  if (!b.has_value()) return std::nullopt;
  return parse_epoch_committee_freeze_marker(*b);
}

std::map<std::uint64_t, EpochCommitteeFreezeMarker> DB::load_epoch_committee_freeze_markers() const {
  std::map<std::uint64_t, EpochCommitteeFreezeMarker> out;
  for (const auto& [_, v] : scan_prefix("ECF:")) {
    auto marker = parse_epoch_committee_freeze_marker(v);
    if (!marker.has_value()) continue;
    out[marker->epoch] = *marker;
  }
  return out;
}

bool DB::put_node_runtime_status_snapshot(const NodeRuntimeStatusSnapshot& snapshot) {
  return put(key_node_runtime_status_snapshot(), serialize_node_runtime_status_snapshot(snapshot));
}

std::optional<NodeRuntimeStatusSnapshot> DB::get_node_runtime_status_snapshot() const {
  auto b = get(key_node_runtime_status_snapshot());
  if (!b.has_value()) return std::nullopt;
  return parse_node_runtime_status_snapshot(*b);
}

bool DB::put_adaptive_epoch_telemetry(const AdaptiveEpochTelemetry& telemetry) {
  return put(key_adaptive_epoch_telemetry(telemetry.epoch_start_height), serialize_adaptive_epoch_telemetry(telemetry));
}

std::optional<AdaptiveEpochTelemetry> DB::get_adaptive_epoch_telemetry(std::uint64_t epoch_start_height) const {
  auto b = get(key_adaptive_epoch_telemetry(epoch_start_height));
  if (!b.has_value()) return std::nullopt;
  return parse_adaptive_epoch_telemetry(*b);
}

std::map<std::uint64_t, AdaptiveEpochTelemetry> DB::load_adaptive_epoch_telemetry() const {
  std::map<std::uint64_t, AdaptiveEpochTelemetry> out;
  for (const auto& [_, v] : scan_prefix("AT:")) {
    auto telemetry = parse_adaptive_epoch_telemetry(v);
    if (!telemetry.has_value()) continue;
    out[telemetry->epoch_start_height] = *telemetry;
  }
  return out;
}

bool DB::put_availability_persistent_state(const availability::AvailabilityPersistentState& state) {
  return put(key_availability_persistent_state(), state.serialize());
}

std::optional<availability::AvailabilityPersistentState> DB::get_availability_persistent_state() const {
  auto b = get(key_availability_persistent_state());
  if (!b.has_value()) return std::nullopt;
  return availability::AvailabilityPersistentState::parse(*b);
}

bool DB::put_consensus_state_commitment_cache(const ConsensusStateCommitmentCache& cache) {
  return put(key_consensus_state_commitment_cache(), serialize_consensus_state_commitment_cache(cache));
}

std::optional<ConsensusStateCommitmentCache> DB::get_consensus_state_commitment_cache() const {
  auto b = get(key_consensus_state_commitment_cache());
  if (!b.has_value()) return std::nullopt;
  return parse_consensus_state_commitment_cache(*b);
}

bool DB::put_validator_onboarding_record(const PubKey32& pub, const Bytes& value) {
  return put(key_validator_onboarding(pub), value);
}

std::optional<Bytes> DB::get_validator_onboarding_record(const PubKey32& pub) const {
  return get(key_validator_onboarding(pub));
}

std::map<PubKey32, Bytes> DB::load_validator_onboarding_records() const {
  std::map<PubKey32, Bytes> out;
  for (const auto& [k, v] : scan_prefix("VO:")) {
    auto hex = k.substr(3);
    auto pub = hex_decode(hex);
    if (!pub.has_value() || pub->size() != 32) continue;
    PubKey32 key{};
    std::copy(pub->begin(), pub->end(), key.begin());
    out.emplace(key, v);
  }
  return out;
}

bool DB::erase_validator_onboarding_record(const PubKey32& pub) {
  return erase(key_validator_onboarding(pub));
}

bool DB::put_tx_index(const Hash32& txid, std::uint64_t height, std::uint32_t tx_index, const Bytes& tx_bytes) {
  codec::ByteWriter w;
  w.u64le(height);
  w.u32le(tx_index);
  w.u8(kTxIndexInlineBytes);
  w.varbytes(tx_bytes);
  // The index now holds the bytes; the certified-ingress copy is redundant (get_ingress_bytes).
  return put(key_txidx(txid), w.take()) && erase(key_ingress_bytes(txid));
}

std::optional<std::uint64_t> DB::get_rejected_tx_height(const Hash32& txid) const {
  auto b = get(key_rejected_tx(txid));
  if (!b.has_value()) return std::nullopt;
  std::uint64_t height = 0;
  if (!codec::parse_exact(*b, [&](codec::ByteReader& r) {
        auto h = r.u64le();
        if (!h) return false;
        height = *h;
        return true;
      })) {
    return std::nullopt;
  }
  return height;
}

std::vector<TimedSettlementRow> DB::get_timed_settlements(std::uint64_t height) const {
  std::vector<TimedSettlementRow> out;
  auto b = get(key_timed_settlements(height));
  if (!b.has_value()) return out;
  if (!codec::parse_exact(*b, [&](codec::ByteReader& r) {
        auto count = r.varint();
        if (!count) return false;
        for (std::uint64_t i = 0; i < *count; ++i) {
          TimedSettlementRow row;
          auto txid = r.bytes_fixed<32>();
          auto outcome = r.u8();
          auto has_body = r.u8();
          if (!txid || !outcome || !has_body || *outcome > 3 || *has_body > 1) return false;
          row.timed_txid = *txid;
          row.outcome = static_cast<TimedSettlementOutcome>(*outcome);
          if (*has_body == 1) {
            auto body = r.bytes_fixed<32>();
            if (!body) return false;
            row.body_txid = *body;
          }
          out.push_back(row);
        }
        return true;
      })) {
    return {};
  }
  return out;
}

std::optional<std::uint64_t> DB::get_timed_settlement_height(const Hash32& timed_txid) const {
  auto b = get(key_timed_settlement_height(timed_txid));
  if (!b.has_value()) return std::nullopt;
  std::uint64_t height = 0;
  if (!codec::parse_exact(*b, [&](codec::ByteReader& r) {
        auto h = r.u64le();
        if (!h) return false;
        height = *h;
        return true;
      })) {
    return std::nullopt;
  }
  return height;
}

std::optional<DB::TimedRevealLocation> DB::get_timed_reveal(const Hash32& timed_txid) const {
  auto b = get(key_timed_reveal(timed_txid));
  if (!b.has_value()) return std::nullopt;
  TimedRevealLocation out;
  if (!codec::parse_exact(*b, [&](codec::ByteReader& r) {
        auto h = r.u64le();
        auto data = r.varbytes();
        if (!h || !data) return false;
        out.height = *h;
        out.data = std::move(*data);
        return true;
      })) {
    return std::nullopt;
  }
  return out;
}

std::optional<std::uint64_t> DB::get_settlement_height(const Hash32& txid) const {
  auto b = get(key_settlement_txid(txid));
  if (!b.has_value()) return std::nullopt;
  std::uint64_t height = 0;
  if (!codec::parse_exact(*b, [&](codec::ByteReader& r) {
        auto h = r.u64le();
        if (!h) return false;
        height = *h;
        return true;
      })) {
    return std::nullopt;
  }
  return height;
}

std::optional<DB::TxLocation> DB::get_tx_index(const Hash32& txid) const {
  auto b = get(key_txidx(txid));
  if (!b.has_value()) return std::nullopt;
  TxLocation out;
  std::optional<std::uint64_t> record_seq;
  if (!codec::parse_exact(*b, [&](codec::ByteReader& r) {
        auto h = r.u64le();
        auto i = r.u32le();
        auto kind = r.u8();
        if (!h || !i || !kind) return false;
        out.height = *h;
        out.tx_index = *i;
        if (*kind == kTxIndexFinalizedRecord) {
          auto seq = r.u64le();
          if (!seq) return false;
          record_seq = *seq;
          return true;
        }
        if (*kind != kTxIndexInlineBytes) return false;
        auto tx = r.varbytes();
        if (!tx) return false;
        out.tx_bytes = *tx;
        return true;
      })) {
    return std::nullopt;
  }
  if (record_seq.has_value()) {
    auto record = get_ingress_record(*record_seq);
    if (!record.has_value()) return std::nullopt;  // never another transaction's bytes
    out.tx_bytes = std::move(*record);
  }
  return out;
}

bool DB::put_ingress_record(std::uint64_t seq, const Bytes& record_bytes) {
  const auto key = key_ingress_record(seq);
  if (auto existing = get(key); existing.has_value() && *existing != record_bytes) {
    std::cerr << "finalized-state-invariant-violation source=db-write-ingress-record seq=" << seq << "\n";
    return false;
  }
  return put(key, record_bytes);
}

std::optional<Bytes> DB::get_ingress_record(std::uint64_t seq) const { return get(key_ingress_record(seq)); }

std::vector<Bytes> DB::load_ingress_slice(std::uint64_t from_exclusive, std::uint64_t to_inclusive) const {
  std::vector<Bytes> out;
  if (to_inclusive <= from_exclusive) return out;
  for (std::uint64_t seq = from_exclusive + 1; seq <= to_inclusive; ++seq) {
    auto record = get_ingress_record(seq);
    if (!record.has_value()) break;
    out.push_back(*record);
  }
  return out;
}

bool DB::ingress_slice_matches(std::uint64_t from_exclusive, const std::vector<Bytes>& ordered_records) const {
  std::uint64_t seq = from_exclusive;
  for (const auto& record_bytes : ordered_records) {
    ++seq;
    auto stored = get_ingress_record(seq);
    if (!stored.has_value() || *stored != record_bytes) return false;
  }
  return true;
}

bool DB::set_finalized_ingress_tip(std::uint64_t seq) {
  if (auto existing = get_finalized_ingress_tip(); existing.has_value() && *existing > seq) {
    std::cerr << "finalized-state-invariant-violation source=db-set-finalized-ingress-tip seq=" << seq
              << " existing=" << *existing << "\n";
    return false;
  }
  codec::ByteWriter w;
  w.u64le(seq);
  return put(key_finalized_ingress_tip(), w.take());
}

bool DB::force_set_finalized_ingress_tip(std::uint64_t seq) {
  codec::ByteWriter w;
  w.u64le(seq);
  return put(key_finalized_ingress_tip(), w.take());
}

std::optional<std::uint64_t> DB::get_finalized_ingress_tip() const {
  auto b = get(key_finalized_ingress_tip());
  if (!b.has_value()) return std::nullopt;
  std::uint64_t out = 0;
  if (!codec::parse_exact(*b, [&](codec::ByteReader& r) {
        auto seq = r.u64le();
        if (!seq) return false;
        out = *seq;
        return true;
      })) {
    return std::nullopt;
  }
  return out;
}

bool DB::put_ingress_certificate(std::uint32_t lane, std::uint64_t seq, const Bytes& cert_bytes) {
  auto cert = IngressCertificate::parse(cert_bytes);
  if (!cert.has_value() || cert->lane != lane || cert->seq != seq) {
    std::cerr << "finalized-state-invariant-violation source=db-write-ingress-certificate lane=" << lane
              << " seq=" << seq << " detail=invalid-certificate\n";
    return false;
  }
  if (!get_ingress_bytes(cert->txid).has_value()) {
    std::cerr << "finalized-state-invariant-violation source=db-write-ingress-certificate lane=" << lane
              << " seq=" << seq << " detail=missing-ingress-bytes\n";
    return false;
  }
  const auto key = key_ingress_certificate(lane, seq);
  if (auto existing = get(key); existing.has_value()) {
    if (*existing != cert_bytes) {
      std::cerr << "finalized-state-invariant-violation source=db-write-ingress-certificate lane=" << lane
                << " seq=" << seq << " detail=conflicting-rewrite\n";
      return false;
    }
    return true;
  }

  auto state = get_lane_state(lane);
  if (state.has_value()) {
    if (seq <= state->max_seq) {
      std::cerr << "finalized-state-invariant-violation source=db-write-ingress-certificate lane=" << lane
                << " seq=" << seq << " existing=" << state->max_seq << " detail=rewind\n";
      return false;
    }
    if (seq != state->max_seq + 1) {
      std::cerr << "finalized-state-invariant-violation source=db-write-ingress-certificate lane=" << lane
                << " seq=" << seq << " existing=" << state->max_seq << " detail=gap\n";
      return false;
    }
    if (cert->prev_lane_root != state->lane_root) {
      std::cerr << "finalized-state-invariant-violation source=db-write-ingress-certificate lane=" << lane
                << " seq=" << seq << " detail=prev-lane-root-mismatch\n";
      return false;
    }
  } else if (seq != 1) {
    std::cerr << "finalized-state-invariant-violation source=db-write-ingress-certificate lane=" << lane
              << " seq=" << seq << " detail=missing-lane-state\n";
    return false;
  }

  return put(key, cert_bytes);
}

bool DB::truncate_ingress_lane(std::uint32_t lane, std::uint64_t keep_through_seq, const LaneState& restored,
                               std::vector<Hash32>* dropped_txids) {
  const auto state = get_lane_state(lane);
  const std::uint64_t tip = state.has_value() ? state->max_seq : 0;
  for (std::uint64_t seq = keep_through_seq + 1; seq <= tip; ++seq) {
    const auto key = key_ingress_certificate(lane, seq);
    if (auto bytes = get(key); bytes.has_value()) {
      if (auto cert = IngressCertificate::parse(*bytes); cert.has_value()) {
        // Never erase the payload of a finalized transaction.
        if (!get_tx_index(cert->txid).has_value() && !erase(key_ingress_bytes(cert->txid))) return false;
        if (dropped_txids) dropped_txids->push_back(cert->txid);
      }
      if (!erase(key)) return false;
    }
  }
  // A deliberate rewind: put_lane_state refuses one, so the state is written directly.
  if (restored.lane != lane || restored.max_seq > tip) return false;
  return put(key_lane_state(lane), restored.serialize());
}

std::optional<Bytes> DB::get_ingress_certificate(std::uint32_t lane, std::uint64_t seq) const {
  return get(key_ingress_certificate(lane, seq));
}

bool DB::put_ingress_bytes(const Hash32& txid, const Bytes& tx_bytes) {
  const auto key = key_ingress_bytes(txid);
  if (auto existing = get_ingress_bytes(txid); existing.has_value()) {
    if (*existing != tx_bytes) {
      std::cerr << "finalized-state-invariant-violation source=db-write-ingress-bytes txid="
                << hex_encode(Bytes(txid.begin(), txid.end())) << "\n";
      return false;
    }
    if (get_tx_index(txid).has_value()) return true;  // finalized: the index already holds them
  }
  return put(key, tx_bytes);
}

// A certified transaction's bytes live under IB: until it is finalized, then only in its tx index:
// put_tx_index drops the IB: copy. Callers see one store either way.
std::optional<Bytes> DB::get_ingress_bytes(const Hash32& txid) const {
  if (auto bytes = get(key_ingress_bytes(txid)); bytes.has_value()) return bytes;
  if (auto loc = get_tx_index(txid); loc.has_value()) return std::move(loc->tx_bytes);
  return std::nullopt;
}

bool DB::append_ingress_record_atomic(const Bytes& cert_bytes, const Bytes& tx_bytes, const LaneState& next_state) {
  const auto cert = IngressCertificate::parse(cert_bytes);
  const auto fail = [&](const char* detail) {
    std::cerr << "finalized-state-invariant-violation source=db-append-ingress-record lane=" << next_state.lane
              << " seq=" << next_state.max_seq << " detail=" << detail << "\n";
    return false;
  };
  if (!cert.has_value()) return fail("invalid-certificate");
  if (next_state.lane != cert->lane || next_state.max_seq != cert->seq) return fail("state-mismatch");
  if (auto existing = get_ingress_bytes(cert->txid); existing.has_value() && *existing != tx_bytes) {
    return fail("conflicting-ingress-bytes");
  }
  if (auto existing = get(key_ingress_certificate(cert->lane, cert->seq)); existing.has_value() && *existing != cert_bytes) {
    return fail("conflicting-rewrite");
  }
  const auto state = get_lane_state(cert->lane);
  if (state.has_value()) {
    if (cert->seq != state->max_seq + 1) return fail("gap");
    if (cert->prev_lane_root != state->lane_root) return fail("prev-lane-root-mismatch");
  } else if (cert->seq != 1) {
    return fail("missing-lane-state");
  }
  Batch batch(*this);
  // A transaction already finalized keeps its bytes in the tx index only (get_ingress_bytes).
  if (!get_tx_index(cert->txid).has_value()) batch.put(key_ingress_bytes(cert->txid), tx_bytes);
  batch.put(key_ingress_certificate(cert->lane, cert->seq), cert_bytes);
  batch.put(key_lane_state(cert->lane), next_state.serialize());
  return write_batch(batch);
}

bool DB::put_lane_state(std::uint32_t lane, const LaneState& state) {
  if (state.lane != lane) {
    std::cerr << "finalized-state-invariant-violation source=db-write-lane-state lane=" << lane
              << " detail=lane-mismatch\n";
    return false;
  }
  const auto key = key_lane_state(lane);
  if (auto existing = get_lane_state(lane); existing.has_value()) {
    if (existing->max_seq > state.max_seq) {
      std::cerr << "finalized-state-invariant-violation source=db-write-lane-state lane=" << lane
                << " seq=" << state.max_seq << " existing=" << existing->max_seq << " detail=rewind\n";
      return false;
    }
    if (existing->max_seq == state.max_seq && *existing != state) {
      std::cerr << "finalized-state-invariant-violation source=db-write-lane-state lane=" << lane
                << " seq=" << state.max_seq << " detail=conflicting-rewrite\n";
      return false;
    }
  }
  return put(key, state.serialize());
}

std::optional<LaneState> DB::get_lane_state(std::uint32_t lane) const {
  auto b = get(key_lane_state(lane));
  if (!b.has_value()) return std::nullopt;
  return LaneState::parse(*b);
}

std::vector<Bytes> DB::load_ingress_lane_range(std::uint32_t lane, std::uint64_t from_seq, std::uint64_t to_seq) const {
  std::vector<Bytes> out;
  if (to_seq < from_seq) return out;
  for (std::uint64_t seq = from_seq; seq <= to_seq; ++seq) {
    auto cert = get_ingress_certificate(lane, seq);
    if (!cert.has_value()) break;
    out.push_back(*cert);
  }
  return out;
}

bool DB::put_frontier_transition(const Hash32& id, const Bytes& transition_bytes) {
  const auto key = key_frontier_transition(id);
  if (auto existing = get(key); existing.has_value() && *existing != transition_bytes) {
    std::cerr << "finalized-state-invariant-violation source=db-write-frontier-transition id="
              << hex_encode(Bytes(id.begin(), id.end())) << "\n";
    return false;
  }
  return put(key, transition_bytes);
}

std::optional<Bytes> DB::get_frontier_transition(const Hash32& id) const { return get(key_frontier_transition(id)); }

bool DB::set_finalized_frontier_height(std::uint64_t height) {
  if (auto existing = get_finalized_frontier_height(); existing.has_value() && *existing > height) {
    std::cerr << "finalized-state-invariant-violation source=db-set-finalized-frontier-height height=" << height
              << " existing=" << *existing << "\n";
    return false;
  }
  codec::ByteWriter w;
  w.u64le(height);
  return put(key_finalized_frontier_height(), w.take());
}

std::optional<std::uint64_t> DB::get_finalized_frontier_height() const {
  auto b = get(key_finalized_frontier_height());
  if (!b.has_value()) return std::nullopt;
  std::uint64_t out = 0;
  if (!codec::parse_exact(*b, [&](codec::ByteReader& r) {
        auto height = r.u64le();
        if (!height) return false;
        out = *height;
        return true;
      })) {
    return std::nullopt;
  }
  return out;
}

bool DB::map_height_to_frontier_transition(std::uint64_t height, const Hash32& id) {
  const auto key = key_frontier_height(height);
  const Bytes value(id.begin(), id.end());
  if (auto existing = get(key); existing.has_value() && *existing != value) {
    std::cerr << "finalized-state-invariant-violation source=db-map-frontier-height height=" << height << "\n";
    return false;
  }
  return put(key, value);
}

std::optional<Hash32> DB::get_frontier_transition_by_height(std::uint64_t height) const {
  auto b = get(key_frontier_height(height));
  if (!b.has_value() || b->size() != 32) return std::nullopt;
  Hash32 out{};
  std::copy(b->begin(), b->end(), out.begin());
  return out;
}

bool DB::put_script_utxo(const Hash32& scripthash, const OutPoint& op, const TxOut& out, std::uint64_t height) {
  codec::ByteWriter w;
  w.u64le(height);
  w.u64le(out.value);
  w.varbytes(out.script_pubkey);
  return put(key_script_utxo(scripthash, op), w.take());
}

bool DB::erase_script_utxo(const Hash32& scripthash, const OutPoint& op) {
  if (readonly_ || writes_fenced()) return false;
#ifdef SC_HAS_ROCKSDB
  if (!rocks_ || !rocks_->db) return false;  // closed or never opened
  auto s = rocks_->db->Delete(rocksdb::WriteOptions(), key_script_utxo(scripthash, op));
  return s.ok() || fail_write("erase_script_utxo: " + s.ToString());
#else
  mem_.erase(key_script_utxo(scripthash, op));
  return flush_file() || fail_write("erase_script_utxo: file-flush-failed");
#endif
}

std::vector<DB::ScriptUtxoEntry> DB::get_script_utxos(const Hash32& scripthash) const {
  std::vector<ScriptUtxoEntry> out;
  const std::string prefix = key_script_utxo_prefix(scripthash);
  for (const auto& [k, v] : scan_prefix(prefix)) {
    const std::string op_hex = k.substr(prefix.size());
    auto op_b = hex_decode(op_hex);
    if (!op_b.has_value()) continue;
    auto op = parse_outpoint(*op_b);
    if (!op.has_value()) continue;

    ScriptUtxoEntry e;
    e.outpoint = *op;
    if (!codec::parse_exact(v, [&](codec::ByteReader& r) {
          auto h = r.u64le();
          auto val = r.u64le();
          auto spk = r.varbytes();
          if (!h || !val || !spk) return false;
          e.height = *h;
          e.value = *val;
          e.script_pubkey = *spk;
          return true;
        })) {
      continue;
    }
    out.push_back(std::move(e));
  }
  std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
    if (a.height != b.height) return a.height < b.height;
    return std::tie(a.outpoint.txid, a.outpoint.index) < std::tie(b.outpoint.txid, b.outpoint.index);
  });
  return out;
}

bool DB::add_script_history(const Hash32& scripthash, std::uint64_t height, const Hash32& txid) {
  return put(key_script_history(scripthash, height, txid), {});
}

bool DB::flush() {
  if (writes_fenced()) return false;
#ifdef SC_HAS_ROCKSDB
  if (!rocks_ || !rocks_->db) return false;
  rocksdb::FlushOptions opts;
  opts.wait = true;
  auto s = rocks_->db->Flush(opts);
  return s.ok() || fail_write("flush: " + s.ToString());
#else
  return flush_file() || fail_write("flush: file-flush-failed");
#endif
}

void DB::close() {
  secondary_ = false;
#ifdef SC_HAS_ROCKSDB
  rocks_.reset();
#else
  mem_.clear();
#endif
}

std::vector<DB::ScriptHistoryEntry> DB::get_script_history(const Hash32& scripthash) const {
  std::vector<ScriptHistoryEntry> out;
  const std::string prefix = key_script_history_prefix(scripthash);
  for (const auto& [k, _] : scan_prefix(prefix)) {
    const std::string rest = k.substr(prefix.size());
    const auto pos = rest.find(':');
    if (pos == std::string::npos) continue;
    const std::string h_hex = rest.substr(0, pos);
    const std::string txid_hex = rest.substr(pos + 1);
    auto hb = hex_decode(h_hex);
    auto tb = hex_decode(txid_hex);
    if (!hb.has_value() || hb->size() != 8 || !tb.has_value() || tb->size() != 32) continue;
    const Bytes& height_bytes = *hb;
    const Bytes& txid_bytes = *tb;

    std::uint64_t height = 0;
    for (size_t i = 0; i < 8; ++i) {
      height = (height << 8) | height_bytes[i];
    }
    Hash32 txid{};
    std::copy(txid_bytes.begin(), txid_bytes.end(), txid.begin());
    out.push_back(ScriptHistoryEntry{txid, height});
  }
  std::sort(out.begin(), out.end(), [](const auto& a, const auto& b) {
    if (a.height != b.height) return a.height < b.height;
    return a.txid < b.txid;
  });
  return out;
}

AdaptiveTelemetrySummary summarize_adaptive_epoch_telemetry(
    const std::map<std::uint64_t, AdaptiveEpochTelemetry>& telemetry_by_epoch, std::size_t window_epochs) {
  AdaptiveTelemetrySummary summary;
  summary.window_epochs = static_cast<std::uint32_t>(window_epochs);
  if (telemetry_by_epoch.empty() || window_epochs == 0) return summary;

  std::vector<const AdaptiveEpochTelemetry*> ordered;
  ordered.reserve(telemetry_by_epoch.size());
  for (const auto& [_, telemetry] : telemetry_by_epoch) ordered.push_back(&telemetry);
  const std::size_t begin = ordered.size() > window_epochs ? (ordered.size() - window_epochs) : 0;
  const std::size_t samples = ordered.size() - begin;
  summary.sample_count = static_cast<std::uint32_t>(samples);
  if (samples == 0) return summary;

  for (std::size_t i = begin; i < ordered.size(); ++i) {
    const auto& current = *ordered[i];
    if (current.derivation_mode == FinalizedCommitteeDerivationMode::FALLBACK) ++summary.fallback_epochs;
    if (current.fallback_sticky) ++summary.sticky_fallback_epochs;
  }
  summary.fallback_rate_bps =
      static_cast<std::uint32_t>((static_cast<std::uint64_t>(summary.fallback_epochs) * 10000ULL) / samples);
  summary.sticky_fallback_rate_bps =
      static_cast<std::uint32_t>((static_cast<std::uint64_t>(summary.sticky_fallback_epochs) * 10000ULL) / samples);

  const auto& latest = *ordered.back();
  summary.near_threshold_operation = latest.slack <= 1;
  summary.prolonged_expand_buildup =
      latest.adaptive_target_committee_size == 16 && latest.target_expand_streak >= 3;
  summary.prolonged_contract_buildup =
      latest.adaptive_target_committee_size == 24 && latest.target_contract_streak >= 5;
  summary.repeated_sticky_fallback = summary.sticky_fallback_epochs >= 2;

  for (std::size_t i = begin + 1; i < ordered.size(); ++i) {
    const auto& prev = *ordered[i - 1];
    const auto& current = *ordered[i];
    if (current.adaptive_min_bond > prev.adaptive_min_bond && current.qualified_depth + 2 <= prev.qualified_depth) {
      summary.depth_collapse_after_bond_increase = true;
      break;
    }
  }
  return summary;
}

#ifndef SC_HAS_ROCKSDB
bool DB::flush_file() const {
  codec::ByteWriter w;
  w.varint(mem_.size());
  for (const auto& [k, v] : mem_) {
    w.varbytes(Bytes(k.begin(), k.end()));
    w.varbytes(v);
  }
  std::ofstream f(path_ + "/kv.bin", std::ios::binary | std::ios::trunc);
  if (!f.good()) return false;
  const auto& d = w.data();
  f.write(reinterpret_cast<const char*>(d.data()), static_cast<std::streamsize>(d.size()));
  return f.good();
}

bool DB::load_file() {
  mem_.clear();
  std::ifstream f(path_ + "/kv.bin", std::ios::binary);
  if (!f.good()) return true;
  std::vector<char> raw((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  Bytes b(raw.begin(), raw.end());
  codec::ByteReader r(b);
  auto n = r.varint();
  if (!n.has_value()) return false;
  for (std::uint64_t i = 0; i < *n; ++i) {
    auto k = r.varbytes();
    auto v = r.varbytes();
    if (!k || !v) return false;
    mem_[std::string(k->begin(), k->end())] = *v;
  }
  return r.eof();
}
#endif

}  // namespace finalis::storage
