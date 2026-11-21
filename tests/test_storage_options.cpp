// SPDX-License-Identifier: MIT

// The RocksDB memtable budget bounds node and lightserver memory: memtables grow until a
// flush, and at the tip a flush takes hours. These pin the write_buffer_size RocksDB actually
// applies (read back from the OPTIONS file it persists), by default and via the env override.

#include "test_framework.hpp"
#include "support/test_paths.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>

#include "storage/db.hpp"

#ifdef SC_HAS_ROCKSDB
#include <rocksdb/convenience.h>
#endif

using namespace finalis;

#ifdef SC_HAS_ROCKSDB

namespace {

class ScopedEnv {
 public:
  ScopedEnv(const char* key, const char* value) : key_(key) {
    if (const char* old = std::getenv(key)) old_ = old;
    if (value) ::setenv(key, value, 1); else ::unsetenv(key);
  }
  ~ScopedEnv() {
    if (old_) ::setenv(key_, old_->c_str(), 1); else ::unsetenv(key_);
  }
  ScopedEnv(const ScopedEnv&) = delete;
  ScopedEnv& operator=(const ScopedEnv&) = delete;

 private:
  const char* key_;
  std::optional<std::string> old_;
};

// The value of `name` in the default column family of the newest OPTIONS-* file.
std::optional<std::string> persisted_cf_option(const std::string& dir, const std::string& name) {
  std::filesystem::path newest;
  for (const auto& e : std::filesystem::directory_iterator(dir)) {
    const auto name = e.path().filename().string();
    if (name.rfind("OPTIONS-", 0) == 0 && name.find(".dbtmp") == std::string::npos &&
        (newest.empty() || name > newest.filename().string()))
      newest = e.path();
  }
  if (newest.empty()) return std::nullopt;
  std::ifstream in(newest);
  std::string line;
  bool in_default_cf = false;
  while (std::getline(in, line)) {
    if (!line.empty() && line[0] == '[') {
      in_default_cf = line.rfind("[CFOptions \"default\"]", 0) == 0;
      continue;
    }
    const auto key = line.find(name + "=");
    if (in_default_cf && key != std::string::npos && line.find_first_not_of(" \t") == key)
      return line.substr(key + name.size() + 1);
  }
  return std::nullopt;
}

std::optional<std::uint64_t> persisted_write_buffer_size(const std::string& dir) {
  const auto v = persisted_cf_option(dir, "write_buffer_size");
  if (!v.has_value()) return std::nullopt;
  return std::stoull(*v);
}

std::optional<std::uint64_t> write_buffer_size_after_open(const std::string& tag) {
  const std::string dir = finalis::test::unique_test_base("/tmp/finalis_storage_options_" + tag);
  std::filesystem::create_directories(dir);
  {
    storage::DB db;
    if (!db.open(dir)) return std::nullopt;
    db.close();
  }
  auto out = persisted_write_buffer_size(dir);
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  return out;
}

}  // namespace

TEST(test_storage_default_memtable_budget_is_small_host_safe) {
  ScopedEnv env("FINALIS_DB_MEMTABLE_BUDGET_MB", nullptr);
  const auto wbs = write_buffer_size_after_open("default");
  ASSERT_TRUE(wbs.has_value());
  ASSERT_EQ(*wbs, 16ULL * 1024 * 1024);  // 64 MB budget / 4
}

TEST(test_storage_memtable_budget_env_override_applies) {
  ScopedEnv env("FINALIS_DB_MEMTABLE_BUDGET_MB", "256");
  const auto wbs = write_buffer_size_after_open("env256");
  ASSERT_TRUE(wbs.has_value());
  ASSERT_EQ(*wbs, 64ULL * 1024 * 1024);
}

namespace {

struct InfoLogFiles {
  std::size_t count{0};
  std::uintmax_t bytes{0};
};

// RocksDB's text info logs in `dir`: LOG plus the rotated LOG.old.* files.
InfoLogFiles info_log_files(const std::string& dir) {
  InfoLogFiles out;
  for (const auto& e : std::filesystem::directory_iterator(dir)) {
    const auto name = e.path().filename().string();
    if (name == "LOG" || name.rfind("LOG.old.", 0) == 0) {
      ++out.count;
      out.bytes += e.file_size();
    }
  }
  return out;
}

}  // namespace

// The lightserver catches its secondary up with the primary before each request. Each catch-up used
// to add a line to the secondary's info LOG, so the log grew with request count and was never
// deleted (158 MB on a testnet host after three weeks).
TEST(test_storage_secondary_catch_up_does_not_grow_info_log) {
  const std::string dir = finalis::test::unique_test_base("/tmp/finalis_storage_options_secondary");
  const std::string secondary_dir = dir + "/lightserver-secondary";
  std::filesystem::create_directories(dir);
  storage::DB primary;
  ASSERT_TRUE(primary.open(dir));
  {
    // Opening alone logs RocksDB's options dump; measure that as the baseline.
    storage::DB secondary;
    ASSERT_TRUE(secondary.open_secondary(dir, secondary_dir));
    secondary.close();  // RocksDB buffers its text log; closing flushes it
  }
  const auto baseline = info_log_files(secondary_dir);
  {
    storage::DB secondary;
    ASSERT_TRUE(secondary.open_secondary(dir, secondary_dir));
    for (int i = 0; i < 2000; ++i) {
      ASSERT_TRUE(primary.put("k" + std::to_string(i), Bytes{static_cast<std::uint8_t>(i)}));
      ASSERT_TRUE(secondary.catch_up_with_primary());
    }
    ASSERT_TRUE(secondary.get("k1999").has_value());
    secondary.close();
  }
  primary.close();
  // The LOG of the second open alone: a second options dump plus whatever the catch-ups wrote.
  // 2000 catch-ups at ~60 bytes a line were ~120 KB.
  std::uintmax_t current = 0;
  std::error_code size_ec;
  current = std::filesystem::file_size(secondary_dir + "/LOG", size_ec);
  ASSERT_TRUE(!size_ec);
  ASSERT_TRUE(baseline.bytes > 0);
  ASSERT_TRUE(current < baseline.bytes + 16 * 1024);
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

// Every open rotates the info LOG to LOG.old.*. RocksDB kept up to 1000 of them by default, so a
// node that restarts (each release, each crash) accumulated them forever.
TEST(test_storage_info_logs_are_bounded_across_restarts) {
  const std::string dir = finalis::test::unique_test_base("/tmp/finalis_storage_options_logs");
  std::filesystem::create_directories(dir);
  for (int i = 0; i < 12; ++i) {
    storage::DB db;
    ASSERT_TRUE(db.open(dir));
    ASSERT_TRUE(db.put("k", Bytes{static_cast<std::uint8_t>(i)}));
    db.close();
  }
  const auto logs = info_log_files(dir);
  ASSERT_TRUE(logs.count <= storage::kRocksDbKeepInfoLogFiles);
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

// Nothing was compressed before: the level-style defaults leave levels 0 and 1 uncompressed, and with
// a 64-256 MB level base the whole testnet DB sat there (253 MB on disk for 236 MB of data). Full
// compaction of a testnet-3 copy measured -8% with LZ4 and -12% with ZSTD: every level now uses the
// fast codec, the bottom level the dense one, each only if this RocksDB build supports it.
TEST(test_storage_compresses_every_level_with_supported_codecs) {
  const std::string dir = finalis::test::unique_test_base("/tmp/finalis_storage_options_compression");
  std::filesystem::create_directories(dir);
  {
    storage::DB db;
    ASSERT_TRUE(db.open(dir));
    db.close();
  }
  const auto supported = rocksdb::GetSupportedCompressions();
  const auto has = [&](rocksdb::CompressionType t) {
    return std::find(supported.begin(), supported.end(), t) != supported.end();
  };
  const auto per_level = persisted_cf_option(dir, "compression_per_level");
  const auto bottommost = persisted_cf_option(dir, "bottommost_compression");
  ASSERT_TRUE(per_level.has_value());
  ASSERT_TRUE(bottommost.has_value());
  if (has(rocksdb::kLZ4Compression)) {
    ASSERT_TRUE(per_level->find("kNoCompression") == std::string::npos);
    ASSERT_TRUE(per_level->find("kLZ4Compression") != std::string::npos);
  }
  if (has(rocksdb::kZSTD)) ASSERT_EQ(*bottommost, std::string("kZSTD"));
  // A build without the codec must still open: the node falls back instead of failing.
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

// A finalized transaction's bytes were stored in its finalized record (IR:<seq>) and again in its tx
// index (X:<txid>). The index now stores where the record is, and reads the bytes from it: about a
// third of a testnet-3 database. Timed-settlement bodies have no record of their own and keep their
// bytes inline.
TEST(test_tx_index_points_at_finalized_record_instead_of_copying_bytes) {
  const std::string dir = finalis::test::unique_test_base("/tmp/finalis_storage_options_txref");
  std::filesystem::create_directories(dir);
  storage::DB db;
  ASSERT_TRUE(db.open(dir));
  Hash32 txid{};
  txid.fill(0x61);
  Bytes tx_bytes(400, 0x00);
  for (std::size_t i = 0; i < tx_bytes.size(); ++i) tx_bytes[i] = static_cast<std::uint8_t>(i * 7 + 3);
  {
    storage::DB::Batch batch(db);
    ASSERT_TRUE(batch.put_ingress_record(41, tx_bytes));
    batch.put_tx_index_record(txid, 12, 3, 41);
    ASSERT_TRUE(db.write_batch(batch));
  }
  const auto raw = db.get(storage::key_txidx(txid));
  ASSERT_TRUE(raw.has_value());
  ASSERT_TRUE(raw->size() < 32);  // a location, not a copy
  const auto loc = db.get_tx_index(txid);
  ASSERT_TRUE(loc.has_value());
  ASSERT_EQ(loc->height, 12u);
  ASSERT_EQ(loc->tx_index, 3u);
  ASSERT_TRUE(loc->tx_bytes == tx_bytes);
  ASSERT_TRUE(db.get_ingress_bytes(txid) == std::optional<Bytes>(tx_bytes));

  // Inline form, as for a timed-settlement body.
  Hash32 body_txid{};
  body_txid.fill(0x62);
  ASSERT_TRUE(db.put_tx_index(body_txid, 13, 0, Bytes{0x0a, 0x0b}));
  ASSERT_TRUE(db.get_tx_index(body_txid)->tx_bytes == (Bytes{0x0a, 0x0b}));

  // An index that points at a record this DB lacks reads as absent, never as other bytes.
  Hash32 dangling{};
  dangling.fill(0x63);
  {
    storage::DB::Batch batch(db);
    batch.put_tx_index_record(dangling, 14, 0, 999);
    ASSERT_TRUE(db.write_batch(batch));
  }
  ASSERT_TRUE(!db.get_tx_index(dangling).has_value());
  db.close();
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

// The tx index format changed with no migration (no chain to migrate before mainnet). A database
// written before it must be refused with a clear reason, not misread.
TEST(test_storage_refuses_database_from_before_current_format) {
  const std::string dir = finalis::test::unique_test_base("/tmp/finalis_storage_options_format");
  std::filesystem::create_directories(dir);
  {
    storage::DB db;
    ASSERT_TRUE(db.open(dir));  // a new database records the current format
    ASSERT_TRUE(db.get(storage::key_storage_format()).has_value());
    // Make it look like a database from an older release: chain data, no format record.
    ASSERT_TRUE(db.put(storage::key_genesis_hash(), Bytes(32, 0x11)));
    ASSERT_TRUE(db.erase(storage::key_storage_format()));
    db.close();
  }
  {
    storage::DB db;
    std::string error;
    ASSERT_TRUE(!db.open(dir, &error));
    ASSERT_TRUE(error.find("resync") != std::string::npos);
    storage::DB ro;
    std::string ro_error;
    ASSERT_TRUE(!ro.open_readonly(dir, &ro_error));
    ASSERT_TRUE(ro_error.find("resync") != std::string::npos);
  }
  {
    // A format record from a newer release is refused too.
    storage::DB db;
    ASSERT_TRUE(db.open(dir + "-newer"));
    ASSERT_TRUE(db.put(storage::key_storage_format(), Bytes{0xff, 0xff, 0x00, 0x00}));
    db.close();
    std::string error;
    ASSERT_TRUE(!db.open(dir + "-newer", &error));
    ASSERT_TRUE(error.find("newer") != std::string::npos);
  }
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
  std::filesystem::remove_all(dir + "-newer", ec);
}

#endif
