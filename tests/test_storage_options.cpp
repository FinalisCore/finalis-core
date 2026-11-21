// SPDX-License-Identifier: MIT

// The RocksDB memtable budget bounds node and lightserver memory: memtables grow until a
// flush, and at the tip a flush takes hours. These pin the write_buffer_size RocksDB actually
// applies (read back from the OPTIONS file it persists), by default and via the env override.

#include "test_framework.hpp"
#include "support/test_paths.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <sstream>
#include <string>

#include "storage/db.hpp"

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

// write_buffer_size of the default column family in the newest OPTIONS-* file.
std::optional<std::uint64_t> persisted_write_buffer_size(const std::string& dir) {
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
    const auto key = line.find("write_buffer_size=");
    if (in_default_cf && key != std::string::npos && line.find_first_not_of(" \t") == key)
      return std::stoull(line.substr(key + std::string("write_buffer_size=").size()));
  }
  return std::nullopt;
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

#endif
