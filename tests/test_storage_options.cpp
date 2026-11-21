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

#endif
