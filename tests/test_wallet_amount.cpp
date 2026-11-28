// SPDX-License-Identifier: MIT

#include "test_framework.hpp"

#include <optional>

#include "consensus/monetary.hpp"
#include "wallet/amount.hpp"

using finalis::wallet::parse_coin_amount;

namespace {
constexpr std::uint64_t kCoin = finalis::consensus::BASE_UNITS_PER_COIN;
}  // namespace

TEST(test_parse_coin_amount_accepts_coins_and_up_to_8_decimals) {
  ASSERT_EQ(parse_coin_amount("1"), std::optional<std::uint64_t>(kCoin));
  ASSERT_EQ(parse_coin_amount(" 2 "), std::optional<std::uint64_t>(2 * kCoin));
  ASSERT_EQ(parse_coin_amount("\t2\n"), std::optional<std::uint64_t>(2 * kCoin));
  ASSERT_EQ(parse_coin_amount("0.00000001"), std::optional<std::uint64_t>(1));
  ASSERT_EQ(parse_coin_amount("1.5"), std::optional<std::uint64_t>(kCoin + kCoin / 2));
  ASSERT_EQ(parse_coin_amount(".5"), std::optional<std::uint64_t>(kCoin / 2));
  ASSERT_EQ(parse_coin_amount("3."), std::optional<std::uint64_t>(3 * kCoin));
  ASSERT_EQ(parse_coin_amount("0"), std::optional<std::uint64_t>(0));
  ASSERT_EQ(parse_coin_amount("007"), std::optional<std::uint64_t>(7 * kCoin));
}

TEST(test_parse_coin_amount_rejects_malformed_text) {
  for (const char* bad : {"", " ", ".", "..", "1.2.3", "1.123456789", "-1", "+1", "1e8", "1,5", "abc", "1 2",
                          "0x10", " . "}) {
    if (parse_coin_amount(bad).has_value()) throw std::runtime_error(std::string("accepted: '") + bad + "'");
  }
}

// Issue #13: whole * BASE_UNITS_PER_COIN wrapped, so a typo became a different amount.
TEST(test_parse_coin_amount_rejects_amounts_above_supply_instead_of_wrapping) {
  for (const char* big : {"184467440737.09551615", "184467440737.09551616", "184467440737.09551617", "200000000000",
                          "18446744073709551616", "99999999999999999999999", "7000000.00000001", "7000001"}) {
    if (parse_coin_amount(big).has_value()) throw std::runtime_error(std::string("accepted: '") + big + "'");
  }
  ASSERT_EQ(parse_coin_amount("7000000"), std::optional<std::uint64_t>(finalis::consensus::TOTAL_SUPPLY_UNITS));
  ASSERT_EQ(parse_coin_amount("6999999.99999999"),
            std::optional<std::uint64_t>(finalis::consensus::TOTAL_SUPPLY_UNITS - 1));
}
