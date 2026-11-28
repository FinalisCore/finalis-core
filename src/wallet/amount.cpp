// SPDX-License-Identifier: MIT

#include "wallet/amount.hpp"

#include "consensus/monetary.hpp"

namespace finalis::wallet {

namespace {

constexpr std::size_t kMaxDecimals = 8;
static_assert(consensus::BASE_UNITS_PER_COIN == 100'000'000ULL, "kMaxDecimals assumes 10^8 units per coin");

bool is_space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
bool is_digit(char c) { return c >= '0' && c <= '9'; }

}  // namespace

std::optional<std::uint64_t> parse_coin_amount(std::string_view text) {
  while (!text.empty() && is_space(text.front())) text.remove_prefix(1);
  while (!text.empty() && is_space(text.back())) text.remove_suffix(1);

  const auto dot = text.find('.');
  const std::string_view whole = text.substr(0, dot);
  const std::string_view frac = dot == std::string_view::npos ? std::string_view{} : text.substr(dot + 1);
  if (whole.empty() && frac.empty()) return std::nullopt;  // "", "."
  if (frac.size() > kMaxDecimals) return std::nullopt;

  // Every step stays at or below TOTAL_SUPPLY_UNITS (7e14), far below UINT64_MAX, so nothing wraps.
  constexpr std::uint64_t kMax = consensus::TOTAL_SUPPLY_UNITS;
  constexpr std::uint64_t kMaxWhole = kMax / consensus::BASE_UNITS_PER_COIN;
  std::uint64_t whole_coins = 0;
  for (const char c : whole) {
    if (!is_digit(c)) return std::nullopt;
    whole_coins = whole_coins * 10 + static_cast<std::uint64_t>(c - '0');
    if (whole_coins > kMaxWhole) return std::nullopt;
  }
  std::uint64_t frac_units = 0;
  for (std::size_t i = 0; i < kMaxDecimals; ++i) {
    char c = '0';
    if (i < frac.size()) c = frac[i];
    if (!is_digit(c)) return std::nullopt;  // also a second '.'
    frac_units = frac_units * 10 + static_cast<std::uint64_t>(c - '0');
  }
  const std::uint64_t units = whole_coins * consensus::BASE_UNITS_PER_COIN;
  if (frac_units > kMax - units) return std::nullopt;
  return units + frac_units;
}

}  // namespace finalis::wallet
