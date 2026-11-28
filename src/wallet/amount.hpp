// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <optional>
#include <string_view>

namespace finalis::wallet {

// Parses a coin amount typed by a user ("12", "0.5", ".5", "3.", up to 8 decimals; surrounding
// whitespace ignored) into base units. Rejects anything else, and any amount above the total supply
// (consensus::TOTAL_SUPPLY_UNITS), so a typo can never wrap into a different amount.
std::optional<std::uint64_t> parse_coin_amount(std::string_view text);

}  // namespace finalis::wallet
