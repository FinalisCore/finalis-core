// SPDX-License-Identifier: MIT
#pragma once

// Plain-language reachability check for operators (finalis-cli reachability): whether other nodes can
// connect in, why not, and the next step for this node's case. Reads only the runtime status snapshot.

#include <string>
#include <vector>

#include "storage/db.hpp"

namespace finalis::node {

struct ReachabilityAdvice {
  // reachable, waiting, not_reachable, no_address, not_listening
  std::string verdict;
  std::string summary;
  std::vector<std::string> steps;  // what to try, in order; empty when nothing is needed
  std::string wallets;             // whether and where this node serves wallets
  int exit_code{0};                // 0 reachable, 2 waiting, 3 otherwise
};

ReachabilityAdvice reachability_advice(const storage::NodeRuntimeStatusSnapshot& s);

}  // namespace finalis::node
