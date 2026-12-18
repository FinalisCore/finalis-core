// SPDX-License-Identifier: MIT

#pragma once

#include <optional>
#include <string>
#include <vector>

#include "common/types.hpp"

// Signed statements (STEWARDS.md): any text, signed by one or more Ed25519 keys, so anyone can check
// that the holder of a validator key wrote it. Not consensus, and never a transaction: the digest has
// its own domain, so a statement signature is never valid as a release, transaction or vote signature.
//
// Signatures file: the release signatures format, lines "sig <pubkey 64 hex> <sig 128 hex>", one per
// key. Each signs signed_message_digest(text) over the exact bytes of the statement file.
namespace finalis {

// sha256d("FINALIS-SIGNED-MESSAGE-V1" || 0x00 || text).
Bytes signed_message_digest(const std::string& text);

// The signers of `text`, in file order, when every line of `sigs_text` is well formed, names a
// distinct key and verifies; at least one line. Otherwise nullopt and `err`.
std::optional<std::vector<PubKey32>> verify_signed_message(const std::string& text, const std::string& sigs_text,
                                                           std::string* err);

}  // namespace finalis
