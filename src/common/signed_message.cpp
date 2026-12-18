// SPDX-License-Identifier: MIT

#include "common/signed_message.hpp"

#include <set>

#include "common/release_manifest.hpp"
#include "crypto/ed25519.hpp"
#include "crypto/hash.hpp"

namespace finalis {
namespace {

constexpr const char* kSignedMessageDomain = "FINALIS-SIGNED-MESSAGE-V1";

}  // namespace

Bytes signed_message_digest(const std::string& text) {
  Bytes msg(kSignedMessageDomain, kSignedMessageDomain + std::char_traits<char>::length(kSignedMessageDomain));
  msg.push_back(0);
  msg.insert(msg.end(), text.begin(), text.end());
  const auto digest = crypto::sha256d(msg);
  return Bytes(digest.begin(), digest.end());
}

std::optional<std::vector<PubKey32>> verify_signed_message(const std::string& text, const std::string& sigs_text,
                                                           std::string* err) {
  const auto sigs = parse_release_signatures(sigs_text, err);
  if (!sigs) return std::nullopt;
  if (sigs->empty()) {
    if (err) *err = "no signatures";
    return std::nullopt;
  }
  const auto digest = signed_message_digest(text);
  std::set<PubKey32> seen;
  std::vector<PubKey32> signers;
  for (std::size_t i = 0; i < sigs->size(); ++i) {
    const auto& s = (*sigs)[i];
    if (!seen.insert(s.pubkey).second) {
      if (err) *err = "duplicate key on line " + std::to_string(i + 1);
      return std::nullopt;
    }
    if (!crypto::ed25519_verify(digest, s.sig, s.pubkey)) {
      if (err) *err = "signature on line " + std::to_string(i + 1) + " does not verify";
      return std::nullopt;
    }
    signers.push_back(s.pubkey);
  }
  return signers;
}

}  // namespace finalis
