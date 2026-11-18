// SPDX-License-Identifier: MIT

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string_view>
#include <utility>

#include "common/types.hpp"

namespace finalis::lightserver::noise {

// Noise_NK_25519_ChaChaPoly_SHA256 (Noise Protocol Framework rev. 34) for wallets that reach a
// lightserver through a node's P2P port. The wallet knows the node's announced endpoint key (an
// Ed25519 key, p2p/endpoints.hpp) and uses its X25519 form as the responder's static key, so only
// that key's holder can read the requests or answer them; no certificate or domain is involved.
// The wallet has no static key of its own. Spec: docs/spec/LIGHTSERVER_NOISE.md.
//
//   <- s
//   ...
//   -> e, es
//   <- e, ee

inline constexpr std::string_view kProtocolName = "Noise_NK_25519_ChaChaPoly_SHA256";
// First bytes a wallet sends on the P2P port; neither HTTP nor any network magic starts this way.
inline constexpr std::string_view kWireMagic = "FNK1";
inline constexpr std::string_view kProloguePrefix = "FINALIS-LIGHTSERVER-NOISE-V1";
inline constexpr std::size_t kKeyLen = 32;
inline constexpr std::size_t kTagLen = 16;
inline constexpr std::size_t kMaxMessageLen = 65535;
inline constexpr std::size_t kMaxPlaintextLen = kMaxMessageLen - kTagLen;

using Key32 = std::array<std::uint8_t, kKeyLen>;

// "FINALIS-LIGHTSERVER-NOISE-V1" || chain domain: a handshake for another network fails.
Bytes prologue_for(const Hash32& chain_domain);

// The X25519 key pair of an Ed25519 key (libsodium's ed25519_{pk,sk}_to_curve25519), so the
// announced endpoint key is the only key a wallet needs.
std::optional<Key32> x25519_public_from_ed25519(const PubKey32& ed25519_public);
std::optional<Key32> x25519_private_from_ed25519_seed(const Bytes& ed25519_seed32);
std::optional<Key32> x25519_public_from_private(const Key32& x25519_private);

class CipherState {
 public:
  CipherState() = default;
  explicit CipherState(const Key32& k) : k_(k), has_key_(true) {}
  ~CipherState();
  CipherState(const CipherState&) = default;
  CipherState& operator=(const CipherState&) = default;

  bool has_key() const { return has_key_; }
  std::uint64_t nonce() const { return n_; }
  // nullopt when the nonce is exhausted or the plaintext exceeds kMaxPlaintextLen.
  std::optional<Bytes> encrypt_with_ad(const Bytes& ad, const Bytes& plaintext);
  // nullopt on a bad tag; the nonce advances only on success.
  std::optional<Bytes> decrypt_with_ad(const Bytes& ad, const Bytes& ciphertext);

 private:
  Key32 k_{};
  bool has_key_{false};
  std::uint64_t n_{0};
};

// One NK handshake. The initiator writes message 1 and reads message 2; the responder the reverse.
// Any failure leaves the handshake unusable. `ephemeral_private` fixes the ephemeral key for test
// vectors only; production code leaves it empty.
class Handshake {
 public:
  enum class Role { Initiator, Responder };

  static std::optional<Handshake> initiator(const Key32& responder_static_public, const Bytes& prologue,
                                            const std::optional<Key32>& ephemeral_private = std::nullopt);
  static std::optional<Handshake> responder(const Key32& static_private, const Bytes& prologue,
                                            const std::optional<Key32>& ephemeral_private = std::nullopt);
  ~Handshake();
  Handshake(const Handshake&) = default;
  Handshake& operator=(const Handshake&) = default;

  std::optional<Bytes> write_message1(const Bytes& payload);           // initiator
  std::optional<Bytes> read_message1(const Bytes& message);            // responder; returns the payload
  std::optional<Bytes> write_message2(const Bytes& payload);           // responder
  std::optional<Bytes> read_message2(const Bytes& message);            // initiator; returns the payload
  // After message 2: {sending, receiving} for this side.
  std::optional<std::pair<CipherState, CipherState>> split() const;
  const Hash32& handshake_hash() const { return h_; }

 private:
  Handshake() = default;
  void mix_hash(const std::uint8_t* data, std::size_t len);
  void mix_key(const Key32& ikm);
  std::optional<Bytes> encrypt_and_hash(const Bytes& plaintext);
  std::optional<Bytes> decrypt_and_hash(const Bytes& ciphertext);
  bool set_ephemeral(const std::optional<Key32>& fixed);

  Role role_{Role::Initiator};
  int step_{0};  // messages processed
  bool failed_{false};
  Hash32 h_{};
  Key32 ck_{};
  CipherState cs_{};
  Key32 s_priv_{};  // responder only
  Key32 rs_{};      // initiator only: the responder's static public key
  Key32 e_priv_{};
  Key32 e_pub_{};
  Key32 re_{};
};

}  // namespace finalis::lightserver::noise
