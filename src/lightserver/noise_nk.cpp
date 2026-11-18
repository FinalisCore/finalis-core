// SPDX-License-Identifier: MIT

#include "lightserver/noise_nk.hpp"

#include <sodium.h>

#include <algorithm>
#include <cstring>
#include <limits>

#include "crypto/secure_memory.hpp"

namespace finalis::lightserver::noise {
namespace {

bool sodium_ready() {
  static const bool ok = sodium_init() >= 0;
  return ok;
}

Key32 hmac_sha256(const Key32& key, const std::uint8_t* data, std::size_t len) {
  crypto_auth_hmacsha256_state st;
  crypto_auth_hmacsha256_init(&st, key.data(), key.size());
  crypto_auth_hmacsha256_update(&st, data, len);
  Key32 out{};
  crypto_auth_hmacsha256_final(&st, out.data());
  sodium_memzero(&st, sizeof(st));
  return out;
}

// HKDF(chaining_key, input_key_material, 2) from the Noise spec, section 4.3.
std::pair<Key32, Key32> hkdf2(const Key32& ck, const std::uint8_t* ikm, std::size_t ikm_len) {
  Key32 temp = hmac_sha256(ck, ikm, ikm_len);
  const std::uint8_t one = 0x01;
  Key32 out1 = hmac_sha256(temp, &one, 1);
  std::array<std::uint8_t, kKeyLen + 1> in2{};
  std::memcpy(in2.data(), out1.data(), kKeyLen);
  in2[kKeyLen] = 0x02;
  Key32 out2 = hmac_sha256(temp, in2.data(), in2.size());
  crypto::secure_wipe(temp);
  crypto::secure_wipe(in2);
  return {out1, out2};
}

// 32 bits of zeros followed by the little-endian 64-bit nonce (ChaChaPoly, section 12.3).
std::array<std::uint8_t, crypto_aead_chacha20poly1305_ietf_NPUBBYTES> nonce_bytes(std::uint64_t n) {
  std::array<std::uint8_t, crypto_aead_chacha20poly1305_ietf_NPUBBYTES> out{};
  for (int i = 0; i < 8; ++i) out[4 + i] = static_cast<std::uint8_t>(n >> (8 * i));
  return out;
}

std::optional<Key32> dh(const Key32& priv, const Key32& pub) {
  Key32 out{};
  // libsodium refuses a low-order public key (all-zero shared secret).
  if (crypto_scalarmult(out.data(), priv.data(), pub.data()) != 0) return std::nullopt;
  return out;
}

}  // namespace

Bytes prologue_for(const Hash32& chain_domain) {
  Bytes out(kProloguePrefix.begin(), kProloguePrefix.end());
  out.insert(out.end(), chain_domain.begin(), chain_domain.end());
  return out;
}

std::optional<Key32> x25519_public_from_ed25519(const PubKey32& ed25519_public) {
  if (!sodium_ready()) return std::nullopt;
  Key32 out{};
  if (crypto_sign_ed25519_pk_to_curve25519(out.data(), ed25519_public.data()) != 0) return std::nullopt;
  return out;
}

std::optional<Key32> x25519_private_from_ed25519_seed(const Bytes& ed25519_seed32) {
  if (!sodium_ready() || ed25519_seed32.size() != crypto_sign_SEEDBYTES) return std::nullopt;
  std::array<std::uint8_t, crypto_sign_PUBLICKEYBYTES> pk{};
  std::array<std::uint8_t, crypto_sign_SECRETKEYBYTES> sk{};
  if (crypto_sign_seed_keypair(pk.data(), sk.data(), ed25519_seed32.data()) != 0) return std::nullopt;
  Key32 out{};
  const bool ok = crypto_sign_ed25519_sk_to_curve25519(out.data(), sk.data()) == 0;
  crypto::secure_wipe(sk);
  if (!ok) return std::nullopt;
  return out;
}

std::optional<Key32> x25519_public_from_private(const Key32& x25519_private) {
  if (!sodium_ready()) return std::nullopt;
  Key32 out{};
  if (crypto_scalarmult_base(out.data(), x25519_private.data()) != 0) return std::nullopt;
  return out;
}

CipherState::~CipherState() { crypto::secure_wipe(k_); }

std::optional<Bytes> CipherState::encrypt_with_ad(const Bytes& ad, const Bytes& plaintext) {
  if (!has_key_) return plaintext;
  // 2^64-1 is reserved (section 5.1); this side would have to stop long before.
  if (n_ == std::numeric_limits<std::uint64_t>::max() || plaintext.size() > kMaxPlaintextLen) return std::nullopt;
  const auto nonce = nonce_bytes(n_);
  Bytes out(plaintext.size() + kTagLen);
  unsigned long long out_len = 0;
  if (crypto_aead_chacha20poly1305_ietf_encrypt(out.data(), &out_len, plaintext.data(), plaintext.size(), ad.data(),
                                                ad.size(), nullptr, nonce.data(), k_.data()) != 0) {
    return std::nullopt;
  }
  out.resize(static_cast<std::size_t>(out_len));
  ++n_;
  return out;
}

std::optional<Bytes> CipherState::decrypt_with_ad(const Bytes& ad, const Bytes& ciphertext) {
  if (!has_key_) return ciphertext;
  if (n_ == std::numeric_limits<std::uint64_t>::max() || ciphertext.size() < kTagLen ||
      ciphertext.size() > kMaxMessageLen) {
    return std::nullopt;
  }
  const auto nonce = nonce_bytes(n_);
  Bytes out(ciphertext.size() - kTagLen);
  unsigned long long out_len = 0;
  if (crypto_aead_chacha20poly1305_ietf_decrypt(out.data(), &out_len, nullptr, ciphertext.data(), ciphertext.size(),
                                                ad.data(), ad.size(), nonce.data(), k_.data()) != 0) {
    return std::nullopt;
  }
  out.resize(static_cast<std::size_t>(out_len));
  ++n_;
  return out;
}

Handshake::~Handshake() {
  crypto::secure_wipe(ck_);
  crypto::secure_wipe(s_priv_);
  crypto::secure_wipe(e_priv_);
}

void Handshake::mix_hash(const std::uint8_t* data, std::size_t len) {
  crypto_hash_sha256_state st;
  crypto_hash_sha256_init(&st);
  crypto_hash_sha256_update(&st, h_.data(), h_.size());
  crypto_hash_sha256_update(&st, data, len);
  crypto_hash_sha256_final(&st, h_.data());
}

void Handshake::mix_key(const Key32& ikm) {
  auto [ck, k] = hkdf2(ck_, ikm.data(), ikm.size());
  ck_ = ck;
  cs_ = CipherState(k);
  crypto::secure_wipe(ck);
  crypto::secure_wipe(k);
}

std::optional<Bytes> Handshake::encrypt_and_hash(const Bytes& plaintext) {
  auto ct = cs_.encrypt_with_ad(Bytes(h_.begin(), h_.end()), plaintext);
  if (!ct) return std::nullopt;
  mix_hash(ct->data(), ct->size());
  return ct;
}

std::optional<Bytes> Handshake::decrypt_and_hash(const Bytes& ciphertext) {
  auto pt = cs_.decrypt_with_ad(Bytes(h_.begin(), h_.end()), ciphertext);
  if (!pt) return std::nullopt;
  mix_hash(ciphertext.data(), ciphertext.size());
  return pt;
}

bool Handshake::set_ephemeral(const std::optional<Key32>& fixed) {
  if (fixed) {
    e_priv_ = *fixed;
  } else {
    randombytes_buf(e_priv_.data(), e_priv_.size());
  }
  const auto pub = x25519_public_from_private(e_priv_);
  if (!pub) return false;
  e_pub_ = *pub;
  return true;
}

std::optional<Handshake> Handshake::initiator(const Key32& responder_static_public, const Bytes& prologue,
                                              const std::optional<Key32>& ephemeral_private) {
  if (!sodium_ready()) return std::nullopt;
  Handshake hs;
  hs.role_ = Role::Initiator;
  // The protocol name is exactly HASHLEN bytes, so h is the name itself (section 5.2).
  static_assert(kProtocolName.size() == kKeyLen);
  std::memcpy(hs.h_.data(), kProtocolName.data(), kKeyLen);
  std::memcpy(hs.ck_.data(), hs.h_.data(), kKeyLen);
  hs.mix_hash(prologue.data(), prologue.size());
  hs.rs_ = responder_static_public;
  hs.mix_hash(hs.rs_.data(), hs.rs_.size());  // <- s
  if (!hs.set_ephemeral(ephemeral_private)) return std::nullopt;
  return hs;
}

std::optional<Handshake> Handshake::responder(const Key32& static_private, const Bytes& prologue,
                                              const std::optional<Key32>& ephemeral_private) {
  if (!sodium_ready()) return std::nullopt;
  const auto s_pub = x25519_public_from_private(static_private);
  if (!s_pub) return std::nullopt;
  Handshake hs;
  hs.role_ = Role::Responder;
  std::memcpy(hs.h_.data(), kProtocolName.data(), kKeyLen);
  std::memcpy(hs.ck_.data(), hs.h_.data(), kKeyLen);
  hs.mix_hash(prologue.data(), prologue.size());
  hs.s_priv_ = static_private;
  hs.mix_hash(s_pub->data(), s_pub->size());  // <- s
  if (!hs.set_ephemeral(ephemeral_private)) return std::nullopt;
  return hs;
}

std::optional<Bytes> Handshake::write_message1(const Bytes& payload) {
  if (failed_ || role_ != Role::Initiator || step_ != 0) return std::nullopt;
  failed_ = true;
  Bytes out(e_pub_.begin(), e_pub_.end());  // e
  mix_hash(e_pub_.data(), e_pub_.size());
  const auto es = dh(e_priv_, rs_);  // es
  if (!es) return std::nullopt;
  mix_key(*es);
  const auto ct = encrypt_and_hash(payload);
  if (!ct || out.size() + ct->size() > kMaxMessageLen) return std::nullopt;
  out.insert(out.end(), ct->begin(), ct->end());
  failed_ = false;
  step_ = 1;
  return out;
}

std::optional<Bytes> Handshake::read_message1(const Bytes& message) {
  if (failed_ || role_ != Role::Responder || step_ != 0) return std::nullopt;
  failed_ = true;
  if (message.size() < kKeyLen + kTagLen || message.size() > kMaxMessageLen) return std::nullopt;
  std::copy_n(message.begin(), kKeyLen, re_.begin());  // e
  mix_hash(re_.data(), re_.size());
  const auto es = dh(s_priv_, re_);  // es
  if (!es) return std::nullopt;
  mix_key(*es);
  auto payload = decrypt_and_hash(Bytes(message.begin() + static_cast<std::ptrdiff_t>(kKeyLen), message.end()));
  if (!payload) return std::nullopt;
  failed_ = false;
  step_ = 1;
  return payload;
}

std::optional<Bytes> Handshake::write_message2(const Bytes& payload) {
  if (failed_ || role_ != Role::Responder || step_ != 1) return std::nullopt;
  failed_ = true;
  Bytes out(e_pub_.begin(), e_pub_.end());  // e
  mix_hash(e_pub_.data(), e_pub_.size());
  const auto ee = dh(e_priv_, re_);  // ee
  if (!ee) return std::nullopt;
  mix_key(*ee);
  const auto ct = encrypt_and_hash(payload);
  if (!ct || out.size() + ct->size() > kMaxMessageLen) return std::nullopt;
  out.insert(out.end(), ct->begin(), ct->end());
  failed_ = false;
  step_ = 2;
  return out;
}

std::optional<Bytes> Handshake::read_message2(const Bytes& message) {
  if (failed_ || role_ != Role::Initiator || step_ != 1) return std::nullopt;
  failed_ = true;
  if (message.size() < kKeyLen + kTagLen || message.size() > kMaxMessageLen) return std::nullopt;
  std::copy_n(message.begin(), kKeyLen, re_.begin());  // e
  mix_hash(re_.data(), re_.size());
  const auto ee = dh(e_priv_, re_);  // ee
  if (!ee) return std::nullopt;
  mix_key(*ee);
  auto payload = decrypt_and_hash(Bytes(message.begin() + static_cast<std::ptrdiff_t>(kKeyLen), message.end()));
  if (!payload) return std::nullopt;
  failed_ = false;
  step_ = 2;
  return payload;
}

std::optional<std::pair<CipherState, CipherState>> Handshake::split() const {
  if (failed_ || step_ != 2) return std::nullopt;
  auto [k1, k2] = hkdf2(ck_, nullptr, 0);
  CipherState c1(k1);  // initiator -> responder
  CipherState c2(k2);  // responder -> initiator
  crypto::secure_wipe(k1);
  crypto::secure_wipe(k2);
  if (role_ == Role::Initiator) return std::make_pair(c1, c2);
  return std::make_pair(c2, c1);
}

}  // namespace finalis::lightserver::noise
