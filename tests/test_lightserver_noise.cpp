// SPDX-License-Identifier: MIT

#include "test_framework.hpp"

#include <sodium.h>

#include <string>

#include "crypto/ed25519.hpp"
#include "lightserver/noise_nk.hpp"

using namespace finalis;
namespace noise = finalis::lightserver::noise;

namespace {

noise::Key32 key32(const std::string& hex) {
  const auto b = hex_decode(hex);
  noise::Key32 k{};
  if (b && b->size() == k.size()) std::copy(b->begin(), b->end(), k.begin());
  return k;
}

Bytes bytes(const std::string& hex) { return hex_decode(hex).value_or(Bytes{}); }

}  // namespace

// The Noise_NK_25519_ChaChaPoly_SHA256 vector from the cacophony suite (as shipped by snow), so this
// implementation agrees with independent ones.
TEST(test_lightserver_noise_nk_matches_the_cacophony_vector) {
  const Bytes prologue = bytes("4a6f686e2047616c74");
  const auto resp_static = key32("4a3acbfdb163dec651dfa3194dece676d437029c62a408b4c5ea9114246e4893");
  const auto resp_static_pub = noise::x25519_public_from_private(resp_static);
  ASSERT_TRUE(resp_static_pub.has_value());
  ASSERT_EQ(hex_encode(Bytes(resp_static_pub->begin(), resp_static_pub->end())),
            std::string("31e0303fd6418d2f8c0e78b91f22e8caed0fbe48656dcf4767e4834f701b8f62"));

  auto init = noise::Handshake::initiator(*resp_static_pub, prologue,
                                          key32("893e28b9dc6ca8d611ab664754b8ceb7bac5117349a4439a6b0569da977c464a"));
  auto resp = noise::Handshake::responder(resp_static, prologue,
                                          key32("bbdb4cdbd309f1a1f2e1456967fe288cadd6f712d65dc7b7793d5e63da6b375b"));
  ASSERT_TRUE(init.has_value() && resp.has_value());

  const auto m1 = init->write_message1(bytes("4c756477696720766f6e204d69736573"));
  ASSERT_TRUE(m1.has_value());
  ASSERT_EQ(hex_encode(*m1), std::string("ca35def5ae56cec33dc2036731ab14896bc4c75dbb07a61f879f8e3afa4c7944"
                                         "8134d00711fdb390a0d178fa008f6d47d2891e5ea18ae136c3b4c23ac384efb0"));
  ASSERT_EQ(resp->read_message1(*m1), std::optional<Bytes>(bytes("4c756477696720766f6e204d69736573")));

  const auto m2 = resp->write_message2(bytes("4d757272617920526f746862617264"));
  ASSERT_TRUE(m2.has_value());
  ASSERT_EQ(hex_encode(*m2), std::string("95ebc60d2b1fa672c1f46a8aa265ef51bfe38e7ccb39ec5be34069f144808843"
                                         "8ea16e3701bc0d77744f117bee22451c9afa7f4cdbbcff00c04a8ee0913c88"));
  ASSERT_EQ(init->read_message2(*m2), std::optional<Bytes>(bytes("4d757272617920526f746862617264")));

  const std::string hh = "2efa38a9c7c93ac98f3a097af25c2f58b9e7673787717bc27e98827118c2c1a5";
  ASSERT_EQ(hex_encode(Bytes(init->handshake_hash().begin(), init->handshake_hash().end())), hh);
  ASSERT_EQ(hex_encode(Bytes(resp->handshake_hash().begin(), resp->handshake_hash().end())), hh);

  auto init_cs = init->split();
  auto resp_cs = resp->split();
  ASSERT_TRUE(init_cs.has_value() && resp_cs.has_value());
  const auto t1 = init_cs->first.encrypt_with_ad({}, bytes("462e20412e20486179656b"));
  ASSERT_EQ(hex_encode(*t1), std::string("a62de29ce27cb80245d440d986ed816c156e9d757d7008df2198b0"));
  ASSERT_EQ(resp_cs->second.decrypt_with_ad({}, *t1), std::optional<Bytes>(bytes("462e20412e20486179656b")));
  const auto t2 = resp_cs->first.encrypt_with_ad({}, bytes("4361726c204d656e676572"));
  ASSERT_EQ(hex_encode(*t2), std::string("174a35f11c689f4530d7208618e0564ae12f2f50ba8eb4df5382ff"));
  ASSERT_EQ(init_cs->second.decrypt_with_ad({}, *t2), std::optional<Bytes>(bytes("4361726c204d656e676572")));
}

// The announced Ed25519 endpoint key is all a wallet needs: its X25519 form matches the node's.
TEST(test_lightserver_noise_uses_the_x25519_form_of_the_endpoint_key) {
  std::array<std::uint8_t, 32> seed{};
  for (std::size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<std::uint8_t>(i * 7 + 1);
  const auto kp = crypto::keypair_from_seed32(seed);
  ASSERT_TRUE(kp.has_value());
  const auto x_priv = noise::x25519_private_from_ed25519_seed(kp->private_key);
  const auto x_pub = noise::x25519_public_from_ed25519(kp->public_key);
  ASSERT_TRUE(x_priv.has_value() && x_pub.has_value());
  ASSERT_EQ(noise::x25519_public_from_private(*x_priv), x_pub);

  Hash32 domain{};
  domain.fill(0x4e);
  auto init = noise::Handshake::initiator(*x_pub, noise::prologue_for(domain));
  auto resp = noise::Handshake::responder(*x_priv, noise::prologue_for(domain));
  ASSERT_TRUE(init && resp);
  const auto m1 = init->write_message1({});
  ASSERT_TRUE(m1 && m1->size() == noise::kKeyLen + noise::kTagLen);
  ASSERT_TRUE(resp->read_message1(*m1).has_value());
  const auto m2 = resp->write_message2({});
  ASSERT_TRUE(m2 && init->read_message2(*m2).has_value());
}

// Only the announced key's holder, on the same network, can complete the handshake; a tampered
// message fails.
TEST(test_lightserver_noise_rejects_wrong_key_network_or_tampering) {
  std::array<std::uint8_t, 32> seed{};
  seed.fill(3);
  const auto kp = crypto::keypair_from_seed32(seed);
  seed.fill(4);
  const auto other = crypto::keypair_from_seed32(seed);
  ASSERT_TRUE(kp && other);
  const auto pub = *noise::x25519_public_from_ed25519(kp->public_key);
  const auto priv = *noise::x25519_private_from_ed25519_seed(kp->private_key);
  const auto other_priv = *noise::x25519_private_from_ed25519_seed(other->private_key);
  Hash32 testnet{};
  testnet.fill(1);
  Hash32 mainnet{};
  mainnet.fill(2);

  {  // another key cannot read message 1
    auto init = noise::Handshake::initiator(pub, noise::prologue_for(testnet));
    auto impostor = noise::Handshake::responder(other_priv, noise::prologue_for(testnet));
    ASSERT_TRUE(!impostor->read_message1(*init->write_message1({})).has_value());
  }
  {  // another network's prologue fails
    auto init = noise::Handshake::initiator(pub, noise::prologue_for(testnet));
    auto resp = noise::Handshake::responder(priv, noise::prologue_for(mainnet));
    ASSERT_TRUE(!resp->read_message1(*init->write_message1({})).has_value());
  }
  {  // a flipped bit in message 2 fails, and the handshake stays failed
    auto init = noise::Handshake::initiator(pub, noise::prologue_for(testnet));
    auto resp = noise::Handshake::responder(priv, noise::prologue_for(testnet));
    ASSERT_TRUE(resp->read_message1(*init->write_message1({})).has_value());
    auto m2 = *resp->write_message2({});
    m2[40] ^= 0x01;
    ASSERT_TRUE(!init->read_message2(m2).has_value());
    ASSERT_TRUE(!init->split().has_value());
  }
  {  // a low-order ephemeral (all zeros) is refused
    auto resp = noise::Handshake::responder(priv, noise::prologue_for(testnet));
    ASSERT_TRUE(!resp->read_message1(Bytes(noise::kKeyLen + noise::kTagLen, 0)).has_value());
  }
}
