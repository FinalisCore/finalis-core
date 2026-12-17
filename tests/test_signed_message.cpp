// SPDX-License-Identifier: MIT
// Signed statements (STEWARDS.md): finalis-cli sign-message / verify-message.

#include "test_framework.hpp"

#include <sys/wait.h>

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <stdexcept>

#include "common/keystore.hpp"
#include "common/release_manifest.hpp"
#include "common/signed_message.hpp"
#include "crypto/ed25519.hpp"

using namespace finalis;

namespace {

crypto::KeyPair statement_key(std::uint8_t b) {
  std::array<std::uint8_t, 32> seed{};
  seed.fill(b);
  return *crypto::keypair_from_seed32(seed);
}

std::string sig_line(const std::string& text, const crypto::KeyPair& kp) {
  return serialize_release_signatures(
      {ReleaseSignature{kp.public_key, *crypto::ed25519_sign(signed_message_digest(text), kp.private_key)}});
}

struct Run {
  int exit_code = -1;
  std::string out;
};

Run run_cli(const std::string& args) {
  const auto cli = std::filesystem::read_symlink("/proc/self/exe").parent_path() / "finalis-cli";
  if (!std::filesystem::exists(cli)) throw std::runtime_error("finalis-cli is missing next to finalis-tests");
  Run r;
  FILE* p = ::popen(("'" + cli.string() + "' " + args + " 2>&1").c_str(), "r");
  if (p == nullptr) throw std::runtime_error("popen");
  char buf[512];
  while (::fgets(buf, sizeof(buf), p) != nullptr) r.out += buf;
  const int rc = ::pclose(p);
  r.exit_code = WIFEXITED(rc) ? WEXITSTATUS(rc) : -1;
  return r;
}

void write_file(const std::filesystem::path& p, const std::string& s) {
  std::ofstream(p, std::ios::binary | std::ios::trunc) << s;
}

}  // namespace

TEST(test_signed_message_verifies_every_key_and_rejects_any_bad_line) {
  const std::string text = "I run validators A and B. GitLab: @someone. 2026-12-16\n";
  const auto a = statement_key(1);
  const auto b = statement_key(2);
  std::string err;

  const auto both = verify_signed_message(text, sig_line(text, a) + sig_line(text, b), &err);
  ASSERT_TRUE(both.has_value());
  ASSERT_EQ(both->size(), 2u);
  ASSERT_TRUE((*both)[0] == a.public_key);
  ASSERT_TRUE((*both)[1] == b.public_key);

  // Any change to the statement, even one byte, breaks every signature.
  ASSERT_TRUE(!(verify_signed_message(text + " ", sig_line(text, a), &err).has_value()));
  // One bad line fails the whole file: a forged co-signer is never silently dropped.
  ASSERT_TRUE(!(verify_signed_message(text, sig_line(text, a) + sig_line(text + "x", b), &err).has_value()));
  // The same key twice, no signature at all, and malformed lines are refused.
  ASSERT_TRUE(!(verify_signed_message(text, sig_line(text, a) + sig_line(text, a), &err).has_value()));
  ASSERT_TRUE(!(verify_signed_message(text, "", &err).has_value()));
  ASSERT_TRUE(!(verify_signed_message(text, "sig zz\n", &err).has_value()));
}

TEST(test_signed_message_signature_is_not_a_release_signature) {
  // Own domain: a statement signature never verifies as a release manifest signature over the same
  // bytes, and the reverse, so signing a statement can never authorize a release.
  const std::string text = "finalis-release-manifest v1\n";
  const auto k = statement_key(3);
  ASSERT_TRUE(!(signed_message_digest(text) == release_signing_message(text)));
  const auto release_sig = *crypto::ed25519_sign(release_signing_message(text), k.private_key);
  std::string err;
  ASSERT_TRUE(!(verify_signed_message(text, serialize_release_signatures({ReleaseSignature{k.public_key, release_sig}}),
                                     &err)
                   .has_value()));
}

TEST(test_cli_sign_message_and_verify_message_roundtrip_with_validator_keystores) {
  const auto dir = std::filesystem::temp_directory_path() / ("finalis-signed-message-" + std::to_string(::getpid()));
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  const auto stmt = dir / "statement.txt";
  const auto sigs = dir / "statement.sig";
  write_file(stmt, "I join the Finalis stewards. GitLab: @someone. 2026-12-16\n");

  std::string err;
  keystore::ValidatorKey ka, kb;
  ASSERT_TRUE(keystore::create_validator_keystore((dir / "a.json").string(), "pa", "testnet", keystore::hrp_for_network("testnet"), std::nullopt, &ka,
                                                  &err));
  ASSERT_TRUE(keystore::create_validator_keystore((dir / "b.json").string(), "pb", "testnet", keystore::hrp_for_network("testnet"), std::nullopt, &kb,
                                                  &err));

  // One person, several validator keys: each signs into the same file.
  auto r = run_cli("sign-message --file '" + stmt.string() + "' --key '" + (dir / "a.json").string() + "' --pass pa");
  ASSERT_EQ(r.exit_code, 0);
  r = run_cli("sign-message --file '" + stmt.string() + "' --key '" + (dir / "b.json").string() + "' --pass pb");
  ASSERT_EQ(r.exit_code, 0);
  ASSERT_TRUE(r.out.find("signers=2") != std::string::npos);
  // Signing again with the same key replaces its line instead of adding one.
  r = run_cli("sign-message --file '" + stmt.string() + "' --key '" + (dir / "a.json").string() + "' --pass pa");
  ASSERT_TRUE(r.out.find("signers=2") != std::string::npos);

  r = run_cli("verify-message --file '" + stmt.string() + "'");
  ASSERT_EQ(r.exit_code, 0);
  ASSERT_TRUE(r.out.find("valid=yes") != std::string::npos);
  ASSERT_TRUE(r.out.find("signer=" + hex_encode32(ka.pubkey)) != std::string::npos);
  ASSERT_TRUE(r.out.find("signer=" + hex_encode32(kb.pubkey)) != std::string::npos);

  // An edited statement fails verification with a nonzero exit.
  write_file(stmt, "I join the Finalis stewards. GitLab: @someone-else. 2026-12-16\n");
  r = run_cli("verify-message --file '" + stmt.string() + "' --sigs '" + sigs.string() + "'");
  ASSERT_TRUE(r.exit_code != 0);
  ASSERT_TRUE(r.out.find("valid=no") != std::string::npos);

  // A wrong passphrase signs nothing.
  r = run_cli("sign-message --file '" + stmt.string() + "' --key '" + (dir / "a.json").string() + "' --pass wrong");
  ASSERT_TRUE(r.exit_code != 0);

  std::filesystem::remove_all(dir);
}
