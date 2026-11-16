// SPDX-License-Identifier: MIT

// finalis-updater (docs/operations/UPDATER.md, SIGNALED_ACTIVATION §9): verifies signed release
// manifests against the operator's trust policy. Notify mode only: it never installs anything.

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <thread>

#include "common/release_manifest.hpp"
#include "common/version.hpp"
#include "crypto/hash.hpp"
#include "lightserver/client.hpp"

namespace {

constexpr const char* kDefaultTrustPath = finalis::kDefaultReleaseTrustPath;
constexpr std::size_t kMaxManifestBytes = 1 << 20;
constexpr int kFetchAttempts = 3;
constexpr int kFetchRetrySeconds = 10;

std::optional<std::string> read_text(const std::string& path, std::string* err) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    *err = "cannot read " + path;
    return std::nullopt;
  }
  std::ostringstream ss;
  ss << in.rdbuf();
  return ss.str();
}

std::optional<finalis::Hash32> sha256_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) return std::nullopt;
  finalis::Bytes data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  return finalis::crypto::sha256(data);
}

void usage() {
  std::cerr << "usage:\n"
            << "  finalis-updater verify --manifest <file> --sigs <file> [--trust " << kDefaultTrustPath
            << "] [--artifacts-dir <dir>]\n"
            << "  finalis-updater check [--url <https://.../release-dir>] [--trust " << kDefaultTrustPath
            << "] [--network mainnet] [--current <version>] [--state-file <path>]\n"
            << "    fetches <url>/manifest.txt and <url>/manifest.sig, verifies them and reports whether a newer\n"
            << "    trusted release exists. Notify only: nothing is installed.\n"
            << "    --url defaults to " << finalis::kDefaultReleaseCheckUrl << "\n"
            << "    --state-file writes the result for `finalis-cli update-status` (timer: "
            << finalis::kDefaultUpdateNoticePath << ")\n";
}

// Prints the verification result; 0 when trusted.
int report_verification(const std::string& manifest_text, const std::string& sigs_text,
                        const finalis::ReleaseTrustPolicy& policy, finalis::ReleaseManifest* out) {
  std::string err;
  const auto sigs = finalis::parse_release_signatures(sigs_text, &err);
  if (!sigs) {
    std::cout << "trusted=no\nerror=" << err << "\n";
    return 1;
  }
  const auto v = finalis::verify_release_manifest(manifest_text, *sigs, policy);
  std::cout << "valid_signers=" << v.valid_signers << "\nthreshold=" << policy.threshold << "\n";
  if (!v.ok) {
    std::cout << "trusted=no\nerror=" << v.error << "\n";
    return 1;
  }
  // verify_release_manifest parsed this text already; parse again for the fields.
  const auto manifest = finalis::parse_release_manifest(manifest_text, &err);
  if (!manifest) {
    std::cout << "trusted=no\nerror=" << err << "\n";
    return 1;
  }
  *out = *manifest;
  std::cout << "trusted=yes\nversion=" << out->version << "\nnetwork=" << out->network
            << "\nrules_fingerprint=" << out->rules_fingerprint << "\n";
  for (const auto& u : out->upgrades) std::cout << "upgrade=" << finalis::hex_encode32(u) << "\n";
  return 0;
}

}  // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    usage();
    return 2;
  }
  const std::string cmd = argv[1];
  std::string trust_path = kDefaultTrustPath, manifest_path, sigs_path, artifacts_dir, network = "mainnet", state_file;
  std::string url = finalis::kDefaultReleaseCheckUrl;
  std::string current = finalis::kReleaseVersion;
  for (int i = 2; i < argc; ++i) {
    const std::string a = argv[i];
    const auto next = [&]() -> std::string { return i + 1 < argc ? argv[++i] : std::string{}; };
    if (a == "--trust") trust_path = next();
    else if (a == "--manifest") manifest_path = next();
    else if (a == "--sigs") sigs_path = next();
    else if (a == "--artifacts-dir") artifacts_dir = next();
    else if (a == "--url") url = next();
    else if (a == "--network") network = next();
    else if (a == "--current") current = next();
    else if (a == "--state-file") state_file = next();
    else {
      usage();
      return 2;
    }
  }
  std::string err, policy_err;
  std::optional<finalis::ReleaseTrustPolicy> policy;
  if (const auto trust_text = read_text(trust_path, &policy_err); trust_text.has_value()) {
    policy = finalis::parse_release_trust_policy(*trust_text, &policy_err);
    if (!policy) policy_err = "invalid trust policy " + trust_path + ": " + policy_err;
  }
  // check records a missing policy as status=not-configured; verify needs one.
  if (!policy && cmd != "check") {
    std::cerr << policy_err << " (trust policy: threshold and release keys, see docs/operations/UPDATER.md)\n";
    return 2;
  }

  if (cmd == "verify") {
    if (manifest_path.empty() || sigs_path.empty() || !policy.has_value()) {
      usage();
      return 2;
    }
    const auto manifest_text = read_text(manifest_path, &err);
    const auto sigs_text = manifest_text ? read_text(sigs_path, &err) : std::nullopt;
    if (!manifest_text || !sigs_text) {
      std::cerr << err << "\n";
      return 2;
    }
    finalis::ReleaseManifest m;
    if (report_verification(*manifest_text, *sigs_text, *policy, &m) != 0) return 1;
    if (artifacts_dir.empty()) return 0;
    bool all_ok = true;
    for (const auto& a : m.artifacts) {
      const auto path = (std::filesystem::path(artifacts_dir) / a.name).string();
      const auto h = sha256_file(path);
      const bool ok = h.has_value() && *h == a.sha256;
      std::cout << "artifact=" << a.name << " " << (h ? (ok ? "ok" : "hash-mismatch") : "missing") << "\n";
      all_ok = all_ok && ok;
    }
    std::cout << "artifacts=" << (all_ok ? "ok" : "failed") << "\n";
    return all_ok ? 0 : 1;
  }

  if (cmd == "check") {
    if (url.rfind("https://", 0) != 0) {
      std::cerr << "check needs an https:// --url\n";
      return 2;
    }
    while (!url.empty() && url.back() == '/') url.pop_back();
    std::optional<std::string> manifest_text, sigs_text;
    std::string fetch_err;
    // A few tries: some hosts reach gitlab.com only intermittently (seen on a testnet VPS).
    for (int attempt = 0; policy.has_value() && attempt < kFetchAttempts; ++attempt) {
      if (attempt > 0) std::this_thread::sleep_for(std::chrono::seconds(kFetchRetrySeconds));
      fetch_err.clear();
      manifest_text = finalis::lightserver::http_get(url + "/manifest.txt", kMaxManifestBytes, &fetch_err);
      sigs_text = manifest_text ? finalis::lightserver::http_get(url + "/manifest.sig", kMaxManifestBytes, &fetch_err)
                                : std::nullopt;
      if (manifest_text && sigs_text) break;
    }
    const auto now = static_cast<std::uint64_t>(
        std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    const auto notice = finalis::evaluate_update_check(policy, policy_err, manifest_text, sigs_text, fetch_err, network,
                                                       current, url, now);
    std::cout << finalis::update_notice_line(notice, now) << "\n" << finalis::serialize_update_notice(notice);
    if (!state_file.empty()) {
      // Write next to the target and rename, so a reader never sees a half-written file.
      const std::string tmp = state_file + ".tmp";
      {
        std::ofstream out(tmp, std::ios::trunc);
        out << finalis::serialize_update_notice(notice);
        if (!out.good()) {
          std::cerr << "cannot write " << tmp << "\n";
          return 2;
        }
      }
      std::error_code ec;
      std::filesystem::permissions(tmp, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write |
                                            std::filesystem::perms::group_read | std::filesystem::perms::others_read,
                                   ec);
      std::filesystem::rename(tmp, state_file, ec);
      if (ec) {
        std::cerr << "cannot write " << state_file << ": " << ec.message() << "\n";
        return 2;
      }
    }
    if (notice.status == "update-available" || notice.status == "up-to-date") return 0;
    return notice.status == "not-configured" ? 2 : 1;
  }

  usage();
  return 2;
}
