# Release signing and `finalis-updater`

Design: [SIGNALED_ACTIVATION §9](../spec/SIGNALED_ACTIVATION.md#9-installing-releases-updater-and-release-signing).
Code: `src/common/release_manifest.{hpp,cpp}`, `apps/finalis-updater/`, `finalis-cli release-*`.

The chain decides **when** rules switch (signaled activation). This decides **which code** a node
accepts: a release is trusted only when enough of the keys in the operator's trust policy signed it.
Nothing here is consensus. Today the policy is one key, the maintainer's (1-of-1). When more
maintainers join, they add their keys and the threshold goes up by agreement. That changes only the
policy file, never the manifest format.

## Files

| File | Who writes it | Content |
|---|---|---|
| `manifest.txt` | release maintainer | version, network, rules fingerprint, upgrade ids, sha256 of each artifact (canonical text, format in `release_manifest.hpp`) |
| `manifest.sig` | each signer appends a line | `sig <pubkey> <signature>` per signer |
| `/etc/finalis/release-trust.txt` | node operator | `threshold <n>` and one `key <pubkey> [label]` line per trusted maintainer |

A signature covers a domain tag and the exact manifest text. The manifest has a single canonical
spelling, so a signature cannot be reused for a manifest that reads differently.

## Maintainer: sign a release

Keep the release key offline: an encrypted keystore on a machine that does not hold node keys and is
not a CI runner.

```bash
# once
finalis-cli release-keygen --out ~/finalis-release-key.json --pass-prompt
# prints release_pubkey=<hex>; publish it (README, website, Discord) so operators can pin it

# per release, from the built artifacts
finalis-cli release-manifest --version 2.3.0 --network mainnet \
  --out manifest.txt finalis-node finalis-cli finalis-lightserver
finalis-cli release-sign --manifest manifest.txt --key ~/finalis-release-key.json --pass-prompt
# publish manifest.txt and manifest.sig next to the artifacts AND under latest/ (RELEASE_CHECKLIST.md)
```

Pass `--upgrade-id <hex>` (repeatable) for the signaled-activation upgrades the release implements, and
`--rules-fingerprint` when the release changes the consensus rules fingerprint.

Co-signers (later): each runs `release-sign` on the same `manifest.txt`. Lines are appended to
`manifest.sig`, and running it again with the same key replaces that key's line.

## Maintainer release key

```text
e59b1b523a2497214caa38c6356e6aa3d41e1b1e8496409db872e18995bcfaf6  founder (since 2026-11-16)
```

This is the key in `packaging/linux/release-trust.txt`. Compare it with the key the maintainer
posted on Discord and the website before you trust it. A different key in your
`/etc/finalis/release-trust.txt` means you trust someone else.

## Operator: update notices (notify only)

Nothing is ever installed automatically. When the maintainer publishes a newer signed release,
the node says so in its own log and the operator updates by hand.

`install.sh`, `scripts/start.sh` and `packaging/linux/install-finalis-node.sh` install
`finalis-update-check.timer` (every 6 h, randomized). It runs
`finalis-updater check --network <net> --state-file /var/lib/finalis-update/status.txt`
against `latest/` of the GitLab release packages, as an unprivileged dynamic user. The result:

- **node log** (`journalctl -u <node service>`), re-read every 6 h, local file only:
  `finalis-update: 2.3.0 is available (signed release), this node runs 2.2.16. Update by hand ...`.
  Also logged: a published manifest that your trusted keys did not sign ("do not install it"),
  and a check result older than 2 days (timer stopped). Up to date: nothing is logged.
- **`finalis-cli update-status`**: the last result (exit 10 = update available).
  `finalis-cli validator_doctor` shows it as `update_status=`/`update_notice=` and warning codes
  `update_available` / `untrusted_release_published`.
- **timer log**: `journalctl -u finalis-update-check`.

The installers put `packaging/linux/release-trust.txt` at `/etc/finalis/release-trust.txt` only
if that file does not exist yet. Until it holds the maintainer's key the status is `not-configured`.
Docker and Windows nodes have no timer: run `finalis-updater check` there yourself.

## Operator: trust policy and checks

```text
# /etc/finalis/release-trust.txt
threshold 1
key <maintainer release pubkey> founder
```

```bash
# verify downloaded files before installing them by hand
finalis-updater verify --manifest manifest.txt --sigs manifest.sig --artifacts-dir .
# notify mode: is there a newer trusted release? (fetches <url>/manifest.txt and <url>/manifest.sig)
finalis-updater check --url https://<release-host>/finalis/latest --network mainnet
```

`verify` exits 0 only if the policy threshold is met and, with `--artifacts-dir`, every artifact
matches its hash. `check` prints `status=update-available|up-to-date|untrusted|fetch-failed|other-network`.
It only reports: nothing is installed. It fetches over `https://` only and does not follow redirects,
so point `--url` at a host that serves the files directly.

Raising the threshold (for example 2-of-3) means editing the policy on every node. A release signed by
fewer keys is then reported `untrusted`.

## Not yet

- Install mode (versioned directory, symlink switch, DB backup, randomized restart, health-check
  rollback, never below an ACTIVE upgrade): §9.2–9.3.
- The early-adopter gate for unattended install (§9.3).
- Reproducible builds with independent builders (§9.1).

## Publishing a release

GitHub is gone since 2026-11-12; releases are built on GitLab. Either path gives the same Linux
tarball (`Dockerfile` target `dist-stage`):

- **GitLab:** push the `v*` tag to `gitlab.com/FinalisCore/finalis-core`. `.gitlab-ci.yml`
  builds `finalis-core-linux-amd64.tar.gz`, uploads it with `SHA256SUMS-linux.txt` to the package
  registry and publishes a GitLab release. `scripts/install.sh` tries
  `gitlab.com/FinalisCore/finalis-core/-/releases/<tag or permalink/latest>/downloads` first, then GitHub.
- **Any machine with Docker:** `scripts/build_linux_release.sh [--sign-key <release key>]` writes the
  tarball, checksums and (with a key) `manifest.txt` and `manifest.sig` to `dist/release-<version>`.
  Serve that directory over HTTPS. Operators install with
  `FINALIS_RELEASE_BASE=https://<host>/<dir> bash install.sh` and check it with
  `finalis-updater check --url https://<host>/<dir>`.

Both build amd64 only. No arm64 tarball or Windows installer is published now; arm64 users run the
Docker image, which is built for both architectures.
