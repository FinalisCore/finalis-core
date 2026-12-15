# GitLab: CI and releases

The project lives at `gitlab.com/FinalisCore/finalis-core` (group `finaliscore`). GitHub
(`github.com/FinalisCore/finalis-core`) is a read-only copy: GitLab's push mirror sends it `main` and
every tag, and GitHub Actions is off there. `.gitlab-ci.yml`:

| Job | Runs on | When |
|---|---|---|
| `build-and-test` (full build, `ctest -LE known-defect`, fuzz smoke + seed corpus replay, known-defect report) | GitLab shared runner `saas-linux-medium-amd64` (4 vCPU, 16 GB) | push to `main`, merge requests, pipelines started by hand |
| `spdx-headers`, `partner-api` | `saas-linux-small-amd64` | same |
| `tla-check` (TLC suite, `scripts/ci/formal_suite.sh`) | `saas-linux-medium-amd64` | same, when `formal/` or the TLC scripts change; always when started by hand |
| `simulator-conformance` | `saas-linux-medium-amd64` | same, when the checkpoint derivation code or fixtures change |
| `asan-ubsan` (ASan + UBSan + LeakSanitizer), `tsan` (4 shards each) | `saas-linux-medium-amd64` | the nightly pipeline schedule; a manual button (not blocking) on merge requests and hand-started pipelines |
| `tla-nightly` | `saas-linux-medium-amd64` | the nightly pipeline schedule |
| `clang-tidy` (`.clang-tidy`: bug patterns, concurrency, Clang static analyzer, a few CERT rules; `scripts/ci/clang_tidy.sh`) | `saas-linux-medium-amd64` | nightly; manual button on merge requests. Reports only (`allow_failure`) until the existing findings are worked off; findings and a per-check count are in the job artifacts |
| `coverage` (gcov + gcovr, `scripts/ci/coverage.sh`) | `saas-linux-medium-amd64` | nightly; manual button on merge requests. HTML report in the artifacts (`coverage/index.html`), line coverage % on the pipeline, covered lines shown in merge request diffs |
| `linux-tarball` | GitLab shared runners | `v*` tags (publishes), pipelines started by hand (dry run) |
| `release` | GitLab shared runners | `v*` tags |
| `github-release` (copies the release and its files to GitHub) | GitLab shared runners | `v*` tags; skipped without `GITHUB_TOKEN` |
| `docker-image-amd64`, `docker-image-arm64`, `docker-manifest` | GitLab shared runners (arm64: `saas-linux-small-arm64`) | `v*` tags (publish), pipelines started by hand (dry run, or publish with input `image_ref`) |

The nightly jobs need a pipeline schedule: **Build > Pipeline schedules > New schedule**, target
branch `main`, cron `17 3 * * *` (UTC). No variables are needed.

Rules for every job (GitLab acceptable use policy): no job mines or computes proof-of-work for a
blockchain, and CI runs no node network: no chaos devnet, no history replay, no connection to testnet
or mainnet. The tests' own in-process nodes run on 127.0.0.1 only. The chaos devnet
(`scripts/chaos_devnet.py`) and the history replay (`scripts/replay_history_check.sh`) are run by
hand on our own machines.
Long coverage-guided fuzzing does not run on these runners: CI only replays the seed corpora and the
targets' built-in short runs. Campaigns run by hand until the OSS-Fuzz application is submitted
(mainnet/THREAT_MODEL_AND_LAUNCH_CHECKLIST.md).

Everything runs on GitLab's shared runners, so no machine of ours has to be on.

## CI minutes

The group is in the GitLab for Open Source program (approved 2026-11-13): Ultimate tier with about
50,000 compute minutes a month, instead of the free tier's 400. One full test run takes about 47
minutes of wall time. A nightly pipeline is about 11 job-hours (sanitizers 8 shards, clang-tidy, coverage, TLC), roughly
650 minutes or 20,000 a month at the program's cost factor; with merge requests that stays under the
quota. A manual sanitizer run on a merge request costs about 8 job-hours. Check use under the group's **Settings > Usage quotas**.

- The program is renewed yearly: GitLab emails a renewal link and coupon. Only the person who
  claimed the subscription in the Customers Portal can renew it.
- The program only accepts projects inside a group, not in a personal namespace.
- On GitLab.com a project with container images cannot move to another top-level namespace, and a
  user with registry images cannot be renamed. Delete the images first and rebuild them afterwards
  (Run pipeline with input `image_ref`).

## Releases

Push the tag to GitLab (`git push gitlab v2.2.15`). `linux-tarball` builds
`finalis-core-linux-amd64.tar.gz` and `SHA256SUMS-linux.txt` and uploads them to the package
registry. `release` publishes a GitLab release that links them. `github-release` then waits for the
mirror to push the tag to GitHub, checks that it points at the same commit, and publishes a GitHub
release with the same two files (`scripts/publish_github_release.sh`, GitHub API only). It needs the
CI/CD variable `GITHUB_TOKEN`: masked and protected, a classic GitHub token with `repo` scope; `v*`
tags must be protected tags so protected variables reach their pipelines. `scripts/install.sh`
downloads from GitLab first and GitHub second. The updater manifest (`manifest.txt`, `manifest.sig`)
stays on GitLab only.

To copy a release to GitHub by hand (one already published before the job existed, or a failed job):
download the two files from GitLab, then
`GITHUB_TOKEN=... scripts/publish_github_release.sh v2.3.13 <dir>`. Not built on GitLab yet: the arm64 tarball, the Windows installer
and the wallet packages.

The same tag builds the Docker image `registry.gitlab.com/finaliscore/finalis-core`: each
architecture natively, pushed as `<version>-amd64` and `<version>-arm64`, then joined by
`docker-manifest` into `<version>`, `<major>.<minor>` and `latest`. Each image is smoke-tested before
the push (`--version` must match `CMakeLists.txt`, testnet genesis loads, all binaries present).

To publish the image for a tag that already exists (pushed before these jobs, or the image job
failed): **Build > Pipelines > New pipeline** on `main`, and under **Inputs** set `image_ref` to the
tag, e.g. `v2.2.15`. The jobs check out that tag and build it, not `main`. Untick `image_latest` to
leave `latest` where it is. With `image_ref` empty a hand-started pipeline builds and tests the image
but pushes nothing. These are pipeline inputs (`spec:inputs` at the top of `.gitlab-ci.yml`), not
pipeline variables: GitLab.com does not allow pipeline variables in new projects.

The registry must be public for `docker pull` without a login: **Settings > General > Visibility >
Container registry: Everyone With Access** (a public project's default). See [UPDATER.md](UPDATER.md) for building a release without any CI.
