# GitLab: mirror, CI runner and releases

The project lives at `gitlab.com/FinalisCore/finalis-core` as well as GitHub. `.gitlab-ci.yml`:

| Job | Runs on | When |
|---|---|---|
| `build-and-test` (full build, `ctest -LE known-defect`) | the project runner (tag `finalis-self`) | push to `main`, merge requests, pipelines started by hand |
| `linux-tarball` | GitLab shared runners | `v*` tags (publishes), pipelines started by hand (dry run) |
| `release` | GitLab shared runners | `v*` tags |
| `docker-image-amd64`, `docker-image-arm64`, `docker-manifest` | GitLab shared runners (arm64: `saas-linux-small-arm64`) | `v*` tags (publish), pipelines started by hand (dry run, or publish with input `image_ref`) |

Release builds use shared runners, so a release does not depend on one machine being on. Tests use
the project runner, so they cost no shared-runner minutes (the free tier has 400 a month, and one
full test run takes about 47).

## Set up the project runner

On a Linux machine with Docker (the full suite needs about 4 cores, 8 GB RAM and 10 GB disk):

1. GitLab: **Settings > CI/CD > Runners > New project runner**.
   - Tags: `finalis-self`.
   - Leave "Run untagged jobs" off, so only jobs that ask for this runner land on it.
   - Create, then copy the token (`glrt-…`).
2. Install and register:

   ```bash
   curl -L "https://packages.gitlab.com/install/repositories/runner/gitlab-runner/script.deb.sh" | sudo bash
   sudo apt-get install -y gitlab-runner
   sudo gitlab-runner register --non-interactive --url https://gitlab.com --token glrt-XXXX \
     --executor docker --docker-image ubuntu:24.04 --description finalis-runner
   sudo sed -i 's/^concurrent = .*/concurrent = 1/' /etc/gitlab-runner/config.toml
   sudo systemctl restart gitlab-runner
   ```

3. The runner shows a green dot under **Settings > CI/CD > Runners**.

Security:
- Jobs run in throwaway Docker containers (not privileged), but they run code from the repository.
  Only project members can start pipelines on this runner; pipelines from forks run in the fork.
- Do not use a machine that holds validator or release keys outside Docker, unless you accept that
  a malicious commit by a member could reach them.
- Keep the member list short.

## More shared-runner minutes

Apply to the GitLab for Open Source program (<https://about.gitlab.com/solutions/open-source/join/>):
it is free for public projects under an OSI license (MIT here), and gives about 50,000 compute
minutes a month. It is renewed yearly.

## Releases

Push the tag to GitLab (`git push gitlab v2.2.15`). `linux-tarball` builds
`finalis-core-linux-amd64.tar.gz` and `SHA256SUMS-linux.txt` and uploads them to the package
registry. `release` publishes a GitLab release that links them. `scripts/install.sh` downloads from
GitLab first and GitHub second. Not built on GitLab yet: the arm64 tarball, the Windows installer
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
