# GitLab: CI and releases

The project lives at `gitlab.com/FinalisCore/finalis-core` (group `finaliscore`; the GitHub
account is suspended). `.gitlab-ci.yml`:

| Job | Runs on | When |
|---|---|---|
| `build-and-test` (full build, `ctest -LE known-defect`) | GitLab shared runner `saas-linux-medium-amd64` (4 vCPU, 16 GB) | push to `main`, merge requests, pipelines started by hand |
| `linux-tarball` | GitLab shared runners | `v*` tags (publishes), pipelines started by hand (dry run) |
| `release` | GitLab shared runners | `v*` tags |
| `docker-image-amd64`, `docker-image-arm64`, `docker-manifest` | GitLab shared runners (arm64: `saas-linux-small-arm64`) | `v*` tags (publish), pipelines started by hand (dry run, or publish with input `image_ref`) |

Everything runs on GitLab's shared runners, so no machine of ours has to be on.

## CI minutes

The group is in the GitLab for Open Source program (approved 2026-11-13): Ultimate tier with about
50,000 compute minutes a month, instead of the free tier's 400. One full test run takes about 47
minutes of wall time. Check use under the group's **Settings > Usage quotas**.

- The program is renewed yearly: GitLab emails a renewal link and coupon. Only the person who
  claimed the subscription in the Customers Portal can renew it.
- The program only accepts projects inside a group, not in a personal namespace.
- On GitLab.com a project with container images cannot move to another top-level namespace, and a
  user with registry images cannot be renamed. Delete the images first and rebuild them afterwards
  (Run pipeline with input `image_ref`).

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
