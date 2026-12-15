#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Publishes a release that already exists on GitLab as a GitHub release too, through the GitHub REST
# API only (GitHub Actions stays off). GitHub gets the tag from GitLab's push mirror; this script waits
# for the tag to arrive, checks that it points at the expected commit, creates the release (or reuses
# it) and uploads the Linux tarball and checksum file, replacing assets of the same name.
#
# Usage: GITHUB_TOKEN=... scripts/publish_github_release.sh <tag> <dir with the release files>
# Env:   GITHUB_REPO      default FinalisCore/finalis-core
#        EXPECT_COMMIT    commit the tag must point at (CI: $CI_COMMIT_SHA); empty = not checked
#        WAIT_SECONDS     how long to wait for the mirror to push the tag, default 1800
# Needs: curl, jq.
set -euo pipefail

tag="${1:?usage: publish_github_release.sh <tag> <dir>}"
dir="${2:?usage: publish_github_release.sh <tag> <dir>}"
repo="${GITHUB_REPO:-FinalisCore/finalis-core}"
wait_s="${WAIT_SECONDS:-1800}"
: "${GITHUB_TOKEN:?GITHUB_TOKEN is not set}"
files=(finalis-core-linux-amd64.tar.gz SHA256SUMS-linux.txt)
api="https://api.github.com/repos/${repo}"
uploads="https://uploads.github.com/repos/${repo}"
gitlab_release="https://gitlab.com/FinalisCore/finalis-core/-/releases/${tag}"

die() { echo "publish_github_release: $*" >&2; exit 1; }
gh_api() {  # gh_api METHOD URL [curl args...]; prints the body, fails on HTTP >= 400
  local method="$1" url="$2"; shift 2
  curl -fsS -X "${method}" \
    -H "Authorization: Bearer ${GITHUB_TOKEN}" \
    -H "Accept: application/vnd.github+json" \
    -H "X-GitHub-Api-Version: 2022-11-28" \
    "$@" "${url}"
}
http_code() {  # http_code URL; prints the status code of a GET
  curl -sS -o /dev/null -w '%{http_code}' \
    -H "Authorization: Bearer ${GITHUB_TOKEN}" -H "Accept: application/vnd.github+json" "$1"
}

for f in "${files[@]}"; do [[ -s "${dir}/${f}" ]] || die "missing ${dir}/${f}"; done
(cd "${dir}" && sha256sum -c --quiet SHA256SUMS-linux.txt) || die "checksum mismatch in ${dir}"

# 1. Wait for the push mirror to bring the tag to GitHub.
deadline=$(( $(date +%s) + wait_s ))
while [[ "$(http_code "${api}/git/ref/tags/${tag}")" != "200" ]]; do
  (( $(date +%s) < deadline )) || die "tag ${tag} did not reach GitHub within ${wait_s}s (is the push mirror working?)"
  echo "waiting for the mirror to push ${tag} to GitHub..."
  sleep 30
done

# 2. The tag must point at the commit we built (annotated tags point at a tag object first).
ref="$(gh_api GET "${api}/git/ref/tags/${tag}")"
sha="$(jq -r .object.sha <<<"${ref}")"
if [[ "$(jq -r .object.type <<<"${ref}")" == "tag" ]]; then
  sha="$(gh_api GET "${api}/git/tags/${sha}" | jq -r .object.sha)"
fi
echo "GitHub ${tag} -> ${sha}"
[[ -z "${EXPECT_COMMIT:-}" || "${sha}" == "${EXPECT_COMMIT}" ]] \
  || die "GitHub ${tag} points at ${sha}, expected ${EXPECT_COMMIT}"

# 3. Create the release, or reuse it if an earlier run made it.
if [[ "$(http_code "${api}/releases/tags/${tag}")" == "200" ]]; then
  release="$(gh_api GET "${api}/releases/tags/${tag}")"
  echo "release ${tag} exists, updating its assets"
else
  body="Finalis Core ${tag}. Linux amd64 tarball (install with scripts/install.sh). Release notes: see the announcement on Discord.

This is a copy of the GitLab release ${gitlab_release} (the project's home). Nodes check GitLab for updates."
  release="$(jq -n --arg tag "${tag}" --arg body "${body}" \
      '{tag_name: $tag, name: ("Finalis Core " + $tag), body: $body, draft: false, prerelease: false, make_latest: "legacy"}' \
    | gh_api POST "${api}/releases" --data-binary @-)"
  echo "created release ${tag}"
fi
id="$(jq -r .id <<<"${release}")"

# 4. Upload the files, replacing any asset with the same name.
for f in "${files[@]}"; do
  old="$(jq -r --arg n "${f}" '.assets[] | select(.name == $n) | .id' <<<"${release}")"
  [[ -z "${old}" ]] || gh_api DELETE "${api}/releases/assets/${old}" >/dev/null
  gh_api POST "${uploads}/releases/${id}/assets?name=${f}" \
    -H "Content-Type: application/octet-stream" --data-binary "@${dir}/${f}" >/dev/null
  echo "uploaded ${f}"
done
echo "done: https://github.com/${repo}/releases/tag/${tag}"
