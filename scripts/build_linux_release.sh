#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Builds the portable Linux release tarball on this machine, the same payload as the linux-release
# workflow (Dockerfile target dist-stage), without CI and without BuildKit:
#
#   scripts/build_linux_release.sh [--out DIR] [--network testnet] [--sign-key FILE] [--skip-smoke]
#
# Output in DIR (default dist/release-<version>):
#   finalis-core-linux-<arch>.tar.gz   what scripts/install.sh downloads
#   SHA256SUMS-linux.txt               checksums install.sh verifies
#   manifest.txt, manifest.sig         signed release manifest (docs/operations/UPDATER.md), with --sign-key
#
# Publish the directory's files on a GitHub release, a GitLab release, or any HTTPS host; operators can
# point install.sh at the last with FINALIS_RELEASE_BASE=<url>. Builds the host's architecture only.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(sed -nE 's/^project\(finalis_core VERSION ([0-9.]+).*/\1/p' "${ROOT}/CMakeLists.txt")"
OUT=""
NETWORK="testnet"
SIGN_KEY=""
SMOKE=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --network) NETWORK="$2"; shift 2 ;;
    --sign-key) SIGN_KEY="$2"; shift 2 ;;
    --skip-smoke) SMOKE=0; shift ;;
    -h | --help) sed -n '3,16p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

[[ -n "${VERSION}" ]] || { echo "cannot read the version from CMakeLists.txt" >&2; exit 1; }
case "$(uname -m)" in
  x86_64 | amd64) ARCH=amd64 ;;
  aarch64 | arm64) ARCH=arm64 ;;
  *) echo "unsupported architecture $(uname -m)" >&2; exit 1 ;;
esac
OUT="${OUT:-${ROOT}/dist/release-${VERSION}}"
ASSET="finalis-core-linux-${ARCH}.tar.gz"
COMMIT="$(git -C "${ROOT}" rev-parse HEAD)"
if [[ -n "$(git -C "${ROOT}" status --porcelain --untracked-files=no)" ]]; then
  echo "warning: the working tree has uncommitted changes; the build includes them" >&2
fi

log() { printf '\033[1m==>\033[0m %s\n' "$*"; }

IMAGE="finalis-dist-build:${VERSION}"
log "Building ${IMAGE} (Dockerfile target dist-stage) from ${COMMIT}"
docker build --target dist-stage -t "${IMAGE}" "${ROOT}"

STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT
cid="$(docker create "${IMAGE}")"
docker cp "${cid}:/dist" "${STAGE}/finalis-core"
docker rm "${cid}" >/dev/null
echo "v${VERSION} ${COMMIT}" > "${STAGE}/finalis-core/VERSION"

# Runs a command in a fresh container of image $1 with the payload at /opt/finalis-core. docker cp
# instead of a bind mount, so it also works against a Docker-in-Docker daemon (GitLab CI).
run_in() {
  local img="$1"; shift
  local c
  c="$(docker create "${img}" "$@")"
  docker cp "${STAGE}/finalis-core" "${c}:/opt/finalis-core"
  local rc=0
  docker start -a "${c}" || rc=$?
  docker rm "${c}" >/dev/null
  return "${rc}"
}

if [[ ${SMOKE} -eq 1 ]]; then
  # The bundled binaries must run on distros that have none of their libraries installed.
  for img in debian:trixie-slim fedora:41 ubuntu:24.04; do
    log "Smoke test on ${img}"
    run_in "${img}" /opt/finalis-core/bin/finalis-cli --testnet genesis_print_embedded >/dev/null
    # The updater prints its usage and exits 2 without a command; anything else means it did not load.
    out="$(run_in "${img}" /opt/finalis-core/bin/finalis-updater 2>&1 || true)"
    grep -q '^usage:' <<<"${out}" || { echo "finalis-updater does not run on ${img}: ${out}" >&2; exit 1; }
  done
fi

mkdir -p "${OUT}"
log "Packing ${OUT}/${ASSET}"
tar -C "${STAGE}" -czf "${OUT}/${ASSET}" finalis-core
(cd "${OUT}" && sha256sum "${ASSET}" > SHA256SUMS-linux.txt)

if [[ -n "${SIGN_KEY}" ]]; then
  CLI="${STAGE}/finalis-core/bin/finalis-cli"
  log "Writing and signing the release manifest"
  (cd "${OUT}" && "${CLI}" release-manifest --version "${VERSION}" --network "${NETWORK}" \
      --out manifest.txt "${ASSET}")
  (cd "${OUT}" && "${CLI}" release-sign --manifest manifest.txt --key "${SIGN_KEY}" --pass-prompt)
fi

log "Done: ${OUT}"
ls -l "${OUT}"
