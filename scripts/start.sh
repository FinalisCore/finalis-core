#!/usr/bin/env bash
# SPDX-License-Identifier: MIT

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BUILD_DIR="${BUILD_DIR:-build}"
BUILD_TYPE="${BUILD_TYPE:-Release}"
GENERATOR="${GENERATOR:-}"
BUILD_JOBS="${BUILD_JOBS:-}"
RUN_TESTS="${RUN_TESTS:-0}"
CLEAN_ON_GENERATOR_MISMATCH="${CLEAN_ON_GENERATOR_MISMATCH:-1}"
INSTALL_DEPS="${INSTALL_DEPS:-1}"
RESET_CHAIN_DATA="${RESET_CHAIN_DATA:-0}"
SETUP_NODE_SERVICE="${SETUP_NODE_SERVICE:-1}"
OPEN_FIREWALL_PORTS="${OPEN_FIREWALL_PORTS:-1}"
SERVICE_NAME="${SERVICE_NAME:-finalis}"
SERVICE_USER="${SERVICE_USER:-${SUDO_USER:-${USER:-$(id -un)}}}"
FINALIS_NETWORK="${FINALIS_NETWORK:-mainnet}"
case "${FINALIS_NETWORK}" in
  testnet) DEFAULT_P2P_PORT=19540; DEFAULT_LIGHTSERVER_PORT=19544 ;;
  *) DEFAULT_P2P_PORT=19440; DEFAULT_LIGHTSERVER_PORT=19444 ;;
esac
SEEDS_FILE="${ROOT_DIR}/${FINALIS_NETWORK}/SEEDS.json"
DB_DIR="${DB_DIR:-$HOME/.finalis/${FINALIS_NETWORK}}"
P2P_PORT="${P2P_PORT:-${DEFAULT_P2P_PORT}}"
LIGHTSERVER_PORT="${LIGHTSERVER_PORT:-${DEFAULT_LIGHTSERVER_PORT}}"
# BEHIND_PROXY=1: a same-host reverse proxy (packaging/nginx) is the only public entrance to the
# lightserver and explorer. They listen on loopback and take the client address from the proxy's
# X-Real-IP (TRUSTED_PROXY); the firewall opens 80/443 instead of the lightserver port.
BEHIND_PROXY="${BEHIND_PROXY:-0}"
TRUSTED_PROXY="${TRUSTED_PROXY:-127.0.0.1/32}"
# CLIENT_IP_HEADER=CF-Connecting-IP behind a Cloudflare tunnel: cloudflared passes client headers through,
# so a client-sent X-Real-IP would be trusted; the edge overwrites CF-Connecting-IP.
CLIENT_IP_HEADER="${CLIENT_IP_HEADER:-X-Real-IP}"
# PUBLIC_HTTPS=1: nginx on 80/443 with a Let's Encrypt certificate (scripts/setup_https.sh, lego,
# renewed by a systemd timer) in front of the lightserver at https://<HTTPS_HOST>/rpc and, with
# HTTPS_EXPLORER=1, the explorer at /. HTTPS_HOST defaults to the public IPv4 (an IP-address
# certificate, 160 h, renewed every ~3 days); a DNS name pointing here works too. Port 80 must be
# reachable from the internet. ACME_EMAIL (optional contact), ACME_STAGING=1 (rehearsal CA).
PUBLIC_HTTPS="${PUBLIC_HTTPS:-0}"
HTTPS_HOST="${HTTPS_HOST:-}"
HTTPS_EXPLORER="${HTTPS_EXPLORER:-1}"
ACME_EMAIL="${ACME_EMAIL:-}"
ACME_STAGING="${ACME_STAGING:-0}"
if [[ "${PUBLIC_HTTPS}" == "1" ]]; then BEHIND_PROXY=1; fi
if [[ "${BEHIND_PROXY}" == "1" ]]; then DEFAULT_PUBLIC_BIND=127.0.0.1; else DEFAULT_PUBLIC_BIND=0.0.0.0; fi
LIGHTSERVER_BIND="${LIGHTSERVER_BIND:-${DEFAULT_PUBLIC_BIND}}"
WITH_LIGHTSERVER="${WITH_LIGHTSERVER:-1}"
# Public lightserver discovery: the node announces this URL to the network so wallets and apps find
# it (it checks first that the URL reaches its own lightserver; a registered validator never announces
# unless ANNOUNCE_AS_VALIDATOR=1). PUBLIC_LIGHTSERVER=auto derives http://<public IPv4>:<port>/rpc when
# the lightserver listens publicly; set PUBLIC_LIGHTSERVER_URL (e.g. an https:// name) to choose it,
# or PUBLIC_LIGHTSERVER=0 to announce nothing.
PUBLIC_LIGHTSERVER="${PUBLIC_LIGHTSERVER:-auto}"
PUBLIC_LIGHTSERVER_URL="${PUBLIC_LIGHTSERVER_URL:-}"
ANNOUNCE_AS_VALIDATOR="${ANNOUNCE_AS_VALIDATOR:-0}"
WITH_EXPLORER="${WITH_EXPLORER:-1}"
EXPLORER_PORT="${EXPLORER_PORT:-18080}"
EXPLORER_BIND="${EXPLORER_BIND:-${DEFAULT_PUBLIC_BIND}}"
EXPLORER_RPC_URL="${EXPLORER_RPC_URL:-http://127.0.0.1:${LIGHTSERVER_PORT}/rpc}"
PUBLIC_NODE="${PUBLIC_NODE:-1}"
# ip:port other nodes should dial, when the router forwards a different outside port to this node
# (docs/operations/HOME_NODE.md). Empty: found automatically (UPnP, NAT-PMP, STUN).
EXTERNAL_ENDPOINT="${EXTERNAL_ENDPOINT:-}"
OUTBOUND_TARGET="${OUTBOUND_TARGET:-8}"
HANDSHAKE_TIMEOUT_MS="${HANDSHAKE_TIMEOUT_MS:-30000}"
FRAME_TIMEOUT_MS="${FRAME_TIMEOUT_MS:-30000}"
IDLE_TIMEOUT_MS="${IDLE_TIMEOUT_MS:-600000}"
NODE_EXTRA_ARGS="${NODE_EXTRA_ARGS:-}"
USE_SEEDS_JSON="${USE_SEEDS_JSON:-1}"
GENESIS_BIN="${GENESIS_BIN:-}"
GENESIS_PATH="${GENESIS_PATH:-${GENESIS_BIN}}"
ALLOW_UNSAFE_GENESIS_OVERRIDE="${ALLOW_UNSAFE_GENESIS_OVERRIDE:-0}"
SERVICE_TIMEOUT_STOP_SEC="${SERVICE_TIMEOUT_STOP_SEC:-300}"
SERVICE_MEMORY_HIGH="${SERVICE_MEMORY_HIGH:-}"
SERVICE_MEMORY_MAX="${SERVICE_MEMORY_MAX:-infinity}"
SERVICE_TASKS_MAX="${SERVICE_TASKS_MAX:-4096}"
NODE_ROLE="${NODE_ROLE:-auto}"
RECOVER_PEER_DISCOVERY="${RECOVER_PEER_DISCOVERY:-0}"
TRUSTED_BOOTSTRAP_PEER="${TRUSTED_BOOTSTRAP_PEER:-}"
FOLLOW_RECOVERY_LOGS="${FOLLOW_RECOVERY_LOGS:-1}"
AUTO_FAST_SYNC="${AUTO_FAST_SYNC:-1}"
SNAPSHOT_FILE="${SNAPSHOT_FILE:-${ROOT_DIR}/snapshot.bin}"
AUTO_FAST_SYNC_FORCE_OVERWRITE="${AUTO_FAST_SYNC_FORCE_OVERWRITE:-0}"
SYNC_TURBO_MODE="${SYNC_TURBO_MODE:-0}"
SYNC_TARGET_UTIL_PCT="${SYNC_TARGET_UTIL_PCT:-70}"
FAST_SYNC_PRELOAD_CACHE="${FAST_SYNC_PRELOAD_CACHE:-0}"
NO_REINDEX_ON_START="${NO_REINDEX_ON_START:-1}"

log() { printf '[start] %s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }
canonical_validator_key_path() { printf '%s/keystore/validator.json' "$1"; }

extract_validator_pubkey_from_file() {
  local key_path="$1"
  python3 - "$key_path" <<'PY'
import json, re, sys
p = sys.argv[1]
try:
    obj = json.load(open(p, "r", encoding="utf-8"))
except Exception:
    print("")
    raise SystemExit(0)

candidates = []
for k in ("validator_pubkey", "pubkey", "public_key", "validatorPublicKey"):
    v = obj.get(k)
    if isinstance(v, str):
        candidates.append(v.strip().lower())

for v in candidates:
    if re.fullmatch(r"[0-9a-f]{64}", v):
        print(v)
        raise SystemExit(0)
print("")
PY
}

log_validator_key_identity() {
  local db_root="$1"
  local key_path
  key_path="$(canonical_validator_key_path "${db_root}")"
  if [[ ! -f "${key_path}" ]]; then
    log "validator-key-check path=${key_path} status=missing"
    return 1
  fi
  local pub
  pub="$(extract_validator_pubkey_from_file "${key_path}" || true)"
  if [[ -n "${pub}" ]]; then
    log "validator-key-check path=${key_path} pubkey=${pub}"
  else
    log "validator-key-check path=${key_path} pubkey=unknown"
  fi
}

APT_BUILD_PACKAGES=(
  build-essential
  cmake
  git
  ninja-build
  pkg-config
  libssl-dev
  nlohmann-json3-dev
  qtbase5-dev
  qtchooser
  qt5-qmake
  qtbase5-dev-tools
  libsodium-dev
  librocksdb-dev
  curl
  jq
)

run_bootstrap_deps_helper() {
  local helper="${ROOT_DIR}/scripts/bootstrap_deps.sh"
  if [[ ! -f "${helper}" ]]; then
    return 1
  fi

  log "Installing build dependencies via scripts/bootstrap_deps.sh"
  bash "${helper}"
}

listener_pids_on_port() {
  local port="$1"
  if have ss; then
    ss -ltnp "sport = :${port}" 2>/dev/null | grep -o "pid=[0-9]\+" | cut -d= -f2 | awk '!seen[$0]++'
    return 0
  fi
  if have lsof; then
    lsof -tiTCP:"${port}" -sTCP:LISTEN 2>/dev/null | awk '!seen[$0]++'
    return 0
  fi
}

detect_build_jobs() {
  if [[ -n "${BUILD_JOBS}" ]]; then
    echo "${BUILD_JOBS}"
    return
  fi

  if [[ -r /proc/meminfo ]]; then
    local mem_kb
    mem_kb="$(awk '/MemTotal:/ {print $2}' /proc/meminfo)"
    if [[ -n "${mem_kb}" ]] && (( mem_kb <= 2097152 )); then
      echo "1"
      return
    fi
  fi

  if have nproc; then
    nproc
    return
  fi
  if have sysctl; then
    sysctl -n hw.ncpu 2>/dev/null || echo "1"
    return
  fi
  echo "1"
}

clamp_percent() {
  local pct="$1"
  if [[ -z "${pct}" ]]; then
    echo "70"
    return
  fi
  if (( pct < 30 )); then
    echo "30"
    return
  fi
  if (( pct > 90 )); then
    echo "90"
    return
  fi
  echo "${pct}"
}

auto_tune_sync_profile_if_requested() {
  if [[ "${SYNC_TURBO_MODE}" != "1" && "${SYNC_TURBO_MODE}" != "extreme" ]]; then
    return 0
  fi

  local cpu_cores
  cpu_cores="$(detect_build_jobs)"
  if [[ -z "${cpu_cores}" ]] || (( cpu_cores < 1 )); then
    cpu_cores=1
  fi
  local target_pct
  if [[ "${SYNC_TURBO_MODE}" == "extreme" ]]; then
    target_pct=100
  else
    target_pct="$(clamp_percent "${SYNC_TARGET_UTIL_PCT}")"
  fi

  if [[ -z "${BUILD_JOBS}" ]]; then
    BUILD_JOBS="$(( (cpu_cores * target_pct) / 100 ))"
    if (( BUILD_JOBS < 1 )); then BUILD_JOBS=1; fi
    if (( BUILD_JOBS > cpu_cores )); then BUILD_JOBS="${cpu_cores}"; fi
  fi

  if [[ "${OUTBOUND_TARGET}" == "8" ]]; then
    local tuned_outbound="$(( BUILD_JOBS * 2 ))"
    local outbound_cap=32
    if [[ "${SYNC_TURBO_MODE}" == "extreme" ]]; then
      outbound_cap=96
    fi
    if (( tuned_outbound < 8 )); then tuned_outbound=8; fi
    if (( tuned_outbound > outbound_cap )); then tuned_outbound=outbound_cap; fi
    OUTBOUND_TARGET="${tuned_outbound}"
  fi

  if [[ "${FAST_SYNC_PRELOAD_CACHE}" == "0" ]]; then
    FAST_SYNC_PRELOAD_CACHE="1"
  fi

  local mem_kb=0
  if [[ -r /proc/meminfo ]]; then
    mem_kb="$(awk '/MemTotal:/ {print $2}' /proc/meminfo)"
  fi
  if [[ -z "${mem_kb}" || "${mem_kb}" == "0" ]]; then
    mem_kb=$((8 * 1024 * 1024))
  fi
  local mem_mb=$((mem_kb / 1024))
  local write_buffer_mb=$((mem_mb / 24))
  if (( write_buffer_mb < 128 )); then write_buffer_mb=128; fi
  if (( write_buffer_mb > 1024 )); then write_buffer_mb=1024; fi
  local max_write_buffers=$((cpu_cores / 2))
  if (( max_write_buffers < 4 )); then max_write_buffers=4; fi
  if (( max_write_buffers > 16 )); then max_write_buffers=16; fi
  local background_jobs="$cpu_cores"
  if (( background_jobs < 8 )); then background_jobs=8; fi
  if (( background_jobs > 64 )); then background_jobs=64; fi
  local target_file_mb=$((write_buffer_mb / 2))
  if (( target_file_mb < 64 )); then target_file_mb=64; fi
  if (( target_file_mb > 512 )); then target_file_mb=512; fi
  local import_batch_size=$((cpu_cores * 2048))
  if (( import_batch_size < 4096 )); then import_batch_size=4096; fi
  if (( import_batch_size > 65536 )); then import_batch_size=65536; fi

  export FINALIS_INGEST_MAX_BACKGROUND_JOBS="${background_jobs}"
  export FINALIS_INGEST_BYTES_PER_SYNC="1048576"
  export FINALIS_INGEST_WRITE_BUFFER_MB="${write_buffer_mb}"
  export FINALIS_INGEST_MAX_WRITE_BUFFERS="${max_write_buffers}"
  export FINALIS_INGEST_MIN_WRITE_BUFFERS_TO_MERGE="2"
  export FINALIS_INGEST_L0_COMPACTION_TRIGGER="8"
  export FINALIS_INGEST_TARGET_FILE_SIZE_MB="${target_file_mb}"
  export FINALIS_SNAPSHOT_IMPORT_BATCH_SIZE="${import_batch_size}"

  log "sync_telemetry cpu_cores=${cpu_cores} target_util_pct=${target_pct} chosen_build_jobs=${BUILD_JOBS} outbound_target=${OUTBOUND_TARGET}"
  log "sync_telemetry mem_mb=${mem_mb} ingest_bg_jobs=${FINALIS_INGEST_MAX_BACKGROUND_JOBS} ingest_write_buffer_mb=${FINALIS_INGEST_WRITE_BUFFER_MB} ingest_max_write_buffers=${FINALIS_INGEST_MAX_WRITE_BUFFERS} import_batch_size=${FINALIS_SNAPSHOT_IMPORT_BATCH_SIZE}"
  log "SYNC_TURBO_MODE=${SYNC_TURBO_MODE} active (target=${target_pct}%): BUILD_JOBS=${BUILD_JOBS}, OUTBOUND_TARGET=${OUTBOUND_TARGET}, FAST_SYNC_PRELOAD_CACHE=${FAST_SYNC_PRELOAD_CACHE}"
}

clear_build_dir() {
  local dir="$1"
  rm -rf "${dir}/CMakeCache.txt" "${dir}/CMakeFiles"
}

configure_cmake() {
  local args=("$@")
  local output
  if output="$(cmake "${args[@]}" 2>&1)"; then
    printf '%s\n' "${output}"
    return 0
  fi
  printf '%s\n' "${output}" >&2

  if [[ "${CLEAN_ON_GENERATOR_MISMATCH}" == "1" ]] && grep -q "Does not match the generator used previously" <<<"${output}"; then
    log "Detected CMake generator mismatch in ${BUILD_DIR}. Cleaning cache and retrying..."
    clear_build_dir "${BUILD_DIR}"
    cmake "${args[@]}"
    return $?
  fi
  return 1
}

need_sudo() {
  if [[ "${EUID}" -ne 0 ]]; then
    if have sudo; then
      echo "sudo"
    else
      log "Need root privileges but 'sudo' is not installed."
      exit 1
    fi
  else
    echo ""
  fi
}

systemd_available() {
  have systemctl && [[ -d /run/systemd/system ]]
}

# Public IPv4 of this host as the internet sees it (behind 1:1 NAT the interfaces only show a private
# address); empty if it cannot be learned or is not a public address.
detect_public_ipv4() {
  have curl || return 0
  local ip svc
  for svc in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
    ip="$(curl -fsS -4 --max-time 5 "${svc}" 2>/dev/null | tr -d '[:space:]')" || continue
    [[ "${ip}" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || continue
    local a=${BASH_REMATCH[1]} b=${BASH_REMATCH[2]}
    (( a == 10 || a == 127 || a == 0 || a >= 224 )) && continue
    (( a == 172 && b >= 16 && b <= 31 )) && continue
    (( a == 192 && b == 168 )) && continue
    (( a == 169 && b == 254 )) && continue
    (( a == 100 && b >= 64 && b <= 127 )) && continue
    echo "${ip}"
    return 0
  done
}

resolve_public_lightserver_url() {
  if [[ "${PUBLIC_LIGHTSERVER}" == "0" || "${WITH_LIGHTSERVER}" != "1" ]]; then
    PUBLIC_LIGHTSERVER_URL=""
    return 0
  fi
  if [[ "${PUBLIC_HTTPS}" == "1" ]]; then
    [[ -n "${HTTPS_HOST}" ]] || HTTPS_HOST="$(detect_public_ipv4)"
    if [[ -z "${HTTPS_HOST}" ]]; then
      log "PUBLIC_HTTPS=1 but no public IPv4 found: set HTTPS_HOST. Continuing without HTTPS."
      PUBLIC_HTTPS=0
    elif [[ -z "${PUBLIC_LIGHTSERVER_URL}" ]]; then
      if [[ "${HTTPS_HOST}" == *:* ]]; then
        PUBLIC_LIGHTSERVER_URL="https://[${HTTPS_HOST}]/rpc"
      else
        PUBLIC_LIGHTSERVER_URL="https://${HTTPS_HOST}/rpc"
      fi
    fi
  fi
  if [[ -n "${PUBLIC_LIGHTSERVER_URL}" ]]; then
    log "Public lightserver URL: ${PUBLIC_LIGHTSERVER_URL} (announced once reachable)."
    return 0
  fi
  # Behind a proxy the public name is the operator's (PUBLIC_LIGHTSERVER_URL=https://...); a loopback
  # listener is not reachable from outside.
  if [[ "${BEHIND_PROXY}" == "1" || "${LIGHTSERVER_BIND}" == 127.* || "${LIGHTSERVER_BIND}" == "localhost" ]]; then
    log "Not announcing the lightserver (local-only; set PUBLIC_LIGHTSERVER_URL to announce a public name)."
    return 0
  fi
  local ip
  ip="$(detect_public_ipv4)"
  if [[ -z "${ip}" ]]; then
    log "Not announcing the lightserver (no public IPv4 found; set PUBLIC_LIGHTSERVER_URL to announce one)."
    return 0
  fi
  PUBLIC_LIGHTSERVER_URL="http://${ip}:${LIGHTSERVER_PORT}/rpc"
  log "Public lightserver URL: ${PUBLIC_LIGHTSERVER_URL} (announced once the node sees it reach its own lightserver)."
}

setup_public_https() {
  [[ "${PUBLIC_HTTPS}" == "1" ]] || return 0
  local s; s="$(need_sudo)"
  local explorer_port=""
  if [[ "${WITH_EXPLORER}" == "1" && "${HTTPS_EXPLORER}" == "1" ]]; then explorer_port="${EXPLORER_PORT}"; fi
  log "Setting up public HTTPS for ${HTTPS_HOST} (nginx + Let's Encrypt)..."
  if ! ${s} env HTTPS_HOST="${HTTPS_HOST}" LIGHTSERVER_PORT="${LIGHTSERVER_PORT}" EXPLORER_PORT="${explorer_port}" \
      ACME_EMAIL="${ACME_EMAIL}" ACME_STAGING="${ACME_STAGING}" bash "${ROOT_DIR}/scripts/setup_https.sh"; then
    log "WARNING: HTTPS setup failed; the node runs, but ${PUBLIC_LIGHTSERVER_URL} is not announced until it works (re-run start.sh)."
  fi
}

open_firewall_ports() {
  local mode="$1"
  if [[ "${OPEN_FIREWALL_PORTS}" != "1" ]]; then
    log "Skipping firewall changes (OPEN_FIREWALL_PORTS=0)."
    return 0
  fi
  local -a ports=()
  if [[ "${mode}" == "bootstrap" ]]; then
    ports+=("${P2P_PORT}")
    if [[ "${BEHIND_PROXY}" == "1" ]]; then
      ports+=(80 443)
    else
      ports+=("${LIGHTSERVER_PORT}")
    fi
  elif [[ "${PUBLIC_HTTPS}" == "1" ]]; then
    ports+=(80 443)
  elif [[ -n "${PUBLIC_LIGHTSERVER_URL}" && "${BEHIND_PROXY}" != "1" ]]; then
    # A joiner serving the public: only its lightserver port.
    ports+=("${LIGHTSERVER_PORT}")
  else
    log "Skipping firewall changes for joiner mode."
    return 0
  fi

  local s; s="$(need_sudo)"
  local port
  if have ufw; then
    log "Opening firewall ports with ufw: ${ports[*]} (tcp)."
    for port in "${ports[@]}"; do ${s} ufw allow "${port}/tcp" >/dev/null || true; done
    return 0
  fi
  if have firewall-cmd; then
    log "Opening firewall ports with firewalld: ${ports[*]} (tcp)."
    for port in "${ports[@]}"; do ${s} firewall-cmd --permanent --add-port="${port}/tcp" >/dev/null || true; done
    ${s} firewall-cmd --reload >/dev/null || true
    return 0
  fi

  log "No managed firewall command found (ufw/firewalld). Skipping firewall changes."
}

install_apt() {
  local -a missing=()
  local pkg
  for pkg in "${APT_BUILD_PACKAGES[@]}"; do
    if ! dpkg-query -W -f='${Status}\n' "${pkg}" 2>/dev/null | grep -q "install ok installed"; then
      missing+=("${pkg}")
    fi
  done

  if (( ${#missing[@]} == 0 )); then
    log "APT build/runtime packages already installed."
    return 0
  fi

  local s; s="$(need_sudo)"
  log "Installing missing APT packages: ${missing[*]}"
  ${s} apt update
  ${s} apt install -y "${missing[@]}"
}

install_dnf() {
  local s; s="$(need_sudo)"
  ${s} dnf install -y \
    gcc-c++ make cmake git pkgconf-pkg-config ninja-build \
    openssl-devel json-devel libsodium-devel rocksdb-devel python3
}

install_pacman() {
  local s; s="$(need_sudo)"
  ${s} pacman -Sy --noconfirm \
    base-devel cmake git pkgconf ninja \
    openssl nlohmann-json libsodium rocksdb python
}

install_brew() {
  if ! have brew; then
    log "Homebrew not found. Install Homebrew first: https://brew.sh"
    exit 1
  fi
  brew install cmake pkg-config ninja openssl nlohmann-json libsodium rocksdb
}

install_deps() {
  if [[ "${INSTALL_DEPS}" != "1" ]]; then
    log "Skipping dependency installation (INSTALL_DEPS=0)."
    return 0
  fi

  local os
  os="$(uname -s)"
  case "$os" in
    Linux)
      if have apt-get; then
        install_apt
      elif have dnf; then
        run_bootstrap_deps_helper || true
        install_dnf
      elif have pacman; then
        run_bootstrap_deps_helper || true
        install_pacman
      else
        log "Unsupported Linux package manager. Install manually:"
        log "  C++20 compiler, cmake>=3.22, git, pkg-config, OpenSSL dev, nlohmann-json, libsodium dev, RocksDB dev (required)"
        exit 1
      fi
      ;;
    Darwin)
      install_brew
      ;;
    *)
      log "Unsupported OS: $os"
      exit 1
      ;;
  esac
}

configure_and_build() {
  cd "${ROOT_DIR}"
  local args=(-S . -B "${BUILD_DIR}" -DCMAKE_BUILD_TYPE="${BUILD_TYPE}")
  local jobs
  jobs="$(detect_build_jobs)"
  if [[ -n "${GENERATOR}" ]]; then
    args+=(-G "${GENERATOR}")
  elif have ninja; then
    args+=(-G Ninja)
  fi
  log "Configure command: cmake ${args[*]}"
  configure_cmake "${args[@]}"

  local -a targets=(finalis-node finalis-lightserver finalis-explorer finalis-cli finalis-nodetest finalis-updater)
  if [[ "${RUN_TESTS}" == "1" ]]; then
    targets+=(finalis-tests)
  fi
  log "Build command: cmake --build ${BUILD_DIR} -j${jobs} --target ${targets[*]}"
  if ! cmake --build "${BUILD_DIR}" -j"${jobs}" --target "${targets[@]}"; then
    log "Build failed."
    log "Hint: if this is an OOM failure (cc1plus killed), retry with BUILD_JOBS=1"
    exit 1
  fi

  if [[ "${RUN_TESTS}" == "1" ]]; then
    ctest --test-dir "${BUILD_DIR}" --output-on-failure -R '^finalis-tests$'
  fi
}

read_seed_list() {
  local seeds_file="${SEEDS_FILE}"
  if [[ ! -f "${seeds_file}" ]]; then
    return 0
  fi
  python3 - "${seeds_file}" <<'PY'
import json, sys
p = sys.argv[1]
try:
    data = json.load(open(p, "r", encoding="utf-8"))
    for seed in data.get("seeds_p2p", []):
        if isinstance(seed, str):
            seed = seed.strip()
            if seed:
                print(seed)
except Exception:
    pass
PY
}

set_single_seed_endpoint() {
  local endpoint="$1"
  local seeds_file="${SEEDS_FILE}"
  if [[ -z "${endpoint}" ]]; then
    log "TRUSTED_BOOTSTRAP_PEER is empty; cannot rewrite SEEDS.json"
    return 1
  fi
  if [[ ! -f "${seeds_file}" ]]; then
    log "SEEDS.json not found at ${seeds_file}; cannot pin bootstrap peer"
    return 1
  fi

  python3 - "${seeds_file}" "${endpoint}" <<'PY'
import json
import sys

path = sys.argv[1]
endpoint = sys.argv[2]
with open(path, "r", encoding="utf-8") as f:
    data = json.load(f)
data["seeds_p2p"] = [endpoint]
with open(path, "w", encoding="utf-8") as f:
    json.dump(data, f, indent=2)
    f.write("\n")
PY
  log "Pinned ${SEEDS_FILE} to trusted bootstrap peer: ${endpoint}"
}

recover_peer_discovery_state_if_requested() {
  if [[ "${RECOVER_PEER_DISCOVERY}" != "1" ]]; then
    return 0
  fi

  log "RECOVER_PEER_DISCOVERY=1: stopping finalis services, clearing peer cache, and restarting"
  local s; s="$(need_sudo)"

  if systemd_available; then
    ${s} systemctl stop "${SERVICE_NAME}" "${SERVICE_NAME}-explorer" 2>/dev/null || true
  fi

  rm -f "${DB_DIR}/addrman.dat" "${DB_DIR}/peers.dat"
  log "Cleared peer discovery cache: ${DB_DIR}/addrman.dat and ${DB_DIR}/peers.dat"

  if [[ -n "${TRUSTED_BOOTSTRAP_PEER}" ]]; then
    set_single_seed_endpoint "${TRUSTED_BOOTSTRAP_PEER}"
  else
    log "TRUSTED_BOOTSTRAP_PEER not set; leaving ${SEEDS_FILE} unchanged"
  fi

  if systemd_available; then
    ${s} systemctl start "${SERVICE_NAME}"
    log "Restarted ${SERVICE_NAME}.service"
    if [[ "${FOLLOW_RECOVERY_LOGS}" == "1" ]]; then
      log "Following ${SERVICE_NAME} logs (Ctrl+C to stop)..."
      ${s} journalctl -u "${SERVICE_NAME}" -f
      exit 0
    fi
  else
    log "systemd not available; continuing with regular start flow"
  fi
}

seed_count() {
  local -a seeds=()
  if [[ "${USE_SEEDS_JSON}" == "1" ]]; then
    mapfile -t seeds < <(read_seed_list || true)
  fi
  echo "${#seeds[@]}"
}

seed_csv() {
  local -a seeds=()
  if [[ "${USE_SEEDS_JSON}" == "1" ]]; then
    mapfile -t seeds < <(read_seed_list || true)
  fi
  if (( ${#seeds[@]} == 0 )); then
    return 0
  fi
  local IFS=,
  printf '%s' "${seeds[*]}"
}

seed_args() {
  local -a seeds=()
  if [[ "${USE_SEEDS_JSON}" == "1" ]]; then
    mapfile -t seeds < <(read_seed_list || true)
  fi
  if (( ${#seeds[@]} == 0 )); then
    return 0
  fi
  local seed
  for seed in "${seeds[@]}"; do
    printf '%q %q ' "--peers" "${seed}"
  done
}

requested_mode() {
  case "${NODE_ROLE}" in
    auto|"")
      echo "auto"
      ;;
    bootstrap)
      echo "bootstrap"
      ;;
    joiner|follower)
      echo "joiner"
      ;;
    *)
      log "Unsupported NODE_ROLE=${NODE_ROLE}. Use auto, bootstrap, or joiner."
      exit 1
      ;;
  esac
}

detect_mode() {
  local requested
  requested="$(requested_mode)"
  if [[ "${requested}" != "auto" ]]; then
    echo "${requested}"
    return
  fi

  if [[ "${USE_SEEDS_JSON}" == "1" ]] && [[ "$(seed_count)" -gt 0 ]]; then
    echo "joiner"
  else
    echo "bootstrap"
  fi
}

resolve_genesis_source() {
  # Mainnet and testnet both use the genesis compiled into the binary; the node pins its hash.
  echo ""
}

sha256_file() {
  local path="$1"
  if have sha256sum; then
    sha256sum "${path}" | awk '{print $1}'
  elif have shasum; then
    shasum -a 256 "${path}" | awk '{print $1}'
  elif have openssl; then
    openssl dgst -sha256 "${path}" | awk '{print $NF}'
  else
    echo "sha256-unavailable"
  fi
}

enforce_genesis_safety_lock() {
  case "${FINALIS_NETWORK}" in
    mainnet|testnet)
      if [[ "${ALLOW_UNSAFE_GENESIS_OVERRIDE}" != "0" || -n "${GENESIS_PATH}" ]]; then
        log "GENESIS LOCK: ALLOW_UNSAFE_GENESIS_OVERRIDE/GENESIS_PATH are forbidden; ${FINALIS_NETWORK} uses the embedded, hash-pinned genesis."
        exit 1
      fi
      if grep -Eq -- '(^|[[:space:]])--(allow-unsafe-genesis-override|genesis)([[:space:]=]|$)' <<<"${NODE_EXTRA_ARGS}"; then
        log "GENESIS LOCK: NODE_EXTRA_ARGS may not carry --genesis or --allow-unsafe-genesis-override."
        exit 1
      fi
      ;;
    *)
      log "Unsupported FINALIS_NETWORK=${FINALIS_NETWORK}. Use mainnet or testnet."
      exit 1
      ;;
  esac
}

reset_chain_data_if_requested() {
  if [[ "${RESET_CHAIN_DATA}" != "1" ]]; then
    return 0
  fi

  local -a pids=()
  mapfile -t pids < <(listener_pids_on_port "${P2P_PORT}" || true)
  if (( ${#pids[@]} > 0 )); then
    local pid
    for pid in "${pids[@]}"; do
      local comm
      comm="$(ps -p "${pid}" -o comm= 2>/dev/null | tr -d '[:space:]')"
      if [[ "${comm}" != "finalis-node" ]]; then
        log "Port ${P2P_PORT} is already in use by pid=${pid} (${comm:-unknown})."
        log "Stop that process manually, then retry."
        exit 1
      fi
      log "Stopping existing finalis-node pid=${pid} on port ${P2P_PORT}."
      kill "${pid}" 2>/dev/null || true
    done

    sleep 1
    local -a stubborn_pids=()
    mapfile -t stubborn_pids < <(listener_pids_on_port "${P2P_PORT}" || true)
    if (( ${#stubborn_pids[@]} > 0 )); then
      for pid in "${stubborn_pids[@]}"; do
        local comm
        comm="$(ps -p "${pid}" -o comm= 2>/dev/null | tr -d '[:space:]')"
        if [[ "${comm}" == "finalis-node" ]]; then
          log "Force stopping finalis-node pid=${pid} on port ${P2P_PORT}."
          kill -9 "${pid}" 2>/dev/null || true
        fi
      done
      sleep 1
    fi

    if listener_pids_on_port "${P2P_PORT}" | grep -q .; then
      log "Port ${P2P_PORT} is still busy after cleanup."
      log "Run: ss -ltnp | rg ${P2P_PORT}"
      exit 1
    fi
  fi

  local data_root
  data_root="$(dirname "${DB_DIR}")"
  if [[ -z "${data_root}" || "${data_root}" == "/" ]]; then
    log "RESET_CHAIN_DATA=1 refused: unsafe data root '${data_root}'"
    exit 1
  fi

  log "RESET_CHAIN_DATA=1: resetting ${data_root} (keeping validator.json files if present)."
  mkdir -p "${data_root}"

  local tmp_keep_root="/tmp/finalis.keep-keys.$$"
  rm -rf "${tmp_keep_root}"
  mkdir -p "${tmp_keep_root}"

  local canonical_src_key
  canonical_src_key="$(canonical_validator_key_path "${DB_DIR}")"
  if [[ -f "${canonical_src_key}" ]]; then
    mkdir -p "${tmp_keep_root}/keystore"
    cp -f "${canonical_src_key}" "${tmp_keep_root}/keystore/validator.json"
    log "Preserved canonical validator key ${canonical_src_key}"
  else
    log "Canonical validator key not found at ${canonical_src_key}; reset will continue without key preservation."
  fi

  find "${data_root}" -mindepth 1 -maxdepth 1 -exec rm -rf {} +

  if [[ -f "${tmp_keep_root}/keystore/validator.json" ]]; then
    mkdir -p "${DB_DIR}/keystore"
    cp -f "${tmp_keep_root}/keystore/validator.json" "${DB_DIR}/keystore/validator.json"
    chmod 600 "${DB_DIR}/keystore/validator.json" || true
    log "Restored canonical validator key to ${DB_DIR}/keystore/validator.json"
    log_validator_key_identity "${DB_DIR}" || true
  fi

  rm -rf "${tmp_keep_root}"
  mkdir -p "${DB_DIR}/keystore"
  chmod 700 "${DB_DIR}/keystore" || true
}

auto_fast_sync_if_requested() {
  if [[ "${AUTO_FAST_SYNC}" != "1" ]]; then
    log "Skipping automatic fast sync (AUTO_FAST_SYNC=0)."
    return 0
  fi

  local cli_bin="${ROOT_DIR}/${BUILD_DIR}/finalis-cli"
  if [[ ! -x "${cli_bin}" ]]; then
    log "Automatic fast sync skipped: finalis-cli not found at ${cli_bin}"
    return 0
  fi
  if [[ ! -f "${SNAPSHOT_FILE}" ]]; then
    log "Automatic fast sync skipped: snapshot file not found at ${SNAPSHOT_FILE}"
    return 0
  fi

  if [[ "${FAST_SYNC_PRELOAD_CACHE}" == "1" ]]; then
    if have dd; then
      local snapshot_size_bytes=0
      if [[ -f "${SNAPSHOT_FILE}" ]]; then
        snapshot_size_bytes="$(wc -c < "${SNAPSHOT_FILE}" 2>/dev/null || echo 0)"
      fi
      local preload_start preload_end preload_ms
      preload_start="$(date +%s%3N 2>/dev/null || true)"
      log "Preloading snapshot into page cache: ${SNAPSHOT_FILE}"
      dd if="${SNAPSHOT_FILE}" of=/dev/null bs=8M iflag=fullblock status=none || true
      preload_end="$(date +%s%3N 2>/dev/null || true)"
      preload_ms=0
      if [[ -n "${preload_start}" && -n "${preload_end}" && "${preload_start}" =~ ^[0-9]+$ && "${preload_end}" =~ ^[0-9]+$ ]]; then
        preload_ms="$((preload_end - preload_start))"
      fi
      log "sync_telemetry snapshot_path=${SNAPSHOT_FILE} snapshot_size_bytes=${snapshot_size_bytes} preload_ms=${preload_ms}"
    fi
  fi

  local has_chain_state=0
  if [[ -d "${DB_DIR}" ]]; then
    local entry name
    while IFS= read -r entry; do
      name="$(basename "${entry}" | tr '[:upper:]' '[:lower:]')"
      if [[ "${name}" == "keystore" || "${name}" == "logs" ]]; then
        continue
      fi
      has_chain_state=1
      break
    done < <(find "${DB_DIR}" -mindepth 1 -maxdepth 1 2>/dev/null || true)
  fi

  preserve_validator_keys_for_destructive_sync() {
    local source_root="$1"
    local dest_root="$2"
    local tmp_keep_root="$3"
    local canonical_source_key canonical_dest_key
    canonical_source_key="$(canonical_validator_key_path "${source_root}")"
    canonical_dest_key="$(canonical_validator_key_path "${dest_root}")"
    local -a discovered_keys=()
    mapfile -t discovered_keys < <(find "${source_root}" -type f -name "validator.json" 2>/dev/null || true)
    if (( ${#discovered_keys[@]} > 1 )); then
      local key
      for key in "${discovered_keys[@]}"; do
        if [[ "${key}" != "${canonical_source_key}" ]]; then
          log "Refusing destructive fast_sync: ambiguous validator keys found under ${source_root}"
          printf '%s\n' "${discovered_keys[@]}"
          exit 1
        fi
      done
    fi
    if [[ ! -f "${canonical_source_key}" ]]; then
      if (( ${#discovered_keys[@]} == 1 )); then
        log "Refusing destructive fast_sync: canonical validator key missing at ${canonical_source_key}; found ${discovered_keys[0]}"
        exit 1
      fi
      return 0
    fi

    rm -rf "${tmp_keep_root}"
    mkdir -p "${tmp_keep_root}/keystore"
    cp -f "${canonical_source_key}" "${tmp_keep_root}/keystore/validator.json"
    mkdir -p "$(dirname "${canonical_dest_key}")"
    cp -f "${tmp_keep_root}/keystore/validator.json" "${canonical_dest_key}"
    chmod 600 "${canonical_dest_key}" || true
    rm -rf "${tmp_keep_root}"
    mkdir -p "${dest_root}/keystore"
    chmod 700 "${dest_root}/keystore" || true
    log "Preserved and restored canonical validator key for destructive fast_sync."
    log_validator_key_identity "${dest_root}" || true
  }

  if (( has_chain_state == 1 )) && [[ "${AUTO_FAST_SYNC_FORCE_OVERWRITE}" != "1" ]] && [[ "${SYNC_TURBO_MODE}" == "extreme" ]]; then
    local backup_path="${DB_DIR}.pre_fast_sync.$(date +%s)"
    local tmp_keep_root="/tmp/finalis.fastsync.keep-keys.$$"
    log "SYNC_TURBO_MODE=extreme: existing chain state detected, auto-enabling destructive fast_sync."
    log "Creating safety backup: ${backup_path}"
    rm -rf "${backup_path}"
    mv "${DB_DIR}" "${backup_path}"
    mkdir -p "${DB_DIR}"
    preserve_validator_keys_for_destructive_sync "${backup_path}" "${DB_DIR}" "${tmp_keep_root}"
    has_chain_state=0
  fi

  if (( has_chain_state == 1 )) && [[ "${AUTO_FAST_SYNC_FORCE_OVERWRITE}" != "1" ]]; then
    log "Automatic fast sync skipped: existing chain state detected in ${DB_DIR}."
    log "Set AUTO_FAST_SYNC_FORCE_OVERWRITE=1 (or RESET_CHAIN_DATA=1) to allow destructive re-import."
    return 0
  fi

  if (( has_chain_state == 1 )); then
    log "AUTO_FAST_SYNC_FORCE_OVERWRITE=1: applying destructive fast_sync over existing chain state in ${DB_DIR}"
    "${cli_bin}" fast_sync --db "${DB_DIR}" --snapshot "${SNAPSHOT_FILE}" --force
  else
    log "AUTO_FAST_SYNC=1 and no existing chain state detected; running fast_sync"
    "${cli_bin}" fast_sync --db "${DB_DIR}" --snapshot "${SNAPSHOT_FILE}"
  fi
}

build_node_command() {
  local node_bin="${ROOT_DIR}/${BUILD_DIR}/finalis-node"
  local genesis_path="$1"
  local mode="$2"
  local -a args=(
    "${node_bin}"
  )
  if [[ "${FINALIS_NETWORK}" == "testnet" ]]; then
    args+=("--testnet")
  fi
  args+=(
    "--db" "${DB_DIR}"
    "--port" "${P2P_PORT}"
    "--handshake-timeout-ms" "${HANDSHAKE_TIMEOUT_MS}"
    "--frame-timeout-ms" "${FRAME_TIMEOUT_MS}"
    "--idle-timeout-ms" "${IDLE_TIMEOUT_MS}"
  )
  if [[ -n "${genesis_path}" ]]; then
    args+=("--genesis" "${genesis_path}")
  fi

  if [[ "${NO_REINDEX_ON_START}" == "1" ]]; then
    args+=("--no-reindex")
  fi

  if [[ "${PUBLIC_NODE}" == "1" ]]; then
    args+=("--public")
  fi
  if [[ -n "${EXTERNAL_ENDPOINT}" ]]; then
    args+=("--external-endpoint" "${EXTERNAL_ENDPOINT}")
  fi

  if [[ "${WITH_LIGHTSERVER}" == "1" ]]; then
    args+=(
      "--with-lightserver"
      "--lightserver-bind" "${LIGHTSERVER_BIND}"
      "--lightserver-port" "${LIGHTSERVER_PORT}"
    )
    if [[ "${BEHIND_PROXY}" == "1" ]]; then
      args+=("--lightserver-trusted-proxy" "${TRUSTED_PROXY}" "--lightserver-client-ip-header" "${CLIENT_IP_HEADER}")
    fi
    if [[ -n "${PUBLIC_LIGHTSERVER_URL}" ]]; then
      args+=("--public-lightserver-url" "${PUBLIC_LIGHTSERVER_URL}")
      if [[ "${ANNOUNCE_AS_VALIDATOR}" == "1" ]]; then
        args+=("--announce-endpoint-as-validator")
      fi
    fi
  fi

  if [[ "${mode}" == "bootstrap" ]]; then
    args+=(
      "--listen"
      "--bind" "0.0.0.0"
      "--outbound-target" "${OUTBOUND_TARGET}"
    )
  else
    local peers
    peers="$(seed_csv)"
    if [[ -z "${peers}" ]]; then
      log "Joiner mode requires one or more peers in ${SEEDS_FILE}."
      exit 1
    fi
    args+=(
      "--outbound-target" "${OUTBOUND_TARGET}"
    )
    # Use one --peers flag per canonical endpoint to avoid persisting a single
    # comma-joined legacy peer string into peers.dat.
    while IFS= read -r seed; do
      [[ -n "${seed}" ]] || continue
      args+=("--peers" "${seed}")
    done < <(read_seed_list || true)
  fi

  if [[ -n "${NODE_EXTRA_ARGS}" ]]; then
    # shellcheck disable=SC2206
    local extra=( ${NODE_EXTRA_ARGS} )
    args+=("${extra[@]}")
  fi

  printf '%q ' "${args[@]}"
}

build_explorer_command() {
  local explorer_bin="${ROOT_DIR}/${BUILD_DIR}/finalis-explorer"
  local -a args=(
    "${explorer_bin}"
    "--bind" "${EXPLORER_BIND}"
    "--port" "${EXPLORER_PORT}"
    "--rpc-url" "${EXPLORER_RPC_URL}"
  )
  if [[ "${BEHIND_PROXY}" == "1" ]]; then
    args+=("--trusted-proxy" "${TRUSTED_PROXY}" "--client-ip-header" "${CLIENT_IP_HEADER}")
  fi
  printf '%q ' "${args[@]}"
}

display_host() {
  local bind="$1"
  if [[ "${bind}" == "0.0.0.0" || "${bind}" == "::" ]]; then
    echo "127.0.0.1"
    return
  fi
  echo "${bind}"
}

print_runtime_urls() {
  local lightserver_host explorer_host
  lightserver_host="$(display_host "${LIGHTSERVER_BIND}")"
  explorer_host="$(display_host "${EXPLORER_BIND}")"
  if [[ "${WITH_LIGHTSERVER}" == "1" ]]; then
    log "Lightserver URL: http://${lightserver_host}:${LIGHTSERVER_PORT}/rpc"
  fi
  if [[ "${WITH_EXPLORER}" == "1" ]]; then
    log "Explorer URL: http://${explorer_host}:${EXPLORER_PORT}"
  fi
}

print_summary() {
  local mode="$1"
  local genesis_path="$2"
  local command_line="$3"
  local genesis_sha
  if [[ -z "${genesis_path}" ]]; then
    genesis_sha="embedded (binary-pinned)"
  else
    genesis_sha="$(sha256_file "${genesis_path}")"
  fi
  local peers
  peers="$(seed_csv)"

  log "Detected mode=${mode}"
  log "Network=${FINALIS_NETWORK}"
  log "Seed count=$(seed_count)"
  log "DB_DIR=${DB_DIR}"
  log "Genesis=${genesis_path:-<embedded>}"
  log "Genesis sha256=${genesis_sha}"
  log "All nodes must use this exact genesis artifact or VERSION handshake will be rejected."
  if [[ "${mode}" == "bootstrap" ]]; then
    log "Peers=<none; SEEDS.json is empty>"
  else
    log "Peers=${peers}"
  fi
  log "Command:"
  printf '%s\n' "${command_line}"
  if [[ "${mode}" == "bootstrap" ]]; then
    log "Bootstrap verification:"
    log "  ss -ltnp | rg ${P2P_PORT}"
    log "  nc -vz <this-public-ip> ${P2P_PORT}"
  else
    log "Joiner verification:"
    log "  rg 'peer-connected|recv VERSION|recv VERACK|buffered-sync-applied' (per-message lines need FINALIS_LOG_TRACE=1)"
  fi
  log "If logs show 'genesis-fingerprint-mismatch', stop the node and reset ${DB_DIR} before retrying."
}

run_node() {
  local command_line="$1"
  if [[ "${WITH_LIGHTSERVER}" == "1" ]]; then
    log "Starting node with lightserver on ${LIGHTSERVER_BIND}:${LIGHTSERVER_PORT}$([[ "${BEHIND_PROXY}" == "1" ]] && echo " (behind proxy ${TRUSTED_PROXY})")"
  fi
  log "Starting finalis-node..."
  # Intentional direct exec: this script is the one command operators run.
  eval "exec ${command_line}"
}

install_and_restart_service() {
  local command_line="$1"
  if [[ "${SETUP_NODE_SERVICE}" != "1" ]]; then
    return 1
  fi
  if ! systemd_available; then
    return 1
  fi

  local service_path="/etc/systemd/system/${SERVICE_NAME}.service"
  local s; s="$(need_sudo)"

  # systemd expands %specifiers in ExecStart; escape literal '%'.
  local unit_exec="${command_line//%/%%}"

  # Exported shell variables (SYNC_TURBO_MODE tuning) are not inherited by the
  # service; pass them through explicitly.
  local env_block="" var
  for var in FINALIS_INGEST_MAX_BACKGROUND_JOBS FINALIS_INGEST_BYTES_PER_SYNC FINALIS_INGEST_WRITE_BUFFER_MB \
             FINALIS_INGEST_MAX_WRITE_BUFFERS FINALIS_INGEST_MIN_WRITE_BUFFERS_TO_MERGE \
             FINALIS_INGEST_L0_COMPACTION_TRIGGER FINALIS_INGEST_TARGET_FILE_SIZE_MB \
             FINALIS_SNAPSHOT_IMPORT_BATCH_SIZE; do
    if [[ -n "${!var:-}" ]]; then
      env_block+="Environment=${var}=${!var}"$'\n'
    fi
  done

  local memory_high_line=""
  if [[ -n "${SERVICE_MEMORY_HIGH}" ]]; then
    memory_high_line="MemoryHigh=${SERVICE_MEMORY_HIGH}"
  fi

  # ReadWritePaths= requires the path to exist at unit start.
  mkdir -p "${DB_DIR}"

  ${s} tee "${service_path}" >/dev/null <<EOF
[Unit]
Description=Finalis Node (${FINALIS_NETWORK})
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=5

[Service]
Type=simple
User=${SERVICE_USER}
WorkingDirectory=${DB_DIR}
${env_block}ExecStart=${unit_exec}
StandardOutput=journal
StandardError=journal
SyslogIdentifier=finalis-node
Restart=on-failure
RestartSec=5
# Fail-stop states that need an operator decision: 78 = unacknowledged emergency fallback
# committee, SIGABRT = RocksDB corruption detected.
RestartPreventExitStatus=78 SIGABRT

# Graceful shutdown: SIGINT -> node.stop(); SIGKILL only after the grace window.
KillSignal=SIGINT
KillMode=mixed
TimeoutStopSec=${SERVICE_TIMEOUT_STOP_SEC}
SendSIGKILL=yes

# Filesystem isolation
UMask=0077
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=${DB_DIR}
# Lightserver admin RPC socket: /run/finalis/${FINALIS_NETWORK}/admin.sock (owner-only); one directory per
# network, so stopping a mainnet or testnet service never removes the other's socket.
RuntimeDirectory=finalis/${FINALIS_NETWORK}
RuntimeDirectoryMode=0700
PrivateTmp=true
PrivateDevices=true
ProtectProc=invisible
ProcSubset=pid

# Privilege isolation
NoNewPrivileges=true
CapabilityBoundingSet=
AmbientCapabilities=
RestrictSUIDSGID=true
LockPersonality=true
RestrictRealtime=true
RestrictNamespaces=true
MemoryDenyWriteExecute=true

# Kernel surface (AF_NETLINK: getifaddrs)
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @mount @debug @cpu-emulation @obsolete
SystemCallErrorNumber=EPERM

# cgroup resource control (MemoryHigh throttles; MemoryMax is an OOM SIGKILL)
LimitNOFILE=65535
TasksMax=${SERVICE_TASKS_MAX}
${memory_high_line}
MemoryMax=${SERVICE_MEMORY_MAX}
MemorySwapMax=0
OOMScoreAdjust=-500
CPUWeight=200
IOWeight=500

[Install]
WantedBy=multi-user.target
EOF
  if have systemd-analyze; then
    if ! ${s} systemd-analyze verify "${service_path}"; then
      log "systemd-analyze verify failed for ${service_path}"
      exit 1
    fi
  fi
  ${s} systemctl daemon-reload
  ${s} systemctl enable "${SERVICE_NAME}" >/dev/null || true
  ${s} systemctl restart "${SERVICE_NAME}"
  log "Installed and restarted ${SERVICE_NAME}.service"
  if have systemd-analyze; then
    ${s} systemd-analyze security "${SERVICE_NAME}" --no-pager 2>/dev/null | tail -1 || true
  fi
  ${s} systemctl status "${SERVICE_NAME}" --no-pager || true
  return 0
}

# Notify-only release check (docs/operations/UPDATER.md): a timer runs finalis-updater check every 6 h;
# the node logs the result when a newer signed release is out. Nothing is ever installed automatically.
install_update_check_timer() {
  [[ -x "${BUILD_DIR}/finalis-updater" ]] || return 0
  local s; s="$(need_sudo)"
  # The check runs sandboxed (ProtectHome=true, a dynamic user), so it cannot run a binary inside a
  # home directory: install a root-owned copy outside it, refreshed on every start.sh run.
  local updater="/usr/local/lib/finalis/finalis-updater"
  id -u finalis-update >/dev/null 2>&1 || ${s} useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin finalis-update
  ${s} install -d -m 0755 /usr/local/lib/finalis
  ${s} install -m 0755 "${BUILD_DIR}/finalis-updater" "${updater}"
  ${s} install -d -m 0755 /etc/finalis
  if [[ ! -f /etc/finalis/release-trust.txt ]]; then
    ${s} install -m 0644 "${ROOT_DIR}/packaging/linux/release-trust.txt" /etc/finalis/release-trust.txt
  fi
  sed -e "s|/opt/finalis-core/bin/finalis-updater|${updater}|" -e "s|--network mainnet|--network ${FINALIS_NETWORK}|" \
    "${ROOT_DIR}/packaging/linux/finalis-update-check.service" | ${s} tee /etc/systemd/system/finalis-update-check.service >/dev/null
  ${s} install -m 0644 "${ROOT_DIR}/packaging/linux/finalis-update-check.timer" /etc/systemd/system/finalis-update-check.timer
  ${s} systemctl daemon-reload
  ${s} systemctl enable --now finalis-update-check.timer >/dev/null || true
  ${s} systemctl start --no-block finalis-update-check.service || true  # refresh the result for the new version
  log "Installed finalis-update-check.timer (notify only; see: finalis-cli update-status)"
}

install_and_restart_explorer_service() {
  local command_line="$1"
  if [[ "${WITH_EXPLORER}" != "1" ]]; then
    return 1
  fi
  if [[ "${SETUP_NODE_SERVICE}" != "1" ]]; then
    return 1
  fi
  if ! systemd_available; then
    return 1
  fi

  local service_path="/etc/systemd/system/${SERVICE_NAME}-explorer.service"
  local s; s="$(need_sudo)"
  ${s} tee "${service_path}" >/dev/null <<EOF
[Unit]
Description=Finalis Explorer
After=network-online.target ${SERVICE_NAME}.service
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
WorkingDirectory=${ROOT_DIR}
ExecStart=${command_line}
StandardOutput=journal
StandardError=journal
SyslogIdentifier=finalis-explorer
Restart=on-failure
RestartSec=2
TimeoutStopSec=60
KillSignal=SIGINT

[Install]
WantedBy=multi-user.target
EOF
  ${s} systemctl daemon-reload
  ${s} systemctl enable "${SERVICE_NAME}-explorer" >/dev/null || true
  if ! ${s} systemctl restart "${SERVICE_NAME}-explorer"; then
    log "Explorer service failed to start; continuing without explorer service."
    return 1
  fi
  log "Installed and restarted ${SERVICE_NAME}-explorer.service"
  ${s} systemctl status "${SERVICE_NAME}-explorer" --no-pager || true
  return 0
}

start_explorer_background() {
  local command_line="$1"
  if [[ "${WITH_EXPLORER}" != "1" ]]; then
    return 0
  fi
  local -a pids=()
  mapfile -t pids < <(listener_pids_on_port "${EXPLORER_PORT}" || true)
  if (( ${#pids[@]} > 0 )); then
    log "Explorer port ${EXPLORER_PORT} already has a listener; leaving it in place."
    return 0
  fi
  local log_path="${DB_DIR}/explorer.log"
  log "Starting finalis-explorer..."
  if ! nohup bash -lc "${command_line}" >"${log_path}" 2>&1 & then
    log "Explorer failed to start; continuing without explorer."
    return 1
  fi
  return 0
}

main() {
  enforce_genesis_safety_lock
  recover_peer_discovery_state_if_requested
  auto_tune_sync_profile_if_requested

  log "Checking/installing build dependencies..."
  install_deps
  log "Running cmake -S . -B ${BUILD_DIR} -G ${GENERATOR:-Ninja if available} ..."
  log "Building project with cmake --build ${BUILD_DIR} -j..."
  configure_and_build
  reset_chain_data_if_requested
  auto_fast_sync_if_requested

  local mode
  mode="$(detect_mode)"
  mkdir -p "${DB_DIR}"
  local genesis_path
  genesis_path="$(resolve_genesis_source)"
  resolve_public_lightserver_url
  local command_line
  command_line="$(build_node_command "${genesis_path}" "${mode}")"
  local explorer_command_line=""
  if [[ "${WITH_EXPLORER}" == "1" ]]; then
    explorer_command_line="$(build_explorer_command)"
  fi

  print_summary "${mode}" "${genesis_path}" "${command_line}"
  open_firewall_ports "${mode}"
  setup_public_https
  if install_and_restart_service "${command_line}"; then
    install_update_check_timer || true
    if [[ -n "${explorer_command_line}" ]]; then
      install_and_restart_explorer_service "${explorer_command_line}" || true
    fi
    print_runtime_urls
    exit 0
  fi
  if [[ -n "${explorer_command_line}" ]]; then
    start_explorer_background "${explorer_command_line}" || true
  fi
  print_runtime_urls
  run_node "${command_line}"
}

main "$@"
