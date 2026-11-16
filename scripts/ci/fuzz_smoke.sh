#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Fuzz smoke: each fuzz target's built-in short run, then the seed corpus replay
# (scripts/fuzz_replay_corpus.sh). Long coverage-guided campaigns belong on OSS-Fuzz, not on CI
# runners. Usage: scripts/ci/fuzz_smoke.sh <build-dir>
set -euo pipefail
build="${1:?usage: $0 <build-dir>}"
cd "$(dirname "$0")/../.."

# Built only by the full build, not the sanitizer target list.
if [[ -x "${build}/fuzz_consensus_persistence" ]]; then
  FINALIS_FUZZ_FAULTS=0 FINALIS_FUZZ_ITERS=16 "${build}/fuzz_consensus_persistence"
fi
for target in fuzz_p2p_frame fuzz_tx_parse fuzz_consensus_msgs fuzz_consensus_node fuzz_smt fuzz_confidential \
              fuzz_wire_codecs fuzz_sync fuzz_timed_execution; do
  echo "== ${target}"
  "${build}/${target}"
done
scripts/fuzz_replay_corpus.sh "${build}"
