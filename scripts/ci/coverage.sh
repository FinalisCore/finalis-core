#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# Line and branch coverage of src/ and apps/ by the test suite (gcov + gcovr). Builds <build-dir> with
# --coverage, runs ctest (minus known defects), then writes coverage/index.html (per-file detail),
# coverage.xml (Cobertura, for GitLab) and a summary. The report is written even when a test fails;
# the exit status is ctest's. Usage: scripts/ci/coverage.sh <build-dir> [ctest args...]
set -euo pipefail
build="${1:?usage: $0 <build-dir> [ctest args...]}"
shift
cd "$(dirname "$0")/../.."

# -O1 keeps the suite's timing tests near their Release speed; -O0 roughly doubles the run. The tests
# are multithreaded: atomic counters keep gcov from recording negative branch counts (GCC bug 68080).
cmake -S . -B "${build}" -G Ninja -DCMAKE_BUILD_TYPE=Debug -DCMAKE_CXX_FLAGS="--coverage -fprofile-update=atomic -O1 -g" \
  -DCMAKE_EXE_LINKER_FLAGS="--coverage" -DFINALIS_BUILD_FUZZ=OFF \
  -DFINALIS_BUILD_NGINX=OFF -DFINALIS_GENERATE_NGINX_CONFIG=OFF
cmake --build "${build}" -j"$(nproc)" --target finalis-tests
find "${build}" -name '*.gcda' -delete

status=0
FINALIS_CI_TIMEOUT_SCALE="${FINALIS_CI_TIMEOUT_SCALE:-2}" \
  ctest --test-dir "${build}" --output-on-failure --timeout 7200 -LE known-defect -R '^finalis-tests$' "$@" || status=$?

mkdir -p coverage
gcovr --root . --object-directory "${build}" --filter 'src/' --filter 'apps/' \
  --exclude-throw-branches --exclude-unreachable-branches -j "$(nproc)" \
  --gcov-ignore-parse-errors=negative_hits.warn_once_per_file \
  --exclude-directories '.*/CMakeFiles/[0-9.]+/.*' \
  --html-details coverage/index.html --cobertura coverage.xml --print-summary | tee coverage/summary.txt
exit "${status}"
