#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# clang-tidy (.clang-tidy) over src/ and apps/, from a configured build's compile_commands.json.
# Writes the findings to <out> and a per-check count to <out>.summary; exits 1 when there are any.
# Usage: scripts/ci/clang_tidy.sh <build-dir> <out>
set -euo pipefail
build="${1:?usage: $0 <build-dir> <out>}"
out="${2:?usage: $0 <build-dir> <out>}"
cd "$(dirname "$0")/../.."
[[ -f "${build}/compile_commands.json" ]] || { echo "${build}/compile_commands.json missing (configure with -DCMAKE_EXPORT_COMPILE_COMMANDS=ON)"; exit 2; }
tidy="$(command -v clang-tidy-18 || command -v clang-tidy)"
runner="$(command -v run-clang-tidy-18 || command -v run-clang-tidy)"
# run-clang-tidy exits non-zero when it finds anything; the count below decides.
"${runner}" -clang-tidy-binary "${tidy}" -p "${build}" -quiet -j "$(nproc)" "$(pwd)/(src|apps)/.*\.cpp$" > "${out}" 2>&1 || true
grep -E ': (warning|error): ' "${out}" | sort -u > "${out}.all" || true
# Only findings located in our files count. The static analyzer reports some paths where they end, in a
# third-party header (Qt's QMetaObject::invokeMethod hands its functor to Qt, which the analyzer does
# not model), where no NOLINT can reach; they are listed, not counted.
grep -E "^$(pwd)/(src|apps)/" "${out}.all" > "${out}.findings" || true
grep -vE "^$(pwd)/(src|apps)/" "${out}.all" > "${out}.thirdparty" || true
sed -nE 's/.*\[([a-zA-Z0-9.,-]+)\]$/\1/p' "${out}.findings" | sort | uniq -c | sort -rn > "${out}.summary"
n="$(wc -l < "${out}.findings")"
echo "clang-tidy: ${n} findings"
cat "${out}.summary"
if [[ -s "${out}.thirdparty" ]]; then
  echo "not counted, in third-party headers: $(wc -l < "${out}.thirdparty")"
  cat "${out}.thirdparty"
fi
[[ "${n}" -eq 0 ]]
