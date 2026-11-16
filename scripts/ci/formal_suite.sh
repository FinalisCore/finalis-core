#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# The TLC model-checking suite (formal/README.md): every safety invariant must hold exhaustively, and
# every reachability config and rule mutation must be violated (--expect-violation), showing the
# property is reachable and each rule is needed. Needs Java and tla2tools.jar (TLA_JAR, see
# scripts/run_tlc.sh). Run by the GitLab job tla-check.
set -euo pipefail
cd "$(dirname "$0")/../.."

echo "== TLC suite"
./scripts/run_tlc.sh

echo "== TLC two-phase finality suite"
spec=formal/two_phase_finality_abstract.tla
./scripts/run_tlc.sh --spec "$spec" --config formal/two_phase_finality_abstract.cfg
./scripts/run_tlc.sh --spec "$spec" --config formal/two_phase_finality_abstract_reach.cfg \
  --expect-violation NothingFinalizes
./scripts/run_tlc.sh --spec "$spec" --config formal/two_phase_finality_abstract_reach_cross.cfg \
  --expect-violation NoCrossRoundFinality
./scripts/run_tlc.sh --spec "$spec" --config formal/two_phase_finality_abstract_lock_mutation.cfg \
  --expect-violation Agreement
./scripts/run_tlc.sh --spec "$spec" --config formal/two_phase_finality_abstract_floor_mutation.cfg \
  --expect-violation Agreement

echo "== TLC timed release suite"
spec=formal/timed_release.tla
./scripts/run_tlc.sh --spec "$spec" --config formal/timed_release.cfg
./scripts/run_tlc.sh --spec "$spec" --config formal/timed_release_reach_applied.cfg --expect-violation NothingApplied
./scripts/run_tlc.sh --spec "$spec" --config formal/timed_release_reach_long_opened.cfg --expect-violation NoLongOpened
./scripts/run_tlc.sh --spec "$spec" --config formal/timed_release_reach_long_expired.cfg --expect-violation NoLongExpired
./scripts/run_tlc.sh --spec "$spec" --config formal/timed_release_sign_early_mutation.cfg --expect-violation NoEarlyKey
./scripts/run_tlc.sh --spec "$spec" --config formal/timed_release_late_inclusion_mutation.cfg \
  --expect-violation SettleOnTime
./scripts/run_tlc.sh --spec "$spec" --config formal/timed_release_standalone_body_mutation.cfg \
  --expect-violation NoBondLoss
./scripts/run_tlc.sh --spec "$spec" --config formal/timed_release_settle_last_mutation.cfg \
  --expect-violation NoBondLoss

echo "== TLC signaled activation suite"
spec=formal/signaled_activation.tla
./scripts/run_tlc.sh --spec "$spec" --config formal/signaled_activation.cfg
./scripts/run_tlc.sh --spec "$spec" --config formal/signaled_activation_no_exclusion_halt.cfg
./scripts/run_tlc.sh --spec "$spec" --config formal/signaled_activation_all_exit.cfg
./scripts/run_tlc.sh --spec "$spec" --config formal/signaled_activation_no_exclusion_halt_all_exit.cfg
./scripts/run_tlc.sh --spec "$spec" --config formal/signaled_activation_reach_cancelled.cfg --expect-violation NeverCancelled
./scripts/run_tlc.sh --spec "$spec" --config formal/signaled_activation_reach_last_resort.cfg --expect-violation NeverLastResort
./scripts/run_tlc.sh --spec "$spec" --config formal/signaled_activation_a2_signalers_only_mutation.cfg \
  --expect-violation NoExclusionHalt
./scripts/run_tlc.sh --spec "$spec" --config formal/signaled_activation_reach_active.cfg --expect-violation NeverActive
./scripts/run_tlc.sh --spec "$spec" --config formal/signaled_activation_reach_failed.cfg --expect-violation NeverFailed
./scripts/run_tlc.sh --spec "$spec" --config formal/signaled_activation_no_committee_check_mutation.cfg \
  --expect-violation ParentCommitteeReady
./scripts/run_tlc.sh --spec "$spec" --config formal/signaled_activation_no_exclusion_mutation.cfg \
  --expect-violation ActiveCommitteeAllSignalers
./scripts/run_tlc.sh --spec "$spec" --config formal/signaled_activation_no_emergency_skip_mutation.cfg \
  --expect-violation ActiveCommitteeAllSignalers
./scripts/run_tlc.sh --spec "$spec" --config formal/signaled_activation_a2_prior_only_mutation.cfg \
  --expect-violation NoExclusionHalt

echo "TLC suite passed"
