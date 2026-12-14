# Judging liveness on enough heights (L4)

Status: **approved 2026-12-13, built** (INVARIANTS D13): on for mainnet from genesis; signaled on testnet-3,
not yet released. Defect L4 in [KNOWN_DEFECTS.md](../../tests/KNOWN_DEFECTS.md),
test `test_liveness_short_outage_with_few_committee_heights_is_not_penalized`.

## 1. Goal

A validator should lose its place only for a real absence, not for a short outage that happened to
fall into a small sample. The rule should treat a validator with few committee heights the same way it
treats one with many.

Not changed: what counts as present (the next block lists the vote), the 30% and 60% limits, the
10,000-block window, the 1,000-block suspension, committees, voting, slashing.

## 2. The rule today

Code: `update_validator_liveness_from_observed_participants` (`src/consensus/canonical_derivation.cpp`).

- For every block, each member of the parent height's committee gets one counted height, and one
  present height if the block lists its vote. Heights off the committee count for nothing.
- At the end of each 10,000-block window (about 21 days), every validator with **at least 10** counted
  heights is judged on missed ÷ counted: 30% or more suspends it for 1,000 blocks, 60% or more makes it
  exit. Then every validator's counters reset to 0.

The problem: 10 is the whole sample for some validators. A validator activated late in a window, or
rarely picked for the committee, is judged on a few dozen heights:

| Counted | Missed | Time offline | Result today |
|---|---|---|---|
| 9,999 | 2,900 | about 6 days | ACTIVE |
| 32 | 10 | 30 min | SUSPENDED about 50 h |
| 10 | 3 | 9 min | SUSPENDED about 50 h |
| 10 | 6 | 18 min | forced to exit |

## 3. Proposed rule

Two changes, both at the window end:

1. **Judge only on enough heights.** A validator is judged only if it has at least
   `MIN = 1,000` counted heights.
2. **Carry the rest forward.** A validator below `MIN` is not judged and **its counters are not
   reset**: they keep growing in the next window, and it is judged at the first window end where it
   has `MIN` or more, on everything it collected.

Everything else stays: same limits, same suspension, same exit.

Why both: change 1 alone would let a validator that is rarely on the committee and always offline
escape every window. With change 2 it is judged as soon as its sample is large enough.

### What 1,000 means

- 30% of 1,000 is 300 missed heights: about 15 hours offline while on the committee, before any
  suspension. 60% is about 30 hours before an exit.
- On testnet-3 most validators reach 1,000 counted heights in 2 to 3 days (h=20000 to 21081: about
  1,000 for most of the 16 committee members). A validator that is always on the committee has about
  10,000 per window, so nothing changes for it.
- An offline validator that is rarely picked still reaches 1,000 within one or two windows and is then
  judged as today.

## 4. Other options considered

| Option | Why not |
|---|---|
| Raise the minimum only, reset as today | A rarely picked validator that is always offline is never judged |
| Require a minimum number of **missed** heights (e.g. 100) as well as 30% | Same escape for small samples; needs carry-over anyway |
| Shorter or per-validator windows | More state and more change for the same effect |
| Count heights off the committee as present | Rewards validators for work they never did; hides real absences |

## 5. Activation

It changes a consensus rule: the counters are part of the state commitment, so every node must apply
the same rule from the same height.

- **Mainnet:** on from genesis.
- **Testnet-3:** through **signaled activation**, as the block-interval rule (B1) was: 2/3 of active
  operators signal, and the rule starts two epochs after lock-in. Before that, blocks keep the old rule
  so history replays the same. The B1 upgrade activated with 18 of 21 operators signaling. Cost:
  operators that don't upgrade and signal leave committees until they do (they aren't slashed), as 3
  did at h=20321.
- The alternative for testnet-3 is to leave it on the old rule and test only in unit tests and local
  clusters. Less work, but the carried counters are never tried on a live chain before mainnet.

## 6. Code

- `NetworkConfig`: `liveness_min_counted_heights` (1,000) and `liveness_min_heights_activation_height`
  (mainnet 0, testnet-3 never). The rule reads the minimum from `cfg.network`. Tests can lower it; existing
  tests with small windows (24 blocks) set it to 10 so they keep testing what they test today. No node
  flag: the liveness flags are locked on every public network.
- `update_validator_liveness_from_observed_participants`: at the window end, skip and don't reset a
  validator below `MIN` when the rule is on. One shared helper decides "rule on at height h"
  (configured height or upgrade active in the parent state), as for B1.
- `known_upgrades`: one new upgrade id for testnet-3, covering the rule and `MIN`.
- No change to blocks, votes, messages or the state layout (the counters already exist).

## 7. Tests

| Test | Checks |
|---|---|
| L4 test (drop the `known-defect` tag) | 30-, 9- and 18-minute outages on 32 and 10 heights: no penalty; 29% over a full window: ACTIVE |
| Carry-over, suspended | 600 counted heights in window 1, 600 in window 2, 35% missed overall: not judged at end of window 1, SUSPENDED at end of window 2 |
| Carry-over, kept | Same with 25% missed: ACTIVE, counters reset after window 2 |
| Always offline, rarely picked | Reaches `MIN` across windows and is forced to exit |
| Full window, unchanged | A validator with 10,000 counted heights gets the same result as today at 29%, 30%, 59%, 60% |
| Activation boundary (testnet settings) | Old rule before activation, new rule after; replaying the same blocks gives the same state |
| Existing liveness tests | Unchanged results with `MIN = 10` |

Plus the gate, ASan/UBSan and TSan in CI, and a new INVARIANTS row for the rule.

## 8. Decisions (approved 2026-12-13)

| # | Question | Decision |
|---|---|---|
| 1 | Judge only with enough counted heights, and carry the counts forward? | Yes |
| 2 | `MIN` value? | 1,000 counted heights |
| 3 | Cap how long counts can be carried (e.g. at most 2 windows)? | No cap |
| 4 | Testnet-3: signaled activation, or keep the old rule there? | Signaled activation; mainnet from genesis |
