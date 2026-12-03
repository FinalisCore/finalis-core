# Enforcing the block interval (step B)

Status: **on for mainnet from genesis; signaled on testnet-3** (section 6, step 4; INVARIANTS D12). Next is step 5, the testnet-3 release. Test results for steps 3 and 4 are kept outside the repository. Defect B1 in [KNOWN_DEFECTS.md](../../tests/KNOWN_DEFECTS.md).
Step A (done) stops unmodified public-network nodes from changing the interval (INVARIANTS D11). It
cannot stop a modified node. Step B can, because the other validators check the block.

## 1. Goal

Stop leaders from making the chain run faster than one block per 180 s over time. Height is the clock
for height, inheritance and time locks, unbonding and emission.

Not changed: McFly and time signatures, voting, quorums, locks, committees, transaction and block
formats. Blocks may still be slower than 180 s.

## 2. Rules

`I` is the block interval in seconds: `max(1, min_block_interval_ms / 1000)`, rounded down. It is 180
on public networks. At or below 1 s it gives today's rule, so devnets and tests with short intervals
keep working.

1. **Block rule (new):** a block is valid only if `timestamp >= parent timestamp + I`. For height 1
   the parent timestamp is the genesis time, so the first block is dated at least 180 s after it.
2. **Prevote rule (unchanged, D6):** no prevote if `timestamp > own clock + 60 s`.

Rule 1 uses only chain data, so every node and every replay gets the same answer. Rule 2 uses the
local clock, so it must never decide whether a block is valid: nodes with different clocks would
disagree.

Both are needed. Without rule 2, a leader could propose at once and date the block 180 s later. With
fewer than 1/3 dishonest committee members, every quorum includes an honest prevoter, so no finalized
timestamp was more than 60 s ahead of that prevoter's clock when it voted.

### What remains: backdating

A leader may also date a block *earlier* than the real time. After a pause, dishonest leaders in a
row can use the lost time to catch up. An honest leader with a correct clock dates its block with the
current time, which ends the catch-up.

- `N` blocks take at least `N × 180 s − 60 s − (real time − timestamp of the starting block)`,
  assuming correct honest clocks. The last term is normally small. It can grow only while no honest
  leader's block is finalized, such as during a pause.
- Since genesis, the chain cannot get ahead of its 180 s schedule by more than 60 s plus clock error.

I modelled this with 200,000 blocks per case, 8 s for an honest block to finalize, and attackers that
always propose as early as allowed with the lowest valid timestamp. "Pauses" means 96 min every 1,000
blocks. The figures show the **shortest** time seen, as a share of 180 s per block:

| Attacker share of leader turns | Pauses | Rule | Average block | 10 blocks | 100 blocks | 3,360 blocks (7 days) |
|---|---|---|---:|---:|---:|---:|
| 1/3 | no | today | 125.6 s | 0.00 | 0.49 | 0.67 |
| 1/3 | no | step B | 180.3 s | 0.97 | 1.00 | 1.00 |
| 1/3 | yes | today | 131.3 s | 0.00 | 0.49 | 0.70 |
| 1/3 | yes | step B | 185.9 s | 0.79 | 0.98 | 1.03 |

This is a simplified model with one random seed, not a network test or a worst case. It leaves out
network delay, failed rounds, clock errors and attackers that mix early and late timestamps. The
model must be added to the repo as a test (section 5).

**Proposal: accept this remaining gap.** Refusing old timestamps could stop the chain: after a long
pause, validators may have to finalize a locked block again in a later round, and its old timestamp
cannot change. If the gap must be closed, it needs its own design with an exception for locked blocks.

## 3. Leader timing (the main risk)

If leaders propose blocks that the others reject, the chain can slow down or stop. Today a leader
waits for its **local timer**, which starts when its parent is finalized. Rounds started by a timeout
certificate skip that wait. Timestamps do not affect the wait, except at height 1.

1. **Timestamp:** use `max(own clock, parent timestamp + I)`. `populate_frontier_transition_metadata`
   already raises it to parent + 1; only the minimum changes.
2. **Clock check:** extend `proposal_clock_ready` from height 1 to every height. A leader proposes only
   when `parent timestamp + I <= own clock + M`, **including in timeout rounds**. The local timer
   stays, and timeout rounds may still skip that timer, but never the clock check.
3. **Margin `M`:** must be below 60 s. If it were 60 s, a leader could use all of the voters'
   tolerance: a voter whose clock is even slightly behind would refuse the block. A dishonest leader
   can cause this by dating its block 60 s ahead. **I propose `M = 30 s`**, which leaves 30 s for
   clock differences. It should delay the next block by about 30 s at most, if clocks are correct. The
   tests must confirm this.
4. **Round 0 timer:** it must not run out while the clock check holds proposals. The height-1 code
   already handles this (`round0_start = max(round0_start, now_ms)`); apply it at every height. Nodes
   with different clocks may start it at different times, so tests must cover this.
5. **Locked blocks:** a block proposed again keeps its original timestamp, so it still passes rule 1.
   It must never be rebuilt just to change its timestamp.
6. **Restarts:** rule 1 uses stored chain data. The local timer may make a restarted node wait longer,
   but never less.

**One validator (quorum 1):** it finalizes its own block without the prevote rule. The clock check
keeps an unmodified node honest. I would also check rule 2 before it votes for its own block. A
modified lone validator can still date blocks ahead, and no block rule based only on chain data can
stop that. Until other validators can block a quorum, the first validator has to be trusted, as it
already is for everything else. This should be stated in the mainnet docs. If its blocks are dated far
ahead, honest validators that join later wait for their clocks to catch up.

## 4. Activation

The rule must not apply to old blocks (D10): testnet-3 history was made without it.

- **Mainnet:** on from genesis, through a height in `NetworkConfig` set to 0.
- **Testnet-3:** that height is set to "never". The rule starts through **signaled activation**
  ([SIGNALED_ACTIVATION.md](../spec/SIGNALED_ACTIVATION.md)) instead:
  - At least 2/3 of active operators must signal, and the next committee must include a quorum of
    them. The rule then starts two epochs later, with a committee made up only of operators that
    signaled.
  - If support is too low, the rule does not start and **the chain keeps running**. Testnet-3 allows
    1,440 blocks from the first signal (about 3 days).
  - It would be the first real use of signaled activation, so it also tests that system before
    mainnet. Validators that have not upgraded can't join committees or earn rewards until they
    upgrade and signal. They aren't slashed.

A fixed height would be less code, but it does not check that enough validators have upgraded. If old
nodes finalized an early block, upgraded nodes would reject it and stop following the chain. The
fixed-height upgrade at block 4801 paused the chain for 61 min. **I recommend signaled activation.**

The rule is on at height `h` if `h` has reached the configured height **or** the upgrade is active in
the parent state (`canonical_upgrade_active`). The proposer, builder and both validation paths must
use one shared helper. Two more requirements:

- An active upgrade is already part of the rules check between nodes. Where the configured height
  turns the rule on, add `I` to that check too, so devnet nodes with different intervals don't connect.
  It must not change the testnet-3 check before activation.
- The upgrade ID must cover the rule and `I`, and can't be reused for a different rule.

## 5. Tests before release

Write each behaviour test first and confirm that it fails for the right reason.

| Area | What must pass |
|---|---|
| Block rule | Parent + 179 s is rejected and + 180 s accepted, **in both validation paths** (there are two checks in `canonical_derivation.cpp`). The builder and validator agree. `test_frontier_apply_requires_the_block_interval` loses its `known-defect` tag. |
| Old rule | Before activation, parent + 1 s is still valid. `scripts/replay_history_check.sh` must pass. It currently stops at block 5173, so also sync a fresh node to the current testnet-3 tip. |
| Activation | Last old block and first new block; parent dated 60 s ahead; enough support, too little support, a late upgrader, and a fresh node syncing past activation. |
| Fast leader | One node ignores all proposal waits. Every finalized timestamp is at least `I` after its parent, and the lead over real time stays within the limit and does not build up. |
| Clock differences | Nodes ±10, ±30, ±50 and more than 60 s off, plus a leader that always dates blocks 60 s ahead. With enough correct clocks, the chain keeps running. |
| Timeouts and locks | Timeout rounds never skip the clock check. A locked block is finalized in a later round after a long pause, with its original timestamp. |
| Restarts | Leader, voter and whole-cluster restarts during the wait, with no early block and no stall. |
| Backdating | The model from section 2 becomes a repeatable test with several seeds, clock errors and attackers that use early and late timestamps. |
| One validator | First block after genesis, restart, clock set back or ahead, then growing to a larger committee. |
| McFly | Short and long time locks open, and time signatures still flow, before, during and after activation. |
| Full checks | The full required suite, ASan/UBSan, TSan and fuzzing. Chaos runs with payments, time locks, restarts and Byzantine nodes, including intervals of at least 5 s: the default 1 s would not test the new rule. |

The voting model assumes that honest nodes agree on which blocks are valid. Rule 1 keeps that true
because it uses only chain data, so I do not expect to change the model. I would check this before
merging. The model does not cover real time, so it cannot prove that the chain keeps running.

## 6. Order of work

1. **Find side effects.** Try rule 1 locally and list every test and tool that depends on timestamps.
   Many tests keep the default 180 s interval. **Stop and rethink if this affects much more than
   timing code and test setup.**
2. **Build it, switched off:** the shared helper, block rule, leader timing, quorum-1 check and tests.
   Keep it off on every public network. This is one merge request. Existing public-network behaviour
   must not change.
3. **Test locally:** run everything in section 5, including old and new versions together.
4. **Turn it on:** in a second merge request, set the mainnet height to 0 and add the testnet-3
   upgrade. Update `CONSENSUS.md`, `PROTOCOL-SPEC.md`, `MAINNET.md`, the invariants and the known
   defects list.
5. **Release to testnet-3:** announce it, wait for enough signals, and watch at least one week of
   blocks after activation. Check the block gaps, timeout rounds and time locks.
6. **Before mainnet:** B1 must be fixed, and step 5 must have passed.

**Rollback:** before lock-in, the release can be withdrawn and the upgrade expires if support stays too
low. After activation, downgrading is not safe. Any change to the rule would need another upgrade, so
step 5 comes only after all tests pass.

## 7. Decisions (approved 2026-11-29)

| # | Question | Decision |
|---|---|---|
| 1 | Use rule 1 and keep the 60 s prevote rule? | Yes |
| 2 | Accept the remaining backdating gap? | Yes, with its limits tested and documented |
| 3 | How far ahead may an honest leader date a block (`M`)? | 30 s, unless the clock tests show a better value |
| 4 | How should testnet-3 turn it on? | Signaled activation; mainnet has it from genesis |
| 5 | Should the rule apply to the first block? | Yes; the first block is then dated at least 3 min after genesis |
