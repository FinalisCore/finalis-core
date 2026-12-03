# Known-defect regression tests

Tests tagged `known-defect` (`TEST_TAGS`) reproduce open production defects. Their assertions state the
required invariant, so they **fail until the defect is fixed**. Do not weaken, skip or delete them; when a
fix lands, drop the `known-defect` tag so they join the gating suite.

## Running

| What | Command |
|---|---|
| Gating suite (known-defect tests excluded, skipped count printed) | `./build/finalis-tests` or `ctest --test-dir build -LE known-defect` |
| Known-defect tests only | `FINALIS_TEST_KNOWN_DEFECTS=only ./build/finalis-tests`, `ctest --test-dir build -L known-defect`, or `cmake --build build --target run-known-defect-tests` |
| Everything | `FINALIS_TEST_KNOWN_DEFECTS=include ./build/finalis-tests` |
| One test | `./build/finalis-tests --run <name>` (ignores the tag) |

GitLab CI (`build-and-test`) runs the known-defect ctest entry and the fuzz reproducers
(`fuzz/replay_known_defects.sh`) on every pipeline and only reports them in the job log ("OPEN DEFECTS
REPRODUCED"); they are not a gate.

Tests tagged `isolate` inject storage faults and run in a child process (`finalis-tests --run NAME`), so
an abort inside librocksdb (E1 below) fails that one test with its signal instead of ending the run.

## Open (2026-12-03)

| Id | Defect | Plan and tests |
|---|---|---|
| B1 | Consensus, timing (every release). Nothing enforces the block interval (180 s): only the proposer's own timer waits, and validation needs only a timestamp later than the parent's. A modified leader skips the wait and the other validators finalize its early blocks, so height-based rules (height, inheritance and time locks, unbonding, emission) can come early. No fork or supply change was seen. Reproduced on a 4-node local cluster (quorum 3, 6 s interval, one node at 0.1 s): its round-0 blocks took 0.11-0.24 s, and 6.03-6.13 s at the same heights when all four nodes waited (2 runs each). | Step A (2026-11-29) stops unmodified public-network nodes from changing the interval (INVARIANTS D11). Step B, the block rule (INVARIANTS D12), is **on for mainnet from genesis** (`block_interval_activation_height = 0`), so B1 is fixed there. **Still open on testnet-3** until its signaled upgrade `block-interval` activates: binaries from v2.3.11 signal for it, and blocks below the activation keep the old rule (D10). It moves to the fixed list once activation is seen on testnet-3 (`docs/reports/BLOCK_INTERVAL_PLAN.md`, section 6, step 5). `test_frontier_apply_requires_the_block_interval` (mainnet settings) is no longer a known defect. |

U1 (2026-11-30), T1 (2026-11-17), N2, N3 and X3 (2026-11-16), N1 (2026-11-14), A1 and A2 (2026-11-11) are fixed:

| Id | Defect | Fix and tests |
|---|---|---|
| U1 | Wallets and node intake (every release through v2.3.9, found 2026-11-30): a payment can be made twice, and a time lock can lose its bond. A transaction that was sent but is not final may still be finalized later: if an outdated or cut-off node that took it reconnects without restarting; if that node is the lane's certifier and restarts within its certifier term; or if only the reply was lost. A retry from another coin can then pay twice (`test_outdated_node_late_payment_and_retry_from_another_coin_pay_twice`). Sending the same signed bytes, or spending the same coin, pays once. The old CLI kept no record and reused spent coins that a server that is behind still listed (`test_cli_send_does_not_reuse_*`, `test_cli_timed_send_does_not_reuse_*`). If such a coin is sealed inside a time lock, the lock is forfeited with `missing utxo` and loses its bond (`test_timed_tx_sealed_over_an_already_spent_coin_forfeits_the_bond`; a consensus rule, unchanged by the fix). That is the likely but unproven cause of three locks forfeited with that error in chaos runs that used the old CLI. The old desktop wallet dropped unknown results, let a later rejection hide one, and freed coins on `not_found`. | **Fixed in the node and the shared client:** a node that cannot put a transaction on the chain no longer answers `accepted` (four `test_outdated_node_must_not_accept_*` tests, `test_outdated_nodes_connected_only_to_each_other_do_not_accept`), and an answer without a verdict is unknown, not a rejection. **Fixed in the CLI's wallet commands:** they save every send first, never reuse a spent coin, and can resend or cancel (`test_cli_*`, `tests/test_pending_sends.cpp`). **Fixed in the desktop wallet:** every send uses the same record (`finalis-wallet-widget-tests`). **Fixed in validator joins:** the RPC and the local service share that record (`test_join_*`, `test_local_onboarding_*`). **Tested 2026-12-01:** the full suite on all six parts; ASan/UBSan, TSan and chaos runs on parts 1-5, with one run that switches from the real old binary to the new one; and ASan/UBSan on the tests part 6 affects. **Released in v2.3.10 (2026-12-02).** Limits: nodes on older releases can still answer `accepted` for transactions that are lost, so wallets must follow `docs/spec/TX_SUBMISSION.md` with any server. A time lock sealed over a spent coin still forfeits its bond (consensus rule, unchanged); the wallets above no longer build one. The mobile wallet is in another repository (finalis-mobile) and is not covered by this fix. Other limits: `docs/spec/TX_SUBMISSION.md`. |
| T1 | P2P handling of time signatures, liveness (every release through v2.3.2). Seen live on testnet-3 2026-11-17: h=8749 finalized 04:54 UTC, h=8750 only at 06:30 (96 min). A long time lock is opened by its key set (the inclusion epoch's committee); a key-set member no longer in the committee signs the unlock height once it has finalized it. `handle_time_signature_result` HARD-rejected that valid signature from a node not yet at the unlock height (no pending opening yet) and again for any repeat after it was recorded (no target left): the relaying peer was scored `invalid-time-signature` and the payload stayed known-invalid, so every later relay scored again. Validators relaying it were muted and banned by IP (several sat behind one IP), the round-1 timeout certificate for h=8750 never formed, and only a node restart (clearing the cache and bans) let it form. | A registered validator outside the committee is a soft reject (dropped, not scored, not cached); only a signature that fails verification is hard. `test_long_time_signature_one_block_early_is_not_hard_rejected` (5 validators, committees of 3; signs as a key-set member outside the unlock epoch's committee at unlock - 1, at unlock and again; before the fix: hard-reject, accepted, hard-reject). Bans applied per IP, so one misbehaving node behind a shared IP cut off the others; since issue #2 they apply per connection (`p2p::ConnectionDiscipline`: a banned or muted connection counts a strike against its IP, 3 strikes in 1 h ban the IP, and established unmuted connections from it stay). `test_shared_ip_neighbour_stays_connected_while_the_misbehaving_node_is_banned` (failed with per-IP muting), `test_connection_discipline_*`. |
| N2 | P2P, not consensus (every release through v2.3.1). No node ever dialed an IPv6 address: the outbound dial loop split `host:port` at the first `:`, so `2001:db8::1:19540` gave an empty host and was skipped without a log line, whether it came from `--peers`, seeds or addrman. The listener already accepted IPv6. The bracketed form `[2001:db8::1]:19540` also failed in `parse_endpoint` (brackets kept), so `--external-endpoint [v6]:port` announced an address every check treated as unroutable. `is_bootstrap_peer_ip` and `endpoint_to_ip` split at the first `:` too. | The dial loop, `is_bootstrap_peer_ip` and `endpoint_to_ip` use `parse_endpoint` (last `:`), which now accepts brackets and stores the plain address; `key()` is unchanged for older nodes. `test_ipv6_peer_entry_without_brackets_connects`, `test_ipv6_peer_entry_with_brackets_connects` (two nodes over `::1`; both failed before the fix), `test_ipv6_external_endpoint_with_brackets_is_announced` (failed before the fix), `test_parse_endpoint_accepts_ipv6_with_and_without_brackets`. The remaining gap (a peer accepted an announced address only from the IP it connected from, so a node dialing out over IPv4 could not announce IPv6) is closed by dial-back, N3. |
| N3 | P2P, not consensus (every release through v2.3.1). Addrman stored only endpoints on the network's default P2P port (`required_port`), so a node announcing another port (a router forwarding a different outside port, two nodes behind one router) was never stored or dialed by others; and an announced address was accepted only from the IP the connection came from. | Dial-back (`p2p/dialback.hpp`): every node sends a random `instance` id in VERSION; an announced endpoint is dialed once and stored (`AddrMan::add_verified`, exempt from the port rule, still not if unroutable) only when the node there shows the announcer's id. Bounded: once per endpoint per 6 h, 6 probes/min. `test_dialback_accepts_an_announced_address_that_differs_from_the_connection_ip` (also checks the probe makes the announcer `reachable`), `test_dialback_rejects_an_address_where_another_node_answers`, `test_dialback_rejects_an_address_nobody_listens_on`, `test_addrman_keeps_dialback_verified_endpoints_on_other_ports`, tracker unit tests. Gossip (issue #3): a node that receives a non-default-port address in ADDR probes it once (any other node of the network answering verifies it; at most 2 ports per IP per 6 h, 2 gossip probes/min, 64 queued, 16 per ADDR message) and stores it only if verified; GETADDR replies now include entries in dial backoff (`AddrMan::select_for_gossip`), which before left out the peers a node had just dialed. `test_gossip_spreads_a_dialback_verified_non_default_port_address` (failed without the gossip probe), `test_dialback_gossip_*`, `test_addrman_gossip_selection_ignores_dial_backoff_and_keeps_verified_ports`. |
| X3 | Explorer, not consensus (every release through v2.2.15, and 2.2.16 as merged). Found by clang-tidy (`bugprone-unchecked-optional-access`). A tx or transition page served from the persisted snapshot printed "Snapshot Refreshed" with `format_timestamp_ms(*data_refreshed_unix_ms)` whenever the freshness note was non-empty, and the note is non-empty for every cached result, including one with no refresh time (a cache file without `stored_unix_ms`): undefined behaviour, in practice a garbage time. | Both pages use `explorer_snapshot_freshness_text`, which says `unknown` without a time. `test_explorer_cached_pages_without_a_refresh_time_say_unknown` (failed before the fix). |
| N1 | P2P, not consensus (released through v2.2.15). With no configured endpoint and no NAT-PMP/UPnP mapping, the node announced the STUN-mapped `ip:port` as its TCP P2P endpoint. Behind a port-rewriting NAT (symmetric or carrier-grade) that port is the UDP mapping the NAT made for the STUN query, so peers dialed a dead port even when the operator forwarded the P2P port. Seen live on testnet-3 2026-11-14: 3 of 19 validators announced random ports (14440, 25026, 16387), all closed. | `maybe_refresh_stun_external_endpoint` keeps only the STUN IP and announces it with `p2p_port`. `test_stun_endpoint_announces_p2p_port_not_the_stun_mapped_udp_port` (fake STUN server on loopback; failed before the fix with the mapped port). |
| A2 | Signaled activation (unreleased). At an activation boundary where every signaler is suspended (not a candidate) and the signalers of the last 2 committees have exited, emergency recovery found only non-signalers and skipped them, so derivation failed closed (`empty-committee-no-emergency-fallback`) where the old rule recovers; no signal could be included afterwards. Found by `formal/signaled_activation.tla` (`NoExclusionHalt`). | `emergency_fallback_committee_members`: with no prior member left under an active upgrade, recover up to 4 signaler validators (lowest pubkeys) that hold a bond and are not BANNED/ONBOARDING/EXITING. `test_activation_boundary_recovers_suspended_signalers_instead_of_failing_closed`; model `signaled_activation_no_exclusion_halt.cfg` holds, `..._a2_prior_only_mutation.cfg` reproduces. Every signaler exited (none left to recover): the last resort (decision 8b) derives that committee by the old rule instead of failing closed. `test_activation_boundary_with_every_signaler_exited_derives_by_the_old_rule` (same checkpoint as the old rules; with one suspended signaler still bonded, A2 seats it and the last resort is not used); model `signaled_activation_no_exclusion_halt_all_exit.cfg` holds (5,171,181 distinct states, 2026-11-28), `..._a2_signalers_only_mutation.cfg` (A2 without the last resort) reproduces the halt. |
| A1 | Signaled activation (unreleased: `upgrade_signal_activation_height` is max on testnet-3, mainnet not launched). Signal admission and `UPG:` state depended on the binary's `known_upgrades` table, so a binary that did not know an upgrade rejected the first block carrying a signal for it (`frontier-decisions-commitment-mismatch`): old and new binaries split at the first signal instead of at activation. | Admission, record creation, window and lock-in read finalized state only; `CanonicalDerivationConfig` has no upgrade table. Any id admissible, at most 2 open signals per operator, window from the first signal (`upgrade_signal_window_blocks`). `test_upgrade_signal_for_unknown_upgrade_keeps_old_and_new_binaries_on_one_state` (reproduced the split before the fix), `test_upgrade_signal_admission_and_apply` |

C1 is fixed (below).

## Status (2026-10-28)

No open defects. C1 (2026-11-08) is fixed, see below. L1, L2, X1, X2 (2026-11-04, lightserver and explorer, none consensus) are fixed too. Every row below is fixed and its tests are in the gating suite (tags
`known-defect` dropped; the `finalis-known-defects` ctest entry and `fuzz/replay_known_defects.sh` stay
for the next finding). Fixes: D1-D6 P1, fail-stop P2, D7 P3, R1 P4, E1/E2 P5, G1/G2 P6, H1 P7
(`docs/reports/CONSENSUS_PERSISTENCE_REMEDIATION_DESIGN.md`). The fuzz reproducers under
`fuzz/known_defects/` no longer reproduce and are kept as regression inputs.

Round 5 (2026-10-28) also fixed:

| Id | Defect | Fix and tests |
|---|---|---|
| R1 | the live finalization path accepted a precommit quorum from a round below the transition's round; the derivation rejects it, so the node could not restart (beyond f) | P4: `consensus::vote_round_covers_transition` on the polka/lock path, `finalize_if_quorum` and both certificate checks. `test_pf_finalized_state_must_reload_after_restart` (now: the live path ignores it and the node restarts), control `test_pf_finalized_state_from_transition_round_reloads` |
| G1 | both safety rows missing after a vote read as "never voted" | P6: `CSAFE_HIGHWATER` (highest height with a row, raised in every row batch); a height in (finalized, highwater] without rows is quarantined (abstain). `test_pf_recovery_both_rows_missing_after_precommit_must_not_vote_freely` |
| G2 | a stale-but-valid primary row won over a newer mirror | P6: two readable copies that differ are both untrusted (quarantine, abstain). `test_pf_recovery_stale_primary_newer_mirror_must_keep_lock` (now expects abstention, as the design specifies) |
| H1 | quorum-1 self-vote signed without a lock row | P7: confirmed safe by construction after P2/P3 (the self-vote leaves the process only in the certificate queued after the durable finalization write). `test_pf_quorum1_self_vote_failed_finalization_publishes_nothing` (every WAL fault mode) |
| T1 | a time-locked transfer body was a valid standalone transaction: once its unlock height's time signature circulated (long locks: before a block carried the opening), anyone could relay the decrypted body first, so the settlement found its inputs spent and forfeited the sender's bond | bodies are signed under `timed_body_chain_domain(D)` (CLI, wallet, settlement validation via `SpecialValidationContext::timed_body`). `test_revealed_long_lock_body_is_no_standalone_transaction`; fuzz `fuzz_timed_execution` oracle "a sealed transfer was accepted as a standalone record" |
| T2 | TxTimed admission verified the SWE proof (~45 ms at 128 keys) under the node lock `mu_`, with only a per-peer budget (~1.5 proof checks/s per peer): one funded coin and a few inbound peers sending well-signed envelopes with broken proofs (never pooled, so endlessly repeatable) could hold `mu_` and stall a validator's consensus | `check_timed_inclusion(..., TimedInclusionCheck::SkipSweProof)` under `mu_`, `verify_timed_swe_proof` unlocked, re-check before pooling; node-wide budget `timed_verify_bucket_` (16, 4/s) for network proof checks. `run_timed_transfer_on_cluster` (1 node): broken proof rejected as `swe-proof-invalid`, 40 peers hit the node-wide budget |
| T3 | the lightserver's `relay_tx_to_peer` parsed only Tx / TxV2, so every TxTimed submitted through `broadcast_tx` (finalis-cli `timed_send`, the wallet) was refused with "tx parse failed" before reaching a node; the tests injected envelopes into the node directly, and the lightserver tests stub the relay (`tx_relay_override`). Found by the chaos harness's new timed traffic | relay accepts a TxTimed (txid from `TxTimed::parse`). `run_timed_transfer_on_cluster` (1 node) now submits through a real lightserver relay |
| N1 | `finalis-node` logged `lightserver startup success` for a child that had already exited (the exit monitor reaped it first, so the startup `waitpid` saw ECHILD) | startup treats a child reaped elsewhere as a failed start (`reason=exited-early`) |
| F1 | `fuzz_consensus_persistence` wrote a v1 genesis after genesis v2 and exited 2 before its first op; its node also never got peer time signatures, so it stalled after height 1 | v2 genesis via `test::fill_test_genesis_bls`; the harness delivers the other members' time signatures on each finalized tip (`Node::inject_time_signature_for_test`) |

Round 5 evidence (2026-10-28): full suite green; `fuzz_consensus_persistence` 18 campaigns (faults on, and a
Byzantine majority), ~55k ops, ~950 injected WAL faults, no oracle violation or abort; `fuzz_timed_execution`
8 seeds x 60 scripts, ~1,200 escrows settled, clean (and it caught a planted refund bug);
`formal/timed_release.tla` exhaustive, all four rule mutations violate; `scripts/chaos_devnet.py --nodes 7
--duration 600 --tx-interval 2 --timed-interval 5`: no fork, no stall, 97/100 time-locked transfers opened,
the 3 others forfeited because the harness's own sender spent a body input first (a client race, by design).
Nodes now log every settlement (`timed-settled ... outcome= reason=`).

## Fixed 2026-11-08 (consensus: ingress certifier terms)

| Id | Defect | Fix and tests |
|---|---|---|
| C1 | A lane's designated ingress certifier (`consensus::designated_ingress_certifier`, one committee member per lane per epoch) that is offline or unreachable holds its lane for the rest of the epoch. Nobody else may certify it, so every transaction in that lane, of any type, waits in the mempools until the epoch ends (testnet: 32 blocks, ~1.6 h). A time lock must be included in its epoch, so it is dropped. The header treats one epoch as the bound for a censoring certifier; that is too long for an offline one. Live on testnet-3 2026-11-06 (epoch 3840-3871): validator 061ca02d (behind NAT, never proposes) held lanes 0 and 2; .114 logged ~6,950 `tx-forward-designated-unreachable lane=0\|2 designated=061ca02d` and `tx-reforward-uncertified pending=9`. 9 transactions (std, hlock, inherit, unshield, sweeps) became final only at h=3873, after the epoch change. 3 of 9 time locks from `finalis-nodetest` were lost. No coins were lost. Not fixed on purpose before the 13-validator `finalis-nodetest` window, which measures it. Hit again in testnet-3 nodetest run 2 (2026-11-08): validator 915bc9c1 went offline ~05:00 UTC and held lane 2 for the rest of epoch 4609 (h 4609-4640); .114 had 183 uncertified records and logged ~47,000 `tx-forward-designated-unreachable` relays in 50 minutes; 1 short time lock was lost. | Certifier terms of `ingress_certifier_term_blocks` (2): an `IngressCertificate`'s epoch field is its term's first height (`consensus::ingress_certifier_term_start`), so a new term starts each lane from its finalized tip and old-term leftovers are dropped as at an epoch change. A term's certifier is drawn only from committee members in the `prev_finality_signers` of the last `ingress_certifier_liveness_blocks` (2) finalized transitions (finalized data, so every node agrees; a node without it does not certify). At a term change the new certifier certifies at once. While a certifier is unreachable a record is relayed to the other validators once per term, not on every 5 s pass. Both parameters are in the handshake fingerprint. T=2/W=2 chosen over 4/4 on chaos data (7 nodes, 900 s, crash mix, seed 11, locks 4 blocks ahead): 0 of 153 time locks lost vs 2 of 160; payment p95 finality 9.2 s vs 5.5 s. Tests: `test_tx_final_within_epoch_when_designated_certifier_offline` (now gating), `test_ingress_certifiers_agree_across_nodes_and_skip_a_stopped_validator`, `test_frontier_lane_prefix_requires_the_certifier_term_of_the_block`, `test_ingress_certifier_terms_tile_each_epoch`, `test_designated_ingress_certifier_is_drawn_from_live_committee_members`, `test_unreachable_certifier_relay_happens_once_per_term`. Invariants I1-I3 (`docs/INVARIANTS.md`). |

## Fixed 2026-11-04 (verification pass, none consensus)

| Id | Defect | Fix and tests |
|---|---|---|
| L1 | The lightserver mapped a transient node refusal (`timed verify rate limited`, `timed pool full`, `no canonical state`) to `tx_invalid` / `retry_class` `none`, so a wallet dropped a valid transaction. Live: 15 rejects in the 2026-11-03 load test. | `node_reject_error_code` maps them to `relay_unavailable` (retryable, `transport`). `test_lightserver_broadcast_reports_transient_node_rejections_as_retryable` (`tests/test_lightserver.cpp`) |
| L2 | An outbound-only node (no `--listen`: the CLI default, and `start.sh` `PUBLIC_NODE=0`, which `testnet/README.md` advises behind carrier-grade NAT) with its bundled lightserver (`--with-lightserver`, `start.sh` default) could not send anything: the lightserver relays `broadcast_tx` to `127.0.0.1:<p2p port>`, where nothing listened, so every send (wallet, CLI, `validator-register`) failed `connect relay peer failed`. Reproduced on a chaos devnet node. | With a bundled lightserver and no `--listen`, the node opens a loopback-only P2P listener (`Node::init`). `test_lightserver_relays_to_an_outbound_only_node` (`tests/test_integration.cpp`); control `test_lightserver_relay_reports_node_mempool_verdict` |
| X1 | Explorer `participant_count` added the input and output address sets, so change back to the sender counted the sender twice. Live: ad911c5a… (one address) reported 2. | `classify_tx_flow` counts distinct addresses. `test_explorer_participant_count_counts_each_address_once` (`tests/test_explorer.cpp`) |
| X2 | Explorer `/api/tx` never set `timestamp` (only transitions did), so every live tx reported `null` and the tx page had no Time row. Live: h=2191 and h=2466. | `fetch_tx_result` takes the finalizing transition's timestamp (cached transition first). `test_explorer_tx_reports_its_transition_timestamp` (`tests/test_explorer.cpp`) |

## Consensus persistence failures (red-team round 2, 2026-10-25, commit 9467c05)

Spec rule broken: TWO_PHASE_FINALITY.md §3.2, safety state is durable before the vote leaves the process.
Faults are injected into one node's RocksDB WAL by `tests/support/storage_fault_injection.cpp` (Linux,
RocksDB builds; the tests compile out elsewhere). `tests/test_storage_faults.cpp` pins the RocksDB
behaviour they rely on.

| Id | Defect | Tests (`tests/test_integration.cpp`) |
|---|---|---|
| D1 | `lock_on_polka_locked` returns true for a lock whose write failed; a later prevote, a re-delivered proposal body, or a live peer's echo emits the precommit | `test_pf_lock_write_failure_new_prevote_must_not_emit_precommit`, `..._proposal_redelivery_must_not_emit_precommit`, `..._on_live_cluster_must_not_emit_precommit`, `..._precommit_must_not_reach_peer` |
| D2 | `local_votes_for_rebroadcast_locked` signs a precommit for the in-memory lock | `test_pf_lock_write_failure_rebroadcast_must_not_sign_precommit` |
| D3 | `reseed_local_votes_locked` (peer-loss / reconnect reset) records a precommit for the in-memory lock | `test_pf_lock_write_failure_peer_loss_reseed_must_not_record_precommit` |
| D4 | after D1, a restart forgets the lock of a precommit that was sent | `test_pf_emitted_precommit_lock_must_survive_restart` |
| D5 | D1 + crash + 1 Byzantine validator: two transitions finalize at one height | `test_pf_lock_write_failure_crash_must_not_allow_conflicting_finality` |
| D6 | the stall rebroadcast sends a prevote whose write failed; after a restart the honest node prevotes another value in that round (slashable `PREVOTE_EQUIVOCATION`) | `test_pf_prevote_write_failure_rebroadcast_must_not_send_prevote`, `test_pf_rebroadcast_prevote_must_be_remembered_after_restart` |
| D7 | `apply_finalized_frontier_effects_locked` updates the runtime state before its (non-durable) batch write and does not undo it when the write fails: the in-memory finalized tip (status, tip replies to peers) advances to a height a restart rolls back (the finalize path itself does not broadcast it: that flag is set only after success) | `test_pf_failed_disk_finalization_is_not_reported_unless_persisted`; fuzz `D7-finality-rollback.bin` |
| R1 | the live finalization path accepts a certificate from a round below the transition's round, the startup derivation rejects it: the node cannot restart. Needs > f signers (outside the BFT fault model) | `test_pf_finalized_state_must_reload_after_restart` (tag `beyond-fault-model`) |
| G1 | design gap: both safety rows missing after a vote restores unrestricted voting | `test_pf_recovery_both_rows_missing_after_precommit_must_not_vote_freely` |
| G2 | design gap: a stale-but-valid primary row wins over a newer mirror | `test_pf_recovery_stale_primary_newer_mirror_must_keep_lock` |

Fuzz reproducers (`fuzz/known_defects/fuzz_consensus_persistence/`, see `fuzz/README.md`):
`D4-precommit-durable.bin`, `D6-prevote-durable.bin`, `D7-finality-rollback.bin`.

### Storage library behaviour (system librocksdb 8.9, Ubuntu package, built with assertions)

| Id | Behaviour | Evidence |
|---|---|---|
| E1 | Mechanism (pinned in P5): the linked Ubuntu `librocksdb8.9` is built without `NDEBUG`, so RocksDB's internal asserts are live. After an ENOSPC WAL failure RocksDB treats the error as recoverable and auto-resumes writes within milliseconds; the next write fails on the WAL again, and the one after appends to the WAL writer that already failed, which trips `assert(sync_without_flush_called_)` in `WritableFileWriter::AssertFalseAndGetStatusForPrevError` (an NDEBUG build returns `IOError("Writer has previous error")` there). So the abort is never the first failing write: it is the third write while the disk stays full, after an auto-resume. Not a caller contract violation (the API allows writing after an error); EIO and sync faults stop writes after the first failure and never abort. Any write could be the first failure (campaign: slashing records, epoch snapshots, finalization, prevote records). **Closed by P5 on our side**: `storage::DB` fences itself on the first failed write or flush of any kind and never calls RocksDB for a write again in that process; the node fail-stops on it. The library itself is unchanged and still aborts when driven this way, and other asserts stay reachable in principle (CMake warns when the found library imports `__assert_fail`). Production consequence before P5: the shipped systemd unit treats SIGABRT as corruption and does not restart. | library: `test_storage_raw_rocksdb_enospc_reuses_failed_wal_writer` (raw RocksDB API: SIGABRT on the 3rd write, asserted as observed); fix: `test_storage_failed_write_fences_every_later_write`, `test_pf_enospc_wal_failure_must_not_abort_node`, `test_pf_failstop_non_safety_write_failure_halts_node` |
| E2 | an ENOSPC on a WAL write while another thread writes left `DB::close()` blocked (shutdown hang). With the P5 write fence the concurrent writer stops reaching RocksDB after the first failure and `close()` returns (200 cycles, every mode); the RocksDB behaviour without the fence is not re-tested | `test_storage_enospc_wal_fault_with_concurrent_writer_closes` (renamed from `..._hangs_close`; asserts the new behaviour) |

### Fail-stop (remediation P2, `docs/reports/CONSENSUS_PERSISTENCE_REMEDIATION_DESIGN.md`)

A failed write of the consensus safety row (vote lock, prevote record, valid polka) sets
`Node::safety_storage_failed_` and fences the DB under `mu_`; every validator-key signature goes
through `Node::sign_consensus_locked` / `vrf_prove_consensus_locked`, which refuse afterwards; the
consensus send helpers, the stall rebroadcast and the reseed send nothing; the event loop exits;
`Node::stop()` skips peers / addrman / flush; `finalis-node` exits 75 with a 30 s watchdog. Tests
`test_pf_failstop_*` (tag `fail-stop`), `test_storage_write_fence_blocks_every_write`,
`test_failstop_validator_key_signing_has_one_guarded_entry`; fuzz oracle `signed-after-fail-stop`.
Not covered by P2 alone: the finalization batch (D7) and the quorum-1 self-vote (H1), closed by P3
and P7. Two D-tests now see fail-stop and changed only their
controls: D3 probes the vote tracker instead of the (now empty) rebroadcast set; D6's
`..._remembered_after_restart` control 1 accepts "fail-stopped with an empty rebroadcast set" in place
of "the stall rebroadcast reached the observer".

### Durable finalization (remediation P3)

`apply_finalized_frontier_effects_locked` stages the whole finalization batch, writes it with
`write_batch_durable` and publishes only after success: the hydrated runtime fields are held aside
(`take_` / `restore_canonical_runtime_locked`) and put back exactly on failure; mempool, round and
vote state, safety-row memory and the epoch closeout run only after the write; a failed write enters
P2 fail-stop as `finalization height=H`. Tests: `test_pf_failed_disk_finalization_is_not_reported_unless_persisted`
(rewritten: the finalization batch is the first failing write; status, GET_FINALIZED_TIP replies and
TRANSITION broadcasts observed), `test_pf_failed_disk_delivered_finalization_is_not_reported`,
`test_pf_successful_finalization_is_durable_across_restart`. Fail-stop cannot act on a RocksDB abort
(E1): the process is gone before the write returns. The D6a control (`test_pf_prevote_write_failure_rebroadcast_must_not_send_prevote`)
was self-fulfilling (its probe injected the marker it then found as a duplicate); it now reads the
spy's vote tracker, and on a fail-stopped target checks the empty rebroadcast set instead.

### Storage hardening (remediation P5)

Policy after a storage error: the first failed write or flush through `storage::DB` (any kind:
batch, durable batch, put, put_many, erase, flush; RocksDB or file backend) fences the DB with that
error (`DB::write_fence_reason`). Every later write returns false without reaching the engine, also
after the disk recovers or RocksDB auto-resumes; reads keep working; only a reopen (process restart)
lifts it. The node treats a fenced DB as halted at once (`Node::safety_storage_failed()`: no
signature, no consensus send), and the event loop enters fail-stop as `storage-write: <first error>`
(safety writes and finalization enter it directly with their own operation name), then the process
exits 75. A closed DB (`close()`) is not an error. A RocksDB abort (SIGABRT) is not a fail-stop: the
process dies before any of this runs.

Build: RocksDB is required (configure fails without it). The file backend rewrites `kv.bin` in place
without fsync or rename and is not crash-durable; it is selectable only with
`-DFINALIS_ALLOW_FILE_BACKEND=ON` (ClusterFuzzLite), and a `finalis-node` built that way exits 78 at
startup. Configure warns when the found librocksdb has assertions enabled; the distro packages
(Ubuntu `librocksdb8.9`) do. A release (NDEBUG) RocksDB build for validators is not part of P5.

Formal model: `formal/two_phase_finality_persistence.tla` (current code violates `Agreement`; the
"change memory only after a successful write" fix passes).
