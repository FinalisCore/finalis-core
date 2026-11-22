# Threat Model and Launch Checklist

This file is the bootstrap launch go/no-go checklist for the current
`finalis-core` implementation.

It is intentionally operational. Every item below exists because the repo now
has real failure modes that must be checked before calling a bootstrap launch
healthy:

- embedded genesis drift versus canonical `mainnet/genesis.bin`
- `chain_id_ok=false` on live RPC
- wallet history versus UTXO mismatch
- mobile submitted-to-finalized reconciliation lag
- explorer rendering drift from lightserver truth
- exchange tooling built against stale field names

Use this together with:

- [GENESIS_SPEC.md](GENESIS_SPEC.md)
- [MAINNET_PLAN.md](MAINNET_PLAN.md)
- [../docs/MAINNET.md](../docs/MAINNET.md)
- [../docs/integrations/EXCHANGE_INTEGRATION.md](../docs/integrations/EXCHANGE_INTEGRATION.md)

## 0. Consensus Readiness Gate

Everything below checks that a launch is wired correctly. This gate checks that the protocol is
ready to be launched at all. It comes first: until it passes, the network is a testnet, and public
material must not call it a live mainnet.

Pass conditions:

- External review: at least one reviewer independent of the maintainer has reviewed
  [../docs/spec/TWO_PHASE_FINALITY.md](../docs/spec/TWO_PHASE_FINALITY.md), the TLA+ model in
  [../formal/](../formal/) and the node's consensus implementation. The review and the response
  to every finding are published.
- Model check: the TLA+ finality model passes at the bounds stated in the spec.
- Chaos campaign on the release binaries (`scripts/chaos_devnet.py`, 7 nodes, 30 min per seed):
  - at least 10 seeds with `--byzantine 2` and 5 seeds with `--byzantine 0 --fault-mix crash`
  - 0 forks, 0 runs that fail to converge (exit 0 on every seed)
  - 0 lost payments classified `dropped` that are not explained by a rejection at submission
  - reports archived with the release
- Fuzzing: `fuzz_p2p_frame`, `fuzz_tx_parse`, `fuzz_consensus_msgs`, `fuzz_consensus_node`, `fuzz_smt`,
  `fuzz_confidential`, `fuzz_wire_codecs` and `fuzz_sync` run clean under
  ASan/UBSan on the release commit, both as smoke binaries (GitLab `build-and-test`) and as libFuzzer
  targets built with `.clusterfuzzlite/build.sh`, with no open crash. The ClusterFuzzLite workflows ran on
  GitHub, which is gone since 2026-11-12; until OSS-Fuzz runs them, a hand-run campaign on the release
  commit must cover this.
- Bootstrap launch model ([MAINNET_PLAN.md](MAINNET_PLAN.md#launch-model)): genesis names exactly one
  validator, the maintainer's published bootstrap key; the faucet rules for joiners' bonds are
  published; the explorer shows, from block 0, how many validators are active and how many of them
  the maintainer runs (one).

Launch blocker:

- any fork or non-converging chaos seed on the release binaries
- an unresolved consensus finding from the external review
- a genesis that names any validator besides the published bootstrap key

## 1. Threat Model

The current bootstrap threat surface is:

- genesis mismatch between published artifacts and embedded mainnet bytes
- node DB reuse across incompatible genesis histories
- seed / peer divergence at the same finalized height
- stale client assumptions about finalized identity fields
- wallet local-state drift after finalized transaction inclusion
- exchange settlement logic that confuses relay admission with settlement
- operator launch with local validator not recognized by availability/runtime

The first serious launch rule is:

- do not trust any endpoint unless `chain_id_ok=true`

The second is:

- do not treat `broadcast_tx` acceptance, mempool presence, or submitted local
  state as settlement

The third is:

- after a deliberate genesis reset, every validator / wallet / explorer /
  lightserver instance must start from wiped chain state

## 2. Genesis Integrity Gate

Before launch, reproduce the canonical genesis artifacts:

```bash
./build/finalis-cli genesis_build --in mainnet/genesis.json --out mainnet/genesis.bin
./build/finalis-cli genesis_hash --in mainnet/genesis.bin
./build/finalis-cli genesis_verify --json mainnet/genesis.json --bin mainnet/genesis.bin
```

Pass condition:

- `genesis_verify` returns `verified=1`
- the reported `genesis_hash` is the one you intend to launch

Reset gate:

- old mainnet DBs are wiped before first startup on the new genesis

Then verify that embedded mainnet bytes match the canonical binary:

```bash
python3 scripts/genesis_to_cpp.py --in mainnet/genesis.bin --out src/genesis/embedded_mainnet.cpp
cmake --build build -j
```

Pass condition:

- the rebuilt node/lightserver reports the same `genesis_hash` as
  `mainnet/genesis.bin`
- a fresh `get_status` returns `chain_id_ok=true`

This gate exists because a stale `src/genesis/embedded_mainnet.cpp` can cause a
live node to report `chain_id_ok=false` even when `mainnet/genesis.json` and
`mainnet/genesis.bin` are internally correct.

## 3. Bootstrap Validator Identity Gate

After starting the bootstrap node, check:

```bash
curl -s http://127.0.0.1:19444/rpc \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"get_status","params":{}}' | jq
```

Pass condition:

- `network_name = "mainnet"`
- `chain_id_ok = true`
- `sync.mode = "finalized_only"`
- `availability.local_operator.known = true`
- `availability.local_operator.pubkey` matches the intended bootstrap operator

Launch blocker:

- `chain_id_ok=false`
- `availability.local_operator.known=false` on the intended bootstrap node
- local validator pubkey is not present in the intended genesis validator set

## 4. Lightserver Settlement Gate

The current authoritative exchange / wallet methods are:

- `get_status`
- `validate_address`
- `get_history_page`
- `get_utxos`
- `get_tx_status`
- `get_tx`
- `broadcast_tx`

Run the exchange sanity script against at least one endpoint:

```bash
scripts/exchange_sanity_test.sh --rpc http://127.0.0.1:19444/rpc
```

If you have a known finalized txid:

```bash
scripts/exchange_sanity_test.sh \
  --rpc http://127.0.0.1:19444/rpc \
  --txid <known-finalized-txid>
```

Pass condition:

- `get_status` contains stable finalized-state fields
- finalized height does not regress across repeated polls
- a known txid returns:
  - `status = "finalized"`
  - `finalized = true`
  - `credit_safe = true`

Confidential-surface rule:

- tx/finalization surfaces may show confidential-capable transactions
- public launch tooling must not assume confidential outputs expand into
  transparent amount/address fields

## 5. Endpoint Agreement Gate

For at least two monitored endpoints, compare:

- `network_name`
- `network_id`
- `genesis_hash`
- `chain_id_ok`
- `finalized_height`
- `finalized_transition_hash`

Pass condition:

- same `network_name`, `network_id`, and `genesis_hash`
- `chain_id_ok=true` on all trusted endpoints
- same `finalized_transition_hash` at the same `finalized_height`

Launch blocker:

- same finalized height with different finalized transition hash
- any trusted endpoint still reporting `chain_id_ok=false`

## 6. Desktop Wallet Balance Gate

The desktop wallet must be checked against backend truth, not only UI output.

For the exact wallet address under test:

```bash
curl -s http://127.0.0.1:19444/rpc \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"validate_address","params":{"address":"<wallet-address>"}}' | jq
```

Take `scripthash_hex` from that result, then run:

```bash
curl -s http://127.0.0.1:19444/rpc \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":2,"method":"get_utxos","params":{"scripthash_hex":"<scripthash_hex>"}}' | jq

curl -s http://127.0.0.1:19444/rpc \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":3,"method":"get_history_page","params":{"scripthash_hex":"<scripthash_hex>","limit":20}}' | jq
```

Pass condition:

- desktop `Available balance` matches finalized unspent outputs from
  `get_utxos`
- desktop Activity is explainable by finalized history from
  `get_history_page`
- desktop stale/freshness markers are explainable after endpoint outages

Important interpretation rule:

- non-empty history with empty UTXOs is valid if the address has historical
  finalized activity but no current unspent outputs

## 7. Mobile Submitted-to-Finalized Gate

Submit a real transaction from mobile, record the `txid`, then verify:

```bash
curl -s http://127.0.0.1:19444/rpc \
  -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":4,"method":"get_tx_status","params":{"txid":"<txid>"}}' | jq
```

Pass condition:

- backend eventually reports:
  - `status = "finalized"`
  - `finalized = true`
  - `credit_safe = true`
- on mobile, after foreground resume or manual refresh:
  - submitted count drops appropriately
  - reserved balance no longer includes the finalized spend
  - visible activity no longer remains stuck as local submitted-only state

Launch blocker:

- backend finalized truth is present, but the shipping mobile build leaves the
  tx indefinitely in submitted/reserved state

## 8. Explorer and Lightserver Surface Gate

Explorer must match lightserver truth for finalized identity and committee
state.

Check:

- `/api/status`
- `/api/committee`
- `/api/tx/<txid>`
- `/api/transition/<height_or_hash>`
- `/api/address/<address>`

Pass condition:

- explorer status reflects:
  - `finalized_height`
  - `finalized_transition_hash`
  - `chain_id_ok`
  - adaptive checkpoint fields
- explorer committee view reflects the current finalized checkpoint and verbose
  committee metadata
- explorer does not rely on stale routes or stale field names
- explorer cached-vs-live provenance and freshness surfaces are explainable
- confidential tx pages do not invent transparent amount/address fields

## 9. Exchange Settlement Gate

Before declaring bootstrap launch ready for exchange-facing integration, verify:

- `validate_address` returns stable:
  - `normalized_address`
  - `server_network_match`
  - `script_pubkey_hex`
  - `scripthash_hex`
- `get_history_page` discovers finalized deposits
- `get_tx_status` returns finalized settlement truth
- `get_tx` allows output/value/script inspection
- `get_utxos` matches finalized exchange-controlled wallet state
- `broadcast_tx` is treated as submission only

Exchange pass condition:

- deposit crediting is driven by finalized visibility only
- withdrawal completion is driven by finalized visibility only
- no settlement workflow depends on:
  - mempool visibility
  - `accepted_for_relay`
  - confirmation counting

## 10. Current Go / No-Go Checklist

Mark every item before calling bootstrap launch healthy:

- [ ] consensus readiness gate (section 0) passes: external review published with findings
      resolved, chaos campaign clean on the release binaries, fuzz targets clean
- [ ] genesis names only the published bootstrap validator key; faucet rules published
- [ ] `mainnet/genesis.json` and `mainnet/genesis.bin` reproduce cleanly
- [ ] embedded genesis was regenerated from the canonical binary before the
      release build
- [ ] bootstrap node reports `chain_id_ok=true`
- [ ] intended bootstrap validator is recognized as `availability.local_operator.known=true`
- [ ] trusted endpoints agree on `finalized_height` and `finalized_transition_hash`
- [ ] desktop wallet available balance matches `get_utxos`
- [ ] desktop wallet activity is explainable by `get_history_page`
- [ ] mobile submitted txs reconcile out of local submitted/reserved state once
      `get_tx_status` becomes finalized
- [ ] explorer status and committee views match lightserver truth
- [ ] exchange sanity script passes against the intended public RPC endpoint(s)
- [ ] exchange operators understand that `accepted_for_relay` is not settlement
- [ ] no trusted endpoint in production monitoring reports `chain_id_ok=false`

If any item above fails, do not call the bootstrap launch healthy.

## 11. Launch-Period Follow-Ups

These do not block launch. Track them during the launch period:

- [ ] OSS-Fuzz application submitted (`projects/finalis-core/` with `project.yaml`, `Dockerfile`,
      `build.sh` in google/oss-fuzz). Before applying:
  - fuzz targets are libFuzzer entry points (`LLVMFuzzerTestOneInput`), not random-byte loops
    (done: every target in `fuzz/`; `.clusterfuzzlite/build.sh` is the OSS-Fuzz build script)
  - targets cover confidential tx and proof verification, block/certificate decoding and sync
    `TRANSITION` decoding, in addition to the existing three
  - `project.yaml` security contact matches [../SECURITY.md](../SECURITY.md)
  - maintainers can fix reported bugs within the 90-day public disclosure window
