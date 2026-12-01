# Finalis Exchange Integration Guide

This document describes the current live exchange integration model for
`finalis-core`.

Finalis exposes finalized-state settlement surfaces. Exchange accounting should
use finalized state only.

The exchange rule is:

- credit deposits only from finalized visibility
- complete withdrawals only from finalized visibility
- treat relay admission as submission only, not settlement

Confidential transaction rule:

- finalized confidential transaction presence may be visible through status and
  tx lookup
- confidential amounts and recipient semantics must not be interpreted as
  transparent-style public fields unless your own wallet constructed or
  decrypted them locally

There is no exchange-side confirmation-count model after finalization and no
ordinary reorg-rollback branch in accounting logic.

Current mainnet identity for onboarding cross-checks:

- `network_name = mainnet`
- `network_id = fe561911730912cced1e83bc273fab13`
- `genesis_hash`: published at launch (mainnet has not launched)
- `magic = 0x499602D2`

Use this with:

- [EXCHANGE_API_EXAMPLES.md](EXCHANGE_API_EXAMPLES.md)
- [EXCHANGE_CHECKLIST.md](EXCHANGE_CHECKLIST.md)
- [EXCHANGE_CERTIFICATION_PACK.md](EXCHANGE_CERTIFICATION_PACK.md)
- [EXCHANGE_OPERATOR_RUNBOOK.md](EXCHANGE_OPERATOR_RUNBOOK.md)
- [PARTNER_API_V1.md](PARTNER_API_V1.md)
- [PARTNER_API_COMPATIBILITY_POLICY.md](PARTNER_API_COMPATIBILITY_POLICY.md)
- [PARTNER_API_CHANGELOG.md](PARTNER_API_CHANGELOG.md)
- [PARTNER_API_DEPRECATIONS.md](PARTNER_API_DEPRECATIONS.md)
- [PARTNER_SLO.md](PARTNER_SLO.md)
- [MAINNET.md](../MAINNET.md)

## 1. Authoritative interfaces

Primary integration surface:

- `finalis-lightserver` JSON-RPC

Optional secondary surface:

- `finalis-explorer` finalized-only REST wrapper

Build exchange automation against lightserver. Explorer is useful for thin REST
consumers and human support tooling, but it is not the canonical contract.

## 2. Recommended deployment shape

Recommended minimum:

- 1 primary `finalis-node`
- 1 secondary `finalis-node`
- 2 monitored `finalis-lightserver` endpoints backed by those nodes

Optional:

- 1 thin `finalis-explorer` instance for support-facing REST/HTML access

Exchanges should compare finalized identity across at least two trusted
lightserver endpoints before enabling automated crediting.

## 3. Canonical methods

Core methods:

- `get_status`
- `validate_address`
- `get_history_page`
- `get_history_page_detailed`
- `get_utxos`
- `get_tx_status`
- `get_tx`
- `broadcast_tx`

Operationally useful:

- `get_committee`
- `get_transition`
- `get_transition_by_height`
- `get_adaptive_telemetry`

Exchange settlement does not require adaptive telemetry, but it may be useful
for operator diagnostics.

Current public transaction subset may include:

- legacy transparent `Tx`
- confidential-capable `TxV2`

## 4. Status and endpoint agreement

Use `get_status` for:

- network identity checks
- finalized height checks
- finalized transition hash checks
- sync health checks
- endpoint agreement checks

Important live fields:

- `network_name`
- `network_id`
- `genesis_hash`
- `protocol_version`
- `version`
- `wallet_api_version`
- `tip.height`
- `tip.transition_hash`
- `finalized_tip.height`
- `finalized_tip.transition_hash`
- `finalized_height`
- `finalized_transition_hash`
- `sync.mode = "finalized_only"`
- `healthy_peer_count`
- `established_peer_count`
- `observed_network_finalized_height`
- `finalized_lag`
- `bootstrap_sync_incomplete`
- `peer_height_disagreement`

Adaptive observability fields may also be present under:

- `availability.adaptive_regime`
- `adaptive_telemetry_summary`

These are operational diagnostics. Exchanges do not need them for deposit
crediting or withdrawal completion.

Endpoint agreement rule:

- same `network_name`, `network_id`, `genesis_hash`
- same `finalized_height`
- same `finalized_transition_hash`

If two endpoints report the same finalized height but different
`finalized_transition_hash`, stop automated settlement and investigate.

If any endpoint reports a different `network_id` or `genesis_hash`, treat it
as a different network immediately, even if hostnames or ports look familiar.

## 5. Deposit model

Recommended deposit flow:

1. validate deposit addresses with `validate_address`
2. store returned `scripthash_hex`
3. poll `get_history_page`, `get_history_page_detailed`, and/or `get_tx_status`
4. when a deposit transaction is finalized, validate the credited output
5. credit exactly once

Canonical credit rule:

- `get_tx_status.result.finalized = true`
- `get_tx_status.result.credit_safe = true`
- credited output matches the exchange-controlled script/value expectation

Equivalent finalized-history rule:

- finalized transaction appears in `get_history_page`
- or `get_history_page_detailed`
- exchange validates the expected output from `get_tx`

Do not credit from:

- user-reported relay visibility
- explorer screenshots alone
- `broadcast_tx` output
- mempool admission

A finalized slice can carry transactions that execution rejects (invalid
spend, double spend). They move no funds. `get_tx_status` reports them as
`"status": "rejected"` with `credit_safe: false`, and they never appear in
address history or `get_tx`. Never credit anything but `credit_safe: true`.

### Transparent deposits only

Accept deposits to transparent addresses only. A confidential output pays a
one-time key with a hidden amount: recognising it needs the receiver's wallet
keys and the encrypted memo, and no exchange-facing API exposes that. A user
cannot send confidential value to a transparent address by mistake, so ask
users to unshield (confidential -> transparent) to their deposit address.

An unshield deposit is a `TxV2` paying a transparent output. It is credited
exactly like a `Tx`: it appears in `get_history_page`, `get_utxos` and
`get_tx_status`, and `get_tx` returns `"tx_version": 2`, the public `fee` and
`decoded_outputs`, where confidential outputs read
`"decoded_kind": "confidential"` with null amount and address. Validate the
transparent output that pays your script, exactly as for a `Tx`.

### Locked outputs are not deposits

A height-locked or inheritance-locked output naming your address appears in
your address history, `get_utxos` and balance, but it is not spendable like a
normal coin. You cannot spend a height lock before its unlock height, and the
owner of an inheritance lock can spend it away from you at any height. Compare
the output's full script with your exact P2PKH script before crediting, and do
not credit from a history entry or balance change alone.

A timed envelope is not a deposit either: credit only its opened transfer, once
that transfer itself is finalized and `credit_safe`.

## 6. Withdrawal model

Recommended withdrawal flow:

1. construct transactions from finalized UTXO state
2. submit with `broadcast_tx`
3. persist:
   - returned `txid`
   - full broadcast result
   - endpoint used
   - internal withdrawal reference
4. poll `get_tx_status(txid)`
5. mark complete only after finalized visibility

Interpretation of `broadcast_tx`:

- `accepted=true` and `status="accepted_for_relay"` means the serving node's mempool
  accepted the transaction; it is not finalized yet
- `accepted=false` with a tx error code is that node's mempool verdict, which can be
  stricter than the lightserver's own finalized-state check (for example
  `tx_conflict_in_mempool`, or `tx_missing_or_unconfirmed_input` while the node syncs)
- `error_code=relay_unavailable` means no verdict was received, so the node may hold the transaction: never
  replace it with a new payment from other coins (`docs/spec/TX_SUBMISSION.md`); resubmitting the same
  signed transaction is safe

Explorer `GET /api/v1/tx/<txid>` answers 404 until the transaction is finalized. The error
code says why: `not_final` (certified for ordering, submitted but not final), `rejected`
(final, rejected at execution, moved no funds) or `not_found`. The batch status endpoint
reports the same values in `status`.
- `finalized` in the broadcast result is always `false`
- completion still comes from finalized lookup

## 7. Address and Wallet Reconciliation

Use `get_history_page` for deterministic finalized paging.

Use `get_history_page_detailed` when the integration wants direction and net
amount context from finalized history expansion.

Use `get_utxos` for:

- finalized exchange-controlled wallet balance reconstruction
- finalized withdrawal input selection
- internal balance reconciliation

Reconciliation rule:

- internal accounting
- finalized history
- finalized UTXO state

must agree.

## 8. Explorer REST surface

Explorer is optional. Current relevant routes are:

- `/api/status`
- `/api/committee`
- `/api/tx/<txid>`
- `/api/transition/<height_or_hash>`
- `/api/address/<address>`
- `/api/search?q=<query>`
- `/api/v1/status`
- `/api/v1/transactions/status:batch`
- `/api/v1/withdrawals`
- `/api/v1/withdrawals/<id>`
- `/api/v1/events/finalized`
- `/api/v1/fees/recommendation`

Do not build against non-existent or stale routes such as `/api/block/...`.

Explorer field names are similar to lightserver but not identical. When the
same integration is possible through lightserver, prefer lightserver.

Explorer may mark data as cached finalized snapshot versus fresh RPC. That is a
provenance signal, not a settlement distinction; finalized identity is still
the accounting truth.

Partner gateway notes:

- `/api/v1` supports partner-scoped auth, idempotent withdrawal submission, and
  replayable finalized events
- multi-tenant auth can be configured via partner registry with per-partner
  `api_key`, `active_secret`, optional `next_secret` (rotation), per-partner
  rate limits, and optional webhook settings
- finalized withdrawals can be consumed via pull (`/api/v1/events/finalized`)
  and optional signed webhook delivery with retries

## 9. Failure handling

### Broadcast accepted but not finalized

Meaning:

- relay admission succeeded
- settlement has not happened yet

Action:

- keep polling finalized state
- do not mark the withdrawal complete yet

### Transaction not found after broadcast

Meaning:

- still not finalized
- or never propagated successfully despite submission

Action:

- keep the withdrawal operationally pending
- reconcile by `txid` against finalized state
- do not classify it as settled

### RPC unavailable

Action:

- fail over to another trusted finalized endpoint
- alert operators
- pause automated settlement if no trusted finalized endpoint remains

### Endpoint divergence

Action:

- compare `finalized_height` and `finalized_transition_hash`
- if they diverge at the same finalized height, stop automated crediting and
  investigate immediately

## 10. Integration contract

For exchanges, the authoritative settlement contract is:

- `get_status` for identity and finalized-tip health
- `get_history_page` / `get_history_page_detailed` for finalized deposit discovery
- `get_tx_status` for finalized transaction state
- `get_tx` for finalized payload inspection
- `get_utxos` for finalized exchange-controlled wallet state
- `broadcast_tx` for submission only

Everything else is operational convenience.

Terminology note:

- `treasury` in exchange operations means your own exchange-controlled hot,
  warm, or withdrawal wallet set
- it does not refer to the protocol-native reserve used by consensus economics
