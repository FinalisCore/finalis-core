# CONFIDENTIAL_UTXO_SPEC

## 1. Scope

This document defines a concrete repository-facing implementation plan for
confidential UTXOs in Finalis Core.

`TxV2` is valid from genesis; there is no activation height. It specifies:

- header and source file layout
- exact C++ struct placement by file
- parser and serializer signatures
- validator pipeline integration points
- mempool scoring and admission changes
- wallet and explorer integration boundaries
- activation-height ownership

This specification is written against the current repository layout:

- [src/utxo/tx.hpp](../../src/utxo/tx.hpp)
- [src/utxo/tx.cpp](../../src/utxo/tx.cpp)
- [src/utxo/validate.hpp](../../src/utxo/validate.hpp)
- [src/utxo/validate.cpp](../../src/utxo/validate.cpp)
- [src/mempool/mempool.hpp](../../src/mempool/mempool.hpp)
- [src/mempool/mempool.cpp](../../src/mempool/mempool.cpp)
- [src/node/node.cpp](../../src/node/node.cpp)
- [apps/finalis-wallet/](../../apps/finalis-wallet/)
- [apps/finalis-explorer/main.cpp](../../apps/finalis-explorer/main.cpp)

The design goal is:

- confidential output amounts
- one-time recipient keys per receive request, recoverable from the account secrets (§3.2)
- deterministic replay
- bounded validator cost
- no trusted setup

Non-goals for v1:

- sender anonymity
- ring signatures
- nullifier-based shielded pools
- recursive proofs

## 2. New File Layout

### 2.1 Crypto

Add:

- [src/crypto/confidential.hpp](../../src/crypto/confidential.hpp)
- [src/crypto/confidential.cpp](../../src/crypto/confidential.cpp)
- [src/wallet/confidential_keys.hpp](../../src/wallet/confidential_keys.hpp)
- [src/wallet/confidential_keys.cpp](../../src/wallet/confidential_keys.cpp)

Do not introduce separate `pedersen.hpp` and `rangeproof.hpp` public entry
points in v1. The consensus-facing code should consume one repository-owned
wrapper API that hides the external proof library boundary and keeps the
consensus interface narrow.

Rationale:

- avoids leaking proof-library details into validation code
- keeps activation- and transcript-relevant rules centralized
- reduces future migration surface if another range proof (for example Bulletproofs+) ever replaces
  the Borromean range proofs used today (`secp256k1_rangeproof_*`, `src/crypto/confidential.cpp`)

### 2.2 UTXO

Add:

- [src/utxo/confidential_tx.hpp](../../src/utxo/confidential_tx.hpp)
- [src/utxo/confidential_tx.cpp](../../src/utxo/confidential_tx.cpp)

Modify:

- [src/utxo/tx.hpp](../../src/utxo/tx.hpp)
- [src/utxo/tx.cpp](../../src/utxo/tx.cpp)
- [src/utxo/validate.hpp](../../src/utxo/validate.hpp)
- [src/utxo/validate.cpp](../../src/utxo/validate.cpp)
- [src/utxo/signing.hpp](../../src/utxo/signing.hpp)
- [src/utxo/signing.cpp](../../src/utxo/signing.cpp)

### 2.3 Mempool

Modify:

- [src/mempool/mempool.hpp](../../src/mempool/mempool.hpp)
- [src/mempool/mempool.cpp](../../src/mempool/mempool.cpp)

### 2.4 Node / Runtime

Modify:

- [src/node/node.hpp](../../src/node/node.hpp)
- [src/node/node.cpp](../../src/node/node.cpp)
- [src/common/network.hpp](../../src/common/network.hpp)
- [src/common/network.cpp](../../src/common/network.cpp)

### 2.5 Wallet / Explorer

Modify:

- [apps/finalis-wallet/wallet_store.hpp](../../apps/finalis-wallet/wallet_store.hpp)
- [apps/finalis-wallet/wallet_store.cpp](../../apps/finalis-wallet/wallet_store.cpp)
- [apps/finalis-wallet/wallet_window.hpp](../../apps/finalis-wallet/wallet_window.hpp)
- [apps/finalis-wallet/wallet_window.cpp](../../apps/finalis-wallet/wallet_window.cpp)
- [apps/finalis-wallet/widgets/send_page.hpp](../../apps/finalis-wallet/widgets/send_page.hpp)
- [apps/finalis-wallet/widgets/send_page.cpp](../../apps/finalis-wallet/widgets/send_page.cpp)
- [apps/finalis-wallet/widgets/receive_page.hpp](../../apps/finalis-wallet/widgets/receive_page.hpp)
- [apps/finalis-wallet/widgets/receive_page.cpp](../../apps/finalis-wallet/widgets/receive_page.cpp)
- [apps/finalis-wallet/widgets/activity_page.hpp](../../apps/finalis-wallet/widgets/activity_page.hpp)
- [apps/finalis-wallet/widgets/activity_page.cpp](../../apps/finalis-wallet/widgets/activity_page.cpp)
- [apps/finalis-explorer/main.cpp](../../apps/finalis-explorer/main.cpp)

### 2.6 Tests

Add:

- [tests/test_confidential_tx.cpp](../../tests/test_confidential_tx.cpp)
- [tests/test_wallet_confidential_keys.cpp](../../tests/test_wallet_confidential_keys.cpp)
- [tests/test_wallet_send_policy.cpp](../../tests/test_wallet_send_policy.cpp)
- [tests/test_wallet_store.cpp](../../tests/test_wallet_store.cpp)
- [tests/test_wallet_widgets.cpp](../../tests/test_wallet_widgets.cpp)

Modify:

- [tests/test_protocol_scope.cpp](../../tests/test_protocol_scope.cpp)
- [tests/test_frontier_replay.cpp](../../tests/test_frontier_replay.cpp)

## 3. Consensus-Owned Crypto Wrapper

### 3.1 File: `src/crypto/confidential.hpp`

This file owns the consensus-visible cryptographic objects.

```cpp
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

#include "common/types.hpp"

namespace finalis::crypto {

struct Commitment33 {
  std::array<std::uint8_t, 33> bytes{};
  bool operator==(const Commitment33&) const = default;
};

struct ProofBytes {
  Bytes bytes;
  bool operator==(const ProofBytes&) const = default;
};

struct ScanTag {
  std::uint8_t value{0};
  bool operator==(const ScanTag&) const = default;
};

struct Blind32 {
  std::array<std::uint8_t, 32> bytes{};
  bool operator==(const Blind32&) const = default;
};

struct ConfidentialOutputSecrets {
  std::uint64_t amount{0};
  Blind32 value_blind{};
};

bool confidential_crypto_init();
bool commitment_is_canonical(const Commitment33& commitment);
Commitment33 transparent_amount_commitment(std::uint64_t amount);
std::optional<Commitment33> add_commitments(std::span<const Commitment33> commitments);
std::optional<Commitment33> subtract_commitments(const Commitment33& lhs, const Commitment33& rhs);

bool verify_output_range_proof(const Commitment33& commitment, const ProofBytes& proof);
bool verify_output_range_proofs_batch(std::span<const Commitment33> commitments,
                                      std::span<const ProofBytes> proofs);

std::size_t range_proof_verify_weight(const ProofBytes& proof);

}  // namespace finalis::crypto
```

### 3.2 Receive keys: `src/wallet/confidential_keys.hpp`

There is no reusable stealth address. A receiver hands out one **receive request** per payment
(`scconfreq1:` URI) carrying `one_time_pubkey`, `ephemeral_pubkey`, `scan_tag` and the memo key. The
keys of request `i` of an account (view secret `v`, spend secret `s`, `S = s*G`) are deterministic:

```text
t_i              = hash_to_scalar("FINALIS/conf-request/tweak/v1",     v, i)
one_time_pubkey  = S + t_i*G
one_time_secret  = s + t_i  (mod n)
ephemeral_pubkey = hash_to_scalar("FINALIS/conf-request/ephemeral/v1", v, i) * G
scan_tag         = tagged_hash("FINALIS/conf-request/scan-tag/v1", v, i)[0]
memo_key         = tagged_hash("FINALIS/conf-request/memo/v1",     v, i)

tagged_hash(tag, v, i, c) = SHA256(SHA256(tag) || SHA256(tag) || v || le32(i) || u8(c)), c = 0
hash_to_scalar            = tagged_hash with c = 0, 1, ... until the result is in [1, n)
```

Wallet-created accounts take `(v, s)` from the wallet's 32-byte key seed, so backing up that key
recovers every created account. Account `a`:

```text
v = hash_to_scalar("FINALIS/conf-account/view/v1",  seed, a)
s = hash_to_scalar("FINALIS/conf-account/spend/v1", seed, a)
```

This is hardened: the seed enters only through a hash, so one account's secrets reveal neither the
seed nor any other account. Creating an account takes the lowest `a` not yet in the wallet, and
importing the wallet key adds account 0 and scans for it, so re-creating after a restore brings back
accounts in order. Accounts imported from raw `(v, s)` stay outside this scheme and need their own
backup.

Properties:

- **Recovery.** `(v, s)` re-derives every request. The wallet matches an imported `TxV2` against
  stored requests and, failing that, against derived requests `0 .. next_request_index + 100`, so a
  wallet restored from its account secrets recognises and can spend coins paid to old requests.
  The wallet finds them by chain scan (`get_confidential_history_page`).
- **Watch-only.** `(v, S)` derives every public part and the memo key: it recognises incoming coins
  and decrypts their amounts, but cannot spend.
- **Unlinkability.** Distinct requests have unrelated keys to anyone without `v`. Paying one request
  twice links those two payments; issue a new request per payment.
- **Caveat** (non-hardened derivation, as in BIP32): one leaked `one_time_secret` together with `v`
  yields `s`. One-time secrets are stored and protected like `s`.

Consensus sees only the output fields; the derivation is a wallet convention and can change without
a protocol change. Known-answer vectors are pinned in `tests/test_wallet_confidential_keys.cpp`.

**Output blinds and the recovery memo.** Value blinds are derived, never sampled directly. The
sender draws a fresh 32-byte `blind_seed` per output and uses

```text
blind = hash_to_scalar("FINALIS/conf-output/blind/v1", blind_seed || one_time_pubkey)
```

The recovery memo (version 2, `nonce[12] || AES-256-GCM(le32 version || le64 amount ||
blind_seed) || tag[16]`, AAD `one_time_pubkey || ephemeral_pubkey`) carries the seed; the
receiver re-derives the blind and imports the coin only if `(amount, blind)` opens
`value_commitment`, because the memo is written by the sender. Since every blind is a hash output,
`(blind_seed, amount)` is a switch-binding opening: someone who can take discrete logs must still
find a hash preimage to open a commitment to a second amount. A future post-quantum spend rule can
require this opening without expiring coins. The seed stays recoverable from the chain with the
memo key.

### 3.3 What is hidden

Confidential outputs hide their amount (Pedersen commitment; the canonical range
proof reveals only that it is below 2^64) and pay a one-time key instead of an
address. Nothing else is hidden. What an observer learns depends on the flow:

| Flow | Wallet support | Amounts an observer can compute |
|---|---|---|
| transparent -> confidential (shield) | yes | the confidential total (transparent inputs - transparent outputs - fee); the wallet makes one confidential output, so its amount |
| confidential -> transparent (unshield) | yes | the confidential input total (transparent outputs + fee, no confidential change) |
| confidential -> confidential | yes | none; only the fee is public |

Always public: the transaction graph (every input names the coin it spends; there
is no sender anonymity), the fee, every transparent amount and address, and the
total value held in confidential outputs (the turnstile).

So amount privacy comes from confidential -> confidential transfers only. Value
entering or leaving the confidential pool is visible at the boundary: shield
once, transact confidentially, unshield when needed. The wallet sends change of a
confidential transfer to a fresh derived request key and randomises output order,
so change is not recognisable by position.

## 4. Transaction Types

Two transaction formats are valid from genesis. Neither is legacy; there is
no earlier chain to stay compatible with.

- [Tx](../../src/utxo/tx.hpp) (`version = 1`): transparent inputs and outputs.
- `TxV2` (`version = 2`): adds confidential outputs and the balance proof.

`AnyTx` is the discriminated wrapper used where either format can appear.
`Tx` is kept as its own type, not a variant, so the transparent parser, txid
and mempool paths stay small.

### 4.1 File: `src/utxo/confidential_tx.hpp`

```cpp
#pragma once

#include <optional>
#include <variant>

#include "crypto/confidential.hpp"
#include "utxo/tx.hpp"

namespace finalis {

enum class TxVersionKind : std::uint32_t {
  TRANSPARENT_V1 = 1,
  CONFIDENTIAL_V2 = 2,
};

enum class TxInputKind : std::uint8_t {
  TRANSPARENT = 0,
  CONFIDENTIAL = 1,
};

enum class TxOutputKind : std::uint8_t {
  TRANSPARENT = 0,
  CONFIDENTIAL = 1,
};

struct TransparentInputWitnessV2 {
  Bytes script_sig;
  bool operator==(const TransparentInputWitnessV2&) const = default;
};

struct ConfidentialInputWitnessV2 {
  PubKey33 one_time_pubkey{};
  Sig64 spend_sig{};
  bool operator==(const ConfidentialInputWitnessV2&) const = default;
};

struct TxInV2 {
  Hash32 prev_txid{};
  std::uint32_t prev_index{0};
  std::uint32_t sequence{0xFFFFFFFF};
  TxInputKind kind{TxInputKind::TRANSPARENT};
  std::variant<TransparentInputWitnessV2, ConfidentialInputWitnessV2> witness;
  bool operator==(const TxInV2&) const = default;
};

struct TransparentTxOutV2 {
  std::uint64_t value{0};
  Bytes script_pubkey;
  bool operator==(const TransparentTxOutV2&) const = default;
};

struct ConfidentialTxOutV2 {
  crypto::Commitment33 value_commitment{};
  PubKey33 one_time_pubkey{};
  PubKey33 ephemeral_pubkey{};
  crypto::ScanTag scan_tag{};
  crypto::ProofBytes range_proof;
  Bytes memo;
  bool operator==(const ConfidentialTxOutV2&) const = default;
};

struct TxOutV2 {
  TxOutputKind kind{TxOutputKind::TRANSPARENT};
  std::variant<TransparentTxOutV2, ConfidentialTxOutV2> body;
  bool operator==(const TxOutV2&) const = default;
};

struct TxBalanceProofV2 {
  crypto::Commitment33 excess_commitment{};
  PubKey32 excess_pubkey{};
  Sig64 excess_sig{};
  bool operator==(const TxBalanceProofV2&) const = default;
};

struct TxV2 {
  std::uint32_t version{static_cast<std::uint32_t>(TxVersionKind::CONFIDENTIAL_V2)};
  std::vector<TxInV2> inputs;
  std::vector<TxOutV2> outputs;
  std::uint32_t lock_time{0};
  std::uint64_t fee{0};
  TxBalanceProofV2 balance_proof;

  Bytes serialize() const;
  static std::optional<TxV2> parse(const Bytes& b);
  Hash32 txid() const;
};

using AnyTx = std::variant<Tx, TxV2>;

std::optional<AnyTx> parse_any_tx(const Bytes& b);
Bytes serialize_any_tx(const AnyTx& tx);
Hash32 txid_any(const AnyTx& tx);

}  // namespace finalis
```

### 4.2 Why `AnyTx` Exists

Code that only handles transparent transactions uses `Tx` directly
(`Tx::parse`, `serialize`, `txid`). Code that can see either format uses
`AnyTx`:

- node ingress
- finalized frontier replay
- explorer rendering
- wallet send/receive code

## 5. Parser and Serializer Signatures

### 5.1 Existing Files To Modify

#### `src/utxo/tx.hpp`

Add:

```cpp
struct PubKey33 {
  std::array<std::uint8_t, 33> bytes{};
  bool operator==(const PubKey33&) const = default;
};
```

Do not add confidential parsing to `Tx::parse`.
Keep:

```cpp
static std::optional<Tx> parse(const Bytes& b);
```

strictly v1.

#### `src/utxo/tx.cpp`

No behavioral change to `Tx::parse` except:

- reject `version == 2` in the v1 parser
- keep `Tx::txid()` semantics unchanged for v1

#### `src/utxo/confidential_tx.cpp`

Implement:

```cpp
Bytes TxV2::serialize() const;
std::optional<TxV2> TxV2::parse(const Bytes& b);
Hash32 TxV2::txid() const;

std::optional<AnyTx> parse_any_tx(const Bytes& b);
Bytes serialize_any_tx(const AnyTx& tx);
Hash32 txid_any(const AnyTx& tx);
```

### 5.2 Exact Encoding Rules

`TxV2` wire encoding:

```text
u32 version
varint input_count
repeat input_count:
  bytes32 prev_txid
  u32 prev_index
  u32 sequence
  u8 input_kind
  if transparent:
    varbytes script_sig
  if confidential:
    bytes33 one_time_pubkey
    bytes64 spend_sig
varint output_count
repeat output_count:
  u8 output_kind
  if transparent:
    u64 value
    varbytes script_pubkey
  if confidential:
    bytes33 value_commitment
    bytes33 one_time_pubkey
    bytes33 ephemeral_pubkey
    u8 scan_tag
    varbytes range_proof
    varbytes memo
u32 lock_time
u64 fee
bytes33 excess_commitment
bytes64 excess_sig
```

Consensus parser rules:

- no trailing bytes
- all tags must be recognized
- all compressed points must parse successfully under the chosen curve library
- all lengths bounded by consensus constants

## 6. UTXO Set Changes

Current code uses `UtxoEntry{TxOut out}` semantics through
[utxo/validate.hpp](../../src/utxo/validate.hpp) and related code paths.

This must expand into an output-kind-aware UTXO record.

### 6.1 New Structs

In [src/utxo/validate.hpp](../../src/utxo/validate.hpp):

```cpp
enum class UtxoOutputKind : std::uint8_t {
  TRANSPARENT = 0,
  CONFIDENTIAL = 1,
};

struct UtxoTransparentData {
  TxOut out;
  bool operator==(const UtxoTransparentData&) const = default;
};

struct UtxoConfidentialData {
  crypto::Commitment33 value_commitment{};
  PubKey33 one_time_pubkey{};
  PubKey33 ephemeral_pubkey{};
  crypto::ScanTag scan_tag{};
  Bytes memo;
  bool operator==(const UtxoConfidentialData&) const = default;
};

struct UtxoEntryV2 {
  UtxoOutputKind kind{UtxoOutputKind::TRANSPARENT};
  std::variant<UtxoTransparentData, UtxoConfidentialData> body;
  bool operator==(const UtxoEntryV2&) const = default;
};

using UtxoSetV2 = std::map<OutPoint, UtxoEntryV2>;
```

`UtxoSetV2` is the consensus UTXO state, used by every consensus path (frontier
execution, canonical derivation, state roots, mempool, lightserver pre-validation).
The transparent-only `UtxoSet` remains for `Tx` (v1) validation, which can only
spend transparent outputs, for transparent coin listing (`DB::load_transparent_utxos`)
and as a convenience overload of the frontier-execution functions used by tests.

Preferred helper API:

```cpp
bool utxo_is_transparent(const UtxoEntryV2& e);
bool utxo_is_confidential(const UtxoEntryV2& e);
const TxOut* utxo_transparent_out(const UtxoEntryV2& e);
const UtxoConfidentialData* utxo_confidential_out(const UtxoEntryV2& e);
```

## 7. Validation API Changes

### 7.1 `src/utxo/validate.hpp`

Add:

```cpp
struct ConfidentialPolicy {
  std::uint32_t max_inputs_per_tx{64};
  std::uint32_t max_outputs_per_tx{32};
  std::uint32_t max_confidential_inputs_per_tx{16};
  std::uint32_t max_confidential_outputs_per_tx{12};
  std::uint32_t max_memo_bytes{128};
  std::uint32_t max_range_proof_bytes{5134};
  std::uint32_t max_total_proof_bytes_per_tx{65536};
  std::uint64_t max_fee{MAX_MONEY};
  std::uint64_t max_block_confidential_verify_weight{2'000'000};
};

struct TxValidationCost {
  std::uint64_t fee{0};
  std::uint64_t confidential_verify_weight{0};
  std::size_t serialized_size{0};
};

struct AnyTxValidationResult {
  bool ok{false};
  std::string error;
  TxValidationCost cost;
};

AnyTxValidationResult validate_any_tx(const AnyTx& tx, size_t tx_index_in_block, const UtxoSetV2& utxos,
                                      const SpecialValidationContext* ctx = nullptr);
AnyTxValidationResult validate_tx_v2(const TxV2& tx, size_t tx_index_in_block, const UtxoSetV2& utxos,
                                     const SpecialValidationContext* ctx = nullptr);
void apply_any_tx_to_utxo(const AnyTx& tx, UtxoSetV2& utxos);
```

Block-level verify weight (consensus rule). Before any state transition, a frontier transition
sums the structural verify weight of every parseable TxV2 in its ordered slice (including txs that
are later rejected) and is invalid (`frontier-confidential-verify-weight-exceeded`) when the sum
exceeds `max_block_confidential_verify_weight`:

```text
w(tx) =
    64  * count(confidential inputs)                          # spend signature + tally term
  + sum(range_proof.bytes.size() + 256)                      # per confidential output
  + 64  * (1 if excess commitment is not identity else 0)    # excess authorization
txv2_confidential_verify_weight(tx) = w(tx) == 0 ? 0 : w(tx) + 256   # per-tx base
```

Unit: one range-proof byte (~0.72 us). The constants are calibrated by
`tools/bench_confidential_verify.cpp`; measurements are recorded next to them in
`src/utxo/validate.hpp`. Every benchmarked shape is charged at or above its measured cost.

Proposers stop adding ingress records before the cap; `TxValidationCost.confidential_verify_weight`
reports the same value.


Extend `SpecialValidationContext`:

```cpp
const ConfidentialPolicy* confidential_policy{nullptr};
```

### 7.2 Validation Pipeline Integration

Modify [src/utxo/validate.cpp](../../src/utxo/validate.cpp):

- keep `validate_tx(const Tx&, ...)` as the strict v1 implementation
- add `validate_tx_v2(const TxV2&, ...)`
- add `validate_any_tx(const AnyTx&, ...)`

`validate_tx_v2` must perform, in order:

1. activation-height check
2. shape bounds
3. canonical point/proof length prechecks
4. input existence and kind match
5. transparent witness checks
6. confidential witness checks
7. range proof verification
8. commitment balance verification
9. fee and verify-weight accounting

## 8. Node Pipeline Integration Points

### 8.1 Current Entry Points

Current node path in [src/node/node.cpp](../../src/node/node.cpp):

- `handle_tx_msg`
- mempool admission via `mempool_.accept_tx(tx, utxos_, ...)`
- finalized frontier ordered record parsing via `Tx::parse(raw)`

### 8.2 Required Changes

Replace:

```cpp
auto tx = Tx::parse(raw);
```

with:

```cpp
auto tx = parse_any_tx(raw);
```

in:

- inbound p2p tx handling
- lightserver submission handling
- explorer tx decoding paths
- finalized frontier ordered record replay paths where transactions are decoded

Update stored transaction bytes:

- storage stays raw-bytes-based
- no DB schema change is required for raw tx storage
- parsing becomes version-aware at read time

### 8.3 Current Critical Locations

Patch these specific seams first:

- [src/node/node.cpp:3351](../../src/node/node.cpp)
- [src/node/node.cpp:3406](../../src/node/node.cpp)
- [src/node/node.cpp:5413](../../src/node/node.cpp)
- [src/node/node.cpp:6763](../../src/node/node.cpp)
- [src/lightserver/server.cpp:322](../../src/lightserver/server.cpp)
- [src/lightserver/server.cpp:339](../../src/lightserver/server.cpp)
- [src/lightserver/server.cpp:489](../../src/lightserver/server.cpp)
- [src/lightserver/server.cpp:2680](../../src/lightserver/server.cpp)
- [apps/finalis-explorer/main.cpp:1662](../../apps/finalis-explorer/main.cpp)

These are the places currently assuming `Tx::parse`.

## 9. Mempool Scoring

Mempool admission and eviction score transactions by fee per score weight, not fee per byte, because
confidential verification cost is not proportional to raw size.

### 9.1 `src/mempool/mempool.hpp`

```cpp
struct MempoolEntry {
  AnyTx tx;
  Hash32 txid;
  std::uint64_t fee{0};
  std::size_t size_bytes{0};
  std::uint64_t score_weight{0};
  std::uint64_t confidential_verify_weight{0};
};
```

Pool limits: `kMaxTxCount = 10'000`, `kMaxPoolBytes = 10 MiB`, `kMaxTxBytes = 100 KiB`.

### 9.2 Scoring Formula

```cpp
score_weight(tx) = max(1, serialized_size) + 4 * confidential_verify_weight(tx)
```

`confidential_verify_weight` is the consensus weight from section 7.1. Entries are ordered by
`fee / score_weight` (compared by cross-multiplication, no floating point), then by fee, then by txid.

### 9.3 Admission (`Mempool::accept_tx`)

1. parse `AnyTx`; reject double-spends of pooled inputs
2. if the pool is full, run a cheap pre-filter before any cryptography: estimate the fee rate with
   `score_weight = serialized_size` (an overestimate of the true rate) and reject with
   `mempool full: not good enough` if even that cannot beat the worst entry
3. `validate_any_tx` (full verification, paid once per admitted transaction)
4. reject `TxV2` whose confidential pool delta would drive the turnstile negative against the
   committed pool value (`confidential-turnstile-would-go-negative`)
5. if the pool is full, evict the worst entry only when the incoming entry beats it by
   `full_replacement_margin_bps` (default 1,000 bps) on score rate

Pooled entries are not re-verified. After each finalized block the mempool removes confirmed
transactions, prunes entries whose inputs no longer exist, and drops entries the new committed pool
value no longer admits. None of these steps repeats cryptographic verification, so there is no
pool-wide confidential verify-weight cap: the weight held in the pool costs no CPU, and admission
cost is bounded by the full-pool pre-filter and peer-level rate limits.

### 9.4 Block Selection

Proposers build frontier slices from certified ingress lanes, not from the mempool
(`Node::build_frontier_transition_locked`). While merging lanes the proposer stops before a slice
exceeds `kMaxFrontierSliceRecords` (1,000), `kMaxFrontierSliceBytes` (1 MiB), or
`max_block_confidential_verify_weight`, using
`consensus::ordered_record_confidential_verify_weight` for each record so the proposer's count
matches the consensus rule in section 7.1. All three bounds are consensus rules: `execute_frontier_slice`
rejects a slice that exceeds any of them (`frontier-slice-record-count-exceeded`,
`frontier-slice-bytes-exceeded`, `frontier-confidential-verify-weight-exceeded`).

## 10. Wallet Patch Plan

### 10.1 New Wallet State

In [apps/finalis-wallet/wallet_store.hpp](../../apps/finalis-wallet/wallet_store.hpp):

```cpp
struct WalletConfidentialCoin {
  OutPoint outpoint;
  crypto::Commitment33 value_commitment{};
  PubKey33 one_time_pubkey{};
  PubKey33 ephemeral_pubkey{};
  crypto::ScanTag scan_tag{};
  std::uint64_t amount{0};
  crypto::Blind32 value_blind{};
  bool spent{false};
};
```

The merged implementation keeps confidential wallet state inside the main
desktop wallet codebase. Confidential wallet state and local-first view caching
live in:

- [apps/finalis-wallet/wallet_store.hpp](../../apps/finalis-wallet/wallet_store.hpp)
- [apps/finalis-wallet/wallet_store.cpp](../../apps/finalis-wallet/wallet_store.cpp)

Runtime UI orchestration and lightserver-backed refresh logic live in:

- [apps/finalis-wallet/wallet_window.hpp](../../apps/finalis-wallet/wallet_window.hpp)
- [apps/finalis-wallet/wallet_window.cpp](../../apps/finalis-wallet/wallet_window.cpp)

The wallet persists:

- confidential accounts
- confidential coins
- confidential receive requests
- pending spend reservations
- cached wallet snapshots / view snapshots
- cached pending-tx status records

Wallet-side transaction construction lives in:

- [src/wallet/confidential_builder.hpp](../../src/wallet/confidential_builder.hpp)
- [src/wallet/confidential_builder.cpp](../../src/wallet/confidential_builder.cpp)

Supported builder subset:

- transparent -> confidential
- confidential -> transparent
- confidential -> confidential (several inputs, recipient plus confidential change)

### 10.3 UI Changes

Receive page:

- create/import confidential account
- generate one-time confidential receive request URIs
- import received confidential txs into local coin state
- show request lifecycle and imported confidential coin state

Send page:

- explicit mode selector:
  - transparent -> transparent
  - transparent -> confidential
  - confidential -> transparent
  - confidential -> confidential
- import `scconfreq1:` request URIs and legacy `ctxv2:` descriptors

Do not mix transparent and confidential send UX in one hidden checkbox.
Make the privacy mode explicit.

## 11. Explorer Patch Plan

In [apps/finalis-explorer/main.cpp](../../apps/finalis-explorer/main.cpp):

Replace tx decoding with `parse_any_tx`.

The merged implementation also adds:

- local-first persisted explorer startup snapshot cache
- bounded on-disk tx / transition summary index
- per-surface freshness metadata
- cached-vs-live provenance on tx / transition pages

Display policy:

- transparent output:
  - show value and script type
- confidential output:
  - show `type=confidential`
  - show commitment
  - show memo length
  - never show amount

Add tx summary fields:

- `confidential_inputs`
- `confidential_outputs`
- `range_proof_bytes`
- `verify_weight`

Explorer must remain finalized-only.

## 12. Network Policy

In [src/common/network.hpp](../../src/common/network.hpp), add:

```cpp
struct ConfidentialPolicy {
  std::uint32_t max_inputs_per_tx{64};
  std::uint32_t max_outputs_per_tx{32};
  std::uint32_t max_confidential_inputs_per_tx{16};
  std::uint32_t max_confidential_outputs_per_tx{12};
  std::uint32_t max_memo_bytes{128};
  std::uint32_t max_range_proof_bytes{5134};
  std::uint32_t max_total_proof_bytes_per_tx{65536};
  std::uint64_t max_fee{MAX_MONEY};
  std::uint64_t max_block_confidential_verify_weight{2'000'000};
};
```

And in `NetworkConfig`:

```cpp
ConfidentialPolicy confidential_policy{};
```

There is no activation rule: `TxV2` is valid from genesis (height 1) on every network.

## 13. Minimal Implementation Order

Implement in this order:

1. add `PubKey33` and crypto wrapper files
2. add `TxV2`, `AnyTx`, and parsing/serialization
3. add `UtxoEntryV2`
4. add `validate_tx_v2` and `validate_any_tx`
5. update node/lightserver/explorer parsing to `parse_any_tx`
6. update mempool scoring and verify-weight limits
7. add wallet confidential receive/send support
8. add block-level confidential verify-weight enforcement

Do not invert this order. In particular:

- do not land wallet UX before parser and validator support
- do not land mempool support before a consensus verify-weight model exists
- do not launch before replay and codec tests are complete

## 14. Required Tests

Minimum acceptance tests:

- codec roundtrip for `TxV2`
- parser rejects malformed tags and overlong proofs
- v1 parser remains byte-stable
- `AnyTx` dispatches correctly
- balance equation rejects inflation
- range-proof batch verification determinism
- mempool score replacement favors higher confidential score-rate, not raw fee-per-byte
- `TxV2` acceptance from height 1 (no activation gate)
- replay of old history unchanged when no `TxV2` exists

## 15. Security Notes

Hard constraints:

- no bespoke range-proof math in consensus code
- no mixed-curve stealth construction
- no witness design that reveals confidential output blinds on-chain
- no parser ambiguity between v1 and v2
- no unbounded proof verification path in mempool or block validation

Finalis-specific requirement:

every confidential validation rule must be replay-equivalent under finalized
frontier derivation. No wallet-side convenience rule may leak into consensus.
