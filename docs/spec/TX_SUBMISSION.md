# Transaction submission and safe retries

What a send result means, when a retry is safe, and when a node refuses submissions. This applies to
payments, time locks and validator joins. The node, the shared client, the CLI's wallet commands, the
desktop wallet and `validator-register` follow these rules.

## Results of `broadcast_tx`

| Answer | Meaning |
|---|---|
| `accepted: true` | The node took the transaction and can normally pass it on. It is **not final**. |
| `accepted: false` with `relay_unavailable` or `internal_error`, no answer, or a malformed answer | **Unknown.** The node may hold the transaction, and it can still be finalized. |
| `accepted: false` with any other code | The node's verdict on these bytes. It says nothing about earlier attempts or other servers. |

`get_tx_status` returning `not_found` proves nothing: that server may be behind or cut off, and
transactions that are not final are not in its index.

## What a wallet must do

1. Save the exact signed bytes and reserve their inputs **before** the first broadcast.
2. Retry only with the **same signed bytes**, on any server. They can be finalized at most once.
3. Keep the transaction and its inputs until it is proven finished. It is finished when:
   - it is final, or
   - one of its inputs is final-spent by another transaction, or
   - it is a time lock whose envelope is not in a block, and its fee coin is proven unspent at a
     height at or above the unlock height. A block above the unlock height cannot include it.

   The proof's height must not be below the height at which the transaction was made. At a lower
   height a coin can be missing because it does not exist yet. Once its envelope is included, a time
   lock's body coins stay reserved until the lock has settled.
4. Never build from a coin this wallet has already spent in a final transaction. A server that is
   behind can still list it. A time lock sealed over such a coin is forfeited and loses its bond.
5. To cancel, spend one of the **same** inputs. At most one of the two can be finalized. Keep both
   until one is. For a time lock, spending its body coins does not save the bond once the envelope is
   included.
6. Ask for explicit confirmation before sending the same amount to the same recipient while an
   earlier such payment is unfinished.
7. Treat a send as rejected only if **every** attempt got a verdict against it, and nothing was
   pending for these bytes before.

A wallet cannot protect against a server that takes a transaction, says it was rejected, and sends it
on later. Rules 2 and 5 limit the damage: the same bytes, or the same coin, still pay only once.

## How the CLI does it

`send`, `lock_send`, `timed_send` and `onboarding-register` record every transaction in
`<key file>.sends` before sending it. All of them share that file, and only one process can use it at a
time. **Back it up with the key.** A copy of the key used on another computer has its own record, so it
does not know about these sends. If the file is damaged or cannot be saved, nothing is sent.

- `pending_sends` lists unfinished sends. `resend_pending --txid` sends the saved bytes again.
- `cancel_pending --txid` spends the same coins back to the wallet. It is done only once that spend is
  final. For a time lock already in a block it needs `--forfeit-bond`.
- The same amount to the same address while one is unfinished needs `--new-payment`. `--max` needs it
  for any unfinished payment to that address.
- On a network with an embedded genesis, only proofs finish a send. `--allow-unverified` does not
  change that. Without one, the CLI uses the server's own coin list and tip, as it already does to
  choose coins.
- `broadcast_tx` and the `build_*` commands work on raw transactions and use no record.

## How the desktop wallet does it

Payments, time locks, confidential sends, cancellations and onboarding registration all go through
`WalletWindow::record_and_broadcast`. It uses the same `<key file>.sends` file as the CLI, so each
program sees the other's unfinished sends for that file. If the record is in use, damaged or cannot be
saved, nothing is sent.

- A refresh frees coins only on proofs. Without an embedded genesis it uses the server's coin list for
  transparent coins. That list never shows confidential coins, so a confidential send stays reserved
  there until proofs are available.
- **Unfinished Sends** sends the same bytes again, or cancels with one transaction that spends all of the
  send's open coins. Two cancelling transactions without a common coin could both be finalized.
  Confidential sends cannot be cancelled there.
- The wallet asks before paying the same amount to the same recipient while such a payment is
  unfinished.
- A send can finish without being seen final. The history then says to check it before paying again: the
  payment may have gone through.

## Validator joins

A second join that does not conflict with the first can be finalized too. It then stays queued, because
the key is already registered, and its bond may stay locked. No test covers what happens to that bond.

The `validator_onboarding_start` RPC and the local service that `validator-register` falls back to
record joins in the same `<key file>.sends` file. While a join is unfinished, only its saved bytes are
sent again. Time never turns it into a failure. Once its proof of work is too old for any later block, it
is rebuilt **from the same coins**. Both joins stay recorded until one of those coins is spent. Both paths
take evidence about the coins from their own node's finalized state.

## When a node refuses submissions

A node refuses a wallet's submission (`SUBMIT_TX`) without looking at the transaction if any of these
is true:

- a required upgrade has stopped it from signing the next height;
- the next committee has another member, and the node has no established peer except lightservers;
- it is above height 0 and its last block is older than the limit: 10 minutes or three block
  intervals, whichever is longer.

The last rule also covers outdated nodes connected only to each other, nodes that are syncing, and a
chain that has stopped. The block's own timestamp is used, so a restart does not reset it. Only the
node's own state counts. A peer's claim to run other rules is unproven, so it could be used to switch
off honest nodes. Gossip between nodes is not affected.

The reason starts with `node cannot submit: ` and reaches clients as `relay_unavailable`, because the
node may already hold the transaction from before.

**Limits:**
- Until its tip is too old, a node connected only to other outdated nodes can still answer
  `accepted`. A node can also lose its connections just after accepting a transaction. The wallet
  rules above cover both cases.
- Lightservers are recognised by the software name they send. A client that sends another name counts
  as a peer, so the tip-age rule is the backstop.
- A node whose clock is ahead by more than the limit refuses submissions.
