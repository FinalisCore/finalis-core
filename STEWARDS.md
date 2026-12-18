# Stewards

**Status: proposed (December 2026), not yet in force.** It takes effect when the GitLab work item
that proposes it has been open for at least 14 days and the objections in it have been answered in
public.

Stewards are the people who run Finalis validators and want a say in where the project goes. This
file says who can become one, how, and what a steward can and cannot do. It extends
[GOVERNANCE.md](GOVERNANCE.md) and [FUNDING.md](FUNDING.md); where they disagree, this file is
wrong and gets fixed.

## Who can become a steward

Anyone who has run a validator that was **active for at least 30 days** on the current network
(testnet-3 today, mainnet after launch). Activity is public: anyone can check it on the explorer or
with `finalis-cli validator_status`.

**One person, one seat.** A person who runs several validators gets one seat and must name all of
them. A validator key proves who controls a key, not who a person is, so seats are counted per
person and never per key.

## How to join

1. Write a statement as a plain text file:

   ```
   I join the Finalis stewards.
   GitLab: @your-handle
   Validators: <pubkey 1>, <pubkey 2>, ...
   Date: YYYY-MM-DD
   ```

2. Sign it with **every** validator key you run (the same file collects all signatures):

   ```
   finalis-cli sign-message --file statement.txt --key ~/.finalis/testnet/keystore/validator.json --pass-prompt
   ```

3. Open a merge request that adds `stewards/<your-handle>.txt` and `stewards/<your-handle>.sig`,
   from the GitLab account named in the statement. Anyone can check it:

   ```
   finalis-cli verify-message --file stewards/<your-handle>.txt
   ```

   It prints `valid=yes` and every signer key only if all signatures verify. The merge request stays
   open for 7 days for objections (for example: two statements for validators run by one person).

## What a steward does

- **Votes on larger changes.** Proposals that GOVERNANCE.md sends to a GitLab work item (protocol,
  economics, launch, this file) are decided by the stewards' vote in that work item: open for at
  least 7 days (14 for changes to this file, GOVERNANCE.md or FUNDING.md), at least 3 stewards
  voting, majority of votes cast. The maintainer votes as one steward, with no veto.
- **Approves payments.** The two approvers that FUNDING.md requires are chosen from the stewards.
  No steward ever approves a payment to themselves.
- **Proposes funded work.** A steward can propose work or claim payment for finished work like any
  contributor, under FUNDING.md.
- **Reviews merge requests.** Stewards are invited to review. Merge rights still come from the
  track record GOVERNANCE.md describes, not from being a steward.

## What a steward does not do

- **Change the rules of a live chain.** Consensus rules change only when validators run a release
  that changes them, through the on-chain upgrade signal. A steward vote can decide what goes into a
  release; only the validators decide whether the chain follows it.
- **Get paid for being a steward.** The seat carries no salary, coins or share.
- **Override security handling.** Security reports stay private under [SECURITY.md](SECURITY.md)
  until fixed.

## Keeping the list current

- A steward whose validators have all been inactive for 90 days steps back. They can rejoin with a
  new statement once they qualify again.
- Every steward confirms their seat once a year with a new signed statement.
- **Mainnet:** testnet seats end 6 months after mainnet launch. To keep the seat, a steward signs a
  new statement with a mainnet validator key.
- Anyone can challenge a seat in a GitLab work item (for example, evidence that two seats are one
  person); the other stewards decide by vote.

## Signature format

`finalis-cli sign-message` signs `sha256d("FINALIS-SIGNED-MESSAGE-V1" || 0x00 || statement bytes)`
with Ed25519. The `.sig` file has one line per key: `sig <pubkey hex> <signature hex>`. The domain
is separate from transactions, votes and release manifests, so signing a statement can never
authorize anything on chain or a release (`src/common/signed_message.hpp`).
