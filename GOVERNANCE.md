# Governance

This file says who decides what today, and how that changes as more people take part. It describes
the current state honestly rather than the state we want.

## Today: one maintainer

Finalis Core has one maintainer, who merges merge requests, cuts releases and runs the launch
process. There is no company, foundation, token sale or premine, and nobody is paid. If that
changes, [FUNDING.md](FUNDING.md) sets the rules: money goes to the people doing the work, and
the maintainer neither receives nor approves it.

One maintainer is a single point of failure, and it means "community-owned" is a goal, not yet a
fact. The rest of this file is how we get from one to many.

The same holds for the chain at launch: until other validators join, the maintainer's bootstrap
validator alone finalizes blocks and earns the emission. That ends as validators join (quorum is
`floor(2n/3) + 1`): with 2 the maintainer can no longer finalize alone, and from 4 independent
validators the chain keeps going without the bootstrap node.

## What the maintainer does not control

These hold now and are not up to the maintainer:

- The rules are the code and the specs in `docs/spec/`. Anyone can fork under the MIT license.
- Nobody gets a validator slot by being chosen. Mainnet starts with one bootstrap validator, run by
  the maintainer, and every other validator joins by bonding FLS on chain, the same way for
  everyone ([mainnet/MAINNET_PLAN.md](mainnet/MAINNET_PLAN.md#launch-model)). The maintainer runs
  one validator, never more; once enough others are active the chain finalizes without it, and the
  maintainer can switch it off for good.
- After launch, consensus rules change only when validators run a release that changes them. No
  key, flag or server lets the maintainer change a live network.
- Launch waits for the published checklist
  ([mainnet/THREAT_MODEL_AND_LAUNCH_CHECKLIST.md](mainnet/THREAT_MODEL_AND_LAUNCH_CHECKLIST.md)),
  including an external review of the consensus protocol.

## How decisions are made

- Merge requests: any contributor can propose; the maintainer reviews and merges. Consensus,
  cryptography and economics changes need a spec update and tests, and are open for comment for at
  least 7 days before merge.
- Larger changes (protocol, economics, launch): proposed in a [GitLab work item](https://gitlab.com/finaliscore/finalis-core/-/work_items) first, with the
  reasoning written down. Decisions and their reasons stay public. Once [STEWARDS.md](STEWARDS.md) is in force, the stewards (people who run validators)
  decide these by vote in the work item.
- Security reports: private, per [SECURITY.md](SECURITY.md).

## Stewards

People who run validators can become stewards: one seat per person, proven by signing a statement
with their validator keys. Stewards vote on larger changes, approve payments under FUNDING.md and
review merge requests. They do not change a live chain: only validators running a release do. See
[STEWARDS.md](STEWARDS.md) (proposed).

## From one maintainer to several

- A contributor who has landed several non-trivial merge requests and reviewed others' can be
  invited as a maintainer with merge rights.
- With two or more maintainers, changes to consensus, cryptography or economics need approval from
  a maintainer other than the author.
- With three or more, releases are tagged only after two maintainers reproduce the build.
- Maintainers who stop participating for 6 months step back to contributor, and can return.

## If the maintainer disappears

The code, specs, TLA+ model, chaos harness and this repository's history are public under MIT.
Anyone may continue the project in a fork; a fork that the validators run is the project.
