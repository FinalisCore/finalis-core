# Contributing To Finalis Core

You don't need to write code to help. The first section is for everyone; the rest of this guide is
for people changing the code. If work can be paid, [FUNDING.md](FUNDING.md) says how, and who
decides.

**Safety first:** nobody from the project will ever ask for your wallet key, key file or password.
Never post them, not even in a bug report. Testnet coins have no value, so test with those.

## Where You Fit

Finalis is pre-launch and has one maintainer, so whatever you do changes the project. A design
finding can still change the protocol itself. Pick the track closest to you, read its first link,
then say hello in [Discord](https://discord.gg/8rKfKc7QR9) or take a
[work item](https://gitlab.com/finaliscore/finalis-core/-/work_items) with that track's label.

| Track | You'd work on | Start here | Label |
|---|---|---|---|
| **C/C++** | The C++20 node, P2P, storage (RocksDB), the Qt wallet, explorer, CLI | [Your first hour with the code](#your-first-hour-with-the-code), then [docs/CODEBASE_MAP.md](docs/CODEBASE_MAP.md) | `cpp` |
| **Consensus and network research** | Two-phase BFT finality, committee selection, liveness under partitions, NAT traversal, peer discovery | [docs/REVIEWING.md](docs/REVIEWING.md), [docs/spec/TWO_PHASE_FINALITY.md](docs/spec/TWO_PHASE_FINALITY.md), the chaos harness | `consensus` |
| **Scientific and cryptography research** | Range proofs, confidential UTXOs, time-locked encryption, light-client proofs, formal models (TLA+), economics | [docs/spec/](docs/spec/), [formal/README.md](formal/README.md), [docs/ECONOMICS.md](docs/ECONOMICS.md) | `research` |
| **Web** | The website, the explorer UI, the JavaScript wallet SDK | [finalis-web](https://gitlab.com/finaliscore/finalis-web), [apps/finalis-explorer/](apps/finalis-explorer/), [sdk/finalis-wallet-js/](sdk/finalis-wallet-js/) | `web` |
| **Android** | The Kotlin wallet that checks its own balance against validator signatures | [finalis-mobile](https://gitlab.com/finaliscore/finalis-mobile) | `mobile` |
| **iOS** | There is no iOS wallet yet. The Android app's verification code and its shared test vectors are the spec, so a Swift port can be checked against the same vectors | [finalis-mobile](https://gitlab.com/finaliscore/finalis-mobile) `shared/test-vectors/` | `mobile` |
| **Marketing and brand** | Explaining Finalis plainly and honestly: posts, diagrams, videos, tutorials, comparisons | [docs/WHAT_IS_FINALIS.md](docs/WHAT_IS_FINALIS.md), [branding/](branding/) | `outreach` |
| **Non-coding** | Testing on real phones, bug reports, translation, docs review, running a validator | [Help without writing code](#help-without-writing-code) | `non-code` |

Researchers don't need to write C++. A written analysis, a counterexample, a TLA+ model or a
reproducible attack is a contribution. Post it in a work item, or privately per
[SECURITY.md](SECURITY.md) if it is a vulnerability.

Marketing has one rule: say only what is true today. Finalis is pre-launch, has no token sale and
makes no price promises. A claim the code doesn't back is a bug, the same as a crash.

Who decides what, and how a contributor becomes a maintainer: [GOVERNANCE.md](GOVERNANCE.md).
Whether work can be paid: [FUNDING.md](FUNDING.md). Today it can't, and that file explains why.

## Help Without Writing Code

Each of these is real work the project needs, and each leaves a public trace (a post, a work item,
a merge request), so it can be credited.

- **Report a bug or a confusing moment.** Post in the `#feedback` forum on
  [Discord](https://discord.gg/8rKfKc7QR9), or open a
  [GitLab work item](https://gitlab.com/finaliscore/finalis-core/-/work_items) if you have an
  account. A good report says:
  1. what you did, step by step;
  2. what you expected, and what happened instead;
  3. the app and its version, your device or operating system;
  4. a screenshot or short video if you can.

  "I didn't understand this screen" is a valid report. Unclear wording is a bug.
- **Test on a cheap or old Android phone.** Install the latest release of the
  [Android wallet](https://gitlab.com/finaliscore/finalis-mobile/-/releases), get testnet coins
  with `/faucet address:<your address>` in the Discord faucet channel, then try: create a wallet,
  receive, send, back up, restore. Report the phone model, the Android version, and anything that
  was slow, broken or confusing.
- **Translate.** Today that means the website
  ([finalis-web](https://gitlab.com/finaliscore/finalis-web)) and the plain-language docs such as
  [docs/WHAT_IS_FINALIS.md](docs/WHAT_IS_FINALIS.md). The apps can't be translated yet: their text
  is written directly in the code, and adding translation support is a coding task. Ask a second
  native speaker to read safety warnings; don't rely on machine translation alone for those.
- **Make a tutorial.** A clear, step-by-step written guide or video, for example installing the
  wallet or running a node on Linux or Windows. Share the link in Discord.
- **Review a plain-language page.** Read a page on [finaliscore.org](https://www.finaliscore.org)
  and say what is unclear, wrong or overstated. Accuracy matters more than enthusiasm here.
- **Run a testnet validator.** See [testnet/JOIN.md](testnet/JOIN.md).

## Your First Hour With The Code

You do not need to understand the whole codebase to contribute. In about an hour on Linux:

1. Build (needs a C++20 compiler, CMake, Ninja):

   ```bash
   cmake -S . -B build -G Ninja && cmake --build build -j
   ```

2. Run one test, then list the rest. The suite is one binary; `--run` takes an exact test name and
   `FINALIS_TEST_FILTER` a substring:

   ```bash
   ./build/finalis-tests --run test_prevote_slash_evidence_validation
   ./build/finalis-tests --list
   FINALIS_TEST_FILTER=slash ./build/finalis-tests
   ```

3. Watch the network survive faults. The chaos harness starts a local network, crashes, partitions
   and slows nodes, sends payments, and reports forks, stalls and lost payments. This 4-node,
   5-minute run needs no special build:

   ```bash
   python3 scripts/chaos_devnet.py --nodes 4 --duration 300 --tx-interval 2 --build-dir "$PWD/build"
   ```

   It prints the path of `report.md`; each node's log is next to it. Exit code 0 means no fork, no
   stall, and every node converged. (Byzantine nodes need the `-DFINALIS_CHAOS_BYZANTINE=ON`
   build; see the header of `scripts/chaos_devnet.py`.)

4. Pick an issue labelled `good first issue`. Each one names the files involved and how to check
   the result. Ask in the issue before starting anything larger; a short plan saves a long review.

You can verify a pull request yourself with the full suite (`ctest --test-dir build
--output-on-failure`, about 15 minutes) and, for consensus or networking changes, a chaos run.
Paste the chaos summary line in the pull request.

## Principles

- Keep behavior changes and structure changes in separate pull requests when possible.
- Prefer clear component boundaries over convenience includes.
- Document intent at module level, not only in commit messages.
- Avoid introducing new folders unless they represent a stable architectural boundary.

## Before You Start

1. Read `README.md` for project context.
2. Read `docs/CODEBASE_MAP.md` for layout and ownership guidance.
3. Read `docs/ARCHITECTURE_ORIENTATION.md` for execution model and boundaries.
4. For protocol-sensitive work, read `docs/LIVE_PROTOCOL.md` and relevant docs in `docs/spec/`.

## Pull Request Checklist

- Scope is clear: protocol change, runtime change, refactor, docs, or tooling.
- Affected module README files are updated when ownership or behavior changes.
- New folders are justified in the PR description with boundary rationale.
- New source files follow the repository license policy in `docs/LICENSE_POLICY.md`.
- Tests are updated or rationale is provided for unchanged tests.

## Documentation Expectations

For each new module or folder, add a short README that states:

- Purpose and non-goals.
- Primary public interfaces.
- Dependency direction (what it can import and what can import it).
- Threading and ownership assumptions if relevant.

## Physical Design Guidance

We follow Lakos-inspired physical design principles:

- Components should have clear, minimal responsibilities.
- Dependency direction should be intentional and easy to explain.
- Physical layout should help new contributors answer: "Where does this belong?"

See `docs/PHYSICAL_DESIGN_GUIDELINES.md` for details.

## Folder Structure Consolidation

An ongoing proposal to consolidate low-entity and redundant folders is documented in
`docs/STRUCTURE_CONSOLIDATION_PROPOSAL.md`. This is our roadmap for improving folder navigability
and eliminating shallow directory fragmentation. Refer to this doc when creating new folders or
evaluating refactors.

## Code Organization: `src/node/`

### Overview

`src/node/` holds the node runtime: the `Node` class that ties consensus, P2P, mempool/ingress,
storage and validator lifecycle together. Until recently almost all of it lived in one file,
`node.cpp`, which had grown to more than 12,000 lines. That file has been split into
area-specific translation units. The split was a pure move: no logic, signatures or locking
changed.

`Node` is still one class declared in one header (`node.hpp`). The `.cpp` files below only
divide up where its methods are *defined*.

| File | ~Lines | What belongs here | Examples |
|---|---|---|---|
| `node.hpp` | 1,430 | The single declaration of `class Node`: public API, private methods, member state. | `Node::init`, `Node::status`, member fields such as `finalized_height_` |
| `node.cpp` | 2,190 | Core lifecycle: init, start, stop, the event loop and status reporting. Also methods called from many area files. | `init`, `start`, `stop`, `event_loop`, `status`, `build_runtime_status_snapshot_locked`, `log_line`, `now_ms`, lightserver child management |
| `node_consensus.cpp` | 3,470 | BFT consensus: proposals, votes, timeout votes, QCs/TCs, vote locks, finalization and frontier application. | `on_propose`, `on_vote`, `on_timeout_vote`, `handle_propose`, `finalize_if_quorum`, `verify_quorum_certificate_locked`, `update_local_vote_lock_locked`, `build_frontier_transition_locked` |
| `node_network.cpp` | 3,300 | P2P: peer events, handshake, the message dispatcher, broadcasts, addrman, peer scoring, NAT/UPnP/STUN endpoint discovery. | `handle_message`, `on_peer_event`, `on_version`, `on_ping`, `broadcast_vote`, `broadcast_tx`, `score_peer`, `try_connect_bootstrap_peers` |
| `node_validator_ops.cpp` | 1,270 | Validator lifecycle: local validator key, bootstrap/onboarding, join requests, epoch committees, epoch tickets, availability state. | `init_local_validator_key`, `maybe_self_bootstrap_template`, `pending_join_request_count_locked`, `epoch_committee_for_next_height_locked`, `on_epoch_ticket`, `leader_for_height_round` |
| `node_ingress.cpp` | 1,150 | Transaction intake: `TX` messages, ingress lanes and records, local certification and forwarding. | `on_tx`, `handle_tx`, `on_ingress_record`, `on_ingress_tips`, `maybe_certify_locally_accepted_tx_locked`, `effective_min_relay_fee_for_height` |
| `node_state.cpp` | 1,500 | Loading and persisting runtime state: startup state load, genesis, frontier storage, hydration from canonical state. | `load_state`, `init_mainnet_genesis`, `persist_finalized_frontier_record`, `hydrate_runtime_from_canonical_state_locked` |
| `node_endpoints.cpp` | 250 | Public lightserver discovery (not consensus): this node's signed endpoint announcement, the table of endpoints learned from peers, the `GET_ENDPOINTS`/`ENDPOINTS` exchange, and the copy in the DB that its lightserver serves (`get_lightserver_endpoints`). Message format and checks are in `p2p/endpoints.hpp`. | `maintain_endpoints`, `on_get_endpoints`, `on_endpoints`, `maybe_request_endpoints`, `auto_lightserver_url_locked`, `persist_endpoints_locked` |
| `node_test_hooks.cpp` | 770 | Methods that exist only for tests (`*_for_test`). | `inject_tx_for_test`, `advance_round_for_test`, `committee_for_height_round_for_test`, `seed_bonded_validator_for_test` |
| `node_args.cpp` | 500 | Command-line argument parsing into `NodeConfig`. | `parse_args`, `parse_args_unchecked`, `parse_port_arg` |
| `node_internal.hpp` / `.cpp` | 230 / 1,220 | Free helper functions and constants used by two or more node files (namespace `finalis::node::detail`). | `short_hash_hex`, `msg_type_name`, `parse_consensus_safety_state`, `make_finality_certificate`, `consensus_rules_fingerprint`, `debug_finality_logs_enabled` |
| `reachability_advice.hpp` / `.cpp` | 25 / 170 | Plain-language reachability advice for operators (`finalis-cli reachability`): a free function over the runtime status snapshot, not a `Node` method. | `reachability_advice` (the snapshot fields come from `Node::fill_reachability_advice_fields_locked` in `node_network.cpp`) |

Line counts are approximate and will drift. For the full analysis behind the split, see the
detailed technical decomposition analysis in
[`docs/NODE_CPP_DECOMPOSITION.md`](docs/NODE_CPP_DECOMPOSITION.md).

### Which file should I edit?

| You are adding… | Edit |
|---|---|
| BFT proposal, vote, timeout, QC/TC or finalization logic | `node_consensus.cpp` |
| P2P message handling, handshake, broadcast, peer management | `node_network.cpp` |
| Validator onboarding, join/exit, committees, epoch tickets | `node_validator_ops.cpp` |
| Mempool, transaction intake, ingress lanes | `node_ingress.cpp` |
| Lightserver endpoint announcements and discovery (`GET_ENDPOINTS` / `ENDPOINTS`) | `node_endpoints.cpp` |
| Operator reachability advice (`finalis-cli reachability`) | `reachability_advice.cpp` |
| State loading or persistence at startup / on finalization | `node_state.cpp` |
| A `*_for_test` hook | `node_test_hooks.cpp` |
| A CLI flag or argument parsing | `node_args.cpp` |
| A free helper or constant needed by 2+ node files | `node_internal.hpp` / `node_internal.cpp` |
| Not sure | `node.cpp` if it is core lifecycle; otherwise ask in the PR |

Any new `Node` method, wherever it is defined, must also be declared in `node.hpp`.

### Rules

- **Keep `node.cpp` small.** Only add code there if it is part of the core event loop, `init`,
  `start`, `stop` or status reporting.
- **Shared code.** If a free function is used by several area files, put it in
  `node_internal.hpp/.cpp`. If a `Node` method is called from several area files, leave it in
  `node.cpp`.
- **Per-message handlers live in their area file.** Each P2P message has an `on_*` method
  (for example `on_vote` in `node_consensus.cpp`, `on_tx` in `node_ingress.cpp`).
- **Keep the dispatcher thin.** `handle_message` in `node_network.cpp` only routes messages.
  For a new message type, add a one-line `case` that returns `on_<msg>(...)`, and put all of
  the logic in that `on_*` method in the right area file.
- **Do not split `Node` across headers.** `node.hpp` stays the single declaration of the class.
- **Build after every change:** `cmake --build build -j`.
- **Before opening a PR,** run the relevant tests:
  `ctest --test-dir build --output-on-failure` (or a subset with `-R <pattern>`).

### Architectural notes

- **The local bus is not a substitute for P2P in multi-validator consensus.** With
  `disable_p2p = true`, nodes in one process exchange messages through an in-process
  "local bus" (`g_local_bus_nodes`). But the event loop and consensus code decide whether a
  validator can propose using the *established peer count* from the real P2P manager
  (`established_peer_count()`, backed by `p2p_`). On the local bus that count is always zero,
  so a cluster with more than one validator never finalizes. Use the local bus only for
  single-validator setups (for example one validator plus followers). Use real P2P
  (`disable_p2p = false`) for multi-validator tests. See the "local bus" section of
  `docs/NODE_CPP_DECOMPOSITION.md`.
- **Shared helpers and constants** for all node files come from `node_internal.hpp`.
- **One class, one header:** `node.hpp` declares all of `Node`; the `.cpp` files are just a
  physical split of its definitions.

### How to read the code

1. **Start with `node.cpp`.** Read `init` → `start` → `event_loop` to see startup and the
   main loop that drives rounds, sync and timers.
2. **Follow one message end to end.** Open `handle_message` in `node_network.cpp`, pick a
   message type (for example `VOTE`), and follow it to its `on_*` handler (`on_vote` in
   `node_consensus.cpp`) and then to the `handle_*` method that does the work.
3. **Look up helpers in `node_internal.hpp`.** Formatting helpers (`short_hash_hex`,
   `msg_type_name`), debug-log switches and shared constants are declared there.
4. **Use `node.hpp` as the index.** Each method is declared there; grep for `Node::<name>`
   in `src/node/*.cpp` to find which file defines it.
