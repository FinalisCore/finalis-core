# Lightserver Component

## Purpose

`src/lightserver/` contains finalized-state RPC support logic used by the lightserver binary and related read surfaces.

## Responsibilities

- Finalized-state query support.
- RPC-facing glue for status, transaction, and history lookups.

## RPC Surfaces

- TCP (`--bind`/`--port`): public read methods and `broadcast_tx`.
- Admin Unix socket (`--admin-socket`, default `/var/run/finalis/<network>/admin.sock`, mode 0600, peer uid
  checked on Linux): additionally `validator_onboarding_status` / `validator_onboarding_start`
  (keystore unlock). On TCP these answer `method not found`. `--no-admin-socket` disables it.
  Clients use `unix:///var/run/finalis/<network>/admin.sock` (`lightserver::default_admin_rpc_url(network)`).
- Through the node's P2P port (`http_proxy.{hpp,cpp}`): the node hands HTTP connections on that port
  to `proxy_http_connection`, which forwards one request to the lightserver with the client's
  address in the client-IP header (client copies removed). See LIGHTSERVER-OPERATIONS.md 3.3.
- Encrypted through the P2P port (`noise_nk.{hpp,cpp}`, `serve_noise_connection`): Noise NK
  against the X25519 form of the announced endpoint key, prologue bound to the chain domain, then
  the same one-request HTTP proxy inside the channel. See
  [docs/spec/LIGHTSERVER_NOISE.md](../../docs/spec/LIGHTSERVER_NOISE.md).
- Connections are served by a bounded worker pool (4-8 threads, queue of 64); a full queue gets
  HTTP 503 with `Retry-After`.
- Public rate limits (token buckets): 100 req/min per IP, `broadcast_tx` 10/min per IP, 1000/min
  global; over limit returns HTTP 429 with `Retry-After`. Loopback peers are exempt unless
  `--rate-limit-loopback` is set. Behind a same-host reverse proxy use `--trusted-proxy 127.0.0.1/32`
  (node: `--lightserver-trusted-proxy`): requests it forwards are limited by their `X-Real-IP` and
  never exempt.
- Light-client proofs ([docs/spec/LIGHT_CLIENT.md](../../docs/spec/LIGHT_CLIENT.md)):
  `get_committee_handoffs` (each epoch's committee, proven from the previous one) and
  `get_utxo_proofs` (UTXO membership proofs with the tip's transition and certificate), so clients
  can check answers against validator signatures instead of trusting this server.
- Signaled activation ([docs/spec/SIGNALED_ACTIVATION.md](../../docs/spec/SIGNALED_ACTIVATION.md)):
  `get_upgrades` lists the finalized `UPG:` records (state, window, lock-in and activation heights,
  signalers that are active operators) with the operator threshold; `finalis-cli upgrade-status`
  prints it and `finalis-cli upgrade-signal --upgrade-id <hex>` submits a signal by hand (fee-free, validator key only; nodes normally signal by themselves). `broadcast_tx` exempts such a signal from the relay-fee and full-mempool checks.
- Responses read by the client library are capped at 16 MB (servers are untrusted).
- Operator runbook: [docs/operations/LIGHTSERVER-OPERATIONS.md](../../docs/operations/LIGHTSERVER-OPERATIONS.md).

## Non-Goals

- Consensus evolution rules.
- Wallet desktop UX concerns.

## Dependency Notes

- Depends on storage/state and shared protocol types.
- Should keep API surface deterministic and finalized-state focused.
