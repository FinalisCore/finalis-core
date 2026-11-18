# Lightserver over Noise NK

Status: implemented in `src/lightserver/noise_nk.{hpp,cpp}` (handshake) and
`src/lightserver/http_proxy.cpp` (`serve_noise_connection`). Not consensus.

## Purpose

A node that runs a lightserver answers it on its P2P port (LIGHTSERVER-OPERATIONS.md 3.3) and
announces `http://<advertised endpoint>/rpc`, signed with its endpoint key. A home node has no
domain or certificate, so plain HTTP would let anyone on the path read which addresses a wallet
asks about and answer in the node's place. With this channel, a wallet that knows the announced
endpoint key talks only to the holder of that key, encrypted, with no certificate authority.

Answers still carry no trust by themselves: a wallet checks them against validator signatures
(LIGHT_CLIENT.md). The channel protects privacy and pins the server; the proofs protect the
balance.

## Protocol

`Noise_NK_25519_ChaChaPoly_SHA256`, Noise Protocol Framework revision 34, without extensions:

```
NK:
  <- s
  ...
  -> e, es
  <- e, ee
```

- **Responder static key `s`**: the X25519 form of the node's Ed25519 endpoint key (the
  `pubkey` of its `EndpointAnnouncement`, `p2p/endpoints.hpp`), converted as libsodium's
  `crypto_sign_ed25519_pk_to_curve25519` does (Montgomery `u = (1 + y) / (1 - y) mod 2^255 - 19`). The node uses
  `crypto_sign_ed25519_sk_to_curve25519` on the same key for the private half.
- **Prologue**: the 28 ASCII bytes `FINALIS-LIGHTSERVER-NOISE-V1` followed by the 32-byte chain
  domain `D` (INVARIANTS.md S1). A handshake made for another chain fails.
- **Payloads**: both handshake payloads are empty. The responder rejects a message 1 shorter than
  48 bytes.
- The initiator has no static key; the node learns nothing about the wallet beyond its IP address.

## Wire format

On the node's P2P port, the wallet sends:

1. The 4 bytes `FNK1`. No network magic and no HTTP method starts this way, so the node tells the
   connection apart from P2P and plain HTTP without consuming bytes.
2. Frames. Each frame is a 2-byte big-endian length `L` (0..65535) and `L` bytes, one Noise
   message. Frame 1 (wallet) is handshake message 1, frame 2 (node) is message 2, and later frames
   are transport messages: `ChaCha20-Poly1305` with empty associated data, nonces counting from 0
   per direction, plaintext at most 65519 bytes.

The plaintext stream inside the transport messages is one HTTP/1.1 request and its response,
exactly as on the plain HTTP path: one request per connection, the node rewrites the client-IP
header to the TCP peer address, and closes the connection after the response. A wallet reads the
response by its `Content-Length` and treats a connection that closes before that as failed. Any
failed decryption ends the connection.

## Limits

The plain-HTTP limits apply unchanged: 16 KB request head, 512 KB request, 32 MB response, 30 s
for the whole exchange including the handshake, and the P2P listener's 64 pending connections (8
per IP) for connections it has not yet classified.

## Vectors

- `test_lightserver_noise_nk_matches_the_cacophony_vector` (`tests/test_lightserver_noise.cpp`):
  the `Noise_NK_25519_ChaChaPoly_SHA256` vector of the cacophony suite, both handshake messages,
  the handshake hash and two transport messages.
- `test_lightserver_noise_uses_the_x25519_form_of_the_endpoint_key`,
  `test_lightserver_noise_rejects_wrong_key_network_or_tampering`.
- End to end through the node's P2P port:
  `test_lightserver_is_served_on_the_p2p_port_and_announced_once_reachable`
  (`tests/test_integration.cpp`).
