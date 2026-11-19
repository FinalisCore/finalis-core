# P2P Component

## Purpose

`src/p2p/` contains peer networking and transport logic used by node components.

## Responsibilities

- Peer lifecycle and connectivity.
- Message transport and framing.
- Networking utilities needed for distributed operation.
- Sharing the listening port: with a foreign-connection handler set
  (`PeerManager::set_foreign_connection_handler`), an inbound connection whose first 4 bytes are not
  the network magic is offered to it (the node serves HTTP for its lightserver this way). A dialing
  peer sends VERSION first, so P2P peers wait at most one round trip; a silent connection is treated
  as P2P after 5 s. At most 64 connections are classified or handled at once.
- Router port control (`pcp.{hpp,cpp}`): PCP (RFC 6887) MAP requests and answers, finding the IPv6
  default router and a stable global address in `/proc`, and one request/answer exchange. The node
  (`node_network.cpp`) uses it for an IPv4 mapping, with NAT-PMP as the fallback, and an IPv6 firewall
  pinhole; which endpoint it announces is `choose_advertised_endpoint` (`node_internal.cpp`).

## Non-Goals

- Defining protocol truth.
- Owning consensus validation rules.
- Exposing end-user application surfaces.

## Dependency Notes

- Should provide transport capabilities to higher-level orchestration.
- Should avoid embedding high-level policy or application behavior.
