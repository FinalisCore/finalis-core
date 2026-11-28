// SPDX-License-Identifier: MIT

#include "test_framework.hpp"

#include <atomic>
#include <filesystem>
#include <chrono>
#include <cerrno>
#include <condition_variable>
#include <mutex>
#include <thread>

#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

#include "common/network.hpp"
#include "p2p/addrman.hpp"
#include "p2p/dialback.hpp"
#include "common/socket_compat.hpp"
#include "codec/bytes.hpp"
#include "p2p/peer_manager.hpp"
#include "p2p/framing.hpp"
#include "p2p/messages.hpp"

using namespace finalis;

namespace {

std::uint16_t reserve_test_port() {
  if (!finalis::net::ensure_sockets()) return 0;
  auto fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (!finalis::net::valid_socket(fd)) return 0;
  (void)finalis::net::set_reuseaddr(fd);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(0);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    finalis::net::close_socket(fd);
    return 0;
  }
  sockaddr_in bound{};
  socklen_t len = sizeof(bound);
  std::uint16_t port = 0;
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&bound), &len) == 0) {
    port = ntohs(bound.sin_port);
  }
  finalis::net::close_socket(fd);
  return port;
}

bool can_open_loopback_listener_for_test() {
  if (!finalis::net::ensure_sockets()) return false;
  auto fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (!finalis::net::valid_socket(fd)) return false;
  (void)finalis::net::set_reuseaddr(fd);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(0);
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  const bool bound = (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
  const bool listening = bound && (::listen(fd, 1) == 0);
  finalis::net::close_socket(fd);
  return listening;
}

}  // namespace

TEST(test_version_message_v07_roundtrip) {
  p2p::VersionMsg v;
  v.proto_version = 7;
  v.network_id = mainnet_network().network_id;
  v.feature_flags = 0xA5A5;
  v.services = 11;
  v.timestamp = 22;
  v.nonce = 33;
  v.node_software_version = "finalis-tests/0.7";
  v.start_height = 44;
  v.start_hash.fill(0x55);

  const Bytes b = p2p::ser_version(v);
  auto d = p2p::de_version(b);
  ASSERT_TRUE(d.has_value());
  ASSERT_EQ(d->proto_version, v.proto_version);
  ASSERT_EQ(d->network_id, v.network_id);
  ASSERT_EQ(d->feature_flags, v.feature_flags);
  ASSERT_EQ(d->services, v.services);
  ASSERT_EQ(d->timestamp, v.timestamp);
  ASSERT_EQ(d->nonce, v.nonce);
  ASSERT_EQ(d->node_software_version, v.node_software_version);
  ASSERT_EQ(d->start_height, v.start_height);
  ASSERT_EQ(d->start_hash, v.start_hash);
}

TEST(test_version_message_accepts_bootstrap_fingerprint_length) {
  p2p::VersionMsg v;
  v.proto_version = PROTOCOL_VERSION;
  v.network_id = mainnet_network().network_id;
  v.feature_flags = 0;
  v.services = 0;
  v.timestamp = 1;
  v.nonce = 2;
  v.node_software_version =
      "finalis-node/0.7;genesis=ad1eb4a5a0b1ee0e2f062539542b972d35bd216edd702e345fae76475a759a77;"
      "network_id=192d26a3e3decbc1919afbbe9d849149;cv=7;"
      "bootstrap_validator=f7b672871002c9286fab332251a82e2c7339dbf21fc8e8350ed1bcbeb671775f;"
      "validator_pubkey=be71f29a6c3fa5f32cff5a2977ca38394a386183e48046190a52bcaaca5b1090";
  v.start_height = 3;
  v.start_hash.fill(0x44);

  const Bytes b = p2p::ser_version(v);
  auto d = p2p::de_version(b);
  ASSERT_TRUE(d.has_value());
  ASSERT_EQ(d->node_software_version, v.node_software_version);
}

TEST(test_prefix_classification) {
  ASSERT_EQ(p2p::classify_prefix(Bytes{'H', 'T', 'T', 'P'}), p2p::PrefixKind::HTTP);
  ASSERT_EQ(p2p::classify_prefix(Bytes{'{', '"', 'a'}), p2p::PrefixKind::JSON);
  ASSERT_EQ(p2p::classify_prefix(Bytes{0x16, 0x03, 0x01, 0x00}), p2p::PrefixKind::TLS);
  ASSERT_EQ(p2p::classify_prefix(Bytes{0x01, 0x02, 0x03}), p2p::PrefixKind::UNKNOWN);
}

TEST(test_propose_codec_roundtrip) {
  p2p::ProposeMsg p;
  p.height = 10;
  p.round = 3;
  p.prev_finalized_hash.fill(0x11);
  p.frontier_proposal_bytes = Bytes{0xAA, 0xBB, 0xCC};

  const Bytes b = p2p::ser_propose(p);
  auto d = p2p::de_propose(b);
  ASSERT_TRUE(d.has_value());
  ASSERT_EQ(d->height, p.height);
  ASSERT_EQ(d->round, p.round);
  ASSERT_EQ(d->prev_finalized_hash, p.prev_finalized_hash);
  ASSERT_EQ(d->frontier_proposal_bytes, p.frontier_proposal_bytes);
}

TEST(test_vote_codec_roundtrip) {
  p2p::VoteMsg m;
  m.vote.height = 7;
  m.vote.round = 2;
  m.vote.block_id.fill(0x31);
  m.vote.validator_pubkey.fill(0x41);
  m.vote.signature.fill(0x51);

  const Bytes b = p2p::ser_vote(m);
  auto d = p2p::de_vote(b);
  ASSERT_TRUE(d.has_value());
  ASSERT_EQ(d->vote.height, m.vote.height);
  ASSERT_EQ(d->vote.round, m.vote.round);
  ASSERT_EQ(d->vote.block_id, m.vote.block_id);
  ASSERT_EQ(d->vote.validator_pubkey, m.vote.validator_pubkey);
  ASSERT_EQ(d->vote.signature, m.vote.signature);
}

TEST(test_version_message_rejects_oversized_software_string) {
  codec::ByteWriter w;
  w.u32le(PROTOCOL_VERSION);
  w.bytes_fixed(mainnet_network().network_id);
  w.u64le(0);
  w.u64le(0);
  w.u64le(0);
  w.u32le(0);
  Bytes sw(1100, 'x');  // over the 1024-byte cap
  w.varbytes(sw);
  w.u64le(0);
  Hash32 zero{};
  w.bytes_fixed(zero);
  ASSERT_TRUE(!p2p::de_version(w.take()).has_value());
}

TEST(test_version_message_rejects_wrapping_varbytes_length) {
  // Regression: a length near 2^64 used to wrap `off + n` and throw from the Bytes ctor,
  // terminating the node from a single pre-handshake VERSION frame.
  for (const std::uint64_t len : {~std::uint64_t{0}, ~std::uint64_t{0} - 57, ~std::uint64_t{0} - 100}) {
    codec::ByteWriter w;
    w.u32le(PROTOCOL_VERSION);
    w.bytes_fixed(mainnet_network().network_id);
    w.u64le(0);
    w.u64le(0);
    w.u64le(0);
    w.u32le(0);
    w.varint(len);
    w.u64le(0);
    Hash32 zero{};
    w.bytes_fixed(zero);
    ASSERT_TRUE(!p2p::de_version(w.take()).has_value());
  }
  Bytes buf(16, 0);
  codec::ByteReader r(buf);
  ASSERT_TRUE(r.u32le().has_value());
  ASSERT_TRUE(!r.bytes(~std::size_t{0}).has_value());
  ASSERT_TRUE(!r.bytes(~std::size_t{0} - 3).has_value());
  ASSERT_TRUE(r.bytes(12).has_value());
}

TEST(test_peer_manager_starts_reader_before_connected_event) {
  if (!can_open_loopback_listener_for_test()) return;
  const auto net = mainnet_network();
  const std::uint16_t port = reserve_test_port();
  if (port == 0) return;

  p2p::PeerManager listener;
  p2p::PeerManager dialer;
  listener.configure_network(net.magic, net.protocol_version, net.max_payload_len);
  dialer.configure_network(net.magic, net.protocol_version, net.max_payload_len);
  listener.configure_limits({3000, 3000, 3000, 1024 * 1024, 100, 8});
  dialer.configure_limits({3000, 3000, 3000, 1024 * 1024, 100, 8});

  std::mutex mu;
  std::condition_variable cv;
  bool listener_received_version = false;
  bool listener_saw_connected = false;
  bool listener_callback_observed_read = false;

  p2p::VersionMsg v;
  v.proto_version = net.protocol_version;
  v.network_id = net.network_id;
  v.feature_flags = net.feature_flags;
  v.timestamp = 1;
  v.nonce = 2;
  v.node_software_version = "finalis-tests/0.7";
  v.start_height = 0;
  v.start_hash.fill(0x11);

  listener.set_on_message([&](int, std::uint16_t msg_type, const Bytes&) {
    if (msg_type != p2p::MsgType::VERSION) return;
    {
      std::lock_guard<std::mutex> lk(mu);
      listener_received_version = true;
    }
    cv.notify_all();
  });
  dialer.set_on_message([](int, std::uint16_t, const Bytes&) {});

  listener.set_on_event([&](int peer_id, p2p::PeerManager::PeerEventType type, const std::string&) {
    if (type != p2p::PeerManager::PeerEventType::CONNECTED) return;
    listener_saw_connected = true;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(500);
    std::unique_lock<std::mutex> lk(mu);
    listener_callback_observed_read = cv.wait_until(lk, deadline, [&]() { return listener_received_version; });
    (void)peer_id;
  });
  dialer.set_on_event([&](int peer_id, p2p::PeerManager::PeerEventType type, const std::string&) {
    if (type != p2p::PeerManager::PeerEventType::CONNECTED) return;
    ASSERT_TRUE(dialer.send_to(peer_id, p2p::MsgType::VERSION, p2p::ser_version(v)));
  });

  ASSERT_TRUE(listener.start_listener("127.0.0.1", port));
  ASSERT_TRUE(dialer.connect_to("127.0.0.1", port));

  const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
  while (std::chrono::steady_clock::now() < deadline) {
    {
      std::lock_guard<std::mutex> lk(mu);
      if (listener_received_version) break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
  }

  listener.stop();
  dialer.stop();

  ASSERT_TRUE(listener_saw_connected);
  ASSERT_TRUE(listener_received_version);
  ASSERT_TRUE(listener_callback_observed_read);
}

TEST(test_tx_message_rejects_oversized_payload) {
  codec::ByteWriter w;
  Bytes tx_bytes(300 * 1024, 0xAA);
  w.varbytes(tx_bytes);
  ASSERT_TRUE(!p2p::de_tx(w.take()).has_value());
}

TEST(test_tx_result_message_roundtrip_and_bounds) {
  p2p::TxResultMsg m;
  m.txid.fill(0x42);
  m.accepted = false;
  m.reason = "double spend in mempool";
  const Bytes enc = p2p::ser_tx_result(m);
  const auto back = p2p::de_tx_result(enc);
  ASSERT_TRUE(back.has_value());
  ASSERT_TRUE(back->txid == m.txid && !back->accepted && back->reason == m.reason);

  Bytes bad_flag = enc;
  bad_flag[32] = 2;  // accepted is 0 or 1
  ASSERT_TRUE(!p2p::de_tx_result(bad_flag).has_value());

  codec::ByteWriter w;
  w.bytes_fixed(m.txid);
  w.u8(0);
  w.varbytes(Bytes(257, 'x'));
  ASSERT_TRUE(!p2p::de_tx_result(w.take()).has_value());
}

TEST(test_write_frame_fd_timed_times_out_against_nonreading_peer) {
#ifdef _WIN32
  return;
#else
  int fds[2]{-1, -1};
  ASSERT_EQ(::socketpair(AF_UNIX, SOCK_STREAM, 0, fds), 0);

  int sndbuf = 4096;
  (void)::setsockopt(fds[0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

  const int flags = ::fcntl(fds[0], F_GETFL, 0);
  ASSERT_TRUE(flags >= 0);
  ASSERT_EQ(::fcntl(fds[0], F_SETFL, flags | O_NONBLOCK), 0);

  Bytes fill(4096, 0xCD);
  while (true) {
    const ssize_t wrote = ::send(fds[0], reinterpret_cast<const char*>(fill.data()), static_cast<int>(fill.size()), 0);
    if (wrote > 0) continue;
    ASSERT_TRUE(wrote < 0);
    if (errno == EINTR) continue;
    if (errno != EAGAIN && errno != EWOULDBLOCK && errno != ENOBUFS) {
      ::close(fds[0]);
      ::close(fds[1]);
      return;
    }
    break;
  }

  ASSERT_EQ(::fcntl(fds[0], F_SETFL, flags), 0);

  p2p::Frame frame;
  frame.msg_type = p2p::MsgType::TX;
  frame.payload.assign(256, 0xAB);

  const auto start = std::chrono::steady_clock::now();
  ASSERT_TRUE(!p2p::write_frame_fd_timed(fds[0], frame, 50));
  const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start);
  ASSERT_TRUE(elapsed.count() < 500);

  ::close(fds[0]);
  ::close(fds[1]);
#endif
}

TEST(test_peer_manager_send_to_closed_peer_returns_false_without_duplicate_disconnect) {
  if (!can_open_loopback_listener_for_test()) return;
  const auto net = mainnet_network();
  const std::uint16_t port = reserve_test_port();
  if (port == 0) return;

  p2p::PeerManager listener;
  p2p::PeerManager dialer;
  listener.configure_network(net.magic, net.protocol_version, net.max_payload_len);
  dialer.configure_network(net.magic, net.protocol_version, net.max_payload_len);
  listener.configure_limits({3000, 3000, 3000, 1024 * 1024, 100, 8});
  dialer.configure_limits({3000, 3000, 3000, 1024 * 1024, 100, 8});

  std::mutex mu;
  std::condition_variable cv;
  int connected_peer_id = 0;
  int disconnect_events = 0;

  listener.set_on_message([](int, std::uint16_t, const Bytes&) {});
  dialer.set_on_message([](int, std::uint16_t, const Bytes&) {});

  dialer.set_on_event([&](int peer_id, p2p::PeerManager::PeerEventType type, const std::string&) {
    std::lock_guard<std::mutex> lk(mu);
    if (type == p2p::PeerManager::PeerEventType::CONNECTED) {
      connected_peer_id = peer_id;
      cv.notify_all();
    } else if (type == p2p::PeerManager::PeerEventType::DISCONNECTED) {
      ++disconnect_events;
      cv.notify_all();
    }
  });
  listener.set_on_event([](int, p2p::PeerManager::PeerEventType, const std::string&) {});

  ASSERT_TRUE(listener.start_listener("127.0.0.1", port));
  ASSERT_TRUE(dialer.connect_to("127.0.0.1", port));

  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::seconds(2), [&]() { return connected_peer_id != 0; }));
  }

  dialer.disconnect_peer(connected_peer_id);
  ASSERT_TRUE(!dialer.send_to(connected_peer_id, p2p::MsgType::PING, p2p::ser_ping(p2p::PingMsg{123})));

  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::seconds(2), [&]() { return disconnect_events >= 1; }));
  }

  std::this_thread::sleep_for(std::chrono::milliseconds(200));

  listener.stop();
  dialer.stop();

  ASSERT_EQ(disconnect_events, 1);
}

TEST(test_peer_manager_refuses_oversized_payload_without_dropping_peer) {
  if (!can_open_loopback_listener_for_test()) return;
  const auto net = mainnet_network();
  const std::uint16_t port = reserve_test_port();
  if (port == 0) return;

  p2p::PeerManager listener;
  p2p::PeerManager dialer;
  const std::size_t max_payload = 64 * 1024;
  listener.configure_network(net.magic, net.protocol_version, max_payload);
  dialer.configure_network(net.magic, net.protocol_version, max_payload);
  listener.configure_limits({3000, 3000, 3000, 1024 * 1024, 100, 8});
  dialer.configure_limits({3000, 3000, 3000, 1024 * 1024, 100, 8});

  std::mutex mu;
  std::condition_variable cv;
  int connected_peer_id = 0;
  int pings_received = 0;
  int disconnect_events = 0;

  listener.set_on_message([&](int, std::uint16_t type, const Bytes&) {
    if (type != p2p::MsgType::PING) return;
    std::lock_guard<std::mutex> lk(mu);
    ++pings_received;
    cv.notify_all();
  });
  dialer.set_on_message([](int, std::uint16_t, const Bytes&) {});
  dialer.set_on_event([&](int peer_id, p2p::PeerManager::PeerEventType type, const std::string&) {
    std::lock_guard<std::mutex> lk(mu);
    if (type == p2p::PeerManager::PeerEventType::CONNECTED) connected_peer_id = peer_id;
    if (type == p2p::PeerManager::PeerEventType::DISCONNECTED) ++disconnect_events;
    cv.notify_all();
  });
  listener.set_on_event([](int, p2p::PeerManager::PeerEventType, const std::string&) {});

  ASSERT_TRUE(listener.start_listener("127.0.0.1", port));
  ASSERT_TRUE(dialer.connect_to("127.0.0.1", port));
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::seconds(2), [&]() { return connected_peer_id != 0; }));
  }

  // Before the handshake only handshake frames leave: anything else counts against an honest sender.
  ASSERT_TRUE(!dialer.send_to(connected_peer_id, p2p::MsgType::PING, p2p::ser_ping(p2p::PingMsg{6})));
  ASSERT_TRUE(dialer.mark_handshake_tx(connected_peer_id, true, true));
  ASSERT_TRUE(dialer.mark_handshake_rx(connected_peer_id, true, true));

  ASSERT_TRUE(!dialer.send_to(connected_peer_id, p2p::MsgType::TRANSITION, Bytes(max_payload + 1, 0xAB)));
  ASSERT_TRUE(dialer.send_to(connected_peer_id, p2p::MsgType::PING, p2p::ser_ping(p2p::PingMsg{7})));
  {
    std::unique_lock<std::mutex> lk(mu);
    ASSERT_TRUE(cv.wait_for(lk, std::chrono::seconds(2), [&]() { return pings_received >= 1; }));
    ASSERT_EQ(disconnect_events, 0);
  }

  listener.stop();
  dialer.stop();
}

// A frame body gets a size-proportional budget (base + 1 Mbit/s floor), with a per-chunk stall limit:
// a slow but steady sender is read in full, a stalled one fails at the stall limit.
TEST(test_read_frame_body_budget_scales_with_size_and_detects_stalls) {
#ifdef _WIN32
  return;
#else
  constexpr std::uint32_t kMagic = 0x11223344;
  constexpr std::uint16_t kVersion = 1;
  constexpr std::uint32_t kBaseMs = 200;
  p2p::Frame frame;
  frame.msg_type = p2p::MsgType::TRANSITION;
  frame.payload.assign(256 * 1024, 0x5A);
  const Bytes raw = p2p::encode_frame(frame, kMagic, kVersion);
  ASSERT_TRUE(p2p::transfer_deadline_ms(kBaseMs, frame.payload.size()) == kBaseMs + 2000);

  const auto run = [&](bool stall) {
    int fds[2]{-1, -1};
    if (::socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) return std::make_pair(false, std::int64_t{0});
    std::thread writer([&]() {
      // Header plus the first chunk at once, then 64 KiB every 300 ms (> kBaseMs per chunk overall).
      std::size_t off = std::min<std::size_t>(raw.size(), 12 + 64 * 1024);
      (void)::send(fds[0], raw.data(), off, MSG_NOSIGNAL);
      while (off < raw.size()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(stall ? 1500 : 300));
        if (stall) break;
        std::size_t n = std::min<std::size_t>(64 * 1024, raw.size() - off);
        if (raw.size() - off - n < 64) n = raw.size() - off;  // the checksum travels with the last chunk
        if (::send(fds[0], raw.data() + off, n, MSG_NOSIGNAL) <= 0) break;
        off += n;
      }
    });
    const auto start = std::chrono::steady_clock::now();
    p2p::FrameReadError err = p2p::FrameReadError::NONE;
    const auto got = p2p::read_frame_fd_timed(fds[1], 8 * 1024 * 1024, kMagic, kVersion, 1000, kBaseMs, &err, nullptr);
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
    ::shutdown(fds[0], SHUT_RDWR);
    writer.join();
    ::close(fds[0]);
    ::close(fds[1]);
    return std::make_pair(got.has_value() && got->payload == frame.payload, static_cast<std::int64_t>(ms));
  };
  const auto [slow_ok, slow_ms] = run(false);
  ASSERT_TRUE(slow_ok);
  ASSERT_TRUE(slow_ms > kBaseMs);  // the old whole-frame deadline would have failed this read
  const auto [stall_ok, stall_ms] = run(true);
  ASSERT_TRUE(!stall_ok);
  ASSERT_TRUE(stall_ms < 1400);  // per-chunk stall limit (kBaseMs + 0.5 s), not the full 2.2 s budget
#endif
}

// IPv6 endpoints: the plain form (what NetAddress::key() writes and older nodes parse) and the
// bracketed form people write ([addr]:port) must give the same address, without brackets, so the
// routability checks, dialing and the self-endpoint comparison all see a real IPv6 literal.
TEST(test_parse_endpoint_accepts_ipv6_with_and_without_brackets) {
  const auto plain = p2p::parse_endpoint("2001:db8::7:19540");
  ASSERT_TRUE(plain.has_value());
  ASSERT_EQ(plain->ip, std::string("2001:db8::7"));
  ASSERT_EQ(plain->port, 19540);

  const auto bracketed = p2p::parse_endpoint("[2001:db8::7]:19540");
  ASSERT_TRUE(bracketed.has_value());
  ASSERT_EQ(bracketed->ip, std::string("2001:db8::7"));
  ASSERT_EQ(bracketed->port, 19540);
  ASSERT_TRUE(*bracketed == *plain);
  // key() keeps the plain form: it is what VERSION carries to older nodes, and parses back.
  ASSERT_EQ(bracketed->key(), std::string("2001:db8::7:19540"));
  ASSERT_TRUE(p2p::parse_endpoint(bracketed->key()).value() == *plain);

  ASSERT_TRUE(!p2p::parse_endpoint("[2001:db8::7]").has_value());
  ASSERT_TRUE(!p2p::parse_endpoint("[2001:db8::7]19540").has_value());
  ASSERT_TRUE(!p2p::parse_endpoint("[not-an-ip]:19540").has_value());
  ASSERT_TRUE(!p2p::parse_endpoint("[]:19540").has_value());

  const auto v4 = p2p::parse_endpoint("203.0.113.7:19540");
  ASSERT_TRUE(v4.has_value());
  ASSERT_EQ(v4->ip, std::string("203.0.113.7"));
}

// Dial-back bookkeeping: a probe of an announced endpoint verifies it only when the node there
// shows the announcer's instance id; probes are bounded per endpoint and overall.
// Issue #3: gossiped non-default-port addresses are probed, never stored as is, and the probes
// are bounded so gossip cannot point a node at someone's ports.
TEST(test_dialback_gossip_probe_verifies_any_other_node_of_the_network) {
  using p2p::DialbackTracker;
  DialbackTracker t;
  const p2p::NetAddress ep{"198.51.100.40", 23456};
  std::uint64_t now = 1'000'000;
  ASSERT_TRUE(t.request_gossip(ep, now));
  ASSERT_TRUE(!t.request_gossip(ep, now));  // already queued
  ASSERT_TRUE(t.has_due(now));
  const auto due = t.take_due(now);
  ASSERT_EQ(due.size(), 1u);
  // Gossip carries no instance id: any valid one verifies, a missing or malformed one does not.
  auto r = t.on_version(ep.key(), "0123456789abcdef", now + 100);
  ASSERT_TRUE(r.has_value());
  ASSERT_TRUE(r->result == DialbackTracker::Result::Verified);
  ASSERT_TRUE(!t.request_gossip(ep, now + 200));  // verified recently

  const p2p::NetAddress ep2{"198.51.100.41", 23456};
  ASSERT_TRUE(t.request_gossip(ep2, now));
  (void)t.take_due(now);
  auto bad = t.on_version(ep2.key(), "", now + 100);
  ASSERT_TRUE(bad.has_value());
  ASSERT_TRUE(bad->result == DialbackTracker::Result::Mismatch);
  // One attempt per endpoint per kRetryMs, verified or not.
  ASSERT_TRUE(!t.request_gossip(ep2, now + 1000));
  ASSERT_TRUE(t.request_gossip(ep2, now + DialbackTracker::kRetryMs));
}

TEST(test_dialback_gossip_probes_are_bounded_per_ip_per_minute_and_queue) {
  using p2p::DialbackTracker;
  std::uint64_t now = 1'000'000;
  {
    // At most kGossipPortsPerIp distinct ports of one IP per kRetryMs: no port scan through gossip.
    DialbackTracker t;
    const std::string victim = "198.51.100.50";
    std::size_t queued = 0;
    for (std::uint16_t port = 20000; port < 20100; ++port) {
      if (t.request_gossip(p2p::NetAddress{victim, port}, now)) ++queued;
    }
    ASSERT_EQ(queued, DialbackTracker::kGossipPortsPerIp);
    ASSERT_TRUE(t.request_gossip(p2p::NetAddress{"198.51.100.51", 20000}, now));  // another IP
    ASSERT_TRUE(!t.request_gossip(p2p::NetAddress{victim, 20050}, now + DialbackTracker::kRetryMs - 1));
    ASSERT_TRUE(t.request_gossip(p2p::NetAddress{victim, 20050}, now + DialbackTracker::kRetryMs));
  }
  {
    // At most kGossipProbesPerMinute gossip probes a minute; announcements are not held back.
    DialbackTracker t;
    for (int i = 0; i < 10; ++i) {
      ASSERT_TRUE(t.request_gossip(p2p::NetAddress{"203.0.113." + std::to_string(10 + i), 23456}, now));
    }
    ASSERT_TRUE(t.request(p2p::NetAddress{"203.0.113.200", 19540}, "0123456789abcdef", false, now));
    const auto first = t.take_due(now);
    ASSERT_EQ(first.size(), DialbackTracker::kGossipProbesPerMinute + 1);
    ASSERT_TRUE(std::any_of(first.begin(), first.end(), [](const p2p::NetAddress& a) { return a.ip == "203.0.113.200"; }));
    ASSERT_TRUE(!t.has_due(now + 1000));  // gossip waits for the next minute
    ASSERT_TRUE(t.take_due(now + 1000).empty());
    ASSERT_TRUE(t.has_due(now + 60'000));
    ASSERT_EQ(t.take_due(now + 60'000).size(), DialbackTracker::kGossipProbesPerMinute);
  }
  {
    // At most kMaxGossipPending queued gossip probes.
    DialbackTracker t;
    std::size_t queued = 0;
    for (int i = 0; i < 200; ++i) {
      const std::string ip = "10." + std::to_string(i / 250) + "." + std::to_string(i % 250) + ".1";
      if (t.request_gossip(p2p::NetAddress{ip, 23456}, now)) ++queued;
    }
    ASSERT_EQ(queued, DialbackTracker::kMaxGossipPending);
    // Announcements still queue.
    ASSERT_TRUE(t.request(p2p::NetAddress{"203.0.113.201", 19540}, "0123456789abcdef", false, now));
  }
}

TEST(test_dialback_verifies_only_the_announcing_instance) {
  using p2p::DialbackTracker;
  DialbackTracker t;
  const p2p::NetAddress ep{"2001:db8::7", 19540};
  const std::string me = "0123456789abcdef";
  const std::string other = "fedcba9876543210";
  std::uint64_t now = 1'000'000;

  ASSERT_TRUE(t.request(ep, me, false, now));
  ASSERT_TRUE(!t.request(ep, me, false, now));  // already queued
  auto due = t.take_due(now);
  ASSERT_EQ(due.size(), 1u);
  ASSERT_TRUE(due[0] == ep);
  ASSERT_TRUE(!t.has_due(now));
  // A VERSION on an unrelated outbound connection is not a probe result.
  ASSERT_TRUE(!t.on_version("203.0.113.9:19540", me, now).has_value());
  auto r = t.on_version(ep.key(), me, now + 100);
  ASSERT_TRUE(r.has_value());
  ASSERT_TRUE(r->result == DialbackTracker::Result::Verified);
  ASSERT_TRUE(!r->ip_matched);
  ASSERT_TRUE(t.recently_verified(ep.key(), me, now + 200));
  ASSERT_TRUE(!t.recently_verified(ep.key(), other, now + 200));
  ASSERT_TRUE(!t.request(ep, me, false, now + 1000));  // verified: no new probe
  ASSERT_TRUE(!t.recently_verified(ep.key(), me, now + DialbackTracker::kVerifiedTtlMs + 101));

  // Someone announces this address with a different instance: the node there is not them.
  const p2p::NetAddress victim{"198.51.100.20", 19540};
  ASSERT_TRUE(t.request(victim, other, true, now));
  ASSERT_EQ(t.take_due(now).size(), 1u);
  r = t.on_version(victim.key(), me, now + 50);
  ASSERT_TRUE(r.has_value());
  ASSERT_TRUE(r->result == DialbackTracker::Result::Mismatch);
  ASSERT_TRUE(r->ip_matched);
  // ... and it is not dialed again for kRetryMs, however often it is announced.
  for (int i = 0; i < 100; ++i) ASSERT_TRUE(!t.request(victim, other, true, now + 1000 + i));
  ASSERT_TRUE(t.request(victim, other, true, now + DialbackTracker::kRetryMs + 1));
}

TEST(test_dialback_is_rate_limited_and_times_out) {
  using p2p::DialbackTracker;
  DialbackTracker t;
  const std::string inst = "00000000000000aa";
  std::uint64_t now = 5'000'000;
  for (int i = 0; i < 20; ++i) ASSERT_TRUE(t.request(p2p::NetAddress{"203.0.113." + std::to_string(i + 1), 19540}, inst, false, now));
  ASSERT_EQ(t.take_due(now).size(), DialbackTracker::kProbesPerMinute);
  ASSERT_EQ(t.take_due(now + 30'000).size(), 0u);  // same minute
  ASSERT_EQ(t.take_due(now + 60'000).size(), DialbackTracker::kProbesPerMinute);
  // Probes that never got a VERSION are reported unreachable after the timeout.
  const auto expired = t.expire(now + DialbackTracker::kProbeTimeoutMs);
  ASSERT_EQ(expired.size(), DialbackTracker::kProbesPerMinute);
  for (const auto& o : expired) ASSERT_TRUE(o.result == DialbackTracker::Result::Unreachable);
  // A failed connect is reported once.
  const auto in_flight = t.take_due(now + 120'000);
  ASSERT_TRUE(!in_flight.empty());
  ASSERT_TRUE(t.on_connect_failed(in_flight[0].key(), now + 120'001).has_value());
  ASSERT_TRUE(!t.on_connect_failed(in_flight[0].key(), now + 120'002).has_value());
  // Bad input is refused.
  ASSERT_TRUE(!t.request(p2p::NetAddress{"203.0.113.99", 0}, inst, false, now));
  ASSERT_TRUE(!t.request(p2p::NetAddress{"203.0.113.99", 19540}, "not-hex", false, now));
  ASSERT_TRUE(!t.request(p2p::NetAddress{"203.0.113.99", 19540}, "", false, now));
  // The queue is bounded.
  DialbackTracker full;
  std::size_t accepted = 0;
  for (std::size_t i = 0; i < DialbackTracker::kMaxPending + 50; ++i) {
    accepted += full.request(p2p::NetAddress{"10.0." + std::to_string(i / 250) + "." + std::to_string(i % 250), 19540},
                             inst, false, now) ? 1 : 0;
  }
  ASSERT_EQ(accepted, DialbackTracker::kMaxPending);
}

TEST(test_dialback_instance_ids_are_random_hex) {
  const auto a = p2p::make_dialback_instance_id();
  const auto b = p2p::make_dialback_instance_id();
  ASSERT_TRUE(p2p::valid_dialback_instance_id(a));
  ASSERT_TRUE(p2p::valid_dialback_instance_id(b));
  ASSERT_TRUE(a != b);
  ASSERT_TRUE(!p2p::valid_dialback_instance_id("0123456789ABCDEF"));
  ASSERT_TRUE(!p2p::valid_dialback_instance_id("0123456789abcde"));
}

// A dial-back verified endpoint is kept even on a non-default port (a home node forwarding another
// outside port, or a second node behind one router); unverified ones on that port are not.
TEST(test_addrman_keeps_dialback_verified_endpoints_on_other_ports) {
  const std::string path = "/tmp/finalis_addrman_port_verified_" + std::to_string(::getpid()) + ".jsonl";
  p2p::AddrMan am(100);
  p2p::AddrPolicy policy;
  policy.required_port = 19540;
  policy.reject_unroutable = true;
  am.set_policy(policy);
  const p2p::NetAddress other_port{"2001:db8::7", 20540};
  const p2p::NetAddress unroutable{"192.168.1.10", 20540};

  am.add_or_update(other_port, 100);
  ASSERT_TRUE(am.all().empty());  // the default-port rule, as before
  am.add_verified(other_port, 100);
  am.add_verified(unroutable, 100);  // verification does not make a private address public
  ASSERT_EQ(am.all().size(), 1u);
  ASSERT_TRUE(am.all()[0].addr == other_port);
  ASSERT_TRUE(am.all()[0].port_verified);
  // Failures count, so a dead verified endpoint backs off instead of being dialed forever.
  am.mark_fail(other_port, 200, "tcp-connect-failed");
  ASSERT_EQ(am.all()[0].fail_count, 1u);
  ASSERT_TRUE(am.select_candidates(10, 201).empty());
  // It survives a restart.
  ASSERT_TRUE(am.save(path));
  p2p::AddrMan loaded(100);
  loaded.set_policy(policy);
  ASSERT_TRUE(loaded.load(path));
  ASSERT_EQ(loaded.all().size(), 1u);
  ASSERT_TRUE(loaded.all()[0].port_verified);
  std::filesystem::remove(path);
}
