// SPDX-License-Identifier: MIT

#include "p2p/peer_manager.hpp"

#include <array>
#include <chrono>
#include <thread>
#include <cerrno>
#include <cstring>
#include <exception>
#include <optional>
#include <sstream>

#include "p2p/messages.hpp"

namespace finalis::p2p {
namespace {

std::string bytes_to_hex_prefix(const Bytes& in, std::size_t n = 16) {
  const std::size_t take = std::min(n, in.size());
  return hex_encode(Bytes(in.begin(), in.begin() + take));
}

std::string u32_hex(std::uint32_t v) {
  std::ostringstream oss;
  oss << "0x" << std::hex << std::nouppercase << v;
  return oss.str();
}

std::string frame_fail_detail(const FrameFailureInfo& fi) {
  std::ostringstream oss;
  oss << "reason=" << frame_read_error_string(fi.reason) << " class=" << prefix_kind_string(fi.prefix_kind)
      << " expected_magic=" << u32_hex(fi.expected_magic)
      << " expected_proto=" << std::to_string(fi.expected_proto_version)
      << " hdr_read=" << fi.header_bytes_read << " body_read=" << fi.body_bytes_read
      << " checksum_read=" << fi.checksum_bytes_read << " eof=" << (fi.saw_eof ? "1" : "0")
      << " first16=" << bytes_to_hex_prefix(fi.first_bytes);
  if (fi.received_magic.has_value()) oss << " received_magic=" << u32_hex(*fi.received_magic);
  if (fi.payload_len.has_value()) oss << " payload_len=" << *fi.payload_len;
  return oss.str();
}

bool connect_with_timeout(net::SocketHandle fd, const sockaddr* addr, socklen_t addrlen, std::uint32_t timeout_ms) {
  if (!net::set_nonblocking(fd, true)) return false;

  const int rc = ::connect(fd, addr, addrlen);
  if (rc == 0) {
    (void)net::set_nonblocking(fd, false);
    return true;
  }
  const int err = net::socket_last_error();
#ifdef _WIN32
  if (err != WSAEWOULDBLOCK && err != WSAEINPROGRESS) {
#else
  if (err != EINPROGRESS) {
#endif
    (void)net::set_nonblocking(fd, false);
    return false;
  }
  if (!net::wait_writable(fd, timeout_ms)) {
    (void)net::set_nonblocking(fd, false);
    return false;
  }

  int so_error = 0;
  socklen_t so_error_len = sizeof(so_error);
  if (::getsockopt(fd, SOL_SOCKET, SO_ERROR,
#ifdef _WIN32
                   reinterpret_cast<char*>(&so_error),
#else
                   &so_error,
#endif
                   &so_error_len) != 0) {
    (void)net::set_nonblocking(fd, false);
    return false;
  }
  (void)net::set_nonblocking(fd, false);
  return so_error == 0;
}

std::string peer_state_detail(const PeerInfo& info) {
  std::ostringstream oss;
  oss << "state="
      << "version_tx=" << (info.version_tx ? "1" : "0")
      << ",version_rx=" << (info.version_rx ? "1" : "0")
      << ",verack_tx=" << (info.verack_tx ? "1" : "0")
      << ",verack_rx=" << (info.verack_rx ? "1" : "0")
      << ",established=" << (info.established() ? "1" : "0")
      << ",proto=" << info.proto_version;
  return oss.str();
}

}  // namespace

void PeerManager::configure_network(std::uint32_t magic, std::uint16_t proto_version, std::size_t max_payload_len) {
  magic_ = magic;
  proto_version_ = proto_version;
  max_payload_len_ = max_payload_len;
}

bool PeerManager::start_listener(const std::string& bind_ip, std::uint16_t port) {
  if (!net::ensure_sockets()) return false;
  // CLEANSLATE: A dual-stack IPv6 listener accepts both IPv6 and IPv4 peers.
  listen_fd_ = ::socket(AF_INET6, SOCK_STREAM, 0);
  if (!net::valid_socket(listen_fd_)) return false;
  net::set_close_on_exec(listen_fd_);
  (void)net::set_reuseaddr(listen_fd_);
  int v6only = 0;
  if (::setsockopt(listen_fd_, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&v6only), sizeof(v6only)) != 0) {
    net::close_socket(listen_fd_);
    listen_fd_ = net::kInvalidSocket;
    return false;
  }

  sockaddr_in6 addr{};
  addr.sin6_family = AF_INET6;
  addr.sin6_port = htons(port);
  if (bind_ip == "0.0.0.0" || bind_ip == "::") {
    addr.sin6_addr = in6addr_any;
  } else if (inet_pton(AF_INET6, bind_ip.c_str(), &addr.sin6_addr) != 1) {
    // IPv4 literal: bind the dual-stack socket to its IPv4-mapped form (::ffff:a.b.c.d).
    in_addr v4{};
    if (inet_pton(AF_INET, bind_ip.c_str(), &v4) != 1) {
      net::close_socket(listen_fd_);
      listen_fd_ = net::kInvalidSocket;
      return false;
    }
    addr.sin6_addr = in6addr_any;
    addr.sin6_addr.s6_addr[10] = 0xff;
    addr.sin6_addr.s6_addr[11] = 0xff;
    std::memcpy(&addr.sin6_addr.s6_addr[12], &v4, sizeof(v4));
  }

  if (bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    net::close_socket(listen_fd_);
    listen_fd_ = net::kInvalidSocket;
    return false;
  }
  sockaddr_in6 bound{};
  socklen_t blen = sizeof(bound);
  if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&bound), &blen) == 0) {
    listen_port_ = ntohs(bound.sin6_port);
  } else {
    listen_port_ = port;
  }
  if (listen(listen_fd_, 64) != 0) {
    net::close_socket(listen_fd_);
    listen_fd_ = net::kInvalidSocket;
    return false;
  }

  running_ = true;
  // The accept thread gets its own copy: stop() resets listen_fd_ while accept() is blocked on it.
  accept_thread_ = std::thread([this, fd = listen_fd_]() { accept_loop(fd); });
  return true;
}

bool PeerManager::connect_to(const std::string& host, std::uint16_t port) {
  if (!net::ensure_sockets()) return false;
  if (!running_) running_ = true;

  addrinfo hints{};
  // CLEANSLATE: Resolve both address families for outbound peers.
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  addrinfo* res = nullptr;
  if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0) return false;

  net::SocketHandle fd = net::kInvalidSocket;
  for (addrinfo* it = res; it != nullptr; it = it->ai_next) {
    fd = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
    if (!net::valid_socket(fd)) continue;
    net::set_close_on_exec(fd);
    if (connect_with_timeout(fd, it->ai_addr, static_cast<socklen_t>(it->ai_addrlen), limits_.handshake_timeout_ms)) break;
    net::close_socket(fd);
    fd = net::kInvalidSocket;
  }
  freeaddrinfo(res);
  if (!net::valid_socket(fd)) return false;

  start_peer(fd, host + ":" + std::to_string(port), host, false);
  return true;
}

void PeerManager::stop() {
  const bool was_running = running_.exchange(false);

  if (net::valid_socket(listen_fd_)) {
    net::shutdown_socket(listen_fd_);
    net::close_socket(listen_fd_);
    listen_fd_ = net::kInvalidSocket;
    listen_port_ = 0;
  }

  if (accept_thread_.joinable()) accept_thread_.join();
  // Classifier threads can still admit peers: join them before the peers are collected.
  std::vector<ReaderThread> classify_threads;
  {
    std::lock_guard<std::mutex> lk(classify_threads_mu_);
    classify_threads.swap(classify_threads_);
  }
  for (auto& t : classify_threads) {
    if (t.thread.joinable()) t.thread.join();
  }

  std::vector<std::shared_ptr<PeerConn>> peers;
  {
    std::lock_guard<std::mutex> lk(mu_);
    for (auto& [_, p] : peers_) peers.push_back(p);
    peers_.clear();
  }

  // Each reader thread closes its own fd once its writer has exited.
  for (auto& p : peers) request_close(p, false);

  if (was_running || active_readers_.load() != 0) {
    std::unique_lock<std::mutex> lk(reader_wait_mu_);
    reader_wait_cv_.wait_for(lk, std::chrono::seconds(5), [this]() { return active_readers_.load() == 0; });
  }

  std::vector<ReaderThread> reader_threads;
  {
    std::lock_guard<std::mutex> threads_lk(reader_threads_mu_);
    reader_threads.swap(reader_threads_);
  }
  for (auto& t : reader_threads) {
    if (t.thread.joinable()) t.thread.join();
  }
}

bool PeerManager::send_to(int peer_id, std::uint16_t msg_type, const Bytes& payload, bool low_priority) {
  std::shared_ptr<PeerConn> p;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = peers_.find(peer_id);
    if (it == peers_.end()) return false;
    p = it->second;
    // A peer still in its handshake scores anything else as pre-handshake traffic (20 points, ban
    // at 100), so honest validators that reconnect often end up banning each other. Send only what
    // the receiver accepts at this stage: the handshake, then (after both VERSIONs and our VERACK)
    // the bootstrap sync requests and replies.
    if (!p->info.established() && msg_type != MsgType::VERSION && msg_type != MsgType::VERACK) {
      if (!is_bootstrap_sync_msg(msg_type) || !(p->info.version_rx && p->info.version_tx && p->info.verack_tx)) {
        return false;
      }
    }
  }

  // Peers drop frames above max_payload_len (and score the sender), so never emit one; callers
  // must chunk. Refusing locally keeps an oversized response from costing us the peer.
  if (payload.size() > max_payload_len_) return false;

  Bytes frame = encode_frame(Frame{msg_type, payload}, magic_, proto_version_);
  bool overflow = false;
  {
    std::lock_guard<std::mutex> wl(p->write_mu);
    if (p->closing) return false;
    // A single frame is always admitted into an empty queue so max-size frames stay sendable.
    if (p->queued_msgs >= limits_.max_outbound_queue_msgs ||
        (p->queued_msgs > 0 && p->queued_bytes + frame.size() > limits_.max_outbound_queue_bytes)) {
      overflow = true;
    } else {
      p->queued_msgs += 1;
      p->queued_bytes += frame.size();
      p->outq.push_back(std::move(frame));
    }
  }
  if (overflow) {
    if (low_priority) {
      emit_event(peer_id, PeerEventType::QUEUE_OVERFLOW, "drop-low-priority");
      return false;
    }
    emit_event(peer_id, PeerEventType::QUEUE_OVERFLOW, "disconnect");
    request_close(p, false);
    return false;
  }
  p->out_cv.notify_one();
  return true;
}

void PeerManager::broadcast(std::uint16_t msg_type, const Bytes& payload) {
  const bool low_priority = (msg_type == MsgType::TX);
  for (int id : peer_ids()) {
    // Only to established peers: a peer still in its handshake counts anything else as
    // pre-handshake traffic and penalizes the (honest) sender.
    if (!get_peer_info(id).established()) continue;
    (void)send_to(id, msg_type, payload, low_priority);
  }
}

void PeerManager::disconnect_peer(int peer_id) {
  std::shared_ptr<PeerConn> p;
  {
    std::lock_guard<std::mutex> lk(mu_);
    auto it = peers_.find(peer_id);
    if (it == peers_.end()) return;
    p = it->second;
  }
  // Flush already-queued frames (e.g. a reject reason) before tearing down.
  request_close(p, true);
}

void PeerManager::request_close(const std::shared_ptr<PeerConn>& p, bool drain) {
  {
    std::lock_guard<std::mutex> wl(p->write_mu);
    if (!p->closing) {
      p->closing = true;
      if (!drain) {
        p->outq.clear();
        p->queued_msgs = 0;
        p->queued_bytes = 0;
      }
    } else if (!drain) {
      p->outq.clear();
      p->queued_msgs = 0;
      p->queued_bytes = 0;
    }
  }
  p->out_cv.notify_all();
}

void PeerManager::write_loop(const std::shared_ptr<PeerConn>& p) {
  std::unique_lock<std::mutex> lk(p->write_mu);
  std::optional<std::chrono::steady_clock::time_point> drain_deadline;
  while (true) {
    p->out_cv.wait(lk, [&p]() { return p->closing || !p->outq.empty(); });
    if (p->outq.empty()) break;  // closing and nothing left to flush
    if (p->closing) {
      const auto now = std::chrono::steady_clock::now();
      if (!drain_deadline) drain_deadline = now + std::chrono::milliseconds(limits_.frame_timeout_ms);
      if (!running_.load() || now >= *drain_deadline) break;
    }
    Bytes frame = std::move(p->outq.front());
    p->outq.pop_front();
    p->queued_msgs -= 1;
    p->queued_bytes -= frame.size();
    lk.unlock();
    const bool ok = write_all_timed(p->fd, frame.data(), frame.size(), limits_.frame_timeout_ms);
    const int send_errno = ok ? 0 : net::socket_last_error();
    lk.lock();
    if (!ok) {
      std::ostringstream oss;
      oss << "send-failed errno=" << send_errno << " err=\"" << net::socket_error_string(send_errno) << "\"";
      p->send_fail_detail = oss.str();
      p->closing = true;
      p->outq.clear();
      p->queued_msgs = 0;
      p->queued_bytes = 0;
      break;
    }
  }
  lk.unlock();
  // Wakes the reader blocked in recv; the reader owns the close.
  net::shutdown_socket(p->fd);
}

std::vector<int> PeerManager::peer_ids() const {
  std::vector<int> ids;
  std::lock_guard<std::mutex> lk(mu_);
  for (const auto& [id, _] : peers_) ids.push_back(id);
  return ids;
}

PeerInfo PeerManager::get_peer_info(int peer_id) const {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = peers_.find(peer_id);
  if (it == peers_.end()) return {};
  return it->second->info;
}

std::size_t PeerManager::inbound_count() const {
  std::size_t n = 0;
  std::lock_guard<std::mutex> lk(mu_);
  for (const auto& [_, p] : peers_) {
    if (p->inbound) ++n;
  }
  return n;
}

std::size_t PeerManager::outbound_count() const {
  std::size_t n = 0;
  std::lock_guard<std::mutex> lk(mu_);
  for (const auto& [_, p] : peers_) {
    if (!p->inbound) ++n;
  }
  return n;
}

bool PeerManager::mark_handshake_tx(int peer_id, bool version, bool verack) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = peers_.find(peer_id);
  if (it == peers_.end()) return false;
  if (version) it->second->info.version_tx = true;
  if (verack) it->second->info.verack_tx = true;
  return true;
}

bool PeerManager::mark_handshake_rx(int peer_id, bool version, bool verack) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = peers_.find(peer_id);
  if (it == peers_.end()) return false;
  if (version) it->second->info.version_rx = true;
  if (verack) it->second->info.verack_rx = true;
  return true;
}

bool PeerManager::set_peer_handshake_meta(int peer_id, std::uint32_t proto_version,
                                          const std::array<std::uint8_t, 16>& network_id, std::uint64_t feature_flags) {
  std::lock_guard<std::mutex> lk(mu_);
  auto it = peers_.find(peer_id);
  if (it == peers_.end()) return false;
  it->second->info.proto_version = proto_version;
  it->second->info.network_id = network_id;
  it->second->info.feature_flags = feature_flags;
  return true;
}

void PeerManager::accept_loop(net::SocketHandle listen_fd) {
  while (running_) {
    sockaddr_storage addr{};
    socklen_t len = sizeof(addr);
    net::SocketHandle fd = accept(listen_fd, reinterpret_cast<sockaddr*>(&addr), &len);
    if (!net::valid_socket(fd)) {
      if (!running_) break;
      continue;
    }
    net::set_close_on_exec(fd);
    char ipbuf[NI_MAXHOST]{};
    if (::getnameinfo(reinterpret_cast<sockaddr*>(&addr), len, ipbuf, sizeof(ipbuf), nullptr, 0, NI_NUMERICHOST) != 0) {
      net::shutdown_socket(fd);
      net::close_socket(fd);
      continue;
    }
    // The dual-stack listener reports IPv4 peers as ::ffff:a.b.c.d. Store them as plain
    // a.b.c.d so bans, bootstrap exemptions, addrman and self-endpoint checks see the
    // same form as outbound peers and configured endpoints.
    if (addr.ss_family == AF_INET6) {
      const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&addr);
      if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
        in_addr v4{};
        std::memcpy(&v4, &sin6->sin6_addr.s6_addr[12], sizeof(v4));
        if (::inet_ntop(AF_INET, &v4, ipbuf, sizeof(ipbuf)) == nullptr) {
          net::shutdown_socket(fd);
          net::close_socket(fd);
          continue;
        }
      }
    }
    char portbuf[NI_MAXSERV]{};
    if (::getnameinfo(reinterpret_cast<sockaddr*>(&addr), len, nullptr, 0, portbuf, sizeof(portbuf), NI_NUMERICSERV) != 0) {
      net::shutdown_socket(fd);
      net::close_socket(fd);
      continue;
    }
    const auto peer_port = static_cast<std::uint16_t>(std::stoul(portbuf));
    if (!foreign_handler_) {
      admit_inbound_peer(fd, ipbuf, peer_port);
      continue;
    }
    if (accept_filter_ && !accept_filter_(std::string(ipbuf))) {
      net::shutdown_socket(fd);
      net::close_socket(fd);
      continue;
    }
    std::lock_guard<std::mutex> lk(classify_threads_mu_);
    // One address cannot hold the slots that P2P peers also pass through.
    auto& from_ip = classifying_per_ip_[ipbuf];
    if (classifying_.load() >= max_foreign_pending_ || from_ip >= kMaxForeignPendingPerIp) {
      if (from_ip == 0) classifying_per_ip_.erase(ipbuf);
      net::shutdown_socket(fd);
      net::close_socket(fd);
      continue;
    }
    ++from_ip;
    classifying_.fetch_add(1);
    for (auto it = classify_threads_.begin(); it != classify_threads_.end();) {
      if (it->done->load()) {
        if (it->thread.joinable()) it->thread.join();
        it = classify_threads_.erase(it);
      } else {
        ++it;
      }
    }
    auto done = std::make_shared<std::atomic<bool>>(false);
    classify_threads_.push_back(ReaderThread{std::thread([this, fd, ip = std::string(ipbuf), peer_port, done]() {
                                               classify_inbound(fd, ip, peer_port);
                                               {
                                                 std::lock_guard<std::mutex> ip_lk(classify_threads_mu_);
                                                 if (auto it = classifying_per_ip_.find(ip);
                                                     it != classifying_per_ip_.end() && --it->second == 0) {
                                                   classifying_per_ip_.erase(it);
                                                 }
                                               }
                                               classifying_.fetch_sub(1);
                                               done->store(true);
                                             }),
                                             done});
  }
}

void PeerManager::admit_inbound_peer(net::SocketHandle fd, const std::string& ip, std::uint16_t port) {
  bool allowed = true;
  {
    std::lock_guard<std::mutex> lk(mu_);
    std::size_t inbound = 0;
    for (const auto& [_, p] : peers_) {
      if (p->inbound) ++inbound;
    }
    if (inbound >= limits_.max_inbound) allowed = false;
  }
  if (!allowed || (accept_filter_ && !accept_filter_(ip)) || !running_) {
    net::shutdown_socket(fd);
    net::close_socket(fd);
    return;
  }
  start_peer(fd, ip + ":" + std::to_string(port), ip, true);
}

// A dialing peer sends its VERSION at once, so its first bytes are this network's magic. Anything
// else may be for the foreign handler. Waiting costs a P2P peer one round trip at most.
void PeerManager::classify_inbound(net::SocketHandle fd, const std::string& ip, std::uint16_t port) {
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(kSniffTimeoutMs);
  std::array<char, 4> head{};
  std::size_t got = 0;
  bool closed = false;
  while (running_ && got < head.size() && std::chrono::steady_clock::now() < deadline) {
    if (!net::wait_readable(fd, 200)) continue;
    const auto n = ::recv(fd, head.data(), static_cast<int>(head.size()), MSG_PEEK);
    if (n <= 0) {
      closed = true;
      break;
    }
    if (static_cast<std::size_t>(n) == got) {
      std::this_thread::sleep_for(std::chrono::milliseconds(20));  // partial head: wait for more
    }
    got = static_cast<std::size_t>(n);
  }
  if (closed || !running_) {
    net::shutdown_socket(fd);
    net::close_socket(fd);
    return;
  }
  std::array<char, 4> magic{};
  for (int i = 0; i < 4; ++i) magic[i] = static_cast<char>((magic_ >> (8 * i)) & 0xff);
  if (got == head.size() && head != magic) {
    if (foreign_handler_(fd, ip, std::string(head.data(), got), [this]() { return running_.load(); })) return;
  }
  admit_inbound_peer(fd, ip, port);
}

void PeerManager::start_peer(net::SocketHandle fd, const std::string& endpoint, const std::string& ip, bool inbound) {
  auto p = std::make_shared<PeerConn>();
  p->fd = fd;
  p->inbound = inbound;
  {
    std::lock_guard<std::mutex> lk(mu_);
    p->info.id = next_peer_id_++;
    p->info.endpoint = endpoint;
    p->info.ip = ip;
    p->info.inbound = inbound;
    peers_[p->info.id] = p;
  }
  active_readers_.fetch_add(1);
  {
    std::lock_guard<std::mutex> lk(reader_threads_mu_);
    // Reap finished reader threads so connection churn cannot accumulate
    // un-joined threads (and their stacks) until stop().
    for (auto it = reader_threads_.begin(); it != reader_threads_.end();) {
      if (it->done->load()) {
        if (it->thread.joinable()) it->thread.join();
        it = reader_threads_.erase(it);
      } else {
        ++it;
      }
    }
    auto done = std::make_shared<std::atomic<bool>>(false);
    reader_threads_.push_back(ReaderThread{std::thread([this, p, done]() {
                                             p->writer = std::thread([this, p]() { write_loop(p); });
                                             {
                                               std::lock_guard<std::mutex> lk(p->start_mu);
                                               p->reader_started = true;
                                             }
                                             p->start_cv.notify_all();
                                             read_loop(p);
                                             active_readers_.fetch_sub(1);
                                             reader_wait_cv_.notify_all();
                                             done->store(true);
                                           }),
                                           done});
  }
  {
    std::unique_lock<std::mutex> lk(p->start_mu);
    p->start_cv.wait(lk, [&p]() { return p->reader_started; });
  }
  emit_event(p->info.id, PeerEventType::CONNECTED, endpoint);
}

void PeerManager::read_loop(const std::shared_ptr<PeerConn>& p) {
  const int peer_id = p->info.id;
  const auto fd = p->fd;  // stable: only this thread closes it
  while (running_) {
    {
      std::lock_guard<std::mutex> wl(p->write_mu);
      if (p->closing && p->outq.empty()) break;
    }
    const auto info = get_peer_info(peer_id);
    std::uint32_t header_timeout = info.established() ? limits_.idle_timeout_ms : limits_.handshake_timeout_ms;
    if (info.established() && read_timeout_override_) {
      if (auto override_timeout = read_timeout_override_(peer_id, info); override_timeout.has_value()) {
        header_timeout = *override_timeout;
      }
    }
    FrameReadError ferr = FrameReadError::NONE;
    FrameFailureInfo finfo;
    auto frame = read_frame_fd_timed(fd, max_payload_len_, magic_, proto_version_, header_timeout, limits_.frame_timeout_ms,
                                     &ferr, &finfo);
    if (!frame.has_value()) {
      if (!running_.load()) break;
      bool locally_closed = false;
      {
        std::lock_guard<std::mutex> wl(p->write_mu);
        locally_closed = p->closing;
      }
      if (locally_closed) break;
      const std::string detail = frame_fail_detail(finfo) + " " + peer_state_detail(info);
      if (ferr == FrameReadError::TIMEOUT_HEADER) {
        emit_event(peer_id, info.established() ? PeerEventType::FRAME_TIMEOUT : PeerEventType::HANDSHAKE_TIMEOUT,
                   detail);
      } else if (ferr == FrameReadError::TIMEOUT_BODY) {
        emit_event(peer_id, PeerEventType::FRAME_TIMEOUT, detail);
      } else if (ferr != FrameReadError::NONE && ferr != FrameReadError::IO_EOF) {
        emit_event(peer_id, PeerEventType::FRAME_INVALID, detail);
      }
      break;
    }
    if (frame->msg_type == MsgType::TRANSITION) {
      emit_event(peer_id, PeerEventType::MESSAGE_RX,
                 "transition-pre-dispatch payload_size=" + std::to_string(frame->payload.size()));
    }
    if (on_message_) {
      // SECURITY: an exception escaping a std::thread calls std::terminate, turning any
      // parser/handler throw into a remote crash. Drop the peer instead.
      try {
        on_message_(peer_id, frame->msg_type, frame->payload);
      } catch (const std::exception& e) {
        emit_event(peer_id, PeerEventType::FRAME_INVALID,
                   std::string("reason=HANDLER_EXCEPTION what=\"") + e.what() + "\" " + peer_state_detail(info));
        break;
      } catch (...) {
        emit_event(peer_id, PeerEventType::FRAME_INVALID, "reason=HANDLER_EXCEPTION " + peer_state_detail(info));
        break;
      }
    }
  }

  request_close(p, false);
  if (p->writer.joinable()) p->writer.join();
  std::string send_fail_detail;
  {
    std::lock_guard<std::mutex> wl(p->write_mu);
    net::shutdown_socket(p->fd);
    net::close_socket(p->fd);
    p->fd = net::kInvalidSocket;
    send_fail_detail = p->send_fail_detail;
  }
  const std::string endpoint = p->info.endpoint;
  std::string disconnect_detail = "endpoint=" + endpoint + " " + peer_state_detail(get_peer_info(peer_id));
  if (!send_fail_detail.empty()) disconnect_detail += " " + send_fail_detail;
  {
    std::lock_guard<std::mutex> lk(mu_);
    peers_.erase(peer_id);
  }
  if (running_.load()) emit_event(peer_id, PeerEventType::DISCONNECTED, disconnect_detail);
}

void PeerManager::emit_event(int peer_id, PeerEventType type, const std::string& detail) const {
  if (on_event_) on_event_(peer_id, type, detail);
}

}  // namespace finalis::p2p
