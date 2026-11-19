// SPDX-License-Identifier: MIT
#pragma once

// A UDP server on a loopback address for tests that stand in for a router (PCP, NAT-PMP). The handler
// gets each datagram and returns the answers to send back, in order (none: stay silent).

#include <array>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <functional>
#include <thread>
#include <vector>

#include "common/socket_compat.hpp"
#include "common/types.hpp"

namespace finalis::test {

class FakeUdpServer {
 public:
  using Handler = std::function<std::vector<Bytes>(const Bytes&)>;

  // ipv6: bind ::1, else 127.0.0.1. port() is 0 if the socket could not be bound.
  FakeUdpServer(bool ipv6, Handler handler) : handler_(std::move(handler)) {
    if (!net::ensure_sockets()) return;
    fd_ = ::socket(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, 0);
    if (!net::valid_socket(fd_)) return;
    sockaddr_storage a{};
    socklen_t len = 0;
    if (ipv6) {
      auto* s = reinterpret_cast<sockaddr_in6*>(&a);
      s->sin6_family = AF_INET6;
      s->sin6_addr = in6addr_loopback;
      len = sizeof(sockaddr_in6);
    } else {
      auto* s = reinterpret_cast<sockaddr_in*>(&a);
      s->sin_family = AF_INET;
      s->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      len = sizeof(sockaddr_in);
    }
    if (::bind(fd_, reinterpret_cast<sockaddr*>(&a), len) != 0) return;
    if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&a), &len) != 0) return;
    port_ = ntohs(ipv6 ? reinterpret_cast<sockaddr_in6*>(&a)->sin6_port : reinterpret_cast<sockaddr_in*>(&a)->sin_port);
    thread_ = std::thread([this]() { run(); });
  }

  ~FakeUdpServer() {
    stop_.store(true);
    if (thread_.joinable()) thread_.join();
    if (net::valid_socket(fd_)) net::close_socket(fd_);
  }

  FakeUdpServer(const FakeUdpServer&) = delete;
  FakeUdpServer& operator=(const FakeUdpServer&) = delete;

  std::uint16_t port() const { return port_; }
  int requests() const { return requests_.load(); }

 private:
  void run() {
    while (!stop_.load()) {
      if (!net::wait_readable(fd_, 50)) continue;
      std::array<std::uint8_t, 2048> buf{};
      sockaddr_storage from{};
      socklen_t from_len = sizeof(from);
      const auto n = ::recvfrom(fd_, reinterpret_cast<char*>(buf.data()), static_cast<int>(buf.size()), 0,
                                reinterpret_cast<sockaddr*>(&from), &from_len);
      if (n <= 0) continue;
      ++requests_;
      for (const auto& answer : handler_(Bytes(buf.begin(), buf.begin() + n))) {
        (void)::sendto(fd_, reinterpret_cast<const char*>(answer.data()), static_cast<int>(answer.size()), 0,
                       reinterpret_cast<const sockaddr*>(&from), from_len);
      }
    }
  }

  Handler handler_;
  net::SocketHandle fd_{net::kInvalidSocket};
  std::uint16_t port_{0};
  std::atomic<bool> stop_{false};
  std::atomic<int> requests_{0};
  std::thread thread_;
};

}  // namespace finalis::test
