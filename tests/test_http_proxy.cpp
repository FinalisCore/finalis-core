// SPDX-License-Identifier: MIT

#include "test_framework.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <string>
#include <thread>
#include <vector>

#include "common/socket_compat.hpp"
#include "common/trusted_proxy.hpp"
#include "lightserver/http_proxy.hpp"
#include "p2p/peer_manager.hpp"

using namespace finalis;

namespace {

struct Listener {
  net::SocketHandle fd{net::kInvalidSocket};
  std::uint16_t port{0};
};

Listener listen_loopback() {
  Listener l;
  l.fd = ::socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  (void)net::set_reuseaddr(l.fd);
  if (::bind(l.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(l.fd, 8) != 0) return {};
  socklen_t len = sizeof(addr);
  ::getsockname(l.fd, reinterpret_cast<sockaddr*>(&addr), &len);
  l.port = ntohs(addr.sin_port);
  return l;
}

net::SocketHandle dial(std::uint16_t port) {
  net::SocketHandle fd = ::socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port = htons(port);
  if (::connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return net::kInvalidSocket;
  return fd;
}

void send_str(net::SocketHandle fd, const std::string& s) { (void)::send(fd, s.data(), static_cast<int>(s.size()), 0); }

std::string read_until_close(net::SocketHandle fd) {
  std::string out;
  std::array<char, 4096> buf{};
  while (net::wait_readable(fd, 5'000)) {
    const auto n = ::recv(fd, buf.data(), static_cast<int>(buf.size()), 0);
    if (n <= 0) break;
    out.append(buf.data(), static_cast<std::size_t>(n));
  }
  return out;
}

std::string read_head_and_body(net::SocketHandle fd, std::size_t body_len) {
  std::string out;
  std::array<char, 4096> buf{};
  for (;;) {
    const auto end = out.find("\r\n\r\n");
    if (end != std::string::npos && out.size() >= end + 4 + body_len) return out;
    if (!net::wait_readable(fd, 5'000)) return out;
    const auto n = ::recv(fd, buf.data(), static_cast<int>(buf.size()), 0);
    if (n <= 0) return out;
    out.append(buf.data(), static_cast<std::size_t>(n));
  }
}

std::size_t count_occurrences(const std::string& s, const std::string& what) {
  std::size_t n = 0;
  for (auto pos = s.find(what); pos != std::string::npos; pos = s.find(what, pos + 1)) ++n;
  return n;
}

// One request through proxy_http_connection to an upstream that records what it received.
struct ProxyRun {
  std::string upstream_saw;
  std::string client_got;
};

ProxyRun run_proxy(const std::string& request, std::size_t body_len) {
  ProxyRun run;
  auto upstream = listen_loopback();
  auto front = listen_loopback();
  std::thread up_thread([&]() {
    if (!net::wait_readable(upstream.fd, 5'000)) return;
    const auto fd = ::accept(upstream.fd, nullptr, nullptr);
    run.upstream_saw = read_head_and_body(fd, body_len);
    send_str(fd, "HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}");
    net::shutdown_socket(fd);
    net::close_socket(fd);
  });
  const auto client = dial(front.port);
  const auto served = ::accept(front.fd, nullptr, nullptr);
  lightserver::HttpProxyConfig cfg;
  cfg.upstream_port = upstream.port;
  cfg.deadline_ms = 10'000;
  std::thread proxy_thread([&]() { lightserver::proxy_http_connection(served, "198.51.100.23", cfg, [] { return true; }); });
  send_str(client, request);
  run.client_got = read_until_close(client);
  proxy_thread.join();
  up_thread.join();
  net::close_socket(client);
  net::close_socket(upstream.fd);
  net::close_socket(front.fd);
  return run;
}

}  // namespace

TEST(test_http_proxy_recognizes_http_and_never_a_p2p_magic) {
  ASSERT_TRUE(lightserver::looks_like_http_request("POST /rpc HTTP/1.1"));
  ASSERT_TRUE(lightserver::looks_like_http_request("GET "));
  ASSERT_TRUE(lightserver::looks_like_http_request("OPTIONS * HTTP/1.1"));
  ASSERT_TRUE(!lightserver::looks_like_http_request("POS"));
  ASSERT_TRUE(!lightserver::looks_like_http_request(std::string("\xd2\x02\x96\x49", 4)));  // mainnet magic, LE
  ASSERT_TRUE(!lightserver::looks_like_http_request("1CST"));                             // testnet magic, LE
}

TEST(test_http_proxy_rewrites_the_client_ip_header) {
  const auto out = lightserver::rewrite_request_head(
      "POST /rpc HTTP/1.1\r\nHost: x\r\nx-real-ip: 1.2.3.4\r\nX-Real-IP:  5.6.7.8 \r\nContent-Length: 2\r\n\r\n",
      "X-Real-IP", "198.51.100.23");
  ASSERT_TRUE(out.has_value());
  ASSERT_EQ(*out, std::string("POST /rpc HTTP/1.1\r\nX-Real-IP: 198.51.100.23\r\nHost: x\r\nContent-Length: 2\r\n\r\n"));
  // The lightserver then reads exactly the proxy's value.
  ASSERT_EQ(net::http_header_value(*out, "X-Real-IP"), std::optional<std::string>("198.51.100.23"));
  const auto cf = lightserver::rewrite_request_head("GET / HTTP/1.0\r\nCF-Connecting-IP: 9.9.9.9\r\n\r\n",
                                                    "CF-Connecting-IP", "2001:db8::1");
  ASSERT_EQ(*cf, std::string("GET / HTTP/1.0\r\nCF-Connecting-IP: 2001:db8::1\r\n\r\n"));
}

TEST(test_http_proxy_rejects_heads_that_could_smuggle_a_header) {
  const std::string ip = "198.51.100.23";
  // Obsolete line folding would continue the previous header past the filter.
  ASSERT_TRUE(!lightserver::rewrite_request_head("POST /rpc HTTP/1.1\r\nA: b\r\n X-Real-IP: 1.2.3.4\r\n\r\n", "X-Real-IP", ip));
  ASSERT_TRUE(!lightserver::rewrite_request_head("POST /rpc HTTP/1.1\r\nA: b\nX-Real-IP: 1.2.3.4\r\n\r\n", "X-Real-IP", ip));
  ASSERT_TRUE(!lightserver::rewrite_request_head("POST /rpc HTTP/1.1\r\nno colon\r\n\r\n", "X-Real-IP", ip));
  ASSERT_TRUE(!lightserver::rewrite_request_head("BREW /rpc HTTP/1.1\r\n\r\n", "X-Real-IP", ip));
  ASSERT_TRUE(!lightserver::rewrite_request_head("POST /rpc HTTP/2\r\n\r\n", "X-Real-IP", ip));
  ASSERT_TRUE(!lightserver::rewrite_request_head("POST /r pc HTTP/1.1\r\n\r\n", "X-Real-IP", ip));
  ASSERT_TRUE(!lightserver::rewrite_request_head("POST /rpc HTTP/1.1\r\n", "X-Real-IP", ip));
}

TEST(test_http_proxy_forwards_one_request_with_the_real_client_ip) {
  const std::string body = R"({"jsonrpc":"2.0","id":1,"method":"get_status","params":{}})";
  const auto run = run_proxy("POST /rpc HTTP/1.1\r\nHost: node\r\nX-Real-IP: 10.0.0.1\r\nContent-Length: " +
                                 std::to_string(body.size()) + "\r\n\r\n" + body,
                             body.size());
  ASSERT_EQ(count_occurrences(run.upstream_saw, "X-Real-IP:"), 1u);
  ASSERT_TRUE(run.upstream_saw.find("X-Real-IP: 198.51.100.23\r\n") != std::string::npos);
  ASSERT_TRUE(run.upstream_saw.find("10.0.0.1") == std::string::npos);
  ASSERT_TRUE(run.upstream_saw.size() >= body.size() &&
              run.upstream_saw.compare(run.upstream_saw.size() - body.size(), body.size(), body) == 0);
  ASSERT_TRUE(run.client_got.find("HTTP/1.1 200 OK") == 0);
  ASSERT_TRUE(run.client_got.find("{\"ok\":true}") != std::string::npos);
}

TEST(test_http_proxy_answers_400_to_a_malformed_request_without_reaching_upstream) {
  const auto run = run_proxy("POST /rpc HTTP/1.1\r\nA: b\r\n X-Real-IP: 1.2.3.4\r\n\r\n", 0);
  ASSERT_TRUE(run.client_got.find("HTTP/1.1 400") == 0);
  ASSERT_TRUE(run.upstream_saw.empty());
}

// The node's P2P listener hands HTTP to the proxy; one address cannot take every slot P2P peers need.
TEST(test_p2p_listener_offers_foreign_connections_and_caps_them_per_ip) {
  p2p::PeerManager pm;
  pm.configure_network(0x54534331, 1, 1 << 20);
  std::atomic<int> handled{0};
  std::atomic<bool> release{false};
  pm.set_foreign_connection_handler([&](net::SocketHandle fd, const std::string& ip, const std::string& first,
                                        const std::function<bool()>& keep_running) {
    if (first != "GET " || ip != "127.0.0.1") return false;
    ++handled;
    while (!release && keep_running()) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    net::shutdown_socket(fd);
    net::close_socket(fd);
    return true;
  });
  // A free port, then listen on it.
  auto probe = listen_loopback();
  const auto port = probe.port;
  net::close_socket(probe.fd);
  ASSERT_TRUE(pm.start_listener("127.0.0.1", port));
  std::vector<net::SocketHandle> clients;
  for (std::size_t i = 0; i < p2p::PeerManager::kMaxForeignPendingPerIp + 2; ++i) {
    const auto c = dial(port);
    ASSERT_TRUE(net::valid_socket(c));
    send_str(c, "GET / HTTP/1.1\r\n\r\n");
    clients.push_back(c);
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
  }
  const auto t0 = std::chrono::steady_clock::now();
  while (handled.load() < static_cast<int>(p2p::PeerManager::kMaxForeignPendingPerIp) &&
         std::chrono::steady_clock::now() - t0 < std::chrono::seconds(5)) {
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  ASSERT_EQ(handled.load(), static_cast<int>(p2p::PeerManager::kMaxForeignPendingPerIp));
  ASSERT_TRUE(pm.peer_ids().empty());  // none of them became a P2P peer
  release = true;
  pm.stop();
  for (auto c : clients) net::close_socket(c);
}
