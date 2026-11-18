// SPDX-License-Identifier: MIT

#include "lightserver/http_proxy.hpp"

#include "lightserver/noise_nk.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <cstring>
#include <vector>

#ifndef _WIN32
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace finalis::lightserver {
namespace {

using Clock = std::chrono::steady_clock;

constexpr std::uint32_t kPollSliceMs = 200;

bool iequals(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) return false;
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) return false;
  }
  return true;
}

std::string_view trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.remove_suffix(1);
  return s;
}

bool valid_request_line(std::string_view line) {
  static constexpr std::array<std::string_view, 5> kMethods{"GET ", "POST ", "HEAD ", "OPTIONS ", "PUT "};
  const auto method = std::find_if(kMethods.begin(), kMethods.end(), [&](std::string_view m) { return line.starts_with(m); });
  if (method == kMethods.end()) return false;
  line.remove_prefix(method->size());
  const auto sp = line.find(' ');
  if (sp == std::string_view::npos || sp == 0) return false;
  const auto target = line.substr(0, sp);
  const auto version = line.substr(sp + 1);
  if (version != "HTTP/1.1" && version != "HTTP/1.0") return false;
  return std::none_of(target.begin(), target.end(), [](char c) { return c <= ' ' || c == 0x7f; });
}

std::uint32_t remaining_ms(Clock::time_point deadline) {
  const auto now = Clock::now();
  if (now >= deadline) return 0;
  return static_cast<std::uint32_t>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
}

// Waits for `fd` to be readable in slices, giving up at the deadline or on shutdown.
bool wait_readable_until(net::SocketHandle fd, Clock::time_point deadline, const std::function<bool()>& keep_running) {
  for (;;) {
    if (!keep_running()) return false;
    const auto left = remaining_ms(deadline);
    if (left == 0) return false;
    if (net::wait_readable(fd, std::min(left, kPollSliceMs))) return true;
  }
}

bool send_all(net::SocketHandle fd, const char* data, std::size_t len, Clock::time_point deadline) {
  while (len > 0) {
    const auto left = remaining_ms(deadline);
    if (left == 0 || !net::wait_writable(fd, left)) return false;
#ifdef _WIN32
    const int n = ::send(fd, data, static_cast<int>(std::min<std::size_t>(len, 1 << 20)), 0);
#else
    const ssize_t n = ::send(fd, data, len, MSG_NOSIGNAL);
#endif
    if (n <= 0) return false;
    data += n;
    len -= static_cast<std::size_t>(n);
  }
  return true;
}

net::SocketHandle connect_upstream(const HttpProxyConfig& cfg, Clock::time_point deadline) {
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(cfg.upstream_port);
  if (::inet_pton(AF_INET, cfg.upstream_host.c_str(), &addr.sin_addr) != 1) return net::kInvalidSocket;
  net::SocketHandle fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (!net::valid_socket(fd)) return net::kInvalidSocket;
  net::set_close_on_exec(fd);
  (void)net::set_nonblocking(fd, true);
  const int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr));
  bool ok = rc == 0;
  if (!ok) {
    const auto left = std::min<std::uint32_t>(remaining_ms(deadline), 5'000);
    int so_error = 0;
    socklen_t so_len = sizeof(so_error);
    ok = left > 0 && net::wait_writable(fd, left) &&
         ::getsockopt(fd, SOL_SOCKET, SO_ERROR,
#ifdef _WIN32
                      reinterpret_cast<char*>(&so_error),
#else
                      &so_error,
#endif
                      &so_len) == 0 &&
         so_error == 0;
  }
  (void)net::set_nonblocking(fd, false);
  if (!ok) {
    net::close_socket(fd);
    return net::kInvalidSocket;
  }
  return fd;
}

void close_fd(net::SocketHandle fd) {
  net::shutdown_socket(fd);
  net::close_socket(fd);
}

}  // namespace

bool looks_like_http_request(std::string_view first_bytes) {
  static constexpr std::array<std::string_view, 5> kPrefixes{"GET ", "POST", "HEAD", "OPTI", "PUT "};
  if (first_bytes.size() < 4) return false;
  const auto head = first_bytes.substr(0, 4);
  return std::find(kPrefixes.begin(), kPrefixes.end(), head) != kPrefixes.end();
}

std::optional<std::string> rewrite_request_head(const std::string& head, const std::string& header,
                                                const std::string& client_ip) {
  if (head.size() < 4 || head.compare(head.size() - 4, 4, "\r\n\r\n") != 0) return std::nullopt;
  std::string_view rest(head.data(), head.size() - 2);  // each line keeps its CRLF; drop the blank line
  std::string out;
  out.reserve(head.size() + header.size() + client_ip.size() + 4);
  bool first = true;
  while (!rest.empty()) {
    const auto eol = rest.find("\r\n");
    if (eol == std::string_view::npos) return std::nullopt;
    const auto line = rest.substr(0, eol);
    rest.remove_prefix(eol + 2);
    if (line.find('\n') != std::string_view::npos || line.find('\r') != std::string_view::npos) return std::nullopt;
    if (first) {
      if (!valid_request_line(line)) return std::nullopt;
      out.append(line).append("\r\n");
      out.append(header).append(": ").append(client_ip).append("\r\n");
      first = false;
      continue;
    }
    // Obsolete line folding could smuggle a header past the check below.
    if (line.empty() || line.front() == ' ' || line.front() == '\t') return std::nullopt;
    const auto colon = line.find(':');
    if (colon == std::string_view::npos || colon == 0) return std::nullopt;
    if (iequals(trim(line.substr(0, colon)), header)) continue;
    out.append(line).append("\r\n");
  }
  if (first) return std::nullopt;
  out.append("\r\n");
  return out;
}

namespace {

void send_status(ClientChannel& client, int code, const char* reason, Clock::time_point deadline) {
  const std::string body = std::string("{\"error\":\"") + reason + "\"}";
  const std::string resp = "HTTP/1.1 " + std::to_string(code) + " " + reason +
                           "\r\nContent-Type: application/json\r\nContent-Length: " + std::to_string(body.size()) +
                           "\r\nConnection: close\r\n\r\n" + body;
  (void)client.write_all(resp.data(), resp.size(), deadline);
}

class PlainChannel final : public ClientChannel {
 public:
  explicit PlainChannel(net::SocketHandle fd) : fd_(fd) {}
  bool wait_readable(std::uint32_t timeout_ms) override { return net::wait_readable(fd_, timeout_ms); }
  long read(char* buf, std::size_t len, Clock::time_point) override {
    return static_cast<long>(::recv(fd_, buf, static_cast<int>(std::min<std::size_t>(len, 1 << 20)), 0));
  }
  bool write_all(const char* data, std::size_t len, Clock::time_point deadline) override {
    return send_all(fd_, data, len, deadline);
  }

 private:
  net::SocketHandle fd_;
};

// Reads exactly `len` bytes before the deadline.
bool recv_exact(net::SocketHandle fd, std::uint8_t* out, std::size_t len, Clock::time_point deadline,
                const std::function<bool()>& keep_running) {
  while (len > 0) {
    if (!wait_readable_until(fd, deadline, keep_running)) return false;
    const auto n = ::recv(fd, reinterpret_cast<char*>(out), static_cast<int>(len), 0);
    if (n <= 0) return false;
    out += n;
    len -= static_cast<std::size_t>(n);
  }
  return true;
}

// One frame: a 2-byte big-endian length, then that many bytes. nullopt at the end of the stream or
// on a short read.
std::optional<Bytes> recv_frame(net::SocketHandle fd, Clock::time_point deadline,
                                const std::function<bool()>& keep_running) {
  std::array<std::uint8_t, 2> len_be{};
  if (!recv_exact(fd, len_be.data(), len_be.size(), deadline, keep_running)) return std::nullopt;
  const std::size_t len = (static_cast<std::size_t>(len_be[0]) << 8) | len_be[1];
  Bytes out(len);
  if (len > 0 && !recv_exact(fd, out.data(), len, deadline, keep_running)) return std::nullopt;
  return out;
}

bool send_frame(net::SocketHandle fd, const Bytes& msg, Clock::time_point deadline) {
  if (msg.size() > noise::kMaxMessageLen) return false;
  Bytes out;
  out.reserve(msg.size() + 2);
  out.push_back(static_cast<std::uint8_t>(msg.size() >> 8));
  out.push_back(static_cast<std::uint8_t>(msg.size() & 0xff));
  out.insert(out.end(), msg.begin(), msg.end());
  return send_all(fd, reinterpret_cast<const char*>(out.data()), out.size(), deadline);
}

// HTTP bytes inside Noise transport messages, one message per frame.
class NoiseChannel final : public ClientChannel {
 public:
  NoiseChannel(net::SocketHandle fd, const noise::CipherState& send, const noise::CipherState& recv,
               const std::function<bool()>& keep_running)
      : fd_(fd), send_(send), recv_(recv), keep_running_(keep_running) {}

  bool wait_readable(std::uint32_t timeout_ms) override {
    return pos_ < plain_.size() || failed_ || net::wait_readable(fd_, timeout_ms);
  }

  long read(char* buf, std::size_t len, Clock::time_point deadline) override {
    if (failed_) return -1;
    while (pos_ >= plain_.size()) {
      std::array<std::uint8_t, 2> peek{};
      // A clean end of stream only between frames.
      if (!wait_readable_until(fd_, deadline, keep_running_)) return -1;
      const auto n = ::recv(fd_, reinterpret_cast<char*>(peek.data()), 1, 0);
      if (n == 0) return 0;
      if (n < 0 || !recv_exact(fd_, peek.data() + 1, 1, deadline, keep_running_)) return fail();
      const std::size_t flen = (static_cast<std::size_t>(peek[0]) << 8) | peek[1];
      Bytes ct(flen);
      if (flen > 0 && !recv_exact(fd_, ct.data(), flen, deadline, keep_running_)) return fail();
      auto pt = recv_.decrypt_with_ad({}, ct);
      if (!pt) return fail();
      plain_ = std::move(*pt);
      pos_ = 0;
    }
    const auto n = std::min(len, plain_.size() - pos_);
    std::memcpy(buf, plain_.data() + pos_, n);
    pos_ += n;
    return static_cast<long>(n);
  }

  bool write_all(const char* data, std::size_t len, Clock::time_point deadline) override {
    while (len > 0) {
      const auto chunk = std::min(len, noise::kMaxPlaintextLen);
      const auto ct = send_.encrypt_with_ad({}, Bytes(data, data + chunk));
      if (!ct || !send_frame(fd_, *ct, deadline)) return false;
      data += chunk;
      len -= chunk;
    }
    return true;
  }

 private:
  long fail() {
    failed_ = true;
    return -1;
  }

  net::SocketHandle fd_;
  noise::CipherState send_;
  noise::CipherState recv_;
  const std::function<bool()>& keep_running_;
  Bytes plain_;
  std::size_t pos_{0};
  bool failed_{false};
};

}  // namespace

void proxy_http_over(ClientChannel& client, const std::string& client_ip, const HttpProxyConfig& cfg,
                     Clock::time_point deadline, const std::function<bool()>& keep_running) {
  std::string buffered;
  std::array<char, 16 * 1024> buf{};
  std::size_t head_end = std::string::npos;
  while ((head_end = buffered.find("\r\n\r\n")) == std::string::npos) {
    if (buffered.size() > cfg.max_request_head_bytes) {
      send_status(client, 431, "Request Header Fields Too Large", deadline);
      return;
    }
    bool ready = false;
    while (!ready && keep_running()) {
      const auto left = remaining_ms(deadline);
      if (left == 0) return;
      ready = client.wait_readable(std::min(left, kPollSliceMs));
    }
    if (!ready) return;
    const auto n = client.read(buf.data(), buf.size(), deadline);
    if (n <= 0) return;
    buffered.append(buf.data(), static_cast<std::size_t>(n));
  }
  if (head_end + 4 > cfg.max_request_head_bytes) {
    send_status(client, 431, "Request Header Fields Too Large", deadline);
    return;
  }
  const auto head = rewrite_request_head(buffered.substr(0, head_end + 4), cfg.client_ip_header, client_ip);
  if (!head.has_value()) {
    send_status(client, 400, "Bad Request", deadline);
    return;
  }
  const net::SocketHandle up = connect_upstream(cfg, deadline);
  if (!net::valid_socket(up)) {
    send_status(client, 503, "Service Unavailable", deadline);
    return;
  }
  std::size_t sent_up = head->size() + (buffered.size() - head_end - 4);
  bool ok = sent_up <= cfg.max_request_bytes && send_all(up, head->data(), head->size(), deadline) &&
            send_all(up, buffered.data() + head_end + 4, buffered.size() - head_end - 4, deadline);
  // Pump both ways until the lightserver closes (it answers one request per connection).
  std::size_t relayed = 0;
  bool client_open = true;
  while (ok && keep_running()) {
    const auto left = remaining_ms(deadline);
    if (left == 0) break;
    const auto slice = std::min(left, kPollSliceMs);
    if (net::wait_readable(up, client_open ? 0 : slice)) {
      const auto n = ::recv(up, buf.data(), static_cast<int>(buf.size()), 0);
      if (n <= 0) break;
      relayed += static_cast<std::size_t>(n);
      if (relayed > cfg.max_response_bytes || !client.write_all(buf.data(), static_cast<std::size_t>(n), deadline)) break;
      continue;
    }
    if (client_open && client.wait_readable(slice)) {
      const auto n = client.read(buf.data(), buf.size(), deadline);
      if (n < 0) break;
      if (n == 0) {
        client_open = false;
        (void)net::shutdown_socket_write(up);
        continue;
      }
      sent_up += static_cast<std::size_t>(n);
      if (sent_up > cfg.max_request_bytes || !send_all(up, buf.data(), static_cast<std::size_t>(n), deadline)) break;
    }
  }
  close_fd(up);
}

void proxy_http_connection(net::SocketHandle fd, const std::string& client_ip, const HttpProxyConfig& cfg,
                           const std::function<bool()>& keep_running) {
  const auto deadline = Clock::now() + std::chrono::milliseconds(cfg.deadline_ms);
  PlainChannel client(fd);
  proxy_http_over(client, client_ip, cfg, deadline, keep_running);
  close_fd(fd);
}

void serve_noise_connection(net::SocketHandle fd, const std::string& client_ip, const HttpProxyConfig& cfg,
                            const std::array<std::uint8_t, 32>& static_private, const Bytes& prologue,
                            const std::function<bool()>& keep_running) {
  const auto deadline = Clock::now() + std::chrono::milliseconds(cfg.deadline_ms);
  // The handshake, then one request inside the channel; any failure just closes the connection.
  [&]() {
    std::array<std::uint8_t, noise::kWireMagic.size()> magic{};
    if (!recv_exact(fd, magic.data(), magic.size(), deadline, keep_running) ||
        !std::equal(magic.begin(), magic.end(), noise::kWireMagic.begin())) {
      return;
    }
    auto hs = noise::Handshake::responder(static_private, prologue);
    if (!hs) return;
    const auto m1 = recv_frame(fd, deadline, keep_running);
    if (!m1 || !hs->read_message1(*m1)) return;
    const auto m2 = hs->write_message2({});
    if (!m2 || !send_frame(fd, *m2, deadline)) return;
    const auto cs = hs->split();
    if (!cs) return;
    NoiseChannel client(fd, cs->first, cs->second, keep_running);
    proxy_http_over(client, client_ip, cfg, deadline, keep_running);
  }();
  close_fd(fd);
}

}  // namespace finalis::lightserver
