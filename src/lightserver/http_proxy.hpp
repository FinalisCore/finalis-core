// SPDX-License-Identifier: MIT

#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <array>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include "common/socket_compat.hpp"
#include "common/types.hpp"

namespace finalis::lightserver {

// Serves the local lightserver through another listener (the node's P2P port): one HTTP request per
// connection, forwarded to the lightserver with the client's address in `client_ip_header`. The
// lightserver must trust `upstream_host` as a proxy (--trusted-proxy), so its rate limits apply to
// the real client; a header of that name sent by the client is removed first, so no client can name
// another address.
struct HttpProxyConfig {
  std::string upstream_host{"127.0.0.1"};  // IPv4 literal
  std::uint16_t upstream_port{0};
  std::string client_ip_header{"X-Real-IP"};
  std::size_t max_request_head_bytes{16 * 1024};
  std::size_t max_request_bytes{512 * 1024};        // head + body sent upstream
  std::size_t max_response_bytes{32 * 1024 * 1024};  // bytes relayed back
  std::uint32_t deadline_ms{30'000};                 // whole exchange
};

// True for the first bytes of an HTTP/1 request line. No network's P2P magic starts this way.
bool looks_like_http_request(std::string_view first_bytes);

// The request head with every `header` line removed and `header: client_ip` added after the request
// line; nullopt if the head is not a well-formed HTTP/1.x request (bad request line, bare LF, a line
// without a colon). `head` ends with "\r\n\r\n".
std::optional<std::string> rewrite_request_head(const std::string& head, const std::string& header,
                                                const std::string& client_ip);

// The client side of one proxied connection: the plain socket, or a Noise channel over it.
class ClientChannel {
 public:
  using Clock = std::chrono::steady_clock;
  virtual ~ClientChannel() = default;
  // True when read() would return without waiting (bytes, end of stream or an error).
  virtual bool wait_readable(std::uint32_t timeout_ms) = 0;
  // >0 bytes read, 0 at the end of the stream, <0 on an error (including a bad Noise frame).
  virtual long read(char* buf, std::size_t len, Clock::time_point deadline) = 0;
  virtual bool write_all(const char* data, std::size_t len, Clock::time_point deadline) = 0;
};

// Forwards one HTTP request read from `client` to the lightserver and relays the answer. Does not
// close anything; `deadline` bounds the whole exchange.
void proxy_http_over(ClientChannel& client, const std::string& client_ip, const HttpProxyConfig& cfg,
                     ClientChannel::Clock::time_point deadline, const std::function<bool()>& keep_running);

// Handles one plain HTTP connection on `fd` and closes it. `keep_running` is polled so a shutdown is
// not held up.
void proxy_http_connection(net::SocketHandle fd, const std::string& client_ip, const HttpProxyConfig& cfg,
                           const std::function<bool()>& keep_running);

// Handles one Noise NK connection on `fd` (it starts with noise::kWireMagic, still unread) and closes
// it: the handshake with `static_private` (the X25519 form of the endpoint key) and `prologue`, then
// one HTTP request inside the channel, as proxy_http_connection. Frames are a 2-byte big-endian
// length and one Noise message. See docs/spec/LIGHTSERVER_NOISE.md.
void serve_noise_connection(net::SocketHandle fd, const std::string& client_ip, const HttpProxyConfig& cfg,
                            const std::array<std::uint8_t, 32>& static_private, const Bytes& prologue,
                            const std::function<bool()>& keep_running);

}  // namespace finalis::lightserver
