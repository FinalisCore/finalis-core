// SPDX-License-Identifier: MIT

#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

#include "common/socket_compat.hpp"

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

// Handles one connection on `fd` and closes it. `keep_running` is polled so a shutdown is not held up.
void proxy_http_connection(net::SocketHandle fd, const std::string& client_ip, const HttpProxyConfig& cfg,
                           const std::function<bool()>& keep_running);

}  // namespace finalis::lightserver
