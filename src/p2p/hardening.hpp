// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <deque>
#include <map>
#include <optional>
#include <string>
#include <tuple>

#include "common/types.hpp"

namespace finalis::p2p {

class TokenBucket {
 public:
  TokenBucket() = default;
  TokenBucket(double capacity, double refill_per_sec);

  void configure(double capacity, double refill_per_sec);
  bool consume(double tokens, std::uint64_t now_ms);
  double available(std::uint64_t now_ms) const;

 private:
  void refill(std::uint64_t now_ms);

  double capacity_{0.0};
  double refill_per_sec_{0.0};
  mutable double tokens_{0.0};
  mutable std::uint64_t last_refill_ms_{0};
  mutable bool initialized_{false};
};

enum class MisbehaviorReason {
  INVALID_FRAME,
  HANDSHAKE_TIMEOUT,
  PRE_HANDSHAKE_CONSENSUS,
  INVALID_PAYLOAD,
  INVALID_INGRESS,
  INGRESS_EQUIVOCATION,
  INVALID_VOTE_SIGNATURE,
  INVALID_PROPOSE,
  DUPLICATE_SPAM,
  RATE_LIMIT,
};

struct PeerScoreStatus {
  int score{0};
  bool soft_muted{false};
  bool banned{false};
  std::uint64_t ban_until{0};
};

class PeerDiscipline {
 public:
  PeerDiscipline(int soft_mute_score, int ban_score, std::uint64_t ban_seconds, int invalid_frame_ban_threshold = 3,
                 std::uint64_t invalid_frame_window_seconds = 60);

  PeerScoreStatus add_score(const std::string& ip, MisbehaviorReason reason, std::uint64_t now_unix);
  PeerScoreStatus status(const std::string& ip, std::uint64_t now_unix) const;
  bool is_banned(const std::string& ip, std::uint64_t now_unix) const;
  void decay(std::uint64_t now_unix);
  void forget(const std::string& key) { entries_.erase(key); }

 private:
  struct Entry {
    int score{0};
    std::uint64_t ban_until{0};
    std::uint64_t last_update{0};
    std::deque<std::uint64_t> invalid_frame_strikes;
  };

  int reason_score(MisbehaviorReason reason) const;

  int soft_mute_score_{30};
  int ban_score_{100};
  std::uint64_t ban_seconds_{600};
  int invalid_frame_ban_threshold_{3};
  std::uint64_t invalid_frame_window_seconds_{60};
  std::map<std::string, Entry> entries_;
};

// Peer discipline per connection, with an IP ban only for an IP that keeps misbehaving (issue #2).
// Several honest nodes can share one public IP (home NAT, carrier-grade NAT), so one node's
// misbehaviour must not mute or ban its neighbours:
// - Message-level misbehaviour (bad payloads, votes, rate limits) is scored per connection. Mute
//   and ban apply to that connection only; a ban disconnects it and counts one strike against its
//   IP, and so does a connection that ends while muted (it cannot reset its score by reconnecting).
// - kIpBanStrikes strikes within kStrikeWindowSeconds ban the IP for ban_seconds: no new
//   connections from or to it. Connections from it that are established and not muted stay.
// - Connection-level faults (INVALID_FRAME, HANDSHAKE_TIMEOUT) happen before a node identifies
//   itself and end the connection, so they are scored per IP as before (PeerDiscipline).
class ConnectionDiscipline {
 public:
  static constexpr int kIpBanStrikes = 3;
  static constexpr std::uint64_t kStrikeWindowSeconds = 3600;

  ConnectionDiscipline(int soft_mute_score, int ban_score, std::uint64_t ban_seconds,
                       int invalid_frame_ban_threshold = 3, std::uint64_t invalid_frame_window_seconds = 60);

  struct Result {
    PeerScoreStatus connection;  // this connection's score; banned = disconnect it
    bool ip_banned{false};       // the IP is banned now
    bool ip_newly_banned{false}; // this call banned it
  };
  Result add_score(int conn, const std::string& ip, MisbehaviorReason reason, std::uint64_t now_unix);
  // The connection closed: a muted one counts a strike (unless its ban already did). Forgets it.
  // True when that strike banned the IP.
  bool on_disconnect(int conn, const std::string& ip, std::uint64_t now_unix);

  PeerScoreStatus connection_status(int conn, std::uint64_t now_unix) const;
  // The IP's own status: per-IP score (connection-level faults) and the strike ban.
  PeerScoreStatus ip_status(const std::string& ip, std::uint64_t now_unix) const;
  bool is_banned(const std::string& ip, std::uint64_t now_unix) const;
  std::size_t strikes(const std::string& ip, std::uint64_t now_unix) const;
  void decay(std::uint64_t now_unix);

 private:
  static bool is_connection_level(MisbehaviorReason reason);
  static std::string conn_key(int conn);
  // Returns true when this strike banned the IP.
  bool add_strike(const std::string& ip, std::uint64_t now_unix);

  struct IpStrikes {
    std::deque<std::uint64_t> at;
    std::uint64_t ban_until{0};
  };

  std::uint64_t ban_seconds_{600};
  PeerDiscipline connections_;
  PeerDiscipline ips_;
  std::map<std::string, IpStrikes> strikes_;
  std::map<int, bool> struck_;  // connections whose ban already counted a strike
};

class VoteVerifyCache {
 public:
  using Key = std::tuple<std::uint64_t, std::uint32_t, Hash32, PubKey32>;

  explicit VoteVerifyCache(std::size_t capacity = 20'000);

  bool contains(const Key& key) const;
  void insert(const Key& key);
  void clear_height(std::uint64_t height);

 private:
  std::size_t capacity_{20'000};
  std::map<Key, bool> seen_;
  std::deque<Key> order_;
};

class RecentHashCache {
 public:
  explicit RecentHashCache(std::size_t capacity = 4096);

  bool contains(const Hash32& key) const;
  void insert(const Hash32& key);
  void clear();

 private:
  std::size_t capacity_{4096};
  std::map<Hash32, bool> seen_;
  std::deque<Hash32> order_;
};

}  // namespace finalis::p2p
