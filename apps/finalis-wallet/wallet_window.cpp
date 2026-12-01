// SPDX-License-Identifier: MIT

#include "wallet_window.hpp"

#include "widgets/activity_page.hpp"
#include "widgets/advanced_page.hpp"
#include "widgets/overview_page.hpp"
#include "widgets/receive_page.hpp"
#include "widgets/send_page.hpp"
#include "widgets/settings_page.hpp"

#include <array>
#include <algorithm>
#include <map>
#include <cstdlib>
#include <optional>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <vector>
#include <mutex>
#include <condition_variable>
#include <atomic>

#include <QApplication>
#include <QAbstractItemView>
#include <QClipboard>
#include <QCheckBox>
#include <QComboBox>
#include <QSignalBlocker>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QFrame>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QAction>
#include <QKeySequence>
#include <QMessageBox>
#include <QMenuBar>
#include <QPushButton>
#include <QSettings>
#include <QSpinBox>
#include <QByteArray>
#include <QStatusBar>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTextEdit>
#include <QTimer>
#include <QHeaderView>
#include <QMenu>
#include <QPointer>
#include <QTabWidget>
#include <QFontDatabase>
#include <QUrl>
#include <QVBoxLayout>
#include <QWidget>

#include "confidential_memo.hpp"
#include "confidential_receive.hpp"
#include "confidential_send.hpp"

#include "common/address.hpp"
#include "codec/bytes.hpp"
#include "history_merge.hpp"
#include "refresh_gate.hpp"
#include "wallet_network.hpp"
#include "common/chain_id.hpp"
#include "common/network.hpp"
#include "common/types.hpp"
#include "common/version.hpp"
#include "consensus/monetary.hpp"
#include "crypto/hash.hpp"
#include "crypto/secure_memory.hpp"
#include "genesis/embedded.hpp"
#include "common/keystore.hpp"
#include "lightserver/client.hpp"
#include "onboarding/validator_onboarding.hpp"
#include "wallet/amount.hpp"
#include "wallet/confidential_builder.hpp"
#include "wallet/confidential_keys.hpp"
#include "utxo/confidential_tx.hpp"
#include "consensus/frontier_execution.hpp"
#include "consensus/randomness.hpp"
#include "utxo/signing.hpp"
#include "utxo/tx.hpp"

namespace finalis::wallet {
namespace {

constexpr const char* kSettingsOrg = "finalis";
constexpr const char* kSettingsApp = "finalis-wallet";
constexpr const char* kLegacySettingsApp = "reference-wallet";
constexpr const char* kDisplayTicker = "FLS";

enum class ThemeMode { Light, Dark };

ThemeMode theme_mode_from_string(const QString& value) {
  return value.trimmed().compare("dark", Qt::CaseInsensitive) == 0 ? ThemeMode::Dark : ThemeMode::Light;
}

QString theme_mode_to_string(ThemeMode mode) {
  return mode == ThemeMode::Dark ? "dark" : "light";
}

QPalette make_wallet_palette(ThemeMode mode) {
  QPalette palette;
  if (mode == ThemeMode::Dark) {
    palette.setColor(QPalette::Window, QColor(18, 18, 18));
    palette.setColor(QPalette::WindowText, QColor(237, 237, 237));
    palette.setColor(QPalette::Base, QColor(12, 12, 12));
    palette.setColor(QPalette::AlternateBase, QColor(26, 26, 26));
    palette.setColor(QPalette::ToolTipBase, QColor(24, 24, 24));
    palette.setColor(QPalette::ToolTipText, QColor(237, 237, 237));
    palette.setColor(QPalette::Text, QColor(237, 237, 237));
    palette.setColor(QPalette::Button, QColor(28, 28, 28));
    palette.setColor(QPalette::ButtonText, QColor(237, 237, 237));
    palette.setColor(QPalette::PlaceholderText, QColor(142, 142, 142));
    palette.setColor(QPalette::Highlight, QColor(220, 220, 220));
    palette.setColor(QPalette::HighlightedText, QColor(12, 12, 12));
    palette.setColor(QPalette::Light, QColor(42, 42, 42));
    palette.setColor(QPalette::Mid, QColor(72, 72, 72));
    palette.setColor(QPalette::Dark, QColor(10, 10, 10));
    return palette;
  }

  palette.setColor(QPalette::Window, QColor(244, 244, 244));
  palette.setColor(QPalette::WindowText, QColor(20, 20, 20));
  palette.setColor(QPalette::Base, QColor(255, 255, 255));
  palette.setColor(QPalette::AlternateBase, QColor(248, 248, 248));
  palette.setColor(QPalette::ToolTipBase, QColor(255, 255, 255));
  palette.setColor(QPalette::ToolTipText, QColor(20, 20, 20));
  palette.setColor(QPalette::Text, QColor(20, 20, 20));
  palette.setColor(QPalette::Button, QColor(236, 236, 236));
  palette.setColor(QPalette::ButtonText, QColor(20, 20, 20));
  palette.setColor(QPalette::PlaceholderText, QColor(128, 128, 128));
  palette.setColor(QPalette::Highlight, QColor(32, 32, 32));
  palette.setColor(QPalette::HighlightedText, QColor(255, 255, 255));
  return palette;
}

QString wallet_stylesheet(ThemeMode mode) {
  if (mode == ThemeMode::Dark) {
    return QString(
        "QMainWindow, QWidget { background: #121212; color: #ededed; }"
        "QLabel { background: transparent; }"
        "QMenuBar { background: #121212; color: #ededed; }"
        "QMenuBar::item:selected, QMenu::item:selected { background: #2a2a2a; }"
        "QMenu { background: #181818; color: #ededed; border: 1px solid #3a3a3a; }"
        "QGroupBox { border: 1px solid #353535; border-radius: 8px; margin-top: 14px; padding: 12px; background: #1a1a1a; }"
        "QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 6px; color: #f2f2f2; }"
        "QPushButton { background: #242424; border: 1px solid #4b4b4b; border-radius: 6px; padding: 8px 12px; }"
        "QPushButton:hover { background: #303030; }"
        "QPushButton:pressed { background: #3a3a3a; }"
        "QPushButton:disabled { color: #8a8a8a; border-color: #303030; background: #1c1c1c; }"
        "QLineEdit, QComboBox, QTableWidget, QTextEdit { background: #0f0f0f; border: 1px solid #3d3d3d; border-radius: 6px; padding: 6px; }"
        "QTabWidget::pane { border: 1px solid #353535; top: -1px; }"
        "QTabBar::tab { background: #1f1f1f; border: 1px solid #353535; padding: 8px 12px; margin-right: 4px; }"
        "QTabBar::tab:selected { background: #2a2a2a; }"
        "QHeaderView::section { background: #202020; color: #ededed; padding: 6px; border: 0; border-right: 1px solid #353535; border-bottom: 1px solid #353535; }"
        "QStatusBar { background: #151515; border-top: 1px solid #2b2b2b; }"
        "QFrame[role='headerCard'] { background: #161616; border: 0; border-bottom: 1px solid #2f2f2f; border-radius: 0; }"
        "QLabel[role='muted'] { color: #c2c2c2; }"
        "QLabel[role='metric'] { font-size: 16px; font-weight: 600; }"
        "QLabel[role='chip'] { background: #262626; border: 1px solid #4b4b4b; border-radius: 9px; padding: 3px 8px; }"
        "QLabel[role='testnetBanner'] { background: #4a3500; color: #ffd66b; border: 1px solid #7a5a00; border-radius: 4px; padding: 4px 8px; }");
  }

  return QString(
      "QMainWindow, QWidget { background: #f4f4f4; color: #141414; }"
      "QLabel { background: transparent; }"
      "QMenuBar { background: #f4f4f4; color: #141414; }"
      "QMenuBar::item:selected, QMenu::item:selected { background: #e8e8e8; }"
      "QMenu { background: #ffffff; color: #141414; border: 1px solid #cbcbcb; }"
      "QGroupBox { border: 1px solid #d6d6d6; border-radius: 8px; margin-top: 14px; padding: 12px; background: #ffffff; }"
      "QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 6px; color: #202020; }"
      "QPushButton { background: #f0f0f0; border: 1px solid #c4c4c4; border-radius: 6px; padding: 8px 12px; }"
      "QPushButton:hover { background: #e8e8e8; }"
      "QPushButton:pressed { background: #dddddd; }"
      "QPushButton:disabled { color: #909090; border-color: #d5d5d5; background: #f6f6f6; }"
      "QLineEdit, QComboBox, QTableWidget, QTextEdit { background: #ffffff; border: 1px solid #d0d0d0; border-radius: 6px; padding: 6px; }"
      "QTabWidget::pane { border: 1px solid #d6d6d6; top: -1px; background: #ffffff; }"
      "QTabBar::tab { background: #ededed; border: 1px solid #d6d6d6; padding: 8px 12px; margin-right: 4px; }"
      "QTabBar::tab:selected { background: #ffffff; }"
      "QHeaderView::section { background: #f0f0f0; color: #141414; padding: 6px; border: 0; border-right: 1px solid #d6d6d6; border-bottom: 1px solid #d6d6d6; }"
      "QStatusBar { background: #f7f7f7; border-top: 1px solid #dadada; }"
      "QFrame[role='headerCard'] { background: transparent; border: 0; border-bottom: 1px solid #dadada; border-radius: 0; }"
      "QLabel[role='muted'] { color: #4f4f4f; }"
      "QLabel[role='metric'] { font-size: 16px; font-weight: 600; }"
      "QLabel[role='chip'] { background: #f3f3f3; border: 1px solid #d2d2d2; border-radius: 9px; padding: 3px 8px; }"
      "QLabel[role='testnetBanner'] { background: #fff4d6; color: #6b4a00; border: 1px solid #e8c766; border-radius: 4px; padding: 4px 8px; }");
}

QLabel* make_brand_image(const QString& resource_path, const QSize& size, QWidget* parent, const QString& fallback = {}) {
  auto* label = new QLabel(parent);
  label->setAlignment(Qt::AlignCenter);
  QIcon icon(resource_path);
  const QPixmap pixmap = icon.pixmap(size);
  if (!pixmap.isNull()) {
    label->setPixmap(pixmap);
  } else {
    label->setText(fallback);
  }
  return label;
}

QString inferred_validator_key_path_from_db(const QString& db_path) {
  const QString trimmed = db_path.trimmed();
  if (trimmed.isEmpty()) return {};
  const QString candidate = QDir(trimmed).filePath("keystore/validator.json");
  return QFileInfo::exists(candidate) && QFileInfo(candidate).isFile() ? candidate : QString{};
}

bool looks_like_node_validator_key(const QString& path) {
  const QFileInfo info(path);
  if (!info.exists() || !info.isFile()) return false;
  return info.fileName() == "validator.json" && info.dir().dirName() == "keystore";
}

QString default_finalis_root_path() {
#ifdef Q_OS_WIN
  const QString appdata = qEnvironmentVariable("APPDATA").trimmed();
  if (!appdata.isEmpty()) return QDir(appdata).filePath(".finalis");
#endif
  return QDir::home().filePath(".finalis");
}

QString default_mainnet_db_path() { return QDir(default_finalis_root_path()).filePath("mainnet"); }

QString default_mainnet_validator_key_path() {
  return QDir(default_finalis_root_path()).filePath("mainnet/keystore/validator.json");
}

QString preferred_startup_wallet_path() {
  QSettings settings(kSettingsOrg, kSettingsApp);
  QSettings legacy(kSettingsOrg, kLegacySettingsApp);
  QString path = settings.value("wallet/last_opened_file").toString().trimmed();
  if (path.isEmpty()) path = legacy.value("wallet/last_opened_file").toString().trimmed();
  if (!path.isEmpty() && QFileInfo::exists(path) && QFileInfo(path).isFile()) return path;
  const QString fallback = default_mainnet_validator_key_path();
  return QFileInfo::exists(fallback) && QFileInfo(fallback).isFile() ? fallback : QString{};
}

std::optional<std::array<std::uint8_t, 32>> decode_hex32_string(const std::string& hex) {
  auto bytes = finalis::hex_decode(hex);
  if (!bytes || bytes->size() != 32) return std::nullopt;
  std::array<std::uint8_t, 32> out{};
  std::copy(bytes->begin(), bytes->end(), out.begin());
  return out;
}

std::optional<PubKey33> decode_hex33_string(const std::string& hex) {
  auto bytes = finalis::hex_decode(hex);
  if (!bytes || bytes->size() != 33) return std::nullopt;
  PubKey33 out{};
  std::copy(bytes->begin(), bytes->end(), out.begin());
  return out;
}

std::optional<crypto::Blind32> decode_blind32_string(const std::string& hex) {
  auto bytes = finalis::hex_decode(hex);
  if (!bytes || bytes->size() != 32) return std::nullopt;
  crypto::Blind32 out;
  std::copy(bytes->begin(), bytes->end(), out.bytes.begin());
  return out;
}

std::optional<Bytes> decode_hex_bytes_string(const std::string& hex) {
  return finalis::hex_decode(hex);
}

// Secrets (spend/view keys, blinds, nonces) come from here; a CSPRNG failure must never yield a
// predictable key, so fail closed.
Hash32 random_hash32() {
  Hash32 out{};
  if (!crypto::secure_random_bytes(out.data(), out.size())) std::abort();
  return out;
}

// Runs f on scope exit; used to wipe secrets on every return path.
template <typename F>
struct OnScopeExit {
  F f;
  ~OnScopeExit() { f(); }
};
template <typename F>
OnScopeExit(F) -> OnScopeExit<F>;

// Private-key copy for a single call: the temporary is wiped at the end of the full-expression.
struct WipedBytes {
  Bytes bytes;
  ~WipedBytes() { crypto::secure_wipe(bytes); }
};

template <std::size_t N>
WipedBytes key_bytes(const std::array<std::uint8_t, N>& key) {
  return WipedBytes{Bytes(key.begin(), key.end())};
}

void wipe_optional(std::optional<Hash32>& h) {
  if (h) crypto::secure_wipe(*h);
}

void wipe_qstring(QString& s) {
  s.fill(QChar(0));
  s.clear();
}

enum class WalletSendMode : std::uint8_t {
  TransparentToTransparent = 0,
  TransparentToConfidential = 1,
  ConfidentialToTransparent = 2,
  ConfidentialToConfidential = 3,
  TimeLocked = 4,  // transparent -> transparent, sealed until an unlock height (TxTimed)
  HeightLocked = 5,  // transparent -> height-locked output (SCHLOCK1 / SCHLOCK2 inheritance)
  TimedReveal = 6,   // sealed data (TxTimed reveal body), published at an unlock height
};

WalletSendMode wallet_send_mode_from_combo(const QComboBox* combo) {
  if (!combo) return WalletSendMode::TransparentToTransparent;
  switch (combo->currentIndex()) {
    case 1:
      return WalletSendMode::TransparentToConfidential;
    case 2:
      return WalletSendMode::ConfidentialToTransparent;
    case 3:
      return WalletSendMode::ConfidentialToConfidential;
    case 4:
      return WalletSendMode::TimeLocked;
    case 5:
      return WalletSendMode::HeightLocked;
    case 6:
      return WalletSendMode::TimedReveal;
    default:
      return WalletSendMode::TransparentToTransparent;
  }
}

// address_prefix is the network's address start, e.g. "sc1" or "tsc1".
QString wallet_send_mode_default_placeholder(WalletSendMode mode, const QString& address_prefix) {
  switch (mode) {
    case WalletSendMode::TransparentToTransparent:
      return address_prefix + "...";
    case WalletSendMode::TransparentToConfidential:
      return "ctxv2:<one_time_pubkey_hex>:<ephemeral_pubkey_hex>:<scan_tag_hex>[:memo_hex]";
    case WalletSendMode::ConfidentialToTransparent:
      return address_prefix + "...";
    case WalletSendMode::ConfidentialToConfidential:
      return "scconfreq1:...";
    case WalletSendMode::TimeLocked:
    case WalletSendMode::HeightLocked:
      return address_prefix + "...";
    case WalletSendMode::TimedReveal:
      return "text published when it opens, e.g. bid 500 on auction 7";
  }
  return address_prefix + "...";
}

// Extra review / confirm text for a long lock (opening past the current committee epoch).
QString timed_long_lock_note(const consensus::TimedLockTerms& terms) {
  if (!terms.long_lock) return {};
  QString note = QString("\n\nLong lock: the current committee will open it; the envelope must be in a block by "
                         "block %1 (resend after that).")
                     .arg(terms.last_inclusion_height);
  if (terms.beyond_lien) {
    note += QString(" It opens more than %1 blocks (about a year) from now: the validators' bonds are held only "
                    "that long, so after that opening relies on them signing voluntarily. If nobody opens it, the "
                    "bond is refunded and it stays sealed.")
                .arg(consensus::kTimedLongLienBlocks);
  }
  return note;
}

QString wallet_send_mode_recipient_label(WalletSendMode mode) {
  switch (mode) {
    case WalletSendMode::TransparentToTransparent:
      return "Recipient address";
    case WalletSendMode::TransparentToConfidential:
      return "Recipient descriptor";
    case WalletSendMode::ConfidentialToTransparent:
      return "Recipient address";
    case WalletSendMode::ConfidentialToConfidential:
      return "Recipient request";
    case WalletSendMode::TimeLocked:
      return "Recipient address";
    case WalletSendMode::HeightLocked:
      return "Recipient (or heir) address";
    case WalletSendMode::TimedReveal:
      return "Data";
  }
  return "Recipient";
}

struct ParsedConfidentialRecipient {
  wallet::ConfidentialRecipient recipient;
  std::optional<Hash32> memo_key;
};

std::string encode_confidential_request_uri(const wallet::ConfidentialRecipient& recipient,
                                            const std::optional<Hash32>& memo_key = std::nullopt) {
  Bytes payload;
  payload.insert(payload.end(), recipient.one_time_pubkey.begin(), recipient.one_time_pubkey.end());
  payload.insert(payload.end(), recipient.ephemeral_pubkey.begin(), recipient.ephemeral_pubkey.end());
  payload.push_back(recipient.scan_tag.value);
  if (memo_key.has_value()) payload.insert(payload.end(), memo_key->begin(), memo_key->end());
  return "scconfreq1:" + finalis::hex_encode(payload);
}

std::string encode_local_stealth_address(const PubKey33& view_pubkey, const PubKey33& spend_pubkey) {
  Bytes payload;
  payload.insert(payload.end(), view_pubkey.begin(), view_pubkey.end());
  payload.insert(payload.end(), spend_pubkey.begin(), spend_pubkey.end());
  return "scstealth1:" + finalis::hex_encode(payload);
}

std::optional<ParsedConfidentialRecipient> parse_confidential_request_uri(const QString& text, QString* err) {
  const QString trimmed = text.trimmed();
  const QString prefix = "scconfreq1:";
  if (!trimmed.startsWith(prefix, Qt::CaseInsensitive)) return std::nullopt;
  auto payload = decode_hex_bytes_string(trimmed.mid(prefix.size()).trimmed().toStdString());
  if (!payload || (payload->size() != 67 && payload->size() != 99)) {
    if (err) *err = "Confidential request URI payload is malformed.";
    return std::nullopt;
  }
  ParsedConfidentialRecipient out;
  std::copy(payload->begin(), payload->begin() + 33, out.recipient.one_time_pubkey.begin());
  std::copy(payload->begin() + 33, payload->begin() + 66, out.recipient.ephemeral_pubkey.begin());
  out.recipient.scan_tag = crypto::ScanTag{(*payload)[66]};
  if (!crypto::compressed_pubkey33_is_canonical(out.recipient.one_time_pubkey) ||
      !crypto::compressed_pubkey33_is_canonical(out.recipient.ephemeral_pubkey)) {
    if (err) *err = "Confidential request URI contains non-canonical pubkeys.";
    return std::nullopt;
  }
  if (payload->size() == 99) {
    Hash32 memo_key{};
    std::copy(payload->begin() + 67, payload->begin() + 99, memo_key.begin());
    out.memo_key = memo_key;
  }
  return out;
}

std::optional<ParsedConfidentialRecipient> parse_confidential_recipient_descriptor(const QString& text, QString* err) {
  if (auto uri = parse_confidential_request_uri(text, err); uri.has_value()) return uri;
  const QString trimmed = text.trimmed();
  const QString prefix = "ctxv2:";
  if (!trimmed.startsWith(prefix, Qt::CaseInsensitive)) {
    if (err) *err = "Confidential recipient must use the ctxv2 descriptor format.";
    return std::nullopt;
  }
  const QStringList parts = trimmed.mid(prefix.size()).split(':');
  if (parts.size() < 3 || parts.size() > 4) {
    if (err) *err = "Confidential recipient format is ctxv2:<one_time_pubkey_hex>:<ephemeral_pubkey_hex>:<scan_tag_hex>[:memo_hex].";
    return std::nullopt;
  }
  const auto one_time_pubkey = decode_hex33_string(parts[0].trimmed().toStdString());
  if (!one_time_pubkey || !crypto::compressed_pubkey33_is_canonical(*one_time_pubkey)) {
    if (err) *err = "Confidential recipient one-time pubkey must be a canonical 33-byte compressed secp256k1 key.";
    return std::nullopt;
  }
  const auto ephemeral_pubkey = decode_hex33_string(parts[1].trimmed().toStdString());
  if (!ephemeral_pubkey || !crypto::compressed_pubkey33_is_canonical(*ephemeral_pubkey)) {
    if (err) *err = "Confidential recipient ephemeral pubkey must be a canonical 33-byte compressed secp256k1 key.";
    return std::nullopt;
  }
  const auto scan_tag_bytes = decode_hex_bytes_string(parts[2].trimmed().toStdString());
  if (!scan_tag_bytes || scan_tag_bytes->size() != 1) {
    if (err) *err = "Confidential recipient scan tag must be a 1-byte hex value.";
    return std::nullopt;
  }
  Bytes memo;
  if (parts.size() == 4) {
    auto memo_bytes = decode_hex_bytes_string(parts[3].trimmed().toStdString());
    if (!memo_bytes) {
      if (err) *err = "Confidential recipient memo must be valid hex.";
      return std::nullopt;
    }
    memo = std::move(*memo_bytes);
  }
  return ParsedConfidentialRecipient{
      .recipient =
          wallet::ConfidentialRecipient{
              .one_time_pubkey = *one_time_pubkey,
              .ephemeral_pubkey = *ephemeral_pubkey,
              .scan_tag = crypto::ScanTag{(*scan_tag_bytes)[0]},
              .memo = std::move(memo),
          },
      .memo_key = std::nullopt,
  };
}

std::optional<std::pair<OutPoint, TxOut>> select_single_covering_prev(
    const std::vector<std::pair<OutPoint, TxOut>>& available_prevs, std::uint64_t target_units) {
  std::optional<std::pair<OutPoint, TxOut>> best;
  for (const auto& prev : available_prevs) {
    if (prev.second.value < target_units) continue;
    if (!best || prev.second.value < best->second.value) best = prev;
  }
  return best;
}

std::optional<wallet::ConfidentialOwnedCoin> select_exact_confidential_coin(
    const wallet::WalletStore::State& state, const std::set<OutPoint>& reserved, std::uint64_t total_units, QString* err) {
  for (const auto& coin : state.confidential_coins) {
    if (coin.spent || coin.amount != total_units) continue;
    auto txid = decode_hex32_string(coin.txid_hex);
    auto value_commitment = decode_hex33_string(coin.value_commitment_hex);
    auto one_time_pubkey = decode_hex33_string(coin.one_time_pubkey_hex);
    auto spend_secret = decode_blind32_string(coin.spend_secret_hex);
    auto value_blind = decode_blind32_string(coin.blinding_factor_hex);
    OnScopeExit wipe_decoded{[&] {
      if (spend_secret) crypto::secure_wipe(spend_secret->bytes);
      if (value_blind) crypto::secure_wipe(value_blind->bytes);
    }};
    if (!txid || !value_commitment || !one_time_pubkey || !spend_secret || !value_blind) continue;
    wallet::ConfidentialOwnedCoin out;
    out.outpoint = OutPoint{*txid, coin.vout};
    if (reserved.find(out.outpoint) != reserved.end()) continue;
    out.amount = coin.amount;
    out.spend_secret = *spend_secret;
    out.value_blind = *value_blind;
    out.value_commitment = crypto::Commitment33{*value_commitment};
    out.one_time_pubkey = *one_time_pubkey;
    return out;
  }
  if (err) {
    *err =
        QString("No unlocked confidential coin exactly matching %1 base units is available. Confidential sends currently support exact single-coin spends only.")
            .arg(QString::number(total_units));
  }
  return std::nullopt;
}

// Size the send fee is computed for (send_fee_units): a transparent send of a dozen inputs or a
// confidential transfer with its range proofs both fit.
constexpr std::size_t kSendSizeEstimateBytes = 16 * 1024;

// Confidential -> confidential plan for the send form: change goes to the primary confidential account.
std::optional<wallet::ConfidentialTransferPlan> plan_confidential_send(const Hash32& chain_domain,
                                                                      const wallet::WalletStore::State& state,
                                                                      const std::set<OutPoint>& reserved,
                                                                      const QString& recipient_text,
                                                                      std::uint64_t amount_units, std::uint64_t fee_units,
                                                                      QString* err) {
  QString recipient_err;
  auto parsed = parse_confidential_recipient_descriptor(recipient_text, &recipient_err);
  if (!parsed) {
    if (err) *err = recipient_err;
    return std::nullopt;
  }
  std::string change_account = state.confidential_primary_account_id.value_or("");
  if (change_account.empty() && !state.confidential_accounts.empty()) change_account = state.confidential_accounts.front().account_id;
  if (change_account.empty()) {
    if (err) *err = "Create or import a confidential account first: change returns to it.";
    return std::nullopt;
  }
  std::string plan_err;
  auto plan = wallet::plan_confidential_transfer(chain_domain, state, reserved, change_account, parsed->recipient, parsed->memo_key,
                                                 amount_units, fee_units,
                                                 [] { return random_hash32(); }, &plan_err);
  if (!plan && err) *err = QString::fromStdString(plan_err);
  return plan;
}

QString elide_middle(const QString& value, int keep = 14) {
  if (value.size() <= keep * 2) return value;
  return value.left(keep) + "..." + value.right(keep);
}

std::optional<std::uint64_t> parse_coin_amount(const QString& value) {
  return wallet::parse_coin_amount(value.toStdString());
}

QString format_coin_amount(std::uint64_t units) {
  const std::uint64_t whole = units / consensus::BASE_UNITS_PER_COIN;
  const std::uint64_t frac = units % consensus::BASE_UNITS_PER_COIN;
  if (frac == 0) return QString("%1 %2").arg(whole).arg(kDisplayTicker);
  QString frac_str = QString("%1").arg(frac, 8, 10, QChar('0'));
  while (frac_str.endsWith('0')) frac_str.chop(1);
  return QString("%1.%2 %3").arg(whole).arg(frac_str).arg(kDisplayTicker);
}

QString format_coin_input_amount(std::uint64_t units) {
  const std::uint64_t whole = units / consensus::BASE_UNITS_PER_COIN;
  const std::uint64_t frac = units % consensus::BASE_UNITS_PER_COIN;
  if (frac == 0) return QString::number(whole);
  QString frac_str = QString("%1").arg(frac, 8, 10, QChar('0'));
  while (frac_str.endsWith('0')) frac_str.chop(1);
  return QString("%1.%2").arg(whole).arg(frac_str);
}

HistoryFlowClassification classify_wallet_history_flow_impl(std::uint64_t credited, std::uint64_t debited) {
  if (credited > 0 && debited == 0) return {"received", format_coin_amount(credited)};
  if (debited > 0 && credited == 0) return {"sent", format_coin_amount(debited)};
  if (credited > debited) return {"received", QString("%1 net").arg(format_coin_amount(credited - debited))};
  if (debited > credited) return {"sent", QString("%1 net").arg(format_coin_amount(debited - credited))};
  if (credited > 0 || debited > 0) return {"activity", "self-transfer"};
  return {"activity", {}};
}

QString format_bps_percentage(std::uint64_t bps) {
  return QString("%1%").arg(QString::number(static_cast<double>(bps) / 100.0, 'f', 2));
}

QString yes_no_text(bool value) { return value ? "yes" : "no"; }

std::string network_id_hex_for_wallet_network(const std::string& network_name) {
  const auto& net = finalis::network_by_name(network_name);
  return finalis::hex_encode(finalis::Bytes(net.network_id.begin(), net.network_id.end()));
}

std::optional<std::string> expected_genesis_hash_hex_for_wallet_network(const std::string& network_name) {
  if (const auto embedded = finalis::genesis::embedded_genesis_for(network_name)) {
    return finalis::hex_encode32(embedded->hash);
  }
  return std::nullopt;
}

std::optional<QString> endpoint_chain_mismatch_reason(const finalis::lightserver::RpcStatusView& status,
                                                      const QString& expected_network_name) {
  const QString observed_network_name = QString::fromStdString(status.chain.network_name);
  if (observed_network_name != expected_network_name) {
    return QString("network mismatch: expected %1 got %2").arg(expected_network_name, observed_network_name);
  }
  if (!status.chain_id_ok) {
    return QString("endpoint reported chain_id_ok=false for %1").arg(observed_network_name);
  }
  const QString expected_network_id = QString::fromStdString(network_id_hex_for_wallet_network(status.chain.network_name));
  const QString observed_network_id = QString::fromStdString(status.chain.network_id_hex);
  if (!expected_network_id.isEmpty() && observed_network_id != expected_network_id) {
    return QString("network_id mismatch: expected %1 got %2")
        .arg(elide_middle(expected_network_id, 8), elide_middle(observed_network_id, 8));
  }
  const auto expected_genesis_hash = expected_genesis_hash_hex_for_wallet_network(status.chain.network_name);
  const QString observed_genesis_hash = QString::fromStdString(status.chain.genesis_hash_hex);
  if (expected_genesis_hash.has_value()) {
    const QString expected_genesis = QString::fromStdString(*expected_genesis_hash);
    if (observed_genesis_hash != expected_genesis) {
      return QString("genesis mismatch: expected %1 got %2")
          .arg(elide_middle(expected_genesis, 10), elide_middle(observed_genesis_hash, 10));
    }
  }
  return std::nullopt;
}

QString onboarding_state_display_text(finalis::onboarding::ValidatorOnboardingState state) {
  using finalis::onboarding::ValidatorOnboardingState;
  switch (state) {
    case ValidatorOnboardingState::IDLE:
      return "Not started";
    case ValidatorOnboardingState::CHECKING_PREREQS:
      return "Checking readiness";
    case ValidatorOnboardingState::WAITING_FOR_SYNC:
      return "Waiting for node sync";
    case ValidatorOnboardingState::WAITING_FOR_FUNDS:
      return "Waiting for bond funding";
    case ValidatorOnboardingState::SELECTING_UTXOS:
      return "Selecting finalized inputs";
    case ValidatorOnboardingState::BUILDING_JOIN_TX:
      return "Building join transaction";
    case ValidatorOnboardingState::BROADCASTING_JOIN_TX:
      return "Broadcasting join transaction";
    case ValidatorOnboardingState::WAITING_FOR_FINALIZATION:
      return "Waiting for finalized inclusion";
    case ValidatorOnboardingState::PENDING_ACTIVATION:
      return "Join finalized, waiting for activation";
    case ValidatorOnboardingState::ACTIVE:
      return "Validator active";
    case ValidatorOnboardingState::FAILED:
      return "Failed";
    case ValidatorOnboardingState::CANCELLED:
      return "Cancelled";
  }
  return "Unknown";
}

bool validator_requires_onboarding_registration(
    const std::optional<finalis::onboarding::ValidatorOnboardingRecord>& record) {
  if (!record.has_value()) return true;
  return record->validator_status.empty() || record->validator_status == "NOT_REGISTERED";
}

QString send_reservation_note(std::size_t pending_reserved, std::size_t onboarding_reserved) {
  QStringList lines;
  if (pending_reserved > 0) {
    lines << QString("Reserved by pending local sends: %1.").arg(static_cast<qulonglong>(pending_reserved));
  }
  if (onboarding_reserved > 0) {
    lines << QString("Reserved by validator onboarding: %1.").arg(static_cast<qulonglong>(onboarding_reserved));
  }
  return lines.join("\n");
}

}  // namespace

bool onboarding_funds_sufficient(const std::optional<onboarding::ValidatorOnboardingRecord>& record,
                                 std::uint64_t wallet_spendable_units, std::uint64_t required_total_units) {
  if (record.has_value()) return record->last_spendable_balance >= record->required_amount;
  return wallet_spendable_units >= required_total_units;
}

QString onboarding_error_display_text(const QString& error_code, const QString& fallback_message) {
  const QString code = error_code.trimmed().toLower();
  if (code == "node_not_ready") {
    return "Node is not ready for validator registration yet. Wait for sync/readiness blockers to clear.";
  }
  if (code == "selection_failed") {
    return "Unable to reserve finalized inputs for the validator bond. Check finalized balance and any pending local sends.";
  }
  if (code == "build_failed") {
    return "Unable to build the validator join transaction from the current wallet and key data.";
  }
  if (code == "tx_rejected") {
    return "The validator join transaction was built but rejected by the relay/runtime checks.";
  }
  if (code == "relay_unavailable") {
    return "The relay service could not be reached while trying to submit the validator join transaction.";
  }
  if (code == "tx_missing_or_unconfirmed_input" || code == "missing_utxo") {
    return "The selected finalized inputs changed before broadcast. Refresh finalized state and try again.";
  }
  return fallback_message.trimmed().isEmpty() ? "Validator onboarding failed." : fallback_message;
}

QString onboarding_badge_html(const QString& badge) {
  const QString upper = badge.trimmed().toUpper();
  QString background = "#3a3a3a";
  QString foreground = "#f3f3f3";
  if (upper == "TRACKED") {
    background = "#1f4b99";
  } else if (upper == "DETACHED") {
    background = "#66511f";
  } else if (upper == "FAILED") {
    background = "#7a2f2f";
  } else if (upper == "IDLE") {
    background = "#4a4a4a";
  }
  return QString("<span style=\"display:inline-block;padding:2px 8px;border-radius:10px;background:%1;color:%2;font-weight:600;\">%3</span>")
      .arg(background, foreground, upper.toHtmlEscaped());
}

namespace {

std::vector<std::uint64_t> split_into_denominations(std::uint64_t amount) {
  std::vector<std::uint64_t> out;
  if (amount == 0) return out;
  std::vector<std::uint64_t> denoms;
  for (std::uint64_t scale = 1; scale <= amount; ) {
    denoms.push_back(scale);
    if (scale <= amount / 2) denoms.push_back(scale * 2);
    if (scale <= amount / 5) denoms.push_back(scale * 5);
    if (scale > amount / 10) break;
    scale *= 10;
  }
  std::sort(denoms.begin(), denoms.end());
  denoms.erase(std::unique(denoms.begin(), denoms.end()), denoms.end());
  std::sort(denoms.rbegin(), denoms.rend());
  std::uint64_t remaining = amount;
  for (const auto denom : denoms) {
    while (denom <= remaining) {
      out.push_back(denom);
      remaining -= denom;
    }
  }
  if (remaining > 0) out.push_back(remaining);
  return out;
}

QString mono_font_family() {
  QFont f = QFontDatabase::systemFont(QFontDatabase::FixedFont);
  return f.family();
}

QString trim_after_token(const QString& line, const QString& token) {
  const int pos = line.indexOf(token);
  if (pos < 0) return {};
  return line.mid(pos + token.size()).trimmed();
}

QString normalize_lightserver_endpoint(QString endpoint) {
  endpoint = endpoint.trimmed();
  while (endpoint.endsWith('/')) endpoint.chop(1);
  if (!endpoint.isEmpty() && !endpoint.endsWith("/rpc")) endpoint += "/rpc";
  return endpoint;
}

QStringList parse_lightserver_endpoint_lines(const QString& text) {
  QStringList endpoints;
  const QStringList lines = text.split('\n');
  for (QString endpoint : lines) {
    endpoint = normalize_lightserver_endpoint(endpoint);
    if (endpoint.isEmpty()) continue;
    if (!endpoints.contains(endpoint)) endpoints.push_back(endpoint);
  }
  return endpoints;
}

QString display_lightserver_endpoint(QString endpoint) {
  endpoint = endpoint.trimmed();
  endpoint.remove("http://");
  endpoint.remove("/rpc");
  return endpoint;
}

QString extract_field_value(const QString& line, const QString& field) {
  const QString needle = field + "=";
  const int pos = line.indexOf(needle);
  if (pos < 0) return {};
  int end = line.indexOf(' ', pos + needle.size());
  if (end < 0) end = line.size();
  return line.mid(pos + needle.size(), end - (pos + needle.size())).trimmed();
}

QString extract_amount_prefix(const QString& text) {
  const QString ticker_suffix = QString(" ") + kDisplayTicker;
  const int pos = text.indexOf(ticker_suffix);
  if (pos < 0) return {};
  return text.left(pos + ticker_suffix.size()).trimmed();
}

// "[pending]" lines are written once, when a send is made, and never rewritten. Refresh drops the txid
// from local_sent_txids_ once the send finalizes or is released, and logs a "[finalized]" or
// "[info] ... released" line carrying the same elided txid.
enum class LocalPendingState { NotPending, Pending, Finalized, Released, NoLongerTracked };

QString local_history_status(const QString& line, LocalPendingState pending) {
  if (line.startsWith("[pending]")) {
    if (pending == LocalPendingState::Pending) return "PENDING";
    return pending == LocalPendingState::Finalized ? "FINALIZED" : "INFO";
  }
  if (line.startsWith("[finalized]")) return "FINALIZED";
  if (line.startsWith("[onboarding]")) return "INFO";
  return "INFO";
}

QString local_history_kind(const QString& line) {
  if (line.startsWith("[pending]") || line.startsWith("[finalized]")) return "Local Send";
  if (line.startsWith("[onboarding]")) return "Onboarding";
  return "Local Event";
}

QString local_history_reference(const QString& line) {
  if (line.startsWith("[pending]")) {
    const int open = line.lastIndexOf('(');
    const int close = line.lastIndexOf(')');
    if (open >= 0 && close > open) return line.mid(open + 1, close - open - 1).trimmed();
  }
  if (line.startsWith("[finalized]")) return trim_after_token(line, "[finalized]");
  return {};
}

LocalPendingState local_pending_state(const QString& line, const QStringList& lines,
                                      const std::vector<std::string>& tracked_sent_txids) {
  if (!line.startsWith("[pending]")) return LocalPendingState::NotPending;
  const QString ref = local_history_reference(line);
  if (ref.isEmpty()) return LocalPendingState::Pending;
  for (const auto& txid : tracked_sent_txids) {
    if (elide_middle(QString::fromStdString(txid), 12) == ref) return LocalPendingState::Pending;
  }
  if (lines.contains("[finalized] pending send finalized " + ref)) return LocalPendingState::Finalized;
  if (lines.contains("[info] pending send released " + ref)) return LocalPendingState::Released;
  return LocalPendingState::NoLongerTracked;
}

QString local_history_state(const QString& line, LocalPendingState pending) {
  if (line.startsWith("[pending]")) {
    switch (pending) {
      case LocalPendingState::Finalized:
        return "finalized on chain";
      case LocalPendingState::Released:
        return "finished: check history before paying again";
      case LocalPendingState::NoLongerTracked:
        return "no longer pending";
      default:
        return "submitted, not final";
    }
  }
  if (line.startsWith("[finalized]")) return "local note";
  if (line.startsWith("[onboarding]")) return "local tracking";
  return "local event";
}

QString format_relative_duration_ms(std::uint64_t ms) {
  const std::uint64_t seconds = ms / 1000;
  if (seconds < 60) return QString("%1s").arg(seconds);
  const std::uint64_t minutes = seconds / 60;
  const std::uint64_t rem_seconds = seconds % 60;
  if (minutes < 60) return rem_seconds == 0 ? QString("%1m").arg(minutes)
                                             : QString("%1m %2s").arg(minutes).arg(rem_seconds);
  const std::uint64_t hours = minutes / 60;
  const std::uint64_t rem_minutes = minutes % 60;
  return rem_minutes == 0 ? QString("%1h").arg(hours)
                          : QString("%1h %2m").arg(hours).arg(rem_minutes);
}

QString pending_release_state_text(const WalletStore::PendingSpend& pending) {
  const QString txid_text = pending.txid_hex.empty() ? "-" : elide_middle(QString::fromStdString(pending.txid_hex), 10);
  return QString("Pending tx %1. Reserved until validator signatures prove that it is finished").arg(txid_text);
}

QString badge_text(const QString& status) {
  const QString upper = status.trimmed().toUpper();
  return upper.isEmpty() ? "[INFO]" : "[" + upper + "]";
}

QString title_case_status(const QString& status) {
  const QString upper = status.trimmed().toUpper();
  if (upper == "FINALIZED") return "Finalized";
  if (upper == "PENDING") return "Submitted, not final";
  if (upper == "FAILED") return "Failed";
  if (upper == "REJECTED") return "Rejected";
  if (upper == "INFO") return "Info";
  return status.trimmed().isEmpty() ? "Info" : status.trimmed();
}

QString display_chain_kind(const QString& kind) {
  const QString upper = kind.trimmed().toUpper();
  if (upper == "SENT") return "Sent";
  if (upper == "RECEIVED") return "Received";
  if (upper == "ACTIVITY") return "On-chain";
  return kind.trimmed().isEmpty() ? "Activity" : kind.trimmed();
}

void configure_table(QTableWidget* table, const QStringList& headers) {
  table->setColumnCount(headers.size());
  table->setHorizontalHeaderLabels(headers);
  table->setSelectionBehavior(QAbstractItemView::SelectRows);
  table->setSelectionMode(QAbstractItemView::SingleSelection);
  table->setEditTriggers(QAbstractItemView::NoEditTriggers);
  table->setAlternatingRowColors(true);
  table->setSortingEnabled(true);
  table->verticalHeader()->setVisible(false);
  table->horizontalHeader()->setStretchLastSection(true);
  table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
}

void configure_page_layout(QVBoxLayout* layout, int spacing = 12) {
  if (!layout) return;
  layout->setContentsMargins(14, 14, 14, 14);
  layout->setSpacing(spacing);
}

void configure_form_layout(QFormLayout* layout) {
  if (!layout) return;
  layout->setContentsMargins(0, 0, 0, 0);
  layout->setHorizontalSpacing(14);
  layout->setVerticalSpacing(10);
  layout->setFieldGrowthPolicy(QFormLayout::ExpandingFieldsGrow);
  layout->setFormAlignment(Qt::AlignTop | Qt::AlignLeft);
  layout->setLabelAlignment(Qt::AlignLeft | Qt::AlignVCenter);
}

void restore_table_sort(QTableWidget* table, QSettings& settings, const QString& prefix, int default_col = 0) {
  const int column = settings.value(prefix + "_sort_column", default_col).toInt();
  const auto order = static_cast<Qt::SortOrder>(settings.value(prefix + "_sort_order", static_cast<int>(Qt::AscendingOrder)).toInt());
  table->sortByColumn(column, order);
}

QColor status_background(const QString& status) {
  // Raw status or its display text (PENDING shows as "Submitted, not final").
  QString upper = status.trimmed().toUpper();
  if (upper == "SUBMITTED, NOT FINAL") upper = "PENDING";
  const bool dark = qApp && qApp->palette().color(QPalette::Window).lightness() < 128;
  if (dark) {
    if (upper == "FINALIZED") return QColor(46, 46, 46);
    if (upper == "PENDING") return QColor(58, 58, 58);
    if (upper == "FAILED") return QColor(72, 52, 52);
    return QColor(34, 34, 34);
  }
  if (upper == "FINALIZED") return QColor(232, 232, 232);
  if (upper == "PENDING") return QColor(240, 240, 240);
  if (upper == "FAILED") return QColor(236, 224, 224);
  return QColor(243, 243, 243);
}

QColor amount_foreground(bool positive) {
  const bool dark = qApp && qApp->palette().color(QPalette::Window).lightness() < 128;
  if (positive) return dark ? QColor(122, 214, 143) : QColor(19, 124, 52);
  return dark ? QColor(255, 150, 150) : QColor(176, 43, 43);
}

void apply_amount_item_style(QTableWidgetItem* item, const QString& kind, const QString& status) {
  if (!item) return;
  const QString upper_kind = kind.trimmed().toUpper();
  QString upper_status = status.trimmed().toUpper();
  if (upper_status == "SUBMITTED, NOT FINAL") upper_status = "PENDING";
  if (upper_kind == "RECEIVED") {
    item->setForeground(QBrush(amount_foreground(true)));
    return;
  }
  if (upper_kind == "SENT" || (upper_kind == "PENDING (LOCAL)" && upper_status == "PENDING")) {
    item->setForeground(QBrush(amount_foreground(false)));
  }
}

void apply_status_item_style(QTableWidgetItem* item) {
  if (!item) return;
  item->setBackground(QBrush(status_background(item->text())));
}

void install_copy_menu(QLabel* label, QWidget* owner) {
  label->setContextMenuPolicy(Qt::CustomContextMenu);
  QObject::connect(label, &QLabel::customContextMenuRequested, owner, [label, owner](const QPoint& pos) {
    if (label->text().trimmed().isEmpty() || label->text() == "-") return;
    QMenu menu(owner);
    auto* copy = menu.addAction("Copy");
    if (menu.exec(label->mapToGlobal(pos)) == copy) QApplication::clipboard()->setText(label->text().trimmed());
  });
}

void install_table_copy_menu(QTableWidget* table, QWidget* owner) {
  table->setContextMenuPolicy(Qt::CustomContextMenu);
  QObject::connect(table, &QTableWidget::customContextMenuRequested, owner, [table, owner](const QPoint& pos) {
    auto* item = table->itemAt(pos);
    if (!item || item->text().trimmed().isEmpty()) return;
    QMenu menu(owner);
    auto* copy_cell = menu.addAction("Copy Cell");
    auto* copy_row = menu.addAction("Copy Row");
    auto* chosen = menu.exec(table->viewport()->mapToGlobal(pos));
    if (chosen == copy_cell) {
      QApplication::clipboard()->setText(item->text().trimmed());
      return;
    }
    if (chosen == copy_row) {
      QStringList values;
      for (int c = 0; c < table->columnCount(); ++c) {
        auto* cell = table->item(item->row(), c);
        if (cell && !cell->text().trimmed().isEmpty()) values.push_back(cell->text().trimmed());
      }
      QApplication::clipboard()->setText(values.join(" | "));
    }
  });
}

std::vector<WalletWindow::ChainRecord> normalize_chain_records_for_display(const std::vector<WalletWindow::ChainRecord>& records) {
  std::vector<ChainRecordView> raw;
  raw.reserve(records.size());
  for (const auto& rec : records) {
    raw.push_back(ChainRecordView{
        .status = rec.status.toStdString(),
        .kind = rec.kind.toStdString(),
        .amount = rec.amount.toStdString(),
        .reference = rec.reference.toStdString(),
        .height = rec.height.toStdString(),
        .txid = rec.txid.toStdString(),
        .details = rec.details.toStdString(),
    });
  }
  auto merged = merge_chain_records_for_display(raw);
  struct OrderedChainRecord {
    ChainRecordView rec;
    std::size_t original_index;
  };
  std::vector<OrderedChainRecord> ordered;
  ordered.reserve(merged.size());
  for (std::size_t i = 0; i < merged.size(); ++i) ordered.push_back(OrderedChainRecord{std::move(merged[i]), i});
  std::stable_sort(ordered.begin(), ordered.end(), [](const OrderedChainRecord& a, const OrderedChainRecord& b) {
    const QString a_status = QString::fromStdString(a.rec.status).trimmed().toUpper();
    const QString b_status = QString::fromStdString(b.rec.status).trimmed().toUpper();
    const bool a_finalized = a_status == "FINALIZED";
    const bool b_finalized = b_status == "FINALIZED";
    if (a_finalized != b_finalized) return a_finalized;

    bool a_height_ok = false;
    bool b_height_ok = false;
    const qulonglong a_height = QString::fromStdString(a.rec.height).toULongLong(&a_height_ok);
    const qulonglong b_height = QString::fromStdString(b.rec.height).toULongLong(&b_height_ok);
    if (a_height_ok != b_height_ok) return a_height_ok;
    if (a_height_ok && b_height_ok && a_height != b_height) return a_height > b_height;

    const bool a_pending = a_status == "PENDING";
    const bool b_pending = b_status == "PENDING";
    if (a_pending != b_pending) return a_pending;

    return a.original_index > b.original_index;
  });
  std::vector<WalletWindow::ChainRecord> out;
  out.reserve(ordered.size());
  for (const auto& ordered_rec : ordered) {
    const auto& rec = ordered_rec.rec;
    out.push_back(WalletWindow::ChainRecord{
        QString::fromStdString(rec.status),
        QString::fromStdString(rec.kind),
        QString::fromStdString(rec.amount),
        QString::fromStdString(rec.reference),
        QString::fromStdString(rec.height),
        QString::fromStdString(rec.txid),
        QString::fromStdString(rec.details),
    });
  }
  return out;
}

}  // namespace

HistoryFlowClassification classify_wallet_history_flow(std::uint64_t credited, std::uint64_t debited) {
  return classify_wallet_history_flow_impl(credited, debited);
}

WalletWindow::~WalletWindow() {
  // Workers post results with queued invokeMethod to a QPointer; joining here (before any member
  // or QObject teardown) guarantees none touches the window after it is gone.
  background_threads_.shutdown_and_join();
}

std::uint64_t WalletWindow::send_fee_units(std::size_t estimated_bytes) const {
  return std::max(finalis::DEFAULT_WALLET_SEND_FEE_UNITS,
                  consensus::required_base_fee_units(2 * base_fee_per_kib_, estimated_bytes));
}

std::optional<Hash32> WalletWindow::signing_chain_domain() const {
  return chain_domain_from_hex(current_network_id_.toStdString(), current_genesis_hash_.toStdString());
}

WalletWindow::WalletWindow() {
  build_ui();
  load_settings();
  const QString startup_wallet_path = preferred_startup_wallet_path();
  if (!wallet_ && !startup_wallet_path.isEmpty()) {
    const auto passphrase = prompt_passphrase("Open Default Wallet", false);
    if (passphrase.has_value()) {
      if (auto loaded = load_wallet_file(startup_wallet_path, *passphrase)) {
        wallet_ = *loaded;
        (void)open_wallet_store();
        load_wallet_local_state();
        (void)refresh_finalized_send_state();
        QSettings settings(kSettingsOrg, kSettingsApp);
        settings.setValue("wallet/last_opened_file", startup_wallet_path);
        append_local_event("Opened default wallet " + startup_wallet_path);
      }
    }
  }
  update_wallet_views();
  update_connection_views();
  if (wallet_) refresh_chain_state(false);
}

void WalletWindow::build_ui() {
  setWindowTitle("Finalis Wallet");
  setWindowIcon(QIcon(":/branding/finalis-app-icon.svg"));
  resize(1024, 760);
  setMinimumSize(760, 560);

  auto* central = new QWidget(this);
  auto* root = new QVBoxLayout(central);
  root->setContentsMargins(12, 8, 12, 10);
  root->setSpacing(10);

  auto* file_menu = menuBar()->addMenu("&File");
  auto* wallet_menu = menuBar()->addMenu("&Wallet");
  auto* view_menu = menuBar()->addMenu("&View");
  auto* help_menu = menuBar()->addMenu("&Help");

  auto* create_action = file_menu->addAction("Create Wallet");
  create_action->setShortcut(QKeySequence("Ctrl+N"));
  auto* open_action = file_menu->addAction("Open Wallet");
  open_action->setShortcut(QKeySequence::Open);
  auto* import_action = file_menu->addAction("Import Wallet");
  import_action->setShortcut(QKeySequence("Ctrl+I"));
  auto* export_action = file_menu->addAction("Export Backup");
  export_action->setShortcut(QKeySequence("Ctrl+E"));
  file_menu->addSeparator();
  auto* quit_action = file_menu->addAction("Quit");
  quit_action->setShortcut(QKeySequence::Quit);

  auto* refresh_action = view_menu->addAction("Refresh");
  refresh_action->setShortcut(QKeySequence::Refresh);
  auto* unlock_confidential_action = wallet_menu->addAction("Unlock Confidential State");
  auto* history_detail_action = view_menu->addAction("Selected Record Details");
  history_detail_action->setShortcut(QKeySequence("Ctrl+D"));
  auto* about_action = help_menu->addAction("About");

  auto* header_card = new QFrame(this);
  header_card->setProperty("role", "headerCard");
  auto* header_layout = new QHBoxLayout(header_card);
  header_layout->setContentsMargins(6, 4, 6, 8);
  header_layout->setSpacing(12);

  header_logo_label_ = make_brand_image(":/branding/finalis-symbol.svg", QSize(42, 42), header_card, "FLS");
  header_logo_label_->setMinimumSize(42, 42);
  header_logo_label_->setMaximumSize(42, 42);
  header_layout->addWidget(header_logo_label_, 0, Qt::AlignVCenter);

  auto* header_text = new QVBoxLayout();
  header_text->setSpacing(1);
  header_title_label_ = new QLabel("Wallet overview", header_card);
  header_title_label_->setProperty("role", "metric");
  auto* header_note = new QLabel(
      "Desktop wallet for finalized state. Private keys stay local.",
      header_card);
  header_note->setWordWrap(true);
  header_note->setProperty("role", "muted");
  header_text->addWidget(header_title_label_);
  header_text->addWidget(header_note);
  header_layout->addLayout(header_text, 1);

  auto* header_status = new QGridLayout();
  header_status->setHorizontalSpacing(6);
  header_status->setVerticalSpacing(4);
  network_combo_ = new QComboBox(header_card);
  for (const auto& name : finalis::wallet::wallet_network_names()) {
    network_combo_->addItem(QString::fromStdString(finalis::wallet::wallet_network_display_name(name)),
                            QString::fromStdString(name));
  }
  network_combo_->setToolTip("Network. The open wallet keeps its key and moves to that network's address.");
  connect(network_combo_, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int index) {
    if (index < 0) return;
    switch_network(network_combo_->itemData(index).toString().toStdString());
  });
  header_tip_label_ = new QLabel("Finalized tip: unavailable", header_card);
  header_tip_label_->setProperty("role", "chip");
  header_tip_label_->setWordWrap(true);
  header_tip_label_->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  header_connection_label_ = new QLabel("Lightserver: unavailable", header_card);
  header_connection_label_->setProperty("role", "chip");
  header_connection_label_->setWordWrap(true);
  header_connection_label_->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  header_crosscheck_label_ = new QLabel("Cross-check: unavailable", header_card);
  header_crosscheck_label_->setProperty("role", "chip");
  header_crosscheck_label_->setWordWrap(true);
  header_crosscheck_label_->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  header_status->addWidget(network_combo_, 0, 0, Qt::AlignRight);
  header_status->addWidget(header_tip_label_, 0, 1, Qt::AlignRight);
  header_status->addWidget(header_connection_label_, 1, 0, Qt::AlignRight);
  header_status->addWidget(header_crosscheck_label_, 1, 1, Qt::AlignRight);
  header_layout->addLayout(header_status, 0);
  root->addWidget(header_card);
  testnet_banner_label_ = new QLabel("Testnet: coins have no value. Addresses start with tsc1.", this);
  testnet_banner_label_->setProperty("role", "testnetBanner");
  testnet_banner_label_->setWordWrap(true);
  testnet_banner_label_->hide();
  root->addWidget(testnet_banner_label_);

  auto* top_actions = new QHBoxLayout();
  top_actions->setContentsMargins(0, 2, 0, 2);
  top_actions->setSpacing(8);
  auto* create_button = new QPushButton("New Wallet", this);
  auto* open_button = new QPushButton("Open Wallet", this);
  auto* import_button = new QPushButton("Import Wallet", this);
  auto* export_button = new QPushButton("Export Backup", this);
  auto* refresh_button = new QPushButton("Refresh State", this);
  create_button->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  open_button->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  import_button->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  export_button->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  refresh_button->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
  auto* primary_actions = new QHBoxLayout();
  primary_actions->setSpacing(8);
  primary_actions->addWidget(create_button);
  primary_actions->addWidget(open_button);
  auto* secondary_actions = new QHBoxLayout();
  secondary_actions->setSpacing(8);
  secondary_actions->addWidget(import_button);
  secondary_actions->addWidget(export_button);
  auto* utility_separator = new QFrame(this);
  utility_separator->setFrameShape(QFrame::VLine);
  utility_separator->setFrameShadow(QFrame::Plain);
  top_actions->addLayout(primary_actions);
  top_actions->addSpacing(6);
  top_actions->addLayout(secondary_actions);
  top_actions->addSpacing(10);
  top_actions->addWidget(utility_separator);
  top_actions->addSpacing(10);
  top_actions->addWidget(refresh_button);
  top_actions->addStretch(1);
  root->addLayout(top_actions);

  tabs_ = new QTabWidget(this);
  tabs_->setDocumentMode(true);
  root->addWidget(tabs_);

  overview_page_ = new OverviewPage(this);
  send_page_ = new SendPage(this);
  receive_page_ = new ReceivePage(this);
  activity_page_ = new ActivityPage(this);
  advanced_page_ = new AdvancedPage(this);
  settings_page_ = new SettingsPage(this);

  wallet_status_label_ = overview_page_->wallet_status_label();
  wallet_file_label_ = overview_page_->wallet_file_label();
  network_label_ = overview_page_->network_label();
  balance_label_ = overview_page_->balance_label();
  pending_balance_label_ = overview_page_->pending_balance_label();
  confidential_balance_label_ = overview_page_->confidential_balance_label();
  receive_address_home_label_ = overview_page_->receive_address_label();
  overview_confidential_receive_label_ = overview_page_->confidential_receive_label();
  tip_status_label_ = overview_page_->tip_status_label();
  overview_connection_status_label_ = overview_page_->connection_status_label();
  overview_send_button_ = overview_page_->send_button();
  overview_receive_button_ = overview_page_->receive_button();
  overview_activity_button_ = overview_page_->view_activity_button();
  overview_open_explorer_button_ = overview_page_->open_explorer_button();

  send_address_edit_ = send_page_->address_edit();
  send_address_label_ = send_page_->address_label();
  send_amount_label_ = send_page_->amount_label();
  send_mode_combo_ = send_page_->mode_combo();
  send_amount_edit_ = send_page_->amount_edit();
  send_fee_edit_ = send_page_->fee_edit();
  send_max_button_ = send_page_->max_button();
  send_unlock_delay_spin_ = send_page_->unlock_delay_spin();
  send_unlock_delay_label_ = send_page_->unlock_delay_label();
  send_cancel_timed_button_ = send_page_->cancel_timed_button();
  send_read_sealed_button_ = send_page_->read_sealed_button();
  send_lock_height_edit_ = send_page_->lock_height_edit();
  send_lock_height_label_ = send_page_->lock_height_label();
  send_inheritance_check_ = send_page_->inheritance_check();
  send_import_confidential_request_button_ = send_page_->import_confidential_request_button();
  send_review_button_ = send_page_->review_button();
  send_button_ = send_page_->send_button();
  send_review_status_label_ = send_page_->review_status_label();
  send_review_warning_label_ = send_page_->review_warning_label();
  send_review_recipient_label_ = send_page_->review_recipient_label();
  send_review_amount_label_ = send_page_->review_amount_label();
  send_review_fee_label_ = send_page_->review_fee_label();
  send_review_total_label_ = send_page_->review_total_label();
  send_review_change_label_ = send_page_->review_change_label();
  send_review_inputs_label_ = send_page_->review_inputs_label();
  send_review_note_label_ = send_page_->review_note_label();

  receive_address_label_ = receive_page_->address_label();
  receive_confidential_address_label_ = receive_page_->confidential_address_label();
  receive_confidential_request_label_ = receive_page_->confidential_request_label();
  receive_confidential_request_summary_label_ = receive_page_->confidential_request_summary_label();
  receive_confidential_requests_table_ = receive_page_->confidential_requests_table();
  receive_confidential_coin_summary_label_ = receive_page_->confidential_coin_summary_label();
  receive_confidential_coins_table_ = receive_page_->confidential_coins_table();
  receive_confidential_pending_status_view_ = receive_page_->confidential_pending_status_view();
  receive_copy_confidential_pending_txid_button_ = receive_page_->copy_confidential_pending_txid_button();
  receive_inspect_confidential_pending_tx_button_ = receive_page_->inspect_confidential_pending_tx_button();
  receive_copy_status_label_ = receive_page_->copy_status_label();
  receive_finalized_note_label_ = receive_page_->finalized_note_label();
  receive_confidential_note_label_ = receive_page_->confidential_note_label();
  auto* copy_address_button = receive_page_->copy_button();
  auto* create_confidential_account_button = receive_page_->create_confidential_account_button();
  auto* import_confidential_account_button = receive_page_->import_confidential_account_button();
  auto* generate_confidential_request_button = receive_page_->generate_confidential_request_button();
  auto* copy_confidential_request_button = receive_page_->copy_confidential_request_button();
  auto* import_confidential_tx_button = receive_page_->import_confidential_tx_button();
  auto* copy_confidential_pending_txid_button = receive_page_->copy_confidential_pending_txid_button();
  auto* inspect_confidential_pending_tx_button = receive_page_->inspect_confidential_pending_tx_button();

  history_filter_combo_ = activity_page_->filter_combo();
  history_detail_button_ = activity_page_->detail_button();
  history_view_ = activity_page_->table();
  activity_finalized_count_label_ = activity_page_->finalized_count_label();
  activity_pending_count_label_ = activity_page_->pending_count_label();
  activity_local_count_label_ = activity_page_->local_count_label();
  activity_confidential_count_label_ = activity_page_->confidential_count_label();
  activity_detail_title_label_ = activity_page_->detail_title_label();
  activity_detail_view_ = activity_page_->detail_view();

  validator_readiness_label_ = advanced_page_->validator_readiness_label();
  validator_funding_label_ = advanced_page_->validator_funding_label();
  validator_state_label_ = advanced_page_->validator_state_label();
  validator_required_bond_label_ = advanced_page_->validator_required_bond_label();
  validator_available_balance_label_ = advanced_page_->validator_available_balance_label();
  validator_blockers_label_ = advanced_page_->validator_blockers_label();
  validator_live_status_label_ = advanced_page_->validator_live_status_label();
  validator_summary_label_ = advanced_page_->validator_summary_label();
  validator_action_button_ = advanced_page_->validator_action_button();
  validator_refresh_button_ = advanced_page_->validator_refresh_button();
  validator_cancel_button_ = advanced_page_->validator_cancel_button();
  validator_toggle_details_button_ = advanced_page_->validator_toggle_details_button();
  validator_db_path_edit_ = advanced_page_->validator_db_path_edit();
  validator_key_path_edit_ = advanced_page_->validator_key_path_edit();
  validator_rpc_url_edit_ = advanced_page_->validator_rpc_url_edit();
  validator_details_view_ = advanced_page_->validator_details_view();


  lightserver_urls_edit_ = advanced_page_->lightserver_urls_edit();
  pin_lightserver_endpoint_checkbox_ = advanced_page_->pin_lightserver_endpoint_checkbox();
  connection_summary_label_ = advanced_page_->connection_summary_label();
  save_settings_button_ = advanced_page_->save_settings_button();
  crosscheck_detail_view_ = advanced_page_->crosscheck_detail_view();
  adaptive_regime_view_ = advanced_page_->adaptive_regime_view();

  theme_combo_ = settings_page_->theme_combo();
  branding_symbol_label_ = settings_page_->branding_symbol_label();
  about_button_ = settings_page_->about_button();

  const QString default_fee_text = format_coin_amount(finalis::DEFAULT_WALLET_SEND_FEE_UNITS).replace(
      QString(" ") + kDisplayTicker, "");
  send_fee_edit_->setText(default_fee_text);
  send_fee_edit_->setPlaceholderText(default_fee_text);

  tabs_->addTab(overview_page_, "Overview");
  tabs_->addTab(send_page_, "Send");
  tabs_->addTab(receive_page_, "Receive");
  tabs_->addTab(activity_page_, "Activity");
  tabs_->addTab(advanced_page_, "Advanced");
  tabs_->addTab(settings_page_, "Settings");

  setCentralWidget(central);

  connect(create_button, &QPushButton::clicked, this, [this]() { create_wallet(); });
  connect(create_action, &QAction::triggered, this, [this]() { create_wallet(); });
  connect(open_button, &QPushButton::clicked, this, [this]() { open_wallet(); });
  connect(open_action, &QAction::triggered, this, [this]() { open_wallet(); });
  connect(import_button, &QPushButton::clicked, this, [this]() { import_wallet(); });
  connect(import_action, &QAction::triggered, this, [this]() { import_wallet(); });
  connect(unlock_confidential_action, &QAction::triggered, this, [this]() { unlock_confidential_state(); });
  connect(export_button, &QPushButton::clicked, this, [this]() { export_wallet_secret(); });
  connect(export_action, &QAction::triggered, this, [this]() { export_wallet_secret(); });
  connect(refresh_button, &QPushButton::clicked, this, [this]() { refresh_chain_state(true); });
  connect(refresh_action, &QAction::triggered, this, [this]() { refresh_chain_state(true); });
  connect(copy_address_button, &QPushButton::clicked, this, [this]() {
    if (!wallet_) return;
    QApplication::clipboard()->setText(QString::fromStdString(wallet_->address));
    if (receive_copy_status_label_) receive_copy_status_label_->setText("Address copied to clipboard.");
    statusBar()->showMessage("Receive address copied to clipboard.", 3000);
  });
  connect(create_confidential_account_button, &QPushButton::clicked, this,
          [this]() { create_confidential_account(); });
  connect(import_confidential_account_button, &QPushButton::clicked, this,
          [this]() { import_confidential_account(); });
  connect(generate_confidential_request_button, &QPushButton::clicked, this,
          [this]() { generate_confidential_request(); });
  connect(copy_confidential_request_button, &QPushButton::clicked, this, [this]() {
    const QString value =
        receive_confidential_request_label_ ? receive_confidential_request_label_->text().trimmed() : QString{};
    if (value.isEmpty() || value == "not generated") return;
    QApplication::clipboard()->setText(value);
    statusBar()->showMessage("Confidential request copied to clipboard.", 3000);
  });
  connect(import_confidential_tx_button, &QPushButton::clicked, this, [this]() { import_received_confidential_tx(); });
  connect(copy_confidential_pending_txid_button, &QPushButton::clicked, this, [this]() {
    if (!receive_confidential_coins_table_) return;
    const int row = receive_confidential_coins_table_->currentRow();
    if (row < 0) return;
    auto* item = receive_confidential_coins_table_->item(row, 0);
    if (!item) return;
    const QString txid = item->data(Qt::UserRole).toString().trimmed();
    if (txid.isEmpty()) return;
    QApplication::clipboard()->setText(txid);
    statusBar()->showMessage("Pending confidential send txid copied to clipboard.", 3000);
  });
  connect(inspect_confidential_pending_tx_button, &QPushButton::clicked, this, [this]() {
    if (!receive_confidential_coins_table_) return;
    const int row = receive_confidential_coins_table_->currentRow();
    if (row < 0) return;
    auto* item = receive_confidential_coins_table_->item(row, 0);
    const QString txid = item ? item->data(Qt::UserRole).toString().trimmed() : QString{};
    if (txid.isEmpty()) return;

    QUrl explorer = explorer_home_url();
    bool opened = false;
    if (explorer.isValid() && !explorer.scheme().isEmpty()) {
      explorer.setPath("/tx/" + txid);
      opened = QDesktopServices::openUrl(explorer);
    }
    if (opened) {
      statusBar()->showMessage("Opened pending transaction in explorer.", 3000);
      return;
    }

    update_selected_confidential_pending_tx_status_panel();

    auto parsed_txid = decode_hex32_string(txid.toStdString());
    if (!parsed_txid) {
      QMessageBox::warning(this, "Inspect Pending Tx", "Pending txid is malformed.");
      return;
    }
    QString used_endpoint;
    std::string rpc_err;
    std::optional<lightserver::TxStatusView> tx_status;
    for (const QString& endpoint : ordered_lightserver_endpoints()) {
      tx_status = lightserver::rpc_get_tx_status(endpoint.toStdString(), *parsed_txid, &rpc_err);
      if (tx_status) {
        used_endpoint = endpoint;
        break;
      }
    }
    if (!tx_status) {
      QMessageBox::warning(this, "Inspect Pending Tx",
                           rpc_err.empty() ? "Unable to query pending transaction status from configured lightservers."
                                           : QString::fromStdString(rpc_err));
      return;
    }
    QMessageBox::information(
        this, "Inspect Pending Tx",
        QString("Txid: %1\nEndpoint: %2\nStatus: %3\nFinalized: %4\nHeight: %5\nFinalized depth: %6\nCredit safe: %7\nTransition: %8")
            .arg(txid,
                 used_endpoint.isEmpty() ? "-" : display_lightserver_endpoint(used_endpoint),
                 QString::fromStdString(tx_status->status),
                 tx_status->finalized ? "yes" : "no",
                 QString::number(tx_status->height),
                 QString::number(tx_status->finalized_depth),
                 tx_status->credit_safe ? "yes" : "no",
                 tx_status->transition_hash.empty() ? "-" : elide_middle(QString::fromStdString(tx_status->transition_hash), 10)));
  });
  connect(receive_confidential_coins_table_, &QTableWidget::itemSelectionChanged, this, [this]() {
    if (!receive_copy_confidential_pending_txid_button_ || !receive_inspect_confidential_pending_tx_button_ ||
        !receive_confidential_coins_table_) {
      return;
    }
    const int row = receive_confidential_coins_table_->currentRow();
    bool enabled = false;
    if (row >= 0) {
      auto* item = receive_confidential_coins_table_->item(row, 0);
      enabled = item && !item->data(Qt::UserRole).toString().trimmed().isEmpty();
    }
    receive_copy_confidential_pending_txid_button_->setEnabled(enabled);
    receive_inspect_confidential_pending_tx_button_->setEnabled(enabled);
    update_selected_confidential_pending_tx_status_panel();
  });
  connect(overview_send_button_, &QPushButton::clicked, this, [this]() { tabs_->setCurrentWidget(send_page_); });
  connect(overview_receive_button_, &QPushButton::clicked, this, [this]() { tabs_->setCurrentWidget(receive_page_); });
  connect(overview_activity_button_, &QPushButton::clicked, this, [this]() { tabs_->setCurrentWidget(activity_page_); });
  connect(overview_open_explorer_button_, &QPushButton::clicked, this, [this]() { open_explorer_home(); });
  connect(send_max_button_, &QPushButton::clicked, this, [this]() { populate_send_max_amount(); });
  connect(send_import_confidential_request_button_, &QPushButton::clicked, this,
          [this]() { import_confidential_request(); });
  connect(send_review_button_, &QPushButton::clicked, this, [this]() { validate_send_form(); });
  connect(send_button_, &QPushButton::clicked, this, [this]() { submit_send(); });
  connect(send_cancel_timed_button_, &QPushButton::clicked, this, [this]() { cancel_timed_send(); });
  connect(send_page_->pending_sends_button(), &QPushButton::clicked, this, [this]() { manage_pending_sends(); });
  connect(send_read_sealed_button_, &QPushButton::clicked, this, [this]() { read_sealed_data(); });
  connect(validator_action_button_, &QPushButton::clicked, this, [this]() { start_validator_onboarding_clicked(); });
  connect(validator_refresh_button_, &QPushButton::clicked, this, [this]() { refresh_validator_readiness_panel(true); });
  connect(validator_cancel_button_, &QPushButton::clicked, this, [this]() { cancel_validator_onboarding_clicked(); });
  connect(validator_toggle_details_button_, &QPushButton::clicked, this, [this]() { toggle_validator_details(); });
  connect(advanced_page_->validator_db_browse_button(), &QPushButton::clicked, this, [this]() { browse_validator_db_path(); });
  connect(advanced_page_->validator_key_browse_button(), &QPushButton::clicked, this, [this]() { browse_validator_key_path(); });
  connect(validator_db_path_edit_, &QLineEdit::editingFinished, this, [this]() { save_settings(); refresh_validator_readiness_panel(false); });
  connect(validator_key_path_edit_, &QLineEdit::editingFinished, this, [this]() { save_settings(); refresh_validator_readiness_panel(false); });
  connect(validator_rpc_url_edit_, &QLineEdit::editingFinished, this, [this]() { save_settings(); refresh_validator_readiness_panel(false); });
  connect(history_detail_button_, &QPushButton::clicked, this, [this]() { show_selected_history_detail(); });
  connect(history_detail_action, &QAction::triggered, this, [this]() { show_selected_history_detail(); });
  connect(about_action, &QAction::triggered, this, [this]() { show_about(); });
  connect(about_button_, &QPushButton::clicked, this, [this]() { show_about(); });
  connect(save_settings_button_, &QPushButton::clicked, this, [this]() { save_connection_settings(); });
  connect(theme_combo_, &QComboBox::currentTextChanged, this, [this](const QString&) { apply_selected_theme(); });
  connect(history_filter_combo_, &QComboBox::currentTextChanged, this, [this](const QString&) { refresh_history_table(); });
  connect(history_view_, &QTableWidget::cellDoubleClicked, this, [this](int, int) { show_selected_history_detail(); });
  connect(history_view_, &QTableWidget::itemSelectionChanged, this, [this]() { update_selected_history_detail(); });
  connect(tabs_, &QTabWidget::currentChanged, this, [this](int index) {
    if (!header_title_label_) return;
    switch (index) {
      case 0: header_title_label_->setText("Wallet overview"); break;
      case 1: header_title_label_->setText("Send"); break;
      case 2: header_title_label_->setText("Receive"); break;
      case 3: header_title_label_->setText("Activity"); break;
      case 4: header_title_label_->setText("Advanced"); break;
      case 5: header_title_label_->setText("Settings"); break;
      default: header_title_label_->setText("Finalis Wallet"); break;
    }
  });

  const QString mono = mono_font_family();
  history_view_->setFont(QFont(mono));
  wallet_file_label_->setFont(QFont(mono));
  receive_address_home_label_->setFont(QFont(mono));
  receive_address_label_->setFont(QFont(mono));
  send_address_edit_->setFont(QFont(mono));
  lightserver_urls_edit_->setFont(QFont(mono));
  connection_summary_label_->setFont(QFont(mono));
  crosscheck_detail_view_->setFont(QFont(mono));
  adaptive_regime_view_->setFont(QFont(mono));
  activity_detail_view_->setFont(QFont(mono));
  overview_page_->activity_preview_table()->setFont(QFont(mono));
  install_copy_menu(receive_address_home_label_, this);
  install_copy_menu(receive_address_label_, this);
  install_table_copy_menu(history_view_, this);
  install_table_copy_menu(receive_confidential_requests_table_, this);
  install_table_copy_menu(receive_confidential_coins_table_, this);
  connect(quit_action, &QAction::triggered, this, [this]() { close(); });

  send_max_button_->setEnabled(false);
  send_review_button_->setEnabled(false);
  send_button_->setEnabled(false);
  const auto update_send_mode_ui = [this]() {
    const auto mode = wallet_send_mode_from_combo(send_mode_combo_);
    if (send_address_edit_) send_address_edit_->setPlaceholderText(wallet_send_mode_default_placeholder(mode, active_address_prefix()));
    if (send_address_label_) send_address_label_->setText(wallet_send_mode_recipient_label(mode));
    const bool timed = mode == WalletSendMode::TimeLocked || mode == WalletSendMode::TimedReveal;
    // Sealed data moves no coins: its body only publishes data, so the amount row is hidden.
    if (send_amount_edit_) send_amount_edit_->setVisible(mode != WalletSendMode::TimedReveal);
    if (send_amount_label_) send_amount_label_->setVisible(mode != WalletSendMode::TimedReveal);
    if (send_unlock_delay_spin_) send_unlock_delay_spin_->setVisible(timed);
    if (send_unlock_delay_label_) send_unlock_delay_label_->setVisible(timed);
    const bool locked = mode == WalletSendMode::HeightLocked;
    if (send_lock_height_edit_) send_lock_height_edit_->setVisible(locked);
    if (send_lock_height_label_) send_lock_height_label_->setVisible(locked);
    if (send_inheritance_check_) send_inheritance_check_->setVisible(locked);
  };
  const auto update_send_state = [this]() {
    const bool wallet_ready = wallet_.has_value();
    const bool reveal = wallet_send_mode_from_combo(send_mode_combo_) == WalletSendMode::TimedReveal;
    const bool ready = wallet_ready && !send_address_edit_->text().trimmed().isEmpty() &&
                       (reveal || !send_amount_edit_->text().trimmed().isEmpty());
    send_max_button_->setEnabled(wallet_ready);
    send_review_button_->setEnabled(ready);
    send_button_->setEnabled(ready);
  };
  connect(send_address_edit_, &QLineEdit::textChanged, this, [update_send_state](const QString&) { update_send_state(); });
  connect(send_amount_edit_, &QLineEdit::textChanged, this, [update_send_state](const QString&) { update_send_state(); });
  connect(send_address_edit_, &QLineEdit::textChanged, this, [this](const QString&) { reset_send_review_panel(); });
  connect(send_amount_edit_, &QLineEdit::textChanged, this, [this](const QString&) { reset_send_review_panel(); });
  connect(send_mode_combo_, qOverload<int>(&QComboBox::currentIndexChanged), this, [this, update_send_mode_ui](int) {
    update_send_mode_ui();
    reset_send_review_panel();
  });
  update_send_mode_ui();
  reset_send_review_panel();

  finalized_tip_poll_timer_ = new QTimer(this);
  finalized_tip_poll_timer_->setInterval(10'000);
  connect(finalized_tip_poll_timer_, &QTimer::timeout, this, [this]() { poll_finalized_tip_status(); });
  finalized_tip_poll_timer_->start();
}

void WalletWindow::load_settings() {
  QSettings settings(kSettingsOrg, kSettingsApp);
  QSettings legacy(kSettingsOrg, kLegacySettingsApp);
  auto load_value = [&](const QString& key, const QVariant& fallback) {
    if (settings.contains(key)) return settings.value(key, fallback);
    return legacy.value(key, fallback);
  };

  active_network_ = finalis::wallet::normalize_wallet_network(settings.value("network", "mainnet").toString().toStdString());
  load_network_settings();
  const QString theme_name = load_value("theme", "Light").toString();
  const int theme_idx = theme_combo_->findText(theme_name, Qt::MatchFixedString);
  if (theme_idx >= 0) theme_combo_->setCurrentIndex(theme_idx);
  apply_selected_theme();

  const QString history_filter = load_value("history_filter", "All").toString();
  const int history_idx = history_filter_combo_->findText(history_filter);
  if (history_idx >= 0) history_filter_combo_->setCurrentIndex(history_idx);
  restore_table_sort(history_view_, settings.contains("history_table_sort_column") ? settings : legacy, "history_table", 4);
}

QString WalletWindow::network_settings_key(const QString& key) const {
  return QString::fromStdString(finalis::wallet::wallet_settings_key(active_network_, key.toStdString()));
}

void WalletWindow::load_network_settings() {
  QSettings settings(kSettingsOrg, kSettingsApp);
  QSettings legacy(kSettingsOrg, kLegacySettingsApp);
  const bool mainnet = !finalis::wallet::wallet_network_is_testnet(active_network_);
  // Settings from before the network switch existed are mainnet's.
  auto load_value = [&](const QString& key, const QVariant& fallback) {
    const QString k = network_settings_key(key);
    if (settings.contains(k)) return settings.value(k, fallback);
    return mainnet ? legacy.value(k, fallback) : fallback;
  };

  QStringList endpoints;
  const QVariant endpoints_value = load_value("lightserver_endpoints", QVariant{});
  if (endpoints_value.isValid()) {
    endpoints = endpoints_value.toStringList();
  }
  if (endpoints.isEmpty()) {
    const QString single = normalize_lightserver_endpoint(load_value("lightserver_url", QString{}).toString());
    if (!single.isEmpty()) endpoints.push_back(single);
  }
  if (endpoints.isEmpty()) {
    for (const auto& endpoint : finalis::wallet::default_lightserver_endpoints(active_network_)) {
      endpoints.push_back(QString::fromStdString(endpoint));
    }
  }
  set_lightserver_endpoints(endpoints);
  discovered_lightserver_endpoints_ = settings.value(network_settings_key("discovered_lightservers")).toStringList();
  last_lightserver_discovery_secs_ = 0;
  pin_lightserver_endpoint_checkbox_->setChecked(load_value("lightserver_pin_first", false).toBool());
  last_successful_lightserver_endpoint_ =
      normalize_lightserver_endpoint(load_value("lightserver_last_good", QString{}).toString());
  const QString node_dir =
      QDir(default_finalis_root_path()).filePath(QString::fromStdString(finalis::wallet::default_node_db_dir_name(active_network_)));
  validator_db_path_edit_->setText(load_value("validator/db_path", node_dir).toString());
  validator_key_path_edit_->setText(
      load_value("validator/key_path", QDir(node_dir).filePath("keystore/validator.json")).toString());
  validator_rpc_url_edit_->setText(
      load_value("validator/rpc_url", QString::fromStdString(finalis::wallet::default_local_rpc_url(active_network_))).toString());
  reset_light_verifier();
  apply_network_chrome();
}

void WalletWindow::reset_light_verifier() {
  auto slot = std::make_shared<LightVerifierSlot>();
  std::string error;
  slot->verifier = LightVerifier::for_network(finalis::network_by_name(active_network_), &error);
  if (!slot->verifier.has_value()) {
    slot->unavailable = error;
  } else {
    auto& verifier = *slot->verifier;  // NOLINT(bugprone-unchecked-optional-access): checked above
    // Progress this wallet proved earlier; local and trusted, so no walk from genesis on every start.
    QSettings settings(kSettingsOrg, kSettingsApp);
    const QByteArray saved = QByteArray::fromBase64(settings.value(network_settings_key("light_verifier_state")).toByteArray());
    if (!saved.isEmpty()) (void)verifier.load(Bytes(saved.begin(), saved.end()));
  }
  light_verifier_slot_ = std::move(slot);
  balance_verified_ = false;
  balance_verified_height_ = 0;
  balance_verification_detail_.clear();
}

void WalletWindow::apply_network_chrome() {
  const bool testnet = finalis::wallet::wallet_network_is_testnet(active_network_);
  if (network_combo_) {
    const int idx = network_combo_->findData(QString::fromStdString(active_network_));
    if (idx >= 0 && idx != network_combo_->currentIndex()) {
      const QSignalBlocker block(network_combo_);
      network_combo_->setCurrentIndex(idx);
    }
  }
  if (testnet_banner_label_) testnet_banner_label_->setVisible(testnet);
  if (send_address_edit_ && send_mode_combo_) {
    send_address_edit_->setPlaceholderText(
        wallet_send_mode_default_placeholder(wallet_send_mode_from_combo(send_mode_combo_), active_address_prefix()));
  }
  setWindowTitle(testnet ? "Finalis Wallet (Testnet)" : "Finalis Wallet");
}

QString WalletWindow::active_address_prefix() const {
  return QString::fromStdString(finalis::keystore::hrp_for_network(active_network_)) + "1";
}

void WalletWindow::bind_wallet_to_active_network(LoadedWallet& wallet) const {
  // Signatures commit to the chain, so one key is safe on both networks; only the address prefix differs.
  if (auto address = finalis::wallet::address_for_network(wallet.pubkey_hex, active_network_)) {
    wallet.network_name = active_network_;
    wallet.address = *address;
  }
}

std::optional<QString> WalletWindow::recipient_address_error(const QString& address) const {
  const std::string text = address.trimmed().toStdString();
  if (!finalis::address::decode(text).has_value()) return QString("Recipient address is invalid.");
  if (!finalis::wallet::address_matches_network(text, active_network_)) {
    return QString("Recipient address belongs to another network. On %1, addresses start with %2.")
        .arg(QString::fromStdString(finalis::wallet::wallet_network_display_name(active_network_)),
             QString::fromStdString(finalis::keystore::hrp_for_network(active_network_)) + "1");
  }
  return std::nullopt;
}

void WalletWindow::switch_network(const std::string& network) {
  const std::string target = finalis::wallet::normalize_wallet_network(network);
  if (target == active_network_) return;
  save_settings();  // the current network's endpoints and paths
  active_network_ = target;
  {
    QSettings settings(kSettingsOrg, kSettingsApp);
    settings.setValue("network", QString::fromStdString(active_network_));
  }
  // Results still in flight belong to the old network.
  ++refresh_generation_;
  ++tip_poll_generation_;
  ++pending_tx_status_generation_;
  ++validator_refresh_generation_;
  refresh_in_flight_ = false;
  tip_height_ = 0;
  last_refresh_endpoint_.clear();
  load_network_settings();
  if (send_address_edit_) send_address_edit_->clear();
  reset_send_review_panel();
  if (wallet_) {
    bind_wallet_to_active_network(*wallet_);
    (void)open_wallet_store();
    load_wallet_local_state();
  }
  update_wallet_views();
  update_connection_views();
  render_history_view();
  if (wallet_) {
    append_local_event(QString("Switched to %1").arg(QString::fromStdString(finalis::wallet::wallet_network_display_name(active_network_))));
    refresh_chain_state(false);
  }
  statusBar()->showMessage(
      QString("Network: %1").arg(QString::fromStdString(finalis::wallet::wallet_network_display_name(active_network_))), 3000);
}

void WalletWindow::save_settings() const {
  QSettings settings(kSettingsOrg, kSettingsApp);
  settings.setValue("network", QString::fromStdString(active_network_));
  const auto key = [this](const QString& k) { return network_settings_key(k); };
  const QStringList endpoints = configured_lightserver_endpoints();
  settings.setValue(key("lightserver_endpoints"), endpoints);
  settings.setValue(key("lightserver_url"), endpoints.isEmpty() ? QString{} : endpoints.front());
  settings.setValue(key("lightserver_pin_first"), pin_lightserver_endpoint_checkbox_ &&
                                                      pin_lightserver_endpoint_checkbox_->isChecked());
  settings.setValue(key("lightserver_last_good"), last_successful_lightserver_endpoint_);
  settings.setValue(key("validator/db_path"), validator_db_path_edit_ ? validator_db_path_edit_->text().trimmed() : QString{});
  settings.setValue(key("validator/key_path"), validator_key_path_edit_ ? validator_key_path_edit_->text().trimmed() : QString{});
  settings.setValue(key("validator/rpc_url"), validator_rpc_url_edit_ ? validator_rpc_url_edit_->text().trimmed() : QString{});
  settings.setValue("theme", theme_combo_->currentText());
  settings.setValue("history_filter", history_filter_combo_->currentText());
  settings.setValue("history_table_sort_column", history_view_->horizontalHeader()->sortIndicatorSection());
  settings.setValue("history_table_sort_order", static_cast<int>(history_view_->horizontalHeader()->sortIndicatorOrder()));
}

QUrl WalletWindow::explorer_home_url() const {
  QSettings settings(kSettingsOrg, kSettingsApp);
  QSettings legacy(kSettingsOrg, kLegacySettingsApp);
  QString explorer = settings.value(network_settings_key("explorer_url")).toString().trimmed();
  if (explorer.isEmpty() && !finalis::wallet::wallet_network_is_testnet(active_network_)) {
    explorer = legacy.value("explorer_url").toString().trimmed();
  }
  if (explorer.isEmpty()) explorer = "http://127.0.0.1:18080";
  QUrl url = QUrl::fromUserInput(explorer);
  if (url.isValid() && url.path().isEmpty()) url.setPath("/");
  return url;
}

void WalletWindow::open_explorer_home() {
  const QUrl url = explorer_home_url();
  if (!url.isValid() || url.scheme().isEmpty()) {
    QMessageBox::warning(this, "Open Explorer", "Explorer URL is invalid.");
    return;
  }
  if (!QDesktopServices::openUrl(url)) {
    QMessageBox::warning(this, "Open Explorer",
                         QString("Could not open explorer URL in the default browser.\n\n%1").arg(url.toString()));
    return;
  }
  statusBar()->showMessage(QString("Opened explorer: %1").arg(url.toString()), 3000);
}

void WalletWindow::poll_finalized_tip_status() {
  const QStringList endpoints = ordered_lightserver_endpoints();
  if (endpoints.isEmpty()) return;

  if (tip_poll_in_flight_) return;
  tip_poll_in_flight_ = true;

  struct TipPollResult {
    bool success{false};
    QString endpoint;
    bool fallback_used{false};
    std::optional<lightserver::RpcStatusView> status;
    std::vector<std::pair<QString, QString>> failures;
  };

  const QString wallet_network_name = wallet_ ? QString::fromStdString(wallet_->network_name) : QString{};
  const std::uint64_t generation = ++tip_poll_generation_;
  QPointer<WalletWindow> self(this);
  background_threads_.spawn([self, threads = &background_threads_, generation, endpoints, wallet_network_name]() mutable {
    TipPollResult result;
    for (int i = 0; i < endpoints.size(); ++i) {
      if (threads->shutting_down()) return;
      const QString endpoint = endpoints[i];
      std::string err;
      auto status = lightserver::rpc_get_status(endpoint.toStdString(), &err);
      if (!status) {
        result.failures.push_back({endpoint, QString::fromStdString(err)});
        continue;
      }
      if (!wallet_network_name.isEmpty()) {
        if (auto mismatch = endpoint_chain_mismatch_reason(*status, wallet_network_name)) {
          result.failures.push_back({endpoint, *mismatch});
          continue;
        }
      }
      result.success = true;
      result.endpoint = endpoint;
      result.fallback_used = i > 0;
      result.status = std::move(status);
      break;
    }

    QMetaObject::invokeMethod(
        self,
        [self, generation, result = std::move(result)]() mutable {
          if (!self) return;
          if (generation != self->tip_poll_generation_) return;

          self->tip_poll_in_flight_ = false;
          for (const auto& failure : result.failures) {
            self->record_lightserver_failure(failure.first, failure.second);
          }
          if (!result.success || !result.status.has_value()) {
            self->update_connection_views();
            return;
          }

          self->record_lightserver_success(result.endpoint, result.fallback_used);

          const QString transition_hash = QString::fromStdString(result.status->transition_hash);
          const std::uint64_t tip_height = result.status->tip_height;
          const bool tip_changed =
              tip_height != self->last_polled_tip_height_ || transition_hash != self->last_polled_transition_hash_;

          self->current_chain_name_ = QString::fromStdString(result.status->chain.network_name);
          self->current_transition_hash_ = transition_hash;
          self->current_network_id_ = QString::fromStdString(result.status->chain.network_id_hex);
          self->current_genesis_hash_ = QString::fromStdString(result.status->chain.genesis_hash_hex);
          self->current_binary_version_ = QString::fromStdString(result.status->binary_version);
          self->current_wallet_api_version_ = QString::fromStdString(result.status->wallet_api_version);
          self->current_lightserver_status_ = *result.status;
          self->current_peer_height_disagreement_ = result.status->peer_height_disagreement;
          self->current_bootstrap_sync_incomplete_ = result.status->bootstrap_sync_incomplete;
          self->current_finalized_lag_ =
              result.status->finalized_lag ? std::optional<qulonglong>(*result.status->finalized_lag) : std::nullopt;
          self->tip_height_ = tip_height;
          self->last_refresh_text_ = QDateTime::currentDateTime().toString("yyyy-MM-dd hh:mm:ss");
          self->last_polled_tip_height_ = tip_height;
          self->last_polled_transition_hash_ = transition_hash;
          if (self->wallet_ && self->wallet_->network_name == result.status->chain.network_name && tip_changed) {
            self->refresh_chain_state(false);
          } else {
            self->update_wallet_views();
            self->update_connection_views();
          }
        },
        Qt::QueuedConnection);
  });
}

void WalletWindow::apply_selected_theme() {
  const ThemeMode mode = theme_mode_from_string(theme_combo_ ? theme_combo_->currentText() : "Light");
  if (qApp) {
    qApp->setPalette(make_wallet_palette(mode));
    qApp->setStyleSheet(wallet_stylesheet(mode));
  }
  const QString symbol_path =
      mode == ThemeMode::Dark ? ":/branding/finalis-symbol-dark.svg" : ":/branding/finalis-symbol.svg";
  if (header_logo_label_) {
    const QPixmap pixmap = QIcon(symbol_path).pixmap(QSize(42, 42));
    if (!pixmap.isNull()) header_logo_label_->setPixmap(pixmap);
  }
  if (branding_symbol_label_) {
    const QPixmap pixmap = QIcon(symbol_path).pixmap(QSize(52, 52));
    if (!pixmap.isNull()) branding_symbol_label_->setPixmap(pixmap);
  }
  render_history_view();
}

QStringList WalletWindow::configured_lightserver_endpoints() const {
  if (!lightserver_urls_edit_) return {};
  return parse_lightserver_endpoint_lines(lightserver_urls_edit_->toPlainText());
}

QStringList WalletWindow::ordered_lightserver_endpoints() const {
  QStringList endpoints = configured_lightserver_endpoints();
  if (endpoints.isEmpty()) return endpoints;
  for (const auto& discovered : discovered_lightserver_endpoints_) {
    if (!endpoints.contains(discovered)) endpoints.push_back(discovered);
  }
  const bool pin_first = pin_lightserver_endpoint_checkbox_ && pin_lightserver_endpoint_checkbox_->isChecked();
  if (pin_first || last_successful_lightserver_endpoint_.isEmpty()) return endpoints;
  const int idx = endpoints.indexOf(last_successful_lightserver_endpoint_);
  if (idx <= 0) return endpoints;
  endpoints.move(idx, 0);
  return endpoints;
}

void WalletWindow::set_lightserver_endpoints(const QStringList& endpoints) {
  if (!lightserver_urls_edit_) return;
  lightserver_urls_edit_->setPlainText(endpoints.join("\n"));
}

void WalletWindow::record_lightserver_success(const QString& endpoint, bool fallback_used) {
  const QString normalized = normalize_lightserver_endpoint(endpoint);
  if (normalized.isEmpty()) return;
  last_successful_lightserver_endpoint_ = normalized;
  last_refresh_used_fallback_ = fallback_used;
  last_failed_lightserver_endpoint_.clear();
  last_lightserver_error_.clear();
  auto& runtime = endpoint_runtime_state_[normalized];
  runtime.last_success = QDateTime::currentDateTime().toString("yyyy-MM-dd hh:mm:ss");
  runtime.last_error.clear();
}

void WalletWindow::record_lightserver_failure(const QString& endpoint, const QString& error) {
  const QString normalized = normalize_lightserver_endpoint(endpoint);
  if (normalized.isEmpty()) return;
  last_failed_lightserver_endpoint_ = normalized;
  last_lightserver_error_ = error.trimmed();
  auto& runtime = endpoint_runtime_state_[normalized];
  runtime.last_failure = QDateTime::currentDateTime().toString("yyyy-MM-dd hh:mm:ss");
  runtime.last_error = last_lightserver_error_;
}

void WalletWindow::clear_lightserver_runtime_status() {
  last_refresh_used_fallback_ = false;
  last_failed_lightserver_endpoint_.clear();
  last_lightserver_error_.clear();
}

void WalletWindow::update_crosscheck_summary(const std::vector<EndpointObservation>& observations) {
  if (observations.empty()) {
    crosscheck_summary_ = "Cross-check: unavailable";
    crosscheck_detail_text_ = "No endpoint cross-check yet.";
  } else {
    std::map<QString, int> counts;
    bool chain_mismatch = false;
    int successes = 0;
    for (const auto& obs : observations) {
      if (!obs.error.isEmpty()) continue;
      ++successes;
      if (!obs.chain_id_ok) chain_mismatch = true;
      const QString key = QString("%1|%2|%3|%4|%5")
                              .arg(obs.network_name, obs.network_id, obs.genesis_hash,
                                   QString::number(obs.tip_height), obs.transition_hash);
      counts[key] += 1;
    }

    if (successes <= 1) {
      crosscheck_summary_ = "Cross-check: unavailable";
    } else if (chain_mismatch) {
      crosscheck_summary_ = "Cross-check: chain mismatch";
    } else if (counts.size() == 1) {
      crosscheck_summary_ = "Cross-check: consistent";
    } else {
      int max_count = 0;
      for (const auto& [_, count] : counts) max_count = std::max(max_count, count);
      if (counts.size() == 2 && max_count == successes - 1) {
        crosscheck_summary_ = "Cross-check: one endpoint differs";
      } else {
        crosscheck_summary_ = "Cross-check: endpoint disagreement";
      }
    }

    QStringList lines;
    for (const auto& obs : observations) {
      if (!obs.error.isEmpty()) {
        lines.push_back(QString("%1\n  error: %2")
                            .arg(display_lightserver_endpoint(obs.endpoint), obs.error));
        continue;
      }
      QString suffix;
      if (!obs.chain_id_ok) suffix += "\n  chain_id_ok: no";
      if (obs.bootstrap_sync_incomplete) suffix += "\n  bootstrap_sync_incomplete: yes";
      if (obs.peer_height_disagreement) suffix += "\n  peer_height_disagreement: yes";
      if (!obs.binary_version.isEmpty()) suffix += QString("\n  binary: %1").arg(obs.binary_version);
      if (!obs.wallet_api_version.isEmpty()) suffix += QString("\n  wallet_api: %1").arg(obs.wallet_api_version);
      lines.push_back(QString("%1\n  network: %2\n  network_id: %3\n  genesis: %4\n  height: %5\n  transition: %6%7")
                          .arg(display_lightserver_endpoint(obs.endpoint),
                               obs.network_name,
                               elide_middle(obs.network_id, 8),
                               elide_middle(obs.genesis_hash, 10),
                               QString::number(obs.tip_height),
                               elide_middle(obs.transition_hash, 12),
                               suffix));
    }
    crosscheck_detail_text_ = lines.join("\n\n");
  }

  if (header_crosscheck_label_) header_crosscheck_label_->setText(crosscheck_summary_);
  if (crosscheck_detail_view_) crosscheck_detail_view_->setPlainText(crosscheck_detail_text_);
}

std::vector<lightserver::BroadcastResult> WalletWindow::broadcast_to_endpoints(const Bytes& tx_bytes, std::string* err,
                                                                               QString* used_endpoint) {
  std::vector<lightserver::BroadcastResult> answers;
  QStringList endpoints = ordered_lightserver_endpoints();
  if (endpoints.isEmpty()) {
    if (err) *err = "configure at least one lightserver endpoint first";
    return answers;
  }
  if (!last_refresh_endpoint_.isEmpty()) {
    const int idx = endpoints.indexOf(last_refresh_endpoint_);
    if (idx > 0) endpoints.move(idx, 0);
  }
  clear_lightserver_runtime_status();
  for (int i = 0; i < endpoints.size(); ++i) {
    const QString endpoint = endpoints[i];
    std::string call_err;
    answers.push_back(lightserver::rpc_broadcast_tx(endpoint.toStdString(), tx_bytes, &call_err));
    if (answers.back().outcome == lightserver::BroadcastOutcome::Ambiguous) {
      record_lightserver_failure(endpoint, QString::fromStdString(call_err));
      continue;
    }
    if (used_endpoint) *used_endpoint = endpoint;
    record_lightserver_success(endpoint, i > 0);
    if (err) err->clear();
    return answers;
  }
  if (err) *err = last_lightserver_error_.toStdString();
  return answers;
}

bool WalletWindow::reload_pending_sends(std::string* err) {
  pending_sends_error_.clear();
  if (!wallet_) {
    pending_sends_error_ = "no wallet is open";
  } else if (auto file = PendingSendsFile::open(pending_sends_path(wallet_->file_path), &pending_sends_error_)) {
    pending_sends_ = std::move(file->sends);
  }
  if (err) *err = pending_sends_error_;
  return pending_sends_error_.empty();
}

PendingSend WalletWindow::make_pending_send(const Bytes& raw, const std::vector<OutPoint>& inputs) const {
  PendingSend send;
  send.raw = raw;
  if (const auto tx = parse_any_tx(raw); tx.has_value()) {
    send.txid = txid_any(*tx);
  } else if (const auto timed = TxTimed::parse(raw); timed.has_value()) {
    send.txid = timed->txid();
    send.unlock_height = timed->unlock_height;
  }
  // Coins can come from a server ahead of the one the tip was read from.
  send.min_proof_height = std::max(tip_height_, balance_verified_height_);
  for (const auto& utxo : utxos_) send.min_proof_height = std::max(send.min_proof_height, utxo.height);
  for (const auto& op : inputs) send.inputs.push_back(PendingCoin{op, {}});
  send.created_unix_ms = static_cast<std::uint64_t>(QDateTime::currentMSecsSinceEpoch());
  return send;
}

SendReport WalletWindow::record_and_broadcast(PendingSend send, const std::optional<Hash32>& replaces,
                                              QString* used_endpoint) {
  SendReport report;
  if (!wallet_) {
    report.error = "no wallet is open";
    return report;
  }
  std::map<OutPoint, Bytes> leaves;
  for (const auto& utxo : utxos_) {
    if (const auto txid = decode_hex32_string(utxo.txid_hex)) {
      leaves[OutPoint{*txid, utxo.vout}] = transparent_utxo_leaf(utxo.value, utxo.script_pubkey);
    }
  }
  for (auto* coins : {&send.inputs, &send.body_inputs}) {
    for (auto& c : *coins) {
      if (const auto it = leaves.find(c.outpoint); c.leaf.empty() && it != leaves.end()) c.leaf = it->second;
    }
  }
  auto file = PendingSendsFile::open(pending_sends_path(wallet_->file_path), &report.error);
  if (file == nullptr) {
    pending_sends_error_ = report.error;
    return report;
  }
  report = wallet::record_and_send(file.get(), std::move(send), replaces, [&](const Bytes& raw) {
    std::string err;
    return broadcast_to_endpoints(raw, &err, used_endpoint);
  });
  pending_sends_ = file->sends;
  pending_sends_error_.clear();
  return report;
}

bool WalletWindow::confirm_not_a_repeat(const std::string& recipient, std::uint64_t amount) {
  const auto* same = pending_sends_.same_payment(recipient, amount);
  if (same == nullptr) return true;
  return QMessageBox::warning(
             this, "Possible Second Payment",
             QString("A payment of %1 to %2 is unfinished and can still go through:\n%3\n\n"
                     "Sending again makes a SECOND payment. To retry the first one, choose No and use "
                     "Unfinished Sends.\n\nPay a second time?")
                 .arg(format_coin_amount(amount))
                 .arg(elide_middle(QString::fromStdString(recipient)))
                 .arg(QString::fromStdString(hex_encode32(same->txid))),
             QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes;
}

void WalletWindow::apply_pending_evidence(const CoinEvidenceMap& evidence) {
  if (!wallet_ || evidence.empty()) return;
  std::string err;
  auto file = PendingSendsFile::open(pending_sends_path(wallet_->file_path), &err);
  if (file == nullptr) return;  // in use or damaged: keep everything, and try again at the next refresh
  const auto finished = file->sends.apply(evidence);
  if (!file->save(&err)) return;
  pending_sends_ = file->sends;
  pending_sends_error_.clear();
  std::map<std::string, std::string> body_of;
  if (WalletStore::State state; store_.load(&state)) {
    for (const auto& record : state.timed_sends) body_of[record.timed_txid_hex] = record.body_txid_hex;
  }
  for (const auto& txid : finished) {
    std::vector<std::string> done{hex_encode32(txid)};
    if (const auto it = body_of.find(done.front()); it != body_of.end()) done.push_back(it->second);
    for (const auto& txid_hex : done) {
      pending_wallet_spends_.erase(txid_hex);
      (void)store_.remove_pending_spend(txid_hex);
      // Still listed as sent: no server has shown it final yet. It may be, or another transaction took a
      // coin, or a lock expired, so this must never read as "not paid".
      if (std::erase(local_sent_txids_, txid_hex) == 0) continue;
      (void)store_.remove_sent_txid(txid_hex);
      const QString line =
          QString("[info] pending send released %1").arg(elide_middle(QString::fromStdString(txid_hex), 12));
      local_history_lines_.push_back(line);
      (void)store_.append_local_event(line.toStdString());
    }
  }
}

void WalletWindow::update_wallet_views() {
  if (!wallet_) {
    wallet_status_label_->setText("No wallet open");
    wallet_file_label_->setText("-");
    wallet_file_label_->setToolTip({});
    network_label_->setText(QString::fromStdString(active_network_));
    receive_address_home_label_->setText("-");
    receive_address_home_label_->setToolTip({});
    receive_address_label_->setText("-");
    receive_address_label_->setToolTip({});
    if (overview_confidential_receive_label_) overview_confidential_receive_label_->setText("not configured");
    if (receive_confidential_address_label_) receive_confidential_address_label_->setText("not configured");
    if (receive_confidential_request_label_) receive_confidential_request_label_->setText("not generated");
    if (receive_copy_status_label_) receive_copy_status_label_->setText("Open or create a wallet to get a receive address.");
    balance_label_->setText(QString("0 %1").arg(kDisplayTicker));
    pending_balance_label_->setText(QString("Pending outgoing: 0 %1").arg(kDisplayTicker));
    if (confidential_balance_label_) confidential_balance_label_->setText("Confidential balance: unavailable");
    if (receive_confidential_note_label_) {
      receive_confidential_note_label_->setText(
          "Confidential receive requires a configured stealth account and encrypted local recovery material.");
    }
    current_chain_name_.clear();
    current_transition_hash_.clear();
    current_network_id_.clear();
    current_genesis_hash_.clear();
    current_binary_version_.clear();
    current_wallet_api_version_.clear();
    current_lightserver_status_.reset();
    current_finalized_lag_.reset();
    current_peer_height_disagreement_ = false;
    current_bootstrap_sync_incomplete_ = false;
    tip_status_label_->setText("not refreshed");
    if (overview_connection_status_label_) overview_connection_status_label_->setText("No healthy endpoint");
    if (header_network_label_) header_network_label_->setText(QString("Network: %1").arg(QString::fromStdString(active_network_)));
    if (header_tip_label_) header_tip_label_->setText("Finalized tip: unavailable");
    if (header_connection_label_) header_connection_label_->setText("Lightserver: unavailable");
    update_crosscheck_summary({});
    render_confidential_receive_views();
    refresh_overview_activity_preview();
    update_validator_onboarding_view();
    return;
  }
  const QString refresh_suffix = refresh_in_flight_ ? " · Refreshing..." : QString{};
  wallet_status_label_->setText("Wallet open" + refresh_suffix);
  wallet_file_label_->setText(QString::fromStdString(wallet_->file_path));
  wallet_file_label_->setToolTip(QString::fromStdString(wallet_->file_path));
  network_label_->setText(QString::fromStdString(wallet_->network_name));
  receive_address_home_label_->setText(QString::fromStdString(wallet_->address));
  receive_address_home_label_->setToolTip(QString::fromStdString(wallet_->address));
  receive_address_label_->setText(QString::fromStdString(wallet_->address));
  receive_address_label_->setToolTip(QString::fromStdString(wallet_->address));
  if (overview_confidential_receive_label_) overview_confidential_receive_label_->setText(confidential_receive_address_);
  if (receive_confidential_address_label_) receive_confidential_address_label_->setText(confidential_receive_address_);
  if (receive_confidential_request_label_ && receive_confidential_request_label_->text().trimmed().isEmpty()) {
    receive_confidential_request_label_->setText("not generated");
  }
  if (receive_copy_status_label_) receive_copy_status_label_->setText("Address ready to share.");
  std::uint64_t total = 0;
  std::uint64_t pending_outgoing = 0;
  const auto reserved = pending_wallet_reserved_outpoints();
  for (const auto& utxo : utxos_) total += utxo.value;
  std::uint64_t height_locked = 0;
  std::optional<std::uint64_t> next_unlock;
  std::array<std::uint8_t, 20> own_pkh{};
  bool own_pkh_known = false;
  if (wallet_) {
    if (const auto own = finalis::address::decode(wallet_->address); own.has_value()) {
      std::copy(own->pubkey_hash.begin(), own->pubkey_hash.end(), own_pkh.begin());
      own_pkh_known = true;
    }
  }
  for (const auto& utxo : utxos_) {
    auto txid = decode_hex32_string(utxo.txid_hex);
    if (!txid) continue;
    if (reserved.find(OutPoint{*txid, utxo.vout}) != reserved.end()) pending_outgoing += utxo.value;
    if (own_pkh_known && !finalis::script_spendable_by(utxo.script_pubkey, own_pkh, tip_height_ + 1)) {
      height_locked += utxo.value;
      if (const auto lock = finalis::parse_height_lock_script(utxo.script_pubkey); lock.has_value()) {
        next_unlock = std::min(next_unlock.value_or(lock->unlock_height), lock->unlock_height);
      }
    }
  }
  balance_label_->setText(format_coin_amount(total));
  balance_label_->setToolTip(
      balance_verified_
          ? QString("Every coin was proven against validator signatures at finalized height %1.").arg(balance_verified_height_)
          : QString("Not verified: %1. This is what the server reports; do not rely on it for incoming payments.")
                .arg(balance_verification_detail_.isEmpty() ? QString("not refreshed yet") : balance_verification_detail_));
  QString pending_text = QString("Pending outgoing: %1").arg(format_coin_amount(pending_outgoing));
  if (height_locked > 0) {
    pending_text += QString(" · Height-locked: %1").arg(format_coin_amount(height_locked));
    if (next_unlock) pending_text += QString(" (next spendable from block %1)").arg(next_unlock.value_or(0));
  }
  pending_balance_label_->setText(pending_text);
  if (confidential_balance_label_) {
    if (confidential_storage_locked_) {
      confidential_balance_label_->setText("Confidential balance: locked (wallet passphrase required)");
    } else {
      confidential_balance_label_->setText(
          QString("Confidential balance: %1 across %2 coin(s)%3")
              .arg(format_coin_amount(confidential_balance_units_))
              .arg(static_cast<qulonglong>(confidential_coin_count_))
              .arg(confidential_unverified_units_ == 0
                       ? QString()
                       : QString(" · %1 not yet verified").arg(format_coin_amount(confidential_unverified_units_))));
    }
  }
  if (receive_confidential_note_label_) {
    if (confidential_storage_locked_) {
      receive_confidential_note_label_->setText(
          "Confidential recovery material is encrypted. Reopen the wallet with its passphrase to unlock confidential receive state.");
    } else if (confidential_receive_address_ == "not configured") {
      receive_confidential_note_label_->setText(
          "No stealth account is configured locally yet. This wallet will not advertise a confidential address until encrypted recovery state exists.");
    } else {
      receive_confidential_note_label_->setText(
          "Confidential receive is configured locally. The displayed stealth address depends on encrypted wallet recovery material.");
    }
  }
  tip_status_label_->setText(tip_height_ == 0 ? (refresh_in_flight_ ? "not refreshed · refreshing..." : "not refreshed")
                                              : QString("height %1 · %2%3")
                                                    .arg(tip_height_)
                                                    .arg(balance_verified_ ? "verified" : "NOT VERIFIED")
                                                    .arg(refresh_in_flight_ ? " · refreshing..." : ""));
  tip_status_label_->setToolTip(balance_label_->toolTip());
  if (header_network_label_) {
    header_network_label_->setText(QString("Network: %1").arg(QString::fromStdString(wallet_->network_name)));
  }
  if (header_tip_label_) {
    header_tip_label_->setText(tip_height_ == 0 ? "Finalized tip: unavailable"
                                                 : QString("Finalized tip: %1").arg(tip_height_));
  }
  if (send_review_button_ && send_button_ && send_max_button_) {
    const bool reveal = wallet_send_mode_from_combo(send_mode_combo_) == WalletSendMode::TimedReveal;
    const bool ready = !send_address_edit_->text().trimmed().isEmpty() &&
                       (reveal || !send_amount_edit_->text().trimmed().isEmpty());
    send_max_button_->setEnabled(true);
    send_review_button_->setEnabled(ready);
    send_button_->setEnabled(ready);
  }
  render_confidential_receive_views();
  refresh_overview_activity_preview();
  update_validator_onboarding_view();
}

void WalletWindow::update_connection_views() {
  const QStringList configured = configured_lightserver_endpoints();
  const QString chain = current_chain_name_.isEmpty() ? "not refreshed" : current_chain_name_;
  const QString transition_hash =
      current_transition_hash_.isEmpty() ? "-" : elide_middle(current_transition_hash_, 10);
  const QString refreshed = last_refresh_text_.isEmpty() ? "never" : last_refresh_text_;
  QString lightserver_summary = "No healthy endpoint";
  if (!last_successful_lightserver_endpoint_.isEmpty()) {
    lightserver_summary = QString("%1: %2")
                              .arg(last_refresh_used_fallback_ ? "Fallback" : "Connected")
                              .arg(display_lightserver_endpoint(last_successful_lightserver_endpoint_));
  } else if (!configured.isEmpty()) {
    lightserver_summary = QString("Configured endpoints: %1").arg(configured.size());
  }
  QString failure_summary;
  if (!last_failed_lightserver_endpoint_.isEmpty()) {
    failure_summary = QString("\nLast endpoint failure: %1\nLast error: %2")
                          .arg(display_lightserver_endpoint(last_failed_lightserver_endpoint_))
                          .arg(last_lightserver_error_.isEmpty() ? "unavailable" : last_lightserver_error_);
  }
  QString summary =
      QString("RPC endpoints: %1\nChain: %2\nTransition hash: %3\nLast refresh: %4")
          .arg(lightserver_summary)
          .arg(chain)
          .arg(transition_hash)
          .arg(refreshed);
  if (!current_network_id_.isEmpty()) summary += QString("\nNetwork ID: %1").arg(elide_middle(current_network_id_, 8));
  if (!current_genesis_hash_.isEmpty()) summary += QString("\nGenesis: %1").arg(elide_middle(current_genesis_hash_, 10));
  if (!current_binary_version_.isEmpty()) summary += QString("\nLightserver build: %1").arg(current_binary_version_);
  if (!current_wallet_api_version_.isEmpty()) summary += QString("\nWallet API: %1").arg(current_wallet_api_version_);
  if (current_bootstrap_sync_incomplete_) summary += "\nSync: bootstrap catch-up incomplete";
  else if (current_peer_height_disagreement_) summary += "\nSync: peer disagreement detected";
  else if (current_finalized_lag_.has_value()) summary += QString("\nFinalized lag: %1").arg(*current_finalized_lag_);
  if (refresh_in_flight_) summary += "\nRefresh: in progress";
  if (!failure_summary.isEmpty()) summary += failure_summary;
  connection_summary_label_->setText(summary);
  if (overview_connection_status_label_) {
    overview_connection_status_label_->setText(refresh_in_flight_ ? lightserver_summary + " · Refreshing..." : lightserver_summary);
  }
  if (header_connection_label_) {
    if (!last_successful_lightserver_endpoint_.isEmpty()) {
      header_connection_label_->setText(
          QString("%1: %2")
              .arg(last_refresh_used_fallback_ ? "Fallback" : "Connected")
              .arg(display_lightserver_endpoint(last_successful_lightserver_endpoint_)) +
          (refresh_in_flight_ ? " · Refreshing..." : ""));
    } else {
      header_connection_label_->setText(refresh_in_flight_ ? "No healthy endpoint · Refreshing..." : "No healthy endpoint");
    }
  }
  update_adaptive_regime_view();
}

void WalletWindow::update_adaptive_regime_view() {
  if (!adaptive_regime_view_) return;
  if (!current_lightserver_status_.has_value()) {
    adaptive_regime_view_->setPlainText("Adaptive checkpoint diagnostics unavailable.");
    return;
  }

  const auto& status = *current_lightserver_status_;
  QStringList lines;
  lines << "Adaptive regime diagnostics";
  lines << QString("Checkpoint mode: %1").arg(QString::fromStdString(status.checkpoint_derivation_mode.value_or("unknown")));
  lines << QString("Checkpoint fallback reason: %1").arg(QString::fromStdString(status.checkpoint_fallback_reason.value_or("unknown")));
  lines << QString("Sticky fallback: %1").arg(yes_no_text(status.fallback_sticky.value_or(false)));
  lines << "";
  lines << QString("Qualified operator depth: %1")
               .arg(status.qualified_depth ? QString::number(*status.qualified_depth) : QString("unknown"));
  lines << QString("Adaptive committee target: %1")
               .arg(status.adaptive_target_committee_size ? QString::number(*status.adaptive_target_committee_size)
                                                          : QString("unknown"));
  lines << QString("Adaptive eligible threshold: %1")
               .arg(status.adaptive_min_eligible ? QString::number(*status.adaptive_min_eligible) : QString("unknown"));
  lines << QString("Adaptive bond floor: %1")
               .arg(status.adaptive_min_bond ? format_coin_amount(*status.adaptive_min_bond) : QString("unknown"));
  lines << QString("Eligibility slack: %1").arg(status.adaptive_slack ? QString::number(*status.adaptive_slack) : QString("unknown"));
  lines << QString("Target expand streak: %1")
               .arg(status.target_expand_streak ? QString::number(*status.target_expand_streak) : QString("unknown"));
  lines << QString("Target contract streak: %1")
               .arg(status.target_contract_streak ? QString::number(*status.target_contract_streak) : QString("unknown"));
  lines << "";

  const QString window =
      status.fallback_rate_window_epochs ? QString::number(*status.fallback_rate_window_epochs) : QString("unknown");
  lines << QString("Fallback rate: %1 over %2 epochs")
               .arg(status.fallback_rate_bps ? format_bps_percentage(*status.fallback_rate_bps) : QString("unknown"))
               .arg(window);
  lines << QString("Sticky fallback rate: %1")
               .arg(status.sticky_fallback_rate_bps ? format_bps_percentage(*status.sticky_fallback_rate_bps)
                                                    : QString("unknown"));

  QStringList flags;
  if (status.near_threshold_operation.value_or(false)) flags << "near-threshold-operation";
  if (status.prolonged_expand_buildup.value_or(false)) flags << "prolonged-expand-buildup";
  if (status.prolonged_contract_buildup.value_or(false)) flags << "prolonged-contract-buildup";
  if (status.repeated_sticky_fallback.value_or(false)) flags << "repeated-sticky-fallback";
  if (status.depth_collapse_after_bond_increase.value_or(false)) flags << "depth-collapse-after-bond-increase";
  lines << "";
  lines << "Adaptive alert flags:";
  if (flags.isEmpty()) {
    lines << "- none";
  } else {
    for (const auto& flag : flags) lines << QString("- %1").arg(flag);
  }

  adaptive_regime_view_->setPlainText(lines.join('\n'));
}

void WalletWindow::update_validator_onboarding_view() {
  const std::uint64_t now_ms = static_cast<std::uint64_t>(QDateTime::currentMSecsSinceEpoch());
  if (last_validator_auto_refresh_ms_ != 0 &&
      now_ms < last_validator_auto_refresh_ms_ + 15'000) {
    return;
  }
  last_validator_auto_refresh_ms_ = now_ms;
  refresh_validator_readiness_panel(false);
}

void WalletWindow::persist_validator_onboarding_ui_state(
    const std::optional<finalis::onboarding::ValidatorOnboardingRecord>& record, const QString& last_error) const {
  QSettings settings(kSettingsOrg, kSettingsApp);
  settings.setValue("validator/db_path", validator_db_path_edit_ ? validator_db_path_edit_->text().trimmed() : QString{});
  settings.setValue("validator/key_path", validator_key_path_edit_ ? validator_key_path_edit_->text().trimmed() : QString{});
  settings.setValue("validator/rpc_url", validator_rpc_url_edit_ ? validator_rpc_url_edit_->text().trimmed() : QString{});
  settings.setValue("validator/last_error", last_error);
  settings.setValue("validator/detached_local", false);
  if (!record.has_value()) return;
  settings.setValue("validator/last_txid", QString::fromStdString(record->txid_hex));
  settings.setValue("validator/status",
                    QString::fromStdString(finalis::onboarding::validator_onboarding_state_name(record->state)));
  settings.setValue("validator/last_checked_height", static_cast<qulonglong>(record->finalized_height));
}

void WalletWindow::refresh_validator_readiness_panel(bool interactive) {
  if (!validator_readiness_label_ || !validator_funding_label_ || !validator_state_label_ || !validator_action_button_) return;

  if (interactive) {
    last_validator_auto_refresh_ms_ = static_cast<std::uint64_t>(QDateTime::currentMSecsSinceEpoch());
  }

  if (wallet_ && validator_db_path_edit_ && validator_db_path_edit_->text().trimmed().isEmpty()) {
    if (auto inferred = inferred_local_db_path(); inferred.has_value()) {
      validator_db_path_edit_->setText(QString::fromStdString(*inferred));
    }
  }
  if (validator_key_path_edit_) {
    const QString current_key = validator_key_path_edit_->text().trimmed();
    const QString inferred_key = inferred_validator_key_path_from_db(
        validator_db_path_edit_ ? validator_db_path_edit_->text().trimmed() : QString{});
    const bool should_replace_with_inferred =
        !inferred_key.isEmpty() &&
        (current_key.isEmpty() ||
         (wallet_ && current_key == QString::fromStdString(wallet_->file_path) && !looks_like_node_validator_key(current_key)));
    if (should_replace_with_inferred) {
      validator_key_path_edit_->setText(inferred_key);
    } else if (current_key.isEmpty() && wallet_ &&
               looks_like_node_validator_key(QString::fromStdString(wallet_->file_path))) {
      validator_key_path_edit_->setText(QString::fromStdString(wallet_->file_path));
    }
  }
  if (validator_rpc_url_edit_ && validator_rpc_url_edit_->text().trimmed().isEmpty()) {
    const auto endpoints = ordered_lightserver_endpoints();
    if (!endpoints.isEmpty()) validator_rpc_url_edit_->setText(endpoints.front());
  }

  const QString db_path = validator_db_path_edit_ ? validator_db_path_edit_->text().trimmed() : QString{};
  const QString key_path = validator_key_path_edit_ ? validator_key_path_edit_->text().trimmed() : QString{};
  const QString rpc_url = validator_rpc_url_edit_ ? validator_rpc_url_edit_->text().trimmed() : QString{};

  const bool wallet_loaded = wallet_.has_value();
  const bool db_path_valid = !db_path.isEmpty() && QDir(db_path).exists();
  const bool key_exists = !key_path.isEmpty() && QFileInfo::exists(key_path) && QFileInfo(key_path).isFile();

  QSettings settings(kSettingsOrg, kSettingsApp);
  const QString tracked_txid = settings.value("validator/last_txid").toString().trimmed();
  const bool detached_local = settings.value("validator/detached_local", false).toBool();
  bool tracked_checked_height_ok = false;
  const qulonglong persisted_checked_height =
      settings.value("validator/last_checked_height").toULongLong(&tracked_checked_height_ok);

  std::uint64_t wallet_finalized_spendable_units = 0;
  for (const auto& utxo : utxos_) wallet_finalized_spendable_units += utxo.value;

  struct ValidatorReadinessRequest {
    bool wallet_loaded{false};
    bool db_path_valid{false};
    bool key_exists{false};
    QString db_path;
    QString key_path;
    QString rpc_url;
    QString tracked_txid;
    bool detached_local{false};
    bool tracked_checked_height_ok{false};
    qulonglong persisted_checked_height{0};
    std::uint64_t tip_height{0};
    std::uint64_t wallet_finalized_spendable_units{0};
    std::optional<LoadedWallet> wallet;
  };

  struct ValidatorReadinessComputation {
    bool key_loadable{false};
    QString selected_validator_pubkey{"-"};
    QString selected_validator_address{"-"};
    QString selected_validator_network{"-"};
    QString key_error;
    bool rpc_reachable{false};
    QString rpc_error{"Set local RPC endpoint"};
    std::optional<finalis::onboarding::ValidatorOnboardingRecord> record;
    QString onboarding_error;
    storage::NodeRuntimeStatusSnapshot runtime_snapshot{};
    bool runtime_snapshot_valid{false};
  };

  ValidatorReadinessRequest request;
  request.wallet_loaded = wallet_loaded;
  request.db_path_valid = db_path_valid;
  request.key_exists = key_exists;
  request.db_path = db_path;
  request.key_path = key_path;
  request.rpc_url = rpc_url;
  request.tracked_txid = tracked_txid;
  request.detached_local = detached_local;
  request.tracked_checked_height_ok = tracked_checked_height_ok;
  request.persisted_checked_height = persisted_checked_height;
  request.tip_height = tip_height_;
  request.wallet_finalized_spendable_units = wallet_finalized_spendable_units;
  request.wallet = wallet_;

  validator_refresh_in_flight_ = true;
  validator_action_button_->setText("Refreshing validator status...");
  validator_action_button_->setEnabled(false);
  if (validator_refresh_button_) validator_refresh_button_->setEnabled(false);

  const std::uint64_t generation = ++validator_refresh_generation_;
  QPointer<WalletWindow> self(this);
  background_threads_.spawn([self, generation, request = std::move(request), interactive]() mutable {
    ValidatorReadinessComputation result;
    result.key_error = request.key_exists ? "Key file is not readable with the current wallet passphrase"
                                          : "Select validator key file";
    if (request.wallet_loaded && request.key_exists && request.wallet.has_value()) {
      finalis::keystore::ValidatorKey validator_key;
      std::string load_err;
      if (finalis::keystore::load_validator_keystore(request.key_path.toStdString(), request.wallet->passphrase,
                                                     &validator_key, &load_err)) {
        result.selected_validator_pubkey =
            elide_middle(QString::fromStdString(finalis::hex_encode(finalis::Bytes(validator_key.pubkey.begin(),
                                                                                    validator_key.pubkey.end()))),
                         16);
        result.selected_validator_address = QString::fromStdString(validator_key.address);
        result.selected_validator_network = QString::fromStdString(validator_key.network_name);
        if (validator_key.network_name != request.wallet->network_name) {
          result.key_error = QString("Validator key targets %1, wallet expects %2")
                                 .arg(QString::fromStdString(validator_key.network_name),
                                      QString::fromStdString(request.wallet->network_name));
        } else {
          result.key_loadable = true;
          result.key_error.clear();
        }
      } else if (!load_err.empty()) {
        result.key_error = QString::fromStdString(load_err);
      }
    }

    if (!request.rpc_url.isEmpty()) {
      std::string rpc_err;
      auto status = lightserver::rpc_get_status(request.rpc_url.toStdString(), &rpc_err);
      if (status && request.wallet.has_value()) {
        if (auto mismatch = endpoint_chain_mismatch_reason(*status, QString::fromStdString(request.wallet->network_name))) {
          result.rpc_error = *mismatch;
        } else {
          result.rpc_reachable = true;
          result.rpc_error.clear();
        }
      } else if (status) {
        result.rpc_reachable = true;
        result.rpc_error.clear();
      } else if (!rpc_err.empty()) {
        result.rpc_error = QString::fromStdString(rpc_err);
      }
    }

    if (request.wallet_loaded && result.key_loadable && !request.rpc_url.isEmpty() && request.wallet.has_value()) {
      finalis::onboarding::ValidatorOnboardingOptions options;
      options.key_file = request.key_path.toStdString();
      options.passphrase = request.wallet->passphrase;
      options.rpc_url = request.rpc_url.toStdString();
      options.network = finalis::network_by_name(request.wallet->network_name);
      options.fee = 10'000;
      options.wait_for_sync = true;
      std::string err;
      result.record = finalis::lightserver::rpc_validator_onboarding_status(
          finalis::lightserver::default_admin_rpc_url(options.network.name), options, request.tracked_txid.toStdString(), &err);
      if (!result.record.has_value() && !err.empty()) result.onboarding_error = QString::fromStdString(err);
    }

    if (request.db_path_valid) {
      storage::DB db;
      if (db.open_readonly(request.db_path.toStdString())) {
        auto snapshot = db.get_node_runtime_status_snapshot();
        if (snapshot.has_value()) {
          result.runtime_snapshot = *snapshot;
          result.runtime_snapshot_valid = true;
        }
        db.close();
      }
    }

    QMetaObject::invokeMethod(
        self,
        [self, generation, request = std::move(request), result = std::move(result), interactive]() mutable {
          if (!self) return;
          if (generation != self->validator_refresh_generation_) return;

          self->validator_refresh_in_flight_ = false;

          bool node_synced = false;
          QString node_status = "Select your node data folder";
          if (result.record.has_value() && result.record->readiness.captured_at_unix_ms != 0) {
            node_synced = result.record->readiness.registration_ready;
            node_status = node_synced
                              ? QString("Ready (%1 healthy peers, lag %2)")
                                    .arg(static_cast<qulonglong>(result.record->readiness.healthy_peer_count))
                                    .arg(static_cast<qulonglong>(result.record->readiness.finalized_lag))
                              : QString("Waiting: %1")
                                    .arg(result.record->readiness.readiness_blockers_csv.empty()
                                             ? "runtime status not ready"
                                             : QString::fromStdString(result.record->readiness.readiness_blockers_csv));
          } else if (result.runtime_snapshot_valid) {
            node_synced = result.runtime_snapshot.registration_ready;
            node_status = node_synced
                              ? QString("Ready (%1 healthy peers, lag %2)")
                                    .arg(static_cast<qulonglong>(result.runtime_snapshot.healthy_peer_count))
                                    .arg(static_cast<qulonglong>(result.runtime_snapshot.finalized_lag))
                              : QString("Waiting: %1")
                                    .arg(result.runtime_snapshot.readiness_blockers_csv.empty()
                                             ? "runtime status not ready"
                                             : QString::fromStdString(result.runtime_snapshot.readiness_blockers_csv));
          } else if (request.db_path_valid) {
            node_status = "Node runtime status not available yet";
          }

          const std::uint64_t required_bond_units = result.record.has_value()
                                                        ? result.record->bond_amount
                                                        : consensus::validator_min_bond_units(request.tip_height + 1);
          const std::uint64_t eligibility_bond_units =
              result.record.has_value() && result.record->eligibility_bond_amount != 0
                  ? result.record->eligibility_bond_amount
                  : required_bond_units;
          const std::uint64_t required_fee_units = result.record.has_value() ? result.record->fee : 10'000;
          const std::uint64_t required_total_units = required_bond_units + required_fee_units;
          const std::uint64_t available_finalized_units =
              result.record.has_value() ? result.record->last_spendable_balance : request.wallet_finalized_spendable_units;

          bool enough_balance =
              onboarding_funds_sufficient(result.record, request.wallet_finalized_spendable_units, required_total_units);
          QString funding_text = "Balance not checked yet";
          QString registration_status = request.detached_local ? "Detached locally" : "Not started";
          qulonglong tracked_checked_height = request.persisted_checked_height;
          bool tracked_checked_height_ok = request.tracked_checked_height_ok;
          if (result.record.has_value()) {
            if (enough_balance) {
              funding_text = QString("%1 available, %2 required to register (bond %3 + fee %4)")
                                 .arg(format_coin_amount(result.record->last_spendable_balance))
                                 .arg(format_coin_amount(result.record->required_amount))
                                 .arg(format_coin_amount(result.record->bond_amount))
                                 .arg(format_coin_amount(result.record->fee));
            } else {
              funding_text = QString("Need %1 more. Minimum required to register: %2 (bond %3 + fee %4)")
                                 .arg(format_coin_amount(result.record->last_deficit == 0
                                                             ? (result.record->required_amount -
                                                                result.record->last_spendable_balance)
                                                             : result.record->last_deficit))
                                 .arg(format_coin_amount(result.record->required_amount))
                                 .arg(format_coin_amount(result.record->bond_amount))
                                 .arg(format_coin_amount(result.record->fee));
            }
            if (result.record->eligibility_bond_amount > result.record->bond_amount) {
              funding_text +=
                  QString("\nCurrent eligibility floor: %1 bond").arg(format_coin_amount(result.record->eligibility_bond_amount));
            }
            registration_status = onboarding_state_display_text(result.record->state);
            if (!result.record->validator_status.empty() && result.record->validator_status != "NOT_REGISTERED") {
              registration_status += QString(" (%1)").arg(QString::fromStdString(result.record->validator_status));
            }
            if (!request.tracked_txid.isEmpty()) {
              registration_status += QString(" · tx %1").arg(elide_middle(request.tracked_txid, 12));
            }
            tracked_checked_height = static_cast<qulonglong>(result.record->finalized_height);
            tracked_checked_height_ok = result.record->finalized_height != 0;
            if (result.record->state == finalis::onboarding::ValidatorOnboardingState::FAILED) {
              funding_text = onboarding_error_display_text(QString::fromStdString(result.record->last_error_code),
                                                           QString::fromStdString(result.record->last_error_message));
            }
          } else if (!result.onboarding_error.isEmpty()) {
            funding_text = "Unable to refresh onboarding status";
            registration_status = "Status unavailable";
          } else {
            funding_text = QString("Minimum required to register: %1 (bond %2 + fee %3)")
                               .arg(format_coin_amount(required_total_units))
                               .arg(format_coin_amount(required_bond_units))
                               .arg(format_coin_amount(required_fee_units));
            if (eligibility_bond_units > required_bond_units) {
              funding_text += QString("\nCurrent eligibility floor: %1 bond").arg(format_coin_amount(eligibility_bond_units));
            }
          }

          const QString onboarding_badge =
              request.detached_local ? "DETACHED"
              : (result.record.has_value() &&
                         result.record->state == finalis::onboarding::ValidatorOnboardingState::FAILED
                     ? "FAILED"
                     : (!request.tracked_txid.isEmpty() ? "TRACKED" : "IDLE"));

          QStringList blockers;
          if (!request.wallet_loaded) blockers << "Open the operator wallet";
          if (!request.db_path_valid) blockers << "Select the local node data folder";
          if (!result.key_loadable) blockers << QString("Fix validator key: %1").arg(result.key_error);
          if (!result.rpc_reachable) blockers << QString("Fix RPC endpoint: %1").arg(result.rpc_error);
          if (request.wallet_loaded && result.key_loadable && result.rpc_reachable && !node_synced) {
            if (result.record.has_value() && result.record->readiness.captured_at_unix_ms != 0 &&
                !result.record->readiness.readiness_blockers_csv.empty()) {
              blockers << QString::fromStdString(result.record->readiness.readiness_blockers_csv);
            } else if (result.runtime_snapshot_valid && !result.runtime_snapshot.readiness_blockers_csv.empty()) {
              blockers << QString::fromStdString(result.runtime_snapshot.readiness_blockers_csv);
            } else {
              blockers << "Node is not registration-ready yet";
            }
          }
          if ((result.record.has_value() || request.wallet_loaded) && !enough_balance) {
            blockers << QString("Need %1 more finalized balance")
                            .arg(format_coin_amount((result.record.has_value() && result.record->last_deficit != 0)
                                                        ? result.record->last_deficit
                                                        : (available_finalized_units >= required_total_units
                                                               ? 0
                                                               : (required_total_units - available_finalized_units))));
          }
          if (request.detached_local) blockers << "Local tracking is detached; refresh or retry to resume tracking";
          if (result.record.has_value() && result.record->state == finalis::onboarding::ValidatorOnboardingState::FAILED &&
              !result.onboarding_error.isEmpty()) {
            blockers << result.onboarding_error;
          }
          blockers.removeDuplicates();

          QStringList checklist;
          checklist << QString("%1 Wallet loaded").arg(request.wallet_loaded ? "OK" : "Missing")
                    << QString("%1 RPC reachable").arg(result.rpc_reachable ? "OK" : "Missing")
                    << QString("%1 Node synced").arg(node_synced ? "OK" : "Waiting")
                    << QString("%1 DB path valid").arg(request.db_path_valid ? "OK" : "Missing")
                    << QString("%1 Validator key ready").arg(result.key_loadable ? "OK" : "Missing")
                    << QString("%1 Balance >= %2")
                           .arg(enough_balance ? "OK" : "Waiting",
                                format_coin_amount(result.record.has_value() ? result.record->required_amount : required_total_units));
          if (eligibility_bond_units > required_bond_units) {
            checklist << QString("Info Eligibility floor = %1 bond").arg(format_coin_amount(eligibility_bond_units));
          }
          if (self->validator_summary_label_) self->validator_summary_label_->setText(checklist.join("\n"));

          if (self->validator_required_bond_label_) {
            QString bond_text = QString("%1 required now (%2 bond + %3 fee)")
                                    .arg(format_coin_amount(result.record.has_value() ? result.record->required_amount
                                                                                       : required_total_units))
                                    .arg(format_coin_amount(required_bond_units))
                                    .arg(format_coin_amount(required_fee_units));
            if (eligibility_bond_units > required_bond_units) {
              bond_text += QString("\nEligibility floor currently %1 bond").arg(format_coin_amount(eligibility_bond_units));
            }
            self->validator_required_bond_label_->setText(bond_text);
          }
          if (self->validator_available_balance_label_) {
            QString balance_text = QString("%1 finalized and spendable").arg(format_coin_amount(available_finalized_units));
            if (available_finalized_units >= required_total_units) {
              balance_text += QString("\nSufficient for registration with %1 headroom")
                                  .arg(format_coin_amount(available_finalized_units - required_total_units));
            } else {
              balance_text += QString("\nShort by %1").arg(format_coin_amount(required_total_units - available_finalized_units));
            }
            self->validator_available_balance_label_->setText(balance_text);
          }
          if (self->validator_blockers_label_) {
            self->validator_blockers_label_->setText(blockers.isEmpty() ? "No blockers. You can start registration now."
                                                                         : blockers.join("\n"));
          }
          if (self->validator_live_status_label_) {
            QString live_text = registration_status;
            if (!request.tracked_txid.isEmpty()) {
              live_text += QString("\nTracked txid: %1").arg(elide_middle(request.tracked_txid, 12));
            }
            if (result.record.has_value()) {
              live_text += QString("\nOnboarding state: %1")
                               .arg(QString::fromStdString(finalis::onboarding::validator_onboarding_state_name(result.record->state)));
              if (result.record->finalized_height != 0) {
                live_text += QString("\nLast checked finalized height: %1")
                                 .arg(static_cast<qulonglong>(result.record->finalized_height));
              }
              if (!result.record->validator_status.empty() && result.record->validator_status != "NOT_REGISTERED") {
                live_text += QString("\nValidator status: %1").arg(QString::fromStdString(result.record->validator_status));
              }
            } else if (tracked_checked_height_ok) {
              live_text += QString("\nLast checked finalized height: %1").arg(tracked_checked_height);
            } else {
              live_text += "\nNo live registration transaction tracked yet";
            }
            self->validator_live_status_label_->setText(live_text);
          }

          QString readiness_text = request.wallet_loaded
                                       ? QString("%1\nRPC: %2")
                                             .arg(node_status,
                                                  result.key_loadable ? (result.rpc_reachable ? "reachable" : result.rpc_error)
                                                                      : QString("validator key: %1").arg(result.key_error))
                                       : "Open your operator wallet first";
          if (request.wallet_loaded) {
            readiness_text +=
                "\nRegistration action is one-step: the wallet will wait for sync if needed, reserve finalized inputs, build the join transaction, broadcast it, and then track finalization/activation.";
            readiness_text += QString("\nMinimum required to register: %1 (bond %2 + fee %3)")
                                  .arg(format_coin_amount(result.record.has_value() ? result.record->required_amount
                                                                                     : required_total_units))
                                  .arg(format_coin_amount(required_bond_units))
                                  .arg(format_coin_amount(required_fee_units));
            if (eligibility_bond_units > required_bond_units) {
              readiness_text += QString("\nCurrent eligibility floor: %1 bond").arg(format_coin_amount(eligibility_bond_units));
            }
            readiness_text += QString("\nTracked txid: %1")
                                  .arg(request.tracked_txid.isEmpty() ? "none" : elide_middle(request.tracked_txid, 12));
            if (tracked_checked_height_ok) {
              readiness_text += QString("\nLast checked finalized height: %1").arg(tracked_checked_height);
            }
          }
          self->validator_readiness_label_->setText(readiness_text);
          self->validator_funding_label_->setText(funding_text);
          self->validator_state_label_->setText(QString("%1 <span style=\"margin-left:8px;\">%2</span>")
                                                    .arg(onboarding_badge_html(onboarding_badge), registration_status.toHtmlEscaped()));

          QString details =
              QString("Bond amount: %1\nFee: %2\nValidator pubkey: %3\nValidator address: %4\nValidator network: %5\nFunding wallet pubkey: %6\nDB path: %7\nValidator key path: %8\nRPC endpoint: %9\nRefresh cadence: manual refresh and wallet refresh cycle")
                  .arg(format_coin_amount(required_bond_units))
                  .arg(format_coin_amount(required_fee_units))
                  .arg(result.record.has_value()
                           ? elide_middle(QString::fromStdString(finalis::hex_encode(finalis::Bytes(result.record->validator_pubkey.begin(),
                                                                                                        result.record->validator_pubkey.end()))),
                                          16)
                           : result.selected_validator_pubkey)
                  .arg(result.selected_validator_address)
                  .arg(result.selected_validator_network)
                  .arg(request.wallet.has_value() ? elide_middle(QString::fromStdString(request.wallet->pubkey_hex), 16) : "-")
                  .arg(request.db_path.isEmpty() ? "-" : request.db_path)
                  .arg(request.key_path.isEmpty() ? "-" : request.key_path)
                  .arg(request.rpc_url.isEmpty() ? "-" : request.rpc_url);
          details += QString("\nMinimum required to register: %1")
                         .arg(format_coin_amount(result.record.has_value() ? result.record->required_amount : required_total_units));
          details += QString("\nCurrent eligibility floor: %1 bond").arg(format_coin_amount(eligibility_bond_units));
          if (result.record.has_value()) {
            details += QString("\nRaw status: %1\nLast txid: %2\nLast checked height: %3")
                           .arg(QString::fromStdString(finalis::onboarding::validator_onboarding_state_name(result.record->state)))
                           .arg(result.record->txid_hex.empty() ? "-" : QString::fromStdString(result.record->txid_hex))
                           .arg(static_cast<qulonglong>(result.record->finalized_height));
            if (!result.record->last_error_message.empty() || !result.record->last_error_code.empty()) {
              details += "\nLast error code: " + QString::fromStdString(result.record->last_error_code);
              details += "\nLast error: " + onboarding_error_display_text(QString::fromStdString(result.record->last_error_code),
                                                                            QString::fromStdString(result.record->last_error_message));
            }
          } else if (!result.onboarding_error.isEmpty()) {
            details += "\nLast error: " + result.onboarding_error;
          }
          if (self->validator_details_view_) self->validator_details_view_->setPlainText(details);

          const bool in_progress_or_done =
              result.record.has_value() &&
              (result.record->state == finalis::onboarding::ValidatorOnboardingState::ACTIVE ||
               result.record->state == finalis::onboarding::ValidatorOnboardingState::PENDING_ACTIVATION ||
               result.record->state == finalis::onboarding::ValidatorOnboardingState::WAITING_FOR_FINALIZATION ||
               result.record->state == finalis::onboarding::ValidatorOnboardingState::BROADCASTING_JOIN_TX);
          const bool can_start = request.wallet_loaded && result.key_loadable && result.rpc_reachable && !in_progress_or_done;
          QString action_text = "Register Validator";
          if (!request.wallet_loaded) action_text = "Open Wallet First";
          else if (!result.key_loadable) action_text = "Fix Validator Key";
          else if (!result.rpc_reachable) action_text = "Fix RPC Endpoint";
          else if (result.record.has_value()) {
            switch (result.record->state) {
              case finalis::onboarding::ValidatorOnboardingState::WAITING_FOR_SYNC:
                action_text = "Waiting For Sync";
                break;
              case finalis::onboarding::ValidatorOnboardingState::WAITING_FOR_FUNDS:
                action_text = "Waiting For Funds";
                break;
              case finalis::onboarding::ValidatorOnboardingState::SELECTING_UTXOS:
              case finalis::onboarding::ValidatorOnboardingState::BUILDING_JOIN_TX:
              case finalis::onboarding::ValidatorOnboardingState::BROADCASTING_JOIN_TX:
              case finalis::onboarding::ValidatorOnboardingState::WAITING_FOR_FINALIZATION:
              case finalis::onboarding::ValidatorOnboardingState::PENDING_ACTIVATION:
                action_text = "Registration In Progress";
                break;
              case finalis::onboarding::ValidatorOnboardingState::ACTIVE:
                action_text = "Validator Active";
                break;
              case finalis::onboarding::ValidatorOnboardingState::FAILED:
                action_text = "Retry Validator Registration";
                break;
              case finalis::onboarding::ValidatorOnboardingState::CANCELLED:
              case finalis::onboarding::ValidatorOnboardingState::IDLE:
              case finalis::onboarding::ValidatorOnboardingState::CHECKING_PREREQS:
                action_text = "Register Validator";
                break;
            }
          }
          self->validator_action_button_->setText(action_text);
          self->validator_action_button_->setEnabled(can_start);
          if (self->validator_refresh_button_) {
            self->validator_refresh_button_->setEnabled(request.wallet_loaded || request.db_path_valid || request.key_exists);
          }
          if (self->validator_cancel_button_) {
            const bool can_cancel = result.record.has_value() &&
                                    result.record->state != finalis::onboarding::ValidatorOnboardingState::ACTIVE &&
                                    result.record->state != finalis::onboarding::ValidatorOnboardingState::CANCELLED;
            self->validator_cancel_button_->setEnabled(can_cancel);
          }

          self->persist_validator_onboarding_ui_state(result.record, result.onboarding_error);
          if (interactive && !result.onboarding_error.isEmpty()) {
            self->statusBar()->showMessage("Validator status refreshed with warnings.", 3000);
          }
        },
        Qt::QueuedConnection);
  });
  }

void WalletWindow::browse_validator_db_path() {
  const QString start = validator_db_path_edit_ && !validator_db_path_edit_->text().trimmed().isEmpty()
                            ? validator_db_path_edit_->text().trimmed()
                            : QDir::homePath();
  const QString path = QFileDialog::getExistingDirectory(this, "Select Node Data Folder", start);
  if (path.isEmpty()) return;
  validator_db_path_edit_->setText(path);
  save_settings();
  refresh_validator_readiness_panel(false);
}

void WalletWindow::browse_validator_key_path() {
  const QString start = validator_key_path_edit_ && !validator_key_path_edit_->text().trimmed().isEmpty()
                            ? validator_key_path_edit_->text().trimmed()
                            : QDir::homePath();
  const QString path = QFileDialog::getOpenFileName(this, "Select Validator Key File", start, "Key files (*.json);;All files (*)");
  if (path.isEmpty()) return;
  validator_key_path_edit_->setText(path);
  save_settings();
  refresh_validator_readiness_panel(false);
}

void WalletWindow::toggle_validator_details() {
  if (!advanced_page_) return;
  auto* details = advanced_page_->validator_details_container();
  if (!details || !validator_toggle_details_button_) return;
  const bool show = !details->isVisible();
  details->setVisible(show);
  validator_toggle_details_button_->setText(show ? "Hide Details" : "Show Details");
}

void WalletWindow::start_onboarding_registration_clicked() {
  LoadedWallet* const wallet = ensure_wallet_loaded("Register Onboarding Operator");
  if (wallet == nullptr) return;
  refresh_validator_readiness_panel(false);

  const QString key_path = validator_key_path_edit_ ? validator_key_path_edit_->text().trimmed() : QString{};
  const QString rpc_url = validator_rpc_url_edit_ ? validator_rpc_url_edit_->text().trimmed() : QString{};
  if (key_path.isEmpty() || !QFileInfo::exists(key_path)) {
    QMessageBox::warning(this, "Register Onboarding Operator", "Select your validator key file.");
    return;
  }
  if (rpc_url.isEmpty()) {
    QMessageBox::warning(this, "Register Onboarding Operator", "Set local RPC endpoint.");
    return;
  }

  std::string err;
  auto funding_key = load_wallet_key(&err);
  if (!funding_key) {
    QMessageBox::warning(this, "Register Onboarding Operator", QString::fromStdString(err));
    return;
  }

  finalis::keystore::ValidatorKey validator_key;
  std::string validator_err;
  if (!finalis::keystore::load_validator_keystore(key_path.toStdString(), wallet->passphrase, &validator_key, &validator_err)) {
    QMessageBox::warning(
        this, "Register Onboarding Operator",
        QString("The selected validator key cannot be opened with the current wallet passphrase.\n\n%1")
            .arg(validator_err.empty() ? "Load failed." : QString::fromStdString(validator_err)));
    return;
  }
  if (validator_key.network_name != wallet->network_name) {
    QMessageBox::warning(this, "Register Onboarding Operator",
                         QString("The selected validator key targets %1, but the wallet is on %2.")
                             .arg(QString::fromStdString(validator_key.network_name),
                                  QString::fromStdString(wallet->network_name)));
    return;
  }

  finalis::onboarding::ValidatorOnboardingOptions options;
  options.key_file = key_path.toStdString();
  options.passphrase = wallet->passphrase;
  options.rpc_url = rpc_url.toStdString();
  options.network = finalis::network_by_name(wallet->network_name);
  options.fee = 10'000;

  std::string status_err;
  const auto rpc_status = lightserver::rpc_get_status(rpc_url.toStdString(), &status_err);
  if (!rpc_status.has_value()) {
    QMessageBox::warning(this, "Register Onboarding Operator",
                         QString("Unable to load RPC status.\n\n%1")
                             .arg(status_err.empty() ? "RPC status unavailable." : QString::fromStdString(status_err)));
    return;
  }

  auto preview = finalis::lightserver::rpc_validator_onboarding_status(finalis::lightserver::default_admin_rpc_url(options.network.name), options, "", &err);
  if (!preview && !err.empty()) {
    QMessageBox::warning(this, "Register Onboarding Operator", QString::fromStdString(err));
    persist_validator_onboarding_ui_state(std::nullopt, QString::fromStdString(err));
    return;
  }
  if (preview.has_value() && !validator_requires_onboarding_registration(preview)) {
    QMessageBox::information(this, "Register Onboarding Operator",
                             "This validator key is already registered as an onboarding operator or validator.");
    refresh_validator_readiness_panel(false);
    return;
  }

  std::size_t reserved_excluded = 0;
  std::size_t pending_reserved_excluded = 0;
  std::size_t onboarding_reserved_excluded = 0;
  QString prev_err;
  auto available_prevs = send_available_prevs(&reserved_excluded, &pending_reserved_excluded, &onboarding_reserved_excluded, &prev_err);
  if (!available_prevs.has_value()) {
    QMessageBox::warning(this, "Register Onboarding Operator", prev_err.isEmpty() ? "No spendable finalized inputs are currently available." : prev_err);
    return;
  }
  const auto ordered_prevs = finalis::deterministic_largest_first_prevs(*available_prevs);
  std::vector<std::pair<OutPoint, TxOut>> selected_prevs;
  std::uint64_t selected_units = 0;
  for (const auto& prev : ordered_prevs) {
    selected_prevs.push_back(prev);
    selected_units += prev.second.value;
    if (selected_units >= options.fee) break;
  }
  if (selected_units < options.fee) {
    QMessageBox::warning(this, "Register Onboarding Operator",
                         QString("Insufficient finalized balance for the %1 registration fee.")
                             .arg(format_coin_amount(options.fee)));
    return;
  }

  auto own_decoded = finalis::address::decode(wallet->address);
  if (!own_decoded.has_value()) {
    QMessageBox::warning(this, "Register Onboarding Operator", "Wallet address is invalid.");
    return;
  }
  auto db_path = inferred_local_db_path();
  if (!db_path.has_value()) {
    QMessageBox::warning(this, "Register Onboarding Operator", "Unable to infer the local node data folder for finalized anchor lookup.");
    return;
  }
  finalis::storage::DB db;
  if (!db.open_readonly(*db_path) && !db.open(*db_path)) {
    QMessageBox::warning(this, "Register Onboarding Operator", "Failed to open the local node database for finalized anchor lookup.");
    return;
  }
  const auto& network = finalis::network_by_name(wallet->network_name);
  const auto chain_id = finalis::ChainId::from_config_and_db(network, db);
  finalis::ValidatorJoinAdmissionPowBuildContext pow_ctx{
      .network = &network,
      .chain_id = &chain_id,
      .current_height = rpc_status->tip_height + 1,
      .finalized_hash_at_height = [&db](std::uint64_t anchor_height) -> std::optional<finalis::Hash32> {
        return db.get_height_hash(anchor_height);
      },
  };

  const QString confirm_text =
      QString("Confirm onboarding operator registration.\n\nFee: %1\nValidator pubkey: %2\nValidator address: %3\nPayout address: %4\nRPC endpoint: %5")
          .arg(format_coin_amount(options.fee))
          .arg(elide_middle(QString::fromStdString(finalis::hex_encode(finalis::Bytes(validator_key.pubkey.begin(), validator_key.pubkey.end()))), 16))
          .arg(QString::fromStdString(validator_key.address))
          .arg(QString::fromStdString(funding_key->address))
          .arg(rpc_url);
  if (QMessageBox::question(this, "Confirm Onboarding Registration", confirm_text,
                            QMessageBox::Ok | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Ok) {
    return;
  }

  auto tx = finalis::build_onboarding_registration_tx(
      finalis::consensus_chain_domain(network, chain_id), selected_prevs, key_bytes(funding_key->privkey).bytes, validator_key.pubkey,
      key_bytes(validator_key.privkey).bytes, funding_key->pubkey, options.fee,
      finalis::address::p2pkh_script_pubkey(own_decoded->pubkey_hash), &err, &pow_ctx);
  if (!tx.has_value()) {
    QMessageBox::warning(this, "Register Onboarding Operator", QString::fromStdString(err));
    return;
  }

  QString used_endpoint;
  std::vector<OutPoint> inputs;
  for (const auto& [op, _] : selected_prevs) inputs.push_back(op);
  auto record = make_pending_send(tx->serialize(), inputs);
  // The anchor came from the local database, which can be ahead of the server.
  if (const auto tip = db.get_tip(); tip.has_value()) record.min_proof_height = std::max(record.min_proof_height, tip->height);
  const auto report = record_and_broadcast(std::move(record), std::nullopt, &used_endpoint);
  if (!report.pending) {
    const std::string reason = !report.attempted                         ? "nothing was sent: " + report.error
                               : !report.answer.error_message.empty() ? report.answer.error_message
                                                                      : report.answer.error;
    QMessageBox::warning(this, "Register Onboarding Operator", "Broadcast failed: " + QString::fromStdString(reason));
    return;
  }
  if (report.outcome != lightserver::BroadcastOutcome::Sent) {
    append_local_event(QString("[onboarding] SCONBREG result unknown txid=%1")
                           .arg(QString::fromStdString(finalis::hex_encode32(tx->txid()))));
    QMessageBox::warning(this, "Register Onboarding Operator",
                         QString("No server confirmed the registration, but it may still go through. Do not register "
                                 "again: use Unfinished Sends to send the same transaction again.\n\nTxid: %1")
                             .arg(QString::fromStdString(finalis::hex_encode32(tx->txid()))));
    return;
  }

  append_local_event(QString("[onboarding] submitted SCONBREG txid=%1 validator=%2 payout=%3 endpoint=%4")
                         .arg(QString::fromStdString(finalis::hex_encode32(tx->txid())))
                         .arg(elide_middle(QString::fromStdString(finalis::hex_encode(finalis::Bytes(
                                  validator_key.pubkey.begin(), validator_key.pubkey.end()))), 12))
                         .arg(QString::fromStdString(funding_key->address))
                         .arg(used_endpoint.isEmpty() ? rpc_url : used_endpoint));
  statusBar()->showMessage("Onboarding registration submitted, not final.", 4000);
  refresh_chain_state(false);
  refresh_validator_readiness_panel(false);
  QMessageBox::information(this, "Register Onboarding Operator",
                           QString("Onboarding registration submitted, not final. It counts once finalized.\n\nTxid: %1")
                               .arg(QString::fromStdString(finalis::hex_encode32(tx->txid()))));
}

void WalletWindow::start_validator_onboarding_clicked() {
  LoadedWallet* const wallet = ensure_wallet_loaded("Start Validator Onboarding");
  if (wallet == nullptr) return;
  refresh_validator_readiness_panel(false);

  const QString db_path = validator_db_path_edit_ ? validator_db_path_edit_->text().trimmed() : QString{};
  const QString key_path = validator_key_path_edit_ ? validator_key_path_edit_->text().trimmed() : QString{};
  const QString rpc_url = validator_rpc_url_edit_ ? validator_rpc_url_edit_->text().trimmed() : QString{};
  if (db_path.isEmpty() || !QDir(db_path).exists()) {
    QMessageBox::warning(this, "Start Validator Onboarding", "Select your node data folder.");
    return;
  }
  if (key_path.isEmpty() || !QFileInfo::exists(key_path)) {
    QMessageBox::warning(this, "Start Validator Onboarding", "Select your validator key file.");
    return;
  }
  finalis::keystore::ValidatorKey validator_key;
  std::string key_err;
  if (!finalis::keystore::load_validator_keystore(key_path.toStdString(), wallet->passphrase, &validator_key, &key_err)) {
    QMessageBox::warning(
        this, "Start Validator Onboarding",
        QString("The selected validator key cannot be opened with the current wallet passphrase.\n\n%1")
            .arg(key_err.empty() ? "Load failed." : QString::fromStdString(key_err)));
    return;
  }
  if (validator_key.network_name != wallet->network_name) {
    QMessageBox::warning(this, "Start Validator Onboarding",
                         QString("The selected validator key targets %1, but the wallet is on %2.")
                             .arg(QString::fromStdString(validator_key.network_name),
                                  QString::fromStdString(wallet->network_name)));
    return;
  }
  if (rpc_url.isEmpty()) {
    QMessageBox::warning(this, "Start Validator Onboarding", "Set local RPC endpoint.");
    return;
  }

  finalis::onboarding::ValidatorOnboardingOptions options;
  options.key_file = key_path.toStdString();
  options.passphrase = wallet->passphrase;
  options.rpc_url = rpc_url.toStdString();
  options.network = finalis::network_by_name(wallet->network_name);
  options.fee = 10'000;
  options.wait_for_sync = true;

  std::string err;
  auto preview = finalis::lightserver::rpc_validator_onboarding_status(finalis::lightserver::default_admin_rpc_url(options.network.name), options, "", &err);
  if (!preview && !err.empty()) {
    QMessageBox::warning(this, "Start Validator Onboarding", QString::fromStdString(err));
    persist_validator_onboarding_ui_state(std::nullopt, QString::fromStdString(err));
    return;
  }
  if (validator_requires_onboarding_registration(preview)) {
    start_onboarding_registration_clicked();
    return;
  }

  const QString bond_amount =
      format_coin_amount(preview.has_value() ? preview->bond_amount : consensus::validator_min_bond_units(tip_height_ + 1));
  const QString fee_amount = format_coin_amount(preview.has_value() ? preview->fee : 10'000);
  const QString validator_identity =
      QString::fromStdString(finalis::hex_encode(finalis::Bytes(validator_key.pubkey.begin(), validator_key.pubkey.end())));
  const QString confirm_text =
      QString("Confirm validator onboarding.\n\nBond amount: %1\nFee: %2\nValidator pubkey: %3\nValidator address: %4\nRPC endpoint: %5")
          .arg(bond_amount)
          .arg(fee_amount)
          .arg(validator_identity.isEmpty() ? "-" : elide_middle(validator_identity, 16))
          .arg(QString::fromStdString(validator_key.address))
          .arg(rpc_url);
  if (QMessageBox::question(this, "Confirm Validator Onboarding", confirm_text,
                            QMessageBox::Ok | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Ok) {
    return;
  }

  save_settings();
  auto record = finalis::lightserver::rpc_validator_onboarding_start(finalis::lightserver::default_admin_rpc_url(options.network.name), options, &err);
  if (!record) {
    QMessageBox::warning(this, "Start Validator Onboarding", QString::fromStdString(err));
    persist_validator_onboarding_ui_state(std::nullopt, QString::fromStdString(err));
    return;
  }

  persist_validator_onboarding_ui_state(record, {});
  refresh_validator_readiness_panel(false);
  if (record->state == finalis::onboarding::ValidatorOnboardingState::FAILED) {
    QMessageBox::warning(this, "Start Validator Onboarding",
                         onboarding_error_display_text(QString::fromStdString(record->last_error_code),
                                                       QString::fromStdString(record->last_error_message)));
    return;
  }
  statusBar()->showMessage(QString("Validator onboarding: %1").arg(onboarding_state_display_text(record->state)),
                           4000);
}

void WalletWindow::cancel_validator_onboarding_clicked() {
  if (!ensure_wallet_loaded("Cancel Validator Registration")) return;
  if (QMessageBox::question(this, "Detach Validator Onboarding",
                            "Detach local tracking for the current validator onboarding flow?\n\nThis does not cancel any join transaction that may already have been built or broadcast.",
                            QMessageBox::Ok | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Ok) {
    return;
  }
  QSettings settings(kSettingsOrg, kSettingsApp);
  settings.remove("validator/last_txid");
  settings.remove("validator/status");
  settings.remove("validator/last_checked_height");
  settings.remove("validator/last_error");
  settings.setValue("validator/detached_local", true);
  refresh_validator_readiness_panel(false);
  append_local_event("[onboarding] detached local validator onboarding tracking");
  statusBar()->showMessage("Validator onboarding tracking detached locally.", 3000);
}

void WalletWindow::render_history_view() {
  refresh_history_table();
  refresh_overview_activity_preview();
  persist_wallet_view_snapshot();
}

void WalletWindow::render_confidential_receive_views() {
  if (!receive_confidential_requests_table_ || !receive_confidential_coins_table_) return;

  receive_confidential_requests_table_->setUpdatesEnabled(false);
  receive_confidential_coins_table_->setUpdatesEnabled(false);

  std::optional<OutPoint> selected_outpoint;
  if (const int current_row = receive_confidential_coins_table_->currentRow(); current_row >= 0) {
    if (auto* current_item = receive_confidential_coins_table_->item(current_row, 0)) {
      const QString selected_txid = current_item->data(Qt::UserRole + 1).toString().trimmed();
      bool vout_ok = false;
      const auto selected_vout = current_item->data(Qt::UserRole + 2).toUInt(&vout_ok);
      auto parsed_txid = decode_hex32_string(selected_txid.toStdString());
      if (parsed_txid && vout_ok) {
        selected_outpoint = OutPoint{*parsed_txid, selected_vout};
      }
    }
  }

  receive_confidential_requests_table_->setSortingEnabled(false);
  receive_confidential_requests_table_->setRowCount(static_cast<int>(confidential_request_views_.size()));
  int outstanding_requests = 0;
  int consumed_requests = 0;
  int request_row = 0;
  for (const auto& request : confidential_request_views_) {
    if (request.consumed) {
      ++consumed_requests;
    } else {
      ++outstanding_requests;
    }
    const int row = request_row++;
    receive_confidential_requests_table_->setItem(row, 0, new QTableWidgetItem(request.consumed ? "Consumed" : "Outstanding"));
    receive_confidential_requests_table_->setItem(row, 1, new QTableWidgetItem(request.account_id));
    receive_confidential_requests_table_->setItem(row, 2, new QTableWidgetItem(elide_middle(request.request_id, 10)));
    receive_confidential_requests_table_->setItem(
        row, 3, new QTableWidgetItem(QString("0x%1").arg(static_cast<unsigned int>(request.scan_tag), 2, 16, QChar('0'))));
    receive_confidential_requests_table_->setItem(row, 4, new QTableWidgetItem(elide_middle(request.one_time_pubkey_hex, 10)));
  }
  if (receive_confidential_requests_table_->rowCount() == 0) {
    receive_confidential_requests_table_->setRowCount(1);
    receive_confidential_requests_table_->setItem(0, 0, new QTableWidgetItem("No confidential requests"));
  }
  if (receive_confidential_request_summary_label_) {
    receive_confidential_request_summary_label_->setText(
        QString("Outstanding requests: %1 · Consumed: %2").arg(outstanding_requests).arg(consumed_requests));
  }

  receive_confidential_coins_table_->setSortingEnabled(false);
  receive_confidential_coins_table_->setRowCount(static_cast<int>(confidential_coin_views_.size()));
  if (receive_copy_confidential_pending_txid_button_) receive_copy_confidential_pending_txid_button_->setEnabled(false);
  if (receive_inspect_confidential_pending_tx_button_) receive_inspect_confidential_pending_tx_button_->setEnabled(false);
  int active_coins = 0;
  const std::uint64_t now_ms = static_cast<std::uint64_t>(QDateTime::currentMSecsSinceEpoch());
  int restore_row = -1;
  int coin_row = 0;
  for (const auto& coin : confidential_coin_views_) {
    if (!coin.spent) ++active_coins;
    const auto reservation_it = pending_confidential_reservations_.find(coin.outpoint);
    const bool reserved = reservation_it != pending_confidential_reservations_.end();
    const QString reservation_text =
        reserved ? pending_release_state_text(reservation_it->second) : "Not reserved";
    const int row = coin_row++;
    auto* status_item = new QTableWidgetItem(coin.spent ? "Spent" : (reserved ? "Reserved" : "Unspent"));
    if (reserved) status_item->setData(Qt::UserRole, QString::fromStdString(reservation_it->second.txid_hex));
    status_item->setData(Qt::UserRole + 1, coin.txid_hex);
    status_item->setData(Qt::UserRole + 2, QVariant::fromValue(static_cast<qulonglong>(coin.vout)));
    receive_confidential_coins_table_->setItem(row, 0, status_item);
    receive_confidential_coins_table_->setItem(row, 1, new QTableWidgetItem(format_coin_amount(coin.amount)));
    receive_confidential_coins_table_->setItem(
        row, 2, new QTableWidgetItem(QString("%1:%2").arg(elide_middle(coin.txid_hex, 10)).arg(coin.vout)));
    receive_confidential_coins_table_->setItem(row, 3, new QTableWidgetItem(coin.account_id));
    receive_confidential_coins_table_->setItem(row, 4, new QTableWidgetItem(elide_middle(coin.one_time_pubkey_hex, 10)));
    receive_confidential_coins_table_->setItem(row, 5, new QTableWidgetItem(reservation_text));
    if (selected_outpoint.has_value() && coin.outpoint.index == selected_outpoint->index &&
        coin.outpoint.txid == selected_outpoint->txid) {
      restore_row = row;
    }
  }
  if (receive_confidential_coins_table_->rowCount() == 0) {
    receive_confidential_coins_table_->setRowCount(1);
    receive_confidential_coins_table_->setItem(0, 0, new QTableWidgetItem("No imported confidential coins"));
  }
  if (receive_confidential_coin_summary_label_) {
    receive_confidential_coin_summary_label_->setText(
        QString("Imported confidential coins: %1 · Unspent: %2")
            .arg(static_cast<qulonglong>(confidential_coin_views_.size()))
            .arg(active_coins));
  }
  if (restore_row >= 0) {
    receive_confidential_coins_table_->setCurrentCell(restore_row, 0);
    receive_confidential_coins_table_->selectRow(restore_row);
  }
  receive_confidential_requests_table_->setUpdatesEnabled(true);
  receive_confidential_coins_table_->setUpdatesEnabled(true);
  update_selected_confidential_pending_tx_status_panel();
}

void WalletWindow::update_selected_confidential_pending_tx_status_panel() {
  if (!receive_confidential_pending_status_view_ || !receive_confidential_coins_table_) return;

  const int row = receive_confidential_coins_table_->currentRow();
  if (row < 0) {
    receive_confidential_pending_status_view_->setPlainText(
        "Select a reserved confidential coin to inspect the current pending transaction status.");
    return;
  }

  auto* status_item = receive_confidential_coins_table_->item(row, 0);
  const QString txid = status_item ? status_item->data(Qt::UserRole).toString().trimmed() : QString{};
  if (txid.isEmpty()) {
    receive_confidential_pending_status_view_->setPlainText(
        "The selected confidential coin does not have an active pending transaction reservation.");
    return;
  }

  auto parsed_txid = decode_hex32_string(txid.toStdString());
  if (!parsed_txid) {
    receive_confidential_pending_status_view_->setPlainText(
        QString("Pending txid is malformed.\n\nTxid: %1").arg(txid));
    return;
  }

  const auto now_ms = static_cast<std::uint64_t>(QDateTime::currentMSecsSinceEpoch());
  if (const auto cache_it = pending_tx_status_cache_.find(txid); cache_it != pending_tx_status_cache_.end()) {
    const auto& cached = cache_it->second;
    receive_confidential_pending_status_view_->setPlainText(
        QString("Txid: %1\nEndpoint: %2\nStatus: %3\nFinalized: %4\nHeight: %5\nFinalized depth: %6\nCredit safe: %7\nTransition: %8\nCached at: %9")
            .arg(txid,
                 cached.endpoint.isEmpty() ? "-" : display_lightserver_endpoint(cached.endpoint),
                 QString::fromStdString(cached.status.status),
                 cached.status.finalized ? "yes" : "no",
                 QString::number(cached.status.height),
                 QString::number(cached.status.finalized_depth),
                 cached.status.credit_safe ? "yes" : "no",
                 cached.status.transition_hash.empty() ? "-" : elide_middle(QString::fromStdString(cached.status.transition_hash), 10),
                 cached.cached_at.isEmpty() ? "unknown" : cached.cached_at));
    if (now_ms - cached.cached_at_ms <= 30000) return;
  } else {
    receive_confidential_pending_status_view_->setPlainText(
        QString("Txid: %1\nStatus lookup: refreshing in background...").arg(txid));
  }
  request_pending_tx_status_refresh(txid);
}

void WalletWindow::request_pending_tx_status_refresh(const QString& txid) {
  if (txid.trimmed().isEmpty() || !receive_confidential_pending_status_view_) return;
  const QStringList endpoints = ordered_lightserver_endpoints();
  if (endpoints.isEmpty()) {
    const bool no_healthy_endpoint = last_successful_lightserver_endpoint_.trimmed().isEmpty();
    const QString stale_note =
        no_healthy_endpoint
            ? "Status is stale: no healthy lightserver endpoint is currently available. This is not a chain-level "
              "not_found result."
            : "Status lookup failed against configured lightservers. This is not a confirmed chain-level not_found result.";
    QString last_known_text = "Last known status: unavailable";
    if (const auto cache_it = pending_tx_status_cache_.find(txid); cache_it != pending_tx_status_cache_.end()) {
      const auto& cached = cache_it->second;
      last_known_text =
          QString("Last known status (%1)\nEndpoint: %2\nStatus: %3\nFinalized: %4\nHeight: %5\nFinalized depth: %6\n"
                  "Credit safe: %7\nTransition: %8")
              .arg(cached.cached_at.isEmpty() ? "unknown time" : cached.cached_at,
                   cached.endpoint.isEmpty() ? "-" : display_lightserver_endpoint(cached.endpoint),
                   QString::fromStdString(cached.status.status),
                   cached.status.finalized ? "yes" : "no",
                   QString::number(cached.status.height),
                   QString::number(cached.status.finalized_depth),
                   cached.status.credit_safe ? "yes" : "no",
                   cached.status.transition_hash.empty() ? "-" : elide_middle(QString::fromStdString(cached.status.transition_hash), 10));
    }
    receive_confidential_pending_status_view_->setPlainText(
        QString("Txid: %1\nEndpoint: -\nStatus lookup: failed\nStale: %2\n\n%3\n\n%4\n\n%5")
            .arg(txid,
                 no_healthy_endpoint ? "yes" : "possible",
                 stale_note,
                 "Unable to query pending transaction status from configured lightservers.",
                 last_known_text));
    return;
  }
  auto parsed_txid = decode_hex32_string(txid.toStdString());
  if (!parsed_txid) return;
  pending_tx_status_panel_txid_ = txid;
  const std::uint64_t generation = ++pending_tx_status_generation_;
  QPointer<WalletWindow> self(this);
  background_threads_.spawn([self, generation, txid, txid32 = *parsed_txid, endpoints]() mutable {
    QString used_endpoint;
    std::string rpc_err;
    std::optional<lightserver::TxStatusView> tx_status;
    for (const QString& endpoint : endpoints) {
      tx_status = lightserver::rpc_get_tx_status(endpoint.toStdString(), txid32, &rpc_err);
      if (tx_status) {
        used_endpoint = endpoint;
        break;
      }
    }
    QMetaObject::invokeMethod(
        self,
        [self, generation, txid, used_endpoint, rpc_err = std::move(rpc_err), tx_status = std::move(tx_status)]() mutable {
          if (!self || generation != self->pending_tx_status_generation_ || txid != self->pending_tx_status_panel_txid_) return;
          if (tx_status) {
            self->pending_tx_status_cache_[txid] = CachedPendingTxStatus{
                .status = *tx_status,
                .endpoint = used_endpoint,
                .cached_at = QDateTime::currentDateTime().toString("yyyy-MM-dd hh:mm:ss"),
                .cached_at_ms = static_cast<std::uint64_t>(QDateTime::currentMSecsSinceEpoch()),
            };
            (void)self->store_.upsert_pending_tx_status(WalletStore::PendingTxStatusRecord{
                .txid_hex = txid.toStdString(),
                .endpoint = used_endpoint.toStdString(),
                .cached_at = self->pending_tx_status_cache_[txid].cached_at.toStdString(),
                .cached_at_ms = self->pending_tx_status_cache_[txid].cached_at_ms,
                .status = tx_status->status,
                .finalized = tx_status->finalized,
                .height = tx_status->height,
                .finalized_depth = tx_status->finalized_depth,
                .credit_safe = tx_status->credit_safe,
                .transition_hash = tx_status->transition_hash,
            });
            self->update_selected_confidential_pending_tx_status_panel();
            return;
          }
          const bool no_healthy_endpoint = self->last_successful_lightserver_endpoint_.trimmed().isEmpty();
          const QString stale_note =
              no_healthy_endpoint
                  ? "Status is stale: no healthy lightserver endpoint is currently available. This is not a chain-level not_found result."
                  : "Status lookup failed against configured lightservers. This is not a confirmed chain-level not_found result.";
          QString last_known_text = "Last known status: unavailable";
          if (const auto cache_it = self->pending_tx_status_cache_.find(txid); cache_it != self->pending_tx_status_cache_.end()) {
            const auto& cached = cache_it->second;
            last_known_text =
                QString("Last known status (%1)\nEndpoint: %2\nStatus: %3\nFinalized: %4\nHeight: %5\nFinalized depth: %6\nCredit safe: %7\nTransition: %8")
                    .arg(cached.cached_at.isEmpty() ? "unknown time" : cached.cached_at,
                         cached.endpoint.isEmpty() ? "-" : display_lightserver_endpoint(cached.endpoint),
                         QString::fromStdString(cached.status.status),
                         cached.status.finalized ? "yes" : "no",
                         QString::number(cached.status.height),
                         QString::number(cached.status.finalized_depth),
                         cached.status.credit_safe ? "yes" : "no",
                         cached.status.transition_hash.empty() ? "-" : elide_middle(QString::fromStdString(cached.status.transition_hash), 10));
          }
          if (self->receive_confidential_pending_status_view_) {
            self->receive_confidential_pending_status_view_->setPlainText(
                QString("Txid: %1\nEndpoint: -\nStatus lookup: failed\nStale: %2\n\n%3\n\n%4\n\n%5")
                    .arg(txid,
                         no_healthy_endpoint ? "yes" : "possible",
                         stale_note,
                         rpc_err.empty() ? "Unable to query pending transaction status from configured lightservers."
                                         : QString::fromStdString(rpc_err),
                         last_known_text));
          }
        },
        Qt::QueuedConnection);
  });
}

void WalletWindow::refresh_overview_activity_preview() {
  auto* table = overview_page_ ? overview_page_->activity_preview_table() : nullptr;
  if (!table) return;
  table->setUpdatesEnabled(false);
  table->setRowCount(0);
  if (chain_records_.empty() && wallet_view_snapshot_.has_value() &&
      !wallet_view_snapshot_->overview_activity_rows.empty()) {
    table->setRowCount(static_cast<int>(wallet_view_snapshot_->overview_activity_rows.size()));
    int row_index = 0;
    for (const auto& row : wallet_view_snapshot_->overview_activity_rows) {
      const int r = row_index++;
      auto* status_item = new QTableWidgetItem(QString::fromStdString(row.col0));
      apply_status_item_style(status_item);
      table->setItem(r, 0, status_item);
      table->setItem(r, 1, new QTableWidgetItem(QString::fromStdString(row.col1)));
      table->setItem(r, 2, new QTableWidgetItem(QString::fromStdString(row.col2)));
    }
    table->setUpdatesEnabled(true);
    return;
  }
  const int max_rows = 4;
  table->setRowCount(max_rows);
  int added = 0;
  const auto add_row = [&](const QString& status, const QString& activity, const QString& state) {
    const int row = added;
    auto* status_item = new QTableWidgetItem(status);
    apply_status_item_style(status_item);
    table->setItem(row, 0, status_item);
    table->setItem(row, 1, new QTableWidgetItem(activity));
    table->setItem(row, 2, new QTableWidgetItem(state));
    ++added;
  };
  for (const auto& rec : chain_records_) {
    if (added >= 4) break;
    add_row(title_case_status(rec.status), display_chain_kind(rec.kind),
            rec.status.trimmed().toUpper() == "PENDING" ? rec.height : QString("Height %1").arg(rec.height));
  }
  if (added == 0) {
    add_row("Info", "No recent activity yet", "waiting for finalized activity");
  }
  table->setRowCount(added);
  table->setUpdatesEnabled(true);
}

void WalletWindow::save_wallet_local_state() {
  if (!wallet_) return;
  QSettings settings(kSettingsOrg, kSettingsApp);
  settings.setValue("wallet/last_opened_file", QString::fromStdString(wallet_->file_path));
}

void WalletWindow::load_wallet_local_state() {
  utxos_.clear();
  local_sent_txids_.clear();
  local_history_lines_.clear();
  confidential_request_views_.clear();
  confidential_coin_views_.clear();
  confidential_receive_address_ = "not configured";
  if (receive_confidential_request_label_) receive_confidential_request_label_->setText("not generated");
  confidential_balance_units_ = 0;
  confidential_unverified_units_ = 0;
  confidential_coin_count_ = 0;
  std::set<OutPoint> proven_confidential;
  if (light_verifier_slot_) {
    std::lock_guard<std::mutex> lock(light_verifier_slot_->mu);
    for (const auto& [op, leaf] : light_verifier_slot_->confidential_leaves) proven_confidential.insert(op);
  }
  confidential_storage_locked_ = false;
  pending_wallet_spends_.clear();
  pending_sends_ = {};
  pending_sends_error_ = "no wallet is open";
  pending_confidential_reservations_.clear();
  pending_tx_status_cache_.clear();
  finalized_tx_summary_cache_.clear();
  chain_records_.clear();
  finalized_history_cursor_height_.reset();
  finalized_history_cursor_txid_.reset();
  wallet_view_snapshot_.reset();
  current_chain_name_.clear();
  current_transition_hash_.clear();
  current_network_id_.clear();
  current_genesis_hash_.clear();
  current_binary_version_.clear();
  current_wallet_api_version_.clear();
  current_lightserver_status_.reset();
  current_finalized_lag_.reset();
  current_peer_height_disagreement_ = false;
  current_bootstrap_sync_incomplete_ = false;
  last_refresh_text_.clear();
  last_successful_lightserver_endpoint_.clear();
  if (!wallet_ || !open_wallet_store()) return;
  WalletStore::State state;
  if (!store_.load(&state)) return;
  if (state.wallet_snapshot.has_value()) {
    const auto& snapshot = *state.wallet_snapshot;
    current_chain_name_ = QString::fromStdString(snapshot.chain_network_name);
    current_transition_hash_ = QString::fromStdString(snapshot.transition_hash);
    current_network_id_ = QString::fromStdString(snapshot.network_id_hex);
    current_genesis_hash_ = QString::fromStdString(snapshot.genesis_hash_hex);
    current_binary_version_ = QString::fromStdString(snapshot.binary_version);
    current_wallet_api_version_ = QString::fromStdString(snapshot.wallet_api_version);
    last_refresh_text_ = QString::fromStdString(snapshot.last_refresh_text);
    last_successful_lightserver_endpoint_ = QString::fromStdString(snapshot.last_successful_endpoint);
    tip_height_ = snapshot.tip_height;
    current_finalized_lag_ =
        snapshot.finalized_lag.has_value() ? std::optional<qulonglong>(*snapshot.finalized_lag) : std::nullopt;
    current_peer_height_disagreement_ = snapshot.peer_height_disagreement;
    current_bootstrap_sync_incomplete_ = snapshot.bootstrap_sync_incomplete;
    current_lightserver_status_ = lightserver::RpcStatusView{};
    current_lightserver_status_->chain.network_name = snapshot.chain_network_name;
    current_lightserver_status_->chain.network_id_hex = snapshot.network_id_hex;
    current_lightserver_status_->chain.genesis_hash_hex = snapshot.genesis_hash_hex;
    current_lightserver_status_->tip_height = snapshot.tip_height;
    current_lightserver_status_->transition_hash = snapshot.transition_hash;
    current_lightserver_status_->binary_version = snapshot.binary_version;
    current_lightserver_status_->wallet_api_version = snapshot.wallet_api_version;
    current_lightserver_status_->finalized_lag = snapshot.finalized_lag;
    current_lightserver_status_->peer_height_disagreement = snapshot.peer_height_disagreement;
    current_lightserver_status_->bootstrap_sync_incomplete = snapshot.bootstrap_sync_incomplete;
    for (const auto& utxo : snapshot.utxos) {
      utxos_.push_back(WalletUtxo{
          .txid_hex = utxo.txid_hex,
          .vout = utxo.vout,
          .value = utxo.value,
          .height = utxo.height,
          .script_pubkey = utxo.script_pubkey,
      });
    }
  }
  wallet_view_snapshot_ = state.wallet_view_snapshot;
  for (const auto& record : state.pending_tx_statuses) {
    pending_tx_status_cache_[QString::fromStdString(record.txid_hex)] = CachedPendingTxStatus{
        .status = lightserver::TxStatusView{
            .txid_hex = record.txid_hex,
            .status = record.status,
            .finalized = record.finalized,
            .height = record.height,
            .finalized_depth = record.finalized_depth,
            .credit_safe = record.credit_safe,
            .transition_hash = record.transition_hash,
        },
        .endpoint = QString::fromStdString(record.endpoint),
        .cached_at = QString::fromStdString(record.cached_at),
        .cached_at_ms = record.cached_at_ms,
    };
  }
  local_sent_txids_ = state.sent_txids;
  (void)reload_pending_sends(nullptr);
  for (const auto& pending : state.pending_spends) {
    pending_wallet_spends_[pending.txid_hex] = pending.inputs;
    for (const auto& input : pending.inputs) pending_confidential_reservations_[input] = pending;
  }
  finalized_history_cursor_height_ = state.history_cursor_height;
  finalized_history_cursor_txid_ = state.history_cursor_txid;
  for (const auto& record : state.finalized_history) {
    const QString txid_q = QString::fromStdString(record.txid_hex);
    const QString detail_q = QString::fromStdString(record.detail);
    const QString kind_q = QString::fromStdString(record.kind);
    chain_records_.push_back(ChainRecord{"FINALIZED", kind_q.toUpper(), detail_q, txid_q, QString::number(record.height), txid_q,
                                         QString("Height: %1\nTransaction: %2\nAmount/Detail: %3")
                                             .arg(record.height)
                                             .arg(txid_q)
                                             .arg(detail_q)});
    finalized_tx_summary_cache_[record.txid_hex] = {kind_q.toLower(), detail_q};
  }
  chain_records_ = normalize_chain_records_for_display(chain_records_);
  for (const auto& line : state.local_events) local_history_lines_.push_back(QString::fromStdString(line));
  if (store_.can_persist_confidential_secrets()) {
    const auto primary_account_id = state.confidential_primary_account_id.value_or("");
    const auto account_it = std::find_if(state.confidential_accounts.begin(), state.confidential_accounts.end(),
                                         [&](const auto& account) { return account.account_id == primary_account_id; });
    if (account_it != state.confidential_accounts.end()) {
      confidential_receive_address_ = QString::fromStdString(account_it->stealth_address);
    } else if (!state.confidential_accounts.empty()) {
      confidential_receive_address_ = QString::fromStdString(state.confidential_accounts.front().stealth_address);
    }
    for (const auto& request : state.confidential_requests) {
      confidential_request_views_.push_back(ConfidentialRequestView{
          .request_id = QString::fromStdString(request.request_id),
          .account_id = QString::fromStdString(request.account_id),
          .one_time_pubkey_hex = QString::fromStdString(request.one_time_pubkey_hex),
          .ephemeral_pubkey_hex = QString::fromStdString(request.ephemeral_pubkey_hex),
          .scan_tag = request.scan_tag,
          .consumed = request.consumed,
      });
    }
    for (const auto& coin : state.confidential_coins) {
      auto txid = decode_hex32_string(coin.txid_hex);
      if (!txid) continue;
      confidential_coin_views_.push_back(ConfidentialCoinView{
          .outpoint = OutPoint{*txid, coin.vout},
          .txid_hex = QString::fromStdString(coin.txid_hex),
          .vout = coin.vout,
          .account_id = QString::fromStdString(coin.account_id),
          .amount = coin.amount,
          .one_time_pubkey_hex = QString::fromStdString(coin.one_time_pubkey_hex),
          .spent = coin.spent,
      });
      if (coin.spent) continue;
      confidential_balance_units_ += coin.amount;
      if (!proven_confidential.contains(OutPoint{*txid, coin.vout})) confidential_unverified_units_ += coin.amount;
      ++confidential_coin_count_;
    }
    const auto request_it = std::find_if(state.confidential_requests.rbegin(), state.confidential_requests.rend(),
                                         [](const auto& request) { return !request.consumed; });
    if (request_it != state.confidential_requests.rend() && receive_confidential_request_label_) {
      auto one_time_pubkey = decode_hex33_string(request_it->one_time_pubkey_hex);
      auto ephemeral_pubkey = decode_hex33_string(request_it->ephemeral_pubkey_hex);
      auto memo_key = decode_hex32_string(request_it->memo_key_hex);
      if (one_time_pubkey && ephemeral_pubkey && memo_key) {
        ConfidentialRecipient recipient{
            .one_time_pubkey = *one_time_pubkey,
            .ephemeral_pubkey = *ephemeral_pubkey,
            .scan_tag = crypto::ScanTag{request_it->scan_tag},
            .memo = {},
        };
        receive_confidential_request_label_->setText(
            QString::fromStdString(encode_confidential_request_uri(recipient, memo_key)));
      }
    }
  } else if (wallet_ && wallet_->passphrase.empty()) {
    confidential_storage_locked_ = true;
  }
  mark_refresh_state_changed();
  render_confidential_receive_views();
}

bool WalletWindow::open_wallet_store() {
  if (!wallet_) return false;
  return store_.open(wallet_->file_path, wallet_->passphrase, wallet_->network_name);
}

void WalletWindow::append_local_event(const QString& line) {
  local_history_lines_.push_back(line);
  if (wallet_) (void)store_.append_local_event(line.toStdString());
  render_history_view();
}

void WalletWindow::reset_send_review_panel() {
  if (!send_review_status_label_) return;
  send_review_status_label_->setText("Enter a recipient and amount to prepare a send review.");
  if (send_review_warning_label_) {
    send_review_warning_label_->clear();
    send_review_warning_label_->hide();
  }
  if (send_review_recipient_label_) send_review_recipient_label_->setText("-");
  if (send_review_amount_label_) send_review_amount_label_->setText("-");
  if (send_review_fee_label_) send_review_fee_label_->setText("-");
  if (send_review_total_label_) send_review_total_label_->setText("-");
  if (send_review_change_label_) send_review_change_label_->setText("-");
  if (send_review_inputs_label_) send_review_inputs_label_->setText("-");
  if (send_review_note_label_) {
    send_review_note_label_->setText(
        "Use Review Send to compute the current plan. A final confirmation still appears before broadcast.");
  }
}

void WalletWindow::show_send_inline_warning(const QString& text) {
  if (!send_review_warning_label_) return;
  send_review_warning_label_->setText(text);
  send_review_warning_label_->setStyleSheet("color: #a33d3d;");
  send_review_warning_label_->show();
}

void WalletWindow::show_send_inline_status(const QString& text) {
  if (!send_review_status_label_) return;
  send_review_status_label_->setText(text);
}

std::optional<Bytes> WalletWindow::height_lock_output_script(const QString& destination, std::uint64_t* unlock_height,
                                                            QString* err) const {
  const auto fail = [&](const QString& why) -> std::optional<Bytes> {
    if (err) *err = why;
    return std::nullopt;
  };
  if (!wallet_) return fail("No wallet loaded.");
  const auto to = finalis::address::decode(destination.toStdString());
  const auto own = finalis::address::decode(wallet_->address);
  if (!to || !own) return fail("Address data is invalid.");
  bool ok = false;
  const auto unlock = send_lock_height_edit_ ? send_lock_height_edit_->text().trimmed().toULongLong(&ok) : 0;
  if (!ok || unlock <= tip_height_ + 1) {
    return fail(QString("Enter the block from which it becomes spendable (after the next block, %1).").arg(tip_height_ + 1));
  }
  if (unlock_height) *unlock_height = unlock;
  std::array<std::uint8_t, 20> to_pkh{};
  std::array<std::uint8_t, 20> own_pkh{};
  std::copy(to->pubkey_hash.begin(), to->pubkey_hash.end(), to_pkh.begin());
  std::copy(own->pubkey_hash.begin(), own->pubkey_hash.end(), own_pkh.begin());
  const bool inheritance = send_inheritance_check_ && send_inheritance_check_->isChecked();
  return inheritance ? finalis::inheritance_lock_script_pubkey(unlock, own_pkh, to_pkh)
                     : finalis::height_lock_script_pubkey(unlock, to_pkh);
}

std::optional<WalletWindow::PreparedTimedSend> WalletWindow::prepare_timed_send(const QString& destination,
                                                                               std::uint64_t amount_units, QString* err,
                                                                               const Bytes* reveal_data) {
  const auto fail = [&](const QString& why) -> std::optional<PreparedTimedSend> {
    if (err) *err = why;
    return std::nullopt;
  };
  if (!wallet_) return fail("No wallet loaded.");
  const auto own_decoded = finalis::address::decode(wallet_->address);
  const auto decoded_to = reveal_data ? own_decoded : finalis::address::decode(destination.toStdString());
  if (!decoded_to || !own_decoded) return fail("Address data is invalid.");
  if (reveal_data && (reveal_data->empty() || reveal_data->size() > finalis::kTimedRevealMaxDataBytes)) {
    return fail(QString("Sealed data must be 1 to %1 bytes.").arg(finalis::kTimedRevealMaxDataBytes));
  }
  // The envelope names the next block's committee epoch; opening past that epoch is a long lock.
  const auto& network = network_by_name(wallet_->network_name);
  const std::uint64_t epoch_blocks = std::max<std::uint64_t>(1, network.committee_epoch_blocks);
  const std::uint64_t next_height = tip_height_ + 1;
  const std::uint64_t delay = send_unlock_delay_spin_ ? static_cast<std::uint64_t>(send_unlock_delay_spin_->value()) : 2;
  PreparedTimedSend out;
  out.unlock_height = next_height + delay;

  // The named epoch's keys, from the first endpoint that has them; the key root is checked locally.
  // Their count prices the envelope.
  QString last_err = "No lightserver endpoint is configured.";
  for (const auto& endpoint : configured_lightserver_endpoints()) {
    std::string rpc_err;
    const auto committee = lightserver::rpc_get_committee_bls_keys(endpoint.toStdString(), next_height, &rpc_err);
    if (!committee) {
      last_err = QString::fromStdString(rpc_err);
      continue;
    }
    if (finalis::consensus::committee_bls_key_root(committee->keys) != committee->root || committee->keys.empty()) {
      last_err = "Endpoint returned an inconsistent committee key set.";
      continue;
    }
    out.committee_keys = committee->keys;
    out.committee_root = committee->root;
    break;
  }
  if (out.committee_keys.empty()) {
    return fail("Could not load the committee keys for block " + QString::number(next_height) + ": " + last_err);
  }
  const auto terms_for = [&](std::size_t body_bytes, std::string* terms_err) {
    return finalis::consensus::timed_lock_terms(
        next_height, out.unlock_height, epoch_blocks,
        finalis::timed_envelope_bytes_bound(out.committee_keys.size(), body_bytes), terms_err);
  };
  std::string terms_err;
  const std::size_t reveal_bytes = reveal_data ? finalis::kTimedRevealTagBytes + reveal_data->size() : 0;
  const auto terms = terms_for(reveal_bytes, &terms_err);
  if (!terms) return fail(QString::fromStdString(terms_err));
  out.terms = *terms;
  out.committee_epoch = terms->committee_epoch;

  std::size_t reserved_excluded = 0;
  std::size_t pending_reserved_excluded = 0;
  std::size_t onboarding_reserved_excluded = 0;
  QString prev_err;
  auto available_prevs =
      send_available_prevs(&reserved_excluded, &pending_reserved_excluded, &onboarding_reserved_excluded, &prev_err);
  if (!available_prevs) return fail(prev_err.isEmpty() ? "No spendable finalized inputs are currently available." : prev_err);
  // A sealed transfer and its envelope spend plain coins only (a height-locked coin would fail settlement).
  std::erase_if(*available_prevs, [](const auto& c) { return !finalis::is_p2pkh_script_pubkey(c.second.script_pubkey); });
  std::string plan_err;
  std::optional<TimedSendPlan> plan;
  const std::uint64_t bond = finalis::consensus::kTxTimedMinForfeitBond;
  if (reveal_data) {
    const auto coin = finalis::select_timed_fee_coin(*available_prevs, terms->prepaid_fee, bond, &plan_err);
    if (coin) plan = TimedSendPlan{*coin, {}, coin->second.value - terms->prepaid_fee - bond};
  } else {
    std::uint64_t prepaid = 0;
    plan = finalis::plan_timed_p2pkh_send_priced(
        *available_prevs, finalis::address::p2pkh_script_pubkey(decoded_to->pubkey_hash),
        finalis::address::p2pkh_script_pubkey(own_decoded->pubkey_hash), amount_units, send_fee_units(kSendSizeEstimateBytes),
        bond,
        [&](std::size_t body_bytes) -> std::optional<std::uint64_t> {
          const auto t = terms_for(body_bytes, nullptr);
          return t ? std::optional<std::uint64_t>(t->prepaid_fee) : std::nullopt;
        },
        &prepaid, &plan_err);
    out.terms.prepaid_fee = prepaid;
  }
  if (!plan) return fail(QString::fromStdString(plan_err));
  out.plan = std::move(*plan);
  return out;
}

void WalletWindow::read_sealed_data() {
  const QString title = "Read Sealed Data";
  // The txid most likely wanted is the one just copied (e.g. from the send confirmation).
  QString suggested = QApplication::clipboard()->text().trimmed();
  if (!decode_hex32_string(suggested.toStdString())) suggested.clear();
  bool ok = false;
  const QString txid = QInputDialog::getText(this, title, "Sealed-data transaction id:", QLineEdit::Normal, suggested, &ok).trimmed();
  if (!ok || txid.isEmpty()) return;
  const auto parsed = decode_hex32_string(txid.toStdString());
  if (!parsed) {
    QMessageBox::warning(this, title, "Not a transaction id (64 hex characters).");
    return;
  }
  std::string rpc_err;
  QString used_endpoint;
  std::optional<lightserver::TimedRevealView> reveal;
  for (const QString& endpoint : ordered_lightserver_endpoints()) {
    reveal = lightserver::rpc_get_timed_reveal(endpoint.toStdString(), *parsed, &rpc_err);
    if (reveal) {
      used_endpoint = endpoint;
      break;
    }
  }
  if (!reveal) {
    QMessageBox::warning(this, title,
                         rpc_err.empty() ? QString("No configured lightserver answered.") : QString::fromStdString(rpc_err));
    return;
  }
  if (!reveal->revealed) {
    QMessageBox::information(this, title,
                             "Not published yet: the data is sealed until the block after its unlock height is final, "
                             "or this is not a sealed-data transaction.");
    return;
  }
  const QByteArray raw(reinterpret_cast<const char*>(reveal->data.data()), static_cast<qsizetype>(reveal->data.size()));
  const QString text = QString::fromUtf8(raw);
  const bool printable_utf8 = text.toUtf8() == raw && std::none_of(text.begin(), text.end(), [](QChar c) {
                                return c.category() == QChar::Other_Control && c != '\n' && c != '\t';
                              });
  QString body = QString("Published in block %1 (reported by %2), %3 bytes.\n\n")
                     .arg(reveal->height)
                     .arg(display_lightserver_endpoint(used_endpoint))
                     .arg(reveal->data.size());
  body += printable_utf8 ? text : QString("Hex:\n") + QString::fromStdString(hex_encode(reveal->data));
  QMessageBox box(QMessageBox::Information, title, body, QMessageBox::Ok, this);
  box.setTextInteractionFlags(Qt::TextSelectableByMouse);
  box.exec();
}

void WalletWindow::cancel_timed_send() {
  if (!ensure_wallet_loaded("Cancel Time-Locked Send")) return;
  WalletStore::State state;
  if (!store_.load(&state)) {
    QMessageBox::warning(this, "Cancel Time-Locked Send", "Unable to load local wallet state.");
    return;
  }
  // Only transfers that have not opened yet (they open in block unlock + 1).
  std::vector<WalletStore::TimedSendRecord> open;
  QStringList labels;
  for (const auto& record : state.timed_sends) {
    if (!record.cancel_txid_hex.empty() || record.unlock_height + 1 <= tip_height_) continue;
    labels << QString("%1 to %2, opens in block %3")
                  .arg(format_coin_amount(record.amount))
                  .arg(elide_middle(QString::fromStdString(record.recipient)))
                  .arg(record.unlock_height + 1);
    open.push_back(record);
  }
  if (open.empty()) {
    QMessageBox::information(this, "Cancel Time-Locked Send", "No pending time-locked send to cancel.");
    return;
  }
  bool ok = false;
  const QString chosen = QInputDialog::getItem(this, "Cancel Time-Locked Send", "Pending time-locked send:", labels, 0, false, &ok);
  if (!ok) return;
  const auto record = open[static_cast<std::size_t>(labels.indexOf(chosen))];
  const bool envelope_pending = std::find(local_sent_txids_.begin(), local_sent_txids_.end(), record.timed_txid_hex) !=
                                local_sent_txids_.end();
  QString confirm = QString("Spend the coins of this transfer back to your wallet before block %1?\n\n"
                            "Once it is in a block, cancelling forfeits its bond (%2).")
                        .arg(record.unlock_height + 1)
                        .arg(format_coin_amount(record.forfeit_bond));
  if (envelope_pending) {
    confirm += "\n\nIts envelope is not in a block yet: the wallet also spends its fee coin, which keeps the bond if "
               "that spend is finalized first.";
  }
  if (QMessageBox::question(this, "Cancel Time-Locked Send", confirm, QMessageBox::Yes | QMessageBox::No,
                            QMessageBox::No) != QMessageBox::Yes) {
    return;
  }
  const auto raw_txid = decode_hex32_string(record.timed_txid_hex);
  if (raw_txid) cancel_pending_send(*raw_txid);
}

// Spends the send's own coins back to this wallet in ONE transaction. Two transactions without a common
// coin would not conflict with each other, so one could be finalized together with the send.
void WalletWindow::cancel_pending_send(const Hash32& txid) {
  const QString title = "Cancel Send";
  std::string err;
  QString refresh_err;
  if (!wallet_ || !reload_pending_sends(&err) || !refresh_finalized_send_state(&refresh_err)) {
    QMessageBox::warning(this, title, err.empty() ? refresh_err : "Nothing was sent: " + QString::fromStdString(err));
    return;
  }
  const auto* target = pending_sends_.find(txid);
  if (target == nullptr) {
    QMessageBox::information(this, title, "This send is finished or is not recorded. Check the history.");
    return;
  }
  std::set<OutPoint> wanted;
  if (!target->inputs_done) {
    for (const auto& c : target->inputs) wanted.insert(c.outpoint);
  }
  if (!target->body_done) {
    for (const auto& c : target->body_inputs) wanted.insert(c.outpoint);
  }
  std::vector<std::pair<OutPoint, TxOut>> coins;
  std::uint64_t total = 0;
  for (const auto& utxo : utxos_) {
    const auto coin_txid = decode_hex32_string(utxo.txid_hex);
    if (!coin_txid || !wanted.contains(OutPoint{*coin_txid, utxo.vout})) continue;
    coins.push_back({OutPoint{*coin_txid, utxo.vout}, TxOut{utxo.value, utxo.script_pubkey}});
    total += utxo.value;
  }
  if (coins.empty() || coins.size() != wanted.size()) {
    QMessageBox::warning(this, title,
                         "Its coins are not all available. It may just have been finalized, or it spends confidential "
                         "coins, which cannot be cancelled here. You can still send the same transaction again.");
    return;
  }
  auto key = load_wallet_key(&err);
  const auto own = finalis::address::decode(wallet_->address);
  const auto chain_domain = signing_chain_domain();
  const auto fee = send_fee_units(kSendSizeEstimateBytes + 150 * coins.size());
  if (!key || !own || !chain_domain || total <= fee) {
    QMessageBox::warning(this, title,
                         !key                ? QString::fromStdString(err)
                         : !own || !chain_domain ? QString("Not connected to a verified endpoint.")
                                                 : QString("Its coins do not cover the fee."));
    return;
  }
  const auto privkey = key_bytes(key->privkey);  // wiped on scope exit
  const auto tx = finalis::build_signed_p2pkh_tx_multi_input(
      *chain_domain, coins, privkey.bytes,
      {TxOut{total - fee, finalis::address::p2pkh_script_pubkey(own->pubkey_hash)}}, &err);
  if (!tx) {
    QMessageBox::warning(this, title, "Could not build the cancelling spend: " + QString::fromStdString(err));
    return;
  }
  std::vector<OutPoint> inputs;
  for (const auto& [op, _] : coins) inputs.push_back(op);
  QString used_endpoint;
  const auto report = record_and_broadcast(make_pending_send(tx->serialize(), inputs), txid, &used_endpoint);
  if (!report.pending) {
    const std::string reason = !report.attempted                         ? "nothing was sent: " + report.error
                               : !report.answer.error_message.empty() ? report.answer.error_message
                                                                      : report.answer.error;
    QMessageBox::warning(this, title, "Not cancelled: " + QString::fromStdString(reason));
    return;
  }
  const std::string cancel_txid_hex = hex_encode32(tx->txid());
  local_sent_txids_.push_back(cancel_txid_hex);
  pending_wallet_spends_[cancel_txid_hex] = inputs;
  (void)store_.add_sent_txid(cancel_txid_hex);
  (void)store_.upsert_pending_spend(cancel_txid_hex, inputs, tip_height_,
                                    static_cast<std::uint64_t>(QDateTime::currentMSecsSinceEpoch()));
  // timed_sends keeps the lock selectable: until this spend is final, it can still open.
  mark_refresh_state_changed();
  save_wallet_local_state();
  append_local_event(QString("[pending] cancelling send %1 (%2)")
                         .arg(elide_middle(QString::fromStdString(hex_encode32(txid)), 12))
                         .arg(elide_middle(QString::fromStdString(cancel_txid_hex), 12)));
  refresh_chain_state(false);
  show_send_inline_status(report.outcome == lightserver::BroadcastOutcome::Sent
                              ? QString("Cancelling spend submitted, not final. Until it is, either one can go through.")
                              : QString("The result of the cancelling spend is unknown. Either one can go through."));
}

void WalletWindow::manage_pending_sends() {
  const QString title = "Unfinished Sends";
  if (ensure_wallet_loaded(title) == nullptr) return;
  if (std::string err; !reload_pending_sends(&err)) {
    QMessageBox::warning(this, title, "Nothing can be sent: " + QString::fromStdString(err));
    return;
  }
  if (pending_sends_.pending().empty()) {
    QMessageBox::information(this, title, "There are no unfinished sends.");
    return;
  }
  QStringList labels;
  std::vector<Hash32> txids;
  for (const auto& p : pending_sends_.pending()) {
    labels << QString("%1. %2 to %3 (%4)")
                  .arg(labels.size() + 1)
                  .arg(format_coin_amount(p.amount))
                  .arg(p.recipient.empty() ? QString("this wallet or data") : elide_middle(QString::fromStdString(p.recipient)))
                  .arg(elide_middle(QString::fromStdString(hex_encode32(p.txid)), 10));
    txids.push_back(p.txid);
  }
  bool ok = false;
  const QString chosen = QInputDialog::getItem(this, title, "These can still go through:", labels, 0, false, &ok);
  if (!ok) return;
  const Hash32 txid = txids[static_cast<std::size_t>(labels.indexOf(chosen))];
  QMessageBox box(QMessageBox::Question, title,
                  "Send Again sends the same signed transaction, so it is paid at most once.\n\n"
                  "Cancel Send spends its coins back to you. It is cancelled only once that spend is final. "
                  "Cancelling a time lock that is already in a block loses its bond.",
                  QMessageBox::Close, this);
  auto* resend = box.addButton("Send Again", QMessageBox::AcceptRole);
  auto* cancel = box.addButton("Cancel Send", QMessageBox::DestructiveRole);
  box.exec();
  if (box.clickedButton() == cancel) {
    const auto* p = pending_sends_.find(txid);
    if (p != nullptr && p->unlock_height != 0 && p->inputs_done &&
        QMessageBox::warning(this, title, "This time lock is in a block. Cancelling it loses its bond. Continue?",
                             QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) {
      return;
    }
    cancel_pending_send(txid);
    return;
  }
  if (box.clickedButton() != resend) return;
  std::string err;
  auto file = PendingSendsFile::open(pending_sends_path(wallet_->file_path), &err);
  if (file == nullptr) {
    QMessageBox::warning(this, title, "Nothing was sent: " + QString::fromStdString(err));
    return;
  }
  QString used_endpoint;
  const auto report = resend_pending(file.get(), txid, [&](const Bytes& raw) {
    std::string send_err;
    return broadcast_to_endpoints(raw, &send_err, &used_endpoint);
  });
  pending_sends_ = file->sends;
  file.reset();
  if (report.outcome == lightserver::BroadcastOutcome::Sent) {
    show_send_inline_status("The same transaction was submitted again, not final.");
  } else {
    const std::string reason = !report.attempted ? report.error : report.answer.error;
    QMessageBox::information(this, title,
                             QString("It stays recorded and can still go through. Last answer: %1")
                                 .arg(QString::fromStdString(reason)));
  }
  refresh_chain_state(false);
}

std::optional<std::vector<std::pair<OutPoint, TxOut>>> WalletWindow::send_available_prevs(std::size_t* reserved_excluded,
                                                                                           std::size_t* pending_reserved_excluded,
                                                                                           std::size_t* onboarding_reserved_excluded,
                                                                                           QString* err) {
  if (reserved_excluded) *reserved_excluded = 0;
  if (pending_reserved_excluded) *pending_reserved_excluded = 0;
  if (onboarding_reserved_excluded) *onboarding_reserved_excluded = 0;
  if (std::string sends_err; !reload_pending_sends(&sends_err)) {
    if (err) *err = QString("Nothing can be sent: %1").arg(QString::fromStdString(sends_err));
    return std::nullopt;
  }
  QString refresh_err;
  if (!refresh_finalized_send_state(&refresh_err)) {
    if (err) *err = refresh_err;
    return std::nullopt;
  }
  std::vector<std::pair<OutPoint, TxOut>> available_prevs;
  available_prevs.reserve(utxos_.size());
  std::set<OutPoint> reserved_for_onboarding;
  if (auto db_path = inferred_local_db_path(); db_path.has_value()) {
    finalis::storage::DB db;
    if (db.open(*db_path)) {
      std::string err_status;
      auto key = load_wallet_key(&err_status);
      if (key) {
        auto blob = db.get_validator_onboarding_record(key->pubkey);
        if (blob.has_value()) {
          auto record = finalis::onboarding::ValidatorOnboardingService::parse_record(*blob);
          if (record.has_value() && record->selected_inputs_reserved &&
              !finalis::onboarding::validator_onboarding_state_terminal(record->state)) {
            for (const auto& input : record->selected_inputs) reserved_for_onboarding.insert(input.outpoint);
          }
        }
      }
    }
  }
  const auto wallet_reserved = pending_wallet_reserved_outpoints();
  std::optional<std::array<std::uint8_t, 20>> own_pkh;
  if (!wallet_.has_value()) {  // never: refresh_finalized_send_state checked it
    if (err) *err = "Wallet is not loaded.";
    return std::nullopt;
  }
  if (const auto own = finalis::address::decode(wallet_->address); own.has_value()) {
    own_pkh.emplace();
    std::copy(own->pubkey_hash.begin(), own->pubkey_hash.end(), own_pkh->begin());
  }
  for (const auto& utxo : utxos_) {
    auto txid = decode_hex32_string(utxo.txid_hex);
    if (!txid) continue;
    const OutPoint op{*txid, utxo.vout};
    if (reserved_for_onboarding.find(op) != reserved_for_onboarding.end()) {
      if (reserved_excluded) *reserved_excluded += 1;
      if (onboarding_reserved_excluded) *onboarding_reserved_excluded += 1;
      continue;
    }
    if (wallet_reserved.find(op) != wallet_reserved.end()) {
      if (reserved_excluded) *reserved_excluded += 1;
      if (pending_reserved_excluded) *pending_reserved_excluded += 1;
      continue;
    }
    // Height-locked coins become spendable from their unlock height (or at once for their owner).
    if (!own_pkh || !finalis::script_spendable_by(utxo.script_pubkey, *own_pkh, tip_height_ + 1)) continue;
    available_prevs.push_back({op, TxOut{utxo.value, utxo.script_pubkey}});
  }
  if (available_prevs.empty() && err) {
    const std::size_t pending_reserved = pending_reserved_excluded ? *pending_reserved_excluded : 0;
    const std::size_t onboarding_reserved = onboarding_reserved_excluded ? *onboarding_reserved_excluded : 0;
    if (pending_reserved > 0 || onboarding_reserved > 0) {
      QString detail = "No spendable finalized inputs are currently free.";
      const QString note = send_reservation_note(pending_reserved, onboarding_reserved);
      if (!note.isEmpty()) detail += "\n" + note;
      detail += "\nWait for finalization or cancel the in-progress flow before sending again.";
      *err = detail;
    } else {
      *err = "No spendable finalized inputs are currently available.";
    }
  }
  return available_prevs;
}

std::set<OutPoint> WalletWindow::pending_wallet_reserved_outpoints() const {
  std::set<OutPoint> out = pending_sends_.unavailable();
  for (const auto& [_, inputs] : pending_wallet_spends_) {
    out.insert(inputs.begin(), inputs.end());
  }
  return out;
}

bool WalletWindow::refresh_finalized_send_state(QString* err) {
  if (!wallet_) {
    if (err) *err = "Wallet is not loaded.";
    return false;
  }
  const QStringList endpoints = ordered_lightserver_endpoints();
  if (endpoints.isEmpty()) {
    clear_lightserver_runtime_status();
    update_connection_views();
    if (err) *err = "Configure at least one lightserver endpoint first.";
    return false;
  }
  clear_lightserver_runtime_status();
  last_refresh_endpoint_.clear();
  std::optional<lightserver::RpcStatusView> status;
  std::optional<lightserver::AddressValidationView> validated_address;
  std::optional<std::vector<lightserver::UtxoView>> utxos;
  std::vector<EndpointObservation> observations;

  const auto now = std::chrono::steady_clock::now();
  const bool can_reuse_probes = (now - last_probe_time_) < std::chrono::seconds(30) &&
                                last_endpoint_probe_results_.size() == static_cast<std::size_t>(endpoints.size()) &&
                                std::equal(endpoints.begin(), endpoints.end(), last_endpoint_probe_results_.begin(),
                                           [](const QString& ep, const WalletWindow::EndpointProbeResult& probe) { return ep == probe.endpoint; });

  if (can_reuse_probes) {
    for (const auto& probe : last_endpoint_probe_results_) {
      if (!probe.healthy) {
        record_lightserver_failure(probe.endpoint, probe.error);
        if (observations.size() < 3) {
          observations.push_back(EndpointObservation{probe.endpoint, {}, {}, {}, 0, {}, {}, {}, true, false, false, probe.error});
        }
        continue;
      }
      if (observations.size() < 3 && probe.status.has_value()) {
        const auto& endpoint_status = *probe.status;
        observations.push_back(EndpointObservation{probe.endpoint,
                                                   QString::fromStdString(endpoint_status.chain.network_name),
                                                   QString::fromStdString(endpoint_status.chain.network_id_hex),
                                                   QString::fromStdString(endpoint_status.chain.genesis_hash_hex),
                                                   endpoint_status.tip_height,
                                                   QString::fromStdString(endpoint_status.transition_hash),
                                                   QString::fromStdString(endpoint_status.binary_version),
                                                   QString::fromStdString(endpoint_status.wallet_api_version),
                                                   endpoint_status.chain_id_ok,
                                                   endpoint_status.bootstrap_sync_incomplete,
                                                   endpoint_status.peer_height_disagreement,
                                                   {}});
      }
      status = probe.status;
      validated_address = probe.validated_address;
      utxos = probe.utxos;
      last_refresh_endpoint_ = probe.endpoint;
      record_lightserver_success(probe.endpoint, false);  // assume not fallback for send
      break;
    }
  } else {
    for (int i = 0; i < endpoints.size(); ++i) {
      const QString endpoint = endpoints[i];
      std::string rpc_err;
      auto endpoint_status = lightserver::rpc_get_status(endpoint.toStdString(), &rpc_err);
      if (!endpoint_status) {
        record_lightserver_failure(endpoint, QString::fromStdString(rpc_err));
        if (observations.size() < 3) {
          observations.push_back(EndpointObservation{endpoint, {}, {}, {}, 0, {}, {}, {}, true, false, false,
                                                     QString::fromStdString(rpc_err)});
        }
        continue;
      }
      if (observations.size() < 3) {
        observations.push_back(EndpointObservation{endpoint,
                                                   QString::fromStdString(endpoint_status->chain.network_name),
                                                   QString::fromStdString(endpoint_status->chain.network_id_hex),
                                                   QString::fromStdString(endpoint_status->chain.genesis_hash_hex),
                                                   endpoint_status->tip_height,
                                                   QString::fromStdString(endpoint_status->transition_hash),
                                                   QString::fromStdString(endpoint_status->binary_version),
                                                   QString::fromStdString(endpoint_status->wallet_api_version),
                                                   endpoint_status->chain_id_ok,
                                                   endpoint_status->bootstrap_sync_incomplete,
                                                   endpoint_status->peer_height_disagreement,
                                                   {}});
      }
      if (auto mismatch = endpoint_chain_mismatch_reason(*endpoint_status, QString::fromStdString(wallet_->network_name))) {
        record_lightserver_failure(endpoint, *mismatch);
        continue;
      }
      auto endpoint_address = lightserver::rpc_validate_address(endpoint.toStdString(), wallet_->address, &rpc_err);
      if (!endpoint_address) {
        record_lightserver_failure(endpoint, QString::fromStdString(rpc_err));
        continue;
      }
      if (!endpoint_address->valid) {
        record_lightserver_failure(endpoint, QString("wallet address invalid: %1").arg(QString::fromStdString(endpoint_address->error)));
        continue;
      }
      if (!endpoint_address->server_network_match || !endpoint_address->has_scripthash) {
        record_lightserver_failure(endpoint, "wallet address does not match backend network");
        continue;
      }
      auto endpoint_utxos = lightserver::rpc_get_utxos(endpoint.toStdString(), endpoint_address->scripthash, &rpc_err);
      if (!endpoint_utxos) {
        record_lightserver_failure(endpoint, QString::fromStdString(rpc_err));
        continue;
      }
      status = endpoint_status;
      validated_address = endpoint_address;
      utxos = endpoint_utxos;
      last_refresh_endpoint_ = endpoint;
      record_lightserver_success(endpoint, i > 0);
      break;
    }
  }
  const QStringList crosscheck_endpoints = endpoints.mid(0, std::min(3, endpoints.size()));
  for (const QString& endpoint : crosscheck_endpoints) {
    const auto already = std::find_if(observations.begin(), observations.end(),
                                      [&](const EndpointObservation& obs) { return obs.endpoint == endpoint; });
    if (already != observations.end()) continue;
    if (can_reuse_probes) {
      const auto probe_it = std::find_if(last_endpoint_probe_results_.begin(), last_endpoint_probe_results_.end(),
                                         [&](const WalletWindow::EndpointProbeResult& probe) { return probe.endpoint == endpoint; });
      if (probe_it != last_endpoint_probe_results_.end() && probe_it->status.has_value()) {
        const auto& endpoint_status = *probe_it->status;
        observations.push_back(EndpointObservation{endpoint,
                                                   QString::fromStdString(endpoint_status.chain.network_name),
                                                   QString::fromStdString(endpoint_status.chain.network_id_hex),
                                                   QString::fromStdString(endpoint_status.chain.genesis_hash_hex),
                                                   endpoint_status.tip_height,
                                                   QString::fromStdString(endpoint_status.transition_hash),
                                                   QString::fromStdString(endpoint_status.binary_version),
                                                   QString::fromStdString(endpoint_status.wallet_api_version),
                                                   endpoint_status.chain_id_ok,
                                                   endpoint_status.bootstrap_sync_incomplete,
                                                   endpoint_status.peer_height_disagreement,
                                                   {}});
        continue;
      }
    }
    std::string rpc_err;
    auto endpoint_status = lightserver::rpc_get_status(endpoint.toStdString(), &rpc_err);
    if (!endpoint_status) {
      observations.push_back(EndpointObservation{endpoint, {}, {}, {}, 0, {}, {}, {}, true, false, false,
                                                 QString::fromStdString(rpc_err)});
      continue;
    }
    observations.push_back(EndpointObservation{endpoint,
                                               QString::fromStdString(endpoint_status->chain.network_name),
                                               QString::fromStdString(endpoint_status->chain.network_id_hex),
                                               QString::fromStdString(endpoint_status->chain.genesis_hash_hex),
                                               endpoint_status->tip_height,
                                               QString::fromStdString(endpoint_status->transition_hash),
                                               QString::fromStdString(endpoint_status->binary_version),
                                               QString::fromStdString(endpoint_status->wallet_api_version),
                                               endpoint_status->chain_id_ok,
                                               endpoint_status->bootstrap_sync_incomplete,
                                               endpoint_status->peer_height_disagreement,
                                               {}});
  }
  update_crosscheck_summary(observations);
  if (!status || !validated_address || !utxos) {
    update_connection_views();
    if (err) {
      *err = last_lightserver_error_.isEmpty() ? "No healthy lightserver endpoint was available." : last_lightserver_error_;
    }
    return false;
  }

  current_chain_name_ = QString::fromStdString(status->chain.network_name);
  current_transition_hash_ = QString::fromStdString(status->transition_hash);
  current_network_id_ = QString::fromStdString(status->chain.network_id_hex);
  current_genesis_hash_ = QString::fromStdString(status->chain.genesis_hash_hex);
  current_binary_version_ = QString::fromStdString(status->binary_version);
  current_wallet_api_version_ = QString::fromStdString(status->wallet_api_version);
  current_peer_height_disagreement_ = status->peer_height_disagreement;
  current_bootstrap_sync_incomplete_ = status->bootstrap_sync_incomplete;
  current_finalized_lag_ = status->finalized_lag ? std::optional<qulonglong>(*status->finalized_lag) : std::nullopt;
  last_refresh_text_ = QDateTime::currentDateTime().toString("yyyy-MM-dd hh:mm:ss");
  tip_height_ = status->tip_height;
  base_fee_per_kib_ = std::max<std::uint64_t>(1, status->base_fee_per_kib);
  // The coins about to be spent are proven like the background refresh's; unproven ones are dropped.
  EndpointClaims claims;
  claims.endpoint = last_refresh_endpoint_.toStdString();
  claims.tip_height = status->tip_height;
  for (const auto& utxo : *utxos) {
    claims.utxos.push_back(ClaimedUtxo{OutPoint{utxo.txid, utxo.vout}, utxo.value, utxo.script_pubkey, utxo.height});
  }
  VerifiedBalance balance;
  {
    std::unique_lock<std::mutex> lock;
    LightVerifier* verifier = nullptr;
    if (light_verifier_slot_) {
      lock = std::unique_lock<std::mutex>(light_verifier_slot_->mu);
      if (light_verifier_slot_->verifier.has_value()) verifier = &*light_verifier_slot_->verifier;
    }
    balance = verify_claimed_balance(verifier, {claims}, {}, {claims.endpoint});
    if (!verifier && light_verifier_slot_) balance.detail = light_verifier_slot_->unavailable;
  }
  for (const auto& [endpoint, what] : balance.misbehaving) {
    record_lightserver_failure(QString::fromStdString(endpoint),
                               QString("failed verification: %1").arg(QString::fromStdString(what)));
  }
  balance_verified_ = balance.verified;
  balance_verified_height_ = balance.height;
  balance_verification_detail_ = QString::fromStdString(balance.detail);
  utxos_.clear();
  for (const auto& utxo : balance.utxos) {
    utxos_.push_back(WalletUtxo{
        .txid_hex = hex_encode32(utxo.outpoint.txid),
        .vout = utxo.outpoint.index,
        .value = utxo.value,
        .height = utxo.height,
        .script_pubkey = utxo.script_pubkey,
    });
  }
  update_wallet_views();
  update_connection_views();
  return true;
}

void WalletWindow::mark_refresh_state_changed() { ++refresh_state_version_; }

namespace {

// Finalized txs in (from_height, through_height] touching any of `keys`, in (height, txid) order.
bool find_confidential_history(const std::string& endpoint, const std::vector<Hash32>& keys, std::uint64_t from_height,
                               std::uint64_t through_height, std::set<std::pair<std::uint64_t, Hash32>>* found,
                               std::string* err) {
  constexpr std::size_t kKeysPerCall = 1024;  // lightserver kMaxConfidentialHistoryKeys
  for (std::size_t begin = 0; begin < keys.size(); begin += kKeysPerCall) {
    const std::vector<Hash32> chunk(keys.begin() + static_cast<std::ptrdiff_t>(begin),
                                    keys.begin() + static_cast<std::ptrdiff_t>(std::min(keys.size(), begin + kKeysPerCall)));
    std::optional<lightserver::HistoryCursor> cursor;
    if (from_height > 0) cursor = lightserver::HistoryCursor{from_height - 1, Hash32{}};
    while (true) {
      auto page = lightserver::rpc_get_confidential_history_page(endpoint, chunk, 200, cursor, err);
      if (!page) return false;
      const auto& history_page = *page;
      bool past_end = false;
      for (const auto& item : history_page.items) {
        if (item.height > through_height) {
          past_end = true;
          break;
        }
        if (item.height >= from_height) found->emplace(item.height, item.txid);
      }
      if (past_end || !history_page.has_more) break;
      if (!history_page.next_start_after.has_value()) {
        if (err) *err = "confidential history pagination cursor was missing";
        return false;
      }
      cursor = history_page.next_start_after;
    }
  }
  return true;
}

// Transactions touching the wallet's confidential keys, as any of `endpoints` lists them: one server
// cannot hide a payment another reports. The first endpoint must answer, and every transaction it lists
// must load; one listed only by another server that no server can produce is skipped, so a lying server
// cannot stall the scan. Imported outputs are proven against the finalized state on the next refresh.
bool scan_confidential_history(const std::vector<std::string>& endpoints, const std::vector<Hash32>& keys,
                               std::uint64_t from_height, std::uint64_t through_height,
                               std::vector<std::pair<Hash32, Bytes>>* txs, std::string* err) {
  if (endpoints.empty()) return false;
  std::set<std::pair<std::uint64_t, Hash32>> primary;
  if (!find_confidential_history(endpoints.front(), keys, from_height, through_height, &primary, err)) return false;
  std::set<std::pair<std::uint64_t, Hash32>> found = primary;
  for (std::size_t i = 1; i < endpoints.size(); ++i) {
    std::string other_err;
    (void)find_confidential_history(endpoints[i], keys, from_height, through_height, &found, &other_err);
  }
  for (const auto& entry : found) {
    std::optional<lightserver::TxView> view;
    for (const auto& endpoint : endpoints) {
      std::string tx_err;
      view = lightserver::rpc_get_tx(endpoint, entry.second, &tx_err);
      if (view.has_value()) break;
      if (err && primary.contains(entry)) *err = tx_err;
    }
    if (!view.has_value()) {
      if (primary.contains(entry)) return false;
      continue;
    }
    txs->emplace_back(entry.second, std::move(view->tx_bytes));
  }
  return true;
}

}  // namespace

WalletWindow::RefreshResult WalletWindow::build_refresh_result(const RefreshRequest& request, BackgroundThreads& threads) {
  RefreshResult result;
  std::optional<lightserver::RpcStatusView> status;
  std::optional<lightserver::AddressValidationView> validated_address;
  std::optional<std::vector<lightserver::UtxoView>> utxos;
  QString active_endpoint;
  QString last_error;

  const QString wallet_address = request.wallet_address;
  const QString wallet_network_name = request.wallet_network_name;

  const auto probe_endpoint = [wallet_address, wallet_network_name](const QString& endpoint) {
    WalletWindow::EndpointProbeResult probe;
    probe.endpoint = endpoint;
    std::string err;
    auto endpoint_status = lightserver::rpc_get_status(endpoint.toStdString(), &err);
    if (!endpoint_status) {
      probe.error = QString::fromStdString(err);
      return probe;
    }
    probe.status = endpoint_status;
    if (auto mismatch = endpoint_chain_mismatch_reason(*endpoint_status, wallet_network_name)) {
      probe.error = *mismatch;
      return probe;
    }
    auto endpoint_address = lightserver::rpc_validate_address(endpoint.toStdString(), wallet_address.toStdString(), &err);
    if (!endpoint_address) {
      probe.error = QString::fromStdString(err);
      return probe;
    }
    if (!endpoint_address->valid) {
      probe.error = QString("wallet address invalid: %1").arg(QString::fromStdString(endpoint_address->error));
      return probe;
    }
    if (!endpoint_address->server_network_match || !endpoint_address->has_scripthash) {
      probe.error = "wallet address does not match backend network";
      return probe;
    }
    auto endpoint_utxos = lightserver::rpc_get_utxos(endpoint.toStdString(), endpoint_address->scripthash, &err);
    if (!endpoint_utxos) {
      probe.error = QString::fromStdString(err);
      return probe;
    }
    probe.validated_address = endpoint_address;
    probe.utxos = endpoint_utxos;
    probe.healthy = true;
    return probe;
  };

  struct ProbeSharedState {
    std::mutex mu;
    std::condition_variable cv;
    std::size_t done_count = 0;
    bool healthy_found = false;
    std::vector<WalletWindow::EndpointProbeResult> results;
  };

  auto state = std::make_shared<ProbeSharedState>();
  state->results.resize(request.endpoints.size());

  if (request.endpoints.empty()) {
    result.error = "No healthy lightserver endpoint was available.";
    return result;
  }

  for (int i = 0; i < request.endpoints.size(); ++i) {
    const QString endpoint = request.endpoints[i];
    const bool spawned = threads.spawn([state, i, endpoint, probe_endpoint]() mutable {
      auto probe = probe_endpoint(endpoint);
      {
        std::lock_guard<std::mutex> lock(state->mu);
        state->results[i] = std::move(probe);
        if (state->results[i].healthy) state->healthy_found = true;
        state->done_count += 1;
      }
      state->cv.notify_one();
    });
    if (!spawned) {  // window shutting down: count the probe as done (empty result) so the wait ends
      std::lock_guard<std::mutex> lock(state->mu);
      state->done_count += 1;
    }
  }

  // Probe threads (owned by the window's registry) may still be writing after an early
  // healthy_found wake-up, so only read a snapshot taken under the lock.
  std::vector<WalletWindow::EndpointProbeResult> probe_results;
  {
    std::unique_lock<std::mutex> lock(state->mu);
    state->cv.wait(lock, [&] { return state->healthy_found || state->done_count == request.endpoints.size(); });
    // Coins are combined across servers (one honest server reveals a coin another hides), so the
    // others get a moment once one has answered.
    state->cv.wait_for(lock, std::chrono::seconds(3), [&] { return state->done_count == request.endpoints.size(); });
    probe_results = state->results;
  }
  if (threads.shutting_down()) {
    result.error = "Wallet is shutting down.";
    return result;
  }

  for (int i = 0; i < static_cast<int>(probe_results.size()); ++i) {
    const auto& probe = probe_results[i];
    if (probe.endpoint.isEmpty()) continue;
    if (!probe.healthy) {
      const QString qerr = probe.error.isEmpty() ? "probe failed" : probe.error;
      result.endpoint_failures.push_back({probe.endpoint, qerr});
      if (result.observations.size() < 3) {
        result.observations.push_back(EndpointObservation{probe.endpoint, {}, {}, {}, 0, {}, {}, {}, true, false, false, qerr});
      }
      last_error = qerr;
      continue;
    }
    if (!status.has_value()) {
      if (result.observations.size() < 3) {
        const auto& endpoint_status = *probe.status;
        result.observations.push_back(EndpointObservation{
            probe.endpoint,
            QString::fromStdString(endpoint_status.chain.network_name),
            QString::fromStdString(endpoint_status.chain.network_id_hex),
            QString::fromStdString(endpoint_status.chain.genesis_hash_hex),
            endpoint_status.tip_height,
            QString::fromStdString(endpoint_status.transition_hash),
            QString::fromStdString(endpoint_status.binary_version),
            QString::fromStdString(endpoint_status.wallet_api_version),
            endpoint_status.chain_id_ok,
            endpoint_status.bootstrap_sync_incomplete,
            endpoint_status.peer_height_disagreement,
            {}});
      }
      status = probe.status;
      validated_address = probe.validated_address;
      utxos = probe.utxos;
      active_endpoint = probe.endpoint;
      result.endpoint_success = std::make_pair(probe.endpoint, i > 0);
    }
  }
  const QStringList crosscheck_endpoints = request.endpoints.mid(0, std::min(3, request.endpoints.size()));
  for (const QString& endpoint : crosscheck_endpoints) {
    const auto already = std::find_if(result.observations.begin(), result.observations.end(),
                                      [&](const EndpointObservation& obs) { return obs.endpoint == endpoint; });
    if (already != result.observations.end()) continue;

    const auto probe_it = std::find_if(probe_results.begin(), probe_results.end(),
                                       [&](const EndpointProbeResult& probe) { return probe.endpoint == endpoint; });
    if (probe_it != probe_results.end()) {
      if (probe_it->status.has_value()) {
        const auto& endpoint_status = *probe_it->status;
        result.observations.push_back(EndpointObservation{
            endpoint,
            QString::fromStdString(endpoint_status.chain.network_name),
            QString::fromStdString(endpoint_status.chain.network_id_hex),
            QString::fromStdString(endpoint_status.chain.genesis_hash_hex),
            endpoint_status.tip_height,
            QString::fromStdString(endpoint_status.transition_hash),
            QString::fromStdString(endpoint_status.binary_version),
            QString::fromStdString(endpoint_status.wallet_api_version),
            endpoint_status.chain_id_ok,
            endpoint_status.bootstrap_sync_incomplete,
            endpoint_status.peer_height_disagreement,
            {}});
      } else {
        const QString qerr = probe_it->error.isEmpty() ? "probe failed" : probe_it->error;
        result.observations.push_back(EndpointObservation{endpoint, {}, {}, {}, 0, {}, {}, {}, true, false, false, qerr});
      }
      continue;
    }

    std::string err;
    auto endpoint_status = lightserver::rpc_get_status(endpoint.toStdString(), &err);
    if (!endpoint_status) {
      result.observations.push_back(EndpointObservation{endpoint, {}, {}, {}, 0, {}, {}, {}, true, false, false,
                                                        QString::fromStdString(err)});
      continue;
    }
    result.observations.push_back(EndpointObservation{
        endpoint,
        QString::fromStdString(endpoint_status->chain.network_name),
        QString::fromStdString(endpoint_status->chain.network_id_hex),
        QString::fromStdString(endpoint_status->chain.genesis_hash_hex),
        endpoint_status->tip_height,
        QString::fromStdString(endpoint_status->transition_hash),
        QString::fromStdString(endpoint_status->binary_version),
        QString::fromStdString(endpoint_status->wallet_api_version),
        endpoint_status->chain_id_ok,
        endpoint_status->bootstrap_sync_incomplete,
        endpoint_status->peer_height_disagreement,
        {}});
  }
  if (!status || !validated_address || !utxos) {
    result.error = last_error.isEmpty() ? "No healthy lightserver endpoint was available." : last_error;
    return result;
  }

  result.success = true;
  result.status = status;
  result.active_endpoint = active_endpoint;

  // Every healthy server's coins, kept only where validator signatures back them.
  std::vector<EndpointClaims> claims;
  std::vector<std::string> proof_endpoints{active_endpoint.toStdString()};
  for (const auto& probe : probe_results) {
    if (!probe.healthy || !probe.status.has_value() || !probe.utxos.has_value()) continue;
    EndpointClaims endpoint_claims;
    endpoint_claims.endpoint = probe.endpoint.toStdString();
    endpoint_claims.tip_height = probe.status->tip_height;
    for (const auto& utxo : *probe.utxos) {
      endpoint_claims.utxos.push_back(
          ClaimedUtxo{OutPoint{utxo.txid, utxo.vout}, utxo.value, utxo.script_pubkey, utxo.height});
    }
    if (probe.endpoint == active_endpoint) {
      claims.insert(claims.begin(), std::move(endpoint_claims));
    } else {
      proof_endpoints.push_back(endpoint_claims.endpoint);
      claims.push_back(std::move(endpoint_claims));
    }
  }
  const auto& slot = request.light_verifier;
  std::vector<std::pair<OutPoint, Bytes>> confidential;
  if (slot) {
    std::map<OutPoint, Bytes> leaves;
    {
      std::lock_guard<std::mutex> lock(slot->mu);
      leaves = slot->confidential_leaves;
    }
    for (const auto& op : request.confidential_unspent) {
      auto it = leaves.find(op);
      if (it == leaves.end()) {
        // Any server's copy will do: the proof decides whether this output is in the finalized state.
        std::string err;
        if (const auto view = lightserver::rpc_get_tx(active_endpoint.toStdString(), op.txid, &err)) {
          if (auto leaf = utxo_leaf_for_output(view->tx_bytes, op.index)) it = leaves.emplace(op, std::move(*leaf)).first;
        }
      }
      if (it != leaves.end()) confidential.push_back(*it);
    }
  }
  VerifiedBalance balance;
  {
    std::unique_lock<std::mutex> lock;
    LightVerifier* verifier = nullptr;
    if (slot) {
      lock = std::unique_lock<std::mutex>(slot->mu);
      if (slot->verifier.has_value()) verifier = &*slot->verifier;
    }
    balance = verify_claimed_balance(verifier, claims, confidential, proof_endpoints);
    if (verifier) {
      std::string prove_err;
      for (const auto& endpoint : proof_endpoints) {
        result.pending_evidence = prove_coins(verifier, endpoint, request.coins_to_prove, &prove_err);
        if (result.pending_evidence.size() == request.coins_to_prove.size()) break;
      }
    } else if (!LightVerifier::for_network(finalis::network_by_name(wallet_network_name.toStdString())).has_value()) {
      // No genesis to verify against. The probe read the tip before the coin list.
      std::set<OutPoint> listed;
      for (const auto& u : *utxos) listed.insert(OutPoint{u.txid, u.vout});
      result.pending_evidence = listed_evidence(request.coins_to_prove, listed, status->tip_height);
    }
    if (verifier) {
      result.light_verifier_state = verifier->save();
      for (std::size_t i = 0; i < balance.confidential.size(); ++i) {
        if (balance.confidential[i] == UtxoProofStatus::Unspent) slot->confidential_leaves[confidential[i].first] = confidential[i].second;
      }
    } else if (slot && !slot->unavailable.empty()) {
      balance.detail = slot->unavailable;
    }
  }
  result.balance_verified = balance.verified;
  result.balance_verified_height = balance.height;
  result.balance_verification_detail = QString::fromStdString(balance.detail);
  for (const auto& [endpoint, what] : balance.misbehaving) {
    result.endpoint_failures.push_back({QString::fromStdString(endpoint), QString("failed verification: %1").arg(QString::fromStdString(what))});
  }
  std::vector<OutPoint> proven_spent_confidential;
  for (std::size_t i = 0; i < balance.confidential.size(); ++i) {
    if (balance.confidential[i] == UtxoProofStatus::Spent) proven_spent_confidential.push_back(confidential[i].first);
  }
  for (const auto& utxo : balance.utxos) {
    result.utxos.push_back(WalletUtxo{
        .txid_hex = hex_encode32(utxo.outpoint.txid),
        .vout = utxo.outpoint.index,
        .value = utxo.value,
        .height = utxo.height,
        .script_pubkey = utxo.script_pubkey,
    });
  }

  const bool tip_changed =
      status->tip_height != request.previous_tip_height ||
      QString::fromStdString(status->transition_hash) != request.previous_transition_hash;
  std::set<std::string> sent_index(request.local_sent_txids.begin(), request.local_sent_txids.end());
  std::vector<ChainRecord> finalized_records;
  std::set<std::string> finalized_seen;
  auto next_summary_cache = request.finalized_tx_summary_cache;
  for (const auto& rec : request.current_chain_records) {
    if (rec.status.trimmed().toUpper() != "FINALIZED") continue;
    finalized_records.push_back(rec);
    finalized_seen.insert(rec.txid.toStdString());
  }

  std::optional<lightserver::HistoryCursor> history_cursor;
  if (request.finalized_history_cursor_height.has_value() && request.finalized_history_cursor_txid.has_value()) {
    auto cursor_txid = decode_hex32_string(*request.finalized_history_cursor_txid);
    if (cursor_txid) history_cursor = lightserver::HistoryCursor{*request.finalized_history_cursor_height, *cursor_txid};
  }

  const auto append_history_record =
      [&](const lightserver::DetailedHistoryEntry& entry, std::vector<WalletStore::FinalizedHistoryRecord>* persisted_out) {
        const std::string txid_hex = hex_encode32(entry.txid);
        QString kind;
        QString detail;
        if (auto cached = next_summary_cache.find(txid_hex); cached != next_summary_cache.end()) {
          kind = cached->second.first;
          detail = cached->second.second;
        } else {
          kind = QString::fromStdString(entry.direction);
          detail = QString::fromStdString(entry.detail);
          if (sent_index.count(txid_hex) != 0) {
            kind = "sent";
            if (entry.net_amount < 0) detail = QString("%1 net").arg(format_coin_amount(static_cast<std::uint64_t>(-entry.net_amount)));
          }
          if (kind.isEmpty()) kind = sent_index.count(txid_hex) ? "sent" : "activity";
          if (detail.isEmpty()) detail = QString("tx %1").arg(elide_middle(QString::fromStdString(txid_hex), 10));
          if (sent_index.count(txid_hex) != 0) {
            detail += " · replaces earlier local pending send";
          }
          next_summary_cache[txid_hex] = {kind, detail};
        }
        const QString txid_q = QString::fromStdString(txid_hex);
        finalized_records.push_back(ChainRecord{"FINALIZED", kind.toUpper(), detail, txid_q, QString::number(entry.height), txid_q,
                                                QString("Height: %1\nTransaction: %2\nAmount/Detail: %3")
                                                    .arg(entry.height)
                                                    .arg(txid_q)
                                                    .arg(detail)});
        finalized_seen.insert(txid_hex);
        if (persisted_out) {
          persisted_out->push_back(WalletStore::FinalizedHistoryRecord{
              .txid_hex = txid_hex,
              .height = entry.height,
              .kind = kind.toLower().toStdString(),
              .detail = detail.toStdString(),
          });
        }
      };

  const auto run_full_rebuild = [&]() -> bool {
    finalized_records.clear();
    finalized_seen.clear();
    std::vector<WalletStore::FinalizedHistoryRecord> persisted_records;
    next_summary_cache.clear();
    std::optional<lightserver::HistoryCursor> page_cursor;
    std::optional<lightserver::HistoryCursor> last_processed;
    while (true) {
      std::string rpc_err;
      auto page = lightserver::rpc_get_history_page_detailed(active_endpoint.toStdString(), validated_address->scripthash, 200,
                                                             page_cursor, &rpc_err);
      if (!page) {
        result.error = QString("Wallet history refresh failed.\n\nLast error: %1").arg(QString::fromStdString(rpc_err));
        result.success = false;
        return false;
      }
      for (const auto& entry : page->items) {
        append_history_record(entry, &persisted_records);
        last_processed = lightserver::HistoryCursor{entry.height, entry.txid};
      }
      if (!page->has_more) {
        result.history_persist_mode = HistoryPersistMode::Replace;
        result.history_records = persisted_records;
        result.update_history_cursor = true;
        result.finalized_history_cursor_height =
            last_processed ? std::optional<std::uint64_t>(last_processed->height) : std::nullopt;
        result.finalized_history_cursor_txid =
            last_processed ? std::optional<std::string>(hex_encode32(last_processed->txid)) : std::nullopt;
        break;
      }
      if (!page->next_start_after.has_value()) {
        result.error = "Wallet history pagination cursor was missing.";
        result.success = false;
        return false;
      }
      page_cursor = page->next_start_after;
    }
    return true;
  };

  bool full_rebuild = finalized_records.empty() || !history_cursor.has_value();
  if (!tip_changed && !finalized_records.empty()) full_rebuild = false;
  if (full_rebuild) {
    if (!run_full_rebuild()) return result;
  } else if (tip_changed) {
    std::vector<WalletStore::FinalizedHistoryRecord> appended_records;
    auto page_cursor = history_cursor;
    std::optional<lightserver::HistoryCursor> last_processed = history_cursor;
    bool incremental_rebuilt = false;
    while (true) {
      std::string rpc_err;
      auto page = lightserver::rpc_get_history_page_detailed(active_endpoint.toStdString(), validated_address->scripthash, 200,
                                                             page_cursor, &rpc_err);
      if (!page) {
        result.finalized_history_cursor_height.reset();
        result.finalized_history_cursor_txid.reset();
        result.update_history_cursor = true;
        if (!run_full_rebuild()) return result;
        break;
      }
      for (const auto& entry : page->items) {
        const std::string txid_hex = hex_encode32(entry.txid);
        if (finalized_seen.find(txid_hex) != finalized_seen.end()) {
          result.finalized_history_cursor_height.reset();
          result.finalized_history_cursor_txid.reset();
          result.update_history_cursor = true;
          if (!run_full_rebuild()) return result;
          incremental_rebuilt = true;
          break;
        }
        append_history_record(entry, &appended_records);
        last_processed = lightserver::HistoryCursor{entry.height, entry.txid};
      }
      if (incremental_rebuilt) break;
      if (!page->has_more) {
        if (!appended_records.empty()) {
          result.history_persist_mode = HistoryPersistMode::Append;
          result.history_records = appended_records;
        }
        result.update_history_cursor = true;
        if (last_processed.has_value()) {
          result.finalized_history_cursor_height = last_processed->height;
          result.finalized_history_cursor_txid = hex_encode32(last_processed->txid);
        } else {
          result.finalized_history_cursor_height = request.finalized_history_cursor_height;
          result.finalized_history_cursor_txid = request.finalized_history_cursor_txid;
        }
        break;
      }
      if (!page->next_start_after.has_value()) {
        result.finalized_history_cursor_height.reset();
        result.finalized_history_cursor_txid.reset();
        result.update_history_cursor = true;
        if (!run_full_rebuild()) return result;
        break;
      }
      page_cursor = page->next_start_after;
    }
  } else {
    result.finalized_history_cursor_height = request.finalized_history_cursor_height;
    result.finalized_history_cursor_txid = request.finalized_history_cursor_txid;
  }

  std::map<std::string, std::vector<OutPoint>> pending_spends = request.pending_wallet_spends;
  std::vector<std::string> remaining_sent_txids;
  std::set<std::string> remove_pending;
  std::set<std::string> remove_sent;
  std::vector<OutPoint> spent_confidential_outpoints;
  std::vector<std::pair<Hash32, Bytes>> finalized_sent_txs;
  remaining_sent_txids.reserve(request.local_sent_txids.size());
  const std::uint64_t now_ms = static_cast<std::uint64_t>(QDateTime::currentMSecsSinceEpoch());
  for (const auto& txid_hex : request.local_sent_txids) {
    bool finalized_direct = finalized_seen.count(txid_hex) != 0;
    if (!finalized_direct) {
      auto txid = decode_hex32_string(txid_hex);
      if (txid) {
        std::string rpc_err;
        auto tx_status = lightserver::rpc_get_tx_status(active_endpoint.toStdString(), *txid, &rpc_err);
        if (tx_status.has_value()) {
          finalized_direct = tx_status->finalized;
          // not_found is no reason to drop it: another node can still hold it (apply_pending_evidence).
        }
      }
    }
    if (finalized_direct) {
      const auto pending_it = pending_spends.find(txid_hex);
      if (pending_it != pending_spends.end()) {
        spent_confidential_outpoints.insert(spent_confidential_outpoints.end(), pending_it->second.begin(), pending_it->second.end());
      }
      if (auto txid = decode_hex32_string(txid_hex); txid.has_value()) {
        std::string rpc_err;
        if (auto view = lightserver::rpc_get_tx(active_endpoint.toStdString(), *txid, &rpc_err); view.has_value()) {
          finalized_sent_txs.emplace_back(*txid, std::move(view->tx_bytes));
        }
      }
      pending_spends.erase(txid_hex);
      remove_pending.insert(txid_hex);
      remove_sent.insert(txid_hex);
      finalized_seen.insert(txid_hex);
      continue;
    }
    remaining_sent_txids.push_back(txid_hex);
  }
  for (auto it = pending_spends.begin(); it != pending_spends.end();) {
    if (finalized_seen.count(it->first) == 0) {
      ++it;
      continue;
    }
    remove_pending.insert(it->first);
    it = pending_spends.erase(it);
  }

  std::vector<ChainRecord> chain_records = finalized_records;
  for (const auto& txid_hex : remaining_sent_txids) {
    if (finalized_seen.count(txid_hex)) continue;
    const QString txid_q = QString::fromStdString(txid_hex);
    chain_records.push_back(ChainRecord{
        "PENDING",
        "SENT",
        "submitted, not final",
        txid_q,
        "awaiting finalized inclusion",
        txid_q,
        QString("Transaction: %1\nState: submitted, not final (awaiting finalized inclusion)\nLocal reservation: selected finalized inputs remain reserved until this transaction finalizes or is superseded.")
            .arg(txid_q),
    });
  }

  if (!request.confidential_history_keys.empty()) {
    const std::uint64_t from_height =
        request.confidential_scanned_through_height ? *request.confidential_scanned_through_height + 1 : 0;
    std::vector<std::pair<Hash32, Bytes>> scan_txs;
    std::string scan_err;
    if (from_height > status->tip_height) {
      result.confidential_scan_cursor =
          WalletStore::ConfidentialScanCursor{request.confidential_key_set_fingerprint, status->tip_height};
    } else if (scan_confidential_history(
                   std::vector<std::string>(proof_endpoints.begin(),
                                            proof_endpoints.begin() + static_cast<std::ptrdiff_t>(std::min<std::size_t>(2, proof_endpoints.size()))),
                   request.confidential_history_keys, from_height, status->tip_height, &scan_txs, &scan_err)) {
      result.confidential_scan_txs = std::move(scan_txs);
      result.confidential_scan_cursor =
          WalletStore::ConfidentialScanCursor{request.confidential_key_set_fingerprint, status->tip_height};
    }
  }

  result.chain_records = normalize_chain_records_for_display(chain_records);
  result.finalized_tx_summary_cache = std::move(next_summary_cache);
  result.pending_wallet_spends = std::move(pending_spends);
  result.local_sent_txids = std::move(remaining_sent_txids);
  result.remove_pending_txids.assign(remove_pending.begin(), remove_pending.end());
  result.remove_sent_txids.assign(remove_sent.begin(), remove_sent.end());
  result.mark_spent_confidential_outpoints = std::move(spent_confidential_outpoints);
  result.mark_spent_confidential_outpoints.insert(result.mark_spent_confidential_outpoints.end(),
                                                  proven_spent_confidential.begin(), proven_spent_confidential.end());
  result.finalized_sent_txs = std::move(finalized_sent_txs);
  {
    std::lock_guard<std::mutex> lock(state->mu);
    result.probe_results = state->results;
  }
  return result;
}

void WalletWindow::apply_refresh_result(std::uint64_t generation, std::uint64_t base_state_version, bool interactive,
                                        RefreshResult result) {
  if (!should_apply_refresh_result(generation, refresh_generation_, base_state_version, refresh_state_version_)) return;

  last_endpoint_probe_results_ = result.probe_results;
  last_probe_time_ = std::chrono::steady_clock::now();
  if (!result.light_verifier_state.empty()) {
    QSettings settings(kSettingsOrg, kSettingsApp);
    settings.setValue(network_settings_key("light_verifier_state"),
                      QByteArray(reinterpret_cast<const char*>(result.light_verifier_state.data()),
                                 static_cast<int>(result.light_verifier_state.size()))
                          .toBase64());
  }

  clear_lightserver_runtime_status();
  for (const auto& [endpoint, error] : result.endpoint_failures) record_lightserver_failure(endpoint, error);
  if (result.endpoint_success.has_value()) record_lightserver_success(result.endpoint_success->first, result.endpoint_success->second);
  update_crosscheck_summary(result.observations);

  if (!result.success || !result.status.has_value()) {
    refresh_in_flight_ = should_keep_refresh_indicator(generation, refresh_generation_);
    update_connection_views();
    if (interactive) {
      QMessageBox::warning(this, "Refresh",
                           result.error.isEmpty() ? "No healthy lightserver endpoint was available."
                                                  : result.error);
    }
    return;
  }

  current_chain_name_ = QString::fromStdString(result.status->chain.network_name);
  current_transition_hash_ = QString::fromStdString(result.status->transition_hash);
  current_network_id_ = QString::fromStdString(result.status->chain.network_id_hex);
  current_genesis_hash_ = QString::fromStdString(result.status->chain.genesis_hash_hex);
  current_binary_version_ = QString::fromStdString(result.status->binary_version);
  current_wallet_api_version_ = QString::fromStdString(result.status->wallet_api_version);
  current_lightserver_status_ = *result.status;
  current_peer_height_disagreement_ = result.status->peer_height_disagreement;
  current_bootstrap_sync_incomplete_ = result.status->bootstrap_sync_incomplete;
  current_finalized_lag_ =
      result.status->finalized_lag ? std::optional<qulonglong>(*result.status->finalized_lag) : std::nullopt;
  last_refresh_text_ = QDateTime::currentDateTime().toString("yyyy-MM-dd hh:mm:ss");
  tip_height_ = result.status->tip_height;
  balance_verified_ = result.balance_verified;
  balance_verified_height_ = result.balance_verified_height;
  balance_verification_detail_ = result.balance_verification_detail;
  utxos_ = std::move(result.utxos);
  chain_records_ = std::move(result.chain_records);
  local_sent_txids_ = std::move(result.local_sent_txids);
  pending_wallet_spends_ = std::move(result.pending_wallet_spends);
  apply_pending_evidence(result.pending_evidence);
  finalized_history_cursor_height_ = result.finalized_history_cursor_height;
  finalized_history_cursor_txid_ = result.finalized_history_cursor_txid;
  finalized_tx_summary_cache_ = std::move(result.finalized_tx_summary_cache);
  WalletStore::WalletSnapshot snapshot;
  snapshot.chain_network_name = result.status->chain.network_name;
  snapshot.transition_hash = result.status->transition_hash;
  snapshot.network_id_hex = result.status->chain.network_id_hex;
  snapshot.genesis_hash_hex = result.status->chain.genesis_hash_hex;
  snapshot.binary_version = result.status->binary_version;
  snapshot.wallet_api_version = result.status->wallet_api_version;
  snapshot.last_refresh_text = last_refresh_text_.toStdString();
  snapshot.last_successful_endpoint = last_successful_lightserver_endpoint_.toStdString();
  snapshot.tip_height = result.status->tip_height;
  if (result.status->finalized_lag.has_value()) snapshot.finalized_lag = result.status->finalized_lag;
  snapshot.peer_height_disagreement = result.status->peer_height_disagreement;
  snapshot.bootstrap_sync_incomplete = result.status->bootstrap_sync_incomplete;
  snapshot.utxos.reserve(utxos_.size());
  for (const auto& utxo : utxos_) {
    snapshot.utxos.push_back(WalletStore::SnapshotUtxoRecord{
        .txid_hex = utxo.txid_hex,
        .vout = utxo.vout,
        .value = utxo.value,
        .height = utxo.height,
        .script_pubkey = utxo.script_pubkey,
    });
  }
  (void)store_.set_wallet_snapshot(snapshot);

  if (result.history_persist_mode == HistoryPersistMode::Replace) {
    (void)store_.replace_finalized_history(result.history_records);
  } else if (result.history_persist_mode == HistoryPersistMode::Append && !result.history_records.empty()) {
    (void)store_.append_finalized_history(result.history_records);
  }
  if (result.update_history_cursor) {
    (void)store_.set_history_cursor(finalized_history_cursor_height_, finalized_history_cursor_txid_);
  }
  for (const auto& txid : result.remove_sent_txids) {
    const QString line = QString("[finalized] pending send finalized %1")
                             .arg(elide_middle(QString::fromStdString(txid), 12));
    local_history_lines_.push_back(line);
    (void)store_.append_local_event(line.toStdString());
  }
  for (const auto& outpoint : result.mark_spent_confidential_outpoints) {
    (void)store_.set_confidential_coin_spent(hex_encode32(outpoint.txid), outpoint.index, true);
  }
  for (const auto& [txid, tx_bytes] : result.finalized_sent_txs) {
    const auto any = parse_any_tx(tx_bytes);
    if (!any || !std::holds_alternative<TxV2>(*any)) continue;
    std::size_t already = 0;
    if (import_confidential_outputs(std::get<TxV2>(*any), txid, &already) > 0) {
      append_local_event(QString("[confidential] imported change of finalized send %1")
                             .arg(elide_middle(QString::fromStdString(hex_encode32(txid)), 12)));
    }
  }
  bool rescan_needed = false;
  if (result.confidential_scan_cursor.has_value()) {
    std::size_t imported = 0;
    std::size_t spent = 0;
    for (const auto& [txid, tx_bytes] : result.confidential_scan_txs) {
      const auto any = parse_any_tx(tx_bytes);
      if (!any || !std::holds_alternative<TxV2>(*any)) continue;
      const auto& tx = std::get<TxV2>(*any);
      std::size_t already = 0;
      imported += import_confidential_outputs(tx, txid, &already);
      WalletStore::State state;
      if (!store_.load(&state)) continue;
      for (const auto& outpoint : confidential_coins_spent_by(tx, state)) {
        if (store_.set_confidential_coin_spent(hex_encode32(outpoint.txid), outpoint.index, true)) ++spent;
      }
    }
    if (imported > 0 || spent > 0) {
      append_local_event(QString("[confidential] chain scan: %1 coin(s) found, %2 marked spent").arg(imported).arg(spent));
    }
    (void)store_.set_confidential_scan_cursor(*result.confidential_scan_cursor);
    // An import past the old request window derives new keys: scan again, from height 0, with them.
    WalletStore::State state;
    if (store_.load(&state)) {
      rescan_needed = confidential_scan_key_set_fingerprint(confidential_scan_history_keys(state)) !=
                      result.confidential_scan_cursor->key_set_fingerprint;
    }
  }
  for (const auto& txid : result.remove_pending_txids) {
    (void)store_.remove_pending_spend(txid);
    (void)store_.remove_pending_tx_status(txid);
    pending_tx_status_cache_.erase(QString::fromStdString(txid));
  }
  for (const auto& txid : result.remove_sent_txids) {
    (void)store_.remove_sent_txid(txid);
    (void)store_.remove_pending_tx_status(txid);
    pending_tx_status_cache_.erase(QString::fromStdString(txid));
  }
  refresh_in_flight_ = should_keep_refresh_indicator(generation, refresh_generation_);
  mark_refresh_state_changed();

  load_wallet_local_state();
  update_wallet_views();
  render_history_view();
  update_connection_views();
  if (interactive) {
    const QString message =
        last_refresh_used_fallback_
            ? QString("Wallet state refreshed using fallback lightserver %1.")
                  .arg(display_lightserver_endpoint(last_successful_lightserver_endpoint_))
            : QString("Wallet state refreshed from %1.")
                  .arg(display_lightserver_endpoint(last_successful_lightserver_endpoint_));
    statusBar()->showMessage(message, 3000);
  }
  maybe_discover_lightservers();
  if (rescan_needed) {
    QPointer<WalletWindow> self(this);
    QTimer::singleShot(0, this, [self]() {
      if (self) self->refresh_chain_state(false);
    });
  }
}

void WalletWindow::maybe_discover_lightservers() {
  constexpr int kMaxDiscovered = 16;
  constexpr std::size_t kMaxProbesPerRound = 8;
  if (lightserver_discovery_in_flight_ || last_successful_lightserver_endpoint_.isEmpty()) return;
  const qint64 now_secs = QDateTime::currentSecsSinceEpoch();
  if (last_lightserver_discovery_secs_ != 0 && now_secs - last_lightserver_discovery_secs_ < 30 * 60) return;
  // The chain is the one this binary embeds, not whatever the servers say.
  const auto& network = finalis::network_by_name(active_network_);
  const auto embedded = finalis::genesis::embedded_genesis_for(network.name);
  if (!embedded) return;
  const Hash32 chain_domain = chain_domain_from_ids(network.network_id, embedded->hash);
  const bool allow_private = finalis::wallet::wallet_network_is_testnet(active_network_);
  last_lightserver_discovery_secs_ = now_secs;
  lightserver_discovery_in_flight_ = true;
  const std::string source = last_successful_lightserver_endpoint_.toStdString();
  QStringList known = configured_lightserver_endpoints();
  known.append(discovered_lightserver_endpoints_);
  const QString network_key = network_settings_key("discovered_lightservers");
  QPointer<WalletWindow> self(this);
  const bool spawned = background_threads_.spawn([self, source, known, chain_domain, allow_private, network_key]() {
    std::string err;
    QStringList verified;
    if (auto listed = lightserver::rpc_get_lightserver_endpoints(source, &err)) {
      std::shuffle(listed->begin(), listed->end(), std::mt19937_64(std::random_device{}()));
      std::size_t probes = 0;
      const auto now = static_cast<std::uint64_t>(QDateTime::currentSecsSinceEpoch());
      for (const auto& a : *listed) {
        const QString url = normalize_lightserver_endpoint(QString::fromStdString(a.url));
        if (url.isEmpty() || known.contains(url) || verified.contains(url)) continue;
        if (probes++ >= kMaxProbesPerRound) break;
        std::string why;
        if (lightserver::probe_announced_endpoint(a, chain_domain, allow_private, now, &why)) {
          verified.push_back(url);
        }
      }
    }
    QMetaObject::invokeMethod(
        self,
        [self, verified, network_key]() {
          if (!self) return;
          self->lightserver_discovery_in_flight_ = false;
          if (network_key != self->network_settings_key("discovered_lightservers")) return;  // network switched
          bool changed = false;
          for (const auto& url : verified) {
            if (self->discovered_lightserver_endpoints_.size() >= kMaxDiscovered) break;
            if (!self->discovered_lightserver_endpoints_.contains(url)) {
              self->discovered_lightserver_endpoints_.push_back(url);
              changed = true;
            }
          }
          if (!changed) return;
          QSettings settings(kSettingsOrg, kSettingsApp);
          settings.setValue(network_key, self->discovered_lightserver_endpoints_);
          self->update_connection_views();
          self->statusBar()->showMessage(QString("Found %1 new public lightserver(s) on the network.").arg(verified.size()), 4000);
        },
        Qt::QueuedConnection);
  });
  if (!spawned) lightserver_discovery_in_flight_ = false;
}

void WalletWindow::refresh_chain_state(bool interactive) {
  if (!wallet_) {
    if (interactive) statusBar()->showMessage("Open or create a wallet first.", 4000);
    return;
  }
  const QStringList endpoints = ordered_lightserver_endpoints();
  if (endpoints.isEmpty()) {
    clear_lightserver_runtime_status();
    update_connection_views();
    if (interactive) QMessageBox::warning(this, "Refresh", "Configure at least one lightserver endpoint first.");
    return;
  }
  clear_lightserver_runtime_status();
  refresh_in_flight_ = true;
  update_connection_views();
  update_wallet_views();
  statusBar()->showMessage("Refreshing finalized state...", 1500);

  const std::uint64_t generation = ++refresh_generation_;
  const std::uint64_t base_state_version = refresh_state_version_;
  RefreshRequest request;
  request.wallet_address = QString::fromStdString(wallet_->address);
  request.wallet_network_name = QString::fromStdString(wallet_->network_name);
  request.endpoints = endpoints;
  request.previous_tip_height = tip_height_;
  request.previous_transition_hash = current_transition_hash_;
  request.current_chain_records = chain_records_;
  request.local_sent_txids = local_sent_txids_;
  request.pending_wallet_spends = pending_wallet_spends_;
  if (reload_pending_sends(nullptr)) request.coins_to_prove = pending_sends_.coins_to_prove();
  if (wallet_) {
    WalletStore::State local_state;
    if (store_.load(&local_state)) {
      for (const auto& coin : local_state.confidential_coins) {
        auto txid = decode_hex32_string(coin.txid_hex);
        if (!coin.spent && txid) request.confidential_unspent.push_back(OutPoint{*txid, coin.vout});
      }
      if (!confidential_storage_locked_) request.confidential_history_keys = confidential_scan_history_keys(local_state);
      request.confidential_key_set_fingerprint = confidential_scan_key_set_fingerprint(request.confidential_history_keys);
      if (local_state.confidential_scan_cursor.has_value() &&
          local_state.confidential_scan_cursor->key_set_fingerprint == request.confidential_key_set_fingerprint) {
        request.confidential_scanned_through_height = local_state.confidential_scan_cursor->scanned_through_height;
      }
    }
  }
  request.finalized_history_cursor_height = finalized_history_cursor_height_;
  request.finalized_history_cursor_txid = finalized_history_cursor_txid_;
  request.finalized_tx_summary_cache = finalized_tx_summary_cache_;
  request.light_verifier = light_verifier_slot_;

  QPointer<WalletWindow> self(this);
  // The registry joins this thread before it is destroyed, so the raw pointer stays valid.
  background_threads_.spawn([self, threads = &background_threads_, generation, base_state_version, interactive,
                             request = std::move(request)]() mutable {
    auto result = WalletWindow::build_refresh_result(request, *threads);
    QMetaObject::invokeMethod(
        self,
        [self, generation, base_state_version, interactive, result = std::move(result)]() mutable {
          if (!self) return;
          self->apply_refresh_result(generation, base_state_version, interactive, std::move(result));
        },
        Qt::QueuedConnection);
  });
}

std::optional<WalletWindow::LoadedWallet> WalletWindow::load_wallet_file(const QString& path, const QString& passphrase) {
  finalis::keystore::ValidatorKey key;
  std::string err;
  if (!finalis::keystore::load_validator_keystore(path.toStdString(), passphrase.toStdString(), &key, &err)) {
    QMessageBox::warning(this, "Open Wallet", QString::fromStdString(err));
    return std::nullopt;
  }

  LoadedWallet loaded;
  loaded.file_path = path.toStdString();
  loaded.passphrase = passphrase.toStdString();
  loaded.network_name = key.network_name;
  loaded.address = key.address;
  loaded.pubkey_hex = finalis::hex_encode(finalis::Bytes(key.pubkey.begin(), key.pubkey.end()));
  bind_wallet_to_active_network(loaded);
  return loaded;
}

std::optional<QString> WalletWindow::prompt_passphrase(const QString& title, bool confirm) const {
  bool ok = false;
  const QString pass = QInputDialog::getText(const_cast<WalletWindow*>(this), title, "Passphrase",
                                             QLineEdit::Password, "", &ok);
  if (!ok) return std::nullopt;
  if (!confirm) return pass;
  QString confirm_pass = QInputDialog::getText(const_cast<WalletWindow*>(this), title, "Confirm passphrase",
                                               QLineEdit::Password, "", &ok);
  OnScopeExit wipe_confirm{[&] { wipe_qstring(confirm_pass); }};
  if (!ok) return std::nullopt;
  if (pass != confirm_pass) {
    QMessageBox::warning(const_cast<WalletWindow*>(this), title, "Passphrases do not match.");
    return std::nullopt;
  }
  return pass;
}

WalletWindow::LoadedWallet* WalletWindow::ensure_wallet_loaded(const QString& action_name) {
  if (wallet_.has_value()) return &*wallet_;
  QMessageBox::information(this, action_name, "Open, create, or import a wallet first.");
  return nullptr;
}

std::optional<finalis::keystore::ValidatorKey> WalletWindow::load_wallet_key(std::string* err) const {
  if (!wallet_) {
    if (err) *err = "wallet not loaded";
    return std::nullopt;
  }
  finalis::keystore::ValidatorKey key;
  if (!finalis::keystore::load_validator_keystore(wallet_->file_path, wallet_->passphrase, &key, err)) return std::nullopt;
  return key;
}

std::optional<std::string> WalletWindow::inferred_local_db_path() const {
  if (!wallet_) return std::nullopt;
  return finalis::onboarding::infer_node_db_path_from_wallet_file(wallet_->file_path);
}

void WalletWindow::create_wallet() {
  const QString path = QFileDialog::getSaveFileName(this, "Create Wallet", QDir::homePath() + "/finalis-wallet.json",
                                                    "Wallet files (*.json)");
  if (path.isEmpty()) return;
  const auto passphrase = prompt_passphrase("Create Wallet", true);
  if (!passphrase.has_value()) return;

  finalis::keystore::ValidatorKey key;
  std::string err;
  if (!finalis::keystore::create_validator_keystore(path.toStdString(), passphrase->toStdString(), active_network_,
                                                      finalis::keystore::hrp_for_network(active_network_), std::nullopt, &key,
                                                      &err)) {
    QMessageBox::warning(this, "Create Wallet", QString::fromStdString(err));
    return;
  }

  LoadedWallet loaded;
  loaded.file_path = path.toStdString();
  loaded.passphrase = passphrase->toStdString();
  loaded.network_name = key.network_name;
  loaded.address = key.address;
  loaded.pubkey_hex = finalis::hex_encode(finalis::Bytes(key.pubkey.begin(), key.pubkey.end()));
  wallet_ = loaded;
  (void)open_wallet_store();
  load_wallet_local_state();
  update_wallet_views();
  render_history_view();
  append_local_event("Created wallet at " + path);
  refresh_chain_state(false);
  statusBar()->showMessage("Wallet created.", 3000);
}

void WalletWindow::open_wallet() {
  const QString path = QFileDialog::getOpenFileName(this, "Open Wallet", QDir::homePath(), "Wallet files (*.json)");
  if (path.isEmpty()) return;
  const auto passphrase = prompt_passphrase("Open Wallet", false);
  if (!passphrase.has_value()) return;
  auto loaded = load_wallet_file(path, *passphrase);
  if (!loaded) return;
  wallet_ = *loaded;
  (void)open_wallet_store();
  load_wallet_local_state();
  update_wallet_views();
  render_history_view();
  append_local_event("Opened wallet " + path);
  refresh_chain_state(false);
  statusBar()->showMessage("Wallet opened.", 3000);
}

void WalletWindow::import_wallet() {
  const QString path = QFileDialog::getSaveFileName(this, "Import Wallet", QDir::homePath() + "/finalis-wallet.json",
                                                    "Wallet files (*.json)");
  if (path.isEmpty()) return;
  bool ok = false;
  const QString privkey_hex = QInputDialog::getText(this, "Import Wallet", "Private key (32-byte hex)",
                                                    QLineEdit::Normal, "", &ok);
  if (!ok || privkey_hex.trimmed().isEmpty()) return;
  auto seed = decode_hex32_string(privkey_hex.trimmed().toStdString());
  if (!seed) {
    QMessageBox::warning(this, "Import Wallet", "Private key must be exactly 32 bytes in hex.");
    return;
  }
  const auto passphrase = prompt_passphrase("Import Wallet", true);
  if (!passphrase.has_value()) return;

  finalis::keystore::ValidatorKey key;
  std::string err;
  if (!finalis::keystore::create_validator_keystore(path.toStdString(), passphrase->toStdString(), active_network_,
                                                      finalis::keystore::hrp_for_network(active_network_), seed, &key, &err)) {
    QMessageBox::warning(this, "Import Wallet", QString::fromStdString(err));
    return;
  }

  LoadedWallet loaded;
  loaded.file_path = path.toStdString();
  loaded.passphrase = passphrase->toStdString();
  loaded.network_name = key.network_name;
  loaded.address = key.address;
  loaded.pubkey_hex = finalis::hex_encode(finalis::Bytes(key.pubkey.begin(), key.pubkey.end()));
  wallet_ = loaded;
  (void)open_wallet_store();
  // Restore: the first derived confidential account comes back with the key; the refresh below scans
  // the chain for its coins. Further accounts return by creating them again.
  std::string conf_err;
  const bool restored_confidential = store_.can_persist_confidential_secrets() &&
                                     add_derived_confidential_account("Primary confidential account", &conf_err);
  load_wallet_local_state();
  update_wallet_views();
  render_history_view();
  append_local_event("Imported wallet into " + path);
  if (restored_confidential) append_local_event("[confidential] restored derived account 0");
  refresh_chain_state(false);
  statusBar()->showMessage("Wallet imported.", 3000);
}

void WalletWindow::unlock_confidential_state() {
  LoadedWallet* const wallet = ensure_wallet_loaded("Unlock Confidential State");
  if (wallet == nullptr) return;

  const auto passphrase = prompt_passphrase("Unlock Confidential State", false);
  if (!passphrase.has_value()) return;

  auto loaded = load_wallet_file(QString::fromStdString(wallet->file_path), *passphrase);
  if (!loaded) return;

  wallet->passphrase = loaded->passphrase;
  if (!open_wallet_store()) {
    QMessageBox::warning(this, "Unlock Confidential State", "Failed to reopen wallet local state.");
    return;
  }
  load_wallet_local_state();
  update_wallet_views();
  render_history_view();
  append_local_event("Unlocked confidential local state for " + QString::fromStdString(wallet->file_path));
  statusBar()->showMessage("Confidential local state unlocked.", 3000);
}

void WalletWindow::create_confidential_account() {
  if (!ensure_wallet_loaded("Create Confidential Account")) return;
  if (!store_.can_persist_confidential_secrets()) {
    QMessageBox::warning(this, "Create Confidential Account",
                         "Confidential accounts require an opened wallet with a non-empty passphrase.");
    return;
  }
  bool ok = false;
  const QString label = QInputDialog::getText(
      this, "New Confidential Account", "Account label", QLineEdit::Normal, "Primary confidential account", &ok);
  if (!ok) return;

  std::string err;
  const auto created = add_derived_confidential_account(
      label.trimmed().isEmpty() ? "Confidential account" : label.trimmed().toStdString(), &err);
  if (!created) {
    QMessageBox::warning(this, "Create Confidential Account", QString::fromStdString(err));
    return;
  }
  load_wallet_local_state();
  update_wallet_views();
  append_local_event(QString("[confidential] created account %1").arg(QString::fromStdString(*created)));
  statusBar()->showMessage("Confidential account created. Scanning the chain for its coins.", 3000);
  refresh_chain_state(false);
}

std::optional<std::string> WalletWindow::add_derived_confidential_account(const std::string& label, std::string* err) {
  auto key = load_wallet_key(err);
  if (!key) return std::nullopt;
  WalletStore::State state;
  if (!store_.load(&state)) {
    if (err) *err = "Unable to load local confidential wallet state.";
    return std::nullopt;
  }
  // Re-creating after a restore walks the same indices, so the accounts come back in order.
  for (std::uint32_t index = 0; index < 1024; ++index) {
    auto secrets = derive_confidential_account_secrets(key->privkey, index);
    if (!secrets) continue;
    const auto view_pubkey = crypto::secp256k1_pubkey_from_scalar(secrets->view_secret);
    const auto spend_pubkey = crypto::secp256k1_pubkey_from_scalar(secrets->spend_secret);
    if (!view_pubkey || !spend_pubkey) continue;
    const std::string stealth_address = encode_local_stealth_address(*view_pubkey, *spend_pubkey);
    const bool present = std::any_of(state.confidential_accounts.begin(), state.confidential_accounts.end(),
                                     [&](const auto& a) { return a.stealth_address == stealth_address; });
    if (present) continue;
    WalletStore::ConfidentialAccountRecord record{
        .account_id = finalis::hex_encode32(random_hash32()),
        .label = label,
        .stealth_address = stealth_address,
        .view_key_material_hex = finalis::hex_encode(Bytes(secrets->view_secret.begin(), secrets->view_secret.end())),
        .spend_key_material_hex = finalis::hex_encode(Bytes(secrets->spend_secret.begin(), secrets->spend_secret.end())),
        .active = true,
    };
    if (!store_.upsert_confidential_account(record) || !store_.set_confidential_primary_account_id(record.account_id)) {
      if (err) *err = "Failed to persist confidential account state.";
      return std::nullopt;
    }
    return record.label;
  }
  if (err) *err = "No free derived confidential account index.";
  return std::nullopt;
}

void WalletWindow::import_confidential_account() {
  if (!ensure_wallet_loaded("Import Confidential Account")) return;
  if (!store_.can_persist_confidential_secrets()) {
    QMessageBox::warning(this, "Import Confidential Account",
                         "Confidential accounts require an opened wallet with a non-empty passphrase.");
    return;
  }
  bool ok = false;
  const QString label = QInputDialog::getText(
      this, "Import Confidential Account", "Account label", QLineEdit::Normal, "Imported confidential account", &ok);
  if (!ok) return;
  QString view_hex = QInputDialog::getText(
      this, "Import Confidential Account", "View secret hex (32 bytes)", QLineEdit::Normal, {}, &ok);
  QString spend_hex;
  OnScopeExit wipe_inputs{[&] {
    wipe_qstring(view_hex);
    wipe_qstring(spend_hex);
  }};
  if (!ok) return;
  spend_hex = QInputDialog::getText(
      this, "Import Confidential Account", "Spend secret hex (32 bytes)", QLineEdit::Normal, {}, &ok);
  if (!ok) return;

  auto view_secret = decode_hex32_string(view_hex.trimmed().toStdString());
  auto spend_secret = decode_hex32_string(spend_hex.trimmed().toStdString());
  OnScopeExit wipe_secrets{[&] {
    wipe_optional(view_secret);
    wipe_optional(spend_secret);
  }};
  if (!view_secret || !spend_secret) {
    QMessageBox::warning(this, "Import Confidential Account", "View and spend secrets must both be 32-byte hex values.");
    return;
  }
  auto view_pubkey = crypto::secp256k1_pubkey_from_scalar(*view_secret);
  auto spend_pubkey = crypto::secp256k1_pubkey_from_scalar(*spend_secret);
  if (!view_pubkey || !spend_pubkey) {
    QMessageBox::warning(this, "Import Confidential Account", "Failed to derive confidential account pubkeys.");
    return;
  }

  Hash32 account_seed = random_hash32();
  WalletStore::ConfidentialAccountRecord record{
      .account_id = finalis::hex_encode32(account_seed),
      .label = label.trimmed().isEmpty() ? "Imported confidential account" : label.trimmed().toStdString(),
      .stealth_address = encode_local_stealth_address(*view_pubkey, *spend_pubkey),
      .view_key_material_hex = view_hex.trimmed().toStdString(),
      .spend_key_material_hex = spend_hex.trimmed().toStdString(),
      .active = true,
  };
  if (!store_.upsert_confidential_account(record) || !store_.set_confidential_primary_account_id(record.account_id)) {
    QMessageBox::warning(this, "Import Confidential Account", "Failed to persist confidential account state.");
    return;
  }
  load_wallet_local_state();
  update_wallet_views();
  append_local_event(QString("[confidential] imported account %1")
                         .arg(QString::fromStdString(record.label)));
  statusBar()->showMessage("Confidential account imported. Scanning the chain for its coins.", 3000);
  refresh_chain_state(false);
}

void WalletWindow::generate_confidential_request() {
  if (!ensure_wallet_loaded("Generate Confidential Request")) return;
  if (confidential_storage_locked_) {
    QMessageBox::warning(this, "Generate Confidential Request",
                         "Unlock confidential state first. Request generation needs local confidential recovery material.");
    return;
  }
  WalletStore::State state;
  if (!store_.load(&state)) {
    QMessageBox::warning(this, "Generate Confidential Request", "Unable to load local confidential wallet state.");
    return;
  }
  const std::string primary_account_id = state.confidential_primary_account_id.value_or("");
  auto account_it = std::find_if(
      state.confidential_accounts.begin(), state.confidential_accounts.end(),
      [&](const WalletStore::ConfidentialAccountRecord& account) { return account.account_id == primary_account_id; });
  if (account_it == state.confidential_accounts.end() && !state.confidential_accounts.empty()) {
    account_it = state.confidential_accounts.begin();
  }
  if (account_it == state.confidential_accounts.end()) {
    QMessageBox::warning(this, "Generate Confidential Request",
                         "No confidential account is configured locally yet.");
    return;
  }
  // Request keys derive from the account secrets and the next request index, so backing up the
  // account secrets recovers every request (wallet/confidential_keys.hpp).
  auto view_secret = decode_hex32_string(account_it->view_key_material_hex);
  auto account_spend_secret = decode_hex32_string(account_it->spend_key_material_hex);
  std::optional<ConfidentialRequestKeys> keys;
  if (view_secret && account_spend_secret) {
    keys = derive_confidential_request_keys(*view_secret, *account_spend_secret, account_it->next_request_index);
  }
  wipe_optional(view_secret);
  wipe_optional(account_spend_secret);
  if (!keys) {
    QMessageBox::warning(this, "Generate Confidential Request", "Failed to derive a one-time confidential receive key.");
    return;
  }
  const Hash32& spend_secret = keys->one_time_secret;
  const Hash32& memo_key = keys->pub.memo_key;
  const ConfidentialRecipient recipient{
      .one_time_pubkey = keys->pub.one_time_pubkey,
      .ephemeral_pubkey = keys->pub.ephemeral_pubkey,
      .scan_tag = keys->pub.scan_tag,
      .memo = {},
  };
  const QString uri = QString::fromStdString(encode_confidential_request_uri(recipient, memo_key));
  const QByteArray uri_utf8 = uri.toUtf8();
  const Bytes uri_bytes(uri_utf8.begin(), uri_utf8.end());
  WalletStore::ConfidentialRequestRecord request_record{
      .request_id = finalis::hex_encode32(crypto::sha256d(uri_bytes)),
      .account_id = account_it->account_id,
      .one_time_pubkey_hex = finalis::hex_encode(Bytes(recipient.one_time_pubkey.begin(), recipient.one_time_pubkey.end())),
      .ephemeral_pubkey_hex = finalis::hex_encode(Bytes(recipient.ephemeral_pubkey.begin(), recipient.ephemeral_pubkey.end())),
      .scan_tag = recipient.scan_tag.value,
      .spend_secret_hex = finalis::hex_encode(Bytes(spend_secret.begin(), spend_secret.end())),
      .memo_key_hex = finalis::hex_encode(Bytes(memo_key.begin(), memo_key.end())),
      .consumed = false,
  };
  WalletStore::ConfidentialAccountRecord account_record = *account_it;
  ++account_record.next_request_index;
  if (!store_.upsert_confidential_request(request_record) || !store_.upsert_confidential_account(account_record)) {
    QMessageBox::warning(this, "Generate Confidential Request", "Failed to persist local confidential request state.");
    return;
  }
  if (receive_confidential_request_label_) receive_confidential_request_label_->setText(uri);
  QApplication::clipboard()->setText(uri);
  append_local_event(QString("[confidential] generated receive request for %1")
                         .arg(QString::fromStdString(account_it->label.empty() ? account_it->account_id : account_it->label)));
  statusBar()->showMessage("Confidential request generated and copied to clipboard.", 3000);
}

std::size_t WalletWindow::import_confidential_outputs(const TxV2& tx, const Hash32& txid, std::size_t* already_imported) {
  WalletStore::State state;
  if (!store_.load(&state)) return 0;
  std::size_t imported = 0;
  for (const auto& match : match_received_confidential_outputs(tx, txid, state, already_imported)) {
    if (!store_.upsert_confidential_coin(match.coin)) continue;
    if (!match.request_id.empty()) (void)store_.set_confidential_request_consumed(match.request_id, true);
    if (match.derived_index) {
      const std::uint32_t derived_index = *match.derived_index;
      // Matched a request this wallet holds no record of (a restore, or change of its own send):
      // never hand out that index again.
      for (auto& account : state.confidential_accounts) {
        if (account.account_id != match.coin.account_id || account.next_request_index > derived_index) continue;
        account.next_request_index = derived_index + 1;
        (void)store_.upsert_confidential_account(account);
      }
    }
    ++imported;
  }
  return imported;
}

void WalletWindow::import_received_confidential_tx() {
  if (!ensure_wallet_loaded("Import Received Confidential Tx")) return;
  if (confidential_storage_locked_) {
    QMessageBox::warning(this, "Import Received Confidential Tx", "Unlock confidential state first.");
    return;
  }
  if (configured_lightserver_endpoints().isEmpty()) {
    QMessageBox::warning(this, "Import Received Confidential Tx", "Configure at least one lightserver endpoint first.");
    return;
  }
  WalletStore::State state;
  if (!store_.load(&state)) {
    QMessageBox::warning(this, "Import Received Confidential Tx", "Unable to load local confidential wallet state.");
    return;
  }
  if (state.confidential_requests.empty()) {
    QMessageBox::warning(this, "Import Received Confidential Tx",
                         "No local confidential receive requests are available to match against.");
    return;
  }
  bool ok = false;
  const QString txid_text = QInputDialog::getText(this, "Import Received Confidential Tx", "Finalized txid hex",
                                                  QLineEdit::Normal, {}, &ok);
  if (!ok || txid_text.trimmed().isEmpty()) return;
  auto txid = decode_hex32_string(txid_text.trimmed().toStdString());
  if (!txid) {
    QMessageBox::warning(this, "Import Received Confidential Tx", "Txid must be exactly 32 bytes in hex.");
    return;
  }

  QString used_endpoint;
  std::string rpc_err;
  std::optional<lightserver::TxStatusView> tx_status;
  std::optional<lightserver::TxView> tx_view;
  for (const QString& endpoint : ordered_lightserver_endpoints()) {
    tx_status = lightserver::rpc_get_tx_status(endpoint.toStdString(), *txid, &rpc_err);
    if (!tx_status || !tx_status->finalized) continue;
    tx_view = lightserver::rpc_get_tx(endpoint.toStdString(), *txid, &rpc_err);
    if (!tx_view) continue;
    used_endpoint = endpoint;
    break;
  }
  if (!tx_status || !tx_status->finalized || !tx_view) {
    QMessageBox::warning(this, "Import Received Confidential Tx",
                         rpc_err.empty() ? "Unable to fetch a finalized transaction from the configured lightservers."
                                         : QString::fromStdString(rpc_err));
    return;
  }
  auto any_tx = parse_any_tx(tx_view->tx_bytes);
  if (!any_tx || !std::holds_alternative<TxV2>(*any_tx)) {
    QMessageBox::warning(this, "Import Received Confidential Tx", "Transaction is not a supported TxV2 record.");
    return;
  }
  const auto& tx = std::get<TxV2>(*any_tx);
  std::size_t already_imported = 0;
  const bool imported_any = import_confidential_outputs(tx, *txid, &already_imported) > 0;
  if (!imported_any) {
    if (already_imported > 0) {
      QMessageBox::information(this, "Import Received Confidential Tx",
                               "The confidential outputs of that TxV2 are already in this wallet.");
      return;
    }
    QMessageBox::warning(this, "Import Received Confidential Tx",
                         "No matching confidential output for any local receive request was found in that finalized TxV2.");
    return;
  }
  load_wallet_local_state();
  update_wallet_views();
  append_local_event(QString("[confidential] imported received output from %1 via %2")
                         .arg(elide_middle(txid_text.trimmed(), 12))
                         .arg(used_endpoint.isEmpty() ? "lightserver" : display_lightserver_endpoint(used_endpoint)));
  statusBar()->showMessage("Confidential output imported.", 3000);
}

void WalletWindow::import_confidential_request() {
  const auto mode = wallet_send_mode_from_combo(send_mode_combo_);
  if (mode != WalletSendMode::TransparentToConfidential) {
    if (send_mode_combo_) send_mode_combo_->setCurrentIndex(static_cast<int>(WalletSendMode::TransparentToConfidential));
  }
  bool ok = false;
  const QString current = QApplication::clipboard()->text().trimmed();
  const QString input = QInputDialog::getMultiLineText(
      this, "Import Confidential Request",
      "Paste a confidential request URI or legacy ctxv2 descriptor.\n\nPreferred format: scconfreq1:...", current, &ok);
  if (!ok) return;
  QString parse_err;
  auto recipient = parse_confidential_recipient_descriptor(input, &parse_err);
  if (!recipient) {
    QMessageBox::warning(this, "Import Confidential Request", parse_err.isEmpty() ? "Request is invalid." : parse_err);
    return;
  }
  const QString normalized = input.trimmed().startsWith("scconfreq1:", Qt::CaseInsensitive)
                                 ? input.trimmed()
                                 : QString::fromStdString(encode_confidential_request_uri(recipient->recipient, recipient->memo_key));
  send_address_edit_->setText(normalized);
  tabs_->setCurrentWidget(send_page_);
  show_send_inline_status("Confidential request imported. Review before sending.");
}

void WalletWindow::export_wallet_secret() {
  LoadedWallet* const wallet = ensure_wallet_loaded("Export Backup");
  if (wallet == nullptr) return;

  finalis::keystore::ValidatorKey key;
  std::string err;
  if (!finalis::keystore::load_validator_keystore(wallet->file_path, wallet->passphrase, &key, &err)) {
    QMessageBox::warning(this, "Export Backup", QString::fromStdString(err));
    return;
  }

  std::string privkey_hex_std = finalis::hex_encode(key_bytes(key.privkey).bytes);
  QString privkey_hex = QString::fromStdString(privkey_hex_std);
  crypto::secure_wipe(privkey_hex_std);
  OnScopeExit wipe_export{[&] { wipe_qstring(privkey_hex); }};
  QMessageBox::information(
      this, "Export Backup",
      "Store this private key offline.\n\nPrivate key:\n" + privkey_hex +
          "\n\nIt also restores the confidential accounts this wallet created. Accounts imported from a "
          "view + spend secret need that pair backed up separately."
          "\n\nThe wallet does not show it during normal use unless you explicitly export it.");
  append_local_event("Exported backup material for " + QString::fromStdString(wallet->file_path));
}

void WalletWindow::save_connection_settings() {
  save_settings();
  clear_lightserver_runtime_status();
  utxos_.clear();
  update_connection_views();
  append_local_event("Saved local connection settings.");
  refresh_chain_state(false);
  statusBar()->showMessage("Settings saved.", 3000);
}

void WalletWindow::show_about() {
  QMessageBox box(this);
  box.setWindowTitle("About");
  const ThemeMode mode = theme_mode_from_string(theme_combo_ ? theme_combo_->currentText() : "Light");
  const QString symbol_path =
      mode == ThemeMode::Dark ? ":/branding/finalis-symbol-dark.svg" : ":/branding/finalis-symbol.svg";
  box.setIconPixmap(QIcon(symbol_path).pixmap(QSize(56, 56)));
  box.setText("Finalis Wallet");
  box.setInformativeText(
      QString("Version %1. MIT license.\n"
              "Your keys stay on this computer. The wallet reads the chain from public servers and checks "
              "their answers against validator signatures; it does not run a node.")
          .arg(QString::fromLatin1(finalis::kReleaseVersion)));
  box.setStandardButtons(QMessageBox::Ok);
  box.exec();
}

void WalletWindow::validate_send_form() {
  if (!ensure_wallet_loaded("Review Send")) return;
  reset_send_review_panel();
  const auto mode = wallet_send_mode_from_combo(send_mode_combo_);
  const QString recipient_text = send_address_edit_->text().trimmed();
  const QString amount_text = send_amount_edit_->text().trimmed();
  if (mode == WalletSendMode::TimedReveal) {
    const QByteArray utf8 = recipient_text.toUtf8();
    const Bytes data(utf8.begin(), utf8.end());
    QString prep_err;
    const auto prepared = prepare_timed_send(QString(), 0, &prep_err, &data);
    if (!prepared) {
      show_send_inline_warning(prep_err);
      show_send_inline_status("Review unavailable");
      return;
    }
    send_review_recipient_label_->setText(QString("Sealed data (%1 bytes)").arg(data.size()));
    send_review_amount_label_->setText("-");
    send_review_fee_label_->setText(format_coin_amount(prepared->terms.prepaid_fee));
    send_review_total_label_->setText(format_coin_amount(prepared->terms.prepaid_fee));
    send_review_change_label_->setText(
        QString("bond %1 returned when it opens").arg(format_coin_amount(finalis::consensus::kTxTimedMinForfeitBond)));
    send_review_inputs_label_->setText("1");
    send_review_note_label_->setText(
        QString("Nobody can read it before block %1 is final; it is published in block %2 for anyone to read.")
            .arg(prepared->unlock_height)
            .arg(prepared->unlock_height + 1) +
        timed_long_lock_note(prepared->terms));
    show_send_inline_status("Review ready");
    if (send_review_warning_label_) send_review_warning_label_->hide();
    return;
  }
  if (recipient_text.isEmpty() || amount_text.isEmpty()) {
    show_send_inline_warning("Recipient address and amount are required.");
    show_send_inline_status("Review unavailable");
    return;
  }
  bool amount_ok = false;
  const double amount_value = amount_text.toDouble(&amount_ok);
  if (!amount_ok || amount_value <= 0.0) {
    show_send_inline_warning("Amount must be positive.");
    show_send_inline_status("Review unavailable");
    return;
  }

  auto amount_units = parse_coin_amount(amount_text);
  if (!amount_units) {
    show_send_inline_warning("Amount must be a valid coin value with up to 8 decimals.");
    show_send_inline_status("Review unavailable");
    return;
  }
  if (mode == WalletSendMode::HeightLocked) {
    if (const auto recipient_err = recipient_address_error(recipient_text)) {
      show_send_inline_warning(*recipient_err);
      show_send_inline_status("Review unavailable");
      return;
    }
    QString lock_err;
    std::uint64_t unlock = 0;
    const auto lock_script = height_lock_output_script(recipient_text, &unlock, &lock_err);
    std::size_t reserved_excluded = 0;
    std::size_t pending_reserved_excluded = 0;
    std::size_t onboarding_reserved_excluded = 0;
    QString prev_err;
    auto available_prevs = lock_script ? send_available_prevs(&reserved_excluded, &pending_reserved_excluded,
                                                              &onboarding_reserved_excluded, &prev_err)
                                       : std::nullopt;
    auto own_decoded = finalis::address::decode(wallet_->address);
    std::string err;
    auto plan = (available_prevs && own_decoded)
                    ? finalis::plan_wallet_p2pkh_send(*available_prevs, *lock_script,
                                                      finalis::address::p2pkh_script_pubkey(own_decoded->pubkey_hash),
                                                      *amount_units, send_fee_units(kSendSizeEstimateBytes),
                                                      finalis::DEFAULT_WALLET_DUST_THRESHOLD_UNITS, &err)
                    : std::nullopt;
    if (!plan) {
      show_send_inline_warning(!lock_script ? lock_err : !available_prevs ? prev_err : QString::fromStdString(err));
      show_send_inline_status("Review unavailable");
      return;
    }
    const bool inheritance = send_inheritance_check_ && send_inheritance_check_->isChecked();
    send_review_recipient_label_->setText(recipient_text);
    send_review_amount_label_->setText(format_coin_amount(*amount_units));
    send_review_fee_label_->setText(format_coin_amount(plan->applied_fee_units));
    send_review_total_label_->setText(format_coin_amount(*amount_units + plan->applied_fee_units));
    send_review_change_label_->setText(format_coin_amount(plan->change_units));
    send_review_inputs_label_->setText(QString::number(plan->selected_prevs.size()));
    send_review_note_label_->setText(
        inheritance ? QString("Inheritance: you can spend it at any time; the heir can claim it from block %1.").arg(unlock)
                    : QString("The recipient can spend it only from block %1 (nobody can before).").arg(unlock));
    show_send_inline_status("Review ready");
    if (send_review_warning_label_) send_review_warning_label_->hide();
    return;
  }
  if (mode == WalletSendMode::TimeLocked) {
    if (const auto recipient_err = recipient_address_error(recipient_text)) {
      show_send_inline_warning(*recipient_err);
      show_send_inline_status("Review unavailable");
      return;
    }
    QString prep_err;
    const auto prepared = prepare_timed_send(recipient_text, *amount_units, &prep_err);
    if (!prepared) {
      show_send_inline_warning(prep_err);
      show_send_inline_status("Review unavailable");
      return;
    }
    const auto& plan = prepared->plan;
    const std::uint64_t fees = plan.body.applied_fee_units + prepared->terms.prepaid_fee;
    send_review_recipient_label_->setText(recipient_text);
    send_review_amount_label_->setText(format_coin_amount(*amount_units));
    send_review_fee_label_->setText(QString("%1 (transfer %2 + envelope %3)")
                                        .arg(format_coin_amount(fees))
                                        .arg(format_coin_amount(plan.body.applied_fee_units))
                                        .arg(format_coin_amount(prepared->terms.prepaid_fee)));
    send_review_total_label_->setText(format_coin_amount(*amount_units + fees));
    send_review_change_label_->setText(QString("%1 transfer change; bond %2 returned when it opens")
                                           .arg(format_coin_amount(plan.body.change_units))
                                           .arg(format_coin_amount(finalis::consensus::kTxTimedMinForfeitBond)));
    send_review_inputs_label_->setText(QString::number(plan.body.selected_prevs.size() + 1));
    send_review_note_label_->setText(
        QString("Sealed until block %1 is final; it opens and applies in block %2. Its coins stay reserved until then. "
                "If it cannot apply when it opens (for example its coins were spent first), the bond is forfeited.")
            .arg(prepared->unlock_height)
            .arg(prepared->unlock_height + 1) +
        timed_long_lock_note(prepared->terms));
    show_send_inline_status("Review ready");
    if (send_review_warning_label_) send_review_warning_label_->hide();
    return;
  }
  if (mode == WalletSendMode::TransparentToTransparent) {
    if (const auto recipient_err = recipient_address_error(recipient_text)) {
      show_send_inline_warning(*recipient_err);
      show_send_inline_status("Review unavailable");
      return;
    }
    std::size_t reserved_excluded = 0;
    std::size_t pending_reserved_excluded = 0;
    std::size_t onboarding_reserved_excluded = 0;
    QString prev_err;
    auto available_prevs =
        send_available_prevs(&reserved_excluded, &pending_reserved_excluded, &onboarding_reserved_excluded, &prev_err);
    if (!available_prevs) {
      show_send_inline_warning(prev_err.isEmpty() ? "No spendable finalized inputs are currently available." : prev_err);
      show_send_inline_status("Review unavailable");
      return;
    }
    auto decoded_to = finalis::address::decode(recipient_text.toStdString());
    auto own_decoded = finalis::address::decode(wallet_->address);
    if (!decoded_to || !own_decoded) {
      show_send_inline_warning("Address data is invalid.");
      show_send_inline_status("Review unavailable");
      return;
    }
    std::string err;
    auto plan = finalis::plan_wallet_p2pkh_send(
        *available_prevs, finalis::address::p2pkh_script_pubkey(decoded_to->pubkey_hash),
        finalis::address::p2pkh_script_pubkey(own_decoded->pubkey_hash), *amount_units,
        send_fee_units(kSendSizeEstimateBytes), finalis::DEFAULT_WALLET_DUST_THRESHOLD_UNITS, &err);
    if (!plan) {
      show_send_inline_warning(QString::fromStdString(err));
      show_send_inline_status("Review unavailable");
      return;
    }

    const QString change_text =
        plan->change_units > 0
            ? QString("%1 back to %2")
                  .arg(format_coin_amount(plan->change_units))
                  .arg(elide_middle(QString::fromStdString(wallet_->address)))
            : QString("Folded into fee (dust <= %1 units)").arg(finalis::DEFAULT_WALLET_DUST_THRESHOLD_UNITS);
    send_review_recipient_label_->setText(recipient_text);
    send_review_amount_label_->setText(format_coin_amount(*amount_units));
    send_review_fee_label_->setText(format_coin_amount(plan->applied_fee_units));
    send_review_total_label_->setText(format_coin_amount(*amount_units + plan->applied_fee_units));
    send_review_change_label_->setText(change_text);
    send_review_inputs_label_->setText(QString::number(plan->selected_prevs.size()));
    QString note =
        "The review is based on finalized wallet state only. Pending local sends keep their inputs reserved until finalization.";
    if (reserved_excluded > 0) {
      note += QString("\nReserved finalized inputs excluded from this review: %1.").arg(reserved_excluded);
      const QString reservation_breakdown = send_reservation_note(pending_reserved_excluded, onboarding_reserved_excluded);
      if (!reservation_breakdown.isEmpty()) note += "\n" + reservation_breakdown;
    }
    send_review_note_label_->setText(note);
    show_send_inline_status("Review ready");
    if (send_review_warning_label_) send_review_warning_label_->hide();
    return;
  }

  if (mode == WalletSendMode::TransparentToConfidential) {
    QString recipient_err;
    auto recipient = parse_confidential_recipient_descriptor(recipient_text, &recipient_err);
    if (!recipient) {
      show_send_inline_warning(recipient_err);
      show_send_inline_status("Review unavailable");
      return;
    }
    std::size_t reserved_excluded = 0;
    std::size_t pending_reserved_excluded = 0;
    std::size_t onboarding_reserved_excluded = 0;
    QString prev_err;
    auto available_prevs =
        send_available_prevs(&reserved_excluded, &pending_reserved_excluded, &onboarding_reserved_excluded, &prev_err);
    if (!available_prevs) {
      show_send_inline_warning(prev_err.isEmpty() ? "No spendable finalized inputs are currently available." : prev_err);
      show_send_inline_status("Review unavailable");
      return;
    }
    const std::uint64_t min_required = *amount_units + send_fee_units(kSendSizeEstimateBytes);
    auto selected_prev = select_single_covering_prev(*available_prevs, min_required);
    if (!selected_prev) {
      show_send_inline_warning(
          QString("Transparent -> confidential currently requires one finalized UTXO covering at least %1.")
              .arg(format_coin_amount(min_required)));
      show_send_inline_status("Review unavailable");
      return;
    }
    std::uint64_t applied_fee_units = send_fee_units(kSendSizeEstimateBytes);
    const std::uint64_t leftover = selected_prev->second.value - min_required;
    std::optional<TransparentTxOutV2> change_output;
    QString change_text;
    if (leftover == 0) {
      change_text = "No transparent change output.";
    } else if (leftover <= finalis::DEFAULT_WALLET_DUST_THRESHOLD_UNITS) {
      applied_fee_units += leftover;
      change_text = QString("No change output. Dust %1 folded into fee.").arg(format_coin_amount(leftover));
    } else {
      auto own_decoded = finalis::address::decode(wallet_->address);
      if (!own_decoded) {
        show_send_inline_warning("Wallet change address is invalid.");
        show_send_inline_status("Review unavailable");
        return;
      }
      change_output = TransparentTxOutV2{
          leftover,
          finalis::address::p2pkh_script_pubkey(own_decoded->pubkey_hash),
      };
      change_text = QString("%1 transparent change back to %2")
                        .arg(format_coin_amount(leftover))
                        .arg(elide_middle(QString::fromStdString(wallet_->address)));
    }
    send_review_recipient_label_->setText(elide_middle(recipient_text, 18));
    send_review_amount_label_->setText(format_coin_amount(*amount_units));
    send_review_fee_label_->setText(format_coin_amount(applied_fee_units));
    send_review_total_label_->setText(format_coin_amount(selected_prev->second.value));
    send_review_change_label_->setText(change_text);
    send_review_inputs_label_->setText("1");
    QString note =
        "This builds a TxV2 transparent -> confidential transfer. Current wallet support requires a single transparent finalized UTXO.";
    if (reserved_excluded > 0) {
      note += QString("\nReserved finalized inputs excluded from this review: %1.").arg(reserved_excluded);
      const QString reservation_breakdown = send_reservation_note(pending_reserved_excluded, onboarding_reserved_excluded);
      if (!reservation_breakdown.isEmpty()) note += "\n" + reservation_breakdown;
    }
    send_review_note_label_->setText(note);
    show_send_inline_status("Review ready");
    if (send_review_warning_label_) send_review_warning_label_->hide();
    return;
  }

  if (mode == WalletSendMode::ConfidentialToConfidential) {
    if (confidential_storage_locked_) {
      show_send_inline_warning("Unlock confidential state first. This flow needs locally stored confidential spend secrets.");
      show_send_inline_status("Review unavailable");
      return;
    }
    WalletStore::State state;
    if (!store_.load(&state)) {
      show_send_inline_warning("Unable to load local confidential wallet state.");
      show_send_inline_status("Review unavailable");
      return;
    }
    const auto chain_domain = signing_chain_domain();
    if (!chain_domain) {
      show_send_inline_warning("Not connected to a verified endpoint: transactions are signed for its chain. Wait for the connection, then retry.");
      show_send_inline_status("Review unavailable");
      return;
    }
    QString plan_err;
    (void)reload_pending_sends(nullptr);  // checked again before anything is sent
    auto plan = plan_confidential_send(*chain_domain, state, pending_wallet_reserved_outpoints(), recipient_text, *amount_units, send_fee_units(kSendSizeEstimateBytes), &plan_err);
    if (!plan) {
      show_send_inline_warning(plan_err);
      show_send_inline_status("Review unavailable");
      return;
    }
    send_review_recipient_label_->setText(elide_middle(recipient_text, 18));
    send_review_amount_label_->setText(format_coin_amount(*amount_units));
    send_review_fee_label_->setText(format_coin_amount(send_fee_units(kSendSizeEstimateBytes)));
    send_review_total_label_->setText(format_coin_amount(plan->input_total));
    send_review_change_label_->setText(plan->change > 0
                                           ? QString("%1 confidential change to your account").arg(format_coin_amount(plan->change))
                                           : QString("No change."));
    send_review_inputs_label_->setText(QString::number(plan->spent.size()));
    send_review_note_label_->setText(
        "This builds a TxV2 confidential -> confidential transfer. Amounts and change are hidden on chain; only the fee is public.");
    show_send_inline_status("Review ready");
    if (send_review_warning_label_) send_review_warning_label_->hide();
    return;
  }

  if (const auto recipient_err = recipient_address_error(recipient_text)) {
    show_send_inline_warning(*recipient_err);
    show_send_inline_status("Review unavailable");
    return;
  }
  if (confidential_storage_locked_) {
    show_send_inline_warning("Unlock confidential state first. This flow needs locally stored confidential spend secrets.");
    show_send_inline_status("Review unavailable");
    return;
  }
  WalletStore::State state;
  if (!store_.load(&state)) {
    show_send_inline_warning("Unable to load local confidential wallet state.");
    show_send_inline_status("Review unavailable");
    return;
  }
  const auto reserved = pending_wallet_reserved_outpoints();
  const std::uint64_t total_units = *amount_units + send_fee_units(kSendSizeEstimateBytes);
  QString selection_err;
  auto coin = select_exact_confidential_coin(state, reserved, total_units, &selection_err);
  if (!coin) {
    show_send_inline_warning(selection_err);
    show_send_inline_status("Review unavailable");
    return;
  }
  send_review_recipient_label_->setText(recipient_text);
  send_review_amount_label_->setText(format_coin_amount(*amount_units));
  send_review_fee_label_->setText(format_coin_amount(send_fee_units(kSendSizeEstimateBytes)));
  send_review_total_label_->setText(format_coin_amount(total_units));
  send_review_change_label_->setText("No change. Exact confidential coin spend only.");
  send_review_inputs_label_->setText("1");
  send_review_note_label_->setText(
      "This builds a TxV2 confidential -> transparent transfer. Current wallet support only allows exact single-coin full spends.");
  show_send_inline_status("Review ready");
  if (send_review_warning_label_) send_review_warning_label_->hide();
}

void WalletWindow::populate_send_max_amount() {
  if (!ensure_wallet_loaded("Send Max")) return;
  reset_send_review_panel();
  const auto mode = wallet_send_mode_from_combo(send_mode_combo_);
  if (mode == WalletSendMode::TimeLocked || mode == WalletSendMode::TimedReveal) {
    show_send_inline_warning("Send Max is not available for time-locked sends: one coin pays the envelope.");
    show_send_inline_status("Send max unavailable");
    return;
  }
  if (mode == WalletSendMode::ConfidentialToConfidential) {
    if (confidential_storage_locked_) {
      show_send_inline_warning("Unlock confidential state first.");
      show_send_inline_status("Send max unavailable");
      return;
    }
    WalletStore::State state;
    if (!store_.load(&state)) {
      show_send_inline_warning("Unable to load local confidential wallet state.");
      show_send_inline_status("Send max unavailable");
      return;
    }
    const auto reserved = pending_wallet_reserved_outpoints();
    std::vector<std::uint64_t> amounts;
    for (const auto& coin : state.confidential_coins) {
      if (coin.spent) continue;
      auto txid = decode_hex32_string(coin.txid_hex);
      if (!txid || reserved.count(OutPoint{*txid, coin.vout}) != 0) continue;
      amounts.push_back(coin.amount);
    }
    std::sort(amounts.rbegin(), amounts.rend());
    std::uint64_t total = 0;
    for (std::size_t i = 0; i < amounts.size() && i < wallet::kMaxConfidentialTransferInputs; ++i) total += amounts[i];
    if (total <= send_fee_units(kSendSizeEstimateBytes)) {
      show_send_inline_warning("Unlocked confidential coins do not cover the fixed fee.");
      show_send_inline_status("Send max unavailable");
      return;
    }
    send_amount_edit_->setText(format_coin_input_amount(total - send_fee_units(kSendSizeEstimateBytes)));
    show_send_inline_status(QString("Max confidential transfer loaded: %1 after fixed fee %2.")
                                .arg(format_coin_amount(total - send_fee_units(kSendSizeEstimateBytes)))
                                .arg(format_coin_amount(send_fee_units(kSendSizeEstimateBytes))));
    if (!send_address_edit_->text().trimmed().isEmpty()) validate_send_form();
    return;
  }
  if (mode == WalletSendMode::ConfidentialToTransparent) {
    if (confidential_storage_locked_) {
      show_send_inline_warning("Unlock confidential state first.");
      show_send_inline_status("Send max unavailable");
      return;
    }
    WalletStore::State state;
    if (!store_.load(&state)) {
      show_send_inline_warning("Unable to load local confidential wallet state.");
      show_send_inline_status("Send max unavailable");
      return;
    }
    const auto reserved = pending_wallet_reserved_outpoints();
    std::uint64_t best_units = 0;
    for (const auto& coin : state.confidential_coins) {
      if (coin.spent || coin.amount <= send_fee_units(kSendSizeEstimateBytes)) continue;
      auto txid = decode_hex32_string(coin.txid_hex);
      if (!txid) continue;
      const OutPoint op{*txid, coin.vout};
      if (reserved.find(op) != reserved.end()) continue;
      best_units = std::max(best_units, coin.amount - send_fee_units(kSendSizeEstimateBytes));
    }
    if (best_units == 0) {
      show_send_inline_warning("No unlocked confidential coin is available for an exact full-spend send.");
      show_send_inline_status("Send max unavailable");
      return;
    }
    send_amount_edit_->setText(format_coin_input_amount(best_units));
    show_send_inline_status(QString("Max confidential spend loaded: %1 after fixed fee %2.")
                                .arg(format_coin_amount(best_units))
                                .arg(format_coin_amount(send_fee_units(kSendSizeEstimateBytes))));
    if (!send_address_edit_->text().trimmed().isEmpty()) validate_send_form();
    return;
  }

  std::size_t reserved_excluded = 0;
  std::size_t pending_reserved_excluded = 0;
  std::size_t onboarding_reserved_excluded = 0;
  QString prev_err;
  auto available_prevs =
      send_available_prevs(&reserved_excluded, &pending_reserved_excluded, &onboarding_reserved_excluded, &prev_err);
  if (!available_prevs) {
    show_send_inline_warning(prev_err.isEmpty() ? "No spendable finalized inputs are currently available." : prev_err);
    show_send_inline_status("Send max unavailable");
    return;
  }

  if (mode == WalletSendMode::TransparentToConfidential) {
    std::uint64_t best_units = 0;
    for (const auto& [_, prevout] : *available_prevs) {
      if (prevout.value <= send_fee_units(kSendSizeEstimateBytes)) continue;
      best_units = std::max(best_units, prevout.value - send_fee_units(kSendSizeEstimateBytes));
    }
    if (best_units == 0) {
      show_send_inline_warning("No single finalized transparent UTXO can cover the fixed fee.");
      show_send_inline_status("Send max unavailable");
      return;
    }
    send_amount_edit_->setText(format_coin_input_amount(best_units));
    QString note = QString("Max confidential-send amount loaded from the largest single finalized UTXO: %1 after fixed fee %2.")
                       .arg(format_coin_amount(best_units))
                       .arg(format_coin_amount(send_fee_units(kSendSizeEstimateBytes)));
    if (reserved_excluded > 0) {
      note += QString("\nReserved finalized inputs excluded: %1.").arg(reserved_excluded);
      const QString reservation_breakdown = send_reservation_note(pending_reserved_excluded, onboarding_reserved_excluded);
      if (!reservation_breakdown.isEmpty()) note += "\n" + reservation_breakdown;
    }
    show_send_inline_status(note);
    if (!send_address_edit_->text().trimmed().isEmpty()) validate_send_form();
    return;
  }

  std::uint64_t total_units = 0;
  for (const auto& [_, prevout] : *available_prevs) total_units += prevout.value;
  if (total_units <= send_fee_units(kSendSizeEstimateBytes)) {
    show_send_inline_warning("Available finalized balance is too small to cover the fixed fee.");
    show_send_inline_status("Send max unavailable");
    return;
  }

  const std::uint64_t max_send_units = total_units - send_fee_units(kSendSizeEstimateBytes);
  send_amount_edit_->setText(format_coin_input_amount(max_send_units));
  QString note = QString("Max spendable amount loaded: %1 after fixed fee %2.")
                     .arg(format_coin_amount(max_send_units))
                     .arg(format_coin_amount(send_fee_units(kSendSizeEstimateBytes)));
  if (reserved_excluded > 0) {
    note += QString("\nReserved finalized inputs excluded: %1.").arg(reserved_excluded);
    const QString reservation_breakdown = send_reservation_note(pending_reserved_excluded, onboarding_reserved_excluded);
    if (!reservation_breakdown.isEmpty()) note += "\n" + reservation_breakdown;
  }
  show_send_inline_status(note);
  if (!send_address_edit_->text().trimmed().isEmpty()) validate_send_form();
}

void WalletWindow::submit_send() {
  LoadedWallet* const wallet = ensure_wallet_loaded("Send");
  if (wallet == nullptr) return;
  reset_send_review_panel();
  if (configured_lightserver_endpoints().isEmpty()) {
    QMessageBox::warning(this, "Send", "Configure at least one lightserver endpoint first.");
    return;
  }

  const auto mode = wallet_send_mode_from_combo(send_mode_combo_);
  const QString destination = send_address_edit_->text().trimmed();
  auto amount_units = parse_coin_amount(send_amount_edit_->text());
  if (mode != WalletSendMode::TimedReveal && (!amount_units || *amount_units == 0)) {
    show_send_inline_warning("Amount must be positive.");
    show_send_inline_status("Send blocked");
    return;
  }
  // Positive in every mode but sealed data, which sends no amount.
  const std::uint64_t amount = amount_units.value_or(0);
  std::string err;
  QString used_endpoint;
  std::vector<OutPoint> reserved_inputs;
  QString confirm;
  Bytes tx_bytes;
  // Confidential -> confidential change: (account, request index) to retire once broadcast succeeds.
  std::optional<std::pair<std::string, std::uint32_t>> change_request_used;
  bool auto_retry_allowed = false;  // one automatic retry, after a missing-input reject
  std::optional<finalis::keystore::ValidatorKey> cached_key;
  std::optional<finalis::address::DecodedAddress> cached_sender_address;
  // Time-locked: the sealed transfer and the record kept for showing and cancelling it.
  std::optional<WalletStore::TimedSendRecord> timed_record;

  if (mode == WalletSendMode::HeightLocked) {
    if (const auto recipient_err = recipient_address_error(destination)) {
      QMessageBox::warning(this, "Send", *recipient_err);
      return;
    }
    QString lock_err;
    std::uint64_t unlock = 0;
    const auto lock_script = height_lock_output_script(destination, &unlock, &lock_err);
    if (!lock_script) {
      show_send_inline_warning(lock_err);
      show_send_inline_status("Send blocked");
      return;
    }
    std::size_t reserved_excluded = 0;
    std::size_t pending_reserved_excluded = 0;
    std::size_t onboarding_reserved_excluded = 0;
    QString prev_err;
    auto available_prevs =
        send_available_prevs(&reserved_excluded, &pending_reserved_excluded, &onboarding_reserved_excluded, &prev_err);
    if (!available_prevs) {
      show_send_inline_warning(prev_err.isEmpty() ? "No spendable finalized inputs are currently available." : prev_err);
      show_send_inline_status("Send blocked");
      return;
    }
    auto key = load_wallet_key(&err);
    auto own_decoded = finalis::address::decode(wallet->address);
    if (!key || !own_decoded) {
      QMessageBox::warning(this, "Send", key ? QString("Wallet address is invalid.") : QString::fromStdString(err));
      return;
    }
    auto plan = finalis::plan_wallet_p2pkh_send(*available_prevs, *lock_script,
                                                finalis::address::p2pkh_script_pubkey(own_decoded->pubkey_hash),
                                                amount, send_fee_units(kSendSizeEstimateBytes),
                                                finalis::DEFAULT_WALLET_DUST_THRESHOLD_UNITS, &err);
    if (!plan) {
      QMessageBox::warning(this, "Send", QString::fromStdString(err));
      return;
    }
    const bool inheritance = send_inheritance_check_ && send_inheritance_check_->isChecked();
    confirm = inheritance
                  ? QString("Inheritance payment to heir %1\n\nAmount: %2\nFee: %3\n\nYou can spend it at any time. "
                            "The heir can claim it from block %4.")
                        .arg(elide_middle(destination))
                        .arg(format_coin_amount(amount))
                        .arg(format_coin_amount(plan->applied_fee_units))
                        .arg(unlock)
                  : QString("Height-locked payment to %1\n\nAmount: %2\nFee: %3\n\nNobody, including you, can spend it "
                            "before block %4. This cannot be undone.")
                        .arg(elide_middle(destination))
                        .arg(format_coin_amount(amount))
                        .arg(format_coin_amount(plan->applied_fee_units))
                        .arg(unlock);
    if (QMessageBox::question(this, "Confirm Height-Locked Send", confirm, QMessageBox::Yes | QMessageBox::No,
                              QMessageBox::No) != QMessageBox::Yes) {
      show_send_inline_status("Send cancelled");
      return;
    }
    const auto chain_domain = signing_chain_domain();
    if (!chain_domain) {
      QMessageBox::warning(this, "Send", "Not connected to a verified endpoint: transactions are signed for its chain. Wait for the connection, then retry.");
      return;
    }
    const auto privkey_holder = key_bytes(key->privkey);  // wiped on scope exit
    auto tx = finalis::build_signed_p2pkh_tx_multi_input(*chain_domain, plan->selected_prevs, privkey_holder.bytes,
                                                         plan->outputs, &err);
    if (!tx) {
      QMessageBox::warning(this, "Send", QString::fromStdString(err));
      return;
    }
    tx_bytes = tx->serialize();
    for (const auto& [op, _] : plan->selected_prevs) reserved_inputs.push_back(op);
  } else if (mode == WalletSendMode::TimeLocked) {
    if (const auto recipient_err = recipient_address_error(destination)) {
      QMessageBox::warning(this, "Send", *recipient_err);
      return;
    }
    QString prep_err;
    const auto prepared = prepare_timed_send(destination, amount, &prep_err);
    if (!prepared) {
      show_send_inline_warning(prep_err);
      show_send_inline_status("Send blocked");
      return;
    }
    auto key = load_wallet_key(&err);
    auto own_decoded = finalis::address::decode(wallet->address);
    if (!key || !own_decoded) {
      QMessageBox::warning(this, "Send", key ? QString("Wallet address is invalid.") : QString::fromStdString(err));
      return;
    }
    const auto& plan = prepared->plan;
    const std::uint64_t bond = finalis::consensus::kTxTimedMinForfeitBond;
    confirm = QString("Time-locked send to %1\n\nAmount: %2\nOpens in block: %3 (sealed until block %4 is final)\n"
                      "Fees: %5\nBond (returned when it opens): %6\n\n"
                      "Nobody, including the validators, can read the transfer before then. If it cannot apply when it "
                      "opens, for example because its coins were spent first, the bond is forfeited.")
                  .arg(elide_middle(destination))
                  .arg(format_coin_amount(amount))
                  .arg(prepared->unlock_height + 1)
                  .arg(prepared->unlock_height)
                  .arg(format_coin_amount(plan.body.applied_fee_units + prepared->terms.prepaid_fee))
                  .arg(format_coin_amount(bond)) +
              timed_long_lock_note(prepared->terms);
    if (QMessageBox::question(this, "Confirm Time-Locked Send", confirm, QMessageBox::Yes | QMessageBox::No,
                              QMessageBox::No) != QMessageBox::Yes) {
      show_send_inline_status("Send cancelled");
      return;
    }
    const auto chain_domain = signing_chain_domain();
    if (!chain_domain) {
      QMessageBox::warning(this, "Send", "Not connected to a verified endpoint: transactions are signed for its chain. Wait for the connection, then retry.");
      return;
    }
    const auto privkey_holder = key_bytes(key->privkey);  // wiped on scope exit
    const auto& privkey = privkey_holder.bytes;
    auto body = finalis::build_signed_p2pkh_tx_multi_input(finalis::timed_body_chain_domain(*chain_domain), plan.body.selected_prevs, privkey,
                                                           plan.body.outputs, &err);
    if (!body) {
      QMessageBox::warning(this, "Send", QString::fromStdString(err));
      return;
    }
    const auto own_script = finalis::address::p2pkh_script_pubkey(own_decoded->pubkey_hash);
    TimedTxParams params;
    params.fee_outpoint = plan.fee_coin.first;
    params.fee_prev_out = plan.fee_coin.second;
    params.prepaid_fee = prepared->terms.prepaid_fee;
    params.forfeit_bond = bond;
    params.bond_refund_script = own_script;
    if (plan.fee_change_units > 0) params.fee_change = TxOut{plan.fee_change_units, own_script};
    params.unlock_height = prepared->unlock_height;
    params.committee_epoch = prepared->committee_epoch;
    params.committee_root = prepared->committee_root;
    params.committee_keys = prepared->committee_keys;
    params.threshold = static_cast<std::uint32_t>(finalis::consensus::quorum_threshold(prepared->committee_keys.size()));
    Hash32 seed = random_hash32();
    crypto::ScopedWipe<Hash32> wipe_seed(seed);
    auto timed = finalis::build_signed_timed_tx(*chain_domain, params, AnyTx{*body}, privkey, seed, &err);
    if (!timed) {
      QMessageBox::warning(this, "Send", QString::fromStdString(err));
      return;
    }
    if (prepared->terms.long_lock &&
        timed->body_ciphertext.size() > finalis::consensus::kTxTimedMaxLongBodyCiphertextBytes) {
      QMessageBox::warning(this, "Send", "A long lock's sealed transfer is at most 1 KiB: it spends too many coins. "
                                         "Consolidate them first, or open it within the current committee epoch.");
      return;
    }
    tx_bytes = timed->serialize();
    reserved_inputs.push_back(plan.fee_coin.first);
    timed_record = WalletStore::TimedSendRecord{};
    timed_record->timed_txid_hex = hex_encode32(timed->txid());
    timed_record->body_txid_hex = hex_encode32(body->txid());
    timed_record->unlock_height = prepared->unlock_height;
    timed_record->forfeit_bond = bond;
    timed_record->amount = amount;
    timed_record->recipient = destination.toStdString();
    timed_record->fee_coin = plan.fee_coin;
    timed_record->body_inputs = plan.body.selected_prevs;
  } else if (mode == WalletSendMode::TimedReveal) {
    const QByteArray utf8 = destination.toUtf8();
    const Bytes data(utf8.begin(), utf8.end());
    QString prep_err;
    const auto prepared = prepare_timed_send(QString(), 0, &prep_err, &data);
    if (!prepared) {
      show_send_inline_warning(prep_err);
      show_send_inline_status("Send blocked");
      return;
    }
    auto key = load_wallet_key(&err);
    auto own_decoded = finalis::address::decode(wallet->address);
    if (!key || !own_decoded) {
      QMessageBox::warning(this, "Send", key ? QString("Wallet address is invalid.") : QString::fromStdString(err));
      return;
    }
    const std::uint64_t bond = finalis::consensus::kTxTimedMinForfeitBond;
    confirm = QString("Seal %1 bytes of data until block %2\n\nIt is published in block %3 for anyone to read; "
                      "nobody, including the validators, can read it before.\nFee: %4\nBond (returned when it opens): %5")
                  .arg(data.size())
                  .arg(prepared->unlock_height)
                  .arg(prepared->unlock_height + 1)
                  .arg(format_coin_amount(prepared->terms.prepaid_fee))
                  .arg(format_coin_amount(bond)) +
              timed_long_lock_note(prepared->terms);
    if (QMessageBox::question(this, "Confirm Sealed Data", confirm, QMessageBox::Yes | QMessageBox::No,
                              QMessageBox::No) != QMessageBox::Yes) {
      show_send_inline_status("Send cancelled");
      return;
    }
    const auto chain_domain = signing_chain_domain();
    if (!chain_domain) {
      QMessageBox::warning(this, "Send", "Not connected to a verified endpoint: transactions are signed for its chain. Wait for the connection, then retry.");
      return;
    }
    const auto privkey_holder = key_bytes(key->privkey);  // wiped on scope exit
    const auto own_script = finalis::address::p2pkh_script_pubkey(own_decoded->pubkey_hash);
    TimedTxParams params;
    params.fee_outpoint = prepared->plan.fee_coin.first;
    params.fee_prev_out = prepared->plan.fee_coin.second;
    params.prepaid_fee = prepared->terms.prepaid_fee;
    params.forfeit_bond = bond;
    params.bond_refund_script = own_script;
    if (prepared->plan.fee_change_units > 0) params.fee_change = TxOut{prepared->plan.fee_change_units, own_script};
    params.unlock_height = prepared->unlock_height;
    params.committee_epoch = prepared->committee_epoch;
    params.committee_root = prepared->committee_root;
    params.committee_keys = prepared->committee_keys;
    params.threshold = static_cast<std::uint32_t>(finalis::consensus::quorum_threshold(prepared->committee_keys.size()));
    Hash32 seed = random_hash32();
    crypto::ScopedWipe<Hash32> wipe_seed(seed);
    auto timed = finalis::build_signed_timed_tx(*chain_domain, params, TimedReveal{data}, privkey_holder.bytes, seed, &err);
    if (!timed) {
      QMessageBox::warning(this, "Send", QString::fromStdString(err));
      return;
    }
    tx_bytes = timed->serialize();
    reserved_inputs.push_back(prepared->plan.fee_coin.first);
  } else if (mode == WalletSendMode::TransparentToTransparent) {
    if (const auto recipient_err = recipient_address_error(destination)) {
      QMessageBox::warning(this, "Send", *recipient_err);
      return;
    }
    auto decoded_to = finalis::address::decode(destination.toStdString());
    if (!decoded_to) {
      QMessageBox::warning(this, "Send", "Destination address is invalid.");
      return;
    }
    std::size_t reserved_excluded = 0;
    std::size_t pending_reserved_excluded = 0;
    std::size_t onboarding_reserved_excluded = 0;
    QString prev_err;
    auto available_prevs =
        send_available_prevs(&reserved_excluded, &pending_reserved_excluded, &onboarding_reserved_excluded, &prev_err);
    if (!available_prevs) {
      show_send_inline_warning(prev_err.isEmpty() ? "No spendable finalized inputs are currently available." : prev_err);
      show_send_inline_status("Send blocked");
      return;
    }
    auto key = load_wallet_key(&err);
    if (!key) {
      QMessageBox::warning(this, "Send", QString::fromStdString(err));
      return;
    }
    auto own_decoded = finalis::address::decode(wallet->address);
    if (!own_decoded) {
      QMessageBox::warning(this, "Send", "Wallet address is invalid.");
      return;
    }
    auto plan = finalis::plan_wallet_p2pkh_send(
        *available_prevs, finalis::address::p2pkh_script_pubkey(decoded_to->pubkey_hash),
        finalis::address::p2pkh_script_pubkey(own_decoded->pubkey_hash), amount,
        send_fee_units(kSendSizeEstimateBytes), finalis::DEFAULT_WALLET_DUST_THRESHOLD_UNITS, &err);
    if (!plan) {
      QMessageBox::warning(this, "Send", QString::fromStdString(err));
      return;
    }

    const QString change_text =
        plan->change_units > 0
            ? QString("%1 back to %2")
                  .arg(format_coin_amount(plan->change_units))
                  .arg(elide_middle(QString::fromStdString(wallet->address)))
            : QString("Folded into fee (dust <= %1 units)").arg(finalis::DEFAULT_WALLET_DUST_THRESHOLD_UNITS);
    send_review_recipient_label_->setText(destination);
    send_review_amount_label_->setText(format_coin_amount(amount));
    send_review_fee_label_->setText(format_coin_amount(plan->applied_fee_units));
    send_review_total_label_->setText(format_coin_amount(amount + plan->applied_fee_units));
    send_review_change_label_->setText(change_text);
    send_review_inputs_label_->setText(QString::number(plan->selected_prevs.size()));
    QString note =
        "The wallet will broadcast through the configured lightserver list. Final settlement is finalized inclusion.";
    if (reserved_excluded > 0) {
      note += QString("\nReserved finalized inputs excluded: %1.").arg(reserved_excluded);
      const QString reservation_breakdown = send_reservation_note(pending_reserved_excluded, onboarding_reserved_excluded);
      if (!reservation_breakdown.isEmpty()) note += "\n" + reservation_breakdown;
    }
    send_review_note_label_->setText(note);
    show_send_inline_status("Ready to confirm");
    if (send_review_warning_label_) send_review_warning_label_->hide();

    confirm = QString("Send to %1\n\nAmount: %2\nFee: %3\nTotal spend: %4\nChange: %5\nInputs selected: %6")
                  .arg(elide_middle(destination))
                  .arg(format_coin_amount(amount))
                  .arg(format_coin_amount(plan->applied_fee_units))
                  .arg(format_coin_amount(amount + plan->applied_fee_units))
                  .arg(change_text)
                  .arg(plan->selected_prevs.size());
    if (reserved_excluded > 0) {
      confirm += QString("\nReserved finalized inputs excluded: %1").arg(reserved_excluded);
      const QString reservation_breakdown = send_reservation_note(pending_reserved_excluded, onboarding_reserved_excluded);
      if (!reservation_breakdown.isEmpty()) confirm += "\n" + reservation_breakdown;
    }
    confirm += "\n\nA submitted payment is not final until it is finalized.";
    if (QMessageBox::question(this, "Confirm Send", confirm, QMessageBox::Yes | QMessageBox::No, QMessageBox::No) !=
        QMessageBox::Yes) {
      show_send_inline_status("Send cancelled");
      return;
    }

    const auto chain_domain = signing_chain_domain();
    if (!chain_domain) {
      QMessageBox::warning(this, "Send", "Not connected to a verified endpoint: transactions are signed for its chain. Wait for the connection, then retry.");
      return;
    }
    auto tx = finalis::build_signed_p2pkh_tx_multi_input(
        *chain_domain, plan->selected_prevs, key_bytes(key->privkey).bytes, plan->outputs, &err);
    if (!tx) {
      QMessageBox::warning(this, "Send", QString::fromStdString(err));
      return;
    }
    tx_bytes = tx->serialize();
    reserved_inputs.reserve(plan->selected_prevs.size());
    for (const auto& [op, _] : plan->selected_prevs) reserved_inputs.push_back(op);
    auto_retry_allowed = true;
    cached_key = *key;
    cached_sender_address = *own_decoded;
  } else if (mode == WalletSendMode::TransparentToConfidential) {
    QString recipient_err;
    auto parsed_recipient = parse_confidential_recipient_descriptor(destination, &recipient_err);
    if (!parsed_recipient) {
      QMessageBox::warning(this, "Send", recipient_err);
      return;
    }
    std::size_t reserved_excluded = 0;
    std::size_t pending_reserved_excluded = 0;
    std::size_t onboarding_reserved_excluded = 0;
    QString prev_err;
    auto available_prevs =
        send_available_prevs(&reserved_excluded, &pending_reserved_excluded, &onboarding_reserved_excluded, &prev_err);
    if (!available_prevs) {
      show_send_inline_warning(prev_err.isEmpty() ? "No spendable finalized inputs are currently available." : prev_err);
      show_send_inline_status("Send blocked");
      return;
    }
    auto key = load_wallet_key(&err);
    if (!key) {
      QMessageBox::warning(this, "Send", QString::fromStdString(err));
      return;
    }
    const std::uint64_t base_required = amount + send_fee_units(kSendSizeEstimateBytes);
    auto selected_prev = select_single_covering_prev(*available_prevs, base_required);
    if (!selected_prev) {
      QMessageBox::warning(
          this, "Send",
          QString("Transparent -> confidential currently requires one finalized UTXO covering at least %1.")
              .arg(format_coin_amount(base_required)));
      return;
    }
    std::uint64_t applied_fee_units = send_fee_units(kSendSizeEstimateBytes);
    std::optional<TransparentTxOutV2> change_output;
    QString change_text = "No transparent change output.";
    const std::uint64_t leftover = selected_prev->second.value - base_required;
    if (leftover > 0) {
      if (leftover <= finalis::DEFAULT_WALLET_DUST_THRESHOLD_UNITS) {
        applied_fee_units += leftover;
        change_text = QString("No change output. Dust %1 folded into fee.").arg(format_coin_amount(leftover));
      } else {
        auto own_decoded = finalis::address::decode(wallet->address);
        if (!own_decoded) {
          QMessageBox::warning(this, "Send", "Wallet change address is invalid.");
          return;
        }
        change_output = TransparentTxOutV2{
            leftover,
            finalis::address::p2pkh_script_pubkey(own_decoded->pubkey_hash),
        };
        change_text = QString("%1 transparent change back to %2")
                          .arg(format_coin_amount(leftover))
                          .arg(elide_middle(QString::fromStdString(wallet->address)));
      }
    }
    auto recipient = parsed_recipient->recipient;
    Hash32 blind_seed = random_hash32();
    Hash32 rangeproof_nonce = random_hash32();
    crypto::ConfidentialOutputSecrets secrets{.amount = amount};
    crypto::ScopedWipe<Hash32, Hash32, Hash32> wipe_secrets(blind_seed, secrets.value_blind.bytes, rangeproof_nonce);
    if (auto blind = finalis::wallet::derive_output_value_blind(blind_seed, recipient.one_time_pubkey)) {
      secrets.value_blind = *blind;
      crypto::secure_wipe(blind->bytes);
    } else {
      QMessageBox::warning(this, "Send", "Failed to derive confidential output blind.");
      return;
    }
    if (parsed_recipient->memo_key.has_value()) {
      auto recovery_memo =
          encrypt_confidential_recovery_memo(amount, blind_seed, *parsed_recipient->memo_key,
                                             recipient.one_time_pubkey, recipient.ephemeral_pubkey);
      if (!recovery_memo) {
        QMessageBox::warning(this, "Send", "Failed to encrypt confidential recovery memo.");
        return;
      }
      recipient.memo = *recovery_memo;
    }
    auto confidential_out = build_confidential_output(recipient, secrets, rangeproof_nonce, &err);
    if (!confidential_out) {
      QMessageBox::warning(this, "Send", QString::fromStdString(err));
      return;
    }
    const auto chain_domain = signing_chain_domain();
    if (!chain_domain) {
      QMessageBox::warning(this, "Send", "Not connected to a verified endpoint: transactions are signed for its chain. Wait for the connection, then retry.");
      return;
    }
    auto tx = build_txv2_transparent_to_confidential(
        *chain_domain, selected_prev->first, selected_prev->second, key_bytes(key->privkey).bytes,
        selected_prev->second.value, change_output, *confidential_out, secrets.value_blind, amount,
        applied_fee_units, &err);
    if (!tx) {
      QMessageBox::warning(this, "Send", QString::fromStdString(err));
      return;
    }
    send_review_recipient_label_->setText(elide_middle(destination, 18));
    send_review_amount_label_->setText(format_coin_amount(amount));
    send_review_fee_label_->setText(format_coin_amount(applied_fee_units));
    send_review_total_label_->setText(format_coin_amount(selected_prev->second.value));
    send_review_change_label_->setText(change_text);
    send_review_inputs_label_->setText("1");
    send_review_note_label_->setText(
        "The wallet will broadcast a TxV2 transparent -> confidential transfer through the configured lightserver list.");
    show_send_inline_status("Ready to confirm");
    if (send_review_warning_label_) send_review_warning_label_->hide();
    confirm = QString("Send confidential TxV2\n\nDescriptor: %1\nAmount: %2\nFee: %3\nTotal spend: %4\nChange: %5\nInputs selected: 1")
                  .arg(elide_middle(destination, 18))
                  .arg(format_coin_amount(amount))
                  .arg(format_coin_amount(applied_fee_units))
                  .arg(format_coin_amount(selected_prev->second.value))
                  .arg(change_text);
    if (QMessageBox::question(this, "Confirm Send", confirm, QMessageBox::Yes | QMessageBox::No, QMessageBox::No) !=
        QMessageBox::Yes) {
      show_send_inline_status("Send cancelled");
      return;
    }
    tx_bytes = tx->serialize();
    reserved_inputs.push_back(selected_prev->first);
    cached_key = *key;
    cached_sender_address = finalis::address::decode(wallet->address);
  } else if (mode == WalletSendMode::ConfidentialToConfidential) {
    if (confidential_storage_locked_) {
      QMessageBox::warning(this, "Send", "Unlock confidential state first.");
      return;
    }
    WalletStore::State state;
    if (!store_.load(&state)) {
      QMessageBox::warning(this, "Send", "Unable to load local confidential wallet state.");
      return;
    }
    const auto chain_domain = signing_chain_domain();
    if (!chain_domain) {
      QMessageBox::warning(this, "Send", "Not connected to a verified endpoint: transactions are signed for its chain. Wait for the connection, then retry.");
      return;
    }
    QString plan_err;
    (void)reload_pending_sends(nullptr);  // checked again before anything is sent
    auto plan = plan_confidential_send(*chain_domain, state, pending_wallet_reserved_outpoints(), destination, amount, send_fee_units(kSendSizeEstimateBytes), &plan_err);
    if (!plan) {
      QMessageBox::warning(this, "Send", plan_err);
      return;
    }
    const QString change_text = plan->change > 0
                                    ? QString("%1 confidential change to your account").arg(format_coin_amount(plan->change))
                                    : QString("none");
    confirm = QString("Send confidential TxV2 (amounts hidden)\n\nRequest: %1\nAmount: %2\nFee: %3\nInputs total: %4\nChange: %5\nInputs selected: %6")
                  .arg(elide_middle(destination, 18))
                  .arg(format_coin_amount(amount))
                  .arg(format_coin_amount(send_fee_units(kSendSizeEstimateBytes)))
                  .arg(format_coin_amount(plan->input_total))
                  .arg(change_text)
                  .arg(plan->spent.size());
    if (QMessageBox::question(this, "Confirm Send", confirm, QMessageBox::Yes | QMessageBox::No, QMessageBox::No) !=
        QMessageBox::Yes) {
      show_send_inline_status("Send cancelled");
      return;
    }
    tx_bytes = plan->tx.serialize();
    reserved_inputs = plan->spent;
    if (plan->change_request_index.has_value()) {
      change_request_used = std::make_pair(plan->change_account_id, *plan->change_request_index);
    }
  } else {
    if (const auto recipient_err = recipient_address_error(destination)) {
      QMessageBox::warning(this, "Send", *recipient_err);
      return;
    }
    auto decoded_to = finalis::address::decode(destination.toStdString());
    if (!decoded_to) {
      QMessageBox::warning(this, "Send", "Destination address is invalid.");
      return;
    }
    if (confidential_storage_locked_) {
      QMessageBox::warning(this, "Send", "Unlock confidential state first.");
      return;
    }
    WalletStore::State state;
    if (!store_.load(&state)) {
      QMessageBox::warning(this, "Send", "Unable to load local confidential wallet state.");
      return;
    }
    const auto reserved = pending_wallet_reserved_outpoints();
    const std::uint64_t total_units = amount + send_fee_units(kSendSizeEstimateBytes);
    QString selection_err;
    auto coin = select_exact_confidential_coin(state, reserved, total_units, &selection_err);
    if (!coin) {
      QMessageBox::warning(this, "Send", selection_err);
      return;
    }
    Hash32 spend_auth_nonce = random_hash32();
    Hash32 excess_auth_nonce = random_hash32();
    crypto::ScopedWipe<Hash32, Hash32> wipe_nonces(spend_auth_nonce, excess_auth_nonce);
    const auto chain_domain = signing_chain_domain();
    if (!chain_domain) {
      QMessageBox::warning(this, "Send", "Not connected to a verified endpoint: transactions are signed for its chain. Wait for the connection, then retry.");
      return;
    }
    auto tx = build_txv2_confidential_to_transparent(
        *chain_domain, *coin,
        TransparentTxOutV2{
            amount,
            finalis::address::p2pkh_script_pubkey(decoded_to->pubkey_hash),
        },
        send_fee_units(kSendSizeEstimateBytes), spend_auth_nonce, excess_auth_nonce, &err);
    if (!tx) {
      QMessageBox::warning(this, "Send", QString::fromStdString(err));
      return;
    }
    send_review_recipient_label_->setText(destination);
    send_review_amount_label_->setText(format_coin_amount(amount));
    send_review_fee_label_->setText(format_coin_amount(send_fee_units(kSendSizeEstimateBytes)));
    send_review_total_label_->setText(format_coin_amount(total_units));
    send_review_change_label_->setText("No change. Exact confidential coin spend only.");
    send_review_inputs_label_->setText("1");
    send_review_note_label_->setText(
        "The wallet will broadcast a TxV2 confidential -> transparent transfer. Current support is exact single-coin full-spend only.");
    show_send_inline_status("Ready to confirm");
    if (send_review_warning_label_) send_review_warning_label_->hide();
    confirm = QString("Send confidential spend TxV2\n\nTo: %1\nAmount: %2\nFee: %3\nTotal spend: %4\nChange: none\nInputs selected: 1")
                  .arg(elide_middle(destination))
                  .arg(format_coin_amount(amount))
                  .arg(format_coin_amount(send_fee_units(kSendSizeEstimateBytes)))
                  .arg(format_coin_amount(total_units));
    if (QMessageBox::question(this, "Confirm Send", confirm, QMessageBox::Yes | QMessageBox::No, QMessageBox::No) !=
        QMessageBox::Yes) {
      show_send_inline_status("Send cancelled");
      return;
    }
    tx_bytes = tx->serialize();
    reserved_inputs.push_back(coin->outpoint);
  }

  if (std::string sends_err; !reload_pending_sends(&sends_err)) {
    QMessageBox::warning(this, "Send", "Nothing was sent: " + QString::fromStdString(sends_err));
    return;
  }
  const std::string recipient = mode == WalletSendMode::TimedReveal ? std::string() : destination.toStdString();
  if (!confirm_not_a_repeat(recipient, amount)) {
    show_send_inline_status("Send cancelled");
    return;
  }
  auto record = make_pending_send(tx_bytes, reserved_inputs);
  record.recipient = recipient;
  record.amount = amount;
  if (timed_record.has_value()) {
    for (const auto& [op, out] : timed_record->body_inputs) {
      record.body_inputs.push_back(PendingCoin{op, transparent_utxo_leaf(out.value, out.script_pubkey)});
    }
  }
  std::string sent_txid_hex = hex_encode32(record.txid);
  auto report = record_and_broadcast(std::move(record), std::nullopt, &used_endpoint);
  if (!report.attempted) {
    QMessageBox::warning(this, "Send", "Nothing was sent: " + QString::fromStdString(report.error));
    return;
  }
  const auto* result = &report.answer;
  bool retried = false;
  // Every server that answered gave a verdict against it, so it is no longer recorded.
  if (!report.pending) {
    if (result->error_code == "mempool_full_not_good_enough") {
      QString detail = "Network is busy. Your transaction was not accepted because its fee rate is too low for current mempool pressure. Try again later.";
      if (result->min_fee_rate_to_enter_when_full.has_value()) {
        detail += QString("\n\nCurrent minimum fee rate to enter: %1 milliunits/byte.")
                      .arg(QString::number(*result->min_fee_rate_to_enter_when_full));
      }
      QMessageBox::warning(this, "Send", detail);
    } else if (result->error == "missing utxo" || result->error_code == "tx_missing_or_unconfirmed_input") {
      QString refresh_err;
      (void)refresh_finalized_send_state(&refresh_err);
      if (auto_retry_allowed && cached_key.has_value() && cached_sender_address.has_value()) {
        std::size_t reserved_excluded = 0;
        std::size_t pending_reserved_excluded = 0;
        std::size_t onboarding_reserved_excluded = 0;
        QString prev_err;
        auto available_prevs =
            send_available_prevs(&reserved_excluded, &pending_reserved_excluded, &onboarding_reserved_excluded, &prev_err);
        if (available_prevs) {
          auto decoded_to = finalis::address::decode(destination.toStdString());
          if (decoded_to) {
            auto retry_plan = finalis::plan_wallet_p2pkh_send(
                *available_prevs, finalis::address::p2pkh_script_pubkey(decoded_to->pubkey_hash),
                finalis::address::p2pkh_script_pubkey(cached_sender_address->pubkey_hash), amount,
                send_fee_units(kSendSizeEstimateBytes), finalis::DEFAULT_WALLET_DUST_THRESHOLD_UNITS, &err);
            const auto retry_domain = signing_chain_domain();
            if (retry_plan && retry_domain) {
              auto retry_tx = finalis::build_signed_p2pkh_tx_multi_input(
                  *retry_domain, retry_plan->selected_prevs,
                  key_bytes(cached_key->privkey).bytes,
                  retry_plan->outputs, &err);
              if (retry_tx) {
                Bytes retry_bytes = retry_tx->serialize();
                std::vector<OutPoint> retry_inputs;
                for (const auto& [op, _] : retry_plan->selected_prevs) retry_inputs.push_back(op);
                auto retry_record = make_pending_send(retry_bytes, retry_inputs);
                retry_record.recipient = recipient;
                retry_record.amount = amount;
                const std::string retry_txid_hex = hex_encode32(retry_record.txid);
                // Safe only because the first transaction is no longer recorded: it cannot go through too.
                auto retry_report = record_and_broadcast(std::move(retry_record), std::nullopt, &used_endpoint);
                if (retry_report.pending) {
                  report = std::move(retry_report);
                  reserved_inputs = std::move(retry_inputs);
                  sent_txid_hex = retry_txid_hex;
                  retried = true;
                }
              }
            }
          }
        }
      }
      if (!retried) {
      QMessageBox::warning(
          this, "Send",
          "Broadcast rejected: missing utxo.\n\nThe finalized spendable set changed before broadcast. The wallet refreshed its finalized state. Review and send again.");
      }
    } else if (result->error_code == "tx_duplicate" || result->error_code == "tx_conflict_in_mempool") {
      QMessageBox::warning(
          this, "Send",
          "This transaction was already submitted or conflicts with another pending spend.");
    } else {
      const std::string reason = !result->error_message.empty() ? result->error_message : result->error;
      QMessageBox::warning(this, "Send", QString("Broadcast rejected: %1").arg(QString::fromStdString(reason)));
    }
    if (!retried) return;
  }
  const bool accepted = report.outcome == lightserver::BroadcastOutcome::Sent;

  local_sent_txids_.push_back(sent_txid_hex);
  pending_wallet_spends_[sent_txid_hex] = reserved_inputs;
  if (timed_record.has_value()) {
    // The sealed transfer's coins stay unspent until it opens. pending_sends_ keeps them reserved; this
    // lists them under the transfer's own txid.
    std::vector<OutPoint> body_inputs;
    for (const auto& [op, _] : timed_record->body_inputs) body_inputs.push_back(op);
    local_sent_txids_.push_back(timed_record->body_txid_hex);
    pending_wallet_spends_[timed_record->body_txid_hex] = body_inputs;
    (void)store_.add_sent_txid(timed_record->body_txid_hex);
    (void)store_.upsert_pending_spend(timed_record->body_txid_hex, body_inputs, timed_record->unlock_height,
                                      static_cast<std::uint64_t>(QDateTime::currentMSecsSinceEpoch()));
    (void)store_.upsert_timed_send(*timed_record);
  }
  if (change_request_used.has_value()) {
    // Never hand this request index out again; the change is imported when the tx finalizes.
    WalletStore::State state;
    if (store_.load(&state)) {
      for (auto& account : state.confidential_accounts) {
        if (account.account_id != change_request_used->first || account.next_request_index > change_request_used->second) continue;
        account.next_request_index = change_request_used->second + 1;
        (void)store_.upsert_confidential_account(account);
      }
    }
  }
  mark_refresh_state_changed();
  (void)store_.add_sent_txid(sent_txid_hex);
  (void)store_.upsert_pending_spend(sent_txid_hex, reserved_inputs, tip_height_,
                                    static_cast<std::uint64_t>(QDateTime::currentMSecsSinceEpoch()));
  save_wallet_local_state();
  append_local_event(QString("[pending] sent %1 -> %2 (%3)")
                         .arg(mode == WalletSendMode::TimedReveal ? QString("sealed data")
                                                                   : format_coin_amount(amount))
                         .arg(mode == WalletSendMode::TimedReveal ? QString("reveal") : elide_middle(destination))
                         .arg(elide_middle(QString::fromStdString(sent_txid_hex), 12)));
  refresh_chain_state(false);
  if (!report.error.empty()) {
    QMessageBox::warning(this, "Send", QString::fromStdString(report.error));
  }
  if (!accepted) {
    show_send_inline_status("Result unknown: it may still go through. Its coins stay reserved.");
    QMessageBox::warning(this, "Send",
                         QString("No server confirmed this payment, but it may still go through. Do NOT make it again. "
                                 "Use Unfinished Sends to send the same transaction again or to cancel it.\n\nTxid: %1")
                             .arg(QString::fromStdString(sent_txid_hex)));
    return;
  }
  const QString endpoint_note = used_endpoint.isEmpty() ? QString{} : QString(" via %1").arg(display_lightserver_endpoint(used_endpoint));
  show_send_inline_status(QString("Submitted, not final%1. Not paid until finalized; inputs stay reserved until then.")
                              .arg(endpoint_note));
  statusBar()->showMessage(QString("Transaction submitted, not final%1.").arg(endpoint_note), 3000);
}

void WalletWindow::show_selected_history_detail() {
  update_selected_history_detail();
  if (activity_detail_view_) activity_detail_view_->setFocus();
}

void WalletWindow::update_selected_history_detail() {
  if (!activity_detail_title_label_ || !activity_detail_view_) return;
  const int row = history_view_ ? history_view_->currentRow() : -1;
  if (row < 0 || row >= static_cast<int>(history_row_refs_.size())) {
    activity_detail_title_label_->setText("No record selected");
    activity_detail_view_->setPlainText("Choose an activity row to inspect the current details.");
    return;
  }
  const auto ref = history_row_refs_[static_cast<std::size_t>(row)];
  if (ref.index < 0) {
    QString detail = "The selected row is only a cached summary and does not contain full wallet activity details yet.";
    if (wallet_view_snapshot_.has_value() && row < static_cast<int>(wallet_view_snapshot_->history_rows.size())) {
      const auto& cached = wallet_view_snapshot_->history_rows[static_cast<std::size_t>(row)];
      activity_detail_title_label_->setText(QString("%1 · Cached Summary")
                                                .arg(QString::fromStdString(cached.col1).isEmpty()
                                                         ? "Cached"
                                                         : QString::fromStdString(cached.col1)));
      activity_detail_view_->setPlainText(
          QString("Category: %1\nStatus: %2\nAmount: %3\nReference: %4\nState: %5\n\nCached view summary loaded from local wallet state. Full row detail will refresh after background sync.")
              .arg(QString::fromStdString(cached.col0),
                   QString::fromStdString(cached.col1),
                   QString::fromStdString(cached.col2),
                   QString::fromStdString(cached.col3),
                   QString::fromStdString(cached.col4)));
      return;
    }
    activity_detail_title_label_->setText("No inspectable details");
    activity_detail_view_->setPlainText(detail);
    return;
  }
  if (ref.source == HistoryRowRef::Source::Chain) {
    if (static_cast<std::size_t>(ref.index) >= chain_records_.size()) return;
    const auto& rec = chain_records_[static_cast<std::size_t>(ref.index)];
    activity_detail_title_label_->setText(QString("%1 · %2").arg(title_case_status(rec.status), display_chain_kind(rec.kind)));
    activity_detail_view_->setPlainText(
        QString("Status: %1\nCategory: %2\nAmount/Detail: %3\nReference: %4\nState/Height: %5\nTransaction: %6\n\n%7")
            .arg(title_case_status(rec.status),
                 display_chain_kind(rec.kind),
                 rec.amount.isEmpty() ? "-" : rec.amount,
                 rec.reference.isEmpty() ? "-" : rec.reference,
                 rec.height.isEmpty() ? "-" : rec.height,
                 rec.txid,
                 rec.details));
    return;
  }
  if (ref.source == HistoryRowRef::Source::Local) {
    if (static_cast<std::size_t>(ref.index) >= local_history_lines_.size()) return;
    const auto& line = local_history_lines_[static_cast<std::size_t>(ref.index)];
    const auto pending = local_pending_state(line, local_history_lines_, local_sent_txids_);
    activity_detail_title_label_->setText(QString("%1 · %2")
                                              .arg(title_case_status(local_history_status(line, pending)),
                                                   local_history_kind(line)));
    activity_detail_view_->setPlainText(
        QString("Status: %1\nCategory: %2\nReference: %3\nState: %4\n\n%5")
            .arg(title_case_status(local_history_status(line, pending)),
                 local_history_kind(line),
                 local_history_reference(line).isEmpty() ? "-" : local_history_reference(line),
                 local_history_state(line, pending),
                 line));
    return;
  }
  if (ref.source == HistoryRowRef::Source::Confidential) {
    if (static_cast<std::size_t>(ref.index) >= confidential_coin_views_.size()) return;
    const auto& coin = confidential_coin_views_[static_cast<std::size_t>(ref.index)];
    const auto reservation_it = pending_confidential_reservations_.find(coin.outpoint);
    const bool reserved = reservation_it != pending_confidential_reservations_.end();
    const std::uint64_t now_ms = static_cast<std::uint64_t>(QDateTime::currentMSecsSinceEpoch());
    const QString reservation_text =
        reserved ? pending_release_state_text(reservation_it->second) : "No active reservation";
    activity_detail_title_label_->setText(
        QString("%1 · Confidential Coin").arg(coin.spent ? "Spent" : (reserved ? "Reserved" : "Finalized")));
    activity_detail_view_->setPlainText(
        QString("Status: %1\nCategory: Confidential Coin\nAmount: %2\nOutpoint: %3:%4\nAccount: %5\nOne-time key: %6\nReservation: %7")
            .arg(coin.spent ? "Spent" : (reserved ? "Reserved" : "Unspent"),
                 format_coin_amount(coin.amount),
                 coin.txid_hex,
                 QString::number(coin.vout),
                 coin.account_id.isEmpty() ? "-" : coin.account_id,
                 coin.one_time_pubkey_hex,
                 reservation_text));
    return;
  }
}

void WalletWindow::refresh_history_table() {
  if (!history_view_) return;
  history_view_->setUpdatesEnabled(false);
  history_view_->setRowCount(0);
  history_row_refs_.clear();
  const QString filter = history_filter_combo_ ? history_filter_combo_->currentText() : "All";
  history_view_->setSortingEnabled(false);
  if (chain_records_.empty() && local_history_lines_.empty() && confidential_coin_views_.empty() &&
      wallet_view_snapshot_.has_value()) {
    const auto& snapshot = *wallet_view_snapshot_;
    if (activity_finalized_count_label_) activity_finalized_count_label_->setText(QString::fromStdString(snapshot.activity_finalized_count_text));
    if (activity_pending_count_label_) activity_pending_count_label_->setText(QString::fromStdString(snapshot.activity_pending_count_text));
    if (activity_local_count_label_) activity_local_count_label_->setText(QString::fromStdString(snapshot.activity_local_count_text));
    if (activity_confidential_count_label_) activity_confidential_count_label_->setText(QString::fromStdString(snapshot.activity_confidential_count_text));
    int populated_rows = 0;
    history_view_->setRowCount(static_cast<int>(snapshot.history_rows.size()));
    for (const auto& row : snapshot.history_rows) {
      if (filter == "Pending" && QString::fromStdString(row.col1).trimmed().toUpper() != "PENDING") continue;
      const int r = populated_rows++;
      auto* status_item = new QTableWidgetItem(QString::fromStdString(row.col1));
      apply_status_item_style(status_item);
      history_view_->setItem(r, 0, new QTableWidgetItem(QString::fromStdString(row.col0)));
      history_view_->setItem(r, 1, status_item);
      history_view_->setItem(r, 2, new QTableWidgetItem(QString::fromStdString(row.col2)));
      history_view_->setItem(r, 3, new QTableWidgetItem(QString::fromStdString(row.col3)));
      history_view_->setItem(r, 4, new QTableWidgetItem(QString::fromStdString(row.col4)));
      history_row_refs_.push_back(HistoryRowRef{HistoryRowRef::Source::Local, -1});
    }
    history_view_->setRowCount(populated_rows);
    if (history_row_refs_.empty()) {
      history_view_->setRowCount(1);
      history_view_->setItem(0, 0, new QTableWidgetItem("No history cached"));
      history_row_refs_.push_back(HistoryRowRef{HistoryRowRef::Source::Local, -1});
    }
    history_view_->setSortingEnabled(true);
    history_view_->setUpdatesEnabled(true);
    update_selected_history_detail();
    return;
  }
  int finalized_count = 0;
  int pending_count = 0;
  int local_count = 0;
  int confidential_count = 0;
  struct HistoryDisplayRow {
    QString type;
    QString status;
    QString amount;
    QString reference;
    QString height_or_state;
    HistoryRowRef::Source source{HistoryRowRef::Source::Chain};
    int index{-1};
    int bucket{0};
    qulonglong numeric_height{0};
    bool numeric_height_ok{false};
    int insertion_order{0};
  };
  std::vector<HistoryDisplayRow> rows;
  auto push_row = [&](const QString& type, const QString& status, const QString& amount,
                      const QString& reference, const QString& height_or_state,
                      HistoryRowRef::Source source, int index, int bucket) {
    if (filter == "On-Chain" && source != HistoryRowRef::Source::Chain) return;
    if (filter == "Local" && source != HistoryRowRef::Source::Local) return;
    if (filter == "Confidential" && source != HistoryRowRef::Source::Confidential) return;
    if (filter == "Pending" && status.trimmed().toUpper() != "PENDING") return;
    if (status.trimmed().toUpper() == "FINALIZED") ++finalized_count;
    if (status.trimmed().toUpper() == "PENDING") ++pending_count;
    if (source == HistoryRowRef::Source::Local) ++local_count;
    if (source == HistoryRowRef::Source::Confidential) ++confidential_count;
    bool height_ok = false;
    const qulonglong numeric_height = height_or_state.toULongLong(&height_ok);
    rows.push_back(HistoryDisplayRow{
        type,
        status,
        amount,
        reference,
        height_or_state,
        source,
        index,
        bucket,
        numeric_height,
        height_ok,
        static_cast<int>(rows.size()),
    });
  };
  for (std::size_t i = 0; i < chain_records_.size(); ++i) {
    const auto& rec = chain_records_[i];
    const QString upper = rec.status.trimmed().toUpper();
    const int bucket = upper == "PENDING" ? 1 : (upper == "FINALIZED" ? 3 : 4);
    push_row(display_chain_kind(rec.kind), rec.status, rec.amount, elide_middle(rec.reference, 10), rec.height,
             HistoryRowRef::Source::Chain, static_cast<int>(i), bucket);
  }
  for (std::size_t i = 0; i < local_history_lines_.size(); ++i) {
    const auto& line = local_history_lines_[i];
    const auto pending = local_pending_state(line, local_history_lines_, local_sent_txids_);
    const QString status = local_history_status(line, pending);
    const QString upper = status.trimmed().toUpper();
    const int bucket = upper == "PENDING" ? 0 : (upper == "FINALIZED" ? 2 : 4);
    push_row(local_history_kind(line), status, "-",
             elide_middle(local_history_reference(line), 10),
             local_history_state(line, pending),
             HistoryRowRef::Source::Local, static_cast<int>(i), bucket);
  }
  for (std::size_t i = 0; i < confidential_coin_views_.size(); ++i) {
    const auto& rec = confidential_coin_views_[i];
    const bool reserved = pending_confidential_reservations_.find(rec.outpoint) != pending_confidential_reservations_.end();
    push_row("Confidential Coin", rec.spent ? "FINALIZED" : (reserved ? "PENDING" : "FINALIZED"), format_coin_amount(rec.amount),
             QString("%1:%2").arg(elide_middle(rec.txid_hex, 10)).arg(rec.vout),
             rec.spent ? "spent" : (reserved ? "reserved" : "unspent"),
             HistoryRowRef::Source::Confidential, static_cast<int>(i), rec.spent ? 4 : (reserved ? 1 : 3));
  }
  std::stable_sort(rows.begin(), rows.end(), [](const HistoryDisplayRow& a, const HistoryDisplayRow& b) {
    if (a.bucket != b.bucket) return a.bucket < b.bucket;
    if (a.numeric_height_ok != b.numeric_height_ok) return a.numeric_height_ok > b.numeric_height_ok;
    if (a.numeric_height_ok && b.numeric_height_ok && a.numeric_height != b.numeric_height) return a.numeric_height > b.numeric_height;
    if (a.source == HistoryRowRef::Source::Local && b.source == HistoryRowRef::Source::Local) return a.index > b.index;
    return a.insertion_order < b.insertion_order;
  });
  history_view_->setRowCount(static_cast<int>(rows.size()));
  history_row_refs_.reserve(rows.size());
  for (std::size_t i = 0; i < rows.size(); ++i) {
    const auto& row_data = rows[i];
    const int row = static_cast<int>(i);
    const QString source_suffix =
        row_data.source == HistoryRowRef::Source::Local ? " (local)" : QString{};
    history_view_->setItem(row, 0, new QTableWidgetItem(row_data.type + source_suffix));
    const bool local_pending = row_data.status.trimmed().toUpper() == "PENDING" &&
                               (row_data.source == HistoryRowRef::Source::Chain || row_data.source == HistoryRowRef::Source::Local);
    auto* status_item = new QTableWidgetItem(local_pending ? "Pending (local)" : title_case_status(row_data.status));
    apply_status_item_style(status_item);
    history_view_->setItem(row, 1, status_item);
    auto* amount_item = new QTableWidgetItem(row_data.amount);
    if (row_data.source == HistoryRowRef::Source::Chain) {
      apply_amount_item_style(amount_item, row_data.type, status_item->text());
    }
    history_view_->setItem(row, 2, amount_item);
    history_view_->setItem(row, 3, new QTableWidgetItem(row_data.reference));
    history_view_->setItem(row, 4, new QTableWidgetItem(row_data.height_or_state));
    history_row_refs_.push_back(HistoryRowRef{row_data.source, row_data.index});
  }
  if (history_view_->rowCount() == 0) {
    history_view_->setRowCount(1);
    QString message = "No history recorded yet";
    if (filter == "On-Chain") message = "No on-chain records yet";
    else if (filter == "Local") message = "No local activity records yet";
    else if (filter == "Confidential") message = "No confidential coin records yet";
    else if (filter == "Pending") message = "No pending records";
    auto* item = new QTableWidgetItem(message);
    item->setData(Qt::UserRole, -1);
    history_view_->setItem(0, 0, item);
    history_row_refs_.push_back(HistoryRowRef{HistoryRowRef::Source::Chain, -1});
  }
  history_detail_button_->setEnabled(!history_row_refs_.empty() &&
                                     !(history_row_refs_.size() == 1 && history_row_refs_[0].index < 0));
  if (activity_finalized_count_label_) activity_finalized_count_label_->setText(QString("Finalized: %1").arg(finalized_count));
  if (activity_pending_count_label_) activity_pending_count_label_->setText(QString("Pending: %1").arg(pending_count));
  if (activity_local_count_label_) activity_local_count_label_->setText(QString("Local: %1").arg(local_count));
  if (activity_confidential_count_label_) {
    activity_confidential_count_label_->setText(QString("Confidential: %1").arg(confidential_count));
  }
  history_view_->setUpdatesEnabled(true);
  update_selected_history_detail();
}

void WalletWindow::persist_wallet_view_snapshot() {
  if (!wallet_ || !history_view_ || !overview_page_) return;
  WalletStore::WalletViewSnapshot snapshot;
  snapshot.balance_text = balance_label_ ? balance_label_->text().toStdString() : "";
  snapshot.pending_balance_text = pending_balance_label_ ? pending_balance_label_->text().toStdString() : "";
  snapshot.confidential_balance_text = confidential_balance_label_ ? confidential_balance_label_->text().toStdString() : "";
  snapshot.confidential_request_summary_text =
      receive_confidential_request_summary_label_ ? receive_confidential_request_summary_label_->text().toStdString() : "";
  snapshot.confidential_coin_summary_text =
      receive_confidential_coin_summary_label_ ? receive_confidential_coin_summary_label_->text().toStdString() : "";
  snapshot.activity_finalized_count_text =
      activity_finalized_count_label_ ? activity_finalized_count_label_->text().toStdString() : "";
  snapshot.activity_pending_count_text =
      activity_pending_count_label_ ? activity_pending_count_label_->text().toStdString() : "";
  snapshot.activity_local_count_text =
      activity_local_count_label_ ? activity_local_count_label_->text().toStdString() : "";
  snapshot.activity_confidential_count_text =
      activity_confidential_count_label_ ? activity_confidential_count_label_->text().toStdString() : "";
  if (auto* preview = overview_page_->activity_preview_table()) {
    for (int row = 0; row < preview->rowCount(); ++row) {
      snapshot.overview_activity_rows.push_back(WalletStore::ViewSnapshotRow{
          .col0 = preview->item(row, 0) ? preview->item(row, 0)->text().toStdString() : "",
          .col1 = preview->item(row, 1) ? preview->item(row, 1)->text().toStdString() : "",
          .col2 = preview->item(row, 2) ? preview->item(row, 2)->text().toStdString() : "",
      });
    }
  }
  for (int row = 0; row < history_view_->rowCount(); ++row) {
    snapshot.history_rows.push_back(WalletStore::ViewSnapshotRow{
        .col0 = history_view_->item(row, 0) ? history_view_->item(row, 0)->text().toStdString() : "",
        .col1 = history_view_->item(row, 1) ? history_view_->item(row, 1)->text().toStdString() : "",
        .col2 = history_view_->item(row, 2) ? history_view_->item(row, 2)->text().toStdString() : "",
        .col3 = history_view_->item(row, 3) ? history_view_->item(row, 3)->text().toStdString() : "",
        .col4 = history_view_->item(row, 4) ? history_view_->item(row, 4)->text().toStdString() : "",
    });
  }
  wallet_view_snapshot_ = snapshot;
  (void)store_.set_wallet_view_snapshot(snapshot);
}

}  // namespace finalis::wallet
