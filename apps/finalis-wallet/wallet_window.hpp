// SPDX-License-Identifier: MIT

#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <QMainWindow>
#include <QString>
#include <QStringList>
#include <QUrl>

#include "common/types.hpp"
#include "lightserver/client.hpp"
#include "onboarding/validator_onboarding.hpp"
#include "utxo/signing.hpp"
#include "utxo/tx.hpp"
#include "wallet/light_verifier.hpp"
#include "wallet/send_flow.hpp"
#include "wallet/verified_balance.hpp"
#include "wallet_store.hpp"

class QLabel;
class QLineEdit;
class QComboBox;
class QSpinBox;
class QCheckBox;
class QPushButton;
class QScrollArea;
class QTableWidget;
class QTabWidget;
class QFrame;
class QTextEdit;
class QTimer;

namespace finalis::keystore {
struct ValidatorKey;
}

namespace finalis::wallet {

QString onboarding_error_display_text(const QString& error_code, const QString& fallback_message);
QString onboarding_badge_html(const QString& badge);
// Whether the funds cover a validator registration's bond and fee. The onboarding record's balance and
// amount win when one exists; without one (no local node yet) the wallet's finalized spendable balance counts.
bool onboarding_funds_sufficient(const std::optional<onboarding::ValidatorOnboardingRecord>& record,
                                 std::uint64_t wallet_spendable_units, std::uint64_t required_total_units);

struct HistoryFlowClassification {
  QString kind;
  QString detail;
};

HistoryFlowClassification classify_wallet_history_flow(std::uint64_t credited, std::uint64_t debited);

// Owns every background worker a window starts so none can outlive it. Threads are never
// detached: finished ones are reaped on the next spawn, the rest are joined on shutdown.
class BackgroundThreads {
 public:
  BackgroundThreads() = default;
  BackgroundThreads(const BackgroundThreads&) = delete;
  BackgroundThreads& operator=(const BackgroundThreads&) = delete;
  ~BackgroundThreads() { shutdown_and_join(); }

  // Runs fn on a new owned thread. Returns false (fn is not run) once shutdown has begun.
  template <typename F>
  bool spawn(F&& fn) {
    std::lock_guard<std::mutex> lock(mu_);
    if (shutdown_.load()) return false;
    reap_finished_locked();
    threads_.emplace_back([this, f = std::forward<F>(fn)]() mutable {
      f();
      std::lock_guard<std::mutex> done_lock(mu_);
      finished_.push_back(std::this_thread::get_id());
    });
    return true;
  }

  bool shutting_down() const { return shutdown_.load(); }

  void shutdown_and_join() {
    {
      std::lock_guard<std::mutex> lock(mu_);
      shutdown_.store(true);
    }
    // Workers may still be spawning (e.g. refresh -> probes) until they observe the flag, so
    // drain in rounds; spawn() refuses new threads once the flag is set.
    for (;;) {
      std::vector<std::thread> batch;
      {
        std::lock_guard<std::mutex> lock(mu_);
        batch.swap(threads_);
        finished_.clear();
      }
      if (batch.empty()) return;
      for (auto& t : batch) {
        if (t.joinable()) t.join();
      }
    }
  }

 private:
  void reap_finished_locked() {
    if (finished_.empty()) return;
    for (auto it = threads_.begin(); it != threads_.end();) {
      if (std::find(finished_.begin(), finished_.end(), it->get_id()) != finished_.end()) {
        it->join();  // already past fn(); returns promptly
        it = threads_.erase(it);
      } else {
        ++it;
      }
    }
    finished_.clear();
  }

  std::atomic<bool> shutdown_{false};
  std::mutex mu_;
  std::vector<std::thread> threads_;
  std::vector<std::thread::id> finished_;
};

class ActivityPage;
class AdvancedPage;
class OverviewPage;
class ReceivePage;
class SendPage;
class SettingsPage;

class WalletWindow final : public QMainWindow {
 public:
  struct ChainRecord {
    QString status;
    QString kind;
    QString amount;
    QString reference;
    QString height;
    QString txid;
    QString details;
  };

  WalletWindow();
  ~WalletWindow() override;

 private:
  struct LoadedWallet {
    std::string file_path;
    std::string passphrase;
    std::string network_name;
    std::string address;
    std::string pubkey_hex;

    ~LoadedWallet() { crypto::secure_wipe(passphrase); }
  };

  struct WalletUtxo {
    std::string txid_hex;
    std::uint32_t vout{0};
    std::uint64_t value{0};
    std::uint64_t height{0};
    finalis::Bytes script_pubkey;
  };

  struct HistoryRowRef {
    enum class Source { Chain, Local, Confidential };
    Source source{Source::Chain};
    int index{-1};
  };

  struct ConfidentialRequestView {
    QString request_id;
    QString account_id;
    QString one_time_pubkey_hex;
    QString ephemeral_pubkey_hex;
    std::uint8_t scan_tag{0};
    bool consumed{false};
  };

  struct ConfidentialCoinView {
    OutPoint outpoint{};
    QString txid_hex;
    std::uint32_t vout{0};
    QString account_id;
    std::uint64_t amount{0};
    QString one_time_pubkey_hex;
    bool spent{false};
  };

  struct EndpointRuntimeState {
    QString last_success;
    QString last_failure;
    QString last_error;
  };

  struct CachedPendingTxStatus {
    lightserver::TxStatusView status;
    QString endpoint;
    QString cached_at;
    std::uint64_t cached_at_ms{0};
  };

  struct EndpointObservation {
    QString endpoint;
    QString network_name;
    QString network_id;
    QString genesis_hash;
    std::uint64_t tip_height{0};
    QString transition_hash;
    QString binary_version;
    QString wallet_api_version;
    bool chain_id_ok{true};
    bool bootstrap_sync_incomplete{false};
    bool peer_height_disagreement{false};
    QString error;
  };

  enum class HistoryPersistMode : std::uint8_t { None = 0, Replace = 1, Append = 2 };

  // Shared with refresh workers, which take `mu` for the whole verification.
  struct LightVerifierSlot {
    std::mutex mu;
    std::optional<LightVerifier> verifier;
    std::string unavailable;  // why there is no verifier
    std::map<OutPoint, Bytes> confidential_leaves;  // expected UTXO leaf per confidential coin
  };

  struct RefreshRequest {
    QString wallet_address;
    QString wallet_network_name;
    QStringList endpoints;
    std::uint64_t previous_tip_height{0};
    QString previous_transition_hash;
    std::vector<ChainRecord> current_chain_records;
    std::vector<std::string> local_sent_txids;
    std::map<std::string, std::vector<OutPoint>> pending_wallet_spends;
    std::vector<PendingCoin> coins_to_prove;  // of the unfinished sends
    std::optional<std::uint64_t> finalized_history_cursor_height;
    std::optional<std::string> finalized_history_cursor_txid;
    std::map<std::string, std::pair<QString, QString>> finalized_tx_summary_cache;
    // Confidential chain scan (empty keys: no accounts, or confidential state locked).
    std::vector<Hash32> confidential_history_keys;
    std::string confidential_key_set_fingerprint;
    std::optional<std::uint64_t> confidential_scanned_through_height;
    std::shared_ptr<LightVerifierSlot> light_verifier;
    std::vector<OutPoint> confidential_unspent;
  };

  struct EndpointProbeResult {
    QString endpoint;
    bool healthy{false};
    QString error;
    std::optional<lightserver::RpcStatusView> status;
    std::optional<lightserver::AddressValidationView> validated_address;
    std::optional<std::vector<lightserver::UtxoView>> utxos;
  };

  struct RefreshResult {
    bool success{false};
    QString error;
    QString active_endpoint;
    std::optional<lightserver::RpcStatusView> status;
    std::vector<WalletUtxo> utxos;
    std::vector<ChainRecord> chain_records;
    std::vector<std::string> local_sent_txids;
    std::map<std::string, std::vector<OutPoint>> pending_wallet_spends;
    std::optional<std::uint64_t> finalized_history_cursor_height;
    std::optional<std::string> finalized_history_cursor_txid;
    std::map<std::string, std::pair<QString, QString>> finalized_tx_summary_cache;
    std::vector<EndpointObservation> observations;
    std::vector<std::pair<QString, QString>> endpoint_failures;
    std::optional<std::pair<QString, bool>> endpoint_success;
    HistoryPersistMode history_persist_mode{HistoryPersistMode::None};
    std::vector<WalletStore::FinalizedHistoryRecord> history_records;
    bool update_history_cursor{false};
    std::vector<std::string> remove_pending_txids;
    std::vector<std::string> remove_sent_txids;
    std::vector<OutPoint> mark_spent_confidential_outpoints;
    // Bytes of this wallet's sends that finalized, so confidential change paying our own derived
    // request keys is imported without a manual "Import Received Confidential Tx".
    std::vector<std::pair<Hash32, Bytes>> finalized_sent_txs;
    CoinEvidenceMap pending_evidence;
    // Finalized txs touching the wallet's confidential keys, in (height, txid) order, and the cursor
    // to store once they are imported. Unset when no scan ran or it failed.
    std::vector<std::pair<Hash32, Bytes>> confidential_scan_txs;
    std::optional<WalletStore::ConfidentialScanCursor> confidential_scan_cursor;
    std::vector<EndpointProbeResult> probe_results;
    // Balance checked against validator signatures (wallet/verified_balance.hpp).
    bool balance_verified{false};
    std::uint64_t balance_verified_height{0};
    QString balance_verification_detail;
    Bytes light_verifier_state;
  };

  void build_ui();
  void load_settings();
  void save_settings() const;
  // Endpoints, validator paths and the explorer URL are kept per network.
  void load_network_settings();
  // A verifier for the active network, resumed from its saved progress.
  void reset_light_verifier();
  QString network_settings_key(const QString& key) const;
  // Moves the open wallet (same key, that network's address) and all chain views to `network`.
  void switch_network(const std::string& network);
  void bind_wallet_to_active_network(LoadedWallet& wallet) const;
  void apply_network_chrome();
  std::optional<QString> recipient_address_error(const QString& address) const;
  QString active_address_prefix() const;
  void apply_selected_theme();
  void update_wallet_views();
  void update_connection_views();
  void update_adaptive_regime_view();
  bool refresh_finalized_send_state(QString* err = nullptr);
  void refresh_chain_state(bool interactive);
  void update_validator_onboarding_view();
  void refresh_validator_readiness_panel(bool interactive = false);
  void start_validator_onboarding_clicked();
  void start_onboarding_registration_clicked();
  void cancel_validator_onboarding_clicked();
  void browse_validator_db_path();
  void browse_validator_key_path();
  void toggle_validator_details();
  void persist_validator_onboarding_ui_state(const std::optional<finalis::onboarding::ValidatorOnboardingRecord>& record,
                                             const QString& last_error = {}) const;
  QStringList configured_lightserver_endpoints() const;
  QStringList ordered_lightserver_endpoints() const;
  // Public lightservers announced on the network (p2p/endpoints.hpp), learned from a working server
  // at most every 30 min and kept only once each one is seen to serve this chain under the announced
  // key; tried after the configured ones. Stored per network.
  void maybe_discover_lightservers();
  void set_lightserver_endpoints(const QStringList& endpoints);
  void record_lightserver_success(const QString& endpoint, bool fallback_used);
  void record_lightserver_failure(const QString& endpoint, const QString& error);
  void clear_lightserver_runtime_status();
  void update_crosscheck_summary(const std::vector<EndpointObservation>& observations);
  // Sends the same bytes to one endpoint after another until one gives a verdict. Returns every answer.
  std::vector<lightserver::BroadcastResult> broadcast_to_endpoints(const Bytes& tx_bytes, std::string* err,
                                                                   QString* used_endpoint);
  // Loads <wallet file>.sends, which the CLI shares, into pending_sends_. False if it cannot be used; then
  // nothing may be sent.
  bool reload_pending_sends(std::string* err);
  // A record of `raw` (Tx, TxV2 or TxTimed) for record_and_broadcast.
  PendingSend make_pending_send(const Bytes& raw, const std::vector<OutPoint>& inputs) const;
  // The only way this wallet sends a transaction: saved first, kept while it may still be finalized.
  SendReport record_and_broadcast(PendingSend send, const std::optional<Hash32>& replaces, QString* used_endpoint);
  // False if the same payment is unfinished and the user does not want to pay a second time.
  bool confirm_not_a_repeat(const std::string& recipient, std::uint64_t amount);
  // Applies proofs from a refresh, and drops what they finish.
  void apply_pending_evidence(const CoinEvidenceMap& evidence);
  void manage_pending_sends();
  void cancel_pending_send(const Hash32& txid);
  void render_history_view();
  void render_confidential_receive_views();
  void update_selected_confidential_pending_tx_status_panel();
  void persist_wallet_view_snapshot();
  void request_pending_tx_status_refresh(const QString& txid);
  void refresh_overview_activity_preview();
  void update_selected_history_detail();
  void reset_send_review_panel();
  void show_send_inline_warning(const QString& text);
  void show_send_inline_status(const QString& text);
  void save_wallet_local_state();
  void load_wallet_local_state();
  bool open_wallet_store();
  void append_local_event(const QString& line);

  void create_wallet();
  void open_wallet();
  void import_wallet();
  void unlock_confidential_state();
  void create_confidential_account();
  // Adds the lowest-index account derived from the wallet key (derive_confidential_account_secrets)
  // that is not in the wallet yet and makes it primary. Returns its label, or nullopt with *err.
  std::optional<std::string> add_derived_confidential_account(const std::string& label, std::string* err);
  void import_confidential_account();
  void generate_confidential_request();
  void import_received_confidential_tx();
  // Stores the confidential outputs of finalized `tx` that pay this wallet; returns how many were new.
  std::size_t import_confidential_outputs(const TxV2& tx, const Hash32& txid, std::size_t* already_imported);
  void import_confidential_request();
  void export_wallet_secret();
  void show_about();
  void save_connection_settings();
  void validate_send_form();
  void populate_send_max_amount();
  void submit_send();
  // Time-locked sends (TxTimed): the plan, unlock height and committee keys for the current form.
  struct PreparedTimedSend {
    TimedSendPlan plan;  // a reveal: the fee coin only
    std::uint64_t unlock_height{0};
    std::uint64_t committee_epoch{0};
    consensus::TimedLockTerms terms;
    std::vector<crypto::BlsPublicKey> committee_keys;
    Hash32 committee_root{};
  };
  // A time-locked transfer to `destination`, or with `reveal_data` a sealed data reveal (destination
  // and amount unused). Loads the next block's committee keys (they price the envelope).
  std::optional<PreparedTimedSend> prepare_timed_send(const QString& destination, std::uint64_t amount_units, QString* err,
                                                      const Bytes* reveal_data = nullptr);
  // Spends a pending time-locked transfer's coins back to this wallet before it opens (forfeiting
  // the bond); also spends the fee coin if the envelope is not in a block yet.
  void cancel_timed_send();
  // Asks for a sealed-data transaction id and shows its data once the block after its unlock height
  // has published it (get_timed_reveal, first endpoint that answers).
  void read_sealed_data();
  // Height-locked mode: the output script for the form (locked to the recipient, or inheritance with
  // this wallet as owner and the recipient as heir) and its unlock height.
  std::optional<Bytes> height_lock_output_script(const QString& destination, std::uint64_t* unlock_height, QString* err) const;
  void show_selected_history_detail();
  void refresh_history_table();
  QUrl explorer_home_url() const;
  void open_explorer_home();
  void poll_finalized_tip_status();
  static RefreshResult build_refresh_result(const RefreshRequest& request, BackgroundThreads& threads);
  void apply_refresh_result(std::uint64_t generation, std::uint64_t base_state_version, bool interactive, RefreshResult result);
  void mark_refresh_state_changed();

  std::optional<LoadedWallet> load_wallet_file(const QString& path, const QString& passphrase);
  std::optional<QString> prompt_passphrase(const QString& title, bool confirm) const;
  // The loaded wallet, or nullptr after telling the user to open one first.
  LoadedWallet* ensure_wallet_loaded(const QString& action_name);
  std::optional<finalis::keystore::ValidatorKey> load_wallet_key(std::string* err) const;
  std::optional<std::string> inferred_local_db_path() const;
  std::optional<std::vector<std::pair<OutPoint, TxOut>>> send_available_prevs(std::size_t* reserved_excluded,
                                                                              std::size_t* pending_reserved_excluded,
                                                                              std::size_t* onboarding_reserved_excluded,
                                                                              QString* err);
  std::set<OutPoint> pending_wallet_reserved_outpoints() const;

  QTabWidget* tabs_{nullptr};
  OverviewPage* overview_page_{nullptr};
  SendPage* send_page_{nullptr};
  ReceivePage* receive_page_{nullptr};
  ActivityPage* activity_page_{nullptr};
  AdvancedPage* advanced_page_{nullptr};
  SettingsPage* settings_page_{nullptr};

  QLabel* wallet_status_label_{nullptr};
  QLabel* wallet_file_label_{nullptr};
  QLabel* network_label_{nullptr};
  QLabel* overview_connection_status_label_{nullptr};
  QLabel* header_logo_label_{nullptr};
  QLabel* header_title_label_{nullptr};
  QLabel* header_network_label_{nullptr};
  QComboBox* network_combo_{nullptr};
  QLabel* testnet_banner_label_{nullptr};
  std::string active_network_{"mainnet"};
  QLabel* header_tip_label_{nullptr};
  QLabel* header_connection_label_{nullptr};
  QLabel* header_crosscheck_label_{nullptr};
  QLabel* balance_label_{nullptr};
  QLabel* pending_balance_label_{nullptr};
  QLabel* confidential_balance_label_{nullptr};
  QLabel* receive_address_home_label_{nullptr};
  QLabel* receive_address_label_{nullptr};
  QLabel* overview_confidential_receive_label_{nullptr};
  QLabel* receive_copy_status_label_{nullptr};
  QLabel* receive_finalized_note_label_{nullptr};
  QLabel* receive_confidential_address_label_{nullptr};
  QLabel* receive_confidential_request_label_{nullptr};
  QLabel* receive_confidential_request_summary_label_{nullptr};
  QTableWidget* receive_confidential_requests_table_{nullptr};
  QLabel* receive_confidential_coin_summary_label_{nullptr};
  QTableWidget* receive_confidential_coins_table_{nullptr};
  QTextEdit* receive_confidential_pending_status_view_{nullptr};
  QPushButton* receive_copy_confidential_pending_txid_button_{nullptr};
  QPushButton* receive_inspect_confidential_pending_tx_button_{nullptr};
  QLabel* receive_confidential_note_label_{nullptr};
  QComboBox* history_filter_combo_{nullptr};
  QTableWidget* history_view_{nullptr};
  QLabel* tip_status_label_{nullptr};
  QLabel* validator_readiness_label_{nullptr};
  QLabel* validator_funding_label_{nullptr};
  QLabel* validator_state_label_{nullptr};
  QLabel* validator_required_bond_label_{nullptr};
  QLabel* validator_available_balance_label_{nullptr};
  QLabel* validator_blockers_label_{nullptr};
  QLabel* validator_live_status_label_{nullptr};
  QLabel* validator_summary_label_{nullptr};
  QPushButton* history_detail_button_{nullptr};
  QPushButton* overview_send_button_{nullptr};
  QPushButton* overview_receive_button_{nullptr};
  QPushButton* overview_activity_button_{nullptr};
  QPushButton* overview_open_explorer_button_{nullptr};
  QPushButton* validator_action_button_{nullptr};
  QPushButton* validator_refresh_button_{nullptr};
  QPushButton* validator_cancel_button_{nullptr};
  QPushButton* validator_toggle_details_button_{nullptr};
  QLineEdit* validator_db_path_edit_{nullptr};
  QLineEdit* validator_key_path_edit_{nullptr};
  QLineEdit* validator_rpc_url_edit_{nullptr};
  QLabel* activity_finalized_count_label_{nullptr};
  QLabel* activity_pending_count_label_{nullptr};
  QLabel* activity_local_count_label_{nullptr};
  QLabel* activity_confidential_count_label_{nullptr};
  QLabel* activity_detail_title_label_{nullptr};
  QTextEdit* activity_detail_view_{nullptr};

  QLineEdit* send_address_edit_{nullptr};
  QLabel* send_address_label_{nullptr};
  QLabel* send_amount_label_{nullptr};
  QComboBox* send_mode_combo_{nullptr};
  QLineEdit* send_amount_edit_{nullptr};
  QLineEdit* send_fee_edit_{nullptr};
  QPushButton* send_max_button_{nullptr};
  QSpinBox* send_unlock_delay_spin_{nullptr};
  QLabel* send_unlock_delay_label_{nullptr};
  QPushButton* send_cancel_timed_button_{nullptr};
  QPushButton* send_read_sealed_button_{nullptr};
  QLineEdit* send_lock_height_edit_{nullptr};
  QLabel* send_lock_height_label_{nullptr};
  QCheckBox* send_inheritance_check_{nullptr};
  QPushButton* send_import_confidential_request_button_{nullptr};
  QPushButton* send_review_button_{nullptr};
  QPushButton* send_button_{nullptr};
  QLabel* send_review_status_label_{nullptr};
  QLabel* send_review_warning_label_{nullptr};
  QLabel* send_review_recipient_label_{nullptr};
  QLabel* send_review_amount_label_{nullptr};
  QLabel* send_review_fee_label_{nullptr};
  QLabel* send_review_total_label_{nullptr};
  QLabel* send_review_change_label_{nullptr};
  QLabel* send_review_inputs_label_{nullptr};
  QLabel* send_review_note_label_{nullptr};


  QTextEdit* lightserver_urls_edit_{nullptr};
  QCheckBox* pin_lightserver_endpoint_checkbox_{nullptr};
  QComboBox* theme_combo_{nullptr};
  QLabel* branding_symbol_label_{nullptr};
  QLabel* connection_summary_label_{nullptr};
  QTextEdit* crosscheck_detail_view_{nullptr};
  QTextEdit* adaptive_regime_view_{nullptr};
  QTextEdit* validator_details_view_{nullptr};
  QPushButton* save_settings_button_{nullptr};
  QPushButton* about_button_{nullptr};
  QTimer* finalized_tip_poll_timer_{nullptr};

  std::optional<LoadedWallet> wallet_;
  std::vector<WalletUtxo> utxos_;
  QStringList local_history_lines_;
  std::vector<std::string> local_sent_txids_;
  // For display. pending_sends_ decides which coins may be used.
  std::map<std::string, std::vector<OutPoint>> pending_wallet_spends_;
  PendingSends pending_sends_;
  std::string pending_sends_error_{"no wallet is open"};  // why nothing may be sent, or empty
  std::map<OutPoint, WalletStore::PendingSpend> pending_confidential_reservations_;
  std::optional<std::uint64_t> finalized_history_cursor_height_;
  std::optional<std::string> finalized_history_cursor_txid_;
  std::uint64_t tip_height_{0};
  // The chain's base fee from the last status (consensus::next_base_fee_per_kib), units per KiB.
  std::uint64_t base_fee_per_kib_{1};
  QString confidential_receive_address_;
  std::uint64_t confidential_balance_units_{0};
  std::uint64_t confidential_unverified_units_{0};  // in coins not yet proven unspent
  std::size_t confidential_coin_count_{0};
  bool confidential_storage_locked_{false};
  std::vector<ChainRecord> chain_records_;
  std::vector<ConfidentialRequestView> confidential_request_views_;
  std::vector<ConfidentialCoinView> confidential_coin_views_;
  std::vector<HistoryRowRef> history_row_refs_;
  QString current_chain_name_;
  QString current_transition_hash_;
  QString current_network_id_;
  QString current_genesis_hash_;
  // Chain domain of the connected endpoint's chain (network id + genesis hash); transactions are signed
  // under it. Empty until an endpoint's identity is known.
  std::optional<Hash32> signing_chain_domain() const;
  // The fee a send pays: the default, or more when the chain's base fee asks more for a transaction
  // of about `estimated_bytes` (twice the current base fee, which can rise by 1/8 a block until the
  // transaction is in one).
  std::uint64_t send_fee_units(std::size_t estimated_bytes) const;
  QString current_binary_version_;
  QString current_wallet_api_version_;
  std::optional<lightserver::RpcStatusView> current_lightserver_status_;
  std::optional<qulonglong> current_finalized_lag_;
  bool current_peer_height_disagreement_{false};
  bool current_bootstrap_sync_incomplete_{false};
  QString last_refresh_text_;
  QString last_refresh_endpoint_;
  QString last_polled_transition_hash_;
  std::uint64_t last_polled_tip_height_{0};
  QString last_successful_lightserver_endpoint_;
  QString last_failed_lightserver_endpoint_;
  QString last_lightserver_error_;
  bool last_refresh_used_fallback_{false};
  QString crosscheck_summary_{"Cross-check: unavailable"};
  QString crosscheck_detail_text_{"No endpoint cross-check yet."};
  std::map<QString, EndpointRuntimeState> endpoint_runtime_state_;
  std::shared_ptr<LightVerifierSlot> light_verifier_slot_;
  QStringList discovered_lightserver_endpoints_;
  qint64 last_lightserver_discovery_secs_{0};
  bool lightserver_discovery_in_flight_{false};
  bool balance_verified_{false};
  std::uint64_t balance_verified_height_{0};
  QString balance_verification_detail_;
  std::map<QString, CachedPendingTxStatus> pending_tx_status_cache_;
  std::optional<WalletStore::WalletViewSnapshot> wallet_view_snapshot_;
  QString pending_tx_status_panel_txid_;
  std::uint64_t pending_tx_status_generation_{0};
  std::map<std::string, std::pair<QString, QString>> finalized_tx_summary_cache_;
  std::uint64_t refresh_generation_{0};
  std::uint64_t refresh_state_version_{0};
  std::uint64_t tip_poll_generation_{0};
  // ~WalletWindow joins this first, so no worker runs against a partly destroyed window.
  BackgroundThreads background_threads_;
  std::uint64_t last_validator_auto_refresh_ms_{0};
  std::uint64_t validator_refresh_generation_{0};
  bool tip_poll_in_flight_{false};
  bool validator_refresh_in_flight_{false};
  bool refresh_in_flight_{false};
  std::vector<EndpointProbeResult> last_endpoint_probe_results_;
  std::chrono::steady_clock::time_point last_probe_time_;
  WalletStore store_;
};

}  // namespace finalis::wallet
