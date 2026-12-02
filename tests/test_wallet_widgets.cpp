// SPDX-License-Identifier: MIT

#include <QApplication>
#include <QByteArray>
#include <QComboBox>
#include <QDir>
#include <QFile>
#include <QFontMetrics>
#include <QFormLayout>
#include <QDateTime>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QCheckBox>
#include <QSpinBox>
#include <QSettings>
#include <QTabWidget>
#include <QTableWidget>
#include <QTextEdit>
#include <QThread>

#include <cstdlib>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>

#include "apps/finalis-wallet/widgets/activity_page.hpp"
#include "apps/finalis-wallet/wallet_network.hpp"
#include "apps/finalis-wallet/widgets/advanced_page.hpp"
#include "apps/finalis-wallet/widgets/receive_page.hpp"
#include "apps/finalis-wallet/widgets/send_page.hpp"
#include "common/address.hpp"
#include "consensus/monetary.hpp"
#include "lightserver/server.hpp"
#include "storage/db.hpp"
#include "utxo/signing.hpp"

#define private public
#include "apps/finalis-wallet/wallet_window.hpp"
#undef private

namespace {

constexpr const char* kSettingsOrg = "finalis";
constexpr const char* kSettingsApp = "finalis-wallet";

void require(bool condition, const std::string& message) {
  if (!condition) throw std::runtime_error(message);
}

void test_activity_page_local_filter_and_chips() {
  finalis::wallet::ActivityPage page;
  auto* filter = page.filter_combo();
  require(filter != nullptr, "activity filter combo missing");
  require(filter->count() == 5, "activity filter count mismatch");
  require(filter->itemText(0).toStdString() == "All", "activity filter missing All");
  require(filter->itemText(1).toStdString() == "On-Chain", "activity filter missing On-Chain");
  require(filter->itemText(2).toStdString() == "Local", "activity filter missing Local");
  require(filter->itemText(3).toStdString() == "Confidential", "activity filter missing Confidential");
  require(filter->itemText(4).toStdString() == "Pending", "activity filter missing Pending");

  auto* local = page.local_count_label();
  require(local != nullptr, "local chip missing");
  require(local->text().toStdString() == "Local: 0", "local chip default text mismatch");
  require(local->property("role").toString().toStdString() == "chip", "local chip role mismatch");

  auto* detail_title = page.detail_title_label();
  require(detail_title != nullptr, "detail title missing");
  require(detail_title->text().toStdString() == "No record selected", "detail title default mismatch");
}

void test_wallet_window_history_selection_updates_detail_panel() {
  finalis::wallet::WalletWindow window;
  require(window.history_view_ != nullptr, "wallet history table missing");
  require(window.activity_detail_title_label_ != nullptr, "wallet detail title missing");
  require(window.activity_detail_view_ != nullptr, "wallet detail view missing");

  window.chain_records_.clear();
  window.local_history_lines_.clear();
  window.history_row_refs_.clear();
  window.chain_records_.push_back(finalis::wallet::WalletWindow::ChainRecord{
      "FINALIZED",
      "SENT",
      "12.5 FLS",
      "abcd1234efgh5678",
      "Height 42",
      "txid-42",
      "Local pending send was replaced by finalized chain activity.",
  });
  window.history_row_refs_.push_back(
      finalis::wallet::WalletWindow::HistoryRowRef{finalis::wallet::WalletWindow::HistoryRowRef::Source::Chain, 0});

  auto* table = window.history_view_;
  table->clearContents();
  table->setRowCount(1);
  table->setItem(0, 0, new QTableWidgetItem("Sent"));
  table->setItem(0, 1, new QTableWidgetItem("Finalized"));
  table->setItem(0, 2, new QTableWidgetItem("12.5 FLS"));
  table->setItem(0, 3, new QTableWidgetItem("abcd1234"));
  table->setItem(0, 4, new QTableWidgetItem("Height 42"));
  table->setCurrentItem(table->item(0, 0));
  table->setCurrentCell(0, 0);
  table->selectRow(0);
  QApplication::processEvents();
  require(table->currentRow() == 0, "wallet history row did not become current");
  window.update_selected_history_detail();

  const std::string title = window.activity_detail_title_label_->text().toStdString();
  const std::string detail = window.activity_detail_view_->toPlainText().toStdString();
  require(title.find("Finalized") != std::string::npos,
          std::string("wallet detail title missing finalized state: ") + title + " | detail: " + detail);
  require(title.find("Sent") != std::string::npos,
          std::string("wallet detail title missing chain kind: ") + title + " | detail: " + detail);
  require(detail.find("Reference: abcd1234efgh5678") != std::string::npos, "wallet detail missing full reference");
  require(detail.find("Transaction: txid-42") != std::string::npos, "wallet detail missing transaction id");
  require(detail.find("Local pending send was replaced by finalized chain activity.") != std::string::npos,
          "wallet detail missing chain explanation");
}

void test_wallet_window_confidential_detail_shows_reservation_gate() {
  finalis::wallet::WalletWindow window;
  require(window.history_view_ != nullptr, "wallet history table missing");
  require(window.activity_detail_title_label_ != nullptr, "wallet detail title missing");
  require(window.activity_detail_view_ != nullptr, "wallet detail view missing");

  finalis::Hash32 txid{};
  txid.fill(0x44);
  const finalis::OutPoint outpoint{txid, 2};
  window.tip_height_ = 101;
  window.confidential_coin_views_.clear();
  window.history_row_refs_.clear();
  window.pending_confidential_reservations_.clear();
  window.confidential_coin_views_.push_back(finalis::wallet::WalletWindow::ConfidentialCoinView{
      .outpoint = outpoint,
      .txid_hex = "4444444444444444444444444444444444444444444444444444444444444444",
      .vout = 2,
      .account_id = "acct-main",
      .amount = 500000000,
      .one_time_pubkey_hex = "02abcdef",
      .spent = false,
  });
  window.pending_confidential_reservations_[outpoint] = finalis::wallet::WalletStore::PendingSpend{
      .txid_hex = "pending-send-1",
      .inputs = {outpoint},
      .created_tip_height = 100,
      .created_unix_ms = static_cast<std::uint64_t>(QDateTime::currentMSecsSinceEpoch()),
  };
  window.history_row_refs_.push_back(
      finalis::wallet::WalletWindow::HistoryRowRef{finalis::wallet::WalletWindow::HistoryRowRef::Source::Confidential, 0});

  auto* table = window.history_view_;
  table->clearContents();
  table->setRowCount(1);
  table->setItem(0, 0, new QTableWidgetItem("Confidential Coin"));
  table->setItem(0, 1, new QTableWidgetItem("Pending (local)"));
  table->setItem(0, 2, new QTableWidgetItem("5 FLS"));
  table->setItem(0, 3, new QTableWidgetItem("coin-ref"));
  table->setItem(0, 4, new QTableWidgetItem("reserved"));
  table->setCurrentCell(0, 0);
  table->selectRow(0);
  QApplication::processEvents();
  window.update_selected_history_detail();

  const std::string title = window.activity_detail_title_label_->text().toStdString();
  const std::string detail = window.activity_detail_view_->toPlainText().toStdString();
  require(title.find("Reserved") != std::string::npos, "confidential detail title missing reserved state");
  require(detail.find("Reservation: Pending tx pending-send-1. Reserved until validator signatures prove") != std::string::npos,
          "confidential detail missing reservation gate");
}

void test_wallet_window_local_filter_preserves_rendered_ordering() {
  finalis::wallet::WalletWindow window;
  require(window.history_filter_combo_ != nullptr, "wallet history filter missing");
  require(window.history_view_ != nullptr, "wallet history table missing");
  require(window.activity_local_count_label_ != nullptr, "wallet local count chip missing");

  window.chain_records_.clear();
  window.local_history_lines_.clear();
  window.history_row_refs_.clear();

  window.chain_records_.push_back(finalis::wallet::WalletWindow::ChainRecord{
      "FINALIZED", "SENT", "5 FLS", "chain-ref", "12", "txid-chain", "chain details",
  });
  window.local_sent_txids_ = {"pending-ref-1"};  // still tracked, so still pending
  window.local_history_lines_.push_back("[pending] relay accepted (pending-ref-1)");
  window.local_history_lines_.push_back("[finalized] pending send finalized (final-ref-2)");
  window.local_history_lines_.push_back("[info] pending send released (released-ref-3)");
  window.local_history_lines_.push_back("[onboarding] detached local tracking");

  window.history_filter_combo_->setCurrentText("Local");
  window.refresh_history_table();

  auto* table = window.history_view_;
  require(table->rowCount() == 4, "local history filter row count mismatch");
  require(table->item(0, 0)->text().toStdString() == "Local Send (local)", "local pending row type mismatch");
  require(table->item(0, 1)->text().toStdString() == "Pending (local)", "local pending row status mismatch");
  require(table->item(1, 0)->text().toStdString() == "Local Send (local)", "local finalized row type mismatch");
  require(table->item(1, 1)->text().toStdString() == "Finalized", "local finalized row status mismatch");
  // Same-bucket local rows render newest-first, so the later onboarding line precedes the release line.
  require(table->item(2, 0)->text().toStdString() == "Onboarding (local)", "local onboarding row type mismatch");
  require(table->item(2, 1)->text().toStdString() == "Info", "local onboarding row status mismatch");
  require(table->item(3, 0)->text().toStdString() == "Local Event (local)", "local release row type mismatch");
  require(table->item(3, 1)->text().toStdString() == "Info", "local release row status mismatch");
  require(window.activity_local_count_label_->text().toStdString() == "Local: 4", "local count chip mismatch");
}

void test_wallet_window_local_send_stops_pending_once_resolved() {
  finalis::wallet::WalletWindow window;
  window.chain_records_.clear();
  window.local_history_lines_.clear();
  window.history_row_refs_.clear();

  // Lines carry the txid elided as elide_middle(txid, 12).
  const auto ref = [](char c) { return QString(12, QChar(c)) + "..." + QString(12, QChar(c)); };
  window.local_sent_txids_ = {std::string(64, 'c')};
  window.local_history_lines_.push_back("[pending] sent 1 FLS -> x (" + ref('a') + ")");
  window.local_history_lines_.push_back("[finalized] pending send finalized " + ref('a'));
  window.local_history_lines_.push_back("[pending] sent 2 FLS -> y (" + ref('b') + ")");
  window.local_history_lines_.push_back("[info] pending send released " + ref('b'));
  window.local_history_lines_.push_back("[pending] sent 3 FLS -> z (" + ref('c') + ")");
  window.local_history_lines_.push_back("[pending] cancelled time-locked send t (" + ref('d') + ")");

  window.history_filter_combo_->setCurrentText("Local");
  window.refresh_history_table();

  auto* table = window.history_view_;
  require(table->rowCount() == 6, "local send row count mismatch");
  std::map<std::string, std::string> status_by_state;
  int pending_rows = 0;
  for (int r = 0; r < table->rowCount(); ++r) {
    const std::string status = table->item(r, 1)->text().toStdString();
    if (status == "Pending (local)") ++pending_rows;
    if (table->item(r, 0)->text().startsWith("Local Send")) {
      status_by_state[table->item(r, 4)->text().toStdString()] = status;
    }
  }
  require(pending_rows == 1, "only the still-tracked send may show as pending, got " + std::to_string(pending_rows));
  require(status_by_state["submitted, not final"] == "Pending (local)", "tracked send not pending");
  require(status_by_state["finalized on chain"] == "Finalized", "finalized send not shown as finalized");
  require(status_by_state["finished: check history before paying again"] == "Info", "released send not shown as released");
  require(status_by_state["no longer pending"] == "Info", "untracked send not shown as resolved");
  require(window.activity_pending_count_label_->text().toStdString() == "Pending: 1", "pending chip counts resolved sends");
}

void test_wallet_window_activity_columns_fit_their_contents() {
  finalis::wallet::WalletWindow window;
  window.chain_records_.clear();
  window.local_history_lines_.clear();
  window.local_sent_txids_ = {"pending-ref-1"};
  window.local_history_lines_.push_back("[pending] sent 1 FLS -> x (pending-ref-1)");
  window.history_filter_combo_->setCurrentText("All");
  window.resize(1900, 1000);
  window.show();
  window.refresh_history_table();
  QApplication::processEvents();
  auto* table = window.history_view_;
  const QFontMetrics metrics(table->font());
  for (int r = 0; r < table->rowCount(); ++r) {
    for (int c = 0; c < 4; ++c) {
      const auto* item = table->item(r, c);
      if (item == nullptr) continue;
      const int needed = metrics.horizontalAdvance(item->text());
      require(table->columnWidth(c) >= needed, "activity column " + std::to_string(c) + " cuts \"" +
                                                   item->text().toStdString() + "\": " +
                                                   std::to_string(table->columnWidth(c)) + " < " + std::to_string(needed));
    }
  }
}

void test_wallet_window_recipient_label_follows_send_mode() {
  finalis::wallet::WalletWindow window;
  auto* combo = window.send_mode_combo_;
  auto* form = qobject_cast<QFormLayout*>(window.send_address_edit_->parentWidget()->layout());
  require(form != nullptr, "send form layout missing");
  const char* expected[] = {"Recipient address",  "Recipient descriptor", "Recipient address", "Recipient request",
                            "Recipient address",  "Recipient (or heir) address", "Data"};
  require(combo->count() == 7, "send mode count mismatch");
  for (int i = 0; i < 7; ++i) {
    combo->setCurrentIndex(i);
    auto* label = qobject_cast<QLabel*>(form->labelForField(window.send_address_edit_));
    require(label != nullptr, "recipient label missing");
    require(label->text().toStdString() == expected[i],
            "recipient label for mode " + std::to_string(i) + " is \"" + label->text().toStdString() + "\"");
  }
}

void test_onboarding_funds_without_a_record_use_the_wallet_balance() {
  constexpr std::uint64_t kRequired = 15'000'010'000ULL;  // 150 FLS bond + 0.0001 FLS fee
  require(finalis::wallet::onboarding_funds_sufficient(std::nullopt, 151'393'699'347ULL, kRequired),
          "wallet balance above bond + fee reported as insufficient");
  require(!finalis::wallet::onboarding_funds_sufficient(std::nullopt, kRequired - 1, kRequired),
          "wallet balance below bond + fee reported as sufficient");
  finalis::onboarding::ValidatorOnboardingRecord record;
  record.last_spendable_balance = 1;
  record.required_amount = kRequired;
  require(!finalis::wallet::onboarding_funds_sufficient(record, 151'393'699'347ULL, kRequired),
          "an onboarding record's own balance must win over the wallet balance");
}

void test_receive_page_text_is_not_clipped() {
  finalis::wallet::ReceivePage page;
  page.address_label()->setText("tsc1aagyktetjxxmheyhl73etiizijzsxi4krnu7pebx");
  page.resize(1880, 720);
  page.show();
  QApplication::processEvents();
  for (auto* label : page.findChildren<QLabel*>()) {
    if (!label->isVisible() || !label->wordWrap() || label->text().isEmpty()) continue;
    require(label->height() >= label->heightForWidth(label->width()),
            "clipped label: \"" + label->text().left(40).toStdString() + "\" height " + std::to_string(label->height()) +
                " < " + std::to_string(label->heightForWidth(label->width())));
  }
  for (auto* button : page.findChildren<QPushButton*>()) {
    if (!button->isVisible()) continue;
    require(button->height() >= button->sizeHint().height(),
            "clipped button: " + button->text().toStdString());
  }
}

void test_advanced_page_onboarding_defaults() {
  finalis::wallet::AdvancedPage page;
  require(page.tab_widget() != nullptr, "advanced tabs missing");
  require(page.tab_widget()->count() == 3, "advanced tab count mismatch");
  require(page.tab_widget()->tabText(0).toStdString() == "Validator", "validator tab missing");

  auto* summary = page.validator_summary_label();
  require(summary != nullptr, "validator summary missing");
  require(summary->text().contains("node data folder"), "validator summary text mismatch");

  auto* state = page.validator_state_label();
  require(state != nullptr, "validator state label missing");
  require(state->text().toStdString() == "Not started", "validator state default mismatch");

  auto* action = page.validator_action_button();
  require(action != nullptr, "validator action button missing");
  require(action->text().toStdString() == "Register Validator", "validator action button text mismatch");

  auto* details = page.validator_details_container();
  require(details != nullptr, "validator details container missing");
  require(!details->isVisible(), "validator details should start hidden");

  auto* adaptive = page.adaptive_regime_view();
  require(adaptive != nullptr, "adaptive regime diagnostics view missing");
  require(adaptive->toPlainText().contains("Adaptive checkpoint diagnostics unavailable."),
          "adaptive regime default text mismatch");
}

void test_wallet_window_adaptive_regime_diagnostics_render_current_status() {
  finalis::wallet::WalletWindow window;
  require(window.adaptive_regime_view_ != nullptr, "wallet adaptive regime diagnostics view missing");

  finalis::lightserver::RpcStatusView status;
  status.checkpoint_derivation_mode = std::string("fallback");
  status.checkpoint_fallback_reason = std::string("hysteresis_recovery_pending");
  status.fallback_sticky = true;
  status.qualified_depth = 26;
  status.adaptive_target_committee_size = 24;
  status.adaptive_min_eligible = 27;
  status.adaptive_min_bond = 15'000'000'000ULL;
  status.adaptive_slack = -1;
  status.target_expand_streak = 3;
  status.target_contract_streak = 0;
  status.fallback_rate_bps = 2500;
  status.sticky_fallback_rate_bps = 1250;
  status.fallback_rate_window_epochs = 8;
  status.near_threshold_operation = true;
  status.prolonged_expand_buildup = true;
  status.repeated_sticky_fallback = true;
  window.current_lightserver_status_ = status;

  window.update_connection_views();
  const std::string detail = window.adaptive_regime_view_->toPlainText().toStdString();
  require(detail.find("Checkpoint mode: fallback") != std::string::npos, "adaptive regime detail missing mode");
  require(detail.find("Checkpoint fallback reason: hysteresis_recovery_pending") != std::string::npos,
          "adaptive regime detail missing fallback reason");
  require(detail.find("Sticky fallback: yes") != std::string::npos, "adaptive regime detail missing sticky flag");
  require(detail.find("Qualified operator depth: 26") != std::string::npos, "adaptive regime detail missing qualified depth");
  require(detail.find("Adaptive committee target: 24") != std::string::npos, "adaptive regime detail missing target");
  require(detail.find("Adaptive eligible threshold: 27") != std::string::npos, "adaptive regime detail missing min eligible");
  require(detail.find("Adaptive bond floor: 150 FLS") != std::string::npos, "adaptive regime detail missing min bond");
  require(detail.find("Eligibility slack: -1") != std::string::npos, "adaptive regime detail missing slack");
  require(detail.find("Fallback rate: 25.00% over 8 epochs") != std::string::npos,
          "adaptive regime detail missing fallback rate");
  require(detail.find("- near-threshold-operation") != std::string::npos, "adaptive regime detail missing threshold flag");
  require(detail.find("- prolonged-expand-buildup") != std::string::npos,
          "adaptive regime detail missing expand flag");
  require(detail.find("- repeated-sticky-fallback") != std::string::npos,
          "adaptive regime detail missing sticky fallback flag");
}

// The onboarding panel refreshes on a background thread and update_validator_onboarding_view() is throttled to once per
// 15s, so drive the refresh directly and pump events until the worker's result has been applied.
void refresh_onboarding_view_and_wait(finalis::wallet::WalletWindow& window) {
  window.refresh_validator_readiness_panel(false);
  const qint64 deadline = QDateTime::currentMSecsSinceEpoch() + 10'000;
  while (window.validator_refresh_in_flight_) {
    require(QDateTime::currentMSecsSinceEpoch() < deadline, "validator onboarding refresh timed out");
    QApplication::processEvents();
    QThread::msleep(5);
  }
}

void test_wallet_window_onboarding_badge_states() {
  QSettings settings(kSettingsOrg, kSettingsApp);
  settings.clear();

  finalis::wallet::WalletWindow window;
  require(window.validator_state_label_ != nullptr, "wallet validator state label missing");

  refresh_onboarding_view_and_wait(window);
  require(window.validator_state_label_->text().contains("IDLE"), "wallet onboarding state missing idle badge");
  require(window.validator_state_label_->text().contains("Not started"), "wallet onboarding state missing idle text");

  settings.setValue("validator/last_txid", "abcd1234");
  settings.setValue("validator/detached_local", false);
  settings.sync();
  refresh_onboarding_view_and_wait(window);
  require(window.validator_state_label_->text().contains("TRACKED"), "wallet onboarding state missing tracked badge");

  settings.setValue("validator/detached_local", true);
  settings.sync();
  refresh_onboarding_view_and_wait(window);
  require(window.validator_state_label_->text().contains("DETACHED"), "wallet onboarding state missing detached badge");
}

// The time-locked mode: its own entry, and the "Opens after" field only while it is selected.
void test_wallet_window_time_locked_send_mode_shows_unlock_delay() {
  QSettings settings(kSettingsOrg, kSettingsApp);
  settings.clear();
  settings.sync();
  finalis::wallet::WalletWindow window;
  auto* combo = window.send_mode_combo_;
  require(combo != nullptr && combo->count() == 7, "send mode count mismatch");
  require(combo->itemText(4).toStdString() == "Transparent -> Transparent (time-locked)", "time-locked mode missing");
  require(window.send_read_sealed_button_ != nullptr && window.send_read_sealed_button_->isEnabled(),
          "read sealed data button missing");
  require(window.send_unlock_delay_spin_ != nullptr && window.send_cancel_timed_button_ != nullptr,
          "time-locked controls missing");
  require(window.send_unlock_delay_spin_->isHidden(), "unlock delay visible outside time-locked mode");
  combo->setCurrentIndex(4);
  require(!window.send_unlock_delay_spin_->isHidden(), "unlock delay hidden in time-locked mode");
  require(window.send_unlock_delay_spin_->value() == 2, "unlock delay default mismatch");
  combo->setCurrentIndex(0);
  require(window.send_unlock_delay_spin_->isHidden(), "unlock delay still visible after leaving time-locked mode");
  // Height-locked mode: its block field and the inheritance option, only in that mode.
  require(combo->itemText(5).toStdString() == "Transparent -> Height-locked (vesting / inheritance)", "height-locked mode missing");
  require(window.send_lock_height_edit_->isHidden() && window.send_inheritance_check_->isHidden(),
          "height-lock fields visible outside their mode");
  combo->setCurrentIndex(5);
  require(!window.send_lock_height_edit_->isHidden() && !window.send_inheritance_check_->isHidden(),
          "height-lock fields hidden in height-locked mode");
  require(window.send_unlock_delay_spin_->isHidden(), "time-lock field visible in height-locked mode");
  // Sealed data: the unlock field, no amount; long delays are allowed (long locks).
  require(combo->itemText(6).toStdString() == "Sealed data (published at a block)", "sealed data mode missing");
  combo->setCurrentIndex(6);
  require(!window.send_unlock_delay_spin_->isHidden(), "unlock delay hidden in sealed data mode");
  require(window.send_amount_edit_->isHidden() && window.send_page_->amount_label()->isHidden(),
          "amount row shown in sealed data mode");
  require(window.send_unlock_delay_spin_->maximum() >= 1'000'000, "long lock delays not selectable");
  combo->setCurrentIndex(4);
  require(!window.send_amount_edit_->isHidden() && !window.send_page_->amount_label()->isHidden(),
          "amount row hidden in time-locked mode");
}

void test_wallet_window_send_fee_keeps_floor_and_follows_base_fee() {
  QSettings settings(kSettingsOrg, kSettingsApp);
  settings.clear();
  settings.sync();
  finalis::wallet::WalletWindow window;
  constexpr std::size_t kBytes = 16 * 1024;
  window.base_fee_per_kib_ = 1;
  require(window.send_fee_units(kBytes) == finalis::DEFAULT_WALLET_SEND_FEE_UNITS, "send fee lost its floor");
  window.base_fee_per_kib_ = 1'000;
  require(window.send_fee_units(kBytes) == finalis::consensus::required_base_fee_units(2'000, kBytes),
          "send fee does not follow the base fee");
}

void test_wallet_window_defaults_to_lightserver_rpc_port() {
  QSettings settings(kSettingsOrg, kSettingsApp);
  settings.clear();
  settings.sync();

  finalis::wallet::WalletWindow window;
  const auto endpoints = window.configured_lightserver_endpoints();
  require(endpoints.size() == 1, "wallet default endpoint count mismatch");
  require(endpoints.front().toStdString() == "http://127.0.0.1:19444/rpc",
          std::string("wallet default endpoint mismatch: ") + endpoints.front().toStdString());
}

void test_wallet_window_network_switch_rebinds_wallet_and_keeps_settings_per_network() {
  QSettings settings(kSettingsOrg, kSettingsApp);
  settings.clear();
  // A dead local port: the refresh after a switch must not reach the public testnet.
  settings.setValue("testnet/lightserver_endpoints", QStringList{"http://127.0.0.1:1/rpc"});
  settings.sync();

  finalis::wallet::WalletWindow window;
  require(window.active_network_ == "mainnet", "wallet must default to mainnet");
  require(window.testnet_banner_label_->isHidden(), "mainnet must not show the testnet banner");
  window.set_lightserver_endpoints({"http://127.0.0.1:2/rpc"});

  // Any 32-byte public key: the wallet opens on mainnet with its sc1 address.
  const std::string pubkey_hex = "8a88e3dd7409f195fd52db2d3cba5d72ca6709bf1d94121bf3748801b40f6f5c";
  const auto mainnet_address = finalis::wallet::address_for_network(pubkey_hex, "mainnet");
  require(mainnet_address.has_value() && mainnet_address->rfind("sc1", 0) == 0, "mainnet address prefix");
  finalis::wallet::WalletWindow::LoadedWallet loaded;
  loaded.file_path = (QDir::homePath() + "/switch-wallet.json").toStdString();
  loaded.network_name = "mainnet";
  loaded.address = *mainnet_address;
  loaded.pubkey_hex = pubkey_hex;
  window.wallet_ = loaded;

  window.switch_network("testnet");
  require(window.active_network_ == "testnet", "switch must select testnet");
  require(window.wallet_->network_name == "testnet", "wallet must move to testnet");
  require(window.wallet_->address.rfind("tsc1", 0) == 0, "testnet address prefix: " + window.wallet_->address);
  require(!window.testnet_banner_label_->isHidden(), "testnet banner must show");
  require(window.windowTitle().contains("Testnet"), "window title must name testnet");
  require(window.configured_lightserver_endpoints() == QStringList{"http://127.0.0.1:1/rpc"},
          "testnet endpoints must come from testnet settings");
  require(window.validator_rpc_url_edit_->text() == "http://127.0.0.1:19544/rpc", "testnet local rpc port");
  require(window.recipient_address_error(QString::fromStdString(*mainnet_address)).has_value(),
          "a mainnet recipient must be refused on testnet");
  require(!window.recipient_address_error(QString::fromStdString(window.wallet_->address)).has_value(),
          "a testnet recipient must be accepted on testnet");
  require(QSettings(kSettingsOrg, kSettingsApp).value("network").toString() == "testnet", "network must persist");

  window.switch_network("mainnet");
  require(window.wallet_->address == *mainnet_address, "switching back restores the mainnet address");
  require(window.configured_lightserver_endpoints() == QStringList{"http://127.0.0.1:2/rpc"},
          "mainnet endpoints must survive a testnet round trip");
  require(window.testnet_banner_label_->isHidden(), "banner hides again on mainnet");
  window.wallet_.reset();
}

void test_wallet_history_flow_classification_uses_net_wallet_effect() {
  auto received = finalis::wallet::classify_wallet_history_flow(100000000ULL, 0);
  require(received.kind.toStdString() == "received", "received classification kind mismatch");
  require(received.detail.toStdString() == "1 FLS", "received classification detail mismatch");

  auto sent = finalis::wallet::classify_wallet_history_flow(0, 50000000ULL);
  require(sent.kind.toStdString() == "sent", "sent classification kind mismatch");
  require(sent.detail.toStdString() == "0.5 FLS", "sent classification detail mismatch");

  auto self_transfer = finalis::wallet::classify_wallet_history_flow(100000000ULL, 100000000ULL);
  require(self_transfer.kind.toStdString() == "activity", "self-transfer classification kind mismatch");
  require(self_transfer.detail.toStdString() == "self-transfer", "self-transfer classification detail mismatch");

  auto net_sent = finalis::wallet::classify_wallet_history_flow(100000000ULL, 250000000ULL);
  require(net_sent.kind.toStdString() == "sent", "net-sent classification kind mismatch");
  require(net_sent.detail.toStdString() == "1.5 FLS net", "net-sent classification detail mismatch");
}

void test_onboarding_failed_state_wording_contract() {
  const QString failed = finalis::wallet::onboarding_error_display_text(
      "tx_missing_or_unconfirmed_input", "fallback should not be used");
  require(failed.contains("selected finalized inputs changed before broadcast"),
          "failed onboarding wording mismatch for input-change case");

  const QString rejected = finalis::wallet::onboarding_error_display_text(
      "tx_rejected", "fallback should not be used");
  require(rejected.contains("rejected by the relay/runtime checks"),
          "failed onboarding wording mismatch for rejected tx case");

  const QString generic = finalis::wallet::onboarding_error_display_text(
      "", "Custom operator-facing fallback");
  require(generic == "Custom operator-facing fallback",
          "failed onboarding fallback wording mismatch");
}

}  // namespace

// A real lightserver over a small finalized chain state. It rejects invalid transactions itself and has no
// transaction index, so every txid is not_found.
struct TestLightserver {
  std::unique_ptr<finalis::lightserver::Server> server;
  QString url;

  explicit TestLightserver(const std::string& dir, std::uint64_t tip) {
    finalis::storage::DB db;
    require(db.open(dir), "test lightserver database");
    finalis::Hash32 hash{};
    hash.fill(0x21);
    require(db.set_tip(finalis::storage::TipState{tip, hash}) && db.flush(), "test lightserver tip");
    db.close();
    finalis::lightserver::Config cfg;
    cfg.db_path = dir;
    cfg.bind_ip = "127.0.0.1";
    cfg.port = 0;
    cfg.admin_socket_path.clear();
    server = std::make_unique<finalis::lightserver::Server>(cfg);
    require(server->init() && server->start(), "test lightserver start");
    url = QString("http://127.0.0.1:%1/rpc").arg(server->bound_port());
  }
  ~TestLightserver() { server->stop(); }
};

// U1: the first server gave no answer, so it may hold the payment. The next one's rejection must not turn
// the result into "rejected": the wallet would free the coins and could pay again from others.
void test_wallet_failover_unknown_then_rejected_stays_unknown() {
  TestLightserver rejecting(QDir::tempPath().toStdString() + "/finalis_widget_failover_" +
                                std::to_string(QCoreApplication::applicationPid()), 100);
  const std::string dir = QDir::tempPath().toStdString() + "/finalis_widget_failover_record_" +
                          std::to_string(QCoreApplication::applicationPid());
  require(QDir().mkpath(QString::fromStdString(dir)), "failover test directory");
  finalis::wallet::WalletWindow window;
  finalis::wallet::WalletWindow::LoadedWallet wallet;
  wallet.file_path = dir + "/wallet.json";
  wallet.network_name = "mainnet";
  window.wallet_ = wallet;
  const auto send = [&](std::uint8_t tag) {
    finalis::OutPoint coin{};
    coin.txid.fill(tag);
    // Not a valid transaction, so a server that answers rejects it.
    auto record = window.make_pending_send(finalis::Bytes{1, 2, tag}, {coin});
    record.txid.fill(tag);
    QString used;
    return window.record_and_broadcast(std::move(record), std::nullopt, &used);
  };
  window.set_lightserver_endpoints({"http://127.0.0.1:1/rpc", rejecting.url});
  const auto unknown = send(0x31);
  require(unknown.attempted && unknown.pending && unknown.outcome == finalis::lightserver::BroadcastOutcome::Ambiguous,
          "a rejection after an unanswered attempt dropped the send");
  window.set_lightserver_endpoints({rejecting.url});
  const auto rejected = send(0x32);
  require(rejected.attempted && !rejected.pending &&
              rejected.outcome == finalis::lightserver::BroadcastOutcome::Rejected,
          "the only server's verdict must free the coins");
  require(window.pending_sends_.pending().size() == 1, "only the unknown send stays recorded");
}

// U1: "not_found" says nothing about a payment another node may still hold, however old it is.
void test_wallet_refresh_keeps_coins_of_a_payment_that_is_not_found() {
  TestLightserver server(QDir::tempPath().toStdString() + "/finalis_widget_refresh_" +
                             std::to_string(QCoreApplication::applicationPid()), 100);
  std::array<std::uint8_t, 20> pkh{};
  pkh.fill(0x61);
  finalis::Hash32 coin_txid{};
  coin_txid.fill(0x62);
  const finalis::OutPoint coin{coin_txid, 0};
  const std::string txid(64, 'a');

  finalis::wallet::WalletWindow::RefreshRequest request;
  request.wallet_address = QString::fromStdString(*finalis::address::encode_p2pkh("sc", pkh));
  request.wallet_network_name = "mainnet";
  request.endpoints = QStringList{server.url};
  request.previous_tip_height = 99;
  request.local_sent_txids = {txid};
  request.pending_wallet_spends[txid] = {coin};
  // The old wallet freed these coins after two blocks and two minutes. Age no longer matters: the request
  // does not even carry it.

  finalis::wallet::WalletWindow window;
  const auto result = finalis::wallet::WalletWindow::build_refresh_result(request, window.background_threads_);
  require(result.success, "refresh failed: " + result.error.toStdString());
  require(result.pending_wallet_spends.count(txid) == 1, "a not_found payment's coins were released");
  require(result.remove_pending_txids.empty() && result.remove_sent_txids.empty(), "a not_found payment was dropped");
}

// U1, through the only function that sends: an unanswered payment is on disk with its coin reserved, also
// for a new window and for the CLI (same file). Only a proof frees it, and a damaged file stops sends.
void test_wallet_keeps_an_unanswered_payment_until_a_proof_finishes_it() {
  using finalis::wallet::CoinEvidence;
  using finalis::wallet::PendingSendsFile;
  using finalis::wallet::UtxoProofStatus;
  const std::string dir = QDir::tempPath().toStdString() + "/finalis_widget_record_" +
                          std::to_string(QCoreApplication::applicationPid());
  require(QDir().mkpath(QString::fromStdString(dir)), "record test directory");
  const std::string key_file = dir + "/wallet.json";
  const std::string record_file = finalis::wallet::pending_sends_path(key_file);
  finalis::Hash32 coin_txid{};
  coin_txid.fill(0x71);
  const finalis::OutPoint coin{coin_txid, 3};

  const auto open_wallet = [&](finalis::wallet::WalletWindow& window) {
    finalis::wallet::WalletWindow::LoadedWallet wallet;
    wallet.file_path = key_file;
    wallet.network_name = "mainnet";
    window.wallet_ = wallet;
    window.tip_height_ = 100;
    window.balance_verified_height_ = 103;  // another server was ahead
    window.utxos_.clear();
    window.set_lightserver_endpoints({"http://127.0.0.1:1/rpc"});  // nothing answers
  };
  finalis::Tx tx;
  tx.inputs.push_back(finalis::TxIn{coin.txid, coin.index, {}, 0xFFFFFFFF});
  tx.outputs.push_back(finalis::TxOut{5, finalis::Bytes{1}});
  const auto raw = tx.serialize();
  {
    finalis::wallet::WalletWindow window;
    open_wallet(window);
    auto send = window.make_pending_send(raw, {coin});
    require(send.txid == tx.txid(), "record txid");
    require(send.min_proof_height == 103, "a proof older than the newest known height must not count");
    send.recipient = "alice";
    send.amount = 5;
    QString used;
    const auto report = window.record_and_broadcast(std::move(send), std::nullopt, &used);
    require(report.attempted && report.pending, "an unanswered payment was dropped");
    require(report.outcome == finalis::lightserver::BroadcastOutcome::Ambiguous, "unanswered is unknown");
    require(window.pending_wallet_reserved_outpoints().count(coin) == 1, "its coin was not reserved");
    const auto again = window.record_and_broadcast(window.make_pending_send(finalis::Bytes{1, 2}, {coin}), std::nullopt, &used);
    require(!again.attempted, "another transaction used the reserved coin");
  }
  {
    std::string err;
    auto cli = PendingSendsFile::open(record_file, &err);  // what finalis-cli opens for this key file
    require(cli != nullptr && cli->sends.find(tx.txid()) != nullptr, "the CLI does not see the payment");
    require(cli->sends.find(tx.txid())->raw == raw, "the exact signed bytes were not kept");
    finalis::wallet::WalletWindow busy;
    open_wallet(busy);
    QString used;
    require(!busy.reload_pending_sends(&err) && !err.empty(), "a record in use by another program was ignored");
    require(!busy.record_and_broadcast(busy.make_pending_send(finalis::Bytes{9}, {coin}), std::nullopt, &used).attempted,
            "sent while another program held the record");
  }
  {
    finalis::wallet::WalletWindow window;
    open_wallet(window);
    require(window.reload_pending_sends(nullptr), "reopen the record");
    require(window.pending_wallet_reserved_outpoints().count(coin) == 1, "a new window forgot the coin");
    require(window.pending_sends_.same_payment("alice", 5) != nullptr, "a new window forgot the payment");
    window.apply_pending_evidence({});
    window.apply_pending_evidence({{coin, CoinEvidence{UtxoProofStatus::Unspent, 5'000}}});
    window.apply_pending_evidence({{coin, CoinEvidence{UtxoProofStatus::Spent, 102}}});  // before it was made
    require(window.pending_sends_.find(tx.txid()) != nullptr, "freed without a valid proof");
    window.apply_pending_evidence({{coin, CoinEvidence{UtxoProofStatus::Spent, 103}}});
    require(window.pending_sends_.pending().empty(), "a proof did not finish it");
    require(window.pending_wallet_reserved_outpoints().count(coin) == 1, "a spent coin was offered again");
  }
  QFile file(QString::fromStdString(record_file));
  require(file.resize(file.size() - 1), "damage the record");
  finalis::wallet::WalletWindow window;
  open_wallet(window);
  std::string err;
  QString used;
  finalis::OutPoint other = coin;
  other.index = 4;
  require(!window.reload_pending_sends(&err) && err.find("damaged") != std::string::npos, "damage was not reported");
  const auto report = window.record_and_broadcast(window.make_pending_send(raw, {other}), std::nullopt, &used);
  require(!report.attempted && report.error.find("damaged") != std::string::npos, "sent with a damaged record");
  QString prev_err;
  require(!window.send_available_prevs(nullptr, nullptr, nullptr, &prev_err).has_value() && prev_err.contains("damaged"),
          "coins were offered with a damaged record");
}

int main(int argc, char** argv) {
  char settings_dir_template[] = "/tmp/finalis-widget-tests-XXXXXX";
  char* settings_dir = mkdtemp(settings_dir_template);
  if (!settings_dir) {
    std::cerr << "failed to create settings temp dir\n";
    return 1;
  }
  qputenv("XDG_CONFIG_HOME", QByteArray(settings_dir));
  // Isolate HOME too: WalletWindow falls back to ~/.finalis/mainnet/keystore/validator.json and would block on a
  // passphrase prompt if the developer machine has one.
  qputenv("HOME", QByteArray(settings_dir));
  qputenv("QT_QPA_PLATFORM", QByteArray("offscreen"));
  QApplication app(argc, argv);
  try {
    std::cout << "Starting test 1: test_activity_page_local_filter_and_chips" << std::endl;
    test_activity_page_local_filter_and_chips();
    std::cout << "Completed test 1" << std::endl;
    std::cout << "Starting test 2: test_wallet_window_history_selection_updates_detail_panel" << std::endl;
    test_wallet_window_history_selection_updates_detail_panel();
    std::cout << "Completed test 2" << std::endl;
    std::cout << "Starting test 3: test_wallet_window_confidential_detail_shows_reservation_gate" << std::endl;
    test_wallet_window_confidential_detail_shows_reservation_gate();
    std::cout << "Completed test 3" << std::endl;
    std::cout << "Starting test 4: test_wallet_window_local_filter_preserves_rendered_ordering" << std::endl;
    test_wallet_window_local_filter_preserves_rendered_ordering();
    test_wallet_window_local_send_stops_pending_once_resolved();
    test_wallet_failover_unknown_then_rejected_stays_unknown();
    test_wallet_refresh_keeps_coins_of_a_payment_that_is_not_found();
    test_wallet_keeps_an_unanswered_payment_until_a_proof_finishes_it();
    test_wallet_window_recipient_label_follows_send_mode();
    test_onboarding_funds_without_a_record_use_the_wallet_balance();
    test_receive_page_text_is_not_clipped();
    test_wallet_window_activity_columns_fit_their_contents();
    std::cout << "Completed test 4" << std::endl;
    std::cout << "Starting test 5: test_advanced_page_onboarding_defaults" << std::endl;
    test_advanced_page_onboarding_defaults();
    std::cout << "Completed test 5" << std::endl;
    std::cout << "Starting test 6: test_wallet_window_adaptive_regime_diagnostics_render_current_status" << std::endl;
    test_wallet_window_adaptive_regime_diagnostics_render_current_status();
    std::cout << "Completed test 6" << std::endl;
    std::cout << "Starting test 7: test_wallet_window_onboarding_badge_states" << std::endl;
    test_wallet_window_onboarding_badge_states();
    std::cout << "Completed test 7" << std::endl;
    std::cout << "Starting test 7b: test_wallet_window_time_locked_send_mode_shows_unlock_delay" << std::endl;
    test_wallet_window_time_locked_send_mode_shows_unlock_delay();
    std::cout << "Completed test 7b" << std::endl;
    std::cout << "Starting test 7c: test_wallet_window_send_fee_keeps_floor_and_follows_base_fee" << std::endl;
    test_wallet_window_send_fee_keeps_floor_and_follows_base_fee();
    std::cout << "Completed test 7c" << std::endl;
    std::cout << "Starting test 8: test_wallet_window_defaults_to_lightserver_rpc_port" << std::endl;
    test_wallet_window_defaults_to_lightserver_rpc_port();
    std::cout << "Completed test 8" << std::endl;
    std::cout << "Starting test 8b: test_wallet_window_network_switch_rebinds_wallet_and_keeps_settings_per_network" << std::endl;
    test_wallet_window_network_switch_rebinds_wallet_and_keeps_settings_per_network();
    std::cout << "Completed test 8b" << std::endl;
    std::cout << "Starting test 9: test_wallet_history_flow_classification_uses_net_wallet_effect" << std::endl;
    test_wallet_history_flow_classification_uses_net_wallet_effect();
    std::cout << "Completed test 9" << std::endl;
    std::cout << "Starting test 10: test_onboarding_failed_state_wording_contract" << std::endl;
    test_onboarding_failed_state_wording_contract();
    std::cout << "Completed test 10" << std::endl;
  } catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
  std::cout << "all widget tests passed\n";
  return 0;
}
