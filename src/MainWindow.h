#pragma once

#include <QMainWindow>
#include <QComboBox>
#include <QPushButton>
#include <QTableWidget>
#include <QTextEdit>
#include <QTabWidget>
#include <QLabel>
#include <QLineEdit>
#include <QHash>

#include "WifiScanner.h"
#include "MonitorMode.h"
#include "PcapSniffer.h"
#include "ChannelGraph.h"

class MainWindow : public QMainWindow {
  Q_OBJECT

public:
  explicit MainWindow(QWidget *parent = nullptr);
  ~MainWindow() override;

private slots:
  void refreshInterfaces();
  void setMonitorMode();
  void setManagedMode();
  void scanWifi();
  void startSniff();
  void stopSniff();
  void onNetworksUpdated(const QList<WifiNetwork> &nets);
  void onNetworkDetected(const WifiNetwork &net);
  void onPacketParsed(const ParsedPacket &pkt);
  void onPacketSelected(int row, int col);

private:
  void setupUi();
  QPixmap signalIconForDbm(int dbm) const;
  void populateNetworksTable(const QList<WifiNetwork> &nets);

  QComboBox *ifaceCombo_ = nullptr;
  QPushButton *refreshBtn_ = nullptr;
  QPushButton *monitorBtn_ = nullptr;
  QPushButton *managedBtn_ = nullptr;
  QPushButton *scanBtn_ = nullptr;
  QPushButton *startSniffBtn_ = nullptr;
  QPushButton *stopSniffBtn_ = nullptr;
  QLineEdit *bpfFilterEdit_ = nullptr;

  QTableWidget *wifiTable_ = nullptr;
  ChannelGraph *channelGraph_ = nullptr;

  QTableWidget *sniffTable_ = nullptr;
  QTextEdit *detailsView_ = nullptr;
  QTextEdit *payloadView_ = nullptr;

  WifiScanner *scanner_ = nullptr;
  MonitorMode *monitorMode_ = nullptr;
  PcapSniffer *sniffer_ = nullptr;

  QList<ParsedPacket> packetBuffer_;
  QHash<QString, WifiNetwork> networksByBssid_;
};
