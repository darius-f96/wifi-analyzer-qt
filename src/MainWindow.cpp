#include "MainWindow.h"

#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QHeaderView>
#include <QDateTime>
#include <QMessageBox>
#include <QPainter>
#include <QIcon>
#include "OuiLookup.h"

MainWindow::MainWindow(QWidget *parent) : QMainWindow(parent) {
  scanner_ = new WifiScanner(this);
  monitorMode_ = new MonitorMode(this);
  sniffer_ = new PcapSniffer(this);

  setupUi();
  refreshInterfaces();

  connect(scanner_, &WifiScanner::networksUpdated, this, &MainWindow::onNetworksUpdated);
  connect(sniffer_, &PcapSniffer::packetParsed, this, &MainWindow::onPacketParsed);
  connect(sniffer_, &PcapSniffer::networkDetected, this, &MainWindow::onNetworkDetected);
}

MainWindow::~MainWindow() = default;

void MainWindow::setupUi() {
  auto *central = new QWidget(this);
  auto *root = new QVBoxLayout(central);

  auto *toolbar = new QHBoxLayout();
  ifaceCombo_ = new QComboBox(central);
  refreshBtn_ = new QPushButton("Refresh Ifaces", central);
  monitorBtn_ = new QPushButton("Set Monitor", central);
  managedBtn_ = new QPushButton("Set Managed", central);
  scanBtn_ = new QPushButton("Scan WiFi", central);
  startSniffBtn_ = new QPushButton("Start Sniff", central);
  stopSniffBtn_ = new QPushButton("Stop Sniff", central);
  stopSniffBtn_->setEnabled(false);
  bpfFilterEdit_ = new QLineEdit(central);
  bpfFilterEdit_->setPlaceholderText("BPF filter (e.g. tcp port 80)");

  toolbar->addWidget(new QLabel("Interface:", central));
  toolbar->addWidget(ifaceCombo_);
  toolbar->addWidget(refreshBtn_);
  toolbar->addWidget(monitorBtn_);
  toolbar->addWidget(managedBtn_);
  toolbar->addWidget(scanBtn_);
  toolbar->addWidget(new QLabel("Filter:", central));
  toolbar->addWidget(bpfFilterEdit_);
  toolbar->addWidget(startSniffBtn_);
  toolbar->addWidget(stopSniffBtn_);
  toolbar->addStretch();

  root->addLayout(toolbar);

  auto *tabs = new QTabWidget(central);

  auto *wifiTab = new QWidget(central);
  auto *wifiLayout = new QVBoxLayout(wifiTab);
  wifiTable_ = new QTableWidget(0, 8, wifiTab);
  wifiTable_->setHorizontalHeaderLabels(
      {"Signal", "SSID", "BSSID", "Vendor", "Signal(dBm)", "Channel", "Frequency(MHz)", "Security"});
  wifiTable_->horizontalHeader()->setStretchLastSection(true);
  wifiTable_->verticalHeader()->setVisible(false);
  wifiTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
  wifiTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);

  channelGraph_ = new ChannelGraph(wifiTab);

  wifiLayout->addWidget(wifiTable_);
  wifiLayout->addWidget(channelGraph_);

  auto *sniffTab = new QWidget(central);
  auto *sniffLayout = new QVBoxLayout(sniffTab);
  sniffTable_ = new QTableWidget(0, 9, sniffTab);
  sniffTable_->setHorizontalHeaderLabels(
      {"Time", "Src MAC", "Dst MAC", "Src IP", "Dst IP", "Src Port", "Dst Port", "Proto", "Info"});
  sniffTable_->horizontalHeader()->setStretchLastSection(true);
  sniffTable_->verticalHeader()->setVisible(false);
  sniffTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
  sniffTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
  connect(sniffTable_, &QTableWidget::cellClicked, this, &MainWindow::onPacketSelected);

  detailsView_ = new QTextEdit(sniffTab);
  detailsView_->setReadOnly(true);
  detailsView_->setPlaceholderText("IP/TCP header details will appear here.");

  payloadView_ = new QTextEdit(sniffTab);
  payloadView_->setReadOnly(true);
  payloadView_->setPlaceholderText("HTTP payload ASCII will appear here.");

  sniffLayout->addWidget(sniffTable_);
  sniffLayout->addWidget(detailsView_);
  sniffLayout->addWidget(payloadView_);

  tabs->addTab(wifiTab, "WiFi Analyzer");
  tabs->addTab(sniffTab, "Sniffer");

  root->addWidget(tabs);

  setCentralWidget(central);

  connect(refreshBtn_, &QPushButton::clicked, this, &MainWindow::refreshInterfaces);
  connect(monitorBtn_, &QPushButton::clicked, this, &MainWindow::setMonitorMode);
  connect(managedBtn_, &QPushButton::clicked, this, &MainWindow::setManagedMode);
  connect(scanBtn_, &QPushButton::clicked, this, &MainWindow::scanWifi);
  connect(startSniffBtn_, &QPushButton::clicked, this, &MainWindow::startSniff);
  connect(stopSniffBtn_, &QPushButton::clicked, this, &MainWindow::stopSniff);
}

void MainWindow::refreshInterfaces() {
  ifaceCombo_->clear();
  const auto ifaces = monitorMode_->listInterfaces();
  ifaceCombo_->addItems(ifaces);
}

void MainWindow::setMonitorMode() {
  const QString iface = ifaceCombo_->currentText();
  if (iface.isEmpty()) {
    QMessageBox::warning(this, "No interface", "Select an interface first.");
    return;
  }
  if (!monitorMode_->setMonitorMode(iface)) {
    QMessageBox::warning(this, "Monitor mode", "Failed to set monitor mode.");
  }
}

void MainWindow::setManagedMode() {
  const QString iface = ifaceCombo_->currentText();
  if (iface.isEmpty()) {
    QMessageBox::warning(this, "No interface", "Select an interface first.");
    return;
  }
  if (!monitorMode_->setManagedMode(iface)) {
    QMessageBox::warning(this, "Managed mode", "Failed to set managed mode.");
  }
}

void MainWindow::scanWifi() {
  const QString iface = ifaceCombo_->currentText();
  if (iface.isEmpty()) {
    QMessageBox::warning(this, "No interface", "Select an interface first.");
    return;
  }
  scanner_->scan(iface);
}

void MainWindow::startSniff() {
  const QString iface = ifaceCombo_->currentText();
  if (iface.isEmpty()) {
    QMessageBox::warning(this, "No interface", "Select an interface first.");
    return;
  }
  if (!sniffer_->start(iface, bpfFilterEdit_->text())) {
    QMessageBox::warning(this, "Sniffer", "Failed to start sniffer.");
    return;
  }
  startSniffBtn_->setEnabled(false);
  stopSniffBtn_->setEnabled(true);
}

void MainWindow::stopSniff() {
  sniffer_->stop();
  startSniffBtn_->setEnabled(true);
  stopSniffBtn_->setEnabled(false);
}

void MainWindow::onNetworksUpdated(const QList<WifiNetwork> &nets) {
  networksByBssid_.clear();
  for (const auto &n : nets) {
    networksByBssid_.insert(n.bssid, n);
  }
  populateNetworksTable(nets);
  channelGraph_->setNetworks(nets);
}

void MainWindow::onNetworkDetected(const WifiNetwork &net) {
  if (net.bssid.isEmpty()) {
    return;
  }
  WifiNetwork updated = net;
  if (updated.vendor.isEmpty() || updated.vendor == "Unknown") {
    updated.vendor = OuiLookup::lookupVendor(updated.bssid);
  }
  networksByBssid_[updated.bssid] = updated;
  QList<WifiNetwork> list = networksByBssid_.values();
  populateNetworksTable(list);
  channelGraph_->setNetworks(list);
}

void MainWindow::onPacketParsed(const ParsedPacket &pkt) {
  packetBuffer_.append(pkt);
  int row = sniffTable_->rowCount();
  sniffTable_->insertRow(row);

  sniffTable_->setItem(row, 0, new QTableWidgetItem(pkt.timestamp));
  sniffTable_->setItem(row, 1, new QTableWidgetItem(pkt.srcMac));
  sniffTable_->setItem(row, 2, new QTableWidgetItem(pkt.dstMac));
  sniffTable_->setItem(row, 3, new QTableWidgetItem(pkt.srcIp));
  sniffTable_->setItem(row, 4, new QTableWidgetItem(pkt.dstIp));
  sniffTable_->setItem(row, 5, new QTableWidgetItem(QString::number(pkt.srcPort)));
  sniffTable_->setItem(row, 6, new QTableWidgetItem(QString::number(pkt.dstPort)));
  sniffTable_->setItem(row, 7, new QTableWidgetItem(pkt.protocol));
  sniffTable_->setItem(row, 8, new QTableWidgetItem(pkt.payloadAscii.isEmpty() ? "" : "HTTP payload"));
}

void MainWindow::onPacketSelected(int row, int col) {
  Q_UNUSED(col);
  if (row < 0 || row >= packetBuffer_.size()) {
    return;
  }
  const auto &pkt = packetBuffer_[row];
  QString details;
  details += QString("MAC: %1 -> %2\n").arg(pkt.srcMac, pkt.dstMac);
  if (pkt.hasRssi) {
    details += QString("RSSI: %1 dBm\n").arg(pkt.rssiDbm);
  }
  if (pkt.hasChannelFreq) {
    details += QString("Channel: %1 (%2 MHz)\n").arg(pkt.channel).arg(pkt.channelFreqMhz);
  }
  if (pkt.hasIp) {
    details += QString("IP: %1 -> %2\n").arg(pkt.srcIp, pkt.dstIp);
    details += QString("IP hdr len: %1  TTL: %2  Total len: %3\n")
                   .arg(pkt.ipHeaderLen)
                   .arg(pkt.ipTtl)
                   .arg(pkt.ipTotalLen);
    details += QString("IP id: %1  Flags: 0x%2  FragOff: %3  Checksum: 0x%4\n")
                   .arg(pkt.ipId)
                   .arg(pkt.ipFlags, 0, 16)
                   .arg(pkt.ipFragOffset)
                   .arg(pkt.ipChecksum, 0, 16);
  }
  if (pkt.hasTcp) {
    details += QString("TCP: %1 -> %2\n").arg(pkt.srcPort).arg(pkt.dstPort);
    details += QString("Seq: %1  Ack: %2  Flags: 0x%3\n")
                   .arg(pkt.tcpSeq)
                   .arg(pkt.tcpAck)
                   .arg(pkt.tcpFlags, 0, 16);
    details += QString("TCP hdr len: %1  Window: %2  Checksum: 0x%3  Urg: %4\n")
                   .arg(pkt.tcpHeaderLen)
                   .arg(pkt.tcpWindow)
                   .arg(pkt.tcpChecksum, 0, 16)
                   .arg(pkt.tcpUrgent);
  }
  detailsView_->setPlainText(details.trimmed());
  payloadView_->setPlainText(QString::fromLatin1(pkt.payloadAscii));
}

QPixmap MainWindow::signalIconForDbm(int dbm) const {
  QPixmap pix(40, 16);
  pix.fill(Qt::transparent);
  QPainter p(&pix);

  QColor color = QColor(200, 80, 80);
  if (dbm >= -60) {
    color = QColor(80, 200, 120);
  } else if (dbm >= -75) {
    color = QColor(240, 190, 80);
  }
  p.setPen(Qt::NoPen);
  p.setBrush(color);

  for (int i = 0; i < 4; ++i) {
    int h = (i + 1) * 3;
    p.drawRect(4 + i * 8, 12 - h, 6, h);
  }
  return pix;
}

void MainWindow::populateNetworksTable(const QList<WifiNetwork> &nets) {
  wifiTable_->setRowCount(0);
  for (const auto &n : nets) {
    int row = wifiTable_->rowCount();
    wifiTable_->insertRow(row);

    auto *iconItem = new QTableWidgetItem();
    iconItem->setIcon(QIcon(signalIconForDbm(n.signalDbm)));
    wifiTable_->setItem(row, 0, iconItem);
    wifiTable_->setItem(row, 1, new QTableWidgetItem(n.ssid));
    wifiTable_->setItem(row, 2, new QTableWidgetItem(n.bssid));
    wifiTable_->setItem(row, 3, new QTableWidgetItem(n.vendor));
    wifiTable_->setItem(row, 4, new QTableWidgetItem(QString::number(n.signalDbm)));
    wifiTable_->setItem(row, 5, new QTableWidgetItem(QString::number(n.channel)));
    wifiTable_->setItem(row, 6, new QTableWidgetItem(QString::number(n.frequencyMhz)));
    wifiTable_->setItem(row, 7, new QTableWidgetItem(n.security));
  }
  wifiTable_->resizeColumnsToContents();
}
