#pragma once

#include <QObject>
#include <atomic>
#include <thread>

#include "models.h"
#include "PacketParser.h"

struct pcap;

class PcapSniffer : public QObject {
  Q_OBJECT

public:
  explicit PcapSniffer(QObject *parent = nullptr);
  ~PcapSniffer() override;

  bool start(const QString &iface, const QString &bpfFilter);
  void stop();

signals:
  void packetParsed(const ParsedPacket &pkt);
  void networkDetected(const WifiNetwork &net);

private:
  void captureLoop();

  std::atomic<bool> running_{false};
  std::thread thread_;
  pcap *handle_ = nullptr;
  int linktype_ = 0;
  QString iface_;
  PacketParser parser_;
};
