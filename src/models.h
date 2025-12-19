#pragma once

#include <QString>
#include <QByteArray>

struct WifiNetwork {
  QString ssid;
  QString bssid;
  QString vendor;
  int signalDbm = 0;
  int channel = 0;
  int frequencyMhz = 0;
  QString security;
};

struct ParsedPacket {
  QString timestamp;
  QString srcMac;
  QString dstMac;
  QString srcIp;
  QString dstIp;
  quint16 srcPort = 0;
  quint16 dstPort = 0;
  QString protocol;
  QByteArray payloadAscii;
  int rssiDbm = 0;
  bool hasRssi = false;
  int channelFreqMhz = 0;
  int channel = 0;
  bool hasChannelFreq = false;
  bool hasIp = false;
  quint8 ipProtocol = 0;
  quint8 ipTtl = 0;
  quint16 ipTotalLen = 0;
  quint16 ipId = 0;
  quint16 ipFlags = 0;
  quint16 ipFragOffset = 0;
  quint16 ipChecksum = 0;
  int ipHeaderLen = 0;
  bool hasTcp = false;
  quint32 tcpSeq = 0;
  quint32 tcpAck = 0;
  quint8 tcpFlags = 0;
  quint16 tcpWindow = 0;
  quint16 tcpChecksum = 0;
  quint16 tcpUrgent = 0;
  int tcpHeaderLen = 0;
};
