#pragma once

#include "models.h"

struct pcap_pkthdr;

class PacketParser {
public:
  ParsedPacket parsePacket(const pcap_pkthdr *hdr, const unsigned char *data, int linktype) const;
  bool parseNetwork(const pcap_pkthdr *hdr, const unsigned char *data, int linktype, WifiNetwork *outNet) const;

private:
  ParsedPacket parseEthernet(const pcap_pkthdr *hdr, const unsigned char *data) const;
  ParsedPacket parseLinuxSll(const pcap_pkthdr *hdr, const unsigned char *data, bool sll2) const;
  ParsedPacket parseRadiotap(const pcap_pkthdr *hdr, const unsigned char *data) const;
  ParsedPacket parse80211(const pcap_pkthdr *hdr, const unsigned char *data, int offset) const;
  ParsedPacket parseIpTcp(const unsigned char *data, int len, ParsedPacket pkt) const;
  bool parseMgmtNetwork(const pcap_pkthdr *hdr, const unsigned char *data, int offset,
                        bool hasRssi, int rssiDbm, bool hasFreq, int freqMhz,
                        WifiNetwork *outNet) const;

  QString macToString(const unsigned char *mac) const;
  QByteArray asciiPayload(const unsigned char *data, int len) const;
};
