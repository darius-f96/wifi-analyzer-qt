#include "PacketParser.h"

#include <pcap/pcap.h>
#include <QDateTime>
#include <QVector>
#include <QtGlobal>

namespace {
struct RadiotapInfo {
  bool hasRssi = false;
  int rssiDbm = 0;
  bool hasFreq = false;
  int freqMhz = 0;
};

int alignOffset(int offset, int align) {
  if (align <= 1) {
    return offset;
  }
  int mask = align - 1;
  return (offset + mask) & ~mask;
}

bool getRadiotapFieldInfo(int bit, int *size, int *align) {
  switch (bit) {
    case 0: *size = 8; *align = 8; return true; // TSFT
    case 1: *size = 1; *align = 1; return true; // Flags
    case 2: *size = 1; *align = 1; return true; // Rate
    case 3: *size = 4; *align = 2; return true; // Channel
    case 4: *size = 2; *align = 2; return true; // FHSS
    case 5: *size = 1; *align = 1; return true; // Antenna signal
    case 6: *size = 1; *align = 1; return true; // Antenna noise
    case 7: *size = 2; *align = 2; return true; // Lock quality
    case 8: *size = 2; *align = 2; return true; // TX attenuation
    case 9: *size = 2; *align = 2; return true; // dB TX attenuation
    case 10: *size = 1; *align = 1; return true; // dBm TX power
    case 11: *size = 1; *align = 1; return true; // Antenna
    case 12: *size = 1; *align = 1; return true; // dB antenna signal
    case 13: *size = 1; *align = 1; return true; // dB antenna noise
    case 14: *size = 2; *align = 2; return true; // RX flags
    case 15: *size = 2; *align = 2; return true; // TX flags
    case 16: *size = 1; *align = 1; return true; // RTS retries
    case 17: *size = 1; *align = 1; return true; // Data retries
    case 18: *size = 8; *align = 8; return true; // XChannel
    default:
      return false;
  }
}

RadiotapInfo parseRadiotapInfo(const unsigned char *data, int caplen) {
  RadiotapInfo info;
  if (caplen < 8) {
    return info;
  }

  quint16 radiotapLen = data[2] | (data[3] << 8);
  if (radiotapLen < 8 || radiotapLen > caplen) {
    return info;
  }

  QVector<quint32> presentWords;
  int wordOffset = 4;
  while (wordOffset + 4 <= caplen) {
    quint32 word = data[wordOffset] |
                   (data[wordOffset + 1] << 8) |
                   (data[wordOffset + 2] << 16) |
                   (data[wordOffset + 3] << 24);
    presentWords.append(word);
    wordOffset += 4;
    // if bit 31 is not set, this is the last present word
    if ((word & 0x80000000) == 0) {
      break;
    }
  }

  int fieldsOffset = 4 + (presentWords.size() * 4);
  int cursor = fieldsOffset;
  // radiotap fields legend https://www.radiotap.org/fields/defined
  for (int w = 0; w < presentWords.size(); ++w) {
    quint32 word = presentWords[w];
    for (int bit = 0; bit < 32; ++bit) {
      if (word & (1u << bit)) {
        int fieldBit = w * 32 + bit;
        int size = 0;
        int align = 1;
        if (!getRadiotapFieldInfo(fieldBit, &size, &align)) {
          return info;
        }

        cursor = alignOffset(cursor, align);
        if (cursor + size > radiotapLen) {
          return info;
        }

        if (fieldBit == 3 && size >= 4) {
          quint16 freq = data[cursor] | (data[cursor + 1] << 8);
          info.freqMhz = freq;
          info.hasFreq = true;
        } else if (fieldBit == 5 && size >= 1) {
          qint8 rssi = static_cast<qint8>(data[cursor]);
          info.rssiDbm = rssi;
          info.hasRssi = true;
        }

        cursor += size;
      }
    }
  }

  return info;
}

int freqToChannel(int freqMhz) {
  if (freqMhz == 2484) {
    return 14;
  }
  if (freqMhz >= 2412 && freqMhz <= 2472) {
    return (freqMhz - 2412) / 5 + 1;
  }
  if (freqMhz >= 5000 && freqMhz <= 5900) {
    return (freqMhz - 5000) / 5;
  }
  return 0;
}
} // namespace

ParsedPacket PacketParser::parsePacket(const pcap_pkthdr *hdr, const unsigned char *data, int linktype) const {
  switch (linktype) {
    case DLT_IEEE802_11_RADIO:
      return parseRadiotap(hdr, data);
    case DLT_IEEE802_11:
      return parse80211(hdr, data, 0);
    case DLT_LINUX_SLL:
      return parseLinuxSll(hdr, data, false);
#ifdef DLT_LINUX_SLL2
    case DLT_LINUX_SLL2:
      return parseLinuxSll(hdr, data, true);
#endif
    case DLT_EN10MB:
    default:
      return parseEthernet(hdr, data);
  }
}

bool PacketParser::parseNetwork(const pcap_pkthdr *hdr, const unsigned char *data, int linktype,
                                WifiNetwork *outNet) const {
  if (!outNet || !hdr || !data) {
    return false;
  }
  if (linktype == DLT_IEEE802_11_RADIO) {
    if (hdr->caplen < 8) {
      return false;
    }
    int radiotapLen = data[2] | (data[3] << 8);
    if (radiotapLen < 8 || radiotapLen > static_cast<int>(hdr->caplen)) {
      return false;
    }
    RadiotapInfo info = parseRadiotapInfo(data, hdr->caplen);
    return parseMgmtNetwork(hdr, data, radiotapLen, info.hasRssi, info.rssiDbm,
                            info.hasFreq, info.freqMhz, outNet);
  }
  if (linktype == DLT_IEEE802_11) {
    return parseMgmtNetwork(hdr, data, 0, false, 0, false, 0, outNet);
  }
  return false;
}

ParsedPacket PacketParser::parseRadiotap(const pcap_pkthdr *hdr, const unsigned char *data) const {
  if (hdr->caplen < 8) {
    return {};
  }
  int radiotapLen = data[2] | (data[3] << 8);
  if (radiotapLen < 8 || radiotapLen > static_cast<int>(hdr->caplen)) {
    return {};
  }

  RadiotapInfo info = parseRadiotapInfo(data, hdr->caplen);
  ParsedPacket pkt = parse80211(hdr, data, radiotapLen);
  if (info.hasRssi) {
    pkt.rssiDbm = info.rssiDbm;
    pkt.hasRssi = true;
  }
  if (info.hasFreq) {
    pkt.channelFreqMhz = info.freqMhz;
    pkt.hasChannelFreq = true;
    pkt.channel = freqToChannel(info.freqMhz);
  }
  return pkt;
}

bool PacketParser::parseMgmtNetwork(const pcap_pkthdr *hdr, const unsigned char *data, int offset,
                                    bool hasRssi, int rssiDbm, bool hasFreq, int freqMhz,
                                    WifiNetwork *outNet) const {
  if (hdr->caplen < offset + 24) {
    return false;
  }
  const unsigned char *p = data + offset;
  quint16 fc = p[0] | (p[1] << 8);
  quint8 type = (fc >> 2) & 0x03;
  quint8 subtype = (fc >> 4) & 0x0F;
  if (type != 0 || (subtype != 8 && subtype != 5)) {
    return false;
  }

  if (hdr->caplen < offset + 24 + 12) {
    return false;
  }
  WifiNetwork net;
  net.bssid = macToString(p + 16);
  net.signalDbm = hasRssi ? rssiDbm : 0;
  net.frequencyMhz = hasFreq ? freqMhz : 0;
  if (hasFreq) {
    net.channel = freqToChannel(freqMhz);
  }

  const unsigned char *fixed = p + 24;
  quint16 cap = fixed[10] | (fixed[11] << 8);
  bool privacy = cap & 0x0010;

  bool hasSsid = false;
  bool hasRsn = false;
  bool hasWpa = false;
  bool hasDsChannel = false;
  int dsChannel = 0;

  int tagsOffset = offset + 24 + 12;
  int cursor = tagsOffset;
  while (cursor + 2 <= static_cast<int>(hdr->caplen)) {
    quint8 id = data[cursor];
    quint8 len = data[cursor + 1];
    cursor += 2;
    if (cursor + len > static_cast<int>(hdr->caplen)) {
      break;
    }
    if (id == 0) {
      net.ssid = QString::fromLatin1(reinterpret_cast<const char *>(data + cursor), len);
      hasSsid = true;
    } else if (id == 3 && len >= 1) {
      dsChannel = data[cursor];
      hasDsChannel = true;
    } else if (id == 48) {
      hasRsn = true;
    } else if (id == 221 && len >= 4) {
      const unsigned char *oui = data + cursor;
      if (oui[0] == 0x00 && oui[1] == 0x50 && oui[2] == 0xF2 && oui[3] == 0x01) {
        hasWpa = true;
      }
    }
    cursor += len;
  }

  if (!hasSsid) {
    net.ssid = "<hidden>";
  }
  if (hasDsChannel) {
    net.channel = dsChannel;
  }

  if (hasRsn) {
    net.security = "WPA2/RSN";
  } else if (hasWpa) {
    net.security = "WPA";
  } else if (privacy) {
    net.security = "WEP/Privacy";
  } else {
    net.security = "Open";
  }

  *outNet = net;
  return true;
}

ParsedPacket PacketParser::parse80211(const pcap_pkthdr *hdr, const unsigned char *data, int offset) const {
  ParsedPacket pkt;
  if (hdr->caplen < offset + 24) {
    return pkt;
  }

  //frame control bytes legend https://www.geeksforgeeks.org/computer-networks/ieee-802-11-mac-frame/
  const unsigned char *p = data + offset;
  quint16 fc = p[0] | (p[1] << 8);
  quint8 type = (fc >> 2) & 0x03;
  quint8 subtype = (fc >> 4) & 0x0F;
  bool toDs = fc & 0x0100;
  bool fromDs = fc & 0x0200;
  bool order = fc & 0x8000;

  const unsigned char *addr1 = p + 4;
  const unsigned char *addr2 = p + 10;
  const unsigned char *addr3 = p + 16;

  if (toDs && fromDs) {
    if (hdr->caplen < offset + 30) {
      return pkt;
    }
    const unsigned char *addr4 = p + 24;
    // Simplified WDS mapping: treat addr4 as source and addr3 as destination.
    pkt.srcMac = macToString(addr4);
    pkt.dstMac = macToString(addr3);
  } else if (toDs && !fromDs) {
    pkt.srcMac = macToString(addr2);
    pkt.dstMac = macToString(addr3);
  } else if (!toDs && fromDs) {
    pkt.srcMac = macToString(addr3);
    pkt.dstMac = macToString(addr1);
  } else {
    pkt.srcMac = macToString(addr2);
    pkt.dstMac = macToString(addr1);
  }

  int hdrLen = 24;
  if (toDs && fromDs) {
    hdrLen = 30;
  }
  if (type == 2 && (subtype & 0x08)) {
    hdrLen += 2;
  }
  if (order) {
    hdrLen += 4;
  }

  if (type == 2) {
    int llcOffset = offset + hdrLen;
    if (hdr->caplen < llcOffset + 8) {
      return pkt;
    }

    const unsigned char *llc = data + llcOffset;
    if (llc[0] == 0xAA && llc[1] == 0xAA && llc[2] == 0x03) {
      quint16 etherType = (llc[6] << 8) | llc[7];
      if (etherType == 0x0800) {
        pkt = parseIpTcp(data + llcOffset + 8, hdr->caplen - (llcOffset + 8), pkt);
      }
    }
  }

  qint64 ms = static_cast<qint64>(hdr->ts.tv_sec) * 1000 + (hdr->ts.tv_usec / 1000);
  pkt.timestamp = QDateTime::fromMSecsSinceEpoch(ms).toString("HH:mm:ss.zzz");
  return pkt;
}

ParsedPacket PacketParser::parseEthernet(const pcap_pkthdr *hdr, const unsigned char *data) const {
  ParsedPacket pkt;
  if (hdr->caplen < 14) {
    return pkt;
  }
  pkt.dstMac = macToString(data);
  pkt.srcMac = macToString(data + 6);
  quint16 etherType = (data[12] << 8) | data[13];
  if (etherType == 0x0800) {
    pkt = parseIpTcp(data + 14, hdr->caplen - 14, pkt);
  }
  qint64 ms = static_cast<qint64>(hdr->ts.tv_sec) * 1000 + (hdr->ts.tv_usec / 1000);
  pkt.timestamp = QDateTime::fromMSecsSinceEpoch(ms).toString("HH:mm:ss.zzz");
  return pkt;
}

ParsedPacket PacketParser::parseLinuxSll(const pcap_pkthdr *hdr, const unsigned char *data, bool sll2) const {
  ParsedPacket pkt;
  int hdrLen = sll2 ? 20 : 16;
  if (hdr->caplen < static_cast<unsigned int>(hdrLen)) {
    return pkt;
  }
  quint16 etherType = 0;
  if (sll2) {
    etherType = (data[0] << 8) | data[1];
  } else {
    etherType = (data[14] << 8) | data[15];
  }
  if (etherType == 0x0800) {
    pkt = parseIpTcp(data + hdrLen, hdr->caplen - hdrLen, pkt);
  }
  qint64 ms = static_cast<qint64>(hdr->ts.tv_sec) * 1000 + (hdr->ts.tv_usec / 1000);
  pkt.timestamp = QDateTime::fromMSecsSinceEpoch(ms).toString("HH:mm:ss.zzz");
  return pkt;
}

ParsedPacket PacketParser::parseIpTcp(const unsigned char *data, int len, ParsedPacket pkt) const {
  if (len < 20) {
    return pkt;
  }
  int ihl = (data[0] & 0x0F) * 4;
  if (len < ihl) {
    return pkt;
  }
  pkt.hasIp = true;
  pkt.ipHeaderLen = ihl;
  pkt.ipProtocol = data[9];
  pkt.ipTtl = data[8];
  pkt.ipTotalLen = (data[2] << 8) | data[3];
  pkt.ipId = (data[4] << 8) | data[5];
  quint16 frag = (data[6] << 8) | data[7];
  pkt.ipFlags = (frag >> 13) & 0x07;
  pkt.ipFragOffset = frag & 0x1FFF;
  pkt.ipChecksum = (data[10] << 8) | data[11];

  pkt.srcIp = QString("%1.%2.%3.%4").arg(data[12]).arg(data[13]).arg(data[14]).arg(data[15]);
  pkt.dstIp = QString("%1.%2.%3.%4").arg(data[16]).arg(data[17]).arg(data[18]).arg(data[19]);
  
  //check if it's TCP
  if (pkt.ipProtocol != 6) {
    pkt.protocol = "IP";
    return pkt;
  }
  pkt.protocol = "TCP";

  const unsigned char *tcp = data + ihl;
  if (len < ihl + 20) {
    return pkt;
  }
  pkt.hasTcp = true;
  pkt.srcPort = (tcp[0] << 8) | tcp[1];
  pkt.dstPort = (tcp[2] << 8) | tcp[3];
  pkt.tcpSeq = (tcp[4] << 24) | (tcp[5] << 16) | (tcp[6] << 8) | tcp[7];
  pkt.tcpAck = (tcp[8] << 24) | (tcp[9] << 16) | (tcp[10] << 8) | tcp[11];
  pkt.tcpFlags = tcp[13];
  pkt.tcpWindow = (tcp[14] << 8) | tcp[15];
  pkt.tcpChecksum = (tcp[16] << 8) | tcp[17];
  pkt.tcpUrgent = (tcp[18] << 8) | tcp[19];

  int tcpHdrLen = ((tcp[12] >> 4) & 0x0F) * 4; // in TCP data offset is in high nibble and is expressed in 32-bit words hence *4
  pkt.tcpHeaderLen = tcpHdrLen;
  int payloadOffset = ihl + tcpHdrLen;
  int payloadLen = len - payloadOffset;
  if (payloadLen > 0 && (pkt.dstPort == 80 || pkt.srcPort == 80)) {
    pkt.payloadAscii = asciiPayload(data + payloadOffset, payloadLen);
  }
  return pkt;
}

QString PacketParser::macToString(const unsigned char *mac) const {
  return QString("%1:%2:%3:%4:%5:%6")
      .arg(mac[0], 2, 16, QLatin1Char('0'))
      .arg(mac[1], 2, 16, QLatin1Char('0'))
      .arg(mac[2], 2, 16, QLatin1Char('0'))
      .arg(mac[3], 2, 16, QLatin1Char('0'))
      .arg(mac[4], 2, 16, QLatin1Char('0'))
      .arg(mac[5], 2, 16, QLatin1Char('0'));
}

QByteArray PacketParser::asciiPayload(const unsigned char *data, int len) const {
  QByteArray out;
  int maxLen = qMin(len, 512);
  out.reserve(maxLen);
  for (int i = 0; i < maxLen; ++i) {
    unsigned char c = data[i];
    if (c >= 32 && c <= 126) {
      out.append(static_cast<char>(c));
    } else {
      out.append('.');
    }
  }
  return out;
}
