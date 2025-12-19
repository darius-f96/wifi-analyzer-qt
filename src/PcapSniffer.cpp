#include "PcapSniffer.h"

#include <pcap/pcap.h>
#include <QDateTime>

PcapSniffer::PcapSniffer(QObject *parent) : QObject(parent) {}

PcapSniffer::~PcapSniffer() {
  stop();
}

bool PcapSniffer::start(const QString &iface, const QString &bpfFilter) {
  if (running_) {
    return false;
  }

  char errbuf[PCAP_ERRBUF_SIZE];
  handle_ = pcap_open_live(iface.toLocal8Bit().constData(), 65535, 1, 1000, errbuf);
  if (!handle_) {
    return false;
  }
  linktype_ = pcap_datalink(handle_);
  iface_ = iface;

  if (!bpfFilter.trimmed().isEmpty()) {
    bpf_program prog;
    if (pcap_compile(handle_, &prog, bpfFilter.toLocal8Bit().constData(), 1, PCAP_NETMASK_UNKNOWN) != 0) {
      pcap_close(handle_);
      handle_ = nullptr;
      return false;
    }
    if (pcap_setfilter(handle_, &prog) != 0) {
      pcap_freecode(&prog);
      pcap_close(handle_);
      handle_ = nullptr;
      return false;
    }
    pcap_freecode(&prog);
  }

  running_ = true;
  thread_ = std::thread(&PcapSniffer::captureLoop, this);
  return true;
}

void PcapSniffer::stop() {
  if (!running_) {
    return;
  }
  running_ = false;
  if (thread_.joinable()) {
    thread_.join();
  }
  if (handle_) {
    pcap_close(handle_);
    handle_ = nullptr;
  }
}

void PcapSniffer::captureLoop() {
  while (running_) {
    struct pcap_pkthdr *hdr = nullptr;
    const unsigned char *data = nullptr;
    int res = pcap_next_ex(handle_, &hdr, &data);
    if (res == 1 && hdr && data) {
      ParsedPacket pkt = parser_.parsePacket(hdr, data, linktype_);
      if (!pkt.timestamp.isEmpty()) {
        emit packetParsed(pkt);
      }
      WifiNetwork net;
      if (parser_.parseNetwork(hdr, data, linktype_, &net)) {
        emit networkDetected(net);
      }
    } else if (res == -1) {
      running_ = false;
    }
  }
}
