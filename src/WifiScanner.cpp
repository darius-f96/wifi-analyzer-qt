#include "WifiScanner.h"

#include <QProcess>
#include <QRegularExpression>
#include "OuiLookup.h"

WifiScanner::WifiScanner(QObject *parent) : QObject(parent) {}

void WifiScanner::scan(const QString &iface) {
  QProcess proc;
  proc.start("iw", {"dev", iface, "scan"});
  proc.waitForFinished(10000);
  const QString output = QString::fromLocal8Bit(proc.readAllStandardOutput());
  emit networksUpdated(parseIwScan(output));
}

QList<WifiNetwork> WifiScanner::parseIwScan(const QString &output) const {
  QList<WifiNetwork> nets;
  WifiNetwork current;

  const auto lines = output.split('\n');
  for (const auto &line : lines) {
    if (line.startsWith("BSS ")) {
      if (!current.bssid.isEmpty()) {
        current.vendor = OuiLookup::lookupVendor(current.bssid);
        nets.append(current);
      }
      current = WifiNetwork();
      QRegularExpression re("^BSS ([0-9a-fA-F:]{17})");
      auto m = re.match(line);
      if (m.hasMatch()) {
        current.bssid = m.captured(1);
      }
    } else if (line.trimmed().startsWith("SSID:")) {
      current.ssid = line.section("SSID:", 1).trimmed();
    } else if (line.contains("signal:")) {
      QRegularExpression re("signal: (-?\\d+)");
      auto m = re.match(line);
      if (m.hasMatch()) {
        current.signalDbm = m.captured(1).toInt();
      }
    } else if (line.contains("freq:")) {
      QRegularExpression re("freq: (\\d+)");
      auto m = re.match(line);
      if (m.hasMatch()) {
        current.frequencyMhz = m.captured(1).toInt();
      }
    } else if (line.contains("DS Parameter set: channel")) {
      QRegularExpression re("channel (\\d+)");
      auto m = re.match(line);
      if (m.hasMatch()) {
        current.channel = m.captured(1).toInt();
      }
    } else if (line.contains("primary channel:")) {
      QRegularExpression re("primary channel: (\\d+)");
      auto m = re.match(line);
      if (m.hasMatch()) {
        current.channel = m.captured(1).toInt();
      }
    } else if (line.contains("RSN:") || line.contains("WPA:")) {
      current.security = "WPA/WPA2";
    } else if (line.contains("capability:") && line.contains("Privacy")) {
      if (current.security.isEmpty()) {
        current.security = "WEP/Privacy";
      }
    }
  }

  if (!current.bssid.isEmpty()) {
    if (current.security.isEmpty()) {
      current.security = "Open";
    }
    current.vendor = OuiLookup::lookupVendor(current.bssid);
    nets.append(current);
  }

  for (auto &n : nets) {
    if (n.security.isEmpty()) {
      n.security = "Open";
    }
  }
  return nets;
}
