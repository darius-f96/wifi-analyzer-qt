#include "OuiLookup.h"

#include <QFile>
#include <QRegularExpression>

QHash<QString, QString> OuiLookup::ouiMap_;

void OuiLookup::ensureLoaded() {
  if (!ouiMap_.isEmpty()) {
    return;
  }

  const QStringList paths = {
      "/usr/share/ieee-data/oui.txt",
      "/usr/share/misc/oui.txt",
      "/usr/share/wireshark/manuf",
  };

  QRegularExpression reIeee("^([0-9A-F]{2}-[0-9A-F]{2}-[0-9A-F]{2})\\s+\\(hex\\)\\s+(.+)$");
  QRegularExpression reTab("^([0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2})\\s+(.+)$");
  QRegularExpression reWireshark("^([0-9A-F]{2}:[0-9A-F]{2}:[0-9A-F]{2})\\s+(.+)$");

  for (const auto &path : paths) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
      continue;
    }
    while (!f.atEnd()) {
      const QString line = QString::fromLatin1(f.readLine()).trimmed();
      if (line.isEmpty() || line.startsWith('#')) {
        continue;
      }

      QRegularExpressionMatch m = reIeee.match(line);
      if (m.hasMatch()) {
        QString key = m.captured(1).replace('-', ':').toUpper();
        QString vendor = m.captured(2).trimmed();
        if (!key.isEmpty() && !vendor.isEmpty()) {
          ouiMap_.insert(key, vendor);
        }
        continue;
      }

      m = reTab.match(line);
      if (m.hasMatch()) {
        QString key = m.captured(1).toUpper();
        QString vendor = m.captured(2).trimmed();
        if (!key.isEmpty() && !vendor.isEmpty()) {
          ouiMap_.insert(key, vendor);
        }
        continue;
      }

      m = reWireshark.match(line);
      if (m.hasMatch()) {
        QString key = m.captured(1).toUpper();
        QString vendor = m.captured(2).trimmed();
        if (!key.isEmpty() && !vendor.isEmpty()) {
          ouiMap_.insert(key, vendor);
        }
        continue;
      }
    }
  }
}

QString OuiLookup::lookupVendor(const QString &bssid) {
  ensureLoaded();
  const QString oui = bssid.left(8).toUpper();
  const QString vendor = ouiMap_.value(oui);
  return vendor.isEmpty() ? "Unknown" : vendor;
}
