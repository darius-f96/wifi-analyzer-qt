#pragma once

#include <QString>
#include <QHash>

class OuiLookup {
public:
  static QString lookupVendor(const QString &bssid);

private:
  static void ensureLoaded();
  static QHash<QString, QString> ouiMap_;
};
