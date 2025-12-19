#pragma once

#include <QObject>
#include <QList>
#include "models.h"

class WifiScanner : public QObject {
  Q_OBJECT

public:
  explicit WifiScanner(QObject *parent = nullptr);
  void scan(const QString &iface);

signals:
  void networksUpdated(const QList<WifiNetwork> &nets);

private:
  QList<WifiNetwork> parseIwScan(const QString &output) const;
};
