#pragma once

#include <QObject>
#include <QStringList>

class MonitorMode : public QObject {
  Q_OBJECT

public:
  explicit MonitorMode(QObject *parent = nullptr);
  QStringList listInterfaces() const;
  bool setMonitorMode(const QString &iface) const;
  bool setManagedMode(const QString &iface) const;

private:
  bool runCommand(const QString &program, const QStringList &args) const;
};
