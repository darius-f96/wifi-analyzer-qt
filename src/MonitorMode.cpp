#include "MonitorMode.h"

#include <QProcess>

MonitorMode::MonitorMode(QObject *parent) : QObject(parent) {}

QStringList MonitorMode::listInterfaces() const {
  QProcess proc;
  proc.start("iw", {"dev"});
  proc.waitForFinished(5000);
  const QString output = QString::fromLocal8Bit(proc.readAllStandardOutput());
  QStringList ifaces;
  for (const auto &line : output.split('\n')) {
    if (line.trimmed().startsWith("Interface")) {
      ifaces << line.section("Interface", 1).trimmed();
    }
  }
  return ifaces;
}

bool MonitorMode::setMonitorMode(const QString &iface) const {
  return runCommand("ip", {"link", "set", iface, "down"}) &&
         runCommand("iw", {"dev", iface, "set", "type", "monitor"}) &&
         runCommand("ip", {"link", "set", iface, "up"});
}

bool MonitorMode::setManagedMode(const QString &iface) const {
  return runCommand("ip", {"link", "set", iface, "down"}) &&
         runCommand("iw", {"dev", iface, "set", "type", "managed"}) &&
         runCommand("ip", {"link", "set", iface, "up"});
}

bool MonitorMode::runCommand(const QString &program, const QStringList &args) const {
  QProcess proc;
  proc.start(program, args);
  proc.waitForFinished(5000);
  return proc.exitStatus() == QProcess::NormalExit && proc.exitCode() == 0;
}
