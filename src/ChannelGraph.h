#pragma once

#include <QWidget>
#include "models.h"

class ChannelGraph : public QWidget {
  Q_OBJECT

public:
  explicit ChannelGraph(QWidget *parent = nullptr);
  void setNetworks(const QList<WifiNetwork> &nets);

protected:
  void paintEvent(QPaintEvent *event) override;

private:
  QList<WifiNetwork> networks_;
};
