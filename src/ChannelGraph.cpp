#include "ChannelGraph.h"

#include <QPainter>
#include <QPaintEvent>
#include <QtGlobal>

ChannelGraph::ChannelGraph(QWidget *parent) : QWidget(parent) {
  setMinimumHeight(200);
}

void ChannelGraph::setNetworks(const QList<WifiNetwork> &nets) {
  networks_ = nets;
  update();
}

void ChannelGraph::paintEvent(QPaintEvent *event) {
  Q_UNUSED(event);
  QPainter p(this);
  p.fillRect(rect(), QColor(245, 245, 245));

  const int left = 40;
  const int right = 10;
  const int top = 20;
  const int bottom = 40;

  QRect plot = rect().adjusted(left, top, -right, -bottom);
  p.setPen(QColor(80, 80, 80));
  p.drawRect(plot);

  const int channels = 13;
  const int barW = plot.width() / channels;

  QVector<int> maxSignal(channels + 1, -100);
  QVector<int> count(channels + 1, 0);
  for (const auto &n : networks_) {
    if (n.channel >= 1 && n.channel <= 13) {
      maxSignal[n.channel] = qMax(maxSignal[n.channel], n.signalDbm);
      count[n.channel] += 1;
    }
  }

  p.setPen(QColor(60, 60, 60));
  p.drawText(QRect(0, 0, width(), top), Qt::AlignCenter, "Channel Occupancy (max RSSI / networks)");

  // Y-axis grid for signal strength
  for (int dbm = -90; dbm <= -30; dbm += 10) {
    int norm = qBound(0, 100 + dbm, 100);
    int y = plot.bottom() - (plot.height() * norm) / 100;
    p.setPen(QColor(220, 220, 220));
    p.drawLine(plot.left(), y, plot.right(), y);
    p.setPen(QColor(90, 90, 90));
    p.drawText(5, y + 4, QString::number(dbm));
  }

  for (int ch = 1; ch <= channels; ++ch) {
    int x = plot.left() + (ch - 1) * barW;
    int strength = maxSignal[ch];
    int norm = qBound(0, 100 + strength, 100);
    int h = (plot.height() * norm) / 100;

    QColor color = QColor(200, 80, 80);
    if (strength >= -60) {
      color = QColor(80, 200, 120);
    } else if (strength >= -75) {
      color = QColor(240, 190, 80);
    }

    QRect bar(x + 4, plot.bottom() - h, barW - 8, h);
    p.fillRect(bar, color);
    p.setPen(QColor(60, 60, 60));
    p.drawText(x + 2, plot.bottom() + 15, QString::number(ch));
    if (count[ch] > 0) {
      p.drawText(x + 2, plot.bottom() + 30, QString("n=%1").arg(count[ch]));
    }
    if (strength > -100) {
      p.drawText(x + 2, plot.top() + 12, QString("%1 dBm").arg(strength));
    }
  }
}
