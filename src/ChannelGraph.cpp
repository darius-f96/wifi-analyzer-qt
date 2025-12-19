#include "ChannelGraph.h"

#include <QPainter>
#include <QPaintEvent>
#include <QtGlobal>

namespace {
int dbmToPercent(int dbm, int minDbm = -90, int maxDbm = -30) {
  if (dbm <= minDbm) return 0;
  if (dbm >= maxDbm) return 100;
  // linear interpolation
  const int range = maxDbm - minDbm;      // 60
  const int val = dbm - minDbm;           // 0..60
  return (val * 100) / range;             // 0..100
}
}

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
  p.setRenderHint(QPainter::Antialiasing, true);
  p.fillRect(rect(), QColor(245, 245, 245));

  const int left = 40;
  const int right = 10;
  const int top = 20;
  const int bottom = 40;

  QRect plot = rect().adjusted(left, top, -right, -bottom);
  p.setPen(QColor(80, 80, 80));
  p.drawRect(plot);

  const int channels = 13;
  const int barW = qMax(1, plot.width() / channels);

  QVector<int> maxSignal(channels + 1, -100);
  QVector<int> sumSignal(channels + 1, 0);
  QVector<int> count(channels + 1, 0);
  for (const auto &n : networks_) {
    if (n.channel >= 1 && n.channel <= 13) {
      maxSignal[n.channel] = qMax(maxSignal[n.channel], n.signalDbm);
      sumSignal[n.channel] += n.signalDbm; 
      count[n.channel] += 1;
    }
  }

  p.setPen(QColor(60, 60, 60));
  p.drawText(QRect(0, 0, width(), top), Qt::AlignCenter,
             "Channel Occupancy (max RSSI / networks)");

  // Y-axis grid for signal strength (-90 .. -30 dBm)
  const int minDbm = -90;
  const int maxDbm = -30;
  for (int dbm = minDbm; dbm <= maxDbm; dbm += 10) {
    int norm = dbmToPercent(dbm, minDbm, maxDbm);
    int y = plot.bottom() - (plot.height() * norm) / 100;

    p.setPen(QColor(220, 220, 220));
    p.drawLine(plot.left(), y, plot.right(), y);

    p.setPen(QColor(90, 90, 90));
    p.drawText(5, y + 4, QString::number(dbm));
  }

  for (int ch = 1; ch <= channels; ++ch) {
    int x = plot.left() + (ch - 1) * barW;
    int strength = maxSignal[ch];

    // If we have no networks on this channel, draw an empty bar outline and continue
    if (count[ch] == 0) {
      p.setPen(QColor(200, 200, 200));
      p.drawRect(QRect(x + 4, plot.top() + 2, qMax(1, barW - 8), plot.height() - 4));
      p.setPen(QColor(60, 60, 60));
      p.drawText(x + 2, plot.bottom() + 15, QString::number(ch));
      continue;
    }

    int norm = dbmToPercent(strength, minDbm, maxDbm);
    int h = (plot.height() * norm) / 100;

    QColor color(200, 80, 80);
    if (strength >= -60) {
      color = QColor(80, 200, 120);
    } else if (strength >= -75) {
      color = QColor(240, 190, 80);
    }

    QRect bar(x + 4, plot.bottom() - h, qMax(1, barW - 8), h);
    p.fillRect(bar, color);

    int avg = (count[ch] > 0) ? (sumSignal[ch] / count[ch]) : -100;
    int avgNorm = dbmToPercent(avg, minDbm, maxDbm);
    int avgY = plot.bottom() - (plot.height() * avgNorm) / 100;

    // Draw avg line across the bar
    p.setPen(QPen(QColor(30, 30, 30), 2));
    p.drawLine(bar.left(), avgY, bar.right(), avgY);


    p.setPen(QColor(60, 60, 60));
    p.drawText(x + 2, plot.bottom() + 15, QString::number(ch));
    p.drawText(x + 2, plot.bottom() + 30, QString("n=%1").arg(count[ch]));
    
    if (barW >= 60) {
      p.setPen(QColor(60, 60, 60));
      p.drawText(x + 2, plot.top() + 12,
                QString("%1(avg %2)").arg(strength).arg(avg));
    } else if (barW >= 40) {
      p.setPen(QColor(60, 60, 60));
      p.drawText(x + 2, plot.top() + 12,
                QString("%1/%2").arg(strength).arg(avg));
    }

  }
}
