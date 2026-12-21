// Yamabiko Rust — traffic: today's ledger, session counters, speed and the
// hourly / daily shape of the day. The ledger is kept by AppState from the
// core's byte counters; this page is only the view.

import 'dart:math' as math;

import 'package:flutter/material.dart';

import 'app_state.dart';
import 'theme.dart';
import 'widgets.dart';

class TrafficPage extends StatelessWidget {
  const TrafficPage({super.key});

  @override
  Widget build(BuildContext context) {
    return LiveBuilder(
      listenable: AppState.instance,
      builder: (context, _) {
        final s = AppState.instance;
        return SafeArea(
          bottom: false,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const PageHeader(title: '流量'),
              Expanded(
                child: ListView(
                  padding: const EdgeInsets.only(top: 4, bottom: 104),
                  children: [
                    _TodayHero(s: s),
                    _WeekBars(s: s),
                    _SpeedCard(s: s),
                    _HoursCard(s: s),
                    _BreakdownCard(s: s),
                    _LedgerCard(s: s),
                    _LiveFlowsCard(s: s),
                    _HostLedgerCard(s: s),
                  ],
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}

// ---- top: today's total and the direct/tunnel ring ----------------------

class _TodayHero extends StatelessWidget {
  final AppState s;
  const _TodayHero({required this.s});

  @override
  Widget build(BuildContext context) {
    final v = s.todayTraffic;
    final total = v[0] + v[1];
    final direct = v[2] + v[3];
    final tunnel = total > direct ? total - direct : 0;
    final share = total <= 0 ? 0.0 : direct / total;
    final st = s.stats;
    final live = s.isConnected && st != null;
    final accent = YamabikoColors.green;

    return AppCard(
      padding: const EdgeInsets.fromLTRB(20, 16, 18, 18),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SectionHeader('今日流量', trailing: live ? '实时' : '未运行'),
          const SizedBox(height: 14),
          Row(
            crossAxisAlignment: CrossAxisAlignment.center,
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      formatBytes(total),
                      style: const TextStyle(
                        fontSize: 36,
                        fontWeight: FontWeight.w800,
                        letterSpacing: -0.7,
                      ),
                    ),
                    const SizedBox(height: 2),
                    Text(
                      '↓ ${formatBytes(v[1])} · ↑ ${formatBytes(v[0])}',
                      style: TextStyle(
                        fontSize: 12,
                        color: YamabikoColors.muted(context),
                      ),
                    ),
                    const SizedBox(height: 12),
                    Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: [
                        FeatureTag('直连 ${formatBytes(direct)}'),
                        FeatureTag('隧道 ${formatBytes(tunnel)}', green: true),
                      ],
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 14),
              _Ring(
                share: share,
                empty: total <= 0,
                accent: accent,
                direct: YamabikoColors.orange,
                track: YamabikoColors.muted(context).withValues(alpha: 0.18),
              ),
            ],
          ),
          if (live) ...[
            const SizedBox(height: 14),
            Divider(
              height: 1,
              color: YamabikoColors.muted(context).withValues(alpha: 0.15),
            ),
            const SizedBox(height: 11),
            Row(
              children: [
                Text(
                  '本次会话',
                  style: TextStyle(
                    fontSize: 12,
                    color: YamabikoColors.muted(context),
                  ),
                ),
                const Spacer(),
                Text(
                  '↓ ${formatBytes(st.rxBytes)} · ↑ ${formatBytes(st.txBytes)}',
                  style: const TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }
}

class _Ring extends StatelessWidget {
  final double share;
  final bool empty;
  final Color accent;
  final Color direct;
  final Color track;
  const _Ring({
    required this.share,
    required this.empty,
    required this.accent,
    required this.direct,
    required this.track,
  });

  @override
  Widget build(BuildContext context) {
    final pct = ((1 - share) * 100).round().clamp(0, 100);
    return SizedBox(
      width: 108,
      height: 108,
      child: Stack(
        alignment: Alignment.center,
        children: [
          Positioned.fill(
            child: CustomPaint(
              painter: _RingPainter(
                share: share.clamp(0.0, 1.0),
                empty: empty,
                accent: accent,
                direct: direct,
                track: track,
              ),
            ),
          ),
          Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                empty ? '—' : '$pct%',
                style: const TextStyle(
                  fontSize: 21,
                  fontWeight: FontWeight.w800,
                  letterSpacing: -0.4,
                ),
              ),
              Text(
                empty ? '累计' : '隧道',
                style: TextStyle(
                  fontSize: 10,
                  color: YamabikoColors.muted(context),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

class _RingPainter extends CustomPainter {
  final double share;
  final bool empty;
  final Color accent;
  final Color direct;
  final Color track;
  const _RingPainter({
    required this.share,
    required this.empty,
    required this.accent,
    required this.direct,
    required this.track,
  });

  @override
  void paint(Canvas canvas, Size size) {
    final c = Offset(size.width / 2, size.height / 2);
    final radius = size.shortestSide / 2 - 7;
    final rect = Rect.fromCircle(center: c, radius: radius);
    final base = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 9
      ..color = track;
    canvas.drawCircle(c, radius, base);
    if (size.isEmpty || empty) return;

    final p = Paint()
      ..style = PaintingStyle.stroke
      ..strokeWidth = 9
      ..strokeCap = StrokeCap.round;
    if (share > 0.001) {
      canvas.drawArc(
        rect,
        -math.pi / 2,
        2 * math.pi * share.clamp(0.0, 1.0),
        false,
        p..color = direct,
      );
    }
    if (share < 0.999) {
      canvas.drawArc(
        rect,
        -math.pi / 2 + 2 * math.pi * share,
        2 * math.pi * (1 - share.clamp(0.0, 1.0)),
        false,
        p..color = accent,
      );
    }
  }

  @override
  bool shouldRepaint(_RingPainter old) =>
      old.share != share ||
      old.empty != empty ||
      old.accent != accent ||
      old.direct != direct ||
      old.track != track;
}

// ---- seven-day bars ------------------------------------------------------

class _WeekBars extends StatelessWidget {
  final AppState s;
  const _WeekBars({required this.s});

  @override
  Widget build(BuildContext context) {
    final now = DateTime.now();
    final today = DateTime(now.year, now.month, now.day);
    final days = [
      for (var i = 6; i >= 0; i--) today.subtract(Duration(days: i)),
    ];
    final vals = <int>[];
    for (final d in days) {
      final v = s.trafficDays[AppState.dayKey(d)] ?? const [0, 0, 0, 0];
      vals.add(v[0] + v[1]);
    }
    var peak = 0;
    for (final v in vals) {
      if (v > peak) peak = v;
    }
    const week = ['一', '二', '三', '四', '五', '六', '日'];
    final accent = YamabikoColors.green;
    final muted = YamabikoColors.muted(context);

    return AppCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SectionHeader('近 7 天', trailing: '按天累计'),
          const SizedBox(height: 13),
          SizedBox(
            height: 132,
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.end,
              children: [
                for (var i = 0; i < 7; i++)
                  Expanded(
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          vals[i] == 0 ? '' : formatBytes(vals[i]),
                          maxLines: 1,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(fontSize: 9, color: muted),
                        ),
                        const SizedBox(height: 5),
                        Container(
                          height: peak == 0 ? 3 : 6 + (72 * vals[i] / peak),
                          width: 19,
                          decoration: BoxDecoration(
                            gradient: LinearGradient(
                              begin: Alignment.topCenter,
                              end: Alignment.bottomCenter,
                              colors: [
                                i == 6
                                    ? accent
                                    : accent.withValues(alpha: 0.72),
                                accent.withValues(alpha: 0.28),
                              ],
                            ),
                            borderRadius: const BorderRadius.vertical(
                              top: Radius.circular(6),
                              bottom: Radius.circular(3),
                            ),
                          ),
                        ),
                        const SizedBox(height: 7),
                        Text(
                          i == 6 ? '今日' : week[days[i].weekday - 1],
                          style: TextStyle(
                            fontSize: 10,
                            fontWeight: i == 6
                                ? FontWeight.w700
                                : FontWeight.w500,
                            color: i == 6 ? accent : muted,
                          ),
                        ),
                      ],
                    ),
                  ),
              ],
            ),
          ),
        ],
      ),
    );
  }
}

// ---- speed and 60-second sparkline --------------------------------------

class _SpeedCard extends StatelessWidget {
  final AppState s;
  const _SpeedCard({required this.s});

  @override
  Widget build(BuildContext context) {
    final live = s.isConnected;
    final accent = YamabikoColors.green;
    const upColor = YamabikoColors.orange;
    return AppCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const SectionHeader('实时速度', trailing: '每 0.5 秒'),
          const SizedBox(height: 12),
          Row(
            children: [
              Expanded(
                child: _SpeedTile(
                  label: '↓ 下行',
                  value: live ? _fmtSpeed(s.downKbps) : '—',
                  color: accent,
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: _SpeedTile(
                  label: '↑ 上行',
                  value: live ? _fmtSpeed(s.upKbps) : '—',
                  color: upColor,
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          SizedBox(
            height: 72,
            width: double.infinity,
            child: RepaintBoundary(
              child: CustomPaint(
                painter: _SparkPainter(
                  down: s.downHistory,
                  up: s.upHistory,
                  downColor: accent,
                  upColor: upColor,
                  grid: YamabikoColors.muted(context).withValues(alpha: 0.25),
                ),
              ),
            ),
          ),
          const SizedBox(height: 6),
          Text(
            '最近 60 秒',
            style: TextStyle(
              fontSize: 11,
              color: YamabikoColors.muted(context),
            ),
          ),
        ],
      ),
    );
  }
}

class _SpeedTile extends StatelessWidget {
  final String label;
  final String value;
  final Color color;
  const _SpeedTile({
    required this.label,
    required this.value,
    required this.color,
  });

  @override
  Widget build(BuildContext context) {
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(
          label,
          style: TextStyle(fontSize: 12, color: YamabikoColors.muted(context)),
        ),
        const SizedBox(height: 3),
        Text(
          value,
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(
            fontSize: 22,
            fontWeight: FontWeight.w800,
            letterSpacing: -0.3,
            color: color,
          ),
        ),
      ],
    );
  }
}

class _SparkPainter extends CustomPainter {
  final List<double> down;
  final List<double> up;
  final Color downColor;
  final Color upColor;
  final Color grid;
  const _SparkPainter({
    required this.down,
    required this.up,
    required this.downColor,
    required this.upColor,
    required this.grid,
  });

  @override
  void paint(Canvas canvas, Size size) {
    final base = Paint()
      ..color = grid
      ..strokeWidth = 1;
    canvas.drawLine(
      Offset(0, size.height - 0.5),
      Offset(size.width, size.height - 0.5),
      base,
    );

    double peak = 1;
    for (final v in down) {
      if (v > peak) peak = v;
    }
    for (final v in up) {
      if (v > peak) peak = v;
    }

    const window = 120;
    final step = size.width / (window - 1);

    Path pathFor(List<double> data) {
      final path = Path();
      final n = data.length;
      for (var i = 0; i < n; i++) {
        final x = size.width - (n - 1 - i) * step;
        final y = size.height - 2 - (data[i] / peak) * (size.height - 8);
        if (i == 0) {
          path.moveTo(x, y);
        } else {
          path.lineTo(x, y);
        }
      }
      return path;
    }

    void area(List<double> data, Color color) {
      if (data.length < 2) return;
      final path = pathFor(data);
      final n = data.length;
      final left = size.width - (n - 1) * step;
      path.lineTo(size.width, size.height);
      path.lineTo(left, size.height);
      path.close();
      final fill = Paint()
        ..shader = LinearGradient(
          begin: Alignment.topCenter,
          end: Alignment.bottomCenter,
          colors: [color.withValues(alpha: 0.20), color.withValues(alpha: 0.0)],
        ).createShader(Rect.fromLTWH(0, 0, size.width, size.height));
      canvas.drawPath(path, fill);
    }

    void line(List<double> data, Color color) {
      if (data.length < 2) return;
      final paint = Paint()
        ..color = color
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.8
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round;
      canvas.drawPath(pathFor(data), paint);
    }

    area(up, upColor);
    area(down, downColor);
    line(up, upColor);
    line(down, downColor);
  }

  @override
  bool shouldRepaint(_SparkPainter old) => true;
}

// ---- 24-hour distribution ----------------------------------------------

class _HoursCard extends StatelessWidget {
  final AppState s;
  const _HoursCard({required this.s});

  @override
  Widget build(BuildContext context) {
    final h = s.todayHours;
    final totals = <int>[];
    for (var i = 0; i < 24; i++) {
      totals.add(h[i * 2] + h[i * 2 + 1]);
    }
    var peak = 0;
    var peakHour = 0;
    for (var i = 0; i < 24; i++) {
      if (totals[i] > peak) {
        peak = totals[i];
        peakHour = i;
      }
    }
    final accent = YamabikoColors.green;
    final muted = YamabikoColors.muted(context);
    return AppCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SectionHeader(
            '时段分布',
            trailing: peak == 0
                ? '按小时'
                : '高峰 ${peakHour.toString().padLeft(2, '0')}:00',
          ),
          const SizedBox(height: 12),
          SizedBox(
            height: 86,
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.end,
              children: [
                for (var i = 0; i < 24; i++)
                  Expanded(
                    child: Padding(
                      padding: const EdgeInsets.symmetric(horizontal: 0.8),
                      child: Align(
                        alignment: Alignment.bottomCenter,
                        child: Container(
                          height: peak == 0 ? 3 : 5 + (72 * totals[i] / peak),
                          decoration: BoxDecoration(
                            color: i == peakHour && peak > 0
                                ? accent
                                : accent.withValues(alpha: 0.38),
                            borderRadius: const BorderRadius.vertical(
                              top: Radius.circular(4),
                              bottom: Radius.circular(2),
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
              ],
            ),
          ),
          const SizedBox(height: 7),
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              for (final l in ['00', '06', '12', '18', '23'])
                Text(l, style: TextStyle(fontSize: 10, color: muted)),
            ],
          ),
          if (peak == 0) ...[
            const SizedBox(height: 8),
            Text('连接后按小时累计今天的流量', style: TextStyle(fontSize: 11, color: muted)),
          ] else ...[
            const SizedBox(height: 8),
            Text(
              '高峰 ${formatBytes(peak)} · 按设备本地时间',
              style: TextStyle(fontSize: 11, color: muted),
            ),
          ],
        ],
      ),
    );
  }
}

// ---- session breakdown ---------------------------------------------------

class _BreakdownCard extends StatelessWidget {
  final AppState s;
  const _BreakdownCard({required this.s});

  @override
  Widget build(BuildContext context) {
    final st = s.stats;
    final live = s.isConnected && st != null;
    return AppCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const SectionHeader('去向', trailing: '流层 / 裸 IP'),
          const SizedBox(height: 6),
          _row(
            context,
            '流层 STREAM · 收 / 发',
            live
                ? '${formatBytes(st.sfrxBytes)} / ${formatBytes(st.sfxBytes)}'
                : '—',
            live ? '${st.sfrx} / ${st.sfx} 帧' : '',
          ),
          _row(
            context,
            '裸 IP DATA · 收 / 发',
            live
                ? '${formatBytes(st.rawRxBytes)} / ${formatBytes(st.rawTxBytes)}'
                : '—',
            live ? '${st.recv} / ${st.sent} 帧' : '',
          ),
          _row(
            context,
            'TUN 入 / 出',
            live ? '${st.tunIn} / ${st.tunOut} 包' : '—',
            '',
          ),
          _row(
            context,
            'TCP 流 / 入包',
            live ? '${st.flows} / ${st.tcpIn}' : '—',
            '流 / 包',
          ),
          _row(context, 'IPv6 跳过', live ? '${st.v6}' : '—', '', last: true),
        ],
      ),
    );
  }

  Widget _row(
    BuildContext context,
    String label,
    String value,
    String sub, {
    bool last = false,
  }) {
    return Padding(
      padding: EdgeInsets.only(top: 10, bottom: last ? 0 : 2),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.end,
        children: [
          Expanded(
            child: Text(
              label,
              style: TextStyle(
                fontSize: 13,
                color: YamabikoColors.muted(context),
              ),
            ),
          ),
          Column(
            crossAxisAlignment: CrossAxisAlignment.end,
            children: [
              Text(
                value,
                style: const TextStyle(
                  fontSize: 14,
                  fontWeight: FontWeight.w600,
                ),
              ),
              if (sub.isNotEmpty)
                Text(
                  sub,
                  style: TextStyle(
                    fontSize: 11,
                    color: YamabikoColors.muted(context),
                  ),
                ),
            ],
          ),
        ],
      ),
    );
  }
}

String _fmtSpeed(double kbps) {
  if (kbps < 1024) return '${kbps.round()} KB/s';
  return '${(kbps / 1024).toStringAsFixed(2)} MB/s';
}

// ---- ledger --------------------------------------------------------------

class _LedgerCard extends StatelessWidget {
  final AppState s;
  const _LedgerCard({required this.s});

  @override
  Widget build(BuildContext context) {
    final rows = [
      ('今日', s.trafficWindow(1)),
      ('近 7 天', s.trafficWindow(7)),
      ('近 30 天', s.trafficWindow(30)),
    ];
    return AppCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const SectionHeader('流量账本', trailing: '按天累计'),
          const SizedBox(height: 10),
          for (final r in rows)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 7),
              child: Row(
                children: [
                  SizedBox(
                    width: 76,
                    child: Text(
                      r.$1,
                      style: const TextStyle(
                        fontSize: 13,
                        fontWeight: FontWeight.w600,
                      ),
                    ),
                  ),
                  Expanded(
                    child: Text(
                      '↓ ${formatBytes(r.$2[1])} · ↑ ${formatBytes(r.$2[0])}',
                      style: const TextStyle(fontSize: 13),
                    ),
                  ),
                  Text(
                    (r.$2[2] + r.$2[3]) > 0
                        ? '直连 ${formatBytes(r.$2[2] + r.$2[3])}'
                        : '',
                    style: TextStyle(
                      fontSize: 11,
                      color: YamabikoColors.muted(context),
                    ),
                  ),
                ],
              ),
            ),
          const SizedBox(height: 6),
          Text(
            '按设备本地日期累计 TUN 上下行；直连包含家乡国家网段 / 直连规则的本机直拨字节。',
            style: TextStyle(
              fontSize: 11,
              height: 1.5,
              color: YamabikoColors.muted(context),
            ),
          ),
        ],
      ),
    );
  }
}

class _LiveFlowsCard extends StatelessWidget {
  final AppState s;
  const _LiveFlowsCard({required this.s});

  String _route(String r) {
    switch (r) {
      case 'direct':
        return '直连';
      case 'tunnel':
        return '隧道';
      case 'block':
        return '拦截';
      case 'pending':
        return '判定中';
      default:
        return r;
    }
  }

  @override
  Widget build(BuildContext context) {
    final rows = s.liveFlows.take(8).toList();
    final muted = YamabikoColors.muted(context);
    return AppCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const SectionHeader('实时连接', trailing: '核心活跃 TCP 流'),
          const SizedBox(height: 10),
          if (rows.isEmpty)
            Text(
              '暂无活跃 TCP 流（QUIC / 瞬断连接可能不在此列出）',
              style: TextStyle(fontSize: 12, color: muted),
            )
          else
            for (final r in rows) ...[
              Padding(
                padding: const EdgeInsets.only(bottom: 8),
                child: Row(
                  children: [
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            '${(r['host'] as String?)?.isNotEmpty == true ? r['host'] : r['target'] ?? ''}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: const TextStyle(fontSize: 13),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            '${_route((r['route'] as String?) ?? '')} · ${r['target'] ?? ''}',
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(fontSize: 11, color: muted),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(width: 10),
                    Text(
                      '↓${formatBytes((r['rx'] as num?)?.toInt() ?? 0)}  ↑${formatBytes((r['tx'] as num?)?.toInt() ?? 0)}',
                      style: TextStyle(fontSize: 11, color: muted),
                    ),
                  ],
                ),
              ),
            ],
        ],
      ),
    );
  }
}

class _HostLedgerCard extends StatelessWidget {
  final AppState s;
  const _HostLedgerCard({required this.s});

  @override
  Widget build(BuildContext context) {
    final rows = s.topHosts(8);
    final total = rows.fold<int>(0, (a, e) => a + e.value[0] + e.value[1]);
    final accent = YamabikoColors.green;
    return AppCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const SectionHeader('今日域名排行', trailing: '按域名 · 持久'),
          const SizedBox(height: 10),
          if (rows.isEmpty)
            Text(
              '连接后按域名累计，重启后仍保留今天的排行',
              style: TextStyle(
                fontSize: 12,
                color: YamabikoColors.muted(context),
              ),
            )
          else
            for (var i = 0; i < rows.length; i++) ...[
              Padding(
                padding: const EdgeInsets.only(bottom: 6),
                child: Row(
                  children: [
                    SizedBox(
                      width: 22,
                      child: Text(
                        '${i + 1}',
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w700,
                          color: i < 3 ? accent : YamabikoColors.muted(context),
                        ),
                      ),
                    ),
                    Expanded(
                      child: Text(
                        rows[i].key,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontSize: 13),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Text(
                      formatBytes(rows[i].value[0] + rows[i].value[1]),
                      style: TextStyle(
                        fontSize: 12,
                        color: YamabikoColors.muted(context),
                      ),
                    ),
                  ],
                ),
              ),
              Padding(
                padding: const EdgeInsets.only(left: 22, bottom: 10),
                child: FractionallySizedBox(
                  alignment: Alignment.centerLeft,
                  widthFactor: total <= 0
                      ? 0.02
                      : ((rows[i].value[0] + rows[i].value[1]) / total).clamp(
                          0.02,
                          1.0,
                        ),
                  child: Container(
                    height: 4,
                    decoration: BoxDecoration(
                      gradient: LinearGradient(
                        colors: [accent, accent.withValues(alpha: 0.28)],
                      ),
                      borderRadius: BorderRadius.circular(3),
                    ),
                  ),
                ),
              ),
            ],
        ],
      ),
    );
  }
}
