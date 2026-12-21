// Yamabiko Rust — traffic: what this session has moved and how fast.
//
// The Rust core reports byte counters (TUN in/out, STREAM frame bytes) in
// its stats JSON; AppState turns consecutive samples into rates.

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
                    _SessionCard(s: s),
                    _SpeedCard(s: s),
                    _BreakdownCard(s: s),
                    _LedgerCard(s: s),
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

class _SessionCard extends StatelessWidget {
  final AppState s;
  const _SessionCard({required this.s});

  @override
  Widget build(BuildContext context) {
    final st = s.stats;
    final live = s.isConnected && st != null;
    return AppCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SectionHeader('本次会话', trailing: live ? '已连接' : '未运行'),
          const SizedBox(height: 12),
          Text(
            live ? formatBytes(st.txBytes + st.rxBytes) : '—',
            style: const TextStyle(
              fontSize: 36,
              fontWeight: FontWeight.w800,
              letterSpacing: -0.6,
            ),
          ),
          const SizedBox(height: 2),
          Text(
            live
                ? '↓ 下行 ${formatBytes(st.rxBytes)} · ↑ 上行 ${formatBytes(st.txBytes)}'
                : '启动后累计本次会话的流量',
            style: TextStyle(
              fontSize: 12,
              color: YamabikoColors.muted(context),
            ),
          ),
        ],
      ),
    );
  }
}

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
    void line(List<double> data, Color color) {
      if (data.length < 2) return;
      final paint = Paint()
        ..color = color
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.8
        ..strokeCap = StrokeCap.round
        ..strokeJoin = StrokeJoin.round;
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
      canvas.drawPath(path, paint);
    }

    line(up, upColor);
    line(down, downColor);
  }

  @override
  bool shouldRepaint(_SparkPainter old) => true;
}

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

/// 流量账本 (today / 7 days / 30 days), accumulated by AppState from the
/// core's byte counters and kept in shared preferences.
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

class _HostLedgerCard extends StatelessWidget {
  final AppState s;
  const _HostLedgerCard({required this.s});

  @override
  Widget build(BuildContext context) {
    final rows = s.topHosts(8);
    final total = rows.fold<int>(0, (a, e) => a + e.value[0] + e.value[1]);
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
            for (final e in rows) ...[
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 5),
                child: Row(
                  children: [
                    Expanded(
                      child: Text(
                        e.key,
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(fontSize: 13),
                      ),
                    ),
                    const SizedBox(width: 10),
                    Text(
                      formatBytes(e.value[0] + e.value[1]),
                      style: TextStyle(
                        fontSize: 12,
                        color: YamabikoColors.muted(context),
                      ),
                    ),
                  ],
                ),
              ),
              FractionallySizedBox(
                widthFactor: total <= 0
                    ? 0.02
                    : ((e.value[0] + e.value[1]) / total).clamp(0.02, 1.0),
                child: Container(
                  height: 3,
                  decoration: BoxDecoration(
                    color: YamabikoColors.green.withValues(alpha: 0.35),
                    borderRadius: BorderRadius.circular(2),
                  ),
                ),
              ),
            ],
        ],
      ),
    );
  }
}
