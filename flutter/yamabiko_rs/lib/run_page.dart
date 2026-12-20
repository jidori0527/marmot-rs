// Yamabiko Rust — the dashboard: one switch, the session, the core's counters.

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import 'app_state.dart';
import 'theme.dart';
import 'widgets.dart';

class RunPage extends StatelessWidget {
  final VoidCallback onOpenSettings;
  const RunPage({super.key, required this.onOpenSettings});

  @override
  Widget build(BuildContext context) {
    return LiveBuilder(
      listenable: AppState.instance,
      builder: (context, _) {
        final s = AppState.instance;
        final err = (s.stats?.err ?? '').isNotEmpty ? s.stats!.err : s.lastError;
        return SafeArea(
          bottom: false,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const PageHeader(title: '仪表盘', trailing: ThemeToggle()),
              Expanded(
                child: ListView(
                  padding: const EdgeInsets.only(top: 4, bottom: 104),
                  children: [
                    _StatusCard(s: s),
                    if (err.isNotEmpty) _ErrorCard(text: err),
                    _StatsCard(s: s),
                    if (s.server.isEmpty) _NoNodeCard(onOpenSettings: onOpenSettings),
                    const _CoreCard(),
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

class _StatusCard extends StatelessWidget {
  final AppState s;
  const _StatusCard({required this.s});

  @override
  Widget build(BuildContext context) {
    final dark = Theme.of(context).brightness == Brightness.dark;
    final connected = s.isConnected;
    final accent = YamabikoColors.green;
    final state = connected ? '运行中' : (s.running ? '连接中' : '未运行');
    final session = s.stats?.session ?? '';
    return AppCard(
      padding: const EdgeInsets.fromLTRB(20, 16, 16, 18),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                Icons.sensors,
                size: 18,
                color: YamabikoColors.muted(context),
              ),
              const SizedBox(width: 6),
              Text(
                '状态',
                style: TextStyle(
                  fontSize: 13,
                  color: YamabikoColors.muted(context),
                ),
              ),
              const SizedBox(width: 10),
              Container(
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 4,
                ),
                decoration: BoxDecoration(
                  color: connected
                      ? accent.withValues(alpha: 0.12)
                      : (dark ? YamabikoColors.tileDark : YamabikoColors.tile),
                  borderRadius: BorderRadius.circular(999),
                ),
                child: Text(
                  state,
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: connected
                        ? accent
                        : YamabikoColors.muted(context),
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 14),
          Row(
            children: [
              Container(
                width: 46,
                height: 46,
                alignment: Alignment.center,
                decoration: BoxDecoration(
                  color: dark ? YamabikoColors.tileDark : YamabikoColors.tile,
                  borderRadius: BorderRadius.circular(14),
                ),
                child: Icon(
                  Icons.lan_outlined,
                  size: 22,
                  color: YamabikoColors.muted(context),
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      s.server.isEmpty ? '未配置节点' : s.server,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(
                        fontSize: 20,
                        fontWeight: FontWeight.w700,
                        letterSpacing: -0.3,
                      ),
                    ),
                    if (session.isNotEmpty) ...[
                      const SizedBox(height: 4),
                      Text(
                        '会话 $session · look ${s.sni}',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontSize: 12,
                          color: YamabikoColors.muted(context),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
              const SizedBox(width: 8),
              _SwitchButton(
                connected: connected,
                busy: s.busy,
                running: s.running,
                onTap: () {
                  HapticFeedback.mediumImpact();
                  s.running ? s.stop() : s.start();
                },
              ),
            ],
          ),
          const SizedBox(height: 16),
          Row(
            children: [
              Expanded(
                child: _kv(
                  context,
                  '运行时长',
                  connected && s.uptime != null ? _fmtDuration(s.uptime!) : '—',
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: _kv(
                  context,
                  '收 / 发 数据帧',
                  connected
                      ? '${s.stats!.recv} / ${s.stats!.sent}'
                      : '—',
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

Widget _kv(BuildContext context, String label, String value) {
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
        style: const TextStyle(fontSize: 14, fontWeight: FontWeight.w600),
      ),
    ],
  );
}

String _fmtDuration(Duration d) {
  String two(int v) => v.toString().padLeft(2, '0');
  final h = d.inHours;
  final m = d.inMinutes % 60;
  final s = d.inSeconds % 60;
  return '${two(h)}:${two(m)}:${two(s)}';
}

class _SwitchButton extends StatelessWidget {
  final bool connected;
  final bool busy;
  final bool running;
  final VoidCallback onTap;
  const _SwitchButton({
    required this.connected,
    required this.busy,
    required this.running,
    required this.onTap,
  });

  @override
  Widget build(BuildContext context) {
    final accent = YamabikoColors.green;
    final label = connected ? '点此断开' : (running ? '连接中…' : '点此启动');
    return GestureDetector(
      behavior: HitTestBehavior.opaque,
      onTap: busy ? null : onTap,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Container(
            width: 56,
            height: 56,
            decoration: BoxDecoration(
              color: accent,
              shape: BoxShape.circle,
              boxShadow: [
                BoxShadow(
                  color: accent.withValues(alpha: 0.38),
                  blurRadius: 18,
                  spreadRadius: 1,
                  offset: const Offset(0, 6),
                ),
              ],
            ),
            child: busy
                ? const Padding(
                    padding: EdgeInsets.all(17),
                    child: CircularProgressIndicator(
                      strokeWidth: 2,
                      color: Colors.white,
                    ),
                  )
                : Icon(
                    running ? Icons.stop_rounded : Icons.play_arrow_rounded,
                    color: Colors.white,
                    size: 32,
                  ),
          ),
          const SizedBox(height: 5),
          Text(
            label,
            style: TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w600,
              color: accent,
            ),
          ),
        ],
      ),
    );
  }
}

class _ErrorCard extends StatelessWidget {
  final String text;
  const _ErrorCard({required this.text});

  @override
  Widget build(BuildContext context) {
    final dark = Theme.of(context).brightness == Brightness.dark;
    return AppCard(
      padding: const EdgeInsets.fromLTRB(16, 14, 16, 14),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Icon(Icons.error_outline, size: 18, color: YamabikoColors.red),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              text,
              style: TextStyle(
                fontSize: 13,
                fontWeight: FontWeight.w600,
                color: dark ? const Color(0xFFFFB4B4) : YamabikoColors.red,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

class _StatsCard extends StatelessWidget {
  final AppState s;
  const _StatsCard({required this.s});

  @override
  Widget build(BuildContext context) {
    final st = s.stats;
    final live = s.isConnected && st != null;
    return AppCard(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SectionHeader('实时计数', trailing: live ? '0.5 秒刷新' : '未运行'),
          const SizedBox(height: 12),
          if (!live)
            Text(
              '启动后这里显示 Rust 核心的计数：流层帧、TCP 流、TUN 数据包。',
              style: TextStyle(
                fontSize: 13,
                color: YamabikoColors.muted(context),
              ),
            )
          else
            LayoutBuilder(
              builder: (context, box) {
                final w = (box.maxWidth - 10) / 2;
                final tiles = <Widget>[
                  MetricTile(
                    'TCP 流',
                    value: '${st.flows}',
                    sub: 'smoltcp 终结的连接',
                  ),
                  MetricTile(
                    'TCP 入包',
                    value: '${st.tcpIn}',
                    sub: '来自 TUN 的 IPv4 TCP',
                  ),
                  MetricTile(
                    '流层帧 收/发',
                    value: '${st.sfrx} / ${st.sfx}',
                    sub: 'STREAM 0x0f 通道',
                    highlight: true,
                  ),
                  MetricTile(
                    'TUN 入/出',
                    value: '${st.tunIn} / ${st.tunOut}',
                    sub: '裸 IP 包（UDP/DNS 等）',
                  ),
                  MetricTile(
                    '数据帧 发/收',
                    value: '${st.sent} / ${st.recv}',
                    sub: 'DATA 帧（裸 IP）',
                  ),
                  MetricTile(
                    'IPv6 跳过',
                    value: '${st.v6}',
                    sub: '服务端 TUN 仅 IPv4',
                  ),
                ];
                return Wrap(
                  spacing: 10,
                  runSpacing: 10,
                  children: [
                    for (final t in tiles)
                      SizedBox(width: w, child: t),
                  ],
                );
              },
            ),
        ],
      ),
    );
  }
}

class _NoNodeCard extends StatelessWidget {
  final VoidCallback onOpenSettings;
  const _NoNodeCard({required this.onOpenSettings});

  @override
  Widget build(BuildContext context) {
    return AppCard(
      padding: const EdgeInsets.fromLTRB(16, 14, 16, 14),
      child: Row(
        children: [
          const Icon(
            Icons.wifi_tethering_error_rounded,
            size: 18,
            color: YamabikoColors.orange,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              '还没有填写节点信息',
              style: TextStyle(
                fontSize: 13,
                color: YamabikoColors.muted(context),
              ),
            ),
          ),
          TextButton(
            onPressed: onOpenSettings,
            child: const Text('去设置'),
          ),
        ],
      ),
    );
  }
}

class _CoreCard extends StatelessWidget {
  const _CoreCard();

  @override
  Widget build(BuildContext context) {
    return AppCard(
      padding: const EdgeInsets.fromLTRB(16, 14, 16, 14),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Icon(
                Icons.memory,
                size: 18,
                color: YamabikoColors.green,
              ),
              const SizedBox(width: 8),
              const Text(
                'Rust 核心',
                style: TextStyle(fontSize: 14, fontWeight: FontWeight.w700),
              ),
              const Spacer(),
              Text(
                'crates/yamabiko-android',
                style: TextStyle(
                  fontSize: 11,
                  color: YamabikoColors.muted(context),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Text(
            'GCM 会话 · 混合 PQ 的 QUIC-look 握手 · 流层（BBR / FEC）承载 TCP · 裸 IP 走 DATA 帧',
            style: TextStyle(
              fontSize: 12,
              height: 1.5,
              color: YamabikoColors.muted(context),
            ),
          ),
        ],
      ),
    );
  }
}
